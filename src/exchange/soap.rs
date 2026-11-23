// SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art> (the settings and error handling follow Stalwart's SOAP Autodiscover)
// SPDX-License-Identifier: AGPL-3.0-only
//! Autodiscover over SOAP (GetUserSettings, GetDomainSettings, GetFederationInformation): the dialect newer Outlook and Outlook for Mac ask for.
//! Signed in like the other Exchange paths, except GetFederationInformation, which anyone may ask and which answers "not federated".

use super::{gate, host, legacy_dn, owns, xml};
use crate::jmap::Jmap;
use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use exchange_proto::{
    autodiscover::{
        AdLimits, DomainResponse, DomainSettingName, RequestedSetting, SoapAdRequest,
        SoapErrorCode, SoapParseOutcome, UserResponse, UserSettingName, UserSettingValue,
        parse_soap_request, write_federation_not_federated, write_get_domain_settings,
        write_get_user_settings, write_soap_error, write_soap_fault,
    },
    common::{Braces, Guid, HexCase},
    ews::{ExchangeVersion, ServerVersionInfo},
};
use std::borrow::Cow;

fn cas_version(v: &ServerVersionInfo) -> String {
    format!(
        "{}.{:02}.{:04}.{:03}",
        v.major, v.minor, v.major_build, v.minor_build
    )
}

fn supported_schemas(max: ExchangeVersion) -> String {
    ExchangeVersion::ALL
        .iter()
        .filter(|v| {
            **v <= max
                && !matches!(
                    v,
                    ExchangeVersion::Exchange2009
                        | ExchangeVersion::Exchange2012
                        | ExchangeVersion::Exchange2015
                )
        })
        .map(|v| v.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

/// The deployment id every address of this server shares; derived from the public host, so it is stable and says nothing else.
pub(super) fn deployment_guid(base: &str) -> Guid {
    let mut g = [0u8; 16];
    g.copy_from_slice(&crate::store::hash(&[host(base)])[..16]);
    Guid(g)
}

pub(super) async fn handle(State(j): State<Jmap>, h: HeaderMap, body: Bytes) -> Response {
    let limits = AdLimits::DEFAULT;
    let version = ServerVersionInfo::DEFAULT;
    let mut out = Vec::with_capacity(2048);
    if body.len() > 64 * 1024 {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    let envelope = match parse_soap_request(&body, &limits) {
        Ok(e) => e,
        Err(err) => {
            return match err.outcome() {
                SoapParseOutcome::Fault => {
                    write_soap_fault(&mut out, &err);
                    let mut r = xml(out);
                    *r.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
                    r
                }
                SoapParseOutcome::Error { op, code } => {
                    write_soap_error(&mut out, &version, op, code, code.default_message());
                    xml(out)
                }
            };
        }
    };
    if let SoapAdRequest::GetFederationInformation { .. } = envelope.request {
        write_federation_not_federated(&mut out, &version);
        return xml(out);
    }
    let acct = match gate(&j, &h) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let Ok(Some(me)) = j.store.account_row(acct) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    match envelope.request {
        SoapAdRequest::GetUserSettings { users, settings } => {
            let users: Vec<String> = users.iter().map(|u| u.trim().to_lowercase()).collect();
            let responses: Vec<UserResponse> = users
                .iter()
                .map(|u| {
                    if owns(&j, acct, &me.email, u) {
                        user_response(&j, &version, acct, u, &settings)
                    } else {
                        error_user(SoapErrorCode::InvalidUser)
                    }
                })
                .collect();
            write_get_user_settings(&mut out, &version, &responses);
        }
        SoapAdRequest::GetDomainSettings { domains, settings } => {
            let responses: Vec<DomainResponse> = domains
                .iter()
                .map(|d| {
                    domain_response(
                        &j,
                        &version,
                        j.store.domain_id(d.trim()).ok().flatten().is_some(),
                        &settings,
                    )
                })
                .collect();
            write_get_domain_settings(&mut out, &version, &responses);
        }
        other => {
            let code = SoapErrorCode::InvalidRequest;
            write_soap_error(
                &mut out,
                &version,
                other.operation(),
                code,
                code.default_message(),
            );
        }
    }
    xml(out)
}

fn error_user(code: SoapErrorCode) -> UserResponse<'static> {
    UserResponse {
        error: code,
        message: Cow::Borrowed(code.default_message()),
        redirect_target: None,
        settings: Vec::new(),
        setting_errors: Vec::new(),
    }
}

fn user_response<'x>(
    j: &Jmap,
    v: &ServerVersionInfo,
    acct: u32,
    email: &'x str,
    requested: &[RequestedSetting<'x>],
) -> UserResponse<'x> {
    let (mut settings, mut setting_errors) = (Vec::new(), Vec::new());
    for s in requested {
        let value = match s {
            RequestedSetting::Known(name) => setting(j, v, acct, email, *name),
            RequestedSetting::Unknown(_) => None,
        };
        match (s, value) {
            (RequestedSetting::Known(name), Some(value)) => settings.push((*name, value)),
            (s, _) => setting_errors.push((s.clone(), SoapErrorCode::SettingIsNotAvailable)),
        }
    }
    UserResponse {
        error: SoapErrorCode::NoError,
        message: Cow::Borrowed(""),
        redirect_target: None,
        settings,
        setting_errors,
    }
}

fn setting<'x>(
    j: &Jmap,
    v: &ServerVersionInfo,
    acct: u32,
    email: &'x str,
    name: UserSettingName,
) -> Option<UserSettingValue<'x>> {
    let owned = |s: String| Some(UserSettingValue::String(Cow::Owned(s)));
    let ews = format!("{}/EWS/Exchange.asmx", j.base);
    match name {
        UserSettingName::UserDisplayName | UserSettingName::AutoDiscoverSMTPAddress => {
            Some(UserSettingValue::String(Cow::Borrowed(email)))
        }
        UserSettingName::UserDN => owned(legacy_dn(acct)),
        UserSettingName::UserDeploymentId => {
            let mut g = Vec::with_capacity(36);
            deployment_guid(&j.base).write_text(&mut g, HexCase::Lower, Braces::None);
            String::from_utf8(g).ok().and_then(owned)
        }
        UserSettingName::UserMSOnline | UserSettingName::CrossOrganizationSharingEnabled => {
            owned("False".into())
        }
        UserSettingName::CasVersion
        | UserSettingName::MailboxVersion
        | UserSettingName::ExternalEwsVersion => owned(cas_version(v)),
        UserSettingName::EwsSupportedSchemas => owned(supported_schemas(v.version)),
        UserSettingName::ExternalEwsUrl | UserSettingName::InternalEwsUrl => owned(ews),
        UserSettingName::ExternalMailboxServer => owned(host(&j.base).to_string()),
        UserSettingName::ExternalMailboxServerRequiresSSL => owned("True".into()),
        UserSettingName::ExternalMailboxServerAuthenticationMethods => owned("Basic".into()),
        // ponytail: the OAB URLs, and IMAP/POP/SMTP connections, are not advertised; the MAPI block comes with MAPI over HTTP.
        _ => None,
    }
}

fn domain_response<'x>(
    j: &Jmap,
    v: &ServerVersionInfo,
    local: bool,
    requested: &[RequestedSetting<'x>],
) -> DomainResponse<'x> {
    if !local {
        let code = SoapErrorCode::InvalidDomain;
        return DomainResponse {
            error: code,
            message: Cow::Borrowed(code.default_message()),
            settings: Vec::new(),
            setting_errors: Vec::new(),
            redirect_target: None,
        };
    }
    let (mut settings, mut setting_errors) = (Vec::new(), Vec::new());
    for s in requested {
        match s {
            RequestedSetting::Known(UserSettingName::ExternalEwsUrl) => settings.push((
                DomainSettingName::ExternalEwsUrl,
                Cow::Owned(format!("{}/EWS/Exchange.asmx", j.base)),
            )),
            RequestedSetting::Known(UserSettingName::ExternalEwsVersion) => settings.push((
                DomainSettingName::ExternalEwsVersion,
                Cow::Owned(cas_version(v)),
            )),
            s => setting_errors.push((s.clone(), SoapErrorCode::SettingIsNotAvailable)),
        }
    }
    DomainResponse {
        error: SoapErrorCode::NoError,
        message: Cow::Borrowed(""),
        settings,
        setting_errors,
        redirect_target: None,
    }
}
