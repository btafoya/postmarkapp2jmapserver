//! Exchange protocols (DESIGN-exchange.md): Autodiscover today; EWS, ActiveSync and MAPI over HTTP are translators onto the JMAP method layer and are added here.
//!
//! Off unless `P2J_EXCHANGE=on` (main.rs merges the router only then). Clients sign in with HTTP Basic: the account's email and an app password made for the
//! device (`exchange_credentials`). The account password is never accepted here, so 2FA accounts and superadmins can use these clients and a leaked mailbox
//! password does not open a device. The Basic challenge is sent on these paths only; JMAP and the web UI keep their own rules.

pub mod eas;
pub mod ews;
pub mod mapi;
pub mod model;
mod soap;

use crate::{
    auth::{Limiter, dummy_hash, hash_password, verify_password},
    jmap::Jmap,
    store::{Result, Store, now, random_hex},
};
use axum::{
    Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use exchange_proto::{
    autodiscover::{
        AdAccount, AdLimits, AdUser, AuthPackage, ExchangeProtocol, JSON_CONTENT_TYPE,
        MailboxAccess, MapiHttpCapability, MobileServer, MobileSyncAction, MobileSyncResponse,
        OutlookResponse, PoxErrorCode, PoxRequest, RpcBlocks, UrlPair, V2ErrorCode, V2Protocol,
        XML_CONTENT_TYPE, parse_pox_request, parse_v2_request, user_agent_is_mapi_http_outlook,
        write_mobilesync_response, write_outlook_response, write_pox_error, write_v2_error,
        write_v2_success,
    },
    common::{Braces, HexCase, time::UtcSeconds},
};
use rusqlite::params;
use std::borrow::Cow;

const REALM: &str = "Basic realm=\"Exchange\", charset=\"UTF-8\"";
/// App passwords per account; each login attempt may hash against all of them.
const MAX_CREDENTIALS: i64 = 20;

pub enum Login {
    Ok(u32),
    Invalid,
    Locked,
}

impl Store {
    /// Make an app password for a device; returns it (shown once, only its Argon2 hash is kept). Err carries a message fit to show.
    pub fn exchange_credential_create(
        &self,
        account_email: &str,
        name: &str,
    ) -> std::result::Result<String, String> {
        let es = |e: Box<dyn std::error::Error + Send + Sync>| e.to_string();
        let name = name.trim();
        if name.is_empty() || name.len() > 40 || name.chars().any(char::is_control) {
            return Err("The device name must be 1 to 40 characters.".into());
        }
        let acct = self
            .account_by_email(account_email.trim())
            .map_err(es)?
            .filter(|a| !self.is_console(*a).unwrap_or(true))
            .ok_or("No mailbox account has that address.")?;
        let count: i64 = self
            .read(|c| {
                Ok(c.query_row(
                    "SELECT COUNT(*) FROM exchange_credentials WHERE account_id=?",
                    [acct],
                    |r| r.get(0),
                )?)
            })
            .map_err(es)?;
        if count >= MAX_CREDENTIALS {
            return Err(
                "That account already has the most app passwords allowed; remove one first.".into(),
            );
        }
        let pw = random_hex(24).map_err(es)?;
        let hash = hash_password(&pw).map_err(es)?;
        let n = self
            .read(|c| {
                Ok(c.execute(
                    "INSERT OR IGNORE INTO exchange_credentials (account_id, name, password_hash, created) VALUES (?,?,?,?)",
                    params![acct, name, hash, now()],
                )?)
            })
            .map_err(es)?;
        if n == 0 {
            return Err("That account already has an app password with that name.".into());
        }
        Ok(pw)
    }

    /// (id, name, created, last_used) of an account's app passwords.
    pub fn exchange_credentials(&self, acct: u32) -> Result<Vec<(i64, String, i64, Option<i64>)>> {
        self.read(|c| {
            let mut st = c.prepare("SELECT id, name, created, last_used FROM exchange_credentials WHERE account_id=? ORDER BY name")?;
            let rows = st.query_map([acct], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
            Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
        })
    }

    pub fn exchange_credential_delete(&self, acct: u32, id: i64) -> Result<bool> {
        self.read(|c| {
            Ok(c.execute(
                "DELETE FROM exchange_credentials WHERE id=? AND account_id=?",
                params![id, acct],
            )? == 1)
        })
    }
}

/// An Exchange client's sign-in. Attempts count per email; an unknown email pays for the same Argon2 check as a wrong password.
pub fn login(store: &Store, lim: &Limiter, email: &str, pw: &str) -> Result<Login> {
    let email = email.trim().to_lowercase();
    if email.len() > 254 || pw.len() > 256 {
        return Ok(Login::Invalid);
    }
    let (key, t) = (format!("ex:{email}"), now());
    if lim.begin(&key, t).is_err() {
        return Ok(Login::Locked);
    }
    // A console account has a username, not an address, so the '@' test keeps it out.
    let rows: Vec<(u32, i64, String)> = store.read(|c| {
        let mut st = c.prepare(
            "SELECT a.id, k.id, k.password_hash FROM exchange_credentials k JOIN accounts a ON a.id=k.account_id WHERE a.email=? AND a.enabled=1 AND instr(a.email,'@')>0",
        )?;
        let rows = st.query_map([&email], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    })?;
    if rows.is_empty() {
        verify_password(pw, dummy_hash());
        return Ok(Login::Invalid);
    }
    for (acct, id, hash) in rows {
        if verify_password(pw, &hash) {
            lim.clear(&key);
            store.read(|c| {
                Ok(c.execute(
                    "UPDATE exchange_credentials SET last_used=? WHERE id=?",
                    params![t, id],
                )?)
            })?;
            return Ok(Login::Ok(acct));
        }
    }
    Ok(Login::Invalid)
}

/// Clients with a Domain field (Android) send `DOMAIN\user`: the part after the backslash is the email, or a name that belongs to DOMAIN. Anything unusable stays as typed and fails the lookup.
fn sign_in_name(user: &str) -> String {
    match user.rsplit_once('\\') {
        Some((d, u)) if !d.is_empty() && !u.is_empty() => {
            if u.contains('@') {
                u.to_string()
            } else {
                format!("{u}@{d}")
            }
        }
        _ => user.to_string(),
    }
}

/// The account behind a request's Basic header, or the response to send instead.
pub(crate) fn gate(j: &Jmap, h: &HeaderMap) -> std::result::Result<u32, Response> {
    let deny = || {
        let mut r = StatusCode::UNAUTHORIZED.into_response();
        r.headers_mut()
            .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static(REALM));
        r
    };
    let cred = h
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(' '))
        .filter(|(s, _)| s.eq_ignore_ascii_case("basic"))
        .and_then(|(_, c)| B64.decode(c.trim()).ok())
        .and_then(|raw| String::from_utf8(raw).ok());
    let Some((user, pw)) = cred.as_deref().and_then(|c| c.split_once(':')) else {
        return Err(deny());
    };
    let name = sign_in_name(user);
    let res = login(&j.store, &j.limiter, &name, pw);
    let ip = crate::events::ip_of(h);
    let out = match &res {
        Ok(Login::Ok(a)) => Some(crate::events::Outcome::Ok(*a)),
        Ok(Login::Invalid) => Some(crate::events::Outcome::Rejected),
        Ok(Login::Locked) => Some(crate::events::Outcome::Locked),
        Err(_) => None,
    };
    if let Some(out) = out {
        crate::events::signin(&j.store, crate::events::Via::Exchange, ip, &name, out);
    }
    match res {
        Ok(Login::Ok(acct)) => Ok(acct),
        Ok(Login::Invalid) => Err(deny()),
        Ok(Login::Locked) => Err(StatusCode::TOO_MANY_REQUESTS.into_response()),
        Err(_) => Err(StatusCode::INTERNAL_SERVER_ERROR.into_response()),
    }
}

pub fn router(j: Jmap) -> Router {
    // Clients differ on the case of the path, so both spellings are served.
    Router::new()
        .route("/autodiscover/autodiscover.xml", post(pox).get(pox_get))
        .route("/Autodiscover/Autodiscover.xml", post(pox).get(pox_get))
        .route("/autodiscover/autodiscover.json", get(json))
        .route("/autodiscover/autodiscover.json/{*tail}", get(json))
        .route("/Autodiscover/Autodiscover.json", get(json))
        .route("/Autodiscover/Autodiscover.json/{*tail}", get(json))
        .route("/autodiscover/autodiscover.svc", post(soap::handle))
        .route("/autodiscover/autodiscover.svc/{*tail}", post(soap::handle))
        .route("/Autodiscover/Autodiscover.svc", post(soap::handle))
        .route("/Autodiscover/Autodiscover.svc/{*tail}", post(soap::handle))
        .with_state(j.clone())
        .merge(eas::router(j.clone()))
        .merge(ews::router(j.clone()))
        .merge(mapi::router(j))
}

/// Whether an address is the account's own or an alias that delivers to it.
fn owns(j: &Jmap, acct: u32, own_email: &str, addr: &str) -> bool {
    let a = addr.trim().to_lowercase();
    a == own_email
        || j.store
            .sendable(acct)
            .map(|s| s.contains(&a))
            .unwrap_or(false)
}

fn host(base: &str) -> &str {
    base.split_once("://").map_or(base, |(_, h)| h)
}

fn xml(body: Vec<u8>) -> Response {
    let mut r = (StatusCode::OK, body).into_response();
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(XML_CONTENT_TYPE),
    );
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

fn pox_error(code: PoxErrorCode) -> Response {
    let mut out = Vec::with_capacity(512);
    write_pox_error(
        &mut out,
        code,
        code.default_message(),
        "",
        UtcSeconds(now()),
        0,
    );
    xml(out)
}

/// The address the Outlook-style MAPI identity of an account will use (MAPI over HTTP, when it lands, must resolve the same name).
pub fn legacy_dn(acct: u32) -> String {
    format!(
        "/o=postmark2jmap/ou=Exchange Administrative Group (FYDIBOHF23SPDLT)/cn=Recipients/cn=u{acct:08x}"
    )
}

async fn pox_get() -> Response {
    pox_error(PoxErrorCode::InvalidRequest600)
}

async fn pox(State(j): State<Jmap>, h: HeaderMap, body: Bytes) -> Response {
    let acct = match gate(&j, &h) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let Ok(Some(me)) = j.store.account_row(acct) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    // Addresses this account may ask about: its own, and the aliases that deliver to it. Anything else answers like an unknown address.
    let mine = |addr: &str| owns(&j, acct, &me.email, addr);
    match parse_pox_request(&body, &AdLimits::DEFAULT) {
        Ok(PoxRequest::Outlook {
            email,
            legacy_dn: _,
        }) => match email {
            Some(e) if !mine(&e) => pox_error(PoxErrorCode::NotFound500),
            e => outlook(
                &j.base,
                acct,
                e.as_deref().unwrap_or(&me.email),
                wants_mapi(&h),
            ),
        },
        Ok(PoxRequest::MobileSync { email }) if !mine(&email) => mobilesync_error(&email),
        Ok(PoxRequest::MobileSync { email }) => mobilesync(&j.base, &email),
        Ok(PoxRequest::Empty) => mobilesync(&j.base, &me.email),
        Ok(PoxRequest::UnknownSchema) => pox_error(PoxErrorCode::ProviderUnavailable601),
        Err(e) => pox_error(e.code()),
    }
}

fn mobilesync_error(email: &str) -> Response {
    let code = PoxErrorCode::NotFound500;
    let resp = MobileSyncResponse {
        culture: "en:us",
        display_name: None,
        email: Cow::Borrowed(email),
        action: MobileSyncAction::Error {
            status: 2,
            message: Cow::Borrowed(code.default_message()),
            debug_data: Cow::Borrowed(""),
            error_code: u32::from(code.code()),
        },
    };
    let mut out = Vec::with_capacity(512);
    write_mobilesync_response(&mut out, &resp);
    xml(out)
}

fn mobilesync(base: &str, email: &str) -> Response {
    let resp = MobileSyncResponse {
        culture: "en:us",
        display_name: Some(Cow::Borrowed(email)),
        email: Cow::Borrowed(email),
        action: MobileSyncAction::Settings {
            server: MobileServer::MobileSync {
                url: Cow::Owned(format!("{base}/Microsoft-Server-ActiveSync")),
            },
            more_servers: Default::default(),
        },
    };
    let mut out = Vec::with_capacity(1024);
    write_mobilesync_response(&mut out, &resp);
    xml(out)
}

// ponytail: only the EWS block is advertised (Outlook for Mac, Apple apps); the MAPI block is added with MAPI over HTTP.
/// Outlook 2013 and later, or any client that says it speaks MAPI over HTTP, is shown the MAPI block as well.
fn wants_mapi(h: &HeaderMap) -> bool {
    h.get(header::USER_AGENT)
        .is_some_and(|v| user_agent_is_mapi_http_outlook(v.as_bytes()))
        || h.get("x-mapihttpcapability")
            .is_some_and(|v| MapiHttpCapability::parse(Some(v.as_bytes())).is_some())
}

fn outlook(base: &str, acct: u32, email: &str, mapi_http: bool) -> Response {
    let ews = format!("{base}/EWS/Exchange.asmx");
    let host = host(base);
    let domain = email.rsplit_once('@').map_or("", |(_, d)| d);
    let oab = mapi::oab::url(base, domain);
    let mut guid = Vec::new();
    mapi::ids::mailbox_guid(acct).write_text(&mut guid, HexCase::Lower, Braces::None);
    let mailbox_id = format!("{}@{domain}", String::from_utf8_lossy(&guid));
    let (store, book) = (
        format!("{base}/mapi/emsmdb/?MailboxId={mailbox_id}"),
        format!("{base}/mapi/nspi/?MailboxId={mailbox_id}"),
    );
    let pair = |u: &str| UrlPair::Both {
        internal: Cow::Owned(u.to_string()),
        external: Cow::Owned(u.to_string()),
    };
    let protocol = ExchangeProtocol {
        server: Cow::Borrowed(host),
        server_dn: None,
        server_version: None,
        mdb_dn: None,
        ssl: true,
        auth_package: AuthPackage::Basic,
        as_url: Cow::Borrowed(&ews),
        ews_url: Cow::Borrowed(&ews),
        oab_url: mapi_http.then(|| Cow::Borrowed(oab.as_str())),
        oof_url: Some(Cow::Borrowed(&ews)),
        server_exclusive_connect: true,
        public_folder_server: None,
        cert_principal_name: None,
    };
    let dn = legacy_dn(acct);
    let resp = OutlookResponse {
        user: AdUser {
            display_name: Cow::Borrowed(email),
            legacy_dn: Cow::Borrowed(&dn),
            smtp_address: Cow::Borrowed(email),
            deployment_id: soap::deployment_guid(base),
            default_ab_view_contacts: false,
        },
        account: AdAccount {
            microsoft_online: false,
            // MAPI over HTTP (src/exchange/mapi): the mailbox, address book and offline address book of a classic Outlook
            // other clients (MailCraft) read EwsUrl only from an EXPR block, as real Exchange also sends one
            mailbox: Some(if mapi_http {
                MailboxAccess::MapiHttp {
                    version: std::num::NonZeroU32::MIN,
                    mail_store: pair(&store),
                    address_book: pair(&book),
                }
            } else {
                MailboxAccess::Rpc(RpcBlocks::Expr(protocol.clone()))
            }),
            ex_http: Some(protocol),
            web: None,
            imap: None,
            pop3: None,
            smtp: None,
            public_folder_smtp: None,
            alternative_mailboxes: Vec::new(),
        },
    };
    let mut out = Vec::with_capacity(2048);
    write_outlook_response(&mut out, &resp);
    xml(out)
}

/// Autodiscover v2 (JSON). Unauthenticated like Microsoft's: it names where a protocol lives and says nothing about the address.
async fn json(State(j): State<Jmap>, uri: axum::http::Uri) -> Response {
    let tail = uri
        .path()
        .trim_start_matches('/')
        .splitn(3, '/')
        .nth(2)
        .unwrap_or_default()
        .to_string();
    let v2 = parse_v2_request(&tail, uri.query());
    let has_domain = v2
        .email
        .as_deref()
        .and_then(|e| e.rsplit_once('@'))
        .is_some_and(|(_, d)| !d.is_empty());
    let mut out = Vec::with_capacity(160);
    let status = match v2.protocol {
        _ if !has_domain => {
            write_v2_error(
                &mut out,
                V2ErrorCode::MandatoryParameterMissing,
                "A valid email address is required.",
            );
            StatusCode::BAD_REQUEST
        }
        Ok(p @ V2Protocol::ActiveSync) => {
            write_v2_success(
                &mut out,
                p,
                &format!("{}/Microsoft-Server-ActiveSync", j.base),
            );
            StatusCode::OK
        }
        Ok(p @ V2Protocol::Ews) => {
            write_v2_success(&mut out, p, &format!("{}/EWS/Exchange.asmx", j.base));
            StatusCode::OK
        }
        Ok(p @ V2Protocol::AutodiscoverV1) => {
            write_v2_success(
                &mut out,
                p,
                &format!("{}/autodiscover/autodiscover.xml", j.base),
            );
            StatusCode::OK
        }
        Ok(_) | Err(V2ErrorCode::InvalidProtocol) => {
            write_v2_error(
                &mut out,
                V2ErrorCode::InvalidProtocol,
                "The given protocol value is invalid. Supported values are 'ActiveSync', 'AutodiscoverV1', 'Ews'.",
            );
            StatusCode::BAD_REQUEST
        }
        Err(code) => {
            write_v2_error(&mut out, code, "A protocol value is required.");
            StatusCode::BAD_REQUEST
        }
    };
    let mut r = (status, out).into_response();
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(JSON_CONTENT_TYPE),
    );
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, http::Request};
    use std::sync::Arc;
    use tower::ServiceExt;

    struct Env {
        _dir: tempfile::TempDir,
        j: Jmap,
        app: Router,
    }

    fn setup() -> Env {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path()).unwrap());
        store.create_domain("d1.org").unwrap();
        store.create_account("uma@d1.org").unwrap();
        store.create_account("max@d1.org").unwrap();
        let j = Jmap::new(
            store,
            "https://mail.test",
            Arc::new(tokio::sync::Notify::new()),
        );
        Env {
            _dir: dir,
            app: router(j.clone()),
            j,
        }
    }

    fn basic(user: &str, pw: &str) -> String {
        format!("Basic {}", B64.encode(format!("{user}:{pw}")))
    }

    async fn send(
        e: &Env,
        method: &str,
        uri: &str,
        auth: Option<&str>,
        body: &str,
    ) -> (StatusCode, HeaderMap, String) {
        let mut r = Request::builder().method(method).uri(uri);
        if let Some(a) = auth {
            r = r.header(header::AUTHORIZATION, a);
        }
        let resp = e
            .app
            .clone()
            .oneshot(r.body(Body::from(body.to_string())).unwrap())
            .await
            .unwrap();
        let (status, headers) = (resp.status(), resp.headers().clone());
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        (
            status,
            headers,
            String::from_utf8_lossy(&bytes).into_owned(),
        )
    }

    const OUTLOOK: &str = r#"<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/outlook/requestschema/2006"><Request><EMailAddress>EMAIL</EMailAddress><AcceptableResponseSchema>http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a</AcceptableResponseSchema></Request></Autodiscover>"#;
    const MOBILE: &str = r#"<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/mobilesync/requestschema/2006"><Request><EMailAddress>EMAIL</EMailAddress><AcceptableResponseSchema>http://schemas.microsoft.com/exchange/autodiscover/mobilesync/responseschema/2006</AcceptableResponseSchema></Request></Autodiscover>"#;

    #[tokio::test]
    async fn only_an_app_password_signs_in_and_the_challenge_is_basic() {
        let e = setup();
        e.j.store
            .set_password("uma@d1.org", "account-password")
            .unwrap();
        let app_pw =
            e.j.store
                .exchange_credential_create("uma@d1.org", "phone")
                .unwrap();
        let uri = "/autodiscover/autodiscover.xml";
        let body = MOBILE.replace("EMAIL", "uma@d1.org");

        let (s, h, _) = send(&e, "POST", uri, None, &body).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        assert!(
            h[header::WWW_AUTHENTICATE]
                .to_str()
                .unwrap()
                .starts_with("Basic")
        );
        // the account password is not an Exchange credential
        let (s, _, _) = send(
            &e,
            "POST",
            uri,
            Some(&basic("uma@d1.org", "account-password")),
            &body,
        )
        .await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        // an app password of another account does not open this one
        let other =
            e.j.store
                .exchange_credential_create("max@d1.org", "phone")
                .unwrap();
        let (s, _, _) = send(&e, "POST", uri, Some(&basic("uma@d1.org", &other)), &body).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        let (s, _, _) = send(&e, "POST", uri, Some(&basic("uma@d1.org", &app_pw)), &body).await;
        assert_eq!(s, StatusCode::OK);
    }

    #[tokio::test]
    async fn domain_backslash_user_forms_sign_in_as_the_email() {
        let e = setup();
        let pw =
            e.j.store
                .exchange_credential_create("uma@d1.org", "phone")
                .unwrap();
        let uri = "/autodiscover/autodiscover.xml";
        let body = MOBILE.replace("EMAIL", "uma@d1.org");
        let status = |user: &str| {
            let (e, body, auth) = (&e, &body, basic(user, &pw));
            async move { send(e, "POST", uri, Some(&auth), body).await.0 }
        };
        for ok in [
            "uma@d1.org",
            "d1.org\\uma@d1.org",
            "d1.org\\uma",
            "D1.ORG\\UMA",
        ] {
            assert_eq!(status(ok).await, StatusCode::OK, "{ok}");
        }
        // a bare name has no domain to resolve; another domain's prefix does not reach this mailbox
        for bad in ["uma", "d2.org\\uma", "\\uma", "d1.org\\"] {
            assert_eq!(status(bad).await, StatusCode::UNAUTHORIZED, "{bad}");
        }
    }

    #[tokio::test]
    async fn disabled_account_and_revoked_password_are_refused() {
        let e = setup();
        let pw =
            e.j.store
                .exchange_credential_create("uma@d1.org", "phone")
                .unwrap();
        let ok = |e: &Env| {
            matches!(
                login(&e.j.store, &e.j.limiter, "uma@d1.org", &pw).unwrap(),
                Login::Ok(_)
            )
        };
        assert!(ok(&e));
        e.j.store.set_enabled("uma@d1.org", false).unwrap();
        assert!(!ok(&e));
        e.j.store.set_enabled("uma@d1.org", true).unwrap();
        let acct = e.j.store.account_by_email("uma@d1.org").unwrap().unwrap();
        let id = e.j.store.exchange_credentials(acct).unwrap()[0].0;
        assert!(e.j.store.exchange_credential_delete(acct, id).unwrap());
        assert!(!ok(&e));
    }

    #[tokio::test]
    async fn an_app_password_can_be_deleted_only_by_its_own_account() {
        let e = setup();
        e.j.store
            .exchange_credential_create("uma@d1.org", "phone")
            .unwrap();
        let (uma, max) = (
            e.j.store.account_by_email("uma@d1.org").unwrap().unwrap(),
            e.j.store.account_by_email("max@d1.org").unwrap().unwrap(),
        );
        let id = e.j.store.exchange_credentials(uma).unwrap()[0].0;
        assert!(!e.j.store.exchange_credential_delete(max, id).unwrap());
        assert_eq!(e.j.store.exchange_credentials(uma).unwrap().len(), 1);
        // a name is unique per account
        assert!(
            e.j.store
                .exchange_credential_create("uma@d1.org", "phone")
                .is_err()
        );
    }

    #[tokio::test]
    async fn pox_names_ews_as_expr_for_non_mapi_clients() {
        // MailCraft reads EwsUrl only from EXPR/EXCH/WEB blocks, never EXHTTP
        let e = setup();
        let pw =
            e.j.store
                .exchange_credential_create("uma@d1.org", "phone")
                .unwrap();
        let auth = basic("uma@d1.org", &pw);
        let (_, _, b) = send(
            &e,
            "POST",
            "/autodiscover/autodiscover.xml",
            Some(&auth),
            &OUTLOOK.replace("EMAIL", "uma@d1.org"),
        )
        .await;
        assert!(b.contains("<Type>EXPR</Type>"), "{b}");
        assert!(
            b.contains("<EwsUrl>https://mail.test/EWS/Exchange.asmx</EwsUrl>"),
            "{b}"
        );
    }

    #[tokio::test]
    async fn autodiscover_answers_for_own_addresses_only() {
        let e = setup();
        e.j.store
            .set_alias("sales@d1.org", &["uma@d1.org".to_string()])
            .unwrap();
        let pw =
            e.j.store
                .exchange_credential_create("uma@d1.org", "phone")
                .unwrap();
        let auth = basic("uma@d1.org", &pw);
        let uri = "/Autodiscover/Autodiscover.xml";

        let (s, h, b) = send(
            &e,
            "POST",
            uri,
            Some(&auth),
            &MOBILE.replace("EMAIL", "uma@d1.org"),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert!(
            h[header::CONTENT_TYPE]
                .to_str()
                .unwrap()
                .starts_with("text/xml")
        );
        assert!(
            b.contains("https://mail.test/Microsoft-Server-ActiveSync"),
            "{b}"
        );

        let (_, _, b) = send(
            &e,
            "POST",
            uri,
            Some(&auth),
            &OUTLOOK.replace("EMAIL", "uma@d1.org"),
        )
        .await;
        assert!(
            b.contains("https://mail.test/EWS/Exchange.asmx") && b.contains("<LegacyDN>"),
            "{b}"
        );
        let (_, _, b) = send(
            &e,
            "POST",
            uri,
            Some(&auth),
            &OUTLOOK.replace("EMAIL", "sales@d1.org"),
        )
        .await;
        assert!(
            b.contains("EWS/Exchange.asmx"),
            "an alias that delivers to the account is its own address: {b}"
        );

        // another user's address, and an unknown one, answer the same way
        for who in ["max@d1.org", "nobody@d1.org"] {
            let (_, _, b) =
                send(&e, "POST", uri, Some(&auth), &OUTLOOK.replace("EMAIL", who)).await;
            assert!(
                b.contains("<ErrorCode>500</ErrorCode>") && !b.contains("EWS"),
                "{who}: {b}"
            );
            let (_, _, b) = send(&e, "POST", uri, Some(&auth), &MOBILE.replace("EMAIL", who)).await;
            assert!(
                b.contains("<ErrorCode>500</ErrorCode>") && !b.contains("ActiveSync"),
                "{who}: {b}"
            );
        }
        // GET and garbage are invalid requests, not a crash
        let (_, _, b) = send(&e, "GET", uri, None, "").await;
        assert!(b.contains("<ErrorCode>600</ErrorCode>"), "{b}");
        let (_, _, b) = send(&e, "POST", uri, Some(&auth), "not xml").await;
        assert!(b.contains("<ErrorCode>600</ErrorCode>"), "{b}");
    }

    fn soap(op: &str, inner: &str) -> String {
        format!(
            r#"<soap:Envelope xmlns:a="http://schemas.microsoft.com/exchange/2010/Autodiscover" xmlns:wsa="http://www.w3.org/2005/08/addressing" xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Header><a:RequestedServerVersion>Exchange2013</a:RequestedServerVersion><wsa:Action>http://schemas.microsoft.com/exchange/2010/Autodiscover/Autodiscover/{op}</wsa:Action><wsa:To>https://mail.test/autodiscover/autodiscover.svc</wsa:To></soap:Header><soap:Body><a:{op}RequestMessage>{inner}</a:{op}RequestMessage></soap:Body></soap:Envelope>"#
        )
    }

    #[tokio::test]
    async fn soap_autodiscover_answers_for_own_addresses_and_federation_for_anyone() {
        let e = setup();
        let pw =
            e.j.store
                .exchange_credential_create("uma@d1.org", "pc")
                .unwrap();
        let auth = basic("uma@d1.org", &pw);
        let uri = "/autodiscover/autodiscover.svc";
        let users = |who: &str| {
            soap(
                "GetUserSettings",
                &format!(
                    "<a:Request><a:Users><a:User><a:Mailbox>{who}</a:Mailbox></a:User></a:Users><a:RequestedSettings><a:Setting>InternalEwsUrl</a:Setting><a:Setting>UserDisplayName</a:Setting><a:Setting>UserDN</a:Setting></a:RequestedSettings></a:Request>"
                ),
            )
        };

        let (s, _, _) = send(&e, "POST", uri, None, &users("uma@d1.org")).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        let (s, _, b) = send(&e, "POST", uri, Some(&auth), &users("uma@d1.org")).await;
        assert!(
            s == StatusCode::OK
                && b.contains("https://mail.test/EWS/Exchange.asmx")
                && b.contains("/cn=Recipients/cn=u"),
            "{b}"
        );
        let (_, _, b) = send(&e, "POST", uri, Some(&auth), &users("max@d1.org")).await;
        assert!(
            b.contains("InvalidUser") && !b.contains("EWS/Exchange.asmx"),
            "{b}"
        );
        let (_, _, b) = send(
            &e,
            "POST",
            uri,
            None,
            &soap(
                "GetFederationInformation",
                "<a:Request><a:Domain>d1.org</a:Domain></a:Request>",
            ),
        )
        .await;
        assert!(
            !b.contains("EWS/Exchange.asmx") && b.contains("Federation"),
            "{b}"
        );
        let (_, _, b) = send(&e, "POST", "/Autodiscover/Autodiscover.svc/WSSecurity", Some(&auth), &soap("GetDomainSettings", "<a:Request><a:Domains><a:Domain>d1.org</a:Domain><a:Domain>other.org</a:Domain></a:Domains><a:RequestedSettings><a:Setting>ExternalEwsUrl</a:Setting></a:RequestedSettings></a:Request>")).await;
        assert!(
            b.contains("EWS/Exchange.asmx") && b.contains("InvalidDomain"),
            "{b}"
        );
        // garbage is a SOAP fault, not a crash
        let (s, _, _) = send(&e, "POST", uri, Some(&auth), "not xml").await;
        assert!(s == StatusCode::INTERNAL_SERVER_ERROR || s == StatusCode::OK);
    }

    #[tokio::test]
    async fn json_autodiscover_names_urls_without_signing_in() {
        let e = setup();
        let (s, _, b) = send(
            &e,
            "GET",
            "/autodiscover/autodiscover.json/v1.0/anyone@d1.org?Protocol=ActiveSync",
            None,
            "",
        )
        .await;
        assert_eq!(
            (s, b.as_str()),
            (
                StatusCode::OK,
                r#"{"Protocol":"ActiveSync","Url":"https://mail.test/Microsoft-Server-ActiveSync"}"#
            )
        );
        let (s, _, b) = send(
            &e,
            "GET",
            "/autodiscover/autodiscover.json?Email=a@d1.org&Protocol=Ews",
            None,
            "",
        )
        .await;
        assert!(
            s == StatusCode::OK && b.contains("/EWS/Exchange.asmx"),
            "{b}"
        );
        let (s, _, _) = send(
            &e,
            "GET",
            "/autodiscover/autodiscover.json?Email=a@d1.org&Protocol=Nope",
            None,
            "",
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let (s, _, _) = send(
            &e,
            "GET",
            "/autodiscover/autodiscover.json?Protocol=Ews",
            None,
            "",
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
    }
}
