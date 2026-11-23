// SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
// SPDX-License-Identifier: AGPL-3.0-only

//! ActiveSync 14.1 and 16.1 at `/Microsoft-Server-ActiveSync` (DESIGN-exchange.md sections 7 and 8). A translator onto `exchange::model`, so every read and
//! write is a JMAP method call and quota, sharing, recovery and the change log behave as for Bulwark. The wire codec is `exchange_proto::eas`; the command
//! behaviour is ported from Stalwart's `exchange` crate (status codes, sync-key rules, folder types) onto this store.
//!
//! Auth is `exchange::gate` (an app password); the account comes from it and nowhere else, and every state row is scoped by (account, device).
//! Sync state: the key and JMAP watermark per (device, folder) in `eas_sync`, and what the device holds in `eas_view`, so Add/Change/Delete are exact;
//! a repeated request whose answer was lost gets the stored response again (`eas_replay`); an unknown or stale key is status 3 (full resync).

mod folders;
mod items;
mod ops;
mod ping;
mod state;
mod sync;

use super::{gate, model::Acct};
use crate::{
    jmap::{Jmap, blocking},
    store::Store,
};
use axum::{
    Router,
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header},
    response::{IntoResponse, Response},
    routing::any,
};
use exchange_proto::eas::{
    commands::{send_mail::ComposeCommand, validate_cert::ValidateCertRequest},
    http::{
        BodyKind, Command, EasHeaders, HttpError, OPTIONS_VERSIONS, WBXML_CONTENT_TYPE,
        classify_body, parse_request_line,
    },
    status::{CommonStatus, HttpOutcome, Status, ValidateCertStatus},
    tokens::{
        ProtocolVersion, Tag,
        tag::{
            airsync, compose_mail, find, folder_hierarchy, get_item_estimate, item_operations,
            meeting_response, move_items, ping as ping_tag, provision, resolve_recipients, search,
            settings, validate_cert,
        },
    },
    wbxml::{Decoder, Encoder, WbxmlLimits},
};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

const SERVER_VERSION: &str = "16.1";
/// What is served (Stalwart's list minus Find, which answers "not supported" so clients use Search).
const COMMANDS: &str = "Sync,SendMail,SmartForward,SmartReply,GetAttachment,FolderSync,FolderCreate,FolderDelete,FolderUpdate,MoveItems,GetItemEstimate,MeetingResponse,Search,Settings,Ping,ItemOperations,Provision,ResolveRecipients,ValidateCert";

/// Every bound the endpoint keeps. Tests shrink them.
#[derive(Clone)]
pub struct Limits {
    /// Held long polls (Ping, Sync with Wait) in total and per account.
    pub held_total: usize,
    pub held_per_account: usize,
    /// Heartbeat clamp in seconds (DESIGN section 7: 60 to 3540).
    pub min_heartbeat: u32,
    pub max_heartbeat: u32,
    /// How often a held poll proves its app password still exists.
    pub recheck: Duration,
    /// One request body, WBXML or MIME (SendMail), in bytes.
    pub max_body: usize,
    /// WBXML nesting.
    pub max_depth: u8,
    /// Items per Sync response and the bytes of item data one response may carry.
    pub max_window: u32,
    pub max_response: usize,
    /// Items an initial listing considers per folder (ponytail: the newest 10000; a larger folder needs a cursor).
    pub max_items: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            held_total: 500,
            held_per_account: 8,
            min_heartbeat: 60,
            max_heartbeat: 3540,
            recheck: Duration::from_secs(60),
            max_body: 25 << 20,
            max_depth: 64,
            max_window: 512,
            max_response: 16 << 20,
            max_items: 10_000,
        }
    }
}

#[derive(Default)]
struct Held {
    total: usize,
    per_account: HashMap<u32, usize>,
}

/// One slot of the held-poll budget, given back when dropped.
struct Slot(Arc<Mutex<Held>>, u32);

impl Slot {
    fn take(h: &Arc<Mutex<Held>>, acct: u32, lim: &Limits) -> Option<Slot> {
        let mut g = h.lock().unwrap_or_else(|e| e.into_inner());
        if g.total >= lim.held_total
            || g.per_account
                .get(&acct)
                .is_some_and(|n| *n >= lim.held_per_account)
        {
            return None;
        }
        g.total += 1;
        *g.per_account.entry(acct).or_default() += 1;
        Some(Slot(h.clone(), acct))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut g = self.0.lock().unwrap_or_else(|e| e.into_inner());
        g.total -= 1;
        if let Some(n) = g.per_account.get_mut(&self.1) {
            *n -= 1;
            if *n == 0 {
                g.per_account.remove(&self.1);
            }
        }
    }
}

#[derive(Clone)]
pub struct Eas {
    pub j: Jmap,
    pub lim: Arc<Limits>,
    held: Arc<Mutex<Held>>,
}

pub fn router(j: Jmap) -> Router {
    router_with(j, Limits::default())
}

pub fn router_with(j: Jmap, lim: Limits) -> Router {
    let max = lim.max_body;
    let st = Eas {
        j,
        lim: Arc::new(lim),
        held: Default::default(),
    };
    Router::new()
        .route("/Microsoft-Server-ActiveSync", any(handle))
        .layer(DefaultBodyLimit::max(max))
        .with_state(st)
}

/// What a command answers.
pub enum Out {
    Wbxml(Vec<u8>),
    Empty,
    Raw(String, Vec<u8>),
    Http(HttpOutcome),
}

/// The request line and body, owned so a long poll can run its work in blocking tasks between waits.
#[derive(Clone)]
pub struct Req {
    pub acct: u32,
    pub device: String,
    pub dtype: String,
    pub version: ProtocolVersion,
    pub cmd: Command,
    pub collection_id: Option<String>,
    pub item_id: Option<String>,
    pub attachment_name: Option<String>,
    pub long_id: Option<String>,
    pub save_in_sent: bool,
    pub body: Bytes,
}

impl Req {
    /// The decoder for the body, None when the request had none.
    pub fn decoder(&self, lim: &Limits) -> Result<Option<Decoder<'_>>, Out> {
        if self.body.is_empty() {
            return Ok(None);
        }
        Decoder::new(
            &self.body,
            &WbxmlLimits {
                max_depth: lim.max_depth,
            },
        )
        .map(Some)
        .map_err(|_| status_out(self.cmd, CommonStatus::INVALID_WBXML.into()))
    }
}

/// What a command handler works with.
pub struct Ctx<'a> {
    pub a: Acct<'a>,
    pub j: &'a Jmap,
    pub r: &'a Req,
    pub lim: &'a Limits,
}

impl<'a> Ctx<'a> {
    pub fn new(j: &'a Jmap, r: &'a Req, lim: &'a Limits) -> Ctx<'a> {
        Ctx {
            a: Acct {
                store: &j.store,
                id: r.acct,
            },
            j,
            r,
            lim,
        }
    }
    pub fn store(&self) -> &'a Store {
        &self.j.store
    }
}

pub fn encode(version: ProtocolVersion, write: impl FnOnce(&mut Encoder)) -> Out {
    let mut e = Encoder::new(version);
    write(&mut e);
    Out::Wbxml(e.finish().into_vec())
}

fn status_root(command: Command) -> Option<(Tag, Tag)> {
    Some(match command {
        Command::Sync => (airsync::SYNC, airsync::STATUS),
        Command::SendMail => (compose_mail::SEND_MAIL, compose_mail::STATUS),
        Command::SmartForward => (compose_mail::SMART_FORWARD, compose_mail::STATUS),
        Command::SmartReply => (compose_mail::SMART_REPLY, compose_mail::STATUS),
        Command::FolderSync => (folder_hierarchy::FOLDER_SYNC, folder_hierarchy::STATUS),
        Command::FolderCreate => (folder_hierarchy::FOLDER_CREATE, folder_hierarchy::STATUS),
        Command::FolderDelete => (folder_hierarchy::FOLDER_DELETE, folder_hierarchy::STATUS),
        Command::FolderUpdate => (folder_hierarchy::FOLDER_UPDATE, folder_hierarchy::STATUS),
        Command::MoveItems => (move_items::MOVE_ITEMS, move_items::STATUS),
        Command::GetItemEstimate => (
            get_item_estimate::GET_ITEM_ESTIMATE,
            get_item_estimate::STATUS,
        ),
        Command::MeetingResponse => (meeting_response::MEETING_RESPONSE, meeting_response::STATUS),
        Command::Search => (search::SEARCH, search::STATUS),
        Command::Settings => (settings::SETTINGS, settings::STATUS),
        Command::Ping => (ping_tag::PING, ping_tag::STATUS),
        Command::ItemOperations => (item_operations::ITEM_OPERATIONS, item_operations::STATUS),
        Command::Provision => (provision::PROVISION, provision::STATUS),
        Command::ResolveRecipients => (
            resolve_recipients::RESOLVE_RECIPIENTS,
            resolve_recipients::STATUS,
        ),
        Command::ValidateCert => (validate_cert::VALIDATE_CERT, validate_cert::STATUS),
        Command::Find => (find::FIND, find::STATUS),
        Command::GetAttachment => return None,
    })
}

/// A response that is only a status (a request that cannot be served).
pub fn status_out(command: Command, status: Status) -> Out {
    let Some((root, status_tag)) = status_root(command) else {
        return Out::Http(HttpOutcome::ServerError);
    };
    encode(ProtocolVersion::V141, |e| {
        let code = u64::from(status.0);
        e.start(root);
        match command {
            Command::MeetingResponse => e
                .start(meeting_response::RESULT)
                .text_u64(status_tag, code)
                .end(),
            _ => e.text_u64(status_tag, code),
        };
        e.end();
    })
}

fn into_response(out: Out) -> Response {
    let mut r = match out {
        Out::Wbxml(b) => ([(header::CONTENT_TYPE, WBXML_CONTENT_TYPE)], b).into_response(),
        Out::Raw(ct, b) => ([(header::CONTENT_TYPE, ct)], b).into_response(),
        Out::Empty => StatusCode::OK.into_response(),
        Out::Http(o) => {
            let mut r = StatusCode::from_u16(o.status_code())
                .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
                .into_response();
            if matches!(o, HttpOutcome::BadRequest) {
                r.headers_mut().insert(
                    "MS-ASProtocolVersions",
                    HeaderValue::from_static(OPTIONS_VERSIONS),
                );
            }
            if let HttpOutcome::ServiceUnavailable {
                retry_after: Some(s),
            } = o
            {
                r.headers_mut()
                    .insert(header::RETRY_AFTER, HeaderValue::from(s));
            }
            r
        }
    };
    r.headers_mut().insert(
        "MS-Server-ActiveSync",
        HeaderValue::from_static(SERVER_VERSION),
    );
    r
}

fn options_response() -> Response {
    let mut r = StatusCode::OK.into_response();
    let h = r.headers_mut();
    h.insert(header::ALLOW, HeaderValue::from_static("OPTIONS,POST"));
    h.insert("Public", HeaderValue::from_static("OPTIONS,POST"));
    h.insert(
        "MS-Server-ActiveSync",
        HeaderValue::from_static(SERVER_VERSION),
    );
    h.insert(
        "MS-ASProtocolVersions",
        HeaderValue::from_static(OPTIONS_VERSIONS),
    );
    h.insert("MS-ASProtocolCommands", HeaderValue::from_static(COMMANDS));
    r
}

async fn handle(
    State(st): State<Eas>,
    method: Method,
    uri: Uri,
    h: HeaderMap,
    body: Bytes,
) -> Response {
    // The password check is Argon2: off the async threads.
    let (j, h2) = (st.j.clone(), h.clone());
    let acct = match blocking(move || gate(&j, &h2)).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    match method {
        Method::OPTIONS => return options_response(),
        Method::POST => {}
        _ => return into_response(Out::Http(HttpOutcome::BadRequest)),
    }
    let hv = |n: &str| h.get(n).and_then(|v| v.to_str().ok());
    let eh = EasHeaders {
        protocol_version: hv("ms-asprotocolversion"),
        policy_key: hv("x-ms-policykey"),
        accept_multipart: hv("ms-asacceptmultipart"),
        content_type: hv("content-type"),
    };
    let line = match parse_request_line(uri.query().unwrap_or_default(), &eh) {
        Ok(l) => l,
        Err(HttpError::UnknownCommand) => {
            return into_response(Out::Http(HttpOutcome::NotImplemented));
        }
        Err(e @ (HttpError::InvalidDeviceId { .. } | HttpError::InvalidDeviceType { .. })) => {
            let (HttpError::InvalidDeviceId { command } | HttpError::InvalidDeviceType { command }) =
                e
            else {
                unreachable!()
            };
            let s = e
                .common_status()
                .unwrap_or(CommonStatus::DEVICE_ID_MISSING_OR_INVALID);
            return into_response(status_out(command, s.into()));
        }
        Err(_) => return into_response(Out::Http(HttpOutcome::BadRequest)),
    };
    // 14.1 and 16.1 only; anything older is a 400 that names what is served.
    let Some(version) = line.version.filter(|v| *v >= ProtocolVersion::V141) else {
        return into_response(Out::Http(HttpOutcome::BadRequest));
    };
    let Some(device) = line
        .device_id
        .as_str()
        .filter(|d| d.chars().all(|c| c.is_ascii_graphic()))
        .map(String::from)
    else {
        return into_response(status_out(
            line.command,
            CommonStatus::DEVICE_ID_MISSING_OR_INVALID.into(),
        ));
    };
    let cmd = line.command;
    let kind = classify_body(eh.content_type.map(str::as_bytes), body.len());
    if kind == BodyKind::Other {
        return into_response(status_out(cmd, CommonStatus::INVALID_CONTENT.into()));
    }
    let p = &line.params;
    let req = Req {
        acct,
        device,
        dtype: line.device_type.to_string(),
        version,
        cmd,
        collection_id: p.collection_id.as_deref().map(String::from),
        item_id: p.item_id.as_deref().map(String::from),
        attachment_name: p.attachment_name.as_deref().map(String::from),
        long_id: p.long_id.as_deref().map(String::from),
        save_in_sent: p.save_in_sent,
        body: if kind == BodyKind::Empty {
            Bytes::new()
        } else {
            body
        },
    };
    into_response(run(&st, req, h).await)
}

async fn run(st: &Eas, req: Req, headers: HeaderMap) -> Out {
    let (j, lim) = (st.j.clone(), st.lim.clone());
    let (r2, j2, l2) = (req.clone(), j.clone(), lim.clone());
    let known =
        blocking(move || state::touch_device(&j2.store, r2.acct, &r2.device, &r2.dtype)).await;
    match known {
        Ok(true) => {}
        Ok(false) => return status_out(req.cmd, CommonStatus::MAXIMUM_DEVICES_REACHED.into()),
        Err(e) => {
            tracing::error!("eas device: {e}");
            return Out::Http(HttpOutcome::ServerError);
        }
    }
    match req.cmd {
        Command::Ping => ping::run(st, req, headers).await,
        Command::Sync => sync::run(st, req, headers).await,
        _ => {
            let work = move || {
                let c = Ctx::new(&j, &req, &l2);
                dispatch(&c)
            };
            let _ = lim;
            blocking(work).await
        }
    }
}

/// The commands that answer at once.
fn dispatch(c: &Ctx) -> Out {
    let dec = match c.r.decoder(c.lim) {
        Ok(d) => d,
        Err(o) => return o,
    };
    match c.r.cmd {
        Command::FolderSync
        | Command::FolderCreate
        | Command::FolderUpdate
        | Command::FolderDelete => folders::run(c, dec),
        Command::Provision => ops::provision(c, dec),
        Command::Settings => ops::settings(c, dec),
        Command::GetItemEstimate => sync::estimate(c, dec),
        Command::ItemOperations => ops::item_operations(c, dec),
        Command::MoveItems => ops::move_items(c, dec),
        Command::MeetingResponse => ops::meeting_response(c, dec),
        Command::GetAttachment => ops::get_attachment(c),
        Command::Search => ops::search(c, dec),
        Command::Find => ops::find(c, dec),
        Command::ResolveRecipients => ops::resolve_recipients(c, dec),
        Command::SendMail => ops::compose(c, dec, ComposeCommand::SendMail),
        Command::SmartReply => ops::compose(c, dec, ComposeCommand::SmartReply),
        Command::SmartForward => ops::compose(c, dec, ComposeCommand::SmartForward),
        Command::ValidateCert => status_out(
            Command::ValidateCert,
            match dec {
                None => CommonStatus::INVALID_XML.into(),
                Some(mut d) => match ValidateCertRequest::parse(&mut d, c.r.version) {
                    Ok(q) if q.certificates.is_empty() && q.certificate_chain.is_empty() => {
                        ValidateCertStatus::SUCCESS.into()
                    }
                    Ok(_) => CommonStatus::COMMAND_NOT_SUPPORTED.into(),
                    Err(e) => e.status(Command::ValidateCert),
                },
            },
        ),
        Command::Sync | Command::Ping => unreachable!("long polls are routed before"),
    }
}

pub(crate) fn server_error(cmd: Command, e: impl std::fmt::Display) -> Out {
    tracing::error!("eas {}: {e}", cmd.name());
    status_out(cmd, CommonStatus::SERVER_ERROR.into())
}

#[cfg(test)]
mod tests;
