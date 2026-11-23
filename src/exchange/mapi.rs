// SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
//
// SPDX-License-Identifier: AGPL-3.0-only

//! MAPI over HTTP ([MS-OXCMAPIHTTP]) for classic Outlook: `/mapi/emsmdb` (mailbox), `/mapi/nspi` (address book) and `/OAB/` (offline address book).
//! Envelope, cookies and the long poll are ported from Stalwart's `crates/exchange/src/mapi/{http,mod}.rs`; the wire codec is `exchange_proto::mapi`. The server
//! logic is ours: a translator onto `exchange::model` and the JMAP method layer, so every read and write passes the guards below it.
//!
//! Every request is authenticated by `exchange::gate` (Basic app password) and the account comes from there only. Sessions and waiters live in memory and are
//! bounded (total, per account, lifetime), like `jmap_events` streams; a client rebuilds its session after a restart and keeps its own ICS state.

mod emsmdb;
mod ics;
pub mod ids;
mod items;
mod mbox;
mod msg;
mod notify;
mod nspi;
pub mod oab;
mod props;
mod rops;
mod rules;
mod table;

use crate::{exchange::gate, jmap::Jmap};
use axum::{
    Router,
    body::{Body, Bytes},
    extract::State,
    http::{HeaderMap, HeaderValue, Method, Uri, header},
    response::Response,
    routing::{any, get},
};
use exchange_proto::{
    common::UtcSeconds,
    mapi::{
        ErrorCode, ResponseCode,
        aux_buffer::AuxOut,
        emsmdb::{
            ConnectResponse, parse_connect, parse_disconnect, parse_notification_wait,
            write_connect_response, write_disconnect_response, write_failure_body,
            write_notification_wait_response,
        },
        http::{
            CONTENT_TYPE, COOKIE_CONTEXT, COOKIE_SEQUENCE, EXPIRATION_CONNECT_MS, EXPIRATION_MS,
            MapiHeaders, NOTIFICATION_WAIT_MS, PENDING_PERIOD_MS, RawMapiHeaders, header as h,
            validate_headers, write_error_page,
        },
        stream::{DoneTrailer, MetaTag, write_bounded_response, write_done},
    },
};
use futures_util::stream;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub use exchange_proto::mapi::{Endpoint, RequestType};

const SERVER_APPLICATION: &str = "Exchange/15.02.1544.004";
/// Largest request body read; the biggest ROP buffer is 256 KiB, plus auxiliary data.
pub const MAX_BODY: usize = 512 * 1024;
/// Open EMSMDB sessions: in total, per account, and how long one may live (idle, and absolute).
pub const MAX_SESSIONS: usize = 512;
pub const MAX_SESSIONS_PER_ACCOUNT: usize = 8;
pub const SESSION_IDLE: Duration = Duration::from_millis(EXPIRATION_MS as u64);
pub const SESSION_LIFETIME: Duration = Duration::from_secs(12 * 3600);
/// Held NotificationWait requests, in total and per account.
pub const MAX_WAITS: usize = 512;
pub const MAX_WAITS_PER_ACCOUNT: usize = 8;

type Shared = Arc<Mutex<emsmdb::Session>>;

/// The in-memory registry of sessions and waiters.
#[derive(Default)]
pub struct Registry {
    sessions: HashMap<String, (u32, Shared)>,
    /// Address book sessions: owner and last use.
    nspi: HashMap<String, (u32, Instant)>,
    waits: HashMap<u32, usize>,
    waits_total: usize,
}

#[derive(Clone)]
pub struct Mapi {
    pub j: Jmap,
    reg: Arc<Mutex<Registry>>,
}

pub fn router(j: Jmap) -> Router {
    let m = Mapi {
        j,
        reg: Default::default(),
    };
    Router::new()
        .route("/mapi/emsmdb", any(emsmdb_handler))
        .route("/mapi/emsmdb/", any(emsmdb_handler))
        .route("/mapi/nspi", any(nspi_handler))
        .route("/mapi/nspi/", any(nspi_handler))
        .route("/OAB/{*tail}", get(oab::serve))
        .route("/oab/{*tail}", get(oab::serve))
        .with_state(m)
}

/// What the envelope of one request says; replies echo it.
struct Env {
    request_type: RequestType,
    request_id: String,
    client_info: Option<String>,
    context: Option<String>,
    sequence: Option<String>,
    started: Instant,
    start_time: UtcSeconds,
}

struct Cookies {
    context: String,
    sequence: Option<u64>,
    expired: bool,
}

/// One answer: a body, or a MAPI HTTP response code (which replaces the body with an error page).
struct Reply {
    body: Vec<u8>,
    code: ResponseCode,
    cookies: Option<Cookies>,
    expiration: Option<u32>,
}

impl Reply {
    fn code(code: ResponseCode) -> Self {
        Reply {
            body: Vec::new(),
            code,
            cookies: None,
            expiration: None,
        }
    }

    fn ok(body: Vec<u8>) -> Self {
        Reply {
            body,
            code: ResponseCode::Success,
            cookies: None,
            expiration: None,
        }
    }
}

fn error_response(code: ResponseCode, req_type: Option<&str>, req_id: Option<&str>) -> Response {
    let mut body = Vec::new();
    write_error_page(&mut body, code);
    let mut r = Response::new(Body::from(body));
    let hd = r.headers_mut();
    hd.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(code.content_type()),
    );
    hd.insert(h::RESPONSE_CODE, HeaderValue::from(u32::from(code.code())));
    hd.insert(
        h::SERVER_APPLICATION,
        HeaderValue::from_static(SERVER_APPLICATION),
    );
    hd.insert(header::CACHE_CONTROL, HeaderValue::from_static("private"));
    for (name, v) in [(h::REQUEST_TYPE, req_type), (h::REQUEST_ID, req_id)] {
        if let Some(Ok(v)) = v.map(HeaderValue::from_str) {
            hd.insert(name, v);
        }
    }
    r
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

impl Env {
    fn parse(hd: &HeaderMap, endpoint: Endpoint) -> Result<Env, Response> {
        let get = |n: &str| hd.get(n).map(|v| v.as_bytes());
        let raw = RawMapiHeaders {
            request_type: get(h::REQUEST_TYPE),
            request_id: get(h::REQUEST_ID),
            client_info: get(h::CLIENT_INFO),
            client_application: get(h::CLIENT_APPLICATION),
            content_type: get(header::CONTENT_TYPE.as_str()),
        };
        let MapiHeaders {
            request_type,
            request_id,
            client_info,
            ..
        } = validate_headers(endpoint, &raw).map_err(|e| {
            let text =
                |v: Option<&[u8]>| v.and_then(|b| std::str::from_utf8(b).ok().map(String::from));
            error_response(
                e.response_code(),
                text(raw.request_type).as_deref(),
                text(raw.request_id).as_deref(),
            )
        })?;
        let (mut context, mut sequence) = (None, None);
        for v in hd.get_all(header::COOKIE) {
            for pair in v.to_str().unwrap_or_default().split(';') {
                match pair.trim().split_once('=') {
                    Some((n, v)) if n.eq_ignore_ascii_case(COOKIE_CONTEXT) => {
                        context = Some(v.trim().to_string())
                    }
                    Some((n, v)) if n.eq_ignore_ascii_case(COOKIE_SEQUENCE) => {
                        sequence = Some(v.trim().to_string())
                    }
                    _ => {}
                }
            }
        }
        Ok(Env {
            request_type,
            request_id: request_id.as_str().to_string(),
            client_info: client_info.map(String::from),
            context,
            sequence,
            started: Instant::now(),
            start_time: UtcSeconds(now_secs()),
        })
    }

    fn error(&self, code: ResponseCode) -> Response {
        error_response(
            code,
            Some(self.request_type.header_value()),
            Some(&self.request_id),
        )
    }

    fn headers(
        &self,
        r: &mut Response,
        expiration: Option<u32>,
        cookies: Option<&Cookies>,
        path: &str,
    ) {
        let hd = r.headers_mut();
        hd.insert(header::CONTENT_TYPE, HeaderValue::from_static(CONTENT_TYPE));
        hd.insert(
            h::REQUEST_TYPE,
            HeaderValue::from_static(self.request_type.header_value()),
        );
        if let Ok(v) = HeaderValue::from_str(&self.request_id) {
            hd.insert(h::REQUEST_ID, v);
        }
        hd.insert(h::RESPONSE_CODE, HeaderValue::from_static("0"));
        hd.insert(
            h::SERVER_APPLICATION,
            HeaderValue::from_static(SERVER_APPLICATION),
        );
        hd.insert(h::PENDING_PERIOD, HeaderValue::from(PENDING_PERIOD_MS));
        hd.insert(header::CACHE_CONTROL, HeaderValue::from_static("private"));
        if let Some(Ok(v)) = self.client_info.as_deref().map(HeaderValue::from_str) {
            hd.insert(h::CLIENT_INFO, v);
        }
        if let Some(e) = expiration {
            hd.insert(h::EXPIRATION_INFO, HeaderValue::from(e));
        }
        if let Some(c) = cookies {
            let attr = if c.expired {
                "; Max-Age=0; secure; HttpOnly"
            } else {
                "; secure; HttpOnly"
            };
            let mut set = vec![format!("{COOKIE_CONTEXT}={}; path={path}{attr}", c.context)];
            if let Some(s) = c.sequence {
                set.push(format!("{COOKIE_SEQUENCE}={s:016x}; path={path}{attr}"));
            }
            for s in set {
                if let Ok(v) = HeaderValue::from_str(&s) {
                    hd.append(header::SET_COOKIE, v);
                }
            }
        }
    }

    fn reply(&self, r: Reply, path: &str) -> Response {
        if r.code != ResponseCode::Success {
            let mut resp = self.error(r.code);
            if let Some(c) = &r.cookies {
                let mut tmp = Response::new(Body::empty());
                self.headers(&mut tmp, None, Some(c), path);
                for v in tmp.headers().get_all(header::SET_COOKIE) {
                    resp.headers_mut().append(header::SET_COOKIE, v.clone());
                }
            }
            return resp;
        }
        let mut out = Vec::with_capacity(r.body.len() + 128);
        let trailer = DoneTrailer {
            start: self.start_time,
            elapsed_ms: self.started.elapsed().as_millis() as u32,
            response_code: None,
        };
        write_bounded_response(&mut out, &trailer, &r.body);
        let mut resp = Response::new(Body::from(out));
        self.headers(&mut resp, r.expiration, r.cookies.as_ref(), path);
        resp
    }
}

// --- the EMSMDB endpoint ---

async fn emsmdb_handler(
    State(m): State<Mapi>,
    method: Method,
    hd: HeaderMap,
    uri: Uri,
    body: Body,
) -> Response {
    let acct = match gate(&m.j, &hd) {
        Ok(a) => a,
        Err(r) => return r,
    };
    if method != Method::POST {
        return error_response(ResponseCode::InvalidVerb, None, None);
    }
    let env = match Env::parse(&hd, Endpoint::Emsmdb) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let _ = uri;
    let Ok(body) = axum::body::to_bytes(body, MAX_BODY).await else {
        return env.error(ResponseCode::TooLarge);
    };
    let path = "/mapi/emsmdb";
    match env.request_type {
        RequestType::Connect => env.reply(m.connect(acct, &env, &body), path),
        RequestType::Execute => env.reply(m.execute(acct, &env, &body), path),
        RequestType::Disconnect => env.reply(m.disconnect(acct, &env, &body), path),
        RequestType::Ping => env.reply(m.ping(acct, &env), path),
        RequestType::NotificationWait => m.notification_wait(acct, env, &body).await,
        _ => env.error(ResponseCode::InvalidRequestType),
    }
}

fn failure(status: exchange_proto::mapi::StatusCode) -> Reply {
    let mut b = Vec::new();
    write_failure_body(&mut b, status);
    Reply {
        body: b,
        code: ResponseCode::Success,
        cookies: None,
        expiration: Some(EXPIRATION_MS),
    }
}

/// What a malformed body means: a response code, a status in the body, or an error code in it.
fn body_problem(
    e: exchange_proto::mapi::BodyError,
) -> Result<ResponseCode, Result<exchange_proto::mapi::StatusCode, ErrorCode>> {
    let code = e.response_code();
    if code != ResponseCode::Success {
        Ok(code)
    } else if e.status_code() != exchange_proto::mapi::StatusCode::OK {
        Err(Ok(e.status_code()))
    } else {
        Err(Err(e.error_code()))
    }
}

fn new_sequence() -> u64 {
    crate::store::random_hex(8)
        .ok()
        .and_then(|s| u64::from_str_radix(&s, 16).ok())
        .unwrap_or(1)
        | 1
}

impl Mapi {
    fn session_for(&self, acct: u32, env: &Env) -> Result<(String, Shared), ResponseCode> {
        let key = env.context.as_deref().ok_or(ResponseCode::MissingCookie)?;
        let mut reg = self.reg.lock().unwrap_or_else(|e| e.into_inner());
        reg.sweep();
        match reg.sessions.get(key) {
            // another account's cookie is "not found", never "forbidden"
            Some((owner, s)) if *owner == acct => Ok((key.to_string(), s.clone())),
            _ => Err(ResponseCode::ContextNotFound),
        }
    }

    fn connect(&self, acct: u32, env: &Env, body: &[u8]) -> Reply {
        let req = match parse_connect(body) {
            Ok(r) => r,
            Err(e) => {
                return match body_problem(e) {
                    Ok(c) => Reply::code(c),
                    Err(Ok(s)) => failure(s),
                    Err(Err(ec)) => connect_reply(ec, None, ""),
                };
            }
        };
        // a client that connects again drops its previous session
        if let Some(k) = env.context.as_deref() {
            let mut reg = self.reg.lock().unwrap_or_else(|e| e.into_inner());
            if reg.sessions.get(k).is_some_and(|(o, _)| *o == acct) {
                reg.sessions.remove(k);
            }
        }
        if req.flags & exchange_proto::mapi::emsmdb::ConnectRequest::FLAG_ADMIN != 0 {
            return connect_reply(ErrorCode::LOGIN_PERM, None, "");
        }
        match ids::acct_from_dn(req.user_dn) {
            Some(a) if a == acct => {}
            Some(_) => return connect_reply(ErrorCode::ACCESS_DENIED, None, ""),
            None if req.user_dn.is_empty() => {
                return connect_reply(ErrorCode::ACCESS_DENIED, None, "");
            }
            None => return connect_reply(ErrorCode::UNKNOWN_USER, None, ""),
        }
        let display = self
            .j
            .store
            .account_row(acct)
            .ok()
            .flatten()
            .map(|r| r.email)
            .unwrap_or_default();
        let key = crate::store::random_hex(16).unwrap_or_default();
        let seq = new_sequence();
        {
            let mut reg = self.reg.lock().unwrap_or_else(|e| e.into_inner());
            reg.sweep();
            let mine = reg.sessions.values().filter(|(o, _)| *o == acct).count();
            if reg.sessions.len() >= MAX_SESSIONS || mine >= MAX_SESSIONS_PER_ACCOUNT {
                return failure(exchange_proto::mapi::StatusCode::SERVER_TOO_BUSY);
            }
            let mut s = emsmdb::Session::new(acct, req.code_page, env.client_info.as_deref());
            s.sequence = seq;
            reg.sessions
                .insert(key.clone(), (acct, Arc::new(Mutex::new(s))));
        }
        connect_reply(
            ErrorCode::SUCCESS,
            Some(Cookies {
                context: key,
                sequence: Some(seq),
                expired: false,
            }),
            &display,
        )
    }

    fn disconnect(&self, acct: u32, env: &Env, body: &[u8]) -> Reply {
        if let Err(e) = parse_disconnect(body) {
            return match body_problem(e) {
                Ok(c) => Reply::code(c),
                Err(Ok(s)) => failure(s),
                Err(Err(_)) => disconnect_reply(None),
            };
        }
        let (key, _) = match self.session_for(acct, env) {
            Ok(k) => k,
            Err(c) => return Reply::code(c),
        };
        self.reg
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .sessions
            .remove(&key);
        disconnect_reply(Some(Cookies {
            context: key,
            sequence: None,
            expired: false,
        }))
    }

    fn ping(&self, acct: u32, env: &Env) -> Reply {
        match self.session_for(acct, env) {
            Ok((key, s)) => {
                s.lock().unwrap_or_else(|e| e.into_inner()).touch();
                Reply {
                    body: Vec::new(),
                    code: ResponseCode::Success,
                    cookies: Some(Cookies {
                        context: key,
                        sequence: None,
                        expired: false,
                    }),
                    expiration: Some(EXPIRATION_MS),
                }
            }
            Err(ResponseCode::MissingCookie) => Reply::ok(Vec::new()),
            Err(c) => Reply::code(c),
        }
    }

    fn execute(&self, acct: u32, env: &Env, body: &[u8]) -> Reply {
        let (key, sess) = match self.session_for(acct, env) {
            Ok(k) => k,
            Err(c) => return Reply::code(c),
        };
        // one Execute at a time per session; a second one in flight is a sequence error
        let Ok(mut s) = sess.try_lock() else {
            return Reply::code(ResponseCode::InvalidSequence);
        };
        if s.sequence != 0
            && env
                .sequence
                .as_deref()
                .and_then(|v| u64::from_str_radix(v, 16).ok())
                != Some(s.sequence)
        {
            return Reply::code(ResponseCode::InvalidSequence);
        }
        s.touch();
        let seq = new_sequence();
        s.sequence = seq;
        let cookies = Cookies {
            context: key,
            sequence: Some(seq),
            expired: false,
        };
        let out = emsmdb::execute(&self.j, &mut s, body);
        match out {
            emsmdb::Outcome::Body(b) => Reply {
                body: b,
                code: ResponseCode::Success,
                cookies: Some(cookies),
                expiration: Some(EXPIRATION_MS),
            },
            emsmdb::Outcome::Code(c) => Reply {
                cookies: Some(cookies),
                ..Reply::code(c)
            },
            emsmdb::Outcome::Status(st) => Reply {
                cookies: Some(cookies),
                ..failure(st)
            },
        }
    }

    async fn notification_wait(&self, acct: u32, env: Env, body: &[u8]) -> Response {
        let path = "/mapi/emsmdb";
        let reply = |ec: ErrorCode, pending: bool| {
            let mut b = Vec::new();
            write_notification_wait_response(&mut b, ec, pending);
            Reply {
                expiration: Some(EXPIRATION_MS),
                ..Reply::ok(b)
            }
        };
        if let Err(e) = parse_notification_wait(body) {
            return env.reply(
                match body_problem(e) {
                    Ok(c) => Reply::code(c),
                    Err(Ok(s)) => failure(s),
                    Err(Err(ec)) => reply(ec, false),
                },
                path,
            );
        }
        let (key, sess) = match self.session_for(acct, &env) {
            Ok(k) => k,
            Err(c) => return env.reply(Reply::code(c), path),
        };
        {
            let mut reg = self.reg.lock().unwrap_or_else(|e| e.into_inner());
            let mine = reg.waits.get(&acct).copied().unwrap_or(0);
            if reg.waits_total >= MAX_WAITS || mine >= MAX_WAITS_PER_ACCOUNT {
                drop(reg);
                return env.reply(
                    failure(exchange_proto::mapi::StatusCode::SERVER_TOO_BUSY),
                    path,
                );
            }
            reg.waits_total += 1;
            *reg.waits.entry(acct).or_default() += 1;
        }
        let guard = WaitGuard {
            reg: self.reg.clone(),
            acct,
        };
        let watched = sess.lock().unwrap_or_else(|e| e.into_inner()).watched();
        let mut rx = self.j.store.subscribe();
        let m = self.clone();
        let cookies = Cookies {
            context: key.clone(),
            sequence: None,
            expired: false,
        };
        let mut resp = Response::new(Body::empty());
        env.headers(&mut resp, Some(EXPIRATION_MS), Some(&cookies), path);
        let (start, started) = (env.start_time, env.started);
        let work = async move {
            let _guard = guard;
            let deadline = tokio::time::Instant::now()
                + Duration::from_millis(u64::from(NOTIFICATION_WAIT_MS));
            let mut pending = false;
            loop {
                match tokio::time::timeout_at(deadline, rx.recv()).await {
                    Ok(Ok(a)) if watched.contains(&a) => {
                        pending = true;
                        break;
                    }
                    Ok(Ok(_)) => {}
                    Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => {
                        pending = true;
                        break;
                    }
                    _ => break,
                }
                // the session may have been disconnected or revoked meanwhile
                let alive = m
                    .reg
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .sessions
                    .contains_key(&key);
                if !alive {
                    break;
                }
            }
            let mut b = Vec::new();
            write_notification_wait_response(&mut b, ErrorCode::SUCCESS, pending);
            b
        };
        let period = Duration::from_millis(u64::from(PENDING_PERIOD_MS));
        let st = stream::unfold((Some(Box::pin(work)), 0u8), move |(w, step)| async move {
            let mut w = w?;
            if step == 0 {
                return Some((
                    Ok::<_, std::convert::Infallible>(Bytes::from_static(
                        MetaTag::Processing.as_bytes(),
                    )),
                    (Some(w), 1),
                ));
            }
            loop {
                match tokio::time::timeout(period, &mut w).await {
                    Ok(body) => {
                        let mut tail = Vec::new();
                        write_done(
                            &mut tail,
                            &DoneTrailer {
                                start,
                                elapsed_ms: started.elapsed().as_millis() as u32,
                                response_code: None,
                            },
                        );
                        tail.extend_from_slice(&body);
                        return Some((Ok(Bytes::from(tail)), (None, 2)));
                    }
                    Err(_) => {
                        return Some((
                            Ok(Bytes::from_static(MetaTag::Pending.as_bytes())),
                            (Some(w), 2),
                        ));
                    }
                }
            }
        });
        *resp.body_mut() = Body::from_stream(st);
        resp
    }
}

struct WaitGuard {
    reg: Arc<Mutex<Registry>>,
    acct: u32,
}

impl Drop for WaitGuard {
    fn drop(&mut self) {
        let mut reg = self.reg.lock().unwrap_or_else(|e| e.into_inner());
        reg.waits_total = reg.waits_total.saturating_sub(1);
        if let Some(n) = reg.waits.get_mut(&self.acct) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                reg.waits.remove(&self.acct);
            }
        }
    }
}

impl Registry {
    /// Forget sessions idle or old beyond their limits.
    fn sweep(&mut self) {
        self.sessions
            .retain(|_, (_, s)| s.try_lock().map(|s| s.alive()).unwrap_or(true));
        self.nspi.retain(|_, (_, t)| t.elapsed() < SESSION_IDLE);
    }
}

fn connect_reply(error: ErrorCode, cookies: Option<Cookies>, display: &str) -> Reply {
    let aux = AuxOut::connect_default();
    let mut body = Vec::with_capacity(64 + display.len() * 2);
    write_connect_response(
        &mut body,
        &ConnectResponse {
            error,
            polls_max: ConnectResponse::POLLS_MAX_MS,
            retry_count: ConnectResponse::RETRY_COUNT,
            retry_delay: ConnectResponse::RETRY_DELAY_MS,
            dn_prefix: b"",
            display_name: display,
            aux: &aux,
        },
    );
    Reply {
        body,
        code: ResponseCode::Success,
        cookies,
        expiration: Some(EXPIRATION_CONNECT_MS),
    }
}

fn disconnect_reply(cookies: Option<Cookies>) -> Reply {
    let mut body = Vec::new();
    write_disconnect_response(&mut body, ErrorCode::SUCCESS);
    Reply {
        body,
        code: ResponseCode::Success,
        cookies,
        expiration: Some(EXPIRATION_MS),
    }
}

// --- the NSPI endpoint ---

async fn nspi_handler(
    State(m): State<Mapi>,
    method: Method,
    hd: HeaderMap,
    body: Body,
) -> Response {
    let acct = match gate(&m.j, &hd) {
        Ok(a) => a,
        Err(r) => return r,
    };
    if method != Method::POST {
        return error_response(ResponseCode::InvalidVerb, None, None);
    }
    let env = match Env::parse(&hd, Endpoint::Nspi) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let Ok(body) = axum::body::to_bytes(body, MAX_BODY).await else {
        return env.error(ResponseCode::TooLarge);
    };
    env.reply(nspi::handle(&m, acct, &env, &body), "/mapi/nspi")
}

#[cfg(test)]
mod e2e;

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::store::Store;

    pub fn acct() -> (tempfile::TempDir, Arc<Store>, u32) {
        let dir = tempfile::tempdir().unwrap();
        let s = Arc::new(Store::open(dir.path()).unwrap());
        s.create_domain("d.org").unwrap();
        let a = s.create_account("uma@d.org").unwrap();
        (dir, s, a)
    }

    pub fn jmap(s: &Arc<Store>) -> Jmap {
        Jmap::new(
            s.clone(),
            "https://mail.test",
            Arc::new(tokio::sync::Notify::new()),
        )
    }
}
