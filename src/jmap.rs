//! JMAP over HTTP (RFC 8620): session, API, upload, download, CORS.
use crate::{jmap_mail::*, store::Store};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, Query, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use mail_parser::MessageParser;
use rusqlite::params;
use serde_json::{Value, json};
use std::{collections::HashMap, sync::Arc};

const CORE: &str = "urn:ietf:params:jmap:core";
const MAIL: &str = "urn:ietf:params:jmap:mail";
const SUBMISSION: &str = "urn:ietf:params:jmap:submission";
use crate::calendar::CAPABILITY as CALENDARS;
use crate::contacts::CAPABILITY as CONTACTS;
use crate::filenode::CAPABILITY as FILES;
use crate::jmap_account::QUOTA_CAPABILITY as QUOTA;
use crate::jmap_sieve::CAPABILITY as SIEVE;
use crate::jmap_sieve::VACATION_CAPABILITY as VACATION;
use crate::sharing::{PRINCIPALS, SHARE};
/// Postmark rejects messages over 10 MB (F33); per-domain limits come with the admin UI.
const MAX_UPLOAD: usize = 10 * 1024 * 1024;
const MAX_CALLS: usize = 50;

#[derive(Clone)]
pub struct Jmap {
    pub store: Arc<Store>,
    /// Public origin, e.g. https://mail.example.com (what Caddy serves); every URL we hand out is built from it.
    pub base: Arc<str>,
    /// Wakes the outbound worker when a submission is queued.
    pub notify: Arc<tokio::sync::Notify>,
    pub limiter: Arc<crate::auth::Limiter>,
    /// Encrypted token storage; unavailable (and the integrations disabled) without a key file.
    pub vault: crate::secrets::Vault,
    /// Where Cloudflare and Postmark live and the hook secret; real endpoints unless overridden (tests, staging).
    pub integrations: crate::wizard::Integrations,
    /// Open EventSource streams, in total and per account, and how many of each are allowed.
    pub sse_open: Arc<std::sync::Mutex<crate::jmap_events::Streams>>,
    pub sse_cap: usize,
    pub sse_cap_per_account: usize,
    /// Largest single upload (a file or an attachment blob); email attachments are still held to Postmark's 10 MB when sent.
    pub max_upload: usize,
}

impl Jmap {
    pub fn new(store: Arc<Store>, base: &str, notify: Arc<tokio::sync::Notify>) -> Jmap {
        store.set_public_origin(base);
        Jmap {
            store,
            base: base.trim_end_matches('/').into(),
            notify,
            limiter: Default::default(),
            vault: Default::default(),
            integrations: Default::default(),
            sse_open: Default::default(),
            sse_cap: 1000,
            sse_cap_per_account: 8,
            max_upload: MAX_UPLOAD,
        }
    }

    pub fn with_integrations(mut self, i: crate::wizard::Integrations) -> Jmap {
        self.integrations = i;
        self
    }

    pub fn with_vault(mut self, v: crate::secrets::Vault) -> Jmap {
        self.vault = v;
        self
    }
}

pub fn account_id(a: u32) -> String {
    format!("a{a:x}")
}

/// The account an id names, only for the exact form `account_id` writes.
pub(crate) fn account_from_id(s: &str) -> Option<u32> {
    let n = u32::from_str_radix(s.strip_prefix('a')?, 16).ok()?;
    (account_id(n) == s).then_some(n)
}

pub fn router(j: Jmap) -> Router {
    Router::new()
        .route(
            "/.well-known/jmap",
            get(|| async { Redirect::permanent("/jmap/session") }),
        )
        .route("/jmap/session", get(session))
        .route("/jmap", post(api))
        .route("/jmap/", post(api)) // some clients post to the API URL with a trailing slash
        // The upload route has its own limit; every other route keeps the 10 MB one below.
        .route(
            "/jmap/upload/{account}",
            post(upload).layer(DefaultBodyLimit::max(j.max_upload)),
        )
        .route("/jmap/eventsource", get(crate::jmap_events::eventsource))
        .route("/jmap/eventsource/", get(crate::jmap_events::eventsource))
        .route("/jmap/download/{account}/{blob}/{name}", get(download))
        .layer(DefaultBodyLimit::max(MAX_UPLOAD))
        .layer(middleware::from_fn(cors))
        .with_state(j)
}

/// Browser clients: every answer carries CORS headers (F54). No cookies are used here, so `*` is safe.
pub(crate) async fn cors(req: Request, next: Next) -> Response {
    let mut res = if req.method() == Method::OPTIONS {
        StatusCode::NO_CONTENT.into_response()
    } else {
        next.run(req).await
    };
    let h = res.headers_mut();
    for (k, v) in [
        ("access-control-allow-origin", "*"),
        ("access-control-allow-methods", "GET, POST, OPTIONS"),
        (
            "access-control-allow-headers",
            "Authorization, Content-Type, Accept",
        ),
        ("access-control-expose-headers", "Retry-After"),
        ("access-control-max-age", "86400"),
    ] {
        h.insert(k, HeaderValue::from_static(v));
    }
    res
}

pub(crate) async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f)
        .await
        .expect("blocking task panicked")
}

fn problem(status: StatusCode, ty: &str, detail: &str) -> Response {
    (status, [(header::CONTENT_TYPE, "application/problem+json")], json!({"type": format!("urn:ietf:params:jmap:error:{ty}"), "status": status.as_u16(), "detail": detail}).to_string()).into_response()
}

/// Account for the request: Bearer (api or OAuth access token) or Basic (email and password).
pub(crate) async fn auth(j: &Jmap, h: &HeaderMap) -> Result<u32, Response> {
    use crate::auth::{AuthFail, Need, authenticate_header};
    let header = h
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(String::from);
    let (store, lim, ip) = (j.store.clone(), j.limiter.clone(), crate::events::ip_of(h));
    let checked = blocking(move || {
        let r = authenticate_header(&store, &lim, header.as_deref(), Need::Jmap);
        crate::events::basic_signin(&store, crate::events::Via::Jmap, ip, header.as_deref(), &r);
        r
    })
    .await;
    match checked {
        Ok(a) => Ok(a),
        Err(AuthFail::No) => Err((
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer realm=\"postmark2jmap\"")],
            "unauthorized",
        )
            .into_response()),
        Err(AuthFail::Locked(wait)) => Err((
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, wait.to_string())],
            "too many failed sign-ins",
        )
            .into_response()),
        Err(AuthFail::Busy) => Err((
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::RETRY_AFTER, "1")],
            "busy, retry shortly",
        )
            .into_response()),
        Err(AuthFail::Scope) => Err((
            StatusCode::FORBIDDEN,
            [(
                header::WWW_AUTHENTICATE,
                "Bearer error=\"insufficient_scope\"",
            )],
            "this token was not granted access to mail",
        )
            .into_response()),
        Err(AuthFail::Internal) => Err(StatusCode::INTERNAL_SERVER_ERROR.into_response()),
    }
}

async fn session(State(j): State<Jmap>, h: HeaderMap) -> Response {
    let acct = match auth(&j, &h).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let store = j.store.clone();
    let email = blocking(move || {
        store.read(|c| {
            Ok(
                c.query_row("SELECT email FROM accounts WHERE id=?", [acct], |r| {
                    r.get::<_, String>(0)
                })?,
            )
        })
    })
    .await;
    let Ok(email) = email else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let store = j.store.clone();
    let shared = blocking(
        move || -> crate::store::Result<(String, Vec<(u32, String, u32, String)>)> {
            let me = store.read(|c| crate::sharing::principal_id(c, acct))?;
            let mut v = vec![];
            for (owner, email, rights) in crate::sharing::shared_accounts(&store, acct)? {
                v.push((
                    owner,
                    email,
                    rights,
                    store.read(|c| crate::sharing::principal_id(c, owner))?,
                ));
            }
            Ok((me, v))
        },
    )
    .await;
    let Ok((my_principal, shared)) = shared else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let (id, base) = (account_id(acct), &j.base);
    let mail_caps = json!({"maxMailboxesPerEmail": null, "maxMailboxDepth": 1, "maxSizeMailboxName": 255,
        "maxSizeAttachmentsPerEmail": MAX_UPLOAD, "emailQuerySortOptions": ["receivedAt", "sentAt", "size", "subject", "from", "to"],
        "mayCreateTopLevelMailbox": true});
    let mut accounts = json!({id.clone(): {"name": email, "isPersonal": true, "isReadOnly": false, "accountCapabilities": {CORE: {}, MAIL: mail_caps, SHARE: {}, SUBMISSION: {"maxDelayedSend": 0, "submissionExtensions": {}}, SIEVE: crate::jmap_sieve::capability(), VACATION: {}, QUOTA: {}, CONTACTS: crate::contacts::capability(), FILES: crate::filenode::capability(), CALENDARS: crate::calendar::capability()}}});
    // Accounts of other users that have shared mailboxes with this one: mail only, read-only unless a mailbox carries more rights.
    for (owner, owner_email, rights, _) in &shared {
        let writable = rights
            & (crate::sharing::ADD
                | crate::sharing::REMOVE
                | crate::sharing::SEEN
                | crate::sharing::KEYWORDS)
            != 0;
        accounts[account_id(*owner)] = json!({"name": owner_email, "isPersonal": false, "isReadOnly": !writable,
            "accountCapabilities": {CORE: {}, MAIL: mail_caps, SHARE: {}}});
        if rights & crate::sharing::SUBMIT != 0 {
            accounts[account_id(*owner)]["accountCapabilities"][SUBMISSION] =
                json!({"maxDelayedSend": 0, "submissionExtensions": {}});
        }
    }
    Json(json!({
        "capabilities": {
            CORE: {"maxSizeUpload": j.max_upload, "maxConcurrentUpload": 4, "maxSizeRequest": MAX_UPLOAD, "maxConcurrentRequests": 4,
                "maxCallsInRequest": MAX_CALLS, "maxObjectsInGet": MAX_OBJECTS, "maxObjectsInSet": MAX_OBJECTS,
                "collationAlgorithms": ["i;ascii-casemap", "i;octet"]},
            MAIL: mail_caps,
            SHARE: {},
            PRINCIPALS: {"currentUserPrincipalId": my_principal},
            SUBMISSION: {"maxDelayedSend": 0, "submissionExtensions": {}},
            SIEVE: crate::jmap_sieve::capability(),
            VACATION: {},
            QUOTA: {},
            CONTACTS: crate::contacts::capability(),
            FILES: crate::filenode::capability(),
            CALENDARS: crate::calendar::capability(),
        },
        "accounts": accounts,
        "primaryAccounts": {CORE: id, MAIL: id, SUBMISSION: id, SIEVE: id, VACATION: id, CONTACTS: id, FILES: id, CALENDARS: id},
        "username": email,
        "apiUrl": format!("{base}/jmap"),
        "downloadUrl": format!("{base}/jmap/download/{{accountId}}/{{blobId}}/{{name}}?accept={{type}}"),
        "uploadUrl": format!("{base}/jmap/upload/{{accountId}}"),
        "eventSourceUrl": format!("{base}/jmap/eventsource/?types={{types}}&closeafter={{closeafter}}&ping={{ping}}"),
        "state": "1",
    }))
    .into_response()
}

// ---- API ----

/// RFC 8620 §3.7 result references with `*` wildcards over arrays.
fn pointer(v: &Value, toks: &[&str]) -> Option<Value> {
    let Some((t, rest)) = toks.split_first() else {
        return Some(v.clone());
    };
    match v {
        Value::Array(a) if *t == "*" => {
            let mut out = vec![];
            for x in a {
                match pointer(x, rest)? {
                    Value::Array(inner) => out.extend(inner),
                    other => out.push(other),
                }
            }
            Some(Value::Array(out))
        }
        Value::Array(a) => pointer(a.get(t.parse::<usize>().ok()?)?, rest),
        Value::Object(o) => pointer(o.get(&t.replace("~1", "/").replace("~0", "~"))?, rest),
        _ => None,
    }
}

/// Total bytes of resolved references one request may pull in, and total response size:
/// without these, 50 calls each echoing a 10 MB reference would amplify a request 50 times.
const REF_BUDGET: usize = 1 << 20;
const MAX_RESPONSE: usize = MAX_UPLOAD;

fn resolve_refs(args: &Value, done: &[Value], budget: &mut usize) -> Result<Value, MErr> {
    let mut o = args
        .as_object()
        .ok_or_else(|| bad("arguments must be an object"))?
        .clone();
    for k in o
        .keys()
        .filter(|k| k.starts_with('#'))
        .cloned()
        .collect::<Vec<_>>()
    {
        let r = o.remove(&k).unwrap();
        let name = &k[1..];
        if o.contains_key(name) {
            return Err(bad("argument given both directly and as a reference"));
        }
        let fail = |m: &str| MErr("invalidResultReference", m.into());
        let (Some(of), Some(n), Some(path)) = (
            r["resultOf"].as_str(),
            r["name"].as_str(),
            r["path"].as_str(),
        ) else {
            return Err(fail("malformed reference"));
        };
        let resp = done
            .iter()
            .find(|x| x[2] == of && x[0] == n)
            .ok_or_else(|| fail("no such earlier call"))?;
        let toks: Vec<&str> = path.split('/').skip(1).collect();
        let v = pointer(&resp[1], &toks).ok_or_else(|| fail("path does not resolve"))?;
        let size = v.to_string().len();
        if size > *budget {
            return Err(MErr(
                "requestTooLarge",
                "result references exceed the per-request size budget".into(),
            ));
        }
        *budget -= size;
        o.insert(name.into(), v);
    }
    Ok(Value::Object(o))
}

fn done_status(resp: &Value) -> String {
    if resp[0] == "error" {
        format!(
            "error {}: {}",
            resp[1]["type"].as_str().unwrap_or("?"),
            resp[1]["description"].as_str().unwrap_or("")
        )
    } else {
        "ok".into()
    }
}

/// Creation-id references (`#draft`) in id positions, resolved from earlier calls in the same request.
fn substitute(a: &mut Value, m: &HashMap<String, String>) {
    let sub = |s: &mut String| {
        if let Some(r) = s.strip_prefix('#').and_then(|k| m.get(k)) {
            *s = r.clone();
        }
    };
    let sub_arr = |v: &mut Value| {
        if let Value::Array(x) = v {
            x.iter_mut().for_each(|e| {
                if let Value::String(s) = e {
                    sub(s)
                }
            });
        }
    };
    let sub_keys = |v: &mut Value| {
        if let Value::Object(o) = v {
            for (k, val) in std::mem::take(o) {
                o.insert(
                    k.strip_prefix('#')
                        .and_then(|c| m.get(c))
                        .cloned()
                        .unwrap_or(k),
                    val,
                );
            }
        }
    };
    for k in ["ids", "destroy", "onSuccessDestroyEmail"] {
        a.get_mut(k).map(sub_arr);
    }
    for k in ["update", "onSuccessUpdateEmail"] {
        a.get_mut(k).map(sub_keys);
    }
    if let Some(Value::Object(c)) = a.get_mut("create") {
        for o in c.values_mut() {
            if let Some(Value::String(s)) = o.get_mut("emailId") {
                sub(s);
            }
            o.get_mut("mailboxIds").map(sub_keys);
        }
    }
}

fn run(s: &Store, acct: u32, calls: &[Value]) -> Vec<Value> {
    let (mut done, mut budget, mut out_bytes): (Vec<Value>, usize, usize) = (vec![], REF_BUDGET, 0);
    let mut created_ids: HashMap<String, String> = HashMap::new();
    for c in calls {
        let (name, args, cid) = (c[0].as_str().unwrap_or(""), &c[1], c[2].clone());
        let out = resolve_refs(args, &done, &mut budget).and_then(|mut a| {
            substitute(&mut a, &created_ids);
            let own = a["accountId"].as_str() == Some(&account_id(acct));
            if name != "Core/echo" && !name.starts_with("PushSubscription/") && !own {
                // Somebody else's account: only what they shared with this user, through the sharing layer (which treats the rest as not existing).
                let Some(owner) = a["accountId"]
                    .as_str()
                    .and_then(account_from_id)
                    .filter(|o| *o != acct)
                else {
                    return Err(MErr("accountNotFound", "unknown accountId".into()));
                };
                if name.ends_with("/set") {
                    let count = |k: &str| {
                        a[k].as_object()
                            .map(|m| m.len())
                            .or_else(|| a[k].as_array().map(|v| v.len()))
                            .unwrap_or(0)
                    };
                    if count("create") + count("update") + count("destroy") > MAX_OBJECTS {
                        return Err(MErr(
                            "requestTooLarge",
                            format!("at most {MAX_OBJECTS} objects per {name} call"),
                        ));
                    }
                }
                return crate::sharing::call(s, acct, owner, name, &a);
            }
            // maxObjectsInSet (advertised in the session) holds for every /set method, so it is checked here, before any work or lock.
            if name.ends_with("/set") {
                let count = |k: &str| {
                    a[k].as_object()
                        .map(|m| m.len())
                        .or_else(|| a[k].as_array().map(|v| v.len()))
                        .unwrap_or(0)
                };
                if count("create") + count("update") + count("destroy") > MAX_OBJECTS {
                    return Err(MErr(
                        "requestTooLarge",
                        format!("at most {MAX_OBJECTS} objects per {name} call"),
                    ));
                }
            }
            call(s, acct, name, &a)
        });
        let mut extra = vec![];
        let mut resp = match out {
            Ok(mut v) => {
                for (k, o) in v["created"].as_object().into_iter().flatten() {
                    if let Some(i) = o["id"].as_str() {
                        created_ids.insert(k.clone(), i.to_string());
                    }
                }
                // e.g. EmailSubmission/set onSuccessUpdateEmail: extra responses under the same call id
                if let Some(Value::Array(x)) =
                    v.as_object_mut().and_then(|o| o.remove("__implicit"))
                {
                    extra = x.into_iter().map(|e| json!([e[0], e[1], cid])).collect();
                }
                json!([name, v, cid])
            }
            Err(MErr(t, d)) => json!(["error", {"type": t, "description": d}, cid]),
        };
        out_bytes += resp.to_string().len();
        if out_bytes > MAX_RESPONSE {
            resp = json!(["error", {"type": "requestTooLarge", "description": "response size limit reached"}, c[2]]);
            extra.clear();
        }
        tracing::info!(target: "jmap", "{name} -> {}", done_status(&resp));
        done.push(resp);
        done.extend(extra);
    }
    done
}

async fn api(State(j): State<Jmap>, h: HeaderMap, body: Bytes) -> Response {
    let acct = match auth(&j, &h).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    // Cross-site forms can only send simple content types; requiring JSON also keeps ambient credentials from being replayed.
    if !h
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.to_ascii_lowercase().starts_with("application/json"))
    {
        return problem(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "notJSON",
            "Content-Type must be application/json",
        );
    }
    let Ok(req) = serde_json::from_slice::<Value>(&body) else {
        return problem(StatusCode::BAD_REQUEST, "notJSON", "body is not valid JSON");
    };
    let well_formed = req["using"].is_array()
        && req["methodCalls"].as_array().is_some_and(|m| {
            m.iter().all(|c| {
                c.as_array().is_some_and(|c| {
                    c.len() == 3 && c[0].is_string() && c[1].is_object() && c[2].is_string()
                })
            })
        });
    if !well_formed {
        return problem(
            StatusCode::BAD_REQUEST,
            "notRequest",
            "not a valid JMAP request",
        );
    }
    if req["using"].as_array().unwrap().iter().any(|u| {
        ![
            Some(CORE),
            Some(MAIL),
            Some(SUBMISSION),
            Some(SIEVE),
            Some(VACATION),
            Some(QUOTA),
            Some(CONTACTS),
            Some(FILES),
            Some(CALENDARS),
            Some(SHARE),
            Some(PRINCIPALS),
        ]
        .contains(&u.as_str())
    }) {
        return problem(
            StatusCode::BAD_REQUEST,
            "unknownCapability",
            "unsupported capability in using",
        );
    }
    let calls = req["methodCalls"].as_array().unwrap().clone();
    if calls.len() > MAX_CALLS {
        return problem(StatusCode::BAD_REQUEST, "limit", "too many method calls");
    }
    let sends = calls.iter().any(|c| c[0] == "EmailSubmission/set");
    let store = j.store.clone();
    let responses = blocking(move || run(&store, acct, &calls)).await;
    if sends {
        j.notify.notify_one();
    }
    Json(json!({"methodResponses": responses, "sessionState": "1"})).into_response()
}

// ---- upload / download ----

async fn upload(
    State(j): State<Jmap>,
    Path(acc): Path<String>,
    h: HeaderMap,
    body: Bytes,
) -> Response {
    let acct = match auth(&j, &h).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    if acc != account_id(acct) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let ty = h
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/octet-stream")
        .to_string();
    let store = j.store.clone();
    let size = body.len();
    let res = blocking(move || -> crate::store::Result<String> {
        let blob = store.put_blob(&body)?;
        store.read(|c| {
            Ok(c.execute(
                "INSERT OR IGNORE INTO uploads VALUES (?,?,?,?)",
                params![acct, blob, body.len() as i64, ty],
            )?)
        })?;
        Ok(blob)
    })
    .await;
    match res {
        Ok(blob) => (StatusCode::CREATED, Json(json!({"accountId": acc, "blobId": blob, "type": h.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("application/octet-stream"), "size": size}))).into_response(),
        Err(e) => {
            tracing::error!("upload: {e}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// (bytes, content type) of a blob the account owns: a message, a part of one, or an upload.
pub fn load_blob(
    s: &Store,
    acct: u32,
    blob: &str,
) -> crate::store::Result<Option<(Vec<u8>, String)>> {
    let (base, part) = match blob.split_once('-') {
        Some((b, p)) => (b, Some(p.parse::<u32>().map_err(|_| "bad part")?)),
        None => (blob, None),
    };
    let owned_mail: bool = s.read(|c| {
        Ok(c.query_row(
            "SELECT EXISTS(SELECT 1 FROM emails WHERE account_id=? AND blob_id=?)",
            params![acct, base],
            |r| r.get(0),
        )?)
    })?;
    let upload_type: Option<String> = s.read(|c| {
        Ok(c.query_row(
            "SELECT type FROM uploads WHERE account_id=? AND blob_id=?",
            params![acct, base],
            |r| r.get(0),
        )
        .ok())
    })?;
    // Blobs are content-addressed across accounts, so ownership must be proven per account.
    let Some(bytes) = (if owned_mail || upload_type.is_some() {
        s.blob(base)?
    } else {
        None
    }) else {
        return Ok(None);
    };
    match part {
        None => Ok(Some((
            bytes,
            upload_type.unwrap_or_else(|| "message/rfc822".into()),
        ))),
        Some(id) if owned_mail => {
            let msg = MessageParser::default()
                .parse(&bytes)
                .ok_or("unparseable message")?;
            let Some(p) = msg.part(id) else {
                return Ok(None);
            };
            let ty = p
                .content_type()
                .map(|c| format!("{}/{}", c.ctype(), c.subtype().unwrap_or("plain")).to_lowercase())
                .unwrap_or_else(|| "text/plain".into());
            Ok(Some((p.decoded().into_owned(), ty)))
        }
        Some(_) => Ok(None),
    }
}

async fn download(
    State(j): State<Jmap>,
    Path((acc, blob, name)): Path<(String, String, String)>,
    Query(q): Query<HashMap<String, String>>,
    h: HeaderMap,
) -> Response {
    let acct = match auth(&j, &h).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    // Another user's account: only messages in mailboxes they shared with this user (not uploads), looked up afresh on every request.
    let (owner, shared) = match account_from_id(&acc) {
        Some(o) if o == acct => (acct, false),
        Some(o) => (o, true),
        None => return StatusCode::NOT_FOUND.into_response(),
    };
    let store = j.store.clone();
    match blocking(move || -> crate::store::Result<Option<(Vec<u8>, String)>> {
        if shared && !crate::sharing::may_download(&store, acct, owner, &blob)? {
            return Ok(None);
        }
        load_blob(&store, owner, &blob)
    })
    .await
    {
        Ok(Some((bytes, ty))) => {
            let ty = q
                .get("accept")
                .filter(|a| {
                    a.len() < 100
                        && a.chars()
                            .all(|c| c.is_ascii_alphanumeric() || "/+.-;= ".contains(c))
                })
                .cloned()
                .unwrap_or(ty);
            let safe: String = name
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || "._- ".contains(c) {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            // User content is never rendered inline: forced download, no sniffing, sandboxed.
            (
                [
                    (header::CONTENT_TYPE, ty),
                    (
                        header::CONTENT_DISPOSITION,
                        format!("attachment; filename=\"{safe}\""),
                    ),
                    (header::X_CONTENT_TYPE_OPTIONS, "nosniff".into()),
                    (header::CONTENT_SECURITY_POLICY, "sandbox".into()),
                    (
                        header::CACHE_CONTROL,
                        "private, immutable, max-age=31536000".into(),
                    ),
                ],
                bytes,
            )
                .into_response()
        }
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => {
            tracing::error!("download: {e}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{mail, store::TY_EMAIL};
    use axum::{body::Body, http::Request};
    use tower::ServiceExt;

    const RAW: &str = "From: Ann <ann@x.org>\r\nTo: bob@example.com\r\nSubject: hi there\r\nMessage-ID: <1@x.org>\r\nMIME-Version: 1.0\r\n\
        Content-Type: multipart/mixed; boundary=XX\r\n\r\n--XX\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nhello there\r\n\
        --XX\r\nContent-Type: application/octet-stream; name=\"a.txt\"\r\nContent-Disposition: attachment; filename=\"a.txt\"\r\n\
        Content-Transfer-Encoding: base64\r\n\r\naGk=\r\n--XX--\r\n";

    async fn send(
        app: &Router,
        token: Option<&str>,
        req: Request<Body>,
    ) -> (StatusCode, HeaderMap, Vec<u8>) {
        let mut req = req;
        if let Some(t) = token {
            req.headers_mut()
                .insert("authorization", format!("Bearer {t}").parse().unwrap());
        }
        let res = app.clone().oneshot(req).await.unwrap();
        let (st, h) = (res.status(), res.headers().clone());
        (
            st,
            h,
            axum::body::to_bytes(res.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
    }

    async fn rpc(app: &Router, token: &str, calls: Value) -> Vec<Value> {
        let body = json!({"using": [CORE, MAIL], "methodCalls": calls}).to_string();
        let (st, _, b) = send(
            app,
            Some(token),
            Request::post("/jmap")
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        serde_json::from_slice::<Value>(&b).unwrap()["methodResponses"]
            .as_array()
            .unwrap()
            .clone()
    }

    #[tokio::test]
    async fn mail_flow_end_to_end() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path()).unwrap());
        let (a, b) = (
            store.create_account("bob@example.com").unwrap(),
            store.create_account("eve@example.com").unwrap(),
        );
        let (tok, eve) = (
            store.create_token(a).unwrap(),
            store.create_token(b).unwrap(),
        );
        let inbox = store.mailbox_by_role(a, "inbox").unwrap().unwrap().id;
        mail::deliver(
            &store,
            mail::Delivery {
                acct: a,
                raw: RAW.as_bytes(),
                mailbox_ids: vec![inbox],
                received_at: 1_762_848_000,
                spam_score: None,
                keywords: vec![],
                new_mail: false,
                dedupe: None,
            },
        )
        .unwrap();
        let app = router(Jmap::new(
            store.clone(),
            "https://mail.test",
            Default::default(),
        ));
        let acc = account_id(a);

        // auth, session, CORS
        assert_eq!(
            send(
                &app,
                None,
                Request::get("/jmap/session").body(Body::empty()).unwrap()
            )
            .await
            .0,
            StatusCode::UNAUTHORIZED
        );
        let (st, h, body) = send(
            &app,
            Some(&tok),
            Request::get("/jmap/session").body(Body::empty()).unwrap(),
        )
        .await;
        let s: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            (
                st,
                s["primaryAccounts"][MAIL].as_str(),
                s["apiUrl"].as_str()
            ),
            (
                StatusCode::OK,
                Some(acc.as_str()),
                Some("https://mail.test/jmap")
            )
        );
        assert_eq!(h["access-control-allow-origin"], "*");
        let (st, h, _) = send(
            &app,
            None,
            Request::builder()
                .method("OPTIONS")
                .uri("/jmap")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(
            (st, h["access-control-expose-headers"].to_str().unwrap()),
            (StatusCode::NO_CONTENT, "Retry-After")
        );
        let echo =
            r#"{"using":["urn:ietf:params:jmap:core"],"methodCalls":[["Core/echo",{"a":1},"e"]]}"#;
        let (st, _, _) = send(
            &app,
            Some(&tok),
            Request::post("/jmap/")
                .header("content-type", "application/json")
                .body(Body::from(echo))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK); // the API URL with a trailing slash

        // Mailbox/get counts
        let r = rpc(
            &app,
            &tok,
            json!([["Mailbox/get", {"accountId": acc, "ids": null}, "m"]]),
        )
        .await;
        let inbox_json = r[0][1]["list"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["role"] == "inbox")
            .unwrap()
            .clone();
        assert_eq!(
            (
                inbox_json["totalEmails"].as_i64(),
                inbox_json["unreadEmails"].as_i64(),
                inbox_json["totalThreads"].as_i64()
            ),
            (Some(1), Some(1), Some(1))
        );
        let inbox_id = inbox_json["id"].as_str().unwrap().to_string();

        // query + get chained with a back-reference
        let r = rpc(&app, &tok, json!([
            ["Email/query", {"accountId": acc, "filter": {"inMailbox": inbox_id}, "calculateTotal": true}, "q"],
            ["Email/get", {"accountId": acc, "#ids": {"resultOf": "q", "name": "Email/query", "path": "/ids"},
                "properties": ["subject", "from", "hasAttachment", "attachments", "textBody", "bodyValues", "receivedAt", "threadId", "blobId"], "fetchTextBodyValues": true}, "g"]
        ])).await;
        assert_eq!(r[0][1]["total"], 1);
        let e = &r[1][1]["list"][0];
        assert_eq!(
            (
                e["subject"].as_str(),
                e["hasAttachment"].as_bool(),
                e["receivedAt"].as_str()
            ),
            (Some("hi there"), Some(true), Some("2025-11-11T08:00:00Z"))
        );
        assert_eq!(e["from"][0]["email"], "ann@x.org");
        assert_eq!(e["attachments"][0]["name"], "a.txt");
        let tp = e["textBody"][0]["partId"].as_str().unwrap();
        assert_eq!(
            e["bodyValues"][tp]["value"].as_str().map(str::trim),
            Some("hello there")
        );
        let (eid, tid, att_blob, msg_blob) = (
            r[0][1]["ids"][0].as_str().unwrap(),
            e["threadId"].as_str().unwrap(),
            e["attachments"][0]["blobId"].as_str().unwrap(),
            e["blobId"].as_str().unwrap(),
        );

        // text filter finds it, a miss does not
        let r = rpc(&app, &tok, json!([["Email/query", {"accountId": acc, "filter": {"operator": "NOT", "conditions": [{"text": "there"}]}}, "q"]])).await;
        assert_eq!(r[0][1]["ids"].as_array().unwrap().len(), 0);

        // inMailboxOtherThan: in some mailbox outside the list (the email lives only in the inbox)
        let trash = id('m', store.mailbox_by_role(a, "trash").unwrap().unwrap().id);
        let r = rpc(&app, &tok, json!([
            ["Email/query", {"accountId": acc, "filter": {"inMailboxOtherThan": [trash]}}, "q"],
            ["Email/query", {"accountId": acc, "filter": {"inMailboxOtherThan": [inbox_id]}}, "q2"],
        ])).await;
        assert_eq!(
            (
                r[0][1]["ids"].as_array().unwrap().len(),
                r[1][1]["ids"].as_array().unwrap().len()
            ),
            (1, 0)
        );

        // mark read: unread count drops; /changes reports the update and the mailbox counts change
        let r = rpc(&app, &tok, json!([
            ["Email/set", {"accountId": acc, "update": {eid: {"keywords/$seen": true}}}, "s"],
            ["Mailbox/get", {"accountId": acc, "ids": [inbox_id], "properties": ["unreadEmails"]}, "m"],
            ["Email/changes", {"accountId": acc, "sinceState": "1"}, "c"],
            ["Mailbox/changes", {"accountId": acc, "sinceState": "1"}, "mc"],
        ])).await;
        assert_eq!(r[0][1]["updated"][eid], Value::Null);
        assert_eq!(r[1][1]["list"][0]["unreadEmails"], 0);
        assert_eq!(
            (
                r[2][1]["updated"][0].as_str(),
                r[2][1]["created"].as_array().unwrap().len()
            ),
            (Some(eid), 0)
        );
        assert!(
            r[3][1]["updated"]
                .as_array()
                .unwrap()
                .iter()
                .any(|m| m == inbox_id.as_str())
        );
        let r = rpc(
            &app,
            &tok,
            json!([["Email/changes", {"accountId": acc, "sinceState": "99"}, "c"]]),
        )
        .await;
        assert_eq!(r[0][1]["type"], "cannotCalculateChanges");

        // thread, identity, unknown method, wrong account
        let r = rpc(
            &app,
            &tok,
            json!([
                ["Thread/get", {"accountId": acc, "ids": [tid]}, "t"],
                ["Identity/get", {"accountId": acc, "ids": null}, "i"],
                ["Foo/bar", {"accountId": acc}, "u"],
                ["Email/get", {"accountId": "a999", "ids": [eid]}, "w"],
            ]),
        )
        .await;
        assert_eq!(r[0][1]["list"][0]["emailIds"][0], eid);
        assert_eq!(r[1][1]["list"][0]["email"], "bob@example.com");
        assert_eq!(
            (r[2][1]["type"].as_str(), r[3][1]["type"].as_str()),
            (Some("unknownMethod"), Some("accountNotFound"))
        );

        // downloads: message and part, forced-download headers, and no cross-account reads
        let dl = |blob: &str, acct: &str| {
            Request::get(format!("/jmap/download/{acct}/{blob}/f.bin"))
                .body(Body::empty())
                .unwrap()
        };
        let (st, h, body) = send(&app, Some(&tok), dl(att_blob, &acc)).await;
        assert_eq!(
            (
                st,
                body.as_slice(),
                h["content-security-policy"].to_str().unwrap()
            ),
            (StatusCode::OK, b"hi".as_slice(), "sandbox")
        );
        assert!(
            h["content-disposition"]
                .to_str()
                .unwrap()
                .starts_with("attachment")
        );
        assert_eq!(
            send(&app, Some(&tok), dl(msg_blob, &acc)).await.2,
            RAW.as_bytes()
        );
        assert_eq!(
            send(&app, Some(&eve), dl(msg_blob, &account_id(b))).await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            send(&app, Some(&eve), dl(msg_blob, &acc)).await.0,
            StatusCode::NOT_FOUND
        );

        // upload then download by the same account only
        let (st, _, body) = send(
            &app,
            Some(&eve),
            Request::post(format!("/jmap/upload/{}", account_id(b)))
                .header("content-type", "text/plain")
                .body(Body::from("note"))
                .unwrap(),
        )
        .await;
        let up: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!((st, up["size"].as_i64()), (StatusCode::CREATED, Some(4)));
        assert_eq!(
            send(
                &app,
                Some(&eve),
                dl(up["blobId"].as_str().unwrap(), &account_id(b))
            )
            .await
            .2,
            b"note"
        );
        assert_eq!(
            send(&app, Some(&tok), dl(up["blobId"].as_str().unwrap(), &acc))
                .await
                .0,
            StatusCode::NOT_FOUND
        );

        // destroy
        let r = rpc(&app, &tok, json!([
            ["Email/set", {"accountId": acc, "destroy": [eid]}, "d"],
            ["Email/get", {"accountId": acc, "ids": [eid]}, "g"],
            ["Mailbox/get", {"accountId": acc, "ids": [inbox_id], "properties": ["totalEmails"]}, "m"],
        ])).await;
        assert_eq!(
            (
                r[0][1]["destroyed"][0].as_str(),
                r[1][1]["notFound"][0].as_str(),
                r[2][1]["list"][0]["totalEmails"].as_i64()
            ),
            (Some(eid), Some(eid), Some(0))
        );
        assert_eq!(store.state(a, TY_EMAIL).unwrap(), 3);
    }

    #[tokio::test]
    async fn sieve_scripts_over_jmap() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path()).unwrap());
        let (a, b) = (
            store.create_account("bob@example.com").unwrap(),
            store.create_account("eve@example.com").unwrap(),
        );
        let (tok, eve) = (
            store.create_token(a).unwrap(),
            store.create_token(b).unwrap(),
        );
        let app = router(Jmap::new(
            store.clone(),
            "https://mail.test",
            Default::default(),
        ));
        let (acc, eve_acc) = (account_id(a), account_id(b));
        let upload = |app: Router, tok: String, acc: String, text: &'static str| async move {
            let req = Request::post(format!("/jmap/upload/{acc}"))
                .header("content-type", "application/sieve")
                .body(Body::from(text))
                .unwrap();
            let (st, _, body) = send(&app, Some(&tok), req).await;
            assert_eq!(st, StatusCode::CREATED);
            serde_json::from_slice::<Value>(&body).unwrap()["blobId"]
                .as_str()
                .unwrap()
                .to_string()
        };

        // the session advertises the capability, with limits and the extensions delivery supports
        let (_, _, body) = send(
            &app,
            Some(&tok),
            Request::get("/jmap/session").body(Body::empty()).unwrap(),
        )
        .await;
        let s: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            s["primaryAccounts"]["urn:ietf:params:jmap:sieve"],
            acc.as_str()
        );
        assert!(
            s["capabilities"]["urn:ietf:params:jmap:sieve"]["sieveExtensions"]
                .as_array()
                .unwrap()
                .contains(&json!("fileinto"))
        );
        assert!(s["accounts"][&acc]["accountCapabilities"]["urn:ietf:params:jmap:sieve"]["maxSizeScript"].is_number());

        let good = upload(app.clone(), tok.clone(), acc.clone(), "discard;").await;
        let bad = upload(
            app.clone(),
            tok.clone(),
            acc.clone(),
            "fileinto \"x\"; garbage(",
        )
        .await;
        let r = rpc(
            &app,
            &tok,
            json!([
                ["SieveScript/validate", {"accountId": acc, "blobId": good}, "v1"],
                ["SieveScript/validate", {"accountId": acc, "blobId": bad}, "v2"],
                ["SieveScript/validate", {"accountId": acc, "blobId": "bdeadbeef"}, "v3"],
            ]),
        )
        .await;
        assert!(r[0][1]["error"].is_null());
        assert_eq!(r[1][1]["error"]["type"], "invalidSieve");
        assert_eq!(r[2][1]["type"], "blobNotFound");

        // create and activate in one call; activation is also reported as an implicit set
        let r = rpc(&app, &tok, json!([["SieveScript/set", {"accountId": acc, "create": {"a": {"name": "main", "blobId": good}, "b": {"name": "broken", "blobId": bad}, "c": {"name": "main", "blobId": good}},
            "onSuccessActivateScript": "#a"}, "s"]])).await;
        let set = &r[0][1];
        let sid = set["created"]["a"]["id"].as_str().unwrap().to_string();
        assert_eq!(set["notCreated"]["b"]["type"], "invalidSieve");
        assert_eq!(set["notCreated"]["c"]["type"], "alreadyExists");
        assert_eq!(r[1][0], "SieveScript/set");
        assert_eq!(r[1][1]["updated"][&sid]["isActive"], true);

        let r = rpc(&app, &tok, json!([["SieveScript/get", {"accountId": acc, "ids": null}, "g"], ["SieveScript/query", {"accountId": acc, "filter": {"isActive": true}, "calculateTotal": true}, "q"]])).await;
        assert_eq!(
            r[0][1]["list"],
            json!([{"id": sid, "name": "main", "blobId": good, "isActive": true}])
        );
        assert_eq!(
            (r[1][1]["ids"].clone(), r[1][1]["total"].clone()),
            (json!([sid]), json!(1))
        );

        // the active script is the one delivery runs
        let inbox = store.mailbox_by_role(a, "inbox").unwrap().unwrap().id;
        assert!(
            store
                .sieve_route(a, RAW.as_bytes(), None, inbox, "bob@example.com", "k")
                .unwrap()
                .is_none()
        );

        // another account sees nothing and cannot use this account's blob
        let r = rpc(&app, &eve, json!([["SieveScript/get", {"accountId": eve_acc, "ids": null}, "g"], ["SieveScript/validate", {"accountId": eve_acc, "blobId": good}, "v"]])).await;
        assert_eq!(r[0][1]["list"], json!([]));
        assert_eq!(r[1][1]["type"], "blobNotFound");

        // the active script cannot be destroyed, unless the same call deactivates it
        let r = rpc(
            &app,
            &tok,
            json!([["SieveScript/set", {"accountId": acc, "destroy": [sid]}, "d"]]),
        )
        .await;
        assert_eq!(r[0][1]["notDestroyed"][&sid]["type"], "scriptIsActive");
        let r = rpc(&app, &tok, json!([["SieveScript/set", {"accountId": acc, "destroy": [sid], "onSuccessDeactivateScript": true}, "d"]])).await;
        assert_eq!(r[0][1]["destroyed"], json!([sid]));
        assert!(
            store
                .sieve_route(a, RAW.as_bytes(), None, inbox, "bob@example.com", "k")
                .unwrap()
                .is_some()
        ); // filtering is off again

        // update by blob, rename collisions, and /changes
        let other = upload(app.clone(), tok.clone(), acc.clone(), "keep;").await;
        let r = rpc(&app, &tok, json!([["SieveScript/set", {"accountId": acc, "create": {"x": {"name": "one", "blobId": good}, "y": {"name": "two", "blobId": good}}}, "s"]])).await;
        let (one, two) = (
            r[0][1]["created"]["x"]["id"].as_str().unwrap().to_string(),
            r[0][1]["created"]["y"]["id"].as_str().unwrap().to_string(),
        );
        let r = rpc(&app, &tok, json!([["SieveScript/set", {"accountId": acc, "update": {one.clone(): {"blobId": other}, two.clone(): {"name": "one"}, "xnope": {"name": "z"}}}, "u"],
            ["SieveScript/changes", {"accountId": acc, "sinceState": "0"}, "c"]])).await;
        assert!(
            r[0][1]["updated"][&one].is_null()
                && r[0][1]["updated"].as_object().unwrap().contains_key(&one)
        );
        assert_eq!(r[0][1]["notUpdated"][&two]["type"], "alreadyExists");
        assert_eq!(r[0][1]["notUpdated"]["xnope"]["type"], "notFound");
        assert_eq!(r[1][1]["created"].as_array().unwrap().len(), 2); // the destroyed one nets out
    }

    #[tokio::test]
    async fn folders_import_and_query_changes_over_jmap() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path()).unwrap());
        let a = store.create_account("bob@example.com").unwrap();
        let tok = store.create_token(a).unwrap();
        let inbox_id = store.mailbox_by_role(a, "inbox").unwrap().unwrap().id;
        let inbox = format!("m{inbox_id:x}");
        let app = router(Jmap::new(
            store.clone(),
            "https://mail.test",
            Default::default(),
        ));
        let acc = account_id(a);
        let upload = |text: &'static str| {
            let (app, tok, acc) = (app.clone(), tok.clone(), acc.clone());
            async move {
                let (st, _, body) = send(
                    &app,
                    Some(&tok),
                    Request::post(format!("/jmap/upload/{acc}"))
                        .header("content-type", "message/rfc822")
                        .body(Body::from(text))
                        .unwrap(),
                )
                .await;
                assert_eq!(st, StatusCode::CREATED);
                serde_json::from_slice::<Value>(&body).unwrap()["blobId"]
                    .as_str()
                    .unwrap()
                    .to_string()
            }
        };

        // creating folders: one level, unique names (case-insensitive), no roles
        let r = rpc(&app, &tok, json!([["Mailbox/set", {"accountId": acc, "create": {
            "a": {"name": "Receipts"}, "dup": {"name": "receipts"}, "sys": {"name": "drafts"}, "kid": {"name": "k", "parentId": inbox},
            "role": {"name": "r", "role": "archive"}, "empty": {"name": " "}, "extra": {"name": "z", "color": "red"}}}, "s"]])).await;
        let set = &r[0][1];
        let receipts = set["created"]["a"]["id"].as_str().unwrap().to_string();
        for (k, prop) in [
            ("dup", "name"),
            ("sys", "name"),
            ("kid", "parentId"),
            ("role", "role"),
            ("empty", "name"),
            ("extra", "color"),
        ] {
            assert_eq!(set["notCreated"][k]["properties"], json!([prop]), "{k}");
        }
        let r = rpc(&app, &tok, json!([["Mailbox/get", {"accountId": acc, "ids": [receipts, inbox], "properties": ["name", "role", "myRights"]}, "g"]])).await;
        let (mine, builtin) = (&r[0][1]["list"][0], &r[0][1]["list"][1]);
        assert_eq!(
            (
                mine["name"].clone(),
                mine["role"].clone(),
                mine["myRights"]["mayRename"].clone(),
                mine["myRights"]["mayDelete"].clone()
            ),
            (json!("Receipts"), Value::Null, json!(true), json!(true))
        );
        assert_eq!(
            (
                builtin["myRights"]["mayRename"].clone(),
                builtin["myRights"]["mayDelete"].clone()
            ),
            (json!(false), json!(false))
        );

        // renaming: allowed for a custom folder, not onto a taken name, not for built-ins, roles stay put
        let r = rpc(&app, &tok, json!([["Mailbox/set", {"accountId": acc, "update": {
            receipts.clone(): {"name": "Bills", "isSubscribed": true, "sortOrder": 5}}}, "s"],
            ["Mailbox/set", {"accountId": acc, "update": {
                receipts.clone(): {"name": "INBOX"}, inbox.clone(): {"name": "Mine"}, "mnope": {"name": "q"}}}, "s2"]])).await;
        assert_eq!(r[0][1]["updated"][&receipts], Value::Null);
        assert_eq!(
            r[1][1]["notUpdated"][&receipts]["properties"],
            json!(["name"])
        );
        assert_eq!(r[1][1]["notUpdated"][&inbox]["type"], "forbidden");
        assert_eq!(r[1][1]["notUpdated"]["mnope"]["type"], "notFound");
        let r = rpc(&app, &tok, json!([["Mailbox/set", {"accountId": acc, "update": {inbox.clone(): {"role": "trash"}}}, "s"]])).await;
        assert_eq!(r[0][1]["notUpdated"][&inbox]["properties"], json!(["role"]));

        // importing an uploaded message into a folder with keywords and a receive date
        let blob = upload(
            "From: a@x.org\r\nTo: bob@example.com\r\nSubject: Imported\r\n\r\nbody text\r\n",
        )
        .await;
        let r = rpc(&app, &tok, json!([["Email/import", {"accountId": acc, "emails": {
            "ok": {"blobId": blob, "mailboxIds": {receipts.clone(): true}, "keywords": {"$seen": true, "Receipt": true}, "receivedAt": "2026-01-02T03:04:05Z"},
            "twice": {"blobId": blob, "mailboxIds": {receipts.clone(): true, inbox.clone(): true}},
            "nob": {"blobId": "bdeadbeef", "mailboxIds": {receipts.clone(): true}},
            "nobox": {"blobId": blob, "mailboxIds": {"mnope": true}},
            "none": {"blobId": blob, "mailboxIds": {}},
            "date": {"blobId": blob, "mailboxIds": {receipts.clone(): true}, "receivedAt": "yesterday"}}}, "i"]])).await;
        let imp = &r[0][1];
        let (e1, e2) = (
            imp["created"]["ok"]["id"].as_str().unwrap().to_string(),
            imp["created"]["twice"]["id"].as_str().unwrap().to_string(),
        );
        assert!(
            imp["created"]["ok"]["size"].as_u64().unwrap() > 0
                && imp["created"]["ok"]["threadId"].is_string()
        );
        assert_eq!(imp["notCreated"]["nob"]["type"], "blobNotFound");
        for k in ["nobox", "none"] {
            assert_eq!(
                imp["notCreated"][k]["properties"],
                json!(["mailboxIds"]),
                "{k}"
            );
        }
        assert_eq!(
            imp["notCreated"]["date"]["properties"],
            json!(["receivedAt"])
        );
        let r = rpc(&app, &tok, json!([["Email/get", {"accountId": acc, "ids": [e1], "properties": ["mailboxIds", "keywords", "receivedAt", "subject"]}, "g"]])).await;
        assert_eq!(
            r[0][1]["list"][0],
            json!({"id": e1, "mailboxIds": {receipts.clone(): true}, "keywords": {"$seen": true, "receipt": true}, "receivedAt": "2026-01-02T03:04:05Z", "subject": "Imported"})
        );
        store.set_quota("bob@example.com", Some(1)).unwrap();
        let r = rpc(&app, &tok, json!([["Email/import", {"accountId": acc, "emails": {"q": {"blobId": blob, "mailboxIds": {receipts.clone(): true}}}}, "i"]])).await;
        assert_eq!(r[0][1]["notCreated"]["q"]["type"], "overQuota");
        store.set_quota("bob@example.com", None).unwrap();

        // deleting: built-ins never; a folder with mail only with onDestroyRemoveEmails, and mail that lives elsewhere survives
        let r = rpc(&app, &tok, json!([["Mailbox/set", {"accountId": acc, "destroy": [inbox.clone(), receipts.clone(), "mnope"]}, "d"]])).await;
        let d = &r[0][1];
        assert_eq!(
            (
                d["notDestroyed"][&inbox]["type"].clone(),
                d["notDestroyed"][&receipts]["type"].clone(),
                d["notDestroyed"]["mnope"]["type"].clone()
            ),
            (
                json!("forbidden"),
                json!("mailboxHasEmail"),
                json!("notFound")
            )
        );
        let r = rpc(&app, &tok, json!([
            ["Mailbox/set", {"accountId": acc, "destroy": [receipts.clone()], "onDestroyRemoveEmails": true}, "d"],
            ["Email/get", {"accountId": acc, "ids": [e1, e2], "properties": ["mailboxIds"]}, "g"],
            ["Mailbox/get", {"accountId": acc, "ids": [receipts.clone()]}, "g2"],
        ])).await;
        assert_eq!(r[0][1]["destroyed"], json!([receipts]));
        assert_eq!(r[1][1]["notFound"], json!([e1])); // only lived there
        assert_eq!(
            r[1][1]["list"],
            json!([{"id": e2, "mailboxIds": {inbox.clone(): true}}])
        ); // also in the inbox
        assert_eq!(r[2][1]["notFound"], json!([receipts]));

        // query results are not versioned: clients are told to ask again
        let r = rpc(
            &app,
            &tok,
            json!([["Email/queryChanges", {"accountId": acc, "sinceQueryState": "1"}, "c"]]),
        )
        .await;
        assert_eq!(
            (r[0][0].clone(), r[0][1]["type"].clone()),
            (json!("error"), json!("cannotCalculateChanges"))
        );
    }

    #[tokio::test]
    async fn sending_scheduling_messages_really_queues_invitations_updates_cancellations_and_replies()
     {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path()).unwrap());
        let a = store.create_account("bob@example.com").unwrap();
        store
            .set_alias("team@example.com", &["bob@example.com".into()])
            .unwrap();
        let tok = store.create_token(a).unwrap();
        let app = router(Jmap::new(
            store.clone(),
            "https://mail.test",
            Default::default(),
        ));
        let acc = account_id(a);
        let one = |calls: Value| {
            let (app, tok) = (app.clone(), tok.clone());
            async move { rpc(&app, &tok, calls).await }
        };
        let home = one(
            json!([["Calendar/get", {"accountId": acc, "ids": null, "properties": ["id"]}, "g"]]),
        )
        .await[0][1]["list"][0]["id"]
            .as_str()
            .unwrap()
            .to_string();
        // (recipients, From) of every submission so far, oldest first
        let subs = || -> Vec<(Vec<String>, String)> {
            store
                .read(|c| {
                    let mut s = c.prepare(
                        "SELECT rcpts, from_email FROM submissions WHERE account_id=? ORDER BY id",
                    )?;
                    Ok(s.query_map([a], |r| {
                        Ok((
                            serde_json::from_str::<Vec<String>>(&r.get::<_, String>(0)?).unwrap(),
                            r.get(1)?,
                        ))
                    })?
                    .collect::<Result<_, _>>()?)
                })
                .unwrap()
        };
        // the raw text of the newest message in Sent, and the calendar part inside it: (content type, method, ics text)
        let newest = || -> (String, Vec<u8>) {
            let sent = store.mailbox_by_role(a, "sent").unwrap().unwrap();
            let m = mail::email(
                &store,
                a,
                mail::query_mailbox(&store, a, sent.id).unwrap()[0],
            )
            .unwrap()
            .unwrap();
            (m.subject.clone(), store.blob(&m.blob_id).unwrap().unwrap())
        };
        let ics_of = |raw: &[u8]| -> (String, String) {
            let msg = mail_parser::MessageParser::default().parse(raw).unwrap();
            let part = msg.attachments().next().expect("a calendar attachment");
            let ct = part.content_type().unwrap();
            assert_eq!((ct.ctype(), ct.subtype()), ("text", Some("calendar")));
            (
                ct.attribute("method").unwrap_or("").to_string(),
                String::from_utf8(part.decoded().to_vec())
                    .unwrap()
                    .replace("\r\n ", ""),
            )
        };
        let get = |ev: String| {
            let (acc, one) = (acc.clone(), &one);
            async move {
                one(json!([["CalendarEvent/get", {"accountId": acc, "ids": [ev]}, "g"]])).await[0]
                    [1]["list"][0]
                    .clone()
            }
        };
        let set = |args: Value| {
            let (acc, one) = (acc.clone(), &one);
            async move {
                let mut a = args;
                a["accountId"] = json!(acc);
                one(json!([["CalendarEvent/set", a, "s"]])).await[0][1].clone()
            }
        };

        // creating an event with attendees and the flag mails one invitation to those the server looks after
        let base = json!({"calendarIds": {home.clone(): true}, "title": "Team sync", "start": "2026-03-02T10:00:00", "timeZone": "Europe/Berlin", "duration": "PT1H", "locations": {"l": {"name": "Room 4"}},
            "participants": {"o": {"name": "Bob", "email": "bob@example.com", "roles": {"owner": true}, "participationStatus": "accepted"}, "a": {"name": "Ann", "email": "ann@example.org"},
                "c": {"email": "cy@example.org", "scheduleAgent": "client"}, "d": {"name": "No usable address", "email": "not an address"}}});
        let r = set(json!({"sendSchedulingMessages": true, "create": {"e": base.clone()}})).await;
        let ev = r["created"]["e"]["id"].as_str().unwrap().to_string();
        assert_eq!(
            subs(),
            [(
                vec!["ann@example.org".to_string()],
                "bob@example.com".to_string()
            )]
        );
        let (subject, raw) = newest();
        assert_eq!(subject, "Invitation: Team sync");
        let (method, ics) = ics_of(&raw);
        assert_eq!(method, "REQUEST");
        for want in [
            "METHOD:REQUEST",
            "SEQUENCE:0",
            "DTSTART:20260302T090000Z",
            "DTEND:20260302T100000Z",
            "SUMMARY:Team sync",
            "LOCATION:Room 4",
            "ORGANIZER;CN=Bob:mailto:bob@example.com",
            "RSVP=TRUE;CN=Ann:mailto:ann@example.org",
            "mailto:cy@example.org",
        ] {
            assert!(ics.contains(want), "missing {want}\n{ics}");
        }
        assert!(!ics.contains("not an address"));
        let uid = get(ev.clone()).await["uid"].as_str().unwrap().to_string();
        assert!(ics.contains(&format!("UID:{uid}")));
        // what Postmark would be sent: the calendar part keeps its method, which is what makes mail clients show an invitation
        let payload = crate::outbound::build_payload(
            &raw,
            "bob@example.com",
            Some(vec!["ann@example.org".into()]),
        )
        .ok()
        .unwrap()
        .payload;
        assert_eq!(payload["From"], "bob@example.com");
        assert!(
            payload["To"].as_str().unwrap().contains("ann@example.org"),
            "{}",
            payload["To"]
        );
        assert_eq!(payload["Subject"], "Invitation: Team sync");
        let att = &payload["Attachments"][0];
        assert_eq!(
            (att["Name"].clone(), att["ContentType"].clone()),
            (
                json!("invite.ics"),
                json!("text/calendar; method=REQUEST; charset=UTF-8")
            )
        );
        let content = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            att["Content"].as_str().unwrap(),
        )
        .unwrap();
        assert!(
            String::from_utf8(content)
                .unwrap()
                .contains("METHOD:REQUEST")
        );
        assert!(
            payload["TextBody"]
                .as_str()
                .unwrap()
                .contains("When: 2026-03-02")
                && payload["TextBody"]
                    .as_str()
                    .unwrap()
                    .contains("Where: Room 4")
        );
        // the organizer's copy records who it went to; the client-managed and unusable attendees have no status
        let e = get(ev.clone()).await;
        assert_eq!(
            (
                e["participants"]["a"]["scheduleStatus"].clone(),
                e["participants"]["a"]["scheduleSequence"].clone(),
                e["participants"]["a"]["scheduleUpdated"].is_string()
            ),
            (json!("1.1"), json!(0), true)
        );
        assert!(
            e["participants"]["c"].get("scheduleStatus").is_none()
                && e["participants"]["d"].get("scheduleStatus").is_none()
                && e["sequence"] == 0
        );

        // without the flag nothing is mailed, and neither is a change that others do not need to see
        set(json!({"create": {"quiet": json!({"calendarIds": {home.clone(): true}, "title": "No mail", "start": "2026-03-03T10:00:00", "participants": base["participants"]})}})).await;
        set(json!({"update": {ev.clone(): {"title": "Team sync (renamed)"}}})).await;
        set(json!({"sendSchedulingMessages": true, "update": {ev.clone(): {"alerts": {"a1": {"trigger": {"offset": "-PT5M", "relativeTo": "start"}, "action": "display"}}, "keywords": {"work": true}}}})).await;
        assert_eq!(subs().len(), 1);

        // a changed time is an update with a higher SEQUENCE to everyone still invited; the stored event carries the same number
        set(json!({"sendSchedulingMessages": true, "update": {ev.clone(): {"start": "2026-03-02T14:00:00"}}})).await;
        let subs2 = subs();
        assert_eq!(
            (subs2.len(), subs2[1].0.clone()),
            (2, vec!["ann@example.org".to_string()])
        );
        let (subject, raw) = newest();
        let (_, ics) = ics_of(&raw);
        assert!(
            subject.starts_with("Updated invitation: ")
                && ics.contains("SEQUENCE:1")
                && ics.contains("DTSTART:20260302T130000Z"),
            "{subject}\n{ics}"
        );
        let e = get(ev.clone()).await;
        assert_eq!(
            (
                e["sequence"].clone(),
                e["participants"]["a"]["scheduleSequence"].clone(),
                e["utcStart"].clone()
            ),
            (json!(1), json!(1), json!("2026-03-02T13:00:00Z"))
        );
        // an added attendee gets the invitation, with everyone else included
        set(json!({"sendSchedulingMessages": true, "update": {ev.clone(): {"participants/g": {"name": "Gus", "email": "gus@example.org"}}}})).await;
        let subs3 = subs();
        assert_eq!(
            (subs3.len(), subs3[2].0.clone()),
            (
                3,
                vec!["ann@example.org".to_string(), "gus@example.org".to_string()]
            )
        );
        // a removed attendee is told it is cancelled for them, the others get the update
        set(json!({"sendSchedulingMessages": true, "update": {ev.clone(): {"participants/a": null}}})).await;
        let subs4 = subs();
        assert_eq!(subs4.len(), 5);
        assert_eq!(
            (subs4[3].0.clone(), subs4[4].0.clone()),
            (
                vec!["ann@example.org".to_string()],
                vec!["gus@example.org".to_string()]
            )
        );
        let sent = store.mailbox_by_role(a, "sent").unwrap().unwrap();
        let all = mail::query_mailbox(&store, a, sent.id).unwrap();
        let cancel_raw = store
            .blob(&mail::email(&store, a, all[1]).unwrap().unwrap().blob_id)
            .unwrap()
            .unwrap();
        let (m, ics) = ics_of(&cancel_raw);
        assert_eq!(m, "CANCEL");
        assert!(
            ics.contains("STATUS:CANCELLED")
                && ics.contains("mailto:ann@example.org")
                && !ics.contains("gus@example.org"),
            "{ics}"
        );
        // cancelling the whole event tells whoever is still on it; so does deleting one (but not one that was never sent)
        set(json!({"sendSchedulingMessages": true, "update": {ev.clone(): {"status": "cancelled"}}})).await;
        let subs5 = subs();
        assert_eq!(
            (subs5.len(), subs5[5].0.clone()),
            (6, vec!["gus@example.org".to_string()])
        );
        let r = set(json!({"sendSchedulingMessages": true, "create": {"x": json!({"calendarIds": {home.clone(): true}, "title": "Short lived", "start": "2026-04-01T10:00:00", "participants": base["participants"]})}})).await;
        let doomed = r["created"]["x"]["id"].as_str().unwrap().to_string();
        assert_eq!(subs().len(), 7);
        set(json!({"sendSchedulingMessages": true, "destroy": [doomed]})).await;
        assert_eq!(
            (subs().len(), subs()[7].0.clone()),
            (8, vec!["ann@example.org".to_string()])
        );
        assert_eq!(ics_of(&newest().1).0, "CANCEL");
        let r = set(json!({"destroy": [ev.clone()]})).await; // without the flag: gone quietly
        assert_eq!((r["destroyed"].clone(), subs().len()), (json!([ev]), 8));

        // an attendee answering an invitation: a REPLY to the organizer from the attendee's own address; without the flag, nothing
        let invite = json!({"calendarIds": {home.clone(): true}, "uid": "from-ann-1", "title": "Ann's workshop", "start": "2026-05-04T09:00:00", "timeZone": "Europe/Berlin", "duration": "PT2H", "sequence": 3,
            "participants": {"o": {"name": "Ann Lee", "email": "ann@example.org", "roles": {"owner": true}, "participationStatus": "accepted"}, "b": {"name": "Bob", "email": "bob@example.com", "participationStatus": "needs-action"}}});
        let ev2 = set(json!({"create": {"i": invite}})).await["created"]["i"]["id"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(subs().len(), 8); // an invitation received, not sent
        set(json!({"update": {ev2.clone(): {"participants/b/participationStatus": "declined"}}}))
            .await;
        assert_eq!(subs().len(), 8);
        set(json!({"sendSchedulingMessages": true, "update": {ev2.clone(): {"participants/b/participationStatus": "accepted", "participants/b/participationComment": "Looking forward, see you; bring slides"}}})).await;
        let subs6 = subs();
        assert_eq!(
            (subs6.len(), subs6[8].clone()),
            (
                9,
                (
                    vec!["ann@example.org".to_string()],
                    "bob@example.com".to_string()
                )
            )
        );
        let (subject, raw) = newest();
        let (method, ics) = ics_of(&raw);
        assert_eq!(
            (subject.as_str(), method.as_str()),
            ("Accepted: Ann's workshop", "REPLY")
        );
        for want in [
            "UID:from-ann-1",
            "SEQUENCE:3",
            "ORGANIZER;CN=Ann Lee:mailto:ann@example.org",
            "PARTSTAT=ACCEPTED;CN=Bob:mailto:bob@example.com",
            "COMMENT:Looking forward\\, see you\\; bring slides",
        ] {
            assert!(ics.contains(want), "missing {want}\n{ics}");
        }
        assert_eq!(ics.matches("ATTENDEE").count(), 1); // only the one replying
        assert_eq!(get(ev2.clone()).await["sequence"], 3); // an attendee's answer never raises the sequence
        // another person's reply, or changing the event as an attendee, sends nothing
        set(json!({"sendSchedulingMessages": true, "update": {ev2.clone(): {"title": "Ann's workshop!", "start": "2026-05-04T10:00:00"}}})).await;
        assert_eq!(subs().len(), 9);
        assert_eq!(get(ev2).await["sequence"], 3);

        // never as somebody else: an organizer address the account does not own sends nothing, however the event is written
        let mut forged = base.clone();
        forged["participants"]["o"]["email"] = json!("ceo@other.example");
        let r = set(json!({"sendSchedulingMessages": true, "create": {"f": forged}})).await;
        assert!(r["created"]["f"]["id"].is_string());
        assert_eq!(subs().len(), 9);
        // but any address of the account is fine: the alias
        let mut by_alias = base.clone();
        by_alias["participants"]["o"]["email"] = json!("team@example.com");
        by_alias["title"] = json!("From the team");
        set(json!({"sendSchedulingMessages": true, "create": {"t": by_alias}})).await;
        assert_eq!(
            subs()[9],
            (
                vec!["ann@example.org".to_string()],
                "team@example.com".to_string()
            )
        );

        // text from the event cannot inject headers into the message or lines into the calendar
        let mut hostile = base.clone();
        hostile["title"] = json!("Hi\r\nBcc: evil@example.net\r\nX-Injected: yes");
        hostile["description"] =
            json!("a\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nATTENDEE:mailto:evil@example.net");
        set(json!({"sendSchedulingMessages": true, "create": {"h": hostile}})).await;
        let (subject, raw) = newest();
        let msg = mail_parser::MessageParser::default().parse(&raw).unwrap();
        assert!(
            msg.bcc().is_none() && !msg.headers().contains("X-Injected") && !subject.contains('\n'),
            "{subject}"
        );
        let (_, ics) = ics_of(&raw);
        // lines, not substrings: the hostile text is still there, but escaped onto the one DESCRIPTION line, where it is only text
        let structure: Vec<&str> = ics.split("\r\n").filter(|l| !l.is_empty()).collect();
        assert_eq!(
            (
                structure.iter().filter(|l| **l == "BEGIN:VEVENT").count(),
                structure
                    .iter()
                    .filter(|l| l.starts_with("ATTENDEE") && l.contains("evil"))
                    .count()
            ),
            (1, 0),
            "{ics}"
        );
        assert!(
            structure
                .iter()
                .any(|l| l.starts_with("DESCRIPTION:a\\nEND:VEVENT\\nBEGIN:VEVENT")),
            "{ics}"
        );
        assert_eq!(subs()[10].0, vec!["ann@example.org".to_string()]);

        // an account cannot send unlimited invitations: the hourly limit marks the rest as not sent
        let used = store
            .read(|c| {
                Ok(c.query_row(
                    "SELECT COUNT(*) FROM auto_sent WHERE account_id=? AND kind='itip'",
                    [a],
                    |r| r.get::<_, i64>(0),
                )?)
            })
            .unwrap();
        let probe = crate::itip::Outgoing {
            method: "REQUEST",
            label: "Invitation".into(),
            event: base
                .as_object()
                .unwrap()
                .clone()
                .into_iter()
                .chain([("uid".to_string(), json!("cap"))])
                .collect(),
            from: "bob@example.com".into(),
            to: vec!["ann@example.org".into()],
            only: None,
        };
        let results: Vec<&str> = (0..(50 - used + 2))
            .map(|_| crate::itip::send(&store, a, &probe)[0].1)
            .collect();
        assert_eq!(
            (
                results[..results.len() - 2].iter().all(|s| *s == "1.1"),
                results[results.len() - 2],
                results[results.len() - 1]
            ),
            (true, "5.1", "5.1"),
            "{results:?}"
        );
        // bad addresses are reported, not mailed
        let bad = crate::itip::Outgoing {
            to: vec!["no at sign".into(), "a@b@c".into(), "ok@example.org".into()],
            ..probe.clone()
        };
        store
            .read(|c| Ok(c.execute("DELETE FROM auto_sent", [])?))
            .unwrap();
        let st = crate::itip::send(&store, a, &bad);
        assert_eq!(st.iter().filter(|(_, c)| *c == "3.7").count(), 2);
        assert!(st.contains(&("ok@example.org".to_string(), "1.1")));
    }

    #[tokio::test]
    async fn invitations_are_parsed_and_replies_become_notifications_over_jmap() {
        use mail_builder::{MessageBuilder, headers::content_type::ContentType};
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path()).unwrap());
        let (a, b) = (
            store.create_account("bob@example.com").unwrap(),
            store.create_account("eve@example.com").unwrap(),
        );
        let (tok, eve_tok) = (
            store.create_token(a).unwrap(),
            store.create_token(b).unwrap(),
        );
        let app = router(Jmap::new(
            store.clone(),
            "https://mail.test",
            Default::default(),
        ));
        let (acc, eve_acc) = (account_id(a), account_id(b));
        let one = |calls: Value| {
            let (app, tok) = (app.clone(), tok.clone());
            async move { rpc(&app, &tok, calls).await }
        };
        let upload = |text: String| {
            let (app, tok, acc) = (app.clone(), tok.clone(), acc.clone());
            async move {
                let (st, _, body) = send(
                    &app,
                    Some(&tok),
                    Request::post(format!("/jmap/upload/{acc}"))
                        .header("content-type", "text/calendar")
                        .body(Body::from(text))
                        .unwrap(),
                )
                .await;
                assert_eq!(st, StatusCode::CREATED);
                serde_json::from_slice::<Value>(&body).unwrap()["blobId"]
                    .as_str()
                    .unwrap()
                    .to_string()
            }
        };

        // parsing: a Google-style invitation read as an event with its iTIP method; junk and unknown blobs are reported, not guessed at
        let google = "BEGIN:VCALENDAR\r\nMETHOD:REQUEST\r\nPRODID:-//Google Inc//Google Calendar//EN\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nDTSTART:20260310T140000Z\r\nDTEND:20260310T150000Z\r\nDTSTAMP:20260301T120000Z\r\nORGANIZER;CN=Ann Lee:mailto:ann@example.org\r\nUID:abc123@google.com\r\nATTENDEE;PARTSTAT=NEEDS-ACTION;RSVP=TRUE;CN=Bob:mailto:bob@example.com\r\nSEQUENCE:0\r\nSTATUS:CONFIRMED\r\nSUMMARY:Roadmap review\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let (good, junk) = (
            upload(google.to_string()).await,
            upload("this is not a calendar".to_string()).await,
        );
        let r = one(json!([["CalendarEvent/parse", {"accountId": acc, "blobIds": [good, junk, "bdeadbeef"]}, "p"]])).await;
        let p = &r[0][1];
        assert_eq!(
            (p["notParsable"].clone(), p["notFound"].clone()),
            (json!([junk]), json!(["bdeadbeef"]))
        );
        let e = &p["parsed"][&good][0];
        assert_eq!(
            (
                e["method"].clone(),
                e["uid"].clone(),
                e["title"].clone(),
                e["start"].clone(),
                e["duration"].clone(),
                e["status"].clone()
            ),
            (
                json!("REQUEST"),
                json!("abc123@google.com"),
                json!("Roadmap review"),
                json!("2026-03-10T14:00:00"),
                json!("PT1H"),
                json!("confirmed")
            )
        );
        assert_eq!(e["participants"].as_object().unwrap().len(), 2);
        assert!(e.get("id").is_none() && e.get("calendarIds").is_none()); // a parsed event is not in any calendar yet
        // the calendar part of a received mail is parsed through the mail's own blob id
        let inbox = store.mailbox_by_role(a, "inbox").unwrap().unwrap().id;
        let raw = MessageBuilder::new()
            .from("ann@example.org".to_string())
            .to("bob@example.com".to_string())
            .subject("Invitation")
            .text_body("hello")
            .attachment(
                ContentType::new("text/calendar").attribute("method", "REQUEST"),
                "invite.ics",
                google.as_bytes().to_vec(),
            )
            .write_to_vec()
            .unwrap();
        let eid = mail::deliver(
            &store,
            mail::Delivery {
                acct: a,
                raw: &raw,
                mailbox_ids: vec![inbox],
                received_at: 1_762_848_000,
                spam_score: None,
                keywords: vec![],
                new_mail: true,
                dedupe: None,
            },
        )
        .unwrap()
        .unwrap();
        let m = mail::email(&store, a, eid).unwrap().unwrap();
        let msg = mail_parser::MessageParser::default().parse(&raw).unwrap();
        let part = msg
            .parts()
            .position(|p| {
                p.content_type()
                    .is_some_and(|c| c.subtype() == Some("calendar"))
            })
            .unwrap();
        let r = one(json!([["CalendarEvent/parse", {"accountId": acc, "blobIds": [format!("{}-{part}", m.blob_id)]}, "p"]])).await;
        assert_eq!(
            r[0][1]["parsed"][format!("{}-{part}", m.blob_id)][0]["title"],
            "Roadmap review"
        );
        // another user cannot parse our blobs
        let r = rpc(
            &app,
            &eve_tok,
            json!([["CalendarEvent/parse", {"accountId": eve_acc, "blobIds": [good]}, "p"]]),
        )
        .await;
        assert_eq!(
            (r[0][1]["notFound"].clone(), r[0][1]["parsed"].clone()),
            (json!([good]), Value::Null)
        );

        // notifications: an attendee's reply by mail changes the organizer's event and leaves one, which the user can read and acknowledge
        let home = one(
            json!([["Calendar/get", {"accountId": acc, "ids": null, "properties": ["id"]}, "g"]]),
        )
        .await[0][1]["list"][0]["id"]
            .as_str()
            .unwrap()
            .to_string();
        let r = one(json!([["CalendarEvent/set", {"accountId": acc, "create": {"e": {"calendarIds": {home.clone(): true}, "uid": "mine-1", "title": "Planning", "start": "2026-06-01T10:00:00", "duration": "PT1H",
            "participants": {"o": {"email": "bob@example.com", "roles": {"owner": true}}, "a": {"name": "Ann", "email": "ann@example.org"}}}}}, "s"]])).await;
        let ev = r[0][1]["created"]["e"]["id"].as_str().unwrap().to_string();
        let r0 = one(json!([["CalendarEventNotification/query", {"accountId": acc}, "q"]])).await;
        assert_eq!(
            (r0[0][1]["ids"].clone(), r0[0][1]["total"].clone()),
            (json!([]), json!(0))
        );
        let state0 =
            one(json!([["CalendarEventNotification/get", {"accountId": acc, "ids": []}, "g"]]))
                .await[0][1]["state"]
                .clone();
        let mut e = json!({"uid": "mine-1", "title": "Planning", "start": "2026-06-01T10:00:00", "duration": "PT1H", "sequence": 0, "participants": {"o": {"email": "bob@example.com", "roles": {"owner": true}}, "a": {"name": "Ann", "email": "ann@example.org", "participationStatus": "accepted", "participationComment": "Count me in"}}});
        let ics = crate::itip::build(
            "REPLY",
            e.as_object_mut().unwrap(),
            Some(&std::collections::BTreeSet::from([
                "ann@example.org".to_string()
            ])),
            1_800_000_000,
        );
        let reply = MessageBuilder::new()
            .from("ann@example.org".to_string())
            .to("bob@example.com".to_string())
            .subject("Accepted")
            .text_body("ok")
            .attachment(
                ContentType::new("text/calendar").attribute("method", "REPLY"),
                "reply.ics",
                ics.into_bytes(),
            )
            .write_to_vec()
            .unwrap();
        assert_eq!(store.process_itip(a, &reply, true).unwrap(), 1);
        let r = one(json!([["CalendarEventNotification/query", {"accountId": acc, "sort": [{"property": "created", "isAscending": true}], "limit": 50}, "q"],
            ["CalendarEventNotification/get", {"accountId": acc, "#ids": {"resultOf": "q", "name": "CalendarEventNotification/query", "path": "/ids"}, "properties": ["id", "created", "changedBy", "comment", "type", "calendarEventId", "isDraft", "event"]}, "g"],
            ["CalendarEvent/get", {"accountId": acc, "ids": [ev], "properties": ["participants"]}, "e"]])).await;
        assert_eq!(r[0][1]["total"], 1);
        let n = &r[1][1]["list"][0];
        assert_eq!(
            (
                n["type"].clone(),
                n["changedBy"].clone(),
                n["comment"].clone(),
                n["calendarEventId"].clone(),
                n["isDraft"].clone()
            ),
            (
                json!("updated"),
                json!({"name": "Ann", "email": "ann@example.org"}),
                json!("Count me in"),
                json!(ev),
                json!(false)
            )
        );
        assert_eq!(
            (
                n["event"]["title"].clone(),
                n["event"]["participants"]["a"]["participationStatus"].clone()
            ),
            (json!("Planning"), json!("accepted"))
        );
        assert!(n["created"].is_string());
        assert_eq!(
            r[2][1]["list"][0]["participants"]["a"]["participationStatus"],
            "accepted"
        );
        let nid = n["id"].as_str().unwrap().to_string();
        // the state moves, changes reports it, acknowledging deletes it, and nobody else sees it
        let r = one(json!([["CalendarEventNotification/get", {"accountId": acc, "ids": []}, "g"], ["CalendarEventNotification/changes", {"accountId": acc, "sinceState": "0"}, "c"]])).await;
        assert_ne!(r[0][1]["state"], state0);
        assert_eq!(r[1][1]["created"], json!([nid]));
        let r = rpc(&app, &eve_tok, json!([["CalendarEventNotification/query", {"accountId": eve_acc}, "q"], ["CalendarEventNotification/get", {"accountId": eve_acc, "ids": [nid]}, "g"], ["CalendarEventNotification/set", {"accountId": eve_acc, "destroy": [nid]}, "s"]])).await;
        assert_eq!(
            (
                r[0][1]["total"].clone(),
                r[1][1]["notFound"].clone(),
                r[2][1]["notDestroyed"][&nid]["type"].clone()
            ),
            (json!(0), json!([nid]), json!("notFound"))
        );
        let r = one(json!([["CalendarEventNotification/set", {"accountId": acc, "destroy": [nid.clone(), nid.clone(), "nzzz"], "create": {"x": {}}, "update": {nid.clone(): {}}}, "s"],
            ["CalendarEventNotification/query", {"accountId": acc}, "q"]])).await;
        let set = &r[0][1];
        assert_eq!(
            (
                set["destroyed"].clone(),
                set["notDestroyed"][&nid]["type"].clone(),
                set["notDestroyed"]["nzzz"]["type"].clone(),
                set["notCreated"]["x"]["type"].clone()
            ),
            (
                json!([nid]),
                json!("notFound"),
                json!("notFound"),
                json!("forbidden")
            )
        );
        assert_eq!(r[1][1]["total"], 0);
        let names: Vec<&str> = crate::jmap_events::states(&store, a)
            .keys()
            .copied()
            .collect();
        assert!(names.contains(&"CalendarEventNotification"));
    }

    #[tokio::test]
    async fn shared_mailboxes_show_only_what_was_shared_and_stop_at_once_when_revoked() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path()).unwrap());
        let (bob, ann, eve, zed) = (
            store.create_account("bob@example.com").unwrap(),
            store.create_account("ann@example.com").unwrap(),
            store.create_account("eve@example.com").unwrap(),
            store.create_account("zed@other.test").unwrap(),
        );
        let (bt, at, et, zt) = (
            store.create_token(bob).unwrap(),
            store.create_token(ann).unwrap(),
            store.create_token(eve).unwrap(),
            store.create_token(zed).unwrap(),
        );
        let app = router(Jmap::new(
            store.clone(),
            "https://mail.test",
            Default::default(),
        ));
        let (b, a, _e, z) = (
            account_id(bob),
            account_id(ann),
            account_id(eve),
            account_id(zed),
        );
        let call = |tok: &String, calls: Value| {
            let (app, tok) = (app.clone(), tok.clone());
            async move { rpc(&app, &tok, calls).await }
        };
        let principal = |tok: String, acc: String, email: &'static str| {
            let c = call(
                &tok,
                json!([["Principal/query", {"accountId": acc, "filter": {"email": email}}, "q"]]),
            );
            async move { c.await[0][1]["ids"][0].as_str().map(String::from) }
        };

        // bob has a shared folder "Team" and a private inbox; one thread has a reply in each
        let r = call(
            &bt,
            json!([["Mailbox/set", {"accountId": b, "create": {"t": {"name": "Team"}}}, "m"]]),
        )
        .await;
        let team = r[0][1]["created"]["t"]["id"].as_str().unwrap().to_string();
        let (team_n, inbox) = (
            parse_id('m', &team).unwrap(),
            store.mailbox_by_role(bob, "inbox").unwrap().unwrap().id,
        );
        let put = |raw: &str, boxes: Vec<u64>| {
            mail::deliver(
                &store,
                mail::Delivery {
                    acct: bob,
                    raw: raw.as_bytes(),
                    mailbox_ids: boxes,
                    received_at: 1_762_848_000,
                    spam_score: None,
                    keywords: vec![],
                    new_mail: false,
                    dedupe: None,
                },
            )
            .unwrap()
            .unwrap()
        };
        let shared_e = put(
            "From: x@x.org\r\nTo: bob@example.com\r\nSubject: Roadmap\r\nMessage-ID: <s1@x.org>\r\n\r\nthe public roadmap\r\n",
            vec![team_n],
        );
        let both_e = put(
            "From: x@x.org\r\nTo: bob@example.com\r\nSubject: Budget\r\nMessage-ID: <s2@x.org>\r\n\r\nfiled twice\r\n",
            vec![team_n, inbox],
        );
        let private_e = put(
            "From: x@x.org\r\nTo: bob@example.com\r\nSubject: Re: Roadmap\r\nMessage-ID: <p1@x.org>\r\nIn-Reply-To: <s1@x.org>\r\nReferences: <s1@x.org>\r\n\r\nsecretwordzebra\r\n",
            vec![inbox],
        );
        let (shared_id, both_id, private_id) =
            (id('e', shared_e), id('e', both_e), id('e', private_e));
        let blob_of = |n: u64| mail::email(&store, bob, n).unwrap().unwrap().blob_id;
        let dl = |tok: &str, acc: &str, blob: &str| {
            let (app, tok, acc, blob) = (
                app.clone(),
                tok.to_string(),
                acc.to_string(),
                blob.to_string(),
            );
            async move {
                send(
                    &app,
                    Some(&tok),
                    Request::get(format!("/jmap/download/{acc}/{blob}/f.eml"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .0
            }
        };
        let all_calls = |acc: &str| json!([["Mailbox/get", {"accountId": acc, "ids": null}, "1"], ["Email/query", {"accountId": acc}, "2"], ["Email/get", {"accountId": acc, "ids": [shared_id, both_id, private_id]}, "3"]]);
        let denied = |r: &Vec<Value>| {
            r.iter()
                .all(|x| x[0] == "error" && x[1]["type"] == "accountNotFound")
        };

        // nothing is visible before sharing, to anybody
        for (tok, _) in [(&at, 1), (&et, 2), (&zt, 3)] {
            assert!(denied(&call(tok, all_calls(&b)).await));
        }
        assert_eq!(dl(&at, &b, &blob_of(shared_e)).await, StatusCode::NOT_FOUND);

        // finding people: exact address, same domain only
        let (ann_pid, eve_pid) = (
            principal(bt.clone(), b.clone(), "ann@example.com")
                .await
                .unwrap(),
            principal(bt.clone(), b.clone(), "EVE@example.com")
                .await
                .unwrap(),
        );
        assert!(
            principal(bt.clone(), b.clone(), "zed@other.test")
                .await
                .is_none()
        ); // another domain
        assert!(
            principal(bt.clone(), b.clone(), "nobody@example.com")
                .await
                .is_none()
        );
        let r = call(&bt, json!([["Principal/query", {"accountId": b, "filter": {"name": "ann"}}, "q"], ["Principal/query", {"accountId": b, "filter": {"operator": "OR", "conditions": []}}, "q2"]])).await;
        assert_eq!(
            (r[0][1]["ids"].clone(), r[1][1]["type"].clone()),
            (json!([]), json!("unsupportedFilter"))
        );
        let zed_pid = principal(zt.clone(), z.clone(), "zed@other.test")
            .await
            .unwrap();
        let share = |patch: Value| {
            let c = call(
                &bt,
                json!([["Mailbox/set", {"accountId": b, "update": {team.clone(): patch}}, "s"]]),
            );
            async move {
                let r = c.await;
                (
                    r[0][1]["updated"][r[0][1]["updated"].as_object().map_or("", |_| "")].clone(),
                    r[0][1]["notUpdated"].clone(),
                )
            }
        };
        let bad_updates = [
            json!({"shareWith": {zed_pid.clone(): {"mayReadItems": true}}}), // another domain
            json!({"shareWith": {"pnosuchuser": {"mayReadItems": true}}}),   // not a user
            json!({"shareWith": {ann_pid.clone(): {"mayReadItems": true, "mayShare": true}}}), // sharing onward stays with the owner
            json!({"shareWith": {ann_pid.clone(): {"mayReadItems": true, "mayDelete": true}}}),
            json!({"shareWith": {ann_pid.clone(): {"maySetSeen": true}}}), // no read right
            json!({"shareWith": {ann_pid.clone(): {"mayReadItems": true, "mayFly": true}}}),
            json!({"shareWith": {ann_pid.clone(): "yes"}}),
            json!({"shareWith": "everyone"}),
        ];
        for patch in bad_updates {
            let (_, nu) = share(patch.clone()).await;
            assert_eq!(nu[&team]["type"], "invalidProperties", "{patch}: {nu}");
        }
        let own = call(
            &bt,
            json!([["Principal/get", {"accountId": b, "ids": null}, "p"]]),
        )
        .await;
        let own_pid = own[0][1]["list"][0]["id"].as_str().unwrap().to_string();
        let (_, nu) = share(json!({"shareWith": {own_pid.clone(): {"mayReadItems": true}}})).await;
        assert_eq!(nu[&team]["type"], "invalidProperties"); // not with its owner
        assert_eq!(
            call(&at, all_calls(&b))
                .await
                .iter()
                .filter(|x| x[0] == "error")
                .count(),
            3
        ); // none of that shared anything

        // the real share, read-only
        let (_, nu) = share(json!({"shareWith": {ann_pid.clone(): {"mayReadItems": true}}})).await;
        assert!(nu.is_null(), "{nu}");

        // ann's session lists the account, read-only and as not hers
        let (_, _, body) = send(
            &app,
            Some(&at),
            Request::get("/jmap/session").body(Body::empty()).unwrap(),
        )
        .await;
        let sess: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            (
                sess["accounts"][&b]["isPersonal"].clone(),
                sess["accounts"][&b]["isReadOnly"].clone(),
                sess["accounts"][&b]["name"].clone()
            ),
            (json!(false), json!(true), json!("bob@example.com"))
        );
        assert!(
            sess["accounts"][&b]["accountCapabilities"]
                .get("urn:ietf:params:jmap:mail:share")
                .is_some()
                && sess["accounts"][&b]["accountCapabilities"]
                    .get("urn:ietf:params:jmap:submission")
                    .is_none()
        );
        assert!(
            sess["accounts"][&b]["accountCapabilities"]
                .get("urn:ietf:params:jmap:contacts")
                .is_none()
        );
        assert_eq!(
            sess["capabilities"]["urn:ietf:params:jmap:principals"]["currentUserPrincipalId"],
            ann_pid
        );
        // eve's and zed's sessions do not
        for t in [&et, &zt] {
            let (_, _, body) = send(
                &app,
                Some(t),
                Request::get("/jmap/session").body(Body::empty()).unwrap(),
            )
            .await;
            let sess: Value = serde_json::from_slice(&body).unwrap();
            assert!(sess["accounts"].get(&b).is_none());
        }

        // what ann can read: Team, its two messages, nothing else; wherever she asks
        let r = call(&at, all_calls(&b)).await;
        let boxes = r[0][1]["list"].as_array().unwrap();
        assert_eq!(boxes.len(), 1);
        assert_eq!(
            (
                boxes[0]["id"].clone(),
                boxes[0]["name"].clone(),
                boxes[0]["totalEmails"].clone(),
                boxes[0]["isSubscribed"].clone()
            ),
            (json!(team), json!("Team"), json!(2), json!(false))
        );
        let rights = &boxes[0]["myRights"];
        assert_eq!(
            (
                rights["mayReadItems"].clone(),
                rights["mayAddItems"].clone(),
                rights["mayRemoveItems"].clone(),
                rights["maySetSeen"].clone(),
                rights["mayShare"].clone(),
                rights["mayDelete"].clone()
            ),
            (
                json!(true),
                json!(false),
                json!(false),
                json!(false),
                json!(false),
                json!(false)
            )
        );
        assert!(boxes[0].get("shareWith").is_none());
        let ids: Vec<&str> = r[1][1]["ids"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(ids.len(), 2);
        assert!(
            ids.contains(&shared_id.as_str())
                && ids.contains(&both_id.as_str())
                && !ids.contains(&private_id.as_str())
        );
        let got = r[2][1]["list"].as_array().unwrap();
        assert_eq!(
            (got.len(), r[2][1]["notFound"].clone()),
            (2, json!([private_id]))
        );
        let b_obj = got.iter().find(|x| x["id"] == both_id).unwrap();
        assert_eq!(b_obj["mailboxIds"], json!({team.clone(): true})); // it is in the inbox too, which she is not told
        let inbox_id = id('m', inbox);
        let r = call(&at, json!([["Mailbox/get", {"accountId": b, "ids": [inbox_id, team]}, "g"],
            ["Email/query", {"accountId": b, "filter": {"inMailbox": inbox_id}}, "q1"],
            ["Email/query", {"accountId": b, "filter": {"text": "secretwordzebra"}}, "q2"],
            ["Email/query", {"accountId": b, "filter": {"operator": "NOT", "conditions": [{"inMailbox": team}]}}, "q3"],
            ["Email/query", {"accountId": b, "filter": {"inMailboxOtherThan": [team]}, "calculateTotal": true}, "q4"],
            ["Email/query", {"accountId": b, "filter": {"operator": "OR", "conditions": [{"inMailbox": inbox_id}, {"hasKeyword": "$seen"}]}, "collapseThreads": true}, "q5"],
            ["SearchSnippet/get", {"accountId": b, "emailIds": [private_id, shared_id], "filter": {"text": "roadmap"}}, "n"],
            ["Thread/get", {"accountId": b, "ids": [id('t', mail::email(&store, bob, private_e).unwrap().unwrap().thread_id)]}, "t"]])).await;
        assert_eq!(
            (
                r[0][1]["list"].as_array().unwrap().len(),
                r[0][1]["notFound"].clone()
            ),
            (1, json!([inbox_id]))
        );
        assert_eq!(r[1][1]["ids"], json!([])); // naming a mailbox that is not shared matches nothing, even for a message that is also in Team
        for q in [2, 3] {
            assert_eq!(r[q][1]["ids"], json!([]), "query {q}");
        }
        assert_eq!(r[4][1]["ids"], json!([])); // "elsewhere than Team" cannot reveal that a message is also in a hidden mailbox
        assert!(
            !r[5][1]["ids"]
                .as_array()
                .unwrap()
                .iter()
                .any(|x| *x == private_id)
        );
        assert_eq!(
            (
                r[6][1]["list"].as_array().unwrap().len(),
                r[6][1]["notFound"].clone()
            ),
            (1, json!([private_id]))
        );
        // the thread holds a message ann may read and one she may not: she sees the one
        let shared_thread = id(
            't',
            mail::email(&store, bob, shared_e)
                .unwrap()
                .unwrap()
                .thread_id,
        );
        let r = call(
            &at,
            json!([["Thread/get", {"accountId": b, "ids": [shared_thread]}, "t"]]),
        )
        .await;
        assert!(
            r[0][1]["list"][0]["emailIds"]
                .as_array()
                .unwrap()
                .iter()
                .all(|x| *x != private_id),
            "{}",
            r[0][1]
        );

        // downloads follow the same line
        assert_eq!(dl(&at, &b, &blob_of(shared_e)).await, StatusCode::OK);
        assert_eq!(
            dl(&at, &b, &blob_of(private_e)).await,
            StatusCode::NOT_FOUND
        );
        assert_eq!(dl(&et, &b, &blob_of(shared_e)).await, StatusCode::NOT_FOUND);
        let (st, _, body) = send(
            &app,
            Some(&bt),
            Request::post(format!("/jmap/upload/{b}"))
                .header("content-type", "text/plain")
                .body(Body::from("bob's own upload"))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        let up = serde_json::from_slice::<Value>(&body).unwrap()["blobId"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(dl(&bt, &b, &up).await, StatusCode::OK);
        assert_eq!(dl(&at, &b, &up).await, StatusCode::NOT_FOUND);
        let (st, _, _) = send(
            &app,
            Some(&at),
            Request::post(format!("/jmap/upload/{b}"))
                .header("content-type", "text/plain")
                .body(Body::from("x"))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND); // nothing can be uploaded into somebody else's account

        // what a shared account does not offer: changes feeds, other data types, writes
        let r = call(&at, json!([["Email/changes", {"accountId": b, "sinceState": "0"}, "1"], ["Mailbox/changes", {"accountId": b, "sinceState": "0"}, "2"], ["Thread/changes", {"accountId": b, "sinceState": "0"}, "3"], ["Email/queryChanges", {"accountId": b, "sinceQueryState": "0"}, "4"],
            ["ContactCard/get", {"accountId": b, "ids": null}, "5"], ["CalendarEvent/query", {"accountId": b}, "6"], ["FileNode/get", {"accountId": b, "ids": null}, "7"], ["SieveScript/get", {"accountId": b, "ids": null}, "8"], ["Identity/get", {"accountId": b}, "9"],
            ["Email/set", {"accountId": b, "update": {shared_id.clone(): {"keywords/$seen": true}}, "destroy": [shared_id.clone()]}, "10"],
            ["Mailbox/set", {"accountId": b, "create": {"n": {"name": "Mine"}}, "destroy": [team.clone(), inbox_id.clone()], "update": {team.clone(): {"name": "Renamed"}, inbox_id.clone(): {"isSubscribed": true}}}, "11"]])).await;
        for i in 0..4 {
            assert_eq!(r[i][1]["type"], "cannotCalculateChanges", "{}", r[i][1]);
        }
        for i in 4..9 {
            assert_eq!(
                r[i][1]["type"], "accountNotSupportedByMethod",
                "{}",
                r[i][1]
            );
        }
        assert_eq!(
            (
                r[9][1]["notUpdated"][&shared_id]["type"].clone(),
                r[9][1]["notDestroyed"][&shared_id]["type"].clone()
            ),
            (json!("forbidden"), json!("forbidden"))
        ); // a read-only share changes nothing
        let m = &r[10][1];
        assert_eq!(
            (
                m["notCreated"]["n"]["type"].clone(),
                m["notDestroyed"][&team]["type"].clone(),
                m["notDestroyed"][&inbox_id]["type"].clone(),
                m["notUpdated"][&team]["type"].clone(),
                m["notUpdated"][&inbox_id]["type"].clone()
            ),
            (
                json!("forbidden"),
                json!("forbidden"),
                json!("notFound"),
                json!("invalidProperties"),
                json!("notFound")
            )
        );
        assert!(
            store
                .mailboxes(bob)
                .unwrap()
                .iter()
                .all(|x| x.name != "Mine" && x.name != "Renamed")
        );
        // her own subscription is hers to change
        let r = call(&at, json!([["Mailbox/set", {"accountId": b, "update": {team.clone(): {"isSubscribed": true}}}, "s"], ["Mailbox/get", {"accountId": b, "ids": [team]}, "g"]])).await;
        assert_eq!(
            (
                r[0][1]["updated"][&team].clone(),
                r[1][1]["list"][0]["isSubscribed"].clone()
            ),
            (Value::Null, json!(true))
        );

        // bob sees who it is shared with; the rest of his folders say nobody
        let r = call(&bt, json!([["Mailbox/get", {"accountId": b, "ids": null, "properties": ["name", "shareWith", "myRights"]}, "g"]])).await;
        for m in r[0][1]["list"].as_array().unwrap() {
            if m["id"] == team {
                assert_eq!(m["shareWith"][&ann_pid]["mayReadItems"], true);
                assert_eq!(m["shareWith"].as_object().unwrap().len(), 1);
            } else {
                assert!(m["shareWith"].is_null(), "{m}");
            }
            assert_eq!(m["myRights"]["mayShare"], true);
        }

        // eve (same domain, nothing shared) and everyone else still see nothing
        assert!(denied(&call(&et, all_calls(&b)).await));
        // ann cannot hand the share on: she cannot write shares at all
        let r = call(&at, json!([["Mailbox/set", {"accountId": b, "update": {team.clone(): {format!("shareWith/{eve_pid}"): {"mayReadItems": true}}}}, "s"]])).await;
        assert_eq!(r[0][1]["notUpdated"][&team]["type"], "invalidProperties");
        assert!(denied(&call(&et, all_calls(&b)).await));
        // and her own account is untouched by all of this
        let r = call(
            &at,
            json!([["Mailbox/get", {"accountId": a, "ids": null}, "g"]]),
        )
        .await;
        assert_eq!(r[0][1]["list"].as_array().unwrap().len(), 5);

        // revoking takes effect on the next request
        let (_, nu) = share(json!({format!("shareWith/{ann_pid}"): null})).await;
        assert!(nu.is_null(), "{nu}");
        assert!(denied(&call(&at, all_calls(&b)).await));
        assert_eq!(dl(&at, &b, &blob_of(shared_e)).await, StatusCode::NOT_FOUND);
        // a disabled owner shares nothing either; re-enabling brings it back; destroying the folder removes the share for good
        let (_, nu) = share(json!({"shareWith": {ann_pid.clone(): {"mayReadItems": true}, eve_pid.clone(): {"mayReadItems": true, "maySetSeen": true}}})).await;
        assert!(nu.is_null(), "{nu}");
        assert!(!denied(&call(&et, all_calls(&b)).await));
        store.set_enabled("bob@example.com", false).unwrap();
        assert!(denied(&call(&at, all_calls(&b)).await) && denied(&call(&et, all_calls(&b)).await));
        store.set_enabled("bob@example.com", true).unwrap();
        assert!(!denied(&call(&at, all_calls(&b)).await));
        let r = call(&bt, json!([["Mailbox/set", {"accountId": b, "destroy": [team.clone()], "onDestroyRemoveEmails": true}, "d"]])).await;
        assert_eq!(r[0][1]["destroyed"], json!([team]));
        assert!(denied(&call(&at, all_calls(&b)).await));
        let left: i64 = store
            .read(|c| Ok(c.query_row("SELECT COUNT(*) FROM mailbox_shares", [], |r| r.get(0))?))
            .unwrap();
        assert_eq!(left, 0);
    }

    #[tokio::test]
    async fn shared_mail_can_be_changed_only_as_far_as_the_rights_go() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path()).unwrap());
        let (bob, ann, eve) = (
            store.create_account("bob@example.com").unwrap(),
            store.create_account("ann@example.com").unwrap(),
            store.create_account("eve@example.com").unwrap(),
        );
        let (bt, at, et) = (
            store.create_token(bob).unwrap(),
            store.create_token(ann).unwrap(),
            store.create_token(eve).unwrap(),
        );
        let app = router(Jmap::new(
            store.clone(),
            "https://mail.test",
            Default::default(),
        ));
        let b = account_id(bob);
        let call = |tok: &String, calls: Value| {
            let (app, tok) = (app.clone(), tok.clone());
            async move { rpc(&app, &tok, calls).await }
        };
        let ann_pid = call(&bt, json!([["Principal/query", {"accountId": b, "filter": {"email": "ann@example.com"}}, "q"]])).await[0][1]["ids"][0].as_str().unwrap().to_string();

        // Team: she may read and mark read; Work: read, add, remove, keywords; Locked: read only; the inbox is private
        let r = call(&bt, json!([["Mailbox/set", {"accountId": b, "create": {"t": {"name": "Team"}, "w": {"name": "Work"}, "l": {"name": "Locked"}}}, "m"]])).await;
        let mb = |k: &str| r[0][1]["created"][k]["id"].as_str().unwrap().to_string();
        let (team, work, locked) = (mb("t"), mb("w"), mb("l"));
        let inbox = id(
            'm',
            store.mailbox_by_role(bob, "inbox").unwrap().unwrap().id,
        );
        let grant = call(&bt, json!([["Mailbox/set", {"accountId": b, "update": {
            team.clone(): {"shareWith": {ann_pid.clone(): {"mayReadItems": true, "maySetSeen": true}}},
            work.clone(): {"shareWith": {ann_pid.clone(): {"mayReadItems": true, "mayAddItems": true, "mayRemoveItems": true, "maySetKeywords": true}}},
            locked.clone(): {"shareWith": {ann_pid.clone(): {"mayReadItems": true}}}}}, "s"]])).await;
        assert!(grant[0][1]["notUpdated"].is_null(), "{}", grant[0][1]);
        let put = |subject: &str, boxes: &[&String]| {
            let raw = format!(
                "From: x@x.org\r\nTo: bob@example.com\r\nSubject: {subject}\r\nMessage-ID: <{subject}@x.org>\r\n\r\nbody of {subject}\r\n"
            );
            let n = mail::deliver(
                &store,
                mail::Delivery {
                    acct: bob,
                    raw: raw.as_bytes(),
                    mailbox_ids: boxes.iter().map(|m| parse_id('m', m).unwrap()).collect(),
                    received_at: 1_762_848_000,
                    spam_score: None,
                    keywords: vec![],
                    new_mail: false,
                    dedupe: None,
                },
            )
            .unwrap()
            .unwrap();
            id('e', n)
        };
        let (t1, t2, w1, w2, w3, l1, p1, hid) = (
            put("t1", &[&team]),
            put("t2", &[&team]),
            put("w1", &[&work]),
            put("w2", &[&work]),
            put("w3", &[&work]),
            put("l1", &[&locked]),
            put("p1", &[&inbox]),
            put("hid", &[&work, &inbox]),
        );
        let set = |tok: &String, acc: &str, patch: Value| {
            let c = call(
                tok,
                json!([["Email/set", {"accountId": acc, "update": patch}, "s"]]),
            );
            async move {
                let r = c.await;
                (
                    r[0][1]["updated"].clone(),
                    r[0][1]["notUpdated"].clone(),
                    r[0].clone(),
                )
            }
        };
        let ty = |nu: &Value, k: &String| nu[k]["type"].as_str().unwrap_or("-").to_string();

        // keywords follow the keyword rights of every mailbox the message is in
        let (up, nu, _) = set(&at, &b, json!({t1.clone(): {"keywords/$seen": true}})).await;
        assert!(
            up[&t1].is_null() && nu.as_object().is_none_or(|m| m.is_empty()),
            "{up} {nu}"
        ); // Team allows $seen
        let (_, nu, _) = set(&at, &b, json!({t2.clone(): {"keywords/$flagged": true}, l1.clone(): {"keywords/$seen": true}, w1.clone(): {"keywords/$seen": true}})).await;
        assert_eq!(
            (ty(&nu, &t2), ty(&nu, &l1), ty(&nu, &w1)),
            ("forbidden".into(), "forbidden".into(), "forbidden".into())
        ); // keywords not allowed in Team; nothing in Locked; Work has no maySetSeen
        let (up, nu, _) = set(&at, &b, json!({w1.clone(): {"keywords/$flagged": true}})).await;
        assert!(
            up[&w1].is_null() && nu.as_object().is_none_or(|m| m.is_empty()),
            "{up} {nu}"
        );
        let (_, nu, _) = set(&at, &b, json!({hid.clone(): {"keywords/$flagged": true}})).await;
        assert_eq!(ty(&nu, &hid), "forbidden"); // also in the private inbox, where she has no rights
        // bob sees exactly those changes in his own account
        let r = call(&bt, json!([["Email/get", {"accountId": b, "ids": [t1, t2, w1, l1], "properties": ["keywords"]}, "g"]])).await;
        let kw = |i: &str| {
            r[0][1]["list"]
                .as_array()
                .unwrap()
                .iter()
                .find(|x| x["id"] == i)
                .unwrap()["keywords"]
                .clone()
        };
        assert_eq!(
            (kw(&t1), kw(&t2), kw(&w1), kw(&l1)),
            (
                json!({"$seen": true}),
                json!({}),
                json!({"$flagged": true}),
                json!({})
            )
        );

        // moving needs "add" where it goes and "remove" where it leaves
        let (_, nu, _) = set(
            &at,
            &b,
            json!({
                w2.clone(): {"mailboxIds": {team.clone(): true}},                                   // out of Work (ok) into Team (no add)
                t2.clone(): {format!("mailboxIds/{work}"): true},                                    // into Work (ok): stays in Team, so Team's rights must... see below
                w3.clone(): {"mailboxIds": {inbox.clone(): true}},                                   // into a mailbox she cannot see
                hid.clone(): {"mailboxIds": {work.clone(): true}}                                    // would drop it from the private inbox
            }),
        )
        .await;
        assert_eq!(
            (ty(&nu, &w2), ty(&nu, &w3), ty(&nu, &hid)),
            (
                "forbidden".into(),
                "invalidProperties".into(),
                "forbidden".into()
            )
        );
        let r = call(&bt, json!([["Email/get", {"accountId": b, "ids": [w2, hid], "properties": ["mailboxIds"]}, "g"]])).await;
        assert_eq!(
            (
                r[0][1]["list"][0]["mailboxIds"].clone(),
                r[0][1]["list"][1]["mailboxIds"].clone()
            ),
            (
                json!({work.clone(): true}),
                json!({work.clone(): true, inbox.clone(): true})
            )
        );
        // a move within what she may do: add to Work, then take it out of Work again
        let (up, nu, _) = set(
            &at,
            &b,
            json!({t2.clone(): {format!("mailboxIds/{work}"): true}}),
        )
        .await;
        assert!(
            nu.as_object().is_none_or(|m| m.is_empty()) && up[&t2].is_null(),
            "{up} {nu}"
        ); // Team keeps it, so she needs no right there
        let r = call(&bt, json!([["Email/get", {"accountId": b, "ids": [t2], "properties": ["mailboxIds"]}, "g"]])).await;
        let in_work = r[0][1]["list"][0]["mailboxIds"][&work] == true;
        assert!(in_work, "adding to Work is allowed by her add right there");

        // hidden messages do not exist for her, whatever she asks
        let (_, nu, resp) = set(
            &at,
            &b,
            json!({p1.clone(): {"keywords/$seen": true}, "enonexistent": {"bogus": 1}}),
        )
        .await;
        assert_eq!(
            (ty(&nu, &p1), ty(&nu, &"enonexistent".to_string())),
            ("notFound".into(), "notFound".into()),
            "{resp}"
        );
        let (_, nu, _) = set(&at, &b, json!({p1.clone(): {"nonsense/path": 5}})).await;
        assert_eq!(ty(&nu, &p1), "notFound"); // not "invalidProperties": that would confirm the message exists

        // destroying needs the remove right in every mailbox the message is in
        let r = call(&at, json!([["Email/set", {"accountId": b, "destroy": [w3, t1, hid, p1, l1, "enonexistent"]}, "d"]])).await;
        let d = &r[0][1];
        assert_eq!(d["destroyed"], json!([w3]));
        assert_eq!(
            (
                ty(&d["notDestroyed"], &t1),
                ty(&d["notDestroyed"], &hid),
                ty(&d["notDestroyed"], &p1),
                ty(&d["notDestroyed"], &l1)
            ),
            (
                "forbidden".into(),
                "forbidden".into(),
                "notFound".into(),
                "forbidden".into()
            )
        );
        let r = call(&bt, json!([["Email/get", {"accountId": b, "ids": [w3, t1, hid, p1], "properties": ["id"]}, "g"]])).await;
        assert_eq!(r[0][1]["notFound"], json!([w3]));

        // drafts: only where she may add; no attachments, no other mailboxes, no imports
        let draft = |mb: &str| json!({"mailboxIds": {mb: true}, "from": [{"email": "bob@example.com"}], "to": [{"email": "z@z.org"}], "subject": "Hi", "textBody": [{"partId": "1", "type": "text/plain"}], "bodyValues": {"1": {"value": "hello"}}});
        let mut with_att = draft(&work);
        with_att["attachments"] = json!([{"blobId": "b00", "type": "text/plain"}]);
        let r = call(&at, json!([["Email/set", {"accountId": b, "create": {"ok": draft(&work), "team": draft(&team), "locked": draft(&locked), "priv": draft(&inbox), "att": with_att}}, "c"]])).await;
        let c = &r[0][1];
        assert!(c["created"]["ok"]["id"].is_string(), "{c}");
        assert_eq!(
            (
                ty(&c["notCreated"], &"team".to_string()),
                ty(&c["notCreated"], &"locked".to_string()),
                ty(&c["notCreated"], &"priv".to_string()),
                ty(&c["notCreated"], &"att".to_string())
            ),
            (
                "forbidden".into(),
                "forbidden".into(),
                "invalidProperties".into(),
                "invalidProperties".into()
            )
        );
        let r = call(&bt, json!([["Email/query", {"accountId": b, "filter": {"inMailbox": work, "text": "hello"}}, "q"]])).await;
        assert_eq!(r[0][1]["ids"].as_array().unwrap().len(), 1);
        // blob ids smuggled in other places read nothing: body parts use only bodyValues, and bodyStructure / header:* are not accepted at all
        let p1_blob = mail::email(&store, bob, parse_id('e', &p1).unwrap())
            .unwrap()
            .unwrap()
            .blob_id;
        let mut sneaky = draft(&work);
        sneaky["textBody"] = json!([{"partId": "1", "type": "text/plain", "blobId": p1_blob}]);
        let mut structured = draft(&work);
        structured["bodyStructure"] =
            json!({"partId": "1", "blobId": p1_blob, "type": "text/plain"});
        let mut headed = draft(&work);
        headed["header:X-Leak:asText"] = json!("x");
        let r = call(&at, json!([["Email/set", {"accountId": b, "create": {"s": sneaky, "bs": structured, "h": headed}}, "c"]])).await;
        assert!(r[0][1]["created"]["s"]["id"].is_string());
        assert_eq!(
            (
                ty(&r[0][1]["notCreated"], &"bs".to_string()),
                ty(&r[0][1]["notCreated"], &"h".to_string())
            ),
            ("invalidProperties".into(), "invalidProperties".into())
        );
        let r = call(&bt, json!([["Email/query", {"accountId": b, "filter": {"inMailbox": work, "text": "body of p1"}}, "q"]])).await;
        assert_eq!(r[0][1]["ids"], json!([])); // the private message's text did not end up in the draft
        // keywords on a new draft need their rights too; the server picks the Message-ID; a reply cannot join (and so confirm) a conversation she cannot see
        let thread_of = |e: &String| {
            id(
                't',
                mail::email(&store, bob, parse_id('e', e).unwrap())
                    .unwrap()
                    .unwrap()
                    .thread_id,
            )
        };
        let (mut kw_ok, mut kw_seen, mut with_id, mut hidden_reply, mut visible_reply) = (
            draft(&work),
            draft(&work),
            draft(&work),
            draft(&work),
            draft(&work),
        );
        kw_ok["keywords"] = json!({"$draft": true, "$flagged": true});
        kw_seen["keywords"] = json!({"$seen": true});
        with_id["messageId"] = json!(["chosen@x.org"]);
        hidden_reply["inReplyTo"] = json!(["p1@x.org"]);
        hidden_reply["references"] = json!(["p1@x.org"]);
        visible_reply["inReplyTo"] = json!(["w1@x.org"]);
        let (mut spaced, mut bracketed) = (draft(&work), draft(&work));
        spaced["inReplyTo"] = json!(["w1@x.org p1@x.org"]); // would read as two ids to a parser
        bracketed["references"] = json!(["<p1@x.org>"]);
        let r_odd = call(&at, json!([["Email/set", {"accountId": b, "create": {"sp": spaced, "br": bracketed}}, "c"]])).await;
        for k in ["sp", "br"] {
            assert_ne!(
                r_odd[0][1]["created"][k]["threadId"],
                json!(thread_of(&p1)),
                "{k}: odd references must not reach a hidden thread"
            );
        }
        let r = call(&at, json!([["Email/set", {"accountId": b, "create": {"k": kw_ok, "s": kw_seen, "m": with_id, "h": hidden_reply, "v": visible_reply}}, "c"]])).await;
        let c = &r[0][1];
        assert!(c["created"]["k"]["id"].is_string());
        assert_eq!(
            (
                ty(&c["notCreated"], &"s".to_string()),
                ty(&c["notCreated"], &"m".to_string())
            ),
            ("forbidden".into(), "invalidProperties".into())
        );
        assert_ne!(
            c["created"]["h"]["threadId"],
            json!(thread_of(&p1)),
            "a reply to a hidden message must not join its thread"
        );
        assert_eq!(c["created"]["v"]["threadId"], json!(thread_of(&w1)));
        let r = call(&at, json!([["Email/import", {"accountId": b, "emails": {"x": {"blobId": "b1", "mailboxIds": {work.clone(): true}}}}, "i"]])).await;
        assert_eq!(r[0][1]["type"], "accountNotSupportedByMethod");

        // a user with nothing shared changes nothing; revoking stops her at once; the owner's own writes are unaffected
        let r = call(&et, json!([["Email/set", {"accountId": b, "update": {w1.clone(): {"keywords/$seen": true}}, "destroy": [w2.clone()]}, "s"]])).await;
        assert_eq!(r[0][1]["type"], "accountNotFound");
        let r = call(&bt, json!([["Mailbox/set", {"accountId": b, "update": {work.clone(): {format!("shareWith/{ann_pid}"): null}}}, "s"]])).await;
        assert!(r[0][1]["notUpdated"].is_null());
        let r = call(&at, json!([["Email/set", {"accountId": b, "update": {w1.clone(): {"keywords/$answered": true}}}, "s"]])).await;
        assert_eq!(r[0][1]["notUpdated"][&w1]["type"], "notFound"); // Work is no longer shared: it is as if it were not there
        let (up, nu, _) = set(&bt, &b, json!({p1.clone(): {"keywords/$seen": true}})).await;
        assert!(up[&p1].is_null() && nu.as_object().is_none_or(|m| m.is_empty()));
    }

    #[tokio::test]
    async fn calendars_over_jmap() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path()).unwrap());
        let (a, b) = (
            store.create_account("bob@example.com").unwrap(),
            store.create_account("eve@example.com").unwrap(),
        );
        store
            .set_alias("team@example.com", &["bob@example.com".into()])
            .unwrap();
        let (tok, eve_tok) = (
            store.create_token(a).unwrap(),
            store.create_token(b).unwrap(),
        );
        let app = router(Jmap::new(
            store.clone(),
            "https://mail.test",
            Default::default(),
        ));
        let (acc, eve_acc) = (account_id(a), account_id(b));
        let one = |calls: Value| {
            let (app, tok) = (app.clone(), tok.clone());
            async move { rpc(&app, &tok, calls).await }
        };

        // the session names the capability; there is no availability capability, so Bulwark skips that feature
        let (_, _, body) = send(
            &app,
            Some(&tok),
            Request::get("/jmap/session").body(Body::empty()).unwrap(),
        )
        .await;
        let s: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            s["primaryAccounts"]["urn:ietf:params:jmap:calendars"],
            acc.as_str()
        );
        assert_eq!(
            s["accounts"][&acc]["accountCapabilities"]["urn:ietf:params:jmap:calendars"]["mayCreateCalendar"],
            true
        );
        assert!(
            s["capabilities"]["urn:ietf:params:jmap:calendars"]
                .get("maxExpandedQueryDuration")
                .is_none()
        );

        // a default calendar exists; calendars can be made, changed, and the default moved
        let r = one(json!([["Calendar/get", {"accountId": acc, "ids": null}, "g"]])).await;
        let home = r[0][1]["list"][0]["id"].as_str().unwrap().to_string();
        assert_eq!(
            (
                r[0][1]["list"][0]["name"].clone(),
                r[0][1]["list"][0]["isDefault"].clone(),
                r[0][1]["list"][0]["includeInAvailability"].clone(),
                r[0][1]["list"][0]["myRights"]["mayDelete"].clone()
            ),
            (json!("Calendar"), json!(true), json!("all"), json!(false))
        );
        let r = one(json!([["Calendar/set", {"accountId": acc, "create": {
            "w": {"name": "Work", "color": "#3366cc", "timeZone": "Europe/Berlin", "sortOrder": 5, "includeInAvailability": "attending", "isVisible": false,
                "defaultAlertsWithTime": {"a1": {"@type": "Alert", "trigger": {"@type": "OffsetTrigger", "offset": "-PT15M", "relativeTo": "start"}, "action": "display"}},
                "defaultAlertsWithoutTime": {"a2": {"@type": "Alert", "trigger": {"@type": "OffsetTrigger", "offset": "-P1D"}, "action": "display"}}},
            "noname": {"name": ""}, "def": {"name": "x", "isDefault": true}, "share": {"name": "s", "shareWith/u1": {"mayRead": true}}, "tz": {"name": "t", "timeZone": "Nowhere/Land"},
            "avail": {"name": "t", "includeInAvailability": "sometimes"}, "alerts": {"name": "t", "defaultAlertsWithTime": [1]}, "odd": {"name": "e", "foo": 1}}}, "s"]])).await;
        let set = &r[0][1];
        let work = set["created"]["w"]["id"].as_str().unwrap().to_string();
        for (k, p) in [
            ("noname", "name"),
            ("def", "isDefault"),
            ("share", "shareWith"),
            ("tz", "timeZone"),
            ("avail", "includeInAvailability"),
            ("alerts", "defaultAlertsWithTime"),
            ("odd", "foo"),
        ] {
            assert_eq!(set["notCreated"][k]["properties"], json!([p]), "{k}");
        }
        let r = one(json!([["Calendar/get", {"accountId": acc, "ids": [work], "properties": ["name", "color", "timeZone", "isVisible", "includeInAvailability", "sortOrder", "defaultAlertsWithTime"]}, "g"]])).await;
        let w = &r[0][1]["list"][0];
        assert_eq!(
            (
                w["color"].clone(),
                w["timeZone"].clone(),
                w["isVisible"].clone(),
                w["includeInAvailability"].clone(),
                w["sortOrder"].clone()
            ),
            (
                json!("#3366cc"),
                json!("Europe/Berlin"),
                json!(false),
                json!("attending"),
                json!(5)
            )
        );
        assert_eq!(
            w["defaultAlertsWithTime"]["a1"]["trigger"]["offset"],
            "-PT15M"
        );
        let r = one(json!([["Calendar/set", {"accountId": acc, "update": {work.clone(): {"name": "Work stuff", "color": null, "isVisible": true}, home.clone(): {"isDefault": false}, "cnope": {"name": "q"}}}, "u"]])).await;
        assert_eq!(
            (
                r[0][1]["updated"][&work].clone(),
                r[0][1]["notUpdated"][&home]["properties"].clone(),
                r[0][1]["notUpdated"]["cnope"]["type"].clone()
            ),
            (Value::Null, json!(["isDefault"]), json!("notFound"))
        );

        // events: times are turned into UTC with the zone's rules, all-day and series and tasks are accepted, mistakes are named
        let party = json!({"calendarIds": {home.clone(): true}, "uid": "urn:uuid:party", "title": "Planning meeting", "start": "2026-03-01T10:00:00", "timeZone": "Europe/Berlin", "duration": "PT1H30M",
            "description": "agenda attached", "locations": {"l1": {"name": "Room 4"}}, "participants": {"p1": {"name": "Ann Lee", "email": "ann@example.com", "roles": {"owner": true}, "participationStatus": "accepted"}},
            "alerts": {"a1": {"trigger": {"offset": "-PT10M", "relativeTo": "start"}, "action": "display"}}});
        let r = one(json!([["CalendarEvent/set", {"accountId": acc, "create": {
            "party": party,
            "summer": {"calendarIds": {home.clone(): true}, "title": "Summer lunch", "start": "2026-07-01T10:00:00", "timeZone": "Europe/Berlin", "duration": "PT1H"},
            "day": {"calendarIds": {work.clone(): true}, "title": "Holiday", "start": "2026-03-02T00:00:00", "duration": "P1D", "showWithoutTime": true, "useDefaultAlerts": true},
            "weekly": {"calendarIds": {work.clone(): true}, "title": "Standup", "start": "2026-03-02T09:00:00", "timeZone": "Europe/Berlin", "duration": "PT15M", "recurrenceRule": {"frequency": "weekly", "until": "2026-04-30T09:00:00"}, "useDefaultAlerts": true},
            "forever": {"calendarIds": {work.clone(): true}, "title": "Payday", "start": "2026-03-25T08:00:00", "duration": "PT0S", "recurrenceRules": [{"frequency": "monthly"}]},
            "task": {"@type": "Task", "calendarIds": {home.clone(): true}, "title": "File taxes", "due": "2026-04-15T17:00:00", "progress": "needs-action"},
            "nocal": {"title": "x", "start": "2026-03-01T10:00:00"}, "nosuch": {"calendarIds": {"czzz": true}, "title": "x", "start": "2026-03-01T10:00:00"}, "empty": {"calendarIds": {}, "title": "x", "start": "2026-03-01T10:00:00"},
            "nostart": {"calendarIds": {home.clone(): true}, "title": "x"}, "badstart": {"calendarIds": {home.clone(): true}, "start": "2026-03-01"}, "zstart": {"calendarIds": {home.clone(): true}, "start": "2026-03-01T10:00:00Z"},
            "badzone": {"calendarIds": {home.clone(): true}, "start": "2026-03-01T10:00:00", "timeZone": "Nowhere/Land"}, "baddur": {"calendarIds": {home.clone(): true}, "start": "2026-03-01T10:00:00", "duration": "1 hour"},
            "badtype": {"calendarIds": {home.clone(): true}, "@type": "Journal", "start": "2026-03-01T10:00:00"}, "badpart": {"calendarIds": {home.clone(): true}, "start": "2026-03-01T10:00:00", "participants": [{"email": "x"}]},
            "badover": {"calendarIds": {home.clone(): true}, "start": "2026-03-01T10:00:00", "recurrenceOverrides": {"2026-03-08T10:00:00": {"uid": "other"}}},
            "badkey": {"calendarIds": {home.clone(): true}, "start": "2026-03-01T10:00:00", "recurrenceOverrides": {"tomorrow": {"title": "x"}}},
            "zdup": {"calendarIds": {home.clone(): true}, "uid": "urn:uuid:party", "start": "2026-03-01T10:00:00"}}}, "s"]])).await; // created in key order, so this one comes after "party"
        let set = &r[0][1];
        let c = &set["created"];
        let [ev_party, ev_summer, ev_day, ev_week, ev_forever, ev_task] =
            ["party", "summer", "day", "weekly", "forever", "task"]
                .map(|k| c[k]["id"].as_str().unwrap().to_string());
        assert_eq!(
            (
                c["party"]["utcStart"].clone(),
                c["party"]["utcEnd"].clone(),
                c["party"]["uid"].clone()
            ),
            (
                json!("2026-03-01T09:00:00Z"),
                json!("2026-03-01T10:30:00Z"),
                json!("urn:uuid:party")
            )
        );
        assert_eq!(
            (
                c["summer"]["utcStart"].clone(),
                c["day"]["utcStart"].clone(),
                c["day"]["utcEnd"].clone()
            ),
            (
                json!("2026-07-01T08:00:00Z"),
                json!("2026-03-02T00:00:00Z"),
                json!("2026-03-03T00:00:00Z")
            )
        );
        assert!(
            c["task"].get("utcStart").is_none()
                && c["party"]["uid"].is_string()
                && c["summer"]["uid"].as_str().unwrap().len() == 36
        );
        assert_eq!(c["day"]["alerts"]["a2"]["trigger"]["offset"], "-P1D"); // the all-day defaults were calendar Work's: copied at save time
        for (k, p) in [
            ("nocal", "calendarIds"),
            ("nosuch", "calendarIds"),
            ("empty", "calendarIds"),
            ("nostart", "start"),
            ("badstart", "start"),
            ("zstart", "start"),
            ("badzone", "timeZone"),
            ("baddur", "duration"),
            ("badtype", "@type"),
            ("badpart", "participants"),
            ("badover", "recurrenceOverrides"),
            ("badkey", "recurrenceOverrides"),
            ("zdup", "uid"),
        ] {
            assert_eq!(
                set["notCreated"][k]["properties"],
                json!([p]),
                "{k}: {}",
                set["notCreated"][k]
            );
        }
        let r = one(json!([["CalendarEvent/get", {"accountId": acc, "ids": [ev_party, ev_week, ev_forever, ev_task, "vnope"]}, "g"]])).await;
        let l = &r[0][1]["list"];
        assert_eq!(
            (
                l[0]["title"].clone(),
                l[0]["@type"].clone(),
                l[0]["baseEventId"].clone(),
                l[0]["isOrigin"].clone(),
                l[0]["isDraft"].clone(),
                l[0]["calendarIds"].clone()
            ),
            (
                json!("Planning meeting"),
                json!("Event"),
                json!(ev_party),
                json!(true),
                json!(false),
                json!({home.clone(): true})
            )
        );
        assert_eq!(
            (
                l[0]["participants"]["p1"]["email"].clone(),
                l[0]["locations"]["l1"]["name"].clone(),
                l[0]["alerts"]["a1"]["trigger"]["offset"].clone()
            ),
            (json!("ann@example.com"), json!("Room 4"), json!("-PT10M"))
        );
        // a series reads back both ways, and the alerts of the weekly event came from Work's defaults for timed events
        assert_eq!(
            (
                l[1]["recurrenceRule"]["frequency"].clone(),
                l[1]["recurrenceRules"][0]["frequency"].clone(),
                l[1]["alerts"]["a1"]["trigger"]["offset"].clone()
            ),
            (json!("weekly"), json!("weekly"), json!("-PT15M"))
        );
        assert_eq!(
            (
                l[2]["recurrenceRule"]["frequency"].clone(),
                l[3]["@type"].clone(),
                l[3]["due"].clone()
            ),
            (
                json!("monthly"),
                json!("Task"),
                json!("2026-04-15T17:00:00")
            )
        );
        assert_eq!(r[0][1]["notFound"], json!(["vnope"]));
        // the time zone argument is checked; asking for no ids is the cheap state probe
        let r = one(json!([["CalendarEvent/get", {"accountId": acc, "ids": [], "properties": ["id"], "timeZone": "Asia/Tokyo"}, "p1"], ["CalendarEvent/get", {"accountId": acc, "ids": [], "timeZone": "Nowhere/Land"}, "p2"],
            ["CalendarEvent/get", {"accountId": acc, "ids": [ev_party], "properties": ["title", "recurrenceOverrides", "utcStart"]}, "p3"]])).await;
        assert_eq!(
            (r[0][1]["list"].clone(), r[0][1]["state"].is_string()),
            (json!([]), true)
        );
        assert_eq!(
            (
                r[1][1]["type"].clone(),
                r[1][1]["description"]
                    .as_str()
                    .unwrap()
                    .contains("timeZone")
            ),
            (json!("invalidArguments"), true)
        );
        assert_eq!(r[2][1]["list"][0].as_object().unwrap().len(), 3); // id, title, utcStart: no recurrenceOverrides on this one

        // queries: by calendar (singular, as Bulwark sends it, and plural), by range in a zone, text, sort, paging
        let ids = |r: &Value| -> Vec<String> {
            let mut v: Vec<String> = r["ids"]
                .as_array()
                .unwrap()
                .iter()
                .map(|i| i.as_str().unwrap().to_string())
                .collect();
            v.sort();
            v
        };
        let sorted = |v: &[&String]| {
            let mut x: Vec<String> = v.iter().map(|s| s.to_string()).collect();
            x.sort();
            x
        };
        let q = |filter: Value, tz: Option<&str>| {
            let (acc, one) = (acc.clone(), &one);
            let tz = tz.map(String::from);
            async move {
                let mut a = json!({"accountId": acc, "filter": filter});
                if let Some(z) = tz {
                    a["timeZone"] = json!(z);
                }
                let r = one(json!([["CalendarEvent/query", a, "q"]])).await;
                assert_eq!(r[0][0], "CalendarEvent/query", "{}", r[0][1]);
                ids(&r[0][1])
            }
        };
        assert_eq!(
            q(json!({"inCalendar": home}), None).await,
            sorted(&[&ev_party, &ev_summer, &ev_task])
        );
        assert_eq!(
            q(json!({"inCalendars": [work.clone()]}), None).await,
            sorted(&[&ev_day, &ev_week, &ev_forever])
        );
        assert_eq!(q(json!({"operator": "OR", "conditions": [{"inCalendar": home}, {"inCalendar": work}]}), None).await.len(), 6);
        // the party is 09:00Z-10:30Z. Bounds are local times in the query's zone (Berlin is UTC+1 then); the end of an event is not inside it
        assert_eq!(
            q(
                json!({"after": "2026-03-01T10:00:00", "before": "2026-03-01T12:00:00"}),
                Some("Europe/Berlin")
            )
            .await,
            sorted(
                &[&ev_party, &ev_forever, &ev_week]
                    .iter()
                    .copied()
                    .filter(|e| **e == ev_party)
                    .collect::<Vec<_>>()
            )
        );
        assert_eq!(
            q(
                json!({"after": "2026-03-01T11:30:00Z", "before": "2026-03-01T13:00:00Z"}),
                Some("Europe/Berlin")
            )
            .await,
            sorted(
                &[&ev_forever, &ev_week]
                    .iter()
                    .copied()
                    .filter(|_| false)
                    .collect::<Vec<_>>()
            )
        ); // after the party's end (10:30Z)
        assert_eq!(
            q(
                json!({"after": "2026-03-01T10:30:00", "before": "2026-03-01T10:31:00"}),
                None
            )
            .await,
            Vec::<String>::new()
        ); // exactly at the end: out
        assert_eq!(
            q(
                json!({"after": "2026-03-01T10:29:59", "before": "2026-03-01T10:31:00"}),
                None
            )
            .await,
            [ev_party.clone()]
        );
        // series are not expanded: one that has not ended is a candidate for any later range, one that has ended is not
        let june = q(
            json!({"after": "2026-06-01T00:00:00", "before": "2026-06-30T00:00:00"}),
            None,
        )
        .await;
        assert!(
            june.contains(&ev_forever) && !june.contains(&ev_week) && !june.contains(&ev_party),
            "{june:?}"
        );
        let april = q(
            json!({"after": "2026-04-20T00:00:00", "before": "2026-04-30T00:00:00"}),
            None,
        )
        .await;
        assert!(
            april.contains(&ev_week) && april.contains(&ev_forever),
            "{april:?}"
        );
        assert_eq!(q(json!({"text": "ROOM 4"}), None).await, [ev_party.clone()]);
        assert_eq!(q(json!({"title": "stand"}), None).await, [ev_week.clone()]);
        assert_eq!(
            q(json!({"text": "ann@example"}), None).await,
            [ev_party.clone()]
        );
        assert_eq!(
            q(json!({"uid": "urn:uuid:party"}), None).await,
            [ev_party.clone()]
        );
        assert_eq!(q(json!({"text": "100%"}), None).await, Vec::<String>::new());
        let r = one(json!([["CalendarEvent/query", {"accountId": acc, "filter": {"inCalendar": home}, "sort": [{"property": "start"}]}, "q1"], ["CalendarEvent/query", {"accountId": acc, "filter": {"inCalendar": home}, "sort": [{"property": "start", "isAscending": false}], "limit": 1, "position": 1}, "q2"],
            ["CalendarEvent/query", {"accountId": acc, "expandRecurrences": true, "filter": {"after": "2026-03-01T00:00:00", "before": "2026-04-01T00:00:00"}}, "q3"],
            ["CalendarEvent/query", {"accountId": acc, "filter": {"colour": 1}}, "q4"], ["CalendarEvent/query", {"accountId": acc, "sort": [{"property": "colour"}]}, "q5"], ["CalendarEvent/query", {"accountId": acc, "timeZone": "Nowhere/Land"}, "q6"],
            ["CalendarEvent/query", {"accountId": acc, "filter": {"after": "yesterday"}}, "q7"]])).await;
        assert_eq!(r[0][1]["ids"], json!([ev_task, ev_party, ev_summer])); // the task has no start, so it sorts first
        assert_eq!(
            (
                r[1][1]["ids"].clone(),
                r[1][1]["total"].clone(),
                r[1][1]["position"].clone()
            ),
            (json!([ev_party]), json!(3), json!(1))
        ); // newest first, second place
        assert_eq!(
            (
                r[2][1]["type"].clone(),
                r[3][1]["type"].clone(),
                r[4][1]["type"].clone(),
                r[5][1]["type"].clone(),
                r[6][1]["type"].clone()
            ),
            (
                json!("invalidArguments"),
                json!("unsupportedFilter"),
                json!("unsupportedSort"),
                json!("invalidArguments"),
                json!("invalidArguments")
            )
        );

        // updates: replacement and JSON-pointer patches, zone changes recompute UTC, overrides, the singular/plural switch, moving between calendars, immutable ids
        let r = one(json!([["CalendarEvent/set", {"accountId": acc, "update": {ev_party.clone(): {"title": "Planning (moved)", "start": "2026-03-01T14:00:00", "timeZone": "America/New_York", "description": null}}}, "u1"],
            ["CalendarEvent/set", {"accountId": acc, "update": {ev_party.clone(): {"participants/p1/participationStatus": "tentative", "locations/l2": {"name": "Online"}, "alerts/a1/action": "email"}}}, "u2"],
            ["CalendarEvent/get", {"accountId": acc, "ids": [ev_party], "properties": ["title", "utcStart", "utcEnd", "description", "participants", "locations", "alerts"]}, "g"]])).await;
        assert_eq!(
            (
                r[0][1]["updated"][&ev_party]["utcStart"].clone(),
                r[0][1]["updated"][&ev_party]["utcEnd"].clone()
            ),
            (json!("2026-03-01T19:00:00Z"), json!("2026-03-01T20:30:00Z"))
        ); // New York is UTC-5 in early March
        let got = &r[2][1]["list"][0];
        assert_eq!(
            (
                got["title"].clone(),
                got["description"].clone(),
                got["participants"]["p1"]["participationStatus"].clone(),
                got["participants"]["p1"]["name"].clone(),
                got["locations"].as_object().unwrap().len(),
                got["alerts"]["a1"]["action"].clone()
            ),
            (
                json!("Planning (moved)"),
                Value::Null,
                json!("tentative"),
                json!("Ann Lee"),
                2,
                json!("email")
            )
        );
        assert!(got.get("description").map_or(true, |d| d.is_null()));
        let r = one(json!([
            ["CalendarEvent/set", {"accountId": acc, "update": {ev_week.clone(): {"recurrenceOverrides": {"2026-03-09T09:00:00": {"title": "Standup (moved)", "start": "2026-03-09T10:00:00"}, "2026-03-16T09:00:00": {"excluded": true}}}}}, "o1"],
            ["CalendarEvent/set", {"accountId": acc, "update": {ev_week.clone(): {"recurrenceOverrides/2026-03-23T09:00:00": {"title": "Late"}, "recurrenceOverrides/2026-03-09T09:00:00/title": "Standup (renamed)"}}}, "o2"],
            ["CalendarEvent/set", {"accountId": acc, "update": {ev_week.clone(): {"recurrenceOverrides/2026-03-30T09:00:00": {"recurrenceRule": {"frequency": "daily"}}}}}, "o3"],
            ["CalendarEvent/get", {"accountId": acc, "ids": [ev_week], "properties": ["recurrenceOverrides"]}, "g1"],
            ["CalendarEvent/set", {"accountId": acc, "update": {ev_week.clone(): {"recurrenceRule": {"frequency": "daily", "count": 10}}, ev_forever.clone(): {"recurrenceRules": [{"frequency": "yearly"}]}}}, "r1"],
            ["CalendarEvent/get", {"accountId": acc, "ids": [ev_week, ev_forever], "properties": ["recurrenceRule", "recurrenceRules"]}, "g2"]])).await;
        assert_eq!(r[0][1]["updated"][&ev_week].is_object(), true);
        assert_eq!(r[1][1]["updated"][&ev_week].is_object(), true);
        assert_eq!(
            r[2][1]["notUpdated"][&ev_week]["properties"],
            json!(["recurrenceOverrides"])
        ); // a series-wide rule cannot sit inside an occurrence
        let ov = &r[3][1]["list"][0]["recurrenceOverrides"];
        assert_eq!(
            (
                ov["2026-03-09T09:00:00"]["title"].clone(),
                ov["2026-03-09T09:00:00"]["start"].clone(),
                ov["2026-03-16T09:00:00"]["excluded"].clone(),
                ov["2026-03-23T09:00:00"]["title"].clone()
            ),
            (
                json!("Standup (renamed)"),
                json!("2026-03-09T10:00:00"),
                json!(true),
                json!("Late")
            )
        );
        let (w, f) = (&r[5][1]["list"][0], &r[5][1]["list"][1]);
        assert_eq!(
            (
                w["recurrenceRule"]["frequency"].clone(),
                w["recurrenceRules"][0]["count"].clone(),
                f["recurrenceRule"]["frequency"].clone(),
                f["recurrenceRules"].as_array().unwrap().len()
            ),
            (json!("daily"), json!(10), json!("yearly"), 1)
        );
        let r = one(json!([
            ["CalendarEvent/set", {"accountId": acc, "update": {ev_summer.clone(): {format!("calendarIds/{work}"): true}}}, "m1"],
            ["CalendarEvent/set", {"accountId": acc, "update": {ev_summer.clone(): {format!("calendarIds/{home}"): null}}}, "m2"],
            ["CalendarEvent/set", {"accountId": acc, "update": {ev_summer.clone(): {format!("calendarIds/{work}"): null}}}, "m3"],
            ["CalendarEvent/set", {"accountId": acc, "update": {ev_summer.clone(): {"uid": "urn:uuid:changed"}, ev_day.clone(): {"id": "vzzz"}, ev_week.clone(): {"nosuch/x": 1}, "vnope": {"title": "x"}}}, "i1"],
            ["CalendarEvent/set", {"accountId": acc, "update": {ev_summer.clone(): {"uid": r[0][1]["updated"].get("x").cloned().unwrap_or(Value::Null)}}}, "skip"],
            ["CalendarEvent/set", {"accountId": acc, "update": {ev_summer.clone(): {"start": "garbage"}, ev_day.clone(): {"participants": "x"}}}, "i2"],
            ["CalendarEvent/set", {"accountId": acc, "update": {"h333333": {}}}, "probe"],
            ["CalendarEvent/set", {"accountId": acc, "update": {ev_summer.clone(): {"uid": "urn:uuid:summer-x", "title": "Same uid check"}}}, "i3"]])).await;
        assert_eq!(r[0][1]["updated"][&ev_summer].is_object(), true);
        assert_eq!(r[1][1]["updated"][&ev_summer].is_object(), true); // now only in Work
        assert_eq!(
            r[2][1]["notUpdated"][&ev_summer]["properties"],
            json!(["calendarIds"])
        ); // an event is never in no calendar
        assert_eq!(
            (
                r[3][1]["notUpdated"][&ev_summer]["properties"].clone(),
                r[3][1]["notUpdated"][&ev_day]["properties"].clone(),
                r[3][1]["notUpdated"][&ev_week]["type"].clone(),
                r[3][1]["notUpdated"]["vnope"]["type"].clone()
            ),
            (
                json!(["uid"]),
                json!(["id"]),
                json!("invalidPatch"),
                json!("notFound")
            )
        );
        assert_eq!(
            (
                r[5][1]["notUpdated"][&ev_summer]["properties"].clone(),
                r[5][1]["notUpdated"][&ev_day]["properties"].clone()
            ),
            (json!(["start"]), json!(["participants"]))
        );
        // Bulwark's probe for server-side recurrence expansion: it looks for notFound, so anything else makes it expand series itself
        let probe = &r[6][1]["notUpdated"]["h333333"];
        assert_eq!(probe["type"], "invalidProperties");
        let wording = probe["description"].as_str().unwrap();
        assert!(regex_like_synthetic(wording), "{wording}"); // matches Bulwark's /synthetic ids?\b.*\bnot (?:yet )?supported/i
        assert_eq!(
            r[7][1]["notUpdated"][&ev_summer]["properties"],
            json!(["uid"])
        );

        // the small objects around events: no notifications ever, and the participant identities are the account's addresses
        let r = one(json!([["CalendarEventNotification/query", {"accountId": acc, "sort": [{"property": "created", "isAscending": true}], "limit": 50}, "n1"], ["CalendarEventNotification/get", {"accountId": acc, "ids": ["n1"]}, "n2"],
            ["CalendarEventNotification/set", {"accountId": acc, "destroy": ["n1"]}, "n3"], ["ParticipantIdentity/get", {"accountId": acc}, "pi"], ["ParticipantIdentity/set", {"accountId": acc, "onSuccessSetIsDefault": "x"}, "pi2"]])).await;
        assert_eq!(
            (
                r[0][1]["ids"].clone(),
                r[1][1]["notFound"].clone(),
                r[2][1]["notDestroyed"]["n1"]["type"].clone()
            ),
            (json!([]), json!(["n1"]), json!("notFound"))
        );
        let pi = r[3][1]["list"].as_array().unwrap();
        assert_eq!(pi.len(), 2); // bob@ and the team@ alias
        assert!(
            pi.iter()
                .any(|i| i["sendTo"]["imip"] == "mailto:bob@example.com" && i["isDefault"] == true)
                && pi
                    .iter()
                    .any(|i| i["sendTo"]["imip"] == "mailto:team@example.com")
        );
        assert_eq!(r[4][0], "ParticipantIdentity/set");

        // deleting: a calendar with events needs the flag, and events kept elsewhere survive; events can be destroyed one by one
        let r = one(json!([["Calendar/set", {"accountId": acc, "destroy": [home.clone(), work.clone(), "cnope"]}, "d"]])).await;
        let d = &r[0][1];
        assert_eq!(
            (
                d["notDestroyed"][&home]["type"].clone(),
                d["notDestroyed"][&work]["type"].clone(),
                d["notDestroyed"]["cnope"]["type"].clone()
            ),
            (
                json!("forbidden"),
                json!("calendarHasEvent"),
                json!("notFound")
            )
        );
        let r = one(json!([["Calendar/set", {"accountId": acc, "onSuccessSetIsDefault": work}, "d1"],
            ["Calendar/set", {"accountId": acc, "destroy": [home.clone()], "onDestroyRemoveEvents": true}, "d2"],
            ["CalendarEvent/get", {"accountId": acc, "ids": [ev_party, ev_summer, ev_day, ev_task], "properties": ["title"]}, "g"]])).await;
        assert_eq!(
            (
                r[0][1]["updated"].clone(),
                r[0][1]["updated"].is_null(),
                r[1][0].clone(),
                r[1][1]["updated"][&work]["isDefault"].clone(),
                r[1][1]["updated"][&home]["isDefault"].clone()
            ),
            (
                Value::Null,
                true,
                json!("Calendar/set"),
                json!(true),
                json!(false)
            )
        );
        assert_eq!(r[2][1]["destroyed"], json!([home]));
        assert_eq!(r[3][1]["notFound"].as_array().unwrap().len(), 2); // the party and the task lived only in the deleted calendar
        assert_eq!(r[3][1]["list"].as_array().unwrap().len(), 2); // the summer lunch moved to Work and the holiday was there
        let r = one(json!([["CalendarEvent/set", {"accountId": acc, "destroy": [ev_day.clone(), ev_day.clone(), "vzzz"]}, "x"], ["CalendarEvent/changes", {"accountId": acc, "sinceState": "0"}, "c"], ["Calendar/changes", {"accountId": acc, "sinceState": "0"}, "c2"],
            ["CalendarEvent/queryChanges", {"accountId": acc, "sinceQueryState": "1"}, "qc"]])).await;
        assert_eq!(
            (
                r[0][1]["destroyed"].clone(),
                r[0][1]["notDestroyed"][&ev_day]["type"].clone()
            ),
            (json!([ev_day]), json!("notFound"))
        );
        assert!(
            !r[1][1]["created"]
                .as_array()
                .unwrap()
                .contains(&json!(ev_party))
                && r[1][1]["created"]
                    .as_array()
                    .unwrap()
                    .contains(&json!(ev_summer))
        ); // created then deleted nets out
        assert!(
            r[2][1]["created"]
                .as_array()
                .unwrap()
                .contains(&json!(work))
                && !r[2][1]["created"]
                    .as_array()
                    .unwrap()
                    .contains(&json!(home))
        );
        assert_eq!(r[3][1]["type"], "cannotCalculateChanges");
        let names: Vec<&str> = crate::jmap_events::states(&store, a)
            .keys()
            .copied()
            .collect();
        assert!(names.contains(&"Calendar") && names.contains(&"CalendarEvent"));

        // another user sees none of it and cannot reach it
        let eve = |calls: Value| {
            let (app, t) = (app.clone(), eve_tok.clone());
            async move { rpc(&app, &t, calls).await }
        };
        let r = eve(json!([["Calendar/get", {"accountId": eve_acc, "ids": null}, "g"], ["CalendarEvent/get", {"accountId": eve_acc, "ids": [ev_week]}, "g2"], ["CalendarEvent/query", {"accountId": eve_acc, "filter": {"text": "standup"}}, "q"],
            ["CalendarEvent/set", {"accountId": eve_acc, "update": {ev_week.clone(): {"title": "hijack"}}, "destroy": [ev_week.clone()], "create": {"x": {"calendarIds": {work.clone(): true}, "start": "2026-03-01T10:00:00"}}}, "u"],
            ["Calendar/set", {"accountId": eve_acc, "update": {work.clone(): {"name": "mine"}}, "destroy": [work.clone()]}, "c"]])).await;
        assert_eq!(r[0][1]["list"].as_array().unwrap().len(), 1);
        assert_ne!(r[0][1]["list"][0]["id"], json!(work));
        assert_eq!(
            (r[1][1]["notFound"].clone(), r[2][1]["ids"].clone()),
            (json!([ev_week]), json!([]))
        );
        let set = &r[3][1];
        assert_eq!(
            (
                set["notUpdated"][&ev_week]["type"].clone(),
                set["notDestroyed"][&ev_week]["type"].clone(),
                set["notCreated"]["x"]["properties"].clone()
            ),
            (json!("notFound"), json!("notFound"), json!(["calendarIds"]))
        );
        assert_eq!(
            (
                r[4][1]["notUpdated"][&work]["type"].clone(),
                r[4][1]["notDestroyed"][&work]["type"].clone()
            ),
            (json!("notFound"), json!("notFound"))
        );
        assert_eq!(rpc(&app, &tok, json!([["CalendarEvent/get", {"accountId": acc, "ids": [ev_week], "properties": ["title"]}, "g"]])).await[0][1]["list"][0]["title"], "Standup"); // untouched
    }

    /// Bulwark's pattern for the unsupported answer to its synthetic-id probe: /synthetic ids?\b.*\bnot (?:yet )?supported/i
    fn regex_like_synthetic(s: &str) -> bool {
        let l = s.to_lowercase();
        l.find("synthetic id").is_some_and(|i| {
            l[i..].contains("not supported") || l[i..].contains("not yet supported")
        })
    }

    #[tokio::test]
    async fn files_over_jmap() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path()).unwrap());
        let (a, b) = (
            store.create_account("bob@example.com").unwrap(),
            store.create_account("eve@example.com").unwrap(),
        );
        let (tok, eve_tok) = (
            store.create_token(a).unwrap(),
            store.create_token(b).unwrap(),
        );
        let mut small = Jmap::new(store.clone(), "https://mail.test", Default::default());
        small.max_upload = 2000;
        let app = router(small);
        let (acc, eve_acc) = (account_id(a), account_id(b));
        let one = |calls: Value| {
            let (app, tok) = (app.clone(), tok.clone());
            async move { rpc(&app, &tok, calls).await }
        };
        let eve = |calls: Value| {
            let (app, t) = (app.clone(), eve_tok.clone());
            async move { rpc(&app, &t, calls).await }
        };
        let upload = |who: String, whom: String, text: &'static str, ty: &'static str| {
            let app = app.clone();
            async move {
                let (st, _, body) = send(
                    &app,
                    Some(&who),
                    Request::post(format!("/jmap/upload/{whom}"))
                        .header("content-type", ty)
                        .body(Body::from(text))
                        .unwrap(),
                )
                .await;
                (
                    st,
                    serde_json::from_slice::<Value>(&body).unwrap_or(Value::Null)["blobId"]
                        .as_str()
                        .unwrap_or("")
                        .to_string(),
                )
            }
        };

        // the session advertises the capability with the naming rules Bulwark reads, and the configured upload limit
        let (_, _, body) = send(
            &app,
            Some(&tok),
            Request::get("/jmap/session").body(Body::empty()).unwrap(),
        )
        .await;
        let s: Value = serde_json::from_slice(&body).unwrap();
        let cap = &s["accounts"][&acc]["accountCapabilities"]["urn:ietf:params:jmap:filenode"];
        assert_eq!(
            (
                cap["maxSizeFileNodeName"].clone(),
                cap["maxFileNodeDepth"].clone(),
                cap["forbiddenNameChars"].clone()
            ),
            (json!(255), json!(32), json!("/\\"))
        );
        assert!(
            cap["forbiddenNodeNames"]
                .as_array()
                .unwrap()
                .contains(&json!("con"))
                && cap.get("supportedNodeTypes").is_none()
        );
        assert_eq!(
            (
                s["primaryAccounts"]["urn:ietf:params:jmap:filenode"].clone(),
                s["capabilities"]["urn:ietf:params:jmap:core"]["maxSizeUpload"].clone()
            ),
            (json!(acc), json!(2000))
        );

        // uploads obey the configured limit, and only their own account may use the blob afterwards
        let (st, big) = upload(
            tok.clone(),
            acc.clone(),
            Box::leak("x".repeat(2500).into_boxed_str()),
            "text/plain",
        )
        .await;
        assert_eq!((st, big.as_str()), (StatusCode::PAYLOAD_TOO_LARGE, ""));
        let (st, hello) = upload(tok.clone(), acc.clone(), "hello files", "text/plain").await;
        assert_eq!(st, StatusCode::CREATED);
        let (_, second) = upload(
            tok.clone(),
            acc.clone(),
            "second version, longer",
            "text/markdown",
        )
        .await;

        // folders and files: both create shapes, the media type from the upload when none is given
        let r = one(json!([["FileNode/set", {"accountId": acc, "create": {"d": {"name": "Docs"}, "m": {"@type": "Directory", "name": "Music"}}}, "s"]])).await;
        let (docs, music) = (
            r[0][1]["created"]["d"]["id"].as_str().unwrap().to_string(),
            r[0][1]["created"]["m"]["id"].as_str().unwrap().to_string(),
        );
        let r = one(json!([["FileNode/set", {"accountId": acc, "create": {
            "f": {"name": "a.txt", "parentId": docs, "blobId": hello, "type": "text/plain"}, "g": {"name": "b.md", "parentId": docs, "blobId": second},
            "h": {"@type": "File", "mediaType": "text/x-notes", "name": "c.notes", "blobId": hello}}}, "s"]])).await;
        let c = &r[0][1]["created"];
        let (fa, fb, fc) = (
            c["f"]["id"].as_str().unwrap().to_string(),
            c["g"]["id"].as_str().unwrap().to_string(),
            c["h"]["id"].as_str().unwrap().to_string(),
        );
        assert_eq!(
            (
                c["f"]["size"].clone(),
                c["g"]["type"].clone(),
                c["h"]["type"].clone()
            ),
            (json!(11), json!("text/markdown"), json!("text/x-notes"))
        );
        let r = one(json!([["FileNode/get", {"accountId": acc, "ids": [docs, fa, "fnope"]}, "g"]]))
            .await;
        let (d, f) = (&r[0][1]["list"][0], &r[0][1]["list"][1]);
        assert_eq!(
            (
                d["nodeType"].clone(),
                d["@type"].clone(),
                d["blobId"].clone(),
                d["type"].clone(),
                d["parentId"].clone()
            ),
            (
                json!("directory"),
                json!("Directory"),
                Value::Null,
                Value::Null,
                Value::Null
            )
        );
        assert_eq!(
            (
                f["nodeType"].clone(),
                f["parentId"].clone(),
                f["blobId"].clone(),
                f["mediaType"].clone(),
                f["name"].clone()
            ),
            (
                json!("file"),
                json!(docs),
                json!(hello),
                json!("text/plain"),
                json!("a.txt")
            )
        );
        assert!(
            f["created"].is_string()
                && f["modified"].is_string()
                && f["shareWith"].is_null()
                && f["myRights"]["mayModifyContent"] == true
                && d["myRights"]["mayAddChildren"] == true
        );
        assert_eq!(r[0][1]["notFound"], json!(["fnope"]));

        // names: the rules from the capability are enforced, with the property named
        let long = "n".repeat(300);
        let bad: Vec<(&str, Value)> = vec![
            ("dots", json!("..")),
            ("empty", json!("")),
            ("slash", json!("a/b")),
            ("back", json!("a\\b")),
            ("long", json!(long)),
            ("con", json!("CON")),
            ("conx", json!("con.txt")),
            ("nul", json!("NUL.tar.gz")),
            ("ctl", json!("a\u{7}b")),
        ];
        let create: serde_json::Map<String, Value> = bad
            .iter()
            .map(|(k, n)| (k.to_string(), json!({"name": n})))
            .chain([
                ("noname".to_string(), json!({})),
                (
                    "noparent".to_string(),
                    json!({"name": "x", "parentId": "fzzz"}),
                ),
                (
                    "fileparent".to_string(),
                    json!({"name": "x", "parentId": fa}),
                ),
                (
                    "noblob".to_string(),
                    json!({"name": "x", "blobId": "bdeadbeef"}),
                ),
                (
                    "filetype".to_string(),
                    json!({"name": "x", "@type": "File"}),
                ),
                (
                    "dirblob".to_string(),
                    json!({"name": "x", "@type": "Directory", "blobId": hello}),
                ),
                (
                    "share".to_string(),
                    json!({"name": "x", "shareWith/u1": {"mayRead": true}}),
                ),
                ("odd".to_string(), json!({"name": "x", "colour": "red"})),
                (
                    "badtype".to_string(),
                    json!({"name": "x", "blobId": hello, "type": "nonsense"}),
                ),
                (
                    "dup".to_string(),
                    json!({"name": "A.TXT", "parentId": docs, "blobId": hello}),
                ),
            ])
            .collect();
        let r = one(json!([["FileNode/set", {"accountId": acc, "create": create}, "s"]])).await;
        let nc = &r[0][1]["notCreated"];
        for (k, p) in [
            ("dots", "name"),
            ("empty", "name"),
            ("slash", "name"),
            ("back", "name"),
            ("long", "name"),
            ("con", "name"),
            ("conx", "name"),
            ("nul", "name"),
            ("ctl", "name"),
            ("noname", "name"),
            ("noparent", "parentId"),
            ("fileparent", "parentId"),
            ("filetype", "blobId"),
            ("dirblob", "blobId"),
            ("share", "shareWith"),
            ("odd", "colour"),
            ("badtype", "type"),
            ("dup", "name"),
        ] {
            assert_eq!(nc[k]["properties"], json!([p]), "{k}: {}", nc[k]);
        }
        assert_eq!(nc["noblob"]["type"], "blobNotFound");
        assert!(
            nc["dup"]["description"]
                .as_str()
                .unwrap()
                .to_lowercase()
                .contains("already exists")
        ); // Bulwark retries on this wording
        // the same name with onExists=rename gets a number, as often as needed, before the extension
        let r = one(json!([["FileNode/set", {"accountId": acc, "onExists": "rename", "create": {"x": {"name": "a.txt", "parentId": docs, "blobId": hello}}}, "s"],
            ["FileNode/set", {"accountId": acc, "onExists": "rename", "create": {"y": {"name": "A.txt", "parentId": docs, "blobId": hello}, "z": {"name": "Docs"}}}, "s2"]])).await;
        assert_eq!(
            (
                r[0][1]["created"]["x"]["name"].clone(),
                r[1][1]["created"]["y"]["name"].clone(),
                r[1][1]["created"]["z"]["name"].clone()
            ),
            (json!("a (1).txt"), json!("A (2).txt"), json!("Docs (1)"))
        );

        // queries: by folder (null = the root), name, type, with sorting, paging and the total
        let ids = |r: &Value| -> Vec<String> {
            r["ids"]
                .as_array()
                .unwrap()
                .iter()
                .map(|i| i.as_str().unwrap().to_string())
                .collect()
        };
        let r = one(json!([
            ["FileNode/query", {"accountId": acc, "filter": {"parentId": null}, "sort": [{"property": "name"}]}, "q0"],
            ["FileNode/query", {"accountId": acc, "filter": {"parentId": docs}, "sort": [{"property": "name"}]}, "q1"],
            ["FileNode/query", {"accountId": acc, "filter": {"name": "B.MD"}}, "q2"],
            ["FileNode/query", {"accountId": acc, "filter": {"type": "text/markdown"}}, "q3"],
            ["FileNode/query", {"accountId": acc, "filter": {"hasBlobId": false}}, "q4"],
            ["FileNode/query", {"accountId": acc, "filter": {"parentId": docs}, "sort": [{"property": "size", "isAscending": false}], "limit": 2, "position": 1, "calculateTotal": true}, "q5"],
            ["FileNode/query", {"accountId": acc, "filter": {"operator": "NOT", "conditions": [{"hasBlobId": false}]}}, "q6"],
            ["FileNode/query", {"accountId": acc, "filter": {"colour": 1}}, "q7"], ["FileNode/query", {"accountId": acc, "sort": [{"property": "colour"}]}, "q8"], ["FileNode/query", {"accountId": acc, "filter": {}}, "q9"]])).await;
        assert_eq!(ids(&r[0][1]).len(), 4); // Docs, Docs (1), Music, and c.notes, which was created without a parent
        assert_eq!(ids(&r[1][1]).len(), 4); // a.txt, a (1).txt, A (2).txt, b.md
        assert_eq!(
            (ids(&r[2][1]), ids(&r[3][1])),
            ([fb.clone()].to_vec(), [fb.clone()].to_vec())
        );
        assert_eq!(ids(&r[4][1]).len(), 3); // the folders: Docs, Music, Docs (1)
        assert_eq!(
            (
                ids(&r[5][1]).len(),
                r[5][1]["total"].clone(),
                r[5][1]["position"].clone()
            ),
            (2, json!(4), json!(1))
        );
        assert_eq!(ids(&r[6][1]).len(), 5);
        assert_eq!(
            (
                r[7][1]["type"].clone(),
                r[8][1]["type"].clone(),
                ids(&r[9][1]).len()
            ),
            (json!("unsupportedFilter"), json!("unsupportedSort"), 8)
        );

        // the stored file can be downloaded with the normal download URL
        let (st, _, bytes) = send(
            &app,
            Some(&tok),
            Request::get(format!("/jmap/download/{acc}/{hello}/a.txt"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(
            (st, String::from_utf8(bytes).unwrap()),
            (StatusCode::OK, "hello files".to_string())
        );

        // update: rename, move, replace content (modified: null stamps it), media type; conflicts and nonsense are refused
        let r = one(json!([
            ["FileNode/set", {"accountId": acc, "update": {fa.clone(): {"name": "renamed.txt"}, fc.clone(): {"parentId": music}}}, "u1"],
            ["FileNode/set", {"accountId": acc, "update": {fb.clone(): {"blobId": hello, "modified": null}}}, "u2"],
            ["FileNode/set", {"accountId": acc, "update": {fb.clone(): {"type": "text/plain"}, docs.clone(): {"blobId": hello}, music.clone(): {"type": "text/plain"}}}, "u3"],
            ["FileNode/get", {"accountId": acc, "ids": [fa, fc, fb], "properties": ["name", "parentId", "size", "type", "blobId"]}, "g"]])).await;
        assert_eq!(
            (
                r[0][1]["updated"][&fa]["name"].clone(),
                r[0][1]["updated"][&fc].clone()
            ),
            (json!("renamed.txt"), Value::Null)
        );
        assert_eq!(
            (
                r[1][1]["updated"][&fb]["size"].clone(),
                r[1][1]["updated"][&fb]["modified"].is_string()
            ),
            (json!(11), true)
        );
        assert_eq!(
            (
                r[2][1]["updated"][&fb].clone(),
                r[2][1]["notUpdated"][&docs]["properties"].clone(),
                r[2][1]["notUpdated"][&music]["properties"].clone()
            ),
            (Value::Null, json!(["blobId"]), json!(["type"]))
        );
        assert_eq!(
            (
                r[3][1]["list"][0]["name"].clone(),
                r[3][1]["list"][1]["parentId"].clone(),
                r[3][1]["list"][2]["type"].clone(),
                r[3][1]["list"][2]["blobId"].clone()
            ),
            (
                json!("renamed.txt"),
                json!(music),
                json!("text/plain"),
                json!(hello)
            )
        );
        let r = one(json!([
            ["FileNode/set", {"accountId": acc, "update": {fa.clone(): {"name": "B.md"}}}, "c1"],
            ["FileNode/set", {"accountId": acc, "onExists": "rename", "update": {fa.clone(): {"name": "B.md"}}}, "c2"],
            ["FileNode/set", {"accountId": acc, "update": {docs.clone(): {"parentId": docs}, "fnope": {"name": "x"}, fb.clone(): {"parentId": fa}, fa.clone(): {"colour": 1, "name": ""}}}, "c3"]])).await;
        assert_eq!(r[0][1]["notUpdated"][&fa]["properties"], json!(["name"]));
        assert_eq!(r[1][1]["updated"][&fa]["name"], "B (1).md");
        assert_eq!(
            (
                r[2][1]["notUpdated"][&docs]["properties"].clone(),
                r[2][1]["notUpdated"]["fnope"]["type"].clone(),
                r[2][1]["notUpdated"][&fb]["properties"].clone()
            ),
            (json!(["parentId"]), json!("notFound"), json!(["parentId"]))
        );
        // a folder cannot be moved below itself, however deep
        let r = one(json!([["FileNode/set", {"accountId": acc, "create": {"sub": {"name": "Sub", "parentId": docs}}}, "s"]])).await;
        let sub = r[0][1]["created"]["sub"]["id"]
            .as_str()
            .unwrap()
            .to_string();
        let r = one(json!([["FileNode/set", {"accountId": acc, "update": {docs.clone(): {"parentId": sub}}}, "m"]])).await;
        assert!(
            r[0][1]["notUpdated"][&docs]["description"]
                .as_str()
                .unwrap()
                .contains("itself")
        );

        // depth: 32 levels are allowed, the next is refused with a message about depth (Bulwark shows it as "too deep")
        let mut parent = Value::Null;
        for level in 1..=32 {
            let r = one(json!([["FileNode/set", {"accountId": acc, "create": {"n": {"name": format!("L{level}"), "parentId": parent}}}, "s"]])).await;
            parent = r[0][1]["created"]["n"]["id"].clone();
            assert!(parent.is_string(), "level {level}: {}", r[0][1]);
        }
        let r = one(json!([["FileNode/set", {"accountId": acc, "create": {"n": {"name": "L33", "parentId": parent}}}, "s"]])).await;
        assert_eq!(
            r[0][1]["notCreated"]["n"]["properties"],
            json!(["parentId"])
        );
        assert!(
            r[0][1]["notCreated"]["n"]["description"]
                .as_str()
                .unwrap()
                .contains("depth")
        );
        let r = one(json!([["FileNode/set", {"accountId": acc, "update": {docs.clone(): {"parentId": parent}}}, "m"]])).await;
        assert!(
            r[0][1]["notUpdated"][&docs]["description"]
                .as_str()
                .unwrap()
                .contains("depth")
        ); // Docs has Sub below it: two more levels

        // quota counts files with mail; an upload that would pass the limit is refused
        store.set_quota("bob@example.com", Some(30)).unwrap();
        let r = one(json!([["Quota/get", {"accountId": acc, "ids": null}, "q"], ["FileNode/set", {"accountId": acc, "create": {"q": {"name": "q.txt", "blobId": second}}}, "s"]])).await;
        assert!(r[0][1]["list"][0]["used"].as_u64().unwrap() >= 11 * 4); // every file counts, however many nodes share one blob
        assert_eq!(r[1][1]["notCreated"]["q"]["type"], "overQuota");
        store.set_quota("bob@example.com", None).unwrap();

        // deleting: a folder with content needs the flag, and takes everything below it with it
        let r = one(json!([["FileNode/set", {"accountId": acc, "destroy": [docs.clone(), "fnope"]}, "d"],
            ["FileNode/set", {"accountId": acc, "onDestroyRemoveChildren": true, "destroy": [docs.clone()]}, "d2"],
            ["FileNode/get", {"accountId": acc, "ids": [docs, sub, fb, fc], "properties": ["name"]}, "g"],
            ["FileNode/set", {"accountId": acc, "destroy": [fc.clone()]}, "d3"], ["FileNode/changes", {"accountId": acc, "sinceState": "0"}, "c"], ["FileNode/queryChanges", {"accountId": acc, "sinceQueryState": "1"}, "qc"]])).await;
        assert_eq!(
            (
                r[0][1]["notDestroyed"][&docs]["type"].clone(),
                r[0][1]["notDestroyed"]["fnope"]["type"].clone()
            ),
            (json!("nodeHasChildren"), json!("notFound"))
        );
        assert_eq!(r[1][1]["destroyed"], json!([docs]));
        assert_eq!(
            (
                r[2][1]["notFound"].as_array().unwrap().len(),
                r[2][1]["list"].as_array().unwrap().len()
            ),
            (3, 1)
        ); // only the file moved to Music survives
        assert_eq!(r[3][1]["destroyed"], json!([fc]));
        assert!(
            !r[4][1]["destroyed"]
                .as_array()
                .unwrap()
                .contains(&json!(docs))
                && r[4][1]["created"]
                    .as_array()
                    .unwrap()
                    .contains(&json!(music))
        ); // created and gone nets out
        assert_eq!(r[5][1]["type"], "cannotCalculateChanges");

        // another user sees none of it, cannot use our blobs or folders, and cannot touch our nodes
        let (_, mine) = upload(eve_tok.clone(), eve_acc.clone(), "eve's own", "text/plain").await;
        let r = eve(json!([["FileNode/get", {"accountId": eve_acc, "ids": null}, "g"], ["FileNode/get", {"accountId": eve_acc, "ids": [music]}, "g2"], ["FileNode/query", {"accountId": eve_acc, "filter": {"parentId": music}}, "q"],
            ["FileNode/set", {"accountId": eve_acc, "create": {"b": {"name": "stolen.txt", "blobId": hello}, "p": {"name": "x", "parentId": music}, "ok": {"name": "mine.txt", "blobId": mine}},
                "update": {music.clone(): {"name": "hijack"}}, "destroy": [music.clone()]}, "s"]])).await;
        assert_eq!(
            (
                r[0][1]["list"].clone(),
                r[1][1]["notFound"].clone(),
                r[2][1]["ids"].clone()
            ),
            (json!([]), json!([music]), json!([]))
        );
        let set = &r[3][1];
        assert_eq!(
            (
                set["notCreated"]["b"]["type"].clone(),
                set["notCreated"]["p"]["properties"].clone(),
                set["created"]["ok"]["name"].clone()
            ),
            (
                json!("blobNotFound"),
                json!(["parentId"]),
                json!("mine.txt")
            )
        );
        assert_eq!(
            (
                set["notUpdated"][&music]["type"].clone(),
                set["notDestroyed"][&music]["type"].clone()
            ),
            (json!("notFound"), json!("notFound"))
        );
        let (st, _, _) = send(
            &app,
            Some(&eve_tok),
            Request::get(format!("/jmap/download/{eve_acc}/{hello}/a.txt"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND); // eve cannot download our blob through her own account either
        assert_eq!(one(json!([["FileNode/get", {"accountId": acc, "ids": [music], "properties": ["name"]}, "g"]])).await[0][1]["list"][0]["name"], "Music"); // untouched
        // regression: a name whose extension leaves no room for " (1)" must still get a number, and must not hang (this ran under the store's lock)
        let timed = |calls: Value| {
            let one = &one;
            async move {
                tokio::time::timeout(std::time::Duration::from_secs(5), one(calls))
                    .await
                    .expect("renaming a long name hung")
            }
        };
        let long_ext = format!("a.{}", "x".repeat(253)); // 255 bytes: the whole name, extension included
        let wide = format!("{}.txt", "é".repeat(125)); // 254 bytes of two-byte characters
        for name in [long_ext.clone(), wide.clone(), "é".repeat(127)] {
            let create = |cid: &str| json!({"accountId": acc, "onExists": "rename", "create": {cid: {"name": name, "parentId": music, "blobId": hello}}});
            let r = timed(json!([
                ["FileNode/set", create("1"), "s"],
                ["FileNode/set", create("2"), "s2"],
                ["FileNode/set", create("3"), "s3"]
            ]))
            .await;
            let names: Vec<&str> = [(&r[0][1], "1"), (&r[1][1], "2"), (&r[2][1], "3")]
                .iter()
                .map(|(x, k)| {
                    x["created"][*k]["name"]
                        .as_str()
                        .expect("a number was found for the name")
                })
                .collect();
            assert_eq!(names[0], name);
            assert!(
                names.iter().all(|n| n.len() <= 255 && !n.is_empty())
                    && names[1] != names[0]
                    && names[2] != names[1]
                    && names[2] != names[0],
                "{names:?}"
            );
            assert!(
                names[1].contains("(1)") && names[2].contains("(2)"),
                "{names:?}"
            );
        }

        // regression: the quota is judged against everything written so far in the same call, not just what was stored before it
        let used = store.used_bytes(a).unwrap();
        store.set_quota("bob@example.com", Some(used + 20)).unwrap(); // room for one 11-byte file, not two
        let r = one(json!([["FileNode/set", {"accountId": acc, "create": {"p": {"name": "p.txt", "blobId": hello}, "q": {"name": "q.txt", "blobId": hello}}}, "s"]])).await;
        assert_eq!(
            (
                r[0][1]["created"].as_object().unwrap().len(),
                r[0][1]["notCreated"].as_object().unwrap().len()
            ),
            (1, 1)
        );
        assert_eq!(
            r[0][1]["notCreated"]
                .as_object()
                .unwrap()
                .values()
                .next()
                .unwrap()["type"],
            "overQuota"
        );
        store.set_quota("bob@example.com", None).unwrap();

        // regression: maxObjectsInSet is enforced for every /set method, and exactly the limit is still fine
        let many: serde_json::Map<String, Value> = (0..501)
            .map(|i| (format!("c{i}"), json!({"name": format!("bulk{i}")})))
            .collect();
        let (acc_v, one_ref) = (acc.clone(), &one);
        let r = one_ref(json!([["FileNode/set", {"accountId": acc_v, "create": many}, "f"], ["Email/set", {"accountId": acc_v, "destroy": (0..501).map(|i| format!("e{i}")).collect::<Vec<_>>()}, "e"],
            ["ContactCard/set", {"accountId": acc_v, "update": (0..300).map(|i| (format!("k{i}"), json!({}))).collect::<serde_json::Map<_, _>>(), "destroy": (0..201).map(|i| format!("k{i}")).collect::<Vec<_>>()}, "c"],
            ["Mailbox/set", {"accountId": acc_v, "create": {"ok": {"name": "within the limit"}}}, "m"]])).await;
        for i in 0..3 {
            assert_eq!(
                (r[i][0].clone(), r[i][1]["type"].clone()),
                (json!("error"), json!("requestTooLarge")),
                "call {i}: {}",
                r[i][1]
            );
        }
        assert_eq!(r[3][0], "Mailbox/set"); // a small call is untouched
        let exact: serde_json::Map<String, Value> = (0..500)
            .map(|i| (format!("c{i}"), json!({"name": format!("bulk{i}")})))
            .collect();
        let r =
            one_ref(json!([["FileNode/set", {"accountId": acc_v, "create": exact}, "f"]])).await;
        assert_eq!(r[0][1]["created"].as_object().unwrap().len(), 500);
        let names: Vec<&str> = crate::jmap_events::states(&store, a)
            .keys()
            .copied()
            .collect();
        assert!(names.contains(&"FileNode"));
    }

    #[tokio::test]
    async fn contacts_over_jmap() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path()).unwrap());
        let (a, b) = (
            store.create_account("bob@example.com").unwrap(),
            store.create_account("eve@example.com").unwrap(),
        );
        let (tok, eve_tok) = (
            store.create_token(a).unwrap(),
            store.create_token(b).unwrap(),
        );
        let app = router(Jmap::new(
            store.clone(),
            "https://mail.test",
            Default::default(),
        ));
        let (acc, eve_acc) = (account_id(a), account_id(b));
        let one = |calls: Value| {
            let (app, tok) = (app.clone(), tok.clone());
            async move { rpc(&app, &tok, calls).await }
        };

        // the session names the capability and the account it applies to
        let (_, _, body) = send(
            &app,
            Some(&tok),
            Request::get("/jmap/session").body(Body::empty()).unwrap(),
        )
        .await;
        let s: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            s["primaryAccounts"]["urn:ietf:params:jmap:contacts"],
            acc.as_str()
        );
        assert_eq!(
            s["accounts"][&acc]["accountCapabilities"]["urn:ietf:params:jmap:contacts"]["mayCreateAddressBook"],
            true
        );

        // every account starts with a default address book that cannot be deleted
        let r = one(json!([["AddressBook/get", {"accountId": acc, "ids": null}, "g"]])).await;
        let books = r[0][1]["list"].as_array().unwrap();
        assert_eq!(books.len(), 1);
        let personal = books[0]["id"].as_str().unwrap().to_string();
        assert_eq!(
            (
                books[0]["name"].clone(),
                books[0]["isDefault"].clone(),
                books[0]["myRights"]["mayDelete"].clone(),
                books[0]["shareWith"].clone()
            ),
            (
                json!("Personal Address Book"),
                json!(true),
                json!(false),
                Value::Null
            )
        );

        // creating, renaming and refusing what is not supported (default via set, sharing)
        let r = one(json!([["AddressBook/set", {"accountId": acc, "create": {
            "w": {"name": "Work", "description": "colleagues", "sortOrder": 5, "color": "#336699"}, "t": {"name": "Trusted Senders"},
            "noname": {"name": " "}, "def": {"name": "x", "isDefault": true}, "share": {"name": "s", "shareWith/u1": {"mayRead": true}}, "odd": {"name": "e", "foo": 1}}}, "s"]])).await;
        let set = &r[0][1];
        let (work, trusted) = (
            set["created"]["w"]["id"].as_str().unwrap().to_string(),
            set["created"]["t"]["id"].as_str().unwrap().to_string(),
        );
        for (k, p) in [
            ("noname", "name"),
            ("def", "isDefault"),
            ("share", "shareWith"),
            ("odd", "foo"),
        ] {
            assert_eq!(set["notCreated"][k]["properties"], json!([p]), "{k}");
        }
        let r = one(json!([["AddressBook/set", {"accountId": acc, "update": {work.clone(): {"name": "Work contacts", "description": null, "color": null, "sortOrder": 1, "isSubscribed": true},
            personal.clone(): {"isDefault": false}, trusted.clone(): {"shareWith/u1": null}, "rnope": {"name": "q"}}}, "u"],
            ["AddressBook/get", {"accountId": acc, "ids": [work], "properties": ["name", "description", "sortOrder", "isDefault"]}, "g"]])).await;
        assert_eq!(r[0][1]["updated"][&work], Value::Null);
        assert_eq!(
            r[0][1]["notUpdated"][&personal]["properties"],
            json!(["isDefault"])
        );
        assert_eq!(
            r[0][1]["notUpdated"][&trusted]["properties"],
            json!(["shareWith"])
        );
        assert_eq!(r[0][1]["notUpdated"]["rnope"]["type"], "notFound");
        assert_eq!(
            r[1][1]["list"][0],
            json!({"id": work, "name": "Work contacts", "description": null, "sortOrder": 1, "isDefault": false})
        );

        // cards: valid ones are stored with their server properties; invalid ones are named
        let ann = json!({"addressBookIds": {personal.clone(): true}, "uid": "urn:uuid:ann", "name": {"full": "Ann Lee", "components": [{"kind": "given", "value": "Ann"}, {"kind": "surname", "value": "Lee"}]},
            "emails": {"e1": {"address": "ann@example.com"}}, "phones": {"p1": {"number": "+1 555 0100"}}, "organizations": {"o1": {"name": "Acme Corp"}},
            "notes": {"n1": {"note": "met at the conference"}}, "keywords": {"friends": true}});
        let r = one(json!([["ContactCard/set", {"accountId": acc, "create": {
            "ann": ann,
            "bob": {"addressBookIds": {work.clone(): true}, "name": {"full": "Bob Stone", "components": [{"kind": "given", "value": "Bob"}, {"kind": "surname", "value": "Stone"}]},
                "emails": {"e1": {"address": "bob@acme.test"}}, "organizations": {"o1": {"name": "Acme Corp"}}, "x-vendor:flag": 7},
            "grp": {"addressBookIds": {personal.clone(): true}, "kind": "group", "name": {"full": "Friends"}, "members": {"urn:uuid:ann": true}},
            "nobook": {"name": {"full": "x"}}, "nosuch": {"addressBookIds": {"rzzz": true}}, "empty": {"addressBookIds": {}}, "off": {"addressBookIds": {personal.clone(): false}},
            "dup": {"addressBookIds": {personal.clone(): true}, "uid": "urn:uuid:ann"}, "kind": {"addressBookIds": {personal.clone(): true}, "kind": "alien"},
            "emails": {"addressBookIds": {personal.clone(): true}, "emails": [{"address": "x"}]}, "keywords": {"addressBookIds": {personal.clone(): true}, "keywords": {"a": false}}}}, "s"]])).await;
        let set = &r[0][1];
        let (ann_id, bob_id, grp_id) = (
            set["created"]["ann"]["id"].as_str().unwrap().to_string(),
            set["created"]["bob"]["id"].as_str().unwrap().to_string(),
            set["created"]["grp"]["id"].as_str().unwrap().to_string(),
        );
        assert_eq!(set["created"]["ann"]["uid"], "urn:uuid:ann");
        assert!(
            set["created"]["bob"]["uid"]
                .as_str()
                .unwrap()
                .starts_with("urn:uuid:")
                && set["created"]["bob"]["uid"].as_str().unwrap().len() == 45,
            "{}",
            set["created"]["bob"]["uid"]
        );
        for (k, p) in [
            ("nobook", "addressBookIds"),
            ("nosuch", "addressBookIds"),
            ("empty", "addressBookIds"),
            ("off", "addressBookIds"),
            ("dup", "uid"),
            ("kind", "kind"),
            ("emails", "emails"),
            ("keywords", "keywords"),
        ] {
            assert_eq!(
                set["notCreated"][k]["properties"],
                json!([p]),
                "{k}: {}",
                set["notCreated"][k]
            );
        }
        let r = one(json!([["ContactCard/get", {"accountId": acc, "ids": [ann_id, "knope"]}, "g"], ["ContactCard/get", {"accountId": acc, "ids": [bob_id], "properties": ["name", "uid", "x-vendor:flag", "addressBookIds"]}, "g2"]])).await;
        let got = &r[0][1]["list"][0];
        assert_eq!(
            (
                got["@type"].clone(),
                got["version"].clone(),
                got["uid"].clone(),
                got["addressBookIds"].clone(),
                got["emails"].clone()
            ),
            (
                json!("Card"),
                json!("1.0"),
                json!("urn:uuid:ann"),
                json!({personal.clone(): true}),
                json!({"e1": {"address": "ann@example.com"}})
            )
        );
        assert!(
            got["created"].is_string()
                && got["updated"].is_string()
                && got["keywords"] == json!({"friends": true})
        );
        assert_eq!(r[0][1]["notFound"], json!(["knope"]));
        assert_eq!(r[1][1]["list"][0]["x-vendor:flag"], 7); // properties this server does not know are kept
        assert_eq!(r[1][1]["list"][0].as_object().unwrap().len(), 5); // id and the four asked for

        // queries
        let q = |filter: Value| {
            let (acc, one) = (acc.clone(), &one);
            let f = filter.clone();
            async move {
                let r =
                    one(json!([["ContactCard/query", {"accountId": acc, "filter": f}, "q"]])).await;
                let mut ids: Vec<String> = r[0][1]["ids"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
                    .iter()
                    .map(|i| i.as_str().unwrap().to_string())
                    .collect();
                ids.sort();
                ids
            }
        };
        let sorted = |v: &[&String]| {
            let mut x: Vec<String> = v.iter().map(|s| s.to_string()).collect();
            x.sort();
            x
        };
        assert_eq!(
            q(json!({"inAddressBook": personal})).await,
            sorted(&[&ann_id, &grp_id])
        );
        assert_eq!(q(json!({"inAddressBook": work})).await, [bob_id.clone()]);
        assert_eq!(
            q(json!({"text": "ACME"})).await,
            sorted(&[&ann_id, &bob_id])
        );
        assert_eq!(q(json!({"text": "conference"})).await, [ann_id.clone()]);
        assert_eq!(
            q(json!({"text": "friends"})).await,
            sorted(&[&ann_id, &grp_id])
        ); // a keyword and a name
        assert_eq!(
            (
                q(json!({"name": "lee"})).await,
                q(json!({"email": "@acme"})).await,
                q(json!({"phone": "555"})).await
            ),
            (
                [ann_id.clone()].to_vec(),
                [bob_id.clone()].to_vec(),
                [ann_id.clone()].to_vec()
            )
        );
        assert_eq!(
            q(json!({"organization": "acme corp"})).await,
            sorted(&[&ann_id, &bob_id])
        );
        assert_eq!(
            (
                q(json!({"name/given": "bo"})).await,
                q(json!({"name/surname": "LEE"})).await
            ),
            ([bob_id.clone()].to_vec(), [ann_id.clone()].to_vec())
        );
        assert_eq!(
            (
                q(json!({"kind": "group"})).await,
                q(json!({"hasMember": "urn:uuid:ann"})).await,
                q(json!({"uid": "urn:uuid:ann"})).await
            ),
            (
                [grp_id.clone()].to_vec(),
                [grp_id.clone()].to_vec(),
                [ann_id.clone()].to_vec()
            )
        );
        assert_eq!(
            q(json!({"operator": "NOT", "conditions": [{"organization": "acme"}]})).await,
            [grp_id.clone()]
        );
        assert_eq!(
            q(json!({"operator": "OR", "conditions": [{"email": "ann@"}, {"kind": "group"}]}))
                .await,
            sorted(&[&ann_id, &grp_id])
        );
        assert_eq!(q(json!({"operator": "AND", "conditions": [{"text": "acme"}, {"inAddressBook": work}]})).await, [bob_id.clone()]);
        assert_eq!(q(json!({"text": "100%"})).await, Vec::<String>::new()); // wildcards in the text are just characters
        assert_eq!(q(json!({"text": "_"})).await, Vec::<String>::new());
        let r = one(json!([["ContactCard/query", {"accountId": acc, "sort": [{"property": "name/surname"}]}, "q"], ["ContactCard/query", {"accountId": acc, "sort": [{"property": "name/surname", "isAscending": false}]}, "q2"],
            ["ContactCard/query", {"accountId": acc, "sort": [{"property": "created"}], "position": 1, "limit": 1}, "q3"],
            ["ContactCard/query", {"accountId": acc, "filter": {"bogus": 1}}, "q4"], ["ContactCard/query", {"accountId": acc, "sort": [{"property": "bogus"}]}, "q5"]])).await;
        assert_eq!(r[0][1]["ids"], json!([grp_id, ann_id, bob_id])); // no surname sorts first
        assert_eq!(r[1][1]["ids"], json!([bob_id, ann_id, grp_id]));
        assert_eq!(
            (
                r[2][1]["ids"].as_array().unwrap().len(),
                r[2][1]["total"].clone(),
                r[2][1]["position"].clone()
            ),
            (1, json!(3), json!(1))
        );
        assert_eq!(
            (r[3][1]["type"].clone(), r[4][1]["type"].clone()),
            (json!("unsupportedFilter"), json!("unsupportedSort"))
        );

        // updates: whole-property replacement (what Bulwark sends), JSON-pointer patches, moving between books, and the immutable properties
        let r = one(json!([["ContactCard/set", {"accountId": acc, "update": {ann_id.clone(): {"emails": {"e1": {"address": "ann@new.test"}}, "notes": null}}}, "u"],
            ["ContactCard/get", {"accountId": acc, "ids": [ann_id], "properties": ["emails", "notes", "name", "created", "updated"]}, "g"]])).await;
        assert!(
            r[0][1]["updated"][&ann_id]["updated"].is_string()
                && r[0][1]["oldState"] != r[0][1]["newState"]
        );
        assert_eq!(
            (
                r[1][1]["list"][0]["emails"].clone(),
                r[1][1]["list"][0].get("notes").is_none(),
                r[1][1]["list"][0]["name"]["full"].clone()
            ),
            (
                json!({"e1": {"address": "ann@new.test"}}),
                true,
                json!("Ann Lee")
            )
        );
        assert_eq!(
            (
                q(json!({"email": "new.test"})).await,
                q(json!({"email": "example.com"})).await,
                q(json!({"text": "conference"})).await
            ),
            ([ann_id.clone()].to_vec(), vec![], vec![])
        );
        let r = one(json!([["ContactCard/set", {"accountId": acc, "update": {ann_id.clone(): {"emails/e1/address": "a2@new.test", "phones/p2": {"number": "1"}, "name/full": "Ann M Lee", format!("addressBookIds/{work}"): true}}}, "u"],
            ["ContactCard/get", {"accountId": acc, "ids": [ann_id], "properties": ["emails", "phones", "name", "addressBookIds"]}, "g"]])).await;
        let got = &r[1][1]["list"][0];
        assert_eq!(
            (
                got["emails"]["e1"]["address"].clone(),
                got["phones"].as_object().unwrap().len(),
                got["name"]["full"].clone(),
                got["addressBookIds"].as_object().unwrap().len()
            ),
            (json!("a2@new.test"), 2, json!("Ann M Lee"), 2)
        );
        let r = one(json!([["ContactCard/set", {"accountId": acc, "update": {ann_id.clone(): {format!("addressBookIds/{personal}"): null}}}, "u1"],
            ["ContactCard/set", {"accountId": acc, "update": {ann_id.clone(): {format!("addressBookIds/{work}"): null}}}, "u2"],
            ["ContactCard/set", {"accountId": acc, "update": {ann_id.clone(): {"uid": "urn:uuid:changed"}, bob_id.clone(): {"id": "kzzz"}, grp_id.clone(): {"nosuch/x": 1}, "knope": {"name": {}}}}, "u3"],
            ["ContactCard/set", {"accountId": acc, "update": {ann_id.clone(): {"emails": [1]}, bob_id.clone(): {"uid": "urn:uuid:ann"}}}, "u4"],
            ["ContactCard/set", {"accountId": acc, "update": {ann_id.clone(): {"uid": "urn:uuid:ann", "kind": "individual"}}}, "u5"]])).await;
        assert_eq!(r[0][1]["updated"][&ann_id].as_object().is_some(), true); // out of the personal book, still in work
        assert_eq!(
            r[1][1]["notUpdated"][&ann_id]["properties"],
            json!(["addressBookIds"])
        ); // never in no book at all
        assert_eq!(r[2][1]["notUpdated"][&ann_id]["properties"], json!(["uid"]));
        assert_eq!(r[2][1]["notUpdated"][&bob_id]["properties"], json!(["id"]));
        assert_eq!(r[2][1]["notUpdated"][&grp_id]["type"], "invalidPatch");
        assert_eq!(r[2][1]["notUpdated"]["knope"]["type"], "notFound");
        assert_eq!(
            r[3][1]["notUpdated"][&ann_id]["properties"],
            json!(["emails"])
        );
        assert_eq!(r[4][1]["updated"][&ann_id].as_object().is_some(), true); // echoing the unchanged uid is fine

        // address books: the default stays, a book with cards needs the flag, and cards kept elsewhere survive; the default can be moved
        let r = one(json!([["AddressBook/set", {"accountId": acc, "destroy": [personal.clone(), work.clone(), "rnope"]}, "d"]])).await;
        let d = &r[0][1];
        assert_eq!(
            (
                d["notDestroyed"][&personal]["type"].clone(),
                d["notDestroyed"][&work]["type"].clone(),
                d["notDestroyed"]["rnope"]["type"].clone()
            ),
            (
                json!("forbidden"),
                json!("addressBookHasContents"),
                json!("notFound")
            )
        );
        let r = one(
            json!([["AddressBook/set", {"accountId": acc, "onSuccessSetIsDefault": work}, "d"]]),
        )
        .await;
        assert_eq!(
            (
                r[1][0].clone(),
                r[1][1]["updated"][&work]["isDefault"].clone(),
                r[1][1]["updated"][&personal]["isDefault"].clone()
            ),
            (json!("AddressBook/set"), json!(true), json!(false))
        );
        let r = one(json!([["AddressBook/set", {"accountId": acc, "destroy": [personal.clone()], "onDestroyRemoveContents": true}, "d"],
            ["ContactCard/get", {"accountId": acc, "ids": [ann_id, bob_id, grp_id], "properties": ["name"]}, "g"]])).await;
        assert_eq!(r[0][1]["destroyed"], json!([personal]));
        assert_eq!(r[1][1]["notFound"], json!([grp_id])); // it lived only there
        assert_eq!(r[1][1]["list"].as_array().unwrap().len(), 2);

        // deleting cards, and the change log and states
        let r = one(json!([["ContactCard/set", {"accountId": acc, "destroy": [bob_id.clone(), bob_id.clone()]}, "d"],
            ["ContactCard/changes", {"accountId": acc, "sinceState": "0"}, "c"], ["AddressBook/changes", {"accountId": acc, "sinceState": "0"}, "c2"],
            ["ContactCard/queryChanges", {"accountId": acc, "sinceQueryState": "1"}, "qc"]])).await;
        assert_eq!(r[0][1]["destroyed"], json!([bob_id]));
        assert_eq!(r[0][1]["notDestroyed"][&bob_id]["type"], "notFound"); // the second copy of the id
        assert_eq!(
            (r[1][1]["created"].clone(), r[1][1]["destroyed"].clone()),
            (json!([ann_id]), json!([]))
        ); // created and deleted in between nets out
        assert!(
            r[2][1]["created"]
                .as_array()
                .unwrap()
                .contains(&json!(work))
                && !r[2][1]["created"]
                    .as_array()
                    .unwrap()
                    .contains(&json!(personal))
        );
        assert_eq!(r[3][1]["type"], "cannotCalculateChanges");
        let names: Vec<&str> = crate::jmap_events::states(&store, a)
            .keys()
            .copied()
            .collect();
        assert!(names.contains(&"ContactCard") && names.contains(&"AddressBook"));

        // another user sees none of it and cannot reach it
        let eve = |calls: Value| {
            let (app, t) = (app.clone(), eve_tok.clone());
            async move { rpc(&app, &t, calls).await }
        };
        let r = eve(json!([["AddressBook/get", {"accountId": eve_acc, "ids": null}, "g"], ["ContactCard/get", {"accountId": eve_acc, "ids": [ann_id]}, "g2"],
            ["ContactCard/query", {"accountId": eve_acc, "filter": {"text": "acme"}}, "q"], ["ContactCard/set", {"accountId": eve_acc, "update": {ann_id.clone(): {"name": {"full": "hijack"}}}, "destroy": [ann_id.clone()]}, "u"],
            ["ContactCard/set", {"accountId": eve_acc, "create": {"x": {"addressBookIds": {work.clone(): true}}}}, "c"], ["AddressBook/set", {"accountId": eve_acc, "update": {work.clone(): {"name": "mine"}}, "destroy": [work.clone()]}, "b"]])).await;
        assert_eq!(r[0][1]["list"].as_array().unwrap().len(), 1);
        assert_ne!(r[0][1]["list"][0]["id"], json!(work)); // her own default book, not ours
        assert_eq!(r[1][1]["notFound"], json!([ann_id]));
        assert_eq!(r[2][1]["ids"], json!([]));
        assert_eq!(
            (
                r[3][1]["notUpdated"][&ann_id]["type"].clone(),
                r[3][1]["notDestroyed"][&ann_id]["type"].clone()
            ),
            (json!("notFound"), json!("notFound"))
        );
        assert_eq!(
            r[4][1]["notCreated"]["x"]["properties"],
            json!(["addressBookIds"])
        ); // our book id means nothing to her
        assert_eq!(
            (
                r[5][1]["notUpdated"][&work]["type"].clone(),
                r[5][1]["notDestroyed"][&work]["type"].clone()
            ),
            (json!("notFound"), json!("notFound"))
        );
        assert_eq!(
            rpc(
                &app,
                &tok,
                json!([["ContactCard/get", {"accountId": acc, "ids": [ann_id]}, "g"]])
            )
            .await[0][1]["list"]
                .as_array()
                .unwrap()
                .len(),
            1
        ); // untouched
    }

    #[tokio::test]
    async fn event_source_reports_changes_only_for_its_own_account() {
        use futures_util::StreamExt;
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path()).unwrap());
        let (a, b) = (
            store.create_account("bob@example.com").unwrap(),
            store.create_account("eve@example.com").unwrap(),
        );
        let (tok, eve_tok) = (
            store.create_token(a).unwrap(),
            store.create_token(b).unwrap(),
        );
        let deliver = |acct: u32| {
            let inbox = store.mailbox_by_role(acct, "inbox").unwrap().unwrap().id;
            mail::deliver(
                &store,
                mail::Delivery {
                    acct,
                    raw: RAW.as_bytes(),
                    mailbox_ids: vec![inbox],
                    received_at: 1_762_848_000,
                    spam_score: None,
                    keywords: vec![],
                    new_mail: false,
                    dedupe: None,
                },
            )
            .unwrap();
        };
        let app = router(Jmap::new(
            store.clone(),
            "https://mail.test",
            Default::default(),
        ));
        let open = |token: Option<&str>, query: &str| {
            let mut r = Request::get(format!("/jmap/eventsource/?{query}"));
            if let Some(t) = token {
                r = r.header("authorization", format!("Bearer {t}"));
            }
            let app = app.clone();
            async move { app.oneshot(r.body(Body::empty()).unwrap()).await.unwrap() }
        };
        // None = nothing arrived in time, Some(None) = the stream ended, Some(Some(text)) = one chunk
        async fn frame(
            body: &mut (impl futures_util::Stream<Item = Result<Bytes, axum::Error>> + Unpin),
            ms: u64,
        ) -> Option<Option<String>> {
            tokio::time::timeout(std::time::Duration::from_millis(ms), body.next())
                .await
                .ok()
                .map(|c| c.map(|c| String::from_utf8_lossy(&c.unwrap()).into_owned()))
        }

        assert_eq!(
            open(None, "types=*").await.status(),
            StatusCode::UNAUTHORIZED
        );
        let (_, _, body) = send(
            &app,
            Some(&tok),
            Request::get("/jmap/session").body(Body::empty()).unwrap(),
        )
        .await;
        let s: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            s["eventSourceUrl"],
            "https://mail.test/jmap/eventsource/?types={types}&closeafter={closeafter}&ping={ping}"
        );

        // a delivery to bob is announced to bob's stream, with the new states of what changed
        let r = open(Some(&tok), "types=*").await;
        assert_eq!(r.headers()[header::CONTENT_TYPE], "text/event-stream");
        let mut all = r.into_body().into_data_stream();
        let mut only_submissions = open(Some(&tok), "types=EmailSubmission")
            .await
            .into_body()
            .into_data_stream();
        let mut once = open(Some(&tok), "types=Email&closeafter=state")
            .await
            .into_body()
            .into_data_stream();
        deliver(a);
        let got = frame(&mut all, 3000).await.unwrap().unwrap();
        assert!(
            got.starts_with("event: state\n")
                && got.contains("\"@type\":\"StateChange\"")
                && got.contains(&format!("\"{}\":{{", account_id(a))),
            "{got}"
        );
        assert!(
            got.contains("\"Email\":\"1\"")
                && got.contains("\"Mailbox\"")
                && got.contains("\"Thread\""),
            "{got}"
        );
        // a type nothing touched stays quiet; closeafter=state ends the stream after its one event
        assert_eq!(frame(&mut only_submissions, 300).await, None);
        assert!(
            frame(&mut once, 3000)
                .await
                .unwrap()
                .unwrap()
                .contains("\"Email\"")
        );
        assert_eq!(frame(&mut once, 3000).await, Some(None));

        // another account's mail does not reach bob's stream, but reaches its owner's
        let mut eves = open(Some(&eve_tok), "types=*")
            .await
            .into_body()
            .into_data_stream();
        deliver(b);
        assert!(
            frame(&mut eves, 3000)
                .await
                .unwrap()
                .unwrap()
                .contains(&account_id(b))
        );
        assert_eq!(frame(&mut all, 300).await, None);

        // pings arrive on schedule even while other accounts are busy
        let mut ping = open(Some(&tok), "ping=1")
            .await
            .into_body()
            .into_data_stream();
        let busy = tokio::spawn({
            let store = store.clone();
            async move {
                for _ in 0..8 {
                    let inbox = store.mailbox_by_role(b, "inbox").unwrap().unwrap().id;
                    mail::deliver(
                        &store,
                        mail::Delivery {
                            acct: b,
                            raw: RAW.as_bytes(),
                            mailbox_ids: vec![inbox],
                            received_at: 1_762_848_000,
                            spam_score: None,
                            keywords: vec![],
                            new_mail: false,
                            dedupe: None,
                        },
                    )
                    .unwrap();
                    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                }
            }
        });
        let got = frame(&mut ping, 2500).await.unwrap().unwrap();
        assert!(
            got.starts_with("event: ping\n") && got.contains("\"interval\":1"),
            "{got}"
        );
        busy.await.unwrap();

        // limits: 2 streams per account and 3 in all; one account cannot crowd out another, and a closed stream frees its place
        let mut small = Jmap::new(store.clone(), "https://mail.test", Default::default());
        (small.sse_cap, small.sse_cap_per_account) = (3, 2);
        let capped = router(small);
        let open_as = |t: &str| {
            capped.clone().oneshot(
                Request::get("/jmap/eventsource/")
                    .header("authorization", format!("Bearer {t}"))
                    .body(Body::empty())
                    .unwrap(),
            )
        };
        let (x, y) = (open_as(&tok).await.unwrap(), open_as(&tok).await.unwrap());
        assert_eq!((x.status(), y.status()), (StatusCode::OK, StatusCode::OK));
        let refused = open_as(&tok).await.unwrap();
        assert_eq!(
            (
                refused.status(),
                refused.headers()[header::RETRY_AFTER].to_str().unwrap()
            ),
            (StatusCode::SERVICE_UNAVAILABLE, "30")
        );
        let other = open_as(&eve_tok).await.unwrap(); // bob is at his limit, eve is not
        assert_eq!(other.status(), StatusCode::OK);
        assert_eq!(
            open_as(&eve_tok).await.unwrap().status(),
            StatusCode::SERVICE_UNAVAILABLE
        ); // the server-wide cap (3) is the backstop
        drop(x);
        assert_eq!(open_as(&tok).await.unwrap().status(), StatusCode::OK); // bob's slot came back
        drop((y, other));
        assert_eq!(
            (
                open_as(&eve_tok).await.unwrap().status(),
                open_as(&eve_tok).await.unwrap().status()
            ),
            (StatusCode::OK, StatusCode::OK)
        ); // dropping releases both counters
    }

    #[tokio::test]
    async fn full_text_search_covers_the_whole_body_and_follows_deletes() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path()).unwrap());
        let a = store.create_account("bob@example.com").unwrap();
        let tok = store.create_token(a).unwrap();
        let inbox = store.mailbox_by_role(a, "inbox").unwrap().unwrap().id;
        let put = |raw: String| {
            format!(
                "e{:x}",
                mail::deliver(
                    &store,
                    mail::Delivery {
                        acct: a,
                        raw: raw.as_bytes(),
                        mailbox_ids: vec![inbox],
                        received_at: 1_762_848_000,
                        spam_score: None,
                        keywords: vec![],
                        new_mail: false,
                        dedupe: None
                    }
                )
                .unwrap()
                .unwrap()
            )
        };
        // the word is far past the 255-character preview
        let deep = put(format!(
            "From: a@x.org\r\nTo: bob@example.com\r\nSubject: Quarterly report\r\n\r\n{}zebra crossing ahead\r\n",
            "lorem ipsum ".repeat(50)
        ));
        let cafe = put("From: =?utf-8?Q?Zo=C3=AB?= <zoe@bakery.example>\r\nTo: bob@example.com\r\nSubject: =?utf-8?Q?Caf=C3=A9_menu?=\r\n\r\ncroissants & coffee\r\n".into());
        let html = put("From: a@x.org\r\nTo: bob@example.com\r\nSubject: Billing\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p>Invoice <b>7741</b> attached</p>\r\n".into());
        let app = router(Jmap::new(
            store.clone(),
            "https://mail.test",
            Default::default(),
        ));
        let acc = account_id(a);
        let find = |f: Value| {
            let (app, tok, acc) = (app.clone(), tok.clone(), acc.clone());
            async move {
                let r = rpc(&app, &tok, json!([["Email/query", {"accountId": acc, "filter": f, "sort": [{"property": "subject"}]}, "q"]])).await;
                assert_eq!(r[0][0], "Email/query", "{}", r[0][1]);
                let mut ids: Vec<String> = r[0][1]["ids"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|i| i.as_str().unwrap().to_string())
                    .collect();
                ids.sort();
                ids
            }
        };
        let sorted = |mut v: Vec<&String>| {
            v.sort();
            v.into_iter().cloned().collect::<Vec<_>>()
        };

        // another account holding the same words: neither sees the other's mail, on the plain, AND and NOT paths
        let eve = store.create_account("eve@example.com").unwrap();
        let eve_tok = store.create_token(eve).unwrap();
        let eve_inbox = store.mailbox_by_role(eve, "inbox").unwrap().unwrap().id;
        let eve_mail = format!("e{:x}", mail::deliver(&store, mail::Delivery { acct: eve, raw: b"From: a@x.org\r\nTo: eve@example.com\r\nSubject: Zebra facts\r\n\r\nzebra stripes and a secret\r\n", mailbox_ids: vec![eve_inbox], received_at: 1_762_848_000, spam_score: None, keywords: vec![], new_mail: false, dedupe: None }).unwrap().unwrap());
        let eve_find = |f: Value| {
            let (app, tok, acc) = (app.clone(), eve_tok.clone(), account_id(eve));
            async move {
                rpc(
                    &app,
                    &tok,
                    json!([["Email/query", {"accountId": acc, "filter": f}, "q"]]),
                )
                .await[0][1]["ids"]
                    .clone()
            }
        };
        assert_eq!(find(json!({"text": "zebra"})).await, [deep.clone()]);
        assert_eq!(eve_find(json!({"text": "zebra"})).await, json!([eve_mail]));
        assert_eq!(
            eve_find(
                json!({"operator": "AND", "conditions": [{"text": "zebra"}, {"text": "secret"}]})
            )
            .await,
            json!([eve_mail])
        );
        assert_eq!(
            eve_find(json!({"operator": "NOT", "conditions": [{"text": "secret"}]})).await,
            json!([])
        );
        assert_eq!(
            eve_find(
                json!({"operator": "OR", "conditions": [{"text": "quarterly"}, {"text": "cafe"}]})
            )
            .await,
            json!([])
        ); // bob's words find nothing of eve's
        assert_eq!(find(json!({"text": "secret"})).await, Vec::<String>::new());

        // words anywhere in the body, as prefixes, all of them required
        assert_eq!(find(json!({"text": "zebra"})).await, [deep.clone()]);
        assert_eq!(find(json!({"text": "zebr cross"})).await, [deep.clone()]);
        assert_eq!(
            find(json!({"text": "zebra giraffe"})).await,
            Vec::<String>::new()
        );
        assert_eq!(find(json!({"text": "quart report"})).await, [deep.clone()]);
        // accents are ignored, people are searchable, HTML is searched as text and its tags are not
        assert_eq!(find(json!({"text": "cafe"})).await, [cafe.clone()]);
        assert_eq!(find(json!({"text": "zoe bakery"})).await, [cafe.clone()]);
        assert_eq!(find(json!({"text": "invoice 7741"})).await, [html.clone()]);
        assert_eq!(find(json!({"text": "strong"})).await, Vec::<String>::new());
        // body and subject filters stay in their own column
        assert_eq!(
            (
                find(json!({"subject": "zebra"})).await,
                find(json!({"body": "report"})).await
            ),
            (vec![], vec![])
        );
        assert_eq!(
            (
                find(json!({"subject": "report"})).await,
                find(json!({"body": "zebra"})).await
            ),
            ([deep.clone()].to_vec(), [deep.clone()].to_vec())
        );
        assert_eq!(
            find(json!({"operator": "NOT", "conditions": [{"text": "zebra"}]})).await,
            sorted(vec![&cafe, &html])
        );
        // query text cannot become query syntax; punctuation alone falls back to a plain scan
        for hostile in [
            "x\" OR \"y",
            "NEAR(a b)",
            "a AND",
            "*",
            "-zebra",
            "body:zebra",
            "(",
            "\"",
        ] {
            find(json!({"text": hostile})).await;
        }
        assert_eq!(find(json!({"text": "-zebra"})).await, [deep.clone()]); // the minus is just punctuation
        assert_eq!(find(json!({"text": "&"})).await, [cafe.clone()]);

        // the snippet comes from the whole body: the match is shown with lead-in, cut with ellipses
        let r = rpc(&app, &tok, json!([["SearchSnippet/get", {"accountId": acc, "filter": {"text": "zebra"}, "emailIds": [deep]}, "s"]])).await;
        let preview = r[0][1]["list"][0]["preview"].as_str().unwrap();
        assert!(
            preview.starts_with('…') && preview.contains("<mark>zebra</mark> crossing ahead"),
            "{preview}"
        );
        assert!(preview.chars().count() < 300);

        // deleting a message removes it from the index; a lost index is rebuilt from the stored mail
        let r = rpc(
            &app,
            &tok,
            json!([["Email/set", {"accountId": acc, "destroy": [deep]}, "d"]]),
        )
        .await;
        assert_eq!(r[0][1]["destroyed"], json!([deep]));
        assert_eq!(find(json!({"text": "zebra"})).await, Vec::<String>::new());
        store
            .read(|c| Ok(c.execute("INSERT INTO email_fts(email_fts) VALUES('delete-all')", [])?))
            .unwrap();
        assert_eq!(find(json!({"text": "cafe"})).await, Vec::<String>::new());
        assert_eq!(store.reindex_search().unwrap(), 3); // every account's remaining mail
        assert_eq!(find(json!({"text": "cafe"})).await, [cafe]);
        assert_eq!(eve_find(json!({"text": "zebra"})).await, json!([eve_mail])); // the rebuilt index still keeps accounts apart
        assert_eq!(find(json!({"text": "zebra"})).await, Vec::<String>::new());
    }

    #[tokio::test]
    async fn search_snippets_highlight_what_the_search_matched() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path()).unwrap());
        let a = store.create_account("bob@example.com").unwrap();
        let tok = store.create_token(a).unwrap();
        let inbox = store.mailbox_by_role(a, "inbox").unwrap().unwrap().id;
        let put = |raw: &str| {
            mail::deliver(
                &store,
                mail::Delivery {
                    acct: a,
                    raw: raw.as_bytes(),
                    mailbox_ids: vec![inbox],
                    received_at: 1_762_848_000,
                    spam_score: None,
                    keywords: vec![],
                    new_mail: false,
                    dedupe: None,
                },
            )
            .unwrap()
            .unwrap()
        };
        let hit = put(
            "From: a@x.org\r\nTo: bob@example.com\r\nSubject: Quarterly <b>report</b> for Q3\r\n\r\nThe REPORT is attached. Nothing else & more.\r\n",
        );
        let miss = put(
            "From: a@x.org\r\nTo: bob@example.com\r\nSubject: Lunch\r\n\r\nSee you at noon.\r\n",
        );
        let app = router(Jmap::new(
            store.clone(),
            "https://mail.test",
            Default::default(),
        ));
        let acc = account_id(a);
        let (hit, miss) = (format!("e{hit:x}"), format!("e{miss:x}"));
        let snip = |filter: Value| {
            rpc(
                &app,
                &tok,
                json!([["SearchSnippet/get", {"accountId": acc, "filter": filter, "emailIds": [hit, miss, "e999"]}, "s"]]),
            )
        };

        // matches are marked in subject and preview, case-insensitively, with the rest HTML-escaped; no match is null
        let r = snip(json!({"text": "report"})).await;
        let list = &r[0][1]["list"];
        assert_eq!(
            list[0]["subject"],
            "Quarterly &lt;b&gt;<mark>report</mark>&lt;/b&gt; for Q3"
        );
        assert_eq!(
            list[0]["preview"],
            "The <mark>REPORT</mark> is attached. Nothing else &amp; more."
        );
        assert_eq!(
            (
                list[1]["emailId"].clone(),
                list[1]["subject"].clone(),
                list[1]["preview"].clone()
            ),
            (json!(miss), Value::Null, Value::Null)
        );
        assert_eq!(r[0][1]["notFound"], json!(["e999"]));

        // overlapping terms merge into one mark; terms under NOT are not highlighted; subject-only and body-only filters
        let r = snip(json!({"operator": "AND", "conditions": [{"text": "rep"}, {"text": "report"}, {"operator": "NOT", "conditions": [{"text": "attached"}]}]})).await;
        assert_eq!(
            r[0][1]["list"][0]["preview"],
            "The <mark>REPORT</mark> is attached. Nothing else &amp; more."
        );
        let r = snip(json!({"subject": "q3"})).await;
        assert_eq!(
            (
                r[0][1]["list"][0]["subject"]
                    .as_str()
                    .unwrap()
                    .contains("<mark>Q3</mark>"),
                r[0][1]["list"][0]["preview"].clone()
            ),
            (true, Value::Null).into()
        );
        let r = snip(Value::Null).await; // no filter: nothing to highlight
        assert_eq!(r[0][1]["list"][0]["subject"], Value::Null);
    }

    #[tokio::test]
    async fn identity_names_and_signatures_and_quota_over_jmap() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path()).unwrap());
        let a = store.create_account("bob@example.com").unwrap();
        store
            .set_alias("team@example.com", &["bob@example.com".into()])
            .unwrap();
        let tok = store.create_token(a).unwrap();
        let inbox = store.mailbox_by_role(a, "inbox").unwrap().unwrap().id;
        let app = router(Jmap::new(
            store.clone(),
            "https://mail.test",
            Default::default(),
        ));
        let acc = account_id(a);
        let (_, _, body) = send(
            &app,
            Some(&tok),
            Request::get("/jmap/session").body(Body::empty()).unwrap(),
        )
        .await;
        let s: Value = serde_json::from_slice(&body).unwrap();
        assert!(
            s["accounts"][&acc]["accountCapabilities"]["urn:ietf:params:jmap:quota"].is_object()
        );

        let r = rpc(
            &app,
            &tok,
            json!([["Identity/get", {"accountId": acc, "ids": null}, "g"]]),
        )
        .await;
        let list = r[0][1]["list"].as_array().unwrap().clone();
        let (own, alias) = (
            list.iter()
                .find(|i| i["email"] == "bob@example.com")
                .unwrap()["id"]
                .as_str()
                .unwrap()
                .to_string(),
            list.iter()
                .find(|i| i["email"] == "team@example.com")
                .unwrap()["id"]
                .as_str()
                .unwrap()
                .to_string(),
        );
        let state0 = r[0][1]["state"].as_str().unwrap().to_string();

        // a display name and signature on one identity; the other is untouched and the state moves
        let r = rpc(&app, &tok, json!([
            ["Identity/set", {"accountId": acc, "ifInState": state0, "update": {own.clone(): {"name": "Bob B", "textSignature": "-- Bob", "htmlSignature": "<p>Bob</p>", "replyTo": null}}}, "s"],
            ["Identity/get", {"accountId": acc, "ids": null, "properties": ["name", "email", "textSignature"]}, "g"],
        ])).await;
        assert_eq!(r[0][1]["updated"][&own], Value::Null);
        assert_ne!(r[0][1]["newState"], json!(state0));
        let got = r[1][1]["list"].as_array().unwrap();
        assert_eq!(
            got.iter().find(|i| i["id"] == own.as_str()).unwrap(),
            &json!({"id": own, "name": "Bob B", "email": "bob@example.com", "textSignature": "-- Bob"})
        );
        assert_eq!(
            got.iter().find(|i| i["id"] == alias.as_str()).unwrap()["name"],
            ""
        );

        // refused: a stale state, new or removed identities, address changes, oversize names, unknown ids
        let r = rpc(&app, &tok, json!([
            ["Identity/set", {"accountId": acc, "ifInState": state0, "update": {}}, "stale"],
            ["Identity/set", {"accountId": acc, "create": {"n": {"email": "evil@example.com"}}, "destroy": [alias.clone()],
                "update": {own.clone(): {"email": "evil@example.com"}, alias.clone(): {"name": "x".repeat(300)}, "inope": {"name": "y"}}}, "bad"],
        ])).await;
        assert_eq!(r[0][1]["type"], "stateMismatch");
        let bad = &r[1][1];
        assert_eq!(
            (
                bad["notCreated"]["n"]["type"].clone(),
                bad["notDestroyed"][&alias]["type"].clone()
            ),
            (json!("forbidden"), json!("forbidden"))
        );
        assert_eq!(bad["notUpdated"][&own]["properties"], json!(["email"]));
        assert_eq!(bad["notUpdated"][&alias]["properties"], json!(["name"]));
        assert_eq!(bad["notUpdated"]["inope"]["type"], "notFound");

        // quota: no object while unlimited; with a limit it reports the bytes the account holds
        let r = rpc(
            &app,
            &tok,
            json!([["Quota/get", {"accountId": acc, "ids": null}, "q"]]),
        )
        .await;
        assert_eq!(r[0][1]["list"], json!([]));
        let m = mail::deliver(
            &store,
            mail::Delivery {
                acct: a,
                raw: RAW.as_bytes(),
                mailbox_ids: vec![inbox],
                received_at: 1_762_848_000,
                spam_score: None,
                keywords: vec![],
                new_mail: false,
                dedupe: None,
            },
        )
        .unwrap()
        .unwrap();
        let size = mail::email(&store, a, m).unwrap().unwrap().size as u64;
        store.set_quota("bob@example.com", Some(1 << 20)).unwrap();
        let r = rpc(
            &app,
            &tok,
            json!([["Quota/get", {"accountId": acc, "ids": ["storage", "other"]}, "q"]]),
        )
        .await;
        let q = &r[0][1]["list"][0];
        assert_eq!(
            (
                q["used"].clone(),
                q["hardLimit"].clone(),
                q["resourceType"].clone(),
                q["types"].clone()
            ),
            (
                json!(size),
                json!(1 << 20),
                json!("octets"),
                json!(["Mail"])
            )
        );
        assert_eq!(r[0][1]["notFound"], json!(["other"]));
        store.set_quota("bob@example.com", None).unwrap();
        assert_eq!(
            rpc(
                &app,
                &tok,
                json!([["Quota/get", {"accountId": acc, "ids": null}, "q"]])
            )
            .await[0][1]["list"],
            json!([])
        );
    }

    #[tokio::test]
    async fn vacation_response_over_jmap() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path()).unwrap());
        let a = store.create_account("bob@example.com").unwrap();
        let tok = store.create_token(a).unwrap();
        let app = router(Jmap::new(
            store.clone(),
            "https://mail.test",
            Default::default(),
        ));
        let acc = account_id(a);
        let (_, _, body) = send(
            &app,
            Some(&tok),
            Request::get("/jmap/session").body(Body::empty()).unwrap(),
        )
        .await;
        let s: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            s["primaryAccounts"]["urn:ietf:params:jmap:vacationresponse"],
            acc.as_str()
        );

        let r = rpc(&app, &tok, json!([
            ["VacationResponse/get", {"accountId": acc, "ids": null}, "g"],
            ["VacationResponse/set", {"accountId": acc, "update": {"singleton": {"isEnabled": true, "fromDate": "2026-12-24T00:00:00Z", "subject": "Away", "textBody": "Back soon", "htmlBody": "<p>Back soon</p>"}}}, "s"],
            ["VacationResponse/get", {"accountId": acc, "ids": ["singleton", "nope"], "properties": ["isEnabled", "fromDate"]}, "g2"],
        ])).await;
        assert_eq!(r[0][1]["list"][0]["isEnabled"], false); // a fresh account has the object, switched off
        assert_eq!(r[1][1]["updated"]["singleton"], Value::Null);
        assert_ne!(r[1][1]["oldState"], r[1][1]["newState"]);
        assert_eq!(
            r[2][1]["list"],
            json!([{"id": "singleton", "isEnabled": true, "fromDate": "2026-12-24T00:00:00Z"}])
        );
        assert_eq!(r[2][1]["notFound"], json!(["nope"]));
    }

    #[tokio::test]
    async fn result_references_cannot_amplify_a_request() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path()).unwrap());
        let tok = store
            .create_token(store.create_account("bob@example.com").unwrap())
            .unwrap();
        let app = router(Jmap::new(store, "https://mail.test", Default::default()));
        let r = |id: &str| json!({"#y": {"resultOf": "e0", "name": "Core/echo", "path": "/x"}, "id": id});
        let r = rpc(
            &app,
            &tok,
            json!([
                ["Core/echo", {"x": "a".repeat(600_000)}, "e0"],
                ["Core/echo", r("1"), "e1"], // 600 KB fits in the 1 MiB budget
                ["Core/echo", r("2"), "e2"], // second copy does not
                ["Core/echo", r("3"), "e3"],
            ]),
        )
        .await;
        let ty = |i: usize| r[i][1]["type"].as_str().map(String::from);
        assert_eq!(
            (r[1][0].as_str(), ty(2), ty(3)),
            (
                Some("Core/echo"),
                Some("requestTooLarge".into()),
                Some("requestTooLarge".into())
            )
        );
    }

    #[tokio::test]
    async fn basic_auth_works_and_locks_out_guessing() {
        use base64::{Engine, engine::general_purpose::STANDARD as B64};
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path()).unwrap());
        store.create_account("bob@example.com").unwrap();
        store
            .set_password("bob@example.com", "correct horse")
            .unwrap();
        store.create_account("cat@example.com").unwrap();
        store
            .set_password("cat@example.com", "other secret")
            .unwrap();
        let app = router(Jmap::new(store, "https://mail.test", Default::default()));
        let session = |user_pw: &str| {
            Request::get("/jmap/session")
                .header("authorization", format!("Basic {}", B64.encode(user_pw)))
                .body(Body::empty())
                .unwrap()
        };
        let (st, _, body) = send(&app, None, session("Bob@Example.com:correct horse")).await;
        assert_eq!(
            (
                st,
                serde_json::from_slice::<Value>(&body).unwrap()["username"].as_str()
            ),
            (StatusCode::OK, Some("bob@example.com"))
        );
        let (st, h, _) = send(&app, None, session("bob@example.com:wrong")).await;
        // Basic is accepted but never advertised: a challenge makes browsers cache credentials and replay them cross-site.
        assert_eq!(
            (
                st,
                h["www-authenticate"].to_str().unwrap().contains("Basic")
            ),
            (StatusCode::UNAUTHORIZED, false)
        );
        assert_eq!(
            send(&app, None, session("ghost@example.com:wrong")).await.0,
            StatusCode::UNAUTHORIZED
        );
        for _ in 0..10 {
            send(&app, None, session("cat@example.com:wrong")).await;
        }
        // locked: even the right password is refused, with a wait hint
        let (st, h, _) = send(&app, None, session("cat@example.com:other secret")).await;
        assert_eq!(
            (st, h.contains_key("retry-after")),
            (StatusCode::TOO_MANY_REQUESTS, true)
        );
    }
}
