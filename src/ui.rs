//! Management web UI: cookie sessions, CSRF, RBAC, and the domain / account / alias pages.
use crate::{
    auth::{Login, login, login_2fa, login_with_passkey},
    directory::{AccountRow, split_email},
    jmap::{Jmap, blocking},
    store::{Result as StoreResult, Store, hash, now, random_hex},
};
use askama::Template;
use axum::{
    Form, Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
};
use rusqlite::{OptionalExtension, params};
use std::collections::HashMap;

mod stats;

const SESSION_TTL: i64 = 12 * 3600;
const MIN_PASSWORD: usize = 8;
/// argon2 time grows with input length; refuse absurd passwords instead of hashing them.
const MAX_PASSWORD: usize = 1024;

type Form_ = HashMap<String, String>;

// ---- templates ----

struct Ctx {
    email: String,
    csrf: String,
    is_super: bool,
    /// Console admin: no mailbox, so no mail features.
    is_console: bool,
    /// Superadmin or domain admin: has a Domains page.
    is_manager: bool,
    /// Superadmin who has not turned on 2FA: only My account works.
    locked: bool,
    ok: Option<String>,
    err: Option<String>,
}

#[derive(Template)]
#[template(path = "login.html")]
struct LoginPage {
    ctx: Ctx,
}

struct DomainRow {
    id: u32,
    name: String,
    accounts: usize,
}

#[derive(Template)]
#[template(path = "domains.html")]
struct DomainsPage {
    ctx: Ctx,
    domains: Vec<DomainRow>,
    /// First run (superadmin, no domains yet): what to do and in which order.
    first_run: Option<[FirstStep; 3]>,
}

struct FirstStep {
    text: &'static str,
    href: &'static str,
    done: bool,
}

struct AcctView {
    id: u32,
    email: String,
    enabled: bool,
    is_super: bool,
    is_admin: bool,
}

struct AliasView {
    address: String,
    targets: String,
    catch_all: bool,
}

struct StepView {
    step: String,
    message: String,
    badge: &'static str,
    label: &'static str,
}

#[derive(Template)]
#[template(path = "drift.html")]
struct DriftPage {
    ctx: Ctx,
    id: u32,
    name: String,
    rows: Vec<crate::wizard::DriftRow>,
}

#[derive(Template)]
#[template(path = "domain.html")]
struct DomainPage {
    ctx: Ctx,
    id: u32,
    name: String,
    accounts: Vec<AcctView>,
    aliases: Vec<AliasView>,
    steps: Vec<StepView>,
    ready: bool,
    inbound_name: String,
    /// The Integrations tokens that setup needs and that are not entered yet.
    missing_tokens: Vec<&'static str>,
}

struct SecretView {
    name: &'static str,
    label: &'static str,
    help: &'static str,
    set: bool,
}

struct AuditView {
    when: String,
    actor: String,
    event: String,
}

#[derive(Template)]
#[template(path = "integrations.html")]
struct IntegrationsPage {
    ctx: Ctx,
    available: bool,
    secrets: Vec<SecretView>,
    audit: Vec<AuditView>,
}

struct SieveItem {
    id: u64,
    name: String,
    active: bool,
    current: bool,
}

struct RecoverItem {
    id: u64,
    subject: String,
    sender: String,
    received: String,
    deleted: String,
    size: String,
}

#[derive(Template)]
#[template(path = "recover.html")]
struct RecoverPage {
    ctx: Ctx,
    items: Vec<RecoverItem>,
    days: u64,
}

#[derive(Template)]
#[template(path = "sieve.html")]
struct SievePage {
    ctx: Ctx,
    scripts: Vec<SieveItem>,
    /// The script being edited; None for a new one.
    current: Option<u64>,
    name: String,
    content: String,
    is_active: bool,
    extensions: String,
}

struct PasskeyRow {
    id: String,
    name: String,
    created: String,
}

#[derive(Template)]
#[template(path = "me.html")]
struct MePage {
    ctx: Ctx,
    sending: String,
    totp: bool,
    must: bool,
    passkeys: Vec<PasskeyRow>,
    /// A second factor is on, so changing passkeys asks for it.
    second_factor: bool,
    /// Pending enrolment: (base32 secret, otpauth URI).
    pending: Option<(String, String)>,
}

#[derive(Template)]
#[template(path = "recovery.html")]
struct RecoveryPage {
    ctx: Ctx,
    codes: Vec<String>,
}

// ---- sessions ----

struct Actor {
    acct: u32,
    email: String,
    is_super: bool,
    csrf: String,
    domains: Vec<u32>,
    token_hash: Vec<u8>,
    flash: Option<(bool, String)>,
    totp: bool,
    console: bool,
}

impl Actor {
    fn administers(&self, domain: u32) -> bool {
        self.is_super || self.domains.contains(&domain)
    }
    fn ctx(&self) -> Ctx {
        Ctx {
            email: self.email.clone(),
            csrf: self.csrf.clone(),
            is_super: self.is_super,
            is_console: self.console,
            is_manager: self.is_super || !self.domains.is_empty(),
            locked: self.is_super && !self.totp,
            ok: self.flash.clone().filter(|f| f.0).map(|f| f.1),
            err: self.flash.clone().filter(|f| !f.0).map(|f| f.1),
        }
    }
}

fn cookie_name(j: &Jmap) -> &'static str {
    if j.base.starts_with("https://") {
        "__Host-p2j"
    } else {
        "p2j"
    }
}

fn cookie_value(h: &HeaderMap, name: &str) -> Option<String> {
    h.get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|kv| {
            kv.trim()
                .strip_prefix(&format!("{name}="))
                .map(String::from)
        })
}

fn set_cookie(j: &Jmap, value: &str, max_age: i64) -> HeaderValue {
    let secure = if j.base.starts_with("https://") {
        "; Secure"
    } else {
        ""
    };
    HeaderValue::from_str(&format!(
        "{}={value}; Path=/; Max-Age={max_age}; HttpOnly; SameSite=Lax{secure}",
        cookie_name(j)
    ))
    .expect("cookie")
}

fn load_actor(store: &Store, token: &str, take_flash: bool) -> StoreResult<Option<Actor>> {
    let th = hash(&[token]);
    let row: Option<(u32, String, Option<String>, String, String, bool)> = store.read(|c| {
        Ok(c.query_row(
            "SELECT s.account_id, s.csrf, s.flash, a.email, a.role, (a.totp_on=1 OR EXISTS(SELECT 1 FROM passkeys p WHERE p.account_id=a.id)) FROM ui_sessions s JOIN accounts a ON a.id=s.account_id WHERE s.hash=? AND s.expires_at>? AND a.enabled=1",
            params![th, now()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        )
        .optional()?)
    })?;
    let Some((acct, csrf, flash, email, role, totp)) = row else {
        return Ok(None);
    };
    if take_flash && flash.is_some() {
        store.read(|c| Ok(c.execute("UPDATE ui_sessions SET flash=NULL WHERE hash=?", [&th])?))?;
    }
    Ok(Some(Actor {
        acct,
        email,
        is_super: role == "superadmin",
        csrf,
        domains: store.admin_domains(acct)?,
        token_hash: th,
        flash: if take_flash {
            flash.and_then(|f| f.split_once(':').map(|(k, m)| (k == "ok", m.to_string())))
        } else {
            None
        },
        totp,
        console: store.is_console(acct)?,
    }))
}

fn set_flash(store: &Store, a: &Actor, ok: bool, msg: &str) {
    let _ = store.read(|c| {
        Ok(c.execute(
            "UPDATE ui_sessions SET flash=? WHERE hash=?",
            params![
                format!("{}:{msg}", if ok { "ok" } else { "err" }),
                a.token_hash
            ],
        )?)
    });
}

/// End every web session of the account (except `keep`) and its OAuth tokens: after a password change or disable.
fn revoke_sessions(store: &Store, acct: u32, keep: Option<&[u8]>) -> StoreResult<()> {
    store.read(|c| {
        c.execute(
            "DELETE FROM ui_sessions WHERE account_id=? AND hash<>?",
            params![acct, keep.unwrap_or(&[])],
        )?;
        c.execute(
            "DELETE FROM tokens WHERE account_id=? AND kind IN ('access','refresh')",
            [acct],
        )?;
        // Devices registered through those tokens must sign in again, so their push subscriptions go with them.
        c.execute("DELETE FROM push_subscriptions WHERE account_id=?", [acct])?;
        Ok(())
    })
}

// ---- the gate every authenticated page goes through ----

enum Out {
    Page(String),
    Go(String),
    Deny(StatusCode, &'static str),
    Logout,
    /// A JSON answer to the page's own script (passkey ceremonies).
    Json(StatusCode, serde_json::Value),
    /// An uploaded image of the signed-in user, served with its stored type.
    Image(String, Vec<u8>),
}

fn json_response(st: StatusCode, v: serde_json::Value) -> Response {
    (st, [(header::CACHE_CONTROL, "no-store")], Json(v)).into_response()
}

fn deny(st: StatusCode, m: &'static str) -> Response {
    (st, [(header::CONTENT_TYPE, "text/plain; charset=utf-8")], m).into_response()
}

/// A browser POST must come from our own origin. Requests without these headers are not browser form posts.
fn same_origin(j: &Jmap, h: &HeaderMap) -> bool {
    if let Some(o) = h.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        return o == j.base.as_ref();
    }
    h.get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .is_none_or(|v| v == "same-origin" || v == "none")
}

fn ct_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0, |x, (p, q)| x | (p ^ q)) == 0
}

/// Session, origin and CSRF checks, then the handler on a blocking thread. `form` is Some for POSTs.
async fn gated(
    j: Jmap,
    h: HeaderMap,
    form: Option<Form_>,
    f: impl FnOnce(&Jmap, &Actor, &Form_) -> StoreResult<Out> + Send + 'static,
) -> Response {
    gate(j, h, form, false, f).await
}

/// Like `gated`, but for mailbox features: a console admin has no mailbox, so it gets 404.
async fn gated_mail(
    j: Jmap,
    h: HeaderMap,
    form: Option<Form_>,
    f: impl FnOnce(&Jmap, &Actor, &Form_) -> StoreResult<Out> + Send + 'static,
) -> Response {
    gate(j, h, form, false, move |j, a, form| {
        if a.console {
            Ok(Out::Deny(StatusCode::NOT_FOUND, "not found"))
        } else {
            f(j, a, form)
        }
    })
    .await
}

/// Like `gated`, but also for a superadmin who has not turned on 2FA yet (the account page, to enrol; sign-out).
async fn gated_open(
    j: Jmap,
    h: HeaderMap,
    form: Option<Form_>,
    f: impl FnOnce(&Jmap, &Actor, &Form_) -> StoreResult<Out> + Send + 'static,
) -> Response {
    gate(j, h, form, true, f).await
}

async fn gate(
    j: Jmap,
    h: HeaderMap,
    form: Option<Form_>,
    open: bool,
    f: impl FnOnce(&Jmap, &Actor, &Form_) -> StoreResult<Out> + Send + 'static,
) -> Response {
    let post = form.is_some();
    if post && !same_origin(&j, &h) {
        return deny(StatusCode::FORBIDDEN, "cross-origin request refused");
    }
    let Some(token) = cookie_value(&h, cookie_name(&j)) else {
        return Redirect::to("/ui/login").into_response();
    };
    let csrf_header = h
        .get("x-csrf-token")
        .and_then(|v| v.to_str().ok())
        .map(String::from);
    let jj = j.clone();
    let res = blocking(move || -> StoreResult<Result<Out, ()>> {
        let Some(a) = load_actor(&jj.store, &token, !post)? else {
            return Ok(Err(()));
        };
        let empty = Form_::new();
        let form_ref = form.as_ref().unwrap_or(&empty);
        if post {
            let sent = form_ref
                .get("_csrf")
                .cloned()
                .or(csrf_header)
                .unwrap_or_default();
            if !ct_eq(&sent, &a.csrf) {
                return Ok(Ok(Out::Deny(
                    StatusCode::FORBIDDEN,
                    "missing or invalid CSRF token",
                )));
            }
        }
        if !open && a.is_super && !a.totp {
            return Ok(Ok(Out::Go("/ui/me".into())));
        }
        let out = f(&jj, &a, form_ref)?;
        if let Out::Logout = out {
            jj.store.read(|c| {
                Ok(c.execute("DELETE FROM ui_sessions WHERE hash=?", [&a.token_hash])?)
            })?;
        }
        Ok(Ok(out))
    })
    .await;
    match res {
        Ok(Ok(Out::Page(html))) => Html(html).into_response(),
        Ok(Ok(Out::Go(to))) => Redirect::to(&to).into_response(),
        Ok(Ok(Out::Deny(st, m))) => deny(st, m),
        Ok(Ok(Out::Json(st, v))) => json_response(st, v),
        Ok(Ok(Out::Image(ty, bytes))) => (
            [
                (header::CONTENT_TYPE, ty),
                (header::CACHE_CONTROL, "no-store".into()),
            ],
            bytes,
        )
            .into_response(),
        Ok(Ok(Out::Logout)) => {
            let mut r = Redirect::to("/ui/login").into_response();
            r.headers_mut()
                .insert(header::SET_COOKIE, set_cookie(&j, "", 0));
            r
        }
        Ok(Err(())) => {
            let mut r = Redirect::to("/ui/login").into_response();
            r.headers_mut()
                .insert(header::SET_COOKIE, set_cookie(&j, "", 0));
            r
        }
        Err(e) => {
            tracing::error!("ui: {e}");
            deny(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
        }
    }
}

fn render<T: Template>(t: T) -> StoreResult<Out> {
    Ok(Out::Page(t.render().map_err(|e| e.to_string())?))
}

// ---- router ----

pub fn router(j: Jmap) -> Router {
    Router::new()
        .route("/ui", get(ui_home))
        .route("/ui/login", get(login_page).post(login_submit))
        .route("/ui/login/passkey", post(login_passkey))
        .route("/ui/login/passkey/options", post(login_passkey_options))
        .route("/ui/login/passkey/finish", post(login_passkey_finish))
        .route("/ui/me/passkeys/begin", post(passkey_begin))
        .route("/ui/me/passkeys/finish", post(passkey_finish))
        .route("/ui/me/passkeys/delete", post(passkey_delete))
        .route("/ui/logout", post(logout))
        .route("/ui/domains", get(domains_page).post(domain_create))
        .route("/ui/domains/{id}", get(domain_page))
        .route("/ui/domains/{id}/accounts", post(account_create))
        .route(
            "/ui/domains/{id}/accounts/{aid}/password",
            post(account_password),
        )
        .route(
            "/ui/domains/{id}/accounts/{aid}/enabled",
            post(account_enabled),
        )
        .route("/ui/domains/{id}/admins", post(domain_admin))
        .route("/ui/domains/{id}/aliases", post(alias_save))
        .route("/ui/domains/{id}/aliases/delete", post(alias_delete))
        .route("/ui/domains/{id}/setup/run", post(setup_run))
        .route(
            "/ui/domains/{id}/setup/inbound-name",
            post(setup_inbound_name),
        )
        .route("/ui/domains/{id}/drift", get(drift_page))
        .route("/ui/domains/{id}/mail", get(mail_page))
        .route("/ui/domains/{id}/mail/settings", post(mail_save))
        .route("/ui/domains/{id}/dns/adopt", post(dns_adopt))
        .route("/ui/domains/{id}/dns/skip", post(dns_skip))
        .route("/ui/domains/{id}/dns/takeover", post(dns_takeover))
        .route("/ui/domains/{id}/dns/cleanup", post(dns_cleanup))
        .route("/ui/integrations", get(integrations_page))
        .route("/ui/integrations/secret", post(secret_save))
        .route("/ui/smtp", get(smtp_page))
        .route("/ui/smtp/create", post(smtp_create))
        .route("/ui/smtp/delete", post(smtp_delete))
        .route("/ui/exchange", get(exchange_page))
        .route("/ui/exchange/create", post(exchange_create))
        .route("/ui/exchange/delete", post(exchange_delete))
        .route("/ui/me/photo", get(photo_get).post(photo_set))
        .route("/ui/me/photo/clear", post(photo_clear))
        .route("/ui/stats", get(stats::stats_page))
        .route("/ui/log", get(stats::log_page))
        .route("/ui/retention", get(retention_page))
        .route("/ui/retention/save", post(retention_save))
        .route("/ui/me", get(me_page))
        .route("/ui/me/password", post(me_password))
        .route("/ui/me/2fa/start", post(totp_start))
        .route("/ui/me/2fa/confirm", post(totp_confirm))
        .route("/ui/me/2fa/disable", post(totp_disable))
        .route("/ui/me/recover", get(recover_page))
        .route("/ui/me/recover/restore", post(recover_restore))
        .route("/ui/me/sieve", get(sieve_page))
        .route("/ui/me/sieve/save", post(sieve_save))
        .route("/ui/me/sieve/active", post(sieve_active))
        .route("/ui/me/sieve/delete", post(sieve_delete))
        .route("/ui/assets/{name}", get(asset))
        .layer(middleware::from_fn(security_headers))
        .with_state(j)
}

async fn security_headers(req: axum::extract::Request, next: Next) -> Response {
    let mut r = next.run(req).await;
    let h = r.headers_mut();
    for (k, v) in [
        (
            "content-security-policy",
            "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
        ),
        ("x-frame-options", "DENY"),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
    ] {
        h.insert(k, HeaderValue::from_static(v));
    }
    h.entry(header::CACHE_CONTROL)
        .or_insert(HeaderValue::from_static("no-store"));
    r
}

async fn asset(Path(name): Path<String>) -> Response {
    let (bytes, ty): (&'static [u8], &str) = match name.as_str() {
        "bootstrap.min.css" => (
            include_bytes!("../assets/bootstrap.min.css"),
            "text/css; charset=utf-8",
        ),
        "nav.js" => (
            include_bytes!("../assets/nav.js"),
            "text/javascript; charset=utf-8",
        ),
        "ui.css" => (
            include_bytes!("../assets/ui.css"),
            "text/css; charset=utf-8",
        ),
        "bootstrap.bundle.min.js" => (
            include_bytes!("../assets/bootstrap.bundle.min.js"),
            "text/javascript; charset=utf-8",
        ),
        "htmx.min.js" => (
            include_bytes!("../assets/htmx.min.js"),
            "text/javascript; charset=utf-8",
        ),
        "passkey.js" => (
            include_bytes!("../assets/passkey.js"),
            "text/javascript; charset=utf-8",
        ),
        "photo.js" => (
            include_bytes!("../assets/photo.js"),
            "text/javascript; charset=utf-8",
        ),
        "favicon.svg" => (include_bytes!("../assets/favicon.svg"), "image/svg+xml"),
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    // ponytail: our own assets change with each release and are small, so no day-long cache; the vendored ones keep it
    let cache = if matches!(name.as_str(), "ui.css" | "nav.js") {
        "no-cache"
    } else {
        "public, max-age=86400"
    };
    (
        [(header::CONTENT_TYPE, ty), (header::CACHE_CONTROL, cache)],
        bytes,
    )
        .into_response()
}

// ---- login / logout ----

fn login_html(msg: Option<&str>) -> Response {
    let ctx = Ctx {
        email: String::new(),
        csrf: String::new(),
        is_super: false,
        is_console: false,
        is_manager: false,
        locked: false,
        ok: None,
        err: msg.map(String::from),
    };
    match (LoginPage { ctx }).render() {
        Ok(h) => Html(h).into_response(),
        Err(_) => deny(StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
    }
}

async fn login_page(State(j): State<Jmap>, h: HeaderMap) -> Response {
    if let Some(t) = cookie_value(&h, cookie_name(&j)) {
        let store = j.store.clone();
        if blocking(move || load_actor(&store, &t, false).ok().flatten().is_some()).await {
            return Redirect::to("/ui").into_response();
        }
    }
    login_html(None)
}

async fn login_submit(State(j): State<Jmap>, h: HeaderMap, Form(f): Form<Form_>) -> Response {
    if !same_origin(&j, &h) {
        return deny(StatusCode::FORBIDDEN, "cross-origin request refused");
    }
    let (email, pw) = (
        f.get("email").cloned().unwrap_or_default(),
        f.get("password").cloned().unwrap_or_default(),
    );
    let jj = j.clone();
    let code = f.get("code").cloned().unwrap_or_default();
    let ip = crate::events::ip_of(&h);
    let res = blocking(
        move || -> StoreResult<Result<String, (StatusCode, &'static str)>> {
            let l = login_2fa(&jj.store, &jj.limiter, &email, &pw, &code)?;
            crate::events::signin(&jj.store, crate::events::Via::Ui, ip, &email, (&l).into());
            Ok(match l {
                Login::Ok(acct) => Ok(new_session(&jj.store, acct)?),
                Login::Invalid | Login::BadCode => Err((
                    StatusCode::UNAUTHORIZED,
                    "Incorrect email, password or authentication code.",
                )),
                Login::Locked(_) => Err((
                    StatusCode::TOO_MANY_REQUESTS,
                    "Too many attempts. Try again later.",
                )),
                Login::Busy => Err((
                    StatusCode::SERVICE_UNAVAILABLE,
                    "The server is busy. Please try again.",
                )),
            })
        },
    )
    .await;
    match res {
        Ok(Ok(token)) => {
            let mut r = Redirect::to("/ui").into_response();
            r.headers_mut()
                .insert(header::SET_COOKIE, set_cookie(&j, &token, SESSION_TTL));
            r
        }
        Ok(Err((st, m))) => {
            let mut r = login_html(Some(m));
            *r.status_mut() = st;
            r
        }
        _ => deny(StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
    }
}

/// A new signed-in session for the account; returns the cookie token.
fn new_session(store: &Store, acct: u32) -> StoreResult<String> {
    let (token, csrf) = (random_hex(32)?, random_hex(16)?);
    store.read(|c| {
        Ok(c.execute(
            "INSERT INTO ui_sessions (hash, account_id, csrf, expires_at) VALUES (?,?,?,?)",
            params![hash(&[&token]), acct, csrf, now() + SESSION_TTL],
        )?)
    })?;
    Ok(token)
}

/// Sign in with a passkey alone, step 1: a challenge, asking for no account (the browser offers its passkeys for this site).
async fn login_passkey_options(State(j): State<Jmap>, h: HeaderMap) -> Response {
    if !same_origin(&j, &h) {
        return json_response(
            StatusCode::FORBIDDEN,
            serde_json::json!({"error": "cross-origin request refused"}),
        );
    }
    match blocking(move || j.store.passkey_login_options()).await {
        Ok(o) => json_response(StatusCode::OK, o),
        Err(_) => json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            serde_json::json!({"error": "internal error"}),
        ),
    }
}

/// Step 2: the signed challenge. The passkey names the account; no email, password or code is asked for.
async fn login_passkey_finish(
    State(j): State<Jmap>,
    h: HeaderMap,
    Form(f): Form<Form_>,
) -> Response {
    if !same_origin(&j, &h) {
        return json_response(
            StatusCode::FORBIDDEN,
            serde_json::json!({"error": "cross-origin request refused"}),
        );
    }
    let get = |k: &str| f.get(k).cloned().unwrap_or_default();
    let payload = serde_json::json!({"cid": get("cid"), "id": get("id"), "clientDataJSON": get("clientDataJSON"), "authenticatorData": get("authenticatorData"), "signature": get("signature")}).to_string();
    let jj = j.clone();
    let ip = crate::events::ip_of(&h);
    let res = blocking(
        move || -> StoreResult<Result<String, (StatusCode, &'static str)>> {
            let l = login_with_passkey(&jj.store, &jj.limiter, &payload)?;
            crate::events::signin(&jj.store, crate::events::Via::Passkey, ip, "", (&l).into());
            Ok(match l {
                Login::Ok(acct) => Ok(new_session(&jj.store, acct)?),
                Login::Invalid | Login::BadCode => {
                    Err((StatusCode::UNAUTHORIZED, "That passkey was not accepted."))
                }
                Login::Locked(_) => Err((
                    StatusCode::TOO_MANY_REQUESTS,
                    "Too many attempts. Try again later.",
                )),
                Login::Busy => Err((
                    StatusCode::SERVICE_UNAVAILABLE,
                    "The server is busy. Please try again.",
                )),
            })
        },
    )
    .await;
    match res {
        Ok(Ok(token)) => {
            let mut r = json_response(StatusCode::OK, serde_json::json!({"ok": true}));
            r.headers_mut()
                .insert(header::SET_COOKIE, set_cookie(&j, &token, SESSION_TTL));
            r
        }
        Ok(Err((st, m))) => json_response(st, serde_json::json!({"error": m})),
        Err(_) => json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            serde_json::json!({"error": "internal error"}),
        ),
    }
}

/// First step of a passkey sign-in: the password is checked (and counted like any sign-in), then the challenge for the account's passkeys is handed out.
async fn login_passkey(State(j): State<Jmap>, h: HeaderMap, Form(f): Form<Form_>) -> Response {
    if !same_origin(&j, &h) {
        return json_response(
            StatusCode::FORBIDDEN,
            serde_json::json!({"error": "cross-origin request refused"}),
        );
    }
    let (email, pw) = (
        f.get("email").cloned().unwrap_or_default(),
        f.get("password").cloned().unwrap_or_default(),
    );
    let ip = crate::events::ip_of(&h);
    let res = blocking(move || -> StoreResult<(StatusCode, serde_json::Value)> {
        let l = login(&j.store, &j.limiter, &email, &pw)?;
        if !matches!(l, Login::Ok(_)) {
            // the password step only; the sign-in itself is logged when the passkey is checked
            crate::events::signin(
                &j.store,
                crate::events::Via::Passkey,
                ip,
                &email,
                (&l).into(),
            );
        }
        Ok(match l {
            Login::Ok(acct) => match j.store.passkey_auth_options(acct)? {
                Some(o) => (StatusCode::OK, o),
                None => (
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({"error": "This account has no passkey."}),
                ),
            },
            Login::Invalid | Login::BadCode => (
                StatusCode::UNAUTHORIZED,
                serde_json::json!({"error": "Incorrect email or password."}),
            ),
            Login::Locked(_) => (
                StatusCode::TOO_MANY_REQUESTS,
                serde_json::json!({"error": "Too many attempts. Try again later."}),
            ),
            Login::Busy => (
                StatusCode::SERVICE_UNAVAILABLE,
                serde_json::json!({"error": "The server is busy. Please try again."}),
            ),
        })
    })
    .await;
    match res {
        Ok((st, v)) => json_response(st, v),
        Err(_) => json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            serde_json::json!({"error": "internal error"}),
        ),
    }
}

async fn logout(State(j): State<Jmap>, h: HeaderMap, Form(f): Form<Form_>) -> Response {
    gated_open(j, h, Some(f), |_, _, _| Ok(Out::Logout)).await
}

// ---- domains ----

/// Where /ui and sign-in land: admins on Domains, everyone else (and a superadmin still to enrol, via `gate`) on My account.
async fn ui_home(State(j): State<Jmap>, h: HeaderMap) -> Response {
    gated(j, h, None, |_, a, _| {
        Ok(Out::Go(
            if a.ctx().is_manager {
                "/ui/domains"
            } else {
                "/ui/me"
            }
            .into(),
        ))
    })
    .await
}

async fn domains_page(State(j): State<Jmap>, h: HeaderMap) -> Response {
    gated(j, h, None, |j, a, _| {
        if !a.is_super && a.domains.is_empty() {
            return Ok(Out::Go("/ui/me".into()));
        }
        let domains = j
            .store
            .domains()?
            .into_iter()
            .filter(|d| a.administers(d.id))
            .map(|d| {
                Ok(DomainRow {
                    accounts: j.store.accounts_in_domain(d.id)?.len(),
                    id: d.id,
                    name: d.name,
                })
            })
            .collect::<StoreResult<Vec<_>>>()?;
        let first_run = if a.is_super && domains.is_empty() {
            let tokens = SECRET_INFO
                .iter()
                .all(|(n, ..)| crate::secrets::is_set(&j.store, n).unwrap_or(false));
            Some([
                FirstStep {
                    text: "Add the Postmark and Cloudflare tokens",
                    href: "/ui/integrations",
                    done: tokens,
                },
                FirstStep {
                    text: "Add your domain below",
                    href: "#name",
                    done: false,
                },
                FirstStep {
                    text: "Open the domain and run setup",
                    href: "#name",
                    done: false,
                },
            ])
        } else {
            None
        };
        render(DomainsPage {
            ctx: a.ctx(),
            domains,
            first_run,
        })
    })
    .await
}

async fn domain_create(State(j): State<Jmap>, h: HeaderMap, Form(f): Form<Form_>) -> Response {
    gated(j, h, Some(f), |j, a, f| {
        if !a.is_super {
            return Ok(Out::Deny(
                StatusCode::FORBIDDEN,
                "only a superadmin can add domains",
            ));
        }
        match j
            .store
            .create_domain(f.get("name").map(String::as_str).unwrap_or(""))
        {
            Ok(id) => Ok(Out::Go(format!("/ui/domains/{id}"))),
            Err(e) => {
                set_flash(&j.store, a, false, &e.to_string());
                Ok(Out::Go("/ui/domains".into()))
            }
        }
    })
    .await
}

fn domain_view(
    j: &Jmap,
    a: &Actor,
    id: u32,
) -> StoreResult<Result<(String, Vec<AccountRow>), Out>> {
    let Some(name) = j.store.domain_name(id)?.filter(|_| a.administers(id)) else {
        return Ok(Err(Out::Deny(StatusCode::NOT_FOUND, "not found")));
    };
    Ok(Ok((name, j.store.accounts_in_domain(id)?)))
}

async fn domain_page(State(j): State<Jmap>, h: HeaderMap, Path(id): Path<u32>) -> Response {
    gated(j, h, None, move |j, a, _| {
        let (name, rows) = match domain_view(j, a, id)? {
            Ok(v) => v,
            Err(o) => return Ok(o),
        };
        let admins = j.store.domain_admin_emails(id)?;
        let accounts = rows
            .into_iter()
            .map(|r| AcctView {
                id: r.id,
                is_super: r.role == "superadmin",
                is_admin: admins.contains(&r.email),
                enabled: r.enabled,
                email: r.email,
            })
            .collect();
        let aliases = j
            .store
            .aliases(id)?
            .into_iter()
            .map(|al| AliasView {
                catch_all: al.address.starts_with("*@"),
                targets: al.targets.join(", "),
                address: al.address,
            })
            .collect();
        let report = crate::wizard::last_report(&j.store, id)?;
        let steps = report
            .iter()
            .flat_map(|r| r.steps.iter())
            .map(|s| {
                use crate::wizard::Status::*;
                let (badge, label) = match s.status {
                    Done => ("success", "done"),
                    Waiting => ("warning", "waiting"),
                    Blocked => ("danger", "needs you"),
                    Failed => ("danger", "failed"),
                };
                StepView {
                    step: s.step.clone(),
                    message: s.message.clone(),
                    badge,
                    label,
                }
            })
            .collect();
        let inbound_name = crate::wizard::inbound_name(&j.store, id)?;
        let missing_tokens = SECRET_INFO
            .iter()
            .filter(|(n, ..)| !crate::secrets::is_set(&j.store, n).unwrap_or(true))
            .map(|(_, label, _)| *label)
            .collect();
        render(DomainPage {
            ctx: a.ctx(),
            id,
            name,
            accounts,
            aliases,
            steps,
            ready: report.is_some_and(|r| r.ready()),
            inbound_name,
            missing_tokens,
        })
    })
    .await
}

fn password_ok(pw: &str) -> Result<(), &'static str> {
    match pw.chars().count() {
        n if n < MIN_PASSWORD => Err("The password must have at least 8 characters."),
        n if n > MAX_PASSWORD => Err("The password is too long."),
        _ => Ok(()),
    }
}

async fn account_create(
    State(j): State<Jmap>,
    h: HeaderMap,
    Path(id): Path<u32>,
    Form(f): Form<Form_>,
) -> Response {
    gated(j, h, Some(f), move |j, a, f| {
        let (name, _) = match domain_view(j, a, id)? {
            Ok(v) => v,
            Err(o) => return Ok(o),
        };
        let (local, pw) = (
            f.get("local")
                .map(|s| s.trim().to_lowercase())
                .unwrap_or_default(),
            f.get("password").cloned().unwrap_or_default(),
        );
        let email = format!("{local}@{name}");
        let result = password_ok(&pw)
            .map_err(String::from)
            .and_then(|_| {
                split_email(&email)
                    .map(|_| ())
                    .ok_or("That is not a valid address.".to_string())
            })
            .and_then(|_| {
                j.store.create_account(&email).map_err(|e| e.to_string())?;
                j.store.set_password(&email, &pw).map_err(|e| e.to_string())
            });
        match result {
            Ok(()) => set_flash(&j.store, a, true, &format!("Created {email}.")),
            Err(e) => set_flash(&j.store, a, false, &e),
        }
        Ok(Out::Go(format!("/ui/domains/{id}")))
    })
    .await
}

/// An account of this domain that the actor may manage. A domain admin never manages a superadmin.
fn managed_account(
    j: &Jmap,
    a: &Actor,
    did: u32,
    aid: u32,
) -> StoreResult<Result<AccountRow, Out>> {
    if domain_view(j, a, did)?.is_err() {
        return Ok(Err(Out::Deny(StatusCode::NOT_FOUND, "not found")));
    }
    // The account must live in the domain named in the URL, or the path could be used to reach other domains.
    let Some(row) = j.store.account_row(aid)?.filter(|r| r.domain_id == did) else {
        return Ok(Err(Out::Deny(StatusCode::NOT_FOUND, "not found")));
    };
    if row.role == "superadmin" && !a.is_super {
        return Ok(Err(Out::Deny(
            StatusCode::FORBIDDEN,
            "only a superadmin can change a superadmin",
        )));
    }
    // Resetting or disabling an account that administers a domain the actor does not would be a way into that domain.
    if !a.is_super
        && j.store
            .admin_domains(row.id)?
            .iter()
            .any(|d| !a.administers(*d))
    {
        return Ok(Err(Out::Deny(
            StatusCode::FORBIDDEN,
            "that account administers a domain you do not",
        )));
    }
    Ok(Ok(row))
}

async fn account_password(
    State(j): State<Jmap>,
    h: HeaderMap,
    Path((id, aid)): Path<(u32, u32)>,
    Form(f): Form<Form_>,
) -> Response {
    gated(j, h, Some(f), move |j, a, f| {
        let row = match managed_account(j, a, id, aid)? {
            Ok(r) => r,
            Err(o) => return Ok(o),
        };
        let pw = f.get("password").cloned().unwrap_or_default();
        match password_ok(&pw) {
            Err(m) => set_flash(&j.store, a, false, m),
            Ok(()) => {
                j.store.set_password(&row.email, &pw)?;
                j.limiter.forget_verified();
                revoke_sessions(
                    &j.store,
                    row.id,
                    Some(&a.token_hash)
                        .filter(|_| row.id == a.acct)
                        .map(|v| v.as_slice()),
                )?;
                set_flash(
                    &j.store,
                    a,
                    true,
                    &format!("Password changed for {}.", row.email),
                );
            }
        }
        Ok(Out::Go(format!("/ui/domains/{id}")))
    })
    .await
}

async fn account_enabled(
    State(j): State<Jmap>,
    h: HeaderMap,
    Path((id, aid)): Path<(u32, u32)>,
    Form(f): Form<Form_>,
) -> Response {
    gated(j, h, Some(f), move |j, a, f| {
        let row = match managed_account(j, a, id, aid)? {
            Ok(r) => r,
            Err(o) => return Ok(o),
        };
        let on = f.get("enabled").map(String::as_str) == Some("1");
        if !on && row.id == a.acct {
            set_flash(&j.store, a, false, "You cannot disable your own account.");
        } else {
            j.store.set_enabled(&row.email, on)?;
            if !on {
                j.limiter.forget_verified();
                revoke_sessions(&j.store, row.id, None)?;
            }
            set_flash(
                &j.store,
                a,
                true,
                &format!("{} {}.", row.email, if on { "enabled" } else { "disabled" }),
            );
        }
        Ok(Out::Go(format!("/ui/domains/{id}")))
    })
    .await
}

async fn domain_admin(
    State(j): State<Jmap>,
    h: HeaderMap,
    Path(id): Path<u32>,
    Form(f): Form<Form_>,
) -> Response {
    gated(j, h, Some(f), move |j, a, f| {
        if !a.is_super {
            return Ok(Out::Deny(
                StatusCode::FORBIDDEN,
                "only a superadmin can change domain admins",
            ));
        }
        let (name, rows) = match domain_view(j, a, id)? {
            Ok(v) => v,
            Err(o) => return Ok(o),
        };
        let email = f
            .get("email")
            .map(|s| s.trim().to_lowercase())
            .unwrap_or_default();
        if !rows.iter().any(|r| r.email == email) {
            return Ok(Out::Deny(StatusCode::NOT_FOUND, "not found")); // admins are chosen from the domain's own accounts
        }
        let on = f.get("on").map(String::as_str) == Some("1");
        j.store.set_domain_admin(&email, &name, on)?;
        set_flash(
            &j.store,
            a,
            true,
            &format!(
                "{email} is {} a domain admin.",
                if on { "now" } else { "no longer" }
            ),
        );
        Ok(Out::Go(format!("/ui/domains/{id}")))
    })
    .await
}

async fn alias_save(
    State(j): State<Jmap>,
    h: HeaderMap,
    Path(id): Path<u32>,
    Form(f): Form<Form_>,
) -> Response {
    gated(j, h, Some(f), move |j, a, f| {
        let (name, _) = match domain_view(j, a, id)? {
            Ok(v) => v,
            Err(o) => return Ok(o),
        };
        let local = f
            .get("local")
            .map(|s| s.trim().to_lowercase())
            .unwrap_or_default();
        let targets: Vec<String> = f
            .get("targets")
            .map(|t| {
                t.split(|c: char| c.is_whitespace() || c == ',')
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_lowercase())
                    .collect()
            })
            .unwrap_or_default();
        // A domain admin may only point an alias at accounts of domains they administer.
        let outside = targets.iter().find(|t| {
            j.store
                .account_by_email(t)
                .ok()
                .flatten()
                .and_then(|i| j.store.account_row(i).ok().flatten())
                .is_none_or(|r| !a.administers(r.domain_id))
        });
        let result = match outside {
            Some(t) => Err(format!("{t} is not an account you manage.")),
            None => j
                .store
                .set_alias(&format!("{local}@{name}"), &targets)
                .map_err(|e| e.to_string()),
        };
        match result {
            Ok(()) => set_flash(&j.store, a, true, &format!("Saved {local}@{name}.")),
            Err(e) => set_flash(&j.store, a, false, &e),
        }
        Ok(Out::Go(format!("/ui/domains/{id}")))
    })
    .await
}

async fn alias_delete(
    State(j): State<Jmap>,
    h: HeaderMap,
    Path(id): Path<u32>,
    Form(f): Form<Form_>,
) -> Response {
    gated(j, h, Some(f), move |j, a, f| {
        if domain_view(j, a, id)?.is_err() {
            return Ok(Out::Deny(StatusCode::NOT_FOUND, "not found"));
        }
        let address = f
            .get("address")
            .map(|s| s.to_lowercase())
            .unwrap_or_default();
        // Only aliases of this domain can be deleted through this domain's URL.
        if j.store.aliases(id)?.iter().any(|al| al.address == address) {
            j.store.delete_alias(&address)?;
            set_flash(&j.store, a, true, &format!("Deleted {address}."));
        }
        Ok(Out::Go(format!("/ui/domains/{id}")))
    })
    .await
}

// ---- Cloudflare + Postmark setup (superadmin) ----

/// The wizard talks to the network; the handlers run on a blocking thread, so drive the async code from here.
fn block_on<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Handle::current().block_on(f)
}

async fn setup_run(
    State(j): State<Jmap>,
    h: HeaderMap,
    Path(id): Path<u32>,
    Form(f): Form<Form_>,
) -> Response {
    gated(j, h, Some(f), move |j, a, _| {
        if !a.is_super {
            return Ok(Out::Deny(
                StatusCode::FORBIDDEN,
                "only a superadmin can run the setup",
            ));
        }
        let (name, _) = match domain_view(j, a, id)? {
            Ok(v) => v,
            Err(o) => return Ok(o),
        };
        let env = crate::wizard::Env {
            store: &j.store,
            vault: &j.vault,
            cfg: &j.integrations,
            public_base: &j.base,
        };
        let rep = block_on(crate::wizard::run(&env, id))?;
        j.store.audit(
            &a.email,
            &format!("ran the Cloudflare and Postmark setup for {name}"),
        );
        match rep.steps.last() {
            Some(_) if rep.ready() => set_flash(&j.store, a, true, "Setup is complete."),
            Some(s) => set_flash(&j.store, a, false, &format!("{}: {}", s.step, s.message)),
            None => {}
        }
        Ok(Out::Go(format!("/ui/domains/{id}")))
    })
    .await
}

async fn setup_inbound_name(
    State(j): State<Jmap>,
    h: HeaderMap,
    Path(id): Path<u32>,
    Form(f): Form<Form_>,
) -> Response {
    gated(j, h, Some(f), move |j, a, f| {
        if !a.is_super {
            return Ok(Out::Deny(
                StatusCode::FORBIDDEN,
                "only a superadmin can change the inbound address",
            ));
        }
        if domain_view(j, a, id)?.is_err() {
            return Ok(Out::Deny(StatusCode::NOT_FOUND, "not found"));
        }
        match crate::wizard::set_inbound_name(
            &j.store,
            id,
            f.get("name").map(String::as_str).unwrap_or(""),
        ) {
            Ok(()) => {
                j.store.audit(&a.email, "changed the inbound mail name");
                set_flash(
                    &j.store,
                    a,
                    true,
                    "Inbound name saved. Run the setup again to apply it.",
                );
            }
            Err(e) => set_flash(&j.store, a, false, &e.to_string()),
        }
        Ok(Out::Go(format!("/ui/domains/{id}")))
    })
    .await
}

async fn drift_page(State(j): State<Jmap>, h: HeaderMap, Path(id): Path<u32>) -> Response {
    gated(j, h, None, move |j, a, _| {
        if !a.is_super {
            return Ok(Out::Deny(
                StatusCode::FORBIDDEN,
                "only a superadmin can check the setup",
            ));
        }
        let (name, _) = match domain_view(j, a, id)? {
            Ok(v) => v,
            Err(o) => return Ok(o),
        };
        let env = crate::wizard::Env {
            store: &j.store,
            vault: &j.vault,
            cfg: &j.integrations,
            public_base: &j.base,
        };
        let rows = block_on(crate::wizard::drift(&env, id))?;
        render(DriftPage {
            ctx: a.ctx(),
            id,
            name,
            rows,
        })
    })
    .await
}

// ---- inbound mail settings and DNS decisions (superadmin) ----

struct RecView {
    id: String,
    kind: String,
    name: String,
    content: String,
    comment: String,
}

impl From<crate::cloudflare::Record> for RecView {
    fn from(r: crate::cloudflare::Record) -> Self {
        RecView {
            id: r.id,
            kind: r.kind,
            name: r.name,
            content: r.content,
            comment: r.comment.unwrap_or_default(),
        }
    }
}

#[derive(Template)]
#[template(path = "mail.html")]
struct MailPage {
    ctx: Ctx,
    id: u32,
    name: String,
    mail: crate::mailcfg::DomainMail,
    report_email: String,
    proposals: Vec<crate::dnsprop::Proposal>,
    takeover: Vec<RecView>,
    cleanup: Vec<RecView>,
    dns_note: String,
}

fn wizard_env(j: &Jmap) -> crate::wizard::Env<'_> {
    crate::wizard::Env {
        store: &j.store,
        vault: &j.vault,
        cfg: &j.integrations,
        public_base: &j.base,
    }
}

/// The superadmin-only gate every handler below shares: the domain's name, or the refusal.
fn mail_domain(j: &Jmap, a: &Actor, id: u32) -> StoreResult<Result<String, Out>> {
    if !a.is_super {
        return Ok(Err(Out::Deny(
            StatusCode::FORBIDDEN,
            "only a superadmin can change inbound mail or DNS",
        )));
    }
    Ok(domain_view(j, a, id)?.map(|v| v.0))
}

async fn mail_page(State(j): State<Jmap>, h: HeaderMap, Path(id): Path<u32>) -> Response {
    gated(j, h, None, move |j, a, _| {
        let name = match mail_domain(j, a, id)? {
            Ok(n) => n,
            Err(o) => return Ok(o),
        };
        let env = wizard_env(j);
        let mail = j.store.domain_mail(id)?;
        let report_email = match mail.report_account {
            Some(acct) => j
                .store
                .account_row(acct)?
                .map(|r| r.email)
                .unwrap_or_default(),
            None => String::new(),
        };
        let (takeover, tk_err) = match block_on(crate::wizard::takeover_list(&env, id)) {
            Ok(v) => (v, String::new()),
            Err(e) => (vec![], e),
        };
        let (cleanup, cl_err) = match block_on(crate::wizard::cleanup_list(&env, id, false)) {
            Ok(v) => (v, String::new()),
            Err(e) => (vec![], e),
        };
        render(MailPage {
            ctx: a.ctx(),
            id,
            name,
            mail,
            report_email,
            proposals: j.store.dns_proposals(id)?,
            takeover: takeover.into_iter().map(Into::into).collect(),
            cleanup: cleanup.into_iter().map(Into::into).collect(),
            dns_note: if cl_err.is_empty() { tk_err } else { cl_err },
        })
    })
    .await
}

async fn mail_save(
    State(j): State<Jmap>,
    h: HeaderMap,
    Path(id): Path<u32>,
    Form(f): Form<Form_>,
) -> Response {
    gated(j, h, Some(f), move |j, a, f| {
        if let Err(o) = mail_domain(j, a, id)? {
            return Ok(o);
        }
        let get = |k: &str| {
            f.get(k)
                .map(String::as_str)
                .unwrap_or("")
                .trim()
                .to_string()
        };
        let mut m = j.store.domain_mail(id)?;
        let result = (|| -> std::result::Result<(), String> {
            m.set("mode", &get("mode"))?;
            m.set("spf_all", &get("spf_all"))?;
            m.set("dmarc_policy", &get("dmarc_policy"))?;
            m.set("mtasts_mode", &get("mtasts_mode"))?;
            m.greylist = f.contains_key("greylist");
            m.report_account = match get("report_account").as_str() {
                "" => None,
                email => Some(
                    j.store
                        .account_by_email(email)
                        .map_err(|e| e.to_string())?
                        .ok_or("no account has that address")?,
                ),
            };
            j.store.set_domain_mail(id, &m).map_err(|e| e.to_string())
        })();
        match result {
            Ok(()) => {
                j.store.audit(&a.email, "changed the inbound mail settings");
                set_flash(
                    &j.store,
                    a,
                    true,
                    "Saved. Run the setup again to publish the DNS.",
                );
            }
            Err(e) => set_flash(&j.store, a, false, &e),
        }
        Ok(Out::Go(format!("/ui/domains/{id}/mail")))
    })
    .await
}

/// One DNS action: the gate, the work, and a flash with the outcome. `work` returns the message to show.
async fn dns_action(
    j: Jmap,
    h: HeaderMap,
    id: u32,
    f: Form_,
    work: impl FnOnce(&Jmap, &Form_) -> std::result::Result<String, String> + Send + 'static,
) -> Response {
    gated(j, h, Some(f), move |j, a, f| {
        if let Err(o) = mail_domain(j, a, id)? {
            return Ok(o);
        }
        match work(j, f) {
            Ok(m) => set_flash(&j.store, a, true, &m),
            Err(e) => set_flash(&j.store, a, false, &e),
        }
        Ok(Out::Go(format!("/ui/domains/{id}/mail")))
    })
    .await
}

fn proposal_id(f: &Form_) -> std::result::Result<i64, String> {
    f.get("pid")
        .and_then(|p| p.parse().ok())
        .ok_or_else(|| "no such proposal".to_string())
}

async fn dns_adopt(
    State(j): State<Jmap>,
    h: HeaderMap,
    Path(id): Path<u32>,
    Form(f): Form<Form_>,
) -> Response {
    dns_action(j, h, id, f, move |j, f| {
        let pid = proposal_id(f)?;
        let text = f.get("text").map(String::as_str);
        match block_on(crate::wizard::adopt_proposal(&wizard_env(j), id, pid, text))? {
            crate::wizard::Adopted::Done => Ok("The record now carries the merged value.".into()),
            crate::wizard::Adopted::Changed => Err("The record changed since it was proposed; nothing was written. Review the new proposal.".into()),
        }
    })
    .await
}

async fn dns_skip(
    State(j): State<Jmap>,
    h: HeaderMap,
    Path(id): Path<u32>,
    Form(f): Form<Form_>,
) -> Response {
    dns_action(j, h, id, f, move |j, f| {
        crate::wizard::skip_proposal(&wizard_env(j), id, proposal_id(f)?)?;
        Ok("Left as it is.".into())
    })
    .await
}

async fn dns_takeover(
    State(j): State<Jmap>,
    h: HeaderMap,
    Path(id): Path<u32>,
    Form(f): Form<Form_>,
) -> Response {
    dns_action(j, h, id, f, move |j, _| {
        let n = block_on(crate::wizard::takeover_apply(&wizard_env(j), id))?;
        Ok(format!("{n} record(s) re-tagged."))
    })
    .await
}

async fn dns_cleanup(
    State(j): State<Jmap>,
    h: HeaderMap,
    Path(id): Path<u32>,
    Form(f): Form<Form_>,
) -> Response {
    dns_action(j, h, id, f, move |j, f| {
        let rid = f.get("rid").cloned().unwrap_or_default();
        let n = block_on(crate::wizard::cleanup_apply(
            &wizard_env(j),
            id,
            &[rid],
            false,
        ))?;
        Ok(if n == 0 {
            "That record is not on the list of records this server may delete.".into()
        } else {
            "Deleted.".into()
        })
    })
    .await
}

// ---- integrations (superadmin) ----

const SECRET_INFO: [(&str, &str, &str); 2] = [
    (
        "postmark_account_token",
        "Postmark Account API token",
        "Creates servers and verifies domains. Found under API Tokens in your Postmark account.",
    ),
    (
        "cloudflare_token",
        "Cloudflare API token",
        "Needs Zone:DNS:Edit on the zones you manage.",
    ),
];

/// Tokens that are not needed for the setup to be complete: shown and saved like the others, never counted as missing.
const OPTIONAL_INFO: [(&str, &str, &str); 1] = [(
    "servanago_token",
    "ServanaGo token (scoped)",
    "Lets this server ask ServanaGo for its web hostnames (autodiscover, MTA-STS, the mail host) and their certificates. Use the scoped token: it can only touch sites whose notes start with this server's marker.",
)];

async fn integrations_page(State(j): State<Jmap>, h: HeaderMap) -> Response {
    gated(j, h, None, |j, a, _| {
        if !a.is_super {
            return Ok(Out::Deny(
                StatusCode::FORBIDDEN,
                "only a superadmin can manage integrations",
            ));
        }
        let secrets = SECRET_INFO
            .iter()
            .chain(OPTIONAL_INFO.iter())
            .map(|(name, label, help)| {
                Ok(SecretView {
                    name,
                    label,
                    help,
                    set: crate::secrets::is_set(&j.store, name)?,
                })
            })
            .collect::<StoreResult<Vec<_>>>()?;
        let audit = j
            .store
            .recent_audit(50)?
            .into_iter()
            .map(|(t, actor, event)| AuditView {
                when: crate::jmap_mail::rfc3339(t)
                    .replace('T', " ")
                    .trim_end_matches('Z')
                    .to_string(),
                actor,
                event,
            })
            .collect();
        render(IntegrationsPage {
            ctx: a.ctx(),
            available: j.vault.available(),
            secrets,
            audit,
        })
    })
    .await
}

async fn secret_save(State(j): State<Jmap>, h: HeaderMap, Form(f): Form<Form_>) -> Response {
    gated(j, h, Some(f), |j, a, f| {
        if !a.is_super {
            return Ok(Out::Deny(
                StatusCode::FORBIDDEN,
                "only a superadmin can manage integrations",
            ));
        }
        let name = f.get("name").map(String::as_str).unwrap_or("");
        let Some((_, label, _)) = SECRET_INFO
            .iter()
            .chain(OPTIONAL_INFO.iter())
            .find(|(n, _, _)| *n == name)
        else {
            return Ok(Out::Deny(StatusCode::NOT_FOUND, "not found"));
        };
        if f.get("action").map(String::as_str) == Some("remove") {
            crate::secrets::remove(&j.store, name)?;
            j.store.audit(&a.email, &format!("removed {label}"));
            set_flash(&j.store, a, true, &format!("{label} removed."));
        } else {
            let value = f
                .get("value")
                .map(|v| v.trim().to_string())
                .unwrap_or_default();
            let problem = if !j.vault.available() {
                Some("No encryption key is configured.")
            } else if value.is_empty()
                || value.len() > 512
                || value.chars().any(|c| c.is_whitespace() || c.is_control())
            {
                Some("That does not look like an API token.")
            } else {
                None
            };
            match problem {
                Some(p) => set_flash(&j.store, a, false, p),
                None => {
                    j.vault.put(&j.store, name, &value)?;
                    j.store.audit(&a.email, &format!("set {label}")); // the value itself is never logged
                    set_flash(&j.store, a, true, &format!("{label} saved."));
                }
            }
        }
        Ok(Out::Go("/ui/integrations".into()))
    })
    .await
}

// ---- app mail: SMTP logins for local applications (superadmin) ----

struct SmtpCredView {
    id: i64,
    name: String,
    account: String,
    from: String,
    per_hour: i64,
    sent_hour: i64,
    last_used: String,
    usable: bool,
}

struct SmtpLogView {
    when: String,
    credential: String,
    from: String,
    rcpts: String,
    size: i64,
    state: String,
}

struct NewLogin {
    name: String,
    password: String,
}

#[derive(Template)]
#[template(path = "smtp.html")]
struct SmtpPage {
    ctx: Ctx,
    listen: String,
    creds: Vec<SmtpCredView>,
    recent: Vec<SmtpLogView>,
    secret: Option<NewLogin>,
}

fn utc(t: i64) -> String {
    crate::jmap_mail::rfc3339(t)
        .replace('T', " ")
        .trim_end_matches('Z')
        .to_string()
}

fn smtp_view(j: &Jmap, a: &Actor, secret: Option<NewLogin>) -> StoreResult<Out> {
    let creds = j
        .store
        .smtp_credentials()?
        .into_iter()
        .map(|c| SmtpCredView {
            id: c.id,
            name: c.name,
            account: c.account,
            from: c.from,
            per_hour: c.per_hour,
            sent_hour: c.sent_hour,
            last_used: c.last_used.map(utc).unwrap_or_else(|| "never".into()),
            usable: c.usable,
        })
        .collect();
    let recent = j
        .store
        .smtp_recent(50)?
        .into_iter()
        .map(|r| {
            let state = match (r.outcome.as_str(), r.status, r.error) {
                ("queued", Some(s), Some(e)) if !e.is_empty() => format!("{s}: {e}"),
                ("queued", Some(s), _) => s,
                (o, _, _) => o.to_string(),
            };
            SmtpLogView {
                when: utc(r.at),
                credential: r.credential,
                from: r.from,
                rcpts: r.rcpts,
                size: r.size,
                state,
            }
        })
        .collect();
    render(SmtpPage {
        ctx: a.ctx(),
        listen: std::env::var("P2J_SMTP_LISTEN").unwrap_or_default(),
        creds,
        recent,
        secret,
    })
}

const ONLY_SUPER: &str = "only a superadmin can manage app mail";

async fn smtp_page(State(j): State<Jmap>, h: HeaderMap) -> Response {
    gated(j, h, None, |j, a, _| {
        if !a.is_super {
            return Ok(Out::Deny(StatusCode::FORBIDDEN, ONLY_SUPER));
        }
        smtp_view(j, a, None)
    })
    .await
}

async fn smtp_create(State(j): State<Jmap>, h: HeaderMap, Form(f): Form<Form_>) -> Response {
    gated(j, h, Some(f), |j, a, f| {
        if !a.is_super {
            return Ok(Out::Deny(StatusCode::FORBIDDEN, ONLY_SUPER));
        }
        let get = |k: &str| f.get(k).map(|v| v.trim().to_string()).unwrap_or_default();
        let per_hour = match get("per_hour").as_str() {
            "" => crate::smtp::DEFAULT_PER_HOUR,
            n => n.parse().unwrap_or(0),
        };
        match j
            .store
            .smtp_credential_create(&get("name"), &get("account"), &get("from"), per_hour)
        {
            Ok(password) => {
                let name = get("name").to_lowercase();
                j.store
                    .audit(&a.email, &format!("made the SMTP login {name}")); // the password itself is never logged
                smtp_view(j, a, Some(NewLogin { name, password }))
            }
            Err(m) => {
                set_flash(&j.store, a, false, &m);
                Ok(Out::Go("/ui/smtp".into()))
            }
        }
    })
    .await
}

async fn smtp_delete(State(j): State<Jmap>, h: HeaderMap, Form(f): Form<Form_>) -> Response {
    gated(j, h, Some(f), |j, a, f| {
        if !a.is_super {
            return Ok(Out::Deny(StatusCode::FORBIDDEN, ONLY_SUPER));
        }
        let id: i64 = f.get("id").and_then(|v| v.parse().ok()).unwrap_or(0);
        let name = j
            .store
            .smtp_credentials()?
            .into_iter()
            .find(|c| c.id == id)
            .map(|c| c.name);
        match (name, j.store.smtp_credential_delete(id)?) {
            (Some(name), true) => {
                j.store
                    .audit(&a.email, &format!("deleted the SMTP login {name}"));
                set_flash(&j.store, a, true, &format!("The login {name} was deleted."));
            }
            _ => set_flash(&j.store, a, false, "That login no longer exists."),
        }
        Ok(Out::Go("/ui/smtp".into()))
    })
    .await
}

// ---- Exchange devices, photo, audit copies ----

struct ExDevice {
    id: i64,
    name: String,
    created: String,
    last_used: String,
}

#[derive(Template)]
#[template(path = "exchange.html")]
struct ExchangePage {
    ctx: Ctx,
    creds: Vec<ExDevice>,
    secret: Option<NewLogin>,
    has_photo: bool,
}

fn exchange_view(j: &Jmap, a: &Actor, secret: Option<NewLogin>) -> StoreResult<Out> {
    let creds = j
        .store
        .exchange_credentials(a.acct)?
        .into_iter()
        .map(|(id, name, created, last)| ExDevice {
            id,
            name,
            created: utc(created)[..10].to_string(),
            last_used: last.map(utc).unwrap_or_else(|| "never".into()),
        })
        .collect();
    render(ExchangePage {
        ctx: a.ctx(),
        creds,
        secret,
        has_photo: j.store.photo(a.acct)?.is_some(),
    })
}

async fn exchange_page(State(j): State<Jmap>, h: HeaderMap) -> Response {
    gated_mail(j, h, None, |j, a, _| exchange_view(j, a, None)).await
}

async fn exchange_create(State(j): State<Jmap>, h: HeaderMap, Form(f): Form<Form_>) -> Response {
    gated_mail(j, h, Some(f), |j, a, f| {
        let name = f
            .get("name")
            .map(|v| v.trim().to_string())
            .unwrap_or_default();
        match j.store.exchange_credential_create(&a.email, &name) {
            Ok(password) => {
                j.store
                    .audit(&a.email, &format!("made the Exchange app password {name}")); // the password itself is never logged
                exchange_view(j, a, Some(NewLogin { name, password }))
            }
            Err(m) => {
                set_flash(&j.store, a, false, &m);
                Ok(Out::Go("/ui/exchange".into()))
            }
        }
    })
    .await
}

async fn exchange_delete(State(j): State<Jmap>, h: HeaderMap, Form(f): Form<Form_>) -> Response {
    gated_mail(j, h, Some(f), |j, a, f| {
        let id: i64 = f.get("id").and_then(|v| v.parse().ok()).unwrap_or(0);
        let name = j
            .store
            .exchange_credentials(a.acct)?
            .into_iter()
            .find(|c| c.0 == id)
            .map(|c| c.1);
        match (name, j.store.exchange_credential_delete(a.acct, id)?) {
            (Some(name), true) => {
                j.store.audit(
                    &a.email,
                    &format!("deleted the Exchange app password {name}"),
                );
                j.limiter.forget_verified();
                set_flash(
                    &j.store,
                    a,
                    true,
                    &format!("The app password for {name} was deleted."),
                );
            }
            _ => set_flash(&j.store, a, false, "That app password no longer exists."),
        }
        Ok(Out::Go("/ui/exchange".into()))
    })
    .await
}

async fn photo_get(State(j): State<Jmap>, h: HeaderMap) -> Response {
    gated_mail(j, h, None, |j, a, _| {
        Ok(match j.store.photo(a.acct)? {
            Some((mime, bytes)) => Out::Image(mime, bytes),
            None => Out::Deny(StatusCode::NOT_FOUND, "no photo"),
        })
    })
    .await
}

async fn photo_set(State(j): State<Jmap>, h: HeaderMap, Form(f): Form<Form_>) -> Response {
    gated_mail(j, h, Some(f), |j, a, f| {
        use base64::Engine as _;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(f.get("data").map(String::as_str).unwrap_or(""))
            .unwrap_or_default();
        Ok(match j.store.set_photo(a.acct, &bytes) {
            Ok(()) => {
                set_flash(&j.store, a, true, "Photo saved.");
                Out::Json(StatusCode::OK, serde_json::json!({"ok": true}))
            }
            Err(m) => Out::Json(StatusCode::BAD_REQUEST, serde_json::json!({"error": m})),
        })
    })
    .await
}

async fn photo_clear(State(j): State<Jmap>, h: HeaderMap, Form(f): Form<Form_>) -> Response {
    gated_mail(j, h, Some(f), |j, a, _| {
        j.store.clear_photo(a.acct)?;
        set_flash(&j.store, a, true, "Photo removed.");
        Ok(Out::Go("/ui/exchange".into()))
    })
    .await
}

struct RetentionRow {
    id: u32,
    name: String,
    days: String,
}

struct KeptRow {
    deleted: String,
    expires: String,
    account: String,
    kind: String,
    uid: String,
    payload: String,
}

#[derive(Template)]
#[template(path = "retention.html")]
struct RetentionPage {
    ctx: Ctx,
    domains: Vec<RetentionRow>,
    kept: Vec<KeptRow>,
    suggest: i64,
}

async fn retention_page(State(j): State<Jmap>, h: HeaderMap) -> Response {
    gated(j, h, None, |j, a, _| {
        if !a.is_super {
            return Ok(Out::Deny(StatusCode::FORBIDDEN, ONLY_SUPER));
        }
        let domains = j
            .store
            .domains()?
            .into_iter()
            .map(|d| {
                Ok(RetentionRow {
                    days: j
                        .store
                        .domain_retention(d.id)?
                        .map(|n| n.to_string())
                        .unwrap_or_default(),
                    id: d.id,
                    name: d.name,
                })
            })
            .collect::<StoreResult<Vec<_>>>()?;
        let kept: Vec<KeptRow> = j
            .store
            .kept_objects(200)?
            .into_iter()
            .map(|k| KeptRow {
                deleted: utc(k.deleted_at),
                expires: utc(k.expires_at),
                account: k.account,
                kind: k.kind,
                uid: k.uid,
                payload: k.payload,
            })
            .collect();
        j.store.audit(
            &a.email,
            &format!(
                "read {} audit copy(ies) of deleted events and contacts",
                kept.len()
            ),
        );
        render(RetentionPage {
            ctx: a.ctx(),
            domains,
            kept,
            suggest: crate::softdelete::DEFAULT_DAYS,
        })
    })
    .await
}

async fn retention_save(State(j): State<Jmap>, h: HeaderMap, Form(f): Form<Form_>) -> Response {
    gated(j, h, Some(f), |j, a, f| {
        if !a.is_super {
            return Ok(Out::Deny(StatusCode::FORBIDDEN, ONLY_SUPER));
        }
        let domain: u32 = f.get("domain").and_then(|v| v.parse().ok()).unwrap_or(0);
        let Some(name) = j.store.domain_name(domain)? else {
            set_flash(&j.store, a, false, "No such domain.");
            return Ok(Out::Go("/ui/retention".into()));
        };
        let days = match f.get("days").map(|v| v.trim()).unwrap_or("") {
            "" => None,
            n => match n.parse::<i64>() {
                Ok(n) => Some(n),
                Err(_) => {
                    set_flash(
                        &j.store,
                        a,
                        false,
                        "The number of days must be a whole number.",
                    );
                    return Ok(Out::Go("/ui/retention".into()));
                }
            },
        };
        match j.store.set_domain_retention(domain, days) {
            Ok(()) => {
                j.store.audit(
                    &a.email,
                    &match days {
                        Some(d) => format!(
                            "set audit copies of deleted events and contacts on {name} to {d} days"
                        ),
                        None => format!("turned off audit copies on {name}"),
                    },
                );
                set_flash(&j.store, a, true, "Saved.");
            }
            Err(m) => set_flash(&j.store, a, false, &m),
        }
        Ok(Out::Go("/ui/retention".into()))
    })
    .await
}

// ---- my account ----

async fn me_page(State(j): State<Jmap>, h: HeaderMap) -> Response {
    gated_open(j, h, None, |j, a, _| {
        let (secret, on) = j.store.totp_state(a.acct)?;
        let pending = secret
            .filter(|_| !on)
            .map(|s| (crate::totp::base32(&s), crate::totp::uri(&a.email, &s)));
        let passkeys: Vec<PasskeyRow> = j
            .store
            .passkeys(a.acct)?
            .into_iter()
            .map(|p| PasskeyRow {
                id: p.id,
                name: p.name,
                created: crate::jmap_mail::rfc3339(p.created)[..10].to_string(),
            })
            .collect();
        render(MePage {
            ctx: a.ctx(),
            sending: j.store.sendable(a.acct)?.join(", "),
            totp: on,
            must: a.is_super && !on && passkeys.is_empty(),
            second_factor: on || !passkeys.is_empty(),
            passkeys,
            pending,
        })
    })
    .await
}

async fn totp_start(State(j): State<Jmap>, h: HeaderMap, Form(f): Form<Form_>) -> Response {
    gated_open(j, h, Some(f), |j, a, _| {
        j.store.totp_begin(a.acct)?;
        Ok(Out::Go("/ui/me".into()))
    })
    .await
}

async fn totp_confirm(State(j): State<Jmap>, h: HeaderMap, Form(f): Form<Form_>) -> Response {
    gated_open(j, h, Some(f), |j, a, f| {
        let get = |k: &str| f.get(k).map(String::as_str).unwrap_or("");
        // A stolen session must not be able to enrol its own authenticator: the password is asked again.
        if login(&j.store, &j.limiter, &a.email, get("password"))? != Login::Ok(a.acct) {
            set_flash(&j.store, a, false, "The password is not correct.");
            return Ok(Out::Go("/ui/me".into()));
        }
        match j.store.totp_confirm(a.acct, get("code"), now())? {
            // The codes are shown on this response only; they are stored hashed.
            Some(codes) => {
                revoke_sessions(&j.store, a.acct, Some(&a.token_hash))?;
                j.limiter.forget_verified();
                render(RecoveryPage {
                    ctx: a.ctx(),
                    codes,
                })
            }
            None => {
                set_flash(
                    &j.store,
                    a,
                    false,
                    "That code is not right. Check the clock on your phone and try again.",
                );
                Ok(Out::Go("/ui/me".into()))
            }
        }
    })
    .await
}

// Adding or removing a passkey asks for the password again, like turning on the authenticator: a stolen session must not add its own second factor.
async fn passkey_begin(State(j): State<Jmap>, h: HeaderMap, Form(f): Form<Form_>) -> Response {
    gated_open(j, h, Some(f), |j, a, f| {
        let get = |k: &str| f.get(k).cloned().unwrap_or_default();
        // With a second factor already on, adding another needs it too: a stolen session and password must not be able to enrol the thief's own.
        if login_2fa(&j.store, &j.limiter, &a.email, &get("password"), &get("code"))? != Login::Ok(a.acct) {
            return Ok(Out::Json(StatusCode::FORBIDDEN, serde_json::json!({"error": "The password or authentication code is not correct."})));
        }
        if j.store.passkeys(a.acct)?.len() as i64 >= crate::passkeys::MAX_PASSKEYS {
            return Ok(Out::Json(StatusCode::BAD_REQUEST, serde_json::json!({"error": "There are too many passkeys on this account; remove one first."})));
        }
        Ok(Out::Json(StatusCode::OK, j.store.passkey_register_options(a.acct, &a.email)?))
    })
    .await
}

async fn passkey_finish(State(j): State<Jmap>, h: HeaderMap, Form(f): Form<Form_>) -> Response {
    gated_open(j, h, Some(f), |j, a, f| {
        let get = |k: &str| f.get(k).cloned().unwrap_or_default();
        let answer = serde_json::json!({"cid": get("cid"), "clientDataJSON": get("clientDataJSON"), "attestationObject": get("attestationObject")});
        Ok(match j.store.passkey_register_finish(a.acct, &get("name"), &answer) {
            Ok(()) => {
                revoke_sessions(&j.store, a.acct, Some(&a.token_hash))?;
                j.limiter.forget_verified();
                set_flash(&j.store, a, true, "Passkey added. Other sessions were signed out.");
                Out::Json(StatusCode::OK, serde_json::json!({"ok": true}))
            }
            Err(m) => Out::Json(StatusCode::BAD_REQUEST, serde_json::json!({"error": m})),
        })
    })
    .await
}

async fn passkey_delete(State(j): State<Jmap>, h: HeaderMap, Form(f): Form<Form_>) -> Response {
    gated_open(j, h, Some(f), |j, a, f| {
        let get = |k: &str| f.get(k).cloned().unwrap_or_default();
        // Removing one can leave the account with weaker sign-in, so it takes the second factor as well (as turning the authenticator off does).
        if login_2fa(
            &j.store,
            &j.limiter,
            &a.email,
            &get("password"),
            &get("code"),
        )? != Login::Ok(a.acct)
        {
            set_flash(
                &j.store,
                a,
                false,
                "The password or authentication code is not correct.",
            );
        } else if j.store.passkey_delete(a.acct, &get("id"))? {
            revoke_sessions(&j.store, a.acct, Some(&a.token_hash))?;
            j.limiter.forget_verified();
            set_flash(
                &j.store,
                a,
                true,
                "Passkey removed. Other sessions were signed out.",
            );
        } else {
            set_flash(&j.store, a, false, "That passkey no longer exists.");
        }
        Ok(Out::Go("/ui/me".into()))
    })
    .await
}

async fn totp_disable(State(j): State<Jmap>, h: HeaderMap, Form(f): Form<Form_>) -> Response {
    gated_open(j, h, Some(f), |j, a, f| {
        let get = |k: &str| f.get(k).cloned().unwrap_or_default();
        if login_2fa(
            &j.store,
            &j.limiter,
            &a.email,
            &get("password"),
            &get("code"),
        )? != Login::Ok(a.acct)
        {
            set_flash(&j.store, a, false, "Password or code is not correct.");
        } else {
            j.store.totp_disable(a.acct)?;
            revoke_sessions(&j.store, a.acct, Some(&a.token_hash))?;
            set_flash(
                &j.store,
                a,
                true,
                "Two-factor authentication is off. Other sessions were signed out.",
            );
        }
        Ok(Out::Go("/ui/me".into()))
    })
    .await
}

// ---- mail filter (Sieve) ----

/// The editor for script `id` (None: a new one). `typed` is what the user submitted when a save was refused, so it is not lost.
fn sieve_render(
    j: &Jmap,
    a: &Actor,
    id: Option<u64>,
    typed: Option<(String, String)>,
    err: Option<&str>,
) -> StoreResult<Out> {
    let list = j.store.scripts(a.acct)?;
    let found = id.and_then(|i| list.iter().find(|s| s.id == i));
    let current = found.map(|s| s.id);
    let (name, content) = match (typed, found) {
        (Some(t), _) => t,
        (None, Some(s)) => (
            s.name.clone(),
            j.store.script_text(a.acct, s.id)?.unwrap_or_default(),
        ),
        (None, None) => (String::new(), String::new()),
    };
    let is_active = found.is_some_and(|s| s.active);
    let mut ctx = a.ctx();
    if let Some(e) = err {
        ctx.err = Some(e.to_string());
        ctx.ok = None;
    }
    let scripts = list
        .into_iter()
        .map(|s| SieveItem {
            current: Some(s.id) == current,
            id: s.id,
            name: s.name,
            active: s.active,
        })
        .collect();
    render(SievePage {
        ctx,
        scripts,
        current,
        name,
        content,
        is_active,
        extensions: crate::jmap_sieve::EXTENSIONS.join(", "),
    })
}

fn recover_render(j: &Jmap, a: &Actor) -> StoreResult<Out> {
    let size = |n: i64| {
        if n >= 1 << 20 {
            format!("{:.1} MB", n as f64 / (1 << 20) as f64)
        } else {
            format!("{} KB", (n + 1023) / 1024)
        }
    };
    let day = |t: i64| {
        crate::jmap_mail::rfc3339(t)
            .replace('T', " ")
            .trim_end_matches('Z')
            .to_string()
    };
    let items = j
        .store
        .deleted_list(a.acct)?
        .into_iter()
        .map(|d| RecoverItem {
            id: d.id,
            subject: d.subject,
            sender: d.sender,
            received: day(d.received_at),
            deleted: day(d.deleted_at),
            size: size(d.size),
        })
        .collect();
    render(RecoverPage {
        ctx: a.ctx(),
        items,
        days: j.store.recovery_days(),
    })
}

async fn recover_page(State(j): State<Jmap>, h: HeaderMap) -> Response {
    gated_mail(j, h, None, |j, a, _| recover_render(j, a)).await
}

async fn recover_restore(State(j): State<Jmap>, h: HeaderMap, Form(f): Form<Form_>) -> Response {
    gated_mail(j, h, Some(f), |j, a, f| {
        let id: Option<u64> = f.get("id").and_then(|i| i.parse().ok());
        match id.map(|i| j.store.restore_deleted(a.acct, i)) {
            Some(Ok(true)) => set_flash(&j.store, a, true, "Message restored."),
            Some(Err(e)) => {
                tracing::warn!("restore: {e}");
                set_flash(&j.store, a, false, "That message could not be restored. If your storage is full, free some space first.")
            }
            _ => set_flash(&j.store, a, false, "That message is no longer available to restore."),
        }
        Ok(Out::Go("/ui/me/recover".into()))
    })
    .await
}

async fn sieve_page(
    State(j): State<Jmap>,
    h: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let id = q.get("id").and_then(|i| i.parse().ok());
    gated_mail(j, h, None, move |j, a, _| {
        sieve_render(j, a, id, None, None)
    })
    .await
}

async fn sieve_save(State(j): State<Jmap>, h: HeaderMap, Form(f): Form<Form_>) -> Response {
    gated_mail(j, h, Some(f), |j, a, f| {
        let name = f
            .get("name")
            .map(|n| n.trim().to_string())
            .unwrap_or_default();
        let content = f.get("content").cloned().unwrap_or_default();
        let id = j
            .store
            .scripts(a.acct)?
            .into_iter()
            .find(|s| s.name == name)
            .map(|s| s.id);
        let refuse =
            |m: &str| sieve_render(j, a, id, Some((name.clone(), content.clone())), Some(m));
        if name.is_empty() || name.len() > crate::jmap_sieve::MAX_NAME {
            return refuse("Give the script a name of up to 255 characters.");
        }
        if content.len() > crate::jmap_sieve::MAX_SCRIPT {
            return refuse("That script is too long.");
        }
        if id.is_none() && j.store.scripts(a.acct)?.len() as i64 >= crate::jmap_sieve::MAX_SCRIPTS {
            return refuse("You have reached the limit on scripts. Delete one first.");
        }
        if let Err(e) = crate::filter::validate(&content) {
            return refuse(&format!("The script is not valid: {e}"));
        }
        j.store.put_script(a.acct, &name, &content)?;
        let saved = j
            .store
            .scripts(a.acct)?
            .into_iter()
            .find(|s| s.name == name)
            .map(|s| s.id)
            .ok_or("saved script vanished")?;
        let activate = f.contains_key("activate");
        if activate {
            j.store.activate_script(a.acct, Some(&name))?;
        }
        set_flash(
            &j.store,
            a,
            true,
            if activate {
                "Script saved and active."
            } else {
                "Script saved."
            },
        );
        Ok(Out::Go(format!("/ui/me/sieve?id={saved}")))
    })
    .await
}

async fn sieve_active(State(j): State<Jmap>, h: HeaderMap, Form(f): Form<Form_>) -> Response {
    gated_mail(j, h, Some(f), |j, a, f| {
        let id: Option<u64> = f.get("id").and_then(|i| i.parse().ok());
        let name = j
            .store
            .scripts(a.acct)?
            .into_iter()
            .find(|s| Some(s.id) == id)
            .map(|s| s.name);
        match (name, f.get("on").map(String::as_str)) {
            (Some(n), Some("1")) => {
                j.store.activate_script(a.acct, Some(&n))?;
                set_flash(&j.store, a, true, "Script is now active.");
            }
            (Some(_), _) => {
                j.store.activate_script(a.acct, None)?;
                set_flash(
                    &j.store,
                    a,
                    true,
                    "Filtering is off. Mail goes straight to your inbox.",
                );
            }
            _ => set_flash(&j.store, a, false, "No such script."),
        }
        Ok(Out::Go(format!(
            "/ui/me/sieve{}",
            id.map(|i| format!("?id={i}")).unwrap_or_default()
        )))
    })
    .await
}

async fn sieve_delete(State(j): State<Jmap>, h: HeaderMap, Form(f): Form<Form_>) -> Response {
    gated_mail(j, h, Some(f), |j, a, f| {
        let id: Option<u64> = f.get("id").and_then(|i| i.parse().ok());
        if id.is_some_and(|i| j.store.delete_script(a.acct, i).unwrap_or(false)) {
            set_flash(&j.store, a, true, "Script deleted.");
            Ok(Out::Go("/ui/me/sieve".into()))
        } else {
            set_flash(
                &j.store,
                a,
                false,
                "That script is active or does not exist. Turn filtering off before deleting it.",
            );
            Ok(Out::Go("/ui/me/sieve".into()))
        }
    })
    .await
}

async fn me_password(State(j): State<Jmap>, h: HeaderMap, Form(f): Form<Form_>) -> Response {
    gated(j, h, Some(f), |j, a, f| {
        let (current, new) = (
            f.get("current").cloned().unwrap_or_default(),
            f.get("new").cloned().unwrap_or_default(),
        );
        if let Err(m) = password_ok(&new) {
            set_flash(&j.store, a, false, m);
        } else if login(&j.store, &j.limiter, &a.email, &current)? != Login::Ok(a.acct) {
            set_flash(&j.store, a, false, "The current password is not correct.");
        } else {
            j.store.set_password(&a.email, &new)?;
            j.limiter.forget_verified();
            revoke_sessions(&j.store, a.acct, Some(&a.token_hash))?;
            set_flash(
                &j.store,
                a,
                true,
                "Password changed. Other sessions were signed out.",
            );
        }
        Ok(Out::Go("/ui/me".into()))
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, http::Request};
    use base64::{Engine, engine::general_purpose::STANDARD as B64};
    use std::sync::Arc;
    use tower::ServiceExt;

    const ORIGIN: &str = "https://mail.test";

    struct Env {
        app: Router,
        store: Arc<Store>,
    }

    /// Superadmins must have 2FA before the admin pages open.
    fn enrol(store: &Store, email: &str) {
        let acct = store.account_by_email(email).unwrap().unwrap();
        store.totp_begin(acct).unwrap();
        let key = store.totp_state(acct).unwrap().0.unwrap();
        store
            .totp_confirm(
                acct,
                &crate::totp::code_at(&key, (now() / 30) as u64),
                now(),
            )
            .unwrap()
            .unwrap();
    }

    fn setup() -> Env {
        let dir = tempfile::tempdir().unwrap().keep();
        let store = Arc::new(Store::open(&dir).unwrap());
        for d in ["d1.org", "d2.org"] {
            store.create_domain(d).unwrap();
        }
        for (e, pw) in [
            ("root@d1.org", "root-password"),
            ("dan@d1.org", "dan-password"),
            ("uma@d1.org", "uma-password"),
            ("sam@d2.org", "sam-password"),
        ] {
            store.create_account(e).unwrap();
            store.set_password(e, pw).unwrap();
        }
        store.set_role("root@d1.org", "superadmin").unwrap();
        enrol(&store, "root@d1.org");
        store
            .set_domain_admin("dan@d1.org", "d1.org", true)
            .unwrap();
        let keyfile = dir.join("key");
        crate::secrets::generate_key_file(&keyfile).unwrap();
        let j = Jmap::new(store.clone(), ORIGIN, Default::default())
            .with_vault(crate::secrets::Vault::from_file(&keyfile).unwrap());
        Env {
            app: router(j.clone()).merge(crate::jmap::router(j)),
            store,
        }
    }

    struct Resp {
        status: StatusCode,
        headers: HeaderMap,
        body: String,
    }

    async fn send(app: &Router, req: Request<Body>) -> Resp {
        let r = app.clone().oneshot(req).await.unwrap();
        let (status, headers) = (r.status(), r.headers().clone());
        Resp {
            status,
            headers,
            body: String::from_utf8_lossy(
                &axum::body::to_bytes(r.into_body(), usize::MAX)
                    .await
                    .unwrap(),
            )
            .into_owned(),
        }
    }

    fn form_body(fields: &[(&str, &str)]) -> String {
        fields
            .iter()
            .map(|(k, v)| format!("{}={}", crate::oauth::pct(k), crate::oauth::pct(v)))
            .collect::<Vec<_>>()
            .join("&")
    }

    /// A signed-in browser: session cookie and the CSRF token the pages carry.
    struct Browser {
        cookie: String,
        csrf: String,
    }

    /// The current authenticator code of an enrolled account (the replay guard is reset so tests can sign in repeatedly).
    fn otp(e: &Env, email: &str) -> String {
        let acct = e.store.account_by_email(email).unwrap().unwrap();
        match e.store.totp_state(acct).unwrap() {
            (Some(k), true) => {
                e.store
                    .read(|c| Ok(c.execute("UPDATE accounts SET totp_last=0 WHERE id=?", [acct])?))
                    .unwrap();
                crate::totp::code_at(&k, (now() / 30) as u64)
            }
            _ => String::new(),
        }
    }

    async fn sign_in(e: &Env, email: &str, pw: &str) -> Browser {
        let r = send(
            &e.app,
            Request::post("/ui/login")
                .header("origin", ORIGIN)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(form_body(&[
                    ("email", email),
                    ("password", pw),
                    ("code", &otp(e, email)),
                ])))
                .unwrap(),
        )
        .await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{email}: {}", r.body);
        let cookie = r.headers[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let mut b = Browser {
            cookie,
            csrf: String::new(),
        };
        let page = b.get(e, "/ui/me").await;
        b.csrf = page
            .body
            .split("\"X-CSRF-Token\": \"")
            .nth(1)
            .and_then(|s| s.split('"').next())
            .unwrap()
            .to_string();
        b
    }

    impl Browser {
        async fn get(&self, e: &Env, path: &str) -> Resp {
            send(
                &e.app,
                Request::get(path)
                    .header("cookie", &self.cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
        }
        async fn post(&self, e: &Env, path: &str, fields: &[(&str, &str)]) -> Resp {
            let mut f = fields.to_vec();
            f.push(("_csrf", &self.csrf));
            self.post_raw(e, path, &form_body(&f), Some(ORIGIN)).await
        }
        async fn post_raw(&self, e: &Env, path: &str, body: &str, origin: Option<&str>) -> Resp {
            let mut r = Request::post(path)
                .header("cookie", &self.cookie)
                .header("content-type", "application/x-www-form-urlencoded");
            if let Some(o) = origin {
                r = r.header("origin", o);
            }
            send(&e.app, r.body(Body::from(body.to_string())).unwrap()).await
        }
        /// Follow a POST/redirect/GET and return the page that shows the flash message.
        async fn follow(&self, e: &Env, r: &Resp) -> Resp {
            assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
            self.get(e, r.headers[header::LOCATION].to_str().unwrap())
                .await
        }
    }

    fn basic(e: &Env, user: &str, pw: &str) -> impl std::future::Future<Output = StatusCode> {
        let app = e.app.clone();
        let h = format!("Basic {}", B64.encode(format!("{user}:{pw}")));
        async move {
            send(
                &app,
                Request::get("/jmap/session")
                    .header("authorization", h)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .status
        }
    }

    #[tokio::test]
    async fn sessions_cookies_csrf_and_origin() {
        let e = setup();
        let anon = send(
            &e.app,
            Request::get("/ui/domains").body(Body::empty()).unwrap(),
        )
        .await;
        assert_eq!(
            (
                anon.status,
                anon.headers[header::LOCATION].to_str().unwrap()
            ),
            (StatusCode::SEE_OTHER, "/ui/login")
        );
        let page = send(
            &e.app,
            Request::get("/ui/login").body(Body::empty()).unwrap(),
        )
        .await;
        assert!(
            page.headers[header::CONTENT_SECURITY_POLICY]
                .to_str()
                .unwrap()
                .contains("script-src 'self'")
                && page.headers["x-frame-options"] == "DENY"
                && page.headers[header::CACHE_CONTROL] == "no-store"
        );

        // htmx drops 4xx bodies by default, so a failed login showed no message; nav.js must swap them in
        let nav = send(
            &e.app,
            Request::get("/ui/assets/nav.js")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        let icon = send(
            &e.app,
            Request::get("/ui/assets/favicon.svg")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert!(
            icon.status == StatusCode::OK
                && icon.headers[header::CONTENT_TYPE] == "image/svg+xml"
                && page.body.contains(r#"href="/ui/assets/favicon.svg""#),
            "favicon is served and linked"
        );
        assert!(
            nav.body.contains("htmx:beforeSwap"),
            "nav.js must swap 4xx HTML pages (login error banner)"
        );

        // wrong password: no cookie; cross-origin login refused
        let bad = send(
            &e.app,
            Request::post("/ui/login")
                .header("origin", ORIGIN)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(form_body(&[
                    ("email", "root@d1.org"),
                    ("password", "nope"),
                ])))
                .unwrap(),
        )
        .await;
        assert_eq!(
            (
                bad.status,
                bad.headers.contains_key(header::SET_COOKIE),
                bad.body
                    .contains("Incorrect email, password or authentication code")
            ),
            (StatusCode::UNAUTHORIZED, false, true)
        );
        let evil = send(
            &e.app,
            Request::post("/ui/login")
                .header("origin", "https://evil.test")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(form_body(&[
                    ("email", "root@d1.org"),
                    ("password", "root-password"),
                ])))
                .unwrap(),
        )
        .await;
        assert_eq!(
            (evil.status, evil.headers.contains_key(header::SET_COOKIE)),
            (StatusCode::FORBIDDEN, false)
        );

        // the session cookie is host-locked, HttpOnly, SameSite and Secure behind https
        let r = send(
            &e.app,
            Request::post("/ui/login")
                .header("origin", ORIGIN)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(form_body(&[
                    ("email", "root@d1.org"),
                    ("password", "root-password"),
                    ("code", &otp(&e, "root@d1.org")),
                ])))
                .unwrap(),
        )
        .await;
        let c = r.headers[header::SET_COOKIE].to_str().unwrap();
        assert!(
            c.starts_with("__Host-p2j=")
                && c.contains("HttpOnly")
                && c.contains("SameSite=Lax")
                && c.contains("Secure")
                && c.contains("Path=/"),
            "{c}"
        );

        let root = sign_in(&e, "root@d1.org", "root-password").await;
        // a POST needs the CSRF token and our own origin
        assert_eq!(
            root.post_raw(&e, "/ui/domains", "name=new.org", Some(ORIGIN))
                .await
                .status,
            StatusCode::FORBIDDEN
        ); // no token
        assert_eq!(
            root.post_raw(
                &e,
                "/ui/domains",
                &format!("name=new.org&_csrf={}x", root.csrf),
                Some(ORIGIN)
            )
            .await
            .status,
            StatusCode::FORBIDDEN
        ); // wrong token
        assert_eq!(
            root.post_raw(
                &e,
                "/ui/domains",
                &format!("name=new.org&_csrf={}", root.csrf),
                Some("https://evil.test")
            )
            .await
            .status,
            StatusCode::FORBIDDEN
        ); // right token, wrong origin
        assert_eq!(e.store.domain_id("new.org").unwrap(), None);
        assert_eq!(
            root.post(&e, "/ui/domains", &[("name", "new.org")])
                .await
                .status,
            StatusCode::SEE_OTHER
        );
        assert!(e.store.domain_id("new.org").unwrap().is_some());
        // htmx sends the token as a header instead of a form field
        let hx = send(
            &e.app,
            Request::post("/ui/domains")
                .header("cookie", &root.cookie)
                .header("origin", ORIGIN)
                .header("x-csrf-token", &root.csrf)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from("name=htmx.org"))
                .unwrap(),
        )
        .await;
        assert_eq!(hx.status, StatusCode::SEE_OTHER);

        // an expired session is refused; logout ends the session server-side
        let me = sign_in(&e, "uma@d1.org", "uma-password").await;
        e.store.read(|c| Ok(c.execute("UPDATE ui_sessions SET expires_at=0 WHERE account_id=(SELECT id FROM accounts WHERE email='uma@d1.org')", [])?)).unwrap();
        assert_eq!(me.get(&e, "/ui/me").await.status, StatusCode::SEE_OTHER);
        let me = sign_in(&e, "uma@d1.org", "uma-password").await;
        let out = me.post(&e, "/ui/logout", &[]).await;
        assert!(
            out.headers[header::SET_COOKIE]
                .to_str()
                .unwrap()
                .contains("Max-Age=0")
        );
        assert_eq!(
            me.get(&e, "/ui/me").await.headers[header::LOCATION],
            "/ui/login"
        ); // the old cookie is dead

        // static assets need no session and are never executable user content
        let js = send(
            &e.app,
            Request::get("/ui/assets/htmx.min.js")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(
            (
                js.status,
                js.headers[header::CONTENT_TYPE]
                    .to_str()
                    .unwrap()
                    .starts_with("text/javascript"),
                js.body.len() > 10_000
            ),
            (StatusCode::OK, true, true)
        );
        assert_eq!(
            send(
                &e.app,
                Request::get("/ui/assets/..%2fCargo.toml")
                    .body(Body::empty())
                    .unwrap()
            )
            .await
            .status,
            StatusCode::NOT_FOUND
        );
    }

    #[tokio::test]
    async fn roles_keep_domains_and_superadmins_apart() {
        let e = setup();
        let (d1, d2) = (
            e.store.domain_id("d1.org").unwrap().unwrap(),
            e.store.domain_id("d2.org").unwrap().unwrap(),
        );
        let (root, dan, uma) = (
            sign_in(&e, "root@d1.org", "root-password").await,
            sign_in(&e, "dan@d1.org", "dan-password").await,
            sign_in(&e, "uma@d1.org", "uma-password").await,
        );
        let id_of = |email: &str| e.store.account_by_email(email).unwrap().unwrap();

        // a plain user has no admin pages
        assert_eq!(
            uma.get(&e, "/ui/domains").await.headers[header::LOCATION],
            "/ui/me"
        );
        assert_eq!(
            uma.get(&e, &format!("/ui/domains/{d1}")).await.status,
            StatusCode::NOT_FOUND
        );
        // a domain admin sees only their domain, and cannot add domains or admins
        let list = dan.get(&e, "/ui/domains").await.body;
        assert!(list.contains("d1.org") && !list.contains("d2.org"));
        assert_eq!(
            dan.get(&e, &format!("/ui/domains/{d2}")).await.status,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            dan.post(&e, "/ui/domains", &[("name", "x.org")])
                .await
                .status,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            dan.post(
                &e,
                &format!("/ui/domains/{d1}/admins"),
                &[("email", "uma@d1.org"), ("on", "1")]
            )
            .await
            .status,
            StatusCode::FORBIDDEN
        );
        // the URL cannot be used to reach an account of another domain, or a superadmin
        let sam = id_of("sam@d2.org");
        assert_eq!(
            dan.post(
                &e,
                &format!("/ui/domains/{d1}/accounts/{sam}/password"),
                &[("password", "hijacked-pw")]
            )
            .await
            .status,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            dan.post(
                &e,
                &format!("/ui/domains/{d2}/accounts/{sam}/password"),
                &[("password", "hijacked-pw")]
            )
            .await
            .status,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            dan.post(
                &e,
                &format!(
                    "/ui/domains/{d1}/accounts/{}/password",
                    id_of("root@d1.org")
                ),
                &[("password", "hijacked-pw")]
            )
            .await
            .status,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            basic(&e, "sam@d2.org", "sam-password").await,
            StatusCode::OK
        ); // nothing changed
        assert_eq!(
            sign_in_status(&e, "root@d1.org", "root-password").await,
            StatusCode::SEE_OTHER
        );
        // an account of d1 that also administers d2 is out of reach for the d1 admin: resetting it would be a way into d2
        e.store
            .set_domain_admin("uma@d1.org", "d1.org", true)
            .unwrap();
        e.store
            .set_domain_admin("uma@d1.org", "d2.org", true)
            .unwrap();
        let uma_id = id_of("uma@d1.org");
        assert_eq!(
            dan.post(
                &e,
                &format!("/ui/domains/{d1}/accounts/{uma_id}/password"),
                &[("password", "hijacked-pw")]
            )
            .await
            .status,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            dan.post(
                &e,
                &format!("/ui/domains/{d1}/accounts/{uma_id}/enabled"),
                &[("enabled", "0")]
            )
            .await
            .status,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            basic(&e, "uma@d1.org", "uma-password").await,
            StatusCode::OK
        );
        e.store
            .set_domain_admin("uma@d1.org", "d2.org", false)
            .unwrap(); // back to a plain d1 admin: now manageable (same powers as dan)
        assert_eq!(
            dan.post(
                &e,
                &format!("/ui/domains/{d1}/accounts/{uma_id}/enabled"),
                &[("enabled", "1")]
            )
            .await
            .status,
            StatusCode::SEE_OTHER
        );
        e.store
            .set_domain_admin("uma@d1.org", "d1.org", false)
            .unwrap();

        // domain admin work: add an account, an alias to it, and reject bad input with a flash message
        let r = dan
            .post(
                &e,
                &format!("/ui/domains/{d1}/accounts"),
                &[("local", "zed"), ("password", "short")],
            )
            .await;
        assert!(
            dan.follow(&e, &r)
                .await
                .body
                .contains("at least 8 characters")
        );
        assert_eq!(e.store.account_by_email("zed@d1.org").unwrap(), None);
        let r = dan
            .post(
                &e,
                &format!("/ui/domains/{d1}/accounts"),
                &[("local", "zed"), ("password", "zed-password")],
            )
            .await;
        assert!(
            dan.follow(&e, &r)
                .await
                .body
                .contains("Created zed@d1.org.")
        );
        assert_eq!(
            basic(&e, "zed@d1.org", "zed-password").await,
            StatusCode::OK
        );
        let r = dan
            .post(
                &e,
                &format!("/ui/domains/{d1}/aliases"),
                &[("local", "sales"), ("targets", "zed@d1.org, uma@d1.org")],
            )
            .await;
        let page = dan.follow(&e, &r).await.body;
        assert!(page.contains("Saved sales@d1.org.") && page.contains("zed@d1.org, uma@d1.org"));
        assert_eq!(e.store.resolve_recipient("sales@d1.org").unwrap().len(), 2);
        // an alias may only point at accounts the admin manages; what they typed is shown escaped, never as markup
        let r = dan
            .post(
                &e,
                &format!("/ui/domains/{d1}/aliases"),
                &[("local", "leak"), ("targets", "sam@d2.org")],
            )
            .await;
        assert!(
            dan.follow(&e, &r)
                .await
                .body
                .contains("not an account you manage")
        );
        let r = dan
            .post(
                &e,
                &format!("/ui/domains/{d1}/aliases"),
                &[("local", "x"), ("targets", "<img src=x onerror=alert(1)>")],
            )
            .await;
        let page = dan.follow(&e, &r).await.body;
        assert!(
            page.contains("&#60;img") && !page.contains("<img"),
            "{page}"
        ); // askama escapes < as &#60;
        // deleting through another domain's URL does nothing
        assert_eq!(
            dan.post(
                &e,
                &format!("/ui/domains/{d1}/aliases/delete"),
                &[("address", "sales@d1.org")]
            )
            .await
            .status,
            StatusCode::SEE_OTHER
        );
        assert!(
            e.store
                .resolve_recipient("sales@d1.org")
                .unwrap()
                .is_empty()
        );
        // a superadmin can do what a domain admin cannot
        assert_eq!(
            root.post(
                &e,
                &format!("/ui/domains/{d2}/admins"),
                &[("email", "sam@d2.org"), ("on", "1")]
            )
            .await
            .status,
            StatusCode::SEE_OTHER
        );
        assert_eq!(e.store.admin_domains(sam).unwrap(), vec![d2]);
        assert!(
            root.get(&e, &format!("/ui/domains/{d2}"))
                .await
                .body
                .contains("sam@d2.org")
        );
    }

    #[tokio::test]
    async fn sieve_editor_checks_saves_activates_and_stays_private() {
        let e = setup();
        let uma = sign_in(&e, "uma@d1.org", "uma-password").await;
        let acct = e.store.account_by_email("uma@d1.org").unwrap().unwrap();
        assert!(
            uma.get(&e, "/ui/me/sieve")
                .await
                .body
                .contains("+ New script")
        );

        // a script that does not compile is refused on the same page, keeps what was typed, and stores nothing
        let r = uma
            .post(
                &e,
                "/ui/me/sieve/save",
                &[("name", "main"), ("content", "fileinto \"x\"; garbage(")],
            )
            .await;
        assert_eq!(r.status, StatusCode::OK);
        assert!(
            r.body.contains("The script is not valid") && r.body.contains("garbage("),
            "{}",
            r.body
        );
        assert!(e.store.scripts(acct).unwrap().is_empty());

        // save and activate; the text is shown back HTML-escaped
        let script = "require \"fileinto\";\n# <b>note</b>\nfileinto \"Lists\";";
        let r = uma
            .post(
                &e,
                "/ui/me/sieve/save",
                &[("name", "main"), ("content", script), ("activate", "1")],
            )
            .await;
        let page = uma.follow(&e, &r).await;
        assert!(
            page.body.contains("Script saved and active.")
                && page.body.contains("&#60;b&#62;note&#60;/b&#62;")
                && !page.body.contains("<b>note</b>"),
            "{}",
            page.body
        );
        let list = e.store.scripts(acct).unwrap();
        assert_eq!(
            (list.len(), list[0].name.as_str(), list[0].active),
            (1, "main", true)
        );
        let id = list[0].id.to_string();
        assert_eq!(
            e.store.script_text(acct, list[0].id).unwrap().as_deref(),
            Some(script)
        );

        // an active script cannot be deleted; turning filtering off allows it
        let r = uma.post(&e, "/ui/me/sieve/delete", &[("id", &id)]).await;
        assert!(
            uma.follow(&e, &r)
                .await
                .body
                .contains("active or does not exist")
        );
        assert_eq!(e.store.scripts(acct).unwrap().len(), 1);
        let r = uma
            .post(&e, "/ui/me/sieve/active", &[("id", &id), ("on", "0")])
            .await;
        assert!(uma.follow(&e, &r).await.body.contains("Filtering is off"));
        assert!(!e.store.scripts(acct).unwrap()[0].active);

        // another account cannot read or delete it; a forged or cross-origin post is refused
        let dan = sign_in(&e, "dan@d1.org", "dan-password").await;
        assert!(
            uma.get(&e, &format!("/ui/me/sieve?id={id}"))
                .await
                .body
                .contains("note")
        ); // the marker is visible to its owner...
        assert!(
            !dan.get(&e, &format!("/ui/me/sieve?id={id}"))
                .await
                .body
                .contains("note</b>")
                && !dan
                    .get(&e, &format!("/ui/me/sieve?id={id}"))
                    .await
                    .body
                    .contains("note&#60;")
        ); // ...and not to others
        let r = dan.post(&e, "/ui/me/sieve/delete", &[("id", &id)]).await;
        assert!(
            dan.follow(&e, &r)
                .await
                .body
                .contains("active or does not exist")
        );
        assert_eq!(e.store.scripts(acct).unwrap().len(), 1);
        assert_eq!(
            uma.post_raw(
                &e,
                "/ui/me/sieve/delete",
                &form_body(&[("id", &id)]),
                Some(ORIGIN)
            )
            .await
            .status,
            StatusCode::FORBIDDEN
        ); // no CSRF token
        assert_eq!(
            uma.post_raw(
                &e,
                "/ui/me/sieve/delete",
                &form_body(&[("id", &id), ("_csrf", &uma.csrf)]),
                Some("https://evil.test")
            )
            .await
            .status,
            StatusCode::FORBIDDEN
        );

        let r = uma.post(&e, "/ui/me/sieve/delete", &[("id", &id)]).await;
        assert!(uma.follow(&e, &r).await.body.contains("Script deleted."));
        assert!(e.store.scripts(acct).unwrap().is_empty());
    }

    #[tokio::test]
    async fn password_change_and_disable_take_effect_immediately() {
        let e = setup();
        let d1 = e.store.domain_id("d1.org").unwrap().unwrap();
        let (dan, uma) = (
            sign_in(&e, "dan@d1.org", "dan-password").await,
            sign_in(&e, "uma@d1.org", "uma-password").await,
        );
        let uid0 = e.store.account_by_email("uma@d1.org").unwrap().unwrap();
        let push_rows = || {
            e.store
                .read(|c| {
                    Ok(c.query_row(
                        "SELECT COUNT(*) FROM push_subscriptions WHERE account_id=?",
                        [uid0],
                        |r| r.get::<_, i64>(0),
                    )?)
                })
                .unwrap()
        };
        e.store.read(|c| Ok(c.execute("INSERT INTO push_subscriptions (account_id, device_client_id, url, verification_code, expires_at) VALUES (?,'d','https://relay.example.com/x','c',?)", rusqlite::params![uid0, now() + 3600])?)).unwrap();
        // warm the 60 s login cache, then change the password: the old one must stop working at once
        assert_eq!(
            basic(&e, "uma@d1.org", "uma-password").await,
            StatusCode::OK
        );
        let r = uma
            .post(
                &e,
                "/ui/me/password",
                &[("current", "wrong"), ("new", "new-password-1")],
            )
            .await;
        assert!(
            uma.follow(&e, &r)
                .await
                .body
                .contains("current password is not correct")
        );
        let r = uma
            .post(
                &e,
                "/ui/me/password",
                &[("current", "uma-password"), ("new", "new-password-1")],
            )
            .await;
        assert!(uma.follow(&e, &r).await.body.contains("Password changed"));
        assert_eq!(
            (
                basic(&e, "uma@d1.org", "uma-password").await,
                basic(&e, "uma@d1.org", "new-password-1").await
            ),
            (StatusCode::UNAUTHORIZED, StatusCode::OK)
        );
        assert_eq!(push_rows(), 0); // the devices that were signed in must sign in (and subscribe) again
        assert_eq!(uma.get(&e, "/ui/me").await.status, StatusCode::OK); // this session survives, other ones would not

        // a domain admin disabling an account cuts off password, cached login and web session together
        let uma2 = sign_in(&e, "uma@d1.org", "new-password-1").await;
        assert_eq!(
            basic(&e, "uma@d1.org", "new-password-1").await,
            StatusCode::OK
        );
        let uid = e.store.account_by_email("uma@d1.org").unwrap().unwrap();
        assert_eq!(
            dan.post(
                &e,
                &format!("/ui/domains/{d1}/accounts/{uid}/enabled"),
                &[("enabled", "0")]
            )
            .await
            .status,
            StatusCode::SEE_OTHER
        );
        assert_eq!(
            basic(&e, "uma@d1.org", "new-password-1").await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(uma2.get(&e, "/ui/me").await.status, StatusCode::SEE_OTHER);
        assert_eq!(
            sign_in_status(&e, "uma@d1.org", "new-password-1").await,
            StatusCode::UNAUTHORIZED
        );
        // nobody can disable themselves
        let did = e.store.account_by_email("dan@d1.org").unwrap().unwrap();
        let r = dan
            .post(
                &e,
                &format!("/ui/domains/{d1}/accounts/{did}/enabled"),
                &[("enabled", "0")],
            )
            .await;
        assert!(
            dan.follow(&e, &r)
                .await
                .body
                .contains("cannot disable your own account")
        );
        assert_eq!(dan.get(&e, "/ui/me").await.status, StatusCode::OK);
    }

    #[tokio::test]
    async fn integrations_store_tokens_encrypted_for_superadmins_only() {
        let e = setup();
        let (root, dan) = (
            sign_in(&e, "root@d1.org", "root-password").await,
            sign_in(&e, "dan@d1.org", "dan-password").await,
        );
        // a domain admin cannot see or change credentials
        assert_eq!(
            dan.get(&e, "/ui/integrations").await.status,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            dan.post(
                &e,
                "/ui/integrations/secret",
                &[
                    ("name", "cloudflare_token"),
                    ("value", "stolen"),
                    ("action", "set")
                ]
            )
            .await
            .status,
            StatusCode::FORBIDDEN
        );
        assert!(!crate::secrets::is_set(&e.store, "cloudflare_token").unwrap());

        let page = root.get(&e, "/ui/integrations").await.body;
        assert!(
            page.contains("Cloudflare API token") && page.contains("not set"),
            "{page}"
        );
        let r = root
            .post(
                &e,
                "/ui/integrations/secret",
                &[
                    ("name", "cloudflare_token"),
                    ("value", "  cf-token-1234567890  "),
                    ("action", "set"),
                ],
            )
            .await;
        let page = root.follow(&e, &r).await.body;
        assert!(
            page.contains("Cloudflare API token saved.") && page.contains("badge text-bg-success"),
            "{page}"
        );
        // stored encrypted, never echoed back, and the change is in the audit log (without the value)
        let raw: Vec<u8> = e
            .store
            .read(|c| {
                Ok(c.query_row(
                    "SELECT value FROM secrets WHERE name='cloudflare_token'",
                    [],
                    |r| r.get(0),
                )?)
            })
            .unwrap();
        assert!(!String::from_utf8_lossy(&raw).contains("cf-token-1234567890"));
        let page = root.get(&e, "/ui/integrations").await.body;
        assert!(
            !page.contains("cf-token-1234567890")
                && page.contains("set Cloudflare API token")
                && page.contains("root@d1.org")
        );
        assert!(
            e.store
                .recent_audit(10)
                .unwrap()
                .iter()
                .all(|(_, _, ev)| !ev.contains("cf-token"))
        );
        // junk values, unknown names and a missing key are refused
        for bad in ["", "two words", "tab\there", &"x".repeat(600)] {
            let r = root
                .post(
                    &e,
                    "/ui/integrations/secret",
                    &[
                        ("name", "postmark_account_token"),
                        ("value", bad),
                        ("action", "set"),
                    ],
                )
                .await;
            assert!(
                root.follow(&e, &r)
                    .await
                    .body
                    .contains("does not look like an API token"),
                "{bad:?}"
            );
        }
        assert!(!crate::secrets::is_set(&e.store, "postmark_account_token").unwrap());
        assert_eq!(
            root.post(
                &e,
                "/ui/integrations/secret",
                &[
                    ("name", "oidc_signing_key"),
                    ("value", "x"),
                    ("action", "remove")
                ]
            )
            .await
            .status,
            StatusCode::NOT_FOUND
        );
        let r = root
            .post(
                &e,
                "/ui/integrations/secret",
                &[
                    ("name", "cloudflare_token"),
                    ("value", "-"),
                    ("action", "remove"),
                ],
            )
            .await;
        assert!(root.follow(&e, &r).await.body.contains("removed."));
        assert!(!crate::secrets::is_set(&e.store, "cloudflare_token").unwrap());
        // without a key the page says so and saving is refused
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path()).unwrap());
        store.create_account("a@b.org").unwrap();
        store.set_password("a@b.org", "password-1").unwrap();
        store.set_role("a@b.org", "superadmin").unwrap();
        enrol(&store, "a@b.org");
        let j = Jmap::new(store.clone(), ORIGIN, Default::default());
        let nokey = Env {
            app: router(j.clone()).merge(crate::jmap::router(j)),
            store,
        };
        let b = sign_in(&nokey, "a@b.org", "password-1").await;
        assert!(
            b.get(&nokey, "/ui/integrations")
                .await
                .body
                .contains("No encryption key is configured")
        );
        let r = b
            .post(
                &nokey,
                "/ui/integrations/secret",
                &[
                    ("name", "cloudflare_token"),
                    ("value", "abc123"),
                    ("action", "set"),
                ],
            )
            .await;
        assert!(
            b.follow(&nokey, &r)
                .await
                .body
                .contains("No encryption key is configured.")
        );
        assert!(!crate::secrets::is_set(&nokey.store, "cloudflare_token").unwrap());
    }

    #[tokio::test]
    async fn inbound_mail_settings_and_dns_decisions_belong_to_superadmins() {
        use crate::{cloudflare::tests as cfm, pm_admin::tests as pmm};
        use serde_json::json;
        let dir = tempfile::tempdir().unwrap().keep();
        let store = Arc::new(Store::open(&dir).unwrap());
        store.create_domain("example.com").unwrap();
        for (e, pw) in [
            ("root@example.com", "root-password"),
            ("dan@example.com", "dan-password"),
            ("ann@example.com", "ann-password"),
        ] {
            store.create_account(e).unwrap();
            store.set_password(e, pw).unwrap();
        }
        store.set_role("root@example.com", "superadmin").unwrap();
        enrol(&store, "root@example.com");
        store
            .set_domain_admin("dan@example.com", "example.com", true)
            .unwrap();
        let key = dir.join("key");
        crate::secrets::generate_key_file(&key).unwrap();
        let vault = crate::secrets::Vault::from_file(&key).unwrap();
        vault.put(&store, "cloudflare_token", "good-token").unwrap();
        vault
            .put(&store, "postmark_account_token", pmm::ACCOUNT)
            .unwrap();
        let (cf, pm): (cfm::S, pmm::S) = (Default::default(), Default::default());
        let cfg = crate::wizard::Integrations {
            cf_base: cfm::serve(cf.clone()).await.base.clone(),
            pm_base: pmm::serve(pm.clone()).await,
            ..Default::default()
        };
        let j = Jmap::new(store.clone(), ORIGIN, Default::default())
            .with_vault(vault)
            .with_integrations(cfg);
        let e = Env {
            app: router(j.clone()).merge(crate::jmap::router(j)),
            store,
        };
        let (root, dan) = (
            sign_in(&e, "root@example.com", "root-password").await,
            sign_in(&e, "dan@example.com", "dan-password").await,
        );
        // a domain admin may not read or change any of it
        assert_eq!(
            dan.get(&e, "/ui/domains/1/mail").await.status,
            StatusCode::FORBIDDEN
        );
        for p in [
            "mail/settings",
            "dns/adopt",
            "dns/skip",
            "dns/takeover",
            "dns/cleanup",
        ] {
            assert_eq!(
                dan.post(&e, &format!("/ui/domains/1/{p}"), &[])
                    .await
                    .status,
                StatusCode::FORBIDDEN,
                "{p}"
            );
        }
        // the page renders; an impossible combination and an unknown report account are refused with a reason
        assert!(
            root.get(&e, "/ui/domains/1/mail")
                .await
                .body
                .contains("Where mail arrives")
        );
        let save = |mode: &'static str, mtasts: &'static str, report: &'static str| {
            let root = &root;
            let e = &e;
            async move {
                let r = root
                    .post(
                        e,
                        "/ui/domains/1/mail/settings",
                        &[
                            ("mode", mode),
                            ("spf_all", "~all"),
                            ("dmarc_policy", "none"),
                            ("mtasts_mode", mtasts),
                            ("report_account", report),
                        ],
                    )
                    .await;
                root.follow(e, &r).await.body
            }
        };
        assert!(
            save("both", "enforce", "")
                .await
                .contains("not allowed while Postmark is the backup")
        );
        assert!(
            save("direct", "testing", "nobody@example.com")
                .await
                .contains("no account has that address")
        );
        assert!(
            save("direct", "enforce", "ann@example.com")
                .await
                .contains("Saved.")
        );
        let m = e.store.domain_mail(1).unwrap();
        assert_eq!(
            (
                m.mode.as_str(),
                m.mtasts_mode.as_str(),
                m.report_account.is_some()
            ),
            ("direct", "enforce", true)
        );
        assert_eq!(
            e.store
                .resolve_recipient("dmarc@example.com")
                .unwrap()
                .len(),
            1
        );
        save("postmark", "testing", "ann@example.com").await;

        // a foreign SPF is proposed on the page and adopted from it
        pm.lock().unwrap().dns_visible = true;
        pm.lock().unwrap().mx_visible = true;
        cf.lock().unwrap().records.push(json!({"id": "s", "type": "TXT", "name": "example.com", "content": "v=spf1 include:_spf.google.com -all"}));
        let r = root.post(&e, "/ui/domains/1/setup/run", &[]).await;
        let page = root.follow(&e, &r).await.body;
        assert!(page.contains("needs your decision"), "{page}");
        let page = root.get(&e, "/ui/domains/1/mail").await.body;
        assert!(
            page.contains("include:spf.mtasv.net") && page.contains("Adopt"),
            "{page}"
        );
        let r = root
            .post(
                &e,
                "/ui/domains/1/dns/adopt",
                &[("pid", "1"), ("text", "hello")],
            )
            .await;
        assert!(
            root.follow(&e, &r)
                .await
                .body
                .contains("starts with v=spf1")
        );
        let r = root
            .post(&e, "/ui/domains/1/dns/adopt", &[("pid", "1")])
            .await;
        assert!(root.follow(&e, &r).await.body.contains("merged value"));
        assert_eq!(
            cf.lock()
                .unwrap()
                .records
                .iter()
                .find(|x| x["id"] == "s")
                .unwrap()["content"],
            "v=spf1 include:_spf.google.com include:spf.mtasv.net -all"
        );
        // clean-up only deletes what is on the list: a foreign record's id deletes nothing
        cf.lock()
            .unwrap()
            .records
            .push(json!({"id": "f", "type": "TXT", "name": "x.example.com", "content": "x"}));
        let r = root
            .post(&e, "/ui/domains/1/dns/cleanup", &[("rid", "f")])
            .await;
        assert!(root.follow(&e, &r).await.body.contains("not on the list"));
        assert!(cf.lock().unwrap().records.iter().any(|x| x["id"] == "f"));
    }

    #[tokio::test]
    async fn domain_setup_runs_from_the_ui_for_superadmins_only() {
        use crate::{cloudflare::tests as cfm, pm_admin::tests as pmm};
        let dir = tempfile::tempdir().unwrap().keep();
        let store = Arc::new(Store::open(&dir).unwrap());
        store.create_domain("example.com").unwrap();
        for (e, pw) in [
            ("root@example.com", "root-password"),
            ("dan@example.com", "dan-password"),
        ] {
            store.create_account(e).unwrap();
            store.set_password(e, pw).unwrap();
        }
        store.set_role("root@example.com", "superadmin").unwrap();
        enrol(&store, "root@example.com");
        store
            .set_domain_admin("dan@example.com", "example.com", true)
            .unwrap();
        let key = dir.join("key");
        crate::secrets::generate_key_file(&key).unwrap();
        let vault = crate::secrets::Vault::from_file(&key).unwrap();
        vault.put(&store, "cloudflare_token", "good-token").unwrap();
        vault
            .put(&store, "postmark_account_token", pmm::ACCOUNT)
            .unwrap();
        let (cf, pm): (cfm::S, pmm::S) = (Default::default(), Default::default());
        let cfg = crate::wizard::Integrations {
            cf_base: cfm::serve(cf.clone()).await.base.clone(),
            pm_base: pmm::serve(pm.clone()).await,
            ..Default::default()
        };
        let j = Jmap::new(store.clone(), ORIGIN, Default::default())
            .with_vault(vault)
            .with_integrations(cfg);
        let e = Env {
            app: router(j.clone()).merge(crate::jmap::router(j)),
            store,
        };
        let (root, dan) = (
            sign_in(&e, "root@example.com", "root-password").await,
            sign_in(&e, "dan@example.com", "dan-password").await,
        );

        // the domain admin sees the status but cannot run, check or change anything
        let page = dan.get(&e, "/ui/domains/1").await.body;
        assert!(
            page.contains("Not set up yet") && !page.contains("Run setup"),
            "{page}"
        );
        assert_eq!(
            dan.post(&e, "/ui/domains/1/setup/run", &[]).await.status,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            dan.post(
                &e,
                "/ui/domains/1/setup/inbound-name",
                &[("name", "in.example.com")]
            )
            .await
            .status,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            dan.get(&e, "/ui/domains/1/drift").await.status,
            StatusCode::FORBIDDEN
        );
        assert!(cf.lock().unwrap().batches.is_empty() && pm.lock().unwrap().servers.is_empty());

        // a superadmin runs it: DNS is written, then it waits for Postmark to see the records
        assert!(
            root.get(&e, "/ui/domains/1")
                .await
                .body
                .contains("Run setup")
        );
        let r = root.post(&e, "/ui/domains/1/setup/run", &[]).await;
        let page = root.follow(&e, &r).await.body;
        assert!(
            page.contains("DKIM and Return-Path: Postmark cannot see the DNS records yet"),
            "{page}"
        );
        assert!(
            page.contains("Cloudflare zone")
                && page.contains("DNS records")
                && page.contains("badge text-bg-warning")
                && !page.contains(">ready<"),
            "{page}"
        );
        assert_eq!(cf.lock().unwrap().records.len(), 3);
        // the domain admin now sees the same status, still without controls
        let seen = dan.get(&e, "/ui/domains/1").await.body;
        assert!(seen.contains("Postmark server") && !seen.contains("Run again"));

        // the drift view is read-only and lists what it compared
        let drift = root.get(&e, "/ui/domains/1/drift").await.body;
        assert!(
            drift.contains("DNS MX example.com")
                && drift.contains("Postmark inbound hook")
                && drift.contains("as expected"),
            "{drift}"
        );

        // DNS and the MX become visible; running again completes the setup
        pm.lock().unwrap().dns_visible = true;
        pm.lock().unwrap().mx_visible = true;
        let r = root.post(&e, "/ui/domains/1/setup/run", &[]).await;
        let page = root.follow(&e, &r).await.body;
        assert!(
            page.contains("Setup is complete.") && page.contains(">ready<"),
            "{page}"
        );
        assert!(
            e.store
                .recent_audit(10)
                .unwrap()
                .iter()
                .any(|(_, who, ev)| who == "root@example.com"
                    && ev == "ran the Cloudflare and Postmark setup for example.com")
        );
        // the inbound name may only be the domain or one of its subdomains
        let r = root
            .post(
                &e,
                "/ui/domains/1/setup/inbound-name",
                &[("name", "evil.org")],
            )
            .await;
        assert!(
            root.follow(&e, &r)
                .await
                .body
                .contains("must be example.com or a subdomain of it")
        );
        let r = root
            .post(
                &e,
                "/ui/domains/1/setup/inbound-name",
                &[("name", "in.example.com")],
            )
            .await;
        assert!(
            root.follow(&e, &r)
                .await
                .body
                .contains("Inbound name saved")
        );
        assert!(
            root.get(&e, "/ui/domains/1")
                .await
                .body
                .contains("value=\"in.example.com\"")
        );
    }

    #[tokio::test]
    async fn a_console_admin_sets_up_tokens_a_domain_its_postmark_server_and_dns_from_the_ui_alone()
    {
        use crate::{cloudflare::tests as cfm, pm_admin::tests as pmm};
        let dir = tempfile::tempdir().unwrap().keep();
        let store = Arc::new(Store::open(&dir).unwrap());
        // a fresh install: one administrator by username, no domain, nothing configured
        store.create_console_admin("root.admin").unwrap();
        store.set_password("root.admin", "root-password").unwrap();
        enrol(&store, "root.admin");
        assert!(store.domains().unwrap().is_empty());
        let key = dir.join("key");
        crate::secrets::generate_key_file(&key).unwrap();
        let vault = crate::secrets::Vault::from_file(&key).unwrap();
        let (cf, pm): (cfm::S, pmm::S) = (Default::default(), Default::default());
        let cfg = crate::wizard::Integrations {
            cf_base: cfm::serve(cf.clone()).await.base.clone(),
            pm_base: pmm::serve(pm.clone()).await,
            ..Default::default()
        };
        let j = Jmap::new(store.clone(), ORIGIN, Default::default())
            .with_vault(vault.clone())
            .with_integrations(cfg);
        let e = Env {
            app: router(j.clone()).merge(crate::jmap::router(j)),
            store,
        };
        let root = sign_in(&e, "root.admin", "root-password").await;

        // a domain first: its page says which tokens setup still needs, and links to where they go
        let r = root
            .post(&e, "/ui/domains", &[("name", "example.com")])
            .await;
        assert_eq!(r.status, StatusCode::SEE_OTHER);
        let page = root.get(&e, "/ui/domains/1").await.body;
        assert!(
            page.contains(
                "Setup needs the Postmark Account API token and the Cloudflare API token"
            ) && page.contains("href=\"/ui/integrations\""),
            "{page}"
        );
        // the two tokens, in the browser
        for (name, value) in [
            ("postmark_account_token", pmm::ACCOUNT),
            ("cloudflare_token", "good-token"),
        ] {
            let r = root
                .post(
                    &e,
                    "/ui/integrations/secret",
                    &[("name", name), ("value", value), ("action", "set")],
                )
                .await;
            assert!(root.follow(&e, &r).await.body.contains("saved."), "{name}");
        }
        assert!(
            !root
                .get(&e, "/ui/domains/1")
                .await
                .body
                .contains("Setup needs")
        );
        pm.lock().unwrap().dns_visible = true;
        pm.lock().unwrap().mx_visible = true;
        let r = root.post(&e, "/ui/domains/1/setup/run", &[]).await;
        let page = root.follow(&e, &r).await.body;
        assert!(
            page.contains("Setup is complete.") && page.contains(">ready<"),
            "{page}"
        );

        // the Postmark server exists, its token and this domain's own hook login are in the vault, and the hook URL carries them
        let hook = vault
            .get(&e.store, "pm_hook_secret/example.com")
            .unwrap()
            .unwrap();
        assert_eq!(hook.len(), 32);
        assert!(
            vault
                .get(&e.store, "pm_server_token/example.com")
                .unwrap()
                .is_some()
        );
        let url = pm.lock().unwrap().servers[0]["InboundHookUrl"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(
            url,
            format!(
                "https://example.com:{hook}@{}/hooks/inbound",
                ORIGIN.strip_prefix("https://").unwrap()
            )
        );
        assert_eq!(cf.lock().unwrap().records.len(), 6); // MX, DKIM, Return-Path, SPF, DMARC, CAA
        // the administrator has no address: the account page shows nothing to send as
        assert!(root.get(&e, "/ui/me").await.body.contains("root.admin"));
    }

    #[tokio::test]
    async fn the_nav_and_landing_follow_the_role_and_2fa_state() {
        let e = setup();
        let nav = |body: &str, href: &str| body.contains(&format!("href=\"{href}\""));
        // a plain user: no admin items, lands on My account
        let uma = sign_in(&e, "uma@d1.org", "uma-password").await;
        let r = uma.get(&e, "/ui").await;
        assert_eq!(r.headers[header::LOCATION], "/ui/me");
        let page = uma.get(&e, "/ui/me").await.body;
        assert!(nav(&page, "/ui/me") && nav(&page, "/ui/exchange"));
        assert!(!nav(&page, "/ui/domains") && !nav(&page, "/ui/integrations"));
        // a domain admin: Domains, but none of the superadmin pages
        let dan = sign_in(&e, "dan@d1.org", "dan-password").await;
        assert_eq!(
            dan.get(&e, "/ui").await.headers[header::LOCATION],
            "/ui/domains"
        );
        let page = dan.get(&e, "/ui/domains").await.body;
        assert!(nav(&page, "/ui/domains") && !nav(&page, "/ui/integrations"));
        // a superadmin with 2FA: everything
        let root = sign_in(&e, "root@d1.org", "root-password").await;
        assert_eq!(
            root.get(&e, "/ui").await.headers[header::LOCATION],
            "/ui/domains"
        );
        let page = root.get(&e, "/ui/domains").await.body;
        for p in [
            "/ui/domains",
            "/ui/integrations",
            "/ui/smtp",
            "/ui/retention",
            "/ui/exchange",
        ] {
            assert!(nav(&page, p), "{p}");
        }
        // a superadmin who has not enrolled 2FA: only My account, and /ui lands there
        e.store.create_account("boss@d1.org").unwrap();
        e.store
            .set_password("boss@d1.org", "boss-password")
            .unwrap();
        e.store.set_role("boss@d1.org", "superadmin").unwrap();
        let boss = sign_in(&e, "boss@d1.org", "boss-password").await;
        assert_eq!(
            boss.get(&e, "/ui").await.headers[header::LOCATION],
            "/ui/me"
        );
        let page = boss.get(&e, "/ui/me").await.body;
        assert!(nav(&page, "/ui/me"));
        for p in [
            "/ui/domains",
            "/ui/integrations",
            "/ui/smtp",
            "/ui/retention",
            "/ui/exchange",
        ] {
            assert!(!nav(&page, p), "{p}");
        }
    }

    #[tokio::test]
    async fn a_console_admin_has_no_mailbox_pages() {
        let e = setup();
        e.store.create_console_admin("ops").unwrap();
        e.store.set_password("ops", "ops-password").unwrap();
        enrol(&e.store, "ops");
        let ops = sign_in(&e, "ops", "ops-password").await;
        let page = ops.get(&e, "/ui/me").await.body;
        assert!(page.contains("Change password") && page.contains("Passkeys"));
        for gone in [
            "Mail filter",
            "Deleted mail",
            "Sending addresses",
            "href=\"/ui/exchange\"",
        ] {
            assert!(!page.contains(gone), "{gone}");
        }
        assert!(page.contains("href=\"/ui/integrations\""));
        for p in [
            "/ui/exchange",
            "/ui/me/sieve",
            "/ui/me/recover",
            "/ui/me/photo",
        ] {
            assert_eq!(ops.get(&e, p).await.status, StatusCode::NOT_FOUND, "{p}");
        }
        for p in [
            "/ui/exchange/create",
            "/ui/exchange/delete",
            "/ui/me/sieve/save",
            "/ui/me/recover/restore",
            "/ui/me/photo/clear",
        ] {
            assert_eq!(
                ops.post(&e, p, &[("name", "x")]).await.status,
                StatusCode::NOT_FOUND,
                "{p}"
            );
        }
        // a normal mailbox user still reaches them
        let uma = sign_in(&e, "uma@d1.org", "uma-password").await;
        assert_eq!(uma.get(&e, "/ui/exchange").await.status, StatusCode::OK);
        assert_eq!(uma.get(&e, "/ui/me/sieve").await.status, StatusCode::OK);
    }

    #[tokio::test]
    async fn a_first_run_superadmin_sees_a_checklist_until_a_domain_exists() {
        let dir = tempfile::tempdir().unwrap().keep();
        let store = Arc::new(Store::open(&dir).unwrap());
        store.create_console_admin("root.admin").unwrap();
        store.set_password("root.admin", "root-password").unwrap();
        enrol(&store, "root.admin");
        let key = dir.join("key");
        crate::secrets::generate_key_file(&key).unwrap();
        let vault = crate::secrets::Vault::from_file(&key).unwrap();
        let j = Jmap::new(store.clone(), ORIGIN, Default::default()).with_vault(vault.clone());
        let e = Env {
            app: router(j.clone()).merge(crate::jmap::router(j)),
            store: store.clone(),
        };
        let root = sign_in(&e, "root.admin", "root-password").await;
        let page = root.get(&e, "/ui/domains").await.body;
        assert!(
            page.contains("Get started") && !page.contains(">done<"),
            "{page}"
        );
        for n in ["postmark_account_token", "cloudflare_token"] {
            vault.put(&store, n, "t").unwrap();
        }
        assert!(root.get(&e, "/ui/domains").await.body.contains(">done<"));
        root.post(&e, "/ui/domains", &[("name", "example.com")])
            .await;
        let page = root.get(&e, "/ui/domains").await.body;
        assert!(!page.contains("Get started") && page.contains("example.com"));
    }

    #[tokio::test]
    async fn two_factor_enrol_sign_in_recovery_and_superadmin_rules() {
        let e = setup();
        let post = |fields: Vec<(&str, String)>| {
            let f: Vec<(&str, &str)> = fields.iter().map(|(k, v)| (*k, v.as_str())).collect();
            send(
                &e.app,
                Request::post("/ui/login")
                    .header("origin", ORIGIN)
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(form_body(&f)))
                    .unwrap(),
            )
        };
        // a superadmin without 2FA can sign in, but only reaches the account page
        let root = e.store.account_by_email("root@d1.org").unwrap().unwrap();
        e.store.totp_disable(root).unwrap();
        let b = sign_in(&e, "root@d1.org", "root-password").await;
        let r = b.get(&e, "/ui/domains").await;
        assert_eq!(
            (r.status, r.headers[header::LOCATION].to_str().unwrap()),
            (StatusCode::SEE_OTHER, "/ui/me")
        );
        assert!(b.get(&e, "/ui/me").await.body.contains("must turn this on"));
        assert_eq!(
            basic(&e, "root@d1.org", "root-password").await,
            StatusCode::UNAUTHORIZED
        ); // Basic cannot carry a second factor

        // enrol: wrong code refused, right code shows recovery codes once
        assert_eq!(
            b.post(&e, "/ui/me/2fa/start", &[]).await.status,
            StatusCode::SEE_OTHER
        );
        assert!(b.get(&e, "/ui/me").await.body.contains("user-select-all"));
        assert!(
            b.follow(
                &e,
                &b.post(
                    &e,
                    "/ui/me/2fa/confirm",
                    &[("password", "root-password"), ("code", "000000")]
                )
                .await
            )
            .await
            .body
            .contains("That code is not right")
        );
        assert!(
            b.follow(
                &e,
                &b.post(
                    &e,
                    "/ui/me/2fa/confirm",
                    &[("password", "wrong"), ("code", "000000")]
                )
                .await
            )
            .await
            .body
            .contains("password is not correct")
        );
        let key = e.store.totp_state(root).unwrap().0.unwrap();
        let page = b
            .post(
                &e,
                "/ui/me/2fa/confirm",
                &[
                    ("password", "root-password"),
                    ("code", &crate::totp::code_at(&key, (now() / 30) as u64)),
                ],
            )
            .await;
        assert_eq!(page.status, StatusCode::OK);
        let recovery: Vec<String> = page
            .body
            .split("<main")
            .nth(1)
            .unwrap()
            .split("<li>")
            .skip(1)
            .map(|s| s.split("</li>").next().unwrap().to_string())
            .collect();
        assert_eq!(recovery.len(), 8);
        assert_eq!(b.get(&e, "/ui/domains").await.status, StatusCode::OK); // the admin pages are open now

        // sign-in now needs the code; a recovery code works once
        let login = |code: String| {
            post(vec![
                ("email", "root@d1.org".into()),
                ("password", "root-password".into()),
                ("code", code),
            ])
        };
        assert_eq!(login(String::new()).await.status, StatusCode::UNAUTHORIZED);
        assert_eq!(
            login("000000".into()).await.status,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            login(recovery[0].clone()).await.status,
            StatusCode::SEE_OTHER
        );
        assert_eq!(
            login(recovery[0].clone()).await.status,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            sign_in_status(&e, "root@d1.org", "root-password").await,
            StatusCode::SEE_OTHER
        );

        // ten wrong codes lock the second factor even for the right password
        for _ in 0..12 {
            login("000000".into()).await;
        }
        assert_eq!(
            login(recovery[1].clone()).await.status,
            StatusCode::TOO_MANY_REQUESTS
        );

        // turning it off needs the password and a code
        let b = Browser {
            cookie: b.cookie.clone(),
            csrf: b.csrf.clone(),
        };
        e.store
            .read(|c| Ok(c.execute("UPDATE accounts SET totp_last=0", [])?))
            .unwrap();
        let code = crate::totp::code_at(&key, (now() / 30) as u64);
        assert!(
            b.follow(
                &e,
                &b.post(
                    &e,
                    "/ui/me/2fa/disable",
                    &[("password", "nope"), ("code", &code)]
                )
                .await
            )
            .await
            .body
            .contains("Password or code is not correct")
        );
    }

    #[tokio::test]
    async fn deleted_mail_page_lists_restores_and_stays_private() {
        let e = setup();
        let uma = sign_in(&e, "uma@d1.org", "uma-password").await;
        let dan = sign_in(&e, "dan@d1.org", "dan-password").await;
        let acct = e.store.account_by_email("uma@d1.org").unwrap().unwrap();
        let inbox = e.store.mailbox_by_role(acct, "inbox").unwrap().unwrap().id;
        let raw = b"From: <b>Bob</b> <bob@x.org>\r\nTo: uma@d1.org\r\nSubject: <script>alert(1)</script> Invoice\r\nMessage-ID: <inv@x>\r\n\r\nbody\r\n";
        let eid = crate::mail::deliver(
            &e.store,
            crate::mail::Delivery {
                acct,
                raw,
                mailbox_ids: vec![inbox],
                received_at: 1_700_000_000,
                spam_score: None,
                keywords: vec![],
                new_mail: false,
                dedupe: None,
            },
        )
        .unwrap()
        .unwrap();
        assert!(
            uma.get(&e, "/ui/me/recover")
                .await
                .body
                .contains("Nothing to restore")
        );
        let r = crate::jmap_mail::email_set(
            &e.store,
            acct,
            &serde_json::json!({"accountId": "x", "destroy": [crate::jmap_mail::id('e', eid)]}),
        )
        .ok()
        .unwrap();
        assert_eq!(r["destroyed"].as_array().unwrap().len(), 1);
        let page = uma.get(&e, "/ui/me/recover").await.body;
        assert!(
            page.contains("Invoice") && page.contains("Restore"),
            "{page}"
        );
        assert!(!page.contains("<script>alert"), "the subject is escaped");
        assert!(!dan.get(&e, "/ui/me/recover").await.body.contains("Invoice")); // not shown to anyone else
        let id = eid.to_string();
        // no token or a foreign origin: refused, nothing restored; another user cannot restore it
        assert_eq!(
            uma.post_raw(
                &e,
                "/ui/me/recover/restore",
                &form_body(&[("id", &id)]),
                Some(ORIGIN)
            )
            .await
            .status,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            uma.post_raw(
                &e,
                "/ui/me/recover/restore",
                &form_body(&[("id", &id), ("_csrf", &uma.csrf)]),
                Some("https://evil.test")
            )
            .await
            .status,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            dan.post(&e, "/ui/me/recover/restore", &[("id", &id)])
                .await
                .status,
            StatusCode::SEE_OTHER
        );
        assert_eq!(e.store.deleted_list(acct).unwrap().len(), 1);
        let dan_acct = e.store.account_by_email("dan@d1.org").unwrap().unwrap();
        assert_eq!(
            crate::mail::query_mailbox(
                &e.store,
                dan_acct,
                e.store
                    .mailbox_by_role(dan_acct, "inbox")
                    .unwrap()
                    .unwrap()
                    .id
            )
            .unwrap()
            .len(),
            0
        );
        // the owner restores it
        assert_eq!(
            uma.post(&e, "/ui/me/recover/restore", &[("id", &id)])
                .await
                .status,
            StatusCode::SEE_OTHER
        );
        assert_eq!(
            crate::mail::query_mailbox(&e.store, acct, inbox)
                .unwrap()
                .len(),
            1
        );
        assert!(
            uma.get(&e, "/ui/me/recover")
                .await
                .body
                .contains("Nothing to restore")
        );
        assert!(uma.get(&e, "/ui/me").await.body.contains("/ui/me/recover"));
    }

    #[tokio::test]
    async fn passkeys_are_added_with_the_password_and_replace_the_code_at_sign_in() {
        use crate::webauthn::tests::Authenticator;
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
        let e = setup();
        let uma = sign_in(&e, "uma@d1.org", "uma-password").await;
        let acct = e.store.account_by_email("uma@d1.org").unwrap().unwrap();
        let (rp, origin) = e.store.passkey_site().unwrap();
        assert_eq!((rp.as_str(), origin.as_str()), ("mail.test", ORIGIN));
        let json = |r: &Resp| {
            serde_json::from_str::<serde_json::Value>(&r.body)
                .unwrap_or_else(|_| panic!("not json: {}", r.body))
        };
        let mut dev = Authenticator::new(3);

        // adding one asks for the password again, then hands out a challenge for this site only
        assert_eq!(
            uma.post(&e, "/ui/me/passkeys/begin", &[("password", "wrong")])
                .await
                .status,
            StatusCode::FORBIDDEN
        );
        let r = uma
            .post(&e, "/ui/me/passkeys/begin", &[("password", "uma-password")])
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.body);
        let opts = json(&r);
        let pk = &opts["publicKey"];
        assert_eq!(
            (
                pk["rp"]["id"].clone(),
                pk["attestation"].clone(),
                pk["pubKeyCredParams"][0]["alg"].clone()
            ),
            (
                serde_json::json!("mail.test"),
                serde_json::json!("none"),
                serde_json::json!(-7)
            )
        );
        let (cid, challenge) = (
            opts["cid"].as_str().unwrap().to_string(),
            B64.decode(pk["challenge"].as_str().unwrap()).unwrap(),
        );
        let finish = |cid: &str, name: &str, reg: (Vec<u8>, Vec<u8>)| {
            let (uma, e, cid, name) = (&uma, &e, cid.to_string(), name.to_string());
            async move {
                uma.post(
                    e,
                    "/ui/me/passkeys/finish",
                    &[
                        ("cid", &cid),
                        ("name", &name),
                        ("clientDataJSON", &B64.encode(&reg.0)),
                        ("attestationObject", &B64.encode(&reg.1)),
                    ],
                )
                .await
            }
        };
        // a registration made for another site is refused, and the challenge is spent even by that try
        let r = finish(
            &cid,
            "x",
            dev.register(&rp, "https://evil.test", &challenge),
        )
        .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
        assert!(
            json(&r)["error"].as_str().unwrap().contains("origin"),
            "{}",
            r.body
        );
        assert_eq!(
            finish(&cid, "x", dev.register(&rp, &origin, &challenge))
                .await
                .status,
            StatusCode::BAD_REQUEST
        );
        assert!(!e.store.has_passkey(acct).unwrap());
        // the same challenge cannot be used by another account either
        let dan = sign_in(&e, "dan@d1.org", "dan-password").await;
        let opts = json(
            &uma.post(&e, "/ui/me/passkeys/begin", &[("password", "uma-password")])
                .await,
        );
        let (cid, challenge) = (
            opts["cid"].as_str().unwrap().to_string(),
            B64.decode(opts["publicKey"]["challenge"].as_str().unwrap())
                .unwrap(),
        );
        let reg = dev.register(&rp, &origin, &challenge);
        let r = dan
            .post(
                &e,
                "/ui/me/passkeys/finish",
                &[
                    ("cid", &cid),
                    ("name", "stolen"),
                    ("clientDataJSON", &B64.encode(&reg.0)),
                    ("attestationObject", &B64.encode(&reg.1)),
                ],
            )
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
        // the owner's first try with a fresh challenge works; the name is escaped where it is shown
        let opts = json(
            &uma.post(&e, "/ui/me/passkeys/begin", &[("password", "uma-password")])
                .await,
        );
        let (cid, challenge) = (
            opts["cid"].as_str().unwrap().to_string(),
            B64.decode(opts["publicKey"]["challenge"].as_str().unwrap())
                .unwrap(),
        );
        let r = finish(
            &cid,
            "Laptop <b>x</b>",
            dev.register(&rp, &origin, &challenge),
        )
        .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.body);
        let page = uma.get(&e, "/ui/me").await.body;
        assert!(
            page.contains("Laptop") && page.contains("&#60;b&#62;x") && !page.contains("<b>x</b>"),
            "the name is escaped"
        );
        assert!(e.store.has_passkey(acct).unwrap() && e.store.basic_refused(acct).unwrap()); // password-only Basic can no longer carry the account
        // one authenticator credential belongs to one account
        let dan_acct = e.store.account_by_email("dan@d1.org").unwrap().unwrap();
        let opts = e
            .store
            .passkey_register_options(dan_acct, "dan@d1.org")
            .unwrap();
        let (cid, challenge) = (
            opts["cid"].as_str().unwrap().to_string(),
            B64.decode(opts["publicKey"]["challenge"].as_str().unwrap())
                .unwrap(),
        );
        let (cd, att) = dev.register(&rp, &origin, &challenge);
        let r = e.store.passkey_register_finish(dan_acct, "same key", &serde_json::json!({"cid": cid, "clientDataJSON": B64.encode(cd), "attestationObject": B64.encode(att)}));
        assert_eq!(r.unwrap_err(), "That passkey is already registered.");

        // signing in: password, then the passkey in place of the code
        let start = |email: &str, pw: &str, origin: Option<&str>| {
            let mut r = Request::post("/ui/login/passkey")
                .header("content-type", "application/x-www-form-urlencoded");
            if let Some(o) = origin {
                r = r.header("origin", o);
            }
            send(
                &e.app,
                r.body(Body::from(form_body(&[("email", email), ("password", pw)])))
                    .unwrap(),
            )
        };
        assert_eq!(
            start("uma@d1.org", "uma-password", Some("https://evil.test"))
                .await
                .status,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            start("uma@d1.org", "wrong", Some(ORIGIN)).await.status,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            start("dan@d1.org", "dan-password", Some(ORIGIN))
                .await
                .status,
            StatusCode::BAD_REQUEST
        ); // no passkey on that account
        let signin = |email: &str, pw: &str, code: &str| {
            let r = Request::post("/ui/login")
                .header("origin", ORIGIN)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(form_body(&[
                    ("email", email),
                    ("password", pw),
                    ("code", code),
                ])))
                .unwrap();
            send(&e.app, r)
        };
        let answer = |dev: &mut Authenticator, o: &serde_json::Value| {
            let ch = B64
                .decode(o["publicKey"]["challenge"].as_str().unwrap())
                .unwrap();
            let (cd, ad, sig) = dev.assert(&rp, &origin, &ch);
            format!(
                "passkey:{}",
                serde_json::json!({"cid": o["cid"], "id": B64.encode(&dev.cred_id), "clientDataJSON": B64.encode(cd), "authenticatorData": B64.encode(ad), "signature": B64.encode(sig)})
            )
        };
        let o = json(&start("uma@d1.org", "uma-password", Some(ORIGIN)).await);
        assert_eq!(
            o["publicKey"]["allowCredentials"][0]["id"],
            serde_json::json!(B64.encode(&dev.cred_id))
        );
        let code = answer(&mut dev, &o);
        assert_eq!(
            signin("uma@d1.org", "uma-password", "").await.status,
            StatusCode::UNAUTHORIZED
        ); // the password alone is no longer enough
        assert_eq!(
            signin("uma@d1.org", "wrong", &code).await.status,
            StatusCode::UNAUTHORIZED
        );
        let r = signin("uma@d1.org", "uma-password", &code).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
        assert!(r.headers.get(header::SET_COOKIE).is_some());
        assert_eq!(
            signin("uma@d1.org", "uma-password", &code).await.status,
            StatusCode::UNAUTHORIZED
        ); // an answer works once
        // somebody else's key, a stale counter (a cloned authenticator) and another account's challenge fail
        let o = json(&start("uma@d1.org", "uma-password", Some(ORIGIN)).await);
        let mut other = Authenticator::new(4);
        other.cred_id = dev.cred_id.clone();
        assert_eq!(
            signin("uma@d1.org", "uma-password", &answer(&mut other, &o))
                .await
                .status,
            StatusCode::UNAUTHORIZED
        );
        let o = json(&start("uma@d1.org", "uma-password", Some(ORIGIN)).await);
        let mut clone = Authenticator::new(3);
        clone.count = 0; // the real one is at 1
        assert_eq!(
            signin("uma@d1.org", "uma-password", &answer(&mut clone, &o))
                .await
                .status,
            StatusCode::UNAUTHORIZED
        );
        let o = json(&start("uma@d1.org", "uma-password", Some(ORIGIN)).await);
        assert_eq!(
            signin("dan@d1.org", "dan-password", &answer(&mut dev, &o))
                .await
                .status,
            StatusCode::SEE_OTHER
        ); // dan has no second factor: the code field is not looked at
        let o = json(&start("uma@d1.org", "uma-password", Some(ORIGIN)).await);
        let good = answer(&mut dev, &o);
        assert_eq!(
            signin("uma@d1.org", "uma-password", &good).await.status,
            StatusCode::SEE_OTHER
        ); // and the genuine one still works

        // with a second factor on, changing passkeys needs it as well as the password: a stolen session and password are not enough
        let o = json(&start("uma@d1.org", "uma-password", Some(ORIGIN)).await);
        let code_for_add = answer(&mut dev, &o);
        assert_eq!(
            uma.post(&e, "/ui/me/passkeys/begin", &[("password", "uma-password")])
                .await
                .status,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            uma.post(
                &e,
                "/ui/me/passkeys/begin",
                &[("password", "uma-password"), ("code", "123456")]
            )
            .await
            .status,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            uma.post(
                &e,
                "/ui/me/passkeys/begin",
                &[("password", "uma-password"), ("code", &code_for_add)]
            )
            .await
            .status,
            StatusCode::OK
        );
        // removing it needs the password and the passkey; with none left the password alone signs in again
        let id = e.store.passkeys(acct).unwrap()[0].id.clone();
        uma.post(
            &e,
            "/ui/me/passkeys/delete",
            &[("id", &id), ("password", "wrong")],
        )
        .await;
        uma.post(
            &e,
            "/ui/me/passkeys/delete",
            &[("id", &id), ("password", "uma-password")],
        )
        .await;
        assert!(
            e.store.has_passkey(acct).unwrap(),
            "the password alone must not remove it"
        );
        let o = json(&start("uma@d1.org", "uma-password", Some(ORIGIN)).await);
        let code_for_delete = answer(&mut dev, &o);
        uma.post(
            &e,
            "/ui/me/passkeys/delete",
            &[
                ("id", &id),
                ("password", "wrong"),
                ("code", &code_for_delete),
            ],
        )
        .await;
        assert!(e.store.has_passkey(acct).unwrap());
        let o = json(&start("uma@d1.org", "uma-password", Some(ORIGIN)).await);
        let code_for_delete = answer(&mut dev, &o);
        uma.post(
            &e,
            "/ui/me/passkeys/delete",
            &[
                ("id", &id),
                ("password", "uma-password"),
                ("code", &code_for_delete),
            ],
        )
        .await;
        assert!(!e.store.has_passkey(acct).unwrap());
        assert_eq!(
            signin("uma@d1.org", "uma-password", "").await.status,
            StatusCode::SEE_OTHER
        );
        // the operator's reset clears every second factor
        let opts = e
            .store
            .passkey_register_options(acct, "uma@d1.org")
            .unwrap();
        let ch = B64
            .decode(opts["publicKey"]["challenge"].as_str().unwrap())
            .unwrap();
        let (cd, att) = dev.register(&rp, &origin, &ch);
        e.store.passkey_register_finish(acct, "again", &serde_json::json!({"cid": opts["cid"], "clientDataJSON": B64.encode(cd), "attestationObject": B64.encode(att)})).unwrap();
        assert!(e.store.has_passkey(acct).unwrap());
        e.store.two_factor_reset(acct).unwrap();
        assert!(!e.store.has_passkey(acct).unwrap() && !e.store.basic_refused(acct).unwrap());
    }

    #[tokio::test]
    async fn a_user_verified_passkey_signs_in_alone_without_email_password_or_code() {
        use crate::webauthn::tests::Authenticator;
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
        let e = setup();
        let uma = e.store.account_by_email("uma@d1.org").unwrap().unwrap();
        let (rp, origin) = e.store.passkey_site().unwrap();
        let mut dev = Authenticator::new(3);
        let opts = e.store.passkey_register_options(uma, "uma@d1.org").unwrap();
        let pk = &opts["publicKey"];
        assert_eq!(
            (
                pk["authenticatorSelection"]["residentKey"].clone(),
                pk["authenticatorSelection"]["userVerification"].clone()
            ),
            (serde_json::json!("required"), serde_json::json!("required"))
        ); // the passkey must be discoverable
        let (cd, att) = dev.register(
            &rp,
            &origin,
            &B64.decode(pk["challenge"].as_str().unwrap()).unwrap(),
        );
        e.store.passkey_register_finish(uma, "laptop", &serde_json::json!({"cid": opts["cid"], "clientDataJSON": B64.encode(cd), "attestationObject": B64.encode(att)})).unwrap();

        let post = |path: &str, origin: Option<&str>, fields: &[(&str, &str)]| {
            let mut r =
                Request::post(path).header("content-type", "application/x-www-form-urlencoded");
            if let Some(o) = origin {
                r = r.header("origin", o);
            }
            send(&e.app, r.body(Body::from(form_body(fields))).unwrap())
        };
        let json = |r: &Resp| {
            serde_json::from_str::<serde_json::Value>(&r.body)
                .unwrap_or_else(|_| panic!("not json: {}", r.body))
        };
        let challenge = || async {
            let r = post("/ui/login/passkey/options", Some(ORIGIN), &[]).await;
            assert_eq!(r.status, StatusCode::OK, "{}", r.body);
            let o = json(&r);
            assert!(
                o["publicKey"]["allowCredentials"]
                    .as_array()
                    .unwrap()
                    .is_empty(),
                "no account is named up front"
            );
            assert_eq!(o["publicKey"]["userVerification"], "required");
            (
                o["cid"].as_str().unwrap().to_string(),
                B64.decode(o["publicKey"]["challenge"].as_str().unwrap())
                    .unwrap(),
            )
        };
        let finish = |cid: &str, id: &[u8], (cd, ad, sig): (Vec<u8>, Vec<u8>, Vec<u8>)| {
            let fields = [
                ("cid", cid.to_string()),
                ("id", B64.encode(id)),
                ("clientDataJSON", B64.encode(cd)),
                ("authenticatorData", B64.encode(ad)),
                ("signature", B64.encode(sig)),
            ];
            let post = &post;
            async move {
                let fields: Vec<(&str, &str)> =
                    fields.iter().map(|(k, v)| (*k, v.as_str())).collect();
                post("/ui/login/passkey/finish", Some(ORIGIN), &fields).await
            }
        };
        assert_eq!(
            post("/ui/login/passkey/options", Some("https://evil.test"), &[])
                .await
                .status,
            StatusCode::FORBIDDEN
        );

        // the passkey alone: a session, and the cookie opens the account page
        let (cid, ch) = challenge().await;
        let r = finish(&cid, &dev.cred_id.clone(), dev.assert_uv(&rp, &origin, &ch)).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.body);
        let cookie = r.headers[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let me = send(
            &e.app,
            Request::get("/ui/me")
                .header("cookie", &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert!(
            me.status == StatusCode::OK && me.body.contains("uma@d1.org"),
            "{}",
            me.body
        );
        // the same answer works once
        assert_eq!(
            finish(&cid, &dev.cred_id.clone(), dev.assert_uv(&rp, &origin, &ch))
                .await
                .status,
            StatusCode::UNAUTHORIZED
        );
        // without user verification (a stolen key, no PIN) it does not
        let (cid, ch) = challenge().await;
        assert_eq!(
            finish(&cid, &dev.cred_id.clone(), dev.assert(&rp, &origin, &ch))
                .await
                .status,
            StatusCode::UNAUTHORIZED
        );
        // another device's signature under uma's credential id does not
        let (cid, ch) = challenge().await;
        let mut other = Authenticator::new(4);
        other.count = 5;
        assert_eq!(
            finish(
                &cid,
                &dev.cred_id.clone(),
                other.assert_uv(&rp, &origin, &ch)
            )
            .await
            .status,
            StatusCode::UNAUTHORIZED
        );
        // a credential nobody registered
        let (cid, ch) = challenge().await;
        assert_eq!(
            finish(
                &cid,
                &other.cred_id.clone(),
                other.assert_uv(&rp, &origin, &ch)
            )
            .await
            .status,
            StatusCode::UNAUTHORIZED
        );
        // a challenge made for one account's password step is not a sign-in challenge
        let r = e.store.passkey_auth_options(uma).unwrap().unwrap();
        let ch = B64
            .decode(r["publicKey"]["challenge"].as_str().unwrap())
            .unwrap();
        assert_eq!(
            finish(
                r["cid"].as_str().unwrap(),
                &dev.cred_id.clone(),
                dev.assert_uv(&rp, &origin, &ch)
            )
            .await
            .status,
            StatusCode::UNAUTHORIZED
        );
        // a disabled account cannot
        e.store.set_enabled("uma@d1.org", false).unwrap();
        let (cid, ch) = challenge().await;
        assert_eq!(
            finish(&cid, &dev.cred_id.clone(), dev.assert_uv(&rp, &origin, &ch))
                .await
                .status,
            StatusCode::UNAUTHORIZED
        );
        e.store.set_enabled("uma@d1.org", true).unwrap();
        let (cid, ch) = challenge().await;
        assert_eq!(
            finish(&cid, &dev.cred_id.clone(), dev.assert_uv(&rp, &origin, &ch))
                .await
                .status,
            StatusCode::OK
        ); // and the genuine one still works
    }

    #[tokio::test]
    async fn a_user_makes_and_deletes_only_their_own_exchange_app_passwords() {
        let e = setup();
        let (root, dan) = (
            sign_in(&e, "root@d1.org", "root-password").await,
            sign_in(&e, "dan@d1.org", "dan-password").await,
        );
        let r = dan
            .post(&e, "/ui/exchange/create", &[("name", "Pixel 9")])
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.body);
        let pw = r
            .body
            .split("user-select-all\">")
            .nth(1)
            .and_then(|s| s.split('<').next())
            .unwrap()
            .to_string();
        let dan_id = e.store.account_by_email("dan@d1.org").unwrap().unwrap();
        assert!(
            matches!(crate::exchange::login(&e.store, &crate::auth::Limiter::default(), "dan@d1.org", &pw).unwrap(), crate::exchange::Login::Ok(a) if a == dan_id)
        );
        assert!(
            !dan.get(&e, "/ui/exchange").await.body.contains(&pw),
            "shown once"
        );
        // the same name twice is refused with a message, nothing new is made
        let r = dan
            .post(&e, "/ui/exchange/create", &[("name", "Pixel 9")])
            .await;
        assert_eq!(r.status, StatusCode::SEE_OTHER);
        assert_eq!(e.store.exchange_credentials(dan_id).unwrap().len(), 1);
        // another account cannot delete it
        let id = e.store.exchange_credentials(dan_id).unwrap()[0]
            .0
            .to_string();
        root.post(&e, "/ui/exchange/delete", &[("id", &id)]).await;
        assert_eq!(e.store.exchange_credentials(dan_id).unwrap().len(), 1);
        dan.post(&e, "/ui/exchange/delete", &[("id", &id)]).await;
        assert!(e.store.exchange_credentials(dan_id).unwrap().is_empty());
        assert!(matches!(
            crate::exchange::login(
                &e.store,
                &crate::auth::Limiter::default(),
                "dan@d1.org",
                &pw
            )
            .unwrap(),
            crate::exchange::Login::Invalid
        ));
        // nobody signed in sees the page
        let anon = send(
            &e.app,
            Request::get("/ui/exchange").body(Body::empty()).unwrap(),
        )
        .await;
        assert_eq!(anon.status, StatusCode::SEE_OTHER);
    }

    #[tokio::test]
    async fn an_account_photo_is_uploaded_checked_served_and_removed() {
        let e = setup();
        let dan = sign_in(&e, "dan@d1.org", "dan-password").await;
        let mut png = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
        png.extend(64u32.to_be_bytes());
        png.extend(64u32.to_be_bytes());
        png.extend([8, 2, 0, 0, 0]);
        assert_eq!(
            dan.get(&e, "/ui/me/photo").await.status,
            StatusCode::NOT_FOUND
        );
        let r = dan
            .post(&e, "/ui/me/photo", &[("data", &B64.encode(&png))])
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.body);
        let r = dan.get(&e, "/ui/me/photo").await;
        assert_eq!(
            (r.status, r.headers[header::CONTENT_TYPE].to_str().unwrap()),
            (StatusCode::OK, "image/png")
        );
        // a script is refused and the old photo stays
        let r = dan
            .post(
                &e,
                "/ui/me/photo",
                &[("data", &B64.encode(b"<script>alert(1)</script>"))],
            )
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
        assert!(
            e.store
                .photo(e.store.account_by_email("dan@d1.org").unwrap().unwrap())
                .unwrap()
                .is_some()
        );
        // another origin cannot post one
        assert_eq!(
            dan.post_raw(
                &e,
                "/ui/me/photo",
                &form_body(&[("data", &B64.encode(&png)), ("_csrf", &dan.csrf)]),
                Some("https://evil.test")
            )
            .await
            .status,
            StatusCode::FORBIDDEN
        );
        dan.post(&e, "/ui/me/photo/clear", &[]).await;
        assert_eq!(
            dan.get(&e, "/ui/me/photo").await.status,
            StatusCode::NOT_FOUND
        );
    }

    async fn try_login(e: &Env, email: &str, pw: &str, code: &str, ip: &str) -> StatusCode {
        send(
            &e.app,
            Request::post("/ui/login")
                .header("origin", ORIGIN)
                .header("content-type", "application/x-www-form-urlencoded")
                .header(crate::events::IP_HEADER, ip)
                .body(Body::from(form_body(&[
                    ("email", email),
                    ("password", pw),
                    ("code", code),
                ])))
                .unwrap(),
        )
        .await
        .status
    }

    #[tokio::test]
    async fn the_log_and_stats_are_for_admins_and_a_domain_admin_sees_only_their_domains() {
        let e = setup();
        enrol(&e.store, "sam@d2.org"); // a plain user in the other domain, with 2FA on
        let (root, dan, uma) = (
            sign_in(&e, "root@d1.org", "root-password").await,
            sign_in(&e, "dan@d1.org", "dan-password").await,
            sign_in(&e, "uma@d1.org", "uma-password").await,
        );
        for (email, pw, code, ip) in [
            ("uma@d1.org", "nope", "", "203.0.113.9"),
            ("ghost@d1.org", "x", "", "203.0.113.9"),
            ("sam@d2.org", "sam-password", "000000", "198.51.100.4"),
        ] {
            assert_eq!(
                try_login(&e, email, pw, code, ip).await,
                StatusCode::UNAUTHORIZED
            );
        }
        let (a, b) = (
            e.store.account_by_email("uma@d1.org").unwrap().unwrap(),
            e.store.account_by_email("sam@d2.org").unwrap().unwrap(),
        );
        crate::events::mail(&e.store, None, Some(a), "in_error", "d1-reason");
        crate::events::mail(&e.store, None, Some(b), "in_error", "d2-reason");

        // a plain user gets nothing and has no link; a visitor is sent to sign in
        for path in ["/ui/stats", "/ui/log", "/ui/log?tab=mail"] {
            assert_eq!(
                uma.get(&e, path).await.status,
                StatusCode::NOT_FOUND,
                "{path}"
            );
            assert_eq!(
                send(&e.app, Request::get(path).body(Body::empty()).unwrap())
                    .await
                    .status,
                StatusCode::SEE_OTHER,
                "{path}"
            );
        }
        assert!(!uma.get(&e, "/ui/me").await.body.contains("/ui/stats"));
        assert!(dan.get(&e, "/ui/me").await.body.contains("/ui/stats"));

        // the superadmin sees every domain, the failure reasons, the address, and the unknown-name counts
        let all = root.get(&e, "/ui/log?tab=signin").await.body;
        for want in [
            "uma@d1.org",
            "sam@d2.org",
            "wrong_password",
            "bad_code",
            "203.0.113.9",
            "198.51.100.4",
            "Names that match no account",
        ] {
            assert!(all.contains(want), "root should see {want}");
        }
        assert!(
            !all.contains("ghost@d1.org"),
            "an unknown name is counted, never stored"
        );
        let narrowed = root.get(&e, "/ui/log?tab=signin&q=uma").await.body;
        assert!(narrowed.contains("uma@d1.org") && !narrowed.contains("sam@d2.org"));

        // the domain admin sees only d1
        let mine = dan.get(&e, "/ui/log?tab=signin").await.body;
        assert!(mine.contains("uma@d1.org") && mine.contains("wrong_password"));
        for hidden in ["sam@d2.org", "198.51.100.4", "Names that match no account"] {
            assert!(!mine.contains(hidden), "dan must not see {hidden}");
        }
        let mail_all = root.get(&e, "/ui/log?tab=mail").await.body;
        assert!(mail_all.contains("d1-reason") && mail_all.contains("d2-reason"));
        let mail_mine = dan.get(&e, "/ui/log?tab=mail").await.body;
        assert!(mail_mine.contains("d1-reason") && !mail_mine.contains("d2-reason"));

        // stats: the same scoping, and the process-wide numbers are the superadmin's
        let s_root = root.get(&e, "/ui/stats").await;
        let s_dan = dan.get(&e, "/ui/stats").await;
        assert_eq!(
            (s_root.status, s_dan.status),
            (StatusCode::OK, StatusCode::OK)
        );
        assert!(s_root.body.contains("Database file") && s_root.body.contains("sam@d2.org"));
        assert!(
            !s_dan.body.contains("Database file")
                && !s_dan.body.contains("sam@d2.org")
                && s_dan.body.contains("uma@d1.org")
        );
        assert!(s_root.body.contains("<polyline"));
    }

    #[tokio::test]
    async fn only_a_superadmin_sets_retention_and_reads_the_audit_copies_and_the_read_is_logged() {
        let e = setup();
        let (root, dan) = (
            sign_in(&e, "root@d1.org", "root-password").await,
            sign_in(&e, "dan@d1.org", "dan-password").await,
        );
        let dom = e.store.domain_id("d1.org").unwrap().unwrap().to_string();
        assert_eq!(
            dan.get(&e, "/ui/retention").await.status,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            dan.post(
                &e,
                "/ui/retention/save",
                &[("domain", &dom), ("days", "365")]
            )
            .await
            .status,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            e.store.domain_retention(dom.parse().unwrap()).unwrap(),
            None
        );
        // a bad number or an out-of-range one changes nothing
        for bad in ["abc", "5", "99999"] {
            root.post(&e, "/ui/retention/save", &[("domain", &dom), ("days", bad)])
                .await;
            assert_eq!(
                e.store.domain_retention(dom.parse().unwrap()).unwrap(),
                None,
                "{bad}"
            );
        }
        root.post(
            &e,
            "/ui/retention/save",
            &[("domain", &dom), ("days", "365")],
        )
        .await;
        assert_eq!(
            e.store.domain_retention(dom.parse().unwrap()).unwrap(),
            Some(365)
        );
        assert_eq!(root.get(&e, "/ui/retention").await.status, StatusCode::OK);
        assert!(
            e.store
                .recent_audit(10)
                .unwrap()
                .iter()
                .any(|a| a.1 == "root@d1.org" && a.2.contains("read 0 audit copy")),
            "{:?}",
            e.store.recent_audit(10).unwrap()
        );
        root.post(&e, "/ui/retention/save", &[("domain", &dom), ("days", "")])
            .await;
        assert_eq!(
            e.store.domain_retention(dom.parse().unwrap()).unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn only_a_superadmin_makes_app_mail_logins_and_the_password_is_shown_once() {
        let e = setup();
        let (root, dan) = (
            sign_in(&e, "root@d1.org", "root-password").await,
            sign_in(&e, "dan@d1.org", "dan-password").await,
        );
        let make = [
            ("name", "Seafile"),
            ("account", "dan@d1.org"),
            ("from", ""),
            ("per_hour", ""),
        ];
        assert_eq!(dan.get(&e, "/ui/smtp").await.status, StatusCode::FORBIDDEN);
        assert_eq!(
            dan.post(&e, "/ui/smtp/create", &make).await.status,
            StatusCode::FORBIDDEN
        );
        assert!(e.store.smtp_credentials().unwrap().is_empty());
        assert!(
            root.get(&e, "/ui/smtp")
                .await
                .body
                .contains("The SMTP listener is off")
        );
        // a bad request makes nothing; a good one shows the password on that response only
        let r = root
            .post(
                &e,
                "/ui/smtp/create",
                &[
                    ("name", "x"),
                    ("account", "dan@d1.org"),
                    ("from", ""),
                    ("per_hour", ""),
                ],
            )
            .await;
        assert_eq!(r.status, StatusCode::SEE_OTHER);
        assert!(e.store.smtp_credentials().unwrap().is_empty());
        let r = root.post(&e, "/ui/smtp/create", &make).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.body);
        let pw = r
            .body
            .split("user-select-all\">")
            .nth(1)
            .and_then(|s| s.split('<').next())
            .unwrap()
            .to_string();
        assert!(r.body.contains("seafile") && pw.len() == 48);
        let again = root.get(&e, "/ui/smtp").await.body;
        assert!(
            again.contains("seafile") && again.contains("dan@d1.org") && !again.contains(&pw),
            "never shown again"
        );
        assert!(
            !again.contains("no longer allowed"),
            "a healthy login carries no warning"
        );
        // a login pinned to an alias is flagged once the alias is gone
        e.store
            .set_alias("alerts@d1.org", &["dan@d1.org".to_string()])
            .unwrap();
        let alias_login = [
            ("name", "alerts"),
            ("account", "dan@d1.org"),
            ("from", "alerts@d1.org"),
            ("per_hour", "5"),
        ];
        assert_eq!(
            root.post(&e, "/ui/smtp/create", &alias_login).await.status,
            StatusCode::OK
        );
        e.store.delete_alias("alerts@d1.org").unwrap();
        assert!(
            root.get(&e, "/ui/smtp")
                .await
                .body
                .contains("address no longer allowed"),
            "a login whose alias is gone is flagged"
        );
        let c = e
            .store
            .smtp_credential_for_login("seafile")
            .unwrap()
            .unwrap();
        assert!(crate::auth::verify_password(&pw, &c.hash) && c.per_hour == 100);
        assert!(
            root.get(&e, "/ui/integrations")
                .await
                .body
                .contains("made the SMTP login seafile")
                && !root.get(&e, "/ui/integrations").await.body.contains(&pw)
        );
        // only a superadmin deletes one
        let id = c.id.to_string();
        assert_eq!(
            dan.post(&e, "/ui/smtp/delete", &[("id", &id)]).await.status,
            StatusCode::FORBIDDEN
        );
        assert!(
            e.store
                .smtp_credential_for_login("seafile")
                .unwrap()
                .is_some()
        );
        root.post(&e, "/ui/smtp/delete", &[("id", &id)]).await;
        assert!(
            e.store
                .smtp_credential_for_login("seafile")
                .unwrap()
                .is_none()
        );
    }

    async fn sign_in_status(e: &Env, email: &str, pw: &str) -> StatusCode {
        send(
            &e.app,
            Request::post("/ui/login")
                .header("origin", ORIGIN)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(form_body(&[
                    ("email", email),
                    ("password", pw),
                    ("code", &otp(e, email)),
                ])))
                .unwrap(),
        )
        .await
        .status
    }
}
