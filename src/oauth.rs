//! OpenID Connect / OAuth 2.0 provider for local accounts: authorization code + PKCE (public clients),
//! rotating refresh tokens, ES256 ID tokens, discovery, JWKS, userinfo, revocation.
use crate::{
    auth::{AuthFail, Login, Need, authenticate_header, login_2fa},
    jmap::{Jmap, account_id, blocking, cors},
    store::{Result as StoreResult, hash, now, random_bytes, random_hex},
};
use axum::{
    Form, Json, Router,
    extract::{Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware,
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64U};
use p256::ecdsa::{SigningKey, signature::Signer};
use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, sync::Arc};

const ACCESS_TTL: i64 = 3600;
const REFRESH_TTL: i64 = 30 * 86400;
const CODE_TTL: i64 = 60;
const SCOPES: [&str; 10] = [
    "openid",
    "profile",
    "email",
    "offline_access",
    "urn:ietf:params:jmap:core",
    "urn:ietf:params:jmap:mail",
    "urn:ietf:params:jmap:submission",
    "contacts",
    "calendars",
    "files",
];

#[derive(Clone)]
pub struct Oauth {
    pub j: Jmap,
    key: Arc<SigningKey>,
    kid: Arc<str>,
}

impl Oauth {
    /// Loads the signing key, creating it on first start. ponytail: stored unencrypted; the secrets stage encrypts it.
    pub fn load(j: Jmap) -> StoreResult<Oauth> {
        let existing: Option<Vec<u8>> = j.store.read(|c| {
            Ok(c.query_row(
                "SELECT value FROM secrets WHERE name='oidc_signing_key'",
                [],
                |r| r.get(0),
            )
            .optional()?)
        })?;
        let key = match existing {
            Some(b) => SigningKey::from_slice(&b).map_err(|e| e.to_string())?,
            None => loop {
                let b = random_bytes(32)?;
                if let Ok(k) = SigningKey::from_slice(&b) {
                    j.store.read(|c| {
                        Ok(c.execute("INSERT INTO secrets VALUES ('oidc_signing_key', ?)", [&b])?)
                    })?;
                    break k;
                }
            },
        };
        let pt = key.verifying_key().to_sec1_point(false);
        let kid: String = Sha256::digest(pt.as_bytes())[..8]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        Ok(Oauth {
            j,
            key: Arc::new(key),
            kid: kid.into(),
        })
    }

    fn jwt(&self, claims: &Value) -> String {
        let head = json!({"alg": "ES256", "typ": "JWT", "kid": &*self.kid});
        let input = format!(
            "{}.{}",
            B64U.encode(head.to_string()),
            B64U.encode(claims.to_string())
        );
        let sig: p256::ecdsa::Signature = self.key.sign(input.as_bytes());
        format!("{input}.{}", B64U.encode(sig.to_bytes()))
    }
}

pub fn router(o: Oauth) -> Router {
    Router::new()
        .route("/.well-known/openid-configuration", get(discovery))
        .route("/.well-known/oauth-authorization-server", get(discovery))
        .route("/oauth/jwks", get(jwks))
        .route(
            "/oauth/authorize",
            get(authorize_form).post(authorize_submit),
        )
        .route("/oauth/token", post(token))
        .route("/oauth/revoke", post(revoke))
        .route("/oauth/userinfo", get(userinfo).post(userinfo))
        .route("/oauth/logout", get(logout))
        .layer(middleware::from_fn(cors))
        .with_state(o)
}

fn no_store(mut r: Response) -> Response {
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r.headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    r
}

async fn discovery(State(o): State<Oauth>) -> Response {
    let b = &o.j.base;
    Json(json!({
        "issuer": b.as_ref(), "authorization_endpoint": format!("{b}/oauth/authorize"), "token_endpoint": format!("{b}/oauth/token"),
        "jwks_uri": format!("{b}/oauth/jwks"), "userinfo_endpoint": format!("{b}/oauth/userinfo"), "revocation_endpoint": format!("{b}/oauth/revoke"),
        "end_session_endpoint": format!("{b}/oauth/logout"),
        "response_types_supported": ["code"], "grant_types_supported": ["authorization_code", "refresh_token"],
        "subject_types_supported": ["public"], "id_token_signing_alg_values_supported": ["ES256"],
        "code_challenge_methods_supported": ["S256"], "token_endpoint_auth_methods_supported": ["none"],
        "scopes_supported": SCOPES, "claims_supported": ["sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "email", "email_verified", "name"],
    }))
    .into_response()
}

async fn jwks(State(o): State<Oauth>) -> Response {
    let pt = o.key.verifying_key().to_sec1_point(false);
    let (x, y) = (pt.x().expect("uncompressed"), pt.y().expect("uncompressed"));
    Json(json!({"keys": [{"kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256", "kid": &*o.kid, "x": B64U.encode(x), "y": B64U.encode(y)}]})).into_response()
}

// ---- authorize ----

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

pub(crate) fn pct(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

fn page(status: StatusCode, title: &str, body: &str) -> Response {
    let html = format!(
        "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>{}</title>\
        <style>body{{font:16px system-ui,sans-serif;max-width:22rem;margin:4rem auto;padding:0 1rem}}input{{display:block;width:100%;box-sizing:border-box;margin:.4rem 0 1rem;padding:.5rem}}\
        button{{padding:.5rem 1rem}}.err{{color:#b00020}}</style><h1>{}</h1>{}</html>",
        esc(title),
        esc(title),
        body
    );
    let mut r = (
        status,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        html,
    )
        .into_response();
    let h = r.headers_mut();
    // The sign-in page must not be framed (clickjacking) or cached, and sends no referrer.
    h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static("default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    no_store(r)
}

struct Params {
    client_id: String,
    redirect_uri: String,
    scope: String,
    state: String,
    nonce: String,
    challenge: String,
}

/// Validate an authorization request. Errors are shown to the user and never redirected, because the
/// redirect URI is not trusted until it has matched a registered one exactly.
fn parse_params(o: &Oauth, q: &HashMap<String, String>) -> Result<Params, &'static str> {
    let get = |k: &str| q.get(k).cloned().unwrap_or_default();
    let (client_id, redirect_uri) = (get("client_id"), get("redirect_uri"));
    let uris: Option<String> =
        o.j.store
            .read(|c| {
                Ok(c.query_row(
                    "SELECT redirect_uris FROM oauth_clients WHERE client_id=?",
                    [&client_id],
                    |r| r.get(0),
                )
                .optional()?)
            })
            .map_err(|_| "Server error.")?;
    let uris: Vec<String> = uris
        .and_then(|u| serde_json::from_str(&u).ok())
        .ok_or("Unknown application.")?;
    if !uris.contains(&redirect_uri) {
        return Err("This application is not allowed to use that return address.");
    }
    if get("response_type") != "code" {
        return Err("Unsupported response type.");
    }
    let challenge = get("code_challenge");
    if challenge.len() < 43 || challenge.len() > 128 || get("code_challenge_method") != "S256" {
        return Err("A PKCE code challenge (S256) is required.");
    }
    let scope = get("scope")
        .split_whitespace()
        .filter(|s| SCOPES.contains(s))
        .collect::<Vec<_>>()
        .join(" ");
    Ok(Params {
        client_id,
        redirect_uri,
        scope,
        state: get("state"),
        nonce: get("nonce"),
        challenge,
    })
}

fn form(p: &Params, error: Option<&str>) -> String {
    let hidden =
        |k: &str, v: &str| format!("<input type=\"hidden\" name=\"{k}\" value=\"{}\">", esc(v));
    format!(
        "{}<form method=\"post\" action=\"/oauth/authorize\">{}{}{}{}{}{}{}{}\
         <label>Email<input name=\"email\" type=\"email\" autocomplete=\"username\" required autofocus></label>\
         <label>Password<input name=\"password\" type=\"password\" autocomplete=\"current-password\" required></label>\
         <label>Authentication code (if turned on)<input name=\"code\" inputmode=\"numeric\" autocomplete=\"one-time-code\"></label><button>Sign in</button><button type=\"button\" data-passkey-signin>Use a passkey instead of a code</button><p class=\"err\" data-passkey-msg role=\"alert\"></p><script src=\"/ui/assets/passkey.js\"></script></form>",
        error
            .map(|e| format!("<p class=\"err\">{}</p>", esc(e)))
            .unwrap_or_default(),
        hidden("response_type", "code"),
        hidden("client_id", &p.client_id),
        hidden("redirect_uri", &p.redirect_uri),
        hidden("scope", &p.scope),
        hidden("state", &p.state),
        hidden("nonce", &p.nonce),
        hidden("code_challenge", &p.challenge),
        hidden("code_challenge_method", "S256"),
    )
}

async fn authorize_form(
    State(o): State<Oauth>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    match blocking(move || parse_params(&o, &q).map(|p| form(&p, None))).await {
        Ok(html) => page(StatusCode::OK, "Sign in", &html),
        Err(m) => page(
            StatusCode::BAD_REQUEST,
            "Cannot sign in",
            &format!("<p>{}</p>", esc(m)),
        ),
    }
}

async fn authorize_submit(
    State(o): State<Oauth>,
    h: HeaderMap,
    Form(f): Form<HashMap<String, String>>,
) -> Response {
    let ip = crate::events::ip_of(&h);
    let res = blocking(move || -> Result<Result<String, (StatusCode, String)>, String> {
        let p = parse_params(&o, &f).map_err(String::from)?;
        let (email, pw) = (f.get("email").cloned().unwrap_or_default(), f.get("password").cloned().unwrap_or_default());
        let otp = f.get("code").cloned().unwrap_or_default();
        let l = login_2fa(&o.j.store, &o.j.limiter, &email, &pw, &otp).map_err(|e| e.to_string())?;
        crate::events::signin(&o.j.store, crate::events::Via::Oauth, ip, &email, (&l).into());
        let acct = match l {
            Login::Ok(a) if o.j.store.must_enrol(a).map_err(|e| e.to_string())? => return Ok(Err((StatusCode::FORBIDDEN, form(&p, Some("Superadmins must turn on two-factor authentication in the web UI first."))))),
            Login::Ok(a) => a,
            Login::Invalid | Login::BadCode => return Ok(Err((StatusCode::UNAUTHORIZED, form(&p, Some("Incorrect email, password or authentication code."))))),
            Login::Locked(w) => return Ok(Err((StatusCode::TOO_MANY_REQUESTS, format!("<p class=\"err\">Too many attempts. Try again in {} minutes.</p>", w / 60 + 1)))),
            Login::Busy => return Ok(Err((StatusCode::SERVICE_UNAVAILABLE, "<p class=\"err\">The server is busy. Please try again in a moment.</p>".to_string()))),
        };
        let code = random_hex(32).map_err(|e| e.to_string())?;
        o.j.store
            .read(|c| Ok(c.execute("INSERT INTO oauth_codes VALUES (?,?,?,?,?,?,?,?)", params![hash(&[&code]), acct, p.client_id, p.redirect_uri, p.challenge, p.scope, p.nonce, now() + CODE_TTL])?))
            .map_err(|e| e.to_string())?;
        let sep = if p.redirect_uri.contains('?') { '&' } else { '?' };
        let state = if p.state.is_empty() { String::new() } else { format!("&state={}", pct(&p.state)) };
        Ok(Ok(format!("{}{sep}code={code}{state}", p.redirect_uri)))
    })
    .await;
    match res {
        Ok(Ok(url)) => no_store(Redirect::to(&url).into_response()),
        Ok(Err((st, html))) => page(st, "Sign in", &html),
        Err(m) => page(
            StatusCode::BAD_REQUEST,
            "Cannot sign in",
            &format!("<p>{}</p>", esc(&m)),
        ),
    }
}

// ---- token ----

fn oauth_err(status: StatusCode, e: &str) -> Response {
    no_store((status, Json(json!({"error": e}))).into_response())
}

fn ct_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0, |x, (p, q)| x | (p ^ q)) == 0
}

struct Grant {
    acct: u32,
    client: String,
    scope: String,
    nonce: Option<String>,
}

/// First-party clients always get JMAP access; the token response lists what was actually granted.
fn effective_scope(o: &Oauth, client: &str, scope: &str) -> String {
    let first_party: bool =
        o.j.store
            .read(|c| {
                Ok(c.query_row(
                    "SELECT first_party FROM oauth_clients WHERE client_id=?",
                    [client],
                    |r| r.get::<_, i64>(0),
                )
                .optional()?)
            })
            .ok()
            .flatten()
            .is_some_and(|v| v != 0);
    if !first_party {
        return scope.to_string();
    }
    let mut s: Vec<&str> = scope.split_whitespace().collect();
    for j in [
        "urn:ietf:params:jmap:core",
        "urn:ietf:params:jmap:mail",
        "urn:ietf:params:jmap:submission",
    ] {
        if !s.contains(&j) {
            s.push(j);
        }
    }
    s.join(" ")
}

fn grant_code(o: &Oauth, f: &HashMap<String, String>) -> StoreResult<Result<Grant, &'static str>> {
    let get = |k: &str| f.get(k).map(String::as_str).unwrap_or("");
    let row = o.j.store.txn(|t| {
        let h = hash(&[get("code")]);
        let row: Option<(u32, String, String, String, String, Option<String>, i64)> = t
            .tx
            .query_row("SELECT account_id, client_id, redirect_uri, challenge, scope, nonce, expires_at FROM oauth_codes WHERE hash=?", [&h], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)))
            .optional()?;
        t.tx.execute("DELETE FROM oauth_codes WHERE hash=?", [&h])?; // single use, even when the checks below fail
        Ok(row)
    })?;
    let Some((acct, client, redirect, challenge, scope, nonce, exp)) = row else {
        return Ok(Err("invalid_grant"));
    };
    let verifier = get("code_verifier");
    let pkce = (43..=128).contains(&verifier.len())
        && ct_eq(
            &B64U.encode(Sha256::digest(verifier.as_bytes())),
            &challenge,
        );
    if exp < now() || client != get("client_id") || redirect != get("redirect_uri") || !pkce {
        return Ok(Err("invalid_grant"));
    }
    Ok(Ok(Grant {
        acct,
        client,
        scope,
        nonce: nonce.filter(|n| !n.is_empty()),
    }))
}

fn grant_refresh(
    o: &Oauth,
    f: &HashMap<String, String>,
) -> StoreResult<Result<Grant, &'static str>> {
    let get = |k: &str| f.get(k).map(String::as_str).unwrap_or("");
    let row = o.j.store.txn(|t| {
        let h = hash(&[get("refresh_token")]);
        let row: Option<(u32, Option<String>, Option<String>, i64)> =
            t.tx.query_row("SELECT account_id, client_id, scope, expires_at FROM tokens WHERE hash=? AND kind='refresh'", [&h], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).optional()?;
        t.tx.execute("DELETE FROM tokens WHERE hash=?", [&h])?; // rotation: a refresh token works once
        Ok(row)
    })?;
    let Some((acct, Some(client), scope, exp)) = row else {
        return Ok(Err("invalid_grant"));
    };
    if exp < now() || client != get("client_id") {
        return Ok(Err("invalid_grant"));
    }
    Ok(Ok(Grant {
        acct,
        client,
        scope: scope.unwrap_or_default(),
        nonce: None,
    }))
}

async fn token(State(o): State<Oauth>, Form(f): Form<HashMap<String, String>>) -> Response {
    let res = blocking(move || -> StoreResult<Result<Value, (StatusCode, &'static str)>> {
        let g = match f.get("grant_type").map(String::as_str) {
            Some("authorization_code") => grant_code(&o, &f)?,
            Some("refresh_token") => grant_refresh(&o, &f)?,
            _ => return Ok(Err((StatusCode::BAD_REQUEST, "unsupported_grant_type"))),
        };
        let g = match g {
            Ok(g) => g,
            Err(e) => return Ok(Err((StatusCode::BAD_REQUEST, e))),
        };
        let granted = effective_scope(&o, &g.client, &g.scope);
        let scopes: Vec<&str> = granted.split_whitespace().collect();
        let s = &o.j.store;
        let mut out = json!({
            "access_token": s.issue_token(g.acct, "access", ACCESS_TTL, Some(&g.client), Some(&granted))?,
            "token_type": "Bearer", "expires_in": ACCESS_TTL, "scope": granted,
        });
        if scopes.contains(&"offline_access") {
            out["refresh_token"] = json!(s.issue_token(g.acct, "refresh", REFRESH_TTL, Some(&g.client), Some(&g.scope))?);
        }
        if scopes.contains(&"openid") && f.get("grant_type").map(String::as_str) == Some("authorization_code") {
            let email: String = s.read(|c| Ok(c.query_row("SELECT email FROM accounts WHERE id=?", [g.acct], |r| r.get(0))?))?;
            let t = now();
            let mut claims = json!({"iss": o.j.base.as_ref(), "sub": account_id(g.acct), "aud": g.client, "iat": t, "exp": t + ACCESS_TTL, "auth_time": t,
                "email": email, "email_verified": true, "name": email});
            if let Some(n) = g.nonce {
                claims["nonce"] = json!(n);
            }
            out["id_token"] = json!(o.jwt(&claims));
        }
        Ok(Ok(out))
    })
    .await;
    match res {
        Ok(Ok(v)) => no_store(Json(v).into_response()),
        Ok(Err((st, e))) => oauth_err(st, e),
        Err(e) => {
            tracing::error!("token: {e}");
            oauth_err(StatusCode::INTERNAL_SERVER_ERROR, "server_error")
        }
    }
}

async fn revoke(State(o): State<Oauth>, Form(f): Form<HashMap<String, String>>) -> Response {
    let t = f.get("token").cloned().unwrap_or_default();
    let _ = blocking(move || {
        o.j.store
            .read(|c| Ok(c.execute("DELETE FROM tokens WHERE hash=?", [hash(&[&t])])?))
    })
    .await;
    no_store(Json(json!({})).into_response()) // RFC 7009: always 200, whether or not the token existed
}

async fn userinfo(State(o): State<Oauth>, h: HeaderMap) -> Response {
    let header = h
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(String::from);
    let ip = crate::events::ip_of(&h);
    let res = blocking(move || -> Result<Value, StatusCode> {
        let auth = authenticate_header(&o.j.store, &o.j.limiter, header.as_deref(), Need::Userinfo);
        crate::events::basic_signin(
            &o.j.store,
            crate::events::Via::Oauth,
            ip,
            header.as_deref(),
            &auth,
        );
        let acct = auth.map_err(|e| match e {
            AuthFail::No => StatusCode::UNAUTHORIZED,
            AuthFail::Scope => StatusCode::FORBIDDEN,
            AuthFail::Locked(_) => StatusCode::TOO_MANY_REQUESTS,
            AuthFail::Busy => StatusCode::SERVICE_UNAVAILABLE,
            AuthFail::Internal => StatusCode::INTERNAL_SERVER_ERROR,
        })?;
        let email: String =
            o.j.store
                .read(|c| {
                    Ok(
                        c.query_row("SELECT email FROM accounts WHERE id=?", [acct], |r| {
                            r.get(0)
                        })?,
                    )
                })
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        Ok(json!({"sub": account_id(acct), "email": email, "email_verified": true, "name": email}))
    })
    .await;
    match res {
        Ok(v) => no_store(Json(v).into_response()),
        Err(st) => (st, [(header::WWW_AUTHENTICATE, "Bearer")]).into_response(),
    }
}

/// RP-initiated logout. Bulwark revokes its refresh token itself; there is no server session to end here.
/// ponytail: no post_logout_redirect_uri support; the provider's own "signed out" page is shown.
async fn logout() -> Response {
    page(
        StatusCode::OK,
        "Signed out",
        "<p>You have been signed out.</p>",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, http::Request};
    use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
    use tower::ServiceExt;

    const CB: &str = "https://app.test/cb";
    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"; // RFC 7636 appendix B

    struct T {
        app: Router,
        o: Oauth,
    }

    async fn call(app: &Router, req: Request<Body>) -> (StatusCode, HeaderMap, String) {
        let res = app.clone().oneshot(req).await.unwrap();
        let (st, h) = (res.status(), res.headers().clone());
        (
            st,
            h,
            String::from_utf8_lossy(
                &axum::body::to_bytes(res.into_body(), usize::MAX)
                    .await
                    .unwrap(),
            )
            .into_owned(),
        )
    }

    fn challenge() -> String {
        B64U.encode(Sha256::digest(VERIFIER))
    }

    fn authz_query(extra: &str) -> String {
        format!(
            "response_type=code&client_id=webmail&redirect_uri={}&scope=openid%20email%20offline_access%20urn%3Aietf%3Aparams%3Ajmap%3Acore&state=xyz&nonce=n-1&code_challenge={}&code_challenge_method=S256{extra}",
            pct(CB),
            challenge()
        )
    }

    fn post_form(path: &str, body: &str) -> Request<Body> {
        Request::post(path)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(body.to_string()))
            .unwrap()
    }

    fn param(url: &str, key: &str) -> Option<String> {
        let q = url.split_once('?')?.1;
        let raw = q
            .split('&')
            .find_map(|kv| kv.strip_prefix(&format!("{key}=")))?;
        let b = raw.as_bytes();
        let (mut out, mut i) = (vec![], 0);
        while i < b.len() {
            if b[i] == b'%' {
                out.push(u8::from_str_radix(&raw[i + 1..i + 3], 16).ok()?);
                i += 3;
            } else {
                out.push(b[i]);
                i += 1;
            }
        }
        String::from_utf8(out).ok()
    }

    fn setup() -> T {
        let dir = tempfile::tempdir().unwrap().keep();
        let store = Arc::new(crate::store::Store::open(&dir).unwrap());
        store.create_account("bob@example.com").unwrap();
        store
            .set_password("bob@example.com", "correct horse")
            .unwrap();
        store
            .register_client("webmail", &[CB.to_string()], Some(true))
            .unwrap();
        let o = Oauth::load(Jmap::new(store, "https://mail.test", Default::default())).unwrap();
        let app = router(o.clone()).merge(crate::jmap::router(o.j.clone()));
        T { app, o }
    }

    /// Sign in and return the authorization code.
    async fn sign_in(t: &T, extra: &str) -> String {
        let body = format!(
            "{}&email=bob%40example.com&password=correct%20horse",
            authz_query(extra)
        );
        let (st, h, _) = call(&t.app, post_form("/oauth/authorize", &body)).await;
        assert_eq!(st, StatusCode::SEE_OTHER);
        let loc = h["location"].to_str().unwrap().to_string();
        assert!(loc.starts_with(CB), "{loc}");
        assert_eq!(param(&loc, "state").as_deref(), Some("xyz"));
        param(&loc, "code").unwrap()
    }

    #[tokio::test]
    async fn second_factor_is_asked_at_authorize_and_superadmins_must_have_one() {
        let t = setup();
        let post = |extra: &str| {
            let body = format!(
                "{}&email=bob%40example.com&password=correct%20horse{extra}",
                authz_query("")
            );
            call(&t.app, post_form("/oauth/authorize", &body))
        };
        let acct =
            t.o.j
                .store
                .account_by_email("bob@example.com")
                .unwrap()
                .unwrap();
        t.o.j.store.totp_begin(acct).unwrap();
        let key = t.o.j.store.totp_state(acct).unwrap().0.unwrap();
        let code = crate::totp::code_at(&key, (crate::store::now() / 30) as u64);
        t.o.j
            .store
            .totp_confirm(acct, &code, crate::store::now())
            .unwrap()
            .unwrap();
        assert_eq!(post("").await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(post("&code=000000").await.0, StatusCode::UNAUTHORIZED);
        let next = crate::totp::code_at(&key, (crate::store::now() / 30) as u64 + 1);
        assert_eq!(
            post(&format!("&code={next}")).await.0,
            StatusCode::SEE_OTHER
        );
        // a superadmin without 2FA is refused here (they enrol in the web UI)
        t.o.j.store.totp_disable(acct).unwrap();
        t.o.j
            .store
            .set_role("bob@example.com", "superadmin")
            .unwrap();
        assert_eq!(post("").await.0, StatusCode::FORBIDDEN);
    }

    fn exchange(code: &str, verifier: &str, extra: &str) -> Request<Body> {
        post_form(
            "/oauth/token",
            &format!(
                "grant_type=authorization_code&code={code}&client_id=webmail&redirect_uri={}&code_verifier={verifier}{extra}",
                pct(CB)
            ),
        )
    }

    async fn json_of(res: (StatusCode, HeaderMap, String)) -> (StatusCode, Value) {
        (res.0, serde_json::from_str(&res.2).unwrap_or(Value::Null))
    }

    #[tokio::test]
    async fn full_authorization_code_flow_with_refresh_rotation_and_revocation() {
        let t = setup();
        let get = |p: &str| Request::get(p).body(Body::empty()).unwrap();

        // discovery and JWKS
        let (_, d) = json_of(call(&t.app, get("/.well-known/openid-configuration")).await).await;
        assert_eq!(
            (
                d["issuer"].as_str(),
                d["token_endpoint"].as_str(),
                d["code_challenge_methods_supported"][0].as_str()
            ),
            (
                Some("https://mail.test"),
                Some("https://mail.test/oauth/token"),
                Some("S256")
            )
        );
        assert_eq!(
            json_of(call(&t.app, get("/.well-known/oauth-authorization-server")).await)
                .await
                .1["authorization_endpoint"],
            "https://mail.test/oauth/authorize"
        );
        let (_, jwks) = json_of(call(&t.app, get("/oauth/jwks")).await).await;

        // the sign-in page escapes what it echoes and is not frameable
        let (st, h, html) = call(
            &t.app,
            get(&format!(
                "/oauth/authorize?{}",
                authz_query(&format!("&state={}", pct("\"><script>x</script>")))
            )),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert!(
            html.contains("<form") && html.contains("&lt;script&gt;") && !html.contains("<script>"),
            "{html}"
        );
        assert_eq!(
            (
                h["x-frame-options"].to_str().unwrap(),
                h["cache-control"].to_str().unwrap()
            ),
            ("DENY", "no-store")
        );
        // it offers a passkey in place of the code, with scripts only from this site
        assert!(
            html.contains("data-passkey-signin") && html.contains("src=\"/ui/assets/passkey.js\"")
        );
        let csp = h["content-security-policy"].to_str().unwrap();
        assert!(
            csp.contains("script-src 'self'")
                && csp.contains("default-src 'none'")
                && !csp.contains("unsafe-eval")
                && !csp.contains("script-src 'unsafe-inline'"),
            "{csp}"
        );

        // unregistered redirect, unknown client, missing or plain PKCE: error page, never a redirect
        for q in [
            authz_query("").replace(&pct(CB), &pct("https://evil.test/cb")),
            authz_query("").replace("client_id=webmail", "client_id=other"),
            authz_query("").replace("S256", "plain"),
            authz_query("").replace(&challenge(), "short"),
        ] {
            let (st, h, _) = call(&t.app, get(&format!("/oauth/authorize?{q}"))).await;
            assert_eq!(
                (st, h.contains_key("location")),
                (StatusCode::BAD_REQUEST, false),
                "{q}"
            );
        }

        // wrong password re-renders the form (no redirect)
        let (st, h, html) = call(
            &t.app,
            post_form(
                "/oauth/authorize",
                &format!("{}&email=bob%40example.com&password=nope", authz_query("")),
            ),
        )
        .await;
        assert_eq!(
            (
                st,
                h.contains_key("location"),
                html.contains("Incorrect email, password or authentication code")
            ),
            (StatusCode::UNAUTHORIZED, false, true)
        );

        // a wrong verifier burns the code; so does a replay
        let code = sign_in(&t, "").await;
        assert_eq!(
            json_of(call(&t.app, exchange(&code, &"a".repeat(43), "")).await)
                .await
                .1["error"],
            "invalid_grant"
        );
        assert_eq!(
            json_of(call(&t.app, exchange(&code, VERIFIER, "")).await)
                .await
                .1["error"],
            "invalid_grant"
        );
        // wrong client or redirect_uri also fail
        let code = sign_in(&t, "").await;
        assert_eq!(
            json_of(call(&t.app, exchange(&code, VERIFIER, "").replace_client()).await)
                .await
                .1["error"],
            "invalid_grant"
        );
        // expired code
        let code = sign_in(&t, "").await;
        t.o.j
            .store
            .read(|c| Ok(c.execute("UPDATE oauth_codes SET expires_at=0", [])?))
            .unwrap();
        assert_eq!(
            json_of(call(&t.app, exchange(&code, VERIFIER, "")).await)
                .await
                .1["error"],
            "invalid_grant"
        );

        // the real exchange
        let code = sign_in(&t, "").await;
        let (st, h, body) = call(&t.app, exchange(&code, VERIFIER, "")).await;
        let tok: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            (
                st,
                tok["token_type"].as_str(),
                h["cache-control"].to_str().unwrap()
            ),
            (StatusCode::OK, Some("Bearer"), "no-store")
        );
        let (access, refresh, idt) = (
            tok["access_token"].as_str().unwrap(),
            tok["refresh_token"].as_str().unwrap().to_string(),
            tok["id_token"].as_str().unwrap(),
        );

        // the ID token verifies against the published key and carries the right claims
        let parts: Vec<&str> = idt.split('.').collect();
        let head: Value = serde_json::from_slice(&B64U.decode(parts[0]).unwrap()).unwrap();
        let claims: Value = serde_json::from_slice(&B64U.decode(parts[1]).unwrap()).unwrap();
        let k = &jwks["keys"][0];
        assert_eq!(
            (
                head["alg"].as_str(),
                head["kid"].as_str(),
                k["kid"].as_str()
            ),
            (Some("ES256"), k["kid"].as_str(), k["kid"].as_str())
        );
        let mut sec1 = vec![4u8];
        sec1.extend(B64U.decode(k["x"].as_str().unwrap()).unwrap());
        sec1.extend(B64U.decode(k["y"].as_str().unwrap()).unwrap());
        let vk = VerifyingKey::from_sec1_bytes(&sec1).unwrap();
        vk.verify(
            format!("{}.{}", parts[0], parts[1]).as_bytes(),
            &Signature::from_slice(&B64U.decode(parts[2]).unwrap()).unwrap(),
        )
        .unwrap();
        assert_eq!(
            (
                claims["iss"].as_str(),
                claims["aud"].as_str(),
                claims["sub"].as_str(),
                claims["nonce"].as_str(),
                claims["email"].as_str()
            ),
            (
                Some("https://mail.test"),
                Some("webmail"),
                Some("a1"),
                Some("n-1"),
                Some("bob@example.com")
            )
        );
        assert!(claims["exp"].as_i64().unwrap() > now());
        let tampered = format!(
            "{}.{}.{}",
            parts[0],
            B64U.encode(claims.to_string().replace("bob", "eve")),
            parts[2]
        );
        let tp: Vec<&str> = tampered.split('.').collect();
        assert!(
            vk.verify(
                format!("{}.{}", tp[0], tp[1]).as_bytes(),
                &Signature::from_slice(&B64U.decode(tp[2]).unwrap()).unwrap()
            )
            .is_err()
        );

        // the access token is accepted by JMAP and userinfo
        let bearer = |p: &str, t: &str| {
            Request::get(p)
                .header("authorization", format!("Bearer {t}"))
                .body(Body::empty())
                .unwrap()
        };
        assert_eq!(
            call(&t.app, bearer("/jmap/session", access)).await.0,
            StatusCode::OK
        );
        assert_eq!(
            json_of(call(&t.app, bearer("/oauth/userinfo", access)).await)
                .await
                .1["email"],
            "bob@example.com"
        );
        // a refresh token is not an access token
        assert_eq!(
            call(&t.app, bearer("/jmap/session", &refresh)).await.0,
            StatusCode::UNAUTHORIZED
        );

        // refresh rotates: the old token stops working, a replay is refused, a wrong client is refused
        let refresh_req = |r: &str, c: &str| {
            post_form(
                "/oauth/token",
                &format!("grant_type=refresh_token&refresh_token={r}&client_id={c}"),
            )
        };
        let (st, t2) = json_of(call(&t.app, refresh_req(&refresh, "webmail")).await).await;
        assert_eq!((st, t2["id_token"].is_null()), (StatusCode::OK, true));
        assert_eq!(
            json_of(call(&t.app, refresh_req(&refresh, "webmail")).await)
                .await
                .1["error"],
            "invalid_grant"
        );
        let new_refresh = t2["refresh_token"].as_str().unwrap().to_string();
        assert_eq!(
            json_of(call(&t.app, refresh_req(&new_refresh, "other")).await)
                .await
                .1["error"],
            "invalid_grant"
        );
        assert_eq!(
            call(
                &t.app,
                bearer("/jmap/session", t2["access_token"].as_str().unwrap())
            )
            .await
            .0,
            StatusCode::OK
        );

        // revocation: always 200, and the token stops working
        let (st, _, _) = call(
            &t.app,
            post_form("/oauth/revoke", &format!("token={access}")),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            call(&t.app, bearer("/jmap/session", access)).await.0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            call(&t.app, post_form("/oauth/revoke", "token=never-issued"))
                .await
                .0,
            StatusCode::OK
        );

        // scopes decide what is issued: no offline_access, no refresh token; no openid, no ID token
        let code = sign_in(&t, "&scope=urn%3Aietf%3Aparams%3Ajmap%3Acore").await;
        let (_, tok) = json_of(call(&t.app, exchange(&code, VERIFIER, "")).await).await;
        assert_eq!(
            (
                tok["refresh_token"].is_null(),
                tok["id_token"].is_null(),
                tok["access_token"].is_string()
            ),
            (true, true, true)
        );
        assert_eq!(
            call(
                &t.app,
                bearer("/jmap/session", tok["access_token"].as_str().unwrap())
            )
            .await
            .0,
            StatusCode::OK
        ); // JMAP scope granted

        // Bulwark asks for just "openid email profile"; as the operator's own (first-party) app it still gets JMAP access
        let code = sign_in(&t, "&scope=openid%20email%20profile").await;
        let (_, tok) = json_of(call(&t.app, exchange(&code, VERIFIER, "")).await).await;
        assert!(
            tok["scope"]
                .as_str()
                .unwrap()
                .contains("urn:ietf:params:jmap:core")
        );
        assert_eq!(
            call(
                &t.app,
                bearer("/jmap/session", tok["access_token"].as_str().unwrap())
            )
            .await
            .0,
            StatusCode::OK
        );

        // a third-party client with an identity-only scope can read userinfo but is refused by JMAP
        t.o.j
            .store
            .register_client("limited", &[CB.to_string()], None)
            .unwrap(); // new clients are third-party by default
        // re-registering without the flag never changes privileges, in either direction
        t.o.j
            .store
            .register_client(
                "webmail",
                &[CB.to_string(), "https://app.test/cb2".to_string()],
                None,
            )
            .unwrap();
        let fp = |c: &str| -> i64 {
            t.o.j
                .store
                .read(|x| {
                    Ok(x.query_row(
                        "SELECT first_party FROM oauth_clients WHERE client_id=?",
                        [c],
                        |r| r.get(0),
                    )?)
                })
                .unwrap()
        };
        assert_eq!((fp("webmail"), fp("limited")), (1, 0));
        let code = sign_in(&t, "&client_id=limited&scope=openid%20email").await;
        let (_, tok) =
            json_of(call(&t.app, exchange(&code, VERIFIER, "&client_id=limited")).await).await;
        assert!(!tok["scope"].as_str().unwrap().contains("jmap"));
        let ident = tok["access_token"].as_str().unwrap();
        let (st, h, _) = call(&t.app, bearer("/jmap/session", ident)).await;
        assert_eq!(
            (
                st,
                h["www-authenticate"]
                    .to_str()
                    .unwrap()
                    .contains("insufficient_scope")
            ),
            (StatusCode::FORBIDDEN, true)
        );
        assert_eq!(
            call(&t.app, bearer("/oauth/userinfo", ident)).await.0,
            StatusCode::OK
        );
        assert_eq!(
            json_of(
                call(
                    &t.app,
                    post_form("/oauth/token", "grant_type=password&username=a&password=b")
                )
                .await
            )
            .await
            .1["error"],
            "unsupported_grant_type"
        );
        assert_eq!(call(&t.app, get("/oauth/logout")).await.0, StatusCode::OK);
    }

    trait WithOtherClient {
        fn replace_client(self) -> Self;
    }
    impl WithOtherClient for Request<Body> {
        fn replace_client(self) -> Self {
            // same code, presented by a different client id
            let (parts, _) = self.into_parts();
            Request::from_parts(
                parts,
                Body::from(format!(
                    "grant_type=authorization_code&code=x&client_id=other&redirect_uri={}&code_verifier={VERIFIER}",
                    pct(CB)
                )),
            )
        }
    }

    #[tokio::test]
    async fn signing_key_persists_across_restarts() {
        let t = setup();
        let again = Oauth::load(t.o.j.clone()).unwrap();
        assert_eq!(t.o.kid, again.kid);
    }
}
