//! Passwords, HTTP Basic/Bearer authentication, token scopes, and the login rate limit.
use crate::store::{Result, Store, now, random_bytes};
use argon2::{Argon2, PasswordHasher, PasswordVerifier, password_hash::phc::PasswordHash};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use rusqlite::{OptionalExtension, params};
use std::{
    collections::HashMap,
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
};

pub fn hash_password(pw: &str) -> Result<String> {
    let salt = random_bytes(16)?;
    let h: PasswordHash = Argon2::default()
        .hash_password_with_salt(pw.as_bytes(), &salt)
        .map_err(|e| e.to_string())?;
    Ok(h.to_string())
}

pub fn verify_password(pw: &str, stored: &str) -> bool {
    stored
        .parse::<PasswordHash>()
        .is_ok_and(|h| Argon2::default().verify_password(pw.as_bytes(), &h).is_ok())
}

/// A real hash to verify against when the account does not exist, so unknown and known emails cost the same.
pub(crate) fn dummy_hash() -> &'static str {
    static D: OnceLock<String> = OnceLock::new();
    D.get_or_init(|| hash_password("dummy password").expect("hash"))
}

impl Store {
    pub fn set_password(&self, email: &str, pw: &str) -> Result<()> {
        let h = hash_password(pw)?;
        let n = self.read(|c| {
            Ok(c.execute(
                "UPDATE accounts SET password_hash=? WHERE email=?",
                params![h, email.to_lowercase()],
            )?)
        })?;
        if n == 0 {
            Err("no such account".into())
        } else {
            Ok(())
        }
    }
}

const MAX_FAILS: u32 = 10;
const WINDOW: i64 = 900;
/// Password hashes running at once (each needs ~19 MiB). Extra attempts are refused, never queued: waiting
/// would park threads of the shared blocking pool that the database work also needs.
const MAX_HASHING: usize = 8;
/// Clients such as Bulwark send Basic credentials on every request, often in parallel. A verified
/// (email, password) pair is remembered this long so only the first request pays for argon2.
/// ponytail: a password changed from the CLI is accepted until this expires; per-process memory only.
const CACHE_TTL: i64 = 60;

/// Failed-login counter per account, the hashing gate, and the short-lived cache of verified logins. ponytail: in memory and per account, so a restart
/// resets it and an attacker can lock a victim out for 15 minutes; add per-IP limits once X-Forwarded-For is trusted.
pub struct Limiter {
    tries: Mutex<HashMap<String, (u32, i64)>>,
    hashing: AtomicUsize,
    /// HMAC-style key (random per process) so cache entries are not plain hashes of passwords.
    secret: Vec<u8>,
    verified: Mutex<HashMap<Vec<u8>, (u32, i64)>>,
}

impl Default for Limiter {
    fn default() -> Self {
        Limiter {
            tries: Default::default(),
            hashing: Default::default(),
            secret: random_bytes(32).expect("os randomness"),
            verified: Default::default(),
        }
    }
}

pub struct Slot<'a>(&'a AtomicUsize);
impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Limiter {
    /// Reserve one attempt: counted before the password is checked, so parallel guesses cannot all slip
    /// past the limit. Err(seconds to wait) when the account is locked. A success calls `clear`.
    pub fn begin(&self, key: &str, t: i64) -> std::result::Result<(), i64> {
        let mut m = self.tries.lock().unwrap_or_else(|e| e.into_inner());
        if m.len() > 10_000 {
            m.retain(|_, (_, s)| t - *s < WINDOW);
        }
        let e = m.entry(key.to_string()).or_insert((0, t));
        if t - e.1 >= WINDOW {
            *e = (0, t);
        }
        if e.0 >= MAX_FAILS {
            return Err(e.1 + WINDOW - t);
        }
        e.0 += 1;
        Ok(())
    }
    /// Forget every remembered login. Called when a password changes or an account is disabled, so the old
    /// credentials stop working at once instead of after the cache expires.
    pub fn forget_verified(&self) {
        self.verified
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }
    /// Keys (accounts, 2FA, SMTP and Exchange logins) locked out right now, for the Stats page.
    pub fn locked_count(&self, t: i64) -> usize {
        let m = self.tries.lock().unwrap_or_else(|e| e.into_inner());
        m.values()
            .filter(|(n, s)| *n >= MAX_FAILS && t - *s < WINDOW)
            .count()
    }
    pub fn clear(&self, key: &str) {
        self.tries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(key);
    }
    /// Give back a reserved attempt that was never evaluated (server busy).
    fn refund(&self, key: &str) {
        if let Some(e) = self
            .tries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(key)
        {
            e.0 = e.0.saturating_sub(1);
        }
    }
    fn cache_key(&self, email: &str, pw: &str) -> Vec<u8> {
        use sha2::{Digest, Sha256};
        Sha256::new()
            .chain_update(&self.secret)
            .chain_update((email.len() as u64).to_be_bytes())
            .chain_update(email)
            .chain_update(pw)
            .finalize()
            .to_vec()
    }
    fn cached(&self, k: &[u8], t: i64) -> Option<u32> {
        self.verified
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(k)
            .filter(|(_, exp)| *exp > t)
            .map(|(id, _)| *id)
    }
    fn remember(&self, k: Vec<u8>, id: u32, t: i64) {
        let mut m = self.verified.lock().unwrap_or_else(|e| e.into_inner());
        if m.len() > 10_000 {
            m.retain(|_, (_, exp)| *exp > t);
        }
        m.insert(k, (id, t + CACHE_TTL));
    }
    fn try_enter(&self) -> Option<Slot<'_>> {
        if self.hashing.fetch_add(1, Ordering::SeqCst) >= MAX_HASHING {
            self.hashing.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        Some(Slot(&self.hashing))
    }
}

#[derive(Debug, PartialEq)]
pub enum Login {
    Ok(u32),
    Invalid,
    /// Password right, authentication code wrong (from `login_2fa` only); callers answer it like `Invalid`.
    BadCode,
    Locked(i64),
    /// All hashing slots are taken; nothing was counted against the account.
    Busy,
}

pub fn login(store: &Store, lim: &Limiter, email: &str, pw: &str) -> Result<Login> {
    let (key, t) = (email.trim().to_lowercase(), now());
    let ck = lim.cache_key(&key, pw);
    if let Some(id) = lim.cached(&ck, t) {
        return Ok(Login::Ok(id));
    }
    if let Err(wait) = lim.begin(&key, t) {
        return Ok(Login::Locked(wait)); // checked first, so locked accounts cost no hashing
    }
    let Some(_slot) = lim.try_enter() else {
        lim.refund(&key);
        return Ok(Login::Busy);
    };
    let row: Option<(u32, Option<String>)> = store.read(|c| {
        Ok(c.query_row(
            "SELECT id, password_hash FROM accounts WHERE email=? AND enabled=1",
            [&key],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?)
    })?;
    let (id, stored) = match &row {
        Some((id, Some(h))) => (Some(*id), h.as_str()),
        _ => (None, dummy_hash()),
    };
    if verify_password(pw, stored) && id.is_some() {
        lim.clear(&key);
        lim.remember(ck, id.unwrap(), t);
        Ok(Login::Ok(id.unwrap()))
    } else {
        Ok(Login::Invalid)
    }
}

/// Password, then the authenticator or recovery code when the account has 2FA on. Code attempts are limited per account.
pub fn login_2fa(store: &Store, lim: &Limiter, email: &str, pw: &str, code: &str) -> Result<Login> {
    let l = login(store, lim, email, pw)?;
    let Login::Ok(acct) = l else { return Ok(l) };
    let has_passkey = store.has_passkey(acct)?;
    if !store.totp_state(acct)?.1 && !has_passkey {
        return Ok(l);
    }
    let (key, t) = (format!("2fa:{acct}"), now());
    if let Err(wait) = lim.begin(&key, t) {
        return Ok(Login::Locked(wait));
    }
    // A passkey answers in the same field as the authenticator code, as `passkey:<json>`.
    let ok = match code.strip_prefix("passkey:") {
        Some(answer) => has_passkey && store.passkey_check(acct, answer)?,
        None => store.totp_check(acct, code, t)?,
    };
    if ok {
        lim.clear(&key);
        Ok(l)
    } else {
        Ok(Login::BadCode)
    }
}

pub enum SmtpLogin {
    Ok(crate::smtp::Cred),
    Invalid,
    Locked,
}

/// An app's SMTP login. Attempts count per login name; an unknown name pays for the same Argon2 check as a wrong password.
pub fn login_smtp(store: &Store, lim: &Limiter, name: &str, pw: &str) -> Result<SmtpLogin> {
    let name = name.trim().to_lowercase();
    if name.len() > 64 || pw.len() > 256 {
        return Ok(SmtpLogin::Invalid);
    }
    let (key, t) = (format!("smtp:{name}"), now());
    if lim.begin(&key, t).is_err() {
        return Ok(SmtpLogin::Locked);
    }
    let cred = store.smtp_credential_for_login(&name)?;
    let stored: &str = match &cred {
        Some(c) => &c.hash,
        None => dummy_hash(),
    };
    let ok = verify_password(pw, stored);
    match cred {
        Some(c) if ok => {
            lim.clear(&key);
            store.smtp_touch(c.id)?;
            Ok(SmtpLogin::Ok(c))
        }
        _ => Ok(SmtpLogin::Invalid),
    }
}

/// Sign in with a passkey alone (user-verified, discoverable): the credential names the account. Attempts are counted per account, like authenticator codes.
pub fn login_with_passkey(store: &Store, lim: &Limiter, payload: &str) -> Result<Login> {
    let Some(acct) = store.passkey_account(payload)? else {
        return Ok(Login::Invalid);
    };
    let (key, t) = (format!("2fa:{acct}"), now());
    if let Err(wait) = lim.begin(&key, t) {
        return Ok(Login::Locked(wait));
    }
    if store.passkey_login(acct, payload)? {
        lim.clear(&key);
        Ok(Login::Ok(acct))
    } else {
        Ok(Login::Invalid)
    }
}

#[derive(Debug, PartialEq)]
pub enum AuthFail {
    No,
    Locked(i64),
    Busy,
    /// A valid OAuth token that was not granted what this endpoint needs.
    Scope,
    Internal,
}

/// What an endpoint requires of an OAuth access token. Passwords and CLI api tokens carry full access.
#[derive(Clone, Copy)]
pub enum Need {
    Jmap,
    Userinfo,
}

fn scope_allows(scope: &str, need: Need) -> bool {
    let has = |s: &str| scope.split_whitespace().any(|x| x == s);
    match need {
        Need::Jmap => has("urn:ietf:params:jmap:core") || has("mail"),
        Need::Userinfo => has("openid"),
    }
}

/// Account for an `Authorization` header: Bearer (api or OAuth access token) or Basic (email and password).
/// A console account (username login, web UI only) is refused here, so no token or password of it reaches JMAP or userinfo.
pub fn authenticate_header(
    store: &Store,
    lim: &Limiter,
    header: Option<&str>,
    need: Need,
) -> std::result::Result<u32, AuthFail> {
    let acct = authenticate_credentials(store, lim, header, need)?;
    if store.is_console(acct).map_err(|_| AuthFail::Internal)? {
        return Err(AuthFail::No);
    }
    Ok(acct)
}

fn authenticate_credentials(
    store: &Store,
    lim: &Limiter,
    header: Option<&str>,
    need: Need,
) -> std::result::Result<u32, AuthFail> {
    let (scheme, cred) = header.and_then(|h| h.split_once(' ')).ok_or(AuthFail::No)?;
    let cred = cred.trim();
    if scheme.eq_ignore_ascii_case("bearer") {
        let row: Option<(u32, String, Option<String>)> = store
            .read(|c| {
                Ok(c.query_row(
                    "SELECT t.account_id, t.kind, t.scope FROM tokens t JOIN accounts a ON a.id=t.account_id WHERE t.hash=? AND t.kind IN ('api','access') AND (t.expires_at=0 OR t.expires_at>?) AND a.enabled=1",
                    params![crate::store::hash(&[cred]), now()],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?)
            })
            .map_err(|_| AuthFail::Internal)?;
        return match row {
            None => Err(AuthFail::No),
            Some((acct, kind, scope))
                if kind == "api" || scope_allows(scope.as_deref().unwrap_or(""), need) =>
            {
                Ok(acct)
            }
            Some(_) => Err(AuthFail::Scope),
        };
    }
    if scheme.eq_ignore_ascii_case("basic") {
        let raw = String::from_utf8(B64.decode(cred).map_err(|_| AuthFail::No)?)
            .map_err(|_| AuthFail::No)?;
        let (user, pw) = raw.split_once(':').ok_or(AuthFail::No)?;
        return match login(store, lim, user, pw).map_err(|_| AuthFail::Internal)? {
            Login::Ok(id) => {
                if store.basic_refused(id).map_err(|_| AuthFail::Internal)? {
                    Err(AuthFail::No)
                } else {
                    Ok(id)
                }
            }
            Login::Invalid | Login::BadCode => Err(AuthFail::No),
            Login::Locked(w) => Err(AuthFail::Locked(w)),
            Login::Busy => Err(AuthFail::Busy),
        };
    }
    Err(AuthFail::No)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwords_login_and_lockout() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(dir.path()).unwrap();
        let a = s.create_account("Ann@Example.com").unwrap();
        let lim = Limiter::default();
        assert_eq!(
            login(&s, &lim, "ann@example.com", "x").unwrap(),
            Login::Invalid
        ); // no password set yet
        s.set_password("ann@example.com", "correct horse").unwrap();
        assert!(s.set_password("nobody@example.com", "x").is_err());
        let h: String = s
            .read(|c| {
                Ok(
                    c.query_row("SELECT password_hash FROM accounts WHERE id=?", [a], |r| {
                        r.get(0)
                    })?,
                )
            })
            .unwrap();
        assert!(h.starts_with("$argon2id$") && !h.contains("correct horse"));
        assert_eq!(
            login(&s, &lim, " ANN@example.com ", "correct horse").unwrap(),
            Login::Ok(a)
        );
        assert_eq!(
            login(&s, &lim, "ann@example.com", "wrong").unwrap(),
            Login::Invalid
        );
        assert_eq!(
            login(&s, &lim, "ghost@example.com", "wrong").unwrap(),
            Login::Invalid
        );
        // ten failures lock an account with no verified login: even the right password is refused until the window passes
        s.create_account("cat@example.com").unwrap();
        s.set_password("cat@example.com", "tr0ub4dor&3").unwrap();
        for _ in 0..MAX_FAILS {
            login(&s, &lim, "cat@example.com", "wrong").unwrap();
        }
        assert!(
            matches!(login(&s, &lim, "cat@example.com", "tr0ub4dor&3").unwrap(), Login::Locked(w) if w > 0 && w <= WINDOW)
        );
        // ...but a login already verified in the last minute keeps working while guesses pile up against it
        for _ in 0..MAX_FAILS {
            login(&s, &lim, "ann@example.com", "wrong").unwrap();
        }
        assert_eq!(
            login(&s, &lim, "ann@example.com", "correct horse").unwrap(),
            Login::Ok(a)
        );
        assert_eq!(lim.begin("ann@example.com", now() + WINDOW), Ok(())); // the window passes
        // attempts are reserved before verification, so a burst cannot exceed the limit
        let burst = Limiter::default();
        assert_eq!(
            (0..50).filter(|_| burst.begin("x", 1000).is_ok()).count(),
            MAX_FAILS as usize
        );
        burst.clear("x");
        assert!(burst.begin("x", 1000).is_ok());
    }

    #[test]
    fn hashing_gate_refuses_instead_of_queueing_and_refunds_the_attempt() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(dir.path()).unwrap();
        s.create_account("ann@example.com").unwrap();
        s.set_password("ann@example.com", "correct horse").unwrap();
        let lim = Limiter::default();
        let held: Vec<_> = (0..MAX_HASHING).map(|_| lim.try_enter().unwrap()).collect();
        assert!(lim.try_enter().is_none());
        // a saturated server answers Busy at once, and the account is not penalised for it
        for _ in 0..(MAX_FAILS * 3) {
            assert_eq!(
                login(&s, &lim, "ann@example.com", "correct horse").unwrap(),
                Login::Busy
            );
        }
        drop(held);
        assert!(matches!(
            login(&s, &lim, "ann@example.com", "correct horse").unwrap(),
            Login::Ok(_)
        ));
        // locked accounts are refused before any slot is taken
        let held: Vec<_> = (0..MAX_HASHING).map(|_| lim.try_enter().unwrap()).collect();
        for _ in 0..MAX_FAILS {
            lim.begin("bob@example.com", now()).unwrap();
        }
        assert!(matches!(
            login(&s, &lim, "bob@example.com", "x").unwrap(),
            Login::Locked(_)
        ));
        drop(held);
    }

    #[test]
    fn header_parsing_and_token_scopes() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(dir.path()).unwrap();
        let a = s.create_account("ann@example.com").unwrap();
        let lim = Limiter::default();
        let basic = format!("Basic {}", B64.encode("bob@example.com:pw"));
        assert_eq!(
            authenticate_header(&s, &lim, Some(&basic), Need::Jmap),
            Err(AuthFail::No)
        );
        let api = s.create_token(a).unwrap();
        assert_eq!(
            authenticate_header(&s, &lim, Some(&format!("bearer {api}")), Need::Jmap),
            Ok(a)
        ); // api tokens: full access
        assert_eq!(
            authenticate_header(&s, &lim, Some("Bearer nope"), Need::Jmap),
            Err(AuthFail::No)
        );
        assert_eq!(
            authenticate_header(&s, &lim, None, Need::Jmap),
            Err(AuthFail::No)
        );
        // OAuth access tokens are limited by the scopes they were granted
        let tok = |scope: &str| {
            format!(
                "Bearer {}",
                s.issue_token(a, "access", 3600, Some("c"), Some(scope))
                    .unwrap()
            )
        };
        let (identity, jmap, mail) = (
            tok("openid email"),
            tok("openid urn:ietf:params:jmap:core"),
            tok("mail"),
        );
        assert_eq!(
            authenticate_header(&s, &lim, Some(&identity), Need::Jmap),
            Err(AuthFail::Scope)
        );
        assert_eq!(
            authenticate_header(&s, &lim, Some(&identity), Need::Userinfo),
            Ok(a)
        );
        assert_eq!(
            authenticate_header(&s, &lim, Some(&jmap), Need::Jmap),
            Ok(a)
        );
        assert_eq!(
            authenticate_header(&s, &lim, Some(&mail), Need::Jmap),
            Ok(a)
        );
        assert_eq!(
            authenticate_header(&s, &lim, Some(&mail), Need::Userinfo),
            Err(AuthFail::Scope)
        );
        // expired and refresh tokens never authenticate
        let old = s
            .issue_token(a, "access", -10, Some("c"), Some("mail"))
            .unwrap();
        assert_eq!(
            authenticate_header(&s, &lim, Some(&format!("Bearer {old}")), Need::Jmap),
            Err(AuthFail::No)
        );
        let refresh = s
            .issue_token(a, "refresh", 3600, Some("c"), Some("mail"))
            .unwrap();
        assert_eq!(
            authenticate_header(&s, &lim, Some(&format!("Bearer {refresh}")), Need::Jmap),
            Err(AuthFail::No)
        );
        // a disabled account is locked out everywhere: password, api token and OAuth token
        s.set_password("ann@example.com", "correct horse").unwrap();
        let basic = format!("Basic {}", B64.encode("ann@example.com:correct horse"));
        assert_eq!(
            authenticate_header(&s, &Limiter::default(), Some(&basic), Need::Jmap),
            Ok(a)
        );
        s.set_enabled("ann@example.com", false).unwrap();
        for h in [basic.clone(), format!("Bearer {api}"), jmap.clone()] {
            assert_eq!(
                authenticate_header(&s, &Limiter::default(), Some(&h), Need::Jmap),
                Err(AuthFail::No),
                "{h}"
            );
        }
        s.set_enabled("ann@example.com", true).unwrap();
        assert_eq!(
            authenticate_header(&s, &Limiter::default(), Some(&basic), Need::Jmap),
            Ok(a)
        );
    }

    #[test]
    fn a_console_account_signs_in_with_its_username_but_reaches_no_mail_or_jmap_entry() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(dir.path()).unwrap();
        let c = s.create_console_admin("Root.Admin").unwrap();
        s.set_password("root.admin", "correct horse").unwrap();
        assert!(
            s.is_console(c).unwrap()
                && !s
                    .is_console(s.create_account("ann@example.com").unwrap())
                    .unwrap()
        );
        // the web UI sign-in works (that is what the account is for) ...
        assert_eq!(
            login(&s, &Limiter::default(), "root.admin", "correct horse").unwrap(),
            Login::Ok(c)
        );
        // ... but no credential of it is accepted where mail or JMAP is reached
        let lim = Limiter::default();
        let basic = format!("Basic {}", B64.encode("root.admin:correct horse"));
        let api = s.create_token(c).unwrap();
        let oauth = s
            .issue_token(c, "access", 3600, Some("c"), Some("mail openid"))
            .unwrap();
        for h in [basic, format!("Bearer {api}"), format!("Bearer {oauth}")] {
            for need in [Need::Jmap, Need::Userinfo] {
                assert_eq!(
                    authenticate_header(&s, &lim, Some(&h), need),
                    Err(AuthFail::No),
                    "{h}"
                );
            }
        }
        // nothing to send as, and a username cannot be made into a mailbox by the address commands
        assert!(s.sendable(c).unwrap().is_empty());
        assert!(s.create_account("root2").is_err());
        for bad in ["ab", "has space", "a@b.org", "", "UPPER only?"] {
            assert!(s.create_console_admin(bad).is_err(), "{bad:?}");
        }
        assert!(s.create_console_admin("root.admin").is_err(), "unique");
    }
}
