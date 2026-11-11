//! Passwords, HTTP Basic/Bearer authentication, and the login rate limit.
use crate::store::{Result, Store, now, random_hex};
use argon2::{Argon2, PasswordHasher, PasswordVerifier, password_hash::phc::PasswordHash};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use rusqlite::{OptionalExtension, params};
use std::{collections::HashMap, sync::{Mutex, OnceLock}};

pub fn hash_password(pw: &str) -> Result<String> {
    let salt = hex_to_bytes(&random_hex(16)?);
    let h: PasswordHash = Argon2::default().hash_password_with_salt(pw.as_bytes(), &salt).map_err(|e| e.to_string())?;
    Ok(h.to_string())
}

fn hex_to_bytes(h: &str) -> Vec<u8> {
    (0..h.len()).step_by(2).map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap_or(0)).collect()
}

pub fn verify_password(pw: &str, stored: &str) -> bool {
    stored.parse::<PasswordHash>().is_ok_and(|h| Argon2::default().verify_password(pw.as_bytes(), &h).is_ok())
}

/// A real hash to verify against when the account does not exist, so unknown and known emails cost the same.
fn dummy_hash() -> &'static str {
    static D: OnceLock<String> = OnceLock::new();
    D.get_or_init(|| hash_password("dummy password").expect("hash"))
}

impl Store {
    pub fn set_password(&self, email: &str, pw: &str) -> Result<()> {
        let h = hash_password(pw)?;
        let n = self.read(|c| Ok(c.execute("UPDATE accounts SET password_hash=? WHERE email=?", params![h, email.to_lowercase()])?))?;
        if n == 0 { Err("no such account".into()) } else { Ok(()) }
    }
}

const MAX_FAILS: u32 = 10;
const WINDOW: i64 = 900;

/// Failed-login counter per account. ponytail: in memory and per account, so a restart resets it and an
/// attacker can lock a victim out for 15 minutes; add per-IP limits once X-Forwarded-For is trusted.
#[derive(Default)]
pub struct Limiter(Mutex<HashMap<String, (u32, i64)>>);

impl Limiter {
    /// Err(seconds to wait) when the account is locked.
    pub fn check(&self, key: &str, t: i64) -> std::result::Result<(), i64> {
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        match m.get(key).copied() {
            Some((_, start)) if t - start >= WINDOW => {
                m.remove(key);
                Ok(())
            }
            Some((n, start)) if n >= MAX_FAILS => Err(start + WINDOW - t),
            _ => Ok(()),
        }
    }
    pub fn fail(&self, key: &str, t: i64) {
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if m.len() > 10_000 {
            m.retain(|_, (_, s)| t - *s < WINDOW);
        }
        m.entry(key.to_string()).or_insert((0, t)).0 += 1;
    }
    pub fn clear(&self, key: &str) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).remove(key);
    }
}

#[derive(Debug, PartialEq)]
pub enum Login {
    Ok(u32),
    Invalid,
    Locked(i64),
}

pub fn login(store: &Store, lim: &Limiter, email: &str, pw: &str) -> Result<Login> {
    let (key, t) = (email.trim().to_lowercase(), now());
    if let Err(wait) = lim.check(&key, t) {
        return Ok(Login::Locked(wait));
    }
    let row: Option<(u32, Option<String>)> = store.read(|c| Ok(c.query_row("SELECT id, password_hash FROM accounts WHERE email=?", [&key], |r| Ok((r.get(0)?, r.get(1)?))).optional()?))?;
    let (id, stored) = match &row {
        Some((id, Some(h))) => (Some(*id), h.as_str()),
        _ => (None, dummy_hash()),
    };
    let ok = verify_password(pw, stored) && id.is_some();
    if ok {
        lim.clear(&key);
        Ok(Login::Ok(id.unwrap()))
    } else {
        lim.fail(&key, t);
        Ok(Login::Invalid)
    }
}

pub enum AuthFail {
    No,
    Locked(i64),
    Internal,
}

/// Account for an `Authorization` header: Bearer (api or OAuth access token) or Basic (email and password).
pub fn authenticate_header(store: &Store, lim: &Limiter, header: Option<&str>) -> std::result::Result<u32, AuthFail> {
    let (scheme, cred) = header.and_then(|h| h.split_once(' ')).ok_or(AuthFail::No)?;
    let cred = cred.trim();
    if scheme.eq_ignore_ascii_case("bearer") {
        return store.authenticate(cred).map_err(|_| AuthFail::Internal)?.ok_or(AuthFail::No);
    }
    if scheme.eq_ignore_ascii_case("basic") {
        let raw = String::from_utf8(B64.decode(cred).map_err(|_| AuthFail::No)?).map_err(|_| AuthFail::No)?;
        let (user, pw) = raw.split_once(':').ok_or(AuthFail::No)?;
        return match login(store, lim, user, pw).map_err(|_| AuthFail::Internal)? {
            Login::Ok(id) => Ok(id),
            Login::Invalid => Err(AuthFail::No),
            Login::Locked(w) => Err(AuthFail::Locked(w)),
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
        assert_eq!(login(&s, &lim, "ann@example.com", "x").unwrap(), Login::Invalid); // no password set yet
        s.set_password("ann@example.com", "correct horse").unwrap();
        assert!(s.set_password("nobody@example.com", "x").is_err());
        let h: String = s.read(|c| Ok(c.query_row("SELECT password_hash FROM accounts WHERE id=?", [a], |r| r.get(0))?)).unwrap();
        assert!(h.starts_with("$argon2id$") && !h.contains("correct horse"));
        assert_eq!(login(&s, &lim, " ANN@example.com ", "correct horse").unwrap(), Login::Ok(a));
        assert_eq!(login(&s, &lim, "ann@example.com", "wrong").unwrap(), Login::Invalid);
        assert_eq!(login(&s, &lim, "ghost@example.com", "wrong").unwrap(), Login::Invalid);
        // ten failures lock the account, even for the right password, until the window passes
        for _ in 0..MAX_FAILS {
            login(&s, &lim, "ann@example.com", "wrong").unwrap();
        }
        assert!(matches!(login(&s, &lim, "ann@example.com", "correct horse").unwrap(), Login::Locked(w) if w > 0 && w <= WINDOW));
        assert_eq!(lim.check("ann@example.com", now() + WINDOW), Ok(()));
        // header parsing
        let basic = format!("Basic {}", B64.encode("bob@example.com:pw"));
        assert!(matches!(authenticate_header(&s, &Limiter::default(), Some(&basic)), Err(AuthFail::No)));
        let tok = s.create_token(a).unwrap();
        assert!(matches!(authenticate_header(&s, &lim, Some(&format!("bearer {tok}"))), Ok(id) if id == a));
        assert!(matches!(authenticate_header(&s, &lim, Some("Bearer nope")), Err(AuthFail::No)));
        assert!(matches!(authenticate_header(&s, &lim, None), Err(AuthFail::No)));
    }
}
