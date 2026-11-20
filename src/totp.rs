//! TOTP second factor (RFC 6238: SHA-1, 6 digits, 30 s, what every authenticator app implements) and recovery codes.
use crate::store::{Result, Store, hash, random_bytes, random_hex};
use hmac::{Hmac, Mac};
use rusqlite::{OptionalExtension, params};
use sha1::Sha1;

/// The 6-digit code for one 30-second step.
pub fn code_at(secret: &[u8], step: u64) -> String {
    let mut m = Hmac::<Sha1>::new_from_slice(secret).expect("HMAC takes any key length");
    m.update(&step.to_be_bytes());
    let d = m.finalize().into_bytes();
    let o = (d[19] & 15) as usize;
    let n = u32::from_be_bytes([d[o] & 0x7f, d[o + 1], d[o + 2], d[o + 3]]) % 1_000_000;
    format!("{n:06}")
}

/// The step `code` is valid for: the current one or a neighbour, for clock skew.
fn matching_step(secret: &[u8], t: i64, code: &str) -> Option<i64> {
    let s = t / 30;
    (s - 1..=s + 1).find(|&x| code_at(secret, x as u64) == code)
}

/// Unpadded RFC 4648 base32, the form authenticator apps take.
pub fn base32(b: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let (mut out, mut acc, mut bits) = (String::new(), 0u32, 0);
    for &x in b {
        acc = acc << 8 | x as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(A[(acc >> bits & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(A[(acc << (5 - bits) & 31) as usize] as char);
    }
    out
}

/// `otpauth://` URI for the manual-entry page (ponytail: no QR image; add a QR crate if typing 32 characters annoys).
pub fn uri(email: &str, secret: &[u8]) -> String {
    format!(
        "otpauth://totp/postmark2jmap:{}?secret={}&issuer=postmark2jmap",
        crate::oauth::pct(email),
        base32(secret)
    )
}

fn normalize(code: &str) -> String {
    code.trim().to_lowercase().replace(['-', ' '], "")
}

impl Store {
    /// (secret, enabled). A secret that is not enabled is a pending enrolment.
    pub fn totp_state(&self, acct: u32) -> Result<(Option<Vec<u8>>, bool)> {
        self.read(|c| {
            Ok(c.query_row(
                "SELECT totp_secret, totp_on FROM accounts WHERE id=?",
                [acct],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .unwrap_or((None, false)))
        })
    }

    /// Start (or restart) an enrolment. Does nothing to an account that already has 2FA on.
    pub fn totp_begin(&self, acct: u32) -> Result<()> {
        let secret = random_bytes(20)?;
        self.read(|c| {
            Ok(c.execute(
                "UPDATE accounts SET totp_secret=?, totp_last=0 WHERE id=? AND totp_on=0",
                params![secret, acct],
            )?)
        })
        .map(|_| ())
    }

    /// Turn 2FA on if `code` matches the pending secret; returns the 8 recovery codes, shown once.
    pub fn totp_confirm(&self, acct: u32, code: &str, t: i64) -> Result<Option<Vec<String>>> {
        let (Some(secret), false) = self.totp_state(acct)? else {
            return Ok(None);
        };
        let Some(step) = matching_step(&secret, t, code.trim()) else {
            return Ok(None);
        };
        let codes = (0..8)
            .map(|_| random_hex(5).map(|h| format!("{}-{}", &h[..5], &h[5..])))
            .collect::<Result<Vec<_>>>()?;
        self.txn(|c| {
            c.tx.execute(
                "UPDATE accounts SET totp_on=1, totp_last=? WHERE id=?",
                params![step, acct],
            )?;
            c.tx.execute("DELETE FROM recovery_codes WHERE account_id=?", [acct])?;
            for k in &codes {
                c.tx.execute(
                    "INSERT INTO recovery_codes VALUES (?,?)",
                    params![hash(&[&normalize(k)]), acct],
                )?;
            }
            Ok(())
        })?;
        Ok(Some(codes))
    }

    pub fn totp_disable(&self, acct: u32) -> Result<()> {
        self.txn(|c| {
            c.tx.execute(
                "UPDATE accounts SET totp_secret=NULL, totp_on=0, totp_last=0 WHERE id=?",
                [acct],
            )?;
            c.tx.execute("DELETE FROM recovery_codes WHERE account_id=?", [acct])?;
            Ok(())
        })
    }

    /// An authenticator code (each step usable once) or an unused recovery code (burned on use).
    pub fn totp_check(&self, acct: u32, code: &str, t: i64) -> Result<bool> {
        let (Some(secret), true) = self.totp_state(acct)? else {
            return Ok(false);
        };
        let code = code.trim();
        if code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit()) {
            let Some(step) = matching_step(&secret, t, code) else {
                return Ok(false);
            };
            // Only a newer step wins the update, so a replayed code (or a race) fails.
            return self.read(|c| {
                Ok(c.execute(
                    "UPDATE accounts SET totp_last=? WHERE id=? AND totp_last<?",
                    params![step, acct, step],
                )? == 1)
            });
        }
        self.read(|c| {
            Ok(c.execute(
                "DELETE FROM recovery_codes WHERE hash=? AND account_id=?",
                params![hash(&[&normalize(code)]), acct],
            )? == 1)
        })
    }

    /// Superadmins must enrol before the UI or an OAuth sign-in lets them do anything.
    pub fn must_enrol(&self, acct: u32) -> Result<bool> {
        self.read(|c| Ok(c.query_row("SELECT role='superadmin' AND totp_on=0 AND NOT EXISTS(SELECT 1 FROM passkeys p WHERE p.account_id=accounts.id) FROM accounts WHERE id=?", [acct], |r| r.get(0)).optional()?.unwrap_or(false)))
    }

    /// Basic (password only) cannot carry a second factor: refused for 2FA accounts and superadmins, who use OAuth.
    pub fn basic_refused(&self, acct: u32) -> Result<bool> {
        self.read(|c| Ok(c.query_row("SELECT role='superadmin' OR totp_on=1 OR EXISTS(SELECT 1 FROM passkeys p WHERE p.account_id=accounts.id) FROM accounts WHERE id=?", [acct], |r| r.get(0)).optional()?.unwrap_or(true)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_vectors_and_base32() {
        // RFC 6238 appendix B, SHA-1, secret "12345678901234567890" (8 digits there; we keep the last 6).
        let k = b"12345678901234567890";
        assert_eq!(code_at(k, 59 / 30), "287082");
        assert_eq!(code_at(k, 1111111109 / 30), "081804");
        assert_eq!(base32(k), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    }

    #[test]
    fn enrol_check_replay_recovery_disable() {
        let s = Store::open(tempfile::tempdir().unwrap().path()).unwrap();
        let a = s.create_account("ann@example.com").unwrap();
        let t = 1_700_000_000;
        assert!(!s.totp_check(a, "123456", t).unwrap(), "no 2FA yet");
        s.totp_begin(a).unwrap();
        let secret = s.totp_state(a).unwrap().0.unwrap();
        let good = |t: i64| code_at(&secret, (t / 30) as u64);
        assert!(s.totp_confirm(a, "000000", t).unwrap().is_none());
        let codes = s.totp_confirm(a, &good(t), t).unwrap().unwrap();
        assert_eq!(codes.len(), 8);
        s.totp_begin(a).unwrap(); // an enrolled account's secret is not replaced
        assert_eq!(s.totp_state(a).unwrap(), (Some(secret.clone()), true));
        // the enrolment code is burned; the next step works once, a wrong code never
        assert!(!s.totp_check(a, &good(t), t).unwrap());
        assert!(s.totp_check(a, &good(t + 30), t + 30).unwrap());
        assert!(!s.totp_check(a, &good(t + 30), t + 30).unwrap(), "replay");
        assert!(!s.totp_check(a, "000000", t + 60).unwrap());
        // recovery codes work once, in any case or spacing
        assert!(s.totp_check(a, &codes[0].to_uppercase(), t).unwrap());
        assert!(!s.totp_check(a, &codes[0], t).unwrap());
        assert!(s.totp_check(a, &codes[1].replace('-', " "), t).unwrap());
        s.totp_disable(a).unwrap();
        assert_eq!(s.totp_state(a).unwrap(), (None, false));
        assert!(!s.totp_check(a, &codes[2], t).unwrap());
    }
}
