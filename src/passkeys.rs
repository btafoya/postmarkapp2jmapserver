//! Passkey storage and the sign-in / registration ceremonies on top of `webauthn.rs`. A passkey is a second factor after the password, accepted anywhere the
//! authenticator code is (UI sign-in, OAuth authorize) as `passkey:<json>` in the same field, so `login_2fa` stays the one sign-in path.
//! The web UI also lets one sign in alone (`passkey_login`): a discoverable credential with user verification, no email, password or code.

use crate::{
    store::{Result, Store, now, random_bytes},
    webauthn,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const CHALLENGE_TTL: i64 = 300;
/// Open challenges kept per account (a page opened and abandoned several times); older ones are dropped.
const MAX_CHALLENGES: i64 = 8;
/// Sign-in challenges are handed out before anyone is known (account 0, which no account has); this many stay open at once, the oldest are dropped.
const ANONYMOUS: u32 = 0;
const MAX_ANONYMOUS_CHALLENGES: i64 = 500;
pub const MAX_PASSKEYS: i64 = 10;
pub const MAX_NAME: usize = 60;

pub struct Passkey {
    pub id: String,
    pub name: String,
    pub created: i64,
}

fn dec(v: &Value, k: &str) -> Option<Vec<u8>> {
    B64.decode(v[k].as_str()?)
        .ok()
        .filter(|b| b.len() <= webauthn::MAX_INPUT)
}

impl Store {
    pub fn passkeys(&self, acct: u32) -> Result<Vec<Passkey>> {
        self.read(|c| {
            let mut st = c.prepare("SELECT cred_id, name, created FROM passkeys WHERE account_id=? ORDER BY created, cred_id")?;
            let rows = st.query_map([acct], |r| Ok(Passkey { id: B64.encode(r.get::<_, Vec<u8>>(0)?), name: r.get(1)?, created: r.get(2)? }))?;
            Ok(rows.collect::<std::result::Result<_, _>>()?)
        })
    }

    pub fn has_passkey(&self, acct: u32) -> Result<bool> {
        self.read(|c| {
            Ok(c.query_row(
                "SELECT EXISTS(SELECT 1 FROM passkeys WHERE account_id=?)",
                [acct],
                |r| r.get(0),
            )?)
        })
    }

    /// A fresh one-time challenge for this account and kind ("reg" or "auth"): (id to hand back with the answer, the challenge bytes).
    fn new_challenge(&self, acct: u32, kind: &str) -> Result<(String, Vec<u8>)> {
        let (id, challenge) = (crate::store::random_hex(16)?, random_bytes(32)?);
        let keep = if acct == ANONYMOUS {
            MAX_ANONYMOUS_CHALLENGES
        } else {
            MAX_CHALLENGES
        };
        self.txn(|t| {
            t.tx.execute("DELETE FROM webauthn_challenges WHERE expires<=?", [now()])?;
            t.tx.execute("INSERT INTO webauthn_challenges VALUES (?,?,?,?,?)", params![id, acct, kind, challenge, now() + CHALLENGE_TTL])?;
            t.tx.execute("DELETE FROM webauthn_challenges WHERE account_id=?1 AND id NOT IN (SELECT id FROM webauthn_challenges WHERE account_id=?1 ORDER BY expires DESC LIMIT ?2)", params![acct, keep])?;
            Ok(())
        })?;
        Ok((id, challenge))
    }

    /// Use a challenge up: it is deleted whether or not the answer turns out right, so each can be tried once.
    fn claim_challenge(&self, acct: u32, id: &str, kind: &str) -> Result<Option<Vec<u8>>> {
        self.read(|c| Ok(c.query_row("DELETE FROM webauthn_challenges WHERE id=? AND account_id=? AND kind=? AND expires>? RETURNING challenge", params![id, acct, kind, now()], |r| r.get(0)).optional()?))
    }

    /// Options for `navigator.credentials.create` and the challenge id.
    pub fn passkey_register_options(&self, acct: u32, email: &str) -> Result<Value> {
        let (rp, _) = self.passkey_site().ok_or("the public URL is not set")?;
        let (cid, challenge) = self.new_challenge(acct, "reg")?;
        let exclude: Vec<Value> = self.read(|c| {
            let mut st = c.prepare("SELECT cred_id FROM passkeys WHERE account_id=?")?;
            let rows = st.query_map([acct], |r| {
                Ok(json!({"type": "public-key", "id": B64.encode(r.get::<_, Vec<u8>>(0)?)}))
            })?;
            Ok(rows.collect::<std::result::Result<_, _>>()?)
        })?;
        let handle = Sha256::digest(format!("p2j-user:{acct}"));
        Ok(json!({"cid": cid, "publicKey": {
            "rp": {"id": rp, "name": "postmark2jmap"},
            "user": {"id": B64.encode(&handle[..16]), "name": email, "displayName": email},
            "challenge": B64.encode(challenge),
            "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
            "excludeCredentials": exclude,
            "authenticatorSelection": {"residentKey": "required", "requireResidentKey": true, "userVerification": "required"},
            "attestation": "none", "timeout": 120_000}}))
    }

    /// Store the passkey the browser made. Err carries a message fit to show the user.
    pub fn passkey_register_finish(
        &self,
        acct: u32,
        name: &str,
        answer: &Value,
    ) -> std::result::Result<(), String> {
        let (rp, origin) = self.passkey_site().ok_or("the public URL is not set")?;
        let internal = |e: Box<dyn std::error::Error + Send + Sync>| {
            tracing::error!("passkey: {e}");
            "internal error".to_string()
        };
        let challenge = self
            .claim_challenge(acct, answer["cid"].as_str().unwrap_or(""), "reg")
            .map_err(internal)?
            .ok_or("The request expired; try again.")?;
        let (Some(cd), Some(att)) = (
            dec(answer, "clientDataJSON"),
            dec(answer, "attestationObject"),
        ) else {
            return Err("The browser's answer was not understood.".into());
        };
        let cred = webauthn::verify_registration(&rp, &origin, &challenge, &cd, &att)
            .map_err(|e| format!("The passkey was not accepted: {e}."))?;
        let name: String = name
            .trim()
            .chars()
            .filter(|c| !c.is_control())
            .take(MAX_NAME)
            .collect();
        let name = if name.is_empty() {
            "Passkey".to_string()
        } else {
            name
        };
        let added = self
            .txn(|t| {
                let n: i64 = t.tx.query_row(
                    "SELECT COUNT(*) FROM passkeys WHERE account_id=?",
                    [acct],
                    |r| r.get(0),
                )?;
                if n >= MAX_PASSKEYS {
                    return Ok(Err(
                        "There are too many passkeys on this account; remove one first.",
                    ));
                }
                // The credential id is unique across accounts: one authenticator credential belongs to one account.
                let k = t.tx.execute(
                    "INSERT OR IGNORE INTO passkeys VALUES (?,?,?,?,?,?)",
                    params![acct, cred.id, cred.public_key, cred.sign_count, name, now()],
                )?;
                Ok(if k == 1 {
                    Ok(())
                } else {
                    Err("That passkey is already registered.")
                })
            })
            .map_err(internal)?;
        added.map_err(String::from)
    }

    /// Remove one passkey (its id as listed). Returns whether there was one.
    pub fn passkey_delete(&self, acct: u32, id: &str) -> Result<bool> {
        let Ok(cred) = B64.decode(id) else {
            return Ok(false);
        };
        self.read(|c| {
            Ok(c.execute(
                "DELETE FROM passkeys WHERE account_id=? AND cred_id=?",
                params![acct, cred],
            )? == 1)
        })
    }

    /// Options for `navigator.credentials.get`, or None when the account has no passkey.
    pub fn passkey_auth_options(&self, acct: u32) -> Result<Option<Value>> {
        let (rp, _) = self.passkey_site().ok_or("the public URL is not set")?;
        let allow: Vec<Value> = self.read(|c| {
            let mut st = c.prepare("SELECT cred_id FROM passkeys WHERE account_id=?")?;
            let rows = st.query_map([acct], |r| {
                Ok(json!({"type": "public-key", "id": B64.encode(r.get::<_, Vec<u8>>(0)?)}))
            })?;
            Ok(rows.collect::<std::result::Result<_, _>>()?)
        })?;
        if allow.is_empty() {
            return Ok(None);
        }
        let (cid, challenge) = self.new_challenge(acct, "auth")?;
        Ok(Some(
            json!({"cid": cid, "publicKey": {"rpId": rp, "challenge": B64.encode(challenge), "allowCredentials": allow, "userVerification": "preferred", "timeout": 120_000}}),
        ))
    }

    /// Does this assertion (the JSON the page sends in place of a code) prove the account's own passkey for a challenge we issued?
    pub fn passkey_check(&self, acct: u32, payload: &str) -> Result<bool> {
        if payload.len() > 4 * webauthn::MAX_INPUT {
            return Ok(false);
        }
        let Ok(v) = serde_json::from_str::<Value>(payload) else {
            return Ok(false);
        };
        let Some((rp, origin)) = self.passkey_site() else {
            return Ok(false);
        };
        // The challenge is used up first, so a wrong answer cannot be retried with the same one.
        let Some(challenge) =
            self.claim_challenge(acct, v["cid"].as_str().unwrap_or(""), "auth")?
        else {
            return Ok(false);
        };
        let (Some(cred), Some(cd), Some(ad), Some(sig)) = (
            dec(&v, "id"),
            dec(&v, "clientDataJSON"),
            dec(&v, "authenticatorData"),
            dec(&v, "signature"),
        ) else {
            return Ok(false);
        };
        let row: Option<(Vec<u8>, i64)> = self.read(|c| {
            Ok(c.query_row(
                "SELECT public_key, sign_count FROM passkeys WHERE account_id=? AND cred_id=?",
                params![acct, cred],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?)
        })?;
        let Some((key, stored)) = row else {
            return Ok(false);
        };
        let Ok(count) = webauthn::verify_assertion(
            &rp,
            &origin,
            &challenge,
            &key,
            stored as u32,
            &cd,
            &ad,
            &sig,
            false,
        ) else {
            return Ok(false);
        };
        // Only one of two racing uses of the same assertion can move the counter from the value it read.
        Ok(self.read(|c| Ok(c.execute("UPDATE passkeys SET sign_count=? WHERE account_id=? AND cred_id=? AND sign_count=?", params![count, acct, cred, stored])?))? == 1)
    }

    /// Options for a sign-in with a passkey alone: no account is known yet, so the challenge is not tied to one and the browser offers the passkeys it holds for this site.
    pub fn passkey_login_options(&self) -> Result<Value> {
        let (rp, _) = self.passkey_site().ok_or("the public URL is not set")?;
        let (cid, challenge) = self.new_challenge(ANONYMOUS, "login")?;
        Ok(
            json!({"cid": cid, "publicKey": {"rpId": rp, "challenge": B64.encode(challenge), "allowCredentials": [], "userVerification": "required", "timeout": 120_000}}),
        )
    }

    /// The enabled account that owns the credential an assertion names (the JSON the page sends), if any.
    pub fn passkey_account(&self, payload: &str) -> Result<Option<u32>> {
        let Some(cred) = serde_json::from_str::<Value>(payload)
            .ok()
            .and_then(|v| dec(&v, "id"))
        else {
            return Ok(None);
        };
        self.read(|c| Ok(c.query_row("SELECT p.account_id FROM passkeys p JOIN accounts a ON a.id=p.account_id WHERE p.cred_id=? AND a.enabled=1", [cred], |r| r.get(0)).optional()?))
    }

    /// Does this assertion prove the passkey of `acct` (from `passkey_account`) for a sign-in challenge we issued? The authenticator must have verified the user:
    /// a passkey that replaces the password is only as good as its PIN or biometric.
    pub fn passkey_login(&self, acct: u32, payload: &str) -> Result<bool> {
        let Ok(v) = serde_json::from_str::<Value>(payload) else {
            return Ok(false);
        };
        let Some((rp, origin)) = self.passkey_site() else {
            return Ok(false);
        };
        let Some(challenge) =
            self.claim_challenge(ANONYMOUS, v["cid"].as_str().unwrap_or(""), "login")?
        else {
            return Ok(false);
        };
        let (Some(cred), Some(cd), Some(ad), Some(sig)) = (
            dec(&v, "id"),
            dec(&v, "clientDataJSON"),
            dec(&v, "authenticatorData"),
            dec(&v, "signature"),
        ) else {
            return Ok(false);
        };
        let row: Option<(Vec<u8>, i64)> = self.read(|c| {
            Ok(c.query_row(
                "SELECT public_key, sign_count FROM passkeys WHERE account_id=? AND cred_id=?",
                params![acct, cred],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?)
        })?;
        let Some((key, stored)) = row else {
            return Ok(false);
        };
        let Ok(count) = webauthn::verify_assertion(
            &rp,
            &origin,
            &challenge,
            &key,
            stored as u32,
            &cd,
            &ad,
            &sig,
            true,
        ) else {
            return Ok(false);
        };
        Ok(self.read(|c| Ok(c.execute("UPDATE passkeys SET sign_count=? WHERE account_id=? AND cred_id=? AND sign_count=?", params![count, acct, cred, stored])?))? == 1)
    }

    /// Lost authenticators: turn off every second factor of the account (operator action).
    pub fn two_factor_reset(&self, acct: u32) -> Result<()> {
        self.totp_disable(acct)?;
        self.read(|c| Ok(c.execute("DELETE FROM passkeys WHERE account_id=?", [acct])?))
            .map(|_| ())
    }
}
