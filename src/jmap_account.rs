//! Per-account settings over JMAP: Identity/set (names and signatures) and Quota/get (RFC 9425), plus the storage quota itself.
use crate::{
    jmap_mail::{M, MErr, bad},
    store::{Result, Store, hash},
};
use rusqlite::{OptionalExtension, params};
use serde_json::{Map, Value, json};
use std::collections::HashMap;

pub const QUOTA_CAPABILITY: &str = "urn:ietf:params:jmap:quota";
const MAX_NAME: usize = 255;
const MAX_TEXT_SIG: usize = 10_000;
const MAX_HTML_SIG: usize = 50_000;

/// (name, text signature, html signature)
pub type Props = (String, String, String);

impl Store {
    pub fn identity_props(&self, acct: u32) -> Result<HashMap<String, Props>> {
        self.read(|c| {
            let mut s = c.prepare(
                "SELECT email, name, text_sig, html_sig FROM identity_props WHERE account_id=?",
            )?;
            let r = s.query_map([acct], |r| {
                Ok((r.get::<_, String>(0)?, (r.get(1)?, r.get(2)?, r.get(3)?)))
            })?;
            Ok(r.collect::<std::result::Result<_, _>>()?)
        })
    }

    /// Changes when the set of sending addresses or any name or signature does.
    pub fn identity_state(&self, acct: u32) -> Result<String> {
        let mut parts: Vec<String> = self.identities(acct)?.into_iter().map(|(_, e)| e).collect();
        let mut props: Vec<_> = self.identity_props(acct)?.into_iter().collect();
        props.sort();
        parts.extend(
            props
                .into_iter()
                .map(|(e, (n, t, h))| format!("{e}\u{0}{n}\u{0}{t}\u{0}{h}")),
        );
        Ok(
            hash(&parts.iter().map(String::as_str).collect::<Vec<_>>())[..4]
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect(),
        )
    }

    /// Storage limit in bytes, None = unlimited.
    pub fn quota(&self, acct: u32) -> Result<Option<u64>> {
        self.read(|c| {
            Ok(
                c.query_row("SELECT bytes FROM quotas WHERE account_id=?", [acct], |r| {
                    r.get::<_, i64>(0)
                })
                .optional()?
                .map(|b| b as u64),
            )
        })
    }

    pub fn set_quota(&self, email: &str, bytes: Option<u64>) -> Result<()> {
        let acct = self.account_by_email(email)?.ok_or("no such account")?;
        self.read(|c| {
            Ok(match bytes {
                Some(b) => c.execute("INSERT INTO quotas VALUES (?1,?2) ON CONFLICT(account_id) DO UPDATE SET bytes=?2", params![acct, b as i64])?,
                None => c.execute("DELETE FROM quotas WHERE account_id=?", [acct])?,
            })
        })?;
        Ok(())
    }

    /// Bytes of mail and files the account holds (a message in several mailboxes counts once).
    pub fn used_bytes(&self, acct: u32) -> Result<u64> {
        self.read(|c| used_bytes_in(c, acct))
    }

    pub fn over_quota(&self, acct: u32) -> Result<bool> {
        Ok(match self.quota(acct)? {
            Some(q) => self.used_bytes(acct)? >= q,
            None => false,
        })
    }
}

/// The same figure on a connection or open transaction, so a caller can read it under the lock that protects what it then writes.
// ponytail: a sum over the account's messages and files; keep a running counter if quota-limited accounts grow past ~100k of them.
pub fn used_bytes_in(c: &rusqlite::Connection, acct: u32) -> Result<u64> {
    Ok(c.query_row(
        "SELECT (SELECT COALESCE(SUM(size), 0) FROM emails WHERE account_id=?1) + (SELECT COALESCE(SUM(size), 0) FROM file_nodes WHERE account_id=?1)",
        [acct],
        |r| r.get::<_, i64>(0),
    )? as u64)
}

pub fn identity_set(s: &Store, acct: u32, args: &Value) -> M {
    let old = s.identity_state(acct)?;
    if args["ifInState"].as_str().is_some_and(|i| i != old) {
        return Err(MErr("stateMismatch", "state mismatch".into()));
    }
    let forbidden = || json!({"type": "forbidden", "description": "sending addresses follow the account's addresses and aliases"});
    let not_created: Map<String, Value> = args["create"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(k, _)| (k.clone(), forbidden()))
        .collect();
    let not_destroyed: Map<String, Value> = args["destroy"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(|k| (k.to_string(), forbidden()))
        .collect();
    let idents = s.identities(acct)?;
    let mut have = s.identity_props(acct)?;
    let (mut updated, mut not_updated) = (Map::new(), Map::new());
    for (raw, patch) in args["update"].as_object().into_iter().flatten() {
        let Some((_, email)) = idents.iter().find(|(i, _)| i == raw) else {
            not_updated.insert(raw.clone(), json!({"type": "notFound"}));
            continue;
        };
        let cur = have.get(email).cloned().unwrap_or_default();
        let mut next = cur.clone();
        let mut bad_props: Vec<String> = vec![];
        for (k, v) in patch.as_object().into_iter().flatten() {
            let text = |max: usize| v.as_str().filter(|t| t.len() <= max).map(String::from);
            let ok = match k.as_str() {
                "name" => text(MAX_NAME).map(|t| next.0 = t).is_some(),
                "textSignature" => text(MAX_TEXT_SIG).map(|t| next.1 = t).is_some(),
                "htmlSignature" => text(MAX_HTML_SIG).map(|t| next.2 = t).is_some(),
                // ponytail: reply-to and bcc defaults are not stored; null (no change from "none") is accepted so a full-object update works.
                "replyTo" | "bcc" => v.is_null(),
                _ => false, // id, email, mayDelete and unknown names are not settable
            };
            if !ok {
                bad_props.push(k.clone());
            }
        }
        if !patch.is_object() {
            bad_props.push("*".into());
        }
        if bad_props.is_empty() {
            s.read(|c| {
                Ok(c.execute(
                    "INSERT INTO identity_props VALUES (?1,?2,?3,?4,?5) ON CONFLICT(account_id, email) DO UPDATE SET name=?3, text_sig=?4, html_sig=?5",
                    params![acct, email, next.0, next.1, next.2],
                )?)
            })?;
            have.insert(email.clone(), next);
            updated.insert(raw.clone(), Value::Null);
        } else {
            not_updated.insert(
                raw.clone(),
                json!({"type": "invalidProperties", "properties": bad_props}),
            );
        }
    }
    let nul = |m: Map<String, Value>| {
        if m.is_empty() {
            Value::Null
        } else {
            Value::Object(m)
        }
    };
    Ok(
        json!({"accountId": args["accountId"], "oldState": old, "newState": s.identity_state(acct)?, "created": null, "updated": nul(updated),
        "destroyed": null, "notCreated": nul(not_created), "notUpdated": nul(not_updated), "notDestroyed": nul(not_destroyed)}),
    )
}

const QUOTA_ID: &str = "storage";

/// The account's one quota object; none at all when the account is unlimited.
pub fn quota_get(s: &Store, acct: u32, args: &Value) -> M {
    let limit = s.quota(acct)?;
    let mut list = vec![];
    let mut not_found = vec![];
    if let Some(l) = limit {
        list.push(json!({"id": QUOTA_ID, "resourceType": "octets", "used": s.used_bytes(acct)?, "hardLimit": l, "scope": "account", "name": "Mail storage", "types": ["Mail"]}));
    }
    if let Some(ids) = args["ids"].as_array() {
        let want: Vec<&str> = ids.iter().filter_map(Value::as_str).collect();
        list.retain(|q| want.contains(&q["id"].as_str().unwrap_or("")));
        not_found = want
            .into_iter()
            .filter(|w| *w != QUOTA_ID || limit.is_none())
            .map(String::from)
            .collect();
    } else if !args["ids"].is_null() {
        return Err(bad("ids"));
    }
    // The state moves with the limit; `used` is read fresh on every get.
    Ok(
        json!({"accountId": args["accountId"], "state": format!("{:x}", limit.unwrap_or(0)), "list": list, "notFound": not_found}),
    )
}
