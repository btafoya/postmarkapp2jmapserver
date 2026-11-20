//! JMAP for Sieve Scripts (RFC 9661): SieveScript/get, query, validate, set. `changes` is the generic one.
use crate::{
    filter,
    jmap::load_blob,
    jmap_mail::{M, MErr, bad, id, parse_id},
    store::{Kind, Store, TY_SIEVE},
};
use rusqlite::{OptionalExtension, params};
use serde_json::{Map, Value, json};

pub const CAPABILITY: &str = "urn:ietf:params:jmap:sieve";
pub const MAX_SCRIPT: usize = 100_000;
pub const MAX_SCRIPTS: i64 = 50;
pub const MAX_NAME: usize = 255;
/// Only extensions the delivery code is tested with; the compiler accepts more, but scripts using them are refused as invalid.
pub const EXTENSIONS: [&str; 11] = [
    "fileinto",
    "imap4flags",
    "vacation",
    "variables",
    "body",
    "relational",
    "comparator-i;ascii-numeric",
    "envelope",
    "subaddress",
    "spamtest",
    "mailbox",
];

pub fn capability() -> Value {
    json!({"maxSizeScriptName": MAX_NAME, "maxSizeScript": MAX_SCRIPT, "maxNumberScripts": MAX_SCRIPTS, "maxNumberRedirects": 5,
        "sieveExtensions": EXTENSIONS, "notificationMethods": [], "externalLists": null})
}

struct Row {
    id: u64,
    name: String,
    blob: String,
    active: bool,
}

impl Row {
    fn json(&self) -> Value {
        json!({"id": id('x', self.id), "name": self.name, "blobId": self.blob, "isActive": self.active})
    }
}

fn rows(s: &Store, acct: u32) -> crate::store::Result<Vec<Row>> {
    s.read(|c| {
        let mut st = c.prepare(
            "SELECT id, name, blob_id, active FROM sieve_scripts WHERE account_id=? ORDER BY name",
        )?;
        let r = st.query_map([acct], |r| {
            Ok(Row {
                id: r.get::<_, i64>(0)? as u64,
                name: r.get(1)?,
                blob: r.get(2)?,
                active: r.get(3)?,
            })
        })?;
        Ok(r.collect::<std::result::Result<_, _>>()?)
    })
}

pub fn get(s: &Store, acct: u32, args: &Value) -> M {
    let all = rows(s, acct)?;
    let props: Option<Vec<&str>> = args["properties"]
        .as_array()
        .map(|p| p.iter().filter_map(Value::as_str).collect());
    let pick = |mut o: Value| {
        if let (Some(p), Some(m)) = (&props, o.as_object_mut()) {
            m.retain(|k, _| k == "id" || p.contains(&k.as_str()));
        }
        o
    };
    let (mut list, mut not_found) = (vec![], vec![]);
    match args["ids"].as_array() {
        None => list = all.iter().map(|r| pick(r.json())).collect(),
        Some(ids) => {
            for raw in ids.iter().filter_map(Value::as_str) {
                match parse_id('x', raw).and_then(|n| all.iter().find(|r| r.id == n)) {
                    Some(r) => list.push(pick(r.json())),
                    None => not_found.push(raw.to_string()),
                }
            }
        }
    }
    Ok(
        json!({"accountId": args["accountId"], "state": s.state(acct, TY_SIEVE)?.to_string(), "list": list, "notFound": not_found}),
    )
}

pub fn query(s: &Store, acct: u32, args: &Value) -> M {
    let f = &args["filter"];
    let ids: Vec<String> = rows(s, acct)?
        .into_iter()
        .filter(|r| {
            f["name"].as_str().is_none_or(|n| r.name == n)
                && f["isActive"].as_bool().is_none_or(|a| r.active == a)
        })
        .map(|r| id('x', r.id))
        .collect();
    let total = ids.len();
    let pos = args["position"].as_u64().unwrap_or(0) as usize;
    let page: Vec<&String> = ids
        .iter()
        .skip(pos)
        .take(args["limit"].as_u64().map_or(usize::MAX, |l| l as usize))
        .collect();
    let mut out = json!({"accountId": args["accountId"], "queryState": s.state(acct, TY_SIEVE)?.to_string(), "canCalculateChanges": false, "position": pos, "ids": page});
    if args["calculateTotal"].as_bool() == Some(true) {
        out["total"] = json!(total);
    }
    Ok(out)
}

fn invalid_sieve(bytes: &[u8]) -> Option<Value> {
    match std::str::from_utf8(bytes) {
        Err(_) => Some(json!({"type": "invalidSieve", "description": "script is not valid UTF-8"})),
        Ok(t) => filter::validate(t)
            .err()
            .map(|e| json!({"type": "invalidSieve", "description": e})),
    }
}

pub fn validate(s: &Store, acct: u32, args: &Value) -> M {
    let blob = args["blobId"].as_str().ok_or_else(|| bad("blobId"))?;
    let (bytes, _) =
        load_blob(s, acct, blob)?.ok_or_else(|| MErr("blobNotFound", "no such blob".into()))?;
    Ok(json!({"accountId": args["accountId"], "error": invalid_sieve(&bytes)}))
}

/// Resolve a blob a client names for a script, with RFC 9661's error types.
fn script_blob(s: &Store, acct: u32, blob: Option<&str>) -> Result<String, Value> {
    let blob =
        blob.ok_or_else(|| json!({"type": "invalidProperties", "properties": ["blobId"]}))?;
    let (bytes, _) = load_blob(s, acct, blob)
        .ok()
        .flatten()
        .ok_or_else(|| json!({"type": "blobNotFound"}))?;
    if bytes.len() > MAX_SCRIPT {
        return Err(json!({"type": "tooLarge"}));
    }
    if let Some(e) = invalid_sieve(&bytes) {
        return Err(e);
    }
    s.script_blob(acct, &bytes)
        .map_err(|_| json!({"type": "serverFail"}))
}

fn valid_name(n: Option<&str>) -> Result<String, Value> {
    match n {
        Some(n) if !n.is_empty() && n.len() <= MAX_NAME => Ok(n.to_string()),
        _ => Err(json!({"type": "invalidProperties", "properties": ["name"]})),
    }
}

pub fn set(s: &Store, acct: u32, args: &Value) -> M {
    let old = s.state(acct, TY_SIEVE)?;
    if let Some(i) = args["ifInState"].as_str() {
        if i != old.to_string() {
            return Err(MErr("stateMismatch", "state mismatch".into()));
        }
    }
    let (mut created, mut not_created) = (Map::new(), Map::new());
    let (mut updated, mut not_updated) = (Map::new(), Map::new());
    let (mut destroyed, mut not_destroyed) = (vec![], Map::new());
    let mut made: Map<String, Value> = Map::new(); // creation id -> new id, for "#cid" in onSuccess*
    let mut activated: Vec<u64> = vec![];
    // Blobs are resolved before the transaction opens: it holds the store's lock, and reading a blob needs it.
    let creates: Vec<(String, Result<(String, String), Value>)> = args["create"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(cid, o)| {
            (
                cid.clone(),
                valid_name(o["name"].as_str())
                    .and_then(|n| script_blob(s, acct, o["blobId"].as_str()).map(|b| (n, b))),
            )
        })
        .collect();
    type Patch = (Option<String>, Option<String>);
    let updates: Vec<(String, Result<Patch, Value>)> = args["update"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(raw, p)| {
            let patch = (|| -> Result<Patch, Value> {
                let name = p.get("name").map(|n| valid_name(n.as_str())).transpose()?;
                Ok((
                    name,
                    p.get("blobId")
                        .map(|b| script_blob(s, acct, b.as_str()))
                        .transpose()?,
                ))
            })();
            (raw.clone(), patch)
        })
        .collect();
    s.txn(|t| {
        let exists = |t: &mut crate::store::Txn, name: &str, except: Option<u64>| -> crate::store::Result<bool> {
            let hit = t.tx.query_row("SELECT id FROM sieve_scripts WHERE account_id=? AND name=?", params![acct, name], |r| r.get::<_, i64>(0)).optional()?;
            Ok(hit.is_some_and(|h| Some(h as u64) != except))
        };
        // Deactivating first lets the same call destroy the script that was active.
        if args["onSuccessDeactivateScript"].as_bool() == Some(true) && args["onSuccessActivateScript"].is_null() {
            activated.extend(crate::filter::set_active(t, acct, None)?);
        }
        for (cid, res) in creates {
            let count: i64 = t.tx.query_row("SELECT COUNT(*) FROM sieve_scripts WHERE account_id=?", [acct], |r| r.get(0))?;
            match res {
                Err(e) => {
                    not_created.insert(cid, e);
                }
                Ok(_) if count >= MAX_SCRIPTS => {
                    not_created.insert(cid, json!({"type": "overQuota"}));
                }
                Ok((name, _)) if exists(t, &name, None)? => {
                    not_created.insert(cid, json!({"type": "alreadyExists"}));
                }
                Ok((name, blob)) => {
                    let n = t.next_id(acct, TY_SIEVE)?;
                    t.tx.execute("INSERT INTO sieve_scripts (account_id, id, name, blob_id) VALUES (?,?,?,?)", params![acct, n as i64, name, blob])?;
                    t.change(acct, TY_SIEVE, n, Kind::Created);
                    made.insert(cid.clone(), json!(id('x', n)));
                    created.insert(cid, json!({"id": id('x', n), "isActive": false}));
                }
            }
        }
        for (raw, patch) in updates {
            let Some(n) = parse_id('x', &raw) else {
                not_updated.insert(raw, json!({"type": "notFound"}));
                continue;
            };
            let cur = t.tx.query_row("SELECT name, blob_id FROM sieve_scripts WHERE account_id=? AND id=?", params![acct, n as i64], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))).optional()?;
            let Some((name, blob)) = cur else {
                not_updated.insert(raw, json!({"type": "notFound"}));
                continue;
            };
            match patch {
                Err(e) => {
                    not_updated.insert(raw, e);
                }
                Ok((new_name, new_blob)) => {
                    let (name, blob) = (new_name.unwrap_or(name), new_blob.unwrap_or(blob));
                    if exists(t, &name, Some(n))? {
                        not_updated.insert(raw, json!({"type": "alreadyExists"}));
                    } else {
                        t.tx.execute("UPDATE sieve_scripts SET name=?, blob_id=? WHERE account_id=? AND id=?", params![name, blob, acct, n as i64])?;
                        t.change(acct, TY_SIEVE, n, Kind::Updated);
                        updated.insert(raw, Value::Null);
                    }
                }
            }
        }
        for raw in args["destroy"].as_array().into_iter().flatten().filter_map(Value::as_str) {
            let n = parse_id('x', raw);
            let active = n.and_then(|n| t.tx.query_row("SELECT active FROM sieve_scripts WHERE account_id=? AND id=?", params![acct, n as i64], |r| r.get::<_, bool>(0)).optional().transpose()).transpose()?;
            match (n, active) {
                (Some(n), Some(false)) => {
                    t.tx.execute("DELETE FROM sieve_scripts WHERE account_id=? AND id=?", params![acct, n as i64])?;
                    t.change(acct, TY_SIEVE, n, Kind::Destroyed);
                    destroyed.push(raw.to_string());
                }
                (_, Some(true)) => {
                    not_destroyed.insert(raw.to_string(), json!({"type": "scriptIsActive"}));
                }
                _ => {
                    not_destroyed.insert(raw.to_string(), json!({"type": "notFound"}));
                }
            }
        }
        if let Some(target) = args["onSuccessActivateScript"].as_str() {
            let resolved = made.get(target.trim_start_matches('#')).and_then(Value::as_str).filter(|_| target.starts_with('#')).unwrap_or(target);
            if let Some(n) = parse_id('x', resolved) {
                activated.extend(crate::filter::set_active(t, acct, Some(n)).unwrap_or_default());
            }
        }
        Ok(())
    })?;
    let new = s.state(acct, TY_SIEVE)?;
    let mut out = json!({"accountId": args["accountId"], "oldState": old.to_string(), "newState": new.to_string(),
        "created": if created.is_empty() { Value::Null } else { Value::Object(created) },
        "updated": if updated.is_empty() { Value::Null } else { Value::Object(updated) },
        "destroyed": if destroyed.is_empty() { Value::Null } else { json!(destroyed) },
        "notCreated": if not_created.is_empty() { Value::Null } else { Value::Object(not_created) },
        "notUpdated": if not_updated.is_empty() { Value::Null } else { Value::Object(not_updated) },
        "notDestroyed": if not_destroyed.is_empty() { Value::Null } else { Value::Object(not_destroyed) }});
    // RFC 9661 §2.5: activation is reported as an implicit SieveScript/set under the same call id.
    if !activated.is_empty() {
        let upd: Map<String, Value> = rows(s, acct)?
            .into_iter()
            .filter(|r| activated.contains(&r.id))
            .map(|r| (id('x', r.id), json!({"isActive": r.active})))
            .collect();
        out["__implicit"] = json!([["SieveScript/set", {"accountId": args["accountId"], "oldState": new.to_string(), "newState": new.to_string(), "updated": upd}]]);
    }
    Ok(out)
}

// ---- VacationResponse (RFC 8621 §8): one object per account, id "singleton" ----

pub const VACATION_CAPABILITY: &str = "urn:ietf:params:jmap:vacationresponse";
const VACATION_PROPS: [&str; 7] = [
    "id",
    "isEnabled",
    "fromDate",
    "toDate",
    "subject",
    "textBody",
    "htmlBody",
];
const MAX_VACATION_SUBJECT: usize = 200;
/// Sieve strings are capped at 4096 bytes by the compiler; the body is quoted into one.
const MAX_VACATION_BODY: usize = 3000;
const MAX_VACATION_HTML: usize = 20_000;

#[derive(Default)]
struct Vacation {
    enabled: bool,
    from: Option<i64>,
    to: Option<i64>,
    subject: Option<String>,
    text: Option<String>,
    html: Option<String>,
}

impl Vacation {
    fn json(&self) -> Value {
        let date = |d: Option<i64>| d.map(crate::jmap_mail::rfc3339);
        json!({"id": "singleton", "isEnabled": self.enabled, "fromDate": date(self.from), "toDate": date(self.to),
            "subject": self.subject, "textBody": self.text, "htmlBody": self.html})
    }
}

fn load_vacation(c: &rusqlite::Connection, acct: u32) -> crate::store::Result<Vacation> {
    Ok(c.query_row("SELECT enabled, from_at, to_at, subject, text_body, html_body FROM vacation WHERE account_id=?", [acct], |r| {
        Ok(Vacation { enabled: r.get(0)?, from: r.get(1)?, to: r.get(2)?, subject: r.get(3)?, text: r.get(4)?, html: r.get(5)? })
    })
    .optional()?
    .unwrap_or_default())
}

pub fn vacation_get(s: &Store, acct: u32, args: &Value) -> M {
    let v = s.read(|c| load_vacation(c, acct))?.json();
    let (mut list, mut not_found) = (vec![], vec![]);
    match args["ids"].as_array() {
        None => list.push(v),
        Some(ids) => {
            for raw in ids.iter().filter_map(Value::as_str) {
                if raw == "singleton" {
                    list.push(v.clone())
                } else {
                    not_found.push(raw.to_string())
                }
            }
        }
    }
    if let Some(p) = args["properties"].as_array() {
        let keep: Vec<&str> = p.iter().filter_map(Value::as_str).collect();
        for o in list.iter_mut().filter_map(Value::as_object_mut) {
            o.retain(|k, _| k == "id" || keep.contains(&k.as_str()));
        }
    }
    Ok(
        json!({"accountId": args["accountId"], "state": s.state(acct, crate::store::TY_VACATION)?.to_string(), "list": list, "notFound": not_found}),
    )
}

/// Apply a patch to `v`; the error names the properties that were wrong.
fn patch_vacation(v: &mut Vacation, patch: &Value) -> Result<(), Vec<String>> {
    let Some(p) = patch.as_object() else {
        return Err(vec!["*".into()]);
    };
    let mut bad: Vec<String> = p
        .keys()
        .filter(|k| !VACATION_PROPS.contains(&k.as_str()) || *k == "id")
        .cloned()
        .collect();
    let text = |x: &Value, max: usize| -> Option<Option<String>> {
        match x {
            Value::Null => Some(None),
            Value::String(s) if s.len() <= max => Some(Some(s.clone())),
            _ => None,
        }
    };
    let date = |x: &Value| -> Option<Option<i64>> {
        match x {
            Value::Null => Some(None),
            Value::String(s) => crate::jmap_mail::parse_rfc3339(s).map(Some),
            _ => None,
        }
    };
    for (k, x) in p {
        let ok = match k.as_str() {
            "isEnabled" => x.as_bool().map(|b| v.enabled = b).is_some(),
            "fromDate" => date(x).map(|d| v.from = d).is_some(),
            "toDate" => date(x).map(|d| v.to = d).is_some(),
            "subject" => text(x, MAX_VACATION_SUBJECT)
                .map(|t| v.subject = t)
                .is_some(),
            "textBody" => text(x, MAX_VACATION_BODY).map(|t| v.text = t).is_some(),
            "htmlBody" => text(x, MAX_VACATION_HTML).map(|t| v.html = t).is_some(),
            _ => true, // already reported above
        };
        if !ok {
            bad.push(k.clone());
        }
    }
    if bad.is_empty() { Ok(()) } else { Err(bad) }
}

pub fn vacation_set(s: &Store, acct: u32, args: &Value) -> M {
    let old = s.state(acct, crate::store::TY_VACATION)?;
    if let Some(i) = args["ifInState"].as_str() {
        if i != old.to_string() {
            return Err(MErr("stateMismatch", "state mismatch".into()));
        }
    }
    let singleton = || json!({"type": "singleton"});
    let not_created: Map<String, Value> = args["create"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(k, _)| (k.clone(), singleton()))
        .collect();
    let not_destroyed: Map<String, Value> = args["destroy"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(|k| (k.to_string(), singleton()))
        .collect();
    let (mut updated, mut not_updated) = (Map::new(), Map::new());
    for (k, patch) in args["update"].as_object().into_iter().flatten() {
        if k != "singleton" {
            not_updated.insert(k.clone(), json!({"type": "notFound"}));
            continue;
        }
        s.txn(|t| {
            let mut v = load_vacation(&t.tx, acct)?;
            match patch_vacation(&mut v, patch) {
                Err(props) => {
                    not_updated.insert(k.clone(), json!({"type": "invalidProperties", "properties": props}));
                }
                Ok(()) => {
                    t.tx.execute(
                        "INSERT INTO vacation VALUES (?1,?2,?3,?4,?5,?6,?7) ON CONFLICT(account_id) DO UPDATE SET
                         enabled=?2, from_at=?3, to_at=?4, subject=?5, text_body=?6, html_body=?7",
                        params![acct, v.enabled, v.from, v.to, v.subject, v.text, v.html],
                    )?;
                    t.change(acct, crate::store::TY_VACATION, 1, Kind::Updated);
                    updated.insert(k.clone(), Value::Null);
                }
            }
            Ok(())
        })?;
    }
    let nul = |m: Map<String, Value>| {
        if m.is_empty() {
            Value::Null
        } else {
            Value::Object(m)
        }
    };
    Ok(
        json!({"accountId": args["accountId"], "oldState": old.to_string(), "newState": s.state(acct, crate::store::TY_VACATION)?.to_string(),
        "created": null, "updated": nul(updated), "destroyed": null, "notCreated": nul(not_created), "notUpdated": nul(not_updated), "notDestroyed": nul(not_destroyed)}),
    )
}
