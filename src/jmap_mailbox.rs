//! Mailbox/set (user folders) and Email/import.
use crate::{
    jmap::load_blob,
    jmap_mail::{M, MErr, id, parse_id, parse_rfc3339},
    mail,
    store::{Kind, Store, TY_EMAIL, TY_MAILBOX},
};
use rusqlite::{OptionalExtension, params};
use serde_json::{Map, Value, json};
use std::collections::HashSet;

const MAX_NAME: usize = 255;
const MAX_MAILBOXES: i64 = 200;
/// Same ceiling as inbound mail (F7).
const MAX_IMPORT: usize = 35 * 1024 * 1024;

fn valid_name(v: &Value) -> Option<String> {
    let n = v.as_str()?.trim();
    (!n.is_empty() && n.len() <= MAX_NAME && !n.chars().any(char::is_control))
        .then(|| n.to_string())
}

fn invalid(props: &[&str], why: &str) -> Value {
    json!({"type": "invalidProperties", "properties": props, "description": why})
}

fn nul(m: Map<String, Value>) -> Value {
    if m.is_empty() {
        Value::Null
    } else {
        Value::Object(m)
    }
}

pub fn mailbox_set(s: &Store, acct: u32, args: &Value) -> M {
    let old = s.state(acct, TY_MAILBOX)?;
    if args["ifInState"]
        .as_str()
        .is_some_and(|i| i != old.to_string())
    {
        return Err(MErr("stateMismatch", "state mismatch".into()));
    }
    let remove_emails = args["onDestroyRemoveEmails"].as_bool() == Some(true);
    let recovery_days = s.recovery_days();
    let (mut created, mut not_created) = (Map::new(), Map::new());
    let (mut updated, mut not_updated) = (Map::new(), Map::new());
    let (mut destroyed, mut not_destroyed) = (vec![], Map::new());
    s.txn(|t| {
        let taken = |t: &mut crate::store::Txn, name: &str, except: Option<u64>| -> crate::store::Result<bool> {
            let hit = t.tx.query_row("SELECT id FROM mailboxes WHERE account_id=? AND name=? COLLATE NOCASE", params![acct, name], |r| r.get::<_, i64>(0)).optional()?;
            Ok(hit.is_some_and(|h| Some(h as u64) != except))
        };
        for (cid, o) in args["create"].as_object().into_iter().flatten() {
            let bad_prop = o.as_object().and_then(|m| m.keys().find(|k| !["name", "parentId", "role", "sortOrder", "isSubscribed"].contains(&k.as_str())));
            let res: Result<String, Value> = if let Some(k) = bad_prop {
                Err(invalid(&[k], "unknown property"))
            } else if !o["parentId"].is_null() {
                Err(invalid(&["parentId"], "folders are one level deep"))
            } else if !o["role"].is_null() {
                Err(invalid(&["role"], "roles belong to the built-in folders"))
            } else {
                valid_name(&o["name"]).ok_or_else(|| invalid(&["name"], "a name of 1 to 255 characters is required"))
            };
            let count: i64 = t.tx.query_row("SELECT COUNT(*) FROM mailboxes WHERE account_id=?", [acct], |r| r.get(0))?;
            match res {
                Err(e) => {
                    not_created.insert(cid.clone(), e);
                }
                Ok(_) if count >= MAX_MAILBOXES => {
                    not_created.insert(cid.clone(), json!({"type": "overQuota", "description": "too many folders"}));
                }
                Ok(name) if taken(t, &name, None)? => {
                    not_created.insert(cid.clone(), invalid(&["name"], "a folder with that name exists"));
                }
                Ok(name) => {
                    let n = t.next_id(acct, TY_MAILBOX)?;
                    t.tx.execute("INSERT INTO mailboxes VALUES (?,?,?,NULL)", params![acct, n as i64, name])?;
                    t.change(acct, TY_MAILBOX, n, Kind::Created);
                    created.insert(cid.clone(), json!({"id": id('m', n), "totalEmails": 0, "unreadEmails": 0, "totalThreads": 0, "unreadThreads": 0,
                        "sortOrder": 100, "isSubscribed": true,
                        "myRights": {"mayReadItems": true, "mayAddItems": true, "mayRemoveItems": true, "maySetSeen": true, "maySetKeywords": true,
                            "mayCreateChild": false, "mayRename": true, "mayDelete": true, "maySubmit": true}}));
                }
            }
        }
        for (raw, patch) in args["update"].as_object().into_iter().flatten() {
            let cur = parse_id('m', raw).and_then(|n| {
                t.tx.query_row("SELECT name, role FROM mailboxes WHERE account_id=? AND id=?", params![acct, n as i64], |r| Ok((n, r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))).optional().ok().flatten()
            });
            let Some((n, name, role)) = cur else {
                not_updated.insert(raw.clone(), json!({"type": "notFound"}));
                continue;
            };
            let mut new_name = name.clone();
            let mut err: Option<Value> = None;
            let mut shares: Vec<(&String, &Value)> = vec![];
            for (k, v) in patch.as_object().into_iter().flatten() {
                match k.as_str() {
                    "shareWith" => shares.push((k, v)),
                    other if other.starts_with("shareWith/") => shares.push((k, v)),
                    "name" => match valid_name(v) {
                        None => err = Some(invalid(&["name"], "a name of 1 to 255 characters is required")),
                        Some(_) if role.is_some() => err = Some(json!({"type": "forbidden", "description": "built-in folders cannot be renamed"})),
                        Some(nn) => new_name = nn,
                    },
                    "role" if v.as_str() == role.as_deref() => {}
                    "role" => err = Some(invalid(&["role"], "roles cannot be changed")),
                    "parentId" if v.is_null() => {}
                    "parentId" => err = Some(invalid(&["parentId"], "folders are one level deep")),
                    // ponytail: subscription and sort order are accepted but not stored; every folder is reported subscribed.
                    "isSubscribed" if v.is_boolean() => {}
                    "sortOrder" if v.is_u64() => {}
                    other => err = Some(invalid(&[other], "cannot be set")),
                }
            }
            if err.is_none() && new_name != name && taken(t, &new_name, Some(n))? {
                err = Some(invalid(&["name"], "a folder with that name exists"));
            }
            // Only the owner shares (this is the owner's own account); an error undoes nothing else because nothing else has been written yet.
            if err.is_none() && !shares.is_empty() {
                if let Err(e) = crate::sharing::apply_shares(&t.tx, acct, n, &shares)? {
                    err = Some(e);
                } else {
                    t.change(acct, TY_MAILBOX, n, Kind::Updated);
                }
            }
            match err {
                Some(e) => {
                    not_updated.insert(raw.clone(), e);
                }
                None => {
                    if new_name != name {
                        t.tx.execute("UPDATE mailboxes SET name=? WHERE account_id=? AND id=?", params![new_name, acct, n as i64])?;
                        t.change(acct, TY_MAILBOX, n, Kind::Updated);
                    }
                    updated.insert(raw.clone(), Value::Null);
                }
            }
        }
        for raw in args["destroy"].as_array().into_iter().flatten().filter_map(Value::as_str) {
            let cur = parse_id('m', raw).and_then(|n| {
                t.tx.query_row("SELECT role FROM mailboxes WHERE account_id=? AND id=?", params![acct, n as i64], |r| r.get::<_, Option<String>>(0)).optional().ok().flatten().map(|role| (n, role))
            });
            let Some((n, role)) = cur else {
                not_destroyed.insert(raw.to_string(), json!({"type": "notFound"}));
                continue;
            };
            let members: Vec<i64> = {
                let mut st = t.tx.prepare("SELECT email_id FROM email_mailboxes WHERE account_id=? AND mailbox_id=?")?;
                st.query_map(params![acct, n as i64], |r| r.get(0))?.collect::<std::result::Result<_, _>>()?
            };
            if role.is_some() {
                not_destroyed.insert(raw.to_string(), json!({"type": "forbidden", "description": "built-in folders cannot be deleted"}));
            } else if !members.is_empty() && !remove_emails {
                not_destroyed.insert(raw.to_string(), json!({"type": "mailboxHasEmail"}));
            } else {
                // A message that also lives elsewhere only leaves this folder; one that lives nowhere else is deleted.
                for e in members {
                    t.tx.execute("DELETE FROM email_mailboxes WHERE account_id=? AND mailbox_id=? AND email_id=?", params![acct, n as i64, e])?;
                    let left: i64 = t.tx.query_row("SELECT COUNT(*) FROM email_mailboxes WHERE account_id=? AND email_id=?", params![acct, e], |r| r.get(0))?;
                    if left == 0 {
                        if let Some(m) = mail::email_tx(&t.tx, acct, e as u64)? {
                            crate::recovery::archive(&t.tx, acct, &m, recovery_days, crate::store::now())?;
                        }
                        t.tx.execute("DELETE FROM email_keywords WHERE account_id=? AND email_id=?", params![acct, e])?;
                        t.tx.execute("DELETE FROM emails WHERE account_id=? AND id=?", params![acct, e])?;
                        t.change(acct, TY_EMAIL, e as u64, Kind::Destroyed);
                    } else {
                        t.change(acct, TY_EMAIL, e as u64, Kind::Updated);
                    }
                }
                t.tx.execute("DELETE FROM mailboxes WHERE account_id=? AND id=?", params![acct, n as i64])?;
                t.tx.execute("DELETE FROM mailbox_shares WHERE account_id=? AND mailbox_id=?", params![acct, n as i64])?;
                t.change(acct, TY_MAILBOX, n, Kind::Destroyed);
                destroyed.push(raw.to_string());
            }
        }
        Ok(())
    })?;
    Ok(
        json!({"accountId": args["accountId"], "oldState": old.to_string(), "newState": s.state(acct, TY_MAILBOX)?.to_string(),
        "created": nul(created), "updated": nul(updated), "destroyed": if destroyed.is_empty() { Value::Null } else { json!(destroyed) },
        "notCreated": nul(not_created), "notUpdated": nul(not_updated), "notDestroyed": nul(not_destroyed)}),
    )
}

/// RFC 8621 §4.8: file a message the client uploaded as a blob.
pub fn email_import(s: &Store, acct: u32, args: &Value) -> M {
    let old = s.state(acct, TY_EMAIL)?;
    if args["ifInState"]
        .as_str()
        .is_some_and(|i| i != old.to_string())
    {
        return Err(MErr("stateMismatch", "state mismatch".into()));
    }
    let boxes: HashSet<u64> = s.mailboxes(acct)?.into_iter().map(|m| m.id).collect();
    let (mut created, mut not_created) = (Map::new(), Map::new());
    for (cid, o) in args["emails"].as_object().into_iter().flatten() {
        match import_one(s, acct, o, &boxes) {
            Ok(m) => {
                created.insert(cid.clone(), json!({"id": id('e', m.id), "blobId": m.blob_id, "threadId": id('t', m.thread_id), "size": m.size}));
            }
            Err(e) => {
                not_created.insert(cid.clone(), e);
            }
        }
    }
    Ok(
        json!({"accountId": args["accountId"], "oldState": old.to_string(), "newState": s.state(acct, TY_EMAIL)?.to_string(),
        "created": nul(created), "notCreated": nul(not_created)}),
    )
}

fn import_one(
    s: &Store,
    acct: u32,
    o: &Value,
    boxes: &HashSet<u64>,
) -> Result<mail::EmailMeta, Value> {
    let server = |_| json!({"type": "serverFail"});
    let mailbox_ids: Vec<u64> = o["mailboxIds"]
        .as_object()
        .map(|m| {
            m.iter()
                .filter(|(_, v)| v.as_bool() == Some(true))
                .filter_map(|(k, _)| parse_id('m', k))
                .collect()
        })
        .unwrap_or_default();
    if mailbox_ids.is_empty() || mailbox_ids.iter().any(|m| !boxes.contains(m)) {
        return Err(invalid(
            &["mailboxIds"],
            "name at least one existing mailbox",
        ));
    }
    let keywords: Vec<String> = o["keywords"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(_, v)| v.as_bool() == Some(true))
        .map(|(k, _)| k.to_lowercase())
        .collect();
    if keywords.iter().any(|k| {
        k.is_empty() || k.len() > 255 || k.chars().any(|c| c.is_whitespace() || c.is_control())
    }) {
        return Err(invalid(&["keywords"], "invalid keyword"));
    }
    let received = match o["receivedAt"].as_str() {
        Some(r) => parse_rfc3339(r).ok_or_else(|| invalid(&["receivedAt"], "not a UTC date"))?,
        None => crate::store::now(),
    };
    let (bytes, _) = load_blob(s, acct, o["blobId"].as_str().unwrap_or(""))
        .map_err(server)?
        .ok_or_else(|| json!({"type": "blobNotFound"}))?;
    if bytes.len() > MAX_IMPORT {
        return Err(json!({"type": "invalidEmail", "description": "message exceeds 35 MB"}));
    }
    if s.quota(acct)
        .map_err(server)?
        .is_some_and(|q| s.used_bytes(acct).unwrap_or(0) + bytes.len() as u64 > q)
    {
        return Err(json!({"type": "overQuota"}));
    }
    let id = mail::deliver(
        s,
        mail::Delivery {
            acct,
            raw: &bytes,
            mailbox_ids,
            received_at: received,
            spam_score: None,
            keywords,
            new_mail: false,
            dedupe: None,
        },
    )
    .map_err(|_| json!({"type": "invalidEmail", "description": "not a parseable message"}))?
    .ok_or_else(|| json!({"type": "serverFail"}))?;
    mail::email(s, acct, id)
        .map_err(server)?
        .ok_or_else(|| json!({"type": "serverFail"}))
}
