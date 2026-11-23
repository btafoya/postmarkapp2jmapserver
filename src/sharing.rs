//! Mailbox sharing (JMAP Sharing RFC 9670 + the Stalwart mail-sharing draft): an owner shares individual mailboxes with other users of the same domain.
//!
//! How it is built: every JMAP method still runs against one account. A request for somebody else's account is routed here (`call`), which looks up what the
//! caller may see in that account on every request (so revoking a share takes effect at once), lets only a short list of methods through, narrows what they
//! can see to the shared mailboxes, and treats everything else as if it did not exist. Nothing outside this file has to know about shares except the places
//! that must write them (`Mailbox/set`), list them (`Mailbox/get`) and announce them (the session).

use crate::jmap_mail::{M, MErr, bad, id, parse_id};
use crate::store::{Result as SR, Store};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

pub const SHARE: &str = "urn:ietf:params:jmap:mail:share";
pub const PRINCIPALS: &str = "urn:ietf:params:jmap:principals";

pub const READ: u32 = 1;
pub const ADD: u32 = 2;
pub const REMOVE: u32 = 4;
pub const SEEN: u32 = 8;
pub const KEYWORDS: u32 = 16;
pub const SUBMIT: u32 = 32;
const RIGHTS: [(&str, u32); 6] = [
    ("mayReadItems", READ),
    ("mayAddItems", ADD),
    ("mayRemoveItems", REMOVE),
    ("maySetSeen", SEEN),
    ("maySetKeywords", KEYWORDS),
    ("maySubmit", SUBMIT),
];
/// Folder structure and further sharing stay with the owner.
const OWNER_ONLY: [&str; 4] = ["mayCreateChild", "mayRename", "mayDelete", "mayShare"];
/// People one mailbox can be shared with.
const MAX_SHARES: usize = 20;

pub fn rights_json(bits: u32) -> Value {
    let mut m: Map<String, Value> = RIGHTS
        .iter()
        .map(|(n, b)| (n.to_string(), json!(bits & b != 0)))
        .collect();
    for n in OWNER_ONLY {
        m.insert(n.into(), json!(false));
    }
    Value::Object(m)
}

/// Rights from a client's object: only the rights that can be delegated may be true, and anything beyond reading needs reading.
fn parse_rights(v: &Value) -> Result<u32, String> {
    let o = v.as_object().ok_or("rights must be an object")?;
    let mut bits = 0;
    for (k, val) in o {
        let on = val.as_bool().ok_or("each right is true or false")?;
        match RIGHTS.iter().find(|(n, _)| n == k) {
            Some((_, b)) => {
                if on {
                    bits |= b
                }
            }
            None if OWNER_ONLY.contains(&k.as_str()) => {
                if on {
                    return Err(format!("{k} stays with the owner"));
                }
            }
            None => return Err(format!("unknown right {k}")),
        }
    }
    if bits & READ == 0 {
        return Err("mayReadItems is required".into());
    }
    Ok(bits)
}

/// What one user may do in someone else's account: rights per shared mailbox (only mailboxes they may read are listed) and whether they subscribed.
pub struct Access {
    pub boxes: BTreeMap<u64, u32>,
    pub subscribed: BTreeMap<u64, bool>,
}

/// None when `who` has nothing shared with them in `owner`'s account, or the owner is disabled.
pub fn access(c: &Connection, who: u32, owner: u32) -> SR<Option<Access>> {
    if who == owner {
        return Ok(None);
    }
    let mut st = c.prepare(
        "SELECT s.mailbox_id, s.rights, s.subscribed FROM mailbox_shares s
           JOIN accounts a ON a.id=s.account_id JOIN accounts g ON g.id=s.grantee JOIN mailboxes m ON m.account_id=s.account_id AND m.id=s.mailbox_id
          WHERE s.account_id=? AND s.grantee=? AND a.enabled=1 AND g.enabled=1 AND (s.rights & 1)=1",
    )?;
    let rows: Vec<(i64, u32, bool)> = st
        .query_map(params![owner, who], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?
        .collect::<std::result::Result<_, _>>()?;
    if rows.is_empty() {
        return Ok(None);
    }
    Ok(Some(Access {
        boxes: rows.iter().map(|(m, r, _)| (*m as u64, *r)).collect(),
        subscribed: rows.iter().map(|(m, _, s)| (*m as u64, *s)).collect(),
    }))
}

impl Access {
    /// Rights in a mailbox, 0 if it is not shared with this user.
    pub fn rights(&self, mailbox: u64) -> u32 {
        self.boxes.get(&mailbox).copied().unwrap_or(0)
    }
}

/// (owner account, owner address, union of rights) for every account that has shared something with `who`.
pub fn shared_accounts(s: &Store, who: u32) -> SR<Vec<(u32, String, u32)>> {
    s.read(|c| {
        let mut st = c.prepare(
            "SELECT s.account_id, a.email, s.rights FROM mailbox_shares s JOIN accounts a ON a.id=s.account_id JOIN mailboxes m ON m.account_id=s.account_id AND m.id=s.mailbox_id
              WHERE s.grantee=? AND a.enabled=1 AND (s.rights & 1)=1 ORDER BY s.account_id",
        )?;
        let rows: Vec<(u32, String, u32)> = st.query_map([who], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<std::result::Result<_, _>>()?;
        let mut out: Vec<(u32, String, u32)> = vec![];
        for (a, e, r) in rows {
            match out.last_mut() {
                Some(l) if l.0 == a => l.2 |= r,
                _ => out.push((a, e, r)),
            }
        }
        Ok(out)
    })
}

// ---- principals ----

/// The id other users know an account by: random, so ids cannot be counted up to list who has an account.
pub fn principal_id(c: &Connection, acct: u32) -> SR<String> {
    if let Some(p) = c
        .query_row(
            "SELECT pid FROM principals WHERE account_id=?",
            [acct],
            |r| r.get::<_, String>(0),
        )
        .optional()?
    {
        return Ok(p);
    }
    c.execute(
        "INSERT OR IGNORE INTO principals VALUES (?,?)",
        params![acct, format!("p{}", crate::store::random_hex(8)?)],
    )?;
    Ok(c.query_row(
        "SELECT pid FROM principals WHERE account_id=?",
        [acct],
        |r| r.get(0),
    )?)
}

fn domain_of(c: &Connection, acct: u32) -> SR<Option<i64>> {
    Ok(
        c.query_row("SELECT domain_id FROM accounts WHERE id=?", [acct], |r| {
            r.get(0)
        })
        .optional()?,
    )
}

/// The enabled account of a principal id who is in the same domain as `who` (sharing does not cross domains).
fn account_of(c: &Connection, who: u32, pid: &str) -> SR<Option<u32>> {
    let found: Option<(u32, i64)> = c
        .query_row("SELECT p.account_id, a.domain_id FROM principals p JOIN accounts a ON a.id=p.account_id WHERE p.pid=? AND a.enabled=1", [pid], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    Ok(found
        .filter(|(_, d)| Some(*d) == domain_of(c, who).ok().flatten())
        .map(|(a, _)| a))
}

fn principal_json(c: &Connection, acct: u32) -> SR<Value> {
    let email: String = c.query_row("SELECT email FROM accounts WHERE id=?", [acct], |r| {
        r.get(0)
    })?;
    Ok(
        json!({"id": principal_id(c, acct)?, "type": "individual", "name": email, "description": null, "email": email, "capabilities": {}}),
    )
}

/// Principals the user already deals with: themselves, whoever shared with them, whoever they shared with.
fn related(c: &Connection, who: u32) -> SR<Vec<u32>> {
    let mut st = c.prepare("SELECT ?1 UNION SELECT account_id FROM mailbox_shares WHERE grantee=?1 UNION SELECT grantee FROM mailbox_shares WHERE account_id=?1")?;
    let ids = st
        .query_map([who], |r| r.get::<_, u32>(0))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(ids)
}

fn pick(v: Value, props: &Option<Vec<&str>>) -> Value {
    match (props, v) {
        (Some(p), Value::Object(mut o)) => {
            o.retain(|k, _| k == "id" || p.contains(&k.as_str()));
            Value::Object(o)
        }
        (_, v) => v,
    }
}

// ponytail: sharing here is same-domain and immediate, so no ShareNotification object ever exists; the methods answer empty
// because clients (Bulwark) call them on every page load. Add real objects if sharing ever needs an accept step.
pub fn share_notification(name: &str, args: &Value) -> M {
    let acct = &args["accountId"];
    Ok(match name {
        "ShareNotification/query" => {
            json!({"accountId": acct, "queryState": "0", "canCalculateChanges": false, "position": 0, "ids": [], "total": 0})
        }
        "ShareNotification/get" => {
            json!({"accountId": acct, "state": "0", "list": [], "notFound": args["ids"].as_array().cloned().unwrap_or_default()})
        }
        "ShareNotification/changes" => {
            json!({"accountId": acct, "oldState": args["sinceState"], "newState": args["sinceState"], "hasMoreChanges": false, "created": [], "updated": [], "destroyed": []})
        }
        _ => {
            let missing = |k: &str| -> Map<String, Value> {
                args[k]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .map(|i| (i.to_string(), json!({"type": "notFound"})))
                    .collect()
            };
            json!({"accountId": acct, "oldState": "0", "newState": "0", "created": null, "updated": null, "destroyed": [], "notCreated": {}, "notUpdated": {}, "notDestroyed": missing("destroy")})
        }
    })
}

pub fn principal_get(s: &Store, who: u32, args: &Value) -> M {
    let props: Option<Vec<&str>> = args["properties"]
        .as_array()
        .map(|p| p.iter().filter_map(Value::as_str).collect());
    let (mut list, mut not_found) = (vec![], vec![]);
    s.read(|c| {
        match args["ids"].as_array() {
            None => {
                for a in related(c, who)? {
                    list.push(pick(principal_json(c, a)?, &props));
                }
            }
            Some(ids) if ids.len() > crate::jmap_mail::MAX_OBJECTS => {
                return Err("requestTooLarge".into());
            }
            Some(ids) => {
                for raw in ids.iter().filter_map(Value::as_str) {
                    match account_of(c, who, raw)? {
                        Some(a) => list.push(pick(principal_json(c, a)?, &props)),
                        None => not_found.push(raw.to_string()),
                    }
                }
            }
        }
        Ok(())
    })
    .map_err(|e| {
        if e.to_string() == "requestTooLarge" {
            MErr("requestTooLarge", "too many ids".into())
        } else {
            MErr::from(e)
        }
    })?;
    Ok(json!({"accountId": args["accountId"], "state": "1", "list": list, "notFound": not_found}))
}

/// Finds users to share with by their exact address. There is no listing of who has an account: without a filter only the principals the user already deals with are returned.
pub fn principal_query(s: &Store, who: u32, args: &Value) -> M {
    let wanted: Vec<String> = match &args["filter"] {
        Value::Null => vec![],
        Value::Object(f) => f
            .iter()
            .map(|(k, v)| match (k.as_str(), v.as_str()) {
                ("email" | "name" | "text", Some(t)) => Ok(t.trim().to_lowercase()),
                _ => Err(MErr(
                    "unsupportedFilter",
                    "Principal/query filters by exact email, name or text only".into(),
                )),
            })
            .collect::<Result<_, _>>()?,
        _ => return Err(bad("filter must be an object")),
    };
    let ids: Vec<String> = s.read(|c| {
        let accts: Vec<u32> = if wanted.is_empty() {
            related(c, who)?
        } else {
            // every given value must be this account's address
            let one = &wanted[0];
            if wanted.iter().any(|w| w != one) {
                vec![]
            } else {
                let a: Option<u32> = c
                    .query_row(
                        "SELECT id FROM accounts WHERE lower(email)=? AND enabled=1",
                        [one],
                        |r| r.get(0),
                    )
                    .optional()?;
                a.into_iter()
                    .filter(|a| domain_of(c, *a).ok().flatten() == domain_of(c, who).ok().flatten())
                    .collect()
            }
        };
        accts.into_iter().map(|a| principal_id(c, a)).collect()
    })?;
    Ok(
        json!({"accountId": args["accountId"], "queryState": "1", "canCalculateChanges": false, "position": 0, "total": ids.len(), "ids": ids}),
    )
}

// ---- writing shares (owner only, from Mailbox/set) ----

/// (principal id, rights) of everyone a mailbox is shared with.
pub fn shares_of(c: &Connection, owner: u32, mailbox: u64) -> SR<BTreeMap<String, u32>> {
    let mut st = c.prepare("SELECT p.pid, s.rights FROM mailbox_shares s JOIN principals p ON p.account_id=s.grantee WHERE s.account_id=? AND s.mailbox_id=?")?;
    let rows = st
        .query_map(params![owner, mailbox as i64], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, u32>(1)?))
        })?
        .collect::<std::result::Result<_, _>>()?;
    Ok(rows)
}

/// The `shareWith` property of a mailbox the user owns: a map of principal id to rights, or null if it is not shared.
pub fn share_with_json(c: &Connection, owner: u32, mailbox: u64) -> SR<Value> {
    let m = shares_of(c, owner, mailbox)?;
    Ok(if m.is_empty() {
        Value::Null
    } else {
        Value::Object(m.into_iter().map(|(p, b)| (p, rights_json(b))).collect())
    })
}

/// Apply `shareWith` / `shareWith/<principal>` changes of one `Mailbox/set` update. The error is the JMAP error for that update.
pub fn apply_shares(
    c: &Connection,
    owner: u32,
    mailbox: u64,
    patch: &[(&String, &Value)],
) -> SR<Result<(), Value>> {
    let invalid = |p: &str, why: String| {
        Err(json!({"type": "invalidProperties", "properties": [p], "description": why}))
    };
    let mut cur: BTreeMap<String, u32> = shares_of(c, owner, mailbox)?;
    for (k, v) in patch {
        let target: Vec<(String, Option<&Value>)> = if k.as_str() == "shareWith" {
            match v {
                Value::Null => {
                    cur.clear();
                    vec![]
                }
                Value::Object(m) => {
                    cur.clear();
                    m.iter().map(|(p, r)| (p.clone(), Some(r))).collect()
                }
                _ => {
                    return Ok(invalid(
                        "shareWith",
                        "a map of principal ids to rights, or null".into(),
                    ));
                }
            }
        } else {
            vec![(
                k.trim_start_matches("shareWith/").to_string(),
                if v.is_null() { None } else { Some(*v) },
            )]
        };
        for (pid, rights) in target {
            match rights {
                None => {
                    cur.remove(&pid);
                }
                Some(r) => {
                    let Some(grantee) = account_of(c, owner, &pid)? else {
                        return Ok(invalid(k, "no such user".into()));
                    };
                    if grantee == owner {
                        return Ok(invalid(
                            k,
                            "a mailbox cannot be shared with its owner".into(),
                        ));
                    }
                    match parse_rights(r) {
                        Ok(b) => {
                            cur.insert(pid, b);
                        }
                        Err(e) => return Ok(invalid(k, e)),
                    }
                }
            }
        }
    }
    if cur.len() > MAX_SHARES {
        return Ok(Err(
            json!({"type": "tooManyShares", "description": format!("at most {MAX_SHARES} users per mailbox")}),
        ));
    }
    // Rewrite the mailbox's shares, keeping each person's subscription.
    let kept: BTreeMap<i64, bool> = {
        let mut st = c.prepare(
            "SELECT grantee, subscribed FROM mailbox_shares WHERE account_id=? AND mailbox_id=?",
        )?;
        st.query_map(params![owner, mailbox as i64], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?
        .collect::<std::result::Result<_, _>>()?
    };
    c.execute(
        "DELETE FROM mailbox_shares WHERE account_id=? AND mailbox_id=?",
        params![owner, mailbox as i64],
    )?;
    for (pid, bits) in &cur {
        let Some(g) = account_of(c, owner, pid)? else {
            continue;
        };
        c.execute(
            "INSERT INTO mailbox_shares VALUES (?,?,?,?,?)",
            params![
                owner,
                mailbox as i64,
                g,
                bits,
                kept.get(&(g as i64)).copied().unwrap_or(false)
            ],
        )?;
    }
    tracing::info!(
        "sharing: mailbox {mailbox} of account {owner} is now shared with {} user(s)",
        cur.len()
    );
    Ok(Ok(()))
}

// ---- the view of someone else's account ----

fn account_not_found() -> MErr {
    MErr("accountNotFound", "unknown accountId".into())
}

fn no_changes() -> MErr {
    // Change logs would reveal what happens in mailboxes the user cannot see, so a shared account is re-read instead.
    MErr(
        "cannotCalculateChanges",
        "re-fetch: changes are not tracked for shared accounts".into(),
    )
}

fn visible_emails(c: &Connection, owner: u32, acc: &Access, ids: &[u64]) -> SR<Vec<u64>> {
    let mut out = vec![];
    for e in ids {
        let mut st =
            c.prepare("SELECT mailbox_id FROM email_mailboxes WHERE account_id=? AND email_id=?")?;
        let boxes: Vec<i64> = st
            .query_map(params![owner, *e as i64], |r| r.get(0))?
            .collect::<std::result::Result<_, _>>()?;
        if boxes.iter().any(|b| acc.rights(*b as u64) & READ != 0) {
            out.push(*e);
        }
    }
    Ok(out)
}

/// Whether a blob (a message or a part of one) belongs to a message the user may read in `owner`'s account.
pub fn may_download(s: &Store, who: u32, owner: u32, blob: &str) -> SR<bool> {
    let base = blob.split_once('-').map_or(blob, |(b, _)| b);
    s.read(|c| {
        let Some(acc) = access(c, who, owner)? else {
            return Ok(false);
        };
        let mut st = c.prepare("SELECT id FROM emails WHERE account_id=? AND blob_id=?")?;
        let ids: Vec<i64> = st
            .query_map(params![owner, base], |r| r.get(0))?
            .collect::<std::result::Result<_, _>>()?;
        Ok(!visible_emails(
            c,
            owner,
            &acc,
            &ids.iter().map(|i| *i as u64).collect::<Vec<_>>(),
        )?
        .is_empty())
    })
}

/// One method call from `who` against `owner`'s account.
pub fn call(s: &Store, who: u32, owner: u32, name: &str, args: &Value) -> M {
    let Some(acc) = s.read(|c| access(c, who, owner))? else {
        return Err(account_not_found());
    };
    match name {
        "Mailbox/get" => mailbox_get(s, owner, &acc, args),
        "Mailbox/set" => mailbox_set(s, who, owner, &acc, args),
        "Email/get" => email_get(s, owner, &acc, args),
        "Email/set" => email_set(s, who, owner, &acc, args),
        "EmailSubmission/set" => submission_set(s, who, owner, &acc, args),
        "EmailSubmission/get" => submission_get(s, who, owner, args),
        "Identity/get" => identity_get(s, owner, &acc, args),
        "Email/query" => email_query(s, owner, &acc, args),
        "Thread/get" => thread_get(s, owner, &acc, args),
        "SearchSnippet/get" => snippet_get(s, owner, &acc, args),
        "Mailbox/changes" | "Email/changes" | "Thread/changes" | "Email/queryChanges" => {
            Err(no_changes())
        }
        _ => Err(MErr(
            "accountNotSupportedByMethod",
            format!("{name} is not available on a shared account"),
        )),
    }
}

fn mailbox_get(s: &Store, owner: u32, acc: &Access, args: &Value) -> M {
    let shown = |m: u64| acc.rights(m) & READ != 0;
    let (mut ask, mut hidden): (Vec<Value>, Vec<Value>) = (vec![], vec![]);
    match args["ids"].as_array() {
        None => ask = acc.boxes.keys().map(|m| json!(id('m', *m))).collect(),
        Some(ids) => {
            for raw in ids.iter().filter_map(Value::as_str) {
                if parse_id('m', raw).is_some_and(shown) {
                    ask.push(json!(raw))
                } else {
                    hidden.push(json!(raw))
                }
            }
        }
    }
    let mut inner = args.clone();
    inner["ids"] = Value::Array(ask);
    let mut out = crate::jmap_mail::mailbox_get(s, owner, &inner)?;
    for o in out["list"].as_array_mut().into_iter().flatten() {
        let Some(m) = o["id"].as_str().and_then(|i| parse_id('m', i)) else {
            continue;
        };
        if o.get("myRights").is_some() {
            o["myRights"] = rights_json(acc.rights(m));
        }
        if o.get("isSubscribed").is_some() {
            o["isSubscribed"] = json!(acc.subscribed.get(&m).copied().unwrap_or(false));
        }
        if let Some(x) = o.as_object_mut() {
            x.remove("shareWith"); // who else it is shared with is the owner's business
        }
    }
    let nf = out["notFound"]
        .as_array_mut()
        .expect("notFound is an array");
    nf.extend(hidden);
    Ok(out)
}

/// A user can only change their own subscription to a mailbox shared with them.
fn mailbox_set(s: &Store, who: u32, owner: u32, acc: &Access, args: &Value) -> M {
    let (mut updated, mut not_updated, mut not_created, mut not_destroyed) =
        (Map::new(), Map::new(), Map::new(), Map::new());
    let forbidden = || json!({"type": "forbidden", "description": "folders on a shared account are managed by its owner"});
    for cid in args["create"]
        .as_object()
        .into_iter()
        .flat_map(|m| m.keys())
    {
        not_created.insert(cid.clone(), forbidden());
    }
    for raw in args["destroy"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        let seen = parse_id('m', raw).is_some_and(|m| acc.rights(m) & READ != 0);
        not_destroyed.insert(
            raw.to_string(),
            if seen {
                forbidden()
            } else {
                json!({"type": "notFound"})
            },
        );
    }
    for (raw, patch) in args["update"].as_object().into_iter().flatten() {
        let Some(m) = parse_id('m', raw).filter(|m| acc.rights(*m) & READ != 0) else {
            not_updated.insert(raw.clone(), json!({"type": "notFound"}));
            continue;
        };
        match patch
            .as_object()
            .filter(|p| p.len() == 1)
            .and_then(|p| p.get("isSubscribed"))
            .and_then(Value::as_bool)
        {
            Some(on) => {
                s.read(|c| Ok(c.execute("UPDATE mailbox_shares SET subscribed=? WHERE account_id=? AND mailbox_id=? AND grantee=?", params![on, owner, m as i64, who])?))?;
                updated.insert(raw.clone(), Value::Null);
            }
            None => {
                not_updated.insert(raw.clone(), json!({"type": "invalidProperties", "properties": ["isSubscribed"], "description": "only isSubscribed can be changed"}));
            }
        }
    }
    let state = s.state(owner, crate::store::TY_MAILBOX)?.to_string();
    let nul = |m: Map<String, Value>| {
        if m.is_empty() {
            Value::Null
        } else {
            Value::Object(m)
        }
    };
    Ok(
        json!({"accountId": args["accountId"], "oldState": state, "newState": state, "created": null, "updated": nul(updated), "destroyed": null,
        "notCreated": nul(not_created), "notUpdated": nul(not_updated), "notDestroyed": nul(not_destroyed)}),
    )
}

/// Split requested email ids into those the user may see and the rest.
fn split_ids(
    s: &Store,
    owner: u32,
    acc: &Access,
    ids: &Value,
    key: &str,
) -> Result<(Vec<Value>, Vec<Value>), MErr> {
    let arr = ids.as_array().ok_or_else(|| bad(key))?;
    if arr.len() > crate::jmap_mail::MAX_OBJECTS {
        return Err(MErr("requestTooLarge", format!("too many {key}")));
    }
    let parsed: Vec<(Value, Option<u64>)> = arr
        .iter()
        .map(|v| (v.clone(), v.as_str().and_then(|s| parse_id('e', s))))
        .collect();
    let seen = s.read(|c| {
        visible_emails(
            c,
            owner,
            acc,
            &parsed.iter().filter_map(|(_, n)| *n).collect::<Vec<_>>(),
        )
    })?;
    let (ok, hidden): (Vec<_>, Vec<_>) = parsed
        .into_iter()
        .partition(|(_, n)| n.is_some_and(|n| seen.contains(&n)));
    Ok((
        ok.into_iter().map(|x| x.0).collect(),
        hidden.into_iter().map(|x| x.0).collect(),
    ))
}

fn email_get(s: &Store, owner: u32, acc: &Access, args: &Value) -> M {
    let (ok, hidden) = split_ids(s, owner, acc, &args["ids"], "ids")?;
    let mut inner = args.clone();
    inner["ids"] = Value::Array(ok);
    let mut out = crate::jmap_mail::email_get(s, owner, &inner)?;
    for o in out["list"].as_array_mut().into_iter().flatten() {
        // Only the mailboxes shared with this user are listed; a message that is also elsewhere does not say where.
        if let Some(m) = o.get_mut("mailboxIds").and_then(Value::as_object_mut) {
            m.retain(|k, _| parse_id('m', k).is_some_and(|b| acc.rights(b) & READ != 0));
        }
    }
    out["notFound"]
        .as_array_mut()
        .expect("notFound is an array")
        .extend(hidden);
    Ok(out)
}

/// The caller's filter as it reads when only the shared mailboxes exist: naming any other mailbox matches nothing, and "in a mailbox other than these" looks only at shared ones.
/// Without this a filter on a hidden mailbox would tell the caller which of the messages they can see are also filed there.
fn narrow_filter(f: &Value, acc: &Access) -> Value {
    if let Some(conds) = f["conditions"].as_array() {
        return json!({"operator": f["operator"], "conditions": conds.iter().map(|c| narrow_filter(c, acc)).collect::<Vec<_>>()});
    }
    let Some(o) = f.as_object() else {
        return f.clone();
    };
    let mut out = o.clone();
    if let Some(m) = o.get("inMailbox") {
        if !m
            .as_str()
            .and_then(|m| parse_id('m', m))
            .is_some_and(|m| acc.rights(m) & READ != 0)
        {
            out.insert("inMailbox".into(), json!("m0")); // there is no mailbox 0
        }
    }
    if let Some(list) = o.get("inMailboxOtherThan") {
        let excluded: Vec<u64> = list
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|x| x.as_str().and_then(|s| parse_id('m', s)))
            .collect();
        out.remove("inMailboxOtherThan");
        let others: Vec<Value> = acc
            .boxes
            .keys()
            .filter(|b| !excluded.contains(b))
            .map(|b| json!({"inMailbox": id('m', *b)}))
            .collect();
        let any = json!({"operator": "OR", "conditions": if others.is_empty() { vec![json!({"inMailbox": "m0"})] } else { others }});
        return if out.is_empty() {
            any
        } else {
            json!({"operator": "AND", "conditions": [Value::Object(out), any]})
        };
    }
    Value::Object(out)
}

fn email_query(s: &Store, owner: u32, acc: &Access, args: &Value) -> M {
    // The caller's filter AND "in one of the shared mailboxes": whatever they ask, messages elsewhere never match.
    let shared = json!({"operator": "OR", "conditions": acc.boxes.keys().map(|b| json!({"inMailbox": id('m', *b)})).collect::<Vec<_>>()});
    let mut inner = args.clone();
    inner["filter"] = if args["filter"].is_null() {
        shared
    } else {
        json!({"operator": "AND", "conditions": [narrow_filter(&args["filter"], acc), shared]})
    };
    crate::jmap_mail::email_query(s, owner, &inner)
}

fn thread_get(s: &Store, owner: u32, acc: &Access, args: &Value) -> M {
    let ids = args["ids"].as_array().ok_or_else(|| bad("ids"))?;
    if ids.len() > crate::jmap_mail::MAX_OBJECTS {
        return Err(MErr("requestTooLarge", "too many ids".into()));
    }
    let (mut list, mut not_found) = (vec![], vec![]);
    for raw in ids.iter().filter_map(Value::as_str) {
        let emails: Vec<u64> = match parse_id('t', raw) {
            None => vec![],
            Some(t) => s.read(|c| {
                let mut st = c.prepare("SELECT id FROM emails WHERE account_id=? AND thread_id=? ORDER BY received_at, id")?;
                let all: Vec<u64> = st.query_map(params![owner, t as i64], |r| Ok(r.get::<_, i64>(0)? as u64))?.collect::<std::result::Result<_, _>>()?;
                visible_emails(c, owner, acc, &all)
            })?,
        };
        if emails.is_empty() {
            not_found.push(raw.to_string());
        } else {
            list.push(json!({"id": raw, "emailIds": emails.into_iter().map(|e| id('e', e)).collect::<Vec<_>>()}));
        }
    }
    Ok(
        json!({"accountId": args["accountId"], "state": s.state(owner, crate::store::TY_THREAD)?.to_string(), "list": list, "notFound": not_found}),
    )
}

fn snippet_get(s: &Store, owner: u32, acc: &Access, args: &Value) -> M {
    let (ok, hidden) = split_ids(s, owner, acc, &args["emailIds"], "emailIds")?;
    let mut inner = args.clone();
    inner["emailIds"] = Value::Array(ok);
    let mut out = crate::jmap_mail::search_snippet_get(s, owner, &inner)?;
    out["notFound"]
        .as_array_mut()
        .expect("notFound is an array")
        .extend(hidden);
    Ok(out)
}

// ---- changing shared mail ----

/// What the user's rights allow for one existing message, checked inside the transaction that changes it (rights are read again there, so a share revoked a moment
/// ago stops the change). A right must hold in every mailbox the message is in: a message that is also in a mailbox the user cannot see cannot be changed
/// in ways that would reach into it.
fn email_guard(
    who: u32,
    owner: u32,
) -> impl Fn(
    &Connection,
    &crate::mail::EmailMeta,
    Option<(
        &std::collections::BTreeSet<String>,
        &std::collections::BTreeSet<u64>,
    )>,
) -> Result<(), Value> {
    move |c, m, change| {
        let acc = access(c, who, owner)
            .map_err(|_| json!({"type": "serverFail"}))?
            .ok_or_else(|| json!({"type": "notFound"}))?;
        if !m.mailbox_ids.iter().any(|b| acc.rights(*b) & READ != 0) {
            return Err(json!({"type": "notFound"}));
        }
        let forbidden = |why: &str| Err(json!({"type": "forbidden", "description": why}));
        let all = |bit: u32| m.mailbox_ids.iter().all(|b| acc.rights(*b) & bit != 0);
        let Some((kws, mbs)) = change else {
            return if all(REMOVE) {
                Ok(())
            } else {
                forbidden("no right to remove this message")
            };
        };
        let cur_k: std::collections::BTreeSet<&String> = m.keywords.iter().collect();
        let new_k: std::collections::BTreeSet<&String> = kws.iter().collect();
        let changed: Vec<&String> = cur_k.symmetric_difference(&new_k).copied().collect();
        if changed.iter().any(|k| k.as_str() == "$seen") && !all(SEEN) {
            return forbidden("no right to mark this message read or unread");
        }
        if changed.iter().any(|k| k.as_str() != "$seen") && !all(KEYWORDS) {
            return forbidden("no right to change keywords on this message");
        }
        let cur_m: std::collections::BTreeSet<u64> = m.mailbox_ids.iter().copied().collect();
        for b in mbs.difference(&cur_m) {
            match acc.rights(*b) {
                0 => {
                    return Err(json!({"type": "invalidProperties", "properties": ["mailboxIds"]}));
                } // not a mailbox they can see
                r if r & ADD == 0 => return forbidden("no right to add messages to that mailbox"),
                _ => {}
            }
        }
        for b in cur_m.difference(mbs) {
            if acc.rights(*b) & REMOVE == 0 {
                return forbidden("no right to remove messages from that mailbox");
            }
        }
        Ok(())
    }
}

fn email_set(s: &Store, who: u32, owner: u32, acc: &Access, args: &Value) -> M {
    let not_found = || json!({"type": "notFound"});
    let (mut denied_created, mut denied_updated, mut denied_destroyed) =
        (Map::new(), Map::new(), Map::new());
    let mut inner = args.clone();
    // Messages the user cannot see do not exist for them, whatever else is wrong with the request.
    let seen_set = |raw: &str| -> Result<bool, MErr> {
        Ok(match parse_id('e', raw) {
            Some(n) => !s.read(|c| visible_emails(c, owner, acc, &[n]))?.is_empty(),
            None => false,
        })
    };
    if let Some(m) = args["update"].as_object() {
        let mut keep = Map::new();
        for (k, v) in m {
            if seen_set(k)? {
                keep.insert(k.clone(), v.clone());
            } else {
                denied_updated.insert(k.clone(), not_found());
            }
        }
        inner["update"] = Value::Object(keep);
    }
    if let Some(l) = args["destroy"].as_array() {
        let mut keep = vec![];
        for v in l {
            match v.as_str() {
                Some(k) if seen_set(k)? => keep.push(v.clone()),
                Some(k) => {
                    denied_destroyed.insert(k.to_string(), not_found());
                }
                None => {}
            }
        }
        inner["destroy"] = Value::Array(keep);
    }
    // New messages (drafts) need the right to add to the mailbox; attachments would reach into the owner's blobs, so they are not offered here.
    if let Some(m) = args["create"].as_object() {
        let mut keep = Map::new();
        for (cid, o) in m {
            let boxes: Vec<u64> = o["mailboxIds"]
                .as_object()
                .into_iter()
                .flat_map(|b| b.keys())
                .filter_map(|k| parse_id('m', k))
                .collect();
            let mut o = o.clone();
            let keyword_right = |k: &str| match k {
                "$draft" => true,
                "$seen" => boxes.len() == 1 && acc.rights(boxes[0]) & SEEN != 0,
                _ => boxes.len() == 1 && acc.rights(boxes[0]) & KEYWORDS != 0,
            };
            let wants: Vec<String> = o["keywords"]
                .as_object()
                .into_iter()
                .flatten()
                .filter(|(_, v)| v.as_bool() == Some(true))
                .map(|(k, _)| k.to_lowercase())
                .collect();
            let err = if o["attachments"].as_array().is_some_and(|a| !a.is_empty()) {
                Some(
                    json!({"type": "invalidProperties", "properties": ["attachments"], "description": "attachments are not supported on a shared account"}),
                )
            } else if o.get("messageId").is_some_and(|m| !m.is_null()) {
                Some(
                    json!({"type": "invalidProperties", "properties": ["messageId"], "description": "the server chooses the Message-ID on a shared account"}),
                )
            } else if boxes.len() != 1 || acc.rights(boxes[0]) == 0 {
                Some(json!({"type": "invalidProperties", "properties": ["mailboxIds"]}))
            } else if acc.rights(boxes[0]) & ADD == 0 {
                Some(
                    json!({"type": "forbidden", "description": "no right to add messages to that mailbox"}),
                )
            } else if wants.iter().any(|k| !keyword_right(k)) {
                Some(
                    json!({"type": "forbidden", "description": "no right to set those keywords in that mailbox"}),
                )
            } else {
                // A reply may only join conversations the user can see: references to anything else are dropped, so the answer (a thread id) cannot confirm that a hidden message exists.
                for key in ["inReplyTo", "references"] {
                    if let Some(list) = o.get(key).and_then(Value::as_array).cloned() {
                        let mut keep = vec![];
                        for r in list {
                            if r.as_str().is_some_and(|r| {
                                crate::outbound::valid_msgid(r)
                                    && s.read(|c| ref_visible(c, owner, acc, r)).unwrap_or(false)
                            }) {
                                keep.push(r);
                            }
                        }
                        o[key] = Value::Array(keep);
                    }
                }
                None
            };
            match err {
                Some(e) => {
                    denied_created.insert(cid.clone(), e);
                }
                None => {
                    keep.insert(cid.clone(), o);
                }
            }
        }
        inner["create"] = Value::Object(keep);
    }
    let guard = email_guard(who, owner);
    let mut out = crate::jmap_mail::email_set_guarded(s, owner, &inner, Some(&guard))?;
    for (key, denied) in [
        ("notCreated", denied_created),
        ("notUpdated", denied_updated),
        ("notDestroyed", denied_destroyed),
    ] {
        if let Some(m) = out[key].as_object_mut() {
            m.extend(denied);
        } else if !denied.is_empty() {
            out[key] = Value::Object(denied);
        }
    }
    Ok(out)
}

/// Whether a Message-ID in a reply may be kept: it either leads nowhere (no thread knows it) or into a thread that holds a message the user can see.
fn ref_visible(c: &Connection, owner: u32, acc: &Access, msgid: &str) -> SR<bool> {
    let h = crate::store::hash(&[&msgid
        .trim_matches(|ch| ch == '<' || ch == '>')
        .to_lowercase()]);
    let thread: Option<i64> = c
        .query_row(
            "SELECT thread_id FROM msgids WHERE account_id=? AND hash=?",
            params![owner, h],
            |r| r.get(0),
        )
        .optional()?;
    let Some(t) = thread else { return Ok(true) };
    let mut st = c.prepare("SELECT id FROM emails WHERE account_id=? AND thread_id=?")?;
    let ids: Vec<u64> = st
        .query_map(params![owner, t], |r| Ok(r.get::<_, i64>(0)? as u64))?
        .collect::<std::result::Result<_, _>>()?;
    Ok(!visible_emails(c, owner, acc, &ids)?.is_empty())
}

impl Store {
    /// Whether `who` may still send messages filed in these mailboxes of `owner`'s account: they must have the submit right in every one of them.
    pub fn may_submit(&self, who: u32, owner: u32, mailboxes: &[u64]) -> SR<bool> {
        self.read(|c| {
            Ok(access(c, who, owner)?.is_some_and(|a| {
                !mailboxes.is_empty() && mailboxes.iter().all(|m| a.rights(*m) & SUBMIT != 0)
            }))
        })
    }
}

// ---- sending on behalf of the owner ----

/// Only the owner's own address is offered: a delegate does not learn or use the owner's aliases.
fn identity_get(s: &Store, owner: u32, acc: &Access, args: &Value) -> M {
    if !acc.boxes.values().any(|r| r & SUBMIT != 0) {
        return Err(MErr(
            "accountNotSupportedByMethod",
            "nothing in this account can be sent from".into(),
        ));
    }
    let email = s.account_row(owner)?.map(|r| r.email).unwrap_or_default();
    let mut out = crate::jmap_mail::identity_get(s, owner, args)?;
    let (mine, others): (Vec<Value>, Vec<Value>) = out["list"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .partition(|i| i["email"] == json!(email));
    out["list"] = Value::Array(mine);
    out["notFound"]
        .as_array_mut()
        .expect("notFound is an array")
        .extend(others.iter().map(|i| i["id"].clone()));
    Ok(out)
}

/// Delegates see their own submissions only.
fn submission_get(s: &Store, who: u32, owner: u32, args: &Value) -> M {
    let own: Vec<String> = s.read(|c| {
        let mut st = c.prepare("SELECT submission_id FROM submission_senders WHERE account_id=? AND delegate=? ORDER BY submission_id")?;
        let ids = st.query_map(params![owner, who], |r| Ok(id('s', r.get::<_, i64>(0)? as u64)))?.collect::<std::result::Result<_, _>>()?;
        Ok(ids)
    })?;
    let (ask, hidden): (Vec<Value>, Vec<Value>) = match args["ids"].as_array() {
        None => (own.iter().map(|i| json!(i)).collect(), vec![]),
        Some(ids) => ids
            .iter()
            .cloned()
            .partition(|v| v.as_str().is_some_and(|v| own.iter().any(|o| o == v))),
    };
    let mut inner = args.clone();
    inner["ids"] = Value::Array(ask);
    let mut out = crate::outbound::submission_get(s, owner, &inner)?;
    out["notFound"]
        .as_array_mut()
        .expect("notFound is an array")
        .extend(hidden);
    Ok(out)
}

fn submission_set(s: &Store, who: u32, owner: u32, acc: &Access, args: &Value) -> M {
    let old = s.state(owner, crate::store::TY_SUBM)?;
    if args["ifInState"]
        .as_str()
        .is_some_and(|i| i != old.to_string())
    {
        return Err(MErr("stateMismatch", "state mismatch".into()));
    }
    let me = s
        .account_row(who)?
        .map(|r| r.email)
        .ok_or_else(account_not_found)?;
    let (mut created, mut not_created, mut email_of) = (Map::new(), Map::new(), BTreeMap::new());
    for (cid, o) in args["create"].as_object().into_iter().flatten() {
        let res: Result<(Value, u64), Value> = (|| {
            let eid = o["emailId"]
                .as_str()
                .and_then(|e| parse_id('e', e))
                .ok_or_else(|| json!({"type": "invalidProperties", "properties": ["emailId"]}))?;
            let server = |_| json!({"type": "serverFail"});
            let boxes = s
                .read(|c| Ok(visible_emails(c, owner, acc, &[eid])?))
                .map_err(server)?;
            let m = crate::mail::email(s, owner, eid).map_err(server)?.filter(|_| !boxes.is_empty()).ok_or_else(|| json!({"type": "invalidProperties", "properties": ["emailId"], "description": "no such email"}))?;
            if !s.may_submit(who, owner, &m.mailbox_ids).map_err(server)? {
                return Err(
                    json!({"type": "forbidden", "description": "no right to send messages from these mailboxes"}),
                );
            }
            // Counted per delegate and account (the same hourly cap as other automatic sends), so one delegate cannot use up the owner's allowance.
            if !s
                .take_auto_slot(owner, &format!("delegate{who}"))
                .map_err(server)?
            {
                return Err(
                    json!({"type": "rateLimit", "description": "too many messages sent in the last hour"}),
                );
            }
            crate::outbound::create_submission(s, owner, o, Some((who, &me)))
        })();
        match res {
            Ok((v, eid)) => {
                email_of.insert(format!("#{cid}"), id('e', eid));
                created.insert(cid.clone(), v);
            }
            Err(e) => {
                not_created.insert(cid.clone(), e);
            }
        }
    }
    let (mut destroyed, mut not_destroyed) = (vec![], Map::new());
    for raw in args["destroy"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        // Only a submission this user made, and only while it is still waiting.
        let gone = match parse_id('s', raw) {
            None => false,
            Some(n) => s.txn(|t| {
                let mine: bool = t.tx.query_row("SELECT EXISTS(SELECT 1 FROM submission_senders WHERE account_id=? AND submission_id=? AND delegate=?)", params![owner, n as i64, who], |r| r.get(0))?;
                let k = if mine { t.tx.execute("DELETE FROM submissions WHERE account_id=? AND id=? AND status='pending'", params![owner, n as i64])? } else { 0 };
                if k > 0 {
                    t.tx.execute("DELETE FROM submission_senders WHERE account_id=? AND submission_id=?", params![owner, n as i64])?;
                    t.change(owner, crate::store::TY_SUBM, n, crate::store::Kind::Destroyed);
                }
                Ok(k > 0)
            })?,
        };
        if gone {
            destroyed.push(raw.to_string());
        } else {
            not_destroyed.insert(raw.to_string(), json!({"type": "notFound"}));
        }
    }
    // onSuccessUpdateEmail / onSuccessDestroyEmail go through the same rights as any other change by this user.
    let resolve = |k: &str| email_of.get(k).cloned();
    let updates: Map<String, Value> = args["onSuccessUpdateEmail"]
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(k, v)| resolve(k).map(|e| (e, v.clone())))
        .collect();
    let destroys: Vec<Value> = args["onSuccessDestroyEmail"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter_map(resolve)
        .map(Value::String)
        .collect();
    let mut out = json!({"accountId": args["accountId"], "oldState": old.to_string(), "newState": s.state(owner, crate::store::TY_SUBM)?.to_string(),
        "created": if created.is_empty() { Value::Null } else { Value::Object(created) }, "updated": null, "destroyed": destroyed,
        "notCreated": not_created, "notUpdated": {}, "notDestroyed": not_destroyed});
    if !updates.is_empty() || !destroys.is_empty() {
        let set_args =
            json!({"accountId": args["accountId"], "update": updates, "destroy": destroys});
        out["__implicit"] = json!([match email_set(s, who, owner, acc, &set_args) {
            Ok(v) => json!(["Email/set", v]),
            Err(MErr(t, d)) => json!(["error", {"type": t, "description": d}]),
        }]);
    }
    Ok(out)
}
