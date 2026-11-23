//! JMAP Mail methods (RFC 8621): Mailbox, Email, Thread, Identity.
use crate::{
    mail,
    store::{Kind, Store, TY_EMAIL, TY_MAILBOX, TY_THREAD},
};
use mail_parser::{MessageParser, MessagePart};
use rusqlite::{params, params_from_iter, types::Value as Sql};
use serde_json::{Map, Value, json};
use std::collections::{BTreeSet, HashSet};

pub struct MErr(pub &'static str, pub String);
pub type M = std::result::Result<Value, MErr>;

impl From<Box<dyn std::error::Error + Send + Sync>> for MErr {
    fn from(e: Box<dyn std::error::Error + Send + Sync>) -> Self {
        tracing::error!("jmap: {e}");
        MErr("serverFail", "internal error".into())
    }
}
impl From<rusqlite::Error> for MErr {
    fn from(e: rusqlite::Error) -> Self {
        tracing::error!("jmap sql: {e}");
        MErr("serverFail", "internal error".into())
    }
}
pub fn bad(m: &str) -> MErr {
    MErr("invalidArguments", m.into())
}

pub const MAX_OBJECTS: usize = 500;

pub fn id(prefix: char, n: u64) -> String {
    format!("{prefix}{n:x}")
}
pub fn parse_id(prefix: char, s: &str) -> Option<u64> {
    u64::from_str_radix(s.strip_prefix(prefix)?, 16).ok()
}

// ---- RFC 3339 (UTC) without a date crate ----

pub fn rfc3339(secs: i64) -> String {
    let (days, t) = (secs.div_euclid(86400), secs.rem_euclid(86400));
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + (m <= 2) as i64;
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        t / 3600,
        t % 3600 / 60,
        t % 60
    )
}

pub fn parse_rfc3339(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || !matches!(b[10], b'T' | b't') {
        return None;
    }
    let n = |r: std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();
    let (y, m, d, hh, mm, ss) = (
        n(0..4)?,
        n(5..7)?,
        n(8..10)?,
        n(11..13)?,
        n(14..16)?,
        n(17..19)?,
    );
    let rest = &s[19..];
    let rest = if let Some(r) = rest.strip_prefix('.') {
        r.trim_start_matches(|c: char| c.is_ascii_digit())
    } else {
        rest
    };
    let off = match rest {
        "Z" | "z" => 0,
        o if o.len() == 6 && (o.starts_with('+') || o.starts_with('-')) => {
            let v = o[1..3].parse::<i64>().ok()? * 3600 + o[4..6].parse::<i64>().ok()? * 60;
            if o.starts_with('+') { v } else { -v }
        }
        _ => return None,
    };
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2.rem_euclid(400);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let days = era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468;
    Some(days * 86400 + hh * 3600 + mm * 60 + ss - off)
}

// ---- argument helpers ----

fn props(args: &Value) -> Option<HashSet<String>> {
    args["properties"].as_array().map(|a| {
        a.iter()
            .filter_map(|v| v.as_str().map(String::from))
            .collect()
    })
}

fn id_list(args: &Value, prefix: char) -> Result<Option<Vec<(String, Option<u64>)>>, MErr> {
    match &args["ids"] {
        Value::Null => Ok(None),
        Value::Array(a) => {
            if a.len() > MAX_OBJECTS {
                return Err(MErr(
                    "requestTooLarge",
                    format!("at most {MAX_OBJECTS} ids"),
                ));
            }
            a.iter()
                .map(|v| {
                    v.as_str()
                        .map(|s| (s.to_string(), parse_id(prefix, s)))
                        .ok_or_else(|| bad("ids must be strings"))
                })
                .collect::<Result<_, _>>()
                .map(Some)
        }
        _ => Err(bad("ids must be an array or null")),
    }
}

fn keep(mut o: Map<String, Value>, p: &Option<HashSet<String>>) -> Value {
    if let Some(p) = p {
        o.retain(|k, _| k == "id" || p.contains(k));
    }
    Value::Object(o)
}

// ---- generic /changes ----

pub fn changes(s: &Store, acct: u32, ty: u8, prefix: char, args: &Value) -> M {
    let since: u64 = args["sinceState"]
        .as_str()
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| bad("sinceState"))?;
    let max = args["maxChanges"]
        .as_u64()
        .unwrap_or(MAX_OBJECTS as u64)
        .clamp(1, MAX_OBJECTS as u64) as usize;
    let cur = s.state(acct, ty)?;
    if since > cur {
        return Err(MErr("cannotCalculateChanges", "unknown state".into()));
    }
    let rows: Vec<(u64, String, String, String)> = s.read(|c| {
        let mut st = c.prepare("SELECT seq, created, updated, destroyed FROM changes WHERE account_id=? AND type=? AND seq>? ORDER BY seq")?;
        let r = st.query_map(params![acct, ty, since as i64], |r| Ok((r.get::<_, i64>(0)? as u64, r.get(1)?, r.get(2)?, r.get(3)?)))?;
        Ok(r.collect::<std::result::Result<_, _>>()?)
    })?;
    let (mut created, mut updated, mut destroyed) =
        (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    let mut new_state = since;
    let mut more = false;
    for (seq, c, u, d) in rows {
        let (c, u, d): (Vec<u64>, Vec<u64>, Vec<u64>) = (
            serde_json::from_str(&c).unwrap_or_default(),
            serde_json::from_str(&u).unwrap_or_default(),
            serde_json::from_str(&d).unwrap_or_default(),
        );
        if new_state > since
            && created.len() + updated.len() + destroyed.len() + c.len() + u.len() + d.len() > max
        {
            more = true;
            break;
        }
        for i in c {
            created.insert(i);
        }
        for i in u {
            if !created.contains(&i) {
                updated.insert(i);
            }
        }
        for i in d {
            if !created.remove(&i) {
                updated.remove(&i);
                destroyed.insert(i);
            }
        }
        new_state = seq;
    }
    let ids = |s: BTreeSet<u64>| s.into_iter().map(|i| id(prefix, i)).collect::<Vec<_>>();
    Ok(json!({
        "accountId": args["accountId"], "oldState": since.to_string(), "newState": new_state.to_string(),
        "hasMoreChanges": more, "created": ids(created), "updated": ids(updated), "destroyed": ids(destroyed)
    }))
}

// ---- Mailbox ----

fn sort_order(role: Option<&str>) -> u32 {
    match role {
        Some("inbox") => 10,
        Some("drafts") => 20,
        Some("sent") => 30,
        Some("junk") => 40,
        Some("trash") => 50,
        _ => 100,
    }
}

pub fn mailbox_get(s: &Store, acct: u32, args: &Value) -> M {
    let want = id_list(args, 'm')?;
    let p = props(args);
    let boxes = s.mailboxes(acct)?;
    let (mut list, mut not_found) = (vec![], vec![]);
    let unread = "NOT EXISTS (SELECT 1 FROM email_keywords k WHERE k.account_id=m.account_id AND k.email_id=m.email_id AND k.keyword IN ('$seen','$draft'))";
    let pick: Vec<_> = match &want {
        None => boxes.iter().map(|b| (id('m', b.id), Some(b))).collect(),
        Some(w) => w
            .iter()
            .map(|(raw, n)| {
                (
                    raw.clone(),
                    n.and_then(|n| boxes.iter().find(|b| b.id == n)),
                )
            })
            .collect(),
    };
    for (raw, b) in pick {
        let Some(b) = b else {
            not_found.push(raw);
            continue;
        };
        let (total, unread_n, threads, unread_threads): (i64, i64, i64, i64) = s.read(|c| {
            let q = |sql: String| -> rusqlite::Result<i64> { c.query_row(&sql, params![acct, b.id as i64], |r| r.get(0)) };
            Ok((
                q("SELECT COUNT(*) FROM email_mailboxes m WHERE m.account_id=?1 AND m.mailbox_id=?2".into())?,
                q(format!("SELECT COUNT(*) FROM email_mailboxes m WHERE m.account_id=?1 AND m.mailbox_id=?2 AND {unread}"))?,
                q("SELECT COUNT(DISTINCT e.thread_id) FROM email_mailboxes m JOIN emails e ON e.account_id=m.account_id AND e.id=m.email_id WHERE m.account_id=?1 AND m.mailbox_id=?2".into())?,
                q(format!("SELECT COUNT(DISTINCT e.thread_id) FROM email_mailboxes m JOIN emails e ON e.account_id=m.account_id AND e.id=m.email_id WHERE m.account_id=?1 AND m.mailbox_id=?2 AND {unread}"))?,
            ))
        })?;
        let custom = b.role.is_none(); // built-in folders cannot be renamed or deleted
        let rights = json!({"mayReadItems":true,"mayAddItems":true,"mayRemoveItems":true,"maySetSeen":true,"maySetKeywords":true,
            "mayCreateChild":false,"mayRename":custom,"mayDelete":custom,"maySubmit":true,"mayShare":true});
        let share_with = s.read(|c| crate::sharing::share_with_json(c, acct, b.id))?;
        let o = json!({"id": raw, "name": b.name, "parentId": null, "role": b.role, "sortOrder": sort_order(b.role.as_deref()),
            "totalEmails": total, "unreadEmails": unread_n, "totalThreads": threads, "unreadThreads": unread_threads,
            "myRights": rights, "isSubscribed": true, "shareWith": share_with});
        list.push(keep(o.as_object().unwrap().clone(), &p));
    }
    Ok(
        json!({"accountId": args["accountId"], "state": s.state(acct, TY_MAILBOX)?.to_string(), "list": list, "notFound": not_found}),
    )
}

// ---- Email/query ----

fn like(s: &str) -> String {
    format!(
        "%{}%",
        s.replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_")
    )
}

/// A full-text condition on `col` (None: subject, body and people). Every word must match, each as a prefix.
/// Words are split on non-alphanumerics the way the index tokenizes, so nothing in the text can become query syntax.
fn fts(p: &mut Vec<Sql>, acct: u32, col: Option<&str>, v: &Value) -> Result<String, MErr> {
    let raw = v
        .as_str()
        .ok_or_else(|| bad("text filter must be a string"))?;
    let words: Vec<String> = raw
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .take(16)
        .map(|w| format!("\"{w}\"*"))
        .collect();
    if words.is_empty() {
        // Punctuation only: nothing to tokenize, so scan the subject and preview for the characters themselves.
        let t = like(raw);
        p.extend([Sql::Text(t.clone()), Sql::Text(t)]);
        return Ok("(e.subject LIKE ? ESCAPE '\\' OR e.preview LIKE ? ESCAPE '\\')".into());
    }
    let q = words.join(" ");
    // The account token keeps the match list to this account; without it a common word lists every account's mail.
    p.push(Sql::Text(match col {
        Some(c) => format!("acct : \"a{acct}\" AND {c} : ({q})"),
        None => format!("acct : \"a{acct}\" AND ({q})"),
    }));
    Ok("e.rowid IN (SELECT rowid FROM email_fts WHERE email_fts MATCH ?)".into())
}

/// Does every match have to satisfy a full-text term (one at the top, or inside AND nodes only)?
fn has_positive_text(f: &Value) -> bool {
    match f["operator"].as_str() {
        Some("AND") => f["conditions"]
            .as_array()
            .is_some_and(|c| c.iter().any(has_positive_text)),
        Some(_) => false,
        None => ["text", "body", "subject"].iter().any(|k| {
            f.get(*k).is_some_and(|v| {
                v.as_str()
                    .is_some_and(|s| s.chars().any(char::is_alphanumeric))
            })
        }),
    }
}

fn filter_sql(f: &Value, p: &mut Vec<Sql>, acct: u32) -> Result<String, MErr> {
    let o = f
        .as_object()
        .ok_or_else(|| bad("filter must be an object"))?;
    if let Some(op) = o.get("operator") {
        let parts = o["conditions"]
            .as_array()
            .ok_or_else(|| bad("conditions"))?
            .iter()
            .map(|c| filter_sql(c, p, acct))
            .collect::<Result<Vec<_>, _>>()?;
        if parts.is_empty() {
            return Ok("1".into());
        }
        return Ok(match op.as_str() {
            Some("AND") => format!("({})", parts.join(" AND ")),
            Some("OR") => format!("({})", parts.join(" OR ")),
            Some("NOT") => format!("NOT ({})", parts.join(" OR ")),
            _ => return Err(bad("operator")),
        });
    }
    let mut c: Vec<String> = vec![];
    let text = |p: &mut Vec<Sql>, cols: &[&str], v: &Value| -> Result<String, MErr> {
        let t = like(
            v.as_str()
                .ok_or_else(|| bad("text filter must be a string"))?,
        );
        let conds: Vec<String> = cols
            .iter()
            .map(|col| {
                p.push(Sql::Text(t.clone()));
                format!("{col} LIKE ? ESCAPE '\\'")
            })
            .collect();
        Ok(format!("({})", conds.join(" OR ")))
    };
    for (k, v) in o {
        let kw = |p: &mut Vec<Sql>, neg: &str| -> Result<String, MErr> {
            p.push(Sql::Text(
                v.as_str().ok_or_else(|| bad("keyword"))?.to_lowercase(),
            ));
            Ok(format!(
                "{neg}EXISTS (SELECT 1 FROM email_keywords k WHERE k.account_id=e.account_id AND k.email_id=e.id AND k.keyword=?)"
            ))
        };
        let num =
            |v: &Value| -> Result<i64, MErr> { v.as_i64().ok_or_else(|| bad("number expected")) };
        c.push(match k.as_str() {
            "inMailbox" => {
                p.push(Sql::Integer(parse_id('m', v.as_str().unwrap_or("")).ok_or_else(|| bad("inMailbox"))? as i64));
                "EXISTS (SELECT 1 FROM email_mailboxes m WHERE m.account_id=e.account_id AND m.email_id=e.id AND m.mailbox_id=?)".into()
            }
            "hasKeyword" => kw(p, "")?,
            "notKeyword" => kw(p, "NOT ")?,
            "after" | "before" => {
                p.push(Sql::Integer(parse_rfc3339(v.as_str().unwrap_or("")).ok_or_else(|| bad("date"))?));
                format!("e.received_at {} ?", if k == "after" { ">=" } else { "<" })
            }
            "minSize" => { p.push(Sql::Integer(num(v)?)); "e.size >= ?".into() }
            "maxSize" => { p.push(Sql::Integer(num(v)?)); "e.size < ?".into() }
            "hasAttachment" => { p.push(Sql::Integer(v.as_bool().ok_or_else(|| bad("bool"))? as i64)); "e.has_attachment = ?".into() }
            // Full-text (FTS5): whole words, the last one as a prefix, so "quart" finds "quarterly".
            "text" => fts(p, acct, None, v)?,
            "body" => fts(p, acct, Some("body"), v)?,
            "from" => text(p, &["e.from_addrs"], v)?,
            "to" => text(p, &["e.to_addrs"], v)?,
            "cc" => text(p, &["e.cc_addrs"], v)?,
            "inMailboxOtherThan" => {
                let ids: Vec<u64> = v.as_array().filter(|a| a.len() <= MAX_OBJECTS).ok_or_else(|| bad("inMailboxOtherThan"))?.iter().filter_map(|x| x.as_str().and_then(|s| parse_id('m', s))).collect();
                let not_in = if ids.is_empty() { String::new() } else { format!(" AND m.mailbox_id NOT IN ({})", vec!["?"; ids.len()].join(",")) };
                p.extend(ids.iter().map(|i| Sql::Integer(*i as i64)));
                format!("EXISTS (SELECT 1 FROM email_mailboxes m WHERE m.account_id=e.account_id AND m.email_id=e.id{not_in})")
            }
            "subject" => fts(p, acct, Some("subject"), v)?,
            _ => return Err(MErr("unsupportedFilter", format!("unsupported filter {k}"))),
        });
    }
    Ok(if c.is_empty() {
        "1".into()
    } else {
        format!("({})", c.join(" AND "))
    })
}

fn order_sql(args: &Value) -> Result<String, MErr> {
    let sorts = match &args["sort"] {
        Value::Array(a) if !a.is_empty() => a.clone(),
        _ => vec![json!({"property": "receivedAt", "isAscending": false})],
    };
    let mut parts = vec![];
    for (i, s) in sorts.iter().enumerate() {
        let col = match s["property"].as_str() {
            // ponytail: sentAt sorts by receivedAt (sentAt is not stored).
            Some("receivedAt" | "sentAt") => "e.received_at",
            Some("size") => "e.size",
            Some("subject") => "lower(e.subject)",
            Some("from") => "lower(e.from_addrs)",
            Some("to") => "lower(e.to_addrs)",
            _ => return Err(MErr("unsupportedSort", "unsupported sort property".into())),
        };
        let dir = if s["isAscending"].as_bool().unwrap_or(false) {
            "ASC"
        } else {
            "DESC"
        };
        parts.push(format!("{col} {dir}"));
        if i == 0 {
            parts.push(format!("e.id {dir}"));
        }
    }
    Ok(parts.join(", "))
}

pub fn email_query(s: &Store, acct: u32, args: &Value) -> M {
    let mut p = vec![Sql::Integer(acct as i64)];
    let filt = match &args["filter"] {
        Value::Null => "1".to_string(),
        f => filter_sql(f, &mut p, acct)?,
    };
    let order = order_sql(args)?;
    // `+` stops SQLite using the account index, so a positive full-text term (a short list) drives the lookup instead of a scan
    // of the whole account; with OR or NOT around it that would turn into a scan of every account, so it is left alone.
    let account = if has_positive_text(&args["filter"]) {
        "+e.account_id"
    } else {
        "e.account_id"
    };
    let where_ = format!("{account} = ? AND {filt}");
    let collapse = args["collapseThreads"].as_bool().unwrap_or(false);
    let pos = args["position"].as_i64().unwrap_or(0);
    let limit = args["limit"]
        .as_u64()
        .unwrap_or(MAX_OBJECTS as u64)
        .min(MAX_OBJECTS as u64) as usize;
    let total_wanted = args["calculateTotal"].as_bool().unwrap_or(false);

    let (ids, total, position): (Vec<u64>, Option<i64>, i64) = s.read(|c| {
        let count = |p: &Vec<Sql>| -> rusqlite::Result<i64> {
            let col = if collapse {
                "COUNT(DISTINCT e.thread_id)"
            } else {
                "COUNT(*)"
            };
            c.query_row(
                &format!("SELECT {col} FROM emails e WHERE {where_}"),
                params_from_iter(p.iter()),
                |r| r.get(0),
            )
        };
        let total = if total_wanted || pos < 0 {
            Some(count(&p)?)
        } else {
            None
        };
        let position = if pos < 0 {
            (total.unwrap_or(0) + pos).max(0)
        } else {
            pos
        };
        let mut ids = vec![];
        if collapse {
            // ponytail: thread collapsing walks every match in Rust; use a window query if a mailbox gets huge.
            let mut st = c.prepare(&format!(
                "SELECT e.id, e.thread_id FROM emails e WHERE {where_} ORDER BY {order}"
            ))?;
            let mut seen = HashSet::new();
            let mut rows = st.query(params_from_iter(p.iter()))?;
            let mut skipped = 0;
            while let Some(r) = rows.next()? {
                if !seen.insert(r.get::<_, i64>(1)?) {
                    continue;
                }
                if skipped < position {
                    skipped += 1;
                    continue;
                }
                ids.push(r.get::<_, i64>(0)? as u64);
                if ids.len() >= limit {
                    break;
                }
            }
        } else {
            let mut q = p.clone();
            q.push(Sql::Integer(limit as i64));
            q.push(Sql::Integer(position));
            let mut st = c.prepare(&format!(
                "SELECT e.id FROM emails e WHERE {where_} ORDER BY {order} LIMIT ? OFFSET ?"
            ))?;
            let rows = st.query_map(params_from_iter(q.iter()), |r| {
                Ok(r.get::<_, i64>(0)? as u64)
            })?;
            for r in rows {
                ids.push(r?);
            }
        }
        Ok((ids, total, position))
    })?;
    let mut out = json!({"accountId": args["accountId"], "queryState": s.state(acct, TY_EMAIL)?.to_string(),
        "canCalculateChanges": false, "position": position, "ids": ids.into_iter().map(|i| id('e', i)).collect::<Vec<_>>()});
    if let Some(t) = total {
        out["total"] = json!(t);
    }
    Ok(out)
}

// ---- Email/get ----

fn part_json(p: &MessagePart, blob: &str) -> Value {
    if p.is_multipart() {
        return json!({"partId": null, "blobId": null, "size": 0,
            "type": p.content_type().map(|c| format!("{}/{}", c.ctype(), c.subtype().unwrap_or("mixed")).to_lowercase()).unwrap_or_else(|| "multipart/mixed".into()),
            "subParts": p.children().map(|c| part_json(&c, blob)).collect::<Vec<_>>()});
    }
    let (ty, charset) = match p.content_type() {
        Some(c) => (
            format!("{}/{}", c.ctype(), c.subtype().unwrap_or("plain")).to_lowercase(),
            c.attribute("charset").map(String::from),
        ),
        None => ("text/plain".into(), None),
    };
    let charset = if ty.starts_with("text/") {
        Some(charset.unwrap_or_else(|| "us-ascii".into()))
    } else {
        None
    };
    let pid = p.id();
    json!({"partId": pid.to_string(), "blobId": format!("{blob}-{pid}"), "size": p.decoded_len(), "name": p.attachment_name(),
        "type": ty, "charset": charset, "disposition": p.content_disposition().map(|d| d.ctype().to_lowercase()),
        "cid": p.content_id(), "language": null, "location": p.content_location()})
}

fn addr_list(a: Option<mail_parser::AddressList>) -> Value {
    match a {
        None => Value::Null,
        Some(a) => Value::Array(
            a.mailboxes()
                .filter_map(|m| Some(json!({"name": m.name(), "email": m.address()?})))
                .collect(),
        ),
    }
}

fn ids_list(l: Option<mail_parser::TextList>) -> Value {
    l.map(|l| json!(l.iter().collect::<Vec<_>>()))
        .unwrap_or(Value::Null)
}

fn trunc(s: &str, max: Option<usize>) -> (String, bool) {
    match max {
        Some(m) if s.len() > m => {
            let mut n = m;
            while !s.is_char_boundary(n) {
                n -= 1;
            }
            (s[..n].to_string(), true)
        }
        _ => (s.to_string(), false),
    }
}

fn email_obj(
    s: &Store,
    acct: u32,
    m: &mail::EmailMeta,
    p: &Option<HashSet<String>>,
    args: &Value,
) -> Result<Value, MErr> {
    let want = |k: &str| match p {
        Some(p) => p.contains(k),
        None => k != "bodyStructure",
    };
    let mut o = Map::new();
    o.insert("id".into(), json!(id('e', m.id)));
    if want("blobId") {
        o.insert("blobId".into(), json!(m.blob_id));
    }
    if want("threadId") {
        o.insert("threadId".into(), json!(id('t', m.thread_id)));
    }
    if want("mailboxIds") {
        o.insert(
            "mailboxIds".into(),
            Value::Object(
                m.mailbox_ids
                    .iter()
                    .map(|b| (id('m', *b), json!(true)))
                    .collect(),
            ),
        );
    }
    if want("keywords") {
        o.insert(
            "keywords".into(),
            Value::Object(
                m.keywords
                    .iter()
                    .map(|k| (k.clone(), json!(true)))
                    .collect(),
            ),
        );
    }
    if want("size") {
        o.insert("size".into(), json!(m.size));
    }
    if want("receivedAt") {
        o.insert("receivedAt".into(), json!(rfc3339(m.received_at)));
    }
    if want("from") {
        o.insert("from".into(), json!(m.from));
    }
    if want("to") {
        o.insert("to".into(), json!(m.to));
    }
    if want("cc") {
        o.insert("cc".into(), json!(m.cc));
    }
    if want("subject") {
        o.insert("subject".into(), json!(m.subject));
    }
    if want("preview") {
        o.insert("preview".into(), json!(m.preview));
    }
    if want("hasAttachment") {
        o.insert("hasAttachment".into(), json!(m.has_attachment));
    }

    const PARSED: [&str; 12] = [
        "messageId",
        "inReplyTo",
        "references",
        "sender",
        "replyTo",
        "bcc",
        "sentAt",
        "bodyStructure",
        "textBody",
        "htmlBody",
        "attachments",
        "bodyValues",
    ];
    if PARSED.iter().any(|k| want(k)) {
        let raw = s
            .blob(&m.blob_id)?
            .ok_or_else(|| MErr("serverFail", "missing blob".into()))?;
        let msg = MessageParser::default()
            .parse(&raw)
            .ok_or_else(|| MErr("serverFail", "unparseable message".into()))?;
        let _ = acct;
        if want("messageId") {
            o.insert(
                "messageId".into(),
                msg.message_id().map(|i| json!([i])).unwrap_or(Value::Null),
            );
        }
        if want("inReplyTo") {
            o.insert("inReplyTo".into(), ids_list(msg.in_reply_to()));
        }
        if want("references") {
            o.insert("references".into(), ids_list(msg.references()));
        }
        if want("sender") {
            o.insert("sender".into(), addr_list(msg.sender()));
        }
        if want("replyTo") {
            o.insert("replyTo".into(), addr_list(msg.reply_to()));
        }
        if want("bcc") {
            o.insert("bcc".into(), addr_list(msg.bcc()));
        }
        if want("sentAt") {
            o.insert(
                "sentAt".into(),
                msg.date()
                    .map(|d| json!(rfc3339(d.to_timestamp())))
                    .unwrap_or(Value::Null),
            );
        }
        if want("bodyStructure") {
            o.insert(
                "bodyStructure".into(),
                part_json(&msg.root_part(), &m.blob_id),
            );
        }
        let leaves = |f: &dyn Fn(&MessagePart) -> bool| -> Vec<MessagePart<'_>> {
            msg.parts().filter(|p| !p.is_multipart() && f(p)).collect()
        };
        let (text, html, atts) = (
            leaves(&|p| p.in_text_body()),
            leaves(&|p| p.in_html_body()),
            leaves(&|p| p.is_attachment()),
        );
        let to_json =
            |v: &[MessagePart]| Value::Array(v.iter().map(|p| part_json(p, &m.blob_id)).collect());
        if want("textBody") {
            o.insert("textBody".into(), to_json(&text));
        }
        if want("htmlBody") {
            o.insert("htmlBody".into(), to_json(&html));
        }
        if want("attachments") {
            o.insert("attachments".into(), to_json(&atts));
        }
        if want("bodyValues") {
            let all = args["fetchAllBodyValues"].as_bool().unwrap_or(false);
            let max = args["maxBodyValueBytes"].as_u64().map(|v| v as usize);
            let mut vals = Map::new();
            let mut add = |v: &[MessagePart]| {
                for p in v {
                    if let Some(t) = p.text() {
                        let (value, cut) = trunc(&t, max);
                        vals.insert(
                            p.id().to_string(),
                            json!({"value": value, "isEncodingProblem": false, "isTruncated": cut}),
                        );
                    }
                }
            };
            if all || args["fetchTextBodyValues"].as_bool().unwrap_or(false) {
                add(&text);
            }
            if all || args["fetchHTMLBodyValues"].as_bool().unwrap_or(false) {
                add(&html);
            }
            if all {
                add(&atts);
            }
            o.insert("bodyValues".into(), Value::Object(vals));
        }
    }
    Ok(keep(o, p))
}

pub fn email_get(s: &Store, acct: u32, args: &Value) -> M {
    let ids = id_list(args, 'e')?.ok_or_else(|| bad("ids is required"))?;
    let p = props(args);
    let (mut list, mut not_found) = (vec![], vec![]);
    for (raw, n) in ids {
        match n.map(|n| mail::email(s, acct, n)).transpose()?.flatten() {
            Some(m) => list.push(email_obj(s, acct, &m, &p, args)?),
            None => not_found.push(raw),
        }
    }
    Ok(
        json!({"accountId": args["accountId"], "state": s.state(acct, TY_EMAIL)?.to_string(), "list": list, "notFound": not_found}),
    )
}

// ---- Email/set (update, destroy; create arrives with EmailSubmission) ----

/// Checks one existing message before it is changed or destroyed; `Some((keywords, mailboxes))` is the state an update would leave it in. Run inside the transaction, so it sees what is written.
pub type Guard<'a> = &'a dyn Fn(
    &rusqlite::Connection,
    &mail::EmailMeta,
    Option<(&BTreeSet<String>, &BTreeSet<u64>)>,
) -> Result<(), Value>;

pub fn email_set(s: &Store, acct: u32, args: &Value) -> M {
    email_set_guarded(s, acct, args, None)
}

pub fn email_set_guarded(s: &Store, acct: u32, args: &Value, guard: Option<Guard>) -> M {
    let old = s.state(acct, TY_EMAIL)?;
    if let Some(i) = args["ifInState"].as_str() {
        if i != old.to_string() {
            return Err(MErr("stateMismatch", "state mismatch".into()));
        }
    }
    let boxes: HashSet<u64> = s.mailboxes(acct)?.iter().map(|b| b.id).collect();
    let (
        mut updated,
        mut not_updated,
        mut destroyed,
        mut not_destroyed,
        mut not_created,
        mut created,
    ) = (
        Map::new(),
        Map::new(),
        vec![],
        Map::new(),
        Map::new(),
        Map::new(),
    );
    for (cid, o) in args["create"].as_object().into_iter().flatten() {
        match crate::outbound::create_draft(s, acct, o) {
            Ok(v) => {
                created.insert(cid.clone(), v);
            }
            Err(e) => {
                not_created.insert(cid.clone(), e);
            }
        }
    }
    let recovery_days = s.recovery_days();
    s.txn(|t| {
        for (raw, patch) in args["update"].as_object().into_iter().flatten() {
            let Some(n) = parse_id('e', raw) else {
                not_updated.insert(raw.clone(), json!({"type": "notFound"}));
                continue;
            };
            let Some(cur) = mail::email_tx(&t.tx, acct, n)? else {
                not_updated.insert(raw.clone(), json!({"type": "notFound"}));
                continue;
            };
            let (mut kws, mut mbs): (BTreeSet<String>, BTreeSet<u64>) = (
                cur.keywords.iter().cloned().collect(),
                cur.mailbox_ids.iter().cloned().collect(),
            );
            let mut err: Option<Value> = None;
            for (k, v) in patch.as_object().into_iter().flatten() {
                let set = v.as_bool() == Some(true);
                if !(v.is_null() || set) && k.contains('/') {
                    err = Some(json!({"type": "invalidProperties", "properties": [k]}));
                } else if k == "keywords" {
                    kws = v
                        .as_object()
                        .map(|o| {
                            o.iter()
                                .filter(|(_, v)| v.as_bool() == Some(true))
                                .map(|(k, _)| k.to_lowercase())
                                .collect()
                        })
                        .unwrap_or_default();
                } else if let Some(kw) = k.strip_prefix("keywords/") {
                    if set {
                        kws.insert(kw.to_lowercase());
                    } else {
                        kws.remove(&kw.to_lowercase());
                    }
                } else if k == "mailboxIds" {
                    mbs = v
                        .as_object()
                        .map(|o| o.keys().filter_map(|k| parse_id('m', k)).collect())
                        .unwrap_or_default();
                } else if let Some(mb) = k.strip_prefix("mailboxIds/") {
                    match parse_id('m', mb) {
                        Some(b) if set => {
                            mbs.insert(b);
                        }
                        Some(b) => {
                            mbs.remove(&b);
                        }
                        None => err = Some(json!({"type": "invalidProperties", "properties": [k]})),
                    }
                } else {
                    err = Some(json!({"type": "invalidProperties", "properties": [k]}));
                }
            }
            if err.is_none() && (mbs.is_empty() || !mbs.iter().all(|b| boxes.contains(b))) {
                err = Some(json!({"type": "invalidProperties", "properties": ["mailboxIds"]}));
            }
            if err.is_none() {
                if let Some(Err(e)) = guard.map(|g| g(&t.tx, &cur, Some((&kws, &mbs)))) {
                    err = Some(e);
                }
            }
            if let Some(e) = err {
                not_updated.insert(raw.clone(), e);
                continue;
            }
            t.tx.execute(
                "DELETE FROM email_keywords WHERE account_id=? AND email_id=?",
                params![acct, n as i64],
            )?;
            for k in &kws {
                t.tx.execute(
                    "INSERT INTO email_keywords VALUES (?,?,?)",
                    params![acct, n as i64, k],
                )?;
            }
            t.tx.execute(
                "DELETE FROM email_mailboxes WHERE account_id=? AND email_id=?",
                params![acct, n as i64],
            )?;
            for b in &mbs {
                t.tx.execute(
                    "INSERT INTO email_mailboxes VALUES (?,?,?,?)",
                    params![acct, *b as i64, cur.received_at, n as i64],
                )?;
            }
            t.change(acct, TY_EMAIL, n, Kind::Updated);
            for b in cur
                .mailbox_ids
                .iter()
                .chain(mbs.iter())
                .collect::<BTreeSet<_>>()
            {
                t.change(acct, TY_MAILBOX, *b, Kind::Updated); // counts changed
            }
            updated.insert(raw.clone(), Value::Null);
        }
        for raw in args["destroy"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str())
        {
            let Some(cur) = parse_id('e', raw)
                .map(|n| mail::email_tx(&t.tx, acct, n))
                .transpose()?
                .flatten()
            else {
                not_destroyed.insert(raw.to_string(), json!({"type": "notFound"}));
                continue;
            };
            if let Some(Err(e)) = guard.map(|g| g(&t.tx, &cur, None)) {
                not_destroyed.insert(raw.to_string(), e);
                continue;
            }
            crate::recovery::archive(&t.tx, acct, &cur, recovery_days, crate::store::now())?;
            for tbl in ["email_keywords", "email_mailboxes"] {
                t.tx.execute(
                    &format!("DELETE FROM {tbl} WHERE account_id=? AND email_id=?"),
                    params![acct, cur.id as i64],
                )?;
            }
            t.tx.execute(
                "DELETE FROM emails WHERE account_id=? AND id=?",
                params![acct, cur.id as i64],
            )?;
            t.change(acct, TY_EMAIL, cur.id, Kind::Destroyed);
            for b in &cur.mailbox_ids {
                t.change(acct, TY_MAILBOX, *b, Kind::Updated);
            }
            destroyed.push(raw.to_string());
        }
        Ok(())
    })?;
    Ok(
        json!({"accountId": args["accountId"], "oldState": old.to_string(), "newState": s.state(acct, TY_EMAIL)?.to_string(),
        "created": if created.is_empty() { Value::Null } else { Value::Object(created) }, "updated": updated, "destroyed": destroyed,
        "notCreated": not_created, "notUpdated": not_updated, "notDestroyed": not_destroyed}),
    )
}

// ---- Thread, Identity ----

pub fn thread_get(s: &Store, acct: u32, args: &Value) -> M {
    let ids = id_list(args, 't')?.ok_or_else(|| bad("ids is required"))?;
    let (mut list, mut not_found) = (vec![], vec![]);
    for (raw, n) in ids {
        let emails: Vec<u64> = match n {
            None => vec![],
            Some(n) => s.read(|c| {
                let mut st = c.prepare("SELECT id FROM emails WHERE account_id=? AND thread_id=? ORDER BY received_at, id")?;
                let r = st.query_map(params![acct, n as i64], |r| Ok(r.get::<_, i64>(0)? as u64))?;
                Ok(r.collect::<std::result::Result<_, _>>()?)
            })?,
        };
        if emails.is_empty() {
            not_found.push(raw);
        } else {
            list.push(json!({"id": raw, "emailIds": emails.into_iter().map(|e| id('e', e)).collect::<Vec<_>>()}));
        }
    }
    Ok(
        json!({"accountId": args["accountId"], "state": s.state(acct, TY_THREAD)?.to_string(), "list": list, "notFound": not_found}),
    )
}

pub fn identity_get(s: &Store, acct: u32, args: &Value) -> M {
    let idents = s.identities(acct)?;
    let have = s.identity_props(acct)?;
    let obj = |id: &str, email: &str| {
        let (name, text, html) = have.get(email).cloned().unwrap_or_default();
        json!({"id": id, "name": name, "email": email, "replyTo": null, "bcc": null, "textSignature": text, "htmlSignature": html, "mayDelete": false})
    };
    let (list, not_found): (Vec<Value>, Vec<Value>) = match id_list(args, 'i')? {
        None => (idents.iter().map(|(i, e)| obj(i, e)).collect(), vec![]),
        Some(w) => {
            let mut found = vec![];
            let mut missing = vec![];
            for (raw, _) in w {
                match idents.iter().find(|(i, _)| *i == raw) {
                    Some((i, e)) => found.push(obj(i, e)),
                    None => missing.push(json!(raw)),
                }
            }
            (found, missing)
        }
    };
    let state = s.identity_state(acct)?; // moves with the addresses, names and signatures
    let list = list
        .into_iter()
        .map(|v| keep(v.as_object().unwrap().clone(), &props(args)))
        .collect::<Vec<_>>();
    Ok(json!({"accountId": args["accountId"], "state": state, "list": list, "notFound": not_found}))
}

// ---- SearchSnippet/get (RFC 8621 §5) ----

/// Words to highlight: every text, body and subject term of the filter, except under NOT.
fn snippet_terms(f: &Value, negated: bool, out: &mut Vec<String>) {
    if let Some(op) = f["operator"].as_str() {
        for c in f["conditions"].as_array().into_iter().flatten() {
            snippet_terms(c, negated ^ (op == "NOT"), out);
        }
    } else if !negated {
        for k in ["text", "body", "subject"] {
            if let Some(t) = f[k].as_str().filter(|t| !t.is_empty()) {
                out.push(t.to_ascii_lowercase());
            }
        }
    }
}

/// `text` HTML-escaped with every term wrapped in <mark>; None when nothing matches.
/// Matching is ASCII case-insensitive, like the LIKE the search itself uses, so the highlight shows what the server matched.
fn highlight(text: &str, terms: &[String]) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    let mut spans: Vec<(usize, usize)> = terms
        .iter()
        .flat_map(|t| {
            lower
                .match_indices(t.as_str())
                .map(|(i, m)| (i, i + m.len()))
        })
        .collect();
    if spans.is_empty() {
        return None;
    }
    spans.sort_unstable();
    let mut merged: Vec<(usize, usize)> = vec![];
    for (a, b) in spans {
        match merged.last_mut() {
            Some(l) if a <= l.1 => l.1 = l.1.max(b),
            _ => merged.push((a, b)),
        }
    }
    let esc = |s: &str| {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
    };
    let (mut out, mut at) = (String::new(), 0);
    for (a, b) in merged {
        out += &esc(&text[at..a]);
        out += &format!("<mark>{}</mark>", esc(&text[a..b]));
        at = b;
    }
    Some(out + &esc(&text[at..]))
}

/// Up to 255 characters of `body` around its first match, marked, with "…" where it was cut. None when nothing matches.
fn preview_around(body: &str, terms: &[String]) -> Option<String> {
    let lower = body.to_ascii_lowercase();
    let first = terms.iter().filter_map(|t| lower.find(t.as_str())).min()?;
    // A little lead-in before the match, then whitespace collapsed so line breaks do not eat the budget.
    let start = body[..first]
        .char_indices()
        .rev()
        .nth(39)
        .map(|(i, _)| i)
        .unwrap_or(0);
    let rest = &body[start..];
    let window: String = rest
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(255)
        .collect();
    let cut = window.len() < rest.split_whitespace().collect::<Vec<_>>().join(" ").len();
    let marked = highlight(&window, terms)?;
    Some(format!(
        "{}{marked}{}",
        if start > 0 { "…" } else { "" },
        if cut { "…" } else { "" }
    ))
}

pub fn search_snippet_get(s: &Store, acct: u32, args: &Value) -> M {
    let ids = args["emailIds"].as_array().ok_or_else(|| bad("emailIds"))?;
    if ids.len() > MAX_OBJECTS {
        return Err(MErr("requestTooLarge", "too many emailIds".into()));
    }
    let mut terms = vec![];
    snippet_terms(&args["filter"], false, &mut terms);
    terms.truncate(16);
    let (mut list, mut not_found) = (vec![], vec![]);
    for raw in ids.iter().filter_map(Value::as_str) {
        match parse_id('e', raw)
            .and_then(|n| mail::email(s, acct, n).transpose())
            .transpose()?
        {
            None => not_found.push(raw.to_string()),
            Some(m) => {
                // The whole stored body, so a match deep in a long message still shows; the short preview if the blob is unreadable.
                let body = s
                    .blob(&m.blob_id)?
                    .map(|raw| mail::body_text(&raw))
                    .unwrap_or(m.preview);
                list.push(json!({"emailId": raw, "subject": highlight(&m.subject, &terms), "preview": preview_around(&body, &terms)}));
            }
        }
    }
    Ok(json!({"accountId": args["accountId"], "list": list, "notFound": not_found}))
}

/// Dispatch one method call for an authenticated account.
pub fn call(s: &Store, acct: u32, name: &str, args: &Value) -> M {
    match name {
        "Core/echo" => Ok(args.clone()),
        "Mailbox/get" => mailbox_get(s, acct, args),
        "Mailbox/changes" => changes(s, acct, TY_MAILBOX, 'm', args),
        "Email/query" => email_query(s, acct, args),
        "Email/get" => email_get(s, acct, args),
        "SearchSnippet/get" => search_snippet_get(s, acct, args),
        "Email/set" => email_set(s, acct, args),
        "Email/changes" => changes(s, acct, TY_EMAIL, 'e', args),
        // ponytail: query results are not versioned, so clients are told to re-run the query (Email/query says canCalculateChanges: false).
        "Email/queryChanges" => Err(MErr("cannotCalculateChanges", "re-run Email/query".into())),
        "Email/import" => crate::jmap_mailbox::email_import(s, acct, args),
        "Mailbox/set" => crate::jmap_mailbox::mailbox_set(s, acct, args),
        "Thread/get" => thread_get(s, acct, args),
        "Thread/changes" => changes(s, acct, TY_THREAD, 't', args),
        "Principal/get" => crate::sharing::principal_get(s, acct, args),
        "Principal/query" => crate::sharing::principal_query(s, acct, args),
        "ShareNotification/query"
        | "ShareNotification/get"
        | "ShareNotification/changes"
        | "ShareNotification/set" => crate::sharing::share_notification(name, args),
        "Identity/get" => identity_get(s, acct, args),
        "Identity/set" => crate::jmap_account::identity_set(s, acct, args),
        "Quota/get" => crate::jmap_account::quota_get(s, acct, args),
        "EmailSubmission/query" => crate::outbound::submission_query(s, acct, args),
        "EmailSubmission/get" => crate::outbound::submission_get(s, acct, args),
        "EmailSubmission/set" => crate::outbound::submission_set(s, acct, args),
        "EmailSubmission/changes" => crate::outbound::submission_changes(s, acct, args),
        "SieveScript/get" => crate::jmap_sieve::get(s, acct, args),
        "SieveScript/set" => crate::jmap_sieve::set(s, acct, args),
        "SieveScript/query" => crate::jmap_sieve::query(s, acct, args),
        "SieveScript/validate" => crate::jmap_sieve::validate(s, acct, args),
        "SieveScript/changes" => changes(s, acct, crate::store::TY_SIEVE, 'x', args),
        "PushSubscription/get" => crate::push::sub_get(s, acct, args),
        "PushSubscription/set" => crate::push::sub_set(s, acct, args),
        "AddressBook/get" => crate::contacts::address_book_get(s, acct, args),
        "AddressBook/set" => crate::contacts::address_book_set(s, acct, args),
        "AddressBook/changes" => changes(s, acct, crate::store::TY_ABOOK, 'r', args),
        "ContactCard/get" => crate::contacts::contact_get(s, acct, args),
        "ContactCard/set" => crate::contacts::contact_set(s, acct, args),
        "ContactCard/query" => crate::contacts::contact_query(s, acct, args),
        "ContactCard/changes" => changes(s, acct, crate::store::TY_CONTACT, 'k', args),
        "ContactCard/queryChanges" => Err(MErr(
            "cannotCalculateChanges",
            "re-run ContactCard/query".into(),
        )),
        "FileNode/get" => crate::filenode::get(s, acct, args),
        "FileNode/set" => crate::filenode::set(s, acct, args),
        "FileNode/query" => crate::filenode::query(s, acct, args),
        "FileNode/changes" => changes(s, acct, crate::store::TY_FILENODE, 'f', args),
        "FileNode/queryChanges" => Err(MErr(
            "cannotCalculateChanges",
            "re-run FileNode/query".into(),
        )),
        "Calendar/get" => crate::calendar::calendar_get(s, acct, args),
        "Calendar/set" => crate::calendar::calendar_set(s, acct, args),
        "Calendar/changes" => changes(s, acct, crate::store::TY_CALENDAR, 'c', args),
        "CalendarEvent/get" => crate::calendar::event_get(s, acct, args),
        "CalendarEvent/set" => crate::calendar::event_set(s, acct, args),
        "CalendarEvent/query" => crate::calendar::event_query(s, acct, args),
        "CalendarEvent/changes" => changes(s, acct, crate::store::TY_CALEVENT, 'v', args),
        "CalendarEvent/queryChanges" => Err(MErr(
            "cannotCalculateChanges",
            "re-run CalendarEvent/query".into(),
        )),
        "CalendarEventNotification/query" => crate::calendar::notification_query(s, acct, args),
        "CalendarEventNotification/get" => crate::calendar::notification_get(s, acct, args),
        "CalendarEventNotification/changes" => {
            changes(s, acct, crate::store::TY_CALNOTE, 'n', args)
        }
        "CalendarEvent/parse" => crate::calendar::event_parse(s, acct, args),
        "CalendarEventNotification/set" => crate::calendar::notification_set(s, acct, args),
        "ParticipantIdentity/get" => crate::calendar::identity_get(s, acct, args),
        "ParticipantIdentity/set" => crate::calendar::identity_set(args),
        "VacationResponse/get" => crate::jmap_sieve::vacation_get(s, acct, args),
        "VacationResponse/set" => crate::jmap_sieve::vacation_set(s, acct, args),
        _ => Err(MErr("unknownMethod", format!("unknown method {name}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_round_trips() {
        for t in [0, 86399, 951782400, 1762848000, 1_900_000_000] {
            assert_eq!(parse_rfc3339(&rfc3339(t)), Some(t));
        }
        assert_eq!(rfc3339(951782400), "2000-02-29T00:00:00Z");
        assert_eq!(
            parse_rfc3339("2025-11-11T07:00:00+02:00"),
            parse_rfc3339("2025-11-11T05:00:00Z")
        );
        assert_eq!(parse_rfc3339("garbage"), None);
    }

    // Bulwark asks for these on every page load; nothing here ever creates a share notification.
    #[test]
    fn share_notifications_are_always_empty() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(dir.path()).unwrap();
        let a = s.create_account("bob@example.com").unwrap();
        let q = call(&s, a, "ShareNotification/query", &json!({"accountId": "x"}))
            .ok()
            .unwrap();
        assert_eq!(q["ids"], json!([]));
        assert_eq!(q["total"], json!(0));
        let g = call(
            &s,
            a,
            "ShareNotification/get",
            &json!({"accountId": "x", "ids": null}),
        )
        .ok()
        .unwrap();
        assert_eq!(g["list"], json!([]));
        let g = call(
            &s,
            a,
            "ShareNotification/get",
            &json!({"accountId": "x", "ids": ["n1"]}),
        )
        .ok()
        .unwrap();
        assert_eq!(g["notFound"], json!(["n1"]));
        let st = call(
            &s,
            a,
            "ShareNotification/set",
            &json!({"accountId": "x", "destroy": ["n1"]}),
        )
        .ok()
        .unwrap();
        assert_eq!(st["notDestroyed"]["n1"]["type"], json!("notFound"));
        let c = call(
            &s,
            a,
            "ShareNotification/changes",
            &json!({"accountId": "x", "sinceState": "0"}),
        )
        .ok()
        .unwrap();
        assert_eq!(
            (
                c["created"].clone(),
                c["updated"].clone(),
                c["destroyed"].clone()
            ),
            (json!([]), json!([]), json!([]))
        );
    }
}
