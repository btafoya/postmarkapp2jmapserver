//! Outbound mail: draft creation, EmailSubmission, the Postmark send worker, delivery events.
use crate::{
    jmap::load_blob,
    jmap_mail::{M, MAX_OBJECTS, MErr, changes, email_set, id, parse_id, rfc3339},
    mail,
    store::{Kind, Result as StoreResult, Store, TY_SUBM, Txn, hash, now},
};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use mail_builder::{MessageBuilder, headers::address::Address};
use mail_parser::MessageParser;
use rusqlite::{OptionalExtension, params};
use serde_json::{Map, Value, json};
use std::collections::HashMap;

// Postmark limits (F33).
pub const MAX_RECIPIENTS: usize = 50;
pub const MAX_MESSAGE: usize = 10 * 1024 * 1024;
const MAX_SUBJECT: usize = 2000;
const MAX_ATTACHMENTS: usize = 50;
/// Retry delays in seconds for transient failures; after the last one the submission fails.
const BACKOFF: [i64; 5] = [30, 120, 600, 3600, 21600];

// ---- drafts: Email/set create ----

const DRAFT_PROPS: [&str; 18] = [
    "mailboxIds",
    "keywords",
    "from",
    "to",
    "cc",
    "bcc",
    "replyTo",
    "sender",
    "subject",
    "inReplyTo",
    "references",
    "messageId",
    "sentAt",
    "receivedAt",
    "bodyValues",
    "textBody",
    "htmlBody",
    "attachments",
];

/// A client-supplied Message-ID (without angle brackets): atext, dots and one @, so it cannot smuggle headers.
pub(crate) fn valid_msgid(s: &str) -> bool {
    s.len() <= 255
        && s.matches('@').count() == 1
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+/=?^_`{|}~.@-".contains(&b))
}

fn invalid(p: &str) -> Value {
    json!({"type": "invalidProperties", "properties": [p]})
}

fn addrs(v: &Value) -> Result<Vec<Address<'static>>, ()> {
    v.as_array()
        .map(|a| {
            a.iter()
                .map(|x| {
                    Some(Address::new_address(
                        x["name"]
                            .as_str()
                            .filter(|n| !n.is_empty())
                            .map(|n| n.to_string()),
                        x["email"].as_str()?.to_string(),
                    ))
                })
                .collect::<Option<Vec<_>>>()
                .ok_or(())
        })
        .unwrap_or(Ok(vec![]))
}

fn too_large() -> Value {
    json!({"type": "tooLarge", "description": "message exceeds the 10 MB limit"})
}

/// Text of the listed body parts. Every listed part counts toward `total` as it is appended, duplicates
/// included: a body value listed many times must be refused before it is expanded in memory.
fn body_text(
    o: &Map<String, Value>,
    key: &str,
    total: &mut usize,
) -> Result<Option<String>, Value> {
    let Some(parts) = o.get(key).and_then(Value::as_array) else {
        return Ok(None);
    };
    if parts.len() > MAX_ATTACHMENTS {
        return Err(too_large());
    }
    let vals = o.get("bodyValues").ok_or_else(|| invalid(key))?;
    let mut out = String::new();
    for (i, p) in parts.iter().enumerate() {
        let t = vals[p["partId"].as_str().unwrap_or("")]["value"]
            .as_str()
            .ok_or_else(|| invalid(key))?;
        *total += t.len() + 1;
        if *total > MAX_MESSAGE {
            return Err(too_large());
        }
        if i > 0 {
            out.push('\n');
        }
        out.push_str(t);
    }
    Ok(Some(out))
}

/// Build an RFC 5322 message from a JMAP Email create object and store it as a draft.
pub fn create_draft(s: &Store, acct: u32, o: &Value) -> Result<Value, Value> {
    let o = o.as_object().ok_or_else(|| invalid("*"))?;
    if let Some(k) = o.keys().find(|k| !DRAFT_PROPS.contains(&k.as_str())) {
        return Err(invalid(k)); // ponytail: no bodyStructure or header:* on create
    }
    let boxes: Vec<u64> = o
        .get("mailboxIds")
        .and_then(Value::as_object)
        .map(|m| {
            m.iter()
                .filter(|(_, v)| *v == &json!(true))
                .filter_map(|(k, _)| parse_id('m', k))
                .collect()
        })
        .unwrap_or_default();
    // ponytail: one mailbox per new email; multi-mailbox create when a client needs it.
    let known = s
        .mailboxes(acct)
        .map_err(|_| json!({"type": "serverFail"}))?;
    let [mailbox] = boxes[..] else {
        return Err(invalid("mailboxIds"));
    };
    if !known.iter().any(|m| m.id == mailbox) {
        return Err(invalid("mailboxIds"));
    }
    let date = |key: &str| -> Result<i64, Value> {
        match o.get(key) {
            None => Ok(now()),
            Some(v) => v
                .as_str()
                .and_then(crate::jmap_mail::parse_rfc3339)
                .filter(|t| *t >= 0)
                .ok_or_else(|| invalid(key)),
        }
    };
    let (sent_at, received_at) = (date("sentAt")?, date("receivedAt")?);
    let from =
        addrs(&o.get("from").cloned().unwrap_or(Value::Null)).map_err(|_| invalid("from"))?;
    let domain = o
        .get("from")
        .and_then(|f| f[0]["email"].as_str())
        .and_then(|e| e.split_once('@'))
        .map(|(_, d)| d.to_string())
        .unwrap_or_else(|| "localhost".into());
    let mut b = MessageBuilder::new()
        .message_id(match o.get("messageId") {
            Some(v) => v
                .as_array()
                .and_then(|a| a.first())
                .and_then(Value::as_str)
                .filter(|s| valid_msgid(s))
                .ok_or_else(|| invalid("messageId"))?
                .to_string(),
            None => format!(
                "{}@{domain}",
                crate::store::random_hex(12).map_err(|_| json!({"type": "serverFail"}))?
            ),
        })
        .date(sent_at as u64)
        .subject(
            o.get("subject")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        );
    for (key, set) in [
        ("from", 0),
        ("to", 1),
        ("cc", 2),
        ("bcc", 3),
        ("replyTo", 4),
        ("sender", 5),
    ] {
        let l = addrs(&o.get(key).cloned().unwrap_or(Value::Null)).map_err(|_| invalid(key))?;
        if l.is_empty() {
            continue;
        }
        b = match set {
            0 => b.from(Address::new_list(l)),
            1 => b.to(Address::new_list(l)),
            2 => b.cc(Address::new_list(l)),
            3 => b.bcc(Address::new_list(l)),
            4 => b.reply_to(Address::new_list(l)),
            _ => b.sender(Address::new_list(l)),
        };
    }
    let _ = from;
    for (key, set) in [("inReplyTo", true), ("references", false)] {
        if let Some(l) = o.get(key).and_then(Value::as_array) {
            let ids: Vec<String> = l
                .iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect();
            b = if set {
                b.in_reply_to(ids)
            } else {
                b.references(ids)
            };
        }
    }
    // Cap the message as it is assembled: the same blob listed many times must not multiply into memory or disk.
    let mut total = 0usize;
    if let Some(t) = body_text(o, "textBody", &mut total)? {
        b = b.text_body(t);
    }
    if let Some(h) = body_text(o, "htmlBody", &mut total)? {
        b = b.html_body(h);
    }
    let atts = o
        .get("attachments")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    if atts.len() > MAX_ATTACHMENTS {
        return Err(too_large());
    }
    for a in atts {
        let blob = a["blobId"].as_str().ok_or_else(|| invalid("attachments"))?;
        let (bytes, stored) = load_blob(s, acct, blob)
            .ok()
            .flatten()
            .ok_or_else(|| json!({"type": "blobNotFound", "notFound": [blob]}))?;
        total += bytes.len();
        if total > MAX_MESSAGE {
            return Err(too_large()); // peak memory stays under the cap plus one blob
        }
        let ty = a["type"].as_str().map(String::from).unwrap_or(stored);
        b = match (a["disposition"].as_str(), a["cid"].as_str()) {
            (Some("inline"), Some(cid)) => b.inline(ty, cid.to_string(), bytes),
            _ => b.attachment(
                ty,
                a["name"].as_str().unwrap_or("attachment").to_string(),
                bytes,
            ),
        };
    }
    let raw = b
        .write_to_vec()
        .map_err(|_| json!({"type": "serverFail"}))?;
    let kws: Vec<String> = match o.get("keywords").and_then(Value::as_object) {
        Some(k) => k
            .iter()
            .filter(|(_, v)| *v == &json!(true))
            .map(|(k, _)| k.to_lowercase())
            .collect(),
        None => vec!["$draft".into()],
    };
    let eid = mail::deliver(
        s,
        mail::Delivery {
            acct,
            raw: &raw,
            mailbox_ids: vec![mailbox],
            received_at,
            spam_score: None,
            keywords: kws,
            new_mail: false,
            dedupe: None,
        },
    )
    .map_err(|e| json!({"type": "serverFail", "description": e.to_string()}))?
    .ok_or_else(|| json!({"type": "serverFail"}))?;
    let m = mail::email(s, acct, eid)
        .ok()
        .flatten()
        .ok_or_else(|| json!({"type": "serverFail"}))?;
    Ok(
        json!({"id": id('e', eid), "blobId": m.blob_id, "threadId": id('t', m.thread_id), "size": m.size}),
    )
}

// ---- Postmark payload ----

pub struct Prepared {
    pub payload: Value,
    pub rcpts: Vec<String>,
}

fn quoted(name: Option<&str>, email: &str) -> String {
    match name.filter(|n| !n.is_empty()) {
        Some(n) => format!(
            "\"{}\" <{email}>",
            n.replace('\\', "\\\\").replace('"', "\\\"")
        ),
        None => email.to_string(),
    }
}

/// Convert a stored message into Postmark's JSON send format. Errors are JMAP EmailSubmission error types.
pub fn build_payload(
    raw: &[u8],
    identity: &str,
    envelope: Option<Vec<String>>,
) -> Result<Prepared, (&'static str, String)> {
    let err = |t: &'static str, m: &str| (t, m.to_string());
    if raw.len() > MAX_MESSAGE {
        return Err(err(
            "invalidEmail",
            "message exceeds Postmark's 10 MB limit",
        ));
    }
    let msg = MessageParser::default()
        .parse(raw)
        .ok_or_else(|| err("invalidEmail", "unparseable message"))?;
    let from = msg
        .from()
        .and_then(|a| a.first())
        .ok_or_else(|| err("invalidEmail", "From is required"))?;
    let from_email = from
        .address()
        .ok_or_else(|| err("invalidEmail", "From has no address"))?;
    if !from_email.eq_ignore_ascii_case(identity) {
        return Err(err("forbiddenFrom", "From does not match the identity"));
    }
    let subject = msg.subject().unwrap_or_default();
    if subject.chars().count() > MAX_SUBJECT {
        return Err(err("invalidEmail", "subject exceeds 2000 characters"));
    }
    let list = |a: Option<mail_parser::AddressList>| -> Vec<(Option<String>, String)> {
        a.map(|a| {
            a.mailboxes()
                .filter_map(|m| Some((m.name().map(String::from), m.address()?.to_string())))
                .collect()
        })
        .unwrap_or_default()
    };
    let (to, cc, bcc) = (list(msg.to()), list(msg.cc()), list(msg.bcc()));
    let mut rcpts: Vec<String> = match envelope {
        Some(e) => e,
        None => to
            .iter()
            .chain(&cc)
            .chain(&bcc)
            .map(|(_, e)| e.clone())
            .collect(),
    }
    .into_iter()
    .map(|e| e.to_lowercase())
    .collect();
    rcpts.dedup();
    rcpts.sort();
    rcpts.dedup();
    if rcpts.is_empty() {
        return Err(err("noRecipients", "no recipients"));
    }
    if rcpts.len() > MAX_RECIPIENTS {
        return Err(err(
            "tooManyRecipients",
            "Postmark allows 50 recipients per message",
        ));
    }
    let keep = |l: &[(Option<String>, String)]| {
        l.iter()
            .filter(|(_, e)| rcpts.contains(&e.to_lowercase()))
            .map(|(n, e)| quoted(n.as_deref(), e))
            .collect::<Vec<_>>()
    };
    let (to_f, cc_f) = (keep(&to), keep(&cc));
    let listed: Vec<String> = to
        .iter()
        .chain(&cc)
        .map(|(_, e)| e.to_lowercase())
        .collect();
    let bcc_f: Vec<&String> = rcpts.iter().filter(|r| !listed.contains(r)).collect();
    if to_f.is_empty() {
        // Postmark requires To; promoting a Cc/Bcc would reveal that address to the others.
        return Err(err(
            "invalidEmail",
            "Postmark requires at least one To recipient",
        ));
    }
    let join_text = |f: &dyn Fn(&mail_parser::MessagePart) -> bool| {
        let v: Vec<String> = msg
            .parts()
            .filter(|p| !p.is_multipart() && f(p))
            .filter_map(|p| p.text().map(|t| t.into_owned()))
            .collect();
        (!v.is_empty()).then(|| v.join("\n"))
    };
    let (text, html) = (
        join_text(&|p| p.in_text_body()),
        join_text(&|p| p.in_html_body()),
    );
    let attachments: Vec<Value> = msg
        .parts()
        .filter(|p| !p.is_multipart() && !p.in_text_body() && !p.in_html_body())
        .map(|p| {
            let ty = p.content_type().map(|c| {
                let base = format!("{}/{}", c.ctype(), c.subtype().unwrap_or("octet-stream"));
                // A calendar part is only recognised as an invitation by mail clients with its method, so that one parameter is kept.
                match (base.as_str(), c.attribute("method")) {
                    ("text/calendar", Some(m)) if m.bytes().all(|b| b.is_ascii_alphabetic()) => format!("{base}; method={}; charset=UTF-8", m.to_uppercase()),
                    _ => base,
                }
            }).unwrap_or_else(|| "application/octet-stream".into());
            let mut a = json!({"Name": p.attachment_name().unwrap_or("attachment"), "Content": B64.encode(p.decoded()), "ContentType": ty});
            if let Some(cid) = p.content_id() {
                a["ContentID"] = json!(format!("cid:{cid}"));
            }
            a
        })
        .collect();
    let mut headers = vec![];
    for (name, l) in [
        ("In-Reply-To", msg.in_reply_to()),
        ("References", msg.references()),
    ] {
        if let Some(l) = l {
            headers.push(json!({"Name": name, "Value": l.iter().map(|i| format!("<{i}>")).collect::<Vec<_>>().join(" ")}));
        }
    }
    let mut p = json!({"From": quoted(from.name(), from_email), "To": to_f.join(", "), "Subject": subject, "MessageStream": "outbound"});
    for (k, v) in [
        ("Cc", cc_f.join(", ")),
        (
            "Bcc",
            bcc_f
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(", "),
        ),
    ] {
        if !v.is_empty() {
            p[k] = json!(v);
        }
    }
    if let Some(t) = text {
        p["TextBody"] = json!(t);
    }
    if let Some(h) = html {
        p["HtmlBody"] = json!(h);
    }
    if text_is_empty(&p) {
        p["TextBody"] = json!(" "); // Postmark rejects a message with no body
    }
    if let Some(r) = msg
        .reply_to()
        .and_then(|a| a.first())
        .and_then(|m| m.address())
    {
        p["ReplyTo"] = json!(r);
    }
    if !headers.is_empty() {
        p["Headers"] = json!(headers);
    }
    if !attachments.is_empty() {
        p["Attachments"] = json!(attachments);
    }
    Ok(Prepared { payload: p, rcpts })
}

fn text_is_empty(p: &Value) -> bool {
    p.get("TextBody").is_none() && p.get("HtmlBody").is_none()
}

// ---- EmailSubmission methods ----

fn sub_json(r: &rusqlite::Row) -> rusqlite::Result<Value> {
    let rcpts: Vec<String> =
        serde_json::from_str(&r.get::<_, String>("rcpts")?).unwrap_or_default();
    let delivery: Value =
        serde_json::from_str(&r.get::<_, String>("delivery")?).unwrap_or(Value::Null);
    Ok(json!({
        "id": id('s', r.get::<_, i64>("id")? as u64), "identityId": crate::directory::identity_id(&r.get::<_, String>("from_email")?), "emailId": id('e', r.get::<_, i64>("email_id")? as u64),
        "threadId": id('t', r.get::<_, i64>("thread_id")? as u64),
        "envelope": {"mailFrom": {"email": r.get::<_, String>("from_email")?, "parameters": null}, "rcptTo": rcpts.iter().map(|e| json!({"email": e, "parameters": null})).collect::<Vec<_>>()},
        "sendAt": rfc3339(r.get("send_at")?), "undoStatus": r.get::<_, String>("undo_status")?, "deliveryStatus": delivery,
        "dsnBlobIds": [], "mdnBlobIds": []
    }))
}

pub fn submission_get(s: &Store, acct: u32, args: &Value) -> M {
    let wanted: Option<Vec<String>> = args["ids"].as_array().map(|a| {
        a.iter()
            .filter_map(|v| v.as_str().map(String::from))
            .collect()
    });
    let all: Vec<Value> = s.read(|c| {
        let mut st = c.prepare(
            "SELECT * FROM submissions WHERE account_id=? AND status<>'gone' ORDER BY id",
        )?;
        let r = st.query_map([acct], sub_json)?;
        Ok(r.collect::<std::result::Result<_, _>>()?)
    })?;
    let (list, not_found): (Vec<Value>, Vec<Value>) = match wanted {
        None => (all, vec![]),
        Some(w) => {
            let mut list = vec![];
            let mut nf = vec![];
            for i in w {
                match all.iter().find(|v| v["id"] == i.as_str()) {
                    Some(v) => list.push(v.clone()),
                    None => nf.push(json!(i)),
                }
            }
            (list, nf)
        }
    };
    let p: Option<Vec<String>> = args["properties"].as_array().map(|a| {
        a.iter()
            .filter_map(|v| v.as_str().map(String::from))
            .collect()
    });
    let list: Vec<Value> = list
        .into_iter()
        .map(|mut v| {
            if let (Some(p), Some(o)) = (&p, v.as_object_mut()) {
                o.retain(|k, _| k == "id" || p.contains(k));
            }
            v
        })
        .collect();
    Ok(
        json!({"accountId": args["accountId"], "state": s.state(acct, TY_SUBM)?.to_string(), "list": list, "notFound": not_found}),
    )
}

/// One EmailSubmission filter node as SQL: conditions (identityIds, emailIds, threadIds, undoStatus, before,
/// after) or an AND/OR/NOT operator over nodes. Values always travel as parameters.
fn sub_filter(
    f: &Value,
    p: &mut Vec<rusqlite::types::Value>,
    idents: &[(String, String)],
) -> Result<String, MErr> {
    use rusqlite::types::Value as Sql;
    let bad = |m: &str| MErr("invalidArguments", m.into());
    let o = f
        .as_object()
        .ok_or_else(|| bad("filter must be an object"))?;
    if let Some(op) = o.get("operator") {
        let parts = o["conditions"]
            .as_array()
            .ok_or_else(|| bad("conditions"))?
            .iter()
            .map(|c| sub_filter(c, p, idents))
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
    let mut conds: Vec<String> = vec![];
    for (k, v) in o {
        let ids = |prefix: char| -> Result<Vec<i64>, MErr> {
            let a = v
                .as_array()
                .filter(|a| a.len() <= MAX_OBJECTS)
                .ok_or_else(|| bad("expected an array of ids"))?;
            Ok(a.iter()
                .filter_map(|x| x.as_str().and_then(|s| parse_id(prefix, s)))
                .map(|n| n as i64)
                .collect())
        };
        match k.as_str() {
            "undoStatus" => {
                p.push(Sql::Text(v.as_str().unwrap_or("").to_string()));
                conds.push("undo_status = ?".into());
            }
            "emailIds" | "threadIds" => {
                let (col, list) = if k == "emailIds" {
                    ("email_id", ids('e')?)
                } else {
                    ("thread_id", ids('t')?)
                };
                conds.push(if list.is_empty() {
                    "0".into()
                } else {
                    format!("{col} IN ({})", vec!["?"; list.len()].join(","))
                });
                p.extend(list.into_iter().map(Sql::Integer));
            }
            "identityIds" => {
                let emails: Vec<String> = v
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|i| {
                        idents
                            .iter()
                            .find(|(id, _)| Some(id.as_str()) == i.as_str())
                            .map(|(_, e)| e.clone())
                    })
                    .collect();
                conds.push(if emails.is_empty() {
                    "0".into()
                } else {
                    format!("from_email IN ({})", vec!["?"; emails.len()].join(","))
                });
                p.extend(emails.into_iter().map(Sql::Text));
            }
            "before" | "after" => {
                p.push(Sql::Integer(
                    crate::jmap_mail::parse_rfc3339(v.as_str().unwrap_or(""))
                        .ok_or_else(|| bad("date"))?,
                ));
                conds.push(format!(
                    "send_at {} ?",
                    if k == "after" { ">=" } else { "<" }
                ));
            }
            _ => return Err(MErr("unsupportedFilter", format!("unsupported filter {k}"))),
        }
    }
    Ok(if conds.is_empty() {
        "1".into()
    } else {
        format!("({})", conds.join(" AND "))
    })
}

/// EmailSubmission/query.
pub fn submission_query(s: &Store, acct: u32, args: &Value) -> M {
    use rusqlite::{params_from_iter, types::Value as Sql};
    let mut p = vec![Sql::Integer(acct as i64)];
    let filt = match &args["filter"] {
        Value::Null => "1".to_string(),
        f => sub_filter(f, &mut p, &s.identities(acct)?)?,
    };
    let w = format!("account_id = ? AND status <> 'gone' AND {filt}");
    let col = match args["sort"][0]["property"].as_str() {
        None | Some("sentAt") => "send_at",
        Some("emailId") => "email_id",
        Some("threadId") => "thread_id",
        _ => return Err(MErr("unsupportedSort", "unsupported sort property".into())),
    };
    let d = if args["sort"][0]["isAscending"].as_bool().unwrap_or(false) {
        "ASC"
    } else {
        "DESC"
    };
    let (pos, limit) = (
        args["position"].as_i64().unwrap_or(0).max(0),
        args["limit"]
            .as_u64()
            .unwrap_or(MAX_OBJECTS as u64)
            .min(MAX_OBJECTS as u64),
    );
    let (ids, total): (Vec<u64>, i64) = s.read(|c| {
        let total = c.query_row(
            &format!("SELECT COUNT(*) FROM submissions WHERE {w}"),
            params_from_iter(p.iter()),
            |r| r.get(0),
        )?;
        let mut q = p.clone();
        q.extend([Sql::Integer(limit as i64), Sql::Integer(pos)]);
        let mut st = c.prepare(&format!(
            "SELECT id FROM submissions WHERE {w} ORDER BY {col} {d}, id {d} LIMIT ? OFFSET ?"
        ))?;
        let rows = st.query_map(params_from_iter(q.iter()), |r| {
            Ok(r.get::<_, i64>(0)? as u64)
        })?;
        Ok((rows.collect::<std::result::Result<_, _>>()?, total))
    })?;
    let mut out = json!({"accountId": args["accountId"], "queryState": s.state(acct, TY_SUBM)?.to_string(), "canCalculateChanges": false, "position": pos, "ids": ids.into_iter().map(|i| id('s', i)).collect::<Vec<_>>()});
    if args["calculateTotal"].as_bool().unwrap_or(false) {
        out["total"] = json!(total);
    }
    Ok(out)
}

pub fn submission_changes(s: &Store, acct: u32, args: &Value) -> M {
    changes(s, acct, TY_SUBM, 's', args)
}

/// `delegate`: the user sending on behalf of this account (who, and their own address for the Sender header); they may only send as the account's own address.
pub(crate) fn create_submission(
    s: &Store,
    acct: u32,
    o: &Value,
    delegate: Option<(u32, &str)>,
) -> Result<(Value, u64), Value> {
    let fail = |t: &str| json!({"type": t});
    let o = o.as_object().ok_or_else(|| invalid("*"))?;
    // The identity is a sending address of this account: its own, or an alias that delivers to it.
    let own = s
        .account_row(acct)
        .map_err(|_| fail("serverFail"))?
        .map(|r| r.email);
    let identity = s
        .identities(acct)
        .map_err(|_| fail("serverFail"))?
        .into_iter()
        .filter(|(_, e)| delegate.is_none() || Some(e) == own.as_ref())
        .find(|(id, _)| Some(id.as_str()) == o.get("identityId").and_then(Value::as_str))
        .ok_or_else(|| invalid("identityId"))?;
    let account_email = identity.1.as_str();
    let eid = o
        .get("emailId")
        .and_then(Value::as_str)
        .and_then(|e| parse_id('e', e))
        .ok_or_else(|| invalid("emailId"))?;
    let m = mail::email(s, acct, eid).ok().flatten().ok_or_else(|| json!({"type": "invalidProperties", "properties": ["emailId"], "description": "no such email"}))?;
    let raw = s
        .blob(&m.blob_id)
        .ok()
        .flatten()
        .ok_or_else(|| fail("serverFail"))?;
    let envelope = o.get("envelope").filter(|e| !e.is_null());
    if let Some(from) = envelope.and_then(|e| e["mailFrom"]["email"].as_str()) {
        if !from.eq_ignore_ascii_case(account_email) {
            return Err(
                json!({"type": "forbiddenFrom", "description": "envelope sender does not match the identity"}),
            );
        }
    }
    let rcpt_override = envelope.map(|e| {
        e["rcptTo"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|r| r["email"].as_str().map(String::from))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default()
    });
    let prepared = build_payload(&raw, account_email, rcpt_override)
        .map_err(|(t, d)| json!({"type": t, "description": d}))?;
    let t = now();
    let new_id = enqueue(
        s,
        acct,
        eid,
        m.thread_id,
        account_email,
        &prepared,
        delegate,
    )
    .map_err(|_| fail("serverFail"))?;
    Ok((
        json!({"id": id('s', new_id), "undoStatus": "pending", "sendAt": rfc3339(t), "threadId": id('t', m.thread_id)}),
        eid,
    ))
}

/// Queue a submission row for the send worker.
/// `delegate` is written in the same transaction, so the send worker can never see the message without knowing who really sent it.
fn enqueue(
    s: &Store,
    acct: u32,
    eid: u64,
    thread_id: u64,
    from: &str,
    prepared: &Prepared,
    delegate: Option<(u32, &str)>,
) -> StoreResult<u64> {
    let delivery: Map<String, Value> = prepared
        .rcpts
        .iter()
        .map(|r| {
            (
                r.clone(),
                json!({"smtpReply": "", "delivered": "queued", "displayed": "unknown"}),
            )
        })
        .collect();
    let t = now();
    let queued = s.txn(|t_| {
        let n = t_.next_id(acct, TY_SUBM)?;
        t_.tx.execute(
            "INSERT INTO submissions (account_id, id, email_id, thread_id, from_email, rcpts, status, undo_status, next_try, send_at, delivery) VALUES (?,?,?,?,?,?,'pending','pending',?,?,?)",
            params![acct, n as i64, eid as i64, thread_id as i64, from, json!(prepared.rcpts).to_string(), t, t, Value::Object(delivery).to_string()],
        )?;
        t_.change(acct, TY_SUBM, n, Kind::Created);
        if let Some((who, sender)) = delegate {
            t_.tx.execute("INSERT INTO submission_senders VALUES (?,?,?,?)", params![acct, n as i64, who, sender])?;
        }
        Ok(n)
    })?;
    crate::events::mail(s, None, Some(acct), "out_queued", "");
    Ok(queued)
}

/// Queue a server-generated message (Sieve vacation or redirect) from the account's own address to one recipient.
/// It passes the same checks as a user send and is kept in Sent like one.
pub fn queue_auto(s: &Store, acct: u32, raw: &[u8], from: &str, to: &str) -> StoreResult<()> {
    queue_many(s, acct, raw, from, &[to.to_string()])
}

/// The same for one message addressed to several people (an invitation to all its attendees).
pub fn queue_many(s: &Store, acct: u32, raw: &[u8], from: &str, to: &[String]) -> StoreResult<()> {
    queue_many_id(s, acct, raw, from, to).map(|_| ())
}

/// `queue_many` that also returns the submission id (the SMTP listener reports it and logs it).
pub fn queue_many_id(
    s: &Store,
    acct: u32,
    raw: &[u8],
    from: &str,
    to: &[String],
) -> StoreResult<u64> {
    let prepared = build_payload(raw, from, Some(to.to_vec())).map_err(|(_, m)| m)?;
    let sent = s.mailbox_by_role(acct, "sent")?.ok_or("no Sent mailbox")?;
    let eid = mail::deliver(
        s,
        mail::Delivery {
            acct,
            raw,
            mailbox_ids: vec![sent.id],
            received_at: now(),
            spam_score: None,
            keywords: vec!["$seen".into()],
            new_mail: false,
            dedupe: None,
        },
    )?
    .ok_or("not stored")?;
    let m = mail::email(s, acct, eid)?.ok_or("stored message vanished")?;
    enqueue(s, acct, eid, m.thread_id, from, &prepared, None)
}

pub fn submission_set(s: &Store, acct: u32, args: &Value) -> M {
    let old = s.state(acct, TY_SUBM)?;
    if let Some(i) = args["ifInState"].as_str() {
        if i != old.to_string() {
            return Err(MErr("stateMismatch", "state mismatch".into()));
        }
    }
    let (mut created, mut not_created, mut email_of) = (Map::new(), Map::new(), HashMap::new());
    for (cid, o) in args["create"].as_object().into_iter().flatten() {
        match create_submission(s, acct, o, None) {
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
        .filter_map(|v| v.as_str())
    {
        let n = parse_id('s', raw);
        let cancelled = s.txn(|t| {
            let Some(n) = n else { return Ok(false) };
            let mut k = t.tx.execute(
                "DELETE FROM submissions WHERE account_id=? AND id=? AND status='pending'",
                params![acct, n as i64],
            )?;
            if k == 0 {
                // ponytail: a sent or failed submission is hidden ('gone'), not deleted: its Postmark message id still has to match a later bounce.
                k = t.tx.execute(
                    "UPDATE submissions SET status='gone' WHERE account_id=? AND id=? AND status IN ('sent','failed')",
                    params![acct, n as i64],
                )?;
            }
            if k > 0 {
                t.change(acct, TY_SUBM, n, Kind::Destroyed);
            }
            Ok(k > 0)
        })?;
        if cancelled {
            destroyed.push(raw.to_string());
        } else {
            not_destroyed.insert(raw.to_string(), json!({"type": "cannotUnsendSubmission"}));
        }
    }
    // onSuccess*: treated as success once the submission is queued (ponytail: Postmark failures later leave the email where it was moved).
    let resolve = |k: &str| email_of.get(k).cloned().unwrap_or_else(|| k.to_string());
    let mut implicit = vec![];
    let mut set_args = json!({"accountId": args["accountId"]});
    let updates: Map<String, Value> = args["onSuccessUpdateEmail"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(k, _)| email_of.contains_key(*k))
        .map(|(k, v)| (resolve(k), v.clone()))
        .collect();
    let destroys: Vec<Value> = args["onSuccessDestroyEmail"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str())
        .filter(|k| email_of.contains_key(*k))
        .map(|k| json!(resolve(k)))
        .collect();
    if !updates.is_empty() || !destroys.is_empty() {
        set_args["update"] = Value::Object(updates);
        set_args["destroy"] = Value::Array(destroys);
        implicit.push(match email_set(s, acct, &set_args) {
            Ok(v) => json!(["Email/set", v]),
            Err(MErr(t, d)) => json!(["error", {"type": t, "description": d}]),
        });
    }
    let mut out = json!({"accountId": args["accountId"], "oldState": old.to_string(), "newState": s.state(acct, TY_SUBM)?.to_string(),
        "created": if created.is_empty() { Value::Null } else { Value::Object(created) }, "updated": null, "destroyed": destroyed,
        "notCreated": not_created, "notUpdated": {}, "notDestroyed": not_destroyed});
    if !implicit.is_empty() {
        out["__implicit"] = json!(implicit);
    }
    Ok(out)
}

// ---- Postmark client and worker ----

/// Sends through Postmark with the server token of the From address's domain, read from the vault at send time.
pub struct Postmark {
    pub http: reqwest::Client,
    pub base: String,
    pub vault: crate::secrets::Vault,
}

pub enum Outcome {
    Sent(String),
    Retry(String),
    Failed(String),
}

impl Postmark {
    pub fn new(base: &str, vault: crate::secrets::Vault) -> Postmark {
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .expect("http client");
        Postmark {
            http,
            base: base.trim_end_matches('/').into(),
            vault,
        }
    }

    async fn send(&self, token: &str, payload: &Value) -> Outcome {
        let res = self
            .http
            .post(format!("{}/email", self.base))
            .header("X-Postmark-Server-Token", token)
            .header("Accept", "application/json")
            .json(payload)
            .send()
            .await;
        let res = match res {
            Ok(r) => r,
            Err(e) => return Outcome::Retry(format!("network: {e}")),
        };
        let status = res.status();
        let body: Value = res.json().await.unwrap_or(Value::Null);
        let msg = body["Message"].as_str().unwrap_or("").to_string();
        if status.is_success() && body["ErrorCode"] == 0 {
            return Outcome::Sent(body["MessageID"].as_str().unwrap_or("").to_string());
        }
        // 429 and 5xx (including ErrorCode 100/101) are transient; everything else is a permanent refusal.
        if status.as_u16() == 429 || status.is_server_error() {
            Outcome::Retry(format!("Postmark {status}: {msg}"))
        } else {
            Outcome::Failed(format!("Postmark error {}: {msg}", body["ErrorCode"]))
        }
    }
}

struct Due {
    acct: u32,
    id: u64,
    from: String,
    email_id: u64,
    attempts: i64,
    rcpts: Vec<String>,
}

/// Send every submission due at `now`. Returns how many were attempted.
pub async fn send_due(s: &std::sync::Arc<Store>, pm: &Postmark, now: i64) -> usize {
    let store = s.clone();
    let due: Vec<Due> = tokio::task::spawn_blocking(move || {
        store
            .read(|c| {
                let mut st = c.prepare("SELECT account_id, id, from_email, email_id, attempts, rcpts FROM submissions WHERE status='pending' AND next_try<=? ORDER BY next_try LIMIT 20")?;
                let r = st.query_map([now], |r| Ok(Due { acct: r.get(0)?, id: r.get::<_, i64>(1)? as u64, from: r.get(2)?, email_id: r.get::<_, i64>(3)? as u64, attempts: r.get(4)?, rcpts: serde_json::from_str(&r.get::<_, String>(5)?).unwrap_or_default() }))?;
                Ok(r.collect::<std::result::Result<Vec<_>, _>>()?)
            })
            .unwrap_or_default()
    })
    .await
    .unwrap_or_default();
    let n = due.len();
    for d in due {
        let (store, vault) = (s.clone(), pm.vault.clone());
        let prep = tokio::task::spawn_blocking(move || -> Result<(Prepared, Option<String>), String> {
            // Authority is re-checked at send time: the account may have been disabled, or the alias removed, since queueing.
            if !store.account_row(d.acct).map_err(|e| e.to_string())?.is_some_and(|r| r.enabled) {
                return Err("the account is disabled".to_string());
            }
            if !store.sendable(d.acct).map_err(|e| e.to_string())?.iter().any(|e| e.eq_ignore_ascii_case(&d.from)) {
                return Err("the sender address is no longer allowed for this account".to_string());
            }
            let m = mail::email(&store, d.acct, d.email_id).map_err(|e| e.to_string())?.ok_or("email was deleted")?;
            let raw = store.blob(&m.blob_id).map_err(|e| e.to_string())?.ok_or("blob missing")?;
            let mut prepared = build_payload(&raw, &d.from, Some(d.rcpts.clone())).map_err(|(_, m)| m)?;
            // Sent for someone else: the right is checked again now (it may have been withdrawn while the message waited), and the message says who really sent it.
            let by: Option<(u32, String)> = store.read(|c| Ok(c.query_row("SELECT delegate, sender FROM submission_senders WHERE account_id=? AND submission_id=?", params![d.acct, d.id as i64], |r| Ok((r.get(0)?, r.get(1)?))).optional()?)).map_err(|e| e.to_string())?;
            if let Some((who, sender)) = by {
                if !store.may_submit(who, d.acct, &m.mailbox_ids).map_err(|e| e.to_string())? {
                    return Err("the right to send for this account was withdrawn".to_string());
                }
                let h = prepared.payload["Headers"].as_array().cloned().unwrap_or_default();
                prepared.payload["Headers"] = json!(h.into_iter().chain([json!({"Name": "Sender", "Value": sender})]).collect::<Vec<_>>());
            }
            // The From domain's own Postmark server. None until setup has created it and verified the domain.
            let domain = d.from.rsplit_once('@').map_or("", |(_, d)| d).to_lowercase();
            let token = if crate::wizard::sending_blocked(&store, &domain) { None } else { vault.get(&store, &crate::wizard::server_token_name(&domain)).ok().flatten() };
            Ok((prepared, token))
        })
        .await
        .unwrap_or_else(|e| Err(e.to_string()));
        let outcome = match prep {
            Ok((p, Some(token))) => pm.send(&token, &p.payload).await,
            Ok((_, None)) => {
                // Not an attempt and not a failure: it goes out on its own once the domain is set up.
                let (store, sid, acct) = (s.clone(), d.id, d.acct);
                let _ = tokio::task::spawn_blocking(move || store.read(|c| Ok(c.execute("UPDATE submissions SET next_try=?, error='this domain is not set up for sending yet' WHERE account_id=? AND id=?", params![now + 60, acct, sid as i64])?))).await;
                continue;
            }
            Err(m) => Outcome::Failed(m),
        };
        let store = s.clone();
        let (acct, sid, attempts) = (d.acct, d.id, d.attempts);
        if let Err(e) =
            tokio::task::spawn_blocking(move || record(&store, acct, sid, attempts, outcome, now))
                .await
                .unwrap_or_else(|e| Err(e.to_string().into()))
        {
            tracing::error!("recording submission outcome: {e}");
        }
    }
    n
}

fn record(
    s: &Store,
    acct: u32,
    sid: u64,
    attempts: i64,
    outcome: Outcome,
    now: i64,
) -> StoreResult<()> {
    let attempts = attempts + 1;
    let mut dsn: Option<String> = None;
    s.txn(|t| {
        let delivery_of = |t: &mut Txn, reply: &str, delivered: &str| -> StoreResult<()> {
            let cur: String = t.tx.query_row("SELECT delivery FROM submissions WHERE account_id=? AND id=?", params![acct, sid as i64], |r| r.get(0))?;
            let mut d: Map<String, Value> = serde_json::from_str(&cur).unwrap_or_default();
            for v in d.values_mut() {
                *v = json!({"smtpReply": reply, "delivered": delivered, "displayed": "unknown"});
            }
            t.tx.execute("UPDATE submissions SET delivery=? WHERE account_id=? AND id=?", params![Value::Object(d).to_string(), acct, sid as i64])?;
            Ok(())
        };
        match &outcome {
            Outcome::Sent(mid) => {
                t.tx.execute("UPDATE submissions SET status='sent', undo_status='final', attempts=?, pm_message_id=?, error=NULL WHERE account_id=? AND id=?", params![attempts, mid, acct, sid as i64])?;
                delivery_of(t, "250 2.0.0 queued by Postmark", "queued")?;
            }
            Outcome::Retry(msg) if (attempts as usize) < BACKOFF.len() => {
                t.tx.execute("UPDATE submissions SET attempts=?, next_try=?, error=? WHERE account_id=? AND id=?", params![attempts, now + BACKOFF[attempts as usize - 1], msg, acct, sid as i64])?;
            }
            Outcome::Retry(msg) | Outcome::Failed(msg) => {
                t.tx.execute("UPDATE submissions SET status='failed', undo_status='final', attempts=?, error=? WHERE account_id=? AND id=?", params![attempts, msg, acct, sid as i64])?;
                delivery_of(t, msg, "no")?;
                dsn = Some(msg.clone());
            }
        }
        t.change(acct, TY_SUBM, sid, Kind::Updated);
        Ok(())
    })?;
    if matches!(outcome, Outcome::Sent(_)) {
        crate::events::mail(s, None, Some(acct), "out_sent", "");
    }
    if let Some(reason) = dsn {
        crate::events::mail(s, None, Some(acct), "out_failed", &reason);
        send_failure_notice(s, acct, sid, &format!("fail-{sid}"), &reason)?;
    }
    Ok(())
}

/// Put a "could not be delivered" message in the sender's Inbox (F11).
fn send_failure_notice(
    s: &Store,
    acct: u32,
    sid: u64,
    dedupe: &str,
    reason: &str,
) -> StoreResult<()> {
    let (email, rcpts, subject): (String, String, String) = s.read(|c| {
        Ok(c.query_row(
            "SELECT a.email, sub.rcpts, COALESCE(e.subject, '') FROM submissions sub JOIN accounts a ON a.id=sub.account_id LEFT JOIN emails e ON e.account_id=sub.account_id AND e.id=sub.email_id WHERE sub.account_id=? AND sub.id=?",
            params![acct, sid as i64],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?)
    })?;
    let domain = email
        .split_once('@')
        .map(|(_, d)| d.to_string())
        .unwrap_or_else(|| "localhost".into());
    let to: Vec<String> = serde_json::from_str(&rcpts).unwrap_or_default();
    let raw = MessageBuilder::new()
        .from((
            "Mail Delivery System".to_string(),
            format!("mailer-daemon@{domain}"),
        ))
        .to(email.clone())
        .subject(format!("Undeliverable: {subject}"))
        .message_id(format!(
            "dsn-{}@{domain}",
            hex(&hash(&[dedupe, &email])[..8])
        ))
        .date(now() as u64)
        .text_body(format!(
            "Your message \"{subject}\" to {} could not be delivered.\n\nReason: {reason}\n",
            to.join(", ")
        ))
        .write_to_vec()?;
    let inbox = s.mailbox_by_role(acct, "inbox")?.ok_or("no inbox")?;
    mail::deliver(
        s,
        mail::Delivery {
            acct,
            raw: &raw,
            mailbox_ids: vec![inbox.id],
            received_at: now(),
            spam_score: None,
            keywords: vec![],
            new_mail: true,
            dedupe: Some(vec![hash(&["dsn", dedupe, &email])]),
        },
    )?;
    Ok(())
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Apply a Postmark Delivery/Bounce/SpamComplaint event to the submission it belongs to. Unknown messages are ignored.
/// `domain` is the one the hook authenticated as: it may only report on mail sent from that domain.
pub fn on_event(s: &Store, domain: &str, ev: &Value) -> StoreResult<()> {
    let (Some(kind), Some(mid)) = (ev["RecordType"].as_str(), ev["MessageID"].as_str()) else {
        return Ok(());
    };
    let found: Option<(u32, u64, String)> = s.read(|c| {
        Ok(c.query_row(
            "SELECT account_id, id, from_email FROM submissions WHERE pm_message_id=?",
            [mid],
            |r| Ok((r.get(0)?, r.get::<_, i64>(1)? as u64, r.get(2)?)),
        )
        .optional()?)
    })?;
    let Some((acct, sid, from)) = found else {
        return Ok(());
    };
    if !from.to_lowercase().ends_with(&format!("@{domain}")) {
        return Ok(()); // another domain's message: ignored, as an unknown one is
    }
    let rcpt = ev["Recipient"]
        .as_str()
        .or(ev["Email"].as_str())
        .unwrap_or("")
        .to_lowercase();
    let (reply, delivered) = match kind {
        "Delivery" => ("250 2.0.0 delivered".to_string(), "yes"),
        "Bounce" => (
            ev["Description"].as_str().unwrap_or("bounced").to_string(),
            "no",
        ),
        _ => return Ok(()), // ponytail: spam complaints are only recorded by Postmark's suppression list for now
    };
    s.txn(|t| {
        let cur: String = t.tx.query_row(
            "SELECT delivery FROM submissions WHERE account_id=? AND id=?",
            params![acct, sid as i64],
            |r| r.get(0),
        )?;
        let mut d: Map<String, Value> = serde_json::from_str(&cur).unwrap_or_default();
        d.insert(
            rcpt.clone(),
            json!({"smtpReply": reply, "delivered": delivered, "displayed": "unknown"}),
        );
        t.tx.execute(
            "UPDATE submissions SET delivery=? WHERE account_id=? AND id=?",
            params![Value::Object(d).to_string(), acct, sid as i64],
        )?;
        t.change(acct, TY_SUBM, sid, Kind::Updated);
        Ok(())
    })?;
    if kind == "Bounce" {
        let id = ev["ID"].to_string();
        send_failure_notice(
            s,
            acct,
            sid,
            &format!("bounce-{id}"),
            &format!("{rcpt}: {reply}"),
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const RAW: &str = "From: Bob <bob@example.com>\r\nTo: Alice <alice@x.org>\r\nCc: dan@x.org\r\nBcc: carol@x.org\r\nSubject: hi\r\nIn-Reply-To: <p@x.org>\r\n\
        MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=XX\r\n\r\n--XX\r\nContent-Type: text/plain\r\n\r\nbody text\r\n\
        --XX\r\nContent-Type: application/pdf; name=\"r.pdf\"\r\nContent-Disposition: attachment; filename=\"r.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\naGk=\r\n--XX--\r\n";

    #[test]
    fn payload_maps_recipients_headers_and_attachments() {
        let p = build_payload(RAW.as_bytes(), "bob@example.com", None).unwrap();
        let v = &p.payload;
        assert_eq!(
            (
                v["From"].as_str(),
                v["To"].as_str(),
                v["Cc"].as_str(),
                v["Bcc"].as_str()
            ),
            (
                Some("\"Bob\" <bob@example.com>"),
                Some("\"Alice\" <alice@x.org>"),
                Some("dan@x.org"),
                Some("carol@x.org")
            )
        );
        assert_eq!(
            (
                v["TextBody"].as_str().map(str::trim),
                v["Headers"][0]["Value"].as_str(),
                v["Attachments"][0]["Name"].as_str(),
                v["Attachments"][0]["Content"].as_str()
            ),
            (
                Some("body text"),
                Some("<p@x.org>"),
                Some("r.pdf"),
                Some("aGk=")
            )
        );
        assert_eq!(p.rcpts, ["alice@x.org", "carol@x.org", "dan@x.org"]);
        // an explicit envelope overrides header recipients: carol is dropped, erin is added as Bcc
        let p = build_payload(
            RAW.as_bytes(),
            "bob@example.com",
            Some(vec!["alice@x.org".into(), "erin@x.org".into()]),
        )
        .unwrap();
        assert_eq!(
            (p.payload["Bcc"].as_str(), p.payload.get("Cc")),
            (Some("erin@x.org"), None)
        );
        // refusals
        assert_eq!(
            build_payload(RAW.as_bytes(), "eve@example.com", None)
                .err()
                .map(|e| e.0),
            Some("forbiddenFrom")
        );
        assert_eq!(
            build_payload(RAW.as_bytes(), "bob@example.com", Some(vec![]))
                .err()
                .map(|e| e.0),
            Some("noRecipients")
        );
        let many = (0..51).map(|i| format!("u{i}@x.org")).collect();
        assert_eq!(
            build_payload(RAW.as_bytes(), "bob@example.com", Some(many))
                .err()
                .map(|e| e.0),
            Some("tooManyRecipients")
        );
        assert_eq!(
            build_payload(&vec![b'a'; MAX_MESSAGE + 1], "bob@example.com", None)
                .err()
                .map(|e| e.0),
            Some("invalidEmail")
        );
    }

    // ---- end to end against a mock Postmark ----

    use axum::{
        Json, Router,
        body::Body,
        extract::State,
        http::{HeaderMap, Request, StatusCode},
        routing::post,
    };
    use std::{
        collections::VecDeque,
        sync::{Arc, Mutex},
    };
    use tower::ServiceExt;

    #[derive(Default)]
    struct Mock {
        seen: Mutex<Vec<(String, Value)>>,
        script: Mutex<VecDeque<(u16, Value)>>,
    }

    async fn mock_send(
        State(m): State<Arc<Mock>>,
        h: HeaderMap,
        Json(body): Json<Value>,
    ) -> (StatusCode, Json<Value>) {
        m.seen
            .lock()
            .unwrap()
            .push((h["x-postmark-server-token"].to_str().unwrap().into(), body));
        let (st, v) = m.script.lock().unwrap().pop_front().unwrap_or((
            200,
            json!({"ErrorCode": 0, "Message": "OK", "MessageID": "pm-1"}),
        ));
        (StatusCode::from_u16(st).unwrap(), Json(v))
    }

    async fn http(app: &Router, req: Request<Body>) -> (StatusCode, Value) {
        let res = app.clone().oneshot(req).await.unwrap();
        let st = res.status();
        (
            st,
            serde_json::from_slice(
                &axum::body::to_bytes(res.into_body(), usize::MAX)
                    .await
                    .unwrap(),
            )
            .unwrap_or(Value::Null),
        )
    }

    async fn rpc(app: &Router, tok: &str, calls: Value) -> Vec<Value> {
        let body = json!({"using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail", "urn:ietf:params:jmap:submission"], "methodCalls": calls});
        let (st, v) = http(
            app,
            Request::post("/jmap")
                .header("authorization", format!("Bearer {tok}"))
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        v["methodResponses"].as_array().unwrap().clone()
    }

    fn event(app: &Router, auth: &str, ev: Value) -> impl std::future::Future<Output = StatusCode> {
        let app = app.clone();
        let auth = B64.encode(auth.replacen("pm:", "example.com:", 1)); // "pm:" stands for the sending domain
        async move {
            http(
                &app,
                Request::post("/hooks/events")
                    .header("authorization", format!("Basic {auth}"))
                    .body(Body::from(ev.to_string()))
                    .unwrap(),
            )
            .await
            .0
        }
    }

    /// A sender whose domain example.com has the server token "srv-token".
    fn client(store: &Store, base: &str) -> Postmark {
        let vault = crate::secrets::Vault::for_tests();
        vault
            .put(
                store,
                &crate::wizard::server_token_name("example.com"),
                "srv-token",
            )
            .unwrap();
        Postmark::new(base, vault)
    }

    #[tokio::test]
    async fn submit_send_events_failures_and_cancel() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path()).unwrap());
        let a = store.create_account("bob@example.com").unwrap();
        let tok = store.create_token(a).unwrap();
        let acc = crate::jmap::account_id(a);
        let [drafts, sent, inbox] =
            ["drafts", "sent", "inbox"].map(|r| store.mailbox_by_role(a, r).unwrap().unwrap().id);
        let app =
            crate::webhook::router(crate::webhook::Hooks::test(&store)).merge(crate::jmap::router(
                crate::jmap::Jmap::new(store.clone(), "https://mail.test", Default::default()),
            ));

        let mock = Arc::new(Mock::default());
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let mock_app = Router::new()
            .route("/email", post(mock_send))
            .with_state(mock.clone());
        tokio::spawn(async move { axum::serve(l, mock_app).await.unwrap() });
        let pm = client(&store, &format!("http://127.0.0.1:{port}/"));

        // an uploaded attachment, then draft + submission in one request using "#d1" and onSuccessUpdateEmail
        let up = http(
            &app,
            Request::post(format!("/jmap/upload/{acc}"))
                .header("authorization", format!("Bearer {tok}"))
                .header("content-type", "application/pdf")
                .body(Body::from("hi"))
                .unwrap(),
        )
        .await
        .1;
        let draft = |from: &str, to: &str, extra: Value| {
            let mut d = json!({"mailboxIds": {id('m', drafts): true}, "keywords": {"$draft": true}, "from": [{"name": "Bob", "email": from}],
                "to": if to.is_empty() { json!([]) } else { json!([{"email": to}]) }, "bcc": [{"email": "carol@x.org"}], "subject": "Hello",
                "textBody": [{"partId": "1", "type": "text/plain"}], "bodyValues": {"1": {"value": "Hi Alice"}}});
            d.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            d
        };
        let send = |c: Value, extra: Value| {
            let mut a = json!({"accountId": acc, "create": c});
            a.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            a
        };
        let on_success = json!({"onSuccessUpdateEmail": {"#s1": {"keywords/$draft": null, format!("mailboxIds/{}", id('m', sent)): true, format!("mailboxIds/{}", id('m', drafts)): null}}});
        let r = rpc(&app, &tok, json!([
            ["Email/set", {"accountId": acc, "create": {"d1": draft("bob@example.com", "alice@x.org", json!({"attachments": [{"blobId": up["blobId"], "type": "application/pdf", "name": "r.pdf"}]}))}}, "c1"],
            ["EmailSubmission/set", send(json!({"s1": {"identityId": crate::directory::identity_id("bob@example.com"), "emailId": "#d1"}}), on_success.clone()), "c2"],
        ])).await;
        assert_eq!(r.len(), 3, "{r:?}"); // Email/set, EmailSubmission/set, implicit Email/set
        assert_eq!(
            (r[1][0].as_str(), r[2][0].as_str(), r[2][2].as_str()),
            (Some("EmailSubmission/set"), Some("Email/set"), Some("c2"))
        );
        let (eid, sid) = (
            r[0][1]["created"]["d1"]["id"].as_str().unwrap().to_string(),
            r[1][1]["created"]["s1"]["id"].as_str().unwrap().to_string(),
        );
        let m = mail::email(&store, a, parse_id('e', &eid).unwrap())
            .unwrap()
            .unwrap();
        assert_eq!((m.mailbox_ids, m.keywords), (vec![sent], vec![])); // moved to Sent, $draft cleared

        // the worker sends it through Postmark
        assert_eq!(send_due(&store, &pm, now()).await, 1);
        let (token, p) = mock.seen.lock().unwrap()[0].clone();
        assert_eq!(
            (
                token.as_str(),
                p["To"].as_str(),
                p["Bcc"].as_str(),
                p["Subject"].as_str()
            ),
            (
                "srv-token",
                Some("alice@x.org"),
                Some("carol@x.org"),
                Some("Hello")
            )
        );
        assert_eq!(
            (
                p["TextBody"].as_str().map(str::trim),
                p["Attachments"][0]["Name"].as_str(),
                p["Attachments"][0]["Content"].as_str()
            ),
            (Some("Hi Alice"), Some("r.pdf"), Some("aGk="))
        );
        let get = || {
            rpc(
                &app,
                &tok,
                json!([["EmailSubmission/get", {"accountId": acc, "ids": [sid]}, "g"]]),
            )
        };
        let s = &get().await[0][1]["list"][0];
        assert_eq!(
            (
                s["undoStatus"].as_str(),
                s["deliveryStatus"]["alice@x.org"]["delivered"].as_str(),
                s["deliveryStatus"]["alice@x.org"]["smtpReply"].as_str()
            ),
            (
                Some("final"),
                Some("queued"),
                Some("250 2.0.0 queued by Postmark")
            )
        );
        assert_eq!(send_due(&store, &pm, now()).await, 0); // nothing left to send
        let r = rpc(&app, &tok, json!([
            ["EmailSubmission/query", {"accountId": acc, "filter": {"emailIds": [eid], "undoStatus": "final"}, "calculateTotal": true}, "q"],
            ["EmailSubmission/get", {"accountId": acc, "#ids": {"resultOf": "q", "name": "EmailSubmission/query", "path": "/ids"}, "properties": ["emailId"]}, "g"],
        ])).await;
        assert_eq!(
            (
                r[0][1]["total"].as_i64(),
                r[1][1]["list"][0]["emailId"].as_str()
            ),
            (Some(1), Some(eid.as_str()))
        );

        // delivery and bounce events (auth enforced; unknown messages ignored)
        assert_eq!(
            event(&app, "pm:wrong", json!({"RecordType": "Delivery"})).await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            event(
                &app,
                "pm:secret",
                json!({"RecordType": "Delivery", "MessageID": "unknown", "Recipient": "x@y.z"})
            )
            .await,
            StatusCode::OK
        );
        assert_eq!(
            event(
                &app,
                "pm:secret",
                json!({"RecordType": "Delivery", "MessageID": "pm-1", "Recipient": "Alice@x.org"})
            )
            .await,
            StatusCode::OK
        );
        let bounce = json!({"RecordType": "Bounce", "ID": 42, "MessageID": "pm-1", "Email": "carol@x.org", "Description": "mailbox full"});
        assert_eq!(
            event(&app, "pm:secret", bounce.clone()).await,
            StatusCode::OK
        );
        assert_eq!(event(&app, "pm:secret", bounce).await, StatusCode::OK); // Postmark retry: no second notice
        let s = &get().await[0][1]["list"][0];
        assert_eq!(
            (
                s["deliveryStatus"]["alice@x.org"]["delivered"].as_str(),
                s["deliveryStatus"]["carol@x.org"]["delivered"].as_str(),
                s["deliveryStatus"]["carol@x.org"]["smtpReply"].as_str()
            ),
            (Some("yes"), Some("no"), Some("mailbox full"))
        );
        let notices = mail::query_mailbox(&store, a, inbox).unwrap();
        assert_eq!(notices.len(), 1);
        assert_eq!(
            mail::email(&store, a, notices[0]).unwrap().unwrap().subject,
            "Undeliverable: Hello"
        );

        // validation: wrong From and no recipients are refused at submission time
        let r = rpc(&app, &tok, json!([
            ["Email/set", {"accountId": acc, "create": {"d2": draft("eve@x.org", "alice@x.org", json!({})), "d3": draft("bob@example.com", "", json!({"bcc": []}))}}, "c1"],
            ["EmailSubmission/set", send(json!({"s2": {"identityId": crate::directory::identity_id("bob@example.com"), "emailId": "#d2"}, "s3": {"identityId": crate::directory::identity_id("bob@example.com"), "emailId": "#d3"}}), json!({})), "c2"],
        ])).await;
        assert_eq!(
            (
                r[1][1]["notCreated"]["s2"]["type"].as_str(),
                r[1][1]["notCreated"]["s3"]["type"].as_str()
            ),
            (Some("forbiddenFrom"), Some("noRecipients"))
        );

        // transient failure: stays queued with a backoff, then a permanent refusal fails it and tells the sender
        mock.script.lock().unwrap().extend([
            (429, json!({"ErrorCode": 0, "Message": "slow down"})),
            (
                422,
                json!({"ErrorCode": 406, "Message": "Inactive recipient"}),
            ),
        ]);
        let r = rpc(&app, &tok, json!([
            ["Email/set", {"accountId": acc, "create": {"d1": draft("bob@example.com", "alice@x.org", json!({}))}}, "c1"],
            ["EmailSubmission/set", send(json!({"s1": {"identityId": crate::directory::identity_id("bob@example.com"), "emailId": "#d1"}}), json!({})), "c2"],
        ])).await;
        let sid2 = r[1][1]["created"]["s1"]["id"].as_str().unwrap().to_string();
        assert_eq!(send_due(&store, &pm, now()).await, 1);
        let attempts = |sid: &str| {
            store
                .read(|c| {
                    Ok(c.query_row(
                        "SELECT attempts, status FROM submissions WHERE account_id=? AND id=?",
                        params![a, parse_id('s', sid).unwrap() as i64],
                        |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
                    )?)
                })
                .unwrap()
        };
        assert_eq!(attempts(&sid2), (1, "pending".to_string()));
        assert_eq!(send_due(&store, &pm, now()).await, 0); // backing off
        assert_eq!(send_due(&store, &pm, now() + 31).await, 1);
        assert_eq!(attempts(&sid2), (2, "failed".to_string()));
        // the Stats page counts the terminal failure with Postmark's reason, once; the transient 429 is not an event
        let failed: Vec<String> = store
            .read(|c| {
                let mut st = c.prepare("SELECT detail FROM mail_events WHERE kind='out_failed'")?;
                let r = st.query_map([], |r| r.get(0))?;
                Ok(r.collect::<std::result::Result<_, _>>()?)
            })
            .unwrap();
        assert_eq!(failed.len(), 1);
        assert!(failed[0].contains("Inactive recipient"), "{failed:?}");
        let r = rpc(
            &app,
            &tok,
            json!([["EmailSubmission/get", {"accountId": acc, "ids": [sid2]}, "g"]]),
        )
        .await;
        assert_eq!(
            r[0][1]["list"][0]["deliveryStatus"]["alice@x.org"]["delivered"],
            "no"
        );
        assert_eq!(mail::query_mailbox(&store, a, inbox).unwrap().len(), 2);

        // cancel before sending
        let before = mock.seen.lock().unwrap().len();
        let r = rpc(&app, &tok, json!([
            ["Email/set", {"accountId": acc, "create": {"d1": draft("bob@example.com", "alice@x.org", json!({}))}}, "c1"],
            ["EmailSubmission/set", send(json!({"s1": {"identityId": crate::directory::identity_id("bob@example.com"), "emailId": "#d1"}}), json!({})), "c2"],
        ])).await;
        let sid3 = r[1][1]["created"]["s1"]["id"].as_str().unwrap().to_string();
        let r = rpc(
            &app,
            &tok,
            json!([["EmailSubmission/set", {"accountId": acc, "destroy": [sid3, sid]}, "x"]]),
        )
        .await;
        // the pending one is cancelled, the sent one (sid) is only hidden; destroying it again is refused
        assert_eq!(r[0][1]["destroyed"], json!([sid3, sid]));
        let r = rpc(
            &app,
            &tok,
            json!([["EmailSubmission/set", {"accountId": acc, "destroy": [sid]}, "x"]]),
        )
        .await;
        assert_eq!(
            r[0][1]["notDestroyed"][&sid]["type"].as_str(),
            Some("cannotUnsendSubmission")
        );
        assert_eq!(send_due(&store, &pm, now()).await, 0);
        assert_eq!(mock.seen.lock().unwrap().len(), before);
    }

    // Bulwark prunes old submissions. A sent one is hidden, not deleted: its Postmark id must still match a later bounce.
    #[test]
    fn a_destroyed_sent_submission_is_hidden_but_still_receives_its_bounce() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(dir.path()).unwrap();
        let bob = s.create_account("bob@example.com").unwrap();
        let drafts = s.mailbox_by_role(bob, "drafts").unwrap().unwrap().id;
        let d = json!({"mailboxIds": {id('m', drafts): true}, "from": [{"email": "bob@example.com"}], "to": [{"email": "z@y.org"}], "subject": "s", "textBody": [{"partId": "1"}], "bodyValues": {"1": {"value": "t"}}});
        let eid = create_draft(&s, bob, &d).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        let args =
            json!({"identityId": crate::directory::identity_id("bob@example.com"), "emailId": eid});
        let sub = create_submission(&s, bob, &args, None).unwrap().0;
        let (sid, n) = (
            sub["id"].as_str().unwrap().to_string(),
            parse_id('s', sub["id"].as_str().unwrap()).unwrap() as i64,
        );
        s.read(|c| Ok(c.execute("UPDATE submissions SET status='sent', undo_status='final', pm_message_id='pm-9' WHERE id=?", [n])?)).unwrap();

        let r = submission_set(&s, bob, &json!({"accountId": "x", "destroy": [&sid]}))
            .ok()
            .unwrap();
        assert_eq!(
            (r["destroyed"].clone(), r["notDestroyed"].clone()),
            (json!([sid]), json!({})),
            "{r}"
        );
        let g = submission_get(&s, bob, &json!({"accountId": "x", "ids": [&sid]}))
            .ok()
            .unwrap();
        assert_eq!(
            (g["list"].clone(), g["notFound"].clone()),
            (json!([]), json!([sid]))
        );
        assert_eq!(
            submission_get(&s, bob, &json!({"accountId": "x"}))
                .ok()
                .unwrap()["list"],
            json!([])
        );
        let q = submission_query(&s, bob, &json!({"accountId": "x", "calculateTotal": true}))
            .ok()
            .unwrap();
        assert_eq!(
            (q["ids"].clone(), q["total"].clone()),
            (json!([]), json!(0))
        );
        assert!(
            submission_changes(&s, bob, &json!({"accountId": "x", "sinceState": "1"}))
                .ok()
                .unwrap()["destroyed"]
                .as_array()
                .unwrap()
                .contains(&json!(sid))
        );
        // destroying it again is refused, and a later bounce still reaches the hidden row
        let r = submission_set(&s, bob, &json!({"accountId": "x", "destroy": [&sid]}))
            .ok()
            .unwrap();
        assert_eq!(
            r["notDestroyed"][&sid]["type"],
            json!("cannotUnsendSubmission")
        );
        on_event(
            &s,
            "example.com",
            &json!({"RecordType": "Delivery", "MessageID": "pm-9", "Recipient": "z@y.org"}),
        )
        .unwrap();
        let delivery: String = s
            .read(|c| {
                Ok(
                    c.query_row("SELECT delivery FROM submissions WHERE id=?", [n], |r| {
                        r.get(0)
                    })?,
                )
            })
            .unwrap();
        assert!(delivery.contains("\"yes\""), "{delivery}");
    }

    #[test]
    fn draft_size_is_capped_while_assembling() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(dir.path()).unwrap();
        let a = s.create_account("bob@example.com").unwrap();
        let drafts = s.mailbox_by_role(a, "drafts").unwrap().unwrap().id;
        let upload = |bytes: &[u8]| {
            let b = s.put_blob(bytes).unwrap();
            s.read(|c| {
                Ok(c.execute(
                    "INSERT OR IGNORE INTO uploads VALUES (?,?,?,?)",
                    params![a, b, bytes.len() as i64, "application/octet-stream"],
                )?)
            })
            .unwrap();
            b
        };
        let big = upload(&vec![7u8; 4 * 1024 * 1024]);
        let tiny = upload(b"x");
        let draft = |atts: Vec<Value>| {
            json!({"mailboxIds": {id('m', drafts): true}, "from": [{"email": "bob@example.com"}], "to": [{"email": "a@x.org"}],
            "subject": "s", "textBody": [{"partId": "1"}], "bodyValues": {"1": {"value": "t"}}, "attachments": atts})
        };
        let att = |b: &str| json!({"blobId": b, "type": "application/octet-stream", "name": "f"});
        assert!(create_draft(&s, a, &draft(vec![att(&big), att(&big)])).is_ok()); // 8 MB fits
        // the same 4 MB blob listed three times would be 12 MB: refused, and nothing extra is stored
        let before = mail::query_mailbox(&s, a, drafts).unwrap().len();
        assert_eq!(
            create_draft(&s, a, &draft(vec![att(&big), att(&big), att(&big)])).unwrap_err()["type"],
            "tooLarge"
        );
        assert_eq!(
            create_draft(
                &s,
                a,
                &draft((0..=MAX_ATTACHMENTS).map(|_| att(&tiny)).collect())
            )
            .unwrap_err()["type"],
            "tooLarge"
        );
        // one 1 MB body value listed 20 times (or 60 times) expands to more than the cap: refused before joining
        for n in [20usize, 60] {
            let mut d = draft(vec![]);
            d["bodyValues"] = json!({"1": {"value": "a".repeat(1024 * 1024)}});
            d["textBody"] = json!((0..n).map(|_| json!({"partId": "1"})).collect::<Vec<_>>());
            assert_eq!(
                create_draft(&s, a, &d).unwrap_err()["type"],
                "tooLarge",
                "{n} copies"
            );
        }
        assert_eq!(mail::query_mailbox(&s, a, drafts).unwrap().len(), before);
    }

    #[test]
    fn draft_accepts_client_message_id_and_dates_but_not_header_injection() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(dir.path()).unwrap();
        let a = s.create_account("bob@example.com").unwrap();
        let drafts = s.mailbox_by_role(a, "drafts").unwrap().unwrap().id;
        let draft = |extra: Value| {
            let mut d = json!({"mailboxIds": {id('m', drafts): true}, "from": [{"email": "bob@example.com"}], "to": [{"email": "a@x.org"}],
                "subject": "s", "textBody": [{"partId": "1"}], "bodyValues": {"1": {"value": "t"}}});
            d.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            d
        };
        let ok = create_draft(&s, a, &draft(json!({"messageId": ["abc.123@client.example"], "sentAt": "2025-11-11T08:00:00Z", "receivedAt": "2025-11-11T08:00:05Z", "sender": [{"email": "bob@example.com"}]}))).unwrap();
        let m = mail::email(&s, a, parse_id('e', ok["id"].as_str().unwrap()).unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(
            (m.message_id.as_deref(), m.received_at),
            (Some("abc.123@client.example"), 1762848005)
        );
        let raw = String::from_utf8(s.blob(&m.blob_id).unwrap().unwrap()).unwrap();
        assert!(
            raw.contains("Message-ID: <abc.123@client.example>")
                && raw.contains("Date: Tue, 11 Nov 2025 08:00:00 +0000"),
            "{raw}"
        );
        // anything that could break out of the header, or is not a date, is refused
        for bad in [
            json!({"messageId": ["a b@x.org"]}),
            json!({"messageId": ["a@x.org>\r\nBcc: evil@x.org"]}),
            json!({"messageId": ["no-at-sign"]}),
            json!({"messageId": "str"}),
            json!({"sentAt": "yesterday"}),
            json!({"receivedAt": 5}),
        ] {
            assert_eq!(
                create_draft(&s, a, &draft(bad.clone())).unwrap_err()["type"],
                "invalidProperties",
                "{bad}"
            );
        }
    }

    #[tokio::test]
    async fn a_delegate_sends_as_the_owner_with_a_sender_header_until_the_right_is_withdrawn() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path()).unwrap());
        let (bob, ann, eve) = (
            store.create_account("bob@example.com").unwrap(),
            store.create_account("ann@example.com").unwrap(),
            store.create_account("eve@example.com").unwrap(),
        );
        let (bt, at, et) = (
            store.create_token(bob).unwrap(),
            store.create_token(ann).unwrap(),
            store.create_token(eve).unwrap(),
        );
        store
            .set_alias("sales@example.com", &["bob@example.com".to_string()])
            .unwrap();
        let b = crate::jmap::account_id(bob);
        let app =
            crate::webhook::router(crate::webhook::Hooks::test(&store)).merge(crate::jmap::router(
                crate::jmap::Jmap::new(store.clone(), "https://mail.test", Default::default()),
            ));
        let mock = Arc::new(Mock::default());
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let mock_app = Router::new()
            .route("/email", post(mock_send))
            .with_state(mock.clone());
        tokio::spawn(async move { axum::serve(l, mock_app).await.unwrap() });
        let pm = client(&store, &format!("http://127.0.0.1:{port}/"));
        let sent_count = || mock.seen.lock().unwrap().len();

        let ann_pid = rpc(&app, &bt, json!([["Principal/query", {"accountId": b, "filter": {"email": "ann@example.com"}}, "q"]])).await[0][1]["ids"][0].as_str().unwrap().to_string();
        let r = rpc(
            &app,
            &bt,
            json!([["Mailbox/set", {"accountId": b, "create": {"p": {"name": "Plain"}}}, "m"]]),
        )
        .await;
        let plain = r[0][1]["created"]["p"]["id"].as_str().unwrap().to_string();
        let drafts = id(
            'm',
            store.mailbox_by_role(bob, "drafts").unwrap().unwrap().id,
        );
        let sent_box = id('m', store.mailbox_by_role(bob, "sent").unwrap().unwrap().id);
        let full = json!({"mayReadItems": true, "mayAddItems": true, "mayRemoveItems": true, "maySetKeywords": true, "maySubmit": true});
        let r = rpc(&app, &bt, json!([["Mailbox/set", {"accountId": b, "update": {drafts.clone(): {"shareWith": {ann_pid.clone(): full}}, plain.clone(): {"shareWith": {ann_pid.clone(): {"mayReadItems": true, "mayAddItems": true}}}}}, "s"]])).await;
        assert!(r[0][1]["notUpdated"].is_null(), "{}", r[0][1]);

        // the session offers submission on that account; the only identity is the owner's own address, not its aliases
        let (_, sess) = http(
            &app,
            Request::get("/jmap/session")
                .header("authorization", format!("Bearer {at}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert!(
            sess["accounts"][&b]["accountCapabilities"]
                .get("urn:ietf:params:jmap:submission")
                .is_some()
        );
        let r = rpc(&app, &at, json!([["Identity/get", {"accountId": b, "ids": null}, "i"], ["Identity/get", {"accountId": b, "ids": [crate::directory::identity_id("sales@example.com")]}, "j"]])).await;
        assert_eq!(
            (
                r[0][1]["list"].as_array().unwrap().len(),
                r[0][1]["list"][0]["email"].clone()
            ),
            (1, json!("bob@example.com"))
        );
        assert_eq!(
            (
                r[1][1]["list"].as_array().unwrap().len(),
                r[1][1]["notFound"].as_array().unwrap().len()
            ),
            (0, 1)
        );
        let ident = crate::directory::identity_id("bob@example.com");
        let alias_ident = crate::directory::identity_id("sales@example.com");

        let draft = |mb: &str, from: &str| json!({"mailboxIds": {mb: true}, "keywords": {"$draft": true}, "from": [{"email": from}], "to": [{"email": "client@example.org"}], "subject": "Quote", "textBody": [{"partId": "1", "type": "text/plain"}], "bodyValues": {"1": {"value": "Please find our quote."}}});
        // draft and send in one request, taking $draft off afterwards; moving it to Sent is not hers to do
        let r = rpc(&app, &at, json!([["Email/set", {"accountId": b, "create": {"d": draft(&drafts, "bob@example.com")}}, "d"],
            ["EmailSubmission/set", {"accountId": b, "create": {"s": {"identityId": ident, "emailId": "#d"}}, "onSuccessUpdateEmail": {"#s": {"keywords/$draft": null, format!("mailboxIds/{sent_box}"): true}}}, "s"]])).await;
        let sub = &r[1][1];
        assert!(sub["created"]["s"]["id"].is_string(), "{sub}");
        let eid = r[0][1]["created"]["d"]["id"].as_str().unwrap().to_string();
        let implicit = r
            .iter()
            .find(|x| x[0] == "Email/set" && x[1]["notUpdated"].get(&eid).is_some())
            .expect("the follow-up change is answered");
        assert_eq!(implicit[1]["notUpdated"][&eid]["type"], "invalidProperties"); // Sent is not shared with her
        assert_eq!(send_due(&store, &pm, now() + 5).await, 1);
        let (_, payload) = mock.seen.lock().unwrap().last().cloned().unwrap();
        assert_eq!(
            (
                payload["From"].clone(),
                payload["To"].clone(),
                payload["Subject"].clone()
            ),
            (
                json!("bob@example.com"),
                json!("client@example.org"),
                json!("Quote")
            )
        );
        let headers = payload["Headers"].as_array().cloned().unwrap_or_default();
        assert!(
            headers
                .iter()
                .any(|h| h["Name"] == "Sender" && h["Value"] == "ann@example.com"),
            "{payload}"
        );
        // she sees her own submission and its delivery; nobody else does
        let sid = sub["created"]["s"]["id"].as_str().unwrap().to_string();
        let r = rpc(&app, &bt, json!([["EmailSubmission/set", {"accountId": b, "create": {"o": {"identityId": ident, "emailId": id('e', {
            let raw = "From: bob@example.com\r\nTo: z@example.org\r\nSubject: Own\r\nMessage-ID: <own@x>\r\n\r\nmine\r\n";
            mail::deliver(&store, mail::Delivery { acct: bob, raw: raw.as_bytes(), mailbox_ids: vec![store.mailbox_by_role(bob, "drafts").unwrap().unwrap().id], received_at: 1, spam_score: None, keywords: vec![], new_mail: false, dedupe: None }).unwrap().unwrap() })}}}, "o"]])).await;
        let own_sid = r[0][1]["created"]["o"]["id"].as_str().unwrap().to_string();
        let r = rpc(&app, &at, json!([["EmailSubmission/get", {"accountId": b, "ids": null}, "g"], ["EmailSubmission/get", {"accountId": b, "ids": [own_sid.clone(), sid.clone()]}, "h"]])).await;
        assert_eq!(
            r[0][1]["list"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| x["id"].clone())
                .collect::<Vec<_>>(),
            vec![json!(sid)]
        );
        assert_eq!(
            (
                r[1][1]["list"].as_array().unwrap().len(),
                r[1][1]["notFound"].clone()
            ),
            (1, json!([own_sid]))
        );
        let r = rpc(
            &app,
            &et,
            json!([["EmailSubmission/get", {"accountId": b, "ids": null}, "g"]]),
        )
        .await;
        assert_eq!(r[0][1]["type"], "accountNotFound");
        let r = rpc(
            &app,
            &at,
            json!([["EmailSubmission/set", {"accountId": b, "destroy": [own_sid.clone()]}, "x"]]),
        )
        .await;
        assert_eq!(r[0][1]["notDestroyed"][&own_sid]["type"], "notFound"); // not hers to cancel

        // a second delegate's submissions are invisible to her and not hers to cancel (and the other way round)
        let eve_pid = rpc(&app, &bt, json!([["Principal/query", {"accountId": b, "filter": {"email": "eve@example.com"}}, "q"]])).await[0][1]["ids"][0].as_str().unwrap().to_string();
        let r = rpc(&app, &bt, json!([["Mailbox/set", {"accountId": b, "update": {drafts.clone(): {"shareWith": {ann_pid.clone(): full.clone(), eve_pid.clone(): full.clone()}}}}, "s"]])).await;
        assert!(r[0][1]["notUpdated"].is_null(), "{}", r[0][1]);
        let r = rpc(&app, &et, json!([["Email/set", {"accountId": b, "create": {"d": draft(&drafts, "bob@example.com")}}, "d"], ["EmailSubmission/set", {"accountId": b, "create": {"s": {"identityId": ident, "emailId": "#d"}}}, "s"]])).await;
        let eve_sid = r[1][1]["created"]["s"]["id"].as_str().unwrap().to_string();
        let r = rpc(&app, &at, json!([["EmailSubmission/get", {"accountId": b, "ids": null}, "g"], ["EmailSubmission/get", {"accountId": b, "ids": [eve_sid.clone()]}, "h"], ["EmailSubmission/set", {"accountId": b, "destroy": [eve_sid.clone()]}, "x"]])).await;
        assert_eq!(
            r[0][1]["list"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| x["id"].clone())
                .collect::<Vec<_>>(),
            vec![json!(sid)]
        );
        assert_eq!(
            (
                r[1][1]["list"].as_array().unwrap().len(),
                r[1][1]["notFound"].clone()
            ),
            (0, json!([eve_sid]))
        );
        assert_eq!(r[2][1]["notDestroyed"][&eve_sid]["type"], "notFound");
        let r = rpc(
            &app,
            &et,
            json!([["EmailSubmission/set", {"accountId": b, "destroy": [eve_sid.clone()]}, "x"]]),
        )
        .await;
        assert_eq!(r[0][1]["destroyed"], json!([eve_sid]));

        // what she may not do: another address, a message she cannot send from, a message she cannot see, someone else's From
        let r = rpc(&app, &at, json!([["Email/set", {"accountId": b, "create": {"plain": draft(&plain, "bob@example.com"), "other": draft(&drafts, "mallory@example.net")}}, "d"]])).await;
        let (plain_e, other_e) = (
            r[0][1]["created"]["plain"]["id"]
                .as_str()
                .unwrap()
                .to_string(),
            r[0][1]["created"]["other"]["id"]
                .as_str()
                .unwrap()
                .to_string(),
        );
        let hidden_e = id('e', mail::deliver(&store, mail::Delivery { acct: bob, raw: b"From: bob@example.com\r\nTo: z@example.org\r\nSubject: Private\r\nMessage-ID: <priv@x>\r\n\r\nsecret\r\n", mailbox_ids: vec![store.mailbox_by_role(bob, "inbox").unwrap().unwrap().id], received_at: 1, spam_score: None, keywords: vec![], new_mail: false, dedupe: None }).unwrap().unwrap());
        let r = rpc(&app, &at, json!([["EmailSubmission/set", {"accountId": b, "create": {
            "alias": {"identityId": alias_ident, "emailId": other_e.clone()}, "plain": {"identityId": ident, "emailId": plain_e}, "hidden": {"identityId": ident, "emailId": hidden_e}, "from": {"identityId": ident, "emailId": other_e}, "noident": {"identityId": "inope", "emailId": other_e}}}, "s"]])).await;
        let nc = &r[0][1]["notCreated"];
        assert_eq!(
            (
                nc["alias"]["type"].clone(),
                nc["plain"]["type"].clone(),
                nc["hidden"]["type"].clone(),
                nc["noident"]["type"].clone()
            ),
            (
                json!("invalidProperties"),
                json!("forbidden"),
                json!("invalidProperties"),
                json!("invalidProperties")
            )
        );
        assert_eq!(nc["from"]["type"], "forbiddenFrom");
        assert_eq!(sent_count(), 1);

        // withdrawing the right stops what is still waiting
        let r = rpc(&app, &at, json!([["Email/set", {"accountId": b, "create": {"d": draft(&drafts, "bob@example.com")}}, "d"], ["EmailSubmission/set", {"accountId": b, "create": {"s": {"identityId": ident, "emailId": "#d"}}}, "s"]])).await;
        assert!(r[1][1]["created"]["s"]["id"].is_string(), "{}", r[1][1]);
        let r3 = rpc(&app, &bt, json!([["Mailbox/set", {"accountId": b, "update": {drafts.clone(): {format!("shareWith/{ann_pid}"): {"mayReadItems": true, "mayAddItems": true, "mayRemoveItems": true}}}}, "s"]])).await;
        assert!(r3[0][1]["notUpdated"].is_null(), "{}", r3[0][1]);
        send_due(&store, &pm, now() + 5).await;
        let subjects: Vec<Value> = mock
            .seen
            .lock()
            .unwrap()
            .iter()
            .map(|(_, p)| p["Subject"].clone())
            .collect();
        assert_eq!(
            subjects,
            vec![json!("Quote"), json!("Own")],
            "the owner's own message goes; the delegate's, whose right was withdrawn, does not"
        );
        let status: String = store.read(|c| Ok(c.query_row("SELECT status FROM submissions WHERE account_id=? AND id=(SELECT MAX(submission_id) FROM submission_senders)", [bob], |r| r.get(0))?)).unwrap();
        assert_eq!(status, "failed");

        // a delegate whose own account is disabled while the message waits sends nothing either
        let r = rpc(&app, &bt, json!([["Mailbox/set", {"accountId": b, "update": {drafts.clone(): {"shareWith": {ann_pid.clone(): full.clone()}}}}, "s"]])).await;
        assert!(r[0][1]["notUpdated"].is_null(), "{}", r[0][1]);
        let r = rpc(&app, &at, json!([["Email/set", {"accountId": b, "create": {"d": draft(&drafts, "bob@example.com")}}, "d"], ["EmailSubmission/set", {"accountId": b, "create": {"s": {"identityId": ident, "emailId": "#d"}}}, "s"]])).await;
        assert!(r[1][1]["created"]["s"]["id"].is_string(), "{}", r[1][1]);
        store.set_enabled("ann@example.com", false).unwrap();
        send_due(&store, &pm, now() + 10).await;
        assert_eq!(
            mock.seen.lock().unwrap().len(),
            2,
            "nothing goes out for a disabled delegate"
        );
    }

    #[test]
    fn sending_as_an_alias_is_allowed_only_for_its_targets() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(dir.path()).unwrap();
        let (a, b) = (
            s.create_account("bob@example.com").unwrap(),
            s.create_account("eve@example.com").unwrap(),
        );
        s.set_alias("sales@example.com", &["bob@example.com".into()])
            .unwrap();
        s.set_alias("*@example.com", &["bob@example.com".into()])
            .unwrap(); // the catch-all is never a sending identity
        let drafts = s.mailbox_by_role(a, "drafts").unwrap().unwrap().id;
        let id_of = |email: &str| crate::directory::identity_id(email);
        let draft = |from: &str| {
            let d = json!({"mailboxIds": {id('m', drafts): true}, "from": [{"email": from}], "to": [{"email": "x@y.org"}], "subject": "s", "textBody": [{"partId": "1"}], "bodyValues": {"1": {"value": "t"}}});
            parse_id(
                'e',
                create_draft(&s, a, &d).unwrap()["id"].as_str().unwrap(),
            )
            .unwrap()
        };
        let submit = |identity: &str, email: u64| {
            create_submission(
                &s,
                a,
                &json!({"identityId": identity, "emailId": id('e', email)}),
                None,
            )
            .map(|_| ())
            .unwrap_err()["type"]
                .clone()
        };
        let ok = |identity: &str, email: u64| {
            create_submission(
                &s,
                a,
                &json!({"identityId": identity, "emailId": id('e', email)}),
                None,
            )
            .is_ok()
        };

        assert_eq!(
            s.identities(a)
                .unwrap()
                .iter()
                .map(|(_, e)| e.as_str())
                .collect::<Vec<_>>(),
            ["bob@example.com", "sales@example.com"]
        );
        assert!(ok(&id_of("sales@example.com"), draft("sales@example.com"))); // From matches the alias identity
        assert!(ok(&id_of("bob@example.com"), draft("bob@example.com")));
        assert_eq!(
            submit(&id_of("sales@example.com"), draft("bob@example.com")),
            "forbiddenFrom"
        ); // From must equal the chosen identity
        assert_eq!(
            submit(&id_of("eve@example.com"), draft("eve@example.com")),
            "invalidProperties"
        ); // someone else's address
        assert_eq!(
            submit(&id_of("anything@example.com"), draft("bob@example.com")),
            "invalidProperties"
        ); // catch-all is no identity
        let _ = b;
    }

    #[tokio::test]
    async fn each_domain_sends_with_its_own_token_and_a_domain_not_set_up_waits() {
        use crate::wizard::{Report, Status, StepReport};
        let dir = tempfile::tempdir().unwrap();
        let s = Arc::new(Store::open(dir.path()).unwrap());
        let (bob, amy) = (
            s.create_account("bob@example.com").unwrap(),
            s.create_account("amy@x.org").unwrap(),
        );
        let mock = Arc::new(Mock::default());
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://127.0.0.1:{}/", l.local_addr().unwrap().port());
        let mock_app = Router::new()
            .route("/email", post(mock_send))
            .with_state(mock.clone());
        tokio::spawn(async move { axum::serve(l, mock_app).await.unwrap() });
        let vault = crate::secrets::Vault::for_tests();
        let pm = Postmark::new(&base, vault.clone());
        let queue = |acct: u32, from: &str| {
            let drafts = s.mailbox_by_role(acct, "drafts").unwrap().unwrap().id;
            let d = json!({"mailboxIds": {id('m', drafts): true}, "from": [{"email": from}], "to": [{"email": "z@y.org"}], "subject": "s", "textBody": [{"partId": "1"}], "bodyValues": {"1": {"value": "t"}}});
            let eid = create_draft(&s, acct, &d).unwrap()["id"]
                .as_str()
                .unwrap()
                .to_string();
            let sub = create_submission(
                &s,
                acct,
                &json!({"identityId": crate::directory::identity_id(from), "emailId": eid}),
                None,
            )
            .unwrap()
            .0;
            parse_id('s', sub["id"].as_str().unwrap()).unwrap() as i64
        };
        let state = |acct: u32, sid: i64| -> (String, i64, Option<String>) {
            s.read(|c| {
                Ok(c.query_row(
                    "SELECT status, attempts, error FROM submissions WHERE account_id=? AND id=?",
                    params![acct, sid],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )?)
            })
            .unwrap()
        };
        let (sb, sa) = (queue(bob, "bob@example.com"), queue(amy, "amy@x.org"));

        // only example.com has a server so far: it sends with its token; x.org waits, without an attempt or a failure
        vault
            .put(
                &s,
                &crate::wizard::server_token_name("example.com"),
                "tok-example",
            )
            .unwrap();
        assert_eq!(send_due(&s, &pm, now()).await, 2);
        assert_eq!(
            mock.seen
                .lock()
                .unwrap()
                .iter()
                .map(|(t, _)| t.as_str())
                .collect::<Vec<_>>(),
            ["tok-example"]
        );
        assert_eq!(state(bob, sb).0, "sent");
        let kinds: Vec<String> = s
            .read(|c| {
                let mut st = c.prepare("SELECT kind FROM mail_events ORDER BY id")?;
                let r = st.query_map([], |r| r.get(0))?;
                Ok(r.collect::<std::result::Result<_, _>>()?)
            })
            .unwrap();
        assert!(
            kinds.iter().any(|k| k == "out_queued") && kinds.iter().any(|k| k == "out_sent"),
            "{kinds:?}"
        );
        // a delivery event counts only from the hook of the domain the mail was sent from
        let delivery = || -> String {
            s.read(|c| {
                Ok(c.query_row(
                    "SELECT delivery FROM submissions WHERE account_id=? AND id=?",
                    params![bob, sb],
                    |r| r.get(0),
                )?)
            })
            .unwrap()
        };
        let ev = json!({"RecordType": "Delivery", "MessageID": "pm-1", "Recipient": "z@y.org"});
        on_event(&s, "x.org", &ev).unwrap();
        assert!(
            !delivery().contains("\"yes\""),
            "another domain's hook changed it: {}",
            delivery()
        );
        on_event(&s, "example.com", &ev).unwrap();
        assert!(delivery().contains("\"yes\""), "{}", delivery());
        let w = state(amy, sa);
        assert_eq!(
            (w.0.as_str(), w.1, w.2.as_deref()),
            (
                "pending",
                0,
                Some("this domain is not set up for sending yet")
            )
        );
        assert_eq!(
            send_due(&s, &pm, now()).await,
            0,
            "backing off, not spinning"
        );

        // the server exists but setup has not verified DKIM and Return-Path: still waiting
        vault
            .put(&s, &crate::wizard::server_token_name("x.org"), "tok-x")
            .unwrap();
        let step = |status| StepReport {
            step: "s".into(),
            status,
            message: String::new(),
        };
        let report = Report {
            at: 0,
            steps: (0..6)
                .map(|i| step(if i < 5 { Status::Done } else { Status::Waiting }))
                .collect(),
        };
        let xid = s.domain_id("x.org").unwrap().unwrap();
        s.read(|c| {
            Ok(c.execute(
                "UPDATE domains SET setup=? WHERE id=?",
                params![serde_json::to_string(&report).unwrap(), xid],
            )?)
        })
        .unwrap();
        assert_eq!(send_due(&s, &pm, now() + 61).await, 1);
        assert_eq!(
            (state(amy, sa).0.as_str(), mock.seen.lock().unwrap().len()),
            ("pending", 1)
        );

        // verified: it goes out with its own token
        let report = Report {
            at: 0,
            steps: (0..6).map(|_| step(Status::Done)).collect(),
        };
        s.read(|c| {
            Ok(c.execute(
                "UPDATE domains SET setup=? WHERE id=?",
                params![serde_json::to_string(&report).unwrap(), xid],
            )?)
        })
        .unwrap();
        assert_eq!(send_due(&s, &pm, now() + 122).await, 1);
        assert_eq!(mock.seen.lock().unwrap().last().unwrap().0, "tok-x");
        assert_eq!(state(amy, sa).0, "sent");
    }

    #[tokio::test]
    async fn queued_mail_is_not_sent_once_authority_is_lost() {
        let dir = tempfile::tempdir().unwrap();
        let s = Arc::new(Store::open(dir.path()).unwrap());
        let a = s.create_account("bob@example.com").unwrap();
        s.set_alias("sales@example.com", &["bob@example.com".into()])
            .unwrap();
        let drafts = s.mailbox_by_role(a, "drafts").unwrap().unwrap().id;
        let queue = |from: &str| {
            let d = json!({"mailboxIds": {id('m', drafts): true}, "from": [{"email": from}], "to": [{"email": "x@y.org"}], "subject": "s", "textBody": [{"partId": "1"}], "bodyValues": {"1": {"value": "t"}}});
            let eid = create_draft(&s, a, &d).unwrap()["id"]
                .as_str()
                .unwrap()
                .to_string();
            let sub = create_submission(
                &s,
                a,
                &json!({"identityId": crate::directory::identity_id(from), "emailId": eid}),
                None,
            )
            .unwrap()
            .0;
            parse_id('s', sub["id"].as_str().unwrap()).unwrap() as i64
        };
        let state = |sid: i64| -> (String, i64) {
            s.read(|c| {
                Ok(c.query_row(
                    "SELECT status, attempts FROM submissions WHERE id=?",
                    [sid],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?)
            })
            .unwrap()
        };
        // Nothing listens here: if the worker tried to send, the submission would stay pending and retry.
        let pm = client(&s, "http://127.0.0.1:9");

        let (by_alias, by_account, control) = (
            queue("sales@example.com"),
            queue("bob@example.com"),
            queue("bob@example.com"),
        );
        s.delete_alias("sales@example.com").unwrap(); // the alias is withdrawn after queueing
        send_due(&s, &pm, now()).await;
        assert_eq!(state(by_alias), ("failed".to_string(), 1));
        assert_eq!(state(by_account).0, "pending"); // still allowed: a real send was attempted and will be retried
        assert_eq!(state(control).0, "pending");
        // the account is disabled after queueing: the rest fail too, and nothing is attempted for them
        s.set_enabled("bob@example.com", false).unwrap();
        send_due(&s, &pm, now() + 1_000_000).await;
        assert_eq!(
            (state(by_account), state(control)),
            (("failed".to_string(), 2), ("failed".to_string(), 2))
        );
    }
}
