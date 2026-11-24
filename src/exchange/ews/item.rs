//! EWS items: mail, notes and (through `groupware`) events, contacts and tasks. Mail is read with `Email/get`, written with `Email/set` and `Email/import`,
//! and sent with `EmailSubmission/set`, so the Postmark checks, quota, sharing rights and the change log all apply (DESIGN-exchange.md section 6).
//!
//! Ported in behaviour from Stalwart's crates/exchange/src/ews/item/: SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>, SPDX-License-Identifier: AGPL-3.0-only

use super::{
    Cx, R, Reply, fail,
    folder::{self, Loc, Node, folder_id, set_created, set_destroyed, set_updated},
    from_jmap, groupware,
    ids::{self, Id, Kind},
    no_item, result,
};
use crate::{
    exchange::model::Kind as FK,
    jmap_mail::{parse_rfc3339, rfc3339},
};
use axum::body::Bytes;
use exchange_proto::{
    common::time::UtcSeconds,
    ews::{
        Operation, Paging,
        requests::{
            find::FindItem,
            item::{
                CreateItem, DeleteItem, GetItem, MarkAllItemsAsRead, MoveCopyItem, SendItem,
                UpdateItem,
            },
        },
        responses::{
            folder::EmptyMessage,
            item::{FindContent, FindItemMessage, FindRoot, ItemInfoMessage, UpdateItemMessage},
        },
        schema::{
            BaseShape, BodyType, BodyTypeResponse, DisposalType, FlagStatus, ItemQueryTraversal,
            MailboxType, MessageDisposition, ResponseCode, UnindexedField,
        },
        types::{
            address::{EmailAddress, Recipients, SingleRecipient},
            change::ItemChange,
            common::{Body, Flag},
            ids::{BaseItemId, EwsIdStr, ItemId},
            item::{
                Item, ItemFields, MessageFields, MessageItem, MimeContent,
                attachment::{Attachment, AttachmentFields, Attachments, FileAttachmentFields},
                response::ResponseObjectKind,
            },
            path::Path,
            restriction::{CompareOp, CompareRhs, Restriction, SearchNode},
            shape::ItemShape,
            value::{DateTime, Strings, XBinary},
            view::{FieldOrder, ItemView},
        },
    },
};
use serde_json::{Value, json};
use std::borrow::Cow;

/// Mail body ceiling for a composed or imported message (the 35 MB import ceiling of `jmap_mailbox`).
pub(crate) const MAX_MAIL: usize = 35 * 1024 * 1024;

pub(crate) fn item_id(owner: u32, kind: Kind, key: &str, seed: &str) -> ItemId<'static> {
    ItemId {
        id: EwsIdStr::Parsed(Cow::Owned(ids::encode(owner, kind, key))),
        change_key: Some(EwsIdStr::Parsed(Cow::Owned(ids::change_key(seed)))),
    }
}

/// The one id a request names; occurrences and series ranges are not addressable here.
pub(crate) fn plain_id<'a>(b: &'a BaseItemId<'_>) -> R<&'a str> {
    match b {
        BaseItemId::Item(i) => Ok(i.id.as_str()),
        _ => Err(no_item()),
    }
}

pub(crate) fn decode_item(raw: &str) -> R<Id> {
    ids::decode(raw)
        .filter(|i| !i.kind.is_folder())
        .ok_or_else(|| {
            fail(
                ResponseCode::ErrorInvalidIdMalformed,
                "The item id is not valid.",
            )
        })
}

pub(crate) fn utc(t: i64) -> DateTime {
    DateTime::utc(UtcSeconds(t))
}

pub(crate) fn xbin_bytes(x: &XBinary<'_>) -> R<Vec<u8>> {
    match x {
        XBinary::Parsed(t) => {
            let mut v = Vec::new();
            t.decode_into(&mut v, MAX_MAIL).map_err(|_| {
                fail(
                    ResponseCode::ErrorMimeContentInvalid,
                    "The content is not valid base64.",
                )
            })?;
            Ok(v)
        }
        XBinary::Bytes(b) => Ok(b.to_vec()),
        XBinary::Borrowed(b) => Ok(b.to_vec()),
    }
}

// ---- mail: reading ----

const LIGHT: [&str; 12] = [
    "id",
    "blobId",
    "mailboxIds",
    "keywords",
    "size",
    "receivedAt",
    "from",
    "to",
    "cc",
    "subject",
    "preview",
    "hasAttachment",
];
const RICH_EXTRA: [&str; 9] = [
    "messageId",
    "inReplyTo",
    "references",
    "sender",
    "replyTo",
    "bcc",
    "sentAt",
    "textBody",
    "htmlBody",
];

/// Email objects by id (those that are not there, or not visible to me, are simply missing from the answer).
pub(crate) fn fetch_mail(cx: &Cx, owner: u32, keys: &[String], rich: bool) -> R<Vec<Value>> {
    if keys.is_empty() {
        return Ok(vec![]);
    }
    let mut props: Vec<&str> = LIGHT.to_vec();
    if rich {
        props.extend(RICH_EXTRA);
        props.extend(["bodyValues", "attachments"]);
    }
    let r = cx.call(
        owner,
        "Email/get",
        json!({"ids": keys, "properties": props, "fetchAllBodyValues": rich}),
    )?;
    Ok(r["list"].as_array().cloned().unwrap_or_default())
}

fn addr(v: &Value) -> EmailAddress<'static> {
    EmailAddress {
        name: v["name"]
            .as_str()
            .filter(|n| !n.is_empty())
            .map(|n| Cow::Owned(n.to_string())),
        email_address: v["email"].as_str().map(|e| Cow::Owned(e.to_string())),
        routing_type: Some(Cow::Borrowed("SMTP")),
        mailbox_type: Some(MailboxType::OneOff),
        ..Default::default()
    }
}

fn addrs(v: &Value) -> Vec<EmailAddress<'static>> {
    v.as_array().into_iter().flatten().map(addr).collect()
}

fn display(v: &Value) -> String {
    v.as_array()
        .into_iter()
        .flatten()
        .map(|a| {
            a["name"]
                .as_str()
                .filter(|n| !n.is_empty())
                .or(a["email"].as_str())
                .unwrap_or_default()
                .to_string()
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn body_text(v: &Value, list: &str) -> Option<(String, bool)> {
    let part = v[list].as_array()?.first()?;
    let is_html = part["type"].as_str() == Some("text/html");
    let pid = part["partId"].as_str()?;
    Some((v["bodyValues"][pid]["value"].as_str()?.to_string(), is_html))
}

/// The body in the type the client asked for, converting between text and HTML when only the other exists.
fn body_of(v: &Value, want: Option<BodyTypeResponse>) -> Option<Body<'static>> {
    let html = body_text(v, "htmlBody").filter(|b| b.1).map(|b| b.0);
    let text = body_text(v, "textBody").filter(|b| !b.1).map(|b| b.0);
    let (ty, s) = match (want.unwrap_or(BodyTypeResponse::Best), html, text) {
        (BodyTypeResponse::Text, Some(h), None) => (BodyType::Text, mail_parser::html_to_text(&h)),
        (BodyTypeResponse::Text, _, Some(t)) => (BodyType::Text, t),
        (BodyTypeResponse::Html, None, Some(t)) => (BodyType::Html, mail_parser::text_to_html(&t)),
        (_, Some(h), _) => (BodyType::Html, h),
        (_, None, Some(t)) => (BodyType::Text, t),
        _ => (BodyType::Text, String::new()),
    };
    Some(Body {
        body_type: ty,
        is_truncated: Some(false),
        text: Cow::Owned(s),
    })
}

fn is_rich_path(p: &Path<'_>) -> bool {
    match p {
        Path::Field(f) => {
            let n = f.as_str();
            n.contains("Body")
                || n.contains("MimeContent")
                || n.contains("Attachments")
                || n.contains("InternetMessage")
                || n.contains("References")
                || n.contains("ReplyTo")
                || n.contains("Bcc")
                || n.contains("InReplyTo")
                || n.contains("DateTimeSent")
                || n.contains("Sender")
        }
        _ => false,
    }
}

/// Whether a read needs the parsed message (bodies, headers, attachments), which costs a blob read and a parse.
pub(crate) fn needs_rich(shape: &ItemShape<'_>, listing: bool) -> bool {
    shape.include_mime
        || shape.body_type.is_some()
        || shape.additional.iter().any(is_rich_path)
        || (!listing && shape.base != BaseShape::IdOnly)
        || (listing && shape.base == BaseShape::AllProperties)
}

fn mailbox_of(cx: &Cx, owner: u32, v: &Value) -> R<(String, bool)> {
    let all = folder::folders(cx, owner)?;
    let mut keys: Vec<&String> = v["mailboxIds"]
        .as_object()
        .map(|m| m.keys().collect())
        .unwrap_or_default();
    keys.sort();
    for k in keys {
        if let Some(f) = all.iter().find(|f| &f.f.id == k) {
            return Ok((k.clone(), f.f.kind == FK::Notes));
        }
    }
    Err(no_item())
}

pub(crate) fn mail_item(
    cx: &Cx,
    owner: u32,
    v: &Value,
    shape: &ItemShape<'_>,
    rich: bool,
) -> R<Item<'static>> {
    let key = v["id"].as_str().unwrap_or_default();
    let (mailbox, is_note) = mailbox_of(cx, owner, v)?;
    let kws: Vec<&str> = v["keywords"]
        .as_object()
        .map(|k| k.keys().map(String::as_str).collect())
        .unwrap_or_default();
    let mut seed = format!("{key}:{mailbox}");
    for k in &kws {
        seed.push(':');
        seed.push_str(k);
    }
    let mut it = ItemFields {
        item_id: Some(item_id(owner, Kind::Email, key, &seed)),
        ..Default::default()
    };
    let mut msg = MessageFields::default();
    if shape.base != BaseShape::IdOnly || !shape.additional.is_empty() {
        let received = parse_rfc3339(v["receivedAt"].as_str().unwrap_or_default()).unwrap_or(0);
        it.parent_folder_id = Some(folder_id(
            ids::encode(owner, Kind::Mailbox, &mailbox),
            &mailbox,
        ));
        it.item_class = Some(Cow::Borrowed(if is_note {
            "IPM.StickyNote"
        } else {
            "IPM.Note"
        }));
        it.subject = Some(Cow::Owned(
            v["subject"].as_str().unwrap_or_default().to_string(),
        ));
        it.date_time_received = Some(utc(received));
        it.date_time_created = Some(utc(received));
        it.size = Some(v["size"].as_i64().unwrap_or(0) as i32);
        it.has_attachments = Some(v["hasAttachment"].as_bool().unwrap_or(false));
        it.is_draft = Some(kws.contains(&"$draft"));
        it.is_submitted = Some(false);
        it.is_resend = Some(false);
        it.is_unmodified = Some(true);
        it.preview = v["preview"].as_str().map(|p| Cow::Owned(p.to_string()));
        it.display_to = Some(Cow::Owned(display(&v["to"])));
        it.display_cc = Some(Cow::Owned(display(&v["cc"])));
        it.importance = Some(exchange_proto::ews::schema::Importance::Normal);
        it.sensitivity = Some(exchange_proto::ews::schema::Sensitivity::Normal);
        let cats: Vec<Cow<'static, str>> = kws
            .iter()
            .filter(|k| !k.starts_with('$'))
            .map(|k| Cow::Owned(k.to_string()))
            .collect();
        if !cats.is_empty() {
            it.categories = Some(Strings(cats));
        }
        it.flag = Some(Flag {
            flag_status: Some(if kws.contains(&"$flagged") {
                FlagStatus::Flagged
            } else {
                FlagStatus::NotFlagged
            }),
            ..Default::default()
        });
        let me = cx
            .store()
            .account_row(owner)
            .ok()
            .flatten()
            .map(|r| r.email)
            .unwrap_or_default();
        it.is_from_me = Some(v["from"].as_array().into_iter().flatten().any(|a| {
            a["email"]
                .as_str()
                .is_some_and(|e| e.eq_ignore_ascii_case(&me))
        }));
        msg.is_read = Some(kws.contains(&"$seen"));
        msg.from = v["from"]
            .as_array()
            .and_then(|a| a.first())
            .map(|a| SingleRecipient(addr(a)));
        msg.to_recipients = Some(Recipients(addrs(&v["to"])));
        msg.cc_recipients = Some(Recipients(addrs(&v["cc"])));
        if rich {
            msg.sender = v["sender"]
                .as_array()
                .and_then(|a| a.first())
                .map(|a| SingleRecipient(addr(a)))
                .or_else(|| msg.from.clone());
            msg.bcc_recipients = Some(Recipients(addrs(&v["bcc"])));
            let rt = addrs(&v["replyTo"]);
            if !rt.is_empty() {
                msg.reply_to = Some(Recipients(rt));
            }
            msg.internet_message_id = v["messageId"][0]
                .as_str()
                .map(|m| Cow::Owned(format!("<{m}>")));
            msg.references = v["references"].as_array().map(|r| {
                Cow::Owned(
                    r.iter()
                        .filter_map(|x| x.as_str())
                        .map(|x| format!("<{x}>"))
                        .collect::<Vec<_>>()
                        .join(" "),
                )
            });
            it.in_reply_to = v["inReplyTo"][0]
                .as_str()
                .map(|m| Cow::Owned(format!("<{m}>")));
            if let Some(t) = v["sentAt"].as_str().and_then(parse_rfc3339) {
                it.date_time_sent = Some(utc(t));
            }
            it.body = body_of(v, shape.body_type);
            it.text_body = body_of(v, Some(BodyTypeResponse::Text));
            it.normalized_body = it.body.clone();
            let atts: Vec<Attachment<'static>> = v["attachments"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|a| attachment_of(owner, key, a))
                .collect();
            if !atts.is_empty() {
                it.attachments = Some(Attachments(atts));
            }
            if shape.include_mime {
                let raw = cx
                    .store()
                    .blob(v["blobId"].as_str().unwrap_or_default())
                    .ok()
                    .flatten()
                    .ok_or_else(no_item)?;
                it.mime_content = Some(MimeContent {
                    character_set: Some(Cow::Borrowed("UTF-8")),
                    content: XBinary::Bytes(Bytes::from(raw)),
                });
            }
        }
    }
    Ok(Item::Message(Box::new(MessageItem {
        item: it,
        message: msg,
    })))
}

pub(crate) fn attachment_id(owner: u32, email: &str, part: &str) -> String {
    ids::encode(owner, Kind::Attach, &format!("{email}p{part}"))
}

fn attachment_of(owner: u32, email: &str, a: &Value) -> Attachment<'static> {
    let part = a["partId"].as_str().unwrap_or_default();
    Attachment::File(
        AttachmentFields {
            attachment_id: Some(exchange_proto::ews::types::ids::AttachmentId {
                id: EwsIdStr::Parsed(Cow::Owned(attachment_id(owner, email, part))),
                root_item_id: Some(EwsIdStr::Parsed(Cow::Owned(ids::encode(
                    owner,
                    Kind::Email,
                    email,
                )))),
                root_item_change_key: None,
            }),
            name: Some(Cow::Owned(
                a["name"].as_str().unwrap_or("attachment").to_string(),
            )),
            content_type: a["type"].as_str().map(|t| Cow::Owned(t.to_string())),
            content_id: a["cid"]
                .as_str()
                .map(|c| Cow::Owned(c.trim_matches(['<', '>']).to_string())),
            size: Some(a["size"].as_i64().unwrap_or(0) as i32),
            is_inline: Some(a["disposition"].as_str() == Some("inline")),
            ..Default::default()
        },
        FileAttachmentFields::default(),
    )
}

// ---- GetItem / FindItem ----

pub(crate) fn load_item(
    cx: &Cx,
    raw: &str,
    shape: &ItemShape<'_>,
    listing: bool,
) -> R<Item<'static>> {
    let id = decode_item(raw)?;
    match id.kind {
        Kind::Email => {
            let rich = needs_rich(shape, listing);
            let v = fetch_mail(cx, id.owner, std::slice::from_ref(&id.key), rich)?
                .into_iter()
                .next()
                .ok_or_else(no_item)?;
            mail_item(cx, id.owner, &v, shape, rich)
        }
        // events, tasks and contacts are reachable only in my own account (sharing covers mailboxes)
        Kind::Event | Kind::Contact if id.owner == cx.me => groupware::get(cx, &id, shape),
        _ => Err(no_item()),
    }
}

pub(crate) fn get_item(cx: &Cx, r: &GetItem<'_>) -> Reply {
    let msgs: Vec<_> = r
        .item_ids
        .iter()
        .map(|b| {
            result(plain_id(b).and_then(|raw| {
                Ok(ItemInfoMessage {
                    items: vec![load_item(cx, raw, &r.shape, false)?],
                })
            }))
        })
        .collect();
    cx.shape_a(Operation::GetItem, msgs)
}

fn sort_of(order: &[FieldOrder<'_>]) -> Value {
    let Some(o) = order.first() else {
        return json!([{"property": "receivedAt", "isAscending": false}]);
    };
    let prop = match &o.path {
        Path::Field(UnindexedField::ItemSubject) => "subject",
        Path::Field(UnindexedField::ItemSize) => "size",
        Path::Field(UnindexedField::MessageFrom | UnindexedField::MessageSender) => "from",
        _ => "receivedAt",
    };
    json!([{"property": prop, "isAscending": o.order == exchange_proto::ews::schema::SortDirection::Ascending}])
}

/// A mail restriction as a JMAP filter. What has no JMAP form is refused loudly (a silent wider answer would show the client the wrong mail).
fn filter_of(r: &Restriction<'_>, i: usize) -> R<Value> {
    let bad = || {
        fail(
            ResponseCode::ErrorUnsupportedQueryFilter,
            "That restriction is not supported on this server.",
        )
    };
    let kids = |range: &std::ops::Range<u16>| -> R<Vec<Value>> {
        r.children[range.start as usize..range.end as usize]
            .iter()
            .map(|c| filter_of(r, c.index()))
            .collect()
    };
    Ok(match r.nodes.get(i).ok_or_else(bad)? {
        SearchNode::And(rg) => json!({"operator": "AND", "conditions": kids(rg)?}),
        SearchNode::Or(rg) => json!({"operator": "OR", "conditions": kids(rg)?}),
        SearchNode::Not(n) => json!({"operator": "NOT", "conditions": [filter_of(r, n.index())?]}),
        SearchNode::Contains {
            path: Path::Field(f),
            value,
            ..
        } => match f {
            UnindexedField::ItemSubject => json!({"subject": value}),
            UnindexedField::ItemBody | UnindexedField::ItemTextBody => json!({"body": value}),
            UnindexedField::MessageFrom | UnindexedField::MessageSender => json!({"from": value}),
            UnindexedField::MessageToRecipients => json!({"to": value}),
            UnindexedField::MessageCcRecipients => json!({"cc": value}),
            _ => return Err(bad()),
        },
        SearchNode::Compare {
            op,
            path: Path::Field(f),
            rhs: CompareRhs::Constant(c),
        } => match (f, op) {
            (UnindexedField::MessageIsRead, CompareOp::IsEqualTo) => {
                json!({(if c.trim() == "true" { "hasKeyword" } else { "notKeyword" }): "$seen"})
            }
            (UnindexedField::MessageIsRead, CompareOp::IsNotEqualTo) => {
                json!({(if c.trim() == "true" { "notKeyword" } else { "hasKeyword" }): "$seen"})
            }
            (UnindexedField::ItemHasAttachments, CompareOp::IsEqualTo) => {
                json!({"hasAttachment": c.trim() == "true"})
            }
            (
                UnindexedField::ItemDateTimeReceived,
                CompareOp::IsGreaterThan | CompareOp::IsGreaterThanOrEqualTo,
            ) => {
                json!({"after": rfc3339(DateTime::parse_text(c).and_then(|d| d.to_utc()).ok_or_else(bad)?.0)})
            }
            (
                UnindexedField::ItemDateTimeReceived,
                CompareOp::IsLessThan | CompareOp::IsLessThanOrEqualTo,
            ) => {
                json!({"before": rfc3339(DateTime::parse_text(c).and_then(|d| d.to_utc()).ok_or_else(bad)?.0)})
            }
            _ => return Err(bad()),
        },
        _ => return Err(bad()),
    })
}

pub(crate) fn find_item(cx: &Cx, r: &FindItem<'_>) -> Reply {
    let rich = needs_rich(&r.shape, true);
    let (off, max) = match &r.view {
        Some(ItemView::Indexed(v)) => (
            v.offset.max(0) as u64,
            v.max_entries.map(|m| m.min(1000) as u64),
        ),
        Some(ItemView::Calendar { max_entries, .. } | ItemView::Contacts { max_entries, .. }) => {
            (0, max_entries.map(|m| m.min(1000) as u64))
        }
        _ => (0, None),
    };
    let max = max.unwrap_or(500);
    let msgs: Vec<_> = r
        .parent_folder_ids
        .iter()
        .map(|p| {
            result((|| {
                if r.traversal != ItemQueryTraversal::Shallow {
                    // ponytail: soft-deleted and associated items are not kept apart (recovery is below JMAP); they answer as an empty folder
                    return Ok(empty_find());
                }
                let loc = folder::resolve(cx, p)?;
                let Node::F(v) = &loc.node else { return Ok(empty_find()) };
                let (items, total) = match v.f.kind {
                    FK::Mail | FK::Notes => {
                        let mut conds = vec![json!({"inMailbox": v.f.id})];
                        if let Some(res) = &r.restriction {
                            conds.push(filter_of(res, res.root.index())?);
                        }
                        if let Some(q) = &r.query_string {
                            conds.push(json!({"text": q.text.trim()}));
                        }
                        let q = cx.call(loc.owner, "Email/query", json!({"filter": {"operator": "AND", "conditions": conds}, "sort": sort_of(r.sort_order.as_deref().unwrap_or_default()), "position": off, "limit": max, "calculateTotal": true}))?;
                        let keys: Vec<String> = q["ids"].as_array().into_iter().flatten().filter_map(|i| i.as_str().map(String::from)).collect();
                        let got = fetch_mail(cx, loc.owner, &keys, rich)?;
                        let items = keys.iter().filter_map(|k| got.iter().find(|g| g["id"] == k.as_str())).map(|g| mail_item(cx, loc.owner, g, &r.shape, rich)).collect::<R<Vec<_>>>()?;
                        (items, q["total"].as_u64().unwrap_or(0))
                    }
                    _ if loc.owner != cx.me => (vec![], 0),
                    _ => groupware::find(cx, v, r, off, max)?,
                };
                let shown = off + items.len() as u64;
                Ok(FindItemMessage {
                    root: Some(FindRoot {
                        paging: Paging { indexed_paging_offset: Some(shown as i32), numerator_offset: None, absolute_denominator: None, includes_last_item_in_range: Some(shown >= total), total_items_in_view: total as i32 },
                        content: FindContent::Items(items),
                    }),
                })
            })())
        })
        .collect();
    cx.shape_a(Operation::FindItem, msgs)
}

fn empty_find() -> FindItemMessage<'static> {
    FindItemMessage {
        root: Some(FindRoot {
            paging: Paging {
                indexed_paging_offset: Some(0),
                numerator_offset: None,
                absolute_denominator: None,
                includes_last_item_in_range: Some(true),
                total_items_in_view: 0,
            },
            content: FindContent::Items(vec![]),
        }),
    }
}

// ---- writing mail ----

fn upload(cx: &Cx, bytes: &[u8]) -> R<String> {
    let s = cx.store();
    let blob = s.put_blob(bytes).map_err(|e| from_jmap(&e.to_string()))?;
    // ponytail: the staging row JMAP's upload endpoint writes, so Email/import can read the blob as mine
    s.read(|c| {
        Ok(c.execute(
            "INSERT OR IGNORE INTO uploads VALUES (?,?,?,?)",
            rusqlite::params![cx.me, blob, bytes.len() as i64, "message/rfc822"],
        )?)
    })
    .map_err(|e| from_jmap(&e.to_string()))?;
    Ok(blob)
}

/// Put a message in a mailbox of mine; returns the new email id.
pub(crate) fn import(cx: &Cx, mailbox: &str, raw: &[u8], keywords: &[&str]) -> R<String> {
    if raw.len() > MAX_MAIL {
        return Err(fail(
            ResponseCode::ErrorMessageSizeExceeded,
            "The message is larger than the server accepts.",
        ));
    }
    let blob = upload(cx, raw)?;
    let kw: serde_json::Map<String, Value> = keywords
        .iter()
        .map(|k| (k.to_string(), json!(true)))
        .collect();
    let r = cx.mine(
        "Email/import",
        json!({"emails": {"i": {"blobId": blob, "mailboxIds": {mailbox: true}, "keywords": kw}}}),
    )?;
    set_created(&r, "i").map(|v| v["id"].as_str().unwrap_or_default().to_string())
}

/// A message built from the wire fields (no MimeContent): the plain compose path.
fn compose(cx: &Cx, m: &MessageItem<'_>, reply_to: Option<&Value>) -> R<Vec<u8>> {
    use mail_builder::{MessageBuilder, headers::address::Address};
    let own = cx
        .store()
        .account_row(cx.me)
        .ok()
        .flatten()
        .map(|r| r.email)
        .unwrap_or_default();
    let from = m
        .message
        .from
        .as_ref()
        .map(|f| &f.0)
        .filter(|f| f.has_address());
    let from_addr = from
        .and_then(|f| f.email_address.as_deref())
        .unwrap_or(&own)
        .to_string();
    let from_name = from.and_then(|f| f.name.as_deref()).map(String::from);
    let list = |r: &Option<Recipients<'_>>| -> Vec<Address<'static>> {
        r.iter()
            .flat_map(|r| r.0.iter())
            .filter(|a| a.has_address())
            .map(|a| {
                Address::new_address(
                    a.name.as_deref().map(|n| n.to_string()),
                    a.email_address.as_deref().unwrap_or_default().to_string(),
                )
            })
            .collect()
    };
    let domain = from_addr
        .rsplit_once('@')
        .map_or("localhost", |(_, d)| d)
        .to_string();
    let mut b = MessageBuilder::new()
        .from(Address::new_address(from_name, from_addr))
        .message_id(format!(
            "{}@{domain}",
            crate::store::random_hex(12).map_err(|e| from_jmap(&e.to_string()))?
        ))
        .date(crate::store::now() as u64);
    let (to, cc, bcc) = (
        list(&m.message.to_recipients),
        list(&m.message.cc_recipients),
        list(&m.message.bcc_recipients),
    );
    if !to.is_empty() {
        b = b.to(Address::new_list(to));
    }
    if !cc.is_empty() {
        b = b.cc(Address::new_list(cc));
    }
    if !bcc.is_empty() {
        b = b.bcc(Address::new_list(bcc));
    }
    let mut subject = m.item.subject.as_deref().unwrap_or_default().to_string();
    let mut body = m.item.body.clone();
    if let Some(orig) = reply_to {
        if let Some(mid) = orig["messageId"][0].as_str() {
            b = b.in_reply_to(mid.to_string());
            let mut refs: Vec<String> = orig["references"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|x| x.as_str().map(String::from))
                .collect();
            refs.push(mid.to_string());
            b = b.references(refs);
        }
        if subject.is_empty() {
            subject = format!("Re: {}", orig["subject"].as_str().unwrap_or_default());
        }
    }
    b = b.subject(subject);
    match body.take() {
        Some(Body {
            body_type: BodyType::Html,
            text,
            ..
        }) => b = b.html_body(text.into_owned()),
        Some(Body { text, .. }) => b = b.text_body(text.into_owned()),
        None => b = b.text_body(String::new()),
    }
    if let Some(a) = &m.item.attachments {
        for att in &a.0 {
            if let Attachment::File(f, c) = att {
                let data = c
                    .content
                    .as_ref()
                    .map(xbin_bytes)
                    .transpose()?
                    .unwrap_or_default();
                let name = f.name.as_deref().unwrap_or("attachment").to_string();
                let ct = f
                    .content_type
                    .as_deref()
                    .unwrap_or("application/octet-stream")
                    .to_string();
                b = match f
                    .content_id
                    .as_deref()
                    .filter(|_| f.is_inline == Some(true))
                {
                    Some(cid) => b.inline(ct, cid.to_string(), data),
                    None => b.attachment(ct, name, data),
                };
            }
        }
    }
    let mut raw = Vec::new();
    b.write_to(&mut raw).map_err(|e| {
        fail(
            ResponseCode::ErrorMimeContentConversionFailed,
            e.to_string(),
        )
    })?;
    Ok(raw)
}

fn recipients_of(raw: &[u8]) -> usize {
    use mail_parser::MessageParser;
    MessageParser::default()
        .parse(raw)
        .map(|m| {
            [m.to(), m.cc(), m.bcc()]
                .iter()
                .flatten()
                .map(|a| a.iter().count())
                .sum()
        })
        .unwrap_or(0)
}

fn from_of(raw: &[u8]) -> Option<String> {
    mail_parser::MessageParser::default()
        .parse(raw)?
        .from()?
        .first()?
        .address()
        .map(|a| a.to_lowercase())
}

/// Queue a saved message for sending as me. A From that is not one of my own addresses is refused (no send on behalf; decided).
pub(crate) fn submit(cx: &Cx, email: &str, raw: &[u8], then: Value) -> R<()> {
    if recipients_of(raw) == 0 {
        return Err(fail(
            ResponseCode::ErrorMissingRecipients,
            "The message has no recipients.",
        ));
    }
    let from = from_of(raw).ok_or_else(|| {
        fail(
            ResponseCode::ErrorSendAsDenied,
            "The message has no From address.",
        )
    })?;
    let ident = cx
        .store()
        .identities(cx.me)
        .map_err(|e| from_jmap(&e.to_string()))?
        .into_iter()
        .find(|(_, e)| e.eq_ignore_ascii_case(&from))
        .ok_or_else(|| {
            fail(
                ResponseCode::ErrorSendAsDenied,
                "You may only send as your own addresses.",
            )
        })?;
    let mut args = json!({"create": {"s": {"identityId": ident.0, "emailId": email}}});
    if !then.is_null() {
        args["onSuccessUpdateEmail"] = json!({"#s": then});
    }
    let r = cx.mine("EmailSubmission/set", args)?;
    set_created(&r, "s").map(|_| ())
}

fn special(cx: &Cx, role: &str) -> R<String> {
    folder::folders(cx, cx.me)?
        .iter()
        .find(|f| f.f.role.as_deref() == Some(role))
        .map(|f| f.f.id.clone())
        .ok_or_else(|| {
            fail(
                ResponseCode::ErrorSavedItemFolderNotFound,
                "The saved-items folder does not exist.",
            )
        })
}

fn saved_folder(cx: &Cx, r: &CreateItem<'_>, default_role: &str) -> R<Loc> {
    match &r.saved_item_folder_id {
        Some(t) => folder::resolve_target(cx, t).map_err(|_| {
            fail(
                ResponseCode::ErrorSavedItemFolderNotFound,
                "The saved-items folder could not be found.",
            )
        }),
        None => {
            let id = special(cx, default_role)?;
            folder::resolve_id(cx, &ids::encode(cx.me, Kind::Mailbox, &id))
        }
    }
}

fn create_mail(cx: &Cx, r: &CreateItem<'_>, it: &Item<'_>) -> R<ItemInfoMessage<'static>> {
    let disposition = r
        .message_disposition
        .unwrap_or(MessageDisposition::SaveOnly);
    let sending = disposition != MessageDisposition::SaveOnly;
    let shape = ItemShape {
        base: BaseShape::IdOnly,
        include_mime: false,
        body_type: None,
        unique_body_type: None,
        normalized_body_type: None,
        filter_html: false,
        convert_html_to_utf8: false,
        inline_image_url_template: None,
        block_external_images: false,
        add_blank_target: false,
        max_body_size: None,
        additional: vec![],
    };
    let (m, reference): (MessageItem<'_>, Option<(ResponseObjectKind, String)>) = match it {
        Item::Message(m) => ((**m).clone(), None),
        Item::ResponseObject(kind, o)
            if matches!(
                kind,
                ResponseObjectKind::ReplyTo
                    | ResponseObjectKind::ReplyAll
                    | ResponseObjectKind::Forward
            ) =>
        {
            let rid = o
                .extra
                .reference_item_id
                .as_ref()
                .map(|i| i.id.as_str().to_string())
                .ok_or_else(|| {
                    fail(
                        ResponseCode::ErrorMissingInformationReferenceItemId,
                        "A response needs the id of the item it answers.",
                    )
                })?;
            let mut mi = MessageItem {
                item: o.item.clone(),
                message: o.message.clone(),
            };
            if mi.item.body.is_none() {
                mi.item.body = o.extra.new_body_content.clone();
            }
            (mi, Some((*kind, rid)))
        }
        _ => {
            return Err(fail(
                ResponseCode::ErrorInvalidItemForOperationCreateItem,
                "That item type cannot be created in a mail folder.",
            ));
        }
    };
    let target = saved_folder(cx, r, if sending { "sent" } else { "drafts" })?;
    if target.owner != cx.me {
        // creating in a shared mailbox is a write the share's add right governs, but sending from there would be send-on-behalf
        if sending {
            return Err(fail(
                ResponseCode::ErrorSendAsDenied,
                "Sending on behalf of another mailbox is not supported.",
            ));
        }
    }
    let Node::F(tf) = &target.node else {
        return Err(fail(
            ResponseCode::ErrorSavedItemFolderNotFound,
            "Items cannot be saved in a root folder.",
        ));
    };
    let orig = match &reference {
        Some((_, rid)) => {
            let id = decode_item(rid)?;
            Some(
                fetch_mail(cx, id.owner, std::slice::from_ref(&id.key), true)?
                    .into_iter()
                    .next()
                    .ok_or_else(no_item)?,
            )
        }
        None => None,
    };
    let raw = match &m.item.mime_content {
        Some(mc) => xbin_bytes(&mc.content)?,
        None => {
            let mut mm = m.clone();
            if let (Some((kind, _)), Some(o)) = (&reference, &orig) {
                fill_reply(*kind, o, &mut mm);
            }
            compose(cx, &mm, orig.as_ref())?
        }
    };
    let keywords: Vec<&str> = if sending {
        vec!["$seen"]
    } else if tf.f.role.as_deref() == Some("drafts") {
        vec!["$draft"]
    } else if m.message.is_read == Some(true) {
        vec!["$seen"]
    } else {
        vec![]
    };
    let into = if sending && disposition == MessageDisposition::SendOnly {
        special(cx, "sent")?
    } else {
        tf.f.id.clone()
    };
    let id = if target.owner == cx.me {
        import(cx, &into, &raw, &keywords)?
    } else {
        // a shared mailbox: the copy goes through the sharing layer's add right, which Email/import does not offer; refused (ponytail)
        return Err(fail(
            ResponseCode::ErrorCreateItemAccessDenied,
            "Creating items in a shared mailbox is not supported.",
        ));
    };
    if sending {
        let then = if disposition == MessageDisposition::SendOnly {
            Value::Null
        } else {
            Value::Null
        };
        submit(cx, &id, &raw, then)?;
        if disposition == MessageDisposition::SendOnly {
            // no copy was asked for: drop the staged one once queued
            let d = cx.mine("Email/set", json!({"destroy": [id]}))?;
            set_destroyed(&d, &id)?;
            return Ok(ItemInfoMessage { items: vec![] });
        }
    }
    let v = fetch_mail(cx, cx.me, std::slice::from_ref(&id), false)?
        .into_iter()
        .next()
        .ok_or_else(no_item)?;
    Ok(ItemInfoMessage {
        items: vec![mail_item(cx, cx.me, &v, &shape, false)?],
    })
}

/// Reply, reply-all and forward: recipients and quoted text from the original (ponytail: plain-text quoting, no Outlook-style header block).
fn fill_reply(kind: ResponseObjectKind, o: &Value, m: &mut MessageItem<'_>) {
    let subj = o["subject"].as_str().unwrap_or_default();
    let fwd = kind == ResponseObjectKind::Forward;
    let pre = if fwd { "Fwd: " } else { "Re: " };
    if m.item.subject.is_none() {
        m.item.subject = Some(Cow::Owned(
            if subj.to_lowercase().starts_with(&pre.to_lowercase()) {
                subj.to_string()
            } else {
                format!("{pre}{subj}")
            },
        ));
    }
    if !fwd
        && m.message
            .to_recipients
            .as_ref()
            .is_none_or(|r| r.0.is_empty())
    {
        let back = if o["replyTo"].as_array().is_some_and(|a| !a.is_empty()) {
            &o["replyTo"]
        } else {
            &o["from"]
        };
        let mut to = addrs(back);
        if kind == ResponseObjectKind::ReplyAll {
            to.extend(addrs(&o["to"]));
            m.message.cc_recipients = Some(Recipients(addrs(&o["cc"])));
        }
        m.message.to_recipients = Some(Recipients(to));
    }
    let quoted = body_text(o, "textBody")
        .filter(|b| !b.1)
        .map(|b| b.0)
        .or_else(|| body_text(o, "htmlBody").map(|b| mail_parser::html_to_text(&b.0)))
        .unwrap_or_default();
    let new = m
        .item
        .body
        .as_ref()
        .map(|b| b.text.to_string())
        .unwrap_or_default();
    let who = o["from"][0]["email"].as_str().unwrap_or("the sender");
    let head = if fwd {
        "---------- Forwarded message ----------".to_string()
    } else {
        format!(
            "On {}, {who} wrote:",
            o["receivedAt"].as_str().unwrap_or_default()
        )
    };
    let q: String = quoted
        .lines()
        .map(|l| {
            if fwd {
                format!("{l}\n")
            } else {
                format!("> {l}\n")
            }
        })
        .collect();
    m.item.body = Some(Body {
        body_type: BodyType::Text,
        is_truncated: None,
        text: Cow::Owned(format!("{new}\n\n{head}\n{q}")),
    });
}

pub(crate) fn create_item(cx: &Cx, r: &CreateItem<'_>) -> Reply {
    let msgs: Vec<_> = r
        .items
        .iter()
        .map(|it| {
            result(match it {
                Item::Message(_) | Item::ResponseObject(..) => match it {
                    Item::ResponseObject(k, _)
                        if matches!(
                            k,
                            ResponseObjectKind::Accept
                                | ResponseObjectKind::TentativelyAccept
                                | ResponseObjectKind::Decline
                        ) =>
                    {
                        groupware::respond(cx, *k, it, r)
                    }
                    _ => create_mail(cx, r, it),
                },
                Item::CalendarItem(_) | Item::Contact(_) | Item::Task(_) => {
                    groupware::create(cx, r, it)
                }
                Item::Item(f)
                    if f.item_class
                        .as_deref()
                        .is_some_and(|c| c.starts_with("IPM.StickyNote")) =>
                {
                    groupware::create_note(cx, r, f)
                }
                _ => Err(fail(
                    ResponseCode::ErrorInvalidItemForOperationCreateItem,
                    "That item type cannot be created.",
                )),
            })
        })
        .collect();
    cx.shape_a(Operation::CreateItem, msgs)
}

// ---- UpdateItem ----

/// The change of one field of a mail as a JMAP patch. A received message's text, recipients and subject are read-only (decided, as Stalwart).
fn mail_patch(changes: &[&ItemChange<'_>]) -> R<serde_json::Map<String, Value>> {
    let mut p = serde_json::Map::new();
    let no = |what: &str| {
        fail(
            ResponseCode::ErrorInvalidPropertySet,
            format!("{what} of a message cannot be changed on this server."),
        )
    };
    for ch in changes.iter().copied() {
        match ch {
            ItemChange::Set {
                path: Path::Field(UnindexedField::MessageIsRead),
                value,
            } => {
                let read = match value {
                    Item::Message(m) => m.message.is_read,
                    _ => None,
                }
                .ok_or_else(|| {
                    fail(
                        ResponseCode::ErrorInvalidPropertySet,
                        "IsRead needs a value.",
                    )
                })?;
                p.insert(
                    "keywords/$seen".into(),
                    if read { json!(true) } else { Value::Null },
                );
            }
            ItemChange::Set {
                path: Path::Field(UnindexedField::ItemFlag),
                value,
            } => {
                let f = match value {
                    Item::Message(m) => m.item.flag.clone(),
                    Item::Item(i) => i.flag.clone(),
                    _ => None,
                };
                let flagged = f
                    .and_then(|f| f.flag_status)
                    .is_some_and(|s| s == FlagStatus::Flagged);
                p.insert(
                    "keywords/$flagged".into(),
                    if flagged { json!(true) } else { Value::Null },
                );
            }
            ItemChange::Delete(Path::Field(UnindexedField::ItemFlag)) => {
                p.insert("keywords/$flagged".into(), Value::Null);
            }
            ItemChange::Set {
                path: Path::Field(UnindexedField::ItemCategories),
                value,
            } => {
                let cats: Vec<String> = match value {
                    Item::Message(m) => m.item.categories.as_ref(),
                    Item::Item(i) => i.categories.as_ref(),
                    _ => None,
                }
                .map(|c| c.0.iter().map(|s| s.to_lowercase()).collect())
                .unwrap_or_default();
                p.insert("categories".into(), json!(cats));
            }
            ItemChange::Delete(Path::Field(UnindexedField::ItemCategories)) => {
                p.insert("categories".into(), json!([]));
            }
            // ponytail: extended properties (Evolution writes icon index, last verb, its own flags) are accepted and not stored
            ItemChange::Set {
                path: Path::Extended(_),
                ..
            }
            | ItemChange::Delete(Path::Extended(_)) => {}
            ItemChange::Set {
                path: Path::Field(f),
                ..
            }
            | ItemChange::Delete(Path::Field(f)) => return Err(no(f.as_str())),
            _ => return Err(no("This property")),
        }
    }
    Ok(p)
}

pub(crate) fn update_item(cx: &Cx, r: &UpdateItem<'_>) -> Reply {
    let shape = ItemShape {
        base: BaseShape::IdOnly,
        include_mime: false,
        body_type: None,
        unique_body_type: None,
        normalized_body_type: None,
        filter_html: false,
        convert_html_to_utf8: false,
        inline_image_url_template: None,
        block_external_images: false,
        add_blank_target: false,
        max_body_size: None,
        additional: vec![],
    };
    let msgs: Vec<_> = r
        .item_changes
        .iter()
        .map(|u| {
            result((|| {
                let raw = plain_id(&u.id)?;
                let id = decode_item(raw)?;
                match id.kind {
                    Kind::Email => {
                        // subject, body and recipients only on a draft, which is rebuilt (so its id changes); flags and categories on any message
                        let (content, flags): (Vec<&ItemChange<'_>>, Vec<&ItemChange<'_>>) = u
                            .changes
                            .iter()
                            .partition(|c| super::attach::is_content_change(c));
                        let mut id = id;
                        if !content.is_empty() {
                            if id.owner != cx.me {
                                return Err(no_item());
                            }
                            id.key = super::attach::edit_draft(cx, raw, &content)?;
                        }
                        let mut patch = mail_patch(&flags)?;
                        // categories are the keywords that do not start with `$`: replace them as a set
                        if let Some(Value::Array(cats)) = patch.remove("categories") {
                            let cur =
                                fetch_mail(cx, id.owner, std::slice::from_ref(&id.key), false)?
                                    .into_iter()
                                    .next()
                                    .ok_or_else(no_item)?;
                            for k in cur["keywords"]
                                .as_object()
                                .into_iter()
                                .flatten()
                                .map(|(k, _)| k)
                            {
                                if !k.starts_with('$') && !cats.iter().any(|c| c == k) {
                                    patch.insert(format!("keywords/{k}"), Value::Null);
                                }
                            }
                            for c in cats {
                                patch.insert(
                                    format!("keywords/{}", c.as_str().unwrap_or_default()),
                                    json!(true),
                                );
                            }
                        }
                        let res = cx.call(
                            id.owner,
                            "Email/set",
                            json!({"update": {id.key.clone(): patch}}),
                        )?;
                        set_updated(&res, &id.key)?;
                        let v = fetch_mail(cx, id.owner, std::slice::from_ref(&id.key), false)?
                            .into_iter()
                            .next()
                            .ok_or_else(no_item)?;
                        Ok(UpdateItemMessage {
                            items: vec![mail_item(cx, id.owner, &v, &shape, false)?],
                            conflict_count: Some(0),
                        })
                    }
                    Kind::Event | Kind::Contact if id.owner == cx.me => {
                        groupware::update(cx, &id, u, r)
                    }
                    _ => Err(no_item()),
                }
            })())
        })
        .collect();
    cx.shape_a(Operation::UpdateItem, msgs)
}

// ---- delete, move, copy, send, mark read ----

/// Delete one item. A mail goes to Trash unless it is already there or the delete is hard; calendar objects and contacts are destroyed.
fn delete_one(cx: &Cx, id: &Id, kind: DisposalType) -> R<()> {
    match id.kind {
        Kind::Email => {
            let trash = folder::folders(cx, id.owner)?
                .iter()
                .find(|f| f.f.role.as_deref() == Some("trash"))
                .map(|f| f.f.id.clone());
            let v = fetch_mail(cx, id.owner, std::slice::from_ref(&id.key), false)?
                .into_iter()
                .next()
                .ok_or_else(no_item)?;
            let in_trash = trash
                .as_ref()
                .is_some_and(|t| v["mailboxIds"].get(t).is_some());
            let args = if kind == DisposalType::MoveToDeletedItems && !in_trash && trash.is_some() {
                json!({"update": {id.key.clone(): {"mailboxIds": {trash.unwrap_or_default(): true}}}})
            } else {
                // ponytail: soft delete is the recovery store below JMAP (recovery::archive); here HardDelete and SoftDelete both destroy
                json!({"destroy": [id.key]})
            };
            let moving = args.get("update").is_some();
            let r = cx.call(id.owner, "Email/set", args)?;
            if moving {
                set_updated(&r, &id.key)
            } else {
                set_destroyed(&r, &id.key)
            }
        }
        Kind::Event | Kind::Contact if id.owner == cx.me => groupware::destroy(cx, id),
        _ => Err(no_item()),
    }
}

pub(crate) fn delete_item(cx: &Cx, r: &DeleteItem<'_>) -> Reply {
    let msgs: Vec<_> = r
        .item_ids
        .iter()
        .map(|b| {
            result(
                plain_id(b)
                    .and_then(decode_item)
                    .and_then(|id| delete_one(cx, &id, r.delete_type))
                    .map(|_| EmptyMessage),
            )
        })
        .collect();
    cx.shape_a(Operation::DeleteItem, msgs)
}

pub(crate) fn move_item(cx: &Cx, r: &MoveCopyItem<'_>, copy: bool) -> Reply {
    let to = folder::resolve_target(cx, &r.to_folder_id);
    let shape = ItemShape {
        base: BaseShape::IdOnly,
        include_mime: false,
        body_type: None,
        unique_body_type: None,
        normalized_body_type: None,
        filter_html: false,
        convert_html_to_utf8: false,
        inline_image_url_template: None,
        block_external_images: false,
        add_blank_target: false,
        max_body_size: None,
        additional: vec![],
    };
    let op = if copy {
        Operation::CopyItem
    } else {
        Operation::MoveItem
    };
    let msgs: Vec<_> = r
        .item_ids
        .iter()
        .map(|b| {
            result((|| {
                let id = decode_item(plain_id(b)?)?;
                let to = to.clone().map_err(|_| fail(ResponseCode::ErrorToFolderNotFound, "The destination folder could not be found."))?;
                let Node::F(tf) = &to.node else { return Err(fail(ResponseCode::ErrorMoveCopyFailed, "Items cannot be placed in a root folder.")) };
                // items stay in folders of their own kind, and never cross accounts (decided)
                if id.owner != to.owner || id.kind != Kind::Email || !matches!(tf.f.kind, FK::Mail | FK::Notes) {
                    return Err(fail(ResponseCode::ErrorMoveCopyFailed, "Items can only be moved or copied between mail folders of the same mailbox."));
                }
                if copy {
                    let v = fetch_mail(cx, id.owner, std::slice::from_ref(&id.key), false)?.into_iter().next().ok_or_else(no_item)?;
                    let raw = cx.store().blob(v["blobId"].as_str().unwrap_or_default()).ok().flatten().ok_or_else(no_item)?;
                    let kws: Vec<String> = v["keywords"].as_object().into_iter().flatten().map(|(k, _)| k.clone()).collect();
                    let kws: Vec<&str> = kws.iter().map(String::as_str).collect();
                    if to.owner != cx.me {
                        return Err(fail(ResponseCode::ErrorMoveCopyFailed, "Copies into a shared mailbox are not supported."));
                    }
                    let new = import(cx, &tf.f.id, &raw, &kws)?;
                    let nv = fetch_mail(cx, cx.me, std::slice::from_ref(&new), false)?.into_iter().next().ok_or_else(no_item)?;
                    return Ok(ItemInfoMessage { items: vec![mail_item(cx, cx.me, &nv, &shape, false)?] });
                }
                let res = cx.call(id.owner, "Email/set", json!({"update": {id.key.clone(): {"mailboxIds": {tf.f.id.clone(): true}}}}))?;
                set_updated(&res, &id.key)?;
                let v = fetch_mail(cx, id.owner, std::slice::from_ref(&id.key), false)?.into_iter().next().ok_or_else(no_item)?;
                Ok(ItemInfoMessage { items: vec![mail_item(cx, id.owner, &v, &shape, false)?] })
            })())
        })
        .collect();
    cx.shape_a(op, msgs)
}

/// Copy every message of a mailbox of mine into another (CopyFolder).
pub(crate) fn copy_all(cx: &Cx, from: &str, to: &str) -> R<()> {
    let mut pos = 0;
    loop {
        let q = cx.mine(
            "Email/query",
            json!({"filter": {"inMailbox": from}, "position": pos, "limit": 100}),
        )?;
        let keys: Vec<String> = q["ids"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|i| i.as_str().map(String::from))
            .collect();
        if keys.is_empty() {
            return Ok(());
        }
        pos += keys.len();
        for v in fetch_mail(cx, cx.me, &keys, false)? {
            let raw = cx
                .store()
                .blob(v["blobId"].as_str().unwrap_or_default())
                .ok()
                .flatten()
                .ok_or_else(no_item)?;
            let kws: Vec<String> = v["keywords"]
                .as_object()
                .into_iter()
                .flatten()
                .map(|(k, _)| k.clone())
                .collect();
            let kws: Vec<&str> = kws.iter().map(String::as_str).collect();
            import(cx, to, &raw, &kws)?;
        }
    }
}

pub(crate) fn send_item(cx: &Cx, r: &SendItem<'_>) -> Reply {
    let msgs: Vec<_> = r
        .item_ids
        .iter()
        .map(|b| {
            result((|| {
                let id = decode_item(plain_id(b)?)?;
                if id.kind != Kind::Email {
                    return Err(fail(ResponseCode::ErrorInvalidItemForOperationSendItem, "Only a message can be sent."));
                }
                if id.owner != cx.me {
                    return Err(fail(ResponseCode::ErrorSendAsDenied, "Sending on behalf of another mailbox is not supported."));
                }
                let v = fetch_mail(cx, cx.me, std::slice::from_ref(&id.key), false)?.into_iter().next().ok_or_else(no_item)?;
                let raw = cx.store().blob(v["blobId"].as_str().unwrap_or_default()).ok().flatten().ok_or_else(no_item)?;
                let sent = match &r.saved_item_folder_id {
                    Some(t) => match folder::resolve_target(cx, t)?.node {
                        Node::F(f) => f.f.id,
                        _ => return Err(fail(ResponseCode::ErrorSavedItemFolderNotFound, "The saved-items folder could not be found.")),
                    },
                    None => special(cx, "sent")?,
                };
                // the draft becomes the Sent copy once queued, or goes away if no copy is wanted
                let then = if r.save_item_to_folder { json!({"keywords/$draft": null, "keywords/$seen": true, "mailboxIds": {sent: true}}) } else { Value::Null };
                submit(cx, &id.key, &raw, then)?;
                if !r.save_item_to_folder {
                    let d = cx.mine("Email/set", json!({"destroy": [id.key]}))?;
                    set_destroyed(&d, &id.key)?;
                }
                Ok(EmptyMessage)
            })())
        })
        .collect();
    cx.shape_a(Operation::SendItem, msgs)
}

pub(crate) fn mark_all_read(cx: &Cx, r: &MarkAllItemsAsRead<'_>) -> Reply {
    let msgs: Vec<_> = r
        .folder_ids
        .iter()
        .map(|f| {
            result((|| {
                let loc = folder::resolve(cx, f)?;
                let Node::F(v) = &loc.node else { return Err(fail(ResponseCode::ErrorInvalidFolderTypeForOperation, "The operation is not valid for this folder.")) };
                if !matches!(v.f.kind, FK::Mail | FK::Notes) {
                    return Err(fail(ResponseCode::ErrorInvalidFolderTypeForOperation, "Only mail folders hold messages to mark."));
                }
                let kw = if r.read_flag { "hasKeyword" } else { "notKeyword" };
                let _ = kw;
                let mut pos = 0;
                loop {
                    // the ones that still differ: unread when marking read, read when marking unread
                    let filter = json!({"operator": "AND", "conditions": [{"inMailbox": v.f.id}, {(if r.read_flag { "notKeyword" } else { "hasKeyword" }): "$seen"}]});
                    let q = cx.call(loc.owner, "Email/query", json!({"filter": filter, "limit": 200}))?;
                    let keys: Vec<String> = q["ids"].as_array().into_iter().flatten().filter_map(|i| i.as_str().map(String::from)).collect();
                    if keys.is_empty() {
                        return Ok(EmptyMessage);
                    }
                    let upd: serde_json::Map<String, Value> = keys.iter().map(|k| (k.clone(), json!({"keywords/$seen": if r.read_flag { json!(true) } else { Value::Null }}))).collect();
                    let res = cx.call(loc.owner, "Email/set", json!({"update": upd}))?;
                    for k in &keys {
                        set_updated(&res, k)?;
                    }
                    pos += keys.len();
                    if pos > 100_000 {
                        return Err(fail(ResponseCode::ErrorInternalServerError, "Too many items."));
                    }
                }
            })())
        })
        .collect();
    cx.shape_a(Operation::MarkAllItemsAsRead, msgs)
}
