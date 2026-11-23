// SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
// SPDX-License-Identifier: AGPL-3.0-only

//! Items: JMAP objects as ActiveSync ApplicationData and back. Events, tasks and contacts go JSCalendar/JSContact -> iCalendar/vCard (model.rs adapters) ->
//! exchange-proto's converters; mail is parsed from its blob with mail-parser; notes are mails in the Notes mailbox. Writes are `*/set` calls, so the
//! guards below (quota, rights, scheduling messages) are JMAP's.

use super::{Ctx, state};
use crate::{
    exchange::model::{self, Folder, Kind},
    jmap_mail::{parse_id, parse_rfc3339},
};
use calcard::{icalendar::ICalendar, vcard::VCard};
use exchange_proto::{
    common::time::UtcSeconds,
    convert::{
        context::{BodyPreference as ConvBody, ConvertOptions, TnefPolicy},
        ical::eas::{
            EventUpdate, MeetingHistory, MeetingKind, TaskUpdate, TaskWrite, event_from_eas,
            event_to_eas, is_event_convertible, is_todo_convertible, meeting_request_to_eas,
            todo_from_eas, todo_to_eas,
        },
        vcard::eas::{ContactUpdate, contact_from_eas, contact_to_eas},
    },
    eas::{
        commands::{
            appdata::{
                ApplicationData, Compact, List, Opaque,
                base::{Attachment, AttachmentEntry, Attachments, Body},
                email::{Email, EmailFlag},
                note::Note,
            },
            sync::{Ghosting, SyncCollection, SyncOptions},
        },
        status::SyncStatus,
        tokens::{ProtocolVersion, Tag},
        types::{BodyPreference, BodyType, Class, EasDateTime},
        wbxml::WbxmlLimits,
    },
    ids::essdn::OrgDn,
};
use mail_parser::MessageParser;
use serde_json::{Map, Value, json};
use std::borrow::Cow;

/// What a Sync collection asked for.
#[derive(Clone, Default)]
pub struct Opts {
    pub prefs: Vec<BodyPreference>,
    pub mime_support: u8,
    pub filter: u8,
    pub client_wins: bool,
    pub supported: Option<Vec<Tag>>,
    pub deletes_as_moves: bool,
}

impl Opts {
    pub fn from_collection(c: &SyncCollection) -> Opts {
        let o = c
            .options
            .iter()
            .find(|o| o.class != Some(Class::Sms))
            .cloned()
            .unwrap_or_default();
        Opts::from_options(
            &o,
            c.supported.as_ref().map(|s| s.to_vec()),
            c.deletes_as_moves.unwrap_or(true),
        )
    }

    pub fn from_options(
        o: &SyncOptions,
        supported: Option<Vec<Tag>>,
        deletes_as_moves: bool,
    ) -> Opts {
        Opts {
            prefs: o.body_preferences.to_vec(),
            mime_support: o.mime_support.unwrap_or(0),
            filter: o.filter_type.unwrap_or(0),
            client_wins: o.conflict == Some(0),
            supported,
            deletes_as_moves,
        }
    }
}

pub fn class_of(k: Kind) -> Class {
    match k {
        Kind::Mail => Class::Email,
        Kind::Calendar => Class::Calendar,
        Kind::Contacts => Class::Contacts,
        Kind::Tasks => Class::Tasks,
        Kind::Notes => Class::Notes,
    }
}

/// The JMAP data type whose state is a folder's watermark.
pub fn jmap_type(k: Kind) -> &'static str {
    match k {
        Kind::Mail | Kind::Notes => "Email",
        Kind::Calendar | Kind::Tasks => "CalendarEvent",
        Kind::Contacts => "ContactCard",
    }
}

fn ts(secs: i64) -> EasDateTime {
    EasDateTime(UtcSeconds(secs), 0)
}

/// Addresses this account sends as, lowercase.
pub fn own_addresses(c: &Ctx) -> Vec<String> {
    c.store()
        .sendable(c.a.id)
        .unwrap_or_default()
        .into_iter()
        .map(|a| a.to_lowercase())
        .collect()
}

// ---------------------------------------------------------------- members

/// The ids in a folder, newest first for mail, capped at `max_items`. A mail filter (FilterType 1 to 5) keeps the last day, 3 days, week, 2 weeks, month.
pub fn members(c: &Ctx, f: &Folder, filter: u8) -> Result<Vec<String>, String> {
    let (method, base) = match f.kind {
        Kind::Mail | Kind::Notes => ("Email/query", json!({"inMailbox": f.id})),
        Kind::Contacts => ("ContactCard/query", json!({"inAddressBook": f.id})),
        Kind::Calendar => ("CalendarEvent/query", json!({"inCalendars": [f.id]})),
        Kind::Tasks => (
            "CalendarEvent/query",
            json!({"inCalendars": [format!("c{}", &f.id[1..])]}),
        ),
    };
    let mut filt = base;
    if f.kind == Kind::Mail {
        let days = [0, 1, 3, 7, 14, 30]
            .get(filter as usize)
            .copied()
            .unwrap_or(0);
        if days > 0 {
            filt["after"] = json!(crate::jmap_mail::rfc3339(
                crate::store::now() - days * 86_400
            ));
        }
    }
    let (mut out, mut pos) = (Vec::new(), 0usize);
    loop {
        let r = c.a.call(
            method,
            json!({"filter": filt, "position": pos, "limit": 500}),
        )?;
        let ids: Vec<String> = r["ids"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str().map(String::from))
            .collect();
        let n = ids.len();
        out.extend(ids);
        pos += n;
        if n < 500 || out.len() >= c.lim.max_items {
            break;
        }
    }
    out.truncate(c.lim.max_items);
    if matches!(f.kind, Kind::Calendar | Kind::Tasks) {
        // A calendar holds events and tasks together; keep the ones of this folder's type (and, for FilterType 8, the unfinished tasks).
        let want = if f.kind == Kind::Tasks {
            "Task"
        } else {
            "Event"
        };
        let mut keep = Vec::new();
        for chunk in out.chunks(500) {
            let got = c.a.call(
                "CalendarEvent/get",
                json!({"ids": chunk, "properties": ["@type", "progress"]}),
            )?;
            for o in got["list"].as_array().into_iter().flatten() {
                let done = o["progress"].as_str() == Some("completed");
                if o["@type"].as_str().unwrap_or("Event") == want
                    && !(f.kind == Kind::Tasks && filter == 8 && done)
                {
                    keep.extend(o["id"].as_str().map(String::from));
                }
            }
        }
        out = keep;
    }
    Ok(out)
}

// ---------------------------------------------------------------- loading

/// An item read from the store, owned; `data` renders it for the wire (events, tasks and cards borrow from their parsed form).
pub enum Item {
    Mail(Box<Email<'static>>),
    Note(Box<Note<'static>>),
    Event(Box<ICalendar>),
    Task(Box<ICalendar>),
    Card(Box<VCard>),
}

pub fn load(c: &Ctx, f: &Folder, ids: &[String], o: &Opts) -> Result<Vec<(String, Item)>, String> {
    let mut out = Vec::new();
    for chunk in ids.chunks(100) {
        match f.kind {
            Kind::Mail | Kind::Notes => {
                let r = c.a.call("Email/get", json!({"ids": chunk, "properties": ["id", "blobId", "keywords", "receivedAt", "threadId"]}))?;
                for m in r["list"].as_array().into_iter().flatten() {
                    let (Some(id), Some(blob)) = (m["id"].as_str(), m["blobId"].as_str()) else {
                        continue;
                    };
                    let Some(raw) = c.store().blob(blob).map_err(|e| e.to_string())? else {
                        continue;
                    };
                    let item = if f.kind == Kind::Notes {
                        note_of(m, &raw, o).map(|n| Item::Note(Box::new(n)))
                    } else {
                        mail_of(m, &raw, o, c.r.version).map(|e| Item::Mail(Box::new(e)))
                    };
                    out.extend(item.map(|i| (id.to_string(), i)));
                }
            }
            Kind::Contacts => {
                let r = c.a.call("ContactCard/get", json!({"ids": chunk}))?;
                for m in r["list"].as_array().into_iter().flatten() {
                    let Some(id) = m["id"].as_str() else { continue };
                    let card = model::jscontact_to_vcard(m)
                        .and_then(|t| VCard::parse(&t).map_err(|e| format!("{e:?}")));
                    match card {
                        Ok(card) => out.push((id.to_string(), Item::Card(Box::new(card)))),
                        Err(e) => tracing::warn!("eas: contact {id} not convertible: {e}"),
                    }
                }
            }
            Kind::Calendar | Kind::Tasks => {
                let r = c.a.call("CalendarEvent/get", json!({"ids": chunk}))?;
                for m in r["list"].as_array().into_iter().flatten() {
                    let Some(id) = m["id"].as_str() else { continue };
                    let ical = model::jscal_to_ical(&strip(m))
                        .and_then(|t| ICalendar::parse(&t).map_err(|e| format!("{e:?}")));
                    match ical {
                        Ok(ic) if f.kind == Kind::Tasks && is_todo_convertible(&ic) => {
                            out.push((id.to_string(), Item::Task(Box::new(ic))))
                        }
                        Ok(ic) if f.kind == Kind::Calendar && is_event_convertible(&ic) => {
                            out.push((id.to_string(), Item::Event(Box::new(ic))))
                        }
                        Ok(_) => tracing::warn!("eas: event {id} not representable"),
                        Err(e) => tracing::warn!("eas: event {id} not convertible: {e}"),
                    }
                }
            }
        }
    }
    Ok(out)
}

/// An object without the keys the server owns (they are not part of what a client exchanges).
fn strip(v: &Value) -> Value {
    let mut o = v.as_object().cloned().unwrap_or_default();
    for k in SERVER_KEYS {
        o.remove(k);
    }
    Value::Object(o)
}

const SERVER_KEYS: [&str; 13] = [
    "id",
    "calendarIds",
    "utcStart",
    "utcEnd",
    "iCalendar",
    "created",
    "updated",
    "baseEventId",
    "isOrigin",
    "originalId",
    "accountId",
    "isShared",
    "localAccountId",
];

impl Item {
    /// The wire form. None when an item cannot be rendered (it is left out of the response).
    pub fn data<'a>(
        &'a self,
        own: &[String],
        version: ProtocolVersion,
    ) -> Option<ApplicationData<'a>> {
        match self {
            Item::Mail(e) => Some(ApplicationData::Email(e.clone())),
            Item::Note(n) => Some(ApplicationData::Note(n.clone())),
            Item::Event(ic) => {
                let e = event_to_eas(ic, own, version)?;
                let mut cal = e.calendar;
                if let Some(d) = e.description.filter(|d| !d.is_empty()) {
                    cal.body = Some(text_body(d));
                }
                Some(ApplicationData::Calendar(Box::new(cal)))
            }
            Item::Task(ic) => {
                let t = todo_to_eas(ic)?;
                let mut task = t.task;
                if let Some(d) = t.description.filter(|d| !d.is_empty()) {
                    task.body = Some(text_body(d));
                }
                Some(ApplicationData::Task(Box::new(task)))
            }
            Item::Card(card) => {
                let org = OrgDn::new("postmark2jmap")?;
                let opts = ConvertOptions {
                    org_dn: &org,
                    store: None,
                    body_preference: ConvBody::Native,
                    tnef: TnefPolicy::Ignore,
                    max_decoded: 1 << 20,
                };
                let e = contact_to_eas(card, &opts).ok()?;
                let mut contact = e.contact;
                if let Some(n) = e.notes.filter(|n| !n.is_empty()) {
                    contact.body = Some(text_body_owned(n));
                }
                Some(ApplicationData::Contact(Box::new(contact)))
            }
        }
    }
}

fn text_body(s: &str) -> Body<'_> {
    text_body_owned(Cow::Borrowed(s))
}

fn text_body_owned(s: Cow<'_, str>) -> Body<'_> {
    use exchange_proto::eas::commands::appdata::Blob;
    Body {
        body_type: Some(1),
        estimated_data_size: Some(s.len() as u32),
        truncated: Some(false),
        data: Some(match s {
            Cow::Borrowed(b) => Blob::Slice(Cow::Borrowed(b.as_bytes())),
            Cow::Owned(o) => Blob::Slice(Cow::Owned(o.into_bytes())),
        }),
        ..Default::default()
    }
}

// ---------------------------------------------------------------- mail

fn addrs(a: Option<mail_parser::AddressList<'_>>, sep: &str) -> Option<Cow<'static, str>> {
    let a = a?;
    let list: Vec<String> = a
        .mailboxes()
        .filter_map(|m| {
            let addr = m.address()?;
            Some(match m.name().filter(|n| !n.is_empty()) {
                Some(n) => format!("\"{}\" <{addr}>", n.replace(['"', '\\'], "")),
                None => format!("<{addr}>"),
            })
        })
        .collect();
    (!list.is_empty()).then(|| Cow::Owned(list.join(sep)))
}

fn display(a: Option<mail_parser::AddressList<'_>>) -> Option<Cow<'static, str>> {
    let a = a?;
    let list: Vec<String> = a
        .mailboxes()
        .filter_map(|m| {
            m.name()
                .filter(|n| !n.is_empty())
                .or(m.address())
                .map(String::from)
        })
        .collect();
    (!list.is_empty()).then(|| Cow::Owned(list.join("; ")))
}

fn has_kw(m: &Value, k: &str) -> bool {
    m["keywords"][k].as_bool() == Some(true)
}

/// A body in the type the client prefers (BodyPreference order), cut to its truncation size; Mime (4) only when MIMESupport allows it.
fn render_body(
    text: Option<String>,
    html: Option<String>,
    raw: &[u8],
    prefs: &[BodyPreference],
    mime_support: u8,
) -> (Option<Body<'static>>, u8) {
    use exchange_proto::eas::commands::appdata::Blob;
    let native = if html.is_some() { 2 } else { 1 };
    let plain = || {
        text.clone()
            .or_else(|| {
                html.as_deref()
                    .map(mail_parser::decoders::html::html_to_text)
            })
            .unwrap_or_default()
    };
    let as_html = || {
        html.clone().unwrap_or_else(|| {
            mail_parser::decoders::html::text_to_html(text.as_deref().unwrap_or_default())
        })
    };
    let pref = prefs
        .iter()
        .find(|p| {
            p.body_type != BodyType::Rtf && (p.body_type != BodyType::Mime || mime_support > 0)
        })
        .copied();
    let pref = pref.unwrap_or(BodyPreference {
        body_type: BodyType::Plain,
        truncation_size: None,
        all_or_none: false,
        preview: None,
    });
    let (code, data): (u8, Vec<u8>) = match pref.body_type {
        BodyType::Html => (2, as_html().into_bytes()),
        BodyType::Mime => (4, raw.to_vec()),
        _ => (1, plain().into_bytes()),
    };
    let total = data.len();
    let mut data = data;
    let mut truncated = false;
    if let Some(max) = pref
        .truncation_size
        .map(|m| m as usize)
        .filter(|m| *m < total)
    {
        truncated = true;
        if pref.all_or_none {
            data.clear();
        } else {
            let mut n = max;
            if code != 4 {
                while n > 0 && std::str::from_utf8(&data[..n]).is_err() {
                    n -= 1;
                }
            }
            data.truncate(n);
        }
    }
    let preview = pref
        .preview
        .map(|n| plain().chars().take(n as usize).collect::<String>());
    (
        Some(Body {
            body_type: Some(code),
            estimated_data_size: Some(total as u32),
            truncated: Some(truncated),
            data: Some(Blob::Slice(Cow::Owned(data))),
            preview: preview.map(Cow::Owned),
            ..Default::default()
        }),
        native,
    )
}

fn thread_bytes(id: &str) -> Vec<u8> {
    let mut v = vec![0u8; 16];
    let n = u32::from_str_radix(id.trim_start_matches('t'), 16).unwrap_or(0);
    v[..4].copy_from_slice(&n.to_be_bytes());
    v
}

pub(super) fn mail_of(
    m: &Value,
    raw: &[u8],
    o: &Opts,
    version: ProtocolVersion,
) -> Option<Email<'static>> {
    let msg = MessageParser::default().parse(raw)?;
    let received = m["receivedAt"]
        .as_str()
        .and_then(parse_rfc3339)
        .unwrap_or(0);
    let subject = msg.subject().map(|s| s.to_string());
    let text = msg.body_text(0).map(|t| t.into_owned());
    let html = msg.body_html(0).map(|t| t.into_owned());
    let (body, native) = render_body(text, html, raw, &o.prefs, o.mime_support);
    let raw_header = |n: &str| {
        msg.headers()
            .get(n)
            .map(|h| String::from_utf8_lossy(h.raw_value()).trim().to_string())
    };
    let importance = match raw_header("Importance")
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("high") => 2,
        Some("low") => 0,
        _ => match raw_header("X-Priority").and_then(|t| t.chars().next()) {
            Some('1' | '2') => 2,
            Some('4' | '5') => 0,
            _ => 1,
        },
    };
    let mut attachments = Vec::new();
    let eid = m["id"].as_str().unwrap_or_default();
    for (i, p) in msg.attachments().enumerate() {
        let is_msg = p.is_message();
        let mut name = p.attachment_name().unwrap_or("attachment").to_string();
        if is_msg && !name.to_ascii_lowercase().ends_with(".eml") {
            name.push_str(".eml");
        }
        attachments.push(AttachmentEntry::Attachment(Attachment {
            display_name: Some(Cow::Owned(name)),
            file_reference: Some(Cow::Owned(format!("{eid}:{i}"))),
            method: Some(if is_msg { 5 } else { 1 }),
            estimated_data_size: Some(p.decoded_len() as u32),
            content_id: p.content_id().map(|s| Cow::Owned(s.to_string())),
            is_inline: p.content_id().is_some().then_some(true),
            ..Default::default()
        }));
    }
    // An iMIP invitation: a meeting request with its details, so the client shows the accept/decline buttons.
    let mut class = "IPM.Note";
    let mut meeting = None;
    for p in msg.parts() {
        if p.content_type().is_some_and(|c| {
            c.ctype().eq_ignore_ascii_case("text")
                && c.subtype()
                    .is_some_and(|s| s.eq_ignore_ascii_case("calendar"))
        }) {
            let Some(text) = p.text() else { continue };
            let up = text.to_ascii_uppercase();
            let kind = if up.contains("METHOD:REQUEST") {
                MeetingKind::Request
            } else if up.contains("METHOD:CANCEL") {
                MeetingKind::Cancellation
            } else {
                continue;
            };
            if let Some(mr) = ICalendar::parse(text.as_ref())
                .ok()
                .and_then(|ic| meeting_request_to_eas(&ic, kind, MeetingHistory::Current, version))
            {
                class = if kind == MeetingKind::Request {
                    "IPM.Schedule.Meeting.Request"
                } else {
                    "IPM.Schedule.Meeting.Canceled"
                };
                meeting = Some(mr);
                break;
            }
        }
    }
    let flagged = has_kw(m, "$flagged");
    let categories: Vec<Cow<'static, str>> = m["keywords"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(k, _)| !k.starts_with('$'))
        .map(|(k, _)| Cow::Owned(k.clone()))
        .collect();
    Some(Email {
        to: addrs(msg.to(), ", "),
        cc: addrs(msg.cc(), ", "),
        from: addrs(msg.from(), ", "),
        reply_to: addrs(msg.reply_to(), ";"),
        bcc: addrs(msg.bcc(), ", "),
        sender: addrs(msg.sender(), ", "),
        display_to: display(msg.to()),
        thread_topic: subject
            .as_deref()
            .map(|s| Cow::Owned(mail_parser::thread_name(s).to_string())),
        subject: subject.map(Cow::Owned),
        date_received: Some(ts(received)),
        importance: Some(importance),
        read: Some(has_kw(m, "$seen")),
        message_class: Some(Cow::Borrowed(class)),
        meeting_request: meeting,
        content_class: Some(Cow::Borrowed(if class == "IPM.Note" {
            "urn:content-classes:message"
        } else {
            "urn:content-classes:calendarmessage"
        })),
        internet_cpid: Some(Cow::Borrowed("65001")),
        native_body_type: Some(native),
        body,
        attachments: (!attachments.is_empty()).then_some(Attachments(attachments)),
        flag: Some(if flagged {
            EmailFlag {
                status: Some(2),
                flag_type: Some(Cow::Borrowed("Flag for follow up")),
                ..Default::default()
            }
        } else {
            EmailFlag::default()
        }),
        categories: Some(List(categories)),
        is_draft: has_kw(m, "$draft").then_some(true),
        last_verb_executed: if has_kw(m, "$answered") {
            Some(1)
        } else if has_kw(m, "$forwarded") {
            Some(3)
        } else {
            None
        },
        conversation_id: m["threadId"]
            .as_str()
            .map(|t| Opaque(Cow::Owned(thread_bytes(t)))),
        ..Default::default()
    })
}

fn note_of(m: &Value, raw: &[u8], o: &Opts) -> Option<Note<'static>> {
    let msg = MessageParser::default().parse(raw)?;
    let received = m["receivedAt"]
        .as_str()
        .and_then(parse_rfc3339)
        .unwrap_or(0);
    let (body, _) = render_body(
        msg.body_text(0).map(|t| t.into_owned()),
        msg.body_html(0).map(|t| t.into_owned()),
        raw,
        &o.prefs,
        o.mime_support,
    );
    let categories: Vec<Cow<'static, str>> = m["keywords"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(k, _)| !k.starts_with('$'))
        .map(|(k, _)| Cow::Owned(k.clone()))
        .collect();
    Some(Note {
        subject: msg.subject().map(|s| Cow::Owned(s.to_string())),
        body,
        message_class: Some(Cow::Borrowed("IPM.StickyNote")),
        last_modified_date: Some(Compact(ts(received))),
        categories: (!categories.is_empty()).then_some(List(categories)),
    })
}

/// The bytes of attachment `n` (counted as `attachments()` counts them) of a message the account owns.
pub fn attachment(c: &Ctx, email_id: &str, n: usize) -> Result<Option<(String, Vec<u8>)>, String> {
    let r = c.a.call(
        "Email/get",
        json!({"ids": [email_id], "properties": ["blobId"]}),
    )?;
    let Some(blob) = r["list"][0]["blobId"].as_str() else {
        return Ok(None);
    };
    let Some(raw) = c.store().blob(blob).map_err(|e| e.to_string())? else {
        return Ok(None);
    };
    let Some(msg) = MessageParser::default().parse(&raw) else {
        return Ok(None);
    };
    Ok(msg.attachments().nth(n).map(|p| {
        let ct = p
            .content_type()
            .map(|c| format!("{}/{}", c.ctype(), c.subtype().unwrap_or("octet-stream")))
            .unwrap_or_else(|| "application/octet-stream".into());
        (ct, p.decoded().to_vec())
    }))
}

// ---------------------------------------------------------------- writing

fn uid() -> String {
    crate::store::random_hex(16).unwrap_or_else(|_| "x".into())
}

/// The patch that turns `old` into `new`: changed top-level properties, and null for the ones gone. Server-owned keys never appear.
fn patch_of(old: &Value, new: &Value) -> Value {
    let (o, n) = (
        old.as_object().cloned().unwrap_or_default(),
        new.as_object().cloned().unwrap_or_default(),
    );
    let mut p = Map::new();
    for (k, v) in &n {
        if !SERVER_KEYS.contains(&k.as_str()) && k != "uid" && o.get(k) != Some(v) {
            p.insert(k.clone(), v.clone());
        }
    }
    for k in o.keys() {
        if !SERVER_KEYS.contains(&k.as_str()) && k != "uid" && !n.contains_key(k) {
            p.insert(k.clone(), Value::Null);
        }
    }
    Value::Object(p)
}

fn parse<'a>(
    raw: &exchange_proto::eas::commands::appdata::RawApplicationData<'a>,
    class: Class,
    v: ProtocolVersion,
    lim: &super::Limits,
) -> Result<ApplicationData<'a>, SyncStatus> {
    raw.parse(
        class,
        v,
        &WbxmlLimits {
            max_depth: lim.max_depth,
        },
    )
    .map_err(|_| SyncStatus::CONVERSION_ERROR)
}

fn set_status(
    r: Result<Value, String>,
    ok: impl Fn(&Value) -> Option<String>,
    bad: impl Fn(&Value) -> Option<Value>,
) -> Result<String, SyncStatus> {
    match r {
        Ok(v) => ok(&v).ok_or_else(|| match bad(&v) {
            Some(e) if e["type"] == "overQuota" => SyncStatus::SERVER_ERROR,
            Some(e) if e["type"] == "notFound" => SyncStatus::OBJECT_NOT_FOUND,
            _ => SyncStatus::CONVERSION_ERROR,
        }),
        Err(e) => {
            tracing::warn!("eas set: {e}");
            Err(SyncStatus::SERVER_ERROR)
        }
    }
}

/// A client-created item. Returns its server id.
pub fn add(
    c: &Ctx,
    f: &Folder,
    raw: &exchange_proto::eas::commands::appdata::RawApplicationData,
    o: &Opts,
) -> Result<String, SyncStatus> {
    let v = c.r.version;
    let me = c
        .store()
        .account_row(c.a.id)
        .ok()
        .flatten()
        .map(|r| r.email)
        .unwrap_or_default();
    let now = calcard::common::PartialDateTime::now()
        .to_date_time()
        .and_then(|d| calcard::common::timezone::Tz::UTC.from_local(d.date_time))
        .map(|z| z.to_timestamp())
        .ok_or(SyncStatus::SERVER_ERROR)?;
    let _ = o;
    match f.kind {
        Kind::Calendar | Kind::Tasks => {
            let class = class_of(f.kind);
            let data = parse(raw, class, v, c.lim)?;
            let cal_id = if f.kind == Kind::Tasks {
                format!("c{}", &f.id[1..])
            } else {
                f.id.clone()
            };
            let (mut ic, uid) = match &data {
                ApplicationData::Calendar(cal) => {
                    let uid = cal
                        .uid
                        .as_deref()
                        .or(cal.client_uid.as_deref())
                        .map(String::from)
                        .unwrap_or_else(uid);
                    let mut ic = ICalendar::parse(&skeleton("VEVENT", &uid))
                        .map_err(|_| SyncStatus::SERVER_ERROR)?;
                    let desc = cal.body.as_ref().and_then(|b| b.description());
                    let upd = EventUpdate {
                        calendar: cal,
                        description: desc.as_deref(),
                        organizer: &me,
                        version: v,
                        now,
                    };
                    event_from_eas(&mut ic, &upd).map_err(|_| SyncStatus::CONVERSION_ERROR)?;
                    (ic, uid)
                }
                ApplicationData::Task(t) => {
                    let uid = uid();
                    let mut ic = ICalendar::parse(&skeleton("VTODO", &uid))
                        .map_err(|_| SyncStatus::SERVER_ERROR)?;
                    let desc = t.body.as_ref().and_then(|b| b.description());
                    todo_from_eas(
                        &mut ic,
                        &TaskUpdate {
                            task: t,
                            description: desc.as_deref(),
                            write: TaskWrite::Add,
                            now,
                        },
                    )
                    .map_err(|_| SyncStatus::CONVERSION_ERROR)?;
                    (ic, uid)
                }
                _ => return Err(SyncStatus::CONVERSION_ERROR),
            };
            let _ = &mut ic;
            let mut obj = model::ical_to_jscal(&ic.to_string())
                .map_err(|_| SyncStatus::CONVERSION_ERROR)?
                .into_iter()
                .next()
                .ok_or(SyncStatus::CONVERSION_ERROR)?;
            obj["uid"] = json!(uid);
            obj["calendarIds"] = json!({cal_id: true});
            let r = c.a.call(
                "CalendarEvent/set",
                json!({"create": {"n": obj}, "sendSchedulingMessages": true}),
            );
            set_status(
                r,
                |v| v["created"]["n"]["id"].as_str().map(String::from),
                |v| Some(v["notCreated"]["n"].clone()),
            )
        }
        Kind::Contacts => {
            let ApplicationData::Contact(card) = parse(raw, Class::Contacts, v, c.lim)? else {
                return Err(SyncStatus::CONVERSION_ERROR);
            };
            let mut vc = VCard::parse(&format!(
                "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:urn:uuid:{}\r\nFN:\r\nEND:VCARD\r\n",
                uid()
            ))
            .map_err(|_| SyncStatus::SERVER_ERROR)?;
            let notes = card.body.as_ref().and_then(|b| b.description());
            let ghost = Ghosting::Off;
            contact_from_eas(
                &mut vc,
                &ContactUpdate {
                    contact: &card,
                    notes: notes.as_deref(),
                    ghosting: ghost,
                },
            )
            .map_err(|_| SyncStatus::CONVERSION_ERROR)?;
            let mut obj = model::vcard_to_jscontact(&vc.to_string())
                .map_err(|_| SyncStatus::CONVERSION_ERROR)?;
            if let Some(m) = obj.as_object_mut() {
                m.remove("uid");
            }
            obj["addressBookIds"] = json!({f.id.clone(): true});
            let r = c.a.call("ContactCard/set", json!({"create": {"n": obj}}));
            set_status(
                r,
                |v| v["created"]["n"]["id"].as_str().map(String::from),
                |v| Some(v["notCreated"]["n"].clone()),
            )
        }
        Kind::Notes => {
            let ApplicationData::Note(n) = parse(raw, Class::Notes, v, c.lim)? else {
                return Err(SyncStatus::CONVERSION_ERROR);
            };
            let id = import_note(c, &f.id, &n, None)?;
            Ok(id)
        }
        // ponytail: drafts created over Sync are not supported; SendMail/SmartReply/SmartForward are the way a device writes mail.
        Kind::Mail => Err(SyncStatus::CONVERSION_ERROR),
    }
}

fn skeleton(kind: &str, uid: &str) -> String {
    format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//postmark2jmap//EAS//EN\r\nBEGIN:{kind}\r\nUID:{uid}\r\nDTSTAMP:20240101T000000Z\r\nEND:{kind}\r\nEND:VCALENDAR\r\n"
    )
}

/// A note is an email: composing one makes a new message (ids change on edit, so the old one is destroyed and the next Sync reports both).
fn import_note(
    c: &Ctx,
    mailbox: &str,
    n: &Note,
    replace: Option<&str>,
) -> Result<String, SyncStatus> {
    use mail_builder::MessageBuilder;
    let (body, html) = match n.body.as_ref().and_then(|b| b.text()) {
        Some((BodyType::Html, t)) => (t.to_string(), true),
        Some((_, t)) => (t.to_string(), false),
        None => (String::new(), false),
    };
    let mut b = MessageBuilder::new().subject(n.subject.as_deref().unwrap_or_default().to_string());
    b = if html {
        b.html_body(body)
    } else {
        b.text_body(body)
    };
    let raw = b.write_to_vec().map_err(|_| SyncStatus::CONVERSION_ERROR)?;
    let blob = upload(c, &raw).map_err(|_| SyncStatus::SERVER_ERROR)?;
    let mut kw = json!({"$seen": true});
    for cat in n.categories.iter().flat_map(|l| l.0.iter()) {
        kw[cat.to_lowercase().replace(char::is_whitespace, "_")] = json!(true);
    }
    let r = c.a.call(
        "Email/import",
        json!({"emails": {"n": {"blobId": blob, "mailboxIds": {mailbox: true}, "keywords": kw}}}),
    );
    let id = set_status(
        r,
        |v| v["created"]["n"]["id"].as_str().map(String::from),
        |v| Some(v["notCreated"]["n"].clone()),
    )?;
    if let Some(old) = replace {
        let _ = c.a.call("Email/set", json!({"destroy": [old]}));
    }
    Ok(id)
}

/// Make a blob the account may use in JMAP calls, as the upload endpoint does.
pub fn upload(c: &Ctx, bytes: &[u8]) -> Result<String, String> {
    use rusqlite::params;
    let s = c.store();
    let blob = s.put_blob(bytes).map_err(|e| e.to_string())?;
    s.read(|cn| {
        Ok(cn.execute(
            "INSERT OR IGNORE INTO uploads VALUES (?,?,?,?)",
            params![c.a.id, blob, bytes.len() as i64, "message/rfc822"],
        )?)
    })
    .map_err(|e| e.to_string())?;
    Ok(blob)
}

/// A client change to an item it holds. Mail: read state, flag, categories. Others: the fields the device sent, merged onto the stored item.
pub fn change(
    c: &Ctx,
    f: &Folder,
    id: &str,
    raw: &exchange_proto::eas::commands::appdata::RawApplicationData,
    o: &Opts,
) -> Result<(), SyncStatus> {
    let v = c.r.version;
    let me = c
        .store()
        .account_row(c.a.id)
        .ok()
        .flatten()
        .map(|r| r.email)
        .unwrap_or_default();
    let now = calcard::common::PartialDateTime::now()
        .to_date_time()
        .and_then(|d| calcard::common::timezone::Tz::UTC.from_local(d.date_time))
        .map(|z| z.to_timestamp())
        .ok_or(SyncStatus::SERVER_ERROR)?;
    let fail = |e: String| {
        tracing::warn!("eas change: {e}");
        SyncStatus::SERVER_ERROR
    };
    match f.kind {
        Kind::Mail => {
            let ApplicationData::Email(e) = parse(raw, Class::Email, v, c.lim)? else {
                return Err(SyncStatus::CONVERSION_ERROR);
            };
            let mut patch = Map::new();
            if let Some(r) = e.read {
                patch.insert("keywords/$seen".into(), json!(r));
            }
            if let Some(fl) = &e.flag {
                patch.insert("keywords/$flagged".into(), json!(fl.status == Some(2)));
            }
            if let Some(cats) = &e.categories {
                let cur =
                    c.a.call(
                        "Email/get",
                        json!({"ids": [id], "properties": ["keywords"]}),
                    )
                    .map_err(fail)?;
                let mut kws: Map<String, Value> = cur["list"][0]["keywords"]
                    .as_object()
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|(k, _)| k.starts_with('$'))
                    .collect();
                for cat in &cats.0 {
                    kws.insert(
                        cat.to_lowercase().replace(char::is_whitespace, "_"),
                        json!(true),
                    );
                }
                patch.remove("keywords/$seen");
                patch.remove("keywords/$flagged");
                kws.insert(
                    "$seen".into(),
                    json!(
                        e.read
                            .unwrap_or(cur["list"][0]["keywords"]["$seen"].as_bool() == Some(true))
                    ),
                );
                if e.flag
                    .as_ref()
                    .map(|fl| fl.status == Some(2))
                    .unwrap_or(cur["list"][0]["keywords"]["$flagged"].as_bool() == Some(true))
                {
                    kws.insert("$flagged".into(), json!(true));
                }
                patch.insert("keywords".into(), Value::Object(kws));
            }
            if patch.is_empty() {
                return Ok(());
            }
            let r =
                c.a.call("Email/set", json!({"update": {id: patch}}))
                    .map_err(fail)?;
            if r["notUpdated"].get(id).is_some() {
                Err(SyncStatus::OBJECT_NOT_FOUND)
            } else {
                Ok(())
            }
        }
        Kind::Calendar | Kind::Tasks => {
            let got =
                c.a.call("CalendarEvent/get", json!({"ids": [id]}))
                    .map_err(fail)?;
            let Some(old) = got["list"].get(0).cloned() else {
                return Err(SyncStatus::OBJECT_NOT_FOUND);
            };
            let mut ic = ICalendar::parse(&model::jscal_to_ical(&strip(&old)).map_err(fail)?)
                .map_err(|e| fail(format!("{e:?}")))?;
            match parse(raw, class_of(f.kind), v, c.lim)? {
                ApplicationData::Calendar(cal) => {
                    let desc = cal.body.as_ref().and_then(|b| b.description());
                    event_from_eas(
                        &mut ic,
                        &EventUpdate {
                            calendar: &cal,
                            description: desc.as_deref(),
                            organizer: &me,
                            version: v,
                            now,
                        },
                    )
                    .map_err(|_| SyncStatus::CONVERSION_ERROR)?;
                }
                ApplicationData::Task(t) => {
                    let desc = t.body.as_ref().and_then(|b| b.description());
                    todo_from_eas(
                        &mut ic,
                        &TaskUpdate {
                            task: &t,
                            description: desc.as_deref(),
                            write: TaskWrite::Change,
                            now,
                        },
                    )
                    .map_err(|_| SyncStatus::CONVERSION_ERROR)?;
                }
                _ => return Err(SyncStatus::CONVERSION_ERROR),
            }
            let new = model::ical_to_jscal(&ic.to_string())
                .map_err(|_| SyncStatus::CONVERSION_ERROR)?
                .into_iter()
                .next()
                .ok_or(SyncStatus::CONVERSION_ERROR)?;
            let patch = patch_of(&strip(&old), &new);
            if patch.as_object().is_some_and(|p| p.is_empty()) {
                return Ok(());
            }
            let r =
                c.a.call(
                    "CalendarEvent/set",
                    json!({"update": {id: patch}, "sendSchedulingMessages": true}),
                )
                .map_err(fail)?;
            if r["notUpdated"].get(id).is_some() {
                Err(SyncStatus::CONVERSION_ERROR)
            } else {
                Ok(())
            }
        }
        Kind::Contacts => {
            let ApplicationData::Contact(card) = parse(raw, Class::Contacts, v, c.lim)? else {
                return Err(SyncStatus::CONVERSION_ERROR);
            };
            let got =
                c.a.call("ContactCard/get", json!({"ids": [id]}))
                    .map_err(fail)?;
            let Some(old) = got["list"].get(0).cloned() else {
                return Err(SyncStatus::OBJECT_NOT_FOUND);
            };
            let mut vc = VCard::parse(&model::jscontact_to_vcard(&old).map_err(fail)?)
                .map_err(|e| fail(format!("{e:?}")))?;
            let notes = card.body.as_ref().and_then(|b| b.description());
            let ghost = match &o.supported {
                Some(s) => Ghosting::Except(s),
                None => Ghosting::Off,
            };
            contact_from_eas(
                &mut vc,
                &ContactUpdate {
                    contact: &card,
                    notes: notes.as_deref(),
                    ghosting: ghost,
                },
            )
            .map_err(|_| SyncStatus::CONVERSION_ERROR)?;
            let new = model::vcard_to_jscontact(&vc.to_string())
                .map_err(|_| SyncStatus::CONVERSION_ERROR)?;
            let patch = patch_of(&strip(&old), &new);
            if patch.as_object().is_some_and(|p| p.is_empty()) {
                return Ok(());
            }
            let r =
                c.a.call("ContactCard/set", json!({"update": {id: patch}}))
                    .map_err(fail)?;
            if r["notUpdated"].get(id).is_some() {
                Err(SyncStatus::CONVERSION_ERROR)
            } else {
                Ok(())
            }
        }
        Kind::Notes => {
            let ApplicationData::Note(n) = parse(raw, Class::Notes, v, c.lim)? else {
                return Err(SyncStatus::CONVERSION_ERROR);
            };
            import_note(c, &f.id, &n, Some(id)).map(|_| ())
        }
    }
}

/// Delete an item. Mail goes to Trash when the client asked for DeletesAsMoves (and the item is not already there), else it is destroyed.
pub fn delete(c: &Ctx, f: &Folder, id: &str, o: &Opts) -> Result<(), SyncStatus> {
    let fail = |e: String| {
        tracing::warn!("eas delete: {e}");
        SyncStatus::SERVER_ERROR
    };
    let (method, key) = match f.kind {
        Kind::Mail | Kind::Notes => ("Email/set", "notDestroyed"),
        Kind::Contacts => ("ContactCard/set", "notDestroyed"),
        Kind::Calendar | Kind::Tasks => ("CalendarEvent/set", "notDestroyed"),
    };
    if f.kind == Kind::Mail && o.deletes_as_moves && f.role.as_deref() != Some("trash") {
        if let Some(trash) = model::folders(&c.a)
            .map_err(fail)?
            .into_iter()
            .find(|x| x.role.as_deref() == Some("trash"))
        {
            let r =
                c.a.call(
                    "Email/set",
                    json!({"update": {id: {"mailboxIds": {trash.id: true}}}}),
                )
                .map_err(fail)?;
            return if r["notUpdated"].get(id).is_some() {
                Err(SyncStatus::OBJECT_NOT_FOUND)
            } else {
                Ok(())
            };
        }
    }
    let mut args = json!({"destroy": [id]});
    if method == "CalendarEvent/set" {
        args["sendSchedulingMessages"] = json!(true);
    }
    let r = c.a.call(method, args).map_err(fail)?;
    if r[key].get(id).is_some() {
        Err(SyncStatus::OBJECT_NOT_FOUND)
    } else {
        Ok(())
    }
}

/// Is `id` an id of this folder's kind (so a client cannot name another type's id)?
pub fn id_fits(k: Kind, id: &str) -> bool {
    let p = match k {
        Kind::Mail | Kind::Notes => 'e',
        Kind::Calendar | Kind::Tasks => 'v',
        Kind::Contacts => 'k',
    };
    parse_id(p, id).is_some()
}

#[allow(unused)]
fn _keep(_: &state::Row) {}
