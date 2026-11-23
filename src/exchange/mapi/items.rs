// SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
//
// SPDX-License-Identifier: AGPL-3.0-only

//! Items: a stored email, event, task or contact as a MAPI message (a `MessageContent`: properties, recipients, attachments) and back. The conversion is
//! `exchange_proto::convert`; the data comes from and goes to JMAP through `mbox`. Properties no JMAP field holds live in `exchange_props` (deleted with the item).

use super::{
    ids::{self, Oid},
    mbox::{FKind, Fi, Mb},
    props::{BagExt, Named, secs},
};
use crate::{
    exchange::model::{ical_to_jscal, jscal_to_ical, jscontact_to_vcard, vcard_to_jscontact},
    store::Store,
};
use calcard::{icalendar::ICalendar, vcard::VCard};
use exchange_proto::{
    convert::{
        ConvertError,
        context::{
            AddressResolver, BodyPreference, ConvertOptions, ResolvedAddress, StoreIds, TnefPolicy,
        },
        ical::{
            event_to_message, patch_event_from_message, patch_task_from_message, task_to_message,
        },
        mime::{message_to_mime, mime_to_message},
        model::{MessageContent, PropBag},
        vcard::{contact_to_message, patch_contact_from_message},
    },
    ids::{ReplGuid, essdn::OrgDn},
    mapi::{
        ErrorCode,
        prop::{OwnedPropValue, PropKey, PropKeyRef, PropTag, tags},
    },
};
use mail_parser::MessageParser;
use serde_json::{Map, Value, json};
use std::borrow::Cow;

/// Largest message converted (decoded size). Over it a client gets ecTooBig; the accepted gap in the requirements.
pub const MAX_DECODED: u32 = 64 * 1024 * 1024;
const ORG: &str = "postmark2jmap";

/// Same-domain accounts as the address resolver of the converters: they become X500 recipients with the DN Autodiscover hands out, everything else stays SMTP.
pub struct Dir<'a> {
    pub store: &'a Store,
}

impl AddressResolver for Dir<'_> {
    fn resolve(&self, smtp: &str) -> Option<ResolvedAddress<'_>> {
        let acct = self.store.account_by_email(smtp).ok().flatten()?;
        let email = self.store.account_row(acct).ok().flatten()?.email;
        Some(ResolvedAddress {
            display_name: Cow::Owned(email.clone()),
            smtp: Cow::Owned(email),
            essdn: Cow::Owned(ids::dn(acct)),
            object_type: 6,
            display_type: 0,
        })
    }

    fn resolve_dn(&self, essdn: &str) -> Option<ResolvedAddress<'_>> {
        let acct = ids::acct_from_dn(essdn.as_bytes())?;
        let email = self.store.account_row(acct).ok().flatten()?.email;
        Some(ResolvedAddress {
            display_name: Cow::Owned(email.clone()),
            smtp: Cow::Owned(email),
            essdn: Cow::Owned(ids::dn(acct)),
            object_type: 6,
            display_type: 0,
        })
    }
}

pub fn org() -> OrgDn {
    OrgDn::new(ORG).expect("a fixed valid organisation name")
}

pub fn opts<'o>(org: &'o OrgDn, owner: u32) -> ConvertOptions<'o> {
    ConvertOptions {
        org_dn: org,
        store: Some(StoreIds {
            store_guid: ids::mailbox_guid(owner),
            replguid: ReplGuid(ids::replica_guid(owner)),
        }),
        body_preference: BodyPreference::Html,
        tnef: TnefPolicy::Decode,
        max_decoded: MAX_DECODED,
    }
}

pub fn convert_error(e: ConvertError) -> ErrorCode {
    tracing::debug!(error = ?e, "mapi conversion failed");
    match e {
        ConvertError::TooLarge => ErrorCode::TOO_BIG,
        _ => ErrorCode::ERROR,
    }
}

// --- properties kept beside the item ---

/// The extra properties stored for an item, as a bag keyed by plain tag.
pub fn load_props(store: &Store, acct: u32, kind: char, id: &str) -> PropBag {
    let rows: Vec<(i64, Vec<u8>)> = store
        .read(|c| {
            let mut st = c.prepare(
                "SELECT tag, value FROM exchange_props WHERE account_id=? AND kind=? AND id=?",
            )?;
            Ok(st
                .query_map(rusqlite::params![acct, kind.to_string(), id], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })?
                .collect::<Result<Vec<_>, _>>()?)
        })
        .unwrap_or_default();
    let mut b = PropBag::new();
    for (tag, v) in rows {
        if let (Ok(tag), Some((v, _))) = (u32::try_from(tag), OwnedPropValue::read_canonical(&v)) {
            b.set(PropKey::tag(PropTag(tag).id()), v);
        }
    }
    b
}

/// Keep `bag` (plain tags only) for an item. ponytail: at most 256 properties per item, so a client cannot fill the table through one message.
pub fn save_props(store: &Store, acct: u32, kind: char, id: &str, bag: &PropBag) {
    let k = kind.to_string();
    let _ = store.txn(|t| {
        t.tx.execute("DELETE FROM exchange_props WHERE account_id=? AND kind=? AND id=?", rusqlite::params![acct, k, id])?;
        for (key, v) in bag.iter().take(256) {
            if let PropKeyRef::Tag(pid) = key.as_ref() {
                let mut buf = Vec::new();
                v.write_canonical(&mut buf);
                let tag = PropTag::new(pid, v.ptype()).0;
                t.tx.execute(
                    "INSERT OR REPLACE INTO exchange_props (account_id, kind, id, tag, value) VALUES (?,?,?,?,?)",
                    rusqlite::params![acct, k, id, i64::from(tag), buf],
                )?;
            }
        }
        Ok(())
    });
}

/// Delete the extra properties of an item (called with every destroy this layer makes).
pub fn delete_props(store: &Store, acct: u32, kind: char, id: &str) {
    let _ = store.read(|c| {
        Ok(c.execute(
            "DELETE FROM exchange_props WHERE account_id=? AND kind=? AND id=?",
            rusqlite::params![acct, kind.to_string(), id],
        )?)
    });
}

fn kind_char(k: FKind) -> char {
    match k {
        FKind::Calendar | FKind::Tasks => 'v',
        FKind::Contacts => 'k',
        _ => 'e',
    }
}

// --- load ---

pub struct Loaded {
    pub content: MessageContent,
    pub stored: Value,
}

/// A stored item as a MAPI message. For mail the message is parsed from its blob; the keywords become read state, flag and categories.
pub fn load(mb: &Mb, f: &Fi, oid: &Oid, named: &mut Named) -> Result<Loaded, ErrorCode> {
    let (me, owner) = (mb.me, mb.owner);
    let (org, jid) = (org(), oid.jmap());
    let o = opts(&org, owner);
    let dir = Dir { store: &mb.j.store };
    let (mut content, stored) = match f.kind {
        FKind::Mail | FKind::Notes => {
            let email = mb.email(&jid)?;
            // an email in no folder of this mailbox is hidden: the folder must hold it
            if !email["mailboxIds"]
                .get(f.oid.jmap())
                .is_some_and(|v| v.as_bool() == Some(true))
            {
                return Err(ErrorCode::NOT_FOUND);
            }
            let raw = mb.raw(&email)?;
            let msg = MessageParser::default()
                .parse(&raw)
                .ok_or(ErrorCode::ERROR)?;
            let mut c = mime_to_message(&msg, &dir, &o).map_err(convert_error)?;
            overlay_mail(mb, f, &email, &mut c.props);
            (c, email)
        }
        FKind::Calendar | FKind::Tasks => {
            let v = mb
                .objects(f, &[jid.clone()])?
                .into_iter()
                .next()
                .ok_or(ErrorCode::NOT_FOUND)?;
            let want = if f.kind == FKind::Tasks {
                "Task"
            } else {
                "Event"
            };
            if v["@type"].as_str().unwrap_or("Event") != want {
                return Err(ErrorCode::NOT_FOUND);
            }
            let ical = ICalendar::parse(jscal_to_ical(&v).map_err(|_| ErrorCode::ERROR)?)
                .map_err(|_| ErrorCode::ERROR)?;
            let c = if f.kind == FKind::Tasks {
                task_to_message(&ical, &o)
            } else {
                event_to_message(&ical, None, &dir, &o)
            }
            .map_err(convert_error)?;
            (c, v)
        }
        FKind::Contacts => {
            let v = mb
                .objects(f, &[jid.clone()])?
                .into_iter()
                .next()
                .ok_or(ErrorCode::NOT_FOUND)?;
            let card = VCard::parse(jscontact_to_vcard(&v).map_err(|_| ErrorCode::ERROR)?)
                .map_err(|_| ErrorCode::ERROR)?;
            (contact_to_message(&card, &o).map_err(convert_error)?, v)
        }
        FKind::Fixed => return Err(ErrorCode::NOT_FOUND),
    };
    let kc = kind_char(f.kind);
    for (k, v) in load_props(&mb.j.store, owner, kc, &jid).iter() {
        if content.props.get_any(k.as_ref()).is_none() {
            content.props.set(k.clone(), v.clone());
        }
    }
    let _ = (me, named);
    content.props.put_i64(tags::MID, oid.eid_le(me) as i64);
    Ok(Loaded { content, stored })
}

/// Read state, flag, categories and size from the JMAP object onto the converted message.
pub fn overlay_mail(mb: &Mb, f: &Fi, e: &Value, p: &mut PropBag) {
    let env = super::props::mail_env(mb, f, e);
    for key in [
        tags::MESSAGE_FLAGS,
        tags::READ,
        tags::FLAG_STATUS,
        tags::MESSAGE_SIZE,
        tags::MESSAGE_DELIVERY_TIME,
        tags::ICON_INDEX,
        tags::ENTRY_ID,
        tags::SOURCE_KEY,
        tags::FOLDER_ID,
        tags::PARENT_FOLDER_ID,
        tags::MID,
        tags::INSTANCE_KEY,
    ] {
        if let Some(v) = env.get_tag(key) {
            p.set(PropKey::tag(key.id()), v.clone());
        }
    }
    for (k, v) in env.iter() {
        if matches!(k.as_ref(), PropKeyRef::Name { .. }) {
            p.set(k.clone(), v.clone());
        }
    }
    if p.get_any(PropKeyRef::Tag(tags::CLIENT_SUBMIT_TIME.id()))
        .is_none()
    {
        p.put_time(tags::CLIENT_SUBMIT_TIME, secs(&e["sentAt"]));
    }
}

// --- save ---

/// The class of a message the client composes: what decides which folder kind may hold it.
pub fn class_of(c: &MessageContent) -> String {
    match c.props.get_any(PropKeyRef::Tag(tags::MESSAGE_CLASS.id())) {
        Some(OwnedPropValue::Unicode(s)) => s.to_string(),
        Some(OwnedPropValue::String8(b)) => String::from_utf8_lossy(b).into_owned(),
        _ => "IPM.Note".into(),
    }
}

/// Build the RFC 5322 message of a composed mail.
pub fn to_mime(mb: &Mb, c: &MessageContent) -> Result<Vec<u8>, ErrorCode> {
    let org = org();
    let o = opts(&org, mb.owner);
    let dir = Dir { store: &mb.j.store };
    let mut out = Vec::new();
    message_to_mime(c, &dir, &o, None, &mut out).map_err(convert_error)?;
    if out.len() > MAX_DECODED as usize {
        return Err(ErrorCode::TOO_BIG);
    }
    Ok(out)
}

fn skeleton(component: &str, uid: &str) -> String {
    let now = crate::jmap_mail::rfc3339(crate::store::now()).replace(['-', ':'], "");
    format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//postmark2jmap//MAPI//EN\r\nBEGIN:{component}\r\nUID:{uid}\r\nDTSTAMP:{now}\r\nEND:{component}\r\nEND:VCALENDAR\r\n"
    )
}

fn new_uid(store: &Store) -> String {
    crate::store::random_hex(16)
        .unwrap_or_else(|_| format!("{:x}", store.read(|_| Ok(crate::store::now())).unwrap_or(0)))
        + "@postmark2jmap"
}

/// Apply a composed or edited message to an event, task or contact, and store it. Returns the JMAP id. `stored` is the current object for an edit.
pub fn save_object(
    mb: &Mb,
    f: &Fi,
    id: Option<&str>,
    stored: Option<&Value>,
    content: &MessageContent,
) -> Result<String, ErrorCode> {
    let org = org();
    let o = opts(&org, mb.owner);
    let uid = stored
        .and_then(|s| s["uid"].as_str())
        .map(String::from)
        .unwrap_or_else(|| new_uid(&mb.j.store));
    let (obj, unmapped) = match f.kind {
        FKind::Calendar | FKind::Tasks => {
            let tasks = f.kind == FKind::Tasks;
            let text = match stored {
                Some(v) => jscal_to_ical(v).map_err(|_| ErrorCode::ERROR)?,
                None => skeleton(if tasks { "VTODO" } else { "VEVENT" }, &uid),
            };
            let mut ical = ICalendar::parse(text).map_err(|_| ErrorCode::ERROR)?;
            let report = if tasks {
                patch_task_from_message(&mut ical, &content.props, &o)
            } else {
                patch_event_from_message(&mut ical, None, &content.props, &o)
            }
            .map_err(convert_error)?;
            let mut objs = ical_to_jscal(&ical.to_string()).map_err(|_| ErrorCode::ERROR)?;
            if objs.is_empty() {
                return Err(ErrorCode::ERROR);
            }
            let mut v = objs.remove(0);
            v["@type"] = json!(if tasks { "Task" } else { "Event" });
            (v, report.unmapped)
        }
        FKind::Contacts => {
            let text = match stored {
                Some(v) => jscontact_to_vcard(v).map_err(|_| ErrorCode::ERROR)?,
                None => format!("BEGIN:VCARD\r\nVERSION:3.0\r\nUID:{uid}\r\nFN:\r\nEND:VCARD\r\n"),
            };
            let mut card = VCard::parse(text).map_err(|_| ErrorCode::ERROR)?;
            let report =
                patch_contact_from_message(&mut card, &content.props).map_err(convert_error)?;
            (
                vcard_to_jscontact(&card.to_string()).map_err(|_| ErrorCode::ERROR)?,
                report.unmapped,
            )
        }
        _ => return Err(ErrorCode::NOT_SUPPORTED),
    };
    let patch = match (stored, obj) {
        // an edit replaces the keys the converter wrote and clears the ones it dropped
        (Some(old), Value::Object(new)) => {
            let mut p = Map::new();
            for k in old.as_object().into_iter().flatten().map(|(k, _)| k) {
                if !matches!(
                    k.as_str(),
                    "id" | "calendarIds"
                        | "addressBookIds"
                        | "utcStart"
                        | "utcEnd"
                        | "@type"
                        | "uid"
                        | "iCalendar"
                ) && !new.contains_key(k)
                {
                    p.insert(k.clone(), Value::Null);
                }
            }
            for (k, v) in new {
                if !matches!(k.as_str(), "id" | "calendarIds" | "addressBookIds" | "uid") {
                    p.insert(k, v);
                }
            }
            Value::Object(p)
        }
        (_, new) => new,
    };
    let jid = mb.object_set(f, id, patch)?;
    let kc = kind_char(f.kind);
    let mut keep = PropBag::new();
    for (k, v) in unmapped.iter() {
        if matches!(k.as_ref(), PropKeyRef::Tag(_)) {
            keep.set(k.clone(), v.clone());
        }
    }
    save_props(&mb.j.store, mb.owner, kc, &jid, &keep);
    Ok(jid)
}
