// SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
//
// SPDX-License-Identifier: AGPL-3.0-only

//! Property translation: property bags for folders, the store and mail envelopes (rows of a contents table), and the cell and named-property helpers.
//! Full items (bodies, attachments, calendar, contacts) come from `exchange_proto::convert` in `items.rs`.

use super::{
    ids::{self, Oid, fixed},
    mbox::{FKind, Fi, Mb},
};
use crate::{jmap_mail::parse_rfc3339, sharing};
use exchange_proto::{
    common::{FileTime, UtcSeconds},
    convert::{mime::split_subject, model::PropBag},
    ids::{
        Gid, Globcnt, ReplGuid,
        entryid::{EntryId, FolderEntryId, MessageEntryId},
    },
    mapi::prop::{
        OwnedPropValue, PropId, PropKey, PropKeyRef, PropTag, PropType, PropValue,
        canonical::read_canonical_borrowed, row::RowWriter, seed, tags,
    },
};
use serde_json::Value;

pub type Bag = PropBag;

pub const STORE_SUPPORT_MASK: i32 = 0x1
    | 0x4
    | 0x8
    | 0x10
    | 0x20
    | 0x40
    | 0x100
    | 0x200
    | 0x400
    | 0x800
    | 0x1000
    | 0x2000
    | 0x10000
    | 0x20000
    | 0x40000;

// --- bag helpers ---

pub trait BagExt {
    fn put(&mut self, tag: PropTag, v: OwnedPropValue);
    fn put_i32(&mut self, tag: PropTag, v: i32);
    fn put_i64(&mut self, tag: PropTag, v: i64);
    fn put_bool(&mut self, tag: PropTag, v: bool);
    fn put_str(&mut self, tag: PropTag, v: &str);
    fn put_bin(&mut self, tag: PropTag, v: &[u8]);
    fn put_time(&mut self, tag: PropTag, secs: i64);
    fn get_tag(&self, tag: PropTag) -> Option<&OwnedPropValue>;
}

impl BagExt for PropBag {
    fn put(&mut self, tag: PropTag, v: OwnedPropValue) {
        self.set(PropKey::tag(tag.id()), v)
    }
    fn put_i32(&mut self, tag: PropTag, v: i32) {
        self.put(tag, OwnedPropValue::I32(v))
    }
    fn put_i64(&mut self, tag: PropTag, v: i64) {
        self.put(tag, OwnedPropValue::I64(v))
    }
    fn put_bool(&mut self, tag: PropTag, v: bool) {
        self.put(tag, OwnedPropValue::Bool(v))
    }
    fn put_str(&mut self, tag: PropTag, v: &str) {
        self.put(tag, OwnedPropValue::Unicode(v.into()))
    }
    fn put_bin(&mut self, tag: PropTag, v: &[u8]) {
        self.put(
            tag,
            OwnedPropValue::Binary(axum::body::Bytes::copy_from_slice(v)),
        )
    }
    fn put_time(&mut self, tag: PropTag, secs: i64) {
        self.put(
            tag,
            OwnedPropValue::Time(FileTime::from_utc(UtcSeconds(secs), 0)),
        )
    }
    fn get_tag(&self, tag: PropTag) -> Option<&OwnedPropValue> {
        self.get(PropKeyRef::Tag(tag.id()), tag.ptype())
    }
}

/// Run `f` on a value as the codec's borrowed form.
pub fn with_value<R>(v: &OwnedPropValue, f: impl FnOnce(&PropValue<'_>) -> R) -> Option<R> {
    let mut buf = Vec::new();
    v.write_canonical(&mut buf);
    read_canonical_borrowed(&buf).map(|(pv, _)| f(&pv))
}

/// One table or property cell: the value if it exists and has the requested type, otherwise "not found".
pub fn cell(row: &mut RowWriter<'_>, req: PropTag, v: Option<&OwnedPropValue>) {
    let want = req.ptype();
    match v {
        Some(v) => {
            let got = v.ptype();
            let fits = want == PropType::Unspecified
                || want == got
                || (want == PropType::String8 && got == PropType::Unicode)
                || (want == PropType::Unicode && got == PropType::String8);
            if fits && with_value(v, |pv| row.value(pv)).is_some() {
                return;
            }
            row.missing()
        }
        None => row.missing(),
    }
}

// --- named properties ---

/// Property ids at 0x8000 and up name a (set, lid or name) key. The fixed list comes from the seed table; the rest are assigned per account and kept in
/// `exchange_props` (kind `n`), so the ids a client stored in its cache mean the same after a restart.
#[derive(Default)]
pub struct Named {
    loaded: bool,
    dynamic: Vec<(PropId, PropKey)>,
}

impl Named {
    fn load(&mut self, store: &crate::store::Store, acct: u32) {
        if self.loaded {
            return;
        }
        self.loaded = true;
        let rows: Vec<(i64, Vec<u8>)> = store
            .read(|c| {
                let mut st = c.prepare(
                    "SELECT tag, value FROM exchange_props WHERE account_id=? AND kind='n'",
                )?;
                Ok(st
                    .query_map([acct], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<Result<Vec<_>, _>>()?)
            })
            .unwrap_or_default();
        for (id, v) in rows {
            if let (Ok(id), Some((k, _))) = (u16::try_from(id), PropKeyRef::read_canonical(&v)) {
                self.dynamic.push((PropId(id), k.to_key()));
            }
        }
    }

    /// The ids assigned beyond the fixed list.
    pub fn dynamic(&mut self, store: &crate::store::Store, acct: u32) -> Vec<(PropKey, PropId)> {
        self.load(store, acct);
        self.dynamic.iter().map(|(i, k)| (k.clone(), *i)).collect()
    }

    pub fn key(&mut self, store: &crate::store::Store, acct: u32, id: PropId) -> Option<PropKey> {
        if let Some(k) = seed::seed_key(id) {
            return Some(k.to_key());
        }
        self.load(store, acct);
        self.dynamic
            .iter()
            .find(|(i, _)| *i == id)
            .map(|(_, k)| k.clone())
    }

    /// The id of a key; with `create` a new one is assigned (and kept) when it has none yet.
    pub fn id(
        &mut self,
        store: &crate::store::Store,
        acct: u32,
        key: PropKeyRef<'_>,
        create: bool,
    ) -> Option<PropId> {
        if let Some(id) = seed::seed_id(key) {
            return Some(id);
        }
        self.load(store, acct);
        if let Some((id, _)) = self.dynamic.iter().find(|(_, k)| k.as_ref() == key) {
            return Some(*id);
        }
        if !create {
            return None;
        }
        // ponytail: at most 4096 assigned names per account, so a client cannot grow the table without bound
        let next = self
            .dynamic
            .iter()
            .map(|(i, _)| i.0)
            .max()
            .unwrap_or(0)
            .max(seed::SEED_LEN as u16 + 0x8000);
        if self.dynamic.len() >= 4096 || next >= 0xFFFE {
            return None;
        }
        let id = PropId(next + 1);
        let mut v = Vec::new();
        key.write_canonical(&mut v);
        store
            .read(|c| {
                Ok(c.execute("INSERT OR IGNORE INTO exchange_props (account_id, kind, id, tag, value) VALUES (?,?,?,?,?)", rusqlite::params![acct, "n", "", i64::from(id.0), v])?)
            })
            .ok()?;
        self.dynamic.push((id, key.to_key()));
        Some(id)
    }
}

impl Named {
    /// A bag keyed by the wire tag: named keys become ids, so the caller can encode `PropTag`s.
    pub fn tagged(
        &mut self,
        store: &crate::store::Store,
        acct: u32,
        bag: &PropBag,
    ) -> Vec<(PropTag, OwnedPropValue)> {
        let mut out = Vec::new();
        for (k, v) in bag.iter() {
            let id = match k.as_ref() {
                PropKeyRef::Tag(id) => Some(id),
                other => self.id(store, acct, other, true),
            };
            if let Some(id) = id {
                out.push((PropTag::new(id, v.ptype()), v.clone()));
            }
        }
        out
    }

    /// The value of a requested tag: a plain tag or a named one.
    pub fn lookup(
        &mut self,
        store: &crate::store::Store,
        acct: u32,
        bag: &PropBag,
        tag: PropTag,
    ) -> Option<OwnedPropValue> {
        if !tag.id().is_named() {
            return bag.get_tag(tag).cloned();
        }
        let key = self.key(store, acct, tag.id())?;
        bag.get(key.as_ref(), tag.ptype()).cloned()
    }
}

// --- times and ids ---

pub fn secs(v: &Value) -> i64 {
    v.as_str().and_then(parse_rfc3339).unwrap_or(0)
}

pub fn eid_i64(oid: &Oid, me: u32) -> i64 {
    oid.eid_le(me) as i64
}

fn gid(owner: u32, oid: &Oid) -> Gid {
    Gid {
        guid: ReplGuid(ids::replica_guid(owner)),
        counter: Globcnt::new(oid.counter()).unwrap_or(Globcnt::from_wire([0; 6])),
    }
}

pub fn folder_entry_id(owner: u32, oid: &Oid) -> Vec<u8> {
    let mut v = Vec::new();
    let _ = EntryId::Folder(FolderEntryId {
        flags: 0,
        provider: ids::mailbox_guid(owner),
        folder_type: 0x0001,
        gid: gid(owner, oid),
    })
    .encode(&mut v);
    v
}

pub fn message_entry_id(owner: u32, folder: &Oid, msg: &Oid) -> Vec<u8> {
    let mut v = Vec::new();
    let _ = EntryId::Message(MessageEntryId {
        flags: 0,
        provider: ids::mailbox_guid(owner),
        message_type: 0x0007,
        folder: gid(owner, folder),
        message: gid(owner, msg),
    })
    .encode(&mut v);
    v
}

/// Source key: the replica GUID and the counter, which is what an ICS client keys objects on.
pub fn source_key(owner: u32, oid: &Oid) -> Vec<u8> {
    gid(owner, oid).to_wire().to_vec()
}

/// The change number of an object last changed at JMAP state `seq`. ponytail: one number per sync batch, not per object (the state is per data type).
pub fn change_key(owner: u32, seq: u64) -> Vec<u8> {
    let mut v = ids::replica_guid(owner).0.to_vec();
    v.extend_from_slice(&seq.to_be_bytes()[2..]);
    v
}

// --- folders ---

pub fn rights_of(f: &Fi, own: bool) -> i32 {
    if own {
        return 0x7FB;
    }
    let mut r = 0x400; // visible
    if f.rights & sharing::READ != 0 {
        r |= 0x1;
    }
    if f.rights & sharing::ADD != 0 {
        r |= 0x2;
    }
    if f.rights & sharing::REMOVE != 0 {
        r |= 0x40 | 0x10;
    }
    if f.rights & (sharing::SEEN | sharing::KEYWORDS) != 0 {
        r |= 0x20 | 0x8;
    }
    r
}

/// The properties of a folder. `kids` are its direct children, `all` the whole tree (for the entry ids of special folders on the inbox and root).
pub fn folder_props(mb: &Mb, f: &Fi, all: &[Fi]) -> PropBag {
    let (me, owner) = (mb.me, mb.owner);
    let mut b = PropBag::new();
    b.put_str(tags::DISPLAY_NAME, &f.name);
    b.put_i64(tags::FOLDER_ID, eid_i64(&f.oid, me));
    let parent = f.parent.unwrap_or(f.oid);
    b.put_i64(tags::PARENT_FOLDER_ID, eid_i64(&parent, me));
    b.put_str(tags::CONTAINER_CLASS, f.class());
    let kids = all.iter().filter(|c| c.parent == Some(f.oid)).count() as i32;
    b.put_bool(tags::SUBFOLDERS, kids > 0);
    b.put_i32(tags::FOLDER_CHILD_COUNT, kids);
    b.put_i32(tags::CONTENT_COUNT, f.total as i32);
    b.put_i32(tags::CONTENT_UNREAD_COUNT, f.unread as i32);
    b.put_i32(tags::ASSOC_CONTENT_COUNT, 0);
    b.put_i32(tags::FOLDER_TYPE, if f.parent.is_none() { 0 } else { 1 });
    b.put_i32(tags::OBJECT_TYPE, 3);
    b.put_i32(
        tags::ACCESS,
        if mb.own() || f.can(sharing::ADD) {
            0x2D | 0x1 | 0x2 | 0x8
        } else {
            0x1
        },
    );
    b.put_i32(tags::ACCESS_LEVEL, 1);
    b.put_i32(tags::RIGHTS, rights_of(f, mb.own()));
    b.put_str(tags::COMMENT, "");
    b.put_bool(tags::ATTRIBUTE_HIDDEN, false);
    b.put_bool(tags::HAS_RULES, f.role.as_deref() == Some("inbox"));
    b.put_i32(tags::FOLDER_FLAGS, 0);
    b.put_bin(tags::ENTRY_ID, &folder_entry_id(owner, &f.oid));
    b.put_bin(tags::PARENT_ENTRY_ID, &folder_entry_id(owner, &parent));
    b.put_bin(tags::SOURCE_KEY, &source_key(owner, &f.oid));
    b.put_bin(tags::PARENT_SOURCE_KEY, &source_key(owner, &parent));
    b.put_bin(tags::RECORD_KEY, &source_key(owner, &f.oid));
    b.put_bin(tags::CHANGE_KEY, &change_key(owner, 1));
    b.put_bin(tags::PREDECESSOR_CHANGE_LIST, &{
        let k = change_key(owner, 1);
        let mut v = vec![k.len() as u8];
        v.extend_from_slice(&k);
        v
    });
    b.put_time(tags::CREATION_TIME, 0);
    b.put_time(tags::LAST_MODIFICATION_TIME, crate::store::now());
    b.put_i64(tags::CHANGE_NUMBER, 1);
    b.put_i32(tags::HIER_REV, 0);
    if matches!(f.role.as_deref(), Some("inbox")) || f.oid.n == fixed::ROOT && f.oid.tag == b'f' {
        let entry = |kind: FKind, role: Option<&str>| {
            all.iter()
                .find(|c| {
                    (role.is_some() && c.role.as_deref() == role)
                        || (role.is_none() && c.kind == kind)
                })
                .map(|c| folder_entry_id(owner, &c.oid))
        };
        for (tag, id) in [
            (tags::IPM_APPOINTMENT_ENTRY_ID, entry(FKind::Calendar, None)),
            (tags::IPM_CONTACT_ENTRY_ID, entry(FKind::Contacts, None)),
            (tags::IPM_TASK_ENTRY_ID, entry(FKind::Tasks, None)),
            (tags::IPM_NOTE_ENTRY_ID, entry(FKind::Notes, None)),
            (
                tags::IPM_DRAFTS_ENTRY_ID,
                entry(FKind::Mail, Some("drafts")),
            ),
        ] {
            if let Some(id) = id {
                b.put_bin(tag, &id);
            }
        }
        // PidTagAdditionalRenEntryIds: conflicts, sync issues, local failures, server failures, junk (the last is ours)
        let none = Vec::<u8>::new();
        let junk = all
            .iter()
            .find(|c| c.role.as_deref() == Some("junk"))
            .map(|c| folder_entry_id(owner, &c.oid))
            .unwrap_or_default();
        let mv: Vec<axum::body::Bytes> = [&none, &none, &none, &none, &junk]
            .iter()
            .map(|v| axum::body::Bytes::copy_from_slice(v))
            .collect();
        b.put(
            tags::ADDITIONAL_REN_ENTRY_IDS,
            OwnedPropValue::MvBinary(mv.into()),
        );
    }
    b
}

/// The properties of the store itself (what a Logon handle answers).
pub fn store_props(mb: &Mb, all: &[Fi]) -> PropBag {
    let owner = mb.owner;
    let mut b = PropBag::new();
    let name = mb.email_address();
    b.put_i32(tags::OBJECT_TYPE, 1);
    b.put_str(tags::DISPLAY_NAME, &name);
    b.put_str(tags::MAILBOX_OWNER_NAME, &name);
    b.put_bin(tags::STORE_RECORD_KEY, ids::mailbox_guid(owner).as_bytes());
    b.put_bin(tags::RECORD_KEY, ids::mailbox_guid(owner).as_bytes());
    b.put_i32(tags::STORE_SUPPORT_MASK, STORE_SUPPORT_MASK);
    b.put_i32(tags::STORE_STATE, 0);
    b.put_i32(
        tags::PROHIBIT_SEND_QUOTA,
        mb.j.store
            .quota(owner)
            .ok()
            .flatten()
            .map_or(i32::MAX, |q| (q / 1024).min(i32::MAX as u64) as i32),
    );
    b.put_i32(
        tags::PROHIBIT_RECEIVE_QUOTA,
        mb.j.store
            .quota(owner)
            .ok()
            .flatten()
            .map_or(i32::MAX, |q| (q / 1024).min(i32::MAX as u64) as i32),
    );
    b.put_i32(tags::MAXIMUM_SUBMIT_MESSAGE_SIZE, 35 * 1024);
    let mut map = Vec::new();
    map.extend_from_slice(&1u16.to_le_bytes());
    map.extend_from_slice(&ids::replica_guid(owner).0);
    b.put_bin(tags::SERIALIZED_REPLID_GUID_MAP, &map);
    let by_role = |role: &str| {
        all.iter()
            .find(|c| c.role.as_deref() == Some(role))
            .map(|c| c.oid)
    };
    for (tag, oid) in [
        (
            tags::IPM_SUBTREE_ENTRY_ID,
            Some(Oid::fixed(owner, fixed::IPM_SUBTREE)),
        ),
        (tags::ROOT_ENTRY_ID, Some(Oid::fixed(owner, fixed::ROOT))),
        (
            tags::IPM_OUTBOX_ENTRY_ID,
            Some(Oid::fixed(owner, fixed::OUTBOX)),
        ),
        (tags::IPM_WASTEBASKET_ENTRY_ID, by_role("trash")),
        (tags::IPM_SENT_MAIL_ENTRY_ID, by_role("sent")),
        (tags::VIEWS_ENTRY_ID, Some(Oid::fixed(owner, fixed::VIEWS))),
        (
            tags::COMMON_VIEWS_ENTRY_ID,
            Some(Oid::fixed(owner, fixed::COMMON_VIEWS)),
        ),
        (
            tags::FINDER_ENTRY_ID,
            Some(Oid::fixed(owner, fixed::FINDER)),
        ),
    ] {
        if let Some(oid) = oid {
            b.put_bin(tag, &folder_entry_id(owner, &oid));
        }
    }
    b.put_i32(
        tags::CONTENT_COUNT,
        all.iter()
            .filter(|f| f.kind == FKind::Mail)
            .map(|f| f.total as i32)
            .sum(),
    );
    b
}

// --- mail envelope (rows) ---

fn addr_name(a: &Value) -> (String, String) {
    (
        a["name"].as_str().unwrap_or_default().to_string(),
        a["email"].as_str().unwrap_or_default().to_string(),
    )
}

fn display_list(v: &Value) -> String {
    v.as_array()
        .map(|a| {
            a.iter()
                .map(|x| {
                    let (n, e) = addr_name(x);
                    if n.is_empty() { e } else { n }
                })
                .collect::<Vec<_>>()
                .join("; ")
        })
        .unwrap_or_default()
}

/// A message row: what a mail folder's contents table shows, built from the JMAP email object without reading the message itself.
pub fn mail_env(mb: &Mb, folder: &Fi, e: &Value) -> PropBag {
    let me = mb.me;
    let id = e["id"].as_str().unwrap_or_default();
    let oid = Oid::from_jmap(mb.owner, id).unwrap_or(Oid::new(mb.owner, b'e', 0));
    let kw = |k: &str| e["keywords"][k].as_bool() == Some(true);
    let (read, draft, flagged) = (kw("$seen"), kw("$draft"), kw("$flagged"));
    let mut b = PropBag::new();
    b.put_i64(tags::MID, eid_i64(&oid, me));
    b.put_i64(tags::FOLDER_ID, eid_i64(&folder.oid, me));
    b.put_i64(tags::PARENT_FOLDER_ID, eid_i64(&folder.oid, me));
    b.put_bin(
        tags::ENTRY_ID,
        &message_entry_id(mb.owner, &folder.oid, &oid),
    );
    b.put_bin(tags::INSTANCE_KEY, &oid.counter().to_le_bytes());
    b.put_bin(tags::SOURCE_KEY, &source_key(mb.owner, &oid));
    b.put_bin(tags::RECORD_KEY, &source_key(mb.owner, &oid));
    b.put_i32(tags::OBJECT_TYPE, 5);
    b.put_str(
        tags::MESSAGE_CLASS,
        if folder.kind == FKind::Notes {
            "IPM.StickyNote"
        } else {
            "IPM.Note"
        },
    );
    let subject = e["subject"].as_str().unwrap_or_default();
    let (prefix, norm) = split_subject(subject);
    b.put_str(tags::SUBJECT, subject);
    b.put_str(tags::SUBJECT_PREFIX, prefix);
    b.put_str(tags::NORMALIZED_SUBJECT, norm);
    b.put_str(tags::CONVERSATION_TOPIC, norm);
    let (n, a) = e["from"]
        .as_array()
        .and_then(|a| a.first())
        .map(addr_name)
        .unwrap_or_default();
    for (name, addr_type, addr, smtp, search) in [
        (
            tags::SENDER_NAME,
            tags::SENDER_ADDRESS_TYPE,
            tags::SENDER_EMAIL_ADDRESS,
            tags::SENDER_SMTP_ADDRESS,
            tags::SENDER_SEARCH_KEY,
        ),
        (
            tags::SENT_REPRESENTING_NAME,
            tags::SENT_REPRESENTING_ADDRESS_TYPE,
            tags::SENT_REPRESENTING_EMAIL_ADDRESS,
            tags::SENT_REPRESENTING_SMTP_ADDRESS,
            tags::SENT_REPRESENTING_SEARCH_KEY,
        ),
    ] {
        b.put_str(name, if n.is_empty() { &a } else { &n });
        b.put_str(addr_type, "SMTP");
        b.put_str(addr, &a);
        b.put_str(smtp, &a);
        b.put_bin(search, format!("SMTP:{}", a.to_uppercase()).as_bytes());
    }
    b.put_str(tags::DISPLAY_TO, &display_list(&e["to"]));
    b.put_str(tags::DISPLAY_CC, &display_list(&e["cc"]));
    b.put_str(tags::DISPLAY_BCC, &display_list(&e["bcc"]));
    let received = secs(&e["receivedAt"]);
    let sent = if e["sentAt"].is_null() {
        received
    } else {
        secs(&e["sentAt"])
    };
    b.put_time(tags::MESSAGE_DELIVERY_TIME, received);
    b.put_time(tags::CLIENT_SUBMIT_TIME, sent);
    b.put_time(tags::CREATION_TIME, received);
    b.put_time(tags::LAST_MODIFICATION_TIME, received);
    let has_att = e["hasAttachment"].as_bool() == Some(true);
    let flags =
        i32::from(read) | 0x2 | if draft { 0x8 } else { 0 } | if has_att { 0x10 } else { 0 };
    b.put_i32(tags::MESSAGE_FLAGS, flags);
    b.put_bool(tags::READ, read);
    b.put_bool(tags::HAS_ATTACHMENTS, has_att);
    b.put_i32(tags::MESSAGE_SIZE, e["size"].as_i64().unwrap_or(0) as i32);
    b.put_i64(tags::MESSAGE_SIZE_EXTENDED, e["size"].as_i64().unwrap_or(0));
    b.put_i32(tags::IMPORTANCE, 1);
    b.put_i32(tags::SENSITIVITY, 0);
    b.put_i32(tags::PRIORITY, 0);
    b.put_i32(tags::MESSAGE_STATUS, 0);
    b.put_i32(tags::ICON_INDEX, if draft { 0x500 } else { -1 });
    b.put_i32(tags::FLAG_STATUS, if flagged { 2 } else { 0 });
    b.put_bool(tags::ASSOCIATED, false);
    b.put_i32(tags::INTERNET_CODEPAGE, 65001);
    b.put_i32(tags::MESSAGE_CODEPAGE, 65001);
    if let Some(m) = e["messageId"]
        .as_array()
        .and_then(|a| a.first())
        .and_then(Value::as_str)
    {
        b.put_str(tags::INTERNET_MESSAGE_ID, &format!("<{m}>"));
    }
    let cats: Vec<Box<str>> = e["keywords"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(k, v)| !k.starts_with('$') && v.as_bool() == Some(true))
        .map(|(k, _)| k.clone().into())
        .collect();
    if !cats.is_empty() {
        b.set(
            PropKey::name(seed_sets_public(), "Keywords"),
            OwnedPropValue::MvUnicode(cats.into()),
        );
    }
    b
}

pub fn seed_sets_public() -> exchange_proto::common::Guid {
    exchange_proto::mapi::prop::sets::PS_PUBLIC_STRINGS
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_mail_row_carries_what_outlook_lists() {
        let (_d, s, a) = crate::exchange::mapi::tests::acct();
        let j = crate::exchange::mapi::tests::jmap(&s);
        let mb = Mb::new(&j, a, a);
        let inbox = mb.role("inbox").unwrap();
        let e = json!({"id": "e5", "subject": "Re: Lunch", "from": [{"name": "Ann", "email": "ann@x.test"}], "to": [{"email": "uma@d.org"}], "receivedAt": "2026-03-02T10:00:00Z",
            "keywords": {"$seen": true, "work": true}, "size": 1234, "hasAttachment": true, "messageId": ["m1@x"]});
        let b = mail_env(&mb, &inbox, &e);
        assert_eq!(b.text(tags::SUBJECT.id()), Some("Re: Lunch"));
        assert_eq!(b.text(tags::NORMALIZED_SUBJECT.id()), Some("Lunch"));
        assert_eq!(b.text(tags::SUBJECT_PREFIX.id()), Some("Re: "));
        assert_eq!(
            b.get_tag(tags::MESSAGE_FLAGS),
            Some(&OwnedPropValue::I32(1 | 2 | 0x10))
        );
        assert_eq!(b.get_tag(tags::READ), Some(&OwnedPropValue::Bool(true)));
        assert_eq!(
            b.get_tag(tags::MESSAGE_SIZE),
            Some(&OwnedPropValue::I32(1234))
        );
        assert!(b.has_named(), "the category keyword is a named property");
        assert_eq!(
            b.get_tag(tags::MID),
            Some(&OwnedPropValue::I64(
                Oid::from_jmap(a, "e5").unwrap().eid_le(a) as i64
            ))
        );
    }

    #[test]
    fn named_ids_are_stable_and_survive_a_fresh_cache() {
        let (_d, s, a) = crate::exchange::mapi::tests::acct();
        let key = PropKeyRef::Name {
            set: exchange_proto::common::Guid([7; 16]),
            name: "X-Custom",
        };
        let mut n = Named::default();
        assert_eq!(
            n.id(&s, a, key, false),
            None,
            "not assigned until asked to create"
        );
        let id = n.id(&s, a, key, true).unwrap();
        assert!(id.is_named());
        let mut again = Named::default();
        assert_eq!(
            again.id(&s, a, key, false),
            Some(id),
            "a restart keeps the id"
        );
        assert_eq!(again.key(&s, a, id).unwrap().as_ref(), key);
        let other = Named::default()
            .id(
                &s,
                a,
                PropKeyRef::Name {
                    set: exchange_proto::common::Guid([8; 16]),
                    name: "Y",
                },
                true,
            )
            .unwrap();
        assert_ne!(other, id);
    }

    #[test]
    fn rights_map_the_sharing_bits() {
        let mut f = Fi {
            oid: Oid::new(1, b'm', 1),
            parent: None,
            name: "x".into(),
            kind: FKind::Mail,
            role: None,
            rights: sharing::READ,
            total: 0,
            unread: 0,
        };
        assert_eq!(rights_of(&f, true), 0x7FB);
        assert_eq!(rights_of(&f, false), 0x401);
        f.rights |= sharing::REMOVE;
        assert_eq!(rights_of(&f, false) & 0x50, 0x50);
        assert_eq!(crate::exchange::mapi::mbox::ALL, 0xFFFF);
    }
}
