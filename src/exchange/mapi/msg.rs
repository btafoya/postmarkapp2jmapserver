// SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
//
// SPDX-License-Identifier: AGPL-3.0-only

//! Message ROPs: open, create, save, delete, move and copy, read flags and receipts, recipients, attachments, streams and submit. A received message keeps
//! its subject, body and recipients (ecNotSupported to change them, an accepted gap); flags, categories and extra properties are stored. A message the
//! client composes is built into RFC 5322 with `convert::mime` and stored through `Email/import`.

use super::{
    emsmdb::{Att, Ctx, Fol, MAX_STAGED_BYTES, Msg, Obj, RopError, RopResult, Strm},
    ids::{Oid, fixed},
    items::{self, class_of},
    mbox::{FKind, Fi, Mb},
    props::{BagExt, Named},
};
use crate::{sharing, store::Store};
use exchange_proto::{
    common::Utf16Le,
    convert::model::{AttachData, Attachment, MessageContent, PropBag},
    ids::Eid,
    mapi::{
        ErrorCode,
        prop::{
            OwnedPropValue, PropKey, PropKeyRef, PropTag, PropType,
            row::{RowCell, RowValues, RowWriter},
            sets, tags,
        },
        recipient::{RecipientKind, RecipientRow, flags as rflags},
        rop::{
            DecodedRop, RopRequest,
            requests::{
                ModifyRecipients, MoveCopyMessages, OpenMessage, OpenStream, ReadStream,
                SaveChangesMessage, SetMessageReadFlag, SetReadFlags, SetStreamSize, SubmitMessage,
                WriteStream,
            },
            responses::{
                CreateAttachmentResponse, CreateMessageResponse, DeleteMessagesResponse,
                MoveCopyMessagesResponse, OpenMessageResponse, OpenRecipientRow,
                OpenStreamResponse, ReadRecipientRow, ReadRecipientsResponse, ReadStreamResponse,
                SaveChangesMessageResponse, SeekStreamResponse, SetMessageReadFlagResponse,
                SetReadFlagsResponse, TypedString, WriteStreamExtendedResponse,
                WriteStreamResponse, property_row_options,
            },
            views::EidArray,
            writer::RopResponse,
        },
    },
};
use serde_json::{Value, json};

/// Recipients and attachments one message may hold.
const MAX_RECIPIENTS: usize = 1000;
const MAX_ATTACHMENTS: usize = 250;
const OPEN_RECIPIENT_COLUMNS: [PropTag; 6] = [
    tags::OBJECT_TYPE,
    tags::DISPLAY_TYPE,
    tags::SMTP_ADDRESS,
    tags::RECIPIENT_DISPLAY_NAME,
    tags::RECIPIENT_FLAGS,
    tags::RECIPIENT_ORDER,
];

fn keywords_key() -> PropKey {
    PropKey::name(sets::PS_PUBLIC_STRINGS, "Keywords")
}

fn is_draft(stored: &Option<Value>) -> bool {
    stored
        .as_ref()
        .is_some_and(|s| s["keywords"]["$draft"].as_bool() == Some(true))
}

/// Apply one property a client sets on an open message. None if taken, or the code to report for it.
pub fn apply_message_prop(
    m: &mut Msg,
    named: &mut Named,
    store: &Store,
    owner: u32,
    tag: PropTag,
    v: &OwnedPropValue,
) -> Option<ErrorCode> {
    let key = if tag.id().is_named() {
        named.key(store, owner, tag.id())?
    } else {
        PropKey::tag(tag.id())
    };
    let received = m.id.is_some() && m.kind.is_mail_kind() && !is_draft(&m.stored);
    if received {
        // what a client may change on a message it received: read state, flag, categories, icons and its own named properties
        let id = tag.id();
        if id == tags::READ.id() {
            m.read = Some(matches!(v, OwnedPropValue::Bool(true)));
        } else if id == tags::MESSAGE_FLAGS.id() {
            if let OwnedPropValue::I32(f) = v {
                m.read = Some(f & 1 != 0);
            }
        } else if id == tags::FLAG_STATUS.id() {
            if let OwnedPropValue::I32(f) = v {
                m.flagged = Some(*f == 2);
            }
        } else if key.as_ref() == keywords_key().as_ref() {
            if let OwnedPropValue::MvUnicode(c) = v {
                m.categories = Some(c.iter().map(|s| s.to_string()).collect());
            }
        } else if id.is_named()
            || id == tags::ICON_INDEX.id()
            || id == tags::LAST_VERB_EXECUTED.id()
            || id == tags::LAST_VERB_EXECUTION_TIME.id()
            || id == tags::FLAG_COMPLETE_TIME.id()
            || id == tags::TO_DO_ITEM_FLAGS.id()
        {
            m.extra.set(key.clone(), v.clone());
        } else {
            return Some(ErrorCode::NOT_SUPPORTED);
        }
        m.content.props.set(key, v.clone());
        return None;
    }
    if key.as_ref() == keywords_key().as_ref() {
        if let OwnedPropValue::MvUnicode(c) = v {
            m.categories = Some(c.iter().map(|s| s.to_string()).collect());
        }
    }
    m.content.props.set(key, v.clone());
    m.dirty = true;
    None
}

trait KindExt {
    fn is_mail_kind(&self) -> bool;
}

impl KindExt for FKind {
    fn is_mail_kind(&self) -> bool {
        matches!(self, FKind::Mail | FKind::Notes)
    }
}

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn text(b: &PropBag, id: exchange_proto::mapi::prop::PropId) -> Option<String> {
    b.text(id).map(String::from)
}

/// A recipient bag from the wire row the client sent.
fn recipient_bag(row: &RecipientRow<'_>, rtype: u8, columns: &[PropTag]) -> PropBag {
    let mut bag = PropBag::new();
    for (tag, cell) in row.columns.iter(columns) {
        if let RowCell::Value(v) = cell {
            bag.set(PropKey::tag(tag.id()), v.to_owned_value());
        }
    }
    let s = |m: &exchange_proto::mapi::rop::views::MapiString<'_>| super::rops::text_of(m);
    if let Some(d) = &row.display_name {
        bag.put_str(tags::DISPLAY_NAME, &s(d));
    }
    if let Some(e) = &row.email {
        bag.put_str(tags::EMAIL_ADDRESS, &s(e));
    }
    match &row.kind {
        RecipientKind::Smtp => {
            bag.put_str(tags::ADDRESS_TYPE, "SMTP");
            if let Some(e) = text(&bag, tags::EMAIL_ADDRESS.id()) {
                bag.put_str(tags::SMTP_ADDRESS, &e);
            }
        }
        RecipientKind::X500Dn { dn, .. } => {
            bag.put_str(tags::ADDRESS_TYPE, "EX");
            bag.put_str(tags::EMAIL_ADDRESS, &String::from_utf8_lossy(dn));
        }
        RecipientKind::NoType {
            address_type: Some(t),
        } => bag.put_str(tags::ADDRESS_TYPE, &String::from_utf8_lossy(t)),
        _ => {}
    }
    // the wire type 1 is To, 2 Cc, 3 Bcc; the stored flags above 0x10 mark resend and are not kept
    bag.put_i32(tags::RECIPIENT_TYPE, i32::from(rtype & 0x0F).clamp(1, 3));
    bag
}

fn recipient_cells(
    bag: &PropBag,
    cols: &[PropTag],
    order: i32,
    cp: exchange_proto::mapi::prop::CodePage,
) -> Vec<u8> {
    let mut out = Vec::new();
    let mut row = RowWriter::standalone(&mut out, cols, true, property_row_options(true, 0, cp));
    let name = text(bag, tags::DISPLAY_NAME.id());
    let addr = text(bag, tags::SMTP_ADDRESS.id()).or_else(|| text(bag, tags::EMAIL_ADDRESS.id()));
    for c in cols {
        match c.id() {
            id if id == tags::OBJECT_TYPE.id() => row.i32(6),
            id if id == tags::DISPLAY_TYPE.id() => row.i32(0),
            id if id == tags::SMTP_ADDRESS.id() => match &addr {
                Some(a) => row.unicode(a),
                None => row.missing(),
            },
            id if id == tags::RECIPIENT_DISPLAY_NAME.id() => {
                match name.as_ref().or(addr.as_ref()) {
                    Some(a) => row.unicode(a),
                    None => row.missing(),
                }
            }
            id if id == tags::RECIPIENT_FLAGS.id() => row.i32(1),
            id if id == tags::RECIPIENT_ORDER.id() => row.i32(order),
            _ => match bag.get_tag(*c) {
                Some(v) => super::props::cell(&mut row, *c, Some(v)),
                None => row.missing(),
            },
        }
    }
    drop(row);
    out
}

struct RowText {
    kind: u8,
    display: Vec<u8>,
    email: Vec<u8>,
    cells: Vec<u8>,
}

fn row_texts(
    rs: &[PropBag],
    first: usize,
    cols: &[PropTag],
    cp: exchange_proto::mapi::prop::CodePage,
) -> Vec<RowText> {
    rs.iter()
        .enumerate()
        .map(|(i, b)| {
            let addr = text(b, tags::SMTP_ADDRESS.id())
                .or_else(|| text(b, tags::EMAIL_ADDRESS.id()))
                .unwrap_or_default();
            let name = text(b, tags::DISPLAY_NAME.id()).unwrap_or_else(|| addr.clone());
            let kind = match b.get_tag(tags::RECIPIENT_TYPE) {
                Some(OwnedPropValue::I32(k)) => (*k & 0x0F).clamp(1, 3) as u8,
                _ => 1,
            };
            RowText {
                kind,
                display: utf16(&name),
                email: utf16(&addr),
                cells: recipient_cells(b, cols, (first + i) as i32, cp),
            }
        })
        .collect()
}

impl Ctx<'_, '_> {
    pub fn dispatch_items(&mut self, rop: &DecodedRop<'_>, index: u8) -> RopResult {
        use RopRequest as R;
        match &rop.request {
            R::OpenMessage(r) => self.open_message(rop, r),
            R::CreateMessage(r) => self.create_message(rop, r),
            R::SaveChangesMessage(r) => self.save_changes_message(rop, r),
            R::DeleteMessages(r) => self.delete_messages(rop, index, &r.message_ids),
            R::HardDeleteMessages(r) => self.delete_messages(rop, index, &r.message_ids),
            R::MoveCopyMessages(r) => self.move_copy_messages(rop, index, r),
            R::SetReadFlags(r) => self.set_read_flags(rop, index, r),
            R::SetMessageReadFlag(r) => self.set_message_read_flag(rop, index, r),
            R::ModifyRecipients(r) => self.modify_recipients(rop, index, r),
            R::ReadRecipients(r) => self.read_recipients(rop, index, r.row_id),
            R::RemoveAllRecipients(_) => {
                let m = self.msg_mut(rop.header.input_handle)?;
                m.content.recipients.clear();
                m.dirty = true;
                self.respond_empty(rop, index)
            }
            R::ReloadCachedInformation => self.reload_cached(rop, index),
            R::CreateAttachment(r) => self.create_attachment(rop, r.output_handle_index),
            R::OpenAttachment(r) => {
                self.open_attachment(rop, r.output_handle_index, r.attachment_id)
            }
            R::DeleteAttachment(r) => self.delete_attachment(rop, index, r.attachment_id),
            R::SaveChangesAttachment(_) => self.respond_empty(rop, index),
            R::OpenEmbeddedMessage(_) => Err(RopError::Code(ErrorCode::NOT_SUPPORTED)),
            R::OpenStream(r) => self.open_stream(rop, r),
            R::ReadStream(r) => self.read_stream(rop, index, r),
            R::WriteStream(r) => self.write_stream(rop, index, r, false),
            R::WriteStreamExtended(r) => self.write_stream(rop, index, r, true),
            R::SeekStream(r) => self.seek_stream(rop, index, r.origin, r.offset),
            R::SetStreamSize(r) => self.set_stream_size(rop, index, r),
            R::GetStreamSize => {
                let n = self.stream_mut(rop.header.input_handle)?.data.len() as u32;
                self.respond(
                    rop,
                    index,
                    &exchange_proto::mapi::rop::responses::GetStreamSizeResponse { stream_size: n },
                )
            }
            R::CommitStream => {
                self.flush_stream(self.input(rop.header.input_handle)?)?;
                self.respond_empty(rop, index)
            }
            R::SubmitMessage(r) => self.submit_message(rop, index, r),
            R::CopyProperties(_) | R::CopyTo(_) | R::CopyToStream(_) => {
                Err(RopError::Code(ErrorCode::NOT_SUPPORTED))
            }
            _ => self.dispatch_sync(rop, index),
        }
    }

    pub fn msg_mut(&mut self, index: u8) -> Result<&mut Msg, RopError> {
        match self.obj_mut(index)? {
            Obj::Message(m) => Ok(m),
            _ => Err(RopError::Code(ErrorCode::NOT_SUPPORTED)),
        }
    }

    fn stream_mut(&mut self, index: u8) -> Result<&mut Strm, RopError> {
        match self.obj_mut(index)? {
            Obj::Stream(s) => Ok(s),
            _ => Err(RopError::Code(ErrorCode::NOT_SUPPORTED)),
        }
    }

    /// Folder and message ids as a handle's mailbox sees them. Ids of another mailbox are "not found".
    fn item_target(&mut self, from: u8, folder: Eid, msg: Eid) -> Result<(u32, Fi, Oid), RopError> {
        let (owner, f) = self.folder_of(from, folder)?;
        let oid = Oid::from_eid(self.me(), msg)
            .filter(|o| o.owner == owner && matches!(o.tag, b'e' | b'v' | b'k'))
            .ok_or(ErrorCode::NOT_FOUND)?;
        Ok((owner, f, oid))
    }

    fn open_message(&mut self, rop: &DecodedRop<'_>, r: &OpenMessage) -> RopResult {
        let (owner, f, oid) =
            self.item_target(rop.header.input_handle, r.folder_id, r.message_id)?;
        if owner != self.me() && !f.can(sharing::READ) {
            return Err(RopError::Code(ErrorCode::NOT_FOUND));
        }
        let mut named = std::mem::take(&mut self.s.named);
        let loaded = items::load(&self.mb(owner), &f, &oid, &mut named);
        self.s.named = named;
        let l = loaded?;
        let m = Msg {
            owner,
            folder: Fol { owner, oid: f.oid },
            kind: f.kind,
            id: Some(oid),
            content: l.content,
            stored: Some(l.stored),
            dirty: false,
            read: None,
            flagged: None,
            categories: None,
            received: true,
            submitted: false,
            rcpt_columns: Vec::new(),
            extra: PropBag::new(),
        };
        let index = r.output_handle_index;
        self.set_output(index, Obj::Message(Box::new(m)))?;
        self.respond_open(rop, index, index)
    }

    /// The OpenMessage response from the message at `from`.
    fn respond_open(&mut self, rop: &DecodedRop<'_>, index: u8, from: u8) -> RopResult {
        let cp = self.s.code_page();
        let Obj::Message(m) = self.obj(from)? else {
            return Err(RopError::Code(ErrorCode::NULL_OBJECT));
        };
        let cols = OPEN_RECIPIENT_COLUMNS;
        let n = m.content.recipients.len().min(MAX_RECIPIENTS);
        let rows = row_texts(&m.content.recipients[..n], 0, &cols, cp);
        let (prefix, norm) = (
            text(&m.content.props, tags::SUBJECT_PREFIX.id()),
            text(&m.content.props, tags::NORMALIZED_SUBJECT.id())
                .or_else(|| text(&m.content.props, tags::SUBJECT.id())),
        );
        let wire: Vec<OpenRecipientRow<'_>> = rows
            .iter()
            .map(|t| OpenRecipientRow {
                recipient_type: t.kind,
                code_page_id: cp.0,
                row: RecipientRow {
                    flags: rflags::EMAIL
                        | rflags::DISPLAY_NAME
                        | rflags::SAME_AS_DISPLAY
                        | rflags::UNICODE,
                    kind: RecipientKind::Smtp,
                    email: Utf16Le::new(&t.email)
                        .map(exchange_proto::mapi::rop::views::MapiString::Unicode),
                    display_name: Utf16Le::new(&t.display)
                        .map(exchange_proto::mapi::rop::views::MapiString::Unicode),
                    simple_display_name: None,
                    transmittable_display_name: None,
                    columns: RowValues::from_encoded(&t.cells, cols.len() as u16),
                },
            })
            .collect();
        let has_named = m.content.props.has_named();
        let count = m.content.recipients.len() as u16;
        let body = |k: usize| OpenMessageResponse {
            has_named_properties: has_named,
            subject_prefix: TypedString::from_text(prefix.as_deref()),
            normalized_subject: TypedString::from_text(norm.as_deref()),
            recipient_count: count,
            recipient_columns: if wire.is_empty() { &[] } else { &cols },
            recipient_rows: &wire[..k.min(wire.len())],
        };
        self.respond_most(rop, index, wire.len(), body)?;
        Ok(())
    }

    /// Write a response that carries `len` items, with as many as fit the buffer.
    pub fn respond_most<R: RopResponse>(
        &mut self,
        rop: &DecodedRop<'_>,
        index: u8,
        len: usize,
        body: impl Fn(usize) -> R,
    ) -> Result<usize, RopError> {
        match self.respond(rop, index, &body(len)) {
            Err(RopError::Overflow) => {}
            other => return other.map(|()| len),
        }
        let (mut fits, mut over) = (0, len);
        while over.saturating_sub(fits) > 1 {
            let mid = fits + (over - fits) / 2;
            let mark = self.w.mark();
            match self.respond(rop, index, &body(mid)) {
                Ok(()) => {
                    self.w.rollback(mark);
                    fits = mid;
                }
                Err(RopError::Overflow) => over = mid,
                Err(e) => return Err(e),
            }
        }
        self.respond(rop, index, &body(fits))?;
        Ok(fits)
    }

    fn create_message(
        &mut self,
        rop: &DecodedRop<'_>,
        r: &exchange_proto::mapi::rop::requests::CreateMessage,
    ) -> RopResult {
        let (owner, f) = self.folder_of(rop.header.input_handle, r.folder_id)?;
        let may_add = owner == self.me() || f.can(sharing::ADD);
        if !may_add {
            return Err(RopError::Code(ErrorCode::ACCESS_DENIED));
        }
        if r.associated_flag {
            return Err(RopError::Code(ErrorCode::NOT_SUPPORTED));
        }
        let outbox = f.kind == FKind::Fixed && f.oid.n == fixed::OUTBOX;
        if !f.has_items() && !outbox {
            return Err(RopError::Code(ErrorCode::NOT_SUPPORTED));
        }
        let mut content = MessageContent::default();
        let class = match f.kind {
            FKind::Calendar => "IPM.Appointment",
            FKind::Contacts => "IPM.Contact",
            FKind::Tasks => "IPM.Task",
            FKind::Notes => "IPM.StickyNote",
            _ => "IPM.Note",
        };
        content.props.put_str(tags::MESSAGE_CLASS, class);
        content.props.put_i32(tags::MESSAGE_FLAGS, 0x8);
        let m = Msg {
            owner,
            folder: Fol { owner, oid: f.oid },
            kind: if outbox { FKind::Mail } else { f.kind },
            id: None,
            content,
            stored: None,
            dirty: true,
            read: None,
            flagged: None,
            categories: None,
            received: false,
            submitted: false,
            rcpt_columns: Vec::new(),
            extra: PropBag::new(),
        };
        let index = r.output_handle_index;
        self.set_output(index, Obj::Message(Box::new(m)))?;
        self.respond(rop, index, &CreateMessageResponse { message_id: None })
    }

    /// Store the message of `handle` (a new one, or the changes to one) and return its id.
    fn save_message(&mut self, handle: u32) -> Result<Oid, RopError> {
        let Some(Obj::Message(mut m)) = self.s.objs.remove(&handle) else {
            return Err(RopError::Code(ErrorCode::NULL_OBJECT));
        };
        let res = self.save_inner(&mut m);
        self.s.objs.insert(handle, Obj::Message(m));
        self.forget_folders();
        res
    }

    fn save_inner(&mut self, m: &mut Msg) -> Result<Oid, RopError> {
        let owner = m.owner;
        let mb = self.mb(owner);
        let f = self.folder(owner, &m.folder.oid)?;
        let mut named = std::mem::take(&mut self.s.named);
        let _ = &mut named;
        self.s.named = named;
        match m.kind {
            FKind::Mail | FKind::Notes => {
                let cats = m.categories.clone();
                match &m.id {
                    None => {
                        if owner != self.me() && !f.can(sharing::ADD) {
                            return Err(RopError::Code(ErrorCode::ACCESS_DENIED));
                        }
                        if class_of(&m.content).to_lowercase().starts_with("report.") {
                            return Err(RopError::Code(ErrorCode::NOT_SUPPORTED));
                        }
                        self.default_sender(&mut m.content, &mb);
                        let bytes = items::to_mime(&mb, &m.content)?;
                        let mailbox = mb.mailbox_of(&f)?;
                        let flags = match m.content.props.get_tag(tags::MESSAGE_FLAGS) {
                            Some(OwnedPropValue::I32(f)) => *f,
                            _ => 0x8,
                        };
                        let mut kw: Vec<&str> = Vec::new();
                        if flags & 1 != 0 || f.kind == FKind::Notes {
                            kw.push("$seen");
                        }
                        if flags & 0x8 != 0 && f.kind != FKind::Notes {
                            kw.push("$draft");
                        }
                        let id = mb.email_import(&bytes, &mailbox, &kw)?;
                        let oid = Oid::from_jmap(owner, &id).ok_or(ErrorCode::ERROR)?;
                        if let Some(c) = cats {
                            self.set_categories(&mb, &id, &c, &[])?;
                        }
                        m.id = Some(oid);
                        m.stored = Some(mb.email(&id)?);
                        m.dirty = false;
                        m.received = false;
                        m.folder = Fol {
                            owner,
                            oid: mb_mailbox_oid(owner, &mailbox),
                        };
                        Ok(oid)
                    }
                    Some(oid) => {
                        let id = oid.jmap();
                        let old_kw: Vec<String> = m
                            .stored
                            .as_ref()
                            .and_then(|s| s["keywords"].as_object())
                            .map(|o| o.keys().cloned().collect())
                            .unwrap_or_default();
                        let mut patch = serde_json::Map::new();
                        for (flag, kw) in [(m.read, "$seen"), (m.flagged, "$flagged")] {
                            if let Some(on) = flag {
                                patch.insert(
                                    format!("keywords/{kw}"),
                                    if on { json!(true) } else { Value::Null },
                                );
                            }
                        }
                        if let Some(c) = &cats {
                            for k in old_kw.iter().filter(|k| {
                                !k.starts_with('$') && !c.iter().any(|n| n.to_lowercase() == **k)
                            }) {
                                patch.insert(format!("keywords/{k}"), Value::Null);
                            }
                            for k in c {
                                patch.insert(format!("keywords/{}", k.to_lowercase()), json!(true));
                            }
                        }
                        // read and flag changes need the matching right on a shared mailbox, which sharing::call checks
                        if !patch.is_empty() {
                            mb.email_update(&id, Value::Object(patch))?;
                        }
                        if !m.extra.is_empty() && owner == self.me() {
                            let mut keep = items::load_props(&self.j.store, owner, 'e', &id);
                            for (k, v) in m.extra.iter() {
                                if matches!(k.as_ref(), PropKeyRef::Tag(_)) {
                                    keep.set(k.clone(), v.clone());
                                }
                            }
                            items::save_props(&self.j.store, owner, 'e', &id, &keep);
                        }
                        if m.dirty && is_draft(&m.stored) {
                            // a draft is replaced: import the new version, drop the old one
                            self.default_sender(&mut m.content, &mb);
                            let bytes = items::to_mime(&mb, &m.content)?;
                            let mailbox = mb.mailbox_of(&f)?;
                            let new = mb.email_import(&bytes, &mailbox, &["$draft"])?;
                            mb.email_destroy(&id)?;
                            items::delete_props(&self.j.store, owner, 'e', &id);
                            let noid = Oid::from_jmap(owner, &new).ok_or(ErrorCode::ERROR)?;
                            m.id = Some(noid);
                            m.stored = Some(mb.email(&new)?);
                            m.dirty = false;
                            return Ok(noid);
                        }
                        m.read = None;
                        m.flagged = None;
                        m.categories = None;
                        m.stored = mb.email(&id).ok();
                        Ok(*oid)
                    }
                }
            }
            FKind::Calendar | FKind::Contacts | FKind::Tasks => {
                if owner != self.me() {
                    return Err(RopError::Code(ErrorCode::ACCESS_DENIED));
                }
                let id = m.id.map(|o| o.jmap());
                let jid =
                    items::save_object(&mb, &f, id.as_deref(), m.stored.as_ref(), &m.content)?;
                let oid = Oid::from_jmap(owner, &jid).ok_or(ErrorCode::ERROR)?;
                m.id = Some(oid);
                m.dirty = false;
                m.stored = mb
                    .objects(&f, &[jid])
                    .ok()
                    .and_then(|v| v.into_iter().next());
                Ok(oid)
            }
            FKind::Fixed => Err(RopError::Code(ErrorCode::NOT_SUPPORTED)),
        }
    }

    /// A composed message with no sender gets the account's address.
    fn default_sender(&self, c: &mut MessageContent, mb: &Mb) {
        let me = self.s.acct;
        let own =
            mb.j.store
                .account_row(me)
                .ok()
                .flatten()
                .map(|r| r.email)
                .unwrap_or_default();
        if own.is_empty() {
            return;
        }
        let has = |t: PropTag| c.props.get_tag(t).is_some();
        if !has(tags::SENT_REPRESENTING_EMAIL_ADDRESS)
            && !has(tags::SENT_REPRESENTING_SMTP_ADDRESS)
            && !has(tags::SENDER_EMAIL_ADDRESS)
            && !has(tags::SENDER_SMTP_ADDRESS)
        {
            for (n, t, a, s) in [
                (
                    tags::SENDER_NAME,
                    tags::SENDER_ADDRESS_TYPE,
                    tags::SENDER_EMAIL_ADDRESS,
                    tags::SENDER_SMTP_ADDRESS,
                ),
                (
                    tags::SENT_REPRESENTING_NAME,
                    tags::SENT_REPRESENTING_ADDRESS_TYPE,
                    tags::SENT_REPRESENTING_EMAIL_ADDRESS,
                    tags::SENT_REPRESENTING_SMTP_ADDRESS,
                ),
            ] {
                c.props.put_str(n, &own);
                c.props.put_str(t, "SMTP");
                c.props.put_str(a, &own);
                c.props.put_str(s, &own);
            }
        }
    }

    fn set_categories(
        &self,
        mb: &Mb,
        id: &str,
        cats: &[String],
        old: &[String],
    ) -> Result<(), RopError> {
        let mut patch = serde_json::Map::new();
        for k in old
            .iter()
            .filter(|k| !k.starts_with('$') && !cats.iter().any(|n| n.to_lowercase() == **k))
        {
            patch.insert(format!("keywords/{k}"), Value::Null);
        }
        for k in cats {
            patch.insert(format!("keywords/{}", k.to_lowercase()), json!(true));
        }
        if !patch.is_empty() {
            mb.email_update(id, Value::Object(patch))?;
        }
        Ok(())
    }

    fn save_changes_message(&mut self, rop: &DecodedRop<'_>, r: &SaveChangesMessage) -> RopResult {
        let h = self.input(r.input_handle_index)?;
        let oid = self.save_message(h)?;
        self.respond(
            rop,
            r.input_handle_index,
            &SaveChangesMessageResponse {
                input_handle_index: r.input_handle_index,
                message_id: oid.to_eid(self.me()),
            },
        )
    }

    fn delete_messages(
        &mut self,
        rop: &DecodedRop<'_>,
        index: u8,
        ids: &EidArray<'_>,
    ) -> RopResult {
        let (owner, oid) = self.folder_target(rop.header.input_handle)?;
        let f = self.folder(owner, &oid)?;
        let mb = self.mb(owner);
        let mut partial = false;
        for e in ids.iter() {
            let Some(o) = Oid::from_eid(self.me(), e).filter(|o| o.owner == owner) else {
                partial = true;
                continue;
            };
            let r = match f.kind {
                FKind::Mail | FKind::Notes => {
                    // the message must be in this folder, so a client cannot delete another folder's mail by naming this one
                    let inside = mb
                        .email(&o.jmap())
                        .is_ok_and(|e| e["mailboxIds"][f.oid.jmap()].as_bool() == Some(true));
                    if inside {
                        mb.email_destroy(&o.jmap())
                    } else {
                        Err(ErrorCode::NOT_FOUND)
                    }
                }
                FKind::Calendar | FKind::Contacts | FKind::Tasks => {
                    mb.object_destroy(&f, &o.jmap())
                }
                FKind::Fixed => Err(ErrorCode::NOT_FOUND),
            };
            match r {
                Ok(()) => items::delete_props(
                    &self.j.store,
                    owner,
                    if f.kind == FKind::Contacts {
                        'k'
                    } else if f.kind.is_mail_kind() {
                        'e'
                    } else {
                        'v'
                    },
                    &o.jmap(),
                ),
                Err(ErrorCode::ACCESS_DENIED) => {
                    return Err(RopError::Code(ErrorCode::ACCESS_DENIED));
                }
                Err(_) => partial = true,
            }
        }
        self.forget_folders();
        self.respond(
            rop,
            index,
            &DeleteMessagesResponse {
                partial_completion: partial,
            },
        )
    }

    fn move_copy_messages(
        &mut self,
        rop: &DecodedRop<'_>,
        index: u8,
        r: &MoveCopyMessages<'_>,
    ) -> RopResult {
        let (owner, soid) = self.folder_target(rop.header.input_handle)?;
        let src = self.folder(owner, &soid)?;
        let dest = match self.obj(r.dest_handle_index) {
            Ok(Obj::Folder(d)) => d.clone(),
            _ => return Err(RopError::Code(ErrorCode::DST_NULL_OBJECT)),
        };
        if dest.owner != owner {
            return Err(RopError::Code(ErrorCode::NOT_SUPPORTED));
        }
        let dst = self.folder(owner, &dest.oid)?;
        let mb = self.mb(owner);
        let mut partial = false;
        if src.kind != dst.kind && !(src.kind.is_mail_kind() && dst.kind.is_mail_kind()) {
            return Err(RopError::Code(ErrorCode::NOT_SUPPORTED));
        }
        if owner != self.me() {
            let need = if r.want_copy {
                sharing::ADD
            } else {
                sharing::ADD | sharing::REMOVE
            };
            if (dst.rights & sharing::ADD == 0)
                || (!r.want_copy && src.rights & sharing::REMOVE == 0)
            {
                let _ = need;
                return Err(RopError::Code(ErrorCode::ACCESS_DENIED));
            }
        }
        for e in r.message_ids.iter() {
            let Some(o) = Oid::from_eid(self.me(), e).filter(|o| o.owner == owner) else {
                partial = true;
                continue;
            };
            let id = o.jmap();
            let res: Result<(), ErrorCode> = match src.kind {
                FKind::Mail | FKind::Notes => {
                    let em = mb.email(&id);
                    match em {
                        Ok(em) if em["mailboxIds"][src.oid.jmap()].as_bool() == Some(true) => {
                            if r.want_copy {
                                mb.raw(&em).and_then(|raw| {
                                    let kw: Vec<String> = em["keywords"]
                                        .as_object()
                                        .map(|o| o.keys().cloned().collect())
                                        .unwrap_or_default();
                                    let kw: Vec<&str> = kw.iter().map(String::as_str).collect();
                                    mb.email_import(&raw, &dst.oid.jmap(), &kw).map(|_| ())
                                })
                            } else {
                                let mut patch = serde_json::Map::new();
                                patch.insert(format!("mailboxIds/{}", src.oid.jmap()), Value::Null);
                                patch.insert(format!("mailboxIds/{}", dst.oid.jmap()), json!(true));
                                mb.email_update(&id, Value::Object(patch))
                            }
                        }
                        _ => Err(ErrorCode::NOT_FOUND),
                    }
                }
                FKind::Calendar | FKind::Tasks | FKind::Contacts => {
                    let is_c = src.kind == FKind::Contacts;
                    let (method, key) = if is_c {
                        ("ContactCard/set", "addressBookIds")
                    } else {
                        ("CalendarEvent/set", "calendarIds")
                    };
                    let target = if src.kind == FKind::Tasks {
                        format!("c{}", &dst.oid.jmap()[1..])
                    } else {
                        dst.oid.jmap()
                    };
                    if r.want_copy {
                        mb.objects(&src, &[id.clone()])
                            .and_then(|v| v.into_iter().next().ok_or(ErrorCode::NOT_FOUND))
                            .and_then(|mut o| {
                                for k in [
                                    "id",
                                    "uid",
                                    "calendarIds",
                                    "addressBookIds",
                                    "utcStart",
                                    "utcEnd",
                                ] {
                                    o.as_object_mut().map(|m| m.remove(k));
                                }
                                mb.object_set(&dst, None, o).map(|_| ())
                            })
                    } else {
                        mb.call(
                            method,
                            json!({"update": {id.clone(): {key: {target: true}}}}),
                        )
                        .and_then(|v| {
                            if v["notUpdated"].get(&id).is_some() {
                                Err(super::mbox::set_error(&v["notUpdated"][&id]))
                            } else {
                                Ok(())
                            }
                        })
                    }
                }
                FKind::Fixed => Err(ErrorCode::NOT_FOUND),
            };
            match res {
                Ok(()) => {}
                Err(ErrorCode::ACCESS_DENIED) => {
                    return Err(RopError::Code(ErrorCode::ACCESS_DENIED));
                }
                Err(_) => partial = true,
            }
        }
        self.forget_folders();
        self.respond(
            rop,
            index,
            &MoveCopyMessagesResponse {
                partial_completion: partial,
            },
        )
    }

    // --- read state and receipts ---

    fn set_read(
        &mut self,
        owner: u32,
        f: &Fi,
        oid: &Oid,
        read: bool,
        suppress_receipt: bool,
    ) -> Result<(), ErrorCode> {
        let mb = self.mb(owner);
        if !f.kind.is_mail_kind() {
            return Ok(());
        }
        let em = mb.email(&oid.jmap())?;
        if em["mailboxIds"][f.oid.jmap()].as_bool() != Some(true) {
            return Err(ErrorCode::NOT_FOUND);
        }
        let was = em["keywords"]["$seen"].as_bool() == Some(true);
        mb.email_update(
            &oid.jmap(),
            json!({"keywords/$seen": if read { json!(true) } else { Value::Null }}),
        )?;
        if read && !was && !suppress_receipt && owner == self.me() {
            self.maybe_send_receipt(&mb, &em);
        }
        Ok(())
    }

    fn set_read_flags(
        &mut self,
        rop: &DecodedRop<'_>,
        index: u8,
        r: &SetReadFlags<'_>,
    ) -> RopResult {
        let (owner, oid) = self.folder_target(rop.header.input_handle)?;
        let f = self.folder(owner, &oid)?;
        let read = r.read_flags & 0x04 == 0;
        let mut partial = false;
        for e in r.message_ids.iter() {
            match Oid::from_eid(self.me(), e).filter(|o| o.owner == owner) {
                Some(o) => match self.set_read(owner, &f, &o, read, r.read_flags & 0x01 != 0) {
                    Ok(()) => {}
                    Err(ErrorCode::ACCESS_DENIED) => {
                        return Err(RopError::Code(ErrorCode::ACCESS_DENIED));
                    }
                    Err(_) => partial = true,
                },
                None => partial = true,
            }
        }
        self.respond(
            rop,
            index,
            &SetReadFlagsResponse {
                partial_completion: partial,
            },
        )
    }

    fn set_message_read_flag(
        &mut self,
        rop: &DecodedRop<'_>,
        index: u8,
        r: &SetMessageReadFlag,
    ) -> RopResult {
        let h = rop.header.input_handle;
        let (owner, folder, id, kind) = {
            let m = self.msg_mut(h)?;
            (m.owner, m.folder.oid, m.id, m.kind)
        };
        let _ = kind;
        let oid = id.ok_or(ErrorCode::NOT_FOUND)?;
        let f = self.folder(owner, &folder)?;
        self.set_read(
            owner,
            &f,
            &oid,
            r.read_flags & 0x04 == 0,
            r.read_flags & 0x01 != 0,
        )?;
        self.respond(rop, index, &SetMessageReadFlagResponse { changed: None })
    }

    /// Answer a read-receipt request: the message asks at exactly one address that matches its return path, and has not been answered. The receipt is a
    /// plain RFC 8098 report queued through the submission path, and `$mdnsent` is set. JMAP has no MDN support, so this layer builds it.
    fn maybe_send_receipt(&mut self, mb: &Mb, em: &Value) {
        if em["keywords"]["$mdnsent"].as_bool() == Some(true)
            || em["keywords"]["$draft"].as_bool() == Some(true)
        {
            return;
        }
        let Ok(raw) = mb.raw(em) else { return };
        let Some(to) = raw_header(&raw, "Disposition-Notification-To") else {
            return;
        };
        let addr = to.trim().trim_matches(|c| c == '<' || c == '>').to_string();
        // one address, equal to the return path: anything else is the user's choice to answer, not ours
        let ret = raw_header(&raw, "Return-Path")
            .map(|r| r.trim().trim_matches(|c| c == '<' || c == '>').to_string());
        if addr.is_empty()
            || addr.contains(',')
            || ret
                .as_deref()
                .is_none_or(|r| !r.eq_ignore_ascii_case(&addr))
        {
            return;
        }
        let own = self
            .j
            .store
            .account_row(self.s.acct)
            .ok()
            .flatten()
            .map(|r| r.email)
            .unwrap_or_default();
        let id = em["messageId"]
            .as_array()
            .and_then(|a| a.first())
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let boundary = format!("mdn-{}", crate::store::random_hex(8).unwrap_or_default());
        let body = format!(
            "From: {own}\r\nTo: {addr}\r\nSubject: Read: {}\r\nMIME-Version: 1.0\r\nContent-Type: multipart/report; report-type=disposition-notification; boundary=\"{boundary}\"\r\n\r\n--{boundary}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nThe message sent to {own} was displayed.\r\n--{boundary}\r\nContent-Type: message/disposition-notification\r\n\r\nFinal-Recipient: rfc822; {own}\r\nOriginal-Message-ID: <{id}>\r\nDisposition: manual-action/MDN-sent-manually; displayed\r\n\r\n--{boundary}--\r\n",
            em["subject"]
                .as_str()
                .unwrap_or_default()
                .replace(['\r', '\n'], " ")
        );
        let drafts = mb.role("drafts").map(|f| f.oid.jmap());
        let Ok(drafts) = drafts else { return };
        let Ok(mid) = mb.email_import(body.as_bytes(), &drafts, &["$draft"]) else {
            return;
        };
        let ok = self.submit_email(mb, &mid, true).is_ok();
        if ok {
            let _ = mb.email_update(
                &em["id"].as_str().unwrap_or_default().to_string(),
                json!({"keywords/$mdnsent": true}),
            );
        }
    }

    // --- recipients ---

    fn modify_recipients(
        &mut self,
        rop: &DecodedRop<'_>,
        index: u8,
        r: &ModifyRecipients<'_>,
    ) -> RopResult {
        let cols: Vec<PropTag> = r.recipient_columns.iter().collect();
        let m = self.msg_mut(rop.header.input_handle)?;
        if m.id.is_some() && m.kind.is_mail_kind() && !is_draft(&m.stored) {
            // a received message's recipients stay as they arrived
            return Err(RopError::Code(ErrorCode::NOT_SUPPORTED));
        }
        m.rcpt_columns = cols.clone();
        for row in r.recipient_rows.iter() {
            let rec = row.recipient(&cols).map_err(|_| ErrorCode::INVALID_PARAM)?;
            let at = row.row_id as usize;
            match rec {
                Some(rr) => {
                    let bag = recipient_bag(&rr, row.recipient_type, &cols);
                    if at < m.content.recipients.len() {
                        m.content.recipients[at] = bag;
                    } else if m.content.recipients.len() < MAX_RECIPIENTS {
                        m.content.recipients.push(bag);
                    } else {
                        return Err(RopError::Code(ErrorCode::TOO_BIG));
                    }
                }
                None if at < m.content.recipients.len() => {
                    m.content.recipients.remove(at);
                }
                None => {}
            }
        }
        m.dirty = true;
        self.respond_empty(rop, index)
    }

    fn read_recipients(&mut self, rop: &DecodedRop<'_>, index: u8, row_id: u32) -> RopResult {
        let cp = self.s.code_page();
        let m = self.msg_mut(rop.header.input_handle)?;
        let start = row_id as usize;
        let cols: Vec<PropTag> = if m.rcpt_columns.is_empty() {
            OPEN_RECIPIENT_COLUMNS.to_vec()
        } else {
            m.rcpt_columns.clone()
        };
        let rs: Vec<PropBag> = m
            .content
            .recipients
            .get(start..)
            .filter(|r| !r.is_empty())
            .ok_or(ErrorCode::NOT_FOUND)?
            .iter()
            .take(MAX_RECIPIENTS)
            .cloned()
            .collect();
        let rows = row_texts(&rs, start, &cols, cp);
        let wire: Vec<ReadRecipientRow<'_>> = rows
            .iter()
            .enumerate()
            .map(|(i, t)| ReadRecipientRow {
                row_id: row_id + i as u32,
                recipient_type: t.kind,
                code_page_id: cp.0,
                row: RecipientRow {
                    flags: rflags::EMAIL
                        | rflags::DISPLAY_NAME
                        | rflags::SAME_AS_DISPLAY
                        | rflags::UNICODE,
                    kind: RecipientKind::Smtp,
                    email: Utf16Le::new(&t.email)
                        .map(exchange_proto::mapi::rop::views::MapiString::Unicode),
                    display_name: Utf16Le::new(&t.display)
                        .map(exchange_proto::mapi::rop::views::MapiString::Unicode),
                    simple_display_name: None,
                    transmittable_display_name: None,
                    columns: RowValues::from_encoded(&t.cells, cols.len() as u16),
                },
            })
            .collect();
        self.respond_most(rop, index, wire.len(), |k| ReadRecipientsResponse {
            rows: &wire[..k.min(wire.len())],
        })?;
        Ok(())
    }

    fn reload_cached(&mut self, rop: &DecodedRop<'_>, index: u8) -> RopResult {
        self.msg_mut(rop.header.input_handle)?;
        self.respond_empty(rop, index)
    }

    // --- attachments ---

    fn create_attachment(&mut self, rop: &DecodedRop<'_>, out: u8) -> RopResult {
        let h = self.input(rop.header.input_handle)?;
        let m = self.msg_mut(rop.header.input_handle)?;
        if m.id.is_some() && m.kind.is_mail_kind() && !is_draft(&m.stored) {
            return Err(RopError::Code(ErrorCode::NOT_SUPPORTED));
        }
        if m.content.attachments.len() >= MAX_ATTACHMENTS {
            return Err(RopError::Code(ErrorCode::MAX_ATTACHMENT_EXCEEDED));
        }
        let num = m.content.attachments.len() as u32;
        let mut props = PropBag::new();
        props.put_i32(tags::ATTACH_NUMBER, num as i32);
        props.put_i32(tags::ATTACH_METHOD, 1);
        m.content.attachments.push(Attachment {
            props,
            data: AttachData::None,
        });
        m.dirty = true;
        self.set_output(out, Obj::Attach(Att { msg: h, num }))?;
        self.respond(rop, out, &CreateAttachmentResponse { attachment_id: num })
    }

    fn open_attachment(&mut self, rop: &DecodedRop<'_>, out: u8, num: u32) -> RopResult {
        let h = self.input(rop.header.input_handle)?;
        let m = self.msg_mut(rop.header.input_handle)?;
        if m.content.attachments.get(num as usize).is_none() {
            return Err(RopError::Code(ErrorCode::NOT_FOUND));
        }
        self.set_output(out, Obj::Attach(Att { msg: h, num }))?;
        self.respond_empty(rop, out)
    }

    fn delete_attachment(&mut self, rop: &DecodedRop<'_>, index: u8, num: u32) -> RopResult {
        let m = self.msg_mut(rop.header.input_handle)?;
        if m.id.is_some() && m.kind.is_mail_kind() && !is_draft(&m.stored) {
            return Err(RopError::Code(ErrorCode::NOT_SUPPORTED));
        }
        if (num as usize) >= m.content.attachments.len() {
            return Err(RopError::Code(ErrorCode::NOT_FOUND));
        }
        m.content.attachments.remove(num as usize);
        m.dirty = true;
        self.respond_empty(rop, index)
    }

    // --- streams ---

    fn open_stream(&mut self, rop: &DecodedRop<'_>, r: &OpenStream) -> RopResult {
        let h = self.input(rop.header.input_handle)?;
        let (bag, _) = match self.obj(rop.header.input_handle)? {
            Obj::Message(m) => (m.content.props.clone(), m.owner),
            Obj::Attach(a) => match self.s.objs.get(&a.msg) {
                Some(Obj::Message(m)) => {
                    let att = m
                        .content
                        .attachments
                        .get(a.num as usize)
                        .ok_or(ErrorCode::OBJECT_DELETED)?;
                    let mut b = att.props.clone();
                    if let AttachData::Bytes(x) = &att.data {
                        b.put_bin(tags::ATTACH_DATA_BINARY, x);
                    }
                    (b, m.owner)
                }
                _ => return Err(RopError::Code(ErrorCode::NULL_OBJECT)),
            },
            _ => return Err(RopError::Code(ErrorCode::NOT_SUPPORTED)),
        };
        let mode = r.open_mode_flags;
        let write = mode != 0;
        let key = if r.property_tag.id().is_named() {
            let owner = self.logon_owner(rop.header.input_handle)?;
            let mut named = std::mem::take(&mut self.s.named);
            let k = named.key(&self.j.store, owner, r.property_tag.id());
            self.s.named = named;
            k.ok_or(ErrorCode::NOT_FOUND)?
        } else {
            PropKey::tag(r.property_tag.id())
        };
        let existing = bag.get(key.as_ref(), r.property_tag.ptype());
        let data = if mode == 2 {
            Vec::new()
        } else {
            match existing {
                Some(OwnedPropValue::Unicode(s)) => utf16(s),
                Some(OwnedPropValue::String8(b)) => b.to_vec(),
                Some(OwnedPropValue::Binary(b)) => b.to_vec(),
                Some(_) => return Err(RopError::Code(ErrorCode::NOT_SUPPORTED)),
                None if write => Vec::new(),
                None => return Err(RopError::Code(ErrorCode::NOT_FOUND)),
            }
        };
        let size = data.len() as u32;
        let out = r.output_handle_index;
        self.set_output(
            out,
            Obj::Stream(Box::new(Strm {
                parent: h,
                tag: r.property_tag,
                data,
                pos: 0,
                write,
                dirty: mode == 2,
            })),
        )?;
        self.respond(rop, out, &OpenStreamResponse { stream_size: size })
    }

    fn read_stream(&mut self, rop: &DecodedRop<'_>, index: u8, r: &ReadStream) -> RopResult {
        let want = match r.maximum_byte_count {
            Some(m) if r.byte_count == 0xBABE => m as usize,
            _ => usize::from(r.byte_count),
        };
        let s = self.stream_mut(rop.header.input_handle)?;
        let end = (s.pos + want).min(s.data.len());
        let chunk = s.data[s.pos..end].to_vec();
        let len = chunk.len();
        let got = self.respond_most(rop, index, len, |k| ReadStreamResponse {
            data: &chunk[..k],
        })?;
        self.stream_mut(rop.header.input_handle)?.pos += got;
        Ok(())
    }

    fn write_stream(
        &mut self,
        rop: &DecodedRop<'_>,
        index: u8,
        r: &WriteStream<'_>,
        extended: bool,
    ) -> RopResult {
        let s = self.stream_mut(rop.header.input_handle)?;
        if !s.write {
            return Err(RopError::Code(ErrorCode::STREAM_ACCESS_DENIED));
        }
        if s.pos + r.data.len() > MAX_STAGED_BYTES {
            return Err(RopError::Code(ErrorCode::TOO_BIG));
        }
        if s.data.len() < s.pos {
            s.data.resize(s.pos, 0);
        }
        let end = s.pos + r.data.len();
        if s.data.len() < end {
            s.data.resize(end, 0);
        }
        s.data[s.pos..end].copy_from_slice(r.data);
        s.pos = end;
        s.dirty = true;
        if extended {
            self.respond(
                rop,
                index,
                &WriteStreamExtendedResponse {
                    written_size: r.data.len() as u32,
                },
            )
        } else {
            self.respond(
                rop,
                index,
                &WriteStreamResponse {
                    written_size: r.data.len() as u16,
                },
            )
        }
    }

    fn seek_stream(
        &mut self,
        rop: &DecodedRop<'_>,
        index: u8,
        origin: u8,
        offset: u64,
    ) -> RopResult {
        let s = self.stream_mut(rop.header.input_handle)?;
        let off = offset as i64;
        let base = match origin {
            0 => 0i64,
            1 => s.pos as i64,
            2 => s.data.len() as i64,
            _ => return Err(RopError::Code(ErrorCode::STREAM_INVALID_PARAM)),
        };
        let at = base
            .checked_add(off)
            .filter(|a| *a >= 0)
            .ok_or(ErrorCode::STREAM_SEEK_ERROR)?;
        if at as usize > MAX_STAGED_BYTES {
            return Err(RopError::Code(ErrorCode::STREAM_SEEK_ERROR));
        }
        s.pos = at as usize;
        self.respond(
            rop,
            index,
            &SeekStreamResponse {
                new_position: at as u64,
            },
        )
    }

    fn set_stream_size(&mut self, rop: &DecodedRop<'_>, index: u8, r: &SetStreamSize) -> RopResult {
        let s = self.stream_mut(rop.header.input_handle)?;
        if !s.write {
            return Err(RopError::Code(ErrorCode::STREAM_ACCESS_DENIED));
        }
        if r.stream_size as usize > MAX_STAGED_BYTES {
            return Err(RopError::Code(ErrorCode::TOO_BIG));
        }
        s.data.resize(r.stream_size as usize, 0);
        s.dirty = true;
        self.respond_empty(rop, index)
    }

    /// Write a changed stream back into its message or attachment.
    pub fn flush_stream(&mut self, h: u32) -> Result<(), RopError> {
        let Some(Obj::Stream(s)) = self.s.objs.get_mut(&h) else {
            return Ok(());
        };
        if !s.dirty || !s.write {
            return Ok(());
        }
        s.dirty = false;
        let (parent, tag, data) = (s.parent, s.tag, s.data.clone());
        let value = match tag.ptype() {
            PropType::Unicode => {
                let units: Vec<u16> = data
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                OwnedPropValue::Unicode(String::from_utf16_lossy(&units).into())
            }
            PropType::String8 => OwnedPropValue::String8(data.into()),
            _ => OwnedPropValue::Binary(axum::body::Bytes::from(data)),
        };
        let owner = match self.s.objs.get(&parent) {
            Some(Obj::Message(m)) => m.owner,
            Some(Obj::Attach(a)) => match self.s.objs.get(&a.msg) {
                Some(Obj::Message(m)) => m.owner,
                _ => return Err(RopError::Code(ErrorCode::NULL_OBJECT)),
            },
            _ => return Err(RopError::Code(ErrorCode::NULL_OBJECT)),
        };
        let mut named = std::mem::take(&mut self.s.named);
        let key = if tag.id().is_named() {
            named.key(&self.j.store, owner, tag.id())
        } else {
            Some(PropKey::tag(tag.id()))
        };
        self.s.named = named;
        let key = key.ok_or(ErrorCode::NOT_FOUND)?;
        let msg_of_att = match self.s.objs.get(&parent) {
            Some(Obj::Attach(a)) => Some((a.msg, a.num as usize)),
            _ => None,
        };
        match msg_of_att {
            Some((mh, num)) => {
                let Some(Obj::Message(m)) = self.s.objs.get_mut(&mh) else {
                    return Err(RopError::Code(ErrorCode::NULL_OBJECT));
                };
                let att = m
                    .content
                    .attachments
                    .get_mut(num)
                    .ok_or(ErrorCode::OBJECT_DELETED)?;
                if tag.id() == tags::ATTACH_DATA_BINARY.id() {
                    if let OwnedPropValue::Binary(b) = value {
                        att.data = AttachData::Bytes(b);
                    }
                } else {
                    att.props.set(key, value);
                }
                m.dirty = true;
            }
            None => {
                let Some(Obj::Message(m)) = self.s.objs.get_mut(&parent) else {
                    return Err(RopError::Code(ErrorCode::NULL_OBJECT));
                };
                if m.id.is_some() && m.kind.is_mail_kind() && !is_draft(&m.stored) {
                    return Err(RopError::Code(ErrorCode::NOT_SUPPORTED));
                }
                m.content.props.set(key, value);
                m.dirty = true;
            }
        }
        Ok(())
    }

    // --- submit ---

    /// Queue an email for sending through the account's submission path. The identity is the sending address in its From, or the account's own.
    pub fn submit_email(
        &self,
        mb: &Mb,
        email_id: &str,
        own_only: bool,
    ) -> Result<String, ErrorCode> {
        let e = mb.email(email_id)?;
        let from = e["from"]
            .as_array()
            .and_then(|a| a.first())
            .and_then(|a| a["email"].as_str())
            .unwrap_or_default()
            .to_lowercase();
        let ids = mb.call("Identity/get", json!({"ids": null}))?;
        let list = ids["list"].as_array().cloned().unwrap_or_default();
        let pick = list
            .iter()
            .find(|i| {
                i["email"]
                    .as_str()
                    .is_some_and(|x| x.eq_ignore_ascii_case(&from))
            })
            .or_else(|| if own_only { list.first() } else { None })
            .ok_or(ErrorCode::ACCESS_DENIED)?;
        let r = mb.call(
            "EmailSubmission/set",
            json!({"create": {"s": {"identityId": pick["id"], "emailId": email_id}}}),
        )?;
        match r["created"]["s"]["id"].as_str() {
            Some(id) => Ok(id.to_string()),
            None => Err(super::mbox::set_error(&r["notCreated"]["s"])),
        }
    }

    fn submit_message(&mut self, rop: &DecodedRop<'_>, index: u8, r: &SubmitMessage) -> RopResult {
        let h = self.input(rop.header.input_handle)?;
        let (owner, kind, saved) = {
            let m = self.msg_mut(rop.header.input_handle)?;
            (m.owner, m.kind, m.id.is_some() && !m.dirty)
        };
        // a delegate cannot send on behalf of the owner (decided gap)
        if owner != self.me() {
            return Err(RopError::Code(ErrorCode::ACCESS_DENIED));
        }
        if !kind.is_mail_kind() {
            return Err(RopError::Code(ErrorCode::NOT_SUPPORTED));
        }
        let oid = if saved {
            self.msg_mut(rop.header.input_handle)?
                .id
                .ok_or(ErrorCode::NOT_FOUND)?
        } else {
            self.save_message(h)?
        };
        let mb = self.mb(owner);
        if self
            .msg_mut(rop.header.input_handle)?
            .content
            .recipients
            .is_empty()
        {
            return Err(RopError::Code(ErrorCode::NO_RECIPIENTS));
        }
        self.submit_email(&mb, &oid.jmap(), true)?;
        // sent mail moves to Sent Items, or goes away when the client asked
        let delete = matches!(
            self.msg_mut(rop.header.input_handle)?
                .content
                .props
                .get_tag(tags::DELETE_AFTER_SUBMIT),
            Some(OwnedPropValue::Bool(true))
        );
        let _ = r.submit_flags;
        if delete {
            mb.email_destroy(&oid.jmap())?;
        } else if let Ok(sent) = mb.role("sent") {
            let em = mb.email(&oid.jmap())?;
            let mut patch = serde_json::Map::new();
            for k in em["mailboxIds"]
                .as_object()
                .into_iter()
                .flatten()
                .map(|(k, _)| k.clone())
            {
                patch.insert(format!("mailboxIds/{k}"), Value::Null);
            }
            patch.insert(format!("mailboxIds/{}", sent.oid.jmap()), json!(true));
            patch.insert("keywords/$draft".into(), Value::Null);
            patch.insert("keywords/$seen".into(), json!(true));
            mb.email_update(&oid.jmap(), Value::Object(patch))?;
        }
        self.msg_mut(rop.header.input_handle)?.submitted = true;
        self.forget_folders();
        self.respond_empty(rop, index)
    }
}

/// The unfolded value of a header in a raw message (the first one), or None.
fn raw_header(raw: &[u8], name: &str) -> Option<String> {
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .or_else(|| raw.windows(2).position(|w| w == b"\n\n"))
        .unwrap_or(raw.len());
    let head = String::from_utf8_lossy(&raw[..end]);
    let mut out: Option<String> = None;
    for line in head.lines() {
        match &mut out {
            Some(v) if line.starts_with([' ', '\t']) => {
                v.push(' ');
                v.push_str(line.trim());
            }
            Some(_) => break,
            None => {
                if let Some((n, v)) = line.split_once(':') {
                    if n.trim().eq_ignore_ascii_case(name) {
                        out = Some(v.trim().to_string());
                    }
                }
            }
        }
    }
    out
}

fn mb_mailbox_oid(owner: u32, jid: &str) -> Oid {
    Oid::from_jmap(owner, jid).unwrap_or(Oid::new(owner, b'm', 0))
}
