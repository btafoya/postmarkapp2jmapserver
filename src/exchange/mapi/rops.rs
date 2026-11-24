// SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
//
// SPDX-License-Identifier: AGPL-3.0-only

//! The ROPs that open and change folders and the store, read and write properties, named properties, and the small bookkeeping ROPs. Message ROPs are in
//! `msg.rs`, tables in `table.rs`, synchronisation in `ics.rs`.

use super::{
    emsmdb::{Ctx, Fol, NotifyReg, Obj, RopError, RopResult},
    ids::{self, Oid, fixed},
    mbox::{FKind, Fi},
    props::{BagExt, folder_props, store_props},
};
use crate::sharing;
use exchange_proto::{
    convert::model::PropBag,
    ids::{Eid, Globcnt, ReplGuid, ReplId},
    mapi::{
        ErrorCode,
        prop::{
            CountWidth, OwnedPropValue, PropId, PropKey, PropKeyRef, PropTag, PropType, PropValue,
            PropertyName, encode_owned, row::RowSetLayout, tags,
        },
        rop::{
            DecodedRop, ResponseHeader, RopRequest,
            requests::{
                DeleteFolder, GetNamesFromPropertyIds, GetPropertiesAll, GetPropertiesSpecific,
                GetPropertyIdsFromNames, GetReceiveFolder, IdFromLongTermId, Logon,
                LongTermIdFromId, MoveFolder, OpenFolder, QueryNamedProperties,
                RegisterNotification, SetProperties,
            },
            responses::{
                CreateFolderResponse, DeleteFolderResponse, DeletePropertiesResponse,
                GetNamesFromPropertyIdsResponse, GetPropertiesListResponse,
                GetPropertyIdsFromNamesResponse, GetReceiveFolderResponse,
                GetTransportFolderResponse, IdFromLongTermIdResponse, LogonPrivateResponse,
                LogonResponse, LogonTime, LongTermIdFromIdResponse, MoveFolderResponse,
                OpenFolderResponse, PropertyProblem, QueryNamedPropertiesResponse,
                SetPropertiesResponse, property_row_options,
            },
            views::MapiString,
            writer::RopResponse,
        },
    },
};
use serde_json::json;

pub const MAX_LOGONS: usize = 8;

struct Raw(Vec<u8>);

impl RopResponse for Raw {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0);
    }
    fn encoded_len_hint(&self) -> usize {
        self.0.len()
    }
}

fn logon_time(secs: i64) -> LogonTime {
    let (days, t) = (secs.div_euclid(86400), secs.rem_euclid(86400));
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    LogonTime {
        seconds: (t % 60) as u8,
        minutes: (t % 3600 / 60) as u8,
        hour: (t / 3600) as u8,
        day_of_week: ((days + 4).rem_euclid(7)) as u8,
        day: d as u8,
        month: m as u8,
        year: y as u16,
    }
}

pub fn text_of(s: &MapiString<'_>) -> String {
    match s {
        MapiString::Unicode(u) => String::from_utf16_lossy(&u.units().collect::<Vec<_>>()),
        MapiString::String8(b) => String::from_utf8_lossy(b).into_owned(),
    }
}

impl<'a, 'o> Ctx<'a, 'o> {
    /// The mailbox a logon handle opened.
    pub fn logon_owner(&self, index: u8) -> Result<u32, RopError> {
        match self.obj(index)? {
            Obj::Logon { owner } => Ok(*owner),
            Obj::Folder(f) => Ok(f.owner),
            Obj::Message(m) => Ok(m.owner),
            _ => Err(RopError::Code(ErrorCode::NOT_SUPPORTED)),
        }
    }

    pub fn dispatch_more(&mut self, rop: &DecodedRop<'_>, index: u8) -> RopResult {
        use RopRequest as R;
        let h = rop.header.input_handle;
        match &rop.request {
            R::OpenFolder(r) => self.open_folder(rop, r),
            R::CreateFolder(r) => self.create_folder(rop, r),
            R::DeleteFolder(r) => self.delete_folder(rop, index, r),
            R::EmptyFolder(_) | R::HardDeleteMessagesAndSubfolders(_) => {
                self.empty_folder(rop, index)
            }
            R::MoveFolder(r) => self.move_folder(rop, index, r),
            R::CopyFolder(_) => Err(RopError::Code(ErrorCode::NOT_SUPPORTED)),
            R::GetHierarchyTable(r) => self.get_hierarchy_table(rop, r),
            R::GetContentsTable(r) => self.get_contents_table(rop, r),
            R::GetAttachmentTable(r) => self.get_attachment_table(rop, r),
            R::SetColumns(r) => self.set_columns(rop, index, r),
            R::SortTable(r) => self.sort_table(rop, index, r),
            R::Restrict(r) => self.restrict(rop, index, r),
            R::QueryRows(r) => self.query_rows(rop, index, r),
            R::QueryPosition => self.query_position(rop, index),
            R::SeekRow(r) => self.seek_row(rop, index, r),
            R::SeekRowBookmark(r) => self.seek_row_bookmark(rop, index, r),
            R::SeekRowFractional(r) => self.seek_row_fractional(rop, index, r),
            R::CreateBookmark => self.create_bookmark(rop, index),
            R::FreeBookmark(r) => self.free_bookmark(rop, index, r.bookmark),
            R::FindRow(r) => self.find_row(rop, index, r),
            R::GetPropertiesSpecific(r) => self.get_properties_specific(rop, index, r),
            R::GetPropertiesAll(r) => self.get_properties_all(rop, index, r),
            R::GetPropertiesList => self.get_properties_list(rop, index),
            R::SetProperties(r) => self.set_properties(rop, index, r),
            R::DeleteProperties(r) => self.delete_properties(rop, index, r),
            R::GetPropertyIdsFromNames(r) => self.get_property_ids_from_names(rop, index, r),
            R::GetNamesFromPropertyIds(r) => self.get_names_from_property_ids(rop, index, r),
            R::QueryNamedProperties(r) => self.query_named_properties(rop, index, r),
            R::GetReceiveFolder(r) => self.get_receive_folder(rop, index, r),
            R::SetReceiveFolder(_) => {
                self.input(h)?;
                self.respond_empty(rop, index)
            }
            R::GetReceiveFolderTable => self.get_receive_folder_table(rop, index),
            R::GetTransportFolder => self.get_transport_folder(rop, index),
            R::LongTermIdFromId(r) => self.long_term_id_from_id(rop, index, r),
            R::IdFromLongTermId(r) => self.id_from_long_term_id(rop, index, r),
            R::GetLocalReplicaIds(r) => self.get_local_replica_ids(rop, index, r),
            R::PublicFolderIsGhosted(_) => Err(RopError::Code(ErrorCode::NOT_SUPPORTED)),
            R::TellVersion(_) => self.respond_empty(rop, index),
            R::GetAddressTypes => {
                let mut b = 1u16.to_le_bytes().to_vec();
                let t = b"SMTP\0";
                b.extend_from_slice(&(t.len() as u16).to_le_bytes());
                b.extend_from_slice(t);
                // size of the whole string list: count, size, strings
                let mut out = 1u16.to_le_bytes().to_vec();
                out.extend_from_slice(&(t.len() as u16).to_le_bytes());
                out.extend_from_slice(t);
                let _ = b;
                self.respond(rop, index, &Raw(out))
            }
            R::RegisterNotification(r) => self.register_notification(rop, r),
            R::SetMessageStatus(_) | R::GetMessageStatus(_) => self.message_status(rop, index),
            R::Stub(id, _) => match *id {
                exchange_proto::mapi::rop::header::RopId::RESET_TABLE => {
                    self.reset_table(rop, index)
                }
                exchange_proto::mapi::rop::header::RopId::QUERY_COLUMNS_ALL => {
                    self.query_columns_all(rop, index)
                }
                exchange_proto::mapi::rop::header::RopId::GET_PER_USER_LONG_TERM_IDS => {
                    self.input(h)?;
                    self.respond(rop, index, &Raw(0u16.to_le_bytes().to_vec()))
                }
                _ => Err(RopError::Code(ErrorCode::NOT_SUPPORTED)),
            },
            _ => self.dispatch_items(rop, index),
        }
    }

    // --- logon ---

    pub fn logon(&mut self, rop: &DecodedRop<'_>, r: &Logon<'_>) -> RopResult {
        let index = r.output_handle_index;
        if r.logon_flags & Logon::FLAG_PRIVATE == 0 {
            return Err(RopError::Code(ErrorCode::LOGIN_FAILURE));
        }
        let me = self.me();
        let owner = if r.essdn.is_empty() {
            me
        } else {
            ids::acct_from_dn(r.essdn).ok_or(ErrorCode::UNKNOWN_USER)?
        };
        if owner != me {
            // somebody else's mailbox: only when it shares something with this account (and the replica id fits)
            let shared = self
                .j
                .store
                .read(|c| sharing::access(c, me, owner))
                .ok()
                .flatten()
                .is_some();
            if !shared || owner > ids::FOREIGN_MAX {
                return Err(RopError::Code(ErrorCode::LOGIN_FAILURE));
            }
        }
        if r.open_flags & 1 != 0 {
            return Err(RopError::Code(ErrorCode::LOGIN_PERM));
        }
        let id = rop.header.logon_id;
        if self.s.logon_ids.iter().all(|(i, _)| *i != id) && self.s.logon_ids.len() >= MAX_LOGONS {
            return Err(RopError::Code(ErrorCode::TOO_MANY_OPEN_OBJECTS));
        }
        let all = self.folders(owner)?.clone();
        let by_role = |role: &str| {
            all.iter()
                .find(|f| f.role.as_deref() == Some(role))
                .map(|f| f.oid)
                .unwrap_or(Oid::fixed(owner, fixed::IPM_SUBTREE))
        };
        let fx = |n| Oid::fixed(owner, n);
        let order = [
            fx(fixed::ROOT),
            fx(fixed::DEFERRED_ACTION),
            fx(fixed::SPOOLER_QUEUE),
            fx(fixed::IPM_SUBTREE),
            by_role("inbox"),
            fx(fixed::OUTBOX),
            by_role("sent"),
            by_role("trash"),
            fx(fixed::COMMON_VIEWS),
            fx(fixed::SCHEDULE),
            fx(fixed::FINDER),
            fx(fixed::VIEWS),
            fx(fixed::SHORTCUTS),
        ];
        let folder_ids = order.map(|o| o.to_eid(me));
        self.s.logon_ids.retain(|(i, _)| *i != id);
        self.s.logon_ids.push((id, super::emsmdb::Obj2 { owner }));
        let repl = folder_ids[0].replid;
        self.set_output(index, Obj::Logon { owner })?;
        self.respond(
            rop,
            index,
            &LogonResponse::Private(LogonPrivateResponse {
                logon_flags: r.logon_flags,
                folder_ids,
                response_flags: if owner == me { 0x1 } else { 0 },
                mailbox_guid: ids::mailbox_guid(owner),
                repl_id: ReplId(repl.0),
                repl_guid: ReplGuid(ids::replica_guid(owner)),
                logon_time: logon_time(crate::store::now()),
                gwart_time: 0,
            }),
        )
    }

    // --- folders ---

    /// The folder an id names inside the mailbox a handle belongs to. Another mailbox's ids are "not found".
    pub fn folder_of(&mut self, from: u8, eid: Eid) -> Result<(u32, Fi), RopError> {
        let owner = self.logon_owner(from)?;
        let oid = Oid::from_eid(self.me(), eid)
            .filter(|o| o.owner == owner && matches!(o.tag, b'f' | b'm' | b'c' | b'r' | b't'))
            .ok_or(ErrorCode::NOT_FOUND)?;
        Ok((owner, self.folder(owner, &oid)?))
    }

    fn open_folder(&mut self, rop: &DecodedRop<'_>, r: &OpenFolder) -> RopResult {
        let (owner, f) = self.folder_of(rop.header.input_handle, r.folder_id)?;
        if owner != self.me() && !f.can(sharing::READ) {
            return Err(RopError::Code(ErrorCode::NOT_FOUND));
        }
        self.set_output(
            r.output_handle_index,
            Obj::Folder(Fol { owner, oid: f.oid }),
        )?;
        self.respond(
            rop,
            r.output_handle_index,
            &OpenFolderResponse {
                has_rules: f.role.as_deref() == Some("inbox"),
                ghosted: None,
            },
        )
    }

    fn create_folder(
        &mut self,
        rop: &DecodedRop<'_>,
        r: &exchange_proto::mapi::rop::requests::CreateFolder<'_>,
    ) -> RopResult {
        let (owner, parent) = self.folder_target(rop.header.input_handle)?;
        if owner != self.me() {
            return Err(RopError::Code(ErrorCode::ACCESS_DENIED));
        }
        let p = self.folder(owner, &parent)?;
        tracing::debug!(name = %text_of(&r.display_name), parent = %p.name, kind = ?p.kind, folder_type = r.folder_type, "mapi create folder");
        // folders are mailboxes, which JMAP keeps flat: real ones can be made under the top of the store only; below a mail folder (Outlook's
        // Sync Issues\Conflicts) the folder is kept apart in mapi_folders and holds no items
        if !(p.kind == FKind::Fixed && p.oid.n == fixed::IPM_SUBTREE) {
            if !matches!(p.kind, FKind::Mail | FKind::Fixed) || r.folder_type == 2 {
                return Err(RopError::Code(ErrorCode::NOT_SUPPORTED));
            }
            return self.create_virtual_folder(rop, r, owner, &p);
        }
        if r.folder_type == 2 {
            return Err(RopError::Code(ErrorCode::NOT_SUPPORTED));
        }
        let name = text_of(&r.display_name);
        if name.trim().is_empty() || name.len() > 255 {
            return Err(RopError::Code(ErrorCode::INVALID_PARAM));
        }
        let all = self.folders(owner)?.clone();
        if let Some(e) = all
            .iter()
            .find(|f| f.parent == Some(p.oid) && f.name.eq_ignore_ascii_case(&name))
        {
            if !r.open_existing {
                return Err(RopError::Code(ErrorCode::DUPLICATE_NAME));
            }
            self.set_output(
                r.output_handle_index,
                Obj::Folder(Fol { owner, oid: e.oid }),
            )?;
            return self.respond(
                rop,
                r.output_handle_index,
                &CreateFolderResponse {
                    folder_id: e.oid.to_eid(self.me()),
                    existing: Some(exchange_proto::mapi::rop::responses::ExistingFolder {
                        has_rules: false,
                        ghosted: None,
                    }),
                },
            );
        }
        let res = self
            .mb(owner)
            .call("Mailbox/set", json!({"create": {"n": {"name": name}}}))?;
        let id = res["created"]["n"]["id"]
            .as_str()
            .ok_or(RopError::Code(ErrorCode::ERROR))?;
        let oid = Oid::from_jmap(owner, id).ok_or(ErrorCode::ERROR)?;
        self.forget_folders();
        self.set_output(r.output_handle_index, Obj::Folder(Fol { owner, oid }))?;
        self.respond(
            rop,
            r.output_handle_index,
            &CreateFolderResponse {
                folder_id: oid.to_eid(self.me()),
                existing: None,
            },
        )
    }

    fn create_virtual_folder(
        &mut self,
        rop: &DecodedRop<'_>,
        r: &exchange_proto::mapi::rop::requests::CreateFolder<'_>,
        owner: u32,
        parent: &super::mbox::Fi,
    ) -> RopResult {
        let name = text_of(&r.display_name).trim().to_string();
        if name.is_empty() || name.len() > 255 {
            return Err(RopError::Code(ErrorCode::INVALID_PARAM));
        }
        let all = self.folders(owner)?.clone();
        let existing = all
            .iter()
            .find(|f| f.parent == Some(parent.oid) && f.name.eq_ignore_ascii_case(&name))
            .map(|f| f.oid);
        let oid = match existing {
            Some(_) if !r.open_existing => return Err(RopError::Code(ErrorCode::DUPLICATE_NAME)),
            Some(o) => o,
            None => {
                // ponytail: 200 per account is Outlook's handful of Sync Issues folders with room to spare
                let made = self.j.store.read(|c| {
                    let n: i64 = c.query_row(
                        "SELECT COUNT(*) FROM mapi_folders WHERE account_id=?",
                        [owner],
                        |r| r.get(0),
                    )?;
                    if n >= 200 {
                        return Ok(None);
                    }
                    c.execute(
                        "INSERT INTO mapi_folders (account_id, parent, name) VALUES (?,?,?)",
                        rusqlite::params![owner, parent.oid.jmap(), name],
                    )?;
                    Ok(Some(c.last_insert_rowid()))
                });
                let id = made
                    .ok()
                    .flatten()
                    .ok_or(RopError::Code(ErrorCode::QUOTA_EXCEEDED))?;
                self.forget_folders();
                Oid::fixed(owner, super::mbox::VIRTUAL_BASE + id as u64)
            }
        };
        self.set_output(r.output_handle_index, Obj::Folder(Fol { owner, oid }))?;
        self.respond(
            rop,
            r.output_handle_index,
            &CreateFolderResponse {
                folder_id: oid.to_eid(self.me()),
                existing: existing.map(|_| exchange_proto::mapi::rop::responses::ExistingFolder {
                    has_rules: false,
                    ghosted: None,
                }),
            },
        )
    }

    fn delete_folder(&mut self, rop: &DecodedRop<'_>, index: u8, r: &DeleteFolder) -> RopResult {
        let (owner, f) = self.folder_of(rop.header.input_handle, r.folder_id)?;
        if owner != self.me() || f.kind != FKind::Mail || f.role.is_some() {
            return Err(RopError::Code(if owner != self.me() {
                ErrorCode::ACCESS_DENIED
            } else {
                ErrorCode::NOT_SUPPORTED
            }));
        }
        let res = self.mb(owner).call("Mailbox/set", json!({"destroy": [f.oid.jmap()], "onDestroyRemoveEmails": r.delete_folder_flags & 1 != 0}))?;
        if res["notDestroyed"].get(f.oid.jmap()).is_some() {
            return Err(RopError::Code(super::mbox::set_error(
                &res["notDestroyed"][f.oid.jmap()],
            )));
        }
        self.forget_folders();
        self.respond(
            rop,
            index,
            &DeleteFolderResponse {
                partial_completion: false,
            },
        )
    }

    fn empty_folder(&mut self, rop: &DecodedRop<'_>, index: u8) -> RopResult {
        let (owner, oid) = self.folder_target(rop.header.input_handle)?;
        let f = self.folder(owner, &oid)?;
        let mb = self.mb(owner);
        if !f.has_items() {
            return Err(RopError::Code(ErrorCode::NOT_SUPPORTED));
        }
        let mut partial = false;
        for id in mb.members(&f)? {
            let done = match f.kind {
                FKind::Mail | FKind::Notes => {
                    if owner != self.me() && !f.can(sharing::REMOVE) {
                        return Err(RopError::Code(ErrorCode::ACCESS_DENIED));
                    }
                    mb.email_destroy(&id)
                }
                _ => mb.object_destroy(&f, &id),
            };
            if done.is_err() {
                partial = true;
            } else if let Some(o) = Oid::from_jmap(owner, &id) {
                super::items::delete_props(
                    &self.j.store,
                    owner,
                    if matches!(f.kind, FKind::Contacts) {
                        'k'
                    } else if f.kind.is_mail() {
                        'e'
                    } else {
                        'v'
                    },
                    &o.jmap(),
                );
            }
        }
        self.forget_folders();
        self.respond(
            rop,
            index,
            &exchange_proto::mapi::rop::responses::EmptyFolderResponse {
                partial_completion: partial,
            },
        )
    }

    /// Rename only: folders cannot be nested, so a move to another parent is refused.
    fn move_folder(&mut self, rop: &DecodedRop<'_>, index: u8, r: &MoveFolder<'_>) -> RopResult {
        let (owner, src_parent) = self.folder_target(rop.header.input_handle)?;
        let dest = match self.obj(r.dest_handle_index) {
            Ok(Obj::Folder(f)) => f.clone(),
            _ => return Err(RopError::Code(ErrorCode::DST_NULL_OBJECT)),
        };
        let f = self.folder(
            owner,
            &Oid::from_eid(self.me(), r.folder_id).ok_or(ErrorCode::NOT_FOUND)?,
        )?;
        if owner != self.me()
            || dest.owner != owner
            || dest.oid != src_parent
            || f.kind != FKind::Mail
            || f.role.is_some()
        {
            return Err(RopError::Code(ErrorCode::NOT_SUPPORTED));
        }
        let name = text_of(&r.new_folder_name);
        let res = self.mb(owner).call(
            "Mailbox/set",
            json!({"update": {f.oid.jmap(): {"name": name}}}),
        )?;
        if res["notUpdated"].get(f.oid.jmap()).is_some() {
            return Err(RopError::Code(super::mbox::set_error(
                &res["notUpdated"][f.oid.jmap()],
            )));
        }
        self.forget_folders();
        self.respond(
            rop,
            index,
            &MoveFolderResponse {
                partial_completion: false,
            },
        )
    }

    fn get_receive_folder(
        &mut self,
        rop: &DecodedRop<'_>,
        index: u8,
        r: &GetReceiveFolder<'_>,
    ) -> RopResult {
        let owner = self.logon_owner(rop.header.input_handle)?;
        let class = String::from_utf8_lossy(r.message_class).to_string();
        let all = self.folders(owner)?.clone();
        let (fid, explicit): (Oid, &str) = if class.is_empty()
            || class.eq_ignore_ascii_case("IPM")
            || class.to_lowercase().starts_with("ipm.note")
            || class.to_lowercase().starts_with("report")
        {
            (
                all.iter()
                    .find(|f| f.role.as_deref() == Some("inbox"))
                    .map(|f| f.oid)
                    .unwrap_or(Oid::fixed(owner, fixed::IPM_SUBTREE)),
                if class.is_empty() { "" } else { "IPM" },
            )
        } else {
            (
                all.iter()
                    .find(|f| f.role.as_deref() == Some("inbox"))
                    .map(|f| f.oid)
                    .unwrap_or(Oid::fixed(owner, fixed::IPM_SUBTREE)),
                "",
            )
        };
        self.respond(
            rop,
            index,
            &GetReceiveFolderResponse {
                folder_id: fid.to_eid(self.me()),
                explicit_message_class: explicit.as_bytes(),
            },
        )
    }

    fn get_receive_folder_table(&mut self, rop: &DecodedRop<'_>, index: u8) -> RopResult {
        let owner = self.logon_owner(rop.header.input_handle)?;
        let all = self.folders(owner)?.clone();
        let inbox = all
            .iter()
            .find(|f| f.role.as_deref() == Some("inbox"))
            .map(|f| f.oid)
            .unwrap_or(Oid::fixed(owner, fixed::IPM_SUBTREE));
        let cols = [
            tags::FOLDER_ID,
            tags::MESSAGE_CLASS.with_type(PropType::String8),
            tags::LAST_MODIFICATION_TIME,
        ];
        let options = property_row_options(true, 0, self.s.code_page());
        let me = self.me();
        let mut rows = self.w.row_writer(
            ResponseHeader::new(rop.header.id.response_id(), index, ErrorCode::SUCCESS),
            RowSetLayout::ReceiveFolderTable,
            options,
        )?;
        for class in ["", "IPM", "Report.IPM"] {
            let Ok(mut row) = rows.row(&cols, true) else {
                break;
            };
            row.i64(inbox.eid_le(me) as i64);
            row.string8(class.as_bytes());
            row.time(exchange_proto::common::FileTime::from_utc(
                exchange_proto::common::UtcSeconds(0),
                0,
            ));
        }
        rows.finish()?;
        Ok(())
    }

    fn get_transport_folder(&mut self, rop: &DecodedRop<'_>, index: u8) -> RopResult {
        let owner = self.logon_owner(rop.header.input_handle)?;
        self.respond(
            rop,
            index,
            &GetTransportFolderResponse {
                folder_id: Oid::fixed(owner, fixed::OUTBOX).to_eid(self.me()),
            },
        )
    }

    fn long_term_id_from_id(
        &mut self,
        rop: &DecodedRop<'_>,
        index: u8,
        r: &LongTermIdFromId,
    ) -> RopResult {
        let owner = self.logon_owner(rop.header.input_handle)?;
        let oid = Oid::from_eid(self.me(), r.object_id)
            .filter(|o| o.owner == owner)
            .ok_or(ErrorCode::NOT_FOUND)?;
        let g = exchange_proto::ids::Gid {
            guid: ReplGuid(ids::replica_guid(owner)),
            counter: Globcnt::new(oid.counter()).ok_or(ErrorCode::INVALID_PARAM)?,
        };
        self.respond(
            rop,
            index,
            &LongTermIdFromIdResponse {
                long_term_id: exchange_proto::ids::LongTermId { gid: g },
            },
        )
    }

    fn id_from_long_term_id(
        &mut self,
        rop: &DecodedRop<'_>,
        index: u8,
        r: &IdFromLongTermId,
    ) -> RopResult {
        let owner = self.logon_owner(rop.header.input_handle)?;
        let g = r.long_term_id.gid;
        if g.guid.0 != ReplGuid(ids::replica_guid(owner)).0 {
            return Err(RopError::Code(ErrorCode::NOT_FOUND));
        }
        let oid = Oid::from_eid(
            self.me(),
            Eid::new(
                ReplId(if owner == self.me() {
                    1
                } else {
                    ids::FOREIGN_BASE + owner as u16
                }),
                g.counter,
            ),
        )
        .ok_or(ErrorCode::NOT_FOUND)?;
        self.respond(
            rop,
            index,
            &IdFromLongTermIdResponse {
                object_id: oid.to_eid(self.me()),
            },
        )
    }

    fn get_local_replica_ids(
        &mut self,
        rop: &DecodedRop<'_>,
        index: u8,
        r: &exchange_proto::mapi::rop::requests::GetLocalReplicaIds,
    ) -> RopResult {
        let owner = self.logon_owner(rop.header.input_handle)?;
        // ponytail: ids come from JMAP, so a client's own ids are never used for new objects; the range is a placeholder in a namespace no kind tag uses
        let _ = r.id_count;
        self.respond(
            rop,
            index,
            &exchange_proto::mapi::rop::responses::GetLocalReplicaIdsResponse {
                repl_guid: ids::replica_guid(owner),
                global_count: Globcnt::new(1 << 47).ok_or(ErrorCode::ERROR)?,
            },
        )
    }

    fn message_status(&mut self, rop: &DecodedRop<'_>, index: u8) -> RopResult {
        self.respond(
            rop,
            index,
            &exchange_proto::mapi::rop::responses::SetMessageStatusResponse {
                message_status_flags: 0,
            },
        )
    }

    // --- properties ---

    /// The properties an object shows, and the mailbox they belong to.
    fn bag_of(&mut self, index: u8) -> Result<(PropBag, u32), RopError> {
        match self.obj(index)? {
            Obj::Logon { owner } => {
                let owner = *owner;
                let all = self.folders(owner)?.clone();
                Ok((store_props(&self.mb(owner), &all), owner))
            }
            Obj::Folder(f) => {
                let (owner, oid) = (f.owner, f.oid);
                let fi = self.folder(owner, &oid)?;
                let all = self.folders(owner)?.clone();
                let mut bag = folder_props(&self.mb(owner), &fi, &all);
                for (k, v) in
                    super::items::load_props(&self.j.store, owner, 'f', &oid.jmap()).iter()
                {
                    bag.set(k.clone(), v.clone());
                }
                Ok((bag, owner))
            }
            Obj::Message(m) => Ok((m.content.props.clone(), m.owner)),
            Obj::Attach(a) => {
                let (msg, num) = (a.msg, a.num);
                match self.s.objs.get(&msg) {
                    Some(Obj::Message(m)) => {
                        let att = m
                            .content
                            .attachments
                            .get(num as usize)
                            .ok_or(ErrorCode::OBJECT_DELETED)?;
                        let mut bag = att.props.clone();
                        if let exchange_proto::convert::model::AttachData::Bytes(b) = &att.data {
                            bag.put_bin(tags::ATTACH_DATA_BINARY, b);
                            bag.put_i32(tags::ATTACH_SIZE, b.len() as i32);
                        }
                        bag.put_i32(tags::ATTACH_NUMBER, num as i32);
                        bag.put_i32(tags::OBJECT_TYPE, 7);
                        Ok((bag, m.owner))
                    }
                    _ => Err(RopError::Code(ErrorCode::NULL_OBJECT)),
                }
            }
            _ => Err(RopError::Code(ErrorCode::NOT_SUPPORTED)),
        }
    }

    fn get_properties_specific(
        &mut self,
        rop: &DecodedRop<'_>,
        index: u8,
        r: &GetPropertiesSpecific<'_>,
    ) -> RopResult {
        let (bag, owner) = self.bag_of(rop.header.input_handle)?;
        let cols: Vec<PropTag> = r.property_tags.iter().collect();
        let me = self.me();
        let mut named = std::mem::take(&mut self.s.named);
        let mut limit = r.property_size_limit;
        let result = loop {
            let mark = self.w.mark();
            let options = property_row_options(r.want_unicode, limit, self.s.code_page());
            let res = (|| -> RopResult {
                let mut rows = self.w.row_writer(
                    ResponseHeader::new(rop.header.id.response_id(), index, ErrorCode::SUCCESS),
                    RowSetLayout::Single,
                    options,
                )?;
                {
                    let mut row = rows.row(&cols, true)?;
                    for t in &cols {
                        super::props::cell(
                            &mut row,
                            *t,
                            named.lookup(&self.j.store, owner, &bag, *t).as_ref(),
                        );
                    }
                }
                rows.finish()?;
                Ok(())
            })();
            match res {
                Err(RopError::Overflow) if limit == 0 || limit > 1 => {
                    self.w.rollback(mark);
                    let room = (self.w.remaining() / 2).min(u16::MAX as usize) as u16;
                    limit = if limit == 0 {
                        room
                    } else {
                        (limit / 2).min(room)
                    };
                    if limit == 0 {
                        break Err(RopError::Overflow);
                    }
                }
                other => break other,
            }
        };
        self.s.named = named;
        let _ = me;
        result
    }

    fn get_properties_all(
        &mut self,
        rop: &DecodedRop<'_>,
        index: u8,
        r: &GetPropertiesAll,
    ) -> RopResult {
        let (bag, owner) = self.bag_of(rop.header.input_handle)?;
        let mut named = std::mem::take(&mut self.s.named);
        let all = named.tagged(&self.j.store, owner, &bag);
        self.s.named = named;
        let cp = self.s.code_page();
        let mut size_limit = r.property_size_limit;
        loop {
            let mut out = Vec::new();
            let mut n = 0u16;
            out.extend_from_slice(&0u16.to_le_bytes());
            for (tag, v) in all.iter().take(u16::MAX as usize) {
                let start = out.len();
                let (ptype, text8) = match v {
                    OwnedPropValue::Unicode(_) if !r.want_unicode => (PropType::String8, true),
                    v => (v.ptype(), false),
                };
                out.extend_from_slice(&tag.with_type(ptype).0.to_le_bytes());
                let vs = out.len();
                if text8 {
                    if let OwnedPropValue::Unicode(s) = v {
                        cp.narrow_str(s, usize::MAX, &mut out);
                        out.push(0);
                    }
                } else {
                    encode_owned(&mut out, v, CountWidth::Rop);
                }
                if size_limit != 0 && out.len() - vs > usize::from(size_limit) {
                    out.truncate(start);
                    out.extend_from_slice(&tag.with_type(PropType::Error).0.to_le_bytes());
                    out.extend_from_slice(&ErrorCode::NOT_ENOUGH_MEMORY.0.to_le_bytes());
                }
                n += 1;
            }
            out[..2].copy_from_slice(&n.to_le_bytes());
            let mark = self.w.mark();
            match self.respond(rop, index, &Raw(out)) {
                Err(RopError::Overflow) => {
                    self.w.rollback(mark);
                    let room = (self.w.remaining() / 2).min(u16::MAX as usize) as u16;
                    size_limit = if size_limit == 0 {
                        room
                    } else {
                        (size_limit / 2).min(room)
                    };
                    if size_limit == 0 {
                        return Err(RopError::Overflow);
                    }
                }
                other => return other,
            }
        }
    }

    fn get_properties_list(&mut self, rop: &DecodedRop<'_>, index: u8) -> RopResult {
        let (bag, owner) = self.bag_of(rop.header.input_handle)?;
        let mut named = std::mem::take(&mut self.s.named);
        let tags_: Vec<PropTag> = named
            .tagged(&self.j.store, owner, &bag)
            .into_iter()
            .map(|(t, _)| t)
            .collect();
        self.s.named = named;
        self.respond(
            rop,
            index,
            &GetPropertiesListResponse {
                property_tags: &tags_,
            },
        )
    }

    fn set_properties(
        &mut self,
        rop: &DecodedRop<'_>,
        index: u8,
        r: &SetProperties<'_>,
    ) -> RopResult {
        let h = rop.header.input_handle;
        let mut problems: Vec<PropertyProblem> = Vec::new();
        let mut named = std::mem::take(&mut self.s.named);
        let (store, me) = (&self.j.store, self.s.acct);
        let target = self.input(h)?;
        let owner = self.logon_owner(h).unwrap_or(me);
        let res = (|| -> RopResult {
            match self.s.objs.get_mut(&target) {
                Some(Obj::Message(m)) => {
                    for (n, (tag, v)) in r.property_values.iter().enumerate() {
                        let err = super::msg::apply_message_prop(
                            m,
                            &mut named,
                            store,
                            m.owner,
                            tag,
                            &v.to_owned_value(),
                        );
                        if let Some(e) = err {
                            problems.push(PropertyProblem {
                                index: n as u16,
                                tag,
                                error: e,
                            });
                        }
                    }
                    Ok(())
                }
                Some(Obj::Attach(a)) => {
                    let (msg, num) = (a.msg, a.num as usize);
                    match self.s.objs.get_mut(&msg) {
                        Some(Obj::Message(m)) => {
                            let Some(att) = m.content.attachments.get_mut(num) else {
                                return Err(RopError::Code(ErrorCode::OBJECT_DELETED));
                            };
                            for (tag, v) in r.property_values.iter() {
                                let v = v.to_owned_value();
                                if tag.id() == tags::ATTACH_DATA_BINARY.id() {
                                    if let OwnedPropValue::Binary(b) = v {
                                        att.data =
                                            exchange_proto::convert::model::AttachData::Bytes(b);
                                    }
                                } else {
                                    att.props.set(PropKey::tag(tag.id()), v);
                                }
                            }
                            m.dirty = true;
                            Ok(())
                        }
                        _ => Err(RopError::Code(ErrorCode::NULL_OBJECT)),
                    }
                }
                Some(Obj::Folder(f)) => {
                    // folder properties the client keeps (view settings, container class tweaks) are stored as given; the name is changed through Mailbox/set
                    let (fo, oid) = (f.owner, f.oid);
                    if fo != me {
                        return Err(RopError::Code(ErrorCode::ACCESS_DENIED));
                    }
                    let mut bag = super::items::load_props(store, fo, 'f', &oid.jmap());
                    for (n, (tag, v)) in r.property_values.iter().enumerate() {
                        if tag.id() == tags::DISPLAY_NAME.id() {
                            if let PropValue::Unicode(_) = &v {
                                if let OwnedPropValue::Unicode(name) = v.to_owned_value() {
                                    let res = Ctx::rename(self.j, fo, oid, &name);
                                    if let Err(e) = res {
                                        problems.push(PropertyProblem {
                                            index: n as u16,
                                            tag,
                                            error: e,
                                        });
                                    }
                                }
                            }
                        } else if tag.id().is_named()
                            || tag.id().0 >= 0x6600
                            // 0x36xx: the default-folder entry ids Outlook writes back after it makes Sync Issues and the like
                            || (0x3600..=0x36FF).contains(&tag.id().0)
                            || tag == tags::CONTAINER_CLASS
                            || tag == tags::ATTRIBUTE_HIDDEN
                        {
                            bag.set(PropKey::tag(tag.id()), v.to_owned_value());
                        } else {
                            problems.push(PropertyProblem {
                                index: n as u16,
                                tag,
                                error: ErrorCode::ACCESS_DENIED,
                            });
                        }
                    }
                    super::items::save_props(store, fo, 'f', &oid.jmap(), &bag);
                    Ok(())
                }
                // ponytail: store-level settings Outlook writes are accepted and not kept (the store has no place for them)
                Some(Obj::Logon { .. }) => Ok(()),
                _ => Err(RopError::Code(ErrorCode::NOT_SUPPORTED)),
            }
        })();
        self.s.named = named;
        let _ = owner;
        res?;
        self.forget_folders();
        self.respond(
            rop,
            index,
            &SetPropertiesResponse {
                property_problems: &problems,
            },
        )
    }

    fn rename(j: &crate::jmap::Jmap, owner: u32, oid: Oid, name: &str) -> Result<(), ErrorCode> {
        let mb = super::mbox::Mb::new(j, owner, owner);
        let res = mb.call(
            "Mailbox/set",
            json!({"update": {oid.jmap(): {"name": name}}}),
        )?;
        if res["notUpdated"].get(oid.jmap()).is_some() {
            return Err(super::mbox::set_error(&res["notUpdated"][oid.jmap()]));
        }
        Ok(())
    }

    fn delete_properties(
        &mut self,
        rop: &DecodedRop<'_>,
        index: u8,
        r: &exchange_proto::mapi::rop::requests::DeleteProperties<'_>,
    ) -> RopResult {
        let h = rop.header.input_handle;
        let target = self.input(h)?;
        let me = self.me();
        let mut named = std::mem::take(&mut self.s.named);
        let store = &self.j.store;
        let res = match self.s.objs.get_mut(&target) {
            Some(Obj::Message(m)) => {
                for tag in r.property_tags.iter() {
                    let key = if tag.id().is_named() {
                        named.key(store, m.owner, tag.id())
                    } else {
                        Some(PropKey::tag(tag.id()))
                    };
                    if let Some(k) = key {
                        m.content.props.remove_any(k.as_ref());
                    }
                }
                m.dirty = true;
                Ok(())
            }
            Some(Obj::Folder(f)) if f.owner == me => {
                let mut bag = super::items::load_props(store, me, 'f', &f.oid.jmap());
                for tag in r.property_tags.iter() {
                    bag.remove_any(PropKeyRef::Tag(tag.id()));
                }
                super::items::save_props(store, me, 'f', &f.oid.jmap(), &bag);
                Ok(())
            }
            Some(Obj::Attach(_)) | Some(Obj::Logon { .. }) | Some(Obj::Folder(_)) => Ok(()),
            _ => Err(RopError::Code(ErrorCode::NOT_SUPPORTED)),
        };
        self.s.named = named;
        res?;
        self.respond(
            rop,
            index,
            &DeletePropertiesResponse {
                property_problems: &[],
            },
        )
    }

    // --- named properties ---

    fn get_property_ids_from_names(
        &mut self,
        rop: &DecodedRop<'_>,
        index: u8,
        r: &GetPropertyIdsFromNames<'_>,
    ) -> RopResult {
        let owner = self.logon_owner(rop.header.input_handle)?;
        let create = r.flags & 0x02 != 0 && owner == self.me();
        let mut named = std::mem::take(&mut self.s.named);
        let mut scratch = String::new();
        let mut ids_: Vec<PropId> = Vec::new();
        for n in r.property_names.iter() {
            let id = match &n {
                PropertyName::Lid { set, lid }
                    if *set == exchange_proto::mapi::prop::sets::PS_MAPI =>
                {
                    u16::try_from(*lid).ok().filter(|l| *l < 0x8000).map(PropId)
                }
                PropertyName::Name { set, .. }
                    if *set == exchange_proto::mapi::prop::sets::PS_MAPI =>
                {
                    None
                }
                other => other
                    .to_key_ref(&mut scratch)
                    .and_then(|k| named.id(&self.j.store, owner, k, create)),
            };
            ids_.push(id.unwrap_or(PropId(0)));
        }
        self.s.named = named;
        let code = if create && ids_.contains(&PropId(0)) {
            ErrorCode::WARN_WITH_ERRORS
        } else {
            ErrorCode::SUCCESS
        };
        self.w.response(
            ResponseHeader::new(rop.header.id.response_id(), index, code),
            &GetPropertyIdsFromNamesResponse {
                property_ids: &ids_,
            },
        )?;
        Ok(())
    }

    fn get_names_from_property_ids(
        &mut self,
        rop: &DecodedRop<'_>,
        index: u8,
        r: &GetNamesFromPropertyIds<'_>,
    ) -> RopResult {
        let owner = self.logon_owner(rop.header.input_handle)?;
        let mut named = std::mem::take(&mut self.s.named);
        let keys: Vec<Option<PropKey>> = r
            .property_ids
            .iter()
            .map(|id| {
                if id.is_named() {
                    named.key(&self.j.store, owner, id)
                } else {
                    None
                }
            })
            .collect();
        self.s.named = named;
        let refs: Vec<exchange_proto::mapi::prop::PropKeyRef<'_>> = keys
            .iter()
            .map(|k| {
                k.as_ref()
                    .map(|k| k.as_ref())
                    .unwrap_or(PropKeyRef::Tag(PropId(0)))
            })
            .collect();
        self.respond(
            rop,
            index,
            &GetNamesFromPropertyIdsResponse {
                property_names: &refs,
            },
        )
    }

    fn query_named_properties(
        &mut self,
        rop: &DecodedRop<'_>,
        index: u8,
        r: &QueryNamedProperties,
    ) -> RopResult {
        let _ = (rop, r);
        // ponytail: lists the fixed (seeded) names only; assigned ones are found by name, which is how clients ask
        let mut entries: Vec<(PropId, PropKeyRef<'static>)> =
            exchange_proto::mapi::prop::seed::seed_entries()
                .map(|(k, id)| (id, k))
                .collect();
        if let Some(g) = r.property_guid {
            entries.retain(|(_, k)| match k {
                PropKeyRef::Lid { set, .. } | PropKeyRef::Name { set, .. } => *set == g,
                _ => false,
            });
        }
        entries.truncate(1500);
        self.respond(
            rop,
            index,
            &QueryNamedPropertiesResponse { entries: &entries },
        )
    }

    // --- notifications ---

    fn register_notification(
        &mut self,
        rop: &DecodedRop<'_>,
        r: &RegisterNotification,
    ) -> RopResult {
        let index = r.output_handle_index;
        let owner = self.logon_owner(rop.header.input_handle)?;
        let folder = match r.folder_id {
            Some(e) => Some(
                Oid::from_eid(self.me(), e)
                    .filter(|o| o.owner == owner)
                    .ok_or(ErrorCode::NOT_FOUND)?,
            ),
            None => None,
        };
        let seen = self.watch_states(owner);
        self.set_output(
            index,
            Obj::Notify(NotifyReg {
                types: r.notification_types,
                whole_store: r.want_whole_store,
                folder,
                logon_id: rop.header.logon_id,
                seen,
            }),
        )?;
        self.respond_empty(rop, index)
    }

    /// The JMAP states a registration compares against to learn what changed.
    pub fn watch_states(&self, owner: u32) -> Vec<(String, String)> {
        let a = super::mbox::Mb::new(self.j, self.s.acct, owner).acct();
        if owner != self.s.acct {
            return Vec::new();
        }
        ["Email", "Mailbox", "CalendarEvent", "ContactCard"]
            .iter()
            .filter_map(|t| a.state(t).ok().map(|s| (t.to_string(), s)))
            .collect()
    }
}

trait IsMail {
    fn is_mail(&self) -> bool;
}

impl IsMail for FKind {
    fn is_mail(&self) -> bool {
        matches!(self, FKind::Mail | FKind::Notes)
    }
}
