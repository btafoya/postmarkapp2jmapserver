// SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
//
// SPDX-License-Identifier: AGPL-3.0-only

//! Incremental change synchronisation (ICS) and fast transfer: what Outlook's cached mode runs on. The client uploads what it already has (`IDSET_GIVEN`) and the
//! change numbers it has seen (`CNSET_SEEN`); the server answers with a fast-transfer stream of the messages (or folders) that changed, the deletions, and the
//! new state. The change numbers come from the JMAP state of the data type: one number per sync batch (`seen` becomes the range 1 to the state), and what changed
//! since is `Acct::changes`. When that is not available (a shared mailbox, or a state too old) every item the client does not hold is sent and every one it holds
//! that no longer exists is deleted, which is always correct and only costs traffic. The stream is produced a buffer at a time, so a large mailbox is not held
//! in memory. The wire layout follows Stalwart's `emsmdb/ics`; the planning is ours.
//!
//! Uploads (client changes): ImportMessageChange opens a message to fill with the ordinary message ROPs, ImportDeletes, ImportReadStateChanges. Hierarchy imports
//! and message moves answer ecNotSupported. Fast-transfer copy and destination ROPs answer ecNotSupported.

use super::{
    emsmdb::{Ctx, Fol, Msg, Obj, RopError, RopResult},
    ids::{self, Oid},
    items,
    mbox::{FKind, Fi},
    props::{BagExt, Named, change_key, folder_props, source_key},
};
use exchange_proto::{
    common::{FileTime, UtcSeconds},
    convert::model::{MessageContent, PropBag},
    ics::{
        GlobSet, IcsLimits, IcsState, IdSet, ReplKey, StateUpload, SyncKind,
        flags::{SynchronizationExtraFlags, SynchronizationFlags, TransferStatus},
        fx::{
            FxEncoder, Marker, MessageChangeHeader, ProgressInformation, StringMode, tags as fxt,
        },
    },
    ids::{Eid, Globcnt, ReplGuid, ReplId},
    mapi::{
        ErrorCode,
        prop::{
            OwnedPropValue, PropKey, PropKeyRef, PropTag, PropValue, StaticNamedPropMap, seed, tags,
        },
        rop::{
            DecodedRop, RopRequest,
            requests::{
                FastTransferSourceGetBuffer, SynchronizationConfigure,
                SynchronizationImportMessageChange,
            },
            responses::{
                FastTransferSourceGetBufferResponse, SynchronizationImportMessageChangeResponse,
                TransferBody,
            },
        },
    },
};
use std::collections::{HashMap, HashSet, VecDeque};

/// Messages in one download. ponytail: a folder larger than this is synced in several runs (the client asks again and gets the rest).
const MAX_ITEMS: usize = 100_000;
const BUFFER_MAX: usize = 0xFFFF;
const GET_BUFFER_OVERHEAD: usize = 15;
const PROVIDER_INTERNAL: [PropTag; 14] = [
    tags::MID,
    tags::FOLDER_ID,
    tags::PARENT_FOLDER_ID,
    tags::ENTRY_ID,
    tags::PARENT_ENTRY_ID,
    tags::SOURCE_KEY,
    tags::PARENT_SOURCE_KEY,
    tags::CHANGE_KEY,
    tags::PREDECESSOR_CHANGE_LIST,
    tags::CHANGE_NUMBER,
    tags::INSTANCE_KEY,
    tags::ASSOCIATED,
    tags::LAST_MODIFICATION_TIME,
    tags::OBJECT_TYPE,
];

enum Item {
    Msg(Oid),
    Folder(Oid),
}

pub struct Sync {
    fol: Fol,
    hier: bool,
    flags: SynchronizationFlags,
    extra: SynchronizationExtraFlags,
    upload: StateUpload,
    planned: bool,
    enc: FxEncoder,
    queue: VecDeque<Item>,
    deleted: IdSet,
    next: IcsState,
    seq: u64,
    tail_written: bool,
    names: StaticNamedPropMap,
    names_len: usize,
    total: u16,
    sent: u16,
    /// Set once the whole stream has been handed over.
    pub finished: bool,
}

/// A finished stream the client reads: the final state of a sync.
pub struct Fx {
    data: Vec<u8>,
    pos: usize,
}

pub struct Collector {
    fol: Fol,
    contents: bool,
    upload: StateUpload,
}

fn counters(set: &IdSet) -> HashSet<u64> {
    let mut out = HashSet::new();
    for (_, g) in set.replicas() {
        for (lo, hi) in g.ranges() {
            // ponytail: a range wider than the folder can hold is a malformed state; it is not expanded
            if hi.get() - lo.get() <= 5_000_000 {
                out.extend(lo.get()..=hi.get());
            }
        }
    }
    out
}

fn highest(set: &IdSet) -> u64 {
    set.replicas()
        .filter_map(|(_, g)| g.max())
        .map(|g| g.get())
        .max()
        .unwrap_or(0)
}

fn globs(vals: impl IntoIterator<Item = u64>) -> GlobSet {
    let mut v: Vec<u64> = vals.into_iter().collect();
    v.sort_unstable();
    v.dedup();
    let mut set = GlobSet::new();
    for c in v {
        if let Some(g) = Globcnt::new(c) {
            set.push_ascending(g, g);
        }
    }
    set
}

fn repl_id(owner: u32, me: u32) -> ReplId {
    ReplId(if owner == me {
        1
    } else {
        ids::FOREIGN_BASE + owner as u16
    })
}

fn data_type(f: &Fi) -> &'static str {
    match f.kind {
        FKind::Mail | FKind::Notes => "Email",
        FKind::Calendar | FKind::Tasks => "CalendarEvent",
        FKind::Contacts => "ContactCard",
        FKind::Fixed => "Mailbox",
    }
}

fn fx<T>(r: Result<T, exchange_proto::ics::FxError>) -> Result<T, RopError> {
    r.map_err(|e| RopError::Code(e.error_code()))
}

impl Sync {
    fn names_for(
        named: &mut Named,
        store: &crate::store::Store,
        owner: u32,
    ) -> (StaticNamedPropMap, usize) {
        let dynamic = named.dynamic(store, owner);
        let n = dynamic.len();
        (
            StaticNamedPropMap::new(
                seed::seed_entries()
                    .map(|(k, id)| (k.to_key(), id))
                    .chain(dynamic),
            ),
            n,
        )
    }
}

impl Ctx<'_, '_> {
    pub fn dispatch_sync(&mut self, rop: &DecodedRop<'_>, index: u8) -> RopResult {
        use RopRequest as R;
        match &rop.request {
            R::SynchronizationConfigure(r) => self.sync_configure(rop, r),
            R::SynchronizationUploadStateStreamBegin(r) => {
                let up = self.upload_of(rop.header.input_handle)?;
                fx(up.begin(r.state_property, r.transfer_buffer_size))?;
                self.respond_empty(rop, index)
            }
            R::SynchronizationUploadStateStreamContinue(r) => {
                let up = self.upload_of(rop.header.input_handle)?;
                fx(up.append(r.stream_data))?;
                self.respond_empty(rop, index)
            }
            R::SynchronizationUploadStateStreamEnd => {
                let up = self.upload_of(rop.header.input_handle)?;
                fx(up.end())?;
                self.respond_empty(rop, index)
            }
            R::FastTransferSourceGetBuffer(r) => self.get_buffer(rop, r),
            R::SynchronizationGetTransferState(r) => {
                self.get_transfer_state(rop, r.output_handle_index)
            }
            R::SynchronizationOpenCollector(r) => {
                let (owner, oid) = self.folder_target(rop.header.input_handle)?;
                let c = Collector {
                    fol: Fol { owner, oid },
                    contents: r.is_contents_collector,
                    upload: StateUpload::new(&IcsLimits::DEFAULT),
                };
                self.set_output(r.output_handle_index, Obj::Collector(Box::new(c)))?;
                self.respond_empty(rop, r.output_handle_index)
            }
            R::SynchronizationImportMessageChange(r) => self.import_message_change(rop, r),
            R::SynchronizationImportDeletes(r) => self.import_deletes(rop, index, r),
            R::SynchronizationImportReadStateChanges(r) => self.import_read_states(rop, index, r),
            R::SynchronizationImportHierarchyChange(h) => {
                self.import_hierarchy_change(rop, index, h)
            }
            R::SynchronizationImportMessageMove(_) => Err(RopError::Code(ErrorCode::NOT_SUPPORTED)),
            R::FastTransferSourceCopyMessages(_)
            | R::FastTransferSourceCopyFolder(_)
            | R::FastTransferSourceCopyTo(_)
            | R::FastTransferSourceCopyProperties(_)
            | R::FastTransferDestinationConfigure(_)
            | R::FastTransferDestinationPutBuffer(_)
            | R::FastTransferDestinationPutBufferExtended(_) => {
                Err(RopError::Code(ErrorCode::NOT_SUPPORTED))
            }
            _ => self.dispatch_rules(rop, index),
        }
    }

    fn upload_of(&mut self, index: u8) -> Result<&mut StateUpload, RopError> {
        match self.obj_mut(index)? {
            Obj::Sync(s) => Ok(&mut s.upload),
            Obj::Collector(c) => Ok(&mut c.upload),
            _ => Err(RopError::Code(ErrorCode::NOT_SUPPORTED)),
        }
    }

    fn sync_configure(
        &mut self,
        rop: &DecodedRop<'_>,
        r: &SynchronizationConfigure<'_>,
    ) -> RopResult {
        let (owner, oid) = self.folder_target(rop.header.input_handle)?;
        let f = self.folder(owner, &oid)?;
        let hier = match r.synchronization_type {
            Some(exchange_proto::ics::flags::SynchronizationType::Hierarchy) => true,
            Some(exchange_proto::ics::flags::SynchronizationType::Contents) => false,
            None => return Err(RopError::Code(ErrorCode::INVALID_PARAM)),
        };
        if !hier && f.kind == FKind::Fixed {
            return Err(RopError::Code(ErrorCode::NOT_SUPPORTED));
        }
        if !hier && owner != self.me() && !f.can(crate::sharing::READ) {
            return Err(RopError::Code(ErrorCode::NOT_FOUND));
        }
        let mode = if r
            .synchronization_flags
            .contains(SynchronizationFlags::UNICODE)
            || r.send_options.0 & 1 != 0
        {
            StringMode::Unicode
        } else {
            StringMode::String8 {
                code_page: self.s.code_page().0,
            }
        };
        let mut named = std::mem::take(&mut self.s.named);
        let (names, names_len) = Sync::names_for(&mut named, &self.j.store, owner);
        self.s.named = named;
        let s = Sync {
            fol: Fol { owner, oid },
            hier,
            flags: r.synchronization_flags,
            extra: r.synchronization_extra_flags,
            upload: StateUpload::new(&IcsLimits::DEFAULT),
            planned: false,
            enc: FxEncoder::new(mode),
            queue: VecDeque::new(),
            deleted: IdSet::new(),
            next: IcsState::default(),
            seq: 0,
            tail_written: false,
            names,
            names_len,
            total: 0,
            sent: 0,
            finished: false,
        };
        self.set_output(r.output_handle_index, Obj::Sync(Box::new(s)))?;
        self.respond_empty(rop, r.output_handle_index)
    }

    /// Decide what to send: the changed items, the deletions and the state after.
    fn plan(&mut self, s: &mut Sync) -> Result<(), RopError> {
        let (me, owner) = (self.me(), s.fol.owner);
        let mb = self.mb(owner);
        let guid = ReplGuid(ids::replica_guid(owner));
        let key = ReplKey::Guid(guid);
        let up = s.upload.state().clone();
        let have = counters(&up.given);
        let s_old = highest(&up.seen);
        let own = owner == me;
        let acct = mb.acct();
        let mut changed: Vec<u64>;
        let (current, by_counter): (HashSet<u64>, HashMap<u64, Oid>);
        let state_now: u64;
        if s.hier {
            let all = self.folders(owner)?.clone();
            let root = s.fol.oid;
            let mut within: Vec<Oid> = Vec::new();
            let mut frontier = vec![root];
            while let Some(p) = frontier.pop() {
                for f in all.iter().filter(|f| f.parent == Some(p)) {
                    within.push(f.oid);
                    frontier.push(f.oid);
                }
            }
            by_counter = within.iter().map(|o| (o.counter(), *o)).collect();
            current = by_counter.keys().copied().collect();
            state_now = if own {
                ["Mailbox", "Calendar", "AddressBook"]
                    .iter()
                    .filter_map(|t| acct.state(t).ok())
                    .filter_map(|v| v.parse::<u64>().ok())
                    .sum()
            } else {
                crate::store::now() as u64
            };
            let moved = s_old != state_now;
            // folders are few: when anything moved, all of them are sent again
            changed = if moved || have.is_empty() {
                within.iter().map(|o| o.counter()).collect()
            } else {
                current.difference(&have).copied().collect()
            };
            // parents before children
            changed.sort_by_key(|c| depth_of(&all, &by_counter[c]));
        } else {
            let f = self.folder(owner, &s.fol.oid)?;
            let ids = mb.members(&f)?;
            by_counter = ids
                .iter()
                .filter_map(|id| Oid::from_jmap(owner, id))
                .map(|o| (o.counter(), o))
                .collect();
            current = by_counter.keys().copied().collect();
            let ty = data_type(&f);
            state_now = if own {
                acct.state(ty)
                    .ok()
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(0)
            } else {
                s_old
            };
            let known: HashSet<u64> = if own && s_old > 0 {
                match acct.changes(ty, &s_old.to_string()) {
                    Ok(ch) => ch
                        .created
                        .iter()
                        .chain(ch.updated.iter())
                        .filter_map(|id| Oid::from_jmap(owner, id))
                        .map(|o| o.counter())
                        .collect(),
                    Err(_) => current.clone(),
                }
            } else {
                current.clone()
            };
            changed = current
                .iter()
                .copied()
                .filter(|c| !have.contains(c) || known.contains(c))
                .collect();
            // the newest first, so recent mail shows up before the archive
            changed.sort_unstable_by(|a, b| b.cmp(a));
        }
        changed.truncate(MAX_ITEMS);
        let deleted: Vec<u64> = have
            .iter()
            .copied()
            .filter(|c| !current.contains(c))
            .collect();
        let mut next = IcsState::default();
        let mut given: HashSet<u64> = have
            .difference(&deleted.iter().copied().collect())
            .copied()
            .collect();
        given.extend(changed.iter().copied());
        *next.given.get_mut(key) = globs(given);
        next.seen = up.seen.clone();
        next.seen_fai = up.seen_fai.clone();
        next.read = up.read.clone();
        if own && state_now > 0 && changed.len() < MAX_ITEMS {
            if let Some(hi) = Globcnt::new(state_now) {
                next.seen
                    .get_mut(key)
                    .insert_range(Globcnt::new(1).unwrap_or(hi), hi);
            }
        }
        let mut del = IdSet::new();
        if !deleted.is_empty() {
            *del.get_mut(ReplKey::Id(repl_id(owner, me))) = globs(deleted);
        }
        s.queue = changed
            .iter()
            .filter_map(|c| by_counter.get(c))
            .map(|o| {
                if s.hier {
                    Item::Folder(*o)
                } else {
                    Item::Msg(*o)
                }
            })
            .collect();
        s.total = s.queue.len().min(u16::MAX as usize) as u16;
        s.deleted = del;
        s.next = next;
        s.seq = state_now;
        s.planned = true;
        if s.flags.contains(SynchronizationFlags::PROGRESS) && !s.hier {
            fx(s.enc.progress_total(&ProgressInformation {
                normal_count: s.total as u32,
                ..Default::default()
            }))?;
        }
        Ok(())
    }

    /// Encode items until the buffer holds `budget` bytes or the stream ends. True when everything is encoded.
    fn produce(&mut self, s: &mut Sync, budget: usize) -> Result<bool, RopError> {
        if !s.planned {
            self.plan(s)?;
        }
        let (me, owner) = (self.me(), s.fol.owner);
        let mb = self.mb(owner);
        let all = if s.hier {
            Some(self.folders(owner)?.clone())
        } else {
            None
        };
        let folder = if s.hier {
            None
        } else {
            Some(self.folder(owner, &s.fol.oid)?)
        };
        while s.enc.buffered() < budget {
            let Some(item) = s.queue.pop_front() else {
                break;
            };
            match item {
                Item::Folder(oid) => {
                    let all = all.as_ref().ok_or(ErrorCode::ERROR)?;
                    let Some(f) = all.iter().find(|f| f.oid == oid) else {
                        continue;
                    };
                    let mut bag = folder_props(&mb, f, all);
                    let seq = s.seq.max(1);
                    let parent = if f.parent == Some(s.fol.oid) {
                        Vec::new()
                    } else {
                        f.parent.map(|p| source_key(owner, &p)).unwrap_or_default()
                    };
                    bag.put_bin(tags::PARENT_SOURCE_KEY, &parent);
                    bag.put_bin(tags::CHANGE_KEY, &change_key(owner, seq));
                    let mut pcl = vec![22u8];
                    pcl.extend_from_slice(&change_key(owner, seq));
                    bag.put_bin(tags::PREDECESSOR_CHANGE_LIST, &pcl);
                    if !s.extra.contains(SynchronizationExtraFlags::EID) {
                        bag.remove_any(PropKeyRef::Tag(tags::FOLDER_ID.id()));
                    }
                    bag.remove_any(PropKeyRef::Tag(tags::PARENT_FOLDER_ID.id()));
                    bag.remove_any(PropKeyRef::Tag(tags::ENTRY_ID.id()));
                    bag.remove_any(PropKeyRef::Tag(tags::PARENT_ENTRY_ID.id()));
                    let entries: Vec<(PropKey, OwnedPropValue)> =
                        bag.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
                    fx(s.enc.folder_change(&entries, &s.names))?;
                    s.sent = s.sent.saturating_add(1);
                }
                Item::Msg(oid) => {
                    let f = folder.as_ref().ok_or(ErrorCode::ERROR)?;
                    let mut named = std::mem::take(&mut self.s.named);
                    let loaded = items::load(&mb, f, &oid, &mut named);
                    let Ok(l) = loaded else {
                        self.s.named = named;
                        continue;
                    };
                    // named keys of this message need ids, so every property can be written by name
                    for (k, _) in l.content.props.iter() {
                        if !matches!(k.as_ref(), PropKeyRef::Tag(_)) {
                            named.id(&self.j.store, owner, k.as_ref(), true);
                        }
                    }
                    let (names, n) = Sync::names_for(&mut named, &self.j.store, owner);
                    if n != s.names_len {
                        s.names = names;
                        s.names_len = n;
                    }
                    self.s.named = named;
                    write_message(s, &l.content, owner, me, &oid)?;
                    s.sent = s.sent.saturating_add(1);
                }
            }
        }
        if s.queue.is_empty() && !s.tail_written && !s.enc.is_value_open() {
            let kind = if s.hier {
                SyncKind::Hierarchy
            } else {
                SyncKind::Contents
            };
            fx(s.enc.deletions(&s.deleted, None))?;
            fx(s.enc.state(&s.next, kind))?;
            fx(s.enc.end())?;
            s.tail_written = true;
        }
        Ok(s.queue.is_empty() && s.tail_written)
    }

    fn get_buffer(&mut self, rop: &DecodedRop<'_>, r: &FastTransferSourceGetBuffer) -> RopResult {
        let h = self.input(rop.header.input_handle)?;
        let index = rop.header.input_handle;
        let residual = self
            .w
            .remaining()
            .saturating_sub(GET_BUFFER_OVERHEAD)
            .min(BUFFER_MAX);
        let requested = usize::from(r.buffer_size);
        let budget = match r.maximum_buffer_size {
            Some(max) if requested == 0xBABE => residual.min(usize::from(max)),
            _ if requested <= residual => requested,
            _ => return Err(RopError::Overflow),
        };
        match self.s.objs.get_mut(&h) {
            Some(Obj::Fx(f)) => {
                let end = (f.pos + budget).min(f.data.len());
                let chunk = f.data[f.pos..end].to_vec();
                f.pos = end;
                let done = f.pos >= f.data.len();
                let status = if done {
                    TransferStatus::Done
                } else {
                    TransferStatus::Partial
                };
                self.respond(
                    rop,
                    index,
                    &FastTransferSourceGetBufferResponse {
                        transfer_status: status,
                        in_progress_count: 0,
                        total_step_count: 0,
                        body: TransferBody::Buffer(&chunk),
                    },
                )
            }
            Some(Obj::Sync(_)) => {
                let Some(Obj::Sync(mut s)) = self.s.objs.remove(&h) else {
                    return Err(RopError::Code(ErrorCode::NULL_OBJECT));
                };
                let res = self.produce(&mut s, budget);
                let out = match res {
                    Ok(done) => {
                        let chunk = s.enc.take(budget).0.to_vec();
                        s.enc.compact();
                        let finished = done && s.enc.buffered() == 0;
                        let status = if finished {
                            TransferStatus::Done
                        } else {
                            TransferStatus::Partial
                        };
                        let (ip, total) = (s.sent, s.total.max(s.sent));
                        if finished && !s.finished {
                            s.finished = true;
                            self.persist_state(&s);
                        }
                        self.respond(
                            rop,
                            index,
                            &FastTransferSourceGetBufferResponse {
                                transfer_status: status,
                                in_progress_count: ip,
                                total_step_count: total,
                                body: TransferBody::Buffer(&chunk),
                            },
                        )
                    }
                    Err(e) => Err(e),
                };
                self.s.objs.insert(h, Obj::Sync(s));
                out
            }
            _ => Err(RopError::Code(ErrorCode::NOT_SUPPORTED)),
        }
    }

    /// Keep the state a client last took for a folder (`mapi_state`), per client and folder.
    fn persist_state(&self, s: &Sync) {
        if s.fol.owner != self.me() {
            return;
        }
        let mut b = Vec::new();
        s.next.given.encode(&mut b);
        b.extend_from_slice(&[0xFF; 2]);
        s.next.seen.encode(&mut b);
        let (acct, dev, folder) = (self.me(), self.s.client.clone(), s.fol.oid.jmap());
        let _ = self.j.store.read(|c| {
            Ok(c.execute(
                "INSERT INTO mapi_state (account_id, device_id, folder, idset, updated) VALUES (?,?,?,?,?) ON CONFLICT(account_id, device_id, folder) DO UPDATE SET idset=excluded.idset, updated=excluded.updated",
                rusqlite::params![acct, dev, folder, b, crate::store::now()],
            )?)
        });
    }

    fn get_transfer_state(&mut self, rop: &DecodedRop<'_>, out: u8) -> RopResult {
        let h = self.input(rop.header.input_handle)?;
        let (mode, hier, state) = match self.s.objs.get_mut(&h) {
            Some(Obj::Sync(s)) => (
                s.enc.string_mode(),
                s.hier,
                if s.planned {
                    s.next.clone()
                } else {
                    s.upload.state().clone()
                },
            ),
            // a collector (an upload) reports the state the client sent
            Some(Obj::Collector(c)) => (StringMode::Unicode, !c.contents, c.upload.state().clone()),
            _ => return Err(RopError::Code(ErrorCode::NOT_SUPPORTED)),
        };
        let mut enc = FxEncoder::new(mode);
        let kind = if hier {
            SyncKind::Hierarchy
        } else {
            SyncKind::Contents
        };
        fx(enc.state(&state, kind))?;
        let data = enc.take(usize::MAX).0.to_vec();
        self.set_output(out, Obj::Fx(Box::new(Fx { data, pos: 0 })))?;
        self.respond_empty(rop, out)
    }

    // --- uploads ---

    fn source_to_oid(&self, owner: u32, key: &[u8]) -> Option<Oid> {
        let g = exchange_proto::ids::Gid::from_wire(key)?;
        if g.guid.0 != ReplGuid(ids::replica_guid(owner)).0 {
            return None;
        }
        Oid::from_eid(self.me(), Eid::new(repl_id(owner, self.me()), g.counter))
            .filter(|o| o.owner == owner)
    }

    /// Outlook writes its default folders back (same source key, same name): a folder we already have is accepted as it is, a plain new one is made.
    /// ponytail: no rename or move, no change-number bookkeeping; upload state is echoed back as sent.
    fn import_hierarchy_change(
        &mut self,
        rop: &DecodedRop<'_>,
        index: u8,
        r: &exchange_proto::mapi::rop::requests::SynchronizationImportHierarchyChange<'_>,
    ) -> RopResult {
        let (owner, root) = match self.obj(rop.header.input_handle)? {
            Obj::Collector(c) if !c.contents => (c.fol.owner, c.fol.oid),
            _ => return Err(RopError::Code(ErrorCode::NOT_SUPPORTED)),
        };
        if owner != self.me() {
            return Err(RopError::Code(ErrorCode::ACCESS_DENIED));
        }
        let (mut key, mut name) = (None, String::new());
        for (tag, v) in r.hierarchy_values.iter() {
            if tag.id() == tags::SOURCE_KEY.id() {
                if let PropValue::Binary(b) = v {
                    key = Some(b.to_vec());
                }
            } else if tag.id() == tags::DISPLAY_NAME.id() {
                name = super::table::text_of_value(&v.to_owned_value());
            }
        }
        let known = key
            .as_deref()
            .and_then(|k| self.source_to_oid(owner, k))
            .and_then(|o| {
                self.folders(owner)
                    .ok()?
                    .iter()
                    .find(|f| f.oid == o)
                    .cloned()
            });
        let oid = if let Some(f) = known {
            f.oid
        } else {
            let mut class = String::new();
            for (tag, v) in r.property_values.iter() {
                if tag.id() == tags::CONTAINER_CLASS.id() {
                    class = super::table::text_of_value(&v.to_owned_value());
                }
            }
            let name = name.trim().to_string();
            let plain = class.is_empty() || class.starts_with("IPF.Note");
            if !plain || name.is_empty() || name.len() > 255 || root.n != ids::fixed::IPM_SUBTREE {
                return Err(RopError::Code(ErrorCode::NOT_SUPPORTED));
            }
            let all = self.folders(owner)?.clone();
            if let Some(e) = all
                .iter()
                .find(|f| f.parent == Some(root) && f.name.eq_ignore_ascii_case(&name))
            {
                e.oid
            } else {
                let res = self.mb(owner).call(
                    "Mailbox/set",
                    serde_json::json!({"create": {"n": {"name": name}}}),
                )?;
                let id = res["created"]["n"]["id"]
                    .as_str()
                    .ok_or(RopError::Code(ErrorCode::ERROR))?;
                self.forget_folders();
                Oid::from_jmap(owner, id).ok_or(RopError::Code(ErrorCode::ERROR))?
            }
        };
        tracing::debug!(folder = %name, id = ?oid, "mapi hierarchy upload accepted");
        self.respond(
            rop,
            index,
            &exchange_proto::mapi::rop::responses::SynchronizationImportHierarchyChangeResponse,
        )
    }

    fn import_message_change(
        &mut self,
        rop: &DecodedRop<'_>,
        r: &SynchronizationImportMessageChange<'_>,
    ) -> RopResult {
        let (owner, f) = match self.obj(rop.header.input_handle)? {
            Obj::Collector(c) if c.contents => (c.fol.owner, c.fol.oid),
            _ => return Err(RopError::Code(ErrorCode::NOT_SUPPORTED)),
        };
        let fi = self.folder(owner, &f)?;
        if owner != self.me() && !fi.can(crate::sharing::ADD) {
            return Err(RopError::Code(ErrorCode::ACCESS_DENIED));
        }
        if r.import_flag
            .contains(exchange_proto::ics::flags::ImportFlags::ASSOCIATED)
        {
            return Err(RopError::Code(ErrorCode::NOT_SUPPORTED));
        }
        let mut key: Option<Vec<u8>> = None;
        for (tag, v) in r.property_values.iter() {
            if tag.id() == tags::SOURCE_KEY.id() {
                if let PropValue::Binary(b) = v {
                    key = Some(b.to_vec());
                }
            }
        }
        // an item the client already got from here is opened for change, anything else is new
        let existing = key.as_deref().and_then(|k| self.source_to_oid(owner, k));
        let mb = self.mb(owner);
        let mut named = std::mem::take(&mut self.s.named);
        let m = match existing.map(|o| items::load(&mb, &fi, &o, &mut named)) {
            Some(Ok(l)) => Msg {
                owner,
                folder: Fol { owner, oid: fi.oid },
                kind: fi.kind,
                id: existing,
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
            },
            _ => {
                let mut content = MessageContent::default();
                content.props.put_str(tags::MESSAGE_CLASS, "IPM.Note");
                Msg {
                    owner,
                    folder: Fol { owner, oid: fi.oid },
                    kind: if fi.kind == FKind::Fixed {
                        FKind::Mail
                    } else {
                        fi.kind
                    },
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
                }
            }
        };
        self.s.named = named;
        self.set_output(r.output_handle_index, Obj::Message(Box::new(m)))?;
        self.respond(
            rop,
            r.output_handle_index,
            &SynchronizationImportMessageChangeResponse,
        )
    }

    fn import_deletes(
        &mut self,
        rop: &DecodedRop<'_>,
        index: u8,
        r: &exchange_proto::mapi::rop::requests::SynchronizationImportDeletes<'_>,
    ) -> RopResult {
        let (owner, oid) = match self.obj(rop.header.input_handle)? {
            Obj::Collector(c) => (c.fol.owner, c.fol.oid),
            _ => return Err(RopError::Code(ErrorCode::NOT_SUPPORTED)),
        };
        let f = self.folder(owner, &oid)?;
        let mb = self.mb(owner);
        let mut keys: Vec<Vec<u8>> = Vec::new();
        for (tag, v) in r.property_values.iter() {
            if tag.id() == tags::SOURCE_KEY.id() {
                if let PropValue::Mv(mv) = v {
                    keys.extend(mv.iter().filter_map(|x| {
                        if let PropValue::Binary(b) = x {
                            Some(b.to_vec())
                        } else {
                            None
                        }
                    }));
                }
            }
        }
        for k in keys {
            let Some(o) = self.source_to_oid(owner, &k) else {
                continue;
            };
            let res = match f.kind {
                FKind::Mail | FKind::Notes => {
                    let inside = mb
                        .email(&o.jmap())
                        .is_ok_and(|e| e["mailboxIds"][f.oid.jmap()].as_bool() == Some(true));
                    if inside {
                        mb.email_destroy(&o.jmap())
                    } else {
                        Err(ErrorCode::NOT_FOUND)
                    }
                }
                FKind::Calendar | FKind::Tasks | FKind::Contacts => {
                    mb.object_destroy(&f, &o.jmap())
                }
                FKind::Fixed => Err(ErrorCode::NOT_FOUND),
            };
            match res {
                Ok(()) => items::delete_props(
                    &self.j.store,
                    owner,
                    if f.kind == FKind::Contacts {
                        'k'
                    } else if matches!(f.kind, FKind::Mail | FKind::Notes) {
                        'e'
                    } else {
                        'v'
                    },
                    &o.jmap(),
                ),
                Err(ErrorCode::ACCESS_DENIED) => {
                    return Err(RopError::Code(ErrorCode::ACCESS_DENIED));
                }
                Err(_) => {}
            }
        }
        self.forget_folders();
        self.respond_empty(rop, index)
    }

    fn import_read_states(
        &mut self,
        rop: &DecodedRop<'_>,
        index: u8,
        r: &exchange_proto::mapi::rop::requests::SynchronizationImportReadStateChanges<'_>,
    ) -> RopResult {
        let (owner, oid) = match self.obj(rop.header.input_handle)? {
            Obj::Collector(c) => (c.fol.owner, c.fol.oid),
            _ => return Err(RopError::Code(ErrorCode::NOT_SUPPORTED)),
        };
        let f = self.folder(owner, &oid)?;
        let mb = self.mb(owner);
        for st in r.message_read_states.iter() {
            // the id on this wire is the message's source key, 22 bytes
            let Some(o) = self.source_to_oid(owner, st.message_id) else {
                continue;
            };
            if !matches!(f.kind, FKind::Mail | FKind::Notes) {
                continue;
            }
            let patch = serde_json::json!({"keywords/$seen": if st.mark_as_read { serde_json::json!(true) } else { serde_json::Value::Null }});
            match mb.email_update(&o.jmap(), patch) {
                Err(ErrorCode::ACCESS_DENIED) => {
                    return Err(RopError::Code(ErrorCode::ACCESS_DENIED));
                }
                _ => {}
            }
        }
        self.respond_empty(rop, index)
    }
}

fn depth_of(all: &[Fi], oid: &Oid) -> usize {
    let mut d = 0;
    let mut cur = *oid;
    while let Some(p) = all.iter().find(|f| f.oid == cur).and_then(|f| f.parent) {
        d += 1;
        cur = p;
        if d > 64 {
            break;
        }
    }
    d
}

/// One message into the stream: header, properties, recipients and attachments.
fn write_message(
    s: &mut Sync,
    c: &MessageContent,
    owner: u32,
    me: u32,
    oid: &Oid,
) -> Result<(), RopError> {
    let seq = s.seq.max(1);
    let ck = change_key(owner, seq);
    let mut pcl = vec![22u8];
    pcl.extend_from_slice(&ck);
    let sk = source_key(owner, oid);
    let last_modified = match c.props.get_tag(tags::LAST_MODIFICATION_TIME) {
        Some(OwnedPropValue::Time(t)) => *t,
        _ => FileTime::from_utc(UtcSeconds(crate::store::now()), 0),
    };
    let size = match c.props.get_tag(tags::MESSAGE_SIZE) {
        Some(OwnedPropValue::I32(n)) => u32::try_from(*n).ok(),
        _ => None,
    };
    if s.flags.contains(SynchronizationFlags::PROGRESS) {
        fx(s.enc.progress_per_message(size.unwrap_or(0), false))?;
    }
    let cn = Globcnt::new(seq).map(|g| Eid::new(repl_id(owner, me), g));
    let mid = Some(oid.to_eid(me));
    fx(s.enc.message_change_begin(&MessageChangeHeader {
        source_key: &sk,
        last_modified,
        change_key: &ck,
        pcl: &pcl,
        associated: false,
        mid: s
            .extra
            .contains(SynchronizationExtraFlags::EID)
            .then_some(mid)
            .flatten(),
        size: s
            .extra
            .contains(SynchronizationExtraFlags::MESSAGE_SIZE)
            .then_some(size)
            .flatten(),
        cn: s
            .extra
            .contains(SynchronizationExtraFlags::CN)
            .then_some(cn)
            .flatten(),
    }))?;
    write_props(s, &c.props, true)?;
    // recipients and attachments replace what the client holds
    fx(s.enc.fx_del_prop(fxt::MESSAGE_RECIPIENTS))?;
    for (row, r) in c.recipients.iter().enumerate() {
        fx(s.enc.marker(Marker::StartRecip))?;
        if r.get_any(PropKeyRef::Tag(tags::ROWID.id())).is_none() {
            fx(s.enc
                .prop(tags::ROWID, &PropValue::I32(row as i32), &s.names))?;
        }
        write_props(s, r, false)?;
        fx(s.enc.marker(Marker::EndToRecip))?;
    }
    fx(s.enc.fx_del_prop(fxt::MESSAGE_ATTACHMENTS))?;
    for (n, a) in c.attachments.iter().enumerate() {
        fx(s.enc.marker(Marker::NewAttach))?;
        fx(s.enc
            .prop(tags::ATTACH_NUMBER, &PropValue::I32(n as i32), &s.names))?;
        write_props(s, &a.props, false)?;
        if let exchange_proto::convert::model::AttachData::Bytes(b) = &a.data {
            fx(s.enc
                .prop(tags::ATTACH_SIZE, &PropValue::I32(b.len() as i32), &s.names))?;
            fx(s.enc
                .prop(tags::ATTACH_DATA_BINARY, &PropValue::Binary(b), &s.names))?;
        }
        fx(s.enc.marker(Marker::EndAttach))?;
    }
    Ok(())
}

fn write_props(s: &mut Sync, bag: &PropBag, message: bool) -> Result<(), RopError> {
    for (k, v) in bag.iter() {
        if let PropKeyRef::Tag(id) = k.as_ref() {
            if (message && PROVIDER_INTERNAL.iter().any(|t| t.id() == id))
                || id == tags::ATTACH_NUMBER.id()
                || id == tags::ROWID.id() && !message && false
            {
                continue;
            }
            if id == fxt::MESSAGE_RECIPIENTS.id() || id == fxt::MESSAGE_ATTACHMENTS.id() {
                continue;
            }
        }
        fx(s.enc.prop_owned(k.as_ref(), v, &s.names))?;
    }
    Ok(())
}
