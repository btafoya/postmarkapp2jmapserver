// SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
//
// SPDX-License-Identifier: AGPL-3.0-only

//! EMSMDB: one session per Connect, a handle table of server objects, and the ROP loop of `Execute`. The loop and the failure bodies follow Stalwart's
//! `emsmdb/execute.rs`; the handlers (rops, tables, sync) are ours and call the JMAP method layer through `mbox`.

use super::{
    ids::Oid,
    mbox::{FKind, Fi, Mb},
    props::{Bag, Named},
    table::Table,
};
use crate::jmap::Jmap;
use exchange_proto::{
    convert::model::MessageContent,
    mapi::{
        ErrorCode, MapiLimits, ResponseCode, StatusCode,
        emsmdb::{ExecuteRequest, begin_execute_response, finish_execute_response, parse_execute},
        prop::{CodePage, PropTag},
        rop::{
            DecodedRop, FailureBody, Mark, Overflow, ResponseHeader, RopBuffer, RopRequest,
            RopResponse, RopWriter,
            buffer::{LogonKind, LogonKinds},
            header::{HandleRole, RopId, Tier},
            responses::OptionsDataResponse,
        },
        rpc_ext::decode_single_buffer,
    },
};
use std::{collections::HashMap, time::Instant};

pub enum Outcome {
    Body(Vec<u8>),
    Code(ResponseCode),
    Status(StatusCode),
}

pub enum RopError {
    Code(ErrorCode),
    Overflow,
}

pub type RopResult = Result<(), RopError>;

impl From<ErrorCode> for RopError {
    fn from(c: ErrorCode) -> Self {
        RopError::Code(c)
    }
}

impl From<Overflow> for RopError {
    fn from(_: Overflow) -> Self {
        RopError::Overflow
    }
}

/// Objects one session may hold open, and the bytes an open stream or staged message may grow to.
pub const MAX_OBJECTS: usize = 4096;
pub const MAX_STAGED_BYTES: usize = 64 * 1024 * 1024;
const UNASSIGNED: u32 = u32::MAX;

/// An open folder.
#[derive(Clone, Debug)]
pub struct Fol {
    pub owner: u32,
    pub oid: Oid,
}

/// An open message: an existing item, or a new one being composed. `content` is the working copy; edits go there and are written back on SaveChanges.
pub struct Msg {
    pub owner: u32,
    pub folder: Fol,
    pub kind: FKind,
    pub id: Option<Oid>,
    pub content: MessageContent,
    /// JSON of the stored item (email, event or card) when it exists.
    pub stored: Option<serde_json::Value>,
    pub dirty: bool,
    /// Keywords the client changed on an existing message (applied on save).
    pub read: Option<bool>,
    pub flagged: Option<bool>,
    pub categories: Option<Vec<String>>,
    pub received: bool,
    pub submitted: bool,
    pub rcpt_columns: Vec<PropTag>,
    /// Properties set on a received message that JMAP has no field for: kept in `exchange_props` on save.
    pub extra: Bag,
}

pub struct Att {
    pub msg: u32,
    pub num: u32,
}

pub struct Strm {
    pub parent: u32,
    pub tag: PropTag,
    pub data: Vec<u8>,
    pub pos: usize,
    pub write: bool,
    pub dirty: bool,
}

pub struct NotifyReg {
    pub types: u16,
    pub whole_store: bool,
    pub folder: Option<Oid>,
    pub logon_id: u8,
    /// JMAP states seen when the registration was made or last reported.
    pub seen: Vec<(String, String)>,
}

pub enum Obj {
    Logon { owner: u32 },
    Folder(Fol),
    Table(Box<Table>),
    Message(Box<Msg>),
    Attach(Att),
    Stream(Box<Strm>),
    Sync(Box<super::ics::Sync>),
    Collector(Box<super::ics::Collector>),
    Fx(Box<super::ics::Fx>),
    Notify(NotifyReg),
}

pub struct Session {
    pub acct: u32,
    pub code_page: u32,
    pub sequence: u64,
    pub client: String,
    created: Instant,
    last: Instant,
    pub objs: HashMap<u32, Obj>,
    next: u32,
    pub logon_ids: Vec<(u8, Obj2)>,
    pub named: Named,
}

/// The kind of logon a logon id has (all private); the owner of its mailbox.
#[derive(Clone, Copy)]
pub struct Obj2 {
    pub owner: u32,
}

impl Session {
    pub fn new(acct: u32, code_page: u32, client: Option<&str>) -> Self {
        Session {
            acct,
            code_page,
            sequence: 0,
            client: client
                .unwrap_or("default")
                .chars()
                .filter(|c| c.is_ascii_graphic())
                .take(64)
                .collect(),
            created: Instant::now(),
            last: Instant::now(),
            objs: HashMap::new(),
            next: 1,
            logon_ids: Vec::new(),
            named: Named::default(),
        }
    }

    pub fn touch(&mut self) {
        self.last = Instant::now();
    }

    pub fn alive(&self) -> bool {
        self.last.elapsed() < super::SESSION_IDLE
            && self.created.elapsed() < super::SESSION_LIFETIME
    }

    /// Accounts whose changes wake this session's long poll: its own and every mailbox it has logged on to.
    pub fn watched(&self) -> Vec<u32> {
        let mut v = vec![self.acct];
        v.extend(self.logon_ids.iter().map(|(_, o)| o.owner));
        v.sort_unstable();
        v.dedup();
        v
    }

    pub fn insert(&mut self, o: Obj) -> Result<u32, ErrorCode> {
        if self.objs.len() >= MAX_OBJECTS {
            return Err(ErrorCode::TOO_MANY_OPEN_OBJECTS);
        }
        let mut h = self.next;
        while h == UNASSIGNED || h == 0 || self.objs.contains_key(&h) {
            h = h.wrapping_add(1);
        }
        self.next = h.wrapping_add(1);
        self.objs.insert(h, o);
        Ok(h)
    }

    pub fn release(&mut self, h: u32) {
        // children of a released object (streams, attachments of a message) go with it
        let kids: Vec<u32> = self
            .objs
            .iter()
            .filter(|(_, o)| {
                matches!(o, Obj::Stream(s) if s.parent == h)
                    || matches!(o, Obj::Attach(a) if a.msg == h)
            })
            .map(|(k, _)| *k)
            .collect();
        for k in kids {
            self.release(k);
        }
        self.objs.remove(&h);
    }

    fn logon_kinds(&self) -> LogonKinds {
        let mut k = LogonKinds::default();
        for (id, _) in &self.logon_ids {
            k.set(*id, Some(LogonKind::Private));
        }
        k
    }

    pub fn code_page(&self) -> CodePage {
        CodePage::from_identifier(self.code_page).unwrap_or(CodePage::WINDOWS_1252)
    }
}

/// The context of one ROP: the session, the response writer and the request-scoped folder cache.
pub struct Ctx<'a, 'o> {
    pub j: &'a Jmap,
    pub s: &'a mut Session,
    pub w: RopWriter<'o>,
    handles: Vec<u32>,
    fcache: HashMap<u32, Vec<Fi>>,
}

impl<'a, 'o> Ctx<'a, 'o> {
    pub fn me(&self) -> u32 {
        self.s.acct
    }

    pub fn mb(&self, owner: u32) -> Mb<'a> {
        Mb::new(self.j, self.s.acct, owner)
    }

    /// The folders of a mailbox, read once per Execute (and again after a write).
    pub fn folders(&mut self, owner: u32) -> Result<&Vec<Fi>, ErrorCode> {
        if !self.fcache.contains_key(&owner) {
            let f = self.mb(owner).folders()?;
            self.fcache.insert(owner, f);
        }
        Ok(&self.fcache[&owner])
    }

    pub fn forget_folders(&mut self) {
        self.fcache.clear();
    }

    pub fn folder(&mut self, owner: u32, oid: &Oid) -> Result<Fi, ErrorCode> {
        if oid.owner != owner {
            return Err(ErrorCode::NOT_FOUND);
        }
        self.folders(owner)?
            .iter()
            .find(|f| f.oid == *oid)
            .cloned()
            .ok_or(ErrorCode::NOT_FOUND)
    }

    /// The handle a ROP's input index points at.
    pub fn input(&self, index: u8) -> Result<u32, RopError> {
        self.handles
            .get(usize::from(index))
            .copied()
            .filter(|h| *h != UNASSIGNED)
            .ok_or(RopError::Code(ErrorCode::NULL_OBJECT))
    }

    pub fn obj(&self, index: u8) -> Result<&Obj, RopError> {
        let h = self.input(index)?;
        self.s
            .objs
            .get(&h)
            .ok_or(RopError::Code(ErrorCode::NULL_OBJECT))
    }

    pub fn obj_mut(&mut self, index: u8) -> Result<&mut Obj, RopError> {
        let h = self.input(index)?;
        self.s
            .objs
            .get_mut(&h)
            .ok_or(RopError::Code(ErrorCode::NULL_OBJECT))
    }

    pub fn set_output(&mut self, index: u8, o: Obj) -> Result<u32, RopError> {
        let h = self.s.insert(o)?;
        let slot = self
            .handles
            .get_mut(usize::from(index))
            .ok_or(RopError::Code(ErrorCode::INVALID_PARAM))?;
        *slot = h;
        self.w.set_handle(index, h);
        Ok(h)
    }

    pub fn respond<R: RopResponse>(
        &mut self,
        rop: &DecodedRop<'_>,
        index: u8,
        body: &R,
    ) -> RopResult {
        self.w
            .response(
                ResponseHeader::new(rop.header.id.response_id(), index, ErrorCode::SUCCESS),
                body,
            )
            .map_err(RopError::from)
    }

    pub fn respond_empty(&mut self, rop: &DecodedRop<'_>, index: u8) -> RopResult {
        self.w
            .failure(
                ResponseHeader::new(rop.header.id.response_id(), index, ErrorCode::SUCCESS),
                &FailureBody::HeaderOnly,
            )
            .map_err(RopError::from)
    }

    fn handle_at(&self, index: u8) -> u32 {
        self.handles
            .get(usize::from(index))
            .copied()
            .unwrap_or(UNASSIGNED)
    }

    fn undo(&mut self, mark: Mark, index: u8, previous: u32) {
        self.w.rollback(mark);
        let current = self.handle_at(index);
        if current != previous {
            if current != UNASSIGNED {
                self.s.release(current);
            }
            if let Some(slot) = self.handles.get_mut(usize::from(index)) {
                *slot = previous;
            }
            self.w.reset_handle(index, previous);
        }
    }
}

/// The handle index a response is written for: the output handle where the ROP makes one, the input otherwise.
fn response_index(rop: &DecodedRop<'_>) -> u8 {
    use RopRequest as R;
    match &rop.request {
        R::Logon(r) => r.output_handle_index,
        R::OpenFolder(r) => r.output_handle_index,
        R::CreateFolder(r) => r.output_handle_index,
        R::OpenMessage(r) => r.output_handle_index,
        R::CreateMessage(r) => r.output_handle_index,
        R::GetHierarchyTable(r) => r.output_handle_index,
        R::GetContentsTable(r) => r.output_handle_index,
        R::GetAttachmentTable(r) => r.output_handle_index,
        R::OpenAttachment(r) => r.output_handle_index,
        R::CreateAttachment(r) => r.output_handle_index,
        R::OpenEmbeddedMessage(r) => r.output_handle_index,
        R::OpenStream(r) => r.output_handle_index,
        R::GetPermissionsTable(r) => r.output_handle_index,
        R::GetRulesTable(r) => r.output_handle_index,
        R::FastTransferDestinationConfigure(r) => r.output_handle_index,
        R::FastTransferSourceCopyMessages(r) => r.output_handle_index,
        R::FastTransferSourceCopyFolder(r) => r.output_handle_index,
        R::FastTransferSourceCopyTo(r) => r.output_handle_index,
        R::FastTransferSourceCopyProperties(r) => r.output_handle_index,
        R::SynchronizationConfigure(r) => r.output_handle_index,
        R::SynchronizationImportMessageChange(r) => r.output_handle_index,
        R::SynchronizationOpenCollector(r) => r.output_handle_index,
        R::SynchronizationGetTransferState(r) => r.output_handle_index,
        R::RegisterNotification(r) => r.output_handle_index,
        R::Stub(id, body) if id.handles() == Some(HandleRole::Output) => {
            body.first().copied().unwrap_or(rop.header.handle_index)
        }
        _ => rop.header.handle_index,
    }
}

fn failure_body(request: &RopRequest<'_>, code: ErrorCode) -> FailureBody {
    use RopRequest as R;
    let dest = match request {
        R::MoveFolder(r) => Some(r.dest_handle_index),
        R::CopyFolder(r) => Some(r.dest_handle_index),
        R::MoveCopyMessages(r) => Some(r.dest_handle_index),
        R::DeleteFolder(_)
        | R::DeleteMessages(_)
        | R::EmptyFolder(_)
        | R::HardDeleteMessages(_)
        | R::HardDeleteMessagesAndSubfolders(_)
        | R::SetReadFlags(_) => None,
        R::FastTransferSourceGetBuffer(_) | R::FastTransferDestinationPutBuffer(_) => {
            return FailureBody::Transfer;
        }
        R::FastTransferDestinationPutBufferExtended(_) => return FailureBody::Zeroed(13),
        R::WriteStream(_) => return FailureBody::Zeroed(2),
        R::ReadStream(_) => return FailureBody::Zeroed(2),
        R::WriteStreamExtended(_) => return FailureBody::Zeroed(4),
        R::CopyProperties(c) if code == ErrorCode::DST_NULL_OBJECT => {
            return FailureBody::NullDestination(u32::from(c.dest_handle_index));
        }
        R::CopyTo(c) if code == ErrorCode::DST_NULL_OBJECT => {
            return FailureBody::NullDestination(u32::from(c.dest_handle_index));
        }
        R::CopyToStream(c) => {
            return if code == ErrorCode::DST_NULL_OBJECT {
                FailureBody::NullDestinationStream(u32::from(c.dest_handle_index))
            } else {
                FailureBody::Zeroed(16)
            };
        }
        R::Stub(id, _) if *id == RopId::WRITE_AND_COMMIT_STREAM => return FailureBody::Zeroed(2),
        _ => return FailureBody::HeaderOnly,
    };
    match dest {
        Some(d) if code == ErrorCode::DST_NULL_OBJECT => FailureBody::NullDestinationPartial {
            dest_handle: u32::from(d),
            partial_completion: false,
        },
        _ => FailureBody::PartialCompletion(false),
    }
}

/// Run one `Execute` body against a session. Never panics on malformed input: every decode problem is an error code in the response.
pub fn execute(j: &Jmap, s: &mut Session, body: &[u8]) -> Outcome {
    let limits = MapiLimits::DEFAULT;
    let req: ExecuteRequest = match parse_execute(body, &limits) {
        Ok(r) => r,
        Err(e) => {
            return match super::body_problem(e) {
                Ok(c) => Outcome::Code(c),
                Err(Ok(st)) => Outcome::Status(st),
                Err(Err(ec)) => error_body(ec),
            };
        }
    };
    let mut out = Vec::with_capacity(4096);
    let mark = begin_execute_response(&mut out);
    let mut scratch = Vec::new();
    let payload = if req.rop_buffer.is_empty() {
        req.rop_buffer
    } else {
        match decode_single_buffer(req.rop_buffer, &mut scratch, limits.decompressed_max) {
            Ok(p) => p,
            Err(e) => {
                return if e.status_code() != StatusCode::OK {
                    Outcome::Status(e.status_code())
                } else {
                    error_body(e.error_code())
                };
            }
        }
    };
    let buffer = match RopBuffer::parse(payload, &limits) {
        Ok(b) => b,
        Err(e) => return error_body(e.error_code()),
    };
    let at_max = req.max_rop_out >= limits.output_budget_max;
    let mut early: Option<Outcome> = None;
    {
        let mut ctx = Ctx {
            j,
            s,
            w: RopWriter::new(&mut out, req.max_rop_out, &buffer.handles),
            handles: buffer.handles.iter().collect(),
            fcache: HashMap::new(),
        };
        let mut logons = ctx.s.logon_kinds();
        let mut rops = buffer.rops();
        let mut answered = false;
        while let Some(decoded) = rops.next_rop(&logons) {
            let rop = match decoded {
                Ok(r) => r,
                Err(e) => {
                    early = Some(error_body(e.error_code()));
                    break;
                }
            };
            let guarded = ctx.w.remaining()
                >= exchange_proto::mapi::rop::BUFFER_TOO_SMALL_LEN + rop.raw_from_here.len();
            if guarded {
                ctx.w.reserve_tail(
                    exchange_proto::mapi::rop::BUFFER_TOO_SMALL_LEN + rops.remaining_len(),
                );
            }
            let index = response_index(&rop);
            let previous = ctx.handle_at(index);
            let wmark = ctx.w.mark();
            tracing::debug!(
                rop = rop.header.id.name().unwrap_or("?"),
                input = rop.header.input_handle,
                "mapi rop"
            );
            let code = match dispatch(&mut ctx, &rop, index) {
                Ok(()) => None,
                Err(RopError::Code(c)) => Some(c),
                Err(RopError::Overflow) => {
                    ctx.undo(wmark, index, previous);
                    ctx.w.reserve_tail(0);
                    if (!answered && at_max)
                        || ctx.w.buffer_too_small(0x8000, rop.raw_from_here).is_err()
                    {
                        early = Some(Outcome::Status(StatusCode::BUFFER_TOO_SMALL));
                    }
                    break;
                }
            };
            if let Some(code) = code {
                // the per-session ROP trace of DESIGN-exchange.md section 13: set RUST_LOG=postmark2jmap=debug (nothing is stored)
                tracing::debug!(
                    rop = rop.header.id.name().unwrap_or("?"),
                    error = code.name().unwrap_or("?"),
                    "mapi rop failed"
                );
                ctx.undo(wmark, index, previous);
                let header = ResponseHeader::new(rop.header.id.response_id(), index, code);
                if ctx
                    .w
                    .failure(header, &failure_body(&rop.request, code))
                    .is_err()
                {
                    if (!answered && at_max)
                        || ctx.w.buffer_too_small(0x8000, rop.raw_from_here).is_err()
                    {
                        early = Some(Outcome::Status(StatusCode::BUFFER_TOO_SMALL));
                    }
                    break;
                }
            }
            ctx.w.reserve_tail(0);
            answered = true;
            if matches!(rop.request, RopRequest::Logon(_) | RopRequest::Release) {
                logons = ctx.s.logon_kinds();
            }
        }
        if early.is_none() {
            ctx.emit_notifications();
        }
        let Ctx { w, .. } = ctx;
        w.finish();
    }
    if let Some(o) = early {
        return o;
    }
    finish_execute_response(&mut out, mark, ErrorCode::SUCCESS);
    Outcome::Body(out)
}

fn error_body(error: ErrorCode) -> Outcome {
    let mut b = Vec::with_capacity(24);
    let mark = begin_execute_response(&mut b);
    finish_execute_response(&mut b, mark, error);
    Outcome::Body(b)
}

/// Route one ROP. Anything not implemented answers its proper code (ecNotSupported, or ecNotImplemented for tier D), never drops the connection.
fn dispatch(ctx: &mut Ctx<'_, '_>, rop: &DecodedRop<'_>, index: u8) -> RopResult {
    use RopRequest as R;
    let _ = OptionsDataResponse;
    match &rop.request {
        R::Release => {
            if let Ok(h) = ctx.input(rop.header.input_handle) {
                let _ = ctx.flush_stream(h);
                ctx.s.release(h);
            }
            Ok(())
        }
        R::Logon(r) => ctx.logon(rop, r),
        R::Stub(id, _) => match *id {
            RopId::OPTIONS_DATA => {
                ctx.input(rop.header.input_handle)?;
                ctx.respond(rop, index, &OptionsDataResponse)
            }
            RopId::SET_SPOOLER | RopId::SET_LOCAL_REPLICA_MIDSET_DELETED => {
                ctx.input(rop.header.input_handle)?;
                ctx.respond_empty(rop, index)
            }
            id if id.tier() == Some(Tier::D) => {
                if id.handles() == Some(HandleRole::Input) {
                    ctx.input(rop.header.input_handle)?;
                }
                Err(RopError::Code(ErrorCode::NOT_IMPLEMENTED))
            }
            _ => Err(RopError::Code(ErrorCode::NOT_SUPPORTED)),
        },
        _ => ctx.dispatch_more(rop, index),
    }
}
