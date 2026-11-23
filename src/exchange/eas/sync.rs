// SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
// SPDX-License-Identifier: AGPL-3.0-only

//! Sync and GetItemEstimate. Per (device, folder) there is a key and a JMAP watermark (`eas_sync`) and the set of ids the device holds (`eas_view`):
//! the server's changes are `members - view` (adds), `view - members` (deletes) and the ids JMAP reports changed since the watermark that are in both
//! (changes). The key advances on every answered request; the watermark moves only once everything pending has been sent, so a window never loses a change.

use super::{
    Ctx, Eas, Out, Req, Slot, encode, items,
    items::{Item, Opts},
    server_error, state, status_out,
};
use crate::{
    exchange::{
        gate,
        model::{self, Folder},
    },
    jmap::blocking,
};
use axum::http::HeaderMap;
use exchange_proto::eas::{
    commands::{
        SyncKeyStr,
        get_item_estimate::{EstimateResult, GetItemEstimateRequest, GetItemEstimateResponse},
        sync::{
            ClientCommand, ServerCommand, SyncBody, SyncCollection, SyncItemResponse, SyncRequest,
            SyncResponse, SyncResponseBody, SyncResponseCollection, SyncWait,
        },
    },
    http::Command,
    status::{CommonStatus, GetItemEstimateStatus, HttpOutcome, SyncStatus},
    types::Class,
    wbxml::Decoder,
};
use std::collections::HashSet;
use tokio::sync::broadcast::error::RecvError;

const DEFAULT_WINDOW: u32 = 100;
const SECONDS_PER_MINUTE: u32 = 60;
/// A stored response is kept for a repeated request only up to this size (a bigger one is answered with status 3 on a repeat).
const MAX_REPLAY: usize = 4 << 20;

// ---------------------------------------------------------------- the diff

pub struct Diff {
    pub adds: Vec<String>,
    pub changes: Vec<String>,
    pub deletes: Vec<String>,
    /// The watermark to move to once all of this has been sent.
    pub state: String,
}

impl Diff {
    pub fn is_empty(&self) -> bool {
        self.adds.is_empty() && self.changes.is_empty() && self.deletes.is_empty()
    }
}

pub enum Computed {
    Diff(Diff),
    /// The watermark is not one JMAP can calculate from: the device must resync.
    Resync,
}

/// What differs between the folder now and what the device holds. `skip` are ids the device itself just wrote (not echoed back).
pub fn diff(
    c: &Ctx,
    f: &Folder,
    since: &str,
    view: &HashSet<String>,
    filter: u8,
    skip: &HashSet<String>,
) -> Result<Computed, String> {
    let ty = items::jmap_type(f.kind);
    let state = c.a.state(ty)?;
    let m = items::members(c, f, filter)?;
    let mset: HashSet<&String> = m.iter().collect();
    let mut changed: HashSet<String> = HashSet::new();
    let mut cur = since.to_string();
    for _ in 0..200 {
        match c.a.changes(ty, &cur) {
            Ok(ch) => {
                changed.extend(ch.created);
                changed.extend(ch.updated);
                cur = ch.state;
                if !ch.more {
                    break;
                }
            }
            Err(e) if e.starts_with("cannotCalculateChanges") => return Ok(Computed::Resync),
            Err(e) => return Err(e),
        }
    }
    let adds = m.iter().filter(|i| !view.contains(*i)).cloned().collect();
    let mut deletes: Vec<String> = view.iter().filter(|i| !mset.contains(i)).cloned().collect();
    deletes.sort();
    let mut changes: Vec<String> = changed
        .into_iter()
        .filter(|i| view.contains(i) && mset.contains(i) && !skip.contains(i))
        .collect();
    changes.sort();
    Ok(Computed::Diff(Diff {
        adds,
        changes,
        deletes,
        state,
    }))
}

// ---------------------------------------------------------------- response model

enum Resp {
    Add {
        client_id: String,
        server_id: Option<String>,
        status: SyncStatus,
    },
    Change {
        server_id: String,
        status: SyncStatus,
    },
    Delete {
        server_id: String,
        status: SyncStatus,
    },
    Fetch {
        server_id: String,
        status: SyncStatus,
        item: Option<Item>,
    },
}

enum Cmd {
    Add(String, Item),
    Change(String, Item),
    Delete(String),
    SoftDelete(String),
}

struct Out1 {
    key: String,
    id: String,
    class: Class,
    status: SyncStatus,
    responses: Vec<Resp>,
    cmds: Vec<Cmd>,
    more: bool,
}

impl Out1 {
    fn quiet(&self) -> bool {
        self.status == SyncStatus::SUCCESS
            && self.responses.is_empty()
            && self.cmds.is_empty()
            && !self.more
    }
}

fn encode_all(c: &Ctx, top: Option<SyncStatus>, limit: Option<u32>, colls: &[Out1]) -> Vec<u8> {
    let own = items::own_addresses(c);
    let v = c.r.version;
    fn data<'a>(
        i: &'a Item,
        own: &[String],
        v: exchange_proto::eas::tokens::ProtocolVersion,
    ) -> Option<exchange_proto::eas::commands::appdata::ApplicationData<'a>> {
        i.data(own, v)
    }
    let data = |i| data(i, &own, v);
    let mut out: Vec<SyncResponseCollection> = Vec::new();
    for o in colls {
        let responses = o
            .responses
            .iter()
            .map(|r| match r {
                Resp::Add {
                    client_id,
                    server_id,
                    status,
                } => SyncItemResponse::Add {
                    class: Some(o.class),
                    client_id,
                    server_id: server_id.as_deref(),
                    status: *status,
                    data: None,
                },
                Resp::Change { server_id, status } => SyncItemResponse::Change {
                    server_id,
                    instance_id: None,
                    status: *status,
                },
                Resp::Delete { server_id, status } => SyncItemResponse::Delete {
                    server_id,
                    instance_id: None,
                    status: *status,
                },
                Resp::Fetch {
                    server_id,
                    status,
                    item,
                } => SyncItemResponse::Fetch {
                    server_id: Some(server_id),
                    status: *status,
                    data: item.as_ref().and_then(data),
                },
            })
            .collect();
        let commands = o
            .cmds
            .iter()
            .filter_map(|m| {
                Some(match m {
                    Cmd::Add(id, i) => ServerCommand::Add {
                        server_id: id,
                        data: data(i)?,
                    },
                    Cmd::Change(id, i) => ServerCommand::Change {
                        server_id: id,
                        data: data(i)?,
                    },
                    Cmd::Delete(id) => ServerCommand::Delete { server_id: id },
                    Cmd::SoftDelete(id) => ServerCommand::SoftDelete { server_id: id },
                })
            })
            .collect();
        out.push(SyncResponseCollection {
            sync_key: &o.key,
            collection_id: &o.id,
            status: o.status,
            responses,
            more_available: o.more,
            commands,
        });
    }
    let body = match limit {
        Some(l) => SyncResponseBody::Limit(l),
        None => SyncResponseBody::Collections(out),
    };
    let resp = SyncResponse { status: top, body };
    match encode(v, |e| resp.encode(e)) {
        Out::Wbxml(b) => b,
        _ => Vec::new(),
    }
}

// ---------------------------------------------------------------- one collection

struct Budget {
    items: usize,
    bytes: usize,
}

fn window(coll: &SyncCollection, body: &SyncBody, max: u32) -> usize {
    coll.window_size
        .or(body.window_size)
        .unwrap_or(DEFAULT_WINDOW)
        .clamp(1, max) as usize
}

fn cost(i: &Item) -> usize {
    match i {
        Item::Mail(e) => {
            e.body
                .as_ref()
                .and_then(|b| b.data.as_ref())
                .map_or(0, |d| d.as_bytes().len())
                + 2048
        }
        _ => 4096,
    }
}

enum CollOut {
    Done(Out1),
    /// The whole answer is just this status (hierarchy changed, protocol error).
    Global(SyncStatus),
}

fn sync_collection(
    c: &Ctx,
    coll: &SyncCollection,
    body: &SyncBody,
    all: &[Folder],
    budget: &mut Budget,
) -> Result<CollOut, String> {
    let (store, acct, dev) = (c.store(), c.r.acct, c.r.device.as_str());
    let Some(id) = coll.collection_id.as_deref() else {
        return Ok(CollOut::Global(SyncStatus::PROTOCOL_ERROR));
    };
    if coll.protocol_error.is_some() {
        return Ok(CollOut::Global(SyncStatus::PROTOCOL_ERROR));
    }
    let Some(f) = all.iter().find(|f| f.id == id) else {
        return Ok(CollOut::Global(SyncStatus::FOLDER_HIERARCHY_CHANGED));
    };
    let class = items::class_of(f.kind);
    let mut out = Out1 {
        key: String::new(),
        id: id.into(),
        class,
        status: SyncStatus::SUCCESS,
        responses: vec![],
        cmds: vec![],
        more: false,
    };
    let o = Opts::from_collection(coll);
    let ty = items::jmap_type(f.kind);
    let sent = coll.sync_key.as_str();

    if coll.sync_key.is_initial() {
        // A fresh start: nothing is held, the watermark is now, and the items follow on the next request.
        state::drop_folder(store, acct, dev, id).map_err(|e| e.to_string())?;
        state::put_row(store, acct, dev, id, 1, &c.a.state(ty)?, o.filter)
            .map_err(|e| e.to_string())?;
        out.key = "1".into();
        return Ok(CollOut::Done(out));
    }
    let row = state::row(store, acct, dev, id).map_err(|e| e.to_string())?;
    let Some(row) = row.filter(|r| sent.parse::<i64>() == Ok(r.key)) else {
        // Unknown or stale key: forget the folder, the device starts over (status 3).
        state::drop_folder(store, acct, dev, id).map_err(|e| e.to_string())?;
        out.status = SyncStatus::INVALID_SYNC_KEY;
        out.key = "0".into();
        return Ok(CollOut::Done(out));
    };
    let mut view = state::view(store, acct, dev, id).map_err(|e| e.to_string())?;
    let mut touched: HashSet<String> = HashSet::new();

    // What the server changed since the watermark, for conflicts with the client's own changes.
    let server_changed = |c: &Ctx| -> HashSet<String> {
        let mut s = HashSet::new();
        if let Ok(ch) = c.a.changes(ty, &row.state) {
            s.extend(ch.created);
            s.extend(ch.updated);
        }
        s
    };
    let needs_conflicts = !o.client_wins
        && coll.commands.iter().any(|m| {
            matches!(
                m,
                ClientCommand::Change { .. } | ClientCommand::Delete { .. }
            )
        });
    let conflicts = if needs_conflicts {
        server_changed(c)
    } else {
        HashSet::new()
    };
    let mut added: Vec<String> = Vec::new();
    let mut removed: Vec<String> = Vec::new();
    for cmd in &coll.commands {
        match cmd {
            ClientCommand::Add {
                client_id, data, ..
            } => match items::add(c, f, data, &o) {
                Ok(sid) => {
                    added.push(sid.clone());
                    touched.insert(sid.clone());
                    out.responses.push(Resp::Add {
                        client_id: client_id.to_string(),
                        server_id: Some(sid),
                        status: SyncStatus::SUCCESS,
                    });
                }
                Err(status) => out.responses.push(Resp::Add {
                    client_id: client_id.to_string(),
                    server_id: None,
                    status,
                }),
            },
            ClientCommand::Change {
                server_id, data, ..
            } => {
                let sid = server_id.to_string();
                let status = if !items::id_fits(f.kind, &sid) || !view.contains(&sid) {
                    SyncStatus::OBJECT_NOT_FOUND
                } else if conflicts.contains(&sid) {
                    SyncStatus::CONFLICT
                } else {
                    match items::change(c, f, &sid, data, &o) {
                        Ok(()) => SyncStatus::SUCCESS,
                        Err(s) => s,
                    }
                };
                if status == SyncStatus::SUCCESS {
                    touched.insert(sid.clone());
                }
                out.responses.push(Resp::Change {
                    server_id: sid,
                    status,
                });
            }
            ClientCommand::Delete { server_id, .. } => {
                let sid = server_id.to_string();
                let status = if !items::id_fits(f.kind, &sid) || !view.contains(&sid) {
                    SyncStatus::OBJECT_NOT_FOUND
                } else if conflicts.contains(&sid) {
                    SyncStatus::CONFLICT
                } else {
                    match items::delete(c, f, &sid, &o) {
                        Ok(()) => SyncStatus::SUCCESS,
                        Err(s) => s,
                    }
                };
                if status == SyncStatus::SUCCESS {
                    removed.push(sid.clone());
                }
                out.responses.push(Resp::Delete {
                    server_id: sid,
                    status,
                });
            }
            ClientCommand::Fetch { server_id } => {
                let sid = server_id.to_string();
                let found = items::id_fits(f.kind, &sid) && view.contains(&sid);
                let item = if found {
                    items::load(c, f, std::slice::from_ref(&sid), &o)?
                        .into_iter()
                        .next()
                        .map(|x| x.1)
                } else {
                    None
                };
                let status = if item.is_some() {
                    SyncStatus::SUCCESS
                } else {
                    SyncStatus::OBJECT_NOT_FOUND
                };
                out.responses.push(Resp::Fetch {
                    server_id: sid,
                    status,
                    item,
                });
            }
        }
    }
    state::view_add(store, acct, dev, id, &added).map_err(|e| e.to_string())?;
    view.extend(added);
    state::view_remove(store, acct, dev, id, &removed).map_err(|e| e.to_string())?;
    for r in &removed {
        view.remove(r);
    }

    // The server's changes.
    let mut new_state = row.state.clone();
    if coll.get_changes != Some(false) {
        let d = match diff(c, f, &row.state, &view, o.filter, &touched)? {
            Computed::Resync => {
                state::drop_folder(store, acct, dev, id).map_err(|e| e.to_string())?;
                out.status = SyncStatus::INVALID_SYNC_KEY;
                out.key = "0".into();
                return Ok(CollOut::Done(out));
            }
            Computed::Diff(d) => d,
        };
        let take = window(coll, body, c.lim.max_window).min(budget.items);
        let (mut dels, mut chs, mut ads) = (d.deletes, d.changes, d.adds);
        let total = dels.len() + chs.len() + ads.len();
        // Deletes first (they cost nothing), then changes, then adds, up to the window.
        dels.truncate(take);
        chs.truncate(take.saturating_sub(dels.len()));
        ads.truncate(take.saturating_sub(dels.len() + chs.len()));
        out.more = total > dels.len() + chs.len() + ads.len();
        let ids: Vec<String> = chs.iter().chain(ads.iter()).cloned().collect();
        let loaded = items::load(c, f, &ids, &o)?;
        let mut handled: Vec<String> = Vec::new();
        let mut sent_dels = Vec::new();
        // A mail that left a filtered folder only by aging out is a soft delete: the device may drop it but it is not gone.
        let still: HashSet<String> =
            if f.kind == model::Kind::Mail && o.filter != 0 && !dels.is_empty() {
                let r = c.a.call(
                    "Email/get",
                    serde_json::json!({"ids": dels, "properties": ["mailboxIds"]}),
                )?;
                r["list"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|m| m["mailboxIds"][&f.id].as_bool() == Some(true))
                    .filter_map(|m| m["id"].as_str().map(String::from))
                    .collect()
            } else {
                HashSet::new()
            };
        for dl in &dels {
            out.cmds.push(if still.contains(dl) {
                Cmd::SoftDelete(dl.clone())
            } else {
                Cmd::Delete(dl.clone())
            });
            sent_dels.push(dl.clone());
        }
        let mut by_id: std::collections::HashMap<String, Item> = loaded.into_iter().collect();
        let mut used = 0usize;
        for i in &chs {
            if let Some(item) = by_id.remove(i) {
                out.cmds.push(Cmd::Change(i.clone(), item));
            }
        }
        for i in &ads {
            // An item that cannot be rendered is counted as held (not sent) so it is not retried forever.
            handled.push(i.clone());
            if let Some(item) = by_id.remove(i) {
                used += cost(&item);
                out.cmds.push(Cmd::Add(i.clone(), item));
                if used > budget.bytes {
                    // The byte budget is spent: the rest follows in the next request.
                    out.more = true;
                    break;
                }
            }
        }
        budget.items = budget.items.saturating_sub(out.cmds.len());
        budget.bytes = budget.bytes.saturating_sub(used);
        state::view_remove(store, acct, dev, id, &sent_dels).map_err(|e| e.to_string())?;
        // Only the adds that were really handled enter the view (the loop above can stop early).
        state::view_add(store, acct, dev, id, &handled).map_err(|e| e.to_string())?;
        if !out.more {
            new_state = d.state;
        }
    }
    let key = row.key + 1;
    state::put_row(store, acct, dev, id, key, &new_state, o.filter).map_err(|e| e.to_string())?;
    out.key = key.to_string();
    Ok(CollOut::Done(out))
}

// ---------------------------------------------------------------- the command

fn limit_reply(c: &Ctx, n: u32) -> Out {
    Out::Wbxml(encode_all(
        c,
        Some(SyncStatus::INVALID_WAIT_OR_HEARTBEAT),
        Some(n),
        &[],
    ))
}

fn status_reply(c: &Ctx, s: SyncStatus) -> Out {
    Out::Wbxml(encode_all(c, Some(s), None, &[]))
}

/// The wait in seconds the request asks for, or the reply to send when it is out of range.
fn heartbeat(c: &Ctx, w: Option<SyncWait>) -> Result<u32, Out> {
    let (lo, hi) = (c.lim.min_heartbeat, c.lim.max_heartbeat);
    match w {
        None => Ok(0),
        Some(SyncWait::Both) => Err(status_reply(c, SyncStatus::PROTOCOL_ERROR)),
        Some(SyncWait::Minutes(m)) => {
            let max = (hi / SECONDS_PER_MINUTE).max(1);
            match m {
                0 => Err(limit_reply(c, 1)),
                m if m > max => Err(limit_reply(c, max)),
                m => Ok(m * SECONDS_PER_MINUTE),
            }
        }
        Some(SyncWait::HeartbeatSeconds(s)) if s < lo => Err(limit_reply(c, lo)),
        Some(SyncWait::HeartbeatSeconds(s)) if s > hi => Err(limit_reply(c, hi)),
        Some(SyncWait::HeartbeatSeconds(s)) => Ok(s),
    }
}

fn parse_body<'a>(c: &Ctx, d: &mut Decoder<'a>) -> Result<SyncBody<'a>, Out> {
    match SyncRequest::parse(d, c.r.version) {
        Ok(SyncRequest::Full(b)) => Ok(b),
        Ok(SyncRequest::Empty) => Err(status_reply(c, SyncStatus::INCOMPLETE_REQUEST)),
        Err(e) => Err(status_out(Command::Sync, e.status(Command::Sync))),
    }
}

/// A request signature: the folder and key pairs it carried. Keys only grow, so the same signature twice is a repeat.
fn signature(b: &SyncBody) -> String {
    let mut v: Vec<String> = b
        .collections
        .iter()
        .map(|c| {
            format!(
                "{}={}",
                c.collection_id.as_deref().unwrap_or(""),
                c.sync_key.as_str()
            )
        })
        .collect();
    v.sort();
    v.join(",")
}

enum Pass {
    Answer(Out),
    /// Nothing to report yet (only for requests that asked to wait).
    Nothing,
}

/// One evaluation of the request. With `peek` set nothing is written: it only says whether an answer is due.
fn pass(c: &Ctx, peek: bool) -> Pass {
    let mut d = match c.r.decoder(c.lim) {
        Ok(Some(d)) => d,
        Ok(None) => return Pass::Answer(status_reply(c, SyncStatus::INCOMPLETE_REQUEST)),
        Err(o) => return Pass::Answer(o),
    };
    let body = match parse_body(c, &mut d) {
        Ok(b) => b,
        Err(o) => return Pass::Answer(o),
    };
    let wait = match heartbeat(c, body.wait) {
        Ok(w) => w,
        Err(o) => return Pass::Answer(o),
    };
    let all = match model::folders(&c.a) {
        Ok(f) => f,
        Err(e) => return Pass::Answer(server_error(Command::Sync, e)),
    };
    let (store, acct, dev) = (c.store(), c.r.acct, c.r.device.as_str());
    let mut seen = HashSet::new();
    for coll in &body.collections {
        match coll.collection_id.as_deref() {
            Some(id) if !seen.insert(id) && coll.protocol_error.is_none() => {
                return Pass::Answer(status_reply(c, SyncStatus::PROTOCOL_ERROR));
            }
            None => return Pass::Answer(status_reply(c, SyncStatus::PROTOCOL_ERROR)),
            _ => {}
        }
    }
    if body.collections.is_empty() {
        return Pass::Answer(status_reply(c, SyncStatus::PROTOCOL_ERROR));
    }
    if body.collections.len() > exchange_proto::eas::commands::MAX_PING_FOLDERS as usize {
        return Pass::Answer(status_reply(c, SyncStatus::TOO_MANY_COLLECTIONS));
    }
    let sig = signature(&body);

    // A repeat of a request whose answer was lost: the stored answer, byte for byte.
    let repeat = body.collections.iter().all(|cl| {
        !cl.sync_key.is_initial()
            && cl.collection_id.as_deref().is_some_and(|id| {
                matches!((state::row(store, acct, dev, id), cl.sync_key.as_str().parse::<i64>()), (Ok(Some(r)), Ok(k)) if r.key == k + 1)
            })
    });
    if repeat && !peek {
        if let Ok(Some(b)) = state::replay(store, acct, dev, &sig) {
            return Pass::Answer(Out::Wbxml(b));
        }
    }

    if wait > 0 && body.collections.iter().all(|cl| cl.commands.is_empty()) {
        // Is anything pending? Only then does the request get its answer now.
        let mut due = false;
        for cl in &body.collections {
            let (Some(id), Some(f)) = (
                cl.collection_id.as_deref(),
                cl.collection_id
                    .as_deref()
                    .and_then(|i| all.iter().find(|f| f.id == i)),
            ) else {
                due = true;
                break;
            };
            let o = Opts::from_collection(cl);
            let row = state::row(store, acct, dev, id).ok().flatten();
            let Some(row) = row.filter(|r| cl.sync_key.as_str().parse::<i64>() == Ok(r.key)) else {
                due = true;
                break;
            };
            if cl.get_changes == Some(false) {
                continue;
            }
            let view = state::view(store, acct, dev, id).unwrap_or_default();
            match diff(
                c,
                f,
                &row.state,
                &view,
                o.filter.max(row.filter),
                &HashSet::new(),
            ) {
                Ok(Computed::Diff(d)) if d.is_empty() => {}
                _ => {
                    due = true;
                    break;
                }
            }
        }
        if !due {
            return Pass::Nothing;
        }
    }
    if peek {
        return Pass::Answer(Out::Empty);
    }

    let mut budget = Budget {
        items: c.lim.max_window as usize,
        bytes: c.lim.max_response / 2,
    };
    if let Some(w) = body.window_size {
        budget.items = w.clamp(1, c.lim.max_window) as usize;
    }
    let mut colls = Vec::new();
    for cl in &body.collections {
        match sync_collection(c, cl, &body, &all, &mut budget) {
            Ok(CollOut::Done(o)) => colls.push(o),
            Ok(CollOut::Global(s)) => return Pass::Answer(status_reply(c, s)),
            Err(e) => return Pass::Answer(server_error(Command::Sync, e)),
        }
    }
    if wait > 0 && colls.iter().all(Out1::quiet) {
        return Pass::Nothing;
    }
    let bytes = encode_all(c, None, None, &colls);
    if !sig.contains("=0") && bytes.len() <= MAX_REPLAY {
        let _ = state::put_replay(store, acct, dev, &sig, &bytes);
    }
    Pass::Answer(Out::Wbxml(bytes))
}

/// What a request's long poll waits for: the account's changes, a revoked credential, or its heartbeat.
pub async fn run(st: &Eas, req: Req, headers: HeaderMap) -> Out {
    // The heartbeat is read once here (the request is parsed again inside each pass).
    let wait = {
        let lim = st.lim.clone();
        let r = req.clone();
        let j = st.j.clone();
        blocking(move || {
            let c = Ctx::new(&j, &r, &lim);
            match c.r.decoder(&lim) {
                Ok(Some(mut d)) => match SyncRequest::parse(&mut d, r.version) {
                    Ok(SyncRequest::Full(b)) => heartbeat(&c, b.wait).map_err(Some),
                    _ => Ok(0),
                },
                _ => Ok(0),
            }
        })
        .await
    };
    let wait = match wait {
        Ok(w) => w,
        Err(Some(o)) => return o,
        Err(None) => 0,
    };
    let eval = |peek: bool| {
        let (j, r, l) = (st.j.clone(), req.clone(), st.lim.clone());
        async move {
            blocking(move || {
                let c = Ctx::new(&j, &r, &l);
                pass(&c, peek)
            })
            .await
        }
    };
    match eval(false).await {
        Pass::Answer(o) => return o,
        Pass::Nothing if wait == 0 => return Out::Empty,
        Pass::Nothing => {}
    }
    let Some(_slot) = Slot::take(&st.held, req.acct, &st.lim) else {
        return Out::Http(HttpOutcome::ServiceUnavailable {
            retry_after: Some(30),
        });
    };
    let mut rx = st.j.store.subscribe();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(u64::from(wait));
    let mut next_check = tokio::time::Instant::now() + st.lim.recheck;
    loop {
        let until = deadline.min(next_check);
        match tokio::time::timeout_at(until, rx.recv()).await {
            Ok(Ok(a)) if a == req.acct => {}
            Ok(Ok(_)) => continue,
            Ok(Err(RecvError::Lagged(_))) => {}
            Ok(Err(RecvError::Closed)) => return Out::Empty,
            Err(_) => {}
        }
        let now = tokio::time::Instant::now();
        if now >= next_check {
            next_check = now + st.lim.recheck;
            let (j, h) = (st.j.clone(), headers.clone());
            if blocking(move || gate(&j, &h)).await.is_err() {
                // The app password is gone or the account was disabled: end the poll.
                return Out::Http(HttpOutcome::Unauthorized);
            }
        }
        if now >= deadline {
            return Out::Empty;
        }
        // Something changed in the account: is it something this request waits for? (peek writes nothing)
        if let Pass::Answer(_) = eval(true).await {
            return match eval(false).await {
                Pass::Answer(o) => o,
                Pass::Nothing => Out::Empty,
            };
        }
    }
}

// ---------------------------------------------------------------- GetItemEstimate

pub fn estimate(c: &Ctx, dec: Option<Decoder>) -> Out {
    let Some(mut d) = dec else {
        return status_out(Command::GetItemEstimate, CommonStatus::INVALID_XML.into());
    };
    let q = match GetItemEstimateRequest::parse(&mut d, c.r.version) {
        Ok(q) => q,
        Err(e) => return status_out(Command::GetItemEstimate, e.status(Command::GetItemEstimate)),
    };
    let all = match model::folders(&c.a) {
        Ok(f) => f,
        Err(e) => return server_error(Command::GetItemEstimate, e),
    };
    let ids: Vec<(String, Option<GetItemEstimateStatus>, Option<u32>)> = q
        .collections
        .iter()
        .map(|cl| {
            let id = cl.collection_id.to_string();
            let Some(f) = all.iter().find(|f| f.id == id) else {
                return (id, Some(GetItemEstimateStatus::INVALID_COLLECTION), None);
            };
            let key = cl.sync_key.as_ref().map_or("0", SyncKeyStr::as_str);
            if key == "0" {
                return (id, Some(GetItemEstimateStatus::NOT_PRIMED), None);
            }
            let row = state::row(c.store(), c.r.acct, &c.r.device, &id)
                .ok()
                .flatten();
            let Some(row) = row.filter(|r| key.parse::<i64>() == Ok(r.key)) else {
                return (id, Some(GetItemEstimateStatus::INVALID_SYNC_KEY), None);
            };
            let o = cl
                .options
                .first()
                .map(|o| Opts::from_options(o, None, true))
                .unwrap_or_default();
            let view = state::view(c.store(), c.r.acct, &c.r.device, &id).unwrap_or_default();
            match diff(c, f, &row.state, &view, o.filter, &HashSet::new()) {
                Ok(Computed::Diff(d)) => (
                    id,
                    None,
                    Some((d.adds.len() + d.changes.len() + d.deletes.len()) as u32),
                ),
                _ => (id, Some(GetItemEstimateStatus::INVALID_SYNC_KEY), None),
            }
        })
        .collect();
    let responses = ids
        .iter()
        .map(|(id, s, n)| EstimateResult {
            status: s.unwrap_or(GetItemEstimateStatus::SUCCESS),
            collection_id: Some(id),
            estimate: *n,
        })
        .collect();
    encode(c.r.version, |e| {
        GetItemEstimateResponse {
            status: None,
            responses,
        }
        .encode(e)
    })
}

/// True when a folder has anything for a device to fetch: used by Ping.
pub fn pending(c: &Ctx, folder: &str) -> Result<Option<bool>, String> {
    let all = model::folders(&c.a)?;
    let Some(f) = all.iter().find(|f| f.id == folder) else {
        return Ok(None);
    };
    let (store, acct, dev) = (c.store(), c.r.acct, c.r.device.as_str());
    let Some(row) = state::row(store, acct, dev, folder).map_err(|e| e.to_string())? else {
        return Ok(Some(false));
    };
    let view = state::view(store, acct, dev, folder).map_err(|e| e.to_string())?;
    Ok(Some(
        match diff(c, f, &row.state, &view, row.filter, &HashSet::new())? {
            Computed::Diff(d) => !d.is_empty(),
            Computed::Resync => true,
        },
    ))
}
