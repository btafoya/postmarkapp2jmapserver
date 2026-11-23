//! Subscribe, GetEvents, GetStreamingEvents, Unsubscribe (pull and streaming only; push is a known gap). Subscriptions live in memory (decided: lost on a
//! restart, clients resubscribe) and are bounded: in total, per account, and by a lifetime of 30 minutes like `jmap_events`. What happened is read from the
//! JMAP change log: a subscription remembers the JMAP state of each data type at its last delivery and asks `*/changes` since then.
//!
//! The registry is a process-wide table keyed by the store it belongs to (the `Jmap` struct is not ours to extend). A subscription answers only to the account
//! that made it; another account's id is "not found".
//!
//! Ported in behaviour from Stalwart's crates/exchange/src/ews/notify/: SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>, SPDX-License-Identifier: AGPL-3.0-only

use super::{
    Cx, Fail, R, Reply, fail,
    folder::{self, Node},
    ids::{self, Kind},
    item::{fetch_mail, utc},
    result,
};
use crate::{
    jmap::Jmap,
    store::{Store, now},
};
use axum::{
    body::Body,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use exchange_proto::ews::{
    MessageResult, Operation, ServerVersionInfo, Status,
    envelope::{EnvelopeWriter, XmlDecl},
    requests::notification::{GetEvents, GetStreamingEvents, Subscribe, Unsubscribe},
    responses::{
        folder::EmptyMessage,
        notification::{
            Event, EventObject, GetEventsMessage, GetStreamingEventsMessage, Notification,
            ObjectEvent, SubscribeMessage,
        },
    },
    schema::{ConnectionStatus, NotificationEventType as NT, ResponseCode},
    types::{
        ids::{EwsIdStr, FolderId, ItemId, SubscriptionId, Watermark},
        subscription::{EventTypes, SubscriptionFolders, SubscriptionRequest},
    },
};
use serde_json::{Value, json};
use std::{
    borrow::Cow,
    collections::HashMap,
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};

#[cfg(not(test))]
pub(super) const MAX_TOTAL: usize = 2000;
#[cfg(test)]
pub(super) const MAX_TOTAL: usize = 6;
#[cfg(not(test))]
pub(super) const MAX_PER_ACCOUNT: usize = 20;
#[cfg(test)]
pub(super) const MAX_PER_ACCOUNT: usize = 3;
pub(super) const MAX_STREAMS_PER_ACCOUNT: usize = 5;
const MAX_STREAMS: usize = 500;
const MAX_FOLDERS: usize = 100;
/// A subscription idles out after this long without a GetEvents; a stream is closed after it.
pub(crate) const LIFETIME: Duration = Duration::from_secs(30 * 60);
#[cfg(not(test))]
const HEARTBEAT: Duration = Duration::from_secs(45);
#[cfg(test)]
const HEARTBEAT: Duration = Duration::from_millis(150);
const TYPES: [&str; 5] = [
    "Email",
    "Mailbox",
    "CalendarEvent",
    "ContactCard",
    "Calendar",
];

#[derive(Clone)]
struct Sub {
    acct: u32,
    streaming: bool,
    /// None: every folder.
    folders: Option<Vec<String>>,
    events: EventTypes,
    states: HashMap<&'static str, String>,
    wm: String,
    expires: Instant,
}

#[derive(Default)]
struct Registry {
    subs: HashMap<String, Sub>,
    streams: HashMap<u32, usize>,
}

fn reg_ref(store: &Store) -> &'static Mutex<Registry> {
    static R: OnceLock<Mutex<HashMap<usize, &'static Mutex<Registry>>>> = OnceLock::new();
    let key = store as *const Store as usize;
    let mut m = R
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    // ponytail: one small leaked registry per store (one in production; tests make many)
    *m.entry(key).or_insert_with(|| Box::leak(Box::default()))
}

fn registry(store: &Store) -> std::sync::MutexGuard<'static, Registry> {
    reg_ref(store).lock().unwrap_or_else(|e| e.into_inner())
}

/// Test hooks: age every subscription past its lifetime; the furthest expiry still ahead.
#[cfg(test)]
pub(super) fn expire_all(store: &Store) {
    for s in registry(store).subs.values_mut() {
        s.expires = Instant::now() - Duration::from_secs(1);
    }
}

#[cfg(test)]
pub(super) fn latest_expiry(store: &Store) -> Option<Instant> {
    registry(store).subs.values().map(|s| s.expires).max()
}

fn token() -> R<String> {
    crate::store::random_hex(16)
        .map_err(|e| fail(ResponseCode::ErrorInternalServerError, e.to_string()))
}

fn not_found() -> Fail {
    fail(
        ResponseCode::ErrorSubscriptionNotFound,
        "The subscription was not found.",
    )
}

fn states_now(store: &Store, acct: u32) -> HashMap<&'static str, String> {
    let all = crate::jmap_events::states(store, acct);
    TYPES
        .iter()
        .filter_map(|t| all.get(t).map(|s| (*t, s.clone())))
        .collect()
}

pub(crate) fn subscribe(cx: &Cx, r: &Subscribe<'_>) -> Reply {
    let out = (|| {
        let (folders, events, timeout, streaming) = match &r.subscription {
            SubscriptionRequest::Pull {
                folders,
                events,
                timeout,
                ..
            } => (
                folders,
                *events,
                Duration::from_secs(*timeout as u64 * 60).min(LIFETIME),
                false,
            ),
            SubscriptionRequest::Streaming { folders, events } => {
                (folders, *events, LIFETIME, true)
            }
            SubscriptionRequest::Push { .. } => {
                return Err(fail(
                    ResponseCode::ErrorInvalidSubscriptionRequest,
                    "Push subscriptions are not supported; use a pull or streaming subscription.",
                ));
            }
        };
        let folders = match folders {
            SubscriptionFolders::All => None,
            SubscriptionFolders::Some(list) => {
                if list.len() > MAX_FOLDERS {
                    return Err(fail(
                        ResponseCode::ErrorInvalidSubscriptionRequest,
                        "Too many folders.",
                    ));
                }
                let mut keys = vec![];
                for f in list {
                    let loc = folder::resolve(cx, f)?;
                    // a subscription follows my own mailbox only: a shared mailbox has no change feed for the sharee
                    match loc.node {
                        Node::F(v) if loc.owner == cx.me => keys.push(v.f.id),
                        Node::MsgRoot | Node::Root if loc.owner == cx.me => {
                            return Ok(register(cx, None, events, timeout, streaming)?);
                        }
                        _ => {
                            return Err(fail(
                                ResponseCode::ErrorSubscriptionDelegateAccessNotSupported,
                                "Only folders of your own mailbox can be watched.",
                            ));
                        }
                    }
                }
                Some(keys)
            }
        };
        register(cx, folders, events, timeout, streaming)
    })();
    cx.shape_a(Operation::Subscribe, vec![result(out)])
}

fn register(
    cx: &Cx,
    folders: Option<Vec<String>>,
    events: EventTypes,
    timeout: Duration,
    streaming: bool,
) -> R<SubscribeMessage<'static>> {
    let mut reg = registry(cx.store());
    let t = Instant::now();
    reg.subs.retain(|_, s| s.expires > t);
    if reg.subs.len() >= MAX_TOTAL
        || reg.subs.values().filter(|s| s.acct == cx.me).count() >= MAX_PER_ACCOUNT
    {
        return Err(fail(
            ResponseCode::ErrorExceededSubscriptionCount,
            "Too many subscriptions are open.",
        ));
    }
    let id = token()?;
    let wm = token()?;
    reg.subs.insert(
        id.clone(),
        Sub {
            acct: cx.me,
            streaming,
            folders,
            events,
            states: states_now(cx.store(), cx.me),
            wm: wm.clone(),
            expires: t + timeout,
        },
    );
    Ok(SubscribeMessage {
        subscription_id: SubscriptionId(Cow::Owned(id)),
        watermark: (!streaming).then(|| Watermark(Cow::Owned(wm))),
    })
}

pub(crate) fn unsubscribe(cx: &Cx, r: &Unsubscribe<'_>) -> Reply {
    let mut reg = registry(cx.store());
    let id = r.subscription_id.0.as_ref();
    let out = match reg.subs.get(id) {
        Some(s) if s.acct == cx.me => {
            reg.subs.remove(id);
            Ok(EmptyMessage)
        }
        _ => Err(not_found()),
    };
    drop(reg);
    cx.shape_a(Operation::Unsubscribe, vec![result(out)])
}

fn folder_id(owner: u32, kind: Kind, key: &str) -> FolderId<'static> {
    FolderId {
        id: EwsIdStr::Parsed(Cow::Owned(ids::encode(owner, kind, key))),
        change_key: None,
    }
}

fn item_ref(owner: u32, kind: Kind, key: &str) -> ItemId<'static> {
    ItemId {
        id: EwsIdStr::Parsed(Cow::Owned(ids::encode(owner, kind, key))),
        change_key: None,
    }
}

fn parent_of(v: &Value, k: &str) -> Option<String> {
    let mut keys: Vec<&String> = v[k].as_object()?.keys().collect();
    keys.sort();
    keys.first().map(|s| s.to_string())
}

/// What happened since the subscription's recorded states, as wire events; advances the recorded states.
fn events_since(cx: &Cx, sub: &mut Sub, wm: &str) -> R<(Vec<Event<'static>>, bool)> {
    let owner = cx.me;
    let mut out = vec![];
    let mut more = false;
    let stamp = utc(now());
    let wmk = || Some(Watermark(Cow::Owned(wm.to_string())));
    let inbox = folder::folders(cx, owner)?
        .iter()
        .find(|f| f.f.role.as_deref() == Some("inbox"))
        .map(|f| f.f.id.clone())
        .unwrap_or_default();
    let watching = |parent: &str| {
        sub.folders
            .as_ref()
            .is_none_or(|f| f.iter().any(|x| x == parent))
    };
    let wants = |t: NT| sub.events.contains(t);
    let mut new_states = sub.states.clone();
    for ty in TYPES {
        let Some(since) = sub.states.get(ty).cloned() else {
            continue;
        };
        let c = match cx.mine(
            &format!("{ty}/changes"),
            json!({"sinceState": since, "maxChanges": 100}),
        ) {
            Ok(c) => c,
            // the log no longer reaches back that far: start over from now and say so
            Err(Fail(ResponseCode::ErrorInvalidSyncStateData, _)) => {
                if let Some(s) = states_now(cx.store(), owner).get(ty) {
                    new_states.insert(ty, s.clone());
                }
                continue;
            }
            Err(e) => return Err(e),
        };
        if let Some(s) = c["newState"].as_str() {
            new_states.insert(ty, s.to_string());
        }
        more |= c["hasMoreChanges"].as_bool().unwrap_or(false);
        let list = |k: &str| -> Vec<String> {
            c[k].as_array()
                .into_iter()
                .flatten()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        };
        let (created, updated, destroyed) = (list("created"), list("updated"), list("destroyed"));
        let obj = |kind: Kind, key: &str, parent: &str| ObjectEvent {
            watermark: wmk(),
            timestamp: stamp,
            object: EventObject::Item(item_ref(owner, kind, key)),
            parent_folder_id: folder_id(owner, Kind::Mailbox, parent),
        };
        match ty {
            "Email" => {
                let ids: Vec<String> = created.iter().chain(&updated).cloned().collect();
                let got = fetch_mail(cx, owner, &ids, false)?;
                for o in &got {
                    let key = o["id"].as_str().unwrap_or_default();
                    let Some(parent) = parent_of(o, "mailboxIds") else {
                        continue;
                    };
                    if !watching(&parent) {
                        continue;
                    }
                    let is_new = created.iter().any(|c| c == key);
                    if is_new && wants(NT::NewMailEvent) {
                        out.push(Event::NewMail(obj(Kind::Email, key, &parent)));
                    }
                    if is_new && wants(NT::CreatedEvent) {
                        out.push(Event::Created(obj(Kind::Email, key, &parent)));
                    }
                    if !is_new && wants(NT::ModifiedEvent) {
                        out.push(Event::Modified {
                            event: obj(Kind::Email, key, &parent),
                            unread_count: None,
                        });
                    }
                }
                // a destroyed message no longer names its folder (DESIGN section 7): announced under the Inbox, or the first folder watched
                let under = sub
                    .folders
                    .as_ref()
                    .and_then(|f| f.first().cloned())
                    .unwrap_or(inbox.clone());
                if wants(NT::DeletedEvent) {
                    out.extend(
                        destroyed
                            .iter()
                            .map(|k| Event::Deleted(obj(Kind::Email, k, &under))),
                    );
                }
            }
            "Mailbox" | "Calendar" => {
                let kind = if ty == "Mailbox" {
                    Kind::Mailbox
                } else {
                    Kind::Calendar
                };
                let fobj = |key: &str| ObjectEvent {
                    watermark: wmk(),
                    timestamp: stamp,
                    object: EventObject::Folder(folder_id(owner, kind, key)),
                    parent_folder_id: folder_id(owner, Kind::Root, "msgroot"),
                };
                if wants(NT::CreatedEvent) {
                    out.extend(created.iter().map(|k| Event::Created(fobj(k))));
                }
                if wants(NT::ModifiedEvent) {
                    // counts change with every message: only folders that are watched
                    out.extend(
                        updated
                            .iter()
                            .filter(|k| watching(k))
                            .map(|k| Event::Modified {
                                event: fobj(k),
                                unread_count: None,
                            }),
                    );
                }
                if wants(NT::DeletedEvent) {
                    out.extend(destroyed.iter().map(|k| Event::Deleted(fobj(k))));
                }
            }
            _ => {
                let (method, prop, ik) = if ty == "CalendarEvent" {
                    ("CalendarEvent/get", "calendarIds", Kind::Event)
                } else {
                    ("ContactCard/get", "addressBookIds", Kind::Contact)
                };
                let ids: Vec<String> = created.iter().chain(&updated).cloned().collect();
                let got = if ids.is_empty() {
                    json!({"list": []})
                } else {
                    cx.mine(method, json!({"ids": ids, "properties": [prop, "@type"]}))?
                };
                let fk = if ik == Kind::Contact {
                    Kind::Book
                } else {
                    Kind::Calendar
                };
                for o in got["list"].as_array().into_iter().flatten() {
                    let key = o["id"].as_str().unwrap_or_default();
                    let Some(parent) = parent_of(o, prop) else {
                        continue;
                    };
                    if !watching(&parent) {
                        continue;
                    }
                    let ev = ObjectEvent {
                        watermark: wmk(),
                        timestamp: stamp,
                        object: EventObject::Item(item_ref(owner, ik, key)),
                        parent_folder_id: folder_id(owner, fk, &parent),
                    };
                    if created.iter().any(|c| c == key) && wants(NT::CreatedEvent) {
                        out.push(Event::Created(ev));
                    } else if updated.iter().any(|c| c == key) && wants(NT::ModifiedEvent) {
                        out.push(Event::Modified {
                            event: ev,
                            unread_count: None,
                        });
                    }
                }
                if wants(NT::DeletedEvent) {
                    let parent = sub
                        .folders
                        .as_ref()
                        .and_then(|f| f.first().cloned())
                        .unwrap_or_default();
                    out.extend(destroyed.iter().map(|k| {
                        Event::Deleted(ObjectEvent {
                            watermark: wmk(),
                            timestamp: stamp,
                            object: EventObject::Item(item_ref(owner, ik, k)),
                            parent_folder_id: folder_id(owner, fk, &parent),
                        })
                    }));
                }
                if wants(NT::FreeBusyChangedEvent)
                    && ik == Kind::Event
                    && !(created.is_empty() && updated.is_empty() && destroyed.is_empty())
                {
                    out.push(Event::FreeBusyChanged(ObjectEvent {
                        watermark: wmk(),
                        timestamp: stamp,
                        object: EventObject::Item(item_ref(owner, ik, "0")),
                        parent_folder_id: folder_id(owner, Kind::Calendar, "c0"),
                    }));
                }
            }
        }
    }
    sub.states = new_states;
    Ok((out, more))
}

pub(crate) fn get_events(cx: &Cx, r: &GetEvents<'_>) -> Reply {
    let out = (|| {
        let id = r.subscription_id.0.to_string();
        let mut sub = {
            let mut reg = registry(cx.store());
            let t = Instant::now();
            reg.subs.retain(|_, s| s.expires > t);
            match reg.subs.get(&id) {
                Some(s) if s.acct == cx.me && !s.streaming => s.clone(),
                _ => return Err(not_found()),
            }
        };
        if sub.wm != r.watermark.0.as_ref() {
            return Err(fail(
                ResponseCode::ErrorInvalidWatermark,
                "The watermark is not the one this subscription last handed out.",
            ));
        }
        let previous = sub.wm.clone();
        let new_wm = token()?;
        let (mut events, more) = events_since(cx, &mut sub, &new_wm)?;
        if events.is_empty() {
            events.push(Event::Status {
                watermark: Some(Watermark(Cow::Owned(new_wm.clone()))),
            });
        }
        sub.wm = new_wm;
        sub.expires = Instant::now() + LIFETIME;
        if let Some(s) = registry(cx.store()).subs.get_mut(&id) {
            *s = sub;
        }
        Ok(GetEventsMessage {
            notification: Some(Notification {
                subscription_id: SubscriptionId(Cow::Owned(id)),
                previous_watermark: Some(Watermark(Cow::Owned(previous))),
                more_events: Some(more),
                events,
            }),
        })
    })();
    cx.shape_a(Operation::GetEvents, vec![result(out)])
}

/// What a streaming request needs once it is validated: the subscriptions to follow and for how long.
pub(crate) struct StreamJob {
    ids: Vec<String>,
    timeout: Duration,
    ver: ServerVersionInfo,
    millis: bool,
}

pub(crate) fn get_streaming_events(cx: &Cx, r: &GetStreamingEvents<'_>) -> Reply {
    let ids: Vec<String> = r.subscription_ids.iter().map(|s| s.0.to_string()).collect();
    {
        let mut reg = registry(cx.store());
        let t = Instant::now();
        reg.subs.retain(|_, s| s.expires > t);
        // every id must be mine and a streaming one; otherwise none of it is revealed
        if ids.is_empty()
            || ids.iter().any(|i| {
                !reg.subs
                    .get(i)
                    .is_some_and(|s| s.acct == cx.me && s.streaming)
            })
        {
            drop(reg);
            let bad: Vec<_> = ids
                .iter()
                .map(|i| SubscriptionId(Cow::Owned(i.clone())))
                .collect();
            return cx.shape_a(
                Operation::GetStreamingEvents,
                vec![MessageResult {
                    status: Status::error(
                        ResponseCode::ErrorInvalidSubscription,
                        "Subscription is invalid.",
                    ),
                    body: Some(GetStreamingEventsMessage {
                        error_subscription_ids: bad,
                        ..Default::default()
                    }),
                }],
            );
        }
        if reg.streams.get(&cx.me).copied().unwrap_or(0) >= MAX_STREAMS_PER_ACCOUNT
            || reg.streams.values().sum::<usize>() >= MAX_STREAMS
        {
            drop(reg);
            return cx.op_error(
                Operation::GetStreamingEvents,
                &Status::error(
                    ResponseCode::ErrorExceededConnectionCount,
                    "Too many streaming connections are open.",
                ),
            );
        }
    }
    let timeout = Duration::from_secs(r.connection_timeout as u64 * 60).min(LIFETIME);
    Reply::Stream(StreamJob {
        ids,
        timeout,
        ver: cx.ver,
        millis: cx.millis,
    })
}

/// Holds one stream slot for the account until the response is dropped.
struct Slot(&'static Mutex<Registry>, u32);

impl Slot {
    fn take(store: &Store, acct: u32) -> Option<Slot> {
        let m = reg_ref(store);
        let mut reg = m.lock().unwrap_or_else(|e| e.into_inner());
        if reg.streams.get(&acct).copied().unwrap_or(0) >= MAX_STREAMS_PER_ACCOUNT
            || reg.streams.values().sum::<usize>() >= MAX_STREAMS
        {
            return None;
        }
        *reg.streams.entry(acct).or_default() += 1;
        drop(reg);
        Some(Slot(m, acct))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut g = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = g.streams.get_mut(&self.1) {
            *n -= 1;
            if *n == 0 {
                g.streams.remove(&self.1);
            }
        }
    }
}

fn chunk(
    ver: &ServerVersionInfo,
    millis: bool,
    first: bool,
    msg: &MessageResult<'_, GetStreamingEventsMessage<'_>>,
) -> Vec<u8> {
    let mut out = Vec::new();
    let mut e = EnvelopeWriter::begin_stream(
        &mut out,
        ver,
        if first { XmlDecl::Emit } else { XmlDecl::Omit },
    );
    e.set_millis(millis);
    let mut m = e.shape_a(Operation::GetStreamingEvents);
    m.message(msg);
    m.finish();
    out
}

fn ok_message(
    notifications: Vec<Notification<'static>>,
    status: ConnectionStatus,
) -> MessageResult<'static, GetStreamingEventsMessage<'static>> {
    MessageResult {
        status: Status::SUCCESS,
        body: Some(GetStreamingEventsMessage {
            notifications,
            error_subscription_ids: vec![],
            connection_status: Some(status),
        }),
    }
}

struct StreamState {
    j: Jmap,
    me: u32,
    job: StreamJob,
    rx: tokio::sync::broadcast::Receiver<u32>,
    deadline: tokio::time::Instant,
    first: bool,
    done: bool,
    _slot: Slot,
}

pub(crate) fn stream_response(j: Jmap, me: u32, job: StreamJob) -> Response {
    let Some(slot) = Slot::take(&j.store, me) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let state = StreamState {
        rx: j.store.subscribe(),
        deadline: tokio::time::Instant::now() + job.timeout,
        j,
        me,
        job,
        first: true,
        done: false,
        _slot: slot,
    };
    let body = futures_util::stream::unfold(state, |mut s| async move {
        if s.done {
            return None;
        }
        // the first chunk says the connection is open; later ones carry events or a heartbeat, the last says Closed
        let msg = if s.first {
            ok_message(vec![], ConnectionStatus::Ok)
        } else {
            let wake = tokio::time::Instant::now() + HEARTBEAT;
            let until = wake.min(s.deadline);
            let mut changed = false;
            loop {
                match tokio::time::timeout_at(until, s.rx.recv()).await {
                    Ok(Ok(a)) if a == s.me => {
                        changed = true;
                        break;
                    }
                    Ok(Ok(_)) => continue,
                    Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => {
                        changed = true;
                        break;
                    }
                    Ok(Err(_)) => break,
                    Err(_) => break,
                }
            }
            let enabled =
                s.j.store
                    .account_row(s.me)
                    .ok()
                    .flatten()
                    .is_some_and(|r| r.enabled);
            if !enabled || tokio::time::Instant::now() >= s.deadline {
                s.done = true;
                ok_message(vec![], ConnectionStatus::Closed)
            } else if changed {
                let (j, me, ids, ver, millis) = (
                    s.j.clone(),
                    s.me,
                    s.job.ids.clone(),
                    s.job.ver,
                    s.job.millis,
                );
                let notes =
                    tokio::task::spawn_blocking(move || stream_events(&j, me, &ids, ver, millis))
                        .await
                        .unwrap_or_default();
                ok_message(notes, ConnectionStatus::Ok)
            } else {
                ok_message(vec![], ConnectionStatus::Ok)
            }
        };
        let bytes = chunk(&s.job.ver, s.job.millis, s.first, &msg);
        s.first = false;
        Some((
            Ok::<_, std::convert::Infallible>(axum::body::Bytes::from(bytes)),
            s,
        ))
    });
    let mut r = Response::new(Body::from_stream(body));
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("text/xml; charset=utf-8"),
    );
    r.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    r
}

fn stream_events(
    j: &Jmap,
    me: u32,
    ids: &[String],
    ver: ServerVersionInfo,
    millis: bool,
) -> Vec<Notification<'static>> {
    let cx = Cx::new(j, me, ver, millis);
    let mut out = vec![];
    for id in ids {
        let Some(mut sub) = registry(&j.store).subs.get(id).cloned() else {
            continue;
        };
        let wm = token().unwrap_or_default();
        let Ok((events, more)) = events_since(&cx, &mut sub, &wm) else {
            continue;
        };
        let previous = std::mem::replace(&mut sub.wm, wm);
        if let Some(s) = registry(&j.store).subs.get_mut(id) {
            s.states = sub.states.clone();
            s.wm = sub.wm.clone();
        }
        if !events.is_empty() {
            out.push(Notification {
                subscription_id: SubscriptionId(Cow::Owned(id.clone())),
                previous_watermark: Some(Watermark(Cow::Owned(previous))),
                more_events: Some(more),
                events,
            });
        }
    }
    out
}
