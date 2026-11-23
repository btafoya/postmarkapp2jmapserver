//! SyncFolderHierarchy and SyncFolderItems (DESIGN-exchange.md section 7). The state string is the JMAP state of the data type (`S:<state>`), so the change
//! log is the one source of truth; an unknown or malformed state is `ErrorInvalidSyncStateData` and the client resyncs in full. A first sync is paged
//! (`P:<state>:<position>`) and anchored at the state taken when it began, so what changes meanwhile arrives with the first incremental sync.
//!
//! Two deliberate simplifications, both named in DESIGN section 7: an item that leaves a folder is announced as a delete in every folder of its kind that
//! hears about the change (clients ignore ids they do not hold), and an item that was moved into a folder is announced as an update, not a create.
//! A shared mailbox has no change log for the sharee (the sharing layer refuses `*/changes`), so it is synced by snapshot: the state lists what the
//! client holds, capped at `MAX_SNAPSHOT` items.
//!
//! Ported in behaviour from Stalwart's crates/exchange/src/ews/{folder,item}/sync.rs: SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>, SPDX-License-Identifier: AGPL-3.0-only

use super::{
    Cx, R, Reply, fail,
    folder::{self, Fv, Loc, Node},
    from_jmap,
    ids::{self, Kind},
    item::{fetch_mail, mail_item, needs_rich},
    no_folder, result,
};
use crate::exchange::model::{self, Kind as FK};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use exchange_proto::ews::{
    Operation,
    requests::sync::{SyncFolderHierarchy, SyncFolderItems},
    responses::sync::{
        FolderSyncChange, SyncChange, SyncFolderHierarchyMessage, SyncFolderItemsMessage,
    },
    schema::{BaseShape, ResponseCode},
    types::{
        ids::{EwsIdStr, FolderId, ItemId},
        shape::{FolderShape, ItemShape},
    },
};
use serde_json::{Value, json};
use std::{borrow::Cow, collections::BTreeMap};

/// Items a snapshot state may list; a bigger shared folder is refused rather than sent half.
const MAX_SNAPSHOT: usize = 2000;
/// The largest state string read back.
const MAX_STATE: usize = 256 * 1024;

fn bad_state() -> super::Fail {
    fail(
        ResponseCode::ErrorInvalidSyncStateData,
        "The sync state is not valid.",
    )
}

fn short(s: &str) -> String {
    crate::store::hash(&[s])
        .iter()
        .take(6)
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A snapshot state: what the client holds, as id to digest.
fn snap_decode(state: Option<&str>, owner: u32, scope: &str) -> R<BTreeMap<String, String>> {
    let Some(s) = state.filter(|s| !s.is_empty()) else {
        return Ok(BTreeMap::new());
    };
    if s.len() > MAX_STATE {
        return Err(bad_state());
    }
    let raw = B64.decode(s).map_err(|_| bad_state())?;
    let v: Value = serde_json::from_slice(&raw).map_err(|_| bad_state())?;
    if v["o"].as_u64() != Some(owner as u64) || v["s"].as_str() != Some(scope) {
        return Err(bad_state());
    }
    v["m"].as_object().ok_or_else(bad_state).map(|m| {
        m.iter()
            .filter_map(|(k, d)| Some((k.clone(), d.as_str()?.to_string())))
            .collect()
    })
}

fn snap_encode(owner: u32, scope: &str, m: &BTreeMap<String, String>) -> String {
    B64.encode(json!({"o": owner, "s": scope, "m": m}).to_string())
}

pub(crate) fn folder_hierarchy(cx: &Cx, r: &SyncFolderHierarchy<'_>) -> Reply {
    let full = r.shape.base != BaseShape::IdOnly || !r.shape.additional.is_empty();
    let _: &FolderShape<'_> = &r.shape;
    let out = (|| {
        let loc = match &r.folder {
            Some(t) => folder::resolve_target(cx, t)?,
            None => Loc {
                owner: cx.me,
                node: Node::MsgRoot,
            },
        };
        // the tree is flat: the roots hold everything, a real folder holds nothing
        let all: Vec<Fv> = match loc.node {
            Node::F(_) => vec![],
            _ => folder::folders(cx, loc.owner)?.to_vec(),
        };
        let old = snap_decode(r.state.as_deref(), loc.owner, "h")?;
        let mut new = BTreeMap::new();
        let mut changes = vec![];
        for v in &all {
            let key = folder::fid(loc.owner, &v.f);
            let digest = short(&format!("{}|{:?}|{:?}", v.f.name, v.unread, v.total));
            let l = Loc {
                owner: loc.owner,
                node: Node::F(v.clone()),
            };
            match old.get(&key) {
                None => changes.push(FolderSyncChange::Create(folder::render(
                    cx, &l, full, false,
                )?)),
                Some(d) if *d != digest => changes.push(FolderSyncChange::Update(folder::render(
                    cx, &l, full, false,
                )?)),
                _ => {}
            }
            new.insert(key, digest);
        }
        for k in old.keys().filter(|k| !new.contains_key(*k)) {
            changes.push(FolderSyncChange::Delete(FolderId {
                id: EwsIdStr::Parsed(Cow::Owned(k.clone())),
                change_key: None,
            }));
        }
        Ok(SyncFolderHierarchyMessage {
            state: Cow::Owned(snap_encode(loc.owner, "h", &new)),
            includes_last_folder_in_range: true,
            changes,
        })
    })();
    cx.shape_a(Operation::SyncFolderHierarchy, vec![result(out)])
}

fn ty_of(k: FK) -> (&'static str, &'static str) {
    match k {
        FK::Mail | FK::Notes => ("Email", "e"),
        FK::Contacts => ("ContactCard", "k"),
        FK::Calendar | FK::Tasks => ("CalendarEvent", "v"),
    }
}

/// The member objects of a folder that are among `keys` (those that are in it), rendered.
fn render_some(
    cx: &Cx,
    owner: u32,
    v: &Fv,
    keys: &[String],
    shape: &ItemShape<'_>,
) -> R<Vec<(String, exchange_proto::ews::types::item::Item<'static>)>> {
    let mut out = vec![];
    if keys.is_empty() {
        return Ok(out);
    }
    match v.f.kind {
        FK::Mail | FK::Notes => {
            let rich = needs_rich(shape, true);
            for o in fetch_mail(cx, owner, keys, rich)? {
                if o["mailboxIds"].get(&v.f.id).is_some() {
                    out.push((
                        o["id"].as_str().unwrap_or_default().to_string(),
                        mail_item(cx, owner, &o, shape, rich)?,
                    ));
                }
            }
        }
        _ if owner != cx.me => {}
        FK::Contacts => {
            for o in cx.mine("ContactCard/get", json!({"ids": keys}))?["list"]
                .as_array()
                .into_iter()
                .flatten()
            {
                if o["addressBookIds"].get(&v.f.id).is_some() {
                    out.push((
                        o["id"].as_str().unwrap_or_default().to_string(),
                        super::item::load_item(
                            cx,
                            &ids::encode(
                                owner,
                                Kind::Contact,
                                o["id"].as_str().unwrap_or_default(),
                            ),
                            shape,
                            true,
                        )?,
                    ));
                }
            }
        }
        _ => {
            let (cal, want) = if v.f.kind == FK::Tasks {
                (format!("c{}", &v.f.id[1..]), "Task")
            } else {
                (v.f.id.clone(), "Event")
            };
            for o in cx.mine("CalendarEvent/get", json!({"ids": keys}))?["list"]
                .as_array()
                .into_iter()
                .flatten()
            {
                if o["calendarIds"].get(&cal).is_some()
                    && o["@type"].as_str().unwrap_or("Event") == want
                {
                    out.push((
                        o["id"].as_str().unwrap_or_default().to_string(),
                        super::item::load_item(
                            cx,
                            &ids::encode(owner, Kind::Event, o["id"].as_str().unwrap_or_default()),
                            shape,
                            true,
                        )?,
                    ));
                }
            }
        }
    }
    Ok(out)
}

fn item_ref(owner: u32, kind: Kind, key: &str) -> ItemId<'static> {
    ItemId {
        id: EwsIdStr::Parsed(Cow::Owned(ids::encode(owner, kind, key))),
        change_key: None,
    }
}

pub(crate) fn folder_items(cx: &Cx, r: &SyncFolderItems<'_>) -> Reply {
    let out = (|| {
        let loc = folder::resolve_target(cx, &r.folder).map_err(|_| {
            fail(
                ResponseCode::ErrorSyncFolderNotFound,
                "The folder to synchronize could not be found.",
            )
        })?;
        let Node::F(v) = &loc.node else {
            return Err(fail(
                ResponseCode::ErrorSyncFolderNotFound,
                "The root folder holds no items.",
            ));
        };
        let owner = loc.owner;
        let max = (r.max_changes as usize).clamp(1, 512);
        let (ty, prefix) = ty_of(v.f.kind);
        let item_kind = match v.f.kind {
            FK::Contacts => Kind::Contact,
            FK::Calendar | FK::Tasks => Kind::Event,
            _ => Kind::Email,
        };
        let ignore: Vec<&str> = r.ignore.iter().flatten().map(|i| i.id.as_str()).collect();
        let skip = |key: &str| ignore.contains(&ids::encode(owner, item_kind, key).as_str());
        let scope = format!("{}{}", prefix, v.f.id);

        if owner != cx.me {
            return snapshot_sync(cx, &loc, v, r, max, &scope, &ignore);
        }
        let state = r.state.as_deref().unwrap_or_default();
        // state forms: "" (first sync), "P:<anchor>:<position>:<scope>" (first sync in progress), "S:<state>:<scope>" (incremental)
        let parts: Vec<&str> = state.split(':').collect();
        let mut changes: Vec<SyncChange<'static>> = vec![];
        let (anchor, more_state, last): (String, Option<String>, bool);
        match (parts.as_slice(), state.is_empty()) {
            (_, true) | (["P", _, _, _], _) => {
                let (a, pos) = if state.is_empty() {
                    (cx.acct().state(ty).map_err(|e| from_jmap(&e))?, 0)
                } else {
                    if parts[3] != scope {
                        return Err(bad_state());
                    }
                    (
                        parts[1].to_string(),
                        parts[2].parse::<usize>().map_err(|_| bad_state())?,
                    )
                };
                let members = model::members(&cx.acct(), &v.f).map_err(|e| from_jmap(&e))?;
                let page: Vec<String> = members.iter().skip(pos).take(max).cloned().collect();
                for (key, item) in render_some(cx, owner, v, &page, &r.shape)? {
                    if !skip(&key) {
                        changes.push(SyncChange::Create(item));
                    }
                }
                let next = pos + page.len();
                last = next >= members.len();
                more_state = (!last).then(|| format!("P:{a}:{next}:{scope}"));
                anchor = a;
            }
            (["S", s, sc], false) if *sc == scope => {
                let c = cx
                    .mine(
                        &format!("{ty}/changes"),
                        json!({"sinceState": s, "maxChanges": max}),
                    )
                    .map_err(|e| {
                        if e.0 == ResponseCode::ErrorInvalidSyncStateData {
                            bad_state()
                        } else {
                            e
                        }
                    })?;
                let list = |k: &str| -> Vec<String> {
                    c[k].as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|x| x.as_str().map(String::from))
                        .collect()
                };
                let (created, updated, destroyed) =
                    (list("created"), list("updated"), list("destroyed"));
                let all: Vec<String> = created.iter().chain(&updated).cloned().collect();
                let present = render_some(cx, owner, v, &all, &r.shape)?;
                for (key, item) in present.iter() {
                    if skip(key) {
                        continue;
                    }
                    changes.push(if created.contains(key) {
                        SyncChange::Create(item.clone())
                    } else {
                        SyncChange::Update(item.clone())
                    });
                }
                // updated but no longer in this folder (moved out), and destroyed: gone from here
                for key in updated
                    .iter()
                    .filter(|k| !present.iter().any(|(p, _)| p == *k))
                    .chain(destroyed.iter())
                {
                    changes.push(SyncChange::Delete(item_ref(owner, item_kind, key)));
                }
                last = !c["hasMoreChanges"].as_bool().unwrap_or(false);
                anchor = c["newState"].as_str().unwrap_or(s).to_string();
                more_state = None;
            }
            _ => return Err(bad_state()),
        }
        let state = more_state.unwrap_or_else(|| format!("S:{anchor}:{scope}"));
        Ok(SyncFolderItemsMessage {
            state: Cow::Owned(state),
            includes_last_item_in_range: last,
            changes,
        })
    })();
    cx.shape_a(Operation::SyncFolderItems, vec![result(out)])
}

fn snapshot_sync(
    cx: &Cx,
    loc: &Loc,
    v: &Fv,
    r: &SyncFolderItems<'_>,
    max: usize,
    scope: &str,
    ignore: &[&str],
) -> R<SyncFolderItemsMessage<'static>> {
    if !matches!(v.f.kind, FK::Mail | FK::Notes) {
        return Err(no_folder());
    }
    let owner = loc.owner;
    let old = snap_decode(r.state.as_deref(), owner, scope)?;
    let q = cx.call(
        owner,
        "Email/query",
        json!({"filter": {"inMailbox": v.f.id}, "limit": MAX_SNAPSHOT + 1}),
    )?;
    let keys: Vec<String> = q["ids"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|i| i.as_str().map(String::from))
        .collect();
    if keys.len() > MAX_SNAPSHOT {
        return Err(fail(
            ResponseCode::ErrorResultSetTooBig,
            "The shared folder is too large to synchronize.",
        ));
    }
    let rich = needs_rich(&r.shape, true);
    let got = fetch_mail(cx, owner, &keys, rich)?;
    let mut new = old.clone();
    let mut changes = vec![];
    let mut truncated = false;
    for o in &got {
        let key = o["id"].as_str().unwrap_or_default().to_string();
        let digest = short(&format!("{:?}{:?}", o["keywords"], o["mailboxIds"]));
        if old.get(&key) == Some(&digest)
            || ignore.contains(&ids::encode(owner, Kind::Email, &key).as_str())
        {
            new.insert(key, digest);
            continue;
        }
        if changes.len() >= max {
            truncated = true;
            break;
        }
        let item = mail_item(cx, owner, o, &r.shape, rich)?;
        changes.push(if old.contains_key(&key) {
            SyncChange::Update(item)
        } else {
            SyncChange::Create(item)
        });
        new.insert(key, digest);
    }
    let present: Vec<&str> = got.iter().filter_map(|o| o["id"].as_str()).collect();
    for k in old
        .keys()
        .filter(|k| !present.contains(&k.as_str()))
        .cloned()
        .collect::<Vec<_>>()
    {
        changes.push(SyncChange::Delete(item_ref(owner, Kind::Email, &k)));
        new.remove(&k);
    }
    Ok(SyncFolderItemsMessage {
        state: Cow::Owned(snap_encode(owner, scope, &new)),
        includes_last_item_in_range: !truncated,
        changes,
    })
}
