// SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
// SPDX-License-Identifier: AGPL-3.0-only

//! FolderSync, FolderCreate, FolderUpdate, FolderDelete. The folder list is a view over mailboxes, calendars and address books (model::folders). The
//! device's key and the list it holds (a JSON snapshot) live in `eas_sync` under folder ''.

use super::{Ctx, Out, encode, server_error, state, status_out};
use crate::exchange::model::{self, Acct, Folder, Kind};
use exchange_proto::eas::{
    commands::{
        SyncKeyStr,
        folder::{
            FolderChanges, FolderCreateRequest, FolderCreateResponse, FolderDeleteRequest,
            FolderDeleteResponse, FolderEntry, FolderSyncRequest, FolderSyncResponse,
            FolderUpdateRequest, FolderUpdateResponse,
        },
    },
    http::Command,
    status::{CommonStatus, FolderStatus},
    types::FolderType,
    wbxml::Decoder,
};
use serde_json::{Value, json};
use std::collections::HashMap;

pub struct Entry {
    pub f: Folder,
    pub parent: String,
}

/// EAS folder type of a folder (MS-ASCMD 2.2.3.170.3).
pub fn folder_type(f: &Folder) -> FolderType {
    match (f.kind, f.role.as_deref()) {
        (Kind::Mail, Some("inbox")) => FolderType::INBOX,
        (Kind::Mail, Some("drafts")) => FolderType::DRAFTS,
        (Kind::Mail, Some("trash")) => FolderType::DELETED_ITEMS,
        (Kind::Mail, Some("sent")) => FolderType::SENT_ITEMS,
        (Kind::Mail, _) => FolderType::USER_MAIL,
        (Kind::Notes, _) => FolderType::NOTES,
        (Kind::Calendar, _) if f.default => FolderType::CALENDAR,
        (Kind::Calendar, _) => FolderType::USER_CALENDAR,
        (Kind::Contacts, _) if f.default => FolderType::CONTACTS,
        (Kind::Contacts, _) => FolderType::USER_CONTACTS,
        (Kind::Tasks, _) => FolderType::TASKS,
    }
}

/// All folders with their parent ids ("0" at the top); parents come before their children.
pub fn listing(a: &Acct) -> Result<Vec<Entry>, String> {
    let all = model::folders(a)?;
    let boxes = a.call(
        "Mailbox/get",
        json!({"ids": null, "properties": ["id", "parentId"]}),
    )?;
    let parents: HashMap<String, String> = boxes["list"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|m| {
            Some((
                m["id"].as_str()?.to_string(),
                m["parentId"].as_str().unwrap_or("0").to_string(),
            ))
        })
        .collect();
    let depth = |id: &str| {
        let (mut d, mut cur) = (0, id.to_string());
        while let Some(p) = parents.get(&cur).filter(|p| p.as_str() != "0") {
            d += 1;
            cur = p.clone();
            if d > 32 {
                break;
            }
        }
        d
    };
    let mut out: Vec<Entry> = all
        .into_iter()
        .map(|f| {
            let parent = if f.kind == Kind::Mail || f.kind == Kind::Notes {
                parents.get(&f.id).cloned().unwrap_or_else(|| "0".into())
            } else {
                "0".into()
            };
            Entry { f, parent }
        })
        .collect();
    out.sort_by_key(|e| depth(&e.f.id));
    Ok(out)
}

pub fn find(a: &Acct, id: &str) -> Result<Option<Folder>, String> {
    Ok(model::folders(a)?.into_iter().find(|f| f.id == id))
}

type Snap = Vec<(String, String, String, u8)>;

fn snap_of(l: &[Entry]) -> Snap {
    l.iter()
        .map(|e| {
            (
                e.f.id.clone(),
                e.parent.clone(),
                e.f.name.clone(),
                folder_type(&e.f).0,
            )
        })
        .collect()
}

fn load_snap(s: &str) -> Snap {
    serde_json::from_str(s).unwrap_or_default()
}

/// The device's row for the folder list, and its key as the client sent it; None when the key is not the current one.
fn checked(c: &Ctx, key: &SyncKeyStr) -> Result<Option<(i64, Snap)>, String> {
    let row = state::row(c.store(), c.r.acct, &c.r.device, "").map_err(|e| e.to_string())?;
    Ok(match (row, key.as_str().parse::<i64>()) {
        (Some(r), Ok(k)) if k == r.key && k > 0 => Some((r.key, load_snap(&r.state))),
        _ => None,
    })
}

fn save(c: &Ctx, key: i64, snap: &Snap) -> Result<(), String> {
    state::put_row(
        c.store(),
        c.r.acct,
        &c.r.device,
        "",
        key,
        &serde_json::to_string(snap).unwrap_or_default(),
        0,
    )
    .map_err(|e| e.to_string())
}

pub fn run(c: &Ctx, dec: Option<Decoder>) -> Out {
    let cmd = c.r.cmd;
    let Some(mut d) = dec else {
        return status_out(cmd, CommonStatus::INVALID_XML.into());
    };
    let v = c.r.version;
    macro_rules! parse {
        ($t:ty) => {
            match <$t>::parse(&mut d, v) {
                Ok(r) => r,
                Err(e) => return status_out(cmd, e.status(cmd)),
            }
        };
    }
    let res = match cmd {
        Command::FolderSync => sync(c, parse!(FolderSyncRequest)),
        Command::FolderCreate => create(c, parse!(FolderCreateRequest)),
        Command::FolderUpdate => update(c, parse!(FolderUpdateRequest)),
        _ => delete(c, parse!(FolderDeleteRequest)),
    };
    res.unwrap_or_else(|e| server_error(cmd, e))
}

fn sync(c: &Ctx, q: FolderSyncRequest) -> Result<Out, String> {
    let a = &c.a;
    let initial = q.sync_key.is_initial();
    let prev = if initial {
        Snap::new()
    } else {
        match checked(c, &q.sync_key)? {
            Some((_, s)) => s,
            None => {
                return Ok(encode(c.r.version, |e| {
                    FolderSyncResponse {
                        status: FolderStatus::INVALID_SYNC_KEY,
                        sync_key: None,
                        changes: None,
                    }
                    .encode(e)
                }));
            }
        }
    };
    if initial {
        // An Exchange client has asked for folders: this is when the Notes folder comes into being (decided: folders appear when a client asks).
        model::ensure_notes(a)?;
    }
    let now = snap_of(&listing(a)?);
    let key = if initial {
        1
    } else {
        q.sync_key.as_str().parse::<i64>().unwrap_or(0) + 1
    };
    save(c, key, &now)?;
    let before: HashMap<&str, &(String, String, String, u8)> =
        prev.iter().map(|s| (s.0.as_str(), s)).collect();
    let after: HashMap<&str, &(String, String, String, u8)> =
        now.iter().map(|s| (s.0.as_str(), s)).collect();
    fn entry(s: &(String, String, String, u8)) -> FolderEntry<'_> {
        FolderEntry {
            server_id: &s.0,
            parent_id: &s.1,
            display_name: &s.2,
            folder_type: FolderType(s.3),
        }
    }
    let mut ch = FolderChanges::default();
    for s in &now {
        match before.get(s.0.as_str()) {
            None => ch.adds.push(entry(s)),
            Some(old) if *old != s => ch.updates.push(entry(s)),
            _ => {}
        }
    }
    for s in &prev {
        if !after.contains_key(s.0.as_str()) {
            ch.deletes.push(&s.0);
        }
    }
    let ks = key.to_string();
    Ok(encode(c.r.version, |e| {
        FolderSyncResponse {
            status: FolderStatus::SUCCESS,
            sync_key: Some(&ks),
            changes: Some(ch),
        }
        .encode(e)
    }))
}

fn create(c: &Ctx, q: FolderCreateRequest) -> Result<Out, String> {
    let fail = |s: FolderStatus, key: Option<&str>| {
        encode(c.r.version, |e| {
            FolderCreateResponse {
                status: s,
                sync_key: key,
                server_id: None,
            }
            .encode(e)
        })
    };
    let Some((key, mut snap)) = checked(c, &q.sync_key)? else {
        return Ok(fail(FolderStatus::INVALID_SYNC_KEY, None));
    };
    let a = &c.a;
    let name = q.display_name.to_string();
    let parent = (q.parent_id.as_ref() != "0").then(|| q.parent_id.to_string());
    let ty = q.folder_type;
    let all = listing(a)?;
    if let Some(p) = &parent {
        if !all
            .iter()
            .any(|e| &e.f.id == p && matches!(e.f.kind, Kind::Mail | Kind::Notes))
        {
            return Ok(fail(FolderStatus::PARENT_NOT_FOUND, None));
        }
    }
    let new_id = match ty {
        FolderType::GENERIC | FolderType::USER_MAIL => {
            let mut o = json!({"name": name});
            if let Some(p) = &parent {
                o["parentId"] = json!(p);
            }
            created(a.call("Mailbox/set", json!({"create": {"n": o}}))?, "n")
        }
        FolderType::USER_CALENDAR if parent.is_none() => created(
            a.call("Calendar/set", json!({"create": {"n": {"name": name}}}))?,
            "n",
        ),
        FolderType::USER_CONTACTS if parent.is_none() => created(
            a.call("AddressBook/set", json!({"create": {"n": {"name": name}}}))?,
            "n",
        ),
        FolderType::NOTES | FolderType::USER_NOTES => {
            if all.iter().any(|e| e.f.kind == Kind::Notes) {
                return Ok(fail(FolderStatus::ALREADY_EXISTS, None));
            }
            Some(model::ensure_notes(a)?)
        }
        _ => return Ok(fail(FolderStatus::SERVER_ERROR, None)),
    };
    let Some(id) = new_id else {
        return Ok(fail(FolderStatus::SERVER_ERROR, None));
    };
    let f = find(a, &id)?.ok_or("created folder not found")?;
    snap.push((
        id.clone(),
        parent.unwrap_or_else(|| "0".into()),
        f.name.clone(),
        folder_type(&f).0,
    ));
    save(c, key + 1, &snap)?;
    let ks = (key + 1).to_string();
    Ok(encode(c.r.version, |e| {
        FolderCreateResponse {
            status: FolderStatus::SUCCESS,
            sync_key: Some(&ks),
            server_id: Some(&id),
        }
        .encode(e)
    }))
}

fn created(r: Value, cid: &str) -> Option<String> {
    r["created"][cid]["id"].as_str().map(String::from)
}

fn update(c: &Ctx, q: FolderUpdateRequest) -> Result<Out, String> {
    let fail = |s: FolderStatus| {
        encode(c.r.version, |e| {
            FolderUpdateResponse {
                status: s,
                sync_key: None,
            }
            .encode(e)
        })
    };
    let Some((key, mut snap)) = checked(c, &q.sync_key)? else {
        return Ok(fail(FolderStatus::INVALID_SYNC_KEY));
    };
    let a = &c.a;
    let Some(f) = find(a, &q.server_id)? else {
        return Ok(fail(FolderStatus::NOT_FOUND));
    };
    if f.role.is_some() || f.kind == Kind::Tasks || f.kind == Kind::Notes {
        return Ok(fail(FolderStatus::SPECIAL_FOLDER));
    }
    let parent = (q.parent_id.as_ref() != "0").then(|| q.parent_id.to_string());
    let (ty, patch) = match f.kind {
        Kind::Mail => (
            "Mailbox",
            json!({"name": q.display_name, "parentId": parent}),
        ),
        Kind::Calendar => ("Calendar", json!({"name": q.display_name})),
        _ => ("AddressBook", json!({"name": q.display_name})),
    };
    if f.kind != Kind::Mail && parent.is_some() {
        return Ok(fail(FolderStatus::PARENT_NOT_FOUND));
    }
    let r = a.call(
        &format!("{ty}/set"),
        json!({"update": {f.id.clone(): patch}}),
    )?;
    if r["notUpdated"].get(&f.id).is_some() {
        return Ok(fail(FolderStatus::SERVER_ERROR));
    }
    for s in snap.iter_mut().filter(|s| s.0 == f.id) {
        s.1 = parent.clone().unwrap_or_else(|| "0".into());
        s.2 = q.display_name.to_string();
    }
    save(c, key + 1, &snap)?;
    let ks = (key + 1).to_string();
    Ok(encode(c.r.version, |e| {
        FolderUpdateResponse {
            status: FolderStatus::SUCCESS,
            sync_key: Some(&ks),
        }
        .encode(e)
    }))
}

fn delete(c: &Ctx, q: FolderDeleteRequest) -> Result<Out, String> {
    let fail = |s: FolderStatus| {
        encode(c.r.version, |e| {
            FolderDeleteResponse {
                status: s,
                sync_key: None,
            }
            .encode(e)
        })
    };
    let Some((key, mut snap)) = checked(c, &q.sync_key)? else {
        return Ok(fail(FolderStatus::INVALID_SYNC_KEY));
    };
    let a = &c.a;
    let Some(f) = find(a, &q.server_id)? else {
        return Ok(fail(FolderStatus::NOT_FOUND));
    };
    if f.role.is_some() || f.default || matches!(f.kind, Kind::Tasks | Kind::Notes) {
        return Ok(fail(FolderStatus::SPECIAL_FOLDER));
    }
    let ty = match f.kind {
        Kind::Mail => "Mailbox",
        Kind::Calendar => "Calendar",
        _ => "AddressBook",
    };
    let mut args = json!({"destroy": [f.id]});
    if f.kind == Kind::Mail {
        args["onDestroyRemoveEmails"] = json!(true);
    }
    let r = a.call(&format!("{ty}/set"), args)?;
    if r["notDestroyed"].get(&f.id).is_some() {
        return Ok(fail(FolderStatus::SERVER_ERROR));
    }
    snap.retain(|s| s.0 != f.id);
    save(c, key + 1, &snap)?;
    let ks = (key + 1).to_string();
    Ok(encode(c.r.version, |e| {
        FolderDeleteResponse {
            status: FolderStatus::SUCCESS,
            sync_key: Some(&ks),
        }
        .encode(e)
    }))
}
