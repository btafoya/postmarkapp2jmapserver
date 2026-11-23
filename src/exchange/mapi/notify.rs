// SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
//
// SPDX-License-Identifier: AGPL-3.0-only

//! Notifications: a client registers (RopRegisterNotification) and learns of changes in the Execute that follows a NotificationWait wake-up (the long poll in
//! `mapi.rs` wakes on the store's change broadcast). A change is found by comparing the JMAP state of the data type with what the registration last saw, and asking
//! `Email/changes` what moved. ponytail: the mailbox of a registered account only (a shared mailbox is polled by the client's normal syncs), and a deletion is
//! reported against the registered folder, or the Inbox, because the change log does not keep a deleted item's folder.

use super::{
    emsmdb::{Ctx, Obj},
    ids::Oid,
    mbox::{Fi, Mb},
};
use exchange_proto::mapi::notify::{NotificationData, ObjectNotification};
use serde_json::json;

const NEW_MAIL: u16 = 0x0002;
const CREATED: u16 = 0x0004;
const DELETED: u16 = 0x0008;
const MODIFIED: u16 = 0x0010;
/// Notifications one Execute may carry; the rest wait for the next one.
const MAX_PER_EXECUTE: usize = 200;

enum Ev {
    New(Oid, Oid),
    Created(Oid, Oid),
    Deleted(Oid, Oid),
    Modified(Oid, Oid),
    Folder(Oid),
}

impl Ctx<'_, '_> {
    pub fn emit_notifications(&mut self) {
        let me = self.me();
        let regs: Vec<(u32, u16, Option<Oid>, bool, u8, Vec<(String, String)>)> = self
            .s
            .objs
            .iter()
            .filter_map(|(h, o)| match o {
                Obj::Notify(r) => Some((
                    *h,
                    r.types,
                    r.folder,
                    r.whole_store,
                    r.logon_id,
                    r.seen.clone(),
                )),
                _ => None,
            })
            .collect();
        for (h, types, folder, whole, logon_id, seen) in regs {
            let now = self.watch_states(me);
            if now == seen {
                continue;
            }
            let events = self.changes_since(&seen, &now);
            let mut sent = 0;
            for ev in events {
                let (kind, fid, mid) = match &ev {
                    Ev::New(f, m) => (NEW_MAIL, f, m),
                    Ev::Created(f, m) => (CREATED, f, m),
                    Ev::Deleted(f, m) => (DELETED, f, m),
                    Ev::Modified(f, m) => (MODIFIED, f, m),
                    Ev::Folder(f) => (MODIFIED, f, f),
                };
                if types & kind == 0 || (!whole && folder.is_some_and(|f| f != *fid)) {
                    continue;
                }
                if sent >= MAX_PER_EXECUTE {
                    break;
                }
                let (f, m) = (fid.to_eid(me), mid.to_eid(me));
                let obj = ObjectNotification {
                    fid: f,
                    mid: Some(m),
                    parent: Some(f),
                    search_folder: false,
                    tags: None,
                    total: None,
                    unread: None,
                };
                let data = match ev {
                    Ev::Folder(_) => {
                        NotificationData::ObjectModified(ObjectNotification { mid: None, ..obj })
                    }
                    Ev::New(..) => NotificationData::NewMail {
                        fid: f,
                        mid: m,
                        flags: 0,
                        unicode: true,
                        class: "IPM.Note",
                    },
                    Ev::Created(..) => NotificationData::ObjectCreated(obj),
                    Ev::Deleted(..) => NotificationData::ObjectDeleted(obj),
                    Ev::Modified(..) => {
                        NotificationData::ObjectModified(ObjectNotification { tags: None, ..obj })
                    }
                };
                if self.w.notify(h, logon_id, &data).is_err() {
                    return;
                }
                sent += 1;
            }
            if let Some(Obj::Notify(r)) = self.s.objs.get_mut(&h) {
                r.seen = now;
            }
        }
    }

    fn changes_since(&mut self, seen: &[(String, String)], now: &[(String, String)]) -> Vec<Ev> {
        let me = self.me();
        let mb = Mb::new(self.j, me, me);
        let old = |t: &str| seen.iter().find(|(k, _)| k == t).map(|(_, v)| v.clone());
        let changed = |t: &str| now.iter().find(|(k, _)| k == t).map(|(_, v)| v.clone()) != old(t);
        let mut out = Vec::new();
        let Ok(folders) = self.folders(me).cloned() else {
            return out;
        };
        let inbox: Option<Fi> = folders
            .iter()
            .find(|f| f.role.as_deref() == Some("inbox"))
            .cloned();
        if changed("Email") {
            if let (Some(since), Some(inbox)) = (old("Email"), inbox.as_ref()) {
                if let Ok(ch) = mb.acct().changes("Email", &since) {
                    let ids: Vec<String> = ch
                        .created
                        .iter()
                        .chain(ch.updated.iter())
                        .cloned()
                        .collect();
                    let boxes = mb
                        .call(
                            "Email/get",
                            json!({"ids": ids, "properties": ["mailboxIds"]}),
                        )
                        .ok();
                    let folder_of = |id: &str| -> Option<Oid> {
                        let list = boxes.as_ref()?["list"].as_array()?;
                        let e = list.iter().find(|e| e["id"] == json!(id))?;
                        e["mailboxIds"]
                            .as_object()?
                            .keys()
                            .next()
                            .and_then(|k| Oid::from_jmap(me, k))
                    };
                    for id in &ch.created {
                        if let (Some(m), Some(f)) = (Oid::from_jmap(me, id), folder_of(id)) {
                            out.push(Ev::Created(f, m));
                            if f == inbox.oid {
                                out.push(Ev::New(f, m));
                            }
                        }
                    }
                    for id in &ch.updated {
                        if let (Some(m), Some(f)) = (Oid::from_jmap(me, id), folder_of(id)) {
                            out.push(Ev::Modified(f, m));
                        }
                    }
                    for id in &ch.destroyed {
                        if let Some(m) = Oid::from_jmap(me, id) {
                            out.push(Ev::Deleted(inbox.oid, m));
                        }
                    }
                }
            }
        }
        if changed("Mailbox") {
            if let Some(inbox) = &inbox {
                // folder counts moved: the Inbox row is refreshed
                out.push(Ev::Folder(inbox.oid));
            }
        }
        out
    }
}
