// SPDX-License-Identifier: AGPL-3.0-only

//! The mailbox as MAPI sees it: a folder tree over mailboxes, calendars, address books and tasks, and item reads and writes. Every call is a JMAP method:
//! for the signed-in account `Acct::call`, for a mailbox shared with it `sharing::call` (which re-reads the rights on every request and answers `notFound` for
//! what is hidden). Nothing here touches a table directly.

use super::ids::{Oid, fixed};
use crate::{
    exchange::model::{self, Acct, Kind},
    jmap::{Jmap, account_id},
    sharing,
};
use exchange_proto::mapi::ErrorCode;
use serde_json::{Value, json};

/// Folder numbers from here up name the folders of `mapi_folders` (the fixed ones stop at 10).
pub const VIRTUAL_BASE: u64 = 1000;

/// Rights bits of a folder as the owner sees them are all set; a shared mailbox has the sharing bits.
pub const ALL: u32 = 0xFFFF;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FKind {
    Fixed,
    Mail,
    Notes,
    Calendar,
    Contacts,
    Tasks,
}

#[derive(Clone, Debug)]
pub struct Fi {
    pub oid: Oid,
    pub parent: Option<Oid>,
    pub name: String,
    pub kind: FKind,
    pub role: Option<String>,
    pub rights: u32,
    pub total: i64,
    pub unread: i64,
}

impl Fi {
    pub fn class(&self) -> &'static str {
        match self.kind {
            FKind::Fixed => "IPF.Note",
            FKind::Mail => "IPF.Note",
            FKind::Notes => "IPF.StickyNote",
            FKind::Calendar => "IPF.Appointment",
            FKind::Contacts => "IPF.Contact",
            FKind::Tasks => "IPF.Task",
        }
    }

    /// Fixed folders hold no items.
    pub fn has_items(&self) -> bool {
        self.kind != FKind::Fixed
    }

    pub fn can(&self, bit: u32) -> bool {
        self.rights & bit != 0
    }
}

pub struct Mb<'a> {
    pub j: &'a Jmap,
    pub me: u32,
    pub owner: u32,
}

/// Map a JMAP method error to the MAPI code a client gets. Hidden and missing look the same.
pub fn ec(e: &str) -> ErrorCode {
    if e.starts_with("accountNotFound") || e.starts_with("notFound") {
        ErrorCode::NOT_FOUND
    } else if e.starts_with("forbidden") || e.starts_with("accountNotSupportedByMethod") {
        ErrorCode::ACCESS_DENIED
    } else if e.starts_with("overQuota") || e.contains("quota") {
        ErrorCode::QUOTA_EXCEEDED
    } else {
        ErrorCode::ERROR
    }
}

impl<'a> Mb<'a> {
    pub fn new(j: &'a Jmap, me: u32, owner: u32) -> Self {
        Mb { j, me, owner }
    }

    pub fn own(&self) -> bool {
        self.me == self.owner
    }

    pub fn call(&self, method: &str, mut args: Value) -> Result<Value, ErrorCode> {
        args["accountId"] = json!(account_id(self.owner));
        if self.own() {
            crate::jmap_mail::call(&self.j.store, self.me, method, &args)
                .map_err(|crate::jmap_mail::MErr(t, d)| ec(&format!("{t}: {d}")))
        } else {
            sharing::call(&self.j.store, self.me, self.owner, method, &args)
                .map_err(|crate::jmap_mail::MErr(t, d)| ec(&format!("{t}: {d}")))
        }
    }

    /// Own account only: the model layer's calls (calendars, contacts, changes).
    pub fn acct(&self) -> Acct<'a> {
        Acct {
            store: &self.j.store,
            id: self.me,
        }
    }

    pub fn email_address(&self) -> String {
        self.j
            .store
            .account_row(self.owner)
            .ok()
            .flatten()
            .map(|r| r.email)
            .unwrap_or_default()
    }

    // --- folders ---

    /// The folder tree of the mailbox: fixed folders first, then mail, calendars, address books and tasks. A shared mailbox lists only the shared mail folders.
    pub fn folders(&self) -> Result<Vec<Fi>, ErrorCode> {
        let fx = |n: u64, name: &str, parent: Option<u64>| Fi {
            oid: Oid::fixed(self.owner, n),
            parent: parent.map(|p| Oid::fixed(self.owner, p)),
            name: name.into(),
            kind: FKind::Fixed,
            role: None,
            rights: if self.own() { ALL } else { sharing::READ },
            total: 0,
            unread: 0,
        };
        let mut out = vec![
            fx(fixed::ROOT, "", None),
            fx(
                fixed::IPM_SUBTREE,
                "Top of Information Store",
                Some(fixed::ROOT),
            ),
            fx(fixed::DEFERRED_ACTION, "Deferred Action", Some(fixed::ROOT)),
            fx(fixed::SPOOLER_QUEUE, "Spooler Queue", Some(fixed::ROOT)),
            fx(fixed::COMMON_VIEWS, "Common Views", Some(fixed::ROOT)),
            fx(fixed::SCHEDULE, "Schedule", Some(fixed::ROOT)),
            fx(fixed::FINDER, "Finder", Some(fixed::ROOT)),
            fx(fixed::VIEWS, "Views", Some(fixed::ROOT)),
            fx(fixed::SHORTCUTS, "Shortcuts", Some(fixed::ROOT)),
            fx(fixed::OUTBOX, "Outbox", Some(fixed::IPM_SUBTREE)),
        ];
        let ipm = Oid::fixed(self.owner, fixed::IPM_SUBTREE);
        let boxes = self.call("Mailbox/get", json!({"ids": null}))?;
        for m in boxes["list"].as_array().into_iter().flatten() {
            let id = m["id"].as_str().unwrap_or_default();
            let Some(oid) = Oid::from_jmap(self.owner, id) else {
                continue;
            };
            let role = m["role"].as_str().map(String::from);
            let rights = if self.own() {
                ALL
            } else {
                rights_bits(&m["myRights"])
            };
            let name = match role.as_deref() {
                Some("inbox") => "Inbox",
                Some("sent") => "Sent Items",
                Some("trash") => "Deleted Items",
                Some("drafts") => "Drafts",
                Some("junk") => "Junk Email",
                _ => m["name"].as_str().unwrap_or("Folder"),
            };
            out.push(Fi {
                oid,
                parent: Some(ipm),
                name: name.into(),
                kind: if role.as_deref() == Some("notes") {
                    FKind::Notes
                } else {
                    FKind::Mail
                },
                role,
                rights,
                total: m["totalEmails"].as_i64().unwrap_or(0),
                unread: m["unreadEmails"].as_i64().unwrap_or(0),
            });
        }
        if self.own() {
            let rows: Vec<(i64, String, String)> = self
                .j
                .store
                .read(|c| {
                    let mut s = c.prepare(
                        "SELECT id, parent, name FROM mapi_folders WHERE account_id=? ORDER BY id",
                    )?;
                    let r = s.query_map([self.owner], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
                    Ok(r.collect::<Result<_, _>>()?)
                })
                .map_err(|_| ErrorCode::ERROR)?;
            for (id, parent, name) in rows {
                let Some(p) =
                    Oid::from_jmap(self.owner, &parent).filter(|p| out.iter().any(|f| f.oid == *p))
                else {
                    continue;
                };
                out.push(Fi {
                    oid: Oid::fixed(self.owner, VIRTUAL_BASE + id as u64),
                    parent: Some(p),
                    name,
                    kind: FKind::Fixed,
                    role: None,
                    rights: ALL,
                    total: 0,
                    unread: 0,
                });
            }
            for f in model::folders(&self.acct()).map_err(|e| ec(&e))? {
                let kind = match f.kind {
                    Kind::Mail | Kind::Notes => continue,
                    Kind::Calendar => FKind::Calendar,
                    Kind::Contacts => FKind::Contacts,
                    Kind::Tasks => FKind::Tasks,
                };
                let Some(oid) = Oid::from_jmap(self.owner, &f.id) else {
                    continue;
                };
                // the default calendar, address book and task list carry the names Outlook gives them
                let name = match (kind, f.default) {
                    (FKind::Contacts, true) => "Contacts".to_string(),
                    _ => f.name,
                };
                out.push(Fi {
                    oid,
                    parent: Some(ipm),
                    name,
                    kind,
                    role: None,
                    rights: ALL,
                    total: 0,
                    unread: 0,
                });
            }
        }
        Ok(out)
    }

    pub fn role(&self, role: &str) -> Result<Fi, ErrorCode> {
        self.folders()?
            .into_iter()
            .find(|f| f.role.as_deref() == Some(role))
            .ok_or(ErrorCode::NOT_FOUND)
    }

    /// The folder a new message of a class belongs in when the client names no folder (Outbox maps to Drafts: a message lives there until it is submitted).
    pub fn mailbox_of(&self, f: &Fi) -> Result<String, ErrorCode> {
        match f.kind {
            FKind::Mail | FKind::Notes => Ok(f.oid.jmap()),
            FKind::Fixed if f.oid.n == fixed::OUTBOX => Ok(self.role("drafts")?.oid.jmap()),
            _ => Err(ErrorCode::NOT_SUPPORTED),
        }
    }

    // --- items ---

    /// JMAP ids of the items in a folder.
    pub fn members(&self, f: &Fi) -> Result<Vec<String>, ErrorCode> {
        match f.kind {
            FKind::Fixed if f.oid.n == fixed::OUTBOX => {
                self.members(&self.role("drafts")?).map(|_| Vec::new())
            }
            FKind::Fixed => Ok(Vec::new()),
            FKind::Mail | FKind::Notes if !self.own() => {
                let r = self.call(
                    "Email/query",
                    json!({"filter": {"inMailbox": f.oid.jmap()}, "limit": 10000}),
                )?;
                Ok(strings(&r["ids"]))
            }
            _ => {
                let kind = match f.kind {
                    FKind::Mail => Kind::Mail,
                    FKind::Notes => Kind::Notes,
                    FKind::Calendar => Kind::Calendar,
                    FKind::Contacts => Kind::Contacts,
                    _ => Kind::Tasks,
                };
                let mf = model::Folder {
                    id: f.oid.jmap(),
                    name: f.name.clone(),
                    kind,
                    role: f.role.clone(),
                    default: false,
                };
                model::members(&self.acct(), &mf).map_err(|e| ec(&e))
            }
        }
    }

    /// Email objects for the properties a message row needs.
    pub fn emails(&self, ids: &[String]) -> Result<Vec<Value>, ErrorCode> {
        let mut out = Vec::new();
        for chunk in ids.chunks(crate::jmap_mail::MAX_OBJECTS) {
            let r = self.call(
                "Email/get",
                json!({"ids": chunk, "properties": ["id", "blobId", "threadId", "mailboxIds", "keywords", "size", "receivedAt", "sentAt", "subject", "from", "to", "cc", "bcc",
                    "preview", "hasAttachment", "messageId", "inReplyTo", "references"]}),
            )?;
            out.extend(r["list"].as_array().cloned().unwrap_or_default());
        }
        Ok(out)
    }

    pub fn email(&self, id: &str) -> Result<Value, ErrorCode> {
        self.emails(&[id.to_string()])?
            .into_iter()
            .next()
            .ok_or(ErrorCode::NOT_FOUND)
    }

    /// The RFC 5322 bytes of an email. A shared mailbox's blob is checked against the share first.
    pub fn raw(&self, email: &Value) -> Result<Vec<u8>, ErrorCode> {
        let blob = email["blobId"].as_str().ok_or(ErrorCode::NOT_FOUND)?;
        if !self.own()
            && !sharing::may_download(&self.j.store, self.me, self.owner, blob).unwrap_or(false)
        {
            return Err(ErrorCode::NOT_FOUND);
        }
        self.j
            .store
            .blob(blob)
            .ok()
            .flatten()
            .ok_or(ErrorCode::NOT_FOUND)
    }

    /// Calendar events and tasks (`v`) or contact cards (`k`), own account only.
    pub fn objects(&self, f: &Fi, ids: &[String]) -> Result<Vec<Value>, ErrorCode> {
        if !self.own() {
            return Err(ErrorCode::NOT_FOUND);
        }
        let method = if f.kind == FKind::Contacts {
            "ContactCard/get"
        } else {
            "CalendarEvent/get"
        };
        let mut out = Vec::new();
        for chunk in ids.chunks(crate::jmap_mail::MAX_OBJECTS) {
            out.extend(
                self.call(method, json!({"ids": chunk}))?["list"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default(),
            );
        }
        Ok(out)
    }

    /// Change a message's keywords or mailboxes. Needs the right on the shared mailbox, which `sharing::call` checks.
    pub fn email_update(&self, id: &str, patch: Value) -> Result<(), ErrorCode> {
        let r = self.call("Email/set", json!({"update": {id: patch}}))?;
        if r["notUpdated"].get(id).is_some() {
            return Err(set_error(&r["notUpdated"][id]));
        }
        Ok(())
    }

    pub fn email_destroy(&self, id: &str) -> Result<(), ErrorCode> {
        let r = self.call("Email/set", json!({"destroy": [id]}))?;
        if r["notDestroyed"].get(id).is_some() {
            return Err(set_error(&r["notDestroyed"][id]));
        }
        Ok(())
    }

    /// Store a message (a draft, a sent copy) in a mailbox; returns the new email id.
    pub fn email_import(
        &self,
        bytes: &[u8],
        mailbox: &str,
        keywords: &[&str],
    ) -> Result<String, ErrorCode> {
        if !self.own() {
            return Err(ErrorCode::ACCESS_DENIED);
        }
        let blob = self.j.store.put_blob(bytes).map_err(|_| ErrorCode::ERROR)?;
        // an import names a blob the account uploaded, as a JMAP client does
        let me = self.me;
        self.j
            .store
            .read(|c| {
                Ok(c.execute(
                    "INSERT OR IGNORE INTO uploads VALUES (?,?,?,'message/rfc822')",
                    rusqlite::params![me, blob, bytes.len() as i64],
                )?)
            })
            .map_err(|_| ErrorCode::ERROR)?;
        let kw: serde_json::Map<String, Value> = keywords
            .iter()
            .map(|k| (k.to_string(), json!(true)))
            .collect();
        let r = self.call("Email/import", json!({"emails": {"m": {"blobId": blob, "mailboxIds": {mailbox: true}, "keywords": kw}}}))?;
        match r["created"]["m"]["id"].as_str() {
            Some(id) => Ok(id.to_string()),
            None => Err(set_error(&r["notCreated"]["m"])),
        }
    }

    /// Calendar and contact writes (own account): returns the new id on create.
    pub fn object_set(
        &self,
        f: &Fi,
        id: Option<&str>,
        mut obj: Value,
    ) -> Result<String, ErrorCode> {
        if !self.own() {
            return Err(ErrorCode::ACCESS_DENIED);
        }
        let contacts = f.kind == FKind::Contacts;
        let method = if contacts {
            "ContactCard/set"
        } else {
            "CalendarEvent/set"
        };
        match id {
            Some(id) => {
                let r = self.call(method, json!({"update": {id: obj}}))?;
                if r["notUpdated"].get(id).is_some() {
                    return Err(set_error(&r["notUpdated"][id]));
                }
                Ok(id.to_string())
            }
            None => {
                if contacts {
                    obj["addressBookIds"] = json!({f.oid.jmap(): true});
                } else {
                    let cal = if f.kind == FKind::Tasks {
                        format!("c{}", &f.oid.jmap()[1..])
                    } else {
                        f.oid.jmap()
                    };
                    obj["calendarIds"] = json!({cal: true});
                }
                let r = self.call(method, json!({"create": {"n": obj}}))?;
                match r["created"]["n"]["id"].as_str() {
                    Some(id) => Ok(id.to_string()),
                    None => Err(set_error(&r["notCreated"]["n"])),
                }
            }
        }
    }

    pub fn object_destroy(&self, f: &Fi, id: &str) -> Result<(), ErrorCode> {
        if !self.own() {
            return Err(ErrorCode::ACCESS_DENIED);
        }
        let method = if f.kind == FKind::Contacts {
            "ContactCard/set"
        } else {
            "CalendarEvent/set"
        };
        let r = self.call(method, json!({"destroy": [id]}))?;
        if r["notDestroyed"].get(id).is_some() {
            return Err(set_error(&r["notDestroyed"][id]));
        }
        Ok(())
    }
}

pub fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

pub fn set_error(e: &Value) -> ErrorCode {
    match e["type"].as_str() {
        Some("notFound") => ErrorCode::NOT_FOUND,
        Some("forbidden") => ErrorCode::ACCESS_DENIED,
        Some("overQuota") => ErrorCode::QUOTA_EXCEEDED,
        Some("invalidProperties") => ErrorCode::INVALID_PARAM,
        _ => ErrorCode::ERROR,
    }
}

fn rights_bits(r: &Value) -> u32 {
    let on = |k: &str| r[k].as_bool() == Some(true);
    [
        ("mayReadItems", sharing::READ),
        ("mayAddItems", sharing::ADD),
        ("mayRemoveItems", sharing::REMOVE),
        ("maySetSeen", sharing::SEEN),
        ("maySetKeywords", sharing::KEYWORDS),
        ("maySubmit", sharing::SUBMIT),
    ]
    .iter()
    .filter(|(k, _)| on(k))
    .fold(0, |a, (_, b)| a | b)
}
