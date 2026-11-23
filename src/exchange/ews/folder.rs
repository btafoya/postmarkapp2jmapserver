//! EWS folders over mailboxes, calendars and address books (DESIGN-exchange.md section 5). A folder is a view: nothing here stores a folder.
//! Mail folders are flat (one level under the message root), so Move and Copy of a mail folder are the degenerate cases and say so.
//!
//! Ported in behaviour (not code) from Stalwart's crates/exchange/src/ews/folder/: SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>, SPDX-License-Identifier: AGPL-3.0-only

use super::{
    Cx, Fail, R, Reply, fail, from_jmap,
    ids::{self, Kind},
    no_folder, result,
};
use crate::exchange::model::{self, Folder as MFolder, Kind as FK};
use exchange_proto::ews::{
    Operation, Paging,
    requests::{
        find::FindFolder,
        folder::{
            CreateFolder, DeleteFolder, EmptyFolder, GetFolder, MoveCopyFolder, UpdateFolder,
        },
    },
    responses::folder::{EmptyMessage, FindFolderMessage, FindFolderRoot, FolderInfoMessage},
    schema::{BaseShape, DisposalType, DistinguishedFolderName, ResponseCode, UnindexedField},
    types::{
        change::FolderChange,
        common::EffectiveRights,
        folder::{Folder, FolderFields},
        ids::{BaseFolderId, DistinguishedFolderId, EwsIdStr, FolderId, TargetFolderId},
        path::Path,
        view::FolderView,
    },
};
use serde_json::{Value, json};
use std::borrow::Cow;

/// A folder with what the listings need.
#[derive(Clone, Debug)]
pub(crate) struct Fv {
    pub f: MFolder,
    pub total: Option<i64>,
    pub unread: Option<i64>,
    pub eff: [bool; 4],
}

/// Where a request points: one of the two synthetic roots or a real folder, in the account that owns it.
#[derive(Clone, Debug)]
pub(crate) enum Node {
    Root,
    MsgRoot,
    F(Fv),
}

#[derive(Clone, Debug)]
pub(crate) struct Loc {
    pub owner: u32,
    pub node: Node,
}

pub(crate) fn folder_kind(f: &MFolder) -> Kind {
    match f.kind {
        FK::Mail | FK::Notes => Kind::Mailbox,
        FK::Calendar => Kind::Calendar,
        FK::Contacts => Kind::Book,
        FK::Tasks => Kind::Tasks,
    }
}

pub(crate) fn fid(owner: u32, f: &MFolder) -> String {
    ids::encode(owner, folder_kind(f), &f.id)
}

pub(crate) fn root_id(owner: u32, msg: bool) -> String {
    ids::encode(owner, Kind::Root, if msg { "msgroot" } else { "root" })
}

pub(crate) fn folder_id(id: String, seed: &str) -> FolderId<'static> {
    FolderId {
        id: EwsIdStr::Parsed(Cow::Owned(id)),
        change_key: Some(EwsIdStr::Parsed(Cow::Owned(ids::change_key(seed)))),
    }
}

pub(crate) fn dist_name(f: &MFolder) -> Option<DistinguishedFolderName> {
    use DistinguishedFolderName as D;
    match (f.kind, f.role.as_deref()) {
        (FK::Mail, Some("inbox")) => Some(D::Inbox),
        (FK::Mail, Some("sent")) => Some(D::Sentitems),
        (FK::Mail, Some("drafts")) => Some(D::Drafts),
        (FK::Mail, Some("trash")) => Some(D::Deleteditems),
        (FK::Mail, Some("junk")) => Some(D::Junkemail),
        (FK::Notes, _) => Some(D::Notes),
        (FK::Calendar, _) if f.default => Some(D::Calendar),
        (FK::Contacts, _) if f.default => Some(D::Contacts),
        (FK::Tasks, _) => Some(D::Tasks),
        _ => None,
    }
}

fn class_of(f: &MFolder) -> &'static str {
    match f.kind {
        FK::Mail => "IPF.Note",
        FK::Notes => "IPF.StickyNote",
        FK::Calendar => "IPF.Appointment",
        FK::Contacts => "IPF.Contact",
        FK::Tasks => "IPF.Task",
    }
}

/// All folders of `owner` as `cx.me` may see them. Mine: everything; somebody else's: only the mailboxes shared with me (and none if nothing is).
pub(crate) fn folders(cx: &Cx, owner: u32) -> R<std::rc::Rc<Vec<Fv>>> {
    if let Some(c) = cx.folders_cache.borrow().get(&owner) {
        return Ok(c.clone());
    }
    let out = load_folders(cx, owner)?;
    let rc = std::rc::Rc::new(out);
    cx.folders_cache.borrow_mut().insert(owner, rc.clone());
    Ok(rc)
}

fn load_folders(cx: &Cx, owner: u32) -> R<Vec<Fv>> {
    let mb = match cx.call(owner, "Mailbox/get", json!({"ids": null})) {
        Ok(v) => v,
        // somebody else's account with nothing shared looks like an account with no folders
        Err(_) if owner != cx.me => return Ok(vec![]),
        Err(e) => return Err(e),
    };
    let counts = |id: &str, k: &str| {
        mb["list"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|m| m["id"] == id)
            .and_then(|m| m[k].as_i64())
    };
    let rights = |id: &str| {
        mb["list"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|m| m["id"] == id)
            .map(|m| m["myRights"].clone())
            .unwrap_or(Value::Null)
    };
    let mut out = vec![];
    if owner == cx.me {
        let all = model::folders(&cx.acct()).map_err(|e| from_jmap(&e))?;
        for f in all {
            let mail = matches!(f.kind, FK::Mail | FK::Notes);
            let r = if mail { rights(&f.id) } else { Value::Null };
            let builtin = f.role.is_some();
            out.push(Fv {
                total: if mail {
                    counts(&f.id, "totalEmails")
                } else {
                    None
                },
                unread: if mail {
                    counts(&f.id, "unreadEmails")
                } else {
                    None
                },
                eff: [true, true, !builtin || !mail, true].map(|b| b || r.is_null()),
                f,
            });
        }
    } else {
        for m in mb["list"].as_array().into_iter().flatten() {
            let role = m["role"].as_str().map(String::from);
            let my = &m["myRights"];
            let b = |k: &str| my[k].as_bool().unwrap_or(false);
            out.push(Fv {
                f: MFolder {
                    id: m["id"].as_str().unwrap_or_default().into(),
                    name: m["name"].as_str().unwrap_or_default().into(),
                    kind: if role.as_deref() == Some("notes") {
                        FK::Notes
                    } else {
                        FK::Mail
                    },
                    default: role.as_deref() == Some("inbox"),
                    role,
                },
                total: m["totalEmails"].as_i64(),
                unread: m["unreadEmails"].as_i64(),
                eff: [
                    b("mayAddItems"),
                    false,
                    b("mayRemoveItems"),
                    b("maySetSeen") || b("maySetKeywords"),
                ],
            });
        }
    }
    Ok(out)
}

/// The account an `<t:Mailbox>` address names: mine (own address or an alias) or somebody else's. An address that is nobody's looks like a mailbox
/// with nothing shared, so a caller cannot probe which addresses exist.
fn owner_of(cx: &Cx, addr: &str) -> R<u32> {
    let a = addr.trim().to_lowercase();
    let own = cx
        .store()
        .account_row(cx.me)
        .ok()
        .flatten()
        .map(|r| r.email)
        .unwrap_or_default();
    if a == own
        || cx
            .store()
            .sendable(cx.me)
            .map(|s| s.contains(&a))
            .unwrap_or(false)
    {
        return Ok(cx.me);
    }
    match cx.store().account_by_email(&a) {
        Ok(Some(o)) => Ok(o),
        _ => Err(no_folder()),
    }
}

pub(crate) fn resolve(cx: &Cx, b: &BaseFolderId<'_>) -> R<Loc> {
    match b {
        BaseFolderId::Folder(f) => resolve_id(cx, f.id.as_str()),
        BaseFolderId::Distinguished(d) => resolve_dist(cx, d),
    }
}

pub(crate) fn resolve_target(cx: &Cx, t: &TargetFolderId<'_>) -> R<Loc> {
    match t {
        TargetFolderId::Folder(f) => resolve_id(cx, f.id.as_str()),
        TargetFolderId::Distinguished(d) => resolve_dist(cx, d),
        TargetFolderId::AddressList(_) => Err(no_folder()),
    }
}

pub(crate) fn resolve_id(cx: &Cx, raw: &str) -> R<Loc> {
    let id = ids::decode(raw)
        .filter(|i| i.kind.is_folder())
        .ok_or_else(|| {
            fail(
                ResponseCode::ErrorInvalidIdMalformed,
                "The folder id is not valid.",
            )
        })?;
    if id.kind == Kind::Root {
        return match id.key.as_str() {
            "root" => Ok(Loc {
                owner: id.owner,
                node: Node::Root,
            }),
            "msgroot" => Ok(Loc {
                owner: id.owner,
                node: Node::MsgRoot,
            }),
            _ => Err(no_folder()),
        };
    }
    // an id names its owner, but the owner only matters if the folders can be listed: no share, no folders, not found
    let all = folders(cx, id.owner)?;
    all.iter()
        .find(|v| v.f.id == id.key && folder_kind(&v.f) == id.kind)
        .map(|v| Loc {
            owner: id.owner,
            node: Node::F(v.clone()),
        })
        .ok_or_else(no_folder)
}

fn resolve_dist(cx: &Cx, d: &DistinguishedFolderId<'_>) -> R<Loc> {
    use DistinguishedFolderName as D;
    let owner = match d
        .mailbox
        .as_ref()
        .and_then(|m| m.email_address.as_deref())
        .filter(|a| !a.is_empty())
    {
        Some(a) => owner_of(cx, a)?,
        None => cx.me,
    };
    let all = folders(cx, owner)?;
    let find = |pred: &dyn Fn(&Fv) -> bool| all.iter().find(|v| pred(v)).cloned();
    let role =
        |r: &'static str| find(&|v: &Fv| v.f.kind == FK::Mail && v.f.role.as_deref() == Some(r));
    let hit = match d.name {
        D::Root => {
            return Ok(Loc {
                owner,
                node: Node::Root,
            });
        }
        D::Msgfolderroot => {
            return Ok(Loc {
                owner,
                node: Node::MsgRoot,
            });
        }
        D::Inbox => role("inbox"),
        D::Sentitems => role("sent"),
        D::Drafts => role("drafts"),
        D::Deleteditems => role("trash"),
        D::Junkemail => role("junk"),
        D::Calendar => find(&|v| v.f.kind == FK::Calendar && v.f.default),
        D::Contacts => find(&|v| v.f.kind == FK::Contacts && v.f.default),
        D::Tasks => find(&|v| v.f.kind == FK::Tasks),
        D::Notes => match find(&|v| v.f.kind == FK::Notes) {
            Some(n) => Some(n),
            // made when a client first asks (decided: folders appear only when asked for), and only in my own account
            None if owner == cx.me => {
                model::ensure_notes(&cx.acct()).map_err(|e| from_jmap(&e))?;
                cx.invalidate();
                folders(cx, owner)?
                    .iter()
                    .find(|v| v.f.kind == FK::Notes)
                    .cloned()
            }
            None => None,
        },
        // no archive, outbox, recoverable items, search folders or public folders here (decided gaps)
        _ => None,
    };
    hit.map(|v| Loc {
        owner,
        node: Node::F(v),
    })
    .ok_or_else(no_folder)
}

fn eff_rights(e: [bool; 4]) -> EffectiveRights {
    EffectiveRights {
        create_associated: Some(false),
        create_contents: Some(e[0]),
        create_hierarchy: Some(e[1]),
        delete: Some(e[2]),
        modify: Some(e[3]),
        read: Some(true),
        view_private_items: Some(true),
    }
}

fn wants_all(shape: &exchange_proto::ews::types::shape::FolderShape<'_>) -> bool {
    shape.base != BaseShape::IdOnly || !shape.additional.is_empty()
}

/// One folder as the wire model. `total` for a non-mail folder costs a query, so only single-folder reads ask for it.
pub(crate) fn render(cx: &Cx, loc: &Loc, full: bool, count_items: bool) -> R<Folder<'static>> {
    let owner = loc.owner;
    let mut ff = FolderFields::default();
    match &loc.node {
        Node::Root | Node::MsgRoot => {
            let msg = matches!(loc.node, Node::MsgRoot);
            ff.folder_id = Some(folder_id(
                root_id(owner, msg),
                if msg { "msgroot" } else { "root" },
            ));
            if full {
                if msg {
                    ff.parent_folder_id = Some(folder_id(root_id(owner, false), "root"));
                }
                ff.display_name = Some(Cow::Borrowed(if msg {
                    "Top of Information Store"
                } else {
                    "root"
                }));
                ff.folder_class = Some(Cow::Borrowed("IPF.Note"));
                ff.total_count = Some(0);
                ff.unread_count = Some(0);
                ff.child_folder_count = Some(if msg {
                    folders(cx, owner)?.len() as i32
                } else {
                    1
                });
                ff.effective_rights = Some(eff_rights([false, false, false, false]));
                if msg {
                    ff.distinguished_folder_id = Some(DistinguishedFolderName::Msgfolderroot);
                } else {
                    ff.distinguished_folder_id = Some(DistinguishedFolderName::Root);
                }
            }
            Ok(Folder::Folder(ff))
        }
        Node::F(v) => {
            let f = &v.f;
            ff.folder_id = Some(folder_id(
                fid(owner, f),
                &format!("{}:{}:{:?}", f.id, f.name, v.total),
            ));
            if full {
                ff.parent_folder_id = Some(folder_id(root_id(owner, true), "msgroot"));
                ff.folder_class = Some(Cow::Borrowed(class_of(f)));
                ff.display_name = Some(Cow::Owned(f.name.clone()));
                ff.child_folder_count = Some(0);
                ff.effective_rights = Some(eff_rights(v.eff));
                ff.distinguished_folder_id = dist_name(f);
                let total = match v.total {
                    Some(t) => Some(t),
                    None if count_items => Some(
                        model::members(&cx.acct(), f)
                            .map(|m| m.len() as i64)
                            .map_err(|e| from_jmap(&e))?,
                    ),
                    None => None,
                };
                ff.total_count = Some(total.unwrap_or(0) as i32);
                ff.unread_count = Some(v.unread.unwrap_or(0) as i32);
            }
            Ok(match f.kind {
                FK::Mail | FK::Notes => Folder::Folder(ff),
                FK::Calendar => Folder::Calendar(ff),
                FK::Contacts => Folder::Contacts(ff),
                FK::Tasks => Folder::Tasks(ff),
            })
        }
    }
}

pub(crate) fn get_folder(cx: &Cx, r: &GetFolder<'_>) -> Reply {
    let full = wants_all(&r.shape);
    let msgs: Vec<_> = r
        .folder_ids
        .iter()
        .map(|id| {
            result(resolve(cx, id).and_then(|loc| {
                Ok(FolderInfoMessage {
                    folders: vec![render(cx, &loc, full, true)?],
                })
            }))
        })
        .collect();
    cx.shape_a(Operation::GetFolder, msgs)
}

pub(crate) fn find_folder(cx: &Cx, r: &FindFolder<'_>) -> Reply {
    let full = wants_all(&r.shape);
    let (off, max) = match &r.view {
        Some(FolderView::Indexed(v)) => {
            (v.offset.max(0) as usize, v.max_entries.map(|m| m as usize))
        }
        _ => (0, None),
    };
    let msgs: Vec<_> = r
        .parent_folder_ids
        .iter()
        .map(|p| {
            result((|| {
                let loc = resolve(cx, p)?;
                use exchange_proto::ews::schema::FolderQueryTraversal as T;
                let deep = r.traversal == T::Deep;
                // flat: the root holds the message root, the message root holds every folder, a real folder holds nothing
                let mut kids: Vec<Loc> = vec![];
                match &loc.node {
                    Node::Root => {
                        kids.push(Loc {
                            owner: loc.owner,
                            node: Node::MsgRoot,
                        });
                        if deep {
                            kids.extend(folders(cx, loc.owner)?.iter().map(|v| Loc {
                                owner: loc.owner,
                                node: Node::F(v.clone()),
                            }));
                        }
                    }
                    Node::MsgRoot => kids.extend(folders(cx, loc.owner)?.iter().map(|v| Loc {
                        owner: loc.owner,
                        node: Node::F(v.clone()),
                    })),
                    Node::F(_) => {}
                }
                // ponytail: restrictions (e.g. by FolderClass) are not evaluated; the full list is returned and clients filter.
                let total = kids.len();
                let page: Vec<_> = kids
                    .iter()
                    .skip(off)
                    .take(max.unwrap_or(usize::MAX))
                    .map(|k| render(cx, k, full, false))
                    .collect::<R<_>>()?;
                let last = off + page.len() >= total;
                Ok(FindFolderMessage {
                    root: Some(FindFolderRoot {
                        paging: Paging {
                            indexed_paging_offset: Some((off + page.len()) as i32),
                            numerator_offset: None,
                            absolute_denominator: None,
                            includes_last_item_in_range: Some(last),
                            total_items_in_view: total as i32,
                        },
                        folders: page,
                    }),
                })
            })())
        })
        .collect();
    cx.shape_a(Operation::FindFolder, msgs)
}

fn display_name(f: &Folder<'_>) -> Option<String> {
    f.fields()
        .display_name
        .as_ref()
        .map(|d| d.trim().to_string())
        .filter(|d| !d.is_empty())
}

/// `created`/`updated`/`destroyed` answers of a JMAP `/set`, per id.
pub(crate) fn set_err(v: &Value) -> Fail {
    from_jmap(&format!(
        "{}: {}",
        v["type"].as_str().unwrap_or("serverFail"),
        v["description"].as_str().unwrap_or_default()
    ))
}

pub(crate) fn set_created(r: &Value, cid: &str) -> R<Value> {
    match r["notCreated"].get(cid) {
        Some(e) if !e.is_null() => Err(set_err(e)),
        _ => Ok(r["created"][cid].clone()),
    }
}

pub(crate) fn set_updated(r: &Value, id: &str) -> R<()> {
    match r["notUpdated"].get(id) {
        Some(e) if !e.is_null() => Err(set_err(e)),
        _ => Ok(()),
    }
}

pub(crate) fn set_destroyed(r: &Value, id: &str) -> R<()> {
    match r["notDestroyed"].get(id) {
        Some(e) if !e.is_null() => Err(set_err(e)),
        _ => Ok(()),
    }
}

fn exists(f: &Fail) -> bool {
    f.1.contains("exists")
}

/// A folder of a kind whose structure only the owner changes (decided: sharing grants items, never folders).
fn mine(cx: &Cx, loc: &Loc) -> R<Fv> {
    match &loc.node {
        Node::F(v) if loc.owner == cx.me => Ok(v.clone()),
        Node::F(_) => Err(fail(
            ResponseCode::ErrorAccessDenied,
            "Folders of a shared mailbox are managed by its owner.",
        )),
        _ => Err(fail(
            ResponseCode::ErrorInvalidFolderTypeForOperation,
            "The operation is not valid for this folder.",
        )),
    }
}

pub(crate) fn create_folder(cx: &Cx, r: &CreateFolder<'_>) -> Reply {
    let parent = resolve_target(cx, &r.parent_folder_id);
    let msgs: Vec<_> = r
        .folders
        .iter()
        .map(|nf| {
            result((|| {
                let parent = parent.clone()?;
                // flat tree: a folder lives under the message root (or the root, which means the same)
                if parent.owner != cx.me {
                    return Err(fail(ResponseCode::ErrorCreateSubfolderAccessDenied, "Folders of a shared mailbox are managed by its owner."));
                }
                if !matches!(parent.node, Node::Root | Node::MsgRoot) {
                    return Err(fail(ResponseCode::ErrorInvalidParentFolder, "Folders can only be created under the message root; there are no nested folders."));
                }
                let name = display_name(nf).ok_or_else(|| fail(ResponseCode::ErrorInvalidRequest, "A folder needs a display name."))?;
                let class = nf.fields().folder_class.as_deref().unwrap_or_default().to_string();
                let (method, cid) = match nf {
                    Folder::Calendar(_) => ("Calendar/set", "c1"),
                    Folder::Contacts(_) => ("AddressBook/set", "c1"),
                    Folder::Folder(_) => ("Mailbox/set", "c1"),
                    Folder::Tasks(_) | Folder::Search(_) => return Err(fail(ResponseCode::ErrorInvalidRequest, "This folder type cannot be created; tasks live in the Tasks folder and there are no search folders.")),
                };
                // a Notes folder is the one mailbox of role notes, made once
                let made = if method == "Mailbox/set" && class.starts_with("IPF.StickyNote") {
                    let id = model::ensure_notes(&cx.acct()).map_err(|e| from_jmap(&e))?;
                    json!({"id": id})
                } else {
                    let res = cx.mine(method, json!({"create": {cid: {"name": name}}}))?;
                    set_created(&res, cid).map_err(|e| if exists(&e) { fail(ResponseCode::ErrorFolderExists, "A folder with that name already exists.") } else { e })?
                };
                cx.invalidate();
                let id = made["id"].as_str().unwrap_or_default().to_string();
                let loc = resolve_id(cx, &ids::encode(cx.me, if method == "Calendar/set" { Kind::Calendar } else if method == "AddressBook/set" { Kind::Book } else { Kind::Mailbox }, &id))?;
                Ok(FolderInfoMessage { folders: vec![render(cx, &loc, false, false)?] })
            })())
        })
        .collect();
    cx.shape_a(Operation::CreateFolder, msgs)
}

/// Move every item of a mail folder to Trash (or destroy them); returns when the folder is empty.
fn clear_mail(cx: &Cx, owner: u32, v: &Fv, hard: bool) -> R<()> {
    let trash = folders(cx, owner)?
        .iter()
        .find(|x| x.f.role.as_deref() == Some("trash"))
        .map(|x| x.f.id.clone());
    loop {
        let q = cx.call(
            owner,
            "Email/query",
            json!({"filter": {"inMailbox": v.f.id}, "limit": 200}),
        )?;
        let ids: Vec<String> = q["ids"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|i| i.as_str().map(String::from))
            .collect();
        if ids.is_empty() {
            return Ok(());
        }
        let to_trash = !hard && v.f.role.as_deref() != Some("trash") && trash.is_some();
        let args = if to_trash {
            json!({"update": ids.iter().map(|i| (i.clone(), json!({"mailboxIds": {trash.clone().unwrap_or_default(): true}}))).collect::<serde_json::Map<_, _>>()})
        } else {
            json!({"destroy": ids})
        };
        let res = cx.call(owner, "Email/set", args)?;
        // anything refused would loop for ever: stop on the first refusal
        for i in &ids {
            if to_trash {
                set_updated(&res, i)?;
            } else {
                set_destroyed(&res, i)?;
            }
        }
    }
}

pub(crate) fn delete_folder(cx: &Cx, r: &DeleteFolder<'_>) -> Reply {
    let msgs: Vec<_> = r
        .folder_ids
        .iter()
        .map(|id| {
            result((|| {
                let loc = resolve(cx, id)?;
                let v = mine(cx, &loc)?;
                let builtin = v.f.role.is_some()
                    || matches!(v.f.kind, FK::Tasks | FK::Notes)
                    || (v.f.default && matches!(v.f.kind, FK::Calendar | FK::Contacts));
                if builtin {
                    return Err(fail(
                        ResponseCode::ErrorDeleteDistinguishedFolder,
                        "A built-in folder cannot be deleted.",
                    ));
                }
                match v.f.kind {
                    FK::Mail => {
                        // MoveToDeletedItems keeps the mail (in Trash); the folder itself cannot be nested there (flat tree)
                        clear_mail(
                            cx,
                            cx.me,
                            &v,
                            r.delete_type != DisposalType::MoveToDeletedItems,
                        )?;
                        let res = cx.mine("Mailbox/set", json!({"destroy": [v.f.id]}))?;
                        set_destroyed(&res, &v.f.id)?;
                    }
                    FK::Calendar => set_destroyed(
                        &cx.mine(
                            "Calendar/set",
                            json!({"destroy": [v.f.id], "onDestroyRemoveEvents": true}),
                        )?,
                        &v.f.id,
                    )?,
                    FK::Contacts => set_destroyed(
                        &cx.mine(
                            "AddressBook/set",
                            json!({"destroy": [v.f.id], "onDestroyRemoveContents": true}),
                        )?,
                        &v.f.id,
                    )?,
                    _ => unreachable!("handled as built-in"),
                }
                cx.invalidate();
                Ok(EmptyMessage)
            })())
        })
        .collect();
    cx.shape_a(Operation::DeleteFolder, msgs)
}

pub(crate) fn empty_folder(cx: &Cx, r: &EmptyFolder<'_>) -> Reply {
    let msgs: Vec<_> = r
        .folder_ids
        .iter()
        .map(|id| {
            result((|| {
                let loc = resolve(cx, id)?;
                let Node::F(v) = &loc.node else {
                    return Err(fail(
                        ResponseCode::ErrorCannotEmptyFolder,
                        "The root cannot be emptied.",
                    ));
                };
                let hard = r.delete_type != DisposalType::MoveToDeletedItems;
                match v.f.kind {
                    FK::Mail | FK::Notes => clear_mail(cx, loc.owner, v, hard)?,
                    // events, tasks and contacts: there is no Trash for them, so any delete type destroys
                    _ => {
                        let items = if loc.owner == cx.me {
                            model::members(&cx.acct(), &v.f).map_err(|e| from_jmap(&e))?
                        } else {
                            vec![]
                        };
                        let method = if v.f.kind == FK::Contacts {
                            "ContactCard/set"
                        } else {
                            "CalendarEvent/set"
                        };
                        for chunk in items.chunks(100) {
                            let res = cx.mine(method, json!({"destroy": chunk}))?;
                            for i in chunk {
                                set_destroyed(&res, i)?;
                            }
                        }
                    }
                }
                Ok(EmptyMessage)
            })())
        })
        .collect();
    cx.shape_a(Operation::EmptyFolder, msgs)
}

pub(crate) fn move_folder(cx: &Cx, r: &MoveCopyFolder<'_>) -> Reply {
    let to = resolve_target(cx, &r.to_folder_id);
    let msgs: Vec<_> = r
        .folder_ids
        .iter()
        .map(|id| {
            result((|| {
                let loc = resolve(cx, id)?;
                let v = mine(cx, &loc)?;
                let to = to.clone().map_err(|_| {
                    fail(
                        ResponseCode::ErrorToFolderNotFound,
                        "The destination folder could not be found.",
                    )
                })?;
                if v.f.default || v.f.role.is_some() || matches!(v.f.kind, FK::Tasks | FK::Notes) {
                    return Err(fail(
                        ResponseCode::ErrorMoveDistinguishedFolder,
                        "A built-in folder cannot be moved.",
                    ));
                }
                // flat tree: the only place a folder can be is under the message root, which is where it already is
                if to.owner != cx.me || !matches!(to.node, Node::Root | Node::MsgRoot) {
                    return Err(fail(
                        ResponseCode::ErrorMoveCopyFailed,
                        "Folders cannot be nested or moved between mailboxes.",
                    ));
                }
                Ok(FolderInfoMessage {
                    folders: vec![render(cx, &loc, false, false)?],
                })
            })())
        })
        .collect();
    cx.shape_a(Operation::MoveFolder, msgs)
}

pub(crate) fn copy_folder(cx: &Cx, r: &MoveCopyFolder<'_>) -> Reply {
    let to = resolve_target(cx, &r.to_folder_id);
    let msgs: Vec<_> = r
        .folder_ids
        .iter()
        .map(|id| {
            result((|| {
                let loc = resolve(cx, id)?;
                let v = mine(cx, &loc)?;
                let to = to.clone().map_err(|_| {
                    fail(
                        ResponseCode::ErrorToFolderNotFound,
                        "The destination folder could not be found.",
                    )
                })?;
                if !matches!(v.f.kind, FK::Mail | FK::Notes) {
                    return Err(fail(
                        ResponseCode::ErrorMoveCopyFailed,
                        "Only mail folders can be copied.",
                    ));
                }
                if to.owner != cx.me || !matches!(to.node, Node::Root | Node::MsgRoot) {
                    return Err(fail(
                        ResponseCode::ErrorMoveCopyFailed,
                        "Folders cannot be nested or copied between mailboxes.",
                    ));
                }
                // ponytail: mailbox names are unique and the tree is flat, so the copy is named "Copy of <name>" (Exchange would answer ErrorFolderExists).
                let name = format!("Copy of {}", v.f.name);
                let res = cx.mine("Mailbox/set", json!({"create": {"c": {"name": name}}}))?;
                let made = set_created(&res, "c").map_err(|e| {
                    if exists(&e) {
                        fail(
                            ResponseCode::ErrorFolderExists,
                            "A folder with that name already exists.",
                        )
                    } else {
                        e
                    }
                })?;
                let new_id = made["id"].as_str().unwrap_or_default().to_string();
                super::item::copy_all(cx, &v.f.id, &new_id)?;
                cx.invalidate();
                let loc = resolve_id(cx, &ids::encode(cx.me, Kind::Mailbox, &new_id))?;
                Ok(FolderInfoMessage {
                    folders: vec![render(cx, &loc, false, false)?],
                })
            })())
        })
        .collect();
    cx.shape_a(Operation::CopyFolder, msgs)
}

pub(crate) fn update_folder(cx: &Cx, r: &UpdateFolder<'_>) -> Reply {
    let msgs: Vec<_> = r
        .folder_changes
        .iter()
        .map(|u| {
            result((|| {
                let loc = resolve(cx, &u.id)?;
                let v = mine(cx, &loc)?;
                for ch in &u.changes {
                    match ch {
                        FolderChange::Set {
                            path: Path::Field(UnindexedField::FolderDisplayName),
                            value,
                        } => {
                            let name = display_name(value).ok_or_else(|| {
                                fail(
                                    ResponseCode::ErrorInvalidRequest,
                                    "A folder needs a display name.",
                                )
                            })?;
                            if v.f.role.is_some() || matches!(v.f.kind, FK::Tasks | FK::Notes) {
                                return Err(fail(
                                    ResponseCode::ErrorInvalidPropertySet,
                                    "A built-in folder cannot be renamed.",
                                ));
                            }
                            let (method, patch) = match v.f.kind {
                                FK::Calendar => ("Calendar/set", json!({"name": name})),
                                FK::Contacts => ("AddressBook/set", json!({"name": name})),
                                _ => ("Mailbox/set", json!({"name": name})),
                            };
                            let res =
                                cx.mine(method, json!({"update": {v.f.id.clone(): patch}}))?;
                            set_updated(&res, &v.f.id).map_err(|e| {
                                if exists(&e) {
                                    fail(
                                        ResponseCode::ErrorFolderExists,
                                        "A folder with that name already exists.",
                                    )
                                } else {
                                    e
                                }
                            })?;
                        }
                        // ponytail: only the display name is stored; class, permissions and retention are not (a loud error, not a silent success)
                        _ => {
                            return Err(fail(
                                ResponseCode::ErrorInvalidPropertySet,
                                "Only the display name of a folder can be changed.",
                            ));
                        }
                    }
                }
                cx.invalidate();
                Ok(FolderInfoMessage {
                    folders: vec![render(cx, &resolve(cx, &u.id)?, false, false)?],
                })
            })())
        })
        .collect();
    cx.shape_a(Operation::UpdateFolder, msgs)
}
