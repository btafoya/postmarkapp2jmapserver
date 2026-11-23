// SPDX-License-Identifier: AGPL-3.0-only

//! Folder permissions (delegates), rules and the ROPs Outlook asks that this server does not build. Permissions are the shares of a mailbox: a member row is a
//! user the mailbox is shared with, and changes go through `Mailbox/set` (`shareWith`), so the sharing rules apply as everywhere. A delegate never sends on behalf of
//! the owner (decided gap), so there is no send-as right. Rules are kept for the Inbox only and, ponytail, are not translated to the account's Sieve script: they are
//! stored as MAPI rules in `exchange_props` (kind `r`), listed back to the client and never run. Any other folder answers ecNotSupported.

use super::{
    emsmdb::{Ctx, Fol, RopError, RopResult},
    ids::{self, Oid},
    items,
    mbox::{FKind, Fi},
    props::BagExt,
    table::{Row, TKind},
};
use crate::sharing;
use exchange_proto::{
    convert::model::PropBag,
    ids::entryid::EntryId,
    mapi::{
        ErrorCode,
        prop::{OwnedPropValue, PropKey, PropValue, tags},
        rop::{
            DecodedRop, RopRequest,
            requests::{GetPermissionsTable, GetRulesTable, ModifyPermissions, ModifyRules},
        },
    },
};
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// Rules one folder may keep.
const MAX_RULES: usize = 200;

pub fn exchange_to_share(r: i32) -> u32 {
    let mut b = 0;
    if r & 0x1 != 0 {
        b |= sharing::READ;
    }
    if r & 0x2 != 0 {
        b |= sharing::ADD;
    }
    if r & (0x40 | 0x10) != 0 {
        b |= sharing::REMOVE;
    }
    if r & (0x20 | 0x8) != 0 {
        b |= sharing::SEEN | sharing::KEYWORDS;
    }
    // anything beyond reading needs reading, and a share with no read right is not a share
    if b != 0 { b | sharing::READ } else { 0 }
}

pub fn share_to_exchange(b: u32) -> i32 {
    let mut r = 0x400;
    if b & sharing::READ != 0 {
        r |= 0x1;
    }
    if b & sharing::ADD != 0 {
        r |= 0x2;
    }
    if b & sharing::REMOVE != 0 {
        r |= 0x40 | 0x10;
    }
    if b & (sharing::SEEN | sharing::KEYWORDS) != 0 {
        r |= 0x20 | 0x8;
    }
    r
}

impl Ctx<'_, '_> {
    pub fn dispatch_rules(&mut self, rop: &DecodedRop<'_>, index: u8) -> RopResult {
        use RopRequest as R;
        match &rop.request {
            R::GetPermissionsTable(r) => self.get_permissions_table(rop, r),
            R::ModifyPermissions(r) => self.modify_permissions(rop, index, r),
            R::GetRulesTable(r) => self.get_rules_table(rop, r),
            R::ModifyRules(r) => self.modify_rules(rop, index, r),
            // search folders, categorised views and collapse state are not built
            R::GetSearchCriteria(_) => Err(RopError::Code(ErrorCode::NOT_SEARCH_FOLDER)),
            R::SetSearchCriteria(_)
            | R::GetCollapseState(_)
            | R::SetCollapseState(_)
            | R::ExpandRow(_)
            | R::CollapseRow(_) => Err(RopError::Code(ErrorCode::NOT_SUPPORTED)),
            _ => Err(RopError::Code(ErrorCode::NOT_SUPPORTED)),
        }
    }

    fn get_permissions_table(
        &mut self,
        rop: &DecodedRop<'_>,
        r: &GetPermissionsTable,
    ) -> RopResult {
        let (owner, oid) = self.folder_target(rop.header.input_handle)?;
        self.folder(owner, &oid)?;
        self.open_table(
            rop.header.input_handle,
            r.output_handle_index,
            TKind::Perms {
                fol: Fol { owner, oid },
            },
            true,
        )?;
        self.respond_empty(rop, r.output_handle_index)
    }

    fn get_rules_table(&mut self, rop: &DecodedRop<'_>, r: &GetRulesTable) -> RopResult {
        let (owner, oid) = self.folder_target(rop.header.input_handle)?;
        self.folder(owner, &oid)?;
        self.open_table(
            rop.header.input_handle,
            r.output_handle_index,
            TKind::Rules {
                fol: Fol { owner, oid },
            },
            true,
        )?;
        self.respond_empty(rop, r.output_handle_index)
    }

    /// The members of a mail folder's permissions: the shares, with the principal ids and addresses they stand for, in a stable order.
    fn members(&mut self, f: &Fi) -> Result<Vec<(String, String, u32)>, RopError> {
        if f.kind != FKind::Mail || f.oid.owner != self.me() {
            return Ok(Vec::new());
        }
        let shares: BTreeMap<String, u32> = self
            .j
            .store
            .read(|c| sharing::shares_of(c, f.oid.owner, f.oid.n))
            .map_err(|_| RopError::Code(ErrorCode::ERROR))?;
        if shares.is_empty() {
            return Ok(Vec::new());
        }
        let ids: Vec<&String> = shares.keys().collect();
        let got = self
            .mb(f.oid.owner)
            .call("Principal/get", json!({"ids": ids}))?;
        let mut out = Vec::new();
        for (pid, rights) in shares {
            let email = got["list"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|p| p["id"] == json!(pid))
                .and_then(|p| p["email"].as_str())
                .unwrap_or_default()
                .to_string();
            out.push((pid, email, rights));
        }
        Ok(out)
    }

    pub fn permission_rows(&mut self, fol: &Fol) -> Result<Vec<Row>, RopError> {
        let f = self.folder(fol.owner, &fol.oid)?;
        let mut rows = Vec::new();
        for (id, name) in [(0i64, ""), (-1, "")] {
            let mut b = PropBag::new();
            b.put_i64(tags::MEMBER_ID, id);
            b.put_str(tags::MEMBER_NAME, name);
            b.put_i32(tags::MEMBER_RIGHTS, 0);
            rows.push(Row {
                key: id as u64,
                bag: b,
            });
        }
        for (i, (_, email, rights)) in self.members(&f)?.into_iter().enumerate() {
            let mut b = PropBag::new();
            b.put_i64(tags::MEMBER_ID, i as i64 + 1);
            b.put_str(tags::MEMBER_NAME, &email);
            b.put_i32(tags::MEMBER_RIGHTS, share_to_exchange(rights));
            if let Some(acct) = self.j.store.account_by_email(&email).ok().flatten() {
                let mut e = Vec::new();
                let dn = ids::dn(acct);
                let _ = EntryId::AddressBook(exchange_proto::ids::entryid::AddressBookEntryId {
                    flags: 0,
                    display_type: 0,
                    dn: std::borrow::Cow::Borrowed(dn.as_bytes()),
                })
                .encode(&mut e);
                b.put_bin(tags::ENTRY_ID, &e);
            }
            rows.push(Row {
                key: i as u64 + 1,
                bag: b,
            });
        }
        Ok(rows)
    }

    fn modify_permissions(
        &mut self,
        rop: &DecodedRop<'_>,
        index: u8,
        r: &ModifyPermissions<'_>,
    ) -> RopResult {
        let (owner, oid) = self.folder_target(rop.header.input_handle)?;
        let f = self.folder(owner, &oid)?;
        // only the owner shares a mail folder, and only mail folders are shared
        if owner != self.me() || f.kind != FKind::Mail {
            return Err(RopError::Code(ErrorCode::NOT_SUPPORTED));
        }
        let members = self.members(&f)?;
        let mb = self.mb(owner);
        let mut patch = serde_json::Map::new();
        if r.modify_flags & 1 != 0 {
            patch.insert("shareWith".into(), Value::Null);
        }
        for row in r.permissions_data.iter() {
            let (mut member_id, mut rights, mut entry) = (None, None, None);
            for (tag, v) in row.values.iter() {
                match (tag.id(), v) {
                    (id, PropValue::I64(n)) if id == tags::MEMBER_ID.id() => member_id = Some(n),
                    (id, PropValue::I32(n)) if id == tags::MEMBER_RIGHTS.id() => rights = Some(n),
                    (id, PropValue::Binary(b)) if id == tags::ENTRY_ID.id() => {
                        entry = Some(b.to_vec())
                    }
                    _ => {}
                }
            }
            match row.flags {
                // add: the member is named by an address book entry id
                1 => {
                    let acct = entry
                        .as_deref()
                        .and_then(|e| EntryId::decode(e).ok())
                        .and_then(|e| match e {
                            EntryId::AddressBook(a) => ids::acct_from_dn(&a.dn),
                            _ => None,
                        });
                    let Some(acct) = acct else {
                        return Err(RopError::Code(ErrorCode::NOT_FOUND));
                    };
                    let email = self
                        .j
                        .store
                        .account_row(acct)
                        .ok()
                        .flatten()
                        .map(|r| r.email)
                        .ok_or(ErrorCode::NOT_FOUND)?;
                    let q = mb.call("Principal/query", json!({"filter": {"email": email}}))?;
                    let Some(pid) = q["ids"][0].as_str() else {
                        return Err(RopError::Code(ErrorCode::NOT_FOUND));
                    };
                    let bits = exchange_to_share(rights.unwrap_or(0));
                    patch.insert(
                        format!("shareWith/{pid}"),
                        if bits == 0 {
                            Value::Null
                        } else {
                            sharing::rights_json(bits)
                        },
                    );
                }
                // modify or remove: the member is a row id of the table as it was listed
                2 | 4 => {
                    let Some(n) = member_id.filter(|n| *n >= 1) else {
                        continue;
                    };
                    let Some((pid, _, _)) = members.get(n as usize - 1) else {
                        return Err(RopError::Code(ErrorCode::NOT_FOUND));
                    };
                    let bits = if row.flags == 4 {
                        0
                    } else {
                        exchange_to_share(rights.unwrap_or(0))
                    };
                    patch.insert(
                        format!("shareWith/{pid}"),
                        if bits == 0 {
                            Value::Null
                        } else {
                            sharing::rights_json(bits)
                        },
                    );
                }
                _ => return Err(RopError::Code(ErrorCode::INVALID_PARAM)),
            }
        }
        if !patch.is_empty() {
            let res = mb.call(
                "Mailbox/set",
                json!({"update": {f.oid.jmap(): Value::Object(patch)}}),
            )?;
            if let Some(e) = res["notUpdated"].get(f.oid.jmap()) {
                return Err(RopError::Code(super::mbox::set_error(e)));
            }
        }
        self.forget_folders();
        self.respond_empty(rop, index)
    }

    // --- rules ---

    fn rules_target(&mut self, owner: u32, oid: &Oid) -> Result<Fi, RopError> {
        let f = self.folder(owner, oid)?;
        // rules run for the Inbox of the signed-in account only
        if owner != self.me() || f.role.as_deref() != Some("inbox") {
            return Err(RopError::Code(ErrorCode::NOT_SUPPORTED));
        }
        Ok(f)
    }

    pub fn rule_rows(&mut self, fol: &Fol) -> Result<Vec<Row>, RopError> {
        let f = self.rules_target(fol.owner, &fol.oid)?;
        let mut rows = Vec::new();
        for (id, bag) in stored_rules(&self.j.store, fol.owner, &f) {
            rows.push(Row { key: id, bag });
        }
        Ok(rows)
    }

    fn modify_rules(&mut self, rop: &DecodedRop<'_>, index: u8, r: &ModifyRules<'_>) -> RopResult {
        let (owner, oid) = self.folder_target(rop.header.input_handle)?;
        let f = self.rules_target(owner, &oid)?;
        let store = &self.j.store;
        let mut rules: BTreeMap<u64, PropBag> =
            stored_rules(store, owner, &f).into_iter().collect();
        if r.modify_rules_flags & 1 != 0 {
            rules.clear();
        }
        for row in r.rules_data.iter() {
            let mut bag = PropBag::new();
            for (tag, v) in row.values.iter() {
                bag.set(PropKey::tag(tag.id()), v.to_owned_value());
            }
            let id = match bag.get_tag(tags::RULE_ID) {
                Some(OwnedPropValue::I64(n)) => Some(*n as u64),
                _ => None,
            };
            match row.flags {
                1 => {
                    if rules.len() >= MAX_RULES {
                        return Err(RopError::Code(ErrorCode::TOO_BIG));
                    }
                    let new = rules.keys().max().copied().unwrap_or(0) + 1;
                    bag.put_i64(tags::RULE_ID, new as i64);
                    rules.insert(new, bag);
                }
                2 => {
                    let id = id.ok_or(ErrorCode::NOT_FOUND)?;
                    let cur = rules.get_mut(&id).ok_or(ErrorCode::NOT_FOUND)?;
                    for (k, v) in bag.iter() {
                        cur.set(k.clone(), v.clone());
                    }
                }
                4 => {
                    rules.remove(&id.ok_or(ErrorCode::NOT_FOUND)?);
                }
                _ => return Err(RopError::Code(ErrorCode::INVALID_PARAM)),
            }
        }
        // one write: the folder's rules are replaced as a set
        let prefix = format!("{}/", f.oid.jmap());
        let _ = store.txn(|t| {
            t.tx.execute(
                "DELETE FROM exchange_props WHERE account_id=? AND kind='r' AND id LIKE ?",
                rusqlite::params![owner, format!("{prefix}%")],
            )?;
            Ok(())
        });
        for (id, bag) in rules {
            items::save_props(store, owner, 'r', &format!("{prefix}{id}"), &bag);
        }
        self.respond_empty(rop, index)
    }
}

fn stored_rules(store: &crate::store::Store, owner: u32, f: &Fi) -> Vec<(u64, PropBag)> {
    let prefix = format!("{}/", f.oid.jmap());
    let ids: Vec<String> = store
        .read(|c| {
            let mut st = c.prepare("SELECT DISTINCT id FROM exchange_props WHERE account_id=? AND kind='r' AND id LIKE ?")?;
            Ok(st.query_map(rusqlite::params![owner, format!("{prefix}%")], |r| r.get(0))?.collect::<Result<Vec<String>, _>>()?)
        })
        .unwrap_or_default();
    ids.into_iter()
        .filter_map(|id| {
            id.strip_prefix(&prefix)
                .and_then(|n| n.parse::<u64>().ok())
                .map(|n| (n, items::load_props(store, owner, 'r', &id)))
        })
        .collect()
}
