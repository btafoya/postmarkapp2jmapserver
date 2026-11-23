//! Name resolution, distribution lists, personas and photos (DESIGN-exchange.md section 8, GAL). The directory is the same-domain accounts and aliases only
//! (the sharing rule), plus the signed-in user's own contacts; an alias with more than one target is a distribution list.
//!
//! Ported in behaviour from Stalwart's crates/exchange/src/ews/{directory,people}.rs: SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>, SPDX-License-Identifier: AGPL-3.0-only

use super::{
    Cx, R, Reply, fail, from_jmap,
    ids::{self, Kind},
    no_item, result,
};
use axum::body::Bytes;
use exchange_proto::ews::{
    MessageResult, Operation, Paging, Status,
    persona::{PersonaEntry, PersonaFieldSet, PersonaKind},
    requests::{
        people::{FindPeople, GetPersona, GetUserPhoto},
        resolve::{ExpandDl, ResolveNames},
    },
    responses::{
        ShapeB,
        people::{FindPeopleBody, GetPersonaBody, GetUserPhotoBody},
        resolve::{ExpandDlMessage, Resolution, ResolveNamesMessage},
    },
    schema::{DistinguishedFolderName, MailboxType, ResolveNamesSearchScope, ResponseCode},
    types::{
        address::EmailAddress,
        ids::{EwsIdStr, ItemId, TargetFolderId},
        value::XBinary,
    },
};
use rusqlite::OptionalExtension;
use serde_json::json;
use std::borrow::Cow;

const MAX_RESULTS: usize = 100;

/// One directory entry: an address, a display name, whether it is a list, and (for a list) its members.
struct Entry {
    email: String,
    name: String,
    list: Option<Vec<String>>,
}

fn local_name(email: &str) -> String {
    let l = email.split('@').next().unwrap_or(email);
    let mut c = l.chars();
    c.next()
        .map(|f| f.to_uppercase().collect::<String>() + c.as_str())
        .unwrap_or_default()
}

fn directory(cx: &Cx) -> R<Vec<Entry>> {
    let s = cx.store();
    let me = s
        .account_row(cx.me)
        .map_err(|e| from_jmap(&e.to_string()))?
        .ok_or_else(no_item)?;
    let mut out: Vec<Entry> = s
        .accounts_in_domain(me.domain_id)
        .map_err(|e| from_jmap(&e.to_string()))?
        .into_iter()
        .filter(|a| a.enabled && a.email.contains('@'))
        .map(|a| Entry {
            name: local_name(&a.email),
            email: a.email,
            list: None,
        })
        .collect();
    for a in s
        .aliases(me.domain_id)
        .map_err(|e| from_jmap(&e.to_string()))?
    {
        if a.address.starts_with("*@") || out.iter().any(|e| e.email == a.address) {
            continue;
        }
        let list = (a.targets.len() > 1).then_some(a.targets.clone());
        out.push(Entry {
            name: local_name(&a.address),
            email: a.address,
            list,
        });
    }
    Ok(out)
}

fn hit(e: &Entry, q: &str) -> bool {
    e.email.to_lowercase().contains(q) || e.name.to_lowercase().contains(q)
}

fn mailbox(name: &str, email: &str, ty: MailboxType) -> EmailAddress<'static> {
    EmailAddress {
        name: Some(Cow::Owned(name.to_string())),
        email_address: Some(Cow::Owned(email.to_string())),
        routing_type: Some(Cow::Borrowed("SMTP")),
        mailbox_type: Some(ty),
        ..Default::default()
    }
}

/// Contacts of mine matching a text, as (name, address).
fn my_contacts(cx: &Cx, q: &str) -> R<Vec<(String, String)>> {
    let ids = cx.mine(
        "ContactCard/query",
        json!({"filter": {"text": q}, "limit": 50}),
    )?;
    let ids: Vec<String> = ids["ids"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|i| i.as_str().map(String::from))
        .collect();
    if ids.is_empty() {
        return Ok(vec![]);
    }
    let got = cx.mine("ContactCard/get", json!({"ids": ids}))?;
    Ok(got["list"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|c| {
            let email = c["emails"]
                .as_object()?
                .values()
                .find_map(|e| e["address"].as_str())?
                .to_string();
            Some((
                c["name"]["full"]
                    .as_str()
                    .map(String::from)
                    .unwrap_or_else(|| local_name(&email)),
                email,
            ))
        })
        .collect())
}

pub(crate) fn resolve_names(cx: &Cx, r: &ResolveNames<'_>) -> Reply {
    let out = (|| {
        let q = r.unresolved_entry.trim();
        let q = q
            .strip_prefix("SMTP:")
            .or_else(|| q.strip_prefix("smtp:"))
            .unwrap_or(q)
            .to_lowercase();
        if q.is_empty() || q.len() > 256 {
            return Err(fail(
                ResponseCode::ErrorInvalidNameForNameResolution,
                "The name to resolve is not valid.",
            ));
        }
        let scope = r.search_scope;
        let mut found: Vec<(String, String, MailboxType)> = vec![];
        if scope != ResolveNamesSearchScope::Contacts {
            for e in directory(cx)?.iter().filter(|e| hit(e, &q)) {
                found.push((
                    e.name.clone(),
                    e.email.clone(),
                    if e.list.is_some() {
                        MailboxType::PublicDL
                    } else {
                        MailboxType::Mailbox
                    },
                ));
            }
        }
        if !matches!(scope, ResolveNamesSearchScope::ActiveDirectory) {
            for (n, a) in my_contacts(cx, &q)? {
                if !found.iter().any(|f| f.1.eq_ignore_ascii_case(&a)) {
                    found.push((n, a, MailboxType::Contact));
                }
            }
        }
        // the exact address first, then the rest in directory order
        found.sort_by_key(|f| !f.1.eq_ignore_ascii_case(&q));
        found.truncate(MAX_RESULTS);
        Ok(found)
    })();
    let msg = match out {
        Err(super::Fail(code, text)) => MessageResult::<ResolveNamesMessage<'static>> {
            status: Status::error(code, text),
            body: None,
        },
        Ok(f) if f.is_empty() => MessageResult {
            status: Status::error(
                ResponseCode::ErrorNameResolutionNoResults,
                "No results were found.",
            ),
            body: None,
        },
        Ok(f) => {
            let n = f.len() as i32;
            let body = ResolveNamesMessage {
                paging: Paging {
                    indexed_paging_offset: None,
                    numerator_offset: None,
                    absolute_denominator: None,
                    includes_last_item_in_range: Some(true),
                    total_items_in_view: n,
                },
                resolutions: f
                    .iter()
                    .map(|(name, email, ty)| Resolution {
                        mailbox: mailbox(name, email, *ty),
                        contact: None,
                    })
                    .collect(),
            };
            let status = if n > 1 {
                Status::warning(
                    ResponseCode::ErrorNameResolutionMultipleResults,
                    "Multiple results were found.",
                )
            } else {
                Status::SUCCESS
            };
            MessageResult {
                status,
                body: Some(body),
            }
        }
    };
    cx.shape_a(Operation::ResolveNames, vec![msg])
}

pub(crate) fn expand_dl(cx: &Cx, r: &ExpandDl<'_>) -> Reply {
    let out = (|| {
        let addr = r
            .mailbox
            .email_address
            .as_deref()
            .unwrap_or_default()
            .trim()
            .to_lowercase();
        let dir = directory(cx)?;
        let e = dir.iter().find(|e| e.email == addr).ok_or_else(|| {
            fail(
                ResponseCode::ErrorNameResolutionNoResults,
                "No results were found.",
            )
        })?;
        let members = e.list.as_ref().ok_or_else(|| {
            fail(
                ResponseCode::ErrorInvalidItemForOperationExpandDL,
                "That address is not a distribution list.",
            )
        })?;
        let boxes: Vec<_> = members
            .iter()
            .map(|m| mailbox(&local_name(m), m, MailboxType::Mailbox))
            .collect();
        let n = boxes.len() as i32;
        Ok(ExpandDlMessage {
            paging: Paging {
                indexed_paging_offset: None,
                numerator_offset: None,
                absolute_denominator: None,
                includes_last_item_in_range: Some(true),
                total_items_in_view: n,
            },
            mailboxes: boxes,
        })
    })();
    cx.shape_a(Operation::ExpandDL, vec![result(out)])
}

fn persona_id(email: &str) -> ItemId<'static> {
    let hex: String = email
        .to_lowercase()
        .bytes()
        .map(|b| format!("{b:02x}"))
        .collect();
    ItemId {
        id: EwsIdStr::Parsed(Cow::Owned(ids::encode(0, Kind::Persona, &hex))),
        change_key: None,
    }
}

fn unhex(s: &str) -> Option<String> {
    let b: Option<Vec<u8>> = (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect();
    String::from_utf8(b?).ok()
}

fn persona(fields: PersonaFieldSet, name: &str, email: &str, list: bool) -> PersonaEntry<'static> {
    let mut p = PersonaEntry::new(
        fields,
        persona_id(email),
        if list {
            PersonaKind::DistributionList
        } else {
            PersonaKind::Person
        },
    );
    p.display_name = Some(Cow::Owned(name.to_string()));
    p.file_as = Some(Cow::Owned(name.to_string()));
    p.given_name = Some(Cow::Owned(name.to_string()));
    p.email_addresses = vec![mailbox(
        name,
        email,
        if list {
            MailboxType::PublicDL
        } else {
            MailboxType::Mailbox
        },
    )];
    p
}

pub(crate) fn find_people(cx: &Cx, r: &FindPeople<'_>) -> Reply {
    let out = (|| {
        let q = r
            .query_string
            .as_deref()
            .unwrap_or_default()
            .trim()
            .to_lowercase();
        let fields = PersonaFieldSet::from_shape(r.shape.as_ref());
        let in_dir = !matches!(&r.parent_folder_id, Some(TargetFolderId::Distinguished(d)) if d.name != DistinguishedFolderName::Directory);
        let mut people = vec![];
        if in_dir {
            for e in directory(cx)?.iter().filter(|e| q.is_empty() || hit(e, &q)) {
                people.push(persona(fields, &e.name, &e.email, e.list.is_some()));
            }
        }
        if !q.is_empty() {
            for (n, a) in my_contacts(cx, &q)? {
                if !people.iter().any(|p| {
                    p.email_addresses
                        .first()
                        .and_then(|m| m.email_address.as_deref())
                        .is_some_and(|x| x.eq_ignore_ascii_case(&a))
                }) {
                    people.push(persona(fields, &n, &a, false));
                }
            }
        }
        let total = people.len() as i32;
        let (off, max) = (
            r.indexed_page_item_view.offset.max(0) as usize,
            r.indexed_page_item_view
                .max_entries
                .map_or(MAX_RESULTS, |m| (m as usize).min(MAX_RESULTS)),
        );
        let people: Vec<_> = people.into_iter().skip(off).take(max).collect();
        Ok(FindPeopleBody {
            people,
            total_number_of_people_in_view: Some(total),
            first_matching_row_index: Some(off as i32),
            first_loaded_row_index: Some(off as i32),
            transaction_id: None,
        })
    })();
    match out {
        Ok(b) => cx.shape_b(Operation::FindPeople, Status::SUCCESS, Some(b)),
        Err(super::Fail(c, t)) => cx.op_error(Operation::FindPeople, &Status::error(c, t)),
    }
}

pub(crate) fn get_persona(cx: &Cx, r: &GetPersona<'_>) -> Reply {
    let out = (|| {
        let email = match (&r.persona_id, &r.email_address) {
            (Some(p), _) => ids::decode(p.id.as_str())
                .filter(|i| i.kind == Kind::Persona)
                .and_then(|i| unhex(&i.key))
                .ok_or_else(no_item)?,
            (None, Some(a)) => a
                .email_address
                .as_deref()
                .unwrap_or_default()
                .to_lowercase(),
            _ => {
                return Err(fail(
                    ResponseCode::ErrorInvalidRequest,
                    "A persona id or an address is required.",
                ));
            }
        };
        let e = directory(cx)?.into_iter().find(|e| e.email == email);
        let (name, list) = match &e {
            Some(e) => (e.name.clone(), e.list.is_some()),
            None => (
                my_contacts(cx, &email)?
                    .into_iter()
                    .find(|c| c.1.eq_ignore_ascii_case(&email))
                    .ok_or_else(no_item)?
                    .0,
                false,
            ),
        };
        Ok(GetPersonaBody {
            persona: persona(PersonaFieldSet::all(), &name, &email, list),
        })
    })();
    match out {
        Ok(b) => cx.shape_b(Operation::GetPersona, Status::SUCCESS, Some(b)),
        Err(super::Fail(c, t)) => cx.op_error(Operation::GetPersona, &Status::error(c, t)),
    }
}

/// An account's photo (`account_photos`, set on /ui/me). Same-domain only; no photo, or an address that is not a visible account, is a plain 404 as Stalwart does.
// ponytail: SetUserPhoto is not parsed by the codec (the request has no typed form in exchange-proto 1.2.0), so it answers ErrorInvalidOperation; photos are uploaded on /ui/me.
pub(crate) fn get_user_photo(cx: &Cx, r: &GetUserPhoto<'_>) -> Reply {
    let s = cx.store();
    let photo = (|| -> Option<(String, Vec<u8>)> {
        let me = s.account_row(cx.me).ok()??;
        let who = s.account_by_email(&r.email.trim().to_lowercase()).ok()??;
        let row = s.account_row(who).ok()??;
        if row.domain_id != me.domain_id || !row.enabled {
            return None;
        }
        s.read(|c| {
            Ok(c.query_row(
                "SELECT mime, bytes FROM account_photos WHERE account_id=?",
                [who],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?)),
            )
            .optional()?)
        })
        .ok()?
    })();
    match photo {
        Some((_, bytes)) => {
            let mut out = Vec::new();
            cx.env(&mut out).body(&ShapeB {
                op: Operation::GetUserPhoto,
                status: Status::SUCCESS,
                body: Some(GetUserPhotoBody {
                    has_changed: true,
                    picture_data: Some(XBinary::Bytes(Bytes::from(bytes))),
                }),
            });
            Reply::Xml(out)
        }
        None => Reply::NotFound,
    }
}
