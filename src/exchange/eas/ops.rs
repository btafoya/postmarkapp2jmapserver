// SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
// SPDX-License-Identifier: AGPL-3.0-only

//! The commands that answer at once besides folders and Sync: Provision, Settings, ItemOperations, MoveItems, MeetingResponse, GetAttachment, Search,
//! ResolveRecipients, SendMail/SmartReply/SmartForward. Each is a translation onto JMAP calls (`Acct::call`), so rights, quota and scheduling are JMAP's.

use super::{
    Ctx, Out, encode, folders, items,
    items::{Item, Opts},
    server_error, status_out,
};
use crate::{
    exchange::model::{self, Folder, Kind},
    outbound,
};
use exchange_proto::{
    common::time::UtcSeconds,
    eas::{
        commands::{
            ItemRange,
            appdata::{ApplicationData, Empty, List, Opaque},
            item_operations::{
                FetchProperties, FetchResult, FileProperties, ItemOperation, ItemOperationResult,
                ItemOperationsRequest, ItemOperationsResponse,
            },
            meeting_response::{
                MeetingResponseRequest, MeetingResponseResponse, MeetingResponseResult,
                UserResponse,
            },
            move_items::{MoveItemsRequest, MoveItemsResponse, MoveItemsResult},
            provision::{
                POLICY_TYPE_WBXML, PolicyDoc, PolicyResponse, ProvisionRequest, ProvisionResponse,
            },
            resolve_recipients::{
                Recipient, RecipientResponse, ResolveRecipientsRequest, ResolveRecipientsResponse,
            },
            search::{
                GalEntry, GalPicture, QueryNode, SearchProperties, SearchRequest, SearchResponse,
                SearchResult, SearchStore, SearchStoreResult,
            },
            send_mail::{ComposeCommand, ComposeRequest, ComposeResponse},
            settings::{
                Account, Accounts, EmailAddresses, OofMessage, OofSettings, SettingsAction,
                SettingsRequest, SettingsResponse, SettingsResult,
            },
        },
        http::Command,
        status::{
            CommonStatus, ItemOperationsStatus, MeetingResponseStatus, MoveItemsStatus,
            PolicyStatus, ProvisionStatus, ResolveRecipientsStatus, SearchStatus, SettingsStatus,
            Status,
        },
        types::{BodyType, Class, EasDateTime},
        wbxml::Decoder,
    },
};
use serde_json::{Value, json};
use std::borrow::Cow;

macro_rules! parse {
    ($c:expr, $cmd:expr, $dec:expr, $t:ty) => {{
        let Some(mut d) = $dec else {
            return status_out($cmd, CommonStatus::INVALID_XML.into());
        };
        match <$t>::parse(&mut d, $c.r.version) {
            Ok(q) => q,
            Err(e) => return status_out($cmd, e.status($cmd)),
        }
    }};
}

/// "collection:item" as Search and SmartReply name an item.
fn split_long(long: &str) -> Option<(&str, &str)> {
    long.split_once(':')
}

// ---------------------------------------------------------------- Provision

/// ponytail: no device policy and no remote wipe (decided): an empty policy document, key 1, and any key is accepted afterwards.
pub fn provision(c: &Ctx, dec: Option<Decoder>) -> Out {
    let q = parse!(c, Command::Provision, dec, ProvisionRequest);
    let policy = q.policy.as_ref().map(|p| {
        if p.policy_type != POLICY_TYPE_WBXML {
            return PolicyResponse {
                policy_type: POLICY_TYPE_WBXML,
                status: PolicyStatus::UNKNOWN_POLICY_TYPE,
                policy_key: None,
                document: None,
            };
        }
        // First round (no key): the document. Acknowledgement (a key): the final key.
        PolicyResponse {
            policy_type: POLICY_TYPE_WBXML,
            status: PolicyStatus::SUCCESS,
            policy_key: Some(1),
            document: p.policy_key.is_none().then(PolicyDoc::default),
        }
    });
    encode(c.r.version, |e| {
        ProvisionResponse {
            device_information: q
                .device_information
                .as_ref()
                .map(|_| SettingsStatus::SUCCESS),
            status: ProvisionStatus::SUCCESS,
            policy,
            remote_wipe: false,
            account_only_remote_wipe: false,
        }
        .encode(e)
    })
}

// ---------------------------------------------------------------- Settings

fn eas_time(s: &Value) -> Option<EasDateTime> {
    s.as_str()
        .and_then(crate::jmap_mail::parse_rfc3339)
        .map(|t| EasDateTime(UtcSeconds(t), 0))
}

pub fn settings(c: &Ctx, dec: Option<Decoder>) -> Out {
    let q = parse!(c, Command::Settings, dec, SettingsRequest);
    let own = items::own_addresses(c);
    let me = c
        .store()
        .account_row(c.a.id)
        .ok()
        .flatten()
        .map(|r| r.email)
        .unwrap_or_default();
    let mut results = Vec::new();
    for a in &q.actions {
        results.push(match a {
            SettingsAction::OofGet { body_type } => {
                let v = match c
                    .a
                    .call("VacationResponse/get", json!({"ids": ["singleton"]}))
                {
                    Ok(v) => v["list"][0].clone(),
                    Err(e) => return server_error(Command::Settings, e),
                };
                let on = v["isEnabled"].as_bool() == Some(true);
                let timed = !v["fromDate"].is_null() || !v["toDate"].is_null();
                let html = body_type.eq_ignore_ascii_case("html");
                let text = if html {
                    v["htmlBody"].as_str().or(v["textBody"].as_str())
                } else {
                    v["textBody"].as_str()
                }
                .unwrap_or_default()
                .to_string();
                // One reply for every sender (decided): the three audiences carry the same message.
                let msg = |i: u8| {
                    let mut m = OofMessage {
                        enabled: Some(Cow::Borrowed(if on { "1" } else { "0" })),
                        reply_message: Some(Cow::Owned(text.clone())),
                        body_type: Some(Cow::Owned(if html { "HTML" } else { "TEXT" }.into())),
                        ..Default::default()
                    };
                    match i {
                        0 => m.applies_to_internal = Some(Empty),
                        1 => m.applies_to_external_known = Some(Empty),
                        _ => m.applies_to_external_unknown = Some(Empty),
                    }
                    m
                };
                let oof = OofSettings {
                    state: Some(if !on {
                        0
                    } else if timed {
                        2
                    } else {
                        1
                    }),
                    start_time: eas_time(&v["fromDate"]),
                    end_time: eas_time(&v["toDate"]),
                    messages: (0..3).map(msg).collect(),
                };
                SettingsResult::Oof {
                    status: SettingsStatus::SUCCESS,
                    get: Some(Box::new(oof)),
                }
            }
            SettingsAction::OofSet(o) => {
                let on = o.state.unwrap_or(0) != 0;
                let text = o
                    .messages
                    .iter()
                    .find(|m| m.applies_to_internal.is_some())
                    .or(o.messages.first())
                    .and_then(|m| m.reply_message.as_deref())
                    .unwrap_or_default();
                let mut patch = json!({"isEnabled": on});
                if !text.is_empty() {
                    patch["textBody"] = json!(text);
                }
                let when = |t: Option<EasDateTime>| {
                    t.map(|t| Value::String(crate::jmap_mail::rfc3339(t.0.0)))
                        .unwrap_or(Value::Null)
                };
                if o.state == Some(2) {
                    patch["fromDate"] = when(o.start_time);
                    patch["toDate"] = when(o.end_time);
                } else {
                    patch["fromDate"] = Value::Null;
                    patch["toDate"] = Value::Null;
                }
                let ok =
                    c.a.call(
                        "VacationResponse/set",
                        json!({"update": {"singleton": patch}}),
                    )
                    .map(|r| r["notUpdated"].get("singleton").is_none())
                    .unwrap_or(false);
                SettingsResult::Oof {
                    status: if ok {
                        SettingsStatus::SUCCESS
                    } else {
                        SettingsStatus::INVALID_ARGUMENTS
                    },
                    get: None,
                }
            }
            SettingsAction::DeviceInformationSet(_) => SettingsResult::DeviceInformation {
                status: SettingsStatus::SUCCESS,
            },
            SettingsAction::DevicePasswordSet { .. } | SettingsAction::DevicePasswordTooLong => {
                SettingsResult::DevicePassword {
                    status: SettingsStatus::DENIED_BY_POLICY,
                }
            }
            SettingsAction::UserInformationGet => {
                let ea = EmailAddresses {
                    smtp_addresses: own.iter().map(|a| Cow::Owned(a.clone())).collect(),
                    primary_smtp_address: Some(Cow::Owned(me.clone())),
                };
                let acct = Account {
                    account_id: Some(Cow::Borrowed("1")),
                    account_name: Some(Cow::Owned(me.clone())),
                    user_display_name: Some(Cow::Owned(me.clone())),
                    send_disabled: Some(false),
                    email_addresses: Some(ea.clone()),
                };
                SettingsResult::UserInformation {
                    status: SettingsStatus::SUCCESS,
                    email_addresses: Some(ea),
                    accounts: Some(Accounts { 0: vec![acct] }),
                }
            }
            SettingsAction::RightsManagementInformationGet => {
                SettingsResult::RightsManagementInformation {
                    status: SettingsStatus::SUCCESS,
                    templates: None,
                }
            }
        });
    }
    encode(c.r.version, |e| {
        SettingsResponse {
            status: SettingsStatus::SUCCESS,
            results,
        }
        .encode(e)
    })
}

// ---------------------------------------------------------------- ItemOperations

fn opts_of(o: &exchange_proto::eas::commands::item_operations::FetchOptions) -> Opts {
    Opts {
        prefs: o.body_preferences.to_vec(),
        mime_support: o.mime_support.unwrap_or(0),
        ..Default::default()
    }
}

pub fn item_operations(c: &Ctx, dec: Option<Decoder>) -> Out {
    let q = parse!(c, Command::ItemOperations, dec, ItemOperationsRequest);
    let all = match model::folders(&c.a) {
        Ok(f) => f,
        Err(e) => return server_error(Command::ItemOperations, e),
    };
    let own = items::own_addresses(c);
    // Items are rendered after the loop (the wire structs borrow them).
    enum Res {
        Fetch {
            status: ItemOperationsStatus,
            coll: Option<String>,
            item: Option<String>,
            class: Option<Class>,
            data: Option<Item>,
            file: Option<(String, Vec<u8>, Option<ItemRange>)>,
            file_ref: Option<String>,
        },
        Empty(ItemOperationsStatus, String),
        Move(ItemOperationsStatus, Vec<u8>),
    }
    let mut res = Vec::new();
    for op in &q.operations {
        res.push(match op {
            ItemOperation::EmptyFolderContents { collection_id, .. } => {
                let st = match all.iter().find(|f| &f.id == collection_id.as_ref()) {
                    None => ItemOperationsStatus::NOT_FOUND,
                    Some(f) => match empty_folder(c, f) {
                        Ok(()) => ItemOperationsStatus::SUCCESS,
                        Err(e) => {
                            tracing::warn!("eas empty folder: {e}");
                            ItemOperationsStatus::SERVER_ERROR
                        }
                    },
                };
                Res::Empty(st, collection_id.to_string())
            }
            ItemOperation::Move {
                conversation_id,
                dst_fld_id,
                ..
            } => {
                let st = match move_conversation(c, &all, conversation_id, dst_fld_id) {
                    Ok(true) => ItemOperationsStatus::SUCCESS,
                    Ok(false) => ItemOperationsStatus::NOT_FOUND,
                    Err(_) => ItemOperationsStatus::SERVER_ERROR,
                };
                Res::Move(st, conversation_id.to_vec())
            }
            ItemOperation::Fetch(f) => {
                if f.store.as_ref() != "Mailbox" {
                    Res::Fetch {
                        status: ItemOperationsStatus::BAD_URI,
                        coll: None,
                        item: None,
                        class: None,
                        data: None,
                        file: None,
                        file_ref: None,
                    }
                } else if let Some(fr) = &f.file_reference {
                    let got = fr
                        .split_once(':')
                        .and_then(|(e, n)| n.parse::<usize>().ok().map(|n| (e, n)));
                    match got.map(|(e, n)| items::attachment(c, e, n)) {
                        Some(Ok(Some((ct, bytes)))) => Res::Fetch {
                            status: ItemOperationsStatus::SUCCESS,
                            coll: None,
                            item: None,
                            class: None,
                            data: None,
                            file: Some((ct, bytes, f.options.range)),
                            file_ref: Some(fr.to_string()),
                        },
                        _ => Res::Fetch {
                            status: ItemOperationsStatus::NOT_FOUND,
                            coll: None,
                            item: None,
                            class: None,
                            data: None,
                            file: None,
                            file_ref: Some(fr.to_string()),
                        },
                    }
                } else {
                    let (coll, item) = match (&f.collection_id, &f.server_id, &f.long_id) {
                        (Some(c), Some(s), _) => (c.to_string(), s.to_string()),
                        (_, _, Some(l)) => match split_long(l) {
                            Some((c, s)) => (c.to_string(), s.to_string()),
                            None => (String::new(), String::new()),
                        },
                        _ => (String::new(), String::new()),
                    };
                    let folder = all.iter().find(|x| x.id == coll);
                    let loaded = match folder {
                        Some(fo) if items::id_fits(fo.kind, &item) => {
                            items::load(c, fo, std::slice::from_ref(&item), &opts_of(&f.options))
                                .ok()
                                .and_then(|v| v.into_iter().next())
                        }
                        _ => None,
                    };
                    match (folder, loaded) {
                        (Some(fo), Some((_, it))) => Res::Fetch {
                            status: ItemOperationsStatus::SUCCESS,
                            coll: Some(coll),
                            item: Some(item),
                            class: Some(items::class_of(fo.kind)),
                            data: Some(it),
                            file: None,
                            file_ref: None,
                        },
                        _ => Res::Fetch {
                            status: ItemOperationsStatus::NOT_FOUND,
                            coll: Some(coll),
                            item: Some(item),
                            class: None,
                            data: None,
                            file: None,
                            file_ref: None,
                        },
                    }
                }
            }
        });
    }
    let results: Vec<ItemOperationResult> = res
        .iter()
        .map(|r| match r {
            Res::Empty(s, id) => ItemOperationResult::EmptyFolderContents {
                status: *s,
                collection_id: id,
            },
            Res::Move(s, id) => ItemOperationResult::Move {
                status: *s,
                conversation_id: id,
            },
            Res::Fetch {
                status,
                coll,
                item,
                class,
                data,
                file,
                file_ref,
            } => ItemOperationResult::Fetch(FetchResult {
                status: *status,
                collection_id: coll.as_deref(),
                server_id: item.as_deref(),
                long_id: None,
                class: *class,
                link_id: None,
                file_reference: file_ref.as_deref(),
                properties: match (data, file) {
                    (Some(d), _) => d.data(&own, c.r.version).map(FetchProperties::Item),
                    (_, Some((ct, bytes, range))) => {
                        let total = bytes.len() as u64;
                        let (lo, hi) = range.map_or((0, bytes.len().saturating_sub(1)), |r| {
                            (
                                r.start as usize,
                                (r.end as usize).min(bytes.len().saturating_sub(1)),
                            )
                        });
                        let slice = if lo <= hi && lo < bytes.len() {
                            &bytes[lo..=hi]
                        } else {
                            &[][..]
                        };
                        Some(FetchProperties::File(FileProperties {
                            content_type: Some(ct),
                            range: range.is_some().then(|| ItemRange {
                                start: lo as u32,
                                end: hi as u32,
                            }),
                            total: Some(total),
                            data: Some(slice),
                            part: None,
                            version: None,
                        }))
                    }
                    _ => None,
                },
            }),
        })
        .collect();
    encode(c.r.version, |e| {
        ItemOperationsResponse {
            status: ItemOperationsStatus::SUCCESS,
            results,
        }
        .encode(e)
    })
}

fn empty_folder(c: &Ctx, f: &Folder) -> Result<(), String> {
    let ids = items::members(c, f, 0)?;
    for id in ids {
        // Permanent (EmptyFolderContents does not go through Deleted Items).
        items::delete(c, f, &id, &Opts::default()).map_err(|s| format!("status {}", s.0))?;
    }
    Ok(())
}

/// Move every message of a conversation (thread) to a folder; the conversation id is the thread id this server hands out in Sync.
fn move_conversation(c: &Ctx, all: &[Folder], conv: &[u8], dst: &str) -> Result<bool, String> {
    let Some(d) = all
        .iter()
        .find(|f| f.id == dst && matches!(f.kind, Kind::Mail))
    else {
        return Ok(false);
    };
    let Some(first) = conv.get(..4) else {
        return Ok(false);
    };
    let tid = format!(
        "t{:x}",
        u32::from_be_bytes([first[0], first[1], first[2], first[3]])
    );
    let t = c.a.call("Thread/get", json!({"ids": [tid]}))?;
    let ids: Vec<String> = t["list"][0]["emailIds"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(String::from))
        .collect();
    if ids.is_empty() {
        return Ok(false);
    }
    let upd: serde_json::Map<String, Value> = ids
        .iter()
        .map(|i| (i.clone(), json!({"mailboxIds": {d.id.clone(): true}})))
        .collect();
    c.a.call("Email/set", json!({"update": upd}))?;
    Ok(true)
}

// ---------------------------------------------------------------- MoveItems

pub fn move_items(c: &Ctx, dec: Option<Decoder>) -> Out {
    let q = parse!(c, Command::MoveItems, dec, MoveItemsRequest);
    let all = match model::folders(&c.a) {
        Ok(f) => f,
        Err(e) => return server_error(Command::MoveItems, e),
    };
    let mut out: Vec<(String, MoveItemsStatus)> = Vec::new();
    for m in &q.moves {
        let (src, dst) = (
            all.iter().find(|f| f.id == m.src_fld_id.as_ref()),
            all.iter().find(|f| f.id == m.dst_fld_id.as_ref()),
        );
        let id = m.src_msg_id.to_string();
        let st = match (src, dst) {
            (None, _) => MoveItemsStatus::INVALID_SOURCE,
            (_, None) => MoveItemsStatus::INVALID_DESTINATION,
            (Some(s), Some(d)) if s.id == d.id => MoveItemsStatus::SAME_FOLDER,
            // Items stay in folders of their own kind.
            (Some(s), Some(d)) if s.kind != d.kind || !items::id_fits(s.kind, &id) => {
                MoveItemsStatus::INVALID_DESTINATION
            }
            (Some(s), Some(d)) => match move_item(c, s, d, &id) {
                Ok(true) => MoveItemsStatus::SUCCESS,
                Ok(false) => MoveItemsStatus::INVALID_SOURCE,
                Err(_) => MoveItemsStatus::LOCKED,
            },
        };
        out.push((id, st));
    }
    let responses = out
        .iter()
        .map(|(id, st)| MoveItemsResult {
            src_msg_id: id,
            status: *st,
            dst_msg_id: (*st == MoveItemsStatus::SUCCESS).then_some(id.as_str()),
        })
        .collect();
    encode(c.r.version, |e| {
        MoveItemsResponse {
            status: None,
            responses,
        }
        .encode(e)
    })
}

fn move_item(c: &Ctx, s: &Folder, d: &Folder, id: &str) -> Result<bool, String> {
    let (method, patch) = match s.kind {
        Kind::Mail | Kind::Notes => {
            // The item must be in the source folder (a device cannot move what it does not hold there).
            let r = c.a.call(
                "Email/get",
                json!({"ids": [id], "properties": ["mailboxIds"]}),
            )?;
            if r["list"][0]["mailboxIds"][&s.id].as_bool() != Some(true) {
                return Ok(false);
            }
            ("Email/set", json!({"mailboxIds": {d.id.clone(): true}}))
        }
        Kind::Contacts => (
            "ContactCard/set",
            json!({"addressBookIds": {d.id.clone(): true}}),
        ),
        Kind::Calendar | Kind::Tasks => {
            let cal = if d.kind == Kind::Tasks {
                format!("c{}", &d.id[1..])
            } else {
                d.id.clone()
            };
            ("CalendarEvent/set", json!({"calendarIds": {cal: true}}))
        }
    };
    let r = c.a.call(method, json!({"update": {id: patch}}))?;
    Ok(r["notUpdated"].get(id).is_none())
}

// ---------------------------------------------------------------- MeetingResponse

pub fn meeting_response(c: &Ctx, dec: Option<Decoder>) -> Out {
    let q = parse!(c, Command::MeetingResponse, dec, MeetingResponseRequest);
    let all = match model::folders(&c.a) {
        Ok(f) => f,
        Err(e) => return server_error(Command::MeetingResponse, e),
    };
    let mut results: Vec<(Option<String>, MeetingResponseStatus, Option<String>)> = Vec::new();
    for r in &q.requests {
        let (coll, req) = match (&r.collection_id, &r.request_id, &r.long_id) {
            (Some(c), Some(i), _) => (c.to_string(), i.to_string()),
            (_, _, Some(l)) => match split_long(l) {
                Some((c, i)) => (c.to_string(), i.to_string()),
                None => (String::new(), String::new()),
            },
            _ => (String::new(), String::new()),
        };
        let Some(f) = all.iter().find(|f| f.id == coll) else {
            results.push((Some(req), MeetingResponseStatus::INVALID_REQUEST, None));
            continue;
        };
        let answer = match r.user_response {
            UserResponse::Accepted => "accepted",
            UserResponse::Tentative => "tentative",
            UserResponse::Declined => "declined",
        };
        results.push(match respond(c, f, &req, answer) {
            Ok(Some(ev)) => (Some(req), MeetingResponseStatus::SUCCESS, Some(ev)),
            Ok(None) => (Some(req), MeetingResponseStatus::INVALID_REQUEST, None),
            Err(e) => {
                tracing::warn!("eas meeting response: {e}");
                (Some(req), MeetingResponseStatus::SERVER_ERROR, None)
            }
        });
    }
    let results = results
        .iter()
        .map(|(r, s, cal)| MeetingResponseResult {
            request_id: r.as_deref(),
            status: *s,
            calendar_id: cal.as_deref(),
            instance_id: None,
        })
        .collect();
    encode(c.r.version, |e| {
        MeetingResponseResponse { results }.encode(e)
    })
}

/// Answer an invitation: the request is an event in a calendar or the invitation mail. The answer is a `CalendarEvent/set` with
/// `sendSchedulingMessages`, so the reply to the organizer goes out through the existing itip and outbound paths. Returns the event id.
fn respond(c: &Ctx, f: &Folder, req: &str, answer: &str) -> Result<Option<String>, String> {
    let own = items::own_addresses(c);
    let ev_id = match f.kind {
        Kind::Calendar if items::id_fits(f.kind, req) => Some(req.to_string()),
        Kind::Mail if items::id_fits(f.kind, req) => {
            // The invitation mail names the event by uid; the ingest path has normally put the event in the calendar already.
            let Some(ical) = invitation_text(c, req)? else {
                return Ok(None);
            };
            let objs = model::ical_to_jscal(&ical)?;
            let Some(uid) = objs.first().and_then(|o| o["uid"].as_str()) else {
                return Ok(None);
            };
            let q =
                c.a.call("CalendarEvent/query", json!({"filter": {"uid": uid}}))?;
            match q["ids"][0].as_str() {
                Some(id) => Some(id.to_string()),
                None => {
                    // Not in the calendar (the invitation was not accepted at delivery): file it, then answer.
                    let cal = model::folders(&c.a)?
                        .into_iter()
                        .find(|x| x.kind == Kind::Calendar && x.default)
                        .ok_or("no calendar")?;
                    let mut obj = objs[0].clone();
                    obj["calendarIds"] = json!({cal.id: true});
                    let r =
                        c.a.call("CalendarEvent/set", json!({"create": {"n": obj}}))?;
                    r["created"]["n"]["id"].as_str().map(String::from)
                }
            }
        }
        _ => None,
    };
    let Some(id) = ev_id else { return Ok(None) };
    let got = c.a.call("CalendarEvent/get", json!({"ids": [id]}))?;
    let Some(ev) = got["list"].get(0) else {
        return Ok(None);
    };
    let me = ev["participants"]
        .as_object()
        .into_iter()
        .flatten()
        .find(|(_, p)| {
            let a = p["email"].as_str().or_else(|| {
                p["sendTo"]["imip"]
                    .as_str()
                    .map(|s| s.trim_start_matches("mailto:"))
            });
            a.is_some_and(|a| own.iter().any(|o| o.eq_ignore_ascii_case(a)))
        });
    let Some((pid, _)) = me else { return Ok(None) };
    let patch = json!({format!("participants/{pid}/participationStatus"): answer});
    let r = c.a.call(
        "CalendarEvent/set",
        json!({"update": {id.clone(): patch}, "sendSchedulingMessages": true}),
    )?;
    Ok(r["notUpdated"].get(&id).is_none().then_some(id))
}

fn invitation_text(c: &Ctx, email_id: &str) -> Result<Option<String>, String> {
    let r = c.a.call(
        "Email/get",
        json!({"ids": [email_id], "properties": ["blobId"]}),
    )?;
    let Some(blob) = r["list"][0]["blobId"].as_str() else {
        return Ok(None);
    };
    let Some(raw) = c.store().blob(blob).map_err(|e| e.to_string())? else {
        return Ok(None);
    };
    let Some(msg) = mail_parser::MessageParser::default().parse(&raw) else {
        return Ok(None);
    };
    Ok(msg
        .parts()
        .find(|p| {
            p.content_type().is_some_and(|c| {
                c.ctype().eq_ignore_ascii_case("text")
                    && c.subtype()
                        .is_some_and(|s| s.eq_ignore_ascii_case("calendar"))
            })
        })
        .and_then(|p| p.text().map(|t| t.into_owned())))
}

// ---------------------------------------------------------------- GetAttachment

pub fn get_attachment(c: &Ctx) -> Out {
    let Some((e, n)) =
        c.r.attachment_name
            .as_deref()
            .and_then(|a| a.split_once(':'))
            .and_then(|(e, n)| Some((e, n.parse::<usize>().ok()?)))
    else {
        return Out::Http(exchange_proto::eas::status::HttpOutcome::BadRequest);
    };
    match items::attachment(c, e, n) {
        Ok(Some((ct, bytes))) => Out::Raw(ct, bytes),
        Ok(None) => Out::Http(exchange_proto::eas::status::HttpOutcome::BadRequest),
        Err(e) => {
            tracing::error!("eas attachment: {e}");
            Out::Http(exchange_proto::eas::status::HttpOutcome::ServerError)
        }
    }
}

// ---------------------------------------------------------------- Search

pub fn find(_c: &Ctx, _dec: Option<Decoder>) -> Out {
    // ponytail: Find (16.1 mail search) is not served; clients fall back to Search.
    status_out(Command::Find, CommonStatus::COMMAND_NOT_SUPPORTED.into())
}

const MAX_SEARCH: usize = 100;

pub fn search(c: &Ctx, dec: Option<Decoder>) -> Out {
    let q = parse!(c, Command::Search, dec, SearchRequest);
    let range = q
        .options
        .range
        .filter(|r| r.end >= r.start)
        .unwrap_or(ItemRange {
            start: 0,
            end: (MAX_SEARCH - 1) as u32,
        });
    let (start, want) = (
        range.start as usize,
        ((range.end - range.start) as usize + 1).min(MAX_SEARCH),
    );
    let mut text = String::new();
    let mut collection: Option<String> = None;
    for n in &q.query.nodes {
        match n {
            QueryNode::Text(t) | QueryNode::FreeText(t) => {
                if text.is_empty() {
                    text = t.trim().to_string();
                }
            }
            QueryNode::CollectionId(i) => collection = Some(i.to_string()),
            _ => {}
        }
    }
    let version = c.r.version;
    match q.store {
        SearchStore::Gal => {
            let hits = match gal(c, &text) {
                Ok(h) => h,
                Err(e) => return server_error(Command::Search, e),
            };
            let total = hits.len();
            let want_pic = q.options.picture.is_some();
            let page: Vec<&GalHit> = hits.iter().skip(start).take(want).collect();
            let results: Vec<SearchResult> = page
                .iter()
                .map(|h| SearchResult {
                    class: None,
                    long_id: None,
                    collection_id: None,
                    properties: Some(SearchProperties::Gal(GalEntry {
                        display_name: Some(Cow::Borrowed(&h.name)),
                        alias: Some(Cow::Borrowed(&h.alias)),
                        email_address: Some(Cow::Borrowed(&h.email)),
                        picture: h.photo.as_ref().filter(|_| want_pic).map(|p| GalPicture {
                            status: Some(1),
                            data: Some(Opaque(Cow::Borrowed(p))),
                        }),
                        ..Default::default()
                    })),
                })
                .collect();
            let n = results.len();
            encode(version, |e| {
                SearchResponse {
                    status: Some(SearchStatus::SUCCESS),
                    store: Some(SearchStoreResult {
                        status: SearchStatus::SUCCESS,
                        results,
                        range: (n > 0).then(|| ItemRange {
                            start: start as u32,
                            end: (start + n - 1) as u32,
                        }),
                        total: Some(total as u32),
                    }),
                }
                .encode(e)
            })
        }
        SearchStore::Mailbox => {
            if text.is_empty() {
                return status_out(Command::Search, SearchStatus::INVALID_REQUEST.into());
            }
            let mut filter = json!({"text": text});
            if let Some(cid) = &collection {
                match folders::find(&c.a, cid) {
                    Ok(Some(f)) if f.kind == Kind::Mail => filter["inMailbox"] = json!(f.id),
                    _ => {
                        return status_out(
                            Command::Search,
                            SearchStatus::FOLDER_SYNC_REQUIRED.into(),
                        );
                    }
                }
            }
            let r = match c.a.call(
                "Email/query",
                json!({"filter": filter, "position": start, "limit": want, "calculateTotal": true}),
            ) {
                Ok(r) => r,
                Err(e) => return server_error(Command::Search, e),
            };
            let ids: Vec<String> = r["ids"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|v| v.as_str().map(String::from))
                .collect();
            let total = r["total"].as_u64().unwrap_or(ids.len() as u64) as u32;
            // Each hit names its folder: the first mailbox it is in.
            let meta = match c.a.call(
                "Email/get",
                json!({"ids": ids, "properties": ["id", "mailboxIds"]}),
            ) {
                Ok(m) => m,
                Err(e) => return server_error(Command::Search, e),
            };
            let colls: Vec<(String, String)> = ids
                .iter()
                .filter_map(|i| {
                    let m = meta["list"].as_array()?.iter().find(|m| m["id"] == *i)?;
                    let cid = collection
                        .clone()
                        .or_else(|| m["mailboxIds"].as_object()?.keys().next().cloned())?;
                    Some((i.clone(), cid))
                })
                .collect();
            let o = Opts {
                prefs: q.options.body_preferences.to_vec(),
                mime_support: q.options.mime_support.unwrap_or(0),
                ..Default::default()
            };
            let mail = Folder {
                id: String::new(),
                name: String::new(),
                kind: Kind::Mail,
                role: None,
                default: false,
            };
            let loaded = items::load(c, &mail, &ids, &o).unwrap_or_default();
            let own = items::own_addresses(c);
            let longs: Vec<String> = colls.iter().map(|(i, cid)| format!("{cid}:{i}")).collect();
            let results: Vec<SearchResult> = colls
                .iter()
                .zip(&longs)
                .filter_map(|((id, cid), long)| {
                    let item = &loaded.iter().find(|(i, _)| i == id)?.1;
                    Some(SearchResult {
                        class: Some(Class::Email),
                        long_id: Some(long),
                        collection_id: Some(cid),
                        properties: item.data(&own, version).map(SearchProperties::Item),
                    })
                })
                .collect();
            let n = results.len();
            encode(version, |e| {
                SearchResponse {
                    status: Some(SearchStatus::SUCCESS),
                    store: Some(SearchStoreResult {
                        status: SearchStatus::SUCCESS,
                        results,
                        range: (n > 0).then(|| ItemRange {
                            start: start as u32,
                            end: (start + n - 1) as u32,
                        }),
                        total: Some(total),
                    }),
                }
                .encode(e)
            })
        }
        SearchStore::DocumentLibrary => {
            status_out(Command::Search, SearchStatus::ACCESS_BLOCKED.into())
        }
    }
}

struct GalHit {
    name: String,
    alias: String,
    email: String,
    photo: Option<Vec<u8>>,
}

/// Same-domain directory entries whose name or address contains the text. Never another domain's users (no enumeration across domains).
fn gal(c: &Ctx, text: &str) -> Result<Vec<GalHit>, String> {
    let s = c.store();
    let Some(me) = s.account_row(c.a.id).map_err(|e| e.to_string())? else {
        return Ok(vec![]);
    };
    let t = text.trim().to_lowercase();
    let mut hits = Vec::new();
    for a in s
        .accounts_in_domain(me.domain_id)
        .map_err(|e| e.to_string())?
    {
        if !a.enabled
            || !a.email.contains('@')
            || !(t.is_empty() || a.email.to_lowercase().contains(&t))
        {
            continue;
        }
        let local = a.email.split('@').next().unwrap_or_default().to_string();
        let photo = s
            .read(|cn| {
                use rusqlite::OptionalExtension;
                Ok(cn
                    .query_row(
                        "SELECT bytes FROM account_photos WHERE account_id=?",
                        [a.id],
                        |r| r.get::<_, Vec<u8>>(0),
                    )
                    .optional()?)
            })
            .ok()
            .flatten();
        hits.push(GalHit {
            name: local.clone(),
            alias: local,
            email: a.email,
            photo,
        });
        if hits.len() >= 1000 {
            break;
        }
    }
    Ok(hits)
}

// ---------------------------------------------------------------- ResolveRecipients

pub fn resolve_recipients(c: &Ctx, dec: Option<Decoder>) -> Out {
    let q = parse!(c, Command::ResolveRecipients, dec, ResolveRecipientsRequest);
    let max = q
        .options
        .max_ambiguous_recipients
        .unwrap_or(1)
        .clamp(1, 100) as usize;
    let mut found: Vec<(String, Vec<GalHit>)> = Vec::new();
    for to in &q.to {
        let t = to
            .trim()
            .trim_start_matches('<')
            .trim_end_matches('>')
            .to_string();
        let hits = match gal(c, &t) {
            Ok(h) => h,
            Err(e) => return server_error(Command::ResolveRecipients, e),
        };
        // An exact address beats a substring match.
        let exact: Vec<GalHit> = hits
            .iter()
            .filter(|h| h.email.eq_ignore_ascii_case(&t))
            .map(|h| GalHit {
                name: h.name.clone(),
                alias: h.alias.clone(),
                email: h.email.clone(),
                photo: None,
            })
            .collect();
        found.push((
            to.to_string(),
            if exact.is_empty() {
                hits.into_iter()
                    .take(max.max(2))
                    .map(|h| GalHit { photo: None, ..h })
                    .collect()
            } else {
                exact
            },
        ));
    }
    let responses = found
        .iter()
        .map(|(to, hits)| {
            let (status, shown) = match hits.len() {
                0 => (ResolveRecipientsStatus::NOT_RESOLVED, 0),
                1 => (ResolveRecipientsStatus::SUCCESS, 1),
                n if n <= max => (ResolveRecipientsStatus::AMBIGUOUS, n),
                _ => (ResolveRecipientsStatus::AMBIGUOUS_PARTIAL, max),
            };
            RecipientResponse {
                to,
                status,
                recipient_count: (shown > 0).then_some(shown as u32),
                recipients: hits
                    .iter()
                    .take(shown)
                    .map(|h| Recipient {
                        recipient_type: 1,
                        display_name: &h.name,
                        email_address: &h.email,
                        availability: None,
                        certificates: None,
                        pictures: vec![],
                    })
                    .collect(),
            }
        })
        .collect();
    // ponytail: free/busy and certificates are not returned; the client falls back to its own scheduling assistant.
    encode(c.r.version, |e| {
        ResolveRecipientsResponse {
            status: ResolveRecipientsStatus::SUCCESS,
            responses,
        }
        .encode(e)
    })
}

// ---------------------------------------------------------------- SendMail, SmartReply, SmartForward

fn compose_status(c: ComposeCommand, s: CommonStatus) -> Out {
    encode(exchange_proto::eas::tokens::ProtocolVersion::V141, |e| {
        ComposeResponse {
            command: c,
            status: Some(Status(s.0)),
        }
        .encode(e)
    })
}

pub fn compose(c: &Ctx, dec: Option<Decoder>, cmd: ComposeCommand) -> Out {
    let Some(mut d) = dec else {
        return status_out(c.r.cmd, CommonStatus::INVALID_XML.into());
    };
    let q = match ComposeRequest::parse(&mut d, c.r.version, cmd) {
        Ok(q) => q,
        Err(e) => return status_out(c.r.cmd, e.status(c.r.cmd)),
    };
    if q.mime.is_empty() {
        return compose_status(cmd, CommonStatus::INVALID_MIME);
    }
    // SmartReply and SmartForward add the original to what the device sent (unless it sent the whole message).
    let mut raw = q.mime.to_vec();
    let mut source_id = None;
    if cmd != ComposeCommand::SendMail && !q.replace_mime {
        let src = q.source.as_ref();
        let (coll, item) = match (
            src.and_then(|s| s.folder_id.as_deref()),
            src.and_then(|s| s.item_id.as_deref()),
            src.and_then(|s| s.long_id.as_deref()),
        ) {
            (Some(f), Some(i), _) => (f.to_string(), i.to_string()),
            (_, _, Some(l)) => match split_long(l) {
                Some((f, i)) => (f.to_string(), i.to_string()),
                None => return compose_status(cmd, CommonStatus::INVALID_IDS),
            },
            _ => return compose_status(cmd, CommonStatus::INVALID_IDS),
        };
        match folders::find(&c.a, &coll) {
            Ok(Some(f)) if f.kind == Kind::Mail && items::id_fits(Kind::Mail, &item) => {}
            Ok(_) => return compose_status(cmd, CommonStatus::ITEM_NOT_FOUND),
            Err(e) => return server_error(c.r.cmd, e),
        }
        match with_original(c, &raw, &item, cmd == ComposeCommand::SmartForward) {
            Ok(Some(r)) => raw = r,
            Ok(None) => return compose_status(cmd, CommonStatus::ITEM_NOT_FOUND),
            Err(e) => return server_error(c.r.cmd, e),
        }
        source_id = Some(item);
    }
    let Some(msg) = mail_parser::MessageParser::default().parse(&raw) else {
        return compose_status(cmd, CommonStatus::INVALID_MIME);
    };
    let Some(from) = msg
        .from()
        .and_then(|a| a.first())
        .and_then(|a| a.address())
        .map(str::to_lowercase)
    else {
        return compose_status(cmd, CommonStatus::INVALID_MIME);
    };
    // The device may send only as an address of its own account.
    if !c.store().can_send_as(c.a.id, &from) {
        return compose_status(cmd, CommonStatus::MAIL_SUBMISSION_FAILED);
    }
    let rcpts: Vec<String> = [msg.to(), msg.cc(), msg.bcc()]
        .into_iter()
        .flatten()
        .flat_map(|a| {
            a.mailboxes()
                .filter_map(|m| m.address().map(str::to_lowercase))
                .collect::<Vec<_>>()
        })
        .collect();
    if rcpts.is_empty() {
        return compose_status(cmd, CommonStatus::MESSAGE_HAS_NO_RECIPIENT);
    }
    // ponytail: the message always gets a Sent copy (queue_many_id), whether or not the device asked for SaveInSent.
    match outbound::queue_many_id(c.store(), c.a.id, &raw, &from, &rcpts) {
        Ok(_) => {
            c.j.notify.notify_one();
            if let Some(src) = source_id {
                let kw = if cmd == ComposeCommand::SmartForward {
                    "$forwarded"
                } else {
                    "$answered"
                };
                let _ = c.a.call(
                    "Email/set",
                    json!({"update": {src: {format!("keywords/{kw}"): true}}}),
                );
            }
            Out::Empty
        }
        Err(e) => {
            tracing::warn!("eas send: {e}");
            let s = if e.to_string().to_lowercase().contains("quota") {
                CommonStatus::MAILBOX_QUOTA_EXCEEDED
            } else {
                CommonStatus::MAIL_SUBMISSION_FAILED
            };
            compose_status(cmd, s)
        }
    }
}

/// The device's message with the original quoted below its text (reply) or attached (forward, with the original's attachments).
fn with_original(
    c: &Ctx,
    mine: &[u8],
    original_id: &str,
    forward: bool,
) -> Result<Option<Vec<u8>>, String> {
    use mail_builder::{MessageBuilder, headers::address::Address};
    let r = c.a.call(
        "Email/get",
        json!({"ids": [original_id], "properties": ["blobId"]}),
    )?;
    let Some(blob) = r["list"][0]["blobId"].as_str() else {
        return Ok(None);
    };
    let Some(orig_raw) = c.store().blob(blob).map_err(|e| e.to_string())? else {
        return Ok(None);
    };
    let parser = mail_parser::MessageParser::default();
    let (Some(m), Some(o)) = (parser.parse(mine), parser.parse(&orig_raw)) else {
        return Ok(None);
    };
    let who = o
        .from()
        .and_then(|a| a.first())
        .map(|a| a.name().or(a.address()).unwrap_or("").to_string())
        .unwrap_or_default();
    let when = o.date().map(|d| d.to_rfc822()).unwrap_or_default();
    let head = if forward {
        "---- Forwarded message ----".to_string()
    } else {
        format!("On {when}, {who} wrote:")
    };
    let quote = |t: &str| {
        if forward {
            t.to_string()
        } else {
            t.lines()
                .map(|l| format!("> {l}"))
                .collect::<Vec<_>>()
                .join("\n")
        }
    };
    let mine_text = m.body_text(0).map(|t| t.into_owned()).unwrap_or_default();
    let orig_text = o.body_text(0).map(|t| t.into_owned()).unwrap_or_default();
    let text = format!("{mine_text}\n\n{head}\n{}\n", quote(&orig_text));
    let mut b = MessageBuilder::new()
        .subject(m.subject().unwrap_or_default().to_string())
        .text_body(text);
    let list = |a: Option<mail_parser::AddressList>| -> Vec<Address<'static>> {
        a.map(|a| {
            a.mailboxes()
                .filter_map(|x| {
                    Some(Address::new_address(
                        x.name().map(String::from),
                        x.address()?.to_string(),
                    ))
                })
                .collect()
        })
        .unwrap_or_default()
    };
    for (set, l) in [
        (0, list(m.from())),
        (1, list(m.to())),
        (2, list(m.cc())),
        (3, list(m.bcc())),
    ] {
        if l.is_empty() {
            continue;
        }
        b = match set {
            0 => b.from(Address::new_list(l)),
            1 => b.to(Address::new_list(l)),
            2 => b.cc(Address::new_list(l)),
            _ => b.bcc(Address::new_list(l)),
        };
    }
    if let Some(id) = o.message_id() {
        b = b.in_reply_to(id.to_string());
    }
    if forward {
        for p in o.attachments() {
            let ct = p
                .content_type()
                .map(|c| format!("{}/{}", c.ctype(), c.subtype().unwrap_or("octet-stream")))
                .unwrap_or_else(|| "application/octet-stream".into());
            b = b.attachment(
                ct,
                p.attachment_name().unwrap_or("attachment").to_string(),
                p.decoded().to_vec(),
            );
        }
    }
    // The device's own attachments travel too.
    for p in m.attachments() {
        let ct = p
            .content_type()
            .map(|c| format!("{}/{}", c.ctype(), c.subtype().unwrap_or("octet-stream")))
            .unwrap_or_else(|| "application/octet-stream".into());
        b = b.attachment(
            ct,
            p.attachment_name().unwrap_or("attachment").to_string(),
            p.decoded().to_vec(),
        );
    }
    Ok(Some(b.write_to_vec().map_err(|e| e.to_string())?))
}

#[allow(unused)]
fn _types(_: List<String, 0>, _: Option<ApplicationData>, _: BodyType) {}
