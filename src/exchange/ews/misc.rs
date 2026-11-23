//! Out of office, inbox rules, delegates, free/busy, id conversion, time zones and rooms (DESIGN-exchange.md section 8).
//!
//! * Out of office is `VacationResponse`; one reply for every sender (decided).
//! * Inbox rules are the account's own Sieve script `ews-rules` (a rule's EWS form rides in a comment above its Sieve block); Inbox only, my own mailbox only,
//!   and never activated over another active script.
//! * Delegates are mailbox shares of the Inbox (`Mailbox/set shareWith`); delegates cannot send on behalf (decided).
//! * Free/busy reads a same-domain user's calendars that take part in availability and answers busy or free, never details.
//!
//! Ported in behaviour from Stalwart's crates/exchange/src/ews/{oof,rules,delegate,availability,timezone,convert_id}.rs:
//! SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>, SPDX-License-Identifier: AGPL-3.0-only

use super::{
    Cx, Fail, R, Reply, fail,
    folder::{self, Node},
    from_jmap, ids, no_item, result,
};
use crate::{
    jmap_mail::{parse_rfc3339, rfc3339},
    sharing,
};
use exchange_proto::{
    common::time::{UtcSeconds, XsDuration},
    ews::{
        MessageResult, Operation, Status,
        requests::{
            availability::{GetServerTimeZones, GetUserAvailability},
            delegate::{AddDelegate, GetDelegate, RemoveDelegate, UpdateDelegate},
            oof::{GetUserOofSettings, SetUserOofSettings},
            resolve::ConvertId,
            rules::{GetInboxRules, UpdateInboxRules},
        },
        responses::{
            ShapeD,
            availability::{
                FreeBusyResponse, GetRoomListsBody, GetRoomsBody, GetServerTimeZonesMessage,
                GetUserAvailabilityResponse,
            },
            delegate::{DelegateUserMessage, DeliverMeetingRequestsTail},
            oof::{GetUserOofSettingsResponse, OofSettings, SetUserOofSettingsResponse},
            resolve::ConvertIdMessage,
            rules::{GetInboxRulesBody, UpdateInboxRulesBody},
        },
        schema::{
            DelegateFolderPermissionLevel, DeliverMeetingRequests, ExternalAudience,
            FreeBusyViewKind, IdFormat, LegacyFreeBusy, OofState, ResponseCode,
        },
        types::{
            availability::{MailboxData, TimeWindow},
            delegate::{DelegatePermissions, DelegateUser},
            folder::UserId,
            generated::{CalendarEvent, FreeBusyView},
            ids::AlternateId,
            oof::ReplyBody,
            rule::{Rule, RuleActions, RuleOperation, RulePredicates},
            timezone::{Period, TimeZoneDefinition},
            value::{DateTime, List, Strings},
        },
    },
};
use serde_json::{Value, json};
use std::borrow::Cow;

// ---- out of office ----

fn own_address(cx: &Cx, addr: &str) -> bool {
    let a = addr.trim().to_lowercase();
    cx.store()
        .account_row(cx.me)
        .ok()
        .flatten()
        .is_some_and(|r| r.email == a)
        || cx
            .store()
            .sendable(cx.me)
            .map(|s| s.contains(&a))
            .unwrap_or(false)
}

fn oof_err(cx: &Cx, op: Operation, code: ResponseCode, text: &str) -> Reply {
    cx.op_error(op, &Status::error(code, text))
}

pub(crate) fn get_oof(cx: &Cx, r: &GetUserOofSettings<'_>) -> Reply {
    // only my own settings: another mailbox's out-of-office text is nobody else's to read
    if !own_address(cx, &r.mailbox.address) {
        return oof_err(
            cx,
            Operation::GetUserOofSettings,
            ResponseCode::ErrorAccessDenied,
            "Only your own out-of-office settings can be read.",
        );
    }
    let v = match cx.mine("VacationResponse/get", json!({"ids": ["singleton"]})) {
        Ok(v) => v["list"][0].clone(),
        Err(Fail(c, t)) => return oof_err(cx, Operation::GetUserOofSettings, c, &t),
    };
    let (from, to) = (
        v["fromDate"].as_str().and_then(parse_rfc3339),
        v["toDate"].as_str().and_then(parse_rfc3339),
    );
    let state = match (
        v["isEnabled"].as_bool().unwrap_or(false),
        from.is_some() || to.is_some(),
    ) {
        (false, _) => OofState::Disabled,
        (true, true) => OofState::Scheduled,
        (true, false) => OofState::Enabled,
    };
    let text = v["textBody"].as_str().unwrap_or_default().to_string();
    let reply = || ReplyBody {
        message: Some(Cow::Owned(text.clone())),
        lang: Some(Cow::Borrowed("en-US")),
    };
    let now = crate::store::now();
    let window = TimeWindow {
        start_time: DateTime::utc(UtcSeconds(from.unwrap_or(now))),
        end_time: DateTime::utc(UtcSeconds(to.unwrap_or(now + 86400))),
    };
    let mut out = Vec::new();
    cx.env(&mut out).body(&GetUserOofSettingsResponse {
        status: Status::SUCCESS,
        // one reply for all senders (decided): the audience is always All
        settings: Some(OofSettings {
            oof_state: state,
            external_audience: ExternalAudience::All,
            duration: window,
            internal_reply: reply(),
            external_reply: reply(),
        }),
        allow_external_oof: ExternalAudience::All,
    });
    Reply::Xml(out)
}

pub(crate) fn set_oof(cx: &Cx, r: &SetUserOofSettings<'_>) -> Reply {
    if !own_address(cx, &r.mailbox.address) {
        return oof_err(
            cx,
            Operation::SetUserOofSettings,
            ResponseCode::ErrorAccessDenied,
            "Only your own out-of-office settings can be changed.",
        );
    }
    let s = &r.user_oof_settings;
    let text = s
        .internal_reply
        .as_ref()
        .or(s.external_reply.as_ref())
        .and_then(|b| b.message.as_deref())
        .unwrap_or_default();
    let mut patch = serde_json::Map::new();
    patch.insert("isEnabled".into(), json!(s.oof_state != OofState::Disabled));
    patch.insert(
        "textBody".into(),
        if text.is_empty() {
            Value::Null
        } else {
            json!(text)
        },
    );
    // a reply needs a subject; the server's own default is kept when none was ever set
    patch.insert(
        "subject".into(),
        json!(if text.is_empty() {
            Value::Null
        } else {
            json!("Automatic reply")
        }),
    );
    let (from, to) = match (s.oof_state, &s.duration) {
        (OofState::Scheduled, Some(w)) => (
            w.start_time.to_utc().map(|t| rfc3339(t.0)),
            w.end_time.to_utc().map(|t| rfc3339(t.0)),
        ),
        _ => (None, None),
    };
    if s.oof_state == OofState::Scheduled && (from.is_none() || to.is_none()) {
        return oof_err(
            cx,
            Operation::SetUserOofSettings,
            ResponseCode::ErrorInvalidScheduledOofDuration,
            "A scheduled reply needs a start and an end.",
        );
    }
    patch.insert("fromDate".into(), json!(from));
    patch.insert("toDate".into(), json!(to));
    let res = cx.mine(
        "VacationResponse/set",
        json!({"update": {"singleton": Value::Object(patch)}}),
    );
    let status = match res.and_then(|v| folder::set_updated(&v, "singleton")) {
        Ok(()) => Status::SUCCESS,
        Err(Fail(c, t)) => Status::error(c, t),
    };
    let mut out = Vec::new();
    cx.env(&mut out)
        .body(&SetUserOofSettingsResponse { status });
    Reply::Xml(out)
}

// ---- inbox rules ----

const RULES_SCRIPT: &str = "ews-rules";
const MAX_RULES: usize = 50;
const MAX_STRINGS: usize = 20;
const MAX_STRING: usize = 200;

/// A rule as kept in the script comment and read back (the supported subset of what EWS can say).
#[derive(Clone, Debug, Default, PartialEq)]
struct SimpleRule {
    id: String,
    name: String,
    prio: i32,
    on: bool,
    subject: Vec<String>,
    sender: Vec<String>,
    recipient: Vec<String>,
    body: Vec<String>,
    folder: Option<String>,
    read: bool,
    delete: bool,
    stop: bool,
}

impl SimpleRule {
    fn to_json(&self) -> Value {
        json!({"id": self.id, "name": self.name, "prio": self.prio, "on": self.on, "subject": self.subject, "sender": self.sender, "recipient": self.recipient,
            "body": self.body, "folder": self.folder, "read": self.read, "delete": self.delete, "stop": self.stop})
    }

    fn from_json(v: &Value) -> Option<Self> {
        let list = |k: &str| {
            v[k].as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default()
        };
        Some(SimpleRule {
            id: v["id"].as_str()?.to_string(),
            name: v["name"].as_str()?.to_string(),
            prio: v["prio"].as_i64()? as i32,
            on: v["on"].as_bool()?,
            subject: list("subject"),
            sender: list("sender"),
            recipient: list("recipient"),
            body: list("body"),
            folder: v["folder"].as_str().map(String::from),
            read: v["read"].as_bool().unwrap_or(false),
            delete: v["delete"].as_bool().unwrap_or(false),
            stop: v["stop"].as_bool().unwrap_or(false),
        })
    }
}

/// A Sieve string literal; control characters and over-long text are refused rather than escaped into something else.
fn q(s: &str) -> Option<String> {
    (s.len() <= MAX_STRING && !s.chars().any(char::is_control))
        .then(|| format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"")))
}

fn qlist(l: &[String]) -> Option<String> {
    let v: Option<Vec<String>> = l.iter().map(|s| q(s)).collect();
    Some(format!("[{}]", v?.join(", ")))
}

fn sieve_of(rules: &[SimpleRule]) -> Option<String> {
    let mut out = String::from("require [\"fileinto\", \"imap4flags\", \"body\"];\r\n");
    let mut sorted: Vec<&SimpleRule> = rules.iter().collect();
    sorted.sort_by_key(|r| r.prio);
    for r in sorted {
        out += &format!("# ews-rule {}\r\n", r.to_json());
        if !r.on {
            continue;
        }
        let mut conds = vec![];
        if !r.subject.is_empty() {
            conds.push(format!(
                "header :contains \"subject\" {}",
                qlist(&r.subject)?
            ));
        }
        if !r.sender.is_empty() {
            conds.push(format!("address :contains \"from\" {}", qlist(&r.sender)?));
        }
        if !r.recipient.is_empty() {
            conds.push(format!(
                "address :contains [\"to\", \"cc\"] {}",
                qlist(&r.recipient)?
            ));
        }
        if !r.body.is_empty() {
            conds.push(format!("body :text :contains {}", qlist(&r.body)?));
        }
        let test = match conds.len() {
            0 => "true".to_string(),
            1 => conds.remove(0),
            _ => format!("allof ({})", conds.join(", ")),
        };
        out += &format!("if {test} {{\r\n");
        if r.read {
            out += "  addflag \"\\\\Seen\";\r\n";
        }
        if r.delete {
            out += "  discard;\r\n";
        } else if let Some(f) = &r.folder {
            out += &format!("  fileinto {};\r\n", q(f)?);
        }
        if r.stop {
            out += "  stop;\r\n";
        }
        out += "}\r\n";
    }
    Some(out)
}

fn rules_of(script: &str) -> Vec<SimpleRule> {
    script
        .lines()
        .filter_map(|l| l.strip_prefix("# ews-rule "))
        .filter_map(|j| serde_json::from_str::<Value>(j).ok())
        .filter_map(|v| SimpleRule::from_json(&v))
        .collect()
}

/// The rules script of mine (id and text), if there is one.
fn rules_script(cx: &Cx) -> R<Option<(String, String, bool)>> {
    let list = cx.mine("SieveScript/get", json!({"ids": null}))?;
    let Some(s) = list["list"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|s| s["name"] == RULES_SCRIPT)
    else {
        return Ok(None);
    };
    let blob = s["blobId"].as_str().unwrap_or_default();
    let text = cx
        .store()
        .blob(blob)
        .ok()
        .flatten()
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default();
    Ok(Some((
        s["id"].as_str().unwrap_or_default().to_string(),
        text,
        s["isActive"].as_bool().unwrap_or(false),
    )))
}

fn rule_to_ews(r: &SimpleRule, cx: &Cx) -> Rule<'static> {
    let strings = |l: &[String]| {
        (!l.is_empty()).then(|| Strings(l.iter().map(|s| Cow::Owned(s.clone())).collect()))
    };
    let folder = r.folder.as_ref().and_then(|name| {
        folder::folders(cx, cx.me)
            .ok()?
            .iter()
            .find(|f| f.f.name == *name)
            .map(|f| {
                exchange_proto::ews::types::ids::TargetFolderId::Folder(folder::folder_id(
                    folder::fid(cx.me, &f.f),
                    &f.f.id,
                ))
            })
    });
    Rule {
        rule_id: Some(Cow::Owned(r.id.clone())),
        display_name: Cow::Owned(r.name.clone()),
        priority: r.prio,
        is_enabled: Some(r.on),
        is_not_supported: Some(false),
        is_in_error: Some(false),
        conditions: Some(RulePredicates {
            contains_subject_strings: strings(&r.subject),
            contains_sender_strings: strings(&r.sender),
            contains_recipient_strings: strings(&r.recipient),
            contains_body_strings: strings(&r.body),
            ..Default::default()
        }),
        exceptions: None,
        actions: Some(RuleActions {
            move_to_folder: folder,
            mark_as_read: r.read.then_some(true),
            permanent_delete: r.delete.then_some(true),
            stop_processing_rules: r.stop.then_some(true),
            ..Default::default()
        }),
    }
}

fn own_mailbox_only(cx: &Cx, addr: Option<&str>) -> R<()> {
    match addr.filter(|a| !a.trim().is_empty()) {
        Some(a) if !own_address(cx, a) => Err(fail(
            ResponseCode::ErrorAccessDenied,
            "Inbox rules can only be read and changed in your own mailbox.",
        )),
        _ => Ok(()),
    }
}

pub(crate) fn get_inbox_rules(cx: &Cx, r: &GetInboxRules<'_>) -> Reply {
    let out = (|| {
        own_mailbox_only(cx, r.mailbox_smtp_address.as_deref())?;
        let rules = rules_script(cx)?
            .map(|(_, t, _)| rules_of(&t))
            .unwrap_or_default();
        let mut rules: Vec<_> = rules.iter().map(|x| rule_to_ews(x, cx)).collect();
        rules.sort_by_key(|x| x.priority);
        Ok(GetInboxRulesBody {
            outlook_rule_blob_exists: Some(false),
            rules,
        })
    })();
    match out {
        Ok(b) => cx.shape_b(Operation::GetInboxRules, Status::SUCCESS, Some(b)),
        Err(Fail(c, t)) => cx.op_error(Operation::GetInboxRules, &Status::error(c, t)),
    }
}

fn simple_of(rule: &Rule<'_>, id: String, cx: &Cx) -> R<SimpleRule> {
    let unsupported = |what: &str| {
        fail(
            ResponseCode::ErrorInboxRulesValidationError,
            format!("{what} is not supported in server-side rules here."),
        )
    };
    if rule.exceptions.as_ref().is_some_and(|e| !e.is_empty()) {
        return Err(unsupported("Rule exceptions"));
    }
    let c = rule.conditions.clone().unwrap_or_default();
    let a = rule.actions.clone().unwrap_or_default();
    // every condition and action not named here would be silently dropped, so it is refused instead
    let mut known = RulePredicates::default();
    known.contains_subject_strings = c.contains_subject_strings.clone();
    known.contains_sender_strings = c.contains_sender_strings.clone();
    known.contains_recipient_strings = c.contains_recipient_strings.clone();
    known.contains_body_strings = c.contains_body_strings.clone();
    known.from_addresses = c.from_addresses.clone();
    if known != c {
        return Err(unsupported("One of the rule conditions"));
    }
    let mut ka = RuleActions::default();
    ka.move_to_folder = a.move_to_folder.clone();
    ka.mark_as_read = a.mark_as_read;
    ka.permanent_delete = a.permanent_delete;
    ka.delete = a.delete;
    ka.stop_processing_rules = a.stop_processing_rules;
    if ka != a {
        return Err(unsupported("One of the rule actions"));
    }
    let list = |s: &Option<Strings<'_>>| -> R<Vec<String>> {
        let v: Vec<String> = s
            .iter()
            .flat_map(|s| s.0.iter().map(|x| x.to_string()))
            .collect();
        if v.len() > MAX_STRINGS || v.iter().any(|x| x.is_empty() || q(x).is_none()) {
            return Err(fail(
                ResponseCode::ErrorInboxRulesValidationError,
                "A rule condition has too many or invalid strings.",
            ));
        }
        Ok(v)
    };
    let mut sender = list(&c.contains_sender_strings)?;
    sender.extend(
        c.from_addresses
            .iter()
            .flat_map(|f| f.0.iter())
            .filter_map(|e| e.email_address.as_deref().map(String::from)),
    );
    // the target folder is a mailbox of mine, by name (Sieve files into mailboxes by name)
    let folder = match &a.move_to_folder {
        None => None,
        Some(t) => match folder::resolve_target(cx, t)? {
            loc if loc.owner == cx.me => match loc.node {
                Node::F(v) if matches!(v.f.kind, crate::exchange::model::Kind::Mail) => {
                    Some(v.f.name)
                }
                _ => {
                    return Err(fail(
                        ResponseCode::ErrorInboxRulesValidationError,
                        "A rule can only move mail to a mail folder.",
                    ));
                }
            },
            _ => {
                return Err(fail(
                    ResponseCode::ErrorInboxRulesValidationError,
                    "A rule can only move mail within your own mailbox.",
                ));
            }
        },
    };
    let name = rule.display_name.trim().to_string();
    if name.is_empty() || name.len() > 100 || name.chars().any(char::is_control) {
        return Err(fail(
            ResponseCode::ErrorInboxRulesValidationError,
            "A rule needs a display name of 1 to 100 characters.",
        ));
    }
    Ok(SimpleRule {
        id,
        name,
        prio: rule.priority,
        on: rule.is_enabled.unwrap_or(true),
        subject: list(&c.contains_subject_strings)?,
        sender,
        recipient: list(&c.contains_recipient_strings)?,
        body: list(&c.contains_body_strings)?,
        folder,
        read: a.mark_as_read == Some(true),
        delete: a.permanent_delete == Some(true) || a.delete == Some(true),
        stop: a.stop_processing_rules == Some(true),
    })
}

pub(crate) fn update_inbox_rules(cx: &Cx, r: &UpdateInboxRules<'_>) -> Reply {
    let out = (|| {
        own_mailbox_only(cx, r.mailbox_smtp_address.as_deref())?;
        let existing = rules_script(cx)?;
        let mut rules = existing
            .as_ref()
            .map(|(_, t, _)| rules_of(t))
            .unwrap_or_default();
        for op in &r.operations {
            match op {
                RuleOperation::Create(x) => {
                    let id = crate::store::random_hex(6).map_err(|e| from_jmap(&e.to_string()))?;
                    rules.push(simple_of(x, id, cx)?);
                }
                RuleOperation::Set(x) => {
                    let id = x.rule_id.as_deref().unwrap_or_default().to_string();
                    let at = rules.iter().position(|y| y.id == id).ok_or_else(|| {
                        fail(
                            ResponseCode::ErrorInboxRulesValidationError,
                            "The rule to change does not exist.",
                        )
                    })?;
                    rules[at] = simple_of(x, id, cx)?;
                }
                RuleOperation::Delete(id) => {
                    let at = rules.iter().position(|y| y.id == **id).ok_or_else(|| {
                        fail(
                            ResponseCode::ErrorInboxRulesValidationError,
                            "The rule to delete does not exist.",
                        )
                    })?;
                    rules.remove(at);
                }
            }
        }
        if rules.len() > MAX_RULES {
            return Err(fail(
                ResponseCode::ErrorRulesOverQuota,
                "There are too many rules.",
            ));
        }
        let text = sieve_of(&rules).ok_or_else(|| {
            fail(
                ResponseCode::ErrorInboxRulesValidationError,
                "A rule contains text that cannot be used.",
            )
        })?;
        // another filter script that is active stays: its owner chose it, and only one script can run
        let other_active = cx.mine("SieveScript/get", json!({"ids": null}))?["list"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|s| s["isActive"] == true && s["name"] != RULES_SCRIPT);
        if other_active {
            return Err(fail(
                ResponseCode::ErrorInboxRulesValidationError,
                "Another filter script is active; deactivate it before using Outlook rules.",
            ));
        }
        let blob = cx
            .store()
            .script_blob(cx.me, text.as_bytes())
            .map_err(|e| from_jmap(&e.to_string()))?;
        let args = match &existing {
            Some((id, _, _)) => {
                json!({"update": {id.clone(): {"blobId": blob}}, "onSuccessActivateScript": id})
            }
            None => {
                json!({"create": {"s": {"name": RULES_SCRIPT, "blobId": blob}}, "onSuccessActivateScript": "#s"})
            }
        };
        let res = cx.mine("SieveScript/set", args)?;
        match &existing {
            Some((id, _, _)) => folder::set_updated(&res, id)?,
            None => {
                folder::set_created(&res, "s")?;
            }
        }
        Ok(UpdateInboxRulesBody::default())
    })();
    match out {
        Ok(b) => cx.shape_b(Operation::UpdateInboxRules, Status::SUCCESS, Some(b)),
        Err(Fail(c, t)) => cx.op_error(Operation::UpdateInboxRules, &Status::error(c, t)),
    }
}

// ---- delegates ----

const INBOX_RIGHTS: [&str; 5] = [
    "mayReadItems",
    "mayAddItems",
    "mayRemoveItems",
    "maySetSeen",
    "maySetKeywords",
];

fn level_rights(l: DelegateFolderPermissionLevel) -> R<Option<u32>> {
    Ok(match l {
        DelegateFolderPermissionLevel::None => None,
        DelegateFolderPermissionLevel::Reviewer => Some(sharing::READ),
        DelegateFolderPermissionLevel::Author => {
            Some(sharing::READ | sharing::ADD | sharing::SEEN | sharing::KEYWORDS)
        }
        DelegateFolderPermissionLevel::Editor => {
            Some(sharing::READ | sharing::ADD | sharing::REMOVE | sharing::SEEN | sharing::KEYWORDS)
        }
        DelegateFolderPermissionLevel::Custom => {
            return Err(fail(
                ResponseCode::ErrorInvalidDelegatePermission,
                "Custom permission levels are not supported.",
            ));
        }
    })
}

fn rights_level(my: &Value) -> DelegateFolderPermissionLevel {
    let b = |k: &str| my[k].as_bool().unwrap_or(false);
    let _ = INBOX_RIGHTS;
    if !b("mayReadItems") {
        DelegateFolderPermissionLevel::None
    } else if b("mayAddItems") && b("mayRemoveItems") {
        DelegateFolderPermissionLevel::Editor
    } else if b("mayAddItems") {
        DelegateFolderPermissionLevel::Author
    } else {
        DelegateFolderPermissionLevel::Reviewer
    }
}

fn my_inbox(cx: &Cx) -> R<String> {
    folder::folders(cx, cx.me)?
        .iter()
        .find(|f| f.f.role.as_deref() == Some("inbox"))
        .map(|f| f.f.id.clone())
        .ok_or_else(no_item)
}

fn email_to_principal(cx: &Cx, email: &str) -> R<(u32, String)> {
    let s = cx.store();
    let me = s.account_row(cx.me).ok().flatten().ok_or_else(no_item)?;
    let who = s
        .account_by_email(&email.trim().to_lowercase())
        .ok()
        .flatten()
        .ok_or_else(|| {
            fail(
                ResponseCode::ErrorDelegateNoUser,
                "That user does not exist.",
            )
        })?;
    let row = s.account_row(who).ok().flatten().ok_or_else(no_item)?;
    // same domain only (the sharing rule); the user is not told apart from one that does not exist
    if row.domain_id != me.domain_id || !row.enabled || who == cx.me {
        return Err(fail(
            ResponseCode::ErrorDelegateNoUser,
            "That user does not exist.",
        ));
    }
    let pid = s
        .read(|c| Ok(sharing::principal_id(c, who)?))
        .map_err(|e| from_jmap(&e.to_string()))?;
    Ok((who, pid))
}

fn delegate_mailbox(cx: &Cx, mailbox: &str) -> R<()> {
    if own_address(cx, mailbox) {
        Ok(())
    } else {
        Err(fail(
            ResponseCode::ErrorAccessDenied,
            "Delegates are managed by the mailbox owner.",
        ))
    }
}

fn user_of(cx: &Cx, pid: &str, my: &Value) -> Option<DelegateUser<'static>> {
    let email: String = cx.store().read(|c| Ok(c.query_row("SELECT a.email FROM principals p JOIN accounts a ON a.id=p.account_id WHERE p.pid=?", [pid], |r| r.get(0))?)).ok()?;
    let level = rights_level(my);
    let none = DelegateFolderPermissionLevel::None;
    Some(DelegateUser {
        user_id: UserId {
            primary_smtp_address: Some(Cow::Owned(email.clone())),
            display_name: Some(Cow::Owned(email)),
            ..Default::default()
        },
        delegate_permissions: Some(DelegatePermissions {
            inbox: Some(level),
            calendar: Some(none),
            tasks: Some(none),
            contacts: Some(none),
            notes: Some(none),
            journal: Some(none),
        }),
        receive_copies_of_meeting_messages: Some(false),
        view_private_items: Some(false),
    })
}

fn delegates_of_inbox(cx: &Cx) -> R<Vec<(String, Value)>> {
    let inbox = my_inbox(cx)?;
    let v = cx.mine(
        "Mailbox/get",
        json!({"ids": [inbox], "properties": ["shareWith"]}),
    )?;
    Ok(v["list"][0]["shareWith"]
        .as_object()
        .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
        .unwrap_or_default())
}

fn delegate_reply(
    cx: &Cx,
    op: Operation,
    status: Status<'static>,
    msgs: Vec<MessageResult<'static, DelegateUserMessage<'static>>>,
) -> Reply {
    let mut out = Vec::new();
    cx.env(&mut out).body(
        &ShapeD::<DelegateUserMessage<'static>, DeliverMeetingRequestsTail> {
            op,
            status,
            messages: msgs,
            tail: Some(DeliverMeetingRequestsTail(
                DeliverMeetingRequests::DelegatesOnly,
            )),
        },
    );
    Reply::Xml(out)
}

pub(crate) fn get_delegate(cx: &Cx, r: &GetDelegate<'_>) -> Reply {
    let out = (|| {
        delegate_mailbox(cx, r.mailbox.email_address.as_deref().unwrap_or_default())?;
        let wanted: Vec<String> = r
            .user_ids
            .iter()
            .flatten()
            .filter_map(|u| u.primary_smtp_address.as_deref().map(|a| a.to_lowercase()))
            .collect();
        let mut msgs = vec![];
        for (pid, rights) in delegates_of_inbox(cx)? {
            if let Some(u) = user_of(cx, &pid, &rights) {
                if wanted.is_empty()
                    || wanted.iter().any(|w| {
                        u.user_id
                            .primary_smtp_address
                            .as_deref()
                            .is_some_and(|a| a.eq_ignore_ascii_case(w))
                    })
                {
                    msgs.push(MessageResult {
                        status: Status::SUCCESS,
                        body: Some(DelegateUserMessage { user: Some(u) }),
                    });
                }
            }
        }
        Ok(msgs)
    })();
    match out {
        Ok(m) => delegate_reply(cx, Operation::GetDelegate, Status::SUCCESS, m),
        Err(Fail(c, t)) => cx.op_error(Operation::GetDelegate, &Status::error(c, t)),
    }
}

fn apply_delegates(
    cx: &Cx,
    op: Operation,
    mailbox: &str,
    users: &[DelegateUser<'_>],
    replace: bool,
) -> Reply {
    let head = delegate_mailbox(cx, mailbox);
    if let Err(Fail(c, t)) = head {
        return cx.op_error(op, &Status::error(c, t));
    }
    let msgs: Vec<_> = users
        .iter()
        .map(|u| {
            result((|| {
                let email = u.user_id.primary_smtp_address.as_deref().ok_or_else(|| {
                    fail(
                        ResponseCode::ErrorInvalidDelegateUserId,
                        "A delegate is named by its address.",
                    )
                })?;
                let (_, pid) = email_to_principal(cx, email)?;
                let inbox = my_inbox(cx)?;
                let level = u
                    .delegate_permissions
                    .as_ref()
                    .and_then(|p| p.inbox)
                    .unwrap_or(DelegateFolderPermissionLevel::Reviewer);
                // only the Inbox is a mailbox share; other folders carry no delegate rights here (decided)
                if let Some(p) = &u.delegate_permissions {
                    for l in [p.calendar, p.tasks, p.contacts, p.notes, p.journal]
                        .into_iter()
                        .flatten()
                    {
                        if l != DelegateFolderPermissionLevel::None {
                            return Err(fail(
                                ResponseCode::ErrorInvalidDelegatePermission,
                                "Only the Inbox can be shared with a delegate.",
                            ));
                        }
                    }
                }
                let exists = delegates_of_inbox(cx)?.iter().any(|(p, _)| *p == pid);
                if !replace && exists {
                    return Err(fail(
                        ResponseCode::ErrorDelegateAlreadyExists,
                        "That user is already a delegate.",
                    ));
                }
                if replace && !exists {
                    return Err(fail(
                        ResponseCode::ErrorDelegateNoUser,
                        "That user is not a delegate.",
                    ));
                }
                let patch = match level_rights(level)? {
                    Some(bits) => sharing::rights_json(bits),
                    None => Value::Null,
                };
                let res = cx.mine(
                    "Mailbox/set",
                    json!({"update": {inbox.clone(): {format!("shareWith/{pid}"): patch}}}),
                )?;
                folder::set_updated(&res, &inbox)?;
                cx.invalidate();
                let my = sharing::rights_json(level_rights(level)?.unwrap_or(0));
                Ok(DelegateUserMessage {
                    user: user_of(cx, &pid, &my),
                })
            })())
        })
        .collect();
    delegate_reply(cx, op, Status::SUCCESS, msgs)
}

pub(crate) fn add_delegate(cx: &Cx, r: &AddDelegate<'_>) -> Reply {
    apply_delegates(
        cx,
        Operation::AddDelegate,
        r.mailbox.email_address.as_deref().unwrap_or_default(),
        &r.delegate_users,
        false,
    )
}

pub(crate) fn update_delegate(cx: &Cx, r: &UpdateDelegate<'_>) -> Reply {
    apply_delegates(
        cx,
        Operation::UpdateDelegate,
        r.mailbox.email_address.as_deref().unwrap_or_default(),
        r.delegate_users.as_deref().unwrap_or_default(),
        true,
    )
}

pub(crate) fn remove_delegate(cx: &Cx, r: &RemoveDelegate<'_>) -> Reply {
    if let Err(Fail(c, t)) =
        delegate_mailbox(cx, r.mailbox.email_address.as_deref().unwrap_or_default())
    {
        return cx.op_error(Operation::RemoveDelegate, &Status::error(c, t));
    }
    let msgs: Vec<_> = r
        .user_ids
        .iter()
        .map(|u| {
            result((|| {
                let email = u.primary_smtp_address.as_deref().ok_or_else(|| {
                    fail(
                        ResponseCode::ErrorInvalidDelegateUserId,
                        "A delegate is named by its address.",
                    )
                })?;
                let (_, pid) = email_to_principal(cx, email)?;
                if !delegates_of_inbox(cx)?.iter().any(|(p, _)| *p == pid) {
                    return Err(fail(
                        ResponseCode::ErrorDelegateNoUser,
                        "That user is not a delegate.",
                    ));
                }
                let inbox = my_inbox(cx)?;
                let res = cx.mine(
                    "Mailbox/set",
                    json!({"update": {inbox.clone(): {format!("shareWith/{pid}"): Value::Null}}}),
                )?;
                folder::set_updated(&res, &inbox)?;
                Ok(DelegateUserMessage { user: None })
            })())
        })
        .collect();
    delegate_reply(cx, Operation::RemoveDelegate, Status::SUCCESS, msgs)
}

// ---- free/busy ----

const MAX_MAILBOXES: usize = 20;
const MAX_WINDOW_SECS: i64 = 62 * 86400;

/// Busy periods (start, end, kind: 1 tentative, 2 busy) of a same-domain user, from the calendars that take part in availability. Reads as that user:
/// the answer is only ever busy or free (no subjects, no places), so no sharing right is needed or implied.
fn busy_periods(cx: &Cx, email: &str, from: i64, to: i64) -> R<Vec<(i64, i64, u8)>> {
    let s = cx.store();
    let me = s.account_row(cx.me).ok().flatten().ok_or_else(no_item)?;
    let denied = || {
        fail(
            ResponseCode::ErrorNoFreeBusyAccess,
            "Free/busy information is not available for that user.",
        )
    };
    let who = s
        .account_by_email(&email.trim().to_lowercase())
        .ok()
        .flatten()
        .ok_or_else(denied)?;
    let row = s.account_row(who).ok().flatten().ok_or_else(denied)?;
    if row.domain_id != me.domain_id || !row.enabled || !row.email.contains('@') {
        return Err(denied());
    }
    let call = |m: &str, a: Value| -> R<Value> {
        let mut a = a;
        a["accountId"] = json!(crate::jmap::account_id(who));
        crate::jmap_mail::call(s, who, m, &a)
            .map_err(|crate::jmap_mail::MErr(t, d)| from_jmap(&format!("{t}: {d}")))
    };
    let cals = call(
        "Calendar/get",
        json!({"ids": null, "properties": ["includeInAvailability"]}),
    )?;
    let mut all = vec![];
    let mut attending = vec![];
    for c in cals["list"].as_array().into_iter().flatten() {
        match c["includeInAvailability"].as_str() {
            Some("all") => all.push(c["id"].clone()),
            Some("attending") => attending.push(c["id"].clone()),
            _ => {}
        }
    }
    let mut out = vec![];
    for (cals, only_attending) in [(all, false), (attending, true)] {
        if cals.is_empty() {
            continue;
        }
        let f = |t: i64| rfc3339(t).trim_end_matches('Z').to_string();
        let q = call(
            "CalendarEvent/query",
            json!({"filter": {"operator": "AND", "conditions": [{"inCalendars": cals}, {"after": f(from)}, {"before": f(to)}]}, "limit": 2000, "timeZone": "UTC"}),
        )?;
        let ids: Vec<Value> = q["ids"].as_array().cloned().unwrap_or_default();
        for chunk in ids.chunks(200) {
            let got = call(
                "CalendarEvent/get",
                json!({"ids": chunk, "properties": ["@type", "start", "timeZone", "duration", "utcStart", "utcEnd", "freeBusyStatus", "status", "participants", "recurrenceRules"]}),
            )?;
            for e in got["list"].as_array().into_iter().flatten() {
                if e["@type"].as_str().unwrap_or("Event") != "Event"
                    || e["freeBusyStatus"] == "free"
                    || e["status"] == "cancelled"
                {
                    continue;
                }
                let mine = e["participants"].as_object().and_then(|p| {
                    p.values().find(|x| {
                        x["email"]
                            .as_str()
                            .is_some_and(|m| m.eq_ignore_ascii_case(&row.email))
                    })
                });
                let part = mine.and_then(|m| m["participationStatus"].as_str());
                if only_attending && !matches!(part, Some("accepted" | "tentative")) {
                    continue;
                }
                if part == Some("declined") {
                    continue;
                }
                let (Some(a), b) = (
                    e["utcStart"].as_str().and_then(parse_rfc3339),
                    e["utcEnd"].as_str().and_then(parse_rfc3339),
                ) else {
                    continue;
                };
                // ponytail: a series is shown by its first occurrence (the store does not expand recurrences)
                out.push((
                    a,
                    b.unwrap_or(a + 1800).max(a + 1),
                    if part == Some("tentative") || e["status"] == "tentative" {
                        1
                    } else {
                        2
                    },
                ));
            }
        }
    }
    out.sort();
    out.dedup();
    Ok(out)
}

fn busy_type(k: u8) -> LegacyFreeBusy {
    if k == 1 {
        LegacyFreeBusy::Tentative
    } else {
        LegacyFreeBusy::Busy
    }
}

pub(crate) fn get_user_availability(cx: &Cx, r: &GetUserAvailability<'_>) -> Reply {
    let (n, opts) = (r.mailboxes.len(), r.free_busy_view_options.as_ref());
    // the response of this operation has no place for a request-level error, so these are SOAP faults, as in Exchange
    let bad = |c, t: &str| cx.fault(c, t);
    if n == 0 {
        return bad(
            ResponseCode::ErrorMailboxDataArrayEmpty,
            "At least one mailbox is required.",
        );
    }
    if n > MAX_MAILBOXES {
        return bad(
            ResponseCode::ErrorMailboxDataArrayTooBig,
            "Too many mailboxes were requested.",
        );
    }
    let Some(opts) = opts else {
        return bad(
            ResponseCode::ErrorInvalidRequest,
            "FreeBusyViewOptions is required.",
        );
    };
    let (Some(from), Some(to)) = (
        opts.time_window.start_time.to_utc().map(|t| t.0),
        opts.time_window.end_time.to_utc().map(|t| t.0),
    ) else {
        return bad(
            ResponseCode::ErrorInvalidTimeInterval,
            "The time window is not valid.",
        );
    };
    if to <= from || to - from > MAX_WINDOW_SECS {
        return bad(
            ResponseCode::ErrorTimeIntervalTooBig,
            "The time window is empty or longer than 62 days.",
        );
    }
    let interval = opts
        .merged_free_busy_interval_in_minutes
        .unwrap_or(30)
        .clamp(5, 1440) as i64
        * 60;
    let free_busy = r
        .mailboxes
        .iter()
        .map(
            |m: &MailboxData<'_>| match busy_periods(cx, &m.email.address, from, to) {
                Err(Fail(c, t)) => FreeBusyResponse {
                    status: Status::error(c, t),
                    view: None,
                },
                Ok(periods) => {
                    let slots = ((to - from) / interval).max(1) as usize;
                    let mut merged = vec![b'0'; slots];
                    for (a, b, k) in &periods {
                        for (i, c) in merged.iter_mut().enumerate() {
                            let (s0, s1) =
                                (from + i as i64 * interval, from + (i as i64 + 1) * interval);
                            if *a < s1 && *b > s0 {
                                *c = (*c).max(b'0' + if *k == 1 { 1 } else { 2 });
                            }
                        }
                    }
                    // detail is never given (no rights model for calendars): a Detailed request is answered as FreeBusy
                    let events: Vec<CalendarEvent<'static>> = periods
                        .iter()
                        .map(|(a, b, k)| CalendarEvent {
                            start_time: DateTime::utc(UtcSeconds(*a)),
                            end_time: DateTime::utc(UtcSeconds(*b)),
                            busy_type: busy_type(*k),
                            calendar_event_details: None,
                        })
                        .collect();
                    FreeBusyResponse {
                        status: Status::SUCCESS,
                        view: Some(FreeBusyView {
                            free_busy_view_type: FreeBusyViewKind::FreeBusyMerged,
                            merged_free_busy: Some(Cow::Owned(
                                String::from_utf8_lossy(&merged).into_owned(),
                            )),
                            calendar_event_array: Some(List(events)),
                            working_hours: None,
                        }),
                    }
                }
            },
        )
        .collect();
    let mut out = Vec::new();
    cx.env(&mut out).body(&GetUserAvailabilityResponse {
        free_busy,
        suggestions: None,
    });
    Reply::Xml(out)
}

// ---- ids, time zones, rooms ----

pub(crate) fn convert_id(cx: &Cx, r: &ConvertId<'_>) -> Reply {
    let msgs: Vec<_> = r
        .source_ids
        .iter()
        .map(|s| {
            result((|| {
                let AlternateId::Mailbox {
                    format,
                    id,
                    mailbox,
                    is_archive,
                } = s
                else {
                    return Err(fail(
                        ResponseCode::ErrorInvalidRequest,
                        "Public folders are not supported.",
                    ));
                };
                let ews = |f: IdFormat| matches!(f, IdFormat::EwsId | IdFormat::EwsLegacyId);
                if !ews(*format) || !ews(r.destination_format) {
                    return Err(fail(
                        ResponseCode::ErrorInternalServerError,
                        "The requested id conversion is not supported.",
                    ));
                }
                // our ids are already the EWS form; a foreign or malformed one is not converted (nor revealed)
                if ids::decode(id.as_str()).is_none_or(|d| d.owner != cx.me) {
                    return Err(fail(
                        ResponseCode::ErrorInvalidIdMalformed,
                        "Id is malformed.",
                    ));
                }
                Ok(ConvertIdMessage {
                    alternate_id: Some(AlternateId::Mailbox {
                        format: r.destination_format,
                        id: id.clone(),
                        mailbox: mailbox.clone(),
                        is_archive: *is_archive,
                    }),
                })
            })())
        })
        .collect();
    cx.shape_a(Operation::ConvertId, msgs)
}

// ponytail: only UTC is described with its full definition; other Windows zone ids answer an empty definition (no transitions), so clients fall back to the UTC instants this server stores.
pub(crate) fn server_time_zones(cx: &Cx, r: &GetServerTimeZones<'_>) -> Reply {
    let wanted = r.ids.as_deref();
    let utc = |id: &str| TimeZoneDefinition {
        id: Some(Cow::Owned(id.to_string())),
        name: Some(Cow::Owned(if id == "UTC" {
            "(UTC) Coordinated Universal Time".to_string()
        } else {
            id.to_string()
        })),
        periods: if id == "UTC" {
            vec![Period {
                bias: Some(XsDuration {
                    negative: false,
                    seconds: 0,
                }),
                name: Some(Cow::Borrowed("Standard")),
                id: Some(Cow::Borrowed("trule:Microsoft/Registry/UTC/Standard")),
            }]
        } else {
            vec![]
        },
        groups: vec![],
        transitions: None,
    };
    let definitions = match wanted {
        None => vec![utc("UTC")],
        Some(ids) => ids.iter().map(|i| utc(i)).collect(),
    };
    cx.shape_a(
        Operation::GetServerTimeZones,
        vec![MessageResult {
            status: Status::SUCCESS,
            body: Some(GetServerTimeZonesMessage { definitions }),
        }],
    )
}

// ponytail: no rooms or room lists (resources are not modelled); empty answers, as the requirements say
pub(crate) fn room_lists(cx: &Cx) -> Reply {
    cx.shape_b(
        Operation::GetRoomLists,
        Status::SUCCESS,
        Some(GetRoomListsBody::default()),
    )
}

pub(crate) fn rooms(cx: &Cx) -> Reply {
    cx.shape_b(
        Operation::GetRooms,
        Status::SUCCESS,
        Some(GetRoomsBody::default()),
    )
}
