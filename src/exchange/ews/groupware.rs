//! Events, tasks, contacts and notes as EWS items (DESIGN-exchange.md section 6). The store keeps JSCalendar and JSContact JSON; these functions map the
//! common fields to and from the EWS item models by hand (ponytail: the PropBag/iCal chain of exchange-proto reaches MAPI-level fidelity, this reaches what
//! Outlook for Mac, Apple, Thunderbird and exchangelib read and write: times in UTC, attendees, location, body, categories, a reminder, simple recurrence).
//! Meeting requests and responses go through `CalendarEvent/set` with `sendSchedulingMessages`, i.e. the existing itip and outbound paths.
//!
//! SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art> (behaviour ported from crates/exchange/src/ews/{calendar,contact,task}/), SPDX-License-Identifier: AGPL-3.0-only

use super::{
    Cx, R, fail,
    folder::{self, Fv, Node, folder_id, set_created, set_destroyed, set_updated},
    from_jmap,
    ids::{self, Id, Kind},
    item::{decode_item, item_id, utc, xbin_bytes},
    no_item,
};
use crate::{
    calendar::{duration_secs, local_to_utc, zone},
    exchange::model::Kind as FK,
    jmap_mail::parse_rfc3339,
};
use axum::body::Bytes;
use exchange_proto::{
    common::time::XsZone,
    ews::{
        requests::{
            find::FindItem,
            item::{CreateItem, UpdateItem},
        },
        responses::item::{ItemInfoMessage, UpdateItemMessage},
        schema::{
            BaseShape, BodyType, CalendarItemType, DayOfWeek, DayOfWeekIndex, EmailAddressKey,
            LegacyFreeBusy, MailboxType, MonthName, PhoneNumberKey, ResponseCode, ResponseType,
            Sensitivity, TaskStatus, UnindexedField,
        },
        types::{
            address::{EmailAddress, SingleRecipient},
            change::ItemChange,
            common::Body,
            item::{
                CalendarItem, ContactItem, Item, ItemFields, TaskItem,
                calendar::{Attendee, CalendarFields},
                contact::{ContactFields, EmailAddressEntry, PhoneNumberEntry},
                response::ResponseObjectKind,
                task::TaskFields,
            },
            path::Path,
            recurrence::{
                DaysOfWeek, Recurrence, RecurrenceEnd, RecurrencePattern, RecurrenceRange,
            },
            shape::ItemShape,
            value::{List, Strings, XBinary},
            view::ItemView,
        },
    },
    xml::value::XsDate,
};
use serde_json::{Map, Value, json};
use std::borrow::Cow;

fn cow(s: &str) -> Cow<'static, str> {
    Cow::Owned(s.to_string())
}

fn first_key(v: &Value, k: &str) -> Option<String> {
    let mut keys: Vec<&String> = v[k].as_object()?.keys().collect();
    keys.sort();
    keys.first().map(|s| s.to_string())
}

fn secs(v: &Value, k: &str) -> Option<i64> {
    v[k].as_str().and_then(parse_rfc3339)
}

/// ISO 8601 duration for a number of seconds, in the parts JSCalendar writes.
fn iso(mut s: i64) -> String {
    let (d, h, m) = (s / 86400, s % 86400 / 3600, s % 3600 / 60);
    s %= 60;
    let mut o = String::from("P");
    if d > 0 {
        o += &format!("{d}D");
    }
    if h + m + s > 0 || d == 0 {
        o += &format!(
            "T{}{}{}",
            if h > 0 {
                format!("{h}H")
            } else {
                String::new()
            },
            if m > 0 {
                format!("{m}M")
            } else {
                String::new()
            },
            if s > 0 || h + m == 0 {
                format!("{s}S")
            } else {
                String::new()
            }
        );
    }
    o
}

/// A UTC instant as the local date-time JSCalendar keeps, in `tz`.
fn local_in(tz: &str, t: i64) -> R<String> {
    let z = zone(tz).map_err(|e| fail(ResponseCode::ErrorCalendarInvalidTimeZone, e))?;
    let ts = jiff::Timestamp::from_second(t).map_err(|_| {
        fail(
            ResponseCode::ErrorCalendarOutOfRange,
            "The date is out of range.",
        )
    })?;
    Ok(z.to_datetime(ts).to_string())
}

fn mailto(e: &str) -> String {
    format!("mailto:{e}")
}

fn mbox(name: Option<&str>, email: &str) -> EmailAddress<'static> {
    EmailAddress {
        name: name.filter(|n| !n.is_empty()).map(cow),
        email_address: Some(cow(email)),
        routing_type: Some(Cow::Borrowed("SMTP")),
        mailbox_type: Some(MailboxType::Mailbox),
        ..Default::default()
    }
}

/// The calendar object (event or task) or contact a request names, from my own account.
fn fetch(cx: &Cx, id: &Id) -> R<Value> {
    let (method, props): (&str, Value) = if id.kind == Kind::Contact {
        ("ContactCard/get", json!({"ids": [id.key]}))
    } else {
        ("CalendarEvent/get", json!({"ids": [id.key]}))
    };
    cx.mine(method, props)?["list"]
        .as_array()
        .and_then(|l| l.first())
        .cloned()
        .ok_or_else(no_item)
}

pub(crate) fn get(cx: &Cx, id: &Id, shape: &ItemShape<'_>) -> R<Item<'static>> {
    let v = fetch(cx, id)?;
    Ok(render(cx, &v, id.kind, shape))
}

fn render(cx: &Cx, v: &Value, kind: Kind, shape: &ItemShape<'_>) -> Item<'static> {
    match kind {
        Kind::Contact => contact_item(cx, v, shape),
        _ if v["@type"].as_str() == Some("Task") => task_item(cx, v, shape),
        _ => calendar_item(cx, v, shape),
    }
}

fn base_fields(cx: &Cx, v: &Value, kind: Kind, shape: &ItemShape<'_>) -> ItemFields<'static> {
    let key = v["id"].as_str().unwrap_or_default();
    let seed = format!("{key}:{}", v["updated"].as_str().unwrap_or_default());
    let mut it = ItemFields {
        item_id: Some(item_id(cx.me, kind, key, &seed)),
        ..Default::default()
    };
    if shape.base == BaseShape::IdOnly && shape.additional.is_empty() {
        return it;
    }
    let (fk, fkey) = match kind {
        Kind::Contact => (Kind::Book, first_key(v, "addressBookIds")),
        _ if v["@type"].as_str() == Some("Task") => (
            Kind::Tasks,
            first_key(v, "calendarIds").map(|c| format!("t{}", &c[1..])),
        ),
        _ => (Kind::Calendar, first_key(v, "calendarIds")),
    };
    if let Some(k) = fkey {
        it.parent_folder_id = Some(folder_id(ids::encode(cx.me, fk, &k), &k));
    }
    let created = secs(v, "created").unwrap_or(0);
    it.date_time_created = Some(utc(created));
    it.date_time_received = Some(utc(created));
    it.last_modified_time = Some(utc(secs(v, "updated").unwrap_or(created)));
    it.has_attachments = Some(false);
    it.is_draft = Some(false);
    it.is_submitted = Some(false);
    it.is_resend = Some(false);
    it.is_unmodified = Some(false);
    it.size = Some(v.to_string().len() as i32);
    it.importance = Some(exchange_proto::ews::schema::Importance::Normal);
    it.sensitivity = Some(match v["privacy"].as_str() {
        Some("private") => Sensitivity::Private,
        Some("secret") => Sensitivity::Confidential,
        _ => Sensitivity::Normal,
    });
    let cats: Vec<Cow<'static, str>> = v["keywords"]
        .as_object()
        .into_iter()
        .chain(v["categories"].as_object())
        .flat_map(|m| m.keys())
        .map(|k| cow(k))
        .collect();
    if !cats.is_empty() {
        it.categories = Some(Strings(cats));
    }
    it
}

fn set_body(it: &mut ItemFields<'static>, text: &str, html: bool) {
    if !text.is_empty() {
        it.body = Some(Body {
            body_type: if html { BodyType::Html } else { BodyType::Text },
            is_truncated: Some(false),
            text: cow(text),
        });
    }
}

// ---- events ----

fn status_to_response(s: &str) -> ResponseType {
    match s {
        "accepted" => ResponseType::Accept,
        "declined" => ResponseType::Decline,
        "tentative" => ResponseType::Tentative,
        _ => ResponseType::NoResponseReceived,
    }
}

fn my_addresses(cx: &Cx) -> Vec<String> {
    let mut a = cx.store().sendable(cx.me).unwrap_or_default();
    if let Ok(Some(r)) = cx.store().account_row(cx.me) {
        a.push(r.email);
    }
    a.into_iter().map(|x| x.to_lowercase()).collect()
}

fn calendar_item(cx: &Cx, v: &Value, shape: &ItemShape<'_>) -> Item<'static> {
    let mut it = base_fields(cx, v, Kind::Event, shape);
    let mut c = CalendarFields::default();
    if shape.base != BaseShape::IdOnly || !shape.additional.is_empty() {
        it.item_class = Some(Cow::Borrowed("IPM.Appointment"));
        it.subject = Some(cow(v["title"].as_str().unwrap_or_default()));
        set_body(
            &mut it,
            v["description"].as_str().unwrap_or_default(),
            v["descriptionContentType"].as_str() == Some("text/html"),
        );
        let all_day = v["showWithoutTime"].as_bool().unwrap_or(false);
        let start = secs(v, "utcStart");
        let end = secs(v, "utcEnd").or(start);
        c.uid = v["uid"].as_str().map(cow);
        c.start = start.map(utc);
        c.end = end.map(utc);
        c.is_all_day_event = Some(all_day);
        c.legacy_free_busy_status = Some(if v["freeBusyStatus"].as_str() == Some("free") {
            LegacyFreeBusy::Free
        } else {
            LegacyFreeBusy::Busy
        });
        c.location = v["locations"]
            .as_object()
            .and_then(|l| l.values().find_map(|x| x["name"].as_str()))
            .map(cow);
        c.duration = v["duration"].as_str().map(cow);
        c.is_cancelled = Some(v["status"].as_str() == Some("cancelled"));
        c.appointment_sequence_number = Some(v["sequence"].as_i64().unwrap_or(0) as i32);
        c.calendar_item_type = Some(
            if v["recurrenceRules"]
                .as_array()
                .is_some_and(|r| !r.is_empty())
            {
                CalendarItemType::RecurringMaster
            } else {
                CalendarItemType::Single
            },
        );
        c.is_recurring = Some(c.calendar_item_type == Some(CalendarItemType::RecurringMaster));
        if let Some(rec) = v["recurrenceRules"][0].as_object() {
            c.recurrence = recurrence_of(rec, start.unwrap_or(0)).map(Box::new);
        }
        let mine = my_addresses(cx);
        let parts = v["participants"].as_object();
        let mut organizer: Option<(Option<String>, String)> = v["replyTo"]["imip"]
            .as_str()
            .map(|a| (None, a.trim_start_matches("mailto:").to_string()));
        let (mut req, mut opt, mut my) = (vec![], vec![], ResponseType::Unknown);
        for p in parts.into_iter().flat_map(|m| m.values()) {
            let (Some(email), name) = (p["email"].as_str(), p["name"].as_str()) else {
                continue;
            };
            let status = p["participationStatus"].as_str().unwrap_or("needs-action");
            if p["roles"]["owner"] == true && organizer.is_none() {
                organizer = Some((name.map(String::from), email.to_string()));
            }
            if mine.contains(&email.to_lowercase()) {
                my = if p["roles"]["owner"] == true {
                    ResponseType::Organizer
                } else {
                    status_to_response(status)
                };
            }
            if p["roles"]["owner"] == true {
                continue;
            }
            let a = Attendee {
                mailbox: Some(mbox(name, email)),
                response_type: Some(status_to_response(status)),
                ..Default::default()
            };
            if p["roles"]["optional"] == true {
                opt.push(a)
            } else {
                req.push(a)
            }
        }
        let meeting = !(req.is_empty() && opt.is_empty());
        c.is_meeting = Some(meeting);
        c.is_response_requested = Some(meeting);
        c.my_response_type = Some(if meeting { my } else { ResponseType::Organizer });
        if meeting {
            if let Some((n, e)) = organizer {
                c.organizer = Some(SingleRecipient(mbox(n.as_deref(), &e)));
            }
            if !req.is_empty() {
                c.required_attendees = Some(List(req));
            }
            if !opt.is_empty() {
                c.optional_attendees = Some(List(opt));
            }
        }
        if let Some(m) = v["alerts"]
            .as_object()
            .and_then(|a| a.values().find_map(|x| x["trigger"]["offset"].as_str()))
        {
            if let Some(s) = duration_secs(m.trim_start_matches('-')) {
                it.reminder_is_set = Some(true);
                it.reminder_minutes_before_start = Some((s / 60) as i32);
            }
        } else {
            it.reminder_is_set = Some(false);
        }
    }
    Item::CalendarItem(Box::new(CalendarItem {
        item: it,
        calendar: c,
    }))
}

fn task_item(cx: &Cx, v: &Value, shape: &ItemShape<'_>) -> Item<'static> {
    let mut it = base_fields(cx, v, Kind::Event, shape);
    let mut t = TaskFields::default();
    if shape.base != BaseShape::IdOnly || !shape.additional.is_empty() {
        it.item_class = Some(Cow::Borrowed("IPM.Task"));
        it.subject = Some(cow(v["title"].as_str().unwrap_or_default()));
        set_body(
            &mut it,
            v["description"].as_str().unwrap_or_default(),
            false,
        );
        let tz = v["timeZone"].as_str();
        let local = |k: &str| {
            v[k].as_str()
                .and_then(|l| local_to_utc(l, tz).ok())
                .map(utc)
        };
        t.due_date = local("due");
        t.start_date = local("start");
        let (status, pct) = match v["progress"].as_str() {
            Some("completed") => (TaskStatus::Completed, 100.0),
            Some("in-process") => (
                TaskStatus::InProgress,
                v["percentComplete"].as_f64().unwrap_or(0.0),
            ),
            _ => (
                TaskStatus::NotStarted,
                v["percentComplete"].as_f64().unwrap_or(0.0),
            ),
        };
        t.status = Some(status);
        t.percent_complete = Some(pct);
        t.is_complete = Some(status == TaskStatus::Completed);
        t.is_recurring = Some(false);
    }
    Item::Task(Box::new(TaskItem { item: it, task: t }))
}

fn recurrence_of(rule: &Map<String, Value>, start: i64) -> Option<Recurrence> {
    let interval = rule
        .get("interval")
        .and_then(Value::as_i64)
        .unwrap_or(1)
        .max(1) as i32;
    let days: DaysOfWeek = rule
        .get("byDay")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|d| match d["day"].as_str()? {
            "su" => Some(DayOfWeek::Sunday),
            "mo" => Some(DayOfWeek::Monday),
            "tu" => Some(DayOfWeek::Tuesday),
            "we" => Some(DayOfWeek::Wednesday),
            "th" => Some(DayOfWeek::Thursday),
            "fr" => Some(DayOfWeek::Friday),
            "sa" => Some(DayOfWeek::Saturday),
            _ => None,
        })
        .collect();
    let ts = jiff::tz::TimeZone::UTC.to_datetime(jiff::Timestamp::from_second(start).ok()?);
    let (y, mo, d) = (ts.year() as u16, ts.month() as u8, ts.day() as u8);
    let pattern = match rule.get("frequency")?.as_str()? {
        "daily" => RecurrencePattern::Daily { interval },
        "weekly" => RecurrencePattern::Weekly {
            interval,
            days_of_week: days,
            first_day_of_week: None,
        },
        "monthly" => match rule.get("byMonthDay").and_then(|m| m[0].as_i64()) {
            Some(dm) => RecurrencePattern::AbsoluteMonthly {
                interval,
                day_of_month: dm as i32,
            },
            None => RecurrencePattern::AbsoluteMonthly {
                interval,
                day_of_month: d as i32,
            },
        },
        "yearly" => RecurrencePattern::AbsoluteYearly {
            day_of_month: d as i32,
            month: month_name(mo),
        },
        _ => return None,
    };
    let range_start = XsDate {
        year: y,
        month: mo,
        day: d,
        zone: XsZone::Floating,
    };
    let end = if let Some(n) = rule.get("count").and_then(Value::as_i64) {
        RecurrenceEnd::Numbered(n as i32)
    } else if let Some(u) = rule
        .get("until")
        .and_then(Value::as_str)
        .and_then(|u| u.get(..10))
    {
        let mut p = u.split('-').filter_map(|x| x.parse::<u32>().ok());
        match (p.next(), p.next(), p.next()) {
            (Some(y), Some(m), Some(d)) => RecurrenceEnd::EndDate(XsDate {
                year: y as u16,
                month: m as u8,
                day: d as u8,
                zone: XsZone::Floating,
            }),
            _ => RecurrenceEnd::NoEnd,
        }
    } else {
        RecurrenceEnd::NoEnd
    };
    Some(Recurrence {
        pattern,
        range: RecurrenceRange {
            start: range_start,
            end,
        },
    })
}

fn month_name(m: u8) -> MonthName {
    [
        MonthName::January,
        MonthName::February,
        MonthName::March,
        MonthName::April,
        MonthName::May,
        MonthName::June,
        MonthName::July,
        MonthName::August,
        MonthName::September,
        MonthName::October,
        MonthName::November,
        MonthName::December,
    ][(m.clamp(1, 12) - 1) as usize]
}

fn rule_of(rec: &Recurrence) -> R<Value> {
    let mut r = Map::new();
    r.insert("@type".into(), json!("RecurrenceRule"));
    let day = |d: DayOfWeek| match d {
        DayOfWeek::Sunday => Some("su"),
        DayOfWeek::Monday => Some("mo"),
        DayOfWeek::Tuesday => Some("tu"),
        DayOfWeek::Wednesday => Some("we"),
        DayOfWeek::Thursday => Some("th"),
        DayOfWeek::Friday => Some("fr"),
        DayOfWeek::Saturday => Some("sa"),
        _ => None,
    };
    match rec.pattern {
        RecurrencePattern::Daily { interval } => {
            r.insert("frequency".into(), json!("daily"));
            r.insert("interval".into(), json!(interval));
        }
        RecurrencePattern::Weekly {
            interval,
            days_of_week,
            ..
        } => {
            r.insert("frequency".into(), json!("weekly"));
            r.insert("interval".into(), json!(interval));
            let d: Vec<Value> = days_of_week
                .iter()
                .filter_map(day)
                .map(|d| json!({"@type": "NDay", "day": d}))
                .collect();
            if !d.is_empty() {
                r.insert("byDay".into(), Value::Array(d));
            }
        }
        RecurrencePattern::AbsoluteMonthly {
            interval,
            day_of_month,
        } => {
            r.insert("frequency".into(), json!("monthly"));
            r.insert("interval".into(), json!(interval));
            r.insert("byMonthDay".into(), json!([day_of_month]));
        }
        RecurrencePattern::AbsoluteYearly { .. } => {
            r.insert("frequency".into(), json!("yearly"));
        }
        // ponytail: relative monthly/yearly ("the second Tuesday") and the regeneration patterns are refused rather than stored wrong
        _ => {
            return Err(fail(
                ResponseCode::ErrorUnsupportedRecurrence,
                "This recurrence pattern is not supported.",
            ));
        }
    }
    match rec.range.end {
        RecurrenceEnd::NoEnd => {}
        RecurrenceEnd::Numbered(n) => {
            r.insert("count".into(), json!(n));
        }
        RecurrenceEnd::EndDate(d) => {
            r.insert(
                "until".into(),
                json!(format!(
                    "{:04}-{:02}-{:02}T23:59:59",
                    d.year, d.month, d.day
                )),
            );
        }
    }
    let _ = (DayOfWeekIndex::First, MonthName::January);
    Ok(Value::Object(r))
}

/// Set the fields of `m` (a JSCalendar object) that `it`/`c` carry; with `only`, just the one a SetItemField names.
fn apply_event(
    cx: &Cx,
    m: &mut Map<String, Value>,
    it: &ItemFields<'_>,
    c: &CalendarFields<'_>,
    only: Option<UnindexedField>,
    task: bool,
) -> R<()> {
    use UnindexedField as U;
    let w = |f: U| only.is_none_or(|o| o == f);
    m.insert("@type".into(), json!(if task { "Task" } else { "Event" }));
    if w(U::ItemSubject) {
        if let Some(s) = &it.subject {
            m.insert("title".into(), json!(s));
        }
    }
    if w(U::ItemBody) {
        if let Some(b) = &it.body {
            m.insert("description".into(), json!(b.text));
            m.insert(
                "descriptionContentType".into(),
                json!(if b.body_type == BodyType::Html {
                    "text/html"
                } else {
                    "text/plain"
                }),
            );
        }
    }
    if w(U::ItemCategories) {
        if let Some(cs) = &it.categories {
            m.insert(
                "keywords".into(),
                Value::Object(
                    cs.0.iter()
                        .map(|c| (c.to_lowercase(), json!(true)))
                        .collect(),
                ),
            );
        }
    }
    if w(U::ItemSensitivity) {
        if let Some(s) = it.sensitivity {
            m.insert(
                "privacy".into(),
                json!(match s {
                    Sensitivity::Private => "private",
                    Sensitivity::Confidential => "secret",
                    _ => "public",
                }),
            );
        }
    }
    if w(U::ItemReminderIsSet) || w(U::ItemReminderMinutesBeforeStart) {
        match (it.reminder_is_set, it.reminder_minutes_before_start) {
            (Some(false), _) => {
                m.remove("alerts");
            }
            (_, Some(min)) => {
                m.insert("alerts".into(), json!({"a1": {"@type": "Alert", "trigger": {"@type": "OffsetTrigger", "offset": format!("-{}", iso(min as i64 * 60))}, "action": "display"}}));
            }
            _ => {}
        }
    }
    if task {
        return Ok(());
    }
    // times: the two instants may come separately in an update, so the missing one is read from what is stored
    let tz_stored = m.get("timeZone").and_then(Value::as_str).map(String::from);
    let cur_start = m
        .get("start")
        .and_then(Value::as_str)
        .and_then(|s| local_to_utc(s, tz_stored.as_deref()).ok());
    let cur_len = m
        .get("duration")
        .and_then(Value::as_str)
        .and_then(duration_secs)
        .unwrap_or(3600);
    let new_start = if w(U::CalendarStart) {
        c.start.and_then(|d| d.to_utc()).map(|u| u.0)
    } else {
        None
    };
    let new_end = if w(U::CalendarEnd) {
        c.end.and_then(|d| d.to_utc()).map(|u| u.0)
    } else {
        None
    };
    let all_day = if w(U::CalendarIsAllDayEvent) {
        c.is_all_day_event
    } else {
        None
    }
    .unwrap_or_else(|| {
        m.get("showWithoutTime")
            .and_then(Value::as_bool)
            .unwrap_or(false)
    });
    if new_start.is_some()
        || new_end.is_some()
        || w(U::CalendarIsAllDayEvent) && c.is_all_day_event.is_some()
    {
        let s = new_start.or(cur_start).ok_or_else(|| {
            fail(
                ResponseCode::ErrorRequiredPropertyMissing,
                "An appointment needs a start time.",
            )
        })?;
        let e = new_end.unwrap_or(match new_start {
            Some(ns) => ns + cur_len,
            None => s + cur_len,
        });
        if e < s {
            return Err(fail(
                ResponseCode::ErrorCalendarEndDateIsEarlierThanStartDate,
                "The end is before the start.",
            ));
        }
        if all_day {
            let day = local_in("UTC", s)?;
            m.insert("start".into(), json!(format!("{}T00:00:00", &day[..10])));
            m.insert("showWithoutTime".into(), json!(true));
            m.remove("timeZone");
            m.insert(
                "duration".into(),
                json!(format!("P{}D", ((e - s + 86399) / 86400).max(1))),
            );
        } else {
            // ponytail: instants are stored in UTC unless the client names an IANA zone; a series across a DST change keeps its UTC time
            let tz = c
                .start_time_zone_id
                .as_deref()
                .filter(|z| zone(z).is_ok())
                .map(String::from)
                .or(tz_stored.filter(|z| zone(z).is_ok()))
                .unwrap_or_else(|| "UTC".into());
            m.insert("start".into(), json!(local_in(&tz, s)?));
            m.insert("timeZone".into(), json!(tz));
            m.insert("duration".into(), json!(iso(e - s)));
            m.remove("showWithoutTime");
        }
    }
    if w(U::CalendarLocation) {
        if let Some(l) = &c.location {
            m.insert(
                "locations".into(),
                json!({"l1": {"@type": "Location", "name": l}}),
            );
        }
    }
    if w(U::CalendarLegacyFreeBusyStatus) {
        if let Some(s) = c.legacy_free_busy_status {
            m.insert(
                "freeBusyStatus".into(),
                json!(if s == LegacyFreeBusy::Free {
                    "free"
                } else {
                    "busy"
                }),
            );
        }
    }
    if w(U::CalendarRecurrence) {
        if let Some(rec) = &c.recurrence {
            m.insert("recurrenceRules".into(), json!([rule_of(rec)?]));
        }
    }
    if w(U::CalendarRequiredAttendees) || w(U::CalendarOptionalAttendees) {
        let mine = cx
            .store()
            .account_row(cx.me)
            .ok()
            .flatten()
            .map(|r| r.email)
            .unwrap_or_default();
        let mut parts = Map::new();
        let mut n = 0;
        let mut put = |name: Option<&str>, email: &str, roles: Value, status: &str| {
            n += 1;
            parts.insert(format!("p{n}"), json!({"@type": "Participant", "name": name, "email": email, "roles": roles, "participationStatus": status, "expectReply": status == "needs-action", "sendTo": {"imip": mailto(email)}}));
        };
        let org = c
            .organizer
            .as_ref()
            .and_then(|o| o.0.email_address.as_deref())
            .unwrap_or(&mine)
            .to_string();
        put(
            None,
            &org,
            json!({"owner": true, "attendee": true}),
            "accepted",
        );
        for (list, optional) in [
            (&c.required_attendees, false),
            (&c.optional_attendees, true),
        ] {
            for a in list.iter().flat_map(|l| l.0.iter()) {
                if let Some(e) = a
                    .mailbox
                    .as_ref()
                    .and_then(|m| m.email_address.as_deref())
                    .filter(|e| !e.eq_ignore_ascii_case(&org))
                {
                    let roles = if optional {
                        json!({"attendee": true, "optional": true})
                    } else {
                        json!({"attendee": true})
                    };
                    put(
                        a.mailbox.as_ref().and_then(|m| m.name.as_deref()),
                        e,
                        roles,
                        "needs-action",
                    );
                }
            }
        }
        if parts.len() > 1 {
            m.insert("participants".into(), Value::Object(parts));
            m.insert("replyTo".into(), json!({"imip": mailto(&org)}));
        }
    }
    Ok(())
}

fn apply_task(
    m: &mut Map<String, Value>,
    it: &ItemFields<'_>,
    t: &TaskFields<'_>,
    only: Option<UnindexedField>,
) -> R<()> {
    use UnindexedField as U;
    let w = |f: U| only.is_none_or(|o| o == f);
    let tz = "UTC";
    if w(U::TaskDueDate) {
        if let Some(d) = t.due_date.and_then(|d| d.to_utc()) {
            m.insert("due".into(), json!(local_in(tz, d.0)?));
            m.insert("timeZone".into(), json!(tz));
        }
    }
    if w(U::TaskStartDate) {
        if let Some(d) = t.start_date.and_then(|d| d.to_utc()) {
            m.insert("start".into(), json!(local_in(tz, d.0)?));
            m.insert("timeZone".into(), json!(tz));
        }
    }
    if w(U::TaskStatus) || w(U::TaskIsComplete) {
        let done = t.is_complete == Some(true) || t.status == Some(TaskStatus::Completed);
        if done {
            m.insert("progress".into(), json!("completed"));
            m.insert("percentComplete".into(), json!(100));
        } else if let Some(s) = t.status {
            m.insert(
                "progress".into(),
                json!(if s == TaskStatus::NotStarted {
                    "needs-action"
                } else {
                    "in-process"
                }),
            );
        }
    }
    if w(U::TaskPercentComplete) {
        if let Some(p) = t.percent_complete {
            m.insert("percentComplete".into(), json!(p.clamp(0.0, 100.0) as u64));
        }
    }
    let _ = it;
    Ok(())
}

// ---- contacts ----

fn contact_item(cx: &Cx, v: &Value, shape: &ItemShape<'_>) -> Item<'static> {
    let mut it = base_fields(cx, v, Kind::Contact, shape);
    let mut c = ContactFields::default();
    if shape.base != BaseShape::IdOnly || !shape.additional.is_empty() {
        it.item_class = Some(Cow::Borrowed("IPM.Contact"));
        let comp = |k: &str| {
            v["name"]["components"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|x| x["kind"] == k)
                .and_then(|x| x["value"].as_str())
                .map(cow)
        };
        let full = v["name"]["full"].as_str().map(String::from);
        c.given_name = comp("given");
        c.surname = comp("surname");
        c.middle_name = comp("given2");
        let display = full.clone().or_else(|| {
            Some(
                format!(
                    "{} {}",
                    c.given_name.as_deref().unwrap_or(""),
                    c.surname.as_deref().unwrap_or("")
                )
                .trim()
                .to_string(),
            )
            .filter(|s| !s.is_empty())
        });
        c.display_name = display.as_deref().map(cow);
        it.subject = display.as_deref().map(cow);
        c.file_as = display.as_deref().map(cow);
        c.company_name = v["organizations"]
            .as_object()
            .and_then(|o| o.values().find_map(|x| x["name"].as_str()))
            .map(cow);
        c.job_title = v["titles"]
            .as_object()
            .and_then(|o| o.values().find_map(|x| x["name"].as_str()))
            .map(cow);
        let keys = [
            EmailAddressKey::EmailAddress1,
            EmailAddressKey::EmailAddress2,
            EmailAddressKey::EmailAddress3,
        ];
        let emails: Vec<EmailAddressEntry<'static>> = v["emails"]
            .as_object()
            .into_iter()
            .flat_map(|m| m.values())
            .filter_map(|e| e["address"].as_str())
            .zip(keys)
            .map(|(a, k)| EmailAddressEntry {
                key: k,
                name: None,
                routing_type: Some(Cow::Borrowed("SMTP")),
                mailbox_type: Some(MailboxType::Mailbox),
                address: cow(a),
            })
            .collect();
        if !emails.is_empty() {
            c.email_addresses = Some(List(emails));
        }
        let phones: Vec<PhoneNumberEntry<'static>> = v["phones"]
            .as_object()
            .into_iter()
            .flat_map(|m| m.values())
            .filter_map(|p| {
                let n = p["number"].as_str()?;
                let key = if p["features"]["mobile"] == true {
                    PhoneNumberKey::MobilePhone
                } else if p["contexts"]["work"] == true {
                    PhoneNumberKey::BusinessPhone
                } else {
                    PhoneNumberKey::HomePhone
                };
                Some(PhoneNumberEntry { key, value: cow(n) })
            })
            .collect();
        // one entry per key: a second number of the same kind has no EWS slot of its own (ponytail)
        let mut seen = vec![];
        let phones: Vec<_> = phones
            .into_iter()
            .filter(|p| {
                let k = p.key as u8;
                let fresh = !seen.contains(&k);
                seen.push(k);
                fresh
            })
            .collect();
        if !phones.is_empty() {
            c.phone_numbers = Some(List(phones));
        }
        let note = v["notes"]
            .as_object()
            .and_then(|o| o.values().find_map(|x| x["note"].as_str()))
            .map(String::from);
        if let Some(n) = &note {
            c.notes = Some(cow(n));
            set_body(&mut it, n, false);
        }
        if let Some(uri) = v["media"]
            .as_object()
            .and_then(|o| o.values().find(|x| x["kind"] == "photo"))
            .and_then(|x| x["uri"].as_str())
        {
            c.has_picture = Some(true);
            if let Some(b64) = uri.split_once(";base64,").map(|x| x.1) {
                use base64::Engine;
                if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(b64) {
                    c.photo = Some(XBinary::Bytes(Bytes::from(bytes)));
                }
            }
        }
    }
    Item::Contact(Box::new(ContactItem {
        item: it,
        contact: c,
    }))
}

fn apply_contact(
    m: &mut Map<String, Value>,
    it: &ItemFields<'_>,
    c: &ContactFields<'_>,
    only: Option<UnindexedField>,
) -> R<()> {
    use UnindexedField as U;
    let w = |f: U| only.is_none_or(|o| o == f);
    m.insert("@type".into(), json!("Card"));
    m.entry("version").or_insert(json!("1.0"));
    // name: components from what was given, "full" from DisplayName or the parts
    if w(U::ContactsGivenName)
        || w(U::ContactsSurname)
        || w(U::ContactsDisplayName)
        || w(U::ContactsMiddleName)
    {
        let mut name = m
            .get("name")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let mut comps: Vec<Value> = name
            .get("components")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut set = |kind: &str, v: &Option<Cow<'_, str>>| {
            if let Some(v) = v {
                comps.retain(|c| c["kind"] != kind);
                comps.push(json!({"kind": kind, "value": v}));
            }
        };
        if w(U::ContactsGivenName) {
            set("given", &c.given_name);
        }
        if w(U::ContactsSurname) {
            set("surname", &c.surname);
        }
        if w(U::ContactsMiddleName) {
            set("given2", &c.middle_name);
        }
        let part = |k: &str| {
            comps
                .iter()
                .find(|x| x["kind"] == k)
                .and_then(|x| x["value"].as_str())
                .unwrap_or_default()
                .to_string()
        };
        let full = c
            .display_name
            .as_deref()
            .map(String::from)
            .unwrap_or_else(|| {
                format!("{} {}", part("given"), part("surname"))
                    .trim()
                    .to_string()
            });
        name.insert("components".into(), Value::Array(comps));
        if !full.is_empty() {
            name.insert("full".into(), json!(full));
        }
        m.insert("name".into(), Value::Object(name));
    }
    if w(U::ContactsCompanyName) {
        if let Some(o) = &c.company_name {
            m.insert(
                "organizations".into(),
                json!({"o1": {"@type": "Organization", "name": o}}),
            );
        }
    }
    if w(U::ContactsJobTitle) {
        if let Some(t) = &c.job_title {
            m.insert(
                "titles".into(),
                json!({"t1": {"@type": "Title", "name": t}}),
            );
        }
    }
    if w(U::ContactsEmailAddresses) {
        if let Some(l) = &c.email_addresses {
            m.insert(
                "emails".into(),
                Value::Object(
                    l.0.iter()
                        .enumerate()
                        .map(|(i, e)| {
                            (
                                format!("e{}", i + 1),
                                json!({"@type": "EmailAddress", "address": e.address}),
                            )
                        })
                        .collect(),
                ),
            );
        }
    }
    if w(U::ContactsPhoneNumbers) {
        if let Some(l) = &c.phone_numbers {
            m.insert(
                "phones".into(),
                Value::Object(
                    l.0.iter()
                        .enumerate()
                        .map(|(i, p)| {
                            let extra = match p.key {
                                PhoneNumberKey::MobilePhone => {
                                    json!({"features": {"mobile": true}})
                                }
                                PhoneNumberKey::BusinessPhone
                                | PhoneNumberKey::BusinessPhone2
                                | PhoneNumberKey::CompanyMainPhone => {
                                    json!({"contexts": {"work": true}})
                                }
                                _ => json!({"contexts": {"private": true}}),
                            };
                            let mut o = json!({"@type": "Phone", "number": p.value});
                            o.as_object_mut()
                                .map(|x| x.extend(extra.as_object().cloned().unwrap_or_default()));
                            (format!("p{}", i + 1), o)
                        })
                        .collect(),
                ),
            );
        }
    }
    if w(U::ContactsNotes) || w(U::ItemBody) {
        if let Some(n) = c
            .notes
            .as_deref()
            .or(it.body.as_ref().map(|b| b.text.as_ref()))
        {
            m.insert("notes".into(), json!({"n1": {"@type": "Note", "note": n}}));
        }
    }
    if w(U::ContactsPhoto) {
        if let Some(p) = &c.photo {
            use base64::Engine;
            let bytes = xbin_bytes(p)?;
            if bytes.len() > 256 * 1024 {
                return Err(fail(
                    ResponseCode::ErrorDataSizeLimitExceeded,
                    "The photo is larger than 256 KiB.",
                ));
            }
            let mime = if bytes.starts_with(&[0x89, b'P']) {
                "image/png"
            } else {
                "image/jpeg"
            };
            m.insert("media".into(), json!({"m1": {"@type": "Media", "kind": "photo", "uri": format!("data:{mime};base64,{}", base64::engine::general_purpose::STANDARD.encode(bytes))}}));
        }
    }
    if w(U::ItemCategories) {
        if let Some(cs) = &it.categories {
            m.insert(
                "keywords".into(),
                Value::Object(
                    cs.0.iter()
                        .map(|c| (c.to_lowercase(), json!(true)))
                        .collect(),
                ),
            );
        }
    }
    Ok(())
}

// ---- finding ----

pub(crate) fn find(
    cx: &Cx,
    v: &Fv,
    r: &FindItem<'_>,
    off: u64,
    max: u64,
) -> R<(Vec<Item<'static>>, u64)> {
    let ids: Vec<String> = match v.f.kind {
        FK::Contacts => {
            let q = cx.mine(
                "ContactCard/query",
                json!({"filter": {"inAddressBook": v.f.id}, "limit": 5000}),
            )?;
            q["ids"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|i| i.as_str().map(String::from))
                .collect()
        }
        _ => {
            let cal = if v.f.kind == FK::Tasks {
                format!("c{}", &v.f.id[1..])
            } else {
                v.f.id.clone()
            };
            let mut filter = json!({"inCalendars": [cal]});
            let mut args = json!({"limit": 5000, "timeZone": "UTC"});
            // a calendar view: the events that overlap the window (series are returned whole, not expanded; ponytail)
            if let Some(ItemView::Calendar { start, end, .. }) = &r.view {
                let f = |x: &exchange_proto::common::XsDateTime| {
                    format!(
                        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
                        x.local.year,
                        x.local.month,
                        x.local.day,
                        x.local.hour,
                        x.local.minute,
                        x.local.second
                    )
                };
                filter = json!({"operator": "AND", "conditions": [filter, {"after": f(start)}, {"before": f(end)}]});
            }
            args["filter"] = filter;
            let q = cx.mine("CalendarEvent/query", args)?;
            q["ids"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|i| i.as_str().map(String::from))
                .collect()
        }
    };
    let (method, kind) = if v.f.kind == FK::Contacts {
        ("ContactCard/get", Kind::Contact)
    } else {
        ("CalendarEvent/get", Kind::Event)
    };
    let mut objs: Vec<Value> = vec![];
    for chunk in ids.chunks(200) {
        objs.extend(
            cx.mine(method, json!({"ids": chunk}))?["list"]
                .as_array()
                .cloned()
                .unwrap_or_default(),
        );
    }
    if v.f.kind != FK::Contacts {
        let want = if v.f.kind == FK::Tasks {
            "Task"
        } else {
            "Event"
        };
        objs.retain(|o| o["@type"].as_str().unwrap_or("Event") == want);
    }
    let total = objs.len() as u64;
    let items = objs
        .iter()
        .skip(off as usize)
        .take(max as usize)
        .map(|o| render(cx, o, kind, &r.shape))
        .collect();
    Ok((items, total))
}

// ---- creating, updating, destroying ----

fn target(cx: &Cx, r: &CreateItem<'_>, want: FK) -> R<Fv> {
    let loc = match &r.saved_item_folder_id {
        Some(t) => folder::resolve_target(cx, t).map_err(|_| {
            fail(
                ResponseCode::ErrorSavedItemFolderNotFound,
                "The folder could not be found.",
            )
        })?,
        None => {
            let name = match want {
                FK::Calendar => exchange_proto::ews::schema::DistinguishedFolderName::Calendar,
                FK::Contacts => exchange_proto::ews::schema::DistinguishedFolderName::Contacts,
                _ => exchange_proto::ews::schema::DistinguishedFolderName::Tasks,
            };
            folder::resolve(
                cx,
                &exchange_proto::ews::types::ids::BaseFolderId::Distinguished(
                    exchange_proto::ews::types::ids::DistinguishedFolderId {
                        name,
                        change_key: None,
                        mailbox: None,
                    },
                ),
            )?
        }
    };
    match loc.node {
        Node::F(v) if loc.owner == cx.me && v.f.kind == want => Ok(v),
        Node::F(_) if loc.owner != cx.me => Err(fail(
            ResponseCode::ErrorCreateItemAccessDenied,
            "Only mail folders can be shared.",
        )),
        _ => Err(fail(
            match want {
                FK::Calendar => ResponseCode::ErrorCannotCreateCalendarItemInNonCalendarFolder,
                FK::Contacts => ResponseCode::ErrorCannotCreateContactInNonContactFolder,
                _ => ResponseCode::ErrorCannotCreateTaskInNonTaskFolder,
            },
            "That item type cannot be created in this folder.",
        )),
    }
}

pub(crate) fn create(cx: &Cx, r: &CreateItem<'_>, it: &Item<'_>) -> R<ItemInfoMessage<'static>> {
    let shape = ItemShape {
        base: BaseShape::AllProperties,
        include_mime: false,
        body_type: None,
        unique_body_type: None,
        normalized_body_type: None,
        filter_html: false,
        convert_html_to_utf8: false,
        inline_image_url_template: None,
        block_external_images: false,
        add_blank_target: false,
        max_body_size: None,
        additional: vec![],
    };
    let mut m = Map::new();
    let (method, kind, folder_key, folder_prop, send) = match it {
        Item::CalendarItem(ci) => {
            let f = target(cx, r, FK::Calendar)?;
            apply_event(cx, &mut m, &ci.item, &ci.calendar, None, false)?;
            if !m.contains_key("start") {
                return Err(fail(
                    ResponseCode::ErrorRequiredPropertyMissing,
                    "An appointment needs a start time.",
                ));
            }
            let send = m.contains_key("participants")
                && r.send_meeting_invitations.is_some_and(|s| {
                    s != exchange_proto::ews::schema::SendMeetingInvitations::SendToNone
                });
            (
                "CalendarEvent/set",
                Kind::Event,
                f.f.id,
                "calendarIds",
                send,
            )
        }
        Item::Task(ti) => {
            let f = target(cx, r, FK::Tasks)?;
            apply_event(cx, &mut m, &ti.item, &CalendarFields::default(), None, true)?;
            apply_task(&mut m, &ti.item, &ti.task, None)?;
            (
                "CalendarEvent/set",
                Kind::Event,
                format!("c{}", &f.f.id[1..]),
                "calendarIds",
                false,
            )
        }
        Item::Contact(ci) => {
            let f = target(cx, r, FK::Contacts)?;
            apply_contact(&mut m, &ci.item, &ci.contact, None)?;
            (
                "ContactCard/set",
                Kind::Contact,
                f.f.id,
                "addressBookIds",
                false,
            )
        }
        _ => {
            return Err(fail(
                ResponseCode::ErrorInvalidItemForOperationCreateItem,
                "That item type cannot be created.",
            ));
        }
    };
    m.insert(folder_prop.into(), json!({folder_key: true}));
    let mut args = json!({"create": {"n": Value::Object(m)}});
    if send {
        args["sendSchedulingMessages"] = json!(true);
    }
    let res = cx.mine(method, args)?;
    let made = set_created(&res, "n")?;
    let key = made["id"].as_str().unwrap_or_default().to_string();
    let v = fetch(
        cx,
        &Id {
            owner: cx.me,
            kind,
            key,
        },
    )?;
    Ok(ItemInfoMessage {
        items: vec![render(cx, &v, kind, &shape)],
    })
}

/// A note is an email of class IPM.StickyNote in the Notes mailbox (decided), made only when a client asks.
pub(crate) fn create_note(
    cx: &Cx,
    r: &CreateItem<'_>,
    f: &ItemFields<'_>,
) -> R<ItemInfoMessage<'static>> {
    use mail_builder::MessageBuilder;
    let notes = match &r.saved_item_folder_id {
        Some(t) => {
            let loc = folder::resolve_target(cx, t)?;
            if loc.owner != cx.me {
                return Err(fail(
                    ResponseCode::ErrorCreateItemAccessDenied,
                    "Notes cannot be created in a shared mailbox.",
                ));
            }
            match loc.node {
                Node::F(v) if v.f.kind == FK::Notes => v.f.id,
                _ => {
                    return Err(fail(
                        ResponseCode::ErrorSavedItemFolderNotFound,
                        "That folder is not a notes folder.",
                    ));
                }
            }
        }
        None => {
            let id = crate::exchange::model::ensure_notes(&cx.acct()).map_err(|e| from_jmap(&e))?;
            cx.invalidate();
            id
        }
    };
    let own = cx
        .store()
        .account_row(cx.me)
        .ok()
        .flatten()
        .map(|r| r.email)
        .unwrap_or_default();
    let domain = own
        .rsplit_once('@')
        .map_or("localhost", |(_, d)| d)
        .to_string();
    let body = f
        .body
        .as_ref()
        .map(|b| b.text.to_string())
        .unwrap_or_default();
    let mut raw = Vec::new();
    MessageBuilder::new()
        .from(own.clone())
        .subject(f.subject.as_deref().unwrap_or("").to_string())
        .message_id(format!(
            "{}@{domain}",
            crate::store::random_hex(12).map_err(|e| from_jmap(&e.to_string()))?
        ))
        .date(crate::store::now() as u64)
        .header(
            "X-Outlook-Item-Class",
            mail_builder::headers::raw::Raw::new("IPM.StickyNote"),
        )
        .text_body(body)
        .write_to(&mut raw)
        .map_err(|e| {
            fail(
                ResponseCode::ErrorMimeContentConversionFailed,
                e.to_string(),
            )
        })?;
    let id = super::item::import(cx, &notes, &raw, &["$seen"])?;
    let v = super::item::fetch_mail(cx, cx.me, std::slice::from_ref(&id), false)?
        .into_iter()
        .next()
        .ok_or_else(no_item)?;
    let shape = ItemShape {
        base: BaseShape::AllProperties,
        include_mime: false,
        body_type: None,
        unique_body_type: None,
        normalized_body_type: None,
        filter_html: false,
        convert_html_to_utf8: false,
        inline_image_url_template: None,
        block_external_images: false,
        add_blank_target: false,
        max_body_size: None,
        additional: vec![],
    };
    Ok(ItemInfoMessage {
        items: vec![super::item::mail_item(cx, cx.me, &v, &shape, false)?],
    })
}

pub(crate) fn update(
    cx: &Cx,
    id: &Id,
    u: &exchange_proto::ews::types::change::ItemUpdate<'_>,
    r: &UpdateItem<'_>,
) -> R<UpdateItemMessage<'static>> {
    let shape = ItemShape {
        base: BaseShape::AllProperties,
        include_mime: false,
        body_type: None,
        unique_body_type: None,
        normalized_body_type: None,
        filter_html: false,
        convert_html_to_utf8: false,
        inline_image_url_template: None,
        block_external_images: false,
        add_blank_target: false,
        max_body_size: None,
        additional: vec![],
    };
    let cur = fetch(cx, id)?;
    let is_task = cur["@type"].as_str() == Some("Task");
    let mut m = cur.as_object().cloned().unwrap_or_default();
    for k in [
        "id",
        "uid",
        "calendarIds",
        "addressBookIds",
        "created",
        "updated",
        "utcStart",
        "utcEnd",
        "baseEventId",
        "isOrigin",
        "isDraft",
    ] {
        m.remove(k);
    }
    let before = m.clone();
    for ch in &u.changes {
        let (path, value) = match ch {
            ItemChange::Set { path, value } | ItemChange::Append { path, value } => {
                (path, Some(value))
            }
            ItemChange::Delete(path) => (path, None),
        };
        let Path::Field(f) = path else {
            return Err(fail(
                ResponseCode::ErrorInvalidPropertySet,
                "That property cannot be changed on this server.",
            ));
        };
        match (value, id.kind) {
            (Some(Item::CalendarItem(ci)), Kind::Event) => {
                apply_event(cx, &mut m, &ci.item, &ci.calendar, Some(*f), false)?
            }
            (Some(Item::Task(ti)), Kind::Event) => {
                apply_event(
                    cx,
                    &mut m,
                    &ti.item,
                    &CalendarFields::default(),
                    Some(*f),
                    true,
                )?;
                apply_task(&mut m, &ti.item, &ti.task, Some(*f))?;
            }
            (Some(Item::Contact(ci)), Kind::Contact) => {
                apply_contact(&mut m, &ci.item, &ci.contact, Some(*f))?
            }
            (Some(Item::Item(i)), _) => match id.kind {
                Kind::Contact => apply_contact(&mut m, i, &ContactFields::default(), Some(*f))?,
                _ => apply_event(cx, &mut m, i, &CalendarFields::default(), Some(*f), is_task)?,
            },
            (None, _) => clear(&mut m, *f),
            _ => {
                return Err(fail(
                    ResponseCode::ErrorInvalidPropertySet,
                    "The value does not match the item type.",
                ));
            }
        }
    }
    let mut patch = Map::new();
    for (k, v) in &m {
        if before.get(k) != Some(v) {
            patch.insert(k.clone(), v.clone());
        }
    }
    for k in before.keys() {
        if !m.contains_key(k) {
            patch.insert(k.clone(), Value::Null);
        }
    }
    let method = if id.kind == Kind::Contact {
        "ContactCard/set"
    } else {
        "CalendarEvent/set"
    };
    let mut args = json!({"update": {id.key.clone(): Value::Object(patch)}});
    let invite = r
        .send_meeting_invitations_or_cancellations
        .is_some_and(|s| {
            s != exchange_proto::ews::schema::SendMeetingInvitationsOrCancellations::SendToNone
        });
    if invite && id.kind == Kind::Event {
        args["sendSchedulingMessages"] = json!(true);
    }
    let res = cx.mine(method, args)?;
    set_updated(&res, &id.key)?;
    let v = fetch(cx, id)?;
    Ok(UpdateItemMessage {
        items: vec![render(cx, &v, id.kind, &shape)],
        conflict_count: Some(0),
    })
}

fn clear(m: &mut Map<String, Value>, f: UnindexedField) {
    use UnindexedField as U;
    let keys: &[&str] = match f {
        U::ItemBody => &["description", "descriptionContentType"],
        U::ItemCategories => &["keywords"],
        U::CalendarLocation => &["locations"],
        U::ItemReminderIsSet | U::ItemReminderMinutesBeforeStart => &["alerts"],
        U::CalendarRecurrence => &["recurrenceRules"],
        U::CalendarRequiredAttendees | U::CalendarOptionalAttendees => &["participants", "replyTo"],
        U::ContactsCompanyName => &["organizations"],
        U::ContactsJobTitle => &["titles"],
        U::ContactsEmailAddresses => &["emails"],
        U::ContactsPhoneNumbers => &["phones"],
        U::ContactsNotes => &["notes"],
        U::ContactsPhoto => &["media"],
        U::TaskDueDate => &["due"],
        _ => &[],
    };
    for k in keys {
        m.remove(*k);
    }
}

pub(crate) fn destroy(cx: &Cx, id: &Id) -> R<()> {
    let method = if id.kind == Kind::Contact {
        "ContactCard/set"
    } else {
        "CalendarEvent/set"
    };
    let res = cx.mine(method, json!({"destroy": [id.key]}))?;
    set_destroyed(&res, &id.key)
}

/// Accept, tentatively accept or decline an invitation: the participation status of my participant, with the reply sent by the scheduling path.
pub(crate) fn respond(
    cx: &Cx,
    kind: ResponseObjectKind,
    it: &Item<'_>,
    _r: &CreateItem<'_>,
) -> R<ItemInfoMessage<'static>> {
    let Item::ResponseObject(_, o) = it else {
        return Err(no_item());
    };
    let rid = o
        .extra
        .reference_item_id
        .as_ref()
        .map(|i| i.id.as_str().to_string())
        .ok_or_else(|| {
            fail(
                ResponseCode::ErrorMissingInformationReferenceItemId,
                "A response needs the id of the invitation.",
            )
        })?;
    let id = decode_item(&rid)?;
    let event_key = match id.kind {
        Kind::Event if id.owner == cx.me => id.key.clone(),
        // the invitation mail: the event it belongs to is the one with the UID inside its calendar part
        Kind::Email => {
            let v = super::item::fetch_mail(cx, id.owner, std::slice::from_ref(&id.key), false)?
                .into_iter()
                .next()
                .ok_or_else(no_item)?;
            let raw = cx
                .store()
                .blob(v["blobId"].as_str().unwrap_or_default())
                .ok()
                .flatten()
                .ok_or_else(no_item)?;
            let text = String::from_utf8_lossy(&raw);
            let uid = text
                .lines()
                .find_map(|l| l.strip_prefix("UID:"))
                .map(|u| u.trim().to_string())
                .ok_or_else(|| {
                    fail(
                        ResponseCode::ErrorInvalidItemForOperationAcceptItem,
                        "That message is not an invitation.",
                    )
                })?;
            let q = cx.mine(
                "CalendarEvent/query",
                json!({"filter": {"uid": uid}, "limit": 1}),
            )?;
            q["ids"][0].as_str().map(String::from).ok_or_else(no_item)?
        }
        _ => return Err(no_item()),
    };
    let ev = fetch(
        cx,
        &Id {
            owner: cx.me,
            kind: Kind::Event,
            key: event_key.clone(),
        },
    )?;
    let mine = my_addresses(cx);
    let pid = ev["participants"]
        .as_object()
        .and_then(|p| {
            p.iter()
                .find(|(_, x)| {
                    x["email"]
                        .as_str()
                        .is_some_and(|e| mine.contains(&e.to_lowercase()))
                })
                .map(|(k, _)| k.clone())
        })
        .ok_or_else(|| {
            fail(
                ResponseCode::ErrorCalendarIsOrganizerForAccept,
                "You are not an attendee of this meeting.",
            )
        })?;
    let status = match kind {
        ResponseObjectKind::Accept => "accepted",
        ResponseObjectKind::TentativelyAccept => "tentative",
        _ => "declined",
    };
    let res = cx.mine("CalendarEvent/set", json!({"update": {event_key.clone(): {format!("participants/{pid}/participationStatus"): status}}, "sendSchedulingMessages": true}))?;
    set_updated(&res, &event_key)?;
    Ok(ItemInfoMessage { items: vec![] })
}
