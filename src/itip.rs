//! iTIP over mail (RFC 5546, iMIP RFC 6047): the iCalendar text of invitations, updates, cancellations and replies, who gets which message
//! when a CalendarEvent/set asks for `sendSchedulingMessages`, and the sending, through the same Postmark queue as every other mail.
use crate::calendar::{duration_secs, local_to_utc, patch_doc, zone};
use jiff::{Span, Timestamp, civil::DateTime};
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;

pub const PRODID: &str = "-//postmark2jmap//Calendar//EN";

// ---- iCalendar text ----

/// A TEXT value (RFC 5545 §3.3.11): backslash, semicolon, comma and line breaks are escaped.
fn esc(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace(';', "\\;")
        .replace(',', "\\,")
        .replace("\r\n", "\\n")
        .replace(['\n', '\r'], "\\n")
}

/// A parameter value: quoted when it holds ; : or , and never containing a quote or control character.
fn param(s: &str) -> String {
    let c: String = s
        .chars()
        .filter(|c| !c.is_control())
        .map(|c| if c == '"' { '\'' } else { c })
        .collect();
    if c.contains([';', ':', ',']) {
        format!("\"{c}\"")
    } else {
        c
    }
}

/// Fold a content line at 75 octets without splitting a character (RFC 5545 §3.1) and end it with CRLF.
fn fold(line: &str, out: &mut String) {
    let (mut used, mut cap) = (0usize, 75usize);
    for ch in line.chars() {
        let n = ch.len_utf8();
        if used + n > cap {
            out.push_str("\r\n ");
            used = 0;
            cap = 74; // the leading space of a continuation takes one of the 75
        }
        out.push(ch);
        used += n;
    }
    out.push_str("\r\n");
}

fn utc_stamp(secs: i64) -> String {
    Timestamp::from_second(secs)
        .map(|t| t.strftime("%Y%m%dT%H%M%SZ").to_string())
        .unwrap_or_default()
}

/// "2026-03-02T09:00:00" as "20260302T090000" (fractions dropped, seconds added if missing).
fn local_stamp(local: &str) -> String {
    let mut s: String = local
        .split('.')
        .next()
        .unwrap_or("")
        .chars()
        .filter(|c| c.is_ascii_digit() || *c == 'T')
        .collect();
    if s.len() == 13 {
        s.push_str("00");
    }
    s
}

fn s<'a>(m: &'a Map<String, Value>, k: &str) -> Option<&'a str> {
    m.get(k).and_then(Value::as_str)
}

/// The address of a participant, lowercase and without `mailto:`.
pub fn address_of(p: &Value) -> Option<String> {
    let raw = p
        .get("sendTo")
        .and_then(|t| t.get("imip"))
        .and_then(Value::as_str)
        .or_else(|| p.get("email").and_then(Value::as_str))
        .or_else(|| p.get("calendarAddress").and_then(Value::as_str))?;
    let a = raw
        .trim()
        .trim_start_matches("mailto:")
        .trim_start_matches("MAILTO:")
        .to_lowercase();
    (a.contains('@') && !a.contains(char::is_whitespace)).then_some(a)
}

fn is_owner(p: &Value) -> bool {
    p.pointer("/roles/owner") == Some(&Value::Bool(true))
}

/// (address, name) of the organizer: the participant with the owner role.
fn organizer(ev: &Map<String, Value>) -> Option<(String, Option<String>)> {
    ev.get("participants")?
        .as_object()?
        .values()
        .find(|p| is_owner(p))
        .and_then(|p| {
            Some((
                address_of(p)?,
                p.get("name").and_then(Value::as_str).map(String::from),
            ))
        })
}

fn rrule(r: &Value, tz: Option<&str>, all_day: bool) -> String {
    let mut parts: Vec<String> = vec![];
    let list = |k: &str| -> Vec<String> {
        r.get(k)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .map(|v| {
                v.as_str()
                    .map(String::from)
                    .unwrap_or_else(|| v.to_string())
            })
            .collect()
    };
    if let Some(f) = r.get("frequency").and_then(Value::as_str) {
        parts.push(format!("FREQ={}", f.to_uppercase()));
    }
    for (k, name) in [("interval", "INTERVAL"), ("count", "COUNT")] {
        if let Some(n) = r.get(k).and_then(Value::as_u64) {
            parts.push(format!("{name}={n}"));
        }
    }
    if let Some(u) = r.get("until").and_then(Value::as_str) {
        let v = if all_day {
            local_stamp(u)[..8.min(local_stamp(u).len())].to_string()
        } else if u.ends_with('Z') {
            local_stamp(u.trim_end_matches('Z')) + "Z"
        } else if let Ok(secs) = local_to_utc(u, tz) {
            // With a zoned start, UNTIL must be in UTC (RFC 5545 §3.3.10); with a floating start it stays floating.
            if tz.is_some() {
                utc_stamp(secs)
            } else {
                local_stamp(u)
            }
        } else {
            local_stamp(u)
        };
        parts.push(format!("UNTIL={v}"));
    }
    let days: Vec<String> = r
        .get("byDay")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|d| {
            let day = d.get("day").and_then(Value::as_str)?.to_uppercase();
            Some(match d.get("nthOfPeriod").and_then(Value::as_i64) {
                Some(n) if n != 0 => format!("{n}{day}"),
                _ => day,
            })
        })
        .collect();
    if !days.is_empty() {
        parts.push(format!("BYDAY={}", days.join(",")));
    }
    for (k, name) in [
        ("byMonthDay", "BYMONTHDAY"),
        ("byMonth", "BYMONTH"),
        ("byYearDay", "BYYEARDAY"),
        ("byWeekNo", "BYWEEKNO"),
        ("byHour", "BYHOUR"),
        ("byMinute", "BYMINUTE"),
        ("bySecond", "BYSECOND"),
        ("bySetPosition", "BYSETPOS"),
    ] {
        let v = list(k);
        if !v.is_empty() {
            parts.push(format!("{name}={}", v.join(",")));
        }
    }
    if let Some(w) = r.get("firstDayOfWeek").and_then(Value::as_str) {
        parts.push(format!("WKST={}", w.to_uppercase()));
    }
    parts.join(";")
}

/// How a start is written: all-day dates, UTC, or local with a TZID.
enum Start {
    Date(String),
    Utc(i64),
    Zoned(String, String),
    Floating(String),
}

impl Start {
    fn of(local: &str, tz: Option<&str>, all_day: bool, tzid_form: bool) -> Start {
        if all_day {
            return Start::Date(local_stamp(local)[..8.min(local_stamp(local).len())].to_string());
        }
        match tz {
            Some(z) if matches!(z, "UTC" | "Etc/UTC" | "Z") => local_to_utc(local, None)
                .map(Start::Utc)
                .unwrap_or_else(|_| Start::Floating(local_stamp(local))),
            // A series keeps its zone, so its times follow daylight saving; a single event is the same instant everywhere in UTC.
            Some(z) if tzid_form => Start::Zoned(z.to_string(), local_stamp(local)),
            Some(z) => local_to_utc(local, Some(z))
                .map(Start::Utc)
                .unwrap_or_else(|_| Start::Floating(local_stamp(local))),
            None => Start::Floating(local_stamp(local)),
        }
    }

    fn line(&self, name: &str) -> String {
        match self {
            Start::Date(d) => format!("{name};VALUE=DATE:{d}"),
            Start::Utc(t) => format!("{name}:{}", utc_stamp(*t)),
            Start::Zoned(z, l) => format!("{name};TZID={z}:{l}"),
            Start::Floating(l) => format!("{name}:{l}"),
        }
    }
}

fn status_text(st: &str) -> Option<&'static str> {
    match st {
        "confirmed" => Some("CONFIRMED"),
        "tentative" => Some("TENTATIVE"),
        "cancelled" => Some("CANCELLED"),
        _ => None,
    }
}

/// The lines of one VEVENT. `only` limits the ATTENDEE lines (a removed attendee, or the person replying).
/// `tzid_form` is true for a series and its instances, which keep their time zone.
fn vevent(
    ev: &Map<String, Value>,
    method: &str,
    only: Option<&BTreeSet<String>>,
    stamp: i64,
    tzid_form: bool,
    recurrence_id: Option<&str>,
) -> Vec<String> {
    let mut l: Vec<String> = vec!["BEGIN:VEVENT".into()];
    l.push(format!("UID:{}", esc(s(ev, "uid").unwrap_or(""))));
    l.push(format!("DTSTAMP:{}", utc_stamp(stamp)));
    l.push(format!(
        "SEQUENCE:{}",
        ev.get("sequence").and_then(Value::as_u64).unwrap_or(0)
    ));
    let tz = s(ev, "timeZone");
    let all_day = ev.get("showWithoutTime") == Some(&Value::Bool(true));
    let dur = s(ev, "duration").and_then(duration_secs).unwrap_or(0);
    if let Some(key) = recurrence_id {
        l.push(Start::of(key, tz, all_day, true).line("RECURRENCE-ID"));
    }
    if let Some(start) = s(ev, "start") {
        let st = Start::of(start, tz, all_day, tzid_form);
        l.push(st.line("DTSTART"));
        match &st {
            Start::Date(d) => {
                let end = start
                    .parse::<DateTime>()
                    .ok()
                    .and_then(|dt| {
                        dt.date()
                            .checked_add(Span::new().days(((dur + 86_399) / 86_400).max(1)))
                            .ok()
                    })
                    .map(|d| d.strftime("%Y%m%d").to_string())
                    .unwrap_or_else(|| d.clone());
                l.push(format!("DTEND;VALUE=DATE:{end}"));
            }
            Start::Utc(t) if !tzid_form => l.push(format!("DTEND:{}", utc_stamp(t + dur))),
            _ => {
                if dur > 0 {
                    l.push(format!("DURATION:{}", s(ev, "duration").unwrap_or("PT0S")));
                }
            }
        }
    }
    for r in ev.get("recurrenceRule").into_iter().chain(
        ev.get("recurrenceRules")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .take(if ev.contains_key("recurrenceRule") {
                0
            } else {
                1
            }),
    ) {
        l.push(format!("RRULE:{}", rrule(r, tz, all_day)));
    }
    if recurrence_id.is_none() {
        if let Some(ov) = ev.get("recurrenceOverrides").and_then(Value::as_object) {
            for (key, o) in ov
                .iter()
                .filter(|(_, o)| o.get("excluded") == Some(&Value::Bool(true)))
            {
                let _ = o;
                let line = Start::of(key, tz, all_day, true).line("EXDATE");
                l.push(line);
            }
        }
    }
    if let Some(t) = s(ev, "title") {
        l.push(format!("SUMMARY:{}", esc(t)));
    }
    if let Some(d) = s(ev, "description") {
        l.push(format!("DESCRIPTION:{}", esc(d)));
    }
    if let Some(name) = ev
        .get("locations")
        .and_then(Value::as_object)
        .and_then(|m| {
            m.values()
                .find_map(|x| x.get("name").and_then(Value::as_str))
        })
    {
        l.push(format!("LOCATION:{}", esc(name)));
    }
    let status = if method == "CANCEL" {
        Some("CANCELLED")
    } else {
        s(ev, "status").and_then(status_text)
    };
    if let Some(st) = status {
        l.push(format!("STATUS:{st}"));
    }
    match s(ev, "freeBusyStatus") {
        Some("free") => l.push("TRANSP:TRANSPARENT".into()),
        Some("busy") => l.push("TRANSP:OPAQUE".into()),
        _ => {}
    }
    match s(ev, "privacy") {
        Some("private") => l.push("CLASS:PRIVATE".into()),
        Some("secret") => l.push("CLASS:CONFIDENTIAL".into()),
        Some("public") => l.push("CLASS:PUBLIC".into()),
        _ => {}
    }
    if let Some((addr, name)) = organizer(ev) {
        l.push(format!(
            "ORGANIZER{}:mailto:{addr}",
            name.map(|n| format!(";CN={}", param(&n)))
                .unwrap_or_default()
        ));
    }
    for p in ev
        .get("participants")
        .and_then(Value::as_object)
        .into_iter()
        .flat_map(|m| m.values())
    {
        let Some(addr) = address_of(p) else { continue };
        if only.is_some_and(|o| !o.contains(&addr)) {
            continue;
        }
        let owner = is_owner(p);
        let role = if owner {
            "CHAIR"
        } else if p.pointer("/roles/optional") == Some(&Value::Bool(true)) {
            "OPT-PARTICIPANT"
        } else if p.pointer("/roles/informational") == Some(&Value::Bool(true)) {
            "NON-PARTICIPANT"
        } else {
            "REQ-PARTICIPANT"
        };
        let partstat = match p.get("participationStatus").and_then(Value::as_str) {
            Some("accepted") => "ACCEPTED",
            Some("declined") => "DECLINED",
            Some("tentative") => "TENTATIVE",
            Some("delegated") => "DELEGATED",
            Some("needs-action") => "NEEDS-ACTION",
            _ if owner => "ACCEPTED",
            _ => "NEEDS-ACTION",
        };
        let mut line = String::from("ATTENDEE");
        match p.get("kind").and_then(Value::as_str) {
            Some("group") => line.push_str(";CUTYPE=GROUP"),
            Some("resource") => line.push_str(";CUTYPE=RESOURCE"),
            Some("location") => line.push_str(";CUTYPE=ROOM"),
            _ => line.push_str(";CUTYPE=INDIVIDUAL"),
        }
        line.push_str(&format!(";ROLE={role};PARTSTAT={partstat}"));
        if method == "REQUEST" && !owner && p.get("expectReply") != Some(&Value::Bool(false)) {
            line.push_str(";RSVP=TRUE");
        }
        if let Some(n) = p.get("name").and_then(Value::as_str) {
            line.push_str(&format!(";CN={}", param(n)));
        }
        l.push(format!("{line}:mailto:{addr}"));
        if method == "REPLY" {
            if let Some(c) = p
                .get("participationComment")
                .and_then(Value::as_str)
                .filter(|c| !c.is_empty())
            {
                l.push(format!("COMMENT:{}", esc(c)));
            }
        }
    }
    l.push("END:VEVENT".into());
    l
}

/// A complete iCalendar object for one iTIP message. `stamp` is the DTSTAMP (seconds since the epoch).
// ponytail: a zoned series names its zone (TZID) but carries no VTIMEZONE; most clients know the IANA names, some older ones do not.
pub fn build(
    method: &str,
    ev: &Map<String, Value>,
    only: Option<&BTreeSet<String>>,
    stamp: i64,
) -> String {
    let mut lines: Vec<String> = vec![
        "BEGIN:VCALENDAR".into(),
        "VERSION:2.0".into(),
        format!("PRODID:{PRODID}"),
        "CALSCALE:GREGORIAN".into(),
        format!("METHOD:{method}"),
    ];
    let series = ev.contains_key("recurrenceRule")
        || ev
            .get("recurrenceRules")
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty());
    lines.extend(vevent(ev, method, only, stamp, series, None));
    // Changed occurrences are their own VEVENTs that point at the occurrence they replace.
    if let Some(ov) = ev.get("recurrenceOverrides").and_then(Value::as_object) {
        for (key, o) in ov
            .iter()
            .filter(|(_, o)| o.get("excluded") != Some(&Value::Bool(true)))
        {
            let mut inst = ev.clone();
            for k in [
                "recurrenceRule",
                "recurrenceRules",
                "excludedRecurrenceRule",
                "excludedRecurrenceRules",
                "recurrenceOverrides",
            ] {
                inst.remove(k);
            }
            inst.insert("start".into(), Value::String(key.clone()));
            for (k, v) in o.as_object().into_iter().flatten() {
                if patch_doc(&mut inst, k, v.clone()).is_err() {
                    continue;
                }
            }
            lines.extend(vevent(&inst, method, only, stamp, true, Some(key)));
        }
    }
    lines.push("END:VCALENDAR".into());
    let mut out = String::new();
    for l in lines {
        fold(&l, &mut out);
    }
    out
}

// ---- who gets which message ----

/// One scheduling message to send: its iTIP method, the event it carries, and who it is from and to.
#[derive(Debug, Clone)]
pub struct Outgoing {
    pub method: &'static str,
    /// The subject's lead word ("Invitation", "Updated invitation", "Cancelled", "Accepted", ...).
    pub label: String,
    pub event: Map<String, Value>,
    pub from: String,
    pub to: Vec<String>,
    /// Limits the ATTENDEE lines (the removed attendee of a CANCEL, the person replying).
    pub only: Option<BTreeSet<String>>,
}

fn participants(ev: &Map<String, Value>) -> Vec<&Value> {
    ev.get("participants")
        .and_then(Value::as_object)
        .into_iter()
        .flat_map(|m| m.values())
        .collect()
}

/// Addresses (not the organizer's) that the server is to write to. A participant whose `scheduleAgent` is client or none is the client's business.
fn attendees(ev: &Map<String, Value>) -> BTreeSet<String> {
    participants(ev)
        .into_iter()
        .filter(|p| {
            !is_owner(p)
                && matches!(
                    p.get("scheduleAgent").and_then(Value::as_str),
                    None | Some("server")
                )
        })
        .filter_map(address_of)
        .collect()
}

fn text_of(ev: &Map<String, Value>, k: &str) -> Option<String> {
    ev.get(k).and_then(Value::as_str).map(String::from)
}

/// The recurrence rule in effect, whichever way the event spells it.
fn rule(ev: &Map<String, Value>, singular: &str, plural: &str) -> Option<Value> {
    ev.get(singular).cloned().or_else(|| {
        ev.get(plural)
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .cloned()
    })
}

/// Is the event organized by one of `me` (an address the account may send from), and does it have anyone else on it?
pub fn organized_by(me: &[String], ev: &Map<String, Value>) -> bool {
    organizer(ev).is_some_and(|(a, _)| me.contains(&a)) && !attendees(ev).is_empty()
}

/// Changes that make an older copy of the event wrong in a way others must notice: RFC 5546 asks for a higher SEQUENCE.
pub fn needs_new_sequence(old: &Map<String, Value>, new: &Map<String, Value>) -> bool {
    [
        "start",
        "duration",
        "timeZone",
        "showWithoutTime",
        "locations",
        "recurrenceOverrides",
        "status",
    ]
    .iter()
    .any(|k| old.get(*k) != new.get(*k))
        || rule(old, "recurrenceRule", "recurrenceRules")
            != rule(new, "recurrenceRule", "recurrenceRules")
        || rule(old, "excludedRecurrenceRule", "excludedRecurrenceRules")
            != rule(new, "excludedRecurrenceRule", "excludedRecurrenceRules")
}

/// Changes worth an updated invitation: those above, plus what the attendees read and who is invited.
fn needs_update_message(old: &Map<String, Value>, new: &Map<String, Value>) -> bool {
    let who = |ev: &Map<String, Value>| -> BTreeSet<(String, bool, bool)> {
        participants(ev)
            .into_iter()
            .filter_map(|p| {
                Some((
                    address_of(p)?,
                    is_owner(p),
                    p.pointer("/roles/optional") == Some(&Value::Bool(true)),
                ))
            })
            .collect()
    };
    needs_new_sequence(old, new)
        || ["title", "description", "virtualLocations", "links"]
            .iter()
            .any(|k| old.get(*k) != new.get(*k))
        || who(old) != who(new)
}

fn status_word(st: Option<&str>) -> &'static str {
    match st {
        Some("accepted") => "Accepted",
        Some("declined") => "Declined",
        Some("tentative") => "Tentative",
        _ => "Reply",
    }
}

/// The messages a change to an event calls for, when the client asked for `sendSchedulingMessages`. `me` are the addresses the account may send from.
/// The organizer writes to the attendees (an invitation, an update, a cancellation, a cancellation for those removed); an attendee who changed
/// their own answer writes back to the organizer. An event whose organizer is somebody else's address, or has none, sends nothing.
pub fn plan(
    me: &[String],
    old: Option<&Map<String, Value>>,
    new: Option<&Map<String, Value>>,
) -> Vec<Outgoing> {
    let Some(ev) = new.or(old) else { return vec![] };
    let Some((org, _)) = organizer(ev) else {
        return vec![];
    };
    let mine = |a: &str| me.iter().any(|m| m == a);
    let mk = |method: &'static str,
              label: &str,
              event: &Map<String, Value>,
              to: &BTreeSet<String>,
              only: Option<BTreeSet<String>>| Outgoing {
        method,
        label: label.to_string(),
        event: event.clone(),
        from: org.clone(),
        to: to.iter().cloned().collect(),
        only,
    };
    if mine(&org) {
        let cancelled =
            |e: &Map<String, Value>| e.get("status").and_then(Value::as_str) == Some("cancelled");
        let mut out = vec![];
        match (old, new) {
            (None, Some(n)) => {
                let to = attendees(n);
                if !to.is_empty() && !cancelled(n) {
                    out.push(mk("REQUEST", "Invitation", n, &to, None));
                }
            }
            (Some(o), Some(n)) => {
                let (before, after) = (attendees(o), attendees(n));
                if cancelled(n) && !cancelled(o) {
                    let all: BTreeSet<String> = before.union(&after).cloned().collect();
                    if !all.is_empty() {
                        out.push(mk("CANCEL", "Cancelled", n, &all, None));
                    }
                } else if !cancelled(n) {
                    let removed: BTreeSet<String> = before.difference(&after).cloned().collect();
                    if !removed.is_empty() {
                        out.push(mk(
                            "CANCEL",
                            "Cancelled",
                            o,
                            &removed,
                            Some(removed.clone()),
                        ));
                    }
                    let added = after.difference(&before).next().is_some();
                    if !after.is_empty() && (added || needs_update_message(o, n)) {
                        out.push(mk(
                            "REQUEST",
                            if before.is_empty() {
                                "Invitation"
                            } else {
                                "Updated invitation"
                            },
                            n,
                            &after,
                            None,
                        ));
                    }
                }
            }
            (Some(o), None) => {
                let to = attendees(o);
                if !to.is_empty() && !cancelled(o) {
                    out.push(mk("CANCEL", "Cancelled", o, &to, None));
                }
            }
            (None, None) => {}
        }
        return out;
    }
    // Not the organizer: only an answer of mine to the organizer's invitation is sent.
    let (Some(o), Some(n)) = (old, new) else {
        return vec![];
    };
    let mine_in = |e: &Map<String, Value>| {
        participants(e)
            .into_iter()
            .find(|p| !is_owner(p) && address_of(p).is_some_and(|a| mine(&a)))
            .cloned()
    };
    let (Some(before), Some(after)) = (mine_in(o), mine_in(n)) else {
        return vec![];
    };
    let key = |p: &Value| {
        (
            p.get("participationStatus")
                .and_then(Value::as_str)
                .map(String::from),
            p.get("participationComment")
                .and_then(Value::as_str)
                .map(String::from),
        )
    };
    if key(&before) == key(&after)
        || after
            .get("participationStatus")
            .and_then(Value::as_str)
            .is_none_or(|s| s == "needs-action")
    {
        return vec![];
    }
    let me_addr = address_of(&after).unwrap_or_default();
    vec![Outgoing {
        method: "REPLY",
        label: status_word(after.get("participationStatus").and_then(Value::as_str)).to_string(),
        event: n.clone(),
        from: me_addr.clone(),
        to: vec![org],
        only: Some(BTreeSet::from([me_addr])),
    }]
}

// ---- sending ----

/// iTIP schedule-status codes (RFC 5546 §3.6.1 / RFC 6638) written back onto the participants.
pub const SENT: &str = "1.1";
const BAD_ADDRESS: &str = "3.7";
const UNAVAILABLE: &str = "5.1";

fn deliverable(a: &str) -> bool {
    a.len() <= 254
        && a.matches('@').count() == 1
        && !a.starts_with('@')
        && !a.ends_with('@')
        && !a
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || "<>\",;".contains(c))
}

fn when_text(ev: &Map<String, Value>) -> String {
    let (start, tz) = (s(ev, "start").unwrap_or(""), s(ev, "timeZone"));
    let all_day = ev.get("showWithoutTime") == Some(&Value::Bool(true));
    let day = start.split('T').next().unwrap_or("");
    match (all_day, tz) {
        (true, _) => format!("{day} (all day)"),
        (false, Some(z)) => format!(
            "{} {} ({z}), {}",
            day,
            start.split('T').nth(1).unwrap_or(""),
            s(ev, "duration").unwrap_or("")
        ),
        (false, None) => format!(
            "{} {}, {}",
            day,
            start.split('T').nth(1).unwrap_or(""),
            s(ev, "duration").unwrap_or("")
        ),
    }
}

/// The readable part of the message, for clients that do not show invitations.
fn body_text(o: &Outgoing) -> String {
    let ev = &o.event;
    let mut t = format!(
        "{}\n\nWhen: {}\n",
        text_of(ev, "title").unwrap_or_else(|| "Event".into()),
        when_text(ev)
    );
    if let Some(l) = ev
        .get("locations")
        .and_then(Value::as_object)
        .and_then(|m| {
            m.values()
                .find_map(|x| x.get("name").and_then(Value::as_str))
        })
    {
        t.push_str(&format!("Where: {l}\n"));
    }
    if let Some((addr, name)) = organizer(ev) {
        t.push_str(&format!(
            "Organizer: {}\n",
            name.map(|n| format!("{n} <{addr}>")).unwrap_or(addr)
        ));
    }
    if o.method == "CANCEL" {
        t.push_str("\nThis event has been cancelled.\n");
    } else if o.method == "REQUEST" {
        t.push_str("\nThis message contains a calendar invitation (invite.ics). Open it in your calendar to reply.\n");
    }
    if let Some(d) = text_of(ev, "description").filter(|d| !d.is_empty()) {
        t.push_str(&format!("\n{d}\n"));
    }
    t
}

/// Compose and queue one scheduling message. Returns the schedule status for each recipient: 1.1 sent, 3.7 not an address, 5.1 not sent now.
/// It goes through the normal send queue (same From check, size and recipient limits, retry and bounce handling) and is kept in Sent.
pub fn send(s: &crate::store::Store, acct: u32, o: &Outgoing) -> Vec<(String, &'static str)> {
    use mail_builder::{MessageBuilder, headers::content_type::ContentType};
    let mut status: Vec<(String, &'static str)> = vec![];
    let mut to: Vec<String> = vec![];
    for a in &o.to {
        let a = a.trim().to_lowercase();
        if to.contains(&a) || status.iter().any(|(x, _)| *x == a) {
            continue;
        }
        if deliverable(&a) && a != o.from {
            to.push(a)
        } else if a != o.from {
            status.push((a, BAD_ADDRESS))
        }
    }
    if to.is_empty() {
        return status;
    }
    let fail = |status: &mut Vec<(String, &'static str)>, to: Vec<String>, why: &str| {
        tracing::warn!("scheduling message ({}) not sent: {why}", o.method);
        status.extend(to.into_iter().map(|a| (a, UNAVAILABLE)));
    };
    // Counted like vacation replies and forwards: an event with a lot of changes cannot turn the account into a mail cannon.
    match s.take_auto_slot(acct, "itip") {
        Ok(true) => {}
        _ => {
            fail(&mut status, to, "hourly limit");
            return status;
        }
    }
    let ics = build(o.method, &o.event, o.only.as_ref(), crate::store::now());
    let file = match o.method {
        "CANCEL" => "cancel.ics",
        "REPLY" => "reply.ics",
        _ => "invite.ics",
    };
    let title = text_of(&o.event, "title").unwrap_or_else(|| "Event".into());
    let domain = o
        .from
        .split_once('@')
        .map(|(_, d)| d.to_string())
        .unwrap_or_else(|| "localhost".into());
    let raw = MessageBuilder::new()
        .from(o.from.clone())
        .to(to.clone())
        .subject(format!(
            "{}: {}",
            o.label,
            title
                .chars()
                .take(200)
                .collect::<String>()
                .replace(['\r', '\n'], " ")
        ))
        .message_id(format!(
            "itip-{}@{domain}",
            crate::store::random_hex(8).unwrap_or_default()
        ))
        .date(crate::store::now() as u64)
        .text_body(body_text(o))
        .attachment(
            ContentType::new("text/calendar")
                .attribute("method", o.method)
                .attribute("charset", "UTF-8"),
            file,
            ics.into_bytes(),
        )
        .write_to_vec();
    let raw = match raw {
        Ok(r) => r,
        Err(e) => {
            fail(&mut status, to, &e.to_string());
            return status;
        }
    };
    match crate::outbound::queue_many(s, acct, &raw, &o.from, &to) {
        Ok(()) => status.extend(to.into_iter().map(|a| (a, SENT))),
        Err(e) => fail(&mut status, to, &e.to_string()),
    }
    status
}

// ---- incoming scheduling mail ----

/// A vendor property (RFC 8984 allows them): the DTSTAMP, in epoch seconds, of the last scheduling message applied to the event.
const LAST_STAMP: &str = "p2j:lastStamp";

fn sequence_of(ev: &Map<String, Value>) -> u64 {
    ev.get("sequence").and_then(Value::as_u64).unwrap_or(0)
}

fn participant_key(ev: &Map<String, Value>, addr: &str) -> Option<String> {
    ev.get("participants")?
        .as_object()?
        .iter()
        .find(|(_, p)| address_of(p).as_deref() == Some(addr))
        .map(|(k, _)| k.clone())
}

/// Do the two events happen at the same moment, whatever zone and format they are written in?
fn same_moment(a: &Map<String, Value>, b: &Map<String, Value>) -> bool {
    match (crate::calendar::timing(a), crate::calendar::timing(b)) {
        (Ok(x), Ok(y)) => x == y && a.get("showWithoutTime") == b.get("showWithoutTime"),
        _ => false,
    }
}

fn place_names(ev: &Map<String, Value>) -> BTreeSet<String> {
    ev.get("locations")
        .and_then(Value::as_object)
        .into_iter()
        .flat_map(|m| m.values())
        .filter_map(|l| l.get("name").and_then(Value::as_str).map(String::from))
        .collect()
}

fn plain_rule(ev: &Map<String, Value>) -> Option<Value> {
    rule(ev, "recurrenceRule", "recurrenceRules").map(|mut r| {
        if let Some(o) = r.as_object_mut() {
            o.remove("@type");
        }
        r
    })
}

/// Does an update change the place, the status or the rule, so that the user's earlier answer may no longer hold? (The time is judged by `same_moment`.)
fn concerns_attendance(cur: &Map<String, Value>, next: &Map<String, Value>) -> bool {
    place_names(cur) != place_names(next)
        || cur.get("status") != next.get("status")
        || plain_rule(cur) != plain_rule(next)
}

/// A participant keeps the id it has in the stored event when the same address comes back in an update: overrides and clients refer to it by that id.
fn keep_participant_ids(next: &mut Map<String, Value>, cur: &Map<String, Value>) {
    let Some(incoming) = next.get("participants").and_then(Value::as_object) else {
        return;
    };
    let rekeyed: Map<String, Value> = incoming
        .iter()
        .map(|(k, p)| {
            (
                address_of(p)
                    .and_then(|a| participant_key(cur, &a))
                    .unwrap_or_else(|| k.clone()),
                p.clone(),
            )
        })
        .collect();
    next.insert("participants".into(), Value::Object(rekeyed));
}

/// Apply one event of one scheduling message to the account's calendar. Every rule below exists to keep a stranger's mail from changing someone's calendar:
/// the sender must be the party the message speaks for (the organizer for updates and cancellations, the attendee for a reply), the event must already be in
/// the calendar and be organized by that same party, and older messages never override newer ones. A REQUEST for an event the account does not have is not
/// added: that is a decision for the user (Bulwark shows it as an invitation to accept), and auto-adding would let anyone fill a calendar.
fn apply(
    s: &crate::store::Store,
    acct: u32,
    me: &[String],
    sender: &str,
    method: &str,
    p: crate::icsparse::Parsed,
) -> crate::store::Result<bool> {
    let Some(uid) = p.event.get("uid").and_then(Value::as_str).map(String::from) else {
        return Ok(false);
    };
    let in_msg_org = organizer(&p.event).map(|(a, _)| a);
    let (comment, stamp, rid) = (p.comment.clone(), p.stamp, p.recurrence_id.clone());
    match method {
        "REQUEST" | "CANCEL" => {
            // The message must come from the organizer it names, and never be about an event the account organizes itself.
            if in_msg_org.as_deref() != Some(sender) || me.iter().any(|m| m == sender) {
                return Ok(false);
            }
            let cancel = method == "CANCEL";
            let by_name = organizer(&p.event).and_then(|(_, n)| n);
            let new = p.event.clone();
            let my = me.to_vec();
            let sender = sender.to_string();
            crate::calendar::remote_change(s, acct, &uid, move |cur| {
                // Only the organizer the event already has may change it: another party cannot take an event over by reusing its uid.
                if organizer(cur)?.0 != sender || my.contains(&sender) {
                    return None;
                }
                let (old_seq, new_seq) = (sequence_of(cur), sequence_of(&new));
                // The organizer's own clock decides between two messages of the same version: the DTSTAMP of the last one applied is kept with the event.
                let last = cur.get(LAST_STAMP).and_then(Value::as_i64);
                let newer = new_seq > old_seq
                    || (new_seq == old_seq
                        && !cancel
                        && match (stamp, last) {
                            (Some(a), Some(b)) => a > b,
                            (_, None) => true,
                            (None, Some(_)) => false,
                        });
                if !newer && !(cancel && new_seq >= old_seq) {
                    return None;
                }
                let who = Remote {
                    by_name,
                    by_email: sender.clone(),
                    comment,
                    kind: if cancel { "destroyed" } else { "updated" },
                };
                let mut ev = cur.clone();
                if let Some(st) = stamp {
                    ev.insert(LAST_STAMP.into(), json!(st));
                }
                if let Some(key) = rid {
                    // One occurrence: a cancellation excludes it, an update becomes an override of just what differs.
                    let ov = ev.entry("recurrenceOverrides").or_insert_with(|| json!({}));
                    let patch: Map<String, Value> = if cancel {
                        Map::from_iter([("excluded".to_string(), json!(true))])
                    } else {
                        new.iter()
                            .filter(|(k, v)| {
                                !matches!(
                                    k.as_str(),
                                    "@type"
                                        | "uid"
                                        | "recurrenceId"
                                        | "recurrenceIdTimeZone"
                                        | "participants"
                                        | "sequence"
                                ) && cur.get(*k) != Some(*v)
                            })
                            .map(|(k, v)| (k.clone(), v.clone()))
                            .collect()
                    };
                    ov.as_object_mut()?.insert(key, Value::Object(patch));
                    ev.insert("sequence".into(), json!(new_seq.max(old_seq)));
                    return Some((ev, who));
                }
                if cancel {
                    ev.insert("status".into(), json!("cancelled"));
                    ev.insert("sequence".into(), json!(new_seq.max(old_seq)));
                    return Some((ev, who));
                }
                let mut next = new.clone();
                if let Some(st) = stamp {
                    next.insert(LAST_STAMP.into(), json!(st));
                }
                keep_participant_ids(&mut next, cur);
                // What the user keeps for themselves is not the organizer's to change.
                for k in [
                    "alerts",
                    "useDefaultAlerts",
                    "color",
                    "keywords",
                    "categories",
                ] {
                    match cur.get(k) {
                        Some(v) => next.insert(k.into(), v.clone()),
                        None => next.remove(k),
                    };
                }
                // The same moment may arrive written differently (a single event travels in UTC): then the user's own way of showing it stays.
                let same = same_moment(cur, &next);
                if same {
                    for k in ["start", "timeZone", "duration", "showWithoutTime"] {
                        match cur.get(k) {
                            Some(v) => next.insert(k.into(), v.clone()),
                            None => next.remove(k),
                        };
                    }
                }
                // The user's own answer stands unless the change is one that asks for a new answer (a new time, place, status or rule).
                if same && !concerns_attendance(cur, &next) {
                    for addr in &my {
                        if let (Some(old_key), Some(new_key)) =
                            (participant_key(cur, addr), participant_key(&next, addr))
                        {
                            for f in ["participationStatus", "participationComment"] {
                                match cur["participants"][&old_key].get(f) {
                                    Some(v) => next["participants"][&new_key][f] = v.clone(),
                                    None => {
                                        next["participants"][&new_key]
                                            .as_object_mut()
                                            .map(|o| o.remove(f));
                                    }
                                }
                            }
                        }
                    }
                }
                Some((next, who))
            })
        }
        "REPLY" => {
            // A reply speaks for one attendee: the sender must be that attendee.
            let Some(att_key) = participant_key(&p.event, sender) else {
                return Ok(false);
            };
            let reply = p.event["participants"][&att_key].clone();
            let Some(status) = reply
                .get("participationStatus")
                .and_then(Value::as_str)
                .map(String::from)
                .filter(|s| {
                    [
                        "accepted",
                        "declined",
                        "tentative",
                        "delegated",
                        "needs-action",
                    ]
                    .contains(&s.as_str())
                })
            else {
                return Ok(false);
            };
            let (my, sender, new_seq) = (me.to_vec(), sender.to_string(), sequence_of(&p.event));
            crate::calendar::remote_change(s, acct, &uid, move |cur| {
                // Only the organizer's own copy takes replies, about attendees it invited, and not from before its latest version.
                if !my.contains(&organizer(cur)?.0) || new_seq < sequence_of(cur) {
                    return None;
                }
                let key = participant_key(cur, &sender)?;
                let mut ev = cur.clone();
                let (before_status, before_comment) = match &rid {
                    Some(r) => (
                        cur.get("recurrenceOverrides")
                            .and_then(|o| o.get(r))
                            .and_then(|o| o.get(format!("participants/{key}/participationStatus")))
                            .and_then(Value::as_str)
                            .map(String::from),
                        cur.get("recurrenceOverrides")
                            .and_then(|o| o.get(r))
                            .and_then(|o| o.get(format!("participants/{key}/participationComment")))
                            .and_then(Value::as_str)
                            .map(String::from),
                    ),
                    None => (
                        cur["participants"][&key]
                            .get("participationStatus")
                            .and_then(Value::as_str)
                            .map(String::from),
                        cur["participants"][&key]
                            .get("participationComment")
                            .and_then(Value::as_str)
                            .map(String::from),
                    ),
                };
                if before_status.as_deref() == Some(status.as_str()) && before_comment == comment {
                    return None; // nothing new: no notification either
                }
                match &rid {
                    // One occurrence: the answer is recorded in that occurrence's override.
                    Some(r) => {
                        let o = ev
                            .entry("recurrenceOverrides")
                            .or_insert_with(|| json!({}))
                            .as_object_mut()?
                            .entry(r.clone())
                            .or_insert_with(|| json!({}))
                            .as_object_mut()?;
                        o.insert(
                            format!("participants/{key}/participationStatus"),
                            json!(status),
                        );
                        if let Some(c) = &comment {
                            o.insert(format!("participants/{key}/participationComment"), json!(c));
                        }
                    }
                    None => {
                        let part = ev.get_mut("participants")?.get_mut(&key)?.as_object_mut()?;
                        part.insert("participationStatus".into(), json!(status));
                        match &comment {
                            Some(c) => part.insert("participationComment".into(), json!(c)),
                            None => part.remove("participationComment"),
                        };
                    }
                }
                let who = Remote {
                    by_name: cur["participants"][&key]
                        .get("name")
                        .and_then(Value::as_str)
                        .map(String::from),
                    by_email: sender.clone(),
                    comment,
                    kind: "updated",
                };
                Some((ev, who))
            })
        }
        _ => Ok(false),
    }
}

use crate::calendar::Remote;

fn is_calendar_part(p: &mail_parser::MessagePart) -> bool {
    p.content_type().is_some_and(|c| {
        (c.ctype().eq_ignore_ascii_case("text")
            && c.subtype()
                .is_some_and(|s| s.eq_ignore_ascii_case("calendar")))
            || (c.ctype().eq_ignore_ascii_case("application")
                && c.subtype().is_some_and(|s| s.eq_ignore_ascii_case("ics")))
    })
}

impl crate::store::Store {
    /// Act on the scheduling messages (iMIP) in a received mail: a reply updates the organizer's copy of an event, an update from the organizer changes the
    /// attendee's copy, a cancellation marks it cancelled, and each leaves a notification. `authentic` says the mail passed the author-domain DKIM check;
    /// unless the check is switched off with `set_imip_auth(false)`, mail that did not pass changes nothing. Returns how many events were changed.
    pub fn process_itip(
        &self,
        acct: u32,
        raw: &[u8],
        authentic: bool,
    ) -> crate::store::Result<usize> {
        let Some(msg) = mail_parser::MessageParser::default().parse(raw) else {
            return Ok(0);
        };
        let parts: Vec<_> = msg
            .parts()
            .filter(|p| is_calendar_part(p))
            .take(3)
            .collect();
        if parts.is_empty() || (self.imip_auth_required() && !authentic) {
            return Ok(0);
        }
        // Exactly one From header with exactly one address: with more, the DKIM verdict could be about a different author than the one used here.
        let from_headers = msg
            .headers()
            .iter()
            .filter(|h| matches!(h.name(), mail_parser::HeaderName::From))
            .count();
        let Some(sender) = msg
            .from()
            .filter(|a| from_headers == 1 && a.iter().count() == 1)
            .and_then(|a| a.first())
            .and_then(|a| a.address())
            .map(str::to_lowercase)
        else {
            return Ok(0);
        };
        let me: Vec<String> = self
            .sendable(acct)?
            .into_iter()
            .map(|a| a.to_lowercase())
            .collect();
        let mut changed = 0;
        for part in parts {
            let Ok(text) = String::from_utf8(part.decoded().to_vec()) else {
                continue;
            };
            let Ok(cal) = crate::icsparse::parse(&text) else {
                continue;
            };
            let method = cal
                .method
                .clone()
                .or_else(|| {
                    part.content_type()
                        .and_then(|c| c.attribute("method"))
                        .map(str::to_uppercase)
                })
                .unwrap_or_default();
            for ev in cal.events {
                match apply(self, acct, &me, &sender, &method, ev) {
                    Ok(true) => changed += 1,
                    Ok(false) => {}
                    Err(e) => tracing::warn!("scheduling message from {sender}: {e}"),
                }
            }
        }
        Ok(changed)
    }
}

/// Postmark runs SpamAssassin on inbound mail and lists what it found in `X-Spam-Tests`; `DKIM_VALID_AU` means a valid signature from the author's own domain
/// (so the From address is not forged). A sender can add headers of its own, so every copy must say it: a forged one cannot outvote Postmark's.
pub fn author_authenticated(tests: &[&str]) -> bool {
    !tests.is_empty()
        && tests.iter().all(|t| {
            t.split(',')
                .any(|x| x.trim().eq_ignore_ascii_case("DKIM_VALID_AU"))
        })
}

/// Whether a time zone name is usable in a message (checked, since a bad one would make the message unreadable to others).
#[allow(dead_code)]
pub fn known_zone(z: &str) -> bool {
    zone(z).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    fn lines(ics: &str) -> Vec<String> {
        // unfold: a line that starts with a space continues the one before
        let mut out: Vec<String> = vec![];
        for l in ics.split("\r\n").filter(|l| !l.is_empty()) {
            match l.strip_prefix(' ') {
                Some(rest) => out.last_mut().unwrap().push_str(rest),
                None => out.push(l.to_string()),
            }
        }
        out
    }

    const STAMP: i64 = 1_772_000_000; // 2026-02-25T06:13:20Z

    fn meeting() -> Map<String, Value> {
        ev(
            json!({"uid": "urn:uuid:m1", "title": "Planning; Q2, kickoff", "description": "Line one\nLine two, with a comma", "start": "2026-03-01T10:00:00", "timeZone": "Europe/Berlin", "duration": "PT1H30M",
            "sequence": 2, "status": "confirmed", "freeBusyStatus": "busy", "privacy": "private", "locations": {"l": {"name": "Room 4, Building A"}},
            "participants": {"o": {"name": "Ann \"A\" Lee", "email": "Ann@Example.com", "roles": {"owner": true}, "participationStatus": "accepted"},
                "b": {"name": "Bob, Jr.", "email": "bob@example.org", "roles": {"attendee": true}}, "c": {"email": "cy@example.org", "roles": {"optional": true}, "expectReply": false, "kind": "group"}, "n": {"name": "No address"}}}),
        )
    }

    #[test]
    fn a_single_zoned_event_is_sent_in_utc_with_escaped_text_and_the_right_attendee_parameters() {
        let ics = build("REQUEST", &meeting(), None, STAMP);
        assert!(
            ics.starts_with("BEGIN:VCALENDAR\r\nVERSION:2.0\r\n")
                && ics.ends_with("END:VEVENT\r\nEND:VCALENDAR\r\n")
        );
        let l = lines(&ics);
        for want in [
            "METHOD:REQUEST",
            "UID:urn:uuid:m1",
            "DTSTAMP:20260225T061320Z",
            "SEQUENCE:2",
            "DTSTART:20260301T090000Z",
            "DTEND:20260301T103000Z", // Berlin is UTC+1 on 1 March
            "SUMMARY:Planning\\; Q2\\, kickoff",
            "DESCRIPTION:Line one\\nLine two\\, with a comma",
            "LOCATION:Room 4\\, Building A",
            "STATUS:CONFIRMED",
            "TRANSP:OPAQUE",
            "CLASS:PRIVATE",
            "ORGANIZER;CN=Ann 'A' Lee:mailto:ann@example.com",
            "ATTENDEE;CUTYPE=INDIVIDUAL;ROLE=CHAIR;PARTSTAT=ACCEPTED;CN=Ann 'A' Lee:mailto:ann@example.com",
            "ATTENDEE;CUTYPE=INDIVIDUAL;ROLE=REQ-PARTICIPANT;PARTSTAT=NEEDS-ACTION;RSVP=TRUE;CN=\"Bob, Jr.\":mailto:bob@example.org",
            "ATTENDEE;CUTYPE=GROUP;ROLE=OPT-PARTICIPANT;PARTSTAT=NEEDS-ACTION:mailto:cy@example.org",
        ] {
            assert!(
                l.contains(&want.to_string()),
                "missing {want}\n{}",
                l.join("\n")
            );
        }
        assert!(
            !l.iter().any(|x| x.contains("No address")
                || x.contains("TZID")
                || x.starts_with("DURATION")),
            "{}",
            l.join("\n")
        ); // no address: no line; a single event has no TZID
    }

    #[test]
    fn no_line_is_longer_than_75_octets_and_folding_never_splits_a_character() {
        let mut e = meeting();
        e.insert(
            "description".into(),
            json!(format!("{} {}", "é".repeat(120), "x".repeat(300))),
        );
        e.insert("title".into(), json!("日本語".repeat(40)));
        let ics = build("REQUEST", &e, None, STAMP);
        for raw in ics.split("\r\n") {
            assert!(raw.len() <= 75, "{} octets: {raw}", raw.len());
        }
        assert!(ics.is_char_boundary(0) && String::from_utf8(ics.clone().into_bytes()).is_ok());
        let l = lines(&ics);
        assert!(
            l.contains(&format!("SUMMARY:{}", "日本語".repeat(40)))
                && l.contains(&format!(
                    "DESCRIPTION:{} {}",
                    "é".repeat(120),
                    "x".repeat(300)
                ))
        );
    }

    #[test]
    fn all_day_events_use_dates_and_an_exclusive_end() {
        let one = build(
            "REQUEST",
            &ev(
                json!({"uid": "d1", "title": "Holiday", "start": "2026-03-02T00:00:00", "duration": "P1D", "showWithoutTime": true}),
            ),
            None,
            STAMP,
        );
        let l = lines(&one);
        assert!(
            l.contains(&"DTSTART;VALUE=DATE:20260302".to_string())
                && l.contains(&"DTEND;VALUE=DATE:20260303".to_string()),
            "{l:?}"
        );
        let three = lines(&build(
            "REQUEST",
            &ev(
                json!({"uid": "d2", "start": "2026-02-27T00:00:00", "duration": "P3D", "showWithoutTime": true}),
            ),
            None,
            STAMP,
        ));
        assert!(
            three.contains(&"DTEND;VALUE=DATE:20260302".to_string()),
            "{three:?}"
        ); // across the month end
        let none = lines(&build(
            "REQUEST",
            &ev(json!({"uid": "d3", "start": "2026-03-02T00:00:00", "showWithoutTime": true})),
            None,
            STAMP,
        ));
        assert!(
            none.contains(&"DTEND;VALUE=DATE:20260303".to_string()),
            "{none:?}"
        ); // no duration still spans the day
    }

    #[test]
    fn a_series_keeps_its_zone_and_describes_its_rule_exceptions_and_changed_occurrences() {
        let e = ev(
            json!({"uid": "s1", "title": "Standup", "start": "2026-03-02T09:00:00", "timeZone": "Europe/Berlin", "duration": "PT15M",
            "recurrenceRule": {"frequency": "weekly", "interval": 2, "byDay": [{"day": "mo"}, {"day": "we"}], "until": "2026-04-30T09:00:00", "firstDayOfWeek": "mo"},
            "recurrenceOverrides": {"2026-03-16T09:00:00": {"excluded": true}, "2026-03-09T09:00:00": {"title": "Standup (moved)", "start": "2026-03-09T10:00:00"}},
            "participants": {"o": {"email": "ann@example.com", "roles": {"owner": true}}, "b": {"email": "bob@example.org"}}}),
        );
        let l = lines(&build("REQUEST", &e, None, STAMP));
        for want in [
            "DTSTART;TZID=Europe/Berlin:20260302T090000",
            "DURATION:PT15M",
            "RRULE:FREQ=WEEKLY;INTERVAL=2;UNTIL=20260430T070000Z;BYDAY=MO,WE;WKST=MO",
            "EXDATE;TZID=Europe/Berlin:20260316T090000",
        ] {
            assert!(
                l.contains(&want.to_string()),
                "missing {want}\n{}",
                l.join("\n")
            );
        }
        assert_eq!(l.iter().filter(|x| *x == "BEGIN:VEVENT").count(), 2); // the series and one changed occurrence
        let at = l.iter().rposition(|x| x == "BEGIN:VEVENT").unwrap();
        let inst = &l[at..];
        for want in [
            "RECURRENCE-ID;TZID=Europe/Berlin:20260309T090000",
            "DTSTART;TZID=Europe/Berlin:20260309T100000",
            "SUMMARY:Standup (moved)",
        ] {
            assert!(
                inst.contains(&want.to_string()),
                "missing {want}\n{}",
                inst.join("\n")
            );
        }
        assert!(
            !inst
                .iter()
                .any(|x| x.starts_with("RRULE") || x.starts_with("EXDATE")),
            "{inst:?}"
        ); // an occurrence is not a series
        // the plural form and nth weekdays work the same
        let p = lines(&build(
            "REQUEST",
            &ev(
                json!({"uid": "s2", "start": "2026-03-06T08:00:00", "recurrenceRules": [{"frequency": "monthly", "byDay": [{"day": "fr", "nthOfPeriod": -1}], "count": 6}]}),
            ),
            None,
            STAMP,
        ));
        assert!(
            p.contains(&"RRULE:FREQ=MONTHLY;COUNT=6;BYDAY=-1FR".to_string())
                && p.contains(&"DTSTART:20260306T080000".to_string()),
            "{p:?}"
        );
    }

    #[test]
    fn cancel_and_reply_name_only_the_people_they_concern() {
        let cancel = lines(&build(
            "CANCEL",
            &meeting(),
            Some(&BTreeSet::from(["bob@example.org".to_string()])),
            STAMP,
        ));
        assert!(
            cancel.contains(&"METHOD:CANCEL".to_string())
                && cancel.contains(&"STATUS:CANCELLED".to_string()),
            "{cancel:?}"
        );
        assert_eq!(
            cancel.iter().filter(|x| x.starts_with("ATTENDEE")).count(),
            1
        );
        assert!(
            cancel.iter().any(|x| x.ends_with("mailto:bob@example.org"))
                && cancel.iter().any(|x| x.starts_with("ORGANIZER"))
        );
        let mut e = meeting();
        e["participants"]["b"]["participationStatus"] = json!("tentative");
        e["participants"]["b"]["participationComment"] = json!("Maybe, if I can; late");
        let reply = lines(&build(
            "REPLY",
            &e,
            Some(&BTreeSet::from(["bob@example.org".to_string()])),
            STAMP,
        ));
        assert!(reply.contains(&"ATTENDEE;CUTYPE=INDIVIDUAL;ROLE=REQ-PARTICIPANT;PARTSTAT=TENTATIVE;CN=\"Bob, Jr.\":mailto:bob@example.org".to_string()), "{reply:?}"); // no RSVP on a reply
        assert!(
            reply.contains(&"COMMENT:Maybe\\, if I can\\; late".to_string())
                && reply.iter().filter(|x| x.starts_with("ATTENDEE")).count() == 1
        );
    }

    // ---- the planner ----

    fn event(extra: Value) -> Map<String, Value> {
        let mut e = ev(
            json!({"uid": "u1", "title": "Review", "start": "2026-03-01T10:00:00", "timeZone": "Europe/Berlin", "duration": "PT1H", "sequence": 0,
            "participants": {"o": {"email": "bob@example.com", "roles": {"owner": true}, "participationStatus": "accepted"}, "a": {"email": "ann@example.org"}, "c": {"email": "cy@example.org"}}}),
        );
        for (k, v) in extra.as_object().unwrap() {
            e.insert(k.clone(), v.clone());
        }
        e
    }

    const ME: [&str; 2] = ["bob@example.com", "team@example.com"];

    fn me() -> Vec<String> {
        ME.iter().map(|s| s.to_string()).collect()
    }

    fn shape(o: &[Outgoing]) -> Vec<(String, String, Vec<String>)> {
        o.iter()
            .map(|x| (x.method.to_string(), x.label.clone(), x.to.clone()))
            .collect()
    }

    #[test]
    fn the_organizer_invites_updates_and_cancels() {
        let both = vec!["ann@example.org".to_string(), "cy@example.org".to_string()];
        // new event: one invitation to everyone
        assert_eq!(
            shape(&plan(&me(), None, Some(&event(json!({}))))),
            [("REQUEST".into(), "Invitation".into(), both.clone())]
        );
        // nobody to write to, a cancelled event, an event with no organizer, or one organized by somebody else's address: nothing
        let mut alone = event(json!({}));
        alone["participants"] =
            json!({"o": {"email": "bob@example.com", "roles": {"owner": true}}});
        assert!(plan(&me(), None, Some(&alone)).is_empty());
        assert!(plan(&me(), None, Some(&event(json!({"status": "cancelled"})))).is_empty());
        let mut no_org = event(json!({}));
        no_org["participants"]["o"]["roles"] = json!({});
        assert!(plan(&me(), None, Some(&no_org)).is_empty());
        let mut spoof = event(json!({}));
        spoof["participants"]["o"]["email"] = json!("ceo@other.example");
        assert!(
            plan(&me(), None, Some(&spoof)).is_empty()
                && plan(&me(), Some(&spoof), None).is_empty()
                && plan(&me(), Some(&spoof), Some(&spoof)).is_empty()
        ); // never sends as an address the account does not own
        // attendees the client looks after, or that have no address, are not written to
        let mut mixed = event(json!({}));
        mixed["participants"]["c"]["scheduleAgent"] = json!("client");
        mixed["participants"]["d"] = json!({"name": "No address"});
        mixed["participants"]["e"] = json!({"email": "eve@example.org", "scheduleAgent": "none"});
        mixed["participants"]["f"] =
            json!({"sendTo": {"imip": "mailto:Fay@Example.Org"}, "scheduleAgent": "server"});
        assert_eq!(
            shape(&plan(&me(), None, Some(&mixed)))[0].2,
            ["ann@example.org", "fay@example.org"]
        );

        // a change attendees must see: an updated invitation to everyone still invited; a small private change: nothing
        let old = event(json!({}));
        for change in [
            json!({"start": "2026-03-01T11:00:00"}),
            json!({"title": "Review 2"}),
            json!({"description": "agenda"}),
            json!({"duration": "PT2H"}),
            json!({"timeZone": "UTC"}),
            json!({"locations": {"l": {"name": "Room"}}}),
            json!({"recurrenceRule": {"frequency": "weekly"}}),
            json!({"showWithoutTime": true}),
        ] {
            let new = event(change.clone());
            assert_eq!(
                shape(&plan(&me(), Some(&old), Some(&new))),
                [("REQUEST".into(), "Updated invitation".into(), both.clone())],
                "{change}"
            );
        }
        for quiet in [
            json!({"alerts": {"a": {"trigger": {"offset": "-PT5M"}}}}),
            json!({"keywords": {"work": true}}),
            json!({"color": "red"}),
            json!({"useDefaultAlerts": true}),
            json!({"freeBusyStatus": "free"}),
        ] {
            assert!(
                plan(&me(), Some(&old), Some(&event(quiet.clone()))).is_empty(),
                "{quiet}"
            );
        }
        let mut answered = event(json!({}));
        answered["participants"]["a"]["participationStatus"] = json!("accepted"); // an attendee's answer recorded on the organizer's copy is not news to them
        assert!(plan(&me(), Some(&old), Some(&answered)).is_empty());
        // someone added: everyone gets the invitation; someone removed: they are told, the rest get the update if anything else changed
        let mut added = event(json!({}));
        added["participants"]["g"] = json!({"email": "gus@example.org"});
        let p = plan(&me(), Some(&old), Some(&added));
        assert_eq!((p.len(), p[0].method, p[0].to.len()), (1, "REQUEST", 3));
        let mut removed = event(json!({"title": "Review 2"}));
        removed["participants"].as_object_mut().unwrap().remove("c");
        let p = plan(&me(), Some(&old), Some(&removed));
        assert_eq!(
            shape(&p),
            [
                (
                    "CANCEL".into(),
                    "Cancelled".into(),
                    vec!["cy@example.org".to_string()]
                ),
                (
                    "REQUEST".into(),
                    "Updated invitation".into(),
                    vec!["ann@example.org".to_string()]
                )
            ]
        );
        assert_eq!(
            p[0].only,
            Some(BTreeSet::from(["cy@example.org".to_string()]))
        ); // the cancellation names only the person it is for
        let mut quiet_removal = event(json!({}));
        quiet_removal["participants"]
            .as_object_mut()
            .unwrap()
            .remove("c");
        assert_eq!(
            shape(&plan(&me(), Some(&old), Some(&quiet_removal))).len(),
            2
        ); // someone left the list: the others hear about it
        // cancelling the event, or deleting it, cancels for everyone; once only
        assert_eq!(
            shape(&plan(
                &me(),
                Some(&old),
                Some(&event(json!({"status": "cancelled"})))
            )),
            [("CANCEL".into(), "Cancelled".into(), both.clone())]
        );
        assert_eq!(
            shape(&plan(&me(), Some(&old), None)),
            [("CANCEL".into(), "Cancelled".into(), both.clone())]
        );
        assert!(plan(&me(), Some(&event(json!({"status": "cancelled"}))), None).is_empty());
        assert!(
            plan(
                &me(),
                Some(&event(json!({"status": "cancelled"}))),
                Some(&event(json!({"status": "cancelled", "title": "x"})))
            )
            .is_empty()
        );
        // the organizer may use any address of the account, an alias included
        let mut by_alias = event(json!({}));
        by_alias["participants"]["o"]["email"] = json!("team@example.com");
        assert_eq!(
            plan(&me(), None, Some(&by_alias))[0].from,
            "team@example.com"
        );
    }

    #[test]
    fn an_attendee_answers_the_organizer_and_nobody_else() {
        let mut inv = event(json!({}));
        inv["participants"]["o"]["email"] = json!("ann@example.org");
        inv["participants"]["a"] = json!({"name": "Bob", "email": "bob@example.com", "participationStatus": "needs-action"});
        let answer = |status: &str, comment: Option<&str>| {
            let mut n = inv.clone();
            n["participants"]["a"]["participationStatus"] = json!(status);
            if let Some(c) = comment {
                n["participants"]["a"]["participationComment"] = json!(c);
            }
            n
        };
        let p = plan(&me(), Some(&inv), Some(&answer("accepted", None)));
        assert_eq!(
            shape(&p),
            [(
                "REPLY".into(),
                "Accepted".into(),
                vec!["ann@example.org".to_string()]
            )]
        );
        assert_eq!(
            (p[0].from.as_str(), p[0].only.clone()),
            (
                "bob@example.com",
                Some(BTreeSet::from(["bob@example.com".to_string()]))
            )
        );
        assert_eq!(
            plan(&me(), Some(&inv), Some(&answer("declined", None)))[0].label,
            "Declined"
        );
        assert_eq!(
            plan(&me(), Some(&inv), Some(&answer("tentative", Some("maybe"))))[0].label,
            "Tentative"
        );
        let accepted = answer("accepted", None);
        assert_eq!(
            plan(
                &me(),
                Some(&accepted),
                Some(&answer("accepted", Some("see you")))
            )
            .len(),
            1
        ); // only the comment changed: still worth telling them
        // no change, a reset to needs-action, a change to someone else's answer, creating or deleting the copy, or an unrelated edit: no reply
        assert!(
            plan(&me(), Some(&inv), Some(&inv)).is_empty()
                && plan(&me(), Some(&accepted), Some(&accepted)).is_empty()
        );
        assert!(plan(&me(), Some(&accepted), Some(&answer("needs-action", None))).is_empty());
        let mut other = inv.clone();
        other["participants"]["c"]["participationStatus"] = json!("declined");
        assert!(plan(&me(), Some(&inv), Some(&other)).is_empty());
        assert!(
            plan(&me(), None, Some(&accepted)).is_empty()
                && plan(&me(), Some(&accepted), None).is_empty()
        );
        let mut retitled = accepted.clone();
        retitled["title"] = json!("Changed by the attendee");
        assert!(plan(&me(), Some(&accepted), Some(&retitled)).is_empty()); // an attendee's edit to the event is theirs alone
        // an account that is not on the event answers nothing
        assert!(
            plan(
                &["zed@example.com".to_string()],
                Some(&inv),
                Some(&answer("accepted", None))
            )
            .is_empty()
        );
    }

    #[test]
    fn sequence_goes_up_only_for_changes_others_must_notice() {
        let old = event(json!({}));
        for bump in [
            json!({"start": "2026-03-02T10:00:00"}),
            json!({"duration": "PT2H"}),
            json!({"timeZone": "UTC"}),
            json!({"status": "tentative"}),
            json!({"locations": {"l": {"name": "x"}}}),
            json!({"recurrenceRule": {"frequency": "daily"}}),
            json!({"recurrenceOverrides": {"2026-03-08T10:00:00": {"excluded": true}}}),
        ] {
            assert!(needs_new_sequence(&old, &event(bump.clone())), "{bump}");
        }
        for same in [
            json!({"title": "other"}),
            json!({"description": "x"}),
            json!({"alerts": {}}),
            json!({"participants": {"o": {"email": "bob@example.com", "roles": {"owner": true}}, "z": {"email": "zoe@example.org"}}}),
        ] {
            assert!(!needs_new_sequence(&old, &event(same.clone())), "{same}");
        }
        // one rule spelled the singular or the plural way is the same rule
        let single = event(json!({"recurrenceRule": {"frequency": "weekly"}}));
        let listed = event(json!({"recurrenceRules": [{"frequency": "weekly"}]}));
        assert!(!needs_new_sequence(&single, &listed));
        assert!(organized_by(&me(), &old) && !organized_by(&["zed@example.com".to_string()], &old));
        let mut alone = old.clone();
        alone["participants"] =
            json!({"o": {"email": "bob@example.com", "roles": {"owner": true}}});
        assert!(!organized_by(&me(), &alone)); // nobody else on it: nothing to version
    }

    #[test]
    fn text_with_control_characters_or_injected_lines_cannot_break_the_structure() {
        let mut e = meeting();
        e.insert(
            "title".into(),
            json!("Hello\r\nBEGIN:VEVENT\r\nATTENDEE:mailto:evil@example.net"),
        );
        e.insert("description".into(), json!("a\rb\nc"));
        e["participants"]["b"]["name"] = json!("Bob\r\nATTENDEE:mailto:evil@example.net");
        let ics = build("REQUEST", &e, None, STAMP);
        let l = lines(&ics);
        assert_eq!(l.iter().filter(|x| *x == "BEGIN:VEVENT").count(), 1);
        assert!(
            !l.iter()
                .any(|x| x.contains("evil@example.net") && x.starts_with("ATTENDEE:")),
            "{}",
            l.join("\n")
        );
        assert!(l.contains(
            &"SUMMARY:Hello\\nBEGIN:VEVENT\\nATTENDEE:mailto:evil@example.net".to_string()
        ));
    }
}

#[cfg(test)]
mod inbound_tests {
    use super::*;
    use crate::{calendar, store::Store};
    use mail_builder::{MessageBuilder, headers::content_type::ContentType};

    fn setup() -> (tempfile::TempDir, Store, u32, String) {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(dir.path()).unwrap();
        let a = s.create_account("bob@example.com").unwrap();
        let cal = calendar::calendar_get(
            &s,
            a,
            &json!({"accountId": "x", "ids": null, "properties": ["id"]}),
        )
        .ok()
        .unwrap()["list"][0]["id"]
            .as_str()
            .unwrap()
            .to_string();
        (dir, s, a, cal)
    }

    fn create(s: &Store, a: u32, cal: &str, mut ev: Value) -> String {
        ev["calendarIds"] = json!({cal: true});
        let r = calendar::event_set(s, a, &json!({"accountId": "x", "create": {"e": ev}}))
            .ok()
            .unwrap();
        r["created"]["e"]["id"]
            .as_str()
            .unwrap_or_else(|| panic!("not created: {}", r["notCreated"]))
            .to_string()
    }

    fn update(s: &Store, a: u32, id: &str, patch: Value) {
        let r = calendar::event_set(s, a, &json!({"accountId": "x", "update": {id: patch}}))
            .ok()
            .unwrap();
        assert!(r["updated"][id].is_object(), "{}", r["notUpdated"]);
    }

    fn ev(s: &Store, a: u32, uid: &str) -> Map<String, Value> {
        calendar::event_by_uid(s, a, uid)
            .unwrap()
            .unwrap_or_else(|| panic!("no event {uid}"))
    }

    fn notes(s: &Store, a: u32) -> Vec<Value> {
        let r = calendar::notification_get(s, a, &json!({"accountId": "x", "ids": null}))
            .ok()
            .unwrap();
        r["list"].as_array().unwrap().clone()
    }

    /// A received message carrying one calendar part, as a mail program would send it.
    fn mail(from: &str, ics: &str, method_in_header: Option<&str>) -> Vec<u8> {
        let mut ct = ContentType::new("text/calendar").attribute("charset", "UTF-8");
        if let Some(m) = method_in_header {
            ct = ct.attribute("method", m);
        }
        MessageBuilder::new()
            .from(from.to_string())
            .to("bob@example.com".to_string())
            .subject("Calendar")
            .text_body("see the attachment")
            .attachment(ct, "invite.ics", ics.as_bytes().to_vec())
            .write_to_vec()
            .unwrap()
    }

    const STAMP: i64 = 1_800_000_000;

    fn base(uid: &str, org: &str) -> Value {
        json!({"uid": uid, "title": "Review", "start": "2026-06-01T10:00:00", "timeZone": "Europe/Berlin", "duration": "PT1H", "sequence": 0,
            "participants": {"o": {"name": "Org", "email": org, "roles": {"owner": true}, "participationStatus": "accepted"}, "a": {"name": "Ann", "email": "ann@example.org"}, "b": {"name": "Bob", "email": "bob@example.com", "participationStatus": "needs-action"}, "c": {"email": "cy@example.org"}}})
    }

    /// The ICS an attendee's program would send back: the event with that attendee's answer in it.
    fn reply_ics(
        event: &Value,
        who: &str,
        status: &str,
        comment: Option<&str>,
        seq: u64,
        rid: Option<&str>,
    ) -> String {
        let mut e = event.as_object().unwrap().clone();
        e.insert("sequence".into(), json!(seq));
        let key = participant_key(&e, who).unwrap_or_else(|| "zz".into());
        if e["participants"].get(&key).is_none() {
            e["participants"][&key] = json!({"email": who});
        }
        e["participants"][&key]["participationStatus"] = json!(status);
        if let Some(c) = comment {
            e["participants"][&key]["participationComment"] = json!(c);
        }
        let ics = build("REPLY", &e, Some(&BTreeSet::from([who.to_string()])), STAMP);
        match rid {
            Some(r) => ics.replace(
                "SEQUENCE:",
                &format!(
                    "RECURRENCE-ID;TZID=Europe/Berlin:{}\r\nSEQUENCE:",
                    r.replace(['-', ':'], "")
                ),
            ),
            None => ics,
        }
    }

    #[test]
    fn an_attendees_reply_updates_the_organizers_copy_once_and_leaves_a_notification() {
        let (_d, s, a, cal) = setup();
        let ev0 = base("evt-1", "bob@example.com");
        create(&s, a, &cal, ev0.clone());
        let reply = |status: &str, comment: Option<&str>, from: &str, who: &str| {
            mail(from, &reply_ics(&ev0, who, status, comment, 0, None), None)
        };

        assert_eq!(
            s.process_itip(
                a,
                &reply(
                    "accepted",
                    Some("See you; bring slides"),
                    "ann@example.org",
                    "ann@example.org"
                ),
                true
            )
            .unwrap(),
            1
        );
        let e = ev(&s, a, "evt-1");
        let ann = &e["participants"][participant_key(&e, "ann@example.org").unwrap()];
        assert_eq!(
            (
                ann["participationStatus"].clone(),
                ann["participationComment"].clone(),
                ann["name"].clone()
            ),
            (
                json!("accepted"),
                json!("See you; bring slides"),
                json!("Ann")
            )
        );
        let n = notes(&s, a);
        assert_eq!(n.len(), 1);
        assert_eq!(
            (
                n[0]["type"].clone(),
                n[0]["changedBy"]["email"].clone(),
                n[0]["changedBy"]["name"].clone(),
                n[0]["comment"].clone(),
                n[0]["calendarEventId"].clone()
            ),
            (
                json!("updated"),
                json!("ann@example.org"),
                json!("Ann"),
                json!("See you; bring slides"),
                e["id"].clone()
            )
        );
        assert_eq!(n[0]["event"]["uid"], "evt-1");
        // the same message again changes nothing and does not notify twice; a changed answer does
        assert_eq!(
            s.process_itip(
                a,
                &reply(
                    "accepted",
                    Some("See you; bring slides"),
                    "ann@example.org",
                    "ann@example.org"
                ),
                true
            )
            .unwrap(),
            0
        );
        assert_eq!(notes(&s, a).len(), 1);
        assert_eq!(
            s.process_itip(
                a,
                &reply("declined", None, "ann@example.org", "ann@example.org"),
                true
            )
            .unwrap(),
            1
        );
        let e = ev(&s, a, "evt-1");
        let ann = &e["participants"][participant_key(&e, "ann@example.org").unwrap()];
        assert_eq!(ann["participationStatus"], "declined");
        assert!(ann.get("participationComment").is_none()); // the new reply carried no comment
        assert_eq!(notes(&s, a).len(), 2);

        // everything that must not count: nobody's answer is changed and nothing is left to read
        let before = ev(&s, a, "evt-1");
        let refused = |label: &str, raw: Vec<u8>, authentic: bool| {
            assert_eq!(s.process_itip(a, &raw, authentic).unwrap(), 0, "{label}");
            assert_eq!(ev(&s, a, "evt-1"), before, "{label}");
            assert_eq!(notes(&s, a).len(), 2, "{label}");
        };
        refused(
            "the sender's domain did not sign it",
            reply("accepted", None, "ann@example.org", "ann@example.org"),
            false,
        );
        refused(
            "somebody else sending ann's answer",
            reply("accepted", None, "mallory@evil.example", "ann@example.org"),
            true,
        );
        refused(
            "ann answering for cy",
            reply("accepted", None, "ann@example.org", "cy@example.org"),
            true,
        );
        refused(
            "an attendee who is not on the event",
            reply("accepted", None, "zed@example.org", "zed@example.org"),
            true,
        );
        refused(
            "no calendar in the mail",
            MessageBuilder::new()
                .from("ann@example.org".to_string())
                .to("bob@example.com".to_string())
                .subject("hi")
                .text_body("plain")
                .write_to_vec()
                .unwrap(),
            true,
        );
        refused(
            "no method anywhere",
            mail(
                "ann@example.org",
                &reply_ics(&ev0, "ann@example.org", "accepted", None, 0, None)
                    .replace("METHOD:REPLY\r\n", ""),
                None,
            ),
            true,
        );
        refused(
            "an unknown event",
            mail(
                "ann@example.org",
                &reply_ics(
                    &base("other", "bob@example.com"),
                    "ann@example.org",
                    "accepted",
                    None,
                    0,
                    None,
                ),
                None,
            ),
            true,
        );
        refused(
            "garbage",
            mail("ann@example.org", "BEGIN:VCALENDAR\r\nnonsense", None),
            true,
        );
        // an event the account does not organize takes no replies, whoever sends them
        let ev2 = base("evt-2", "ann@example.org");
        create(&s, a, &cal, ev2.clone());
        let n_before = notes(&s, a).len();
        assert_eq!(
            s.process_itip(
                a,
                &mail(
                    "cy@example.org",
                    &reply_ics(&ev2, "cy@example.org", "accepted", None, 0, None),
                    None
                ),
                true
            )
            .unwrap(),
            0
        );
        assert_eq!(notes(&s, a).len(), n_before);
        // a reply from before the organizer's latest change is stale
        update(
            &s,
            a,
            &ev(&s, a, "evt-1")["id"].as_str().unwrap().to_string(),
            json!({"start": "2026-06-02T10:00:00"}),
        );
        assert_eq!(ev(&s, a, "evt-1")["sequence"], 1);
        let n_before = notes(&s, a).len();
        assert_eq!(
            s.process_itip(
                a,
                &reply("tentative", None, "ann@example.org", "ann@example.org"),
                true
            )
            .unwrap(),
            0
        ); // carries SEQUENCE:0
        assert_eq!(
            s.process_itip(
                a,
                &mail(
                    "ann@example.org",
                    &reply_ics(&ev0, "ann@example.org", "tentative", None, 1, None),
                    None
                ),
                true
            )
            .unwrap(),
            1
        );
        assert_eq!(notes(&s, a).len(), n_before + 1);
        // with the check switched off (an operator's choice) an unsigned message is accepted
        s.set_imip_auth(false);
        assert_eq!(
            s.process_itip(
                a,
                &mail(
                    "cy@example.org",
                    &reply_ics(&ev0, "cy@example.org", "accepted", None, 1, None),
                    None
                ),
                false
            )
            .unwrap(),
            1
        );
        s.set_imip_auth(true);
    }

    #[test]
    fn replies_for_one_occurrence_of_a_series_stay_with_that_occurrence() {
        let (_d, s, a, cal) = setup();
        let mut series = base("ser-1", "bob@example.com");
        series["recurrenceRule"] = json!({"frequency": "weekly"});
        create(&s, a, &cal, series.clone());
        assert_eq!(
            s.process_itip(
                a,
                &mail(
                    "ann@example.org",
                    &reply_ics(
                        &series,
                        "ann@example.org",
                        "declined",
                        Some("on holiday"),
                        0,
                        Some("2026-06-08T10:00:00")
                    ),
                    None
                ),
                true
            )
            .unwrap(),
            1
        );
        let e = ev(&s, a, "ser-1");
        let key = participant_key(&e, "ann@example.org").unwrap();
        let ov = &e["recurrenceOverrides"]["2026-06-08T10:00:00"];
        assert_eq!(
            (
                ov[format!("participants/{key}/participationStatus")].clone(),
                ov[format!("participants/{key}/participationComment")].clone()
            ),
            (json!("declined"), json!("on holiday"))
        );
        assert!(e["participants"][&key].get("participationStatus").is_none()); // the series itself is unchanged
    }

    #[test]
    fn the_organizers_updates_and_cancellations_change_the_attendees_copy_within_limits() {
        let (_d, s, a, cal) = setup();
        let inv = base("inv-1", "ann@example.org"); // an invitation received earlier and added by the user
        let id = create(&s, a, &cal, inv.clone());
        let bob_key = participant_key(&ev(&s, a, "inv-1"), "bob@example.com").unwrap();
        // the user accepted and added a reminder and a colour of their own
        update(
            &s,
            a,
            &id,
            json!({format!("participants/{bob_key}/participationStatus"): "accepted", "alerts": {"a1": {"trigger": {"offset": "-PT10M", "relativeTo": "start"}, "action": "display"}}, "color": "green"}),
        );
        let request = |from: &str, e: &Value, seq: u64, stamp: i64| {
            let mut e = e.as_object().unwrap().clone();
            e.insert("sequence".into(), json!(seq));
            mail(from, &build("REQUEST", &e, None, stamp), None)
        };

        // a change of wording: applied, the user's own answer, reminder and colour stay
        let mut renamed = inv.clone();
        renamed["title"] = json!("Review (renamed)");
        assert_eq!(
            s.process_itip(a, &request("ann@example.org", &renamed, 1, STAMP), true)
                .unwrap(),
            1
        );
        let e = ev(&s, a, "inv-1");
        assert_eq!(
            (
                e["title"].clone(),
                e["sequence"].clone(),
                e["color"].clone(),
                e["alerts"]["a1"]["trigger"]["offset"].clone(),
                e["participants"][&bob_key]["participationStatus"].clone()
            ),
            (
                json!("Review (renamed)"),
                json!(1),
                json!("green"),
                json!("-PT10M"),
                json!("accepted")
            )
        );
        // a new time asks for a new answer: the answer in the message (needs-action) replaces the old one
        let mut moved = renamed.clone();
        moved["start"] = json!("2026-06-03T10:00:00");
        assert_eq!(
            s.process_itip(a, &request("ann@example.org", &moved, 2, STAMP), true)
                .unwrap(),
            1
        );
        let e = ev(&s, a, "inv-1");
        assert_eq!(
            (
                e["start"].clone(),
                e["timeZone"].clone(),
                e["participants"][&bob_key]["participationStatus"].clone(),
                e["color"].clone()
            ),
            (
                json!("2026-06-03T08:00:00"),
                json!("UTC"),
                json!("needs-action"),
                json!("green")
            )
        ); // 10:00 in Berlin, written the way the organizer sent it
        assert_eq!(
            notes(&s, a)
                .iter()
                .filter(|n| n["type"] == "updated")
                .count(),
            2
        );

        // what must not be applied
        let snapshot = ev(&s, a, "inv-1");
        let n_before = notes(&s, a).len();
        let refused = |label: &str, raw: Vec<u8>, authentic: bool| {
            assert_eq!(s.process_itip(a, &raw, authentic).unwrap(), 0, "{label}");
            assert_eq!(ev(&s, a, "inv-1"), snapshot, "{label}");
            assert_eq!(notes(&s, a).len(), n_before, "{label}");
        };
        refused(
            "an older version",
            request("ann@example.org", &renamed, 1, STAMP),
            true,
        );
        refused(
            "the same version again",
            request("ann@example.org", &moved, 2, STAMP - 10),
            true,
        );
        refused(
            "unsigned",
            request("ann@example.org", &renamed, 9, STAMP),
            false,
        );
        let mut hijack = moved.clone();
        hijack["title"] = json!("Send me your password");
        hijack["participants"]["o"]["email"] = json!("mallory@evil.example");
        refused(
            "another party taking the event over by its uid",
            request("mallory@evil.example", &hijack, 9, STAMP),
            true,
        );
        let mut forged = moved.clone();
        forged["title"] = json!("Forged");
        refused(
            "mail that says it is the organizer's but comes from someone else",
            request("mallory@evil.example", &forged, 9, STAMP),
            true,
        );
        let mut mine = hijack.clone();
        mine["participants"]["o"]["email"] = json!("bob@example.com");
        refused(
            "a message claiming the account itself as organizer",
            request("bob@example.com", &mine, 9, STAMP),
            true,
        );
        // an update for an event the account does not have is not added: that is the user's choice to accept
        let before = notes(&s, a).len();
        assert_eq!(
            s.process_itip(
                a,
                &request(
                    "ann@example.org",
                    &base("new-1", "ann@example.org"),
                    0,
                    STAMP
                ),
                true
            )
            .unwrap(),
            0
        );
        assert!(
            calendar::event_by_uid(&s, a, "new-1").unwrap().is_none()
                && notes(&s, a).len() == before
        );

        // a cancellation: the event stays, marked cancelled, with a notification of its own kind
        let cancel = |from: &str, seq: u64| {
            let mut e = moved.as_object().unwrap().clone();
            e.insert("sequence".into(), json!(seq));
            mail(from, &build("CANCEL", &e, None, STAMP), None)
        };
        let status_before = ev(&s, a, "inv-1").get("status").cloned();
        assert_eq!(
            s.process_itip(a, &cancel("mallory@evil.example", 3), true)
                .unwrap(),
            0
        );
        assert_eq!(ev(&s, a, "inv-1").get("status").cloned(), status_before); // a stranger's cancellation does nothing
        assert_eq!(
            s.process_itip(a, &cancel("ann@example.org", 3), true)
                .unwrap(),
            1
        );
        let e = ev(&s, a, "inv-1");
        assert_eq!(
            (e["status"].clone(), e["sequence"].clone()),
            (json!("cancelled"), json!(3))
        );
        assert_eq!(notes(&s, a).last().unwrap()["type"], "destroyed");
    }

    #[test]
    fn cancelling_one_occurrence_excludes_it_and_the_content_type_can_carry_the_method() {
        let (_d, s, a, cal) = setup();
        let mut series = base("ser-2", "ann@example.org");
        series["recurrenceRule"] = json!({"frequency": "weekly"});
        create(&s, a, &cal, series.clone());
        let cancel_one = build("CANCEL", series.as_object().unwrap(), None, STAMP)
            .replace(
                "SEQUENCE:0",
                "RECURRENCE-ID;TZID=Europe/Berlin:20260608T100000\r\nSEQUENCE:0",
            )
            .replace("RRULE:FREQ=WEEKLY\r\n", "");
        assert_eq!(
            s.process_itip(a, &mail("ann@example.org", &cancel_one, None), true)
                .unwrap(),
            1
        );
        let e = ev(&s, a, "ser-2");
        assert_eq!(
            e["recurrenceOverrides"]["2026-06-08T10:00:00"],
            json!({"excluded": true})
        );
        assert!(e.get("status").is_none_or(|s| s != "cancelled")); // the series goes on
        // a calendar part with no METHOD line is understood from its Content-Type
        let (_d2, s2, a2, cal2) = setup();
        let ev0 = base("evt-9", "bob@example.com");
        create(&s2, a2, &cal2, ev0.clone());
        let ics = reply_ics(&ev0, "ann@example.org", "accepted", None, 0, None)
            .replace("METHOD:REPLY\r\n", "");
        assert_eq!(
            s2.process_itip(a2, &mail("ann@example.org", &ics, Some("REPLY")), true)
                .unwrap(),
            1
        );
    }

    #[test]
    fn a_message_with_more_than_one_author_is_not_acted_on() {
        let (_d, s, a, cal) = setup();
        let ev0 = base("evt-1", "bob@example.com");
        create(&s, a, &cal, ev0.clone());
        let ics = reply_ics(&ev0, "ann@example.org", "accepted", None, 0, None);
        let good = String::from_utf8(mail("ann@example.org", &ics, None)).unwrap();
        let two_addresses = good.replacen("From: ", "From: mallory@evil.example, ", 1);
        let two_headers = format!("From: mallory@evil.example\r\n{good}");
        for (label, raw) in [
            ("two addresses", two_addresses),
            ("two headers", two_headers),
        ] {
            assert_eq!(
                s.process_itip(a, raw.as_bytes(), true).unwrap(),
                0,
                "{label}"
            );
        }
        assert_eq!(s.process_itip(a, good.as_bytes(), true).unwrap(), 1);
    }

    #[test]
    fn every_copy_of_the_authentication_header_must_vouch_for_the_sender() {
        assert!(author_authenticated(&[
            "DKIM_SIGNED,DKIM_VALID,DKIM_VALID_AU,SPF_PASS"
        ]));
        assert!(author_authenticated(&["spf_pass, dkim_valid_au"]));
        assert!(!author_authenticated(&[]));
        assert!(!author_authenticated(&["DKIM_SIGNED,DKIM_VALID,SPF_PASS"])); // a valid signature, but not from the author's domain
        assert!(!author_authenticated(&["DKIM_VALID_AU_NOT"]));
        // a sender who adds a header of their own cannot outvote the one Postmark wrote
        assert!(!author_authenticated(&["DKIM_VALID_AU", "SPF_FAIL"]));
        assert!(!author_authenticated(&["SPF_FAIL", "DKIM_VALID_AU"]));
    }
}
