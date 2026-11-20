//! iTIP over mail (RFC 5546, iMIP RFC 6047): the iCalendar text of invitations, updates, cancellations and replies, who gets which message
//! when a CalendarEvent/set asks for `sendSchedulingMessages`, and the sending, through the same Postmark queue as every other mail.
use crate::calendar::{duration_secs, local_to_utc, patch_doc, zone};
use jiff::{Span, Timestamp, civil::DateTime};
use serde_json::{Map, Value};
use std::collections::BTreeSet;

pub const PRODID: &str = "-//postmark2jmap//Calendar//EN";

// ---- iCalendar text ----

/// A TEXT value (RFC 5545 §3.3.11): backslash, semicolon, comma and line breaks are escaped.
fn esc(s: &str) -> String {
    s.replace('\\', "\\\\").replace(';', "\\;").replace(',', "\\,").replace("\r\n", "\\n").replace(['\n', '\r'], "\\n")
}

/// A parameter value: quoted when it holds ; : or , and never containing a quote or control character.
fn param(s: &str) -> String {
    let c: String = s.chars().filter(|c| !c.is_control()).map(|c| if c == '"' { '\'' } else { c }).collect();
    if c.contains([';', ':', ',']) { format!("\"{c}\"") } else { c }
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
    Timestamp::from_second(secs).map(|t| t.strftime("%Y%m%dT%H%M%SZ").to_string()).unwrap_or_default()
}

/// "2026-03-02T09:00:00" as "20260302T090000" (fractions dropped, seconds added if missing).
fn local_stamp(local: &str) -> String {
    let mut s: String = local.split('.').next().unwrap_or("").chars().filter(|c| c.is_ascii_digit() || *c == 'T').collect();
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
    let raw = p.get("sendTo").and_then(|t| t.get("imip")).and_then(Value::as_str).or_else(|| p.get("email").and_then(Value::as_str)).or_else(|| p.get("calendarAddress").and_then(Value::as_str))?;
    let a = raw.trim().trim_start_matches("mailto:").trim_start_matches("MAILTO:").to_lowercase();
    (a.contains('@') && !a.contains(char::is_whitespace)).then_some(a)
}

fn is_owner(p: &Value) -> bool {
    p.pointer("/roles/owner") == Some(&Value::Bool(true))
}

/// (address, name) of the organizer: the participant with the owner role.
fn organizer(ev: &Map<String, Value>) -> Option<(String, Option<String>)> {
    ev.get("participants")?.as_object()?.values().find(|p| is_owner(p)).and_then(|p| Some((address_of(p)?, p.get("name").and_then(Value::as_str).map(String::from))))
}

fn rrule(r: &Value, tz: Option<&str>, all_day: bool) -> String {
    let mut parts: Vec<String> = vec![];
    let list = |k: &str| -> Vec<String> { r.get(k).and_then(Value::as_array).into_iter().flatten().map(|v| v.as_str().map(String::from).unwrap_or_else(|| v.to_string())).collect() };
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
            if tz.is_some() { utc_stamp(secs) } else { local_stamp(u) }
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
    for (k, name) in [("byMonthDay", "BYMONTHDAY"), ("byMonth", "BYMONTH"), ("byYearDay", "BYYEARDAY"), ("byWeekNo", "BYWEEKNO"), ("byHour", "BYHOUR"), ("byMinute", "BYMINUTE"), ("bySecond", "BYSECOND"), ("bySetPosition", "BYSETPOS")] {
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
            Some(z) if matches!(z, "UTC" | "Etc/UTC" | "Z") => local_to_utc(local, None).map(Start::Utc).unwrap_or_else(|_| Start::Floating(local_stamp(local))),
            // A series keeps its zone, so its times follow daylight saving; a single event is the same instant everywhere in UTC.
            Some(z) if tzid_form => Start::Zoned(z.to_string(), local_stamp(local)),
            Some(z) => local_to_utc(local, Some(z)).map(Start::Utc).unwrap_or_else(|_| Start::Floating(local_stamp(local))),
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
fn vevent(ev: &Map<String, Value>, method: &str, only: Option<&BTreeSet<String>>, stamp: i64, tzid_form: bool, recurrence_id: Option<&str>) -> Vec<String> {
    let mut l: Vec<String> = vec!["BEGIN:VEVENT".into()];
    l.push(format!("UID:{}", esc(s(ev, "uid").unwrap_or(""))));
    l.push(format!("DTSTAMP:{}", utc_stamp(stamp)));
    l.push(format!("SEQUENCE:{}", ev.get("sequence").and_then(Value::as_u64).unwrap_or(0)));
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
                let end = start.parse::<DateTime>().ok().and_then(|dt| dt.date().checked_add(Span::new().days(((dur + 86_399) / 86_400).max(1))).ok()).map(|d| d.strftime("%Y%m%d").to_string()).unwrap_or_else(|| d.clone());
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
    for r in ev.get("recurrenceRule").into_iter().chain(ev.get("recurrenceRules").and_then(Value::as_array).into_iter().flatten().take(if ev.contains_key("recurrenceRule") { 0 } else { 1 })) {
        l.push(format!("RRULE:{}", rrule(r, tz, all_day)));
    }
    if recurrence_id.is_none() {
        if let Some(ov) = ev.get("recurrenceOverrides").and_then(Value::as_object) {
            for (key, o) in ov.iter().filter(|(_, o)| o.get("excluded") == Some(&Value::Bool(true))) {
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
    if let Some(name) = ev.get("locations").and_then(Value::as_object).and_then(|m| m.values().find_map(|x| x.get("name").and_then(Value::as_str))) {
        l.push(format!("LOCATION:{}", esc(name)));
    }
    let status = if method == "CANCEL" { Some("CANCELLED") } else { s(ev, "status").and_then(status_text) };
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
        l.push(format!("ORGANIZER{}:mailto:{addr}", name.map(|n| format!(";CN={}", param(&n))).unwrap_or_default()));
    }
    for p in ev.get("participants").and_then(Value::as_object).into_iter().flat_map(|m| m.values()) {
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
            if let Some(c) = p.get("participationComment").and_then(Value::as_str).filter(|c| !c.is_empty()) {
                l.push(format!("COMMENT:{}", esc(c)));
            }
        }
    }
    l.push("END:VEVENT".into());
    l
}

/// A complete iCalendar object for one iTIP message. `stamp` is the DTSTAMP (seconds since the epoch).
// ponytail: a zoned series names its zone (TZID) but carries no VTIMEZONE; most clients know the IANA names, some older ones do not.
pub fn build(method: &str, ev: &Map<String, Value>, only: Option<&BTreeSet<String>>, stamp: i64) -> String {
    let mut lines: Vec<String> = vec!["BEGIN:VCALENDAR".into(), "VERSION:2.0".into(), format!("PRODID:{PRODID}"), "CALSCALE:GREGORIAN".into(), format!("METHOD:{method}")];
    let series = ev.contains_key("recurrenceRule") || ev.get("recurrenceRules").and_then(Value::as_array).is_some_and(|a| !a.is_empty());
    lines.extend(vevent(ev, method, only, stamp, series, None));
    // Changed occurrences are their own VEVENTs that point at the occurrence they replace.
    if let Some(ov) = ev.get("recurrenceOverrides").and_then(Value::as_object) {
        for (key, o) in ov.iter().filter(|(_, o)| o.get("excluded") != Some(&Value::Bool(true))) {
            let mut inst = ev.clone();
            for k in ["recurrenceRule", "recurrenceRules", "excludedRecurrenceRule", "excludedRecurrenceRules", "recurrenceOverrides"] {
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
    ev.get("participants").and_then(Value::as_object).into_iter().flat_map(|m| m.values()).collect()
}

/// Addresses (not the organizer's) that the server is to write to. A participant whose `scheduleAgent` is client or none is the client's business.
fn attendees(ev: &Map<String, Value>) -> BTreeSet<String> {
    participants(ev).into_iter().filter(|p| !is_owner(p) && matches!(p.get("scheduleAgent").and_then(Value::as_str), None | Some("server"))).filter_map(address_of).collect()
}

fn text_of(ev: &Map<String, Value>, k: &str) -> Option<String> {
    ev.get(k).and_then(Value::as_str).map(String::from)
}

/// The recurrence rule in effect, whichever way the event spells it.
fn rule(ev: &Map<String, Value>, singular: &str, plural: &str) -> Option<Value> {
    ev.get(singular).cloned().or_else(|| ev.get(plural).and_then(Value::as_array).and_then(|a| a.first()).cloned())
}

/// Is the event organized by one of `me` (an address the account may send from), and does it have anyone else on it?
pub fn organized_by(me: &[String], ev: &Map<String, Value>) -> bool {
    organizer(ev).is_some_and(|(a, _)| me.contains(&a)) && !attendees(ev).is_empty()
}

/// Changes that make an older copy of the event wrong in a way others must notice: RFC 5546 asks for a higher SEQUENCE.
pub fn needs_new_sequence(old: &Map<String, Value>, new: &Map<String, Value>) -> bool {
    ["start", "duration", "timeZone", "showWithoutTime", "locations", "recurrenceOverrides", "status"].iter().any(|k| old.get(*k) != new.get(*k))
        || rule(old, "recurrenceRule", "recurrenceRules") != rule(new, "recurrenceRule", "recurrenceRules")
        || rule(old, "excludedRecurrenceRule", "excludedRecurrenceRules") != rule(new, "excludedRecurrenceRule", "excludedRecurrenceRules")
}

/// Changes worth an updated invitation: those above, plus what the attendees read and who is invited.
fn needs_update_message(old: &Map<String, Value>, new: &Map<String, Value>) -> bool {
    let who = |ev: &Map<String, Value>| -> BTreeSet<(String, bool, bool)> {
        participants(ev).into_iter().filter_map(|p| Some((address_of(p)?, is_owner(p), p.pointer("/roles/optional") == Some(&Value::Bool(true))))).collect()
    };
    needs_new_sequence(old, new) || ["title", "description", "virtualLocations", "links"].iter().any(|k| old.get(*k) != new.get(*k)) || who(old) != who(new)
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
pub fn plan(me: &[String], old: Option<&Map<String, Value>>, new: Option<&Map<String, Value>>) -> Vec<Outgoing> {
    let Some(ev) = new.or(old) else { return vec![] };
    let Some((org, _)) = organizer(ev) else { return vec![] };
    let mine = |a: &str| me.iter().any(|m| m == a);
    let mk = |method: &'static str, label: &str, event: &Map<String, Value>, to: &BTreeSet<String>, only: Option<BTreeSet<String>>| Outgoing { method, label: label.to_string(), event: event.clone(), from: org.clone(), to: to.iter().cloned().collect(), only };
    if mine(&org) {
        let cancelled = |e: &Map<String, Value>| e.get("status").and_then(Value::as_str) == Some("cancelled");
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
                        out.push(mk("CANCEL", "Cancelled", o, &removed, Some(removed.clone())));
                    }
                    let added = after.difference(&before).next().is_some();
                    if !after.is_empty() && (added || needs_update_message(o, n)) {
                        out.push(mk("REQUEST", if before.is_empty() { "Invitation" } else { "Updated invitation" }, n, &after, None));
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
    let (Some(o), Some(n)) = (old, new) else { return vec![] };
    let mine_in = |e: &Map<String, Value>| participants(e).into_iter().find(|p| !is_owner(p) && address_of(p).is_some_and(|a| mine(&a))).cloned();
    let (Some(before), Some(after)) = (mine_in(o), mine_in(n)) else { return vec![] };
    let key = |p: &Value| (p.get("participationStatus").and_then(Value::as_str).map(String::from), p.get("participationComment").and_then(Value::as_str).map(String::from));
    if key(&before) == key(&after) || after.get("participationStatus").and_then(Value::as_str).is_none_or(|s| s == "needs-action") {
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
    a.len() <= 254 && a.matches('@').count() == 1 && !a.starts_with('@') && !a.ends_with('@') && !a.chars().any(|c| c.is_whitespace() || c.is_control() || "<>\",;".contains(c))
}

fn when_text(ev: &Map<String, Value>) -> String {
    let (start, tz) = (s(ev, "start").unwrap_or(""), s(ev, "timeZone"));
    let all_day = ev.get("showWithoutTime") == Some(&Value::Bool(true));
    let day = start.split('T').next().unwrap_or("");
    match (all_day, tz) {
        (true, _) => format!("{day} (all day)"),
        (false, Some(z)) => format!("{} {} ({z}), {}", day, start.split('T').nth(1).unwrap_or(""), s(ev, "duration").unwrap_or("")),
        (false, None) => format!("{} {}, {}", day, start.split('T').nth(1).unwrap_or(""), s(ev, "duration").unwrap_or("")),
    }
}

/// The readable part of the message, for clients that do not show invitations.
fn body_text(o: &Outgoing) -> String {
    let ev = &o.event;
    let mut t = format!("{}\n\nWhen: {}\n", text_of(ev, "title").unwrap_or_else(|| "Event".into()), when_text(ev));
    if let Some(l) = ev.get("locations").and_then(Value::as_object).and_then(|m| m.values().find_map(|x| x.get("name").and_then(Value::as_str))) {
        t.push_str(&format!("Where: {l}\n"));
    }
    if let Some((addr, name)) = organizer(ev) {
        t.push_str(&format!("Organizer: {}\n", name.map(|n| format!("{n} <{addr}>")).unwrap_or(addr)));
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
        if deliverable(&a) && a != o.from { to.push(a) } else if a != o.from { status.push((a, BAD_ADDRESS)) }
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
    let domain = o.from.split_once('@').map(|(_, d)| d.to_string()).unwrap_or_else(|| "localhost".into());
    let raw = MessageBuilder::new()
        .from(o.from.clone())
        .to(to.clone())
        .subject(format!("{}: {}", o.label, title.chars().take(200).collect::<String>().replace(['\r', '\n'], " ")))
        .message_id(format!("itip-{}@{domain}", crate::store::random_hex(8).unwrap_or_default()))
        .date(crate::store::now() as u64)
        .text_body(body_text(o))
        .attachment(ContentType::new("text/calendar").attribute("method", o.method).attribute("charset", "UTF-8"), file, ics.into_bytes())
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

/// Whether a time zone name is usable in a message (checked, since a bad one would make the message unreadable to others).
#[allow(dead_code)]
pub fn known_zone(z: &str) -> bool {
    zone(z).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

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
        ev(json!({"uid": "urn:uuid:m1", "title": "Planning; Q2, kickoff", "description": "Line one\nLine two, with a comma", "start": "2026-03-01T10:00:00", "timeZone": "Europe/Berlin", "duration": "PT1H30M",
            "sequence": 2, "status": "confirmed", "freeBusyStatus": "busy", "privacy": "private", "locations": {"l": {"name": "Room 4, Building A"}},
            "participants": {"o": {"name": "Ann \"A\" Lee", "email": "Ann@Example.com", "roles": {"owner": true}, "participationStatus": "accepted"},
                "b": {"name": "Bob, Jr.", "email": "bob@example.org", "roles": {"attendee": true}}, "c": {"email": "cy@example.org", "roles": {"optional": true}, "expectReply": false, "kind": "group"}, "n": {"name": "No address"}}}))
    }

    #[test]
    fn a_single_zoned_event_is_sent_in_utc_with_escaped_text_and_the_right_attendee_parameters() {
        let ics = build("REQUEST", &meeting(), None, STAMP);
        assert!(ics.starts_with("BEGIN:VCALENDAR\r\nVERSION:2.0\r\n") && ics.ends_with("END:VEVENT\r\nEND:VCALENDAR\r\n"));
        let l = lines(&ics);
        for want in [
            "METHOD:REQUEST", "UID:urn:uuid:m1", "DTSTAMP:20260225T061320Z", "SEQUENCE:2", "DTSTART:20260301T090000Z", "DTEND:20260301T103000Z", // Berlin is UTC+1 on 1 March
            "SUMMARY:Planning\\; Q2\\, kickoff", "DESCRIPTION:Line one\\nLine two\\, with a comma", "LOCATION:Room 4\\, Building A", "STATUS:CONFIRMED", "TRANSP:OPAQUE", "CLASS:PRIVATE",
            "ORGANIZER;CN=Ann 'A' Lee:mailto:ann@example.com",
            "ATTENDEE;CUTYPE=INDIVIDUAL;ROLE=CHAIR;PARTSTAT=ACCEPTED;CN=Ann 'A' Lee:mailto:ann@example.com",
            "ATTENDEE;CUTYPE=INDIVIDUAL;ROLE=REQ-PARTICIPANT;PARTSTAT=NEEDS-ACTION;RSVP=TRUE;CN=\"Bob, Jr.\":mailto:bob@example.org",
            "ATTENDEE;CUTYPE=GROUP;ROLE=OPT-PARTICIPANT;PARTSTAT=NEEDS-ACTION:mailto:cy@example.org",
        ] {
            assert!(l.contains(&want.to_string()), "missing {want}\n{}", l.join("\n"));
        }
        assert!(!l.iter().any(|x| x.contains("No address") || x.contains("TZID") || x.starts_with("DURATION")), "{}", l.join("\n")); // no address: no line; a single event has no TZID
    }

    #[test]
    fn no_line_is_longer_than_75_octets_and_folding_never_splits_a_character() {
        let mut e = meeting();
        e.insert("description".into(), json!(format!("{} {}", "é".repeat(120), "x".repeat(300))));
        e.insert("title".into(), json!("日本語".repeat(40)));
        let ics = build("REQUEST", &e, None, STAMP);
        for raw in ics.split("\r\n") {
            assert!(raw.len() <= 75, "{} octets: {raw}", raw.len());
        }
        assert!(ics.is_char_boundary(0) && String::from_utf8(ics.clone().into_bytes()).is_ok());
        let l = lines(&ics);
        assert!(l.contains(&format!("SUMMARY:{}", "日本語".repeat(40))) && l.contains(&format!("DESCRIPTION:{} {}", "é".repeat(120), "x".repeat(300))));
    }

    #[test]
    fn all_day_events_use_dates_and_an_exclusive_end() {
        let one = build("REQUEST", &ev(json!({"uid": "d1", "title": "Holiday", "start": "2026-03-02T00:00:00", "duration": "P1D", "showWithoutTime": true})), None, STAMP);
        let l = lines(&one);
        assert!(l.contains(&"DTSTART;VALUE=DATE:20260302".to_string()) && l.contains(&"DTEND;VALUE=DATE:20260303".to_string()), "{l:?}");
        let three = lines(&build("REQUEST", &ev(json!({"uid": "d2", "start": "2026-02-27T00:00:00", "duration": "P3D", "showWithoutTime": true})), None, STAMP));
        assert!(three.contains(&"DTEND;VALUE=DATE:20260302".to_string()), "{three:?}"); // across the month end
        let none = lines(&build("REQUEST", &ev(json!({"uid": "d3", "start": "2026-03-02T00:00:00", "showWithoutTime": true})), None, STAMP));
        assert!(none.contains(&"DTEND;VALUE=DATE:20260303".to_string()), "{none:?}"); // no duration still spans the day
    }

    #[test]
    fn a_series_keeps_its_zone_and_describes_its_rule_exceptions_and_changed_occurrences() {
        let e = ev(json!({"uid": "s1", "title": "Standup", "start": "2026-03-02T09:00:00", "timeZone": "Europe/Berlin", "duration": "PT15M",
            "recurrenceRule": {"frequency": "weekly", "interval": 2, "byDay": [{"day": "mo"}, {"day": "we"}], "until": "2026-04-30T09:00:00", "firstDayOfWeek": "mo"},
            "recurrenceOverrides": {"2026-03-16T09:00:00": {"excluded": true}, "2026-03-09T09:00:00": {"title": "Standup (moved)", "start": "2026-03-09T10:00:00"}},
            "participants": {"o": {"email": "ann@example.com", "roles": {"owner": true}}, "b": {"email": "bob@example.org"}}}));
        let l = lines(&build("REQUEST", &e, None, STAMP));
        for want in ["DTSTART;TZID=Europe/Berlin:20260302T090000", "DURATION:PT15M", "RRULE:FREQ=WEEKLY;INTERVAL=2;UNTIL=20260430T070000Z;BYDAY=MO,WE;WKST=MO", "EXDATE;TZID=Europe/Berlin:20260316T090000"] {
            assert!(l.contains(&want.to_string()), "missing {want}\n{}", l.join("\n"));
        }
        assert_eq!(l.iter().filter(|x| *x == "BEGIN:VEVENT").count(), 2); // the series and one changed occurrence
        let at = l.iter().rposition(|x| x == "BEGIN:VEVENT").unwrap();
        let inst = &l[at..];
        for want in ["RECURRENCE-ID;TZID=Europe/Berlin:20260309T090000", "DTSTART;TZID=Europe/Berlin:20260309T100000", "SUMMARY:Standup (moved)"] {
            assert!(inst.contains(&want.to_string()), "missing {want}\n{}", inst.join("\n"));
        }
        assert!(!inst.iter().any(|x| x.starts_with("RRULE") || x.starts_with("EXDATE")), "{inst:?}"); // an occurrence is not a series
        // the plural form and nth weekdays work the same
        let p = lines(&build("REQUEST", &ev(json!({"uid": "s2", "start": "2026-03-06T08:00:00", "recurrenceRules": [{"frequency": "monthly", "byDay": [{"day": "fr", "nthOfPeriod": -1}], "count": 6}]})), None, STAMP));
        assert!(p.contains(&"RRULE:FREQ=MONTHLY;COUNT=6;BYDAY=-1FR".to_string()) && p.contains(&"DTSTART:20260306T080000".to_string()), "{p:?}");
    }

    #[test]
    fn cancel_and_reply_name_only_the_people_they_concern() {
        let cancel = lines(&build("CANCEL", &meeting(), Some(&BTreeSet::from(["bob@example.org".to_string()])), STAMP));
        assert!(cancel.contains(&"METHOD:CANCEL".to_string()) && cancel.contains(&"STATUS:CANCELLED".to_string()), "{cancel:?}");
        assert_eq!(cancel.iter().filter(|x| x.starts_with("ATTENDEE")).count(), 1);
        assert!(cancel.iter().any(|x| x.ends_with("mailto:bob@example.org")) && cancel.iter().any(|x| x.starts_with("ORGANIZER")));
        let mut e = meeting();
        e["participants"]["b"]["participationStatus"] = json!("tentative");
        e["participants"]["b"]["participationComment"] = json!("Maybe, if I can; late");
        let reply = lines(&build("REPLY", &e, Some(&BTreeSet::from(["bob@example.org".to_string()])), STAMP));
        assert!(reply.contains(&"ATTENDEE;CUTYPE=INDIVIDUAL;ROLE=REQ-PARTICIPANT;PARTSTAT=TENTATIVE;CN=\"Bob, Jr.\":mailto:bob@example.org".to_string()), "{reply:?}"); // no RSVP on a reply
        assert!(reply.contains(&"COMMENT:Maybe\\, if I can\\; late".to_string()) && reply.iter().filter(|x| x.starts_with("ATTENDEE")).count() == 1);
    }

    // ---- the planner ----

    fn event(extra: Value) -> Map<String, Value> {
        let mut e = ev(json!({"uid": "u1", "title": "Review", "start": "2026-03-01T10:00:00", "timeZone": "Europe/Berlin", "duration": "PT1H", "sequence": 0,
            "participants": {"o": {"email": "bob@example.com", "roles": {"owner": true}, "participationStatus": "accepted"}, "a": {"email": "ann@example.org"}, "c": {"email": "cy@example.org"}}}));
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
        o.iter().map(|x| (x.method.to_string(), x.label.clone(), x.to.clone())).collect()
    }

    #[test]
    fn the_organizer_invites_updates_and_cancels() {
        let both = vec!["ann@example.org".to_string(), "cy@example.org".to_string()];
        // new event: one invitation to everyone
        assert_eq!(shape(&plan(&me(), None, Some(&event(json!({}))))), [("REQUEST".into(), "Invitation".into(), both.clone())]);
        // nobody to write to, a cancelled event, an event with no organizer, or one organized by somebody else's address: nothing
        let mut alone = event(json!({}));
        alone["participants"] = json!({"o": {"email": "bob@example.com", "roles": {"owner": true}}});
        assert!(plan(&me(), None, Some(&alone)).is_empty());
        assert!(plan(&me(), None, Some(&event(json!({"status": "cancelled"})))).is_empty());
        let mut no_org = event(json!({}));
        no_org["participants"]["o"]["roles"] = json!({});
        assert!(plan(&me(), None, Some(&no_org)).is_empty());
        let mut spoof = event(json!({}));
        spoof["participants"]["o"]["email"] = json!("ceo@other.example");
        assert!(plan(&me(), None, Some(&spoof)).is_empty() && plan(&me(), Some(&spoof), None).is_empty() && plan(&me(), Some(&spoof), Some(&spoof)).is_empty()); // never sends as an address the account does not own
        // attendees the client looks after, or that have no address, are not written to
        let mut mixed = event(json!({}));
        mixed["participants"]["c"]["scheduleAgent"] = json!("client");
        mixed["participants"]["d"] = json!({"name": "No address"});
        mixed["participants"]["e"] = json!({"email": "eve@example.org", "scheduleAgent": "none"});
        mixed["participants"]["f"] = json!({"sendTo": {"imip": "mailto:Fay@Example.Org"}, "scheduleAgent": "server"});
        assert_eq!(shape(&plan(&me(), None, Some(&mixed)))[0].2, ["ann@example.org", "fay@example.org"]);

        // a change attendees must see: an updated invitation to everyone still invited; a small private change: nothing
        let old = event(json!({}));
        for change in [json!({"start": "2026-03-01T11:00:00"}), json!({"title": "Review 2"}), json!({"description": "agenda"}), json!({"duration": "PT2H"}), json!({"timeZone": "UTC"}),
            json!({"locations": {"l": {"name": "Room"}}}), json!({"recurrenceRule": {"frequency": "weekly"}}), json!({"showWithoutTime": true})] {
            let new = event(change.clone());
            assert_eq!(shape(&plan(&me(), Some(&old), Some(&new))), [("REQUEST".into(), "Updated invitation".into(), both.clone())], "{change}");
        }
        for quiet in [json!({"alerts": {"a": {"trigger": {"offset": "-PT5M"}}}}), json!({"keywords": {"work": true}}), json!({"color": "red"}), json!({"useDefaultAlerts": true}), json!({"freeBusyStatus": "free"})] {
            assert!(plan(&me(), Some(&old), Some(&event(quiet.clone()))).is_empty(), "{quiet}");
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
        assert_eq!(shape(&p), [("CANCEL".into(), "Cancelled".into(), vec!["cy@example.org".to_string()]), ("REQUEST".into(), "Updated invitation".into(), vec!["ann@example.org".to_string()])]);
        assert_eq!(p[0].only, Some(BTreeSet::from(["cy@example.org".to_string()]))); // the cancellation names only the person it is for
        let mut quiet_removal = event(json!({}));
        quiet_removal["participants"].as_object_mut().unwrap().remove("c");
        assert_eq!(shape(&plan(&me(), Some(&old), Some(&quiet_removal))).len(), 2); // someone left the list: the others hear about it
        // cancelling the event, or deleting it, cancels for everyone; once only
        assert_eq!(shape(&plan(&me(), Some(&old), Some(&event(json!({"status": "cancelled"}))))), [("CANCEL".into(), "Cancelled".into(), both.clone())]);
        assert_eq!(shape(&plan(&me(), Some(&old), None)), [("CANCEL".into(), "Cancelled".into(), both.clone())]);
        assert!(plan(&me(), Some(&event(json!({"status": "cancelled"}))), None).is_empty());
        assert!(plan(&me(), Some(&event(json!({"status": "cancelled"}))), Some(&event(json!({"status": "cancelled", "title": "x"})))).is_empty());
        // the organizer may use any address of the account, an alias included
        let mut by_alias = event(json!({}));
        by_alias["participants"]["o"]["email"] = json!("team@example.com");
        assert_eq!(plan(&me(), None, Some(&by_alias))[0].from, "team@example.com");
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
        assert_eq!(shape(&p), [("REPLY".into(), "Accepted".into(), vec!["ann@example.org".to_string()])]);
        assert_eq!((p[0].from.as_str(), p[0].only.clone()), ("bob@example.com", Some(BTreeSet::from(["bob@example.com".to_string()]))));
        assert_eq!(plan(&me(), Some(&inv), Some(&answer("declined", None)))[0].label, "Declined");
        assert_eq!(plan(&me(), Some(&inv), Some(&answer("tentative", Some("maybe"))))[0].label, "Tentative");
        let accepted = answer("accepted", None);
        assert_eq!(plan(&me(), Some(&accepted), Some(&answer("accepted", Some("see you")))).len(), 1); // only the comment changed: still worth telling them
        // no change, a reset to needs-action, a change to someone else's answer, creating or deleting the copy, or an unrelated edit: no reply
        assert!(plan(&me(), Some(&inv), Some(&inv)).is_empty() && plan(&me(), Some(&accepted), Some(&accepted)).is_empty());
        assert!(plan(&me(), Some(&accepted), Some(&answer("needs-action", None))).is_empty());
        let mut other = inv.clone();
        other["participants"]["c"]["participationStatus"] = json!("declined");
        assert!(plan(&me(), Some(&inv), Some(&other)).is_empty());
        assert!(plan(&me(), None, Some(&accepted)).is_empty() && plan(&me(), Some(&accepted), None).is_empty());
        let mut retitled = accepted.clone();
        retitled["title"] = json!("Changed by the attendee");
        assert!(plan(&me(), Some(&accepted), Some(&retitled)).is_empty()); // an attendee's edit to the event is theirs alone
        // an account that is not on the event answers nothing
        assert!(plan(&["zed@example.com".to_string()], Some(&inv), Some(&answer("accepted", None))).is_empty());
    }

    #[test]
    fn sequence_goes_up_only_for_changes_others_must_notice() {
        let old = event(json!({}));
        for bump in [json!({"start": "2026-03-02T10:00:00"}), json!({"duration": "PT2H"}), json!({"timeZone": "UTC"}), json!({"status": "tentative"}), json!({"locations": {"l": {"name": "x"}}}),
            json!({"recurrenceRule": {"frequency": "daily"}}), json!({"recurrenceOverrides": {"2026-03-08T10:00:00": {"excluded": true}}})] {
            assert!(needs_new_sequence(&old, &event(bump.clone())), "{bump}");
        }
        for same in [json!({"title": "other"}), json!({"description": "x"}), json!({"alerts": {}}), json!({"participants": {"o": {"email": "bob@example.com", "roles": {"owner": true}}, "z": {"email": "zoe@example.org"}}})] {
            assert!(!needs_new_sequence(&old, &event(same.clone())), "{same}");
        }
        // one rule spelled the singular or the plural way is the same rule
        let single = event(json!({"recurrenceRule": {"frequency": "weekly"}}));
        let listed = event(json!({"recurrenceRules": [{"frequency": "weekly"}]}));
        assert!(!needs_new_sequence(&single, &listed));
        assert!(organized_by(&me(), &old) && !organized_by(&["zed@example.com".to_string()], &old));
        let mut alone = old.clone();
        alone["participants"] = json!({"o": {"email": "bob@example.com", "roles": {"owner": true}}});
        assert!(!organized_by(&me(), &alone)); // nobody else on it: nothing to version
    }

    #[test]
    fn text_with_control_characters_or_injected_lines_cannot_break_the_structure() {
        let mut e = meeting();
        e.insert("title".into(), json!("Hello\r\nBEGIN:VEVENT\r\nATTENDEE:mailto:evil@example.net"));
        e.insert("description".into(), json!("a\rb\nc"));
        e["participants"]["b"]["name"] = json!("Bob\r\nATTENDEE:mailto:evil@example.net");
        let ics = build("REQUEST", &e, None, STAMP);
        let l = lines(&ics);
        assert_eq!(l.iter().filter(|x| *x == "BEGIN:VEVENT").count(), 1);
        assert!(!l.iter().any(|x| x.contains("evil@example.net") && x.starts_with("ATTENDEE:")), "{}", l.join("\n"));
        assert!(l.contains(&"SUMMARY:Hello\\nBEGIN:VEVENT\\nATTENDEE:mailto:evil@example.net".to_string()));
    }
}
