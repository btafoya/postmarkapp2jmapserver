//! iCalendar (RFC 5545) to JSCalendar: what an invitation, a reply or a cancellation received by mail says, as an event object.
//! It reads what real calendar programs send (Google, Outlook, Apple and this server's own writer); anything it does not understand is skipped, not guessed.
use crate::calendar::{duration_secs, local_to_utc};
use jiff::Timestamp;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

const MAX_TEXT: usize = 1 << 20;
const MAX_EVENTS: usize = 200;
const MAX_ATTENDEES: usize = 200;

/// One parsed event: the JSCalendar object (a series and its changed occurrences are one object), and what the message said about it.
#[derive(Debug, Clone)]
pub struct Parsed {
    pub event: Map<String, Value>,
    /// DTSTAMP, seconds since the epoch: which of two copies of the same sequence is newer.
    pub stamp: Option<i64>,
    /// A COMMENT on the event (a reply's note).
    pub comment: Option<String>,
    /// Set when the message is about one occurrence only and has no series to attach it to.
    pub recurrence_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Calendar {
    pub method: Option<String>,
    pub events: Vec<Parsed>,
}

struct Prop {
    name: String,
    params: Vec<(String, String)>,
    value: String,
}

impl Prop {
    fn param(&self, n: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(n))
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Default)]
struct Comp {
    name: String,
    props: Vec<Prop>,
    kids: Vec<Comp>,
}

impl Comp {
    fn get(&self, n: &str) -> Option<&Prop> {
        self.props.iter().find(|p| p.name.eq_ignore_ascii_case(n))
    }
    fn all<'a>(&'a self, n: &'a str) -> impl Iterator<Item = &'a Prop> {
        self.props
            .iter()
            .filter(move |p| p.name.eq_ignore_ascii_case(n))
    }
    fn text(&self, n: &str) -> Option<String> {
        self.get(n)
            .map(|p| unescape(&p.value))
            .filter(|t| !t.is_empty())
    }
}

/// A TEXT value (RFC 5545 §3.3.11) back to plain text.
fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match it.next() {
            Some('n') | Some('N') => out.push('\n'),
            Some(o) => out.push(o),
            None => out.push('\\'),
        }
    }
    out
}

/// Content lines, with folded lines joined.
fn unfold(text: &str) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    for l in text.split('\n') {
        let l = l.strip_suffix('\r').unwrap_or(l);
        match (
            l.strip_prefix(' ').or_else(|| l.strip_prefix('\t')),
            out.last_mut(),
        ) {
            (Some(rest), Some(prev)) => prev.push_str(rest),
            _ if l.is_empty() => {}
            _ => out.push(l.to_string()),
        }
    }
    out
}

/// `NAME;PARAM=value;PARAM="a:b":value`: quotes protect `;` and `:` inside a parameter.
fn split_line(l: &str) -> Option<Prop> {
    let (mut in_q, mut cut) = (false, None);
    for (i, c) in l.char_indices() {
        match c {
            '"' => in_q = !in_q,
            ':' if !in_q => {
                cut = Some(i);
                break;
            }
            _ => {}
        }
    }
    let cut = cut?;
    let (head, value) = (&l[..cut], &l[cut + 1..]);
    let mut parts: Vec<String> = vec![];
    let (mut cur, mut q) = (String::new(), false);
    for c in head.chars() {
        match c {
            '"' => {
                q = !q;
                cur.push(c);
            }
            ';' if !q => parts.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    parts.push(cur);
    let name = parts.remove(0).to_ascii_uppercase();
    let params = parts
        .iter()
        .filter_map(|p| p.split_once('='))
        .map(|(k, v)| (k.to_ascii_uppercase(), v.trim_matches('"').to_string()))
        .collect();
    (!name.is_empty()).then(|| Prop {
        name,
        params,
        value: value.to_string(),
    })
}

fn tree(lines: &[String]) -> Result<Comp, String> {
    let mut stack: Vec<Comp> = vec![Comp {
        name: "ROOT".into(),
        ..Default::default()
    }];
    for l in lines {
        let Some(p) = split_line(l) else { continue };
        match p.name.as_str() {
            "BEGIN" => {
                if stack.len() > 8 {
                    return Err("components nested too deeply".into());
                }
                stack.push(Comp {
                    name: p.value.to_ascii_uppercase(),
                    ..Default::default()
                });
            }
            "END" => {
                let done = stack.pop().ok_or("END without BEGIN")?;
                if stack.is_empty() {
                    return Err("END without BEGIN".into());
                }
                stack.last_mut().unwrap().kids.push(done);
            }
            _ => stack.last_mut().unwrap().props.push(p),
        }
    }
    if stack.len() != 1 {
        return Err("a component is not closed".into());
    }
    Ok(stack.pop().unwrap())
}

// ---- times ----

/// Windows time zone names, which Outlook still writes, to IANA names.
const WINDOWS_ZONES: [(&str, &str); 48] = [
    ("W. Europe Standard Time", "Europe/Berlin"),
    ("Central Europe Standard Time", "Europe/Budapest"),
    ("Romance Standard Time", "Europe/Paris"),
    ("GMT Standard Time", "Europe/London"),
    ("Greenwich Standard Time", "Atlantic/Reykjavik"),
    ("Central European Standard Time", "Europe/Warsaw"),
    ("FLE Standard Time", "Europe/Kiev"),
    ("GTB Standard Time", "Europe/Bucharest"),
    ("E. Europe Standard Time", "Europe/Chisinau"),
    ("Russian Standard Time", "Europe/Moscow"),
    ("Turkey Standard Time", "Europe/Istanbul"),
    ("Eastern Standard Time", "America/New_York"),
    ("Central Standard Time", "America/Chicago"),
    ("Mountain Standard Time", "America/Denver"),
    ("Pacific Standard Time", "America/Los_Angeles"),
    ("US Mountain Standard Time", "America/Phoenix"),
    ("Alaskan Standard Time", "America/Anchorage"),
    ("Hawaiian Standard Time", "Pacific/Honolulu"),
    ("Atlantic Standard Time", "America/Halifax"),
    ("Newfoundland Standard Time", "America/St_Johns"),
    ("Canada Central Standard Time", "America/Regina"),
    ("Central America Standard Time", "America/Guatemala"),
    ("Mexico Standard Time", "America/Mexico_City"),
    ("SA Pacific Standard Time", "America/Bogota"),
    ("E. South America Standard Time", "America/Sao_Paulo"),
    ("Argentina Standard Time", "America/Buenos_Aires"),
    ("UTC", "UTC"),
    ("India Standard Time", "Asia/Kolkata"),
    ("China Standard Time", "Asia/Shanghai"),
    ("Tokyo Standard Time", "Asia/Tokyo"),
    ("Korea Standard Time", "Asia/Seoul"),
    ("Singapore Standard Time", "Asia/Singapore"),
    ("AUS Eastern Standard Time", "Australia/Sydney"),
    ("E. Australia Standard Time", "Australia/Brisbane"),
    ("Cen. Australia Standard Time", "Australia/Adelaide"),
    ("W. Australia Standard Time", "Australia/Perth"),
    ("New Zealand Standard Time", "Pacific/Auckland"),
    ("South Africa Standard Time", "Africa/Johannesburg"),
    ("Egypt Standard Time", "Africa/Cairo"),
    ("Arabian Standard Time", "Asia/Dubai"),
    ("Israel Standard Time", "Asia/Jerusalem"),
    ("Pakistan Standard Time", "Asia/Karachi"),
    ("SE Asia Standard Time", "Asia/Bangkok"),
    ("Taipei Standard Time", "Asia/Taipei"),
    ("Arab Standard Time", "Asia/Riyadh"),
    ("Iran Standard Time", "Asia/Tehran"),
    ("Nepal Standard Time", "Asia/Kathmandu"),
    ("West Pacific Standard Time", "Pacific/Port_Moresby"),
];

/// An IANA name for a TZID: as written, through the Windows table, or from the zone's own VTIMEZONE when it is a whole-hour offset.
fn zone_name(tzid: &str, defs: &BTreeMap<String, Option<i64>>) -> Option<String> {
    let t = tzid.trim_start_matches('/');
    if crate::calendar::zone(t).is_ok() {
        return Some(t.to_string());
    }
    if let Some((_, iana)) = WINDOWS_ZONES
        .iter()
        .find(|(w, _)| w.eq_ignore_ascii_case(t))
    {
        return Some(iana.to_string());
    }
    // An unknown name with a VTIMEZONE: use its standard offset if it is a whole number of hours (Etc/GMT zones count east as negative).
    // ponytail: summer time of such a zone is lost; add a VTIMEZONE reader if these show up.
    defs.get(tzid)
        .copied()
        .flatten()
        .filter(|s| s % 3600 == 0 && s.abs() <= 12 * 3600)
        .map(|s| {
            if s == 0 {
                "UTC".to_string()
            } else {
                format!("Etc/GMT{}{}", if s > 0 { "-" } else { "+" }, s.abs() / 3600)
            }
        })
}

/// A parsed date-time property: the LocalDateTime, its zone, and whether it is all-day.
struct Dt {
    local: String,
    tz: Option<String>,
    all_day: bool,
}

fn fmt_local(digits: &str) -> Option<String> {
    let d: Vec<char> = digits.chars().collect();
    (d.len() >= 15 && d.iter().take(8).all(char::is_ascii_digit) && d[8] == 'T').then(|| {
        format!(
            "{}-{}-{}T{}:{}:{}",
            &digits[0..4],
            &digits[4..6],
            &digits[6..8],
            &digits[9..11],
            &digits[11..13],
            &digits[13..15]
        )
    })
}

fn parse_dt(p: &Prop, defs: &BTreeMap<String, Option<i64>>) -> Option<Dt> {
    let v = p.value.trim();
    if p.param("VALUE")
        .is_some_and(|x| x.eq_ignore_ascii_case("DATE"))
        || (v.len() == 8 && v.bytes().all(|b| b.is_ascii_digit()))
    {
        return (v.len() == 8).then(|| Dt {
            local: format!("{}-{}-{}T00:00:00", &v[0..4], &v[4..6], &v[6..8]),
            tz: None,
            all_day: true,
        });
    }
    if let Some(z) = v.strip_suffix('Z') {
        return Some(Dt {
            local: fmt_local(z)?,
            tz: Some("UTC".into()),
            all_day: false,
        });
    }
    let local = fmt_local(v)?;
    let tz = match p.param("TZID") {
        Some(t) => Some(zone_name(t, defs).ok_or(()).ok()?),
        None => None,
    };
    Some(Dt {
        local,
        tz,
        all_day: false,
    })
}

fn utc_of(d: &Dt) -> Option<i64> {
    local_to_utc(&d.local, d.tz.as_deref()).ok()
}

/// A length of time in seconds as an ISO 8601 duration.
fn iso_duration(secs: i64) -> String {
    if secs <= 0 {
        return "PT0S".into();
    }
    let (d, h, m, s) = (
        secs / 86_400,
        secs % 86_400 / 3600,
        secs % 3600 / 60,
        secs % 60,
    );
    let mut out = String::from("P");
    if d > 0 {
        out.push_str(&format!("{d}D"));
    }
    if h + m + s > 0 {
        out.push('T');
        for (n, u) in [(h, 'H'), (m, 'M'), (s, 'S')] {
            if n > 0 {
                out.push_str(&format!("{n}{u}"));
            }
        }
    }
    out
}

/// An instant as a LocalDateTime in `tz`.
fn local_in(secs: i64, tz: &str) -> Option<String> {
    Some(
        Timestamp::from_second(secs)
            .ok()?
            .in_tz(tz)
            .ok()?
            .datetime()
            .strftime("%Y-%m-%dT%H:%M:%S")
            .to_string(),
    )
}

// ---- pieces ----

fn rrule(value: &str, tz: Option<&str>, all_day: bool) -> Option<Value> {
    let mut o = Map::new();
    for part in value.split(';') {
        let (k, v) = part.split_once('=')?;
        let ints = |v: &str| -> Option<Vec<Value>> {
            v.split(',')
                .map(|x| x.trim().parse::<i64>().ok().map(Value::from))
                .collect()
        };
        match k.to_ascii_uppercase().as_str() {
            "FREQ" => {
                let f = v.to_ascii_lowercase();
                if ![
                    "yearly", "monthly", "weekly", "daily", "hourly", "minutely", "secondly",
                ]
                .contains(&f.as_str())
                {
                    return None;
                }
                o.insert("frequency".into(), json!(f));
            }
            "INTERVAL" => {
                o.insert("interval".into(), json!(v.parse::<u64>().ok()?));
            }
            "COUNT" => {
                o.insert("count".into(), json!(v.parse::<u64>().ok()?));
            }
            "UNTIL" => {
                let local = if all_day || v.len() == 8 {
                    format!(
                        "{}-{}-{}T00:00:00",
                        v.get(0..4)?,
                        v.get(4..6)?,
                        v.get(6..8)?
                    )
                } else if let Some(z) = v.strip_suffix('Z') {
                    let utc = fmt_local(z)?;
                    // The rule's end is in UTC; the event's own times are in its zone, so it is written in that zone.
                    match tz {
                        Some(t) if t != "UTC" => local_in(local_to_utc(&utc, None).ok()?, t)?,
                        _ => utc,
                    }
                } else {
                    fmt_local(v)?
                };
                o.insert("until".into(), json!(local));
            }
            "BYDAY" => {
                let days: Option<Vec<Value>> = v
                    .split(',')
                    .map(|d| {
                        let d = d.trim().to_ascii_lowercase();
                        let (n, day) = d.split_at(d.len().checked_sub(2)?);
                        if !["mo", "tu", "we", "th", "fr", "sa", "su"].contains(&day) {
                            return None;
                        }
                        Some(if n.is_empty() { json!({"@type": "NDay", "day": day}) } else { json!({"@type": "NDay", "day": day, "nthOfPeriod": n.parse::<i64>().ok()?}) })
                    })
                    .collect();
                o.insert("byDay".into(), Value::Array(days?));
            }
            "BYMONTH" => {
                o.insert(
                    "byMonth".into(),
                    Value::Array(ints(v)?.into_iter().map(|n| json!(n.to_string())).collect()),
                );
            }
            "BYMONTHDAY" => {
                o.insert("byMonthDay".into(), Value::Array(ints(v)?));
            }
            "BYYEARDAY" => {
                o.insert("byYearDay".into(), Value::Array(ints(v)?));
            }
            "BYWEEKNO" => {
                o.insert("byWeekNo".into(), Value::Array(ints(v)?));
            }
            "BYHOUR" => {
                o.insert("byHour".into(), Value::Array(ints(v)?));
            }
            "BYMINUTE" => {
                o.insert("byMinute".into(), Value::Array(ints(v)?));
            }
            "BYSECOND" => {
                o.insert("bySecond".into(), Value::Array(ints(v)?));
            }
            "BYSETPOS" => {
                o.insert("bySetPosition".into(), Value::Array(ints(v)?));
            }
            "WKST" => {
                o.insert("firstDayOfWeek".into(), json!(v.to_ascii_lowercase()));
            }
            _ => {}
        }
    }
    o.contains_key("frequency").then(|| {
        o.insert("@type".into(), json!("RecurrenceRule"));
        Value::Object(o)
    })
}

fn address(p: &Prop) -> Option<String> {
    let a = p
        .value
        .trim()
        .trim_start_matches("mailto:")
        .trim_start_matches("MAILTO:")
        .trim()
        .to_lowercase();
    (a.contains('@') && !a.contains(char::is_whitespace)).then_some(a)
}

fn participant_id(addr: &str) -> String {
    format!(
        "p{}",
        crate::store::hash(&[addr])[..4]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    )
}

fn participants(c: &Comp) -> Map<String, Value> {
    let mut out: Map<String, Value> = Map::new();
    let mut add = |p: &Prop, owner: bool| {
        let Some(addr) = address(p) else { return };
        let id = participant_id(&addr);
        let o = out.entry(id).or_insert_with(|| json!({"@type": "Participant", "email": addr, "calendarAddress": format!("mailto:{addr}"), "sendTo": {"imip": format!("mailto:{addr}")}, "roles": {}}));
        let o = o.as_object_mut().unwrap();
        if let Some(cn) = p.param("CN").filter(|n| !n.is_empty()) {
            o.insert("name".into(), json!(cn));
        }
        let roles = o.get_mut("roles").and_then(Value::as_object_mut).unwrap();
        if owner {
            roles.insert("owner".into(), json!(true));
            return;
        }
        roles.insert("attendee".into(), json!(true));
        match p.param("ROLE").map(str::to_ascii_uppercase).as_deref() {
            Some("CHAIR") => {
                roles.insert("chair".into(), json!(true));
            }
            Some("OPT-PARTICIPANT") => {
                roles.insert("optional".into(), json!(true));
            }
            Some("NON-PARTICIPANT") => {
                roles.insert("informational".into(), json!(true));
            }
            _ => {}
        }
        if let Some(s) = p
            .param("PARTSTAT")
            .map(str::to_ascii_lowercase)
            .filter(|s| {
                [
                    "needs-action",
                    "accepted",
                    "declined",
                    "tentative",
                    "delegated",
                ]
                .contains(&s.as_str())
            })
        {
            o.insert("participationStatus".into(), json!(s));
        }
        if p.param("RSVP")
            .is_some_and(|r| r.eq_ignore_ascii_case("TRUE"))
        {
            o.insert("expectReply".into(), json!(true));
        }
        match p.param("CUTYPE").map(str::to_ascii_uppercase).as_deref() {
            Some("GROUP") => {
                o.insert("kind".into(), json!("group"));
            }
            Some("RESOURCE") => {
                o.insert("kind".into(), json!("resource"));
            }
            Some("ROOM") => {
                o.insert("kind".into(), json!("location"));
            }
            _ => {}
        }
    };
    if let Some(o) = c.get("ORGANIZER") {
        add(o, true);
    }
    for a in c.all("ATTENDEE").take(MAX_ATTENDEES) {
        add(a, false);
    }
    out
}

fn alerts(c: &Comp) -> Map<String, Value> {
    let mut out = Map::new();
    for (i, a) in c
        .kids
        .iter()
        .filter(|k| k.name == "VALARM")
        .enumerate()
        .take(20)
    {
        let Some(t) = a.get("TRIGGER") else { continue };
        let action = match a
            .get("ACTION")
            .map(|p| p.value.to_ascii_uppercase())
            .as_deref()
        {
            Some("EMAIL") => "email",
            _ => "display",
        };
        let trigger = if t
            .param("VALUE")
            .is_some_and(|v| v.eq_ignore_ascii_case("DATE-TIME"))
        {
            let Some(w) = t.value.trim().strip_suffix('Z').and_then(fmt_local) else {
                continue;
            };
            json!({"@type": "AbsoluteTrigger", "when": format!("{w}Z")})
        } else {
            let v = t.value.trim();
            let (neg, rest) = match v.strip_prefix('-') {
                Some(r) => (true, r),
                None => (false, v.trim_start_matches('+')),
            };
            if duration_secs(rest).is_none() {
                continue;
            }
            let rel = if t
                .param("RELATED")
                .is_some_and(|r| r.eq_ignore_ascii_case("END"))
            {
                "end"
            } else {
                "start"
            };
            json!({"@type": "OffsetTrigger", "offset": format!("{}{rest}", if neg { "-" } else { "" }), "relativeTo": rel})
        };
        out.insert(
            format!("a{}", i + 1),
            json!({"@type": "Alert", "trigger": trigger, "action": action}),
        );
    }
    out
}

/// One VEVENT as a JSCalendar object (a series' rule included, its overrides not).
fn to_js(c: &Comp, defs: &BTreeMap<String, Option<i64>>) -> Result<Map<String, Value>, String> {
    let mut ev = Map::new();
    ev.insert("@type".into(), json!("Event"));
    ev.insert(
        "uid".into(),
        json!(c.text("UID").ok_or("an event without UID")?),
    );
    ev.insert(
        "sequence".into(),
        json!(
            c.get("SEQUENCE")
                .and_then(|p| p.value.trim().parse::<u64>().ok())
                .unwrap_or(0)
        ),
    );
    let start = c.get("DTSTART").and_then(|p| parse_dt(p, defs));
    if let Some(s) = &start {
        ev.insert("start".into(), json!(s.local));
        if let Some(z) = &s.tz {
            ev.insert("timeZone".into(), json!(z));
        }
        if s.all_day {
            ev.insert("showWithoutTime".into(), json!(true));
        }
        let secs = match (
            c.get("DURATION"),
            c.get("DTEND").and_then(|p| parse_dt(p, defs)),
        ) {
            (Some(d), _) => duration_secs(d.value.trim()),
            (None, Some(e)) => match (utc_of(s), utc_of(&e)) {
                (Some(a), Some(b)) if b >= a => Some(b - a),
                _ => None,
            },
            // An all-day event with no end lasts a day; a timed one with no end is a moment (RFC 5545 §3.6.1).
            (None, None) => Some(if s.all_day { 86_400 } else { 0 }),
        };
        ev.insert("duration".into(), json!(iso_duration(secs.unwrap_or(0))));
        if let Some(r) = c
            .get("RRULE")
            .and_then(|p| rrule(&p.value, s.tz.as_deref(), s.all_day))
        {
            ev.insert("recurrenceRule".into(), r.clone());
            ev.insert("recurrenceRules".into(), json!([r]));
        }
    }
    for (k, prop) in [("title", "SUMMARY"), ("description", "DESCRIPTION")] {
        if let Some(t) = c.text(prop) {
            ev.insert(k.into(), json!(t));
        }
    }
    if let Some(l) = c.text("LOCATION") {
        ev.insert(
            "locations".into(),
            json!({"l1": {"@type": "Location", "name": l}}),
        );
    }
    match c
        .get("STATUS")
        .map(|p| p.value.to_ascii_uppercase())
        .as_deref()
    {
        Some("CONFIRMED") => ev.insert("status".into(), json!("confirmed")),
        Some("TENTATIVE") => ev.insert("status".into(), json!("tentative")),
        Some("CANCELLED") => ev.insert("status".into(), json!("cancelled")),
        _ => None,
    };
    match c
        .get("TRANSP")
        .map(|p| p.value.to_ascii_uppercase())
        .as_deref()
    {
        Some("TRANSPARENT") => ev.insert("freeBusyStatus".into(), json!("free")),
        Some("OPAQUE") => ev.insert("freeBusyStatus".into(), json!("busy")),
        _ => None,
    };
    match c
        .get("CLASS")
        .map(|p| p.value.to_ascii_uppercase())
        .as_deref()
    {
        Some("PUBLIC") => ev.insert("privacy".into(), json!("public")),
        Some("PRIVATE") => ev.insert("privacy".into(), json!("private")),
        Some("CONFIDENTIAL") => ev.insert("privacy".into(), json!("secret")),
        _ => None,
    };
    let people = participants(c);
    if !people.is_empty() {
        ev.insert("participants".into(), Value::Object(people));
    }
    let al = alerts(c);
    if !al.is_empty() {
        ev.insert("alerts".into(), Value::Object(al));
    }
    if let Some(u) = c
        .get("URL")
        .map(|p| p.value.trim().to_string())
        .filter(|u| u.starts_with("http://") || u.starts_with("https://"))
    {
        ev.insert("links".into(), json!({"u1": {"@type": "Link", "href": u}}));
    }
    Ok(ev)
}

/// Parse an iCalendar object. A series and its changed occurrences come back as one event, with the occurrences as `recurrenceOverrides`.
pub fn parse(text: &str) -> Result<Calendar, String> {
    if text.len() > MAX_TEXT {
        return Err("the calendar is too large".into());
    }
    let root = tree(&unfold(text))?;
    let cal = root
        .kids
        .iter()
        .find(|k| k.name == "VCALENDAR")
        .ok_or("not an iCalendar object")?;
    let method = cal
        .get("METHOD")
        .map(|p| p.value.trim().to_ascii_uppercase());
    // Time zones that are defined in the message: their standard offset, for names that are not IANA names.
    let mut defs: BTreeMap<String, Option<i64>> = BTreeMap::new();
    for z in cal.kids.iter().filter(|k| k.name == "VTIMEZONE") {
        let Some(id) = z.text("TZID") else { continue };
        let off = z
            .kids
            .iter()
            .find(|k| k.name == "STANDARD")
            .and_then(|s| s.get("TZOFFSETTO"))
            .and_then(|p| {
                let v = p.value.trim();
                let sign = if v.starts_with('-') { -1 } else { 1 };
                let d = v.trim_start_matches(['+', '-']);
                Some(
                    sign * (d.get(0..2)?.parse::<i64>().ok()? * 3600
                        + d.get(2..4)?.parse::<i64>().ok()? * 60),
                )
            });
        defs.insert(id, off);
    }
    let vevents: Vec<&Comp> = cal
        .kids
        .iter()
        .filter(|k| k.name == "VEVENT")
        .take(MAX_EVENTS)
        .collect();
    let mut out: Vec<Parsed> = vec![];
    let mut order: Vec<String> = vec![];
    let mut by_uid: BTreeMap<String, (Option<&Comp>, Vec<&Comp>)> = BTreeMap::new();
    for v in &vevents {
        let Some(uid) = v.text("UID") else { continue };
        if !by_uid.contains_key(&uid) {
            order.push(uid.clone());
        }
        let e = by_uid.entry(uid).or_default();
        if v.get("RECURRENCE-ID").is_some() {
            e.1.push(v)
        } else {
            e.0 = Some(v)
        }
    }
    for uid in order {
        let (master, instances) = &by_uid[&uid];
        let stamp = |c: &Comp| {
            c.get("DTSTAMP")
                .and_then(|p| parse_dt(p, &defs))
                .and_then(|d| utc_of(&d))
        };
        match master {
            Some(m) => {
                let mut ev = to_js(m, &defs)?;
                let tz = ev.get("timeZone").and_then(Value::as_str).map(String::from);
                let mut overrides = Map::new();
                // Excluded occurrences, then the occurrences that were changed.
                for p in m.all("EXDATE") {
                    for v in p.value.split(',') {
                        let one = Prop {
                            name: "EXDATE".into(),
                            params: p.params.clone(),
                            value: v.trim().to_string(),
                        };
                        if let Some(d) = parse_dt(&one, &defs) {
                            overrides.insert(d.local, json!({"excluded": true}));
                        }
                    }
                }
                for i in instances {
                    let Some(key) = i.get("RECURRENCE-ID").and_then(|p| parse_dt(p, &defs)) else {
                        continue;
                    };
                    let mut inst = to_js(i, &defs)?;
                    for k in ["@type", "uid", "recurrenceRule", "recurrenceRules"] {
                        inst.remove(k);
                    }
                    // Only what differs from the series is kept in the override.
                    let patch: Map<String, Value> = inst
                        .into_iter()
                        .filter(|(k, v)| {
                            ev.get(k) != Some(v)
                                && !(k == "timeZone"
                                    && Some(v.as_str().unwrap_or("")) == tz.as_deref())
                        })
                        .collect();
                    overrides.insert(key.local, Value::Object(patch));
                }
                if !overrides.is_empty() {
                    ev.insert("recurrenceOverrides".into(), Value::Object(overrides));
                }
                out.push(Parsed {
                    stamp: stamp(m),
                    comment: m.text("COMMENT"),
                    recurrence_id: None,
                    event: ev,
                });
            }
            // A message about one occurrence of a series this message does not contain.
            None => {
                for i in instances {
                    let mut ev = to_js(i, &defs)?;
                    let rid = i.get("RECURRENCE-ID").and_then(|p| parse_dt(p, &defs));
                    if let Some(r) = &rid {
                        ev.insert("recurrenceId".into(), json!(r.local));
                        if let Some(z) = &r.tz {
                            ev.insert("recurrenceIdTimeZone".into(), json!(z));
                        }
                    }
                    out.push(Parsed {
                        stamp: stamp(i),
                        comment: i.text("COMMENT"),
                        recurrence_id: rid.map(|r| r.local),
                        event: ev,
                    });
                }
            }
        }
    }
    Ok(Calendar {
        method,
        events: out,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(ics: &str) -> Parsed {
        let c = parse(ics).unwrap();
        assert_eq!(c.events.len(), 1, "{c:?}");
        c.events.into_iter().next().unwrap()
    }

    /// What Google Calendar sends for an invitation (shortened).
    const GOOGLE: &str = "BEGIN:VCALENDAR\r\nPRODID:-//Google Inc//Google Calendar 70.9054//EN\r\nVERSION:2.0\r\nCALSCALE:GREGORIAN\r\nMETHOD:REQUEST\r\nBEGIN:VEVENT\r\nDTSTART:20260310T140000Z\r\nDTEND:20260310T150000Z\r\nDTSTAMP:20260301T120000Z\r\nORGANIZER;CN=Ann Lee:mailto:ann@example.org\r\nUID:abc123@google.com\r\nATTENDEE;CUTYPE=INDIVIDUAL;ROLE=REQ-PARTICIPANT;PARTSTAT=NEEDS-ACTION;RSVP=TRUE;CN=bob@example.com;X-NUM-GUESTS=0:mailto:bob@example.com\r\nATTENDEE;CUTYPE=INDIVIDUAL;ROLE=REQ-PARTICIPANT;PARTSTAT=ACCEPTED;CN=Ann Lee;X-NUM-GUESTS=0:mailto:ann@example.org\r\nCREATED:20260301T115900Z\r\nDESCRIPTION:Let's talk about the roadmap.\\nBring ideas\\, please.\r\nLAST-MODIFIED:20260301T115900Z\r\nLOCATION:Meet\\, room 4\r\nSEQUENCE:0\r\nSTATUS:CONFIRMED\r\nSUMMARY:Roadmap review\r\nTRANSP:OPAQUE\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";

    #[test]
    fn a_google_invitation_is_read_with_people_times_and_text() {
        let c = parse(GOOGLE).unwrap();
        assert_eq!(c.method.as_deref(), Some("REQUEST"));
        let p = &c.events[0];
        let e = &p.event;
        assert_eq!(
            (
                e["uid"].clone(),
                e["title"].clone(),
                e["start"].clone(),
                e["timeZone"].clone(),
                e["duration"].clone(),
                e["status"].clone(),
                e["sequence"].clone()
            ),
            (
                json!("abc123@google.com"),
                json!("Roadmap review"),
                json!("2026-03-10T14:00:00"),
                json!("UTC"),
                json!("PT1H"),
                json!("confirmed"),
                json!(0)
            )
        );
        assert_eq!(
            (
                e["description"].clone(),
                e["locations"]["l1"]["name"].clone(),
                e["freeBusyStatus"].clone()
            ),
            (
                json!("Let's talk about the roadmap.\nBring ideas, please."),
                json!("Meet, room 4"),
                json!("busy")
            )
        );
        let parts = e["participants"].as_object().unwrap();
        assert_eq!(parts.len(), 2); // the organizer is also an attendee: one person
        let ann = parts
            .values()
            .find(|x| x["email"] == "ann@example.org")
            .unwrap();
        let bob = parts
            .values()
            .find(|x| x["email"] == "bob@example.com")
            .unwrap();
        assert_eq!(
            (
                ann["roles"]["owner"].clone(),
                ann["name"].clone(),
                ann["participationStatus"].clone()
            ),
            (json!(true), json!("Ann Lee"), json!("accepted"))
        );
        assert_eq!(
            (
                bob["participationStatus"].clone(),
                bob["expectReply"].clone(),
                bob["roles"]["attendee"].clone(),
                bob["sendTo"]["imip"].clone()
            ),
            (
                json!("needs-action"),
                json!(true),
                json!(true),
                json!("mailto:bob@example.com")
            )
        );
        assert_eq!(
            p.stamp,
            Some(local_to_utc("2026-03-01T12:00:00", None).unwrap())
        );
    }

    #[test]
    fn an_outlook_invitation_with_a_windows_zone_and_its_own_timezone_definition() {
        let ics = "BEGIN:VCALENDAR\r\nMETHOD:REQUEST\r\nPRODID:Microsoft Exchange Server 2010\r\nVERSION:2.0\r\nBEGIN:VTIMEZONE\r\nTZID:W. Europe Standard Time\r\nBEGIN:STANDARD\r\nDTSTART:16010101T030000\r\nTZOFFSETFROM:+0200\r\nTZOFFSETTO:+0100\r\nRRULE:FREQ=YEARLY;INTERVAL=1;BYDAY=-1SU;BYMONTH=10\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\nBEGIN:VTIMEZONE\r\nTZID:Customized Time Zone\r\nBEGIN:STANDARD\r\nDTSTART:16010101T000000\r\nTZOFFSETFROM:-0300\r\nTZOFFSETTO:-0300\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\nBEGIN:VEVENT\r\nORGANIZER;CN=\"Lee, Ann\":MAILTO:Ann@Example.org\r\nATTENDEE;ROLE=REQ-PARTICIPANT;PARTSTAT=NEEDS-ACTION;RSVP=TRUE;CN=\"Bob\":MAILTO:bob@example.com\r\nDESCRIPTION;LANGUAGE=en-US:Agenda\\n\r\nSUMMARY;LANGUAGE=en-US:Budget\r\nDTSTART;TZID=W. Europe Standard Time:20260312T100000\r\nDTEND;TZID=W. Europe Standard Time:20260312T113000\r\nUID:040000008200E00074C5B7101A82E00800000000\r\nCLASS:PUBLIC\r\nPRIORITY:5\r\nDTSTAMP:20260301T080000Z\r\nTRANSP:OPAQUE\r\nSTATUS:CONFIRMED\r\nSEQUENCE:0\r\nLOCATION;LANGUAGE=en-US:Room 5\r\nBEGIN:VALARM\r\nTRIGGER:-PT15M\r\nACTION:DISPLAY\r\nDESCRIPTION:Reminder\r\nEND:VALARM\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let e = one(ics).event;
        assert_eq!(
            (
                e["start"].clone(),
                e["timeZone"].clone(),
                e["duration"].clone(),
                e["privacy"].clone()
            ),
            (
                json!("2026-03-12T10:00:00"),
                json!("Europe/Berlin"),
                json!("PT1H30M"),
                json!("public")
            )
        );
        assert_eq!(
            e["participants"]
                .as_object()
                .unwrap()
                .values()
                .find(|p| p["roles"]["owner"] == true)
                .unwrap()["name"],
            "Lee, Ann"
        );
        assert_eq!(
            e["participants"]
                .as_object()
                .unwrap()
                .values()
                .map(|p| p["email"].as_str().unwrap())
                .collect::<std::collections::BTreeSet<_>>(),
            ["ann@example.org", "bob@example.com"].into_iter().collect()
        );
        assert_eq!(
            (
                e["alerts"]["a1"]["trigger"]["offset"].clone(),
                e["alerts"]["a1"]["trigger"]["relativeTo"].clone(),
                e["alerts"]["a1"]["action"].clone()
            ),
            (json!("-PT15M"), json!("start"), json!("display"))
        );
        // a zone nobody knows but the message defines, with a whole-hour offset, is kept as that offset; one with no definition is floating
        let custom = ics.replace("TZID=W. Europe Standard Time", "TZID=Customized Time Zone");
        assert_eq!(one(&custom).event["timeZone"], "Etc/GMT+3");
        let unknown = ics.replace("TZID=W. Europe Standard Time", "TZID=Nowhere Standard Time");
        assert!(one(&unknown).event.get("timeZone").is_none());
    }

    #[test]
    fn all_day_events_series_exceptions_and_changed_occurrences() {
        let all_day = one("BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:d1\r\nDTSTART;VALUE=DATE:20260302\r\nDTEND;VALUE=DATE:20260304\r\nSUMMARY:Trip\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n").event;
        assert_eq!(
            (
                all_day["start"].clone(),
                all_day["showWithoutTime"].clone(),
                all_day["duration"].clone()
            ),
            (json!("2026-03-02T00:00:00"), json!(true), json!("P2D"))
        );
        let no_end = one("BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:d2\r\nDTSTART;VALUE=DATE:20260302\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n").event;
        assert_eq!(no_end["duration"], "P1D");

        let series = "BEGIN:VCALENDAR\r\nMETHOD:REQUEST\r\nBEGIN:VEVENT\r\nUID:s1\r\nDTSTAMP:20260301T000000Z\r\nDTSTART;TZID=Europe/Berlin:20260302T090000\r\nDURATION:PT15M\r\nRRULE:FREQ=WEEKLY;INTERVAL=2;BYDAY=MO,-1FR;UNTIL=20260430T070000Z;WKST=MO;BYMONTH=3,4\r\nEXDATE;TZID=Europe/Berlin:20260316T090000\r\nSUMMARY:Standup\r\nSEQUENCE:1\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nUID:s1\r\nDTSTAMP:20260301T000000Z\r\nRECURRENCE-ID;TZID=Europe/Berlin:20260309T090000\r\nDTSTART;TZID=Europe/Berlin:20260309T100000\r\nDURATION:PT15M\r\nSUMMARY:Standup (moved)\r\nSEQUENCE:1\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let e = one(series).event;
        let r = &e["recurrenceRule"];
        assert_eq!(
            (
                r["frequency"].clone(),
                r["interval"].clone(),
                r["until"].clone(),
                r["firstDayOfWeek"].clone(),
                r["byMonth"].clone()
            ),
            (
                json!("weekly"),
                json!(2),
                json!("2026-04-30T09:00:00"),
                json!("mo"),
                json!(["3", "4"])
            )
        ); // until: 07:00Z is 09:00 in Berlin
        assert_eq!(
            (
                r["byDay"][0]["day"].clone(),
                r["byDay"][1]["day"].clone(),
                r["byDay"][1]["nthOfPeriod"].clone()
            ),
            (json!("mo"), json!("fr"), json!(-1))
        );
        assert_eq!(e["recurrenceRules"][0], *r);
        let ov = &e["recurrenceOverrides"];
        assert_eq!(ov["2026-03-16T09:00:00"], json!({"excluded": true}));
        assert_eq!(
            (
                ov["2026-03-09T09:00:00"]["title"].clone(),
                ov["2026-03-09T09:00:00"]["start"].clone()
            ),
            (json!("Standup (moved)"), json!("2026-03-09T10:00:00"))
        );
        // only what differs from the series is kept: the duration and the sequence are the same, so they are not repeated
        assert_eq!(
            ov["2026-03-09T09:00:00"]
                .as_object()
                .unwrap()
                .keys()
                .cloned()
                .collect::<Vec<_>>(),
            ["start", "title"]
        );
    }

    #[test]
    fn replies_cancellations_and_single_occurrences() {
        let reply = "BEGIN:VCALENDAR\r\nMETHOD:REPLY\r\nBEGIN:VEVENT\r\nUID:u9\r\nDTSTAMP:20260302T101010Z\r\nSEQUENCE:2\r\nORGANIZER:mailto:ann@example.org\r\nATTENDEE;PARTSTAT=DECLINED;CN=Bob:mailto:bob@example.com\r\nCOMMENT:Sorry\\, clash\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let c = parse(reply).unwrap();
        assert_eq!(
            (c.method.as_deref(), c.events[0].comment.as_deref()),
            (Some("REPLY"), Some("Sorry, clash"))
        );
        let bob = c.events[0].event["participants"]
            .as_object()
            .unwrap()
            .values()
            .find(|p| p["email"] == "bob@example.com")
            .unwrap()
            .clone();
        assert_eq!(bob["participationStatus"], "declined");
        assert!(c.events[0].event.get("start").is_none()); // a reply need not say when

        let cancel = one(
            "BEGIN:VCALENDAR\r\nMETHOD:CANCEL\r\nBEGIN:VEVENT\r\nUID:u9\r\nSEQUENCE:3\r\nSTATUS:CANCELLED\r\nDTSTART:20260310T140000Z\r\nORGANIZER:mailto:ann@example.org\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
        );
        assert_eq!(
            (
                cancel.event["status"].clone(),
                cancel.event["sequence"].clone()
            ),
            (json!("cancelled"), json!(3))
        );
        // a message about one occurrence only
        let c = parse("BEGIN:VCALENDAR\r\nMETHOD:CANCEL\r\nBEGIN:VEVENT\r\nUID:u9\r\nRECURRENCE-ID;TZID=Europe/Berlin:20260309T090000\r\nDTSTART;TZID=Europe/Berlin:20260309T090000\r\nSTATUS:CANCELLED\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n").unwrap();
        assert_eq!(
            (
                c.events[0].recurrence_id.clone(),
                c.events[0].event["recurrenceIdTimeZone"].clone()
            ),
            (
                Some("2026-03-09T09:00:00".to_string()),
                json!("Europe/Berlin")
            )
        );
    }

    #[test]
    fn what_this_server_writes_it_reads_back() {
        let ev = json!({"uid": "urn:uuid:m1", "title": "Planning; Q2, kickoff", "description": "Line one\nLine two, with a comma", "start": "2026-03-01T10:00:00", "timeZone": "Europe/Berlin", "duration": "PT1H30M",
            "sequence": 2, "status": "confirmed", "freeBusyStatus": "busy", "privacy": "private", "locations": {"l": {"name": "Room 4, Building A"}},
            "participants": {"o": {"name": "Ann Lee", "email": "ann@example.com", "roles": {"owner": true}, "participationStatus": "accepted"}, "b": {"name": "Bob, Jr.", "email": "bob@example.org", "participationStatus": "tentative"}}});
        let ics = crate::itip::build("REQUEST", ev.as_object().unwrap(), None, 1_772_000_000);
        let back = one(&ics);
        let e = &back.event;
        // a single zoned event travels as UTC: the same instant, in UTC
        assert_eq!(
            (
                e["uid"].clone(),
                e["title"].clone(),
                e["description"].clone(),
                e["start"].clone(),
                e["timeZone"].clone(),
                e["duration"].clone(),
                e["sequence"].clone()
            ),
            (
                json!("urn:uuid:m1"),
                json!("Planning; Q2, kickoff"),
                json!("Line one\nLine two, with a comma"),
                json!("2026-03-01T09:00:00"),
                json!("UTC"),
                json!("PT1H30M"),
                json!(2)
            )
        );
        assert_eq!(
            (
                e["locations"]["l1"]["name"].clone(),
                e["status"].clone(),
                e["privacy"].clone(),
                e["freeBusyStatus"].clone()
            ),
            (
                json!("Room 4, Building A"),
                json!("confirmed"),
                json!("private"),
                json!("busy")
            )
        );
        let people = e["participants"].as_object().unwrap();
        assert_eq!(people.len(), 2);
        assert_eq!(
            people
                .values()
                .find(|p| p["email"] == "bob@example.org")
                .unwrap()["participationStatus"],
            "tentative"
        );
        assert_eq!(
            people
                .values()
                .find(|p| p["email"] == "ann@example.com")
                .unwrap()["roles"]["owner"],
            true
        );
        // a series keeps its zone and its rule
        let series = json!({"uid": "s", "start": "2026-03-02T09:00:00", "timeZone": "Europe/Berlin", "duration": "PT15M", "recurrenceRule": {"frequency": "weekly", "byDay": [{"day": "mo"}], "until": "2026-04-30T09:00:00"},
            "recurrenceOverrides": {"2026-03-16T09:00:00": {"excluded": true}}});
        let e = one(&crate::itip::build(
            "REQUEST",
            series.as_object().unwrap(),
            None,
            1_772_000_000,
        ))
        .event;
        assert_eq!(
            (
                e["start"].clone(),
                e["timeZone"].clone(),
                e["recurrenceRule"]["until"].clone(),
                e["recurrenceOverrides"]["2026-03-16T09:00:00"]["excluded"].clone()
            ),
            (
                json!("2026-03-02T09:00:00"),
                json!("Europe/Berlin"),
                json!("2026-04-30T09:00:00"),
                json!(true)
            )
        );
    }

    #[test]
    fn broken_and_hostile_input_is_refused_or_skipped_never_trusted() {
        for bad in [
            "",
            "hello",
            "BEGIN:VEVENT\r\nUID:x\r\nEND:VEVENT\r\n",
            "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:x\r\nEND:VCALENDAR\r\n",
            "BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\nEND:VCALENDAR\r\n",
        ] {
            assert!(
                parse(bad).is_err() || parse(bad).unwrap().events.is_empty(),
                "{bad:?}"
            );
        }
        // an event without a UID is skipped; a bad rule or date is dropped, the rest of the event stays
        let c = parse("BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nSUMMARY:no uid\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nUID:ok\r\nDTSTART:20260310T140000Z\r\nDTEND:20260309T140000Z\r\nRRULE:FREQ=SOMETIMES\r\nSUMMARY:Odd\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n").unwrap();
        assert_eq!(c.events.len(), 1);
        let e = &c.events[0].event;
        assert!(
            e.get("recurrenceRule").is_none() && e["duration"] == "PT0S" && e["title"] == "Odd"
        ); // an end before the start is no length
        // size and structure limits
        assert!(parse(&"X".repeat(MAX_TEXT + 1)).is_err());
        let deep = format!(
            "{}{}",
            "BEGIN:VCALENDAR\r\n".repeat(20),
            "END:VCALENDAR\r\n".repeat(20)
        );
        assert!(parse(&deep).is_err());
        let many: String = (0..500)
            .map(|i| {
                format!("BEGIN:VEVENT\r\nUID:u{i}\r\nDTSTART:20260310T140000Z\r\nEND:VEVENT\r\n")
            })
            .collect();
        assert_eq!(
            parse(&format!("BEGIN:VCALENDAR\r\n{many}END:VCALENDAR\r\n"))
                .unwrap()
                .events
                .len(),
            MAX_EVENTS
        );
        let guests: String = (0..500)
            .map(|i| format!("ATTENDEE:mailto:g{i}@example.org\r\n"))
            .collect();
        let c = parse(&format!(
            "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:big\r\n{guests}END:VEVENT\r\nEND:VCALENDAR\r\n"
        ))
        .unwrap();
        assert_eq!(
            c.events[0].event["participants"].as_object().unwrap().len(),
            MAX_ATTENDEES
        );
        // folded lines, LF-only line ends and quoted parameters with colons all parse
        let folded = one("BEGIN:VCALENDAR\nBEGIN:VEVENT\nUID:f1\nSUMMARY:A very long title that\n  continues here\nATTENDEE;CN=\"Doe: John; Jr.\":mailto:john@example.org\nEND:VEVENT\nEND:VCALENDAR\n").event;
        assert_eq!(folded["title"], "A very long title that continues here");
        assert_eq!(
            folded["participants"]
                .as_object()
                .unwrap()
                .values()
                .next()
                .unwrap()["name"],
            "Doe: John; Jr."
        );
        // links other than http(s) are not kept
        let l = one("BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:l1\r\nURL:javascript:alert(1)\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n").event;
        assert!(l.get("links").is_none());
    }
}
