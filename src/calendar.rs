//! JMAP Calendars (draft-ietf-jmap-calendars): Calendar, CalendarEvent (events and tasks as JSCalendar), and the small objects Bulwark expects around them.
//! Written to what Bulwark's client calls. Recurring events are stored as sent and NOT expanded here: the server answers Bulwark's probe for
//! "synthetic ids" with an error, which makes Bulwark expand recurrences itself.
use crate::{
    jmap_mail::{M, MErr, bad, id, parse_id, rfc3339},
    store::{Kind, Result as StoreResult, Store, TY_CALENDAR, TY_CALEVENT, TY_CALNOTE, Txn, now},
};
use jiff::{civil::DateTime, tz::TimeZone};
use rusqlite::{Connection, OptionalExtension, params, params_from_iter, types::Value as Sql};
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;

pub const CAPABILITY: &str = "urn:ietf:params:jmap:calendars";
const MAX_EVENT: usize = 1 << 20;
const MAX_CALENDARS: i64 = 100;
const MAX_OBJECTS: usize = 500;
const MAX_QUERY: usize = 5000;
const DEFAULT_CALENDAR: &str = "Calendar";
/// Properties that describe the whole series; an occurrence override may not carry them.
const SERIES_ONLY: [&str; 6] = [
    "uid",
    "recurrenceRule",
    "recurrenceRules",
    "excludedRecurrenceRule",
    "excludedRecurrenceRules",
    "recurrenceOverrides",
];
const SERVER_OWNED: [&str; 9] = [
    "id",
    "uid",
    "calendarIds",
    "created",
    "updated",
    "utcStart",
    "utcEnd",
    "baseEventId",
    "isOrigin",
];
/// The client's own bookkeeping, which it should have removed but which is harmless to drop.
const CLIENT_ONLY: [&str; 6] = [
    "originalId",
    "accountId",
    "accountName",
    "isShared",
    "localAccountId",
    "originalCalendarIds",
];

pub fn capability() -> Value {
    json!({"maxCalendarsPerEvent": null, "mayCreateCalendar": true, "minDateTime": "0001-01-01T00:00:00Z", "maxDateTime": "4000-01-01T00:00:00Z", "maxParticipantsPerEvent": null})
}

fn invalid(props: &[&str], why: &str) -> Value {
    json!({"type": "invalidProperties", "properties": props, "description": why})
}

fn nul(m: Map<String, Value>) -> Value {
    if m.is_empty() {
        Value::Null
    } else {
        Value::Object(m)
    }
}

// ---- time ----

pub(crate) fn zone(name: &str) -> Result<TimeZone, String> {
    TimeZone::get(name).map_err(|_| format!("invalid timeZone {name}"))
}

/// A JSCalendar LocalDateTime ("2026-03-01T10:00:00", no offset) as seconds since the epoch in `tz` (UTC when None).
/// A time that does not exist (the spring-forward gap) moves to the next valid one; an ambiguous one takes the earlier.
pub(crate) fn local_to_utc(local: &str, tz: Option<&str>) -> Result<i64, String> {
    // A LocalDateTime always has the T and a time; the parser alone would take a bare date or a space as well.
    let dt: DateTime = local
        .parse()
        .ok()
        .filter(|_| local.contains('T'))
        .ok_or_else(|| format!("{local} is not a local date-time"))?;
    let z = zone(tz.unwrap_or("UTC"))?;
    Ok(dt
        .to_zoned_datetime(z)
        .map_err(|e| e.to_string())?
        .timestamp()
        .as_second())
}

/// An ISO 8601 duration made of weeks, days, hours, minutes and seconds ("P1DT2H30M") in seconds.
pub(crate) fn duration_secs(s: &str) -> Option<i64> {
    let rest = s.strip_prefix('P')?;
    let (date, time) = match rest.split_once('T') {
        Some((d, t)) => (d, Some(t)),
        None => (rest, None),
    };
    if rest.is_empty() || time == Some("") {
        return None;
    }
    let mut total = 0i64;
    for (part, units) in [
        (date, [('W', 604_800), ('D', 86_400)].as_slice()),
        (
            time.unwrap_or(""),
            [('H', 3600), ('M', 60), ('S', 1)].as_slice(),
        ),
    ] {
        let mut digits = String::new();
        let mut last = usize::MAX;
        for ch in part.chars() {
            if ch.is_ascii_digit() {
                digits.push(ch);
            } else {
                let at = units.iter().position(|(u, _)| *u == ch)?;
                if digits.is_empty() || (last != usize::MAX && at <= last) {
                    return None;
                }
                total = total.checked_add(digits.parse::<i64>().ok()?.checked_mul(units[at].1)?)?;
                digits.clear();
                last = at;
            }
        }
        if !digits.is_empty() {
            return None;
        }
    }
    Some(total)
}

/// (utcStart, utcEnd, recurring, until) of an event. Floating events (no timeZone) are read as UTC.
// ponytail: floating and all-day events are placed in UTC, so a range query can be off by the viewer's offset at the edges.
pub(crate) fn timing(
    m: &Map<String, Value>,
) -> Result<(Option<i64>, Option<i64>, bool, Option<i64>), String> {
    let tz = m.get("timeZone").and_then(Value::as_str);
    let start = match m.get("start").and_then(Value::as_str) {
        Some(s) => Some(local_to_utc(s, tz)?),
        None => None,
    };
    let dur = match m.get("duration").and_then(Value::as_str) {
        Some(d) => duration_secs(d).ok_or_else(|| format!("{d} is not a duration"))?,
        None => 0,
    };
    let rules: Vec<&Value> = m
        .get("recurrenceRule")
        .into_iter()
        .chain(
            m.get("recurrenceRules")
                .and_then(Value::as_array)
                .into_iter()
                .flatten(),
        )
        .collect();
    let until = rules
        .iter()
        .map(|r| {
            r.get("until").and_then(Value::as_str).map(|u| {
                local_to_utc(
                    u.trim_end_matches('Z'),
                    if u.ends_with('Z') { None } else { tz },
                )
            })
        })
        .collect::<Option<Vec<_>>>()
        .and_then(|v| v.into_iter().collect::<Result<Vec<_>, _>>().ok())
        .and_then(|v| v.into_iter().max());
    Ok((start, start.map(|s| s + dur), !rules.is_empty(), until))
}

// ---- calendars ----

struct Calendar {
    id: u64,
    name: String,
    description: Option<String>,
    color: Option<String>,
    sort: i64,
    visible: bool,
    default: bool,
    availability: String,
    tz: Option<String>,
    alerts_time: Option<Value>,
    alerts_notime: Option<Value>,
}

impl Calendar {
    fn json(&self) -> Value {
        json!({"id": id('c', self.id), "name": self.name, "description": self.description, "color": self.color, "sortOrder": self.sort, "isSubscribed": true, "isVisible": self.visible,
            "isDefault": self.default, "includeInAvailability": self.availability, "defaultAlertsWithTime": self.alerts_time, "defaultAlertsWithoutTime": self.alerts_notime,
            "timeZone": self.tz, "shareWith": null,
            "myRights": {"mayReadFreeBusy": true, "mayReadItems": true, "mayWriteAll": true, "mayWriteOwn": true, "mayUpdatePrivate": true, "mayRSVP": true, "mayShare": false, "mayDelete": !self.default}})
    }
}

fn load_calendars(c: &Connection, acct: u32) -> StoreResult<Vec<Calendar>> {
    let mut s = c.prepare("SELECT id, name, description, color, sort_order, is_visible, is_default, include_in_availability, time_zone, alerts_time, alerts_notime FROM calendars WHERE account_id=? ORDER BY sort_order, id")?;
    let json_of = |t: Option<String>| t.and_then(|t| serde_json::from_str::<Value>(&t).ok());
    let r = s.query_map([acct], |r| {
        Ok(Calendar {
            id: r.get::<_, i64>(0)? as u64,
            name: r.get(1)?,
            description: r.get(2)?,
            color: r.get(3)?,
            sort: r.get(4)?,
            visible: r.get(5)?,
            default: r.get(6)?,
            availability: r.get(7)?,
            tz: r.get(8)?,
            alerts_time: json_of(r.get(9)?),
            alerts_notime: json_of(r.get(10)?),
        })
    })?;
    Ok(r.collect::<std::result::Result<_, _>>()?)
}

impl Store {
    /// Every account has a default calendar; it is made the first time calendars are touched.
    fn ensure_default_calendar(&self, acct: u32) -> StoreResult<()> {
        self.txn(|t| {
            let n: i64 = t.tx.query_row(
                "SELECT COUNT(*) FROM calendars WHERE account_id=?",
                [acct],
                |r| r.get(0),
            )?;
            if n == 0 {
                let cal = t.next_id(acct, TY_CALENDAR)?;
                t.tx.execute(
                    "INSERT INTO calendars (account_id, id, name, is_default) VALUES (?,?,?,1)",
                    params![acct, cal as i64, DEFAULT_CALENDAR],
                )?;
                t.change(acct, TY_CALENDAR, cal, Kind::Created);
            }
            Ok(())
        })
    }
}

/// A calendar's default alerts: null or a map of alert objects.
fn alerts_ok(v: &Value) -> bool {
    v.is_null()
        || v.as_object()
            .is_some_and(|m| m.values().all(Value::is_object))
}

type CalendarProps = (
    Option<String>,
    Option<Option<String>>,
    Option<Option<String>>,
    Option<i64>,
    Option<bool>,
    Option<String>,
    Option<Option<String>>,
    Option<Option<Value>>,
    Option<Option<Value>>,
);

fn parse_calendar_props(o: &Map<String, Value>, creating: bool) -> Result<CalendarProps, Value> {
    let mut out: CalendarProps = (None, None, None, None, None, None, None, None, None);
    for (k, v) in o {
        match k.as_str() {
            "name" => {
                out.0 = Some(
                    v.as_str()
                        .map(str::trim)
                        .filter(|n| {
                            !n.is_empty() && n.len() <= 255 && !n.chars().any(char::is_control)
                        })
                        .ok_or_else(|| {
                            invalid(&["name"], "a name of 1 to 255 characters is required")
                        })?
                        .to_string(),
                )
            }
            "description" => {
                out.1 = Some(match v {
                    Value::Null => None,
                    Value::String(d) if d.len() <= 4000 => Some(d.clone()),
                    _ => return Err(invalid(&["description"], "a text or null")),
                })
            }
            "color" => {
                out.2 = Some(match v {
                    Value::Null => None,
                    Value::String(c) if c.len() <= 32 => Some(c.clone()),
                    _ => return Err(invalid(&["color"], "a short text or null")),
                })
            }
            "sortOrder" => {
                out.3 = Some(
                    v.as_u64()
                        .filter(|n| *n <= u32::MAX as u64)
                        .ok_or_else(|| invalid(&["sortOrder"], "a non-negative whole number"))?
                        as i64,
                )
            }
            "isVisible" => {
                out.4 = Some(
                    v.as_bool()
                        .ok_or_else(|| invalid(&["isVisible"], "a boolean"))?,
                )
            }
            "includeInAvailability" => {
                out.5 = Some(
                    v.as_str()
                        .filter(|a| ["all", "attending", "none"].contains(a))
                        .ok_or_else(|| {
                            invalid(&["includeInAvailability"], "all, attending or none")
                        })?
                        .to_string(),
                )
            }
            "timeZone" => {
                out.6 = Some(match v {
                    Value::Null => None,
                    Value::String(z) if zone(z).is_ok() => Some(z.clone()),
                    _ => return Err(invalid(&["timeZone"], "a time zone name or null")),
                })
            }
            "defaultAlertsWithTime" if alerts_ok(v) => {
                out.7 = Some(if v.is_null() { None } else { Some(v.clone()) })
            }
            "defaultAlertsWithoutTime" if alerts_ok(v) => {
                out.8 = Some(if v.is_null() { None } else { Some(v.clone()) })
            }
            "defaultAlertsWithTime" | "defaultAlertsWithoutTime" => {
                return Err(invalid(&[k], "a map of alerts or null"));
            }
            // ponytail: subscription is accepted but not stored; every calendar is reported subscribed.
            "isSubscribed" if v.is_boolean() => {}
            "isDefault" => {
                return Err(invalid(
                    &["isDefault"],
                    "isDefault is set with onSuccessSetIsDefault",
                ));
            }
            k if k == "shareWith" || k.starts_with("shareWith/") => {
                return Err(invalid(&["shareWith"], "sharing is not supported"));
            }
            other => return Err(invalid(&[other], "unknown or read-only property")),
        }
    }
    if creating && out.0.is_none() {
        return Err(invalid(&["name"], "a name is required"));
    }
    Ok(out)
}

fn apply_calendar(t: &Txn, acct: u32, n: u64, p: &CalendarProps) -> StoreResult<()> {
    let set = |col: &str, v: Sql| {
        t.tx.execute(
            &format!("UPDATE calendars SET {col}=? WHERE account_id=? AND id=?"),
            params![v, acct, n as i64],
        )
    };
    let text = |v: &Option<String>| v.clone().map_or(Sql::Null, Sql::Text);
    if let Some(v) = &p.0 {
        set("name", Sql::Text(v.clone()))?;
    }
    if let Some(v) = &p.1 {
        set("description", text(v))?;
    }
    if let Some(v) = &p.2 {
        set("color", text(v))?;
    }
    if let Some(v) = p.3 {
        set("sort_order", Sql::Integer(v))?;
    }
    if let Some(v) = p.4 {
        set("is_visible", Sql::Integer(v as i64))?;
    }
    if let Some(v) = &p.5 {
        set("include_in_availability", Sql::Text(v.clone()))?;
    }
    if let Some(v) = &p.6 {
        set("time_zone", text(v))?;
    }
    if let Some(v) = &p.7 {
        set(
            "alerts_time",
            v.as_ref().map_or(Sql::Null, |x| Sql::Text(x.to_string())),
        )?;
    }
    if let Some(v) = &p.8 {
        set(
            "alerts_notime",
            v.as_ref().map_or(Sql::Null, |x| Sql::Text(x.to_string())),
        )?;
    }
    Ok(())
}

pub fn calendar_get(s: &Store, acct: u32, args: &Value) -> M {
    s.ensure_default_calendar(acct)?;
    let cals = s.read(|c| load_calendars(c, acct))?;
    let keep: Option<Vec<&str>> = args["properties"]
        .as_array()
        .map(|p| p.iter().filter_map(Value::as_str).collect());
    let pick = |mut v: Value| {
        if let (Some(k), Some(o)) = (&keep, v.as_object_mut()) {
            o.retain(|name, _| name == "id" || k.contains(&name.as_str()));
        }
        v
    };
    let (mut list, mut not_found) = (vec![], vec![]);
    match args["ids"].as_array() {
        None => list = cals.iter().map(|c| pick(c.json())).collect(),
        Some(ids) => {
            for raw in ids.iter().filter_map(Value::as_str) {
                match parse_id('c', raw).and_then(|n| cals.iter().find(|c| c.id == n)) {
                    Some(c) => list.push(pick(c.json())),
                    None => not_found.push(raw.to_string()),
                }
            }
        }
    }
    Ok(
        json!({"accountId": args["accountId"], "state": s.state(acct, TY_CALENDAR)?.to_string(), "list": list, "notFound": not_found}),
    )
}

pub fn calendar_set(s: &Store, acct: u32, args: &Value) -> M {
    s.ensure_default_calendar(acct)?;
    let old = s.state(acct, TY_CALENDAR)?;
    if args["ifInState"]
        .as_str()
        .is_some_and(|i| i != old.to_string())
    {
        return Err(MErr("stateMismatch", "state mismatch".into()));
    }
    let remove_events = args["onDestroyRemoveEvents"].as_bool() == Some(true);
    let (mut created, mut not_created, mut updated, mut not_updated) =
        (Map::new(), Map::new(), Map::new(), Map::new());
    let (mut destroyed, mut not_destroyed) = (vec![], Map::new());
    let mut made: Map<String, Value> = Map::new();
    let mut default_changed: Vec<u64> = vec![];
    s.txn(|t| {
        for (cid, o) in args["create"].as_object().into_iter().flatten() {
            let count: i64 = t.tx.query_row("SELECT COUNT(*) FROM calendars WHERE account_id=?", [acct], |r| r.get(0))?;
            match o.as_object().ok_or_else(|| invalid(&["*"], "an object is required")).and_then(|m| parse_calendar_props(m, true)) {
                Err(e) => {
                    not_created.insert(cid.clone(), e);
                }
                Ok(_) if count >= MAX_CALENDARS => {
                    not_created.insert(cid.clone(), json!({"type": "overQuota", "description": "too many calendars"}));
                }
                Ok(p) => {
                    let n = t.next_id(acct, TY_CALENDAR)?;
                    t.tx.execute("INSERT INTO calendars (account_id, id, name) VALUES (?,?,?)", params![acct, n as i64, p.0.clone().unwrap_or_default()])?;
                    apply_calendar(t, acct, n, &p)?;
                    t.change(acct, TY_CALENDAR, n, Kind::Created);
                    made.insert(cid.clone(), json!(id('c', n)));
                    created.insert(cid.clone(), json!({"id": id('c', n), "isDefault": false, "isSubscribed": true, "isVisible": p.4.unwrap_or(true), "includeInAvailability": p.5.clone().unwrap_or_else(|| "all".into()),
                        "myRights": {"mayReadFreeBusy": true, "mayReadItems": true, "mayWriteAll": true, "mayWriteOwn": true, "mayUpdatePrivate": true, "mayRSVP": true, "mayShare": false, "mayDelete": true}}));
                }
            }
        }
        for (raw, patch) in args["update"].as_object().into_iter().flatten() {
            let cur = parse_id('c', raw).and_then(|n| t.tx.query_row("SELECT 1 FROM calendars WHERE account_id=? AND id=?", params![acct, n as i64], |_| Ok(n)).optional().ok().flatten());
            let Some(n) = cur else {
                not_updated.insert(raw.clone(), json!({"type": "notFound"}));
                continue;
            };
            match patch.as_object().ok_or_else(|| invalid(&["*"], "an object is required")).and_then(|m| parse_calendar_props(m, false)) {
                Err(e) => {
                    not_updated.insert(raw.clone(), e);
                }
                Ok(p) => {
                    apply_calendar(t, acct, n, &p)?;
                    t.change(acct, TY_CALENDAR, n, Kind::Updated);
                    updated.insert(raw.clone(), Value::Null);
                }
            }
        }
        for raw in args["destroy"].as_array().into_iter().flatten().filter_map(Value::as_str) {
            let row = parse_id('c', raw).and_then(|n| t.tx.query_row("SELECT is_default FROM calendars WHERE account_id=? AND id=?", params![acct, n as i64], |r| r.get::<_, bool>(0)).optional().ok().flatten().map(|d| (n, d)));
            let Some((n, is_default)) = row else {
                not_destroyed.insert(raw.to_string(), json!({"type": "notFound"}));
                continue;
            };
            let members: Vec<i64> = {
                let mut st = t.tx.prepare("SELECT event_id FROM calendar_event_cals WHERE account_id=? AND calendar_id=?")?;
                st.query_map(params![acct, n as i64], |r| r.get(0))?.collect::<std::result::Result<_, _>>()?
            };
            if is_default {
                not_destroyed.insert(raw.to_string(), json!({"type": "forbidden", "description": "the default calendar cannot be deleted; make another one the default first"}));
            } else if !members.is_empty() && !remove_events {
                not_destroyed.insert(raw.to_string(), json!({"type": "calendarHasEvent"}));
            } else {
                // An event that is also in another calendar only leaves this one; an event that is nowhere else is deleted.
                for e in members {
                    t.tx.execute("DELETE FROM calendar_event_cals WHERE account_id=? AND event_id=? AND calendar_id=?", params![acct, e, n as i64])?;
                    let left: i64 = t.tx.query_row("SELECT COUNT(*) FROM calendar_event_cals WHERE account_id=? AND event_id=?", params![acct, e], |r| r.get(0))?;
                    if left == 0 {
                        t.tx.execute("DELETE FROM calendar_events WHERE account_id=? AND id=?", params![acct, e])?;
                        t.change(acct, TY_CALEVENT, e as u64, Kind::Destroyed);
                    } else {
                        t.change(acct, TY_CALEVENT, e as u64, Kind::Updated);
                    }
                }
                t.tx.execute("DELETE FROM calendars WHERE account_id=? AND id=?", params![acct, n as i64])?;
                t.change(acct, TY_CALENDAR, n, Kind::Destroyed);
                destroyed.push(raw.to_string());
            }
        }
        if let Some(target) = args["onSuccessSetIsDefault"].as_str() {
            let resolved = made.get(target.trim_start_matches('#')).and_then(Value::as_str).filter(|_| target.starts_with('#')).unwrap_or(target);
            if let Some(n) = parse_id('c', resolved) {
                let prev: Option<i64> = t.tx.query_row("SELECT id FROM calendars WHERE account_id=? AND is_default=1", [acct], |r| r.get(0)).optional()?;
                if t.tx.query_row("SELECT 1 FROM calendars WHERE account_id=? AND id=?", params![acct, n as i64], |_| Ok(())).optional()?.is_some() && prev != Some(n as i64) {
                    t.tx.execute("UPDATE calendars SET is_default=0 WHERE account_id=?", [acct])?;
                    t.tx.execute("UPDATE calendars SET is_default=1 WHERE account_id=? AND id=?", params![acct, n as i64])?;
                    for b in prev.map(|p| p as u64).into_iter().chain([n]) {
                        t.change(acct, TY_CALENDAR, b, Kind::Updated);
                        default_changed.push(b);
                    }
                }
            }
        }
        Ok(())
    })?;
    let new = s.state(acct, TY_CALENDAR)?;
    let mut out = json!({"accountId": args["accountId"], "oldState": old.to_string(), "newState": new.to_string(), "created": nul(created), "updated": nul(updated),
        "destroyed": if destroyed.is_empty() { Value::Null } else { json!(destroyed) }, "notCreated": nul(not_created), "notUpdated": nul(not_updated), "notDestroyed": nul(not_destroyed)});
    if !default_changed.is_empty() {
        let cals = s.read(|c| load_calendars(c, acct))?;
        let upd: Map<String, Value> = cals
            .iter()
            .filter(|c| default_changed.contains(&c.id))
            .map(|c| (id('c', c.id), json!({"isDefault": c.default})))
            .collect();
        out["__implicit"] = json!([["Calendar/set", {"accountId": args["accountId"], "oldState": new.to_string(), "newState": new.to_string(), "updated": upd}]]);
    }
    Ok(out)
}

// ---- events ----

struct Row {
    id: u64,
    uid: String,
    created: i64,
    updated: i64,
    start: Option<i64>,
    end: Option<i64>,
    event: Map<String, Value>,
    cals: BTreeSet<u64>,
}

impl Row {
    fn json(&self) -> Value {
        let mut o = self.event.clone();
        o.insert("id".into(), json!(id('v', self.id)));
        o.insert("baseEventId".into(), json!(id('v', self.id)));
        o.insert("uid".into(), json!(self.uid));
        o.insert(
            "calendarIds".into(),
            Value::Object(
                self.cals
                    .iter()
                    .map(|c| (id('c', *c), Value::Bool(true)))
                    .collect(),
            ),
        );
        o.insert("created".into(), json!(rfc3339(self.created)));
        o.insert("updated".into(), json!(rfc3339(self.updated)));
        o.entry("@type").or_insert(json!("Event"));
        o.entry("isDraft").or_insert(json!(false));
        o.insert("isOrigin".into(), json!(true));
        if let Some(s) = self.start {
            o.insert("utcStart".into(), json!(rfc3339(s)));
        }
        if let Some(e) = self.end {
            o.insert("utcEnd".into(), json!(rfc3339(e)));
        }
        // Clients differ on whether a series has one rule (JSCalendar 2.0) or a list (RFC 8984); both views are given.
        if let Some(r) = o
            .get("recurrenceRules")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .cloned()
        {
            o.entry("recurrenceRule").or_insert(r);
        }
        if let Some(r) = o.get("recurrenceRule").cloned() {
            o.entry("recurrenceRules").or_insert(json!([r]));
        }
        if let Some(r) = o
            .get("excludedRecurrenceRules")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .cloned()
        {
            o.entry("excludedRecurrenceRule").or_insert(r);
        }
        Value::Object(o)
    }
}

fn load_event(c: &Connection, acct: u32, n: u64) -> StoreResult<Option<Row>> {
    let row = c
        .query_row("SELECT uid, event, created, updated, utc_start, utc_end FROM calendar_events WHERE account_id=? AND id=?", params![acct, n as i64], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?, r.get::<_, i64>(3)?, r.get::<_, Option<i64>>(4)?, r.get::<_, Option<i64>>(5)?))
        })
        .optional()?;
    let Some((uid, event, created, updated, start, end)) = row else {
        return Ok(None);
    };
    let mut s =
        c.prepare("SELECT calendar_id FROM calendar_event_cals WHERE account_id=? AND event_id=?")?;
    let cals = s
        .query_map(params![acct, n as i64], |r| Ok(r.get::<_, i64>(0)? as u64))?
        .collect::<std::result::Result<_, _>>()?;
    Ok(Some(Row {
        id: n,
        uid,
        created,
        updated,
        start,
        end,
        event: serde_json::from_str(&event)?,
        cals,
    }))
}

/// Why an event is not acceptable (the properties at fault), if it is not.
fn validate(m: &Map<String, Value>) -> Result<(), Vec<String>> {
    let mut bad: Vec<String> = vec![];
    let obj_of_obj = |v: &Value| {
        v.as_object()
            .is_some_and(|x| x.values().all(Value::is_object))
    };
    let local = |v: &Value| v.as_str().is_some_and(|s| s.parse::<DateTime>().is_ok());
    for (k, v) in m {
        let ok = match k.as_str() {
            "@type" => v == "Event" || v == "Task",
            "title"
            | "description"
            | "descriptionContentType"
            | "status"
            | "freeBusyStatus"
            | "privacy"
            | "color"
            | "locale"
            | "method"
            | "prodId" => v.is_string(),
            "timeZone" | "recurrenceIdTimeZone" => {
                v.is_null() || v.as_str().is_some_and(|z| zone(z).is_ok())
            }
            "start" | "due" | "recurrenceId" => local(v),
            "duration" => v.as_str().is_some_and(|d| duration_secs(d).is_some()),
            "showWithoutTime" | "useDefaultAlerts" | "isDraft" | "mayInviteSelf"
            | "mayInviteOthers" | "hideAttendees" => v.is_boolean(),
            "sequence" => v.as_u64().is_some(),
            "participants" | "alerts" | "locations" | "virtualLocations" | "links"
            | "relatedTo" => obj_of_obj(v),
            "keywords" | "categories" => v
                .as_object()
                .is_some_and(|x| x.values().all(|y| y == &Value::Bool(true))),
            "recurrenceRule" | "excludedRecurrenceRule" => v.is_object(),
            "recurrenceRules" | "excludedRecurrenceRules" => {
                v.as_array().is_some_and(|a| a.iter().all(Value::is_object))
            }
            "recurrenceOverrides" => v.as_object().is_some_and(|x| {
                x.iter().all(|(key, o)| {
                    key.parse::<DateTime>().is_ok()
                        && o.as_object()
                            .is_some_and(|p| !p.keys().any(|pk| SERIES_ONLY.contains(&pk.as_str())))
                })
            }),
            _ => true,
        };
        if !ok {
            bad.push(k.clone());
        }
    }
    if bad.is_empty() { Ok(()) } else { Err(bad) }
}

/// Lowercase search text: (title, everything).
fn texts(m: &Map<String, Value>) -> (String, String) {
    let title = m
        .get("title")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_lowercase();
    let strs = |prop: &str, fields: &[&str]| -> Vec<String> {
        m.get(prop)
            .and_then(Value::as_object)
            .into_iter()
            .flat_map(|x| x.values())
            .flat_map(|o| {
                fields
                    .iter()
                    .filter_map(|f| o.get(*f).and_then(Value::as_str))
            })
            .map(str::to_lowercase)
            .collect()
    };
    let mut all = vec![
        title.clone(),
        m.get("description")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_lowercase(),
    ];
    all.extend(strs("locations", &["name"]));
    all.extend(strs("participants", &["name", "email"]));
    all.extend(strs("virtualLocations", &["name", "uri"]));
    (title, all.join(" "))
}

fn write_event(
    t: &mut Txn,
    acct: u32,
    n: u64,
    uid: &str,
    ev: &Map<String, Value>,
    cals: &BTreeSet<u64>,
    created: i64,
    updated: i64,
    new: bool,
) -> StoreResult<Result<(), String>> {
    let (start, end, recurring, until) = match timing(ev) {
        Ok(x) => x,
        Err(e) => return Ok(Err(e)),
    };
    let (title, all) = texts(ev);
    let kind = ev.get("@type").and_then(Value::as_str).unwrap_or("Event");
    let text = serde_json::to_string(ev)?;
    if new {
        t.tx.execute(
            "INSERT INTO calendar_events VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            params![
                acct, n as i64, uid, kind, text, created, updated, start, end, recurring, until,
                title, all
            ],
        )?;
    } else {
        t.tx.execute(
            "UPDATE calendar_events SET kind=?, event=?, updated=?, utc_start=?, utc_end=?, recurring=?, rec_until=?, title_t=?, text_t=? WHERE account_id=? AND id=?",
            params![kind, text, updated, start, end, recurring, until, title, all, acct, n as i64],
        )?;
        t.tx.execute(
            "DELETE FROM calendar_event_cals WHERE account_id=? AND event_id=?",
            params![acct, n as i64],
        )?;
    }
    for c in cals {
        t.tx.execute(
            "INSERT INTO calendar_event_cals VALUES (?,?,?)",
            params![acct, n as i64, *c as i64],
        )?;
    }
    Ok(Ok(()))
}

fn calendar_ids(v: &Value, have: &BTreeSet<u64>) -> Result<BTreeSet<u64>, Value> {
    let m = v
        .as_object()
        .ok_or_else(|| invalid(&["calendarIds"], "a map of calendar ids"))?;
    let mut out = BTreeSet::new();
    for (k, on) in m {
        if on == &Value::Bool(true) {
            out.insert(
                parse_id('c', k)
                    .filter(|n| have.contains(n))
                    .ok_or_else(|| invalid(&["calendarIds"], "no such calendar"))?,
            );
        }
    }
    if out.is_empty() {
        return Err(invalid(
            &["calendarIds"],
            "an event has to belong to at least one calendar",
        ));
    }
    Ok(out)
}

/// `useDefaultAlerts`: the calendar's default reminders are copied into the event when it is saved without its own.
fn fill_default_alerts(
    c: &Connection,
    acct: u32,
    ev: &mut Map<String, Value>,
    cals: &BTreeSet<u64>,
) -> StoreResult<()> {
    if ev.get("useDefaultAlerts") != Some(&Value::Bool(true)) {
        return Ok(());
    }
    let col = if ev.get("showWithoutTime") == Some(&Value::Bool(true)) {
        "alerts_notime"
    } else {
        "alerts_time"
    };
    let first = cals.iter().next().copied().unwrap_or(0);
    let defaults: Option<String> = c
        .query_row(
            &format!("SELECT {col} FROM calendars WHERE account_id=? AND id=?"),
            params![acct, first as i64],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    if let Some(d) = defaults.and_then(|d| serde_json::from_str::<Value>(&d).ok()) {
        ev.insert("alerts".into(), d);
    }
    Ok(())
}

fn uuid() -> String {
    let mut b = crate::store::random_bytes(16).unwrap_or_else(|_| vec![0; 16]);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

/// Apply one key of a JMAP patch to the event with its server-owned properties.
pub(crate) fn patch_doc(doc: &mut Map<String, Value>, key: &str, val: Value) -> Result<(), ()> {
    let parts: Vec<String> = key
        .split('/')
        .map(|p| p.replace("~1", "/").replace("~0", "~"))
        .collect();
    let (last, parents) = parts.split_last().ok_or(())?;
    let target = match parents.split_first() {
        None => doc,
        Some((first, rest)) => {
            let mut cur = doc.get_mut(first).ok_or(())?;
            for p in rest {
                cur = cur.as_object_mut().ok_or(())?.get_mut(p).ok_or(())?;
            }
            cur.as_object_mut().ok_or(())?
        }
    };
    if val.is_null() {
        target.remove(last);
    } else {
        target.insert(last.clone(), val);
    }
    Ok(())
}

/// Bulwark asks whether the server expands recurrences by updating the made-up id `h333333` and looking for `notFound`.
/// Any other answer makes it expand them itself, which is what this server relies on.
fn looks_synthetic(raw: &str) -> bool {
    raw.len() > 3 && raw.starts_with('h') && raw[1..].bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn event_set(s: &Store, acct: u32, args: &Value) -> M {
    s.ensure_default_calendar(acct)?;
    let old = s.state(acct, TY_CALEVENT)?;
    if args["ifInState"]
        .as_str()
        .is_some_and(|i| i != old.to_string())
    {
        return Err(MErr("stateMismatch", "state mismatch".into()));
    }
    // With sendSchedulingMessages the server writes the invitations, updates, cancellations and replies itself (iMIP through the send queue).
    // What to send is decided inside the transaction from the old and new event; the mail is queued after it commits, because queueing takes the store's lock.
    let send = args["sendSchedulingMessages"].as_bool() == Some(true);
    let me: Vec<String> = s
        .sendable(acct)?
        .into_iter()
        .map(|a| a.to_lowercase())
        .collect();
    let mut planned: Vec<(Option<u64>, Vec<crate::itip::Outgoing>)> = vec![];
    let (mut created, mut not_created, mut updated, mut not_updated) =
        (Map::new(), Map::new(), Map::new(), Map::new());
    let (mut destroyed, mut not_destroyed) = (vec![], Map::new());
    s.txn(|t| {
        let have: BTreeSet<u64> = load_calendars(&t.tx, acct)?.into_iter().map(|c| c.id).collect();
        for (cid, o) in args["create"].as_object().into_iter().flatten() {
            let res = (|| -> Result<(String, Map<String, Value>, BTreeSet<u64>), Value> {
                let mut ev = o.as_object().cloned().ok_or_else(|| invalid(&["*"], "an object is required"))?;
                let cals = calendar_ids(ev.get("calendarIds").unwrap_or(&Value::Null), &have)?;
                let uid = match ev.get("uid") {
                    None | Some(Value::Null) => format!("{}", uuid()),
                    Some(Value::String(u)) if !u.is_empty() && u.len() <= 255 => u.clone(),
                    _ => return Err(invalid(&["uid"], "a uid of 1 to 255 characters")),
                };
                for k in SERVER_OWNED.iter().chain(CLIENT_ONLY.iter()) {
                    ev.remove(*k);
                }
                ev.entry("@type").or_insert(json!("Event"));
                ev.entry("sequence").or_insert(json!(0)); // JSCalendar's default, written out: it is what scheduling messages count from
                validate(&ev).map_err(|p| json!({"type": "invalidProperties", "properties": p}))?;
                if ev.get("@type") == Some(&json!("Event")) && !ev.contains_key("start") {
                    return Err(invalid(&["start"], "an event needs a start"));
                }
                if serde_json::to_string(&ev).map_or(0, |x| x.len()) > MAX_EVENT {
                    return Err(json!({"type": "tooLarge"}));
                }
                Ok((uid, ev, cals))
            })();
            match res {
                Err(e) => {
                    not_created.insert(cid.clone(), e);
                }
                Ok((uid, mut ev, cals)) => {
                    if t.tx.query_row("SELECT 1 FROM calendar_events WHERE account_id=? AND uid=?", params![acct, uid], |_| Ok(())).optional()?.is_some() {
                        not_created.insert(cid.clone(), invalid(&["uid"], "an event with that uid exists"));
                        continue;
                    }
                    if !o.as_object().is_some_and(|m| m.contains_key("alerts")) {
                        fill_default_alerts(&t.tx, acct, &mut ev, &cals)?;
                    }
                    let (n, ts) = (t.next_id(acct, TY_CALEVENT)?, now());
                    match write_event(t, acct, n, &uid, &ev, &cals, ts, ts, true)? {
                        Err(why) => {
                            not_created.insert(cid.clone(), json!({"type": "invalidProperties", "properties": ["start"], "description": why}));
                        }
                        Ok(()) => {
                            t.change(acct, TY_CALEVENT, n, Kind::Created);
                            let row = load_event(&t.tx, acct, n)?.map(|r| r.json()).unwrap_or(Value::Null);
                            if send {
                                planned.push((Some(n), crate::itip::plan(&me, None, row.as_object())));
                            }
                            let mut out = json!({"id": id('v', n), "uid": uid, "created": rfc3339(ts), "updated": rfc3339(ts), "baseEventId": id('v', n)});
                            for k in ["utcStart", "utcEnd", "alerts"] {
                                if let Some(v) = row.get(k) {
                                    out[k] = v.clone();
                                }
                            }
                            created.insert(cid.clone(), out);
                        }
                    }
                }
            }
        }
        for (raw, patch) in args["update"].as_object().into_iter().flatten() {
            if looks_synthetic(raw) && parse_id('v', raw).is_none() {
                not_updated.insert(raw.clone(), json!({"type": "invalidProperties", "description": "Synthetic ids are not supported."}));
                continue;
            }
            let Some(cur) = parse_id('v', raw).map(|n| load_event(&t.tx, acct, n)).transpose()?.flatten() else {
                not_updated.insert(raw.clone(), json!({"type": "notFound"}));
                continue;
            };
            let res = (|| -> Result<(Map<String, Value>, BTreeSet<u64>), Value> {
                let Some(p) = patch.as_object() else { return Err(invalid(&["*"], "an object is required")) };
                let mut doc = cur.json().as_object().cloned().unwrap_or_default();
                let before = doc.clone();
                for (k, v) in p {
                    // The server's own properties may be echoed back unchanged but never changed.
                    if let Some(prop) = ["id", "uid", "created", "updated", "utcStart", "utcEnd", "baseEventId", "isOrigin"].iter().find(|x| **x == k.as_str()) {
                        if before.get(*prop) != Some(v) {
                            return Err(invalid(&[prop], &format!("The {prop} property cannot be changed.")));
                        }
                        continue;
                    }
                    patch_doc(&mut doc, k, v.clone()).map_err(|_| json!({"type": "invalidPatch", "description": format!("cannot apply {k}")}))?;
                }
                let cals = calendar_ids(doc.get("calendarIds").unwrap_or(&Value::Null), &have)?;
                for k in SERVER_OWNED.iter().chain(CLIENT_ONLY.iter()) {
                    doc.remove(*k);
                }
                // The recurrence views are one stored form: whichever the client changed wins.
                for (singular, plural) in [("recurrenceRule", "recurrenceRules"), ("excludedRecurrenceRule", "excludedRecurrenceRules")] {
                    let touched = |name: &str| p.keys().any(|k| k == name || k.starts_with(&format!("{name}/")));
                    if touched(singular) && !touched(plural) {
                        doc.remove(plural);
                    } else if touched(plural) && !touched(singular) {
                        doc.remove(singular);
                    }
                }
                validate(&doc).map_err(|x| json!({"type": "invalidProperties", "properties": x}))?;
                if serde_json::to_string(&doc).map_or(0, |x| x.len()) > MAX_EVENT {
                    return Err(json!({"type": "tooLarge"}));
                }
                if p.contains_key("useDefaultAlerts") && !p.contains_key("alerts") {
                    fill_default_alerts(&t.tx, acct, &mut doc, &cals).map_err(|_| json!({"type": "serverFail"}))?;
                }
                // The organizer of an event with other participants versions it: a change others must notice raises SEQUENCE (the client does not set it).
                let old_ev = before.clone();
                if crate::itip::organized_by(&me, &old_ev) && crate::itip::needs_new_sequence(&old_ev, &doc) {
                    doc.insert("sequence".into(), json!(old_ev.get("sequence").and_then(Value::as_u64).unwrap_or(0) + 1));
                }
                Ok((doc, cals))
            })();
            match res {
                Err(e) => {
                    not_updated.insert(raw.clone(), e);
                }
                Ok((ev, cals)) => {
                    let ts = now();
                    match write_event(t, acct, cur.id, &cur.uid, &ev, &cals, cur.created, ts, false)? {
                        Err(why) => {
                            not_updated.insert(raw.clone(), json!({"type": "invalidProperties", "description": why}));
                        }
                        Ok(()) => {
                            t.change(acct, TY_CALEVENT, cur.id, Kind::Updated);
                            let row = load_event(&t.tx, acct, cur.id)?.map(|r| r.json()).unwrap_or(Value::Null);
                            if send {
                                planned.push((Some(cur.id), crate::itip::plan(&me, cur.json().as_object(), row.as_object())));
                            }
                            let mut out = json!({"updated": rfc3339(ts)});
                            for k in ["utcStart", "utcEnd"] {
                                if let Some(v) = row.get(k) {
                                    out[k] = v.clone();
                                }
                            }
                            updated.insert(raw.clone(), out);
                        }
                    }
                }
            }
        }
        for raw in args["destroy"].as_array().into_iter().flatten().filter_map(Value::as_str) {
            let n = parse_id('v', raw);
            if send {
                if let Some(old) = n.map(|n| load_event(&t.tx, acct, n)).transpose()?.flatten() {
                    planned.push((None, crate::itip::plan(&me, old.json().as_object(), None)));
                }
            }
            let gone = match n {
                Some(n) => {
                    crate::softdelete::keep(&t.tx, acct, "event", n as i64, crate::store::now())?; // a no-op unless the domain keeps audit copies
                    t.tx.execute("DELETE FROM calendar_event_cals WHERE account_id=? AND event_id=?", params![acct, n as i64])?;
                    t.tx.execute("DELETE FROM calendar_events WHERE account_id=? AND id=?", params![acct, n as i64])? > 0
                }
                None => false,
            };
            if gone {
                t.change(acct, TY_CALEVENT, n.unwrap_or(0), Kind::Destroyed);
                destroyed.push(raw.to_string());
            } else {
                not_destroyed.insert(raw.to_string(), json!({"type": "notFound"}));
            }
        }
        Ok(())
    })?;
    for (event_id, messages) in planned {
        for m in messages {
            let status = crate::itip::send(s, acct, &m);
            // The organizer's copy records, per participant, whether the message went out (RFC 6638 schedule-status), so clients can show it.
            if let (Some(id), "REQUEST" | "CANCEL") = (event_id, m.method) {
                if let Err(e) = record_schedule(
                    s,
                    acct,
                    id,
                    &status,
                    m.event.get("sequence").and_then(Value::as_u64).unwrap_or(0),
                ) {
                    tracing::warn!("recording schedule status: {e}");
                }
            }
        }
    }
    Ok(
        json!({"accountId": args["accountId"], "oldState": old.to_string(), "newState": s.state(acct, TY_CALEVENT)?.to_string(), "created": nul(created), "updated": nul(updated),
        "destroyed": if destroyed.is_empty() { Value::Null } else { json!(destroyed) }, "notCreated": nul(not_created), "notUpdated": nul(not_updated), "notDestroyed": nul(not_destroyed)}),
    )
}

/// Put the outcome of a scheduling message on the participants it went to.
fn record_schedule(
    s: &Store,
    acct: u32,
    event: u64,
    status: &[(String, &'static str)],
    seq: u64,
) -> StoreResult<()> {
    s.txn(|t| {
        let Some(row) = load_event(&t.tx, acct, event)? else {
            return Ok(());
        };
        let mut ev = row.event;
        let (ts, mut changed) = (now(), false);
        for p in ev
            .get_mut("participants")
            .and_then(Value::as_object_mut)
            .into_iter()
            .flat_map(|m| m.values_mut())
        {
            let Some((_, code)) =
                crate::itip::address_of(p).and_then(|a| status.iter().find(|(x, _)| *x == a))
            else {
                continue;
            };
            if let Some(o) = p.as_object_mut() {
                o.insert("scheduleStatus".into(), json!(code));
                o.insert("scheduleSequence".into(), json!(seq));
                o.insert("scheduleUpdated".into(), json!(rfc3339(ts)));
                changed = true;
            }
        }
        if changed {
            t.tx.execute(
                "UPDATE calendar_events SET event=?, updated=? WHERE account_id=? AND id=?",
                params![serde_json::to_string(&ev)?, ts, acct, event as i64],
            )?;
            t.change(acct, TY_CALEVENT, event, Kind::Updated);
        }
        Ok(())
    })
}

/// The `timeZone` argument of get and query: it must be a real zone. It does not change what is stored.
fn check_time_zone(args: &Value) -> Result<Option<String>, MErr> {
    match args["timeZone"].as_str() {
        None => Ok(None),
        Some(z) => zone(z)
            .map(|_| Some(z.to_string()))
            .map_err(|e| MErr("invalidArguments", e)),
    }
}

pub fn event_get(s: &Store, acct: u32, args: &Value) -> M {
    s.ensure_default_calendar(acct)?;
    check_time_zone(args)?;
    let keep: Option<Vec<&str>> = args["properties"]
        .as_array()
        .map(|p| p.iter().filter_map(Value::as_str).collect());
    let pick = |mut v: Value| {
        if let (Some(k), Some(o)) = (&keep, v.as_object_mut()) {
            o.retain(|name, _| name == "id" || k.contains(&name.as_str()));
        }
        v
    };
    let (mut list, mut not_found) = (vec![], vec![]);
    s.read(|c| {
        match args["ids"].as_array() {
            None => {
                let mut st = c.prepare(
                    "SELECT id FROM calendar_events WHERE account_id=? ORDER BY id LIMIT ?",
                )?;
                let ids: Vec<i64> = st
                    .query_map(params![acct, MAX_OBJECTS as i64], |r| r.get(0))?
                    .collect::<std::result::Result<_, _>>()?;
                for n in ids {
                    if let Some(r) = load_event(c, acct, n as u64)? {
                        list.push(pick(r.json()));
                    }
                }
            }
            Some(ids) if ids.len() > MAX_OBJECTS => return Err("requestTooLarge".into()),
            Some(ids) => {
                for raw in ids.iter().filter_map(Value::as_str) {
                    match parse_id('v', raw)
                        .map(|n| load_event(c, acct, n))
                        .transpose()?
                        .flatten()
                    {
                        Some(r) => list.push(pick(r.json())),
                        None => not_found.push(raw.to_string()),
                    }
                }
            }
        }
        Ok(())
    })
    .map_err(|e| {
        if e.to_string() == "requestTooLarge" {
            MErr("requestTooLarge", "ask for fewer events".into())
        } else {
            MErr::from(e)
        }
    })?;
    Ok(
        json!({"accountId": args["accountId"], "state": s.state(acct, TY_CALEVENT)?.to_string(), "list": list, "notFound": not_found}),
    )
}

// ---- query ----

fn like(s: &str) -> String {
    format!(
        "%{}%",
        s.to_lowercase()
            .replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_")
    )
}

fn filter_sql(f: &Value, p: &mut Vec<Sql>, tz: Option<&str>) -> Result<String, MErr> {
    let o = f
        .as_object()
        .ok_or_else(|| bad("filter must be an object"))?;
    if let Some(op) = o.get("operator") {
        let parts = o["conditions"]
            .as_array()
            .ok_or_else(|| bad("conditions"))?
            .iter()
            .map(|c| filter_sql(c, p, tz))
            .collect::<Result<Vec<_>, _>>()?;
        if parts.is_empty() {
            return Ok("1".into());
        }
        return Ok(match op.as_str() {
            Some("AND") => format!("({})", parts.join(" AND ")),
            Some("OR") => format!("({})", parts.join(" OR ")),
            Some("NOT") => format!("NOT ({})", parts.join(" OR ")),
            _ => return Err(bad("operator")),
        });
    }
    let in_cal = |p: &mut Vec<Sql>, raw: &str| -> Result<(), MErr> {
        p.push(Sql::Integer(
            parse_id('c', raw).ok_or_else(|| bad("inCalendar"))? as i64,
        ));
        Ok(())
    };
    let bound = |v: &Value| -> Result<i64, MErr> {
        // Bounds are local times in the query's timeZone; a trailing Z is dropped, as Bulwark sends them.
        local_to_utc(
            v.as_str().ok_or_else(|| bad("date"))?.trim_end_matches('Z'),
            tz,
        )
        .map_err(|e| MErr("invalidArguments", e))
    };
    let mut c: Vec<String> = vec![];
    for (k, v) in o {
        c.push(match k.as_str() {
            "inCalendar" => {
                in_cal(p, v.as_str().ok_or_else(|| bad("inCalendar"))?)?;
                "EXISTS (SELECT 1 FROM calendar_event_cals b WHERE b.account_id=e.account_id AND b.event_id=e.id AND b.calendar_id=?)".into()
            }
            "inCalendars" => {
                let ids = v.as_array().filter(|a| !a.is_empty() && a.len() <= MAX_OBJECTS).ok_or_else(|| bad("inCalendars"))?;
                for i in ids {
                    in_cal(p, i.as_str().ok_or_else(|| bad("inCalendars"))?)?;
                }
                format!("EXISTS (SELECT 1 FROM calendar_event_cals b WHERE b.account_id=e.account_id AND b.event_id=e.id AND b.calendar_id IN ({}))", vec!["?"; ids.len()].join(","))
            }
            "uid" => {
                p.push(Sql::Text(v.as_str().ok_or_else(|| bad("uid"))?.to_string()));
                "e.uid = ?".into()
            }
            // An event is in range if it overlaps it; a series is in range if it has not ended before it, since its occurrences are not expanded here.
            "after" => {
                let t = bound(v)?;
                p.extend([Sql::Integer(t), Sql::Integer(t), Sql::Integer(t)]);
                "((e.recurring=1 AND (e.rec_until IS NULL OR e.rec_until >= ?)) OR COALESCE(e.utc_end, e.utc_start) > ? OR e.utc_start >= ?)".into()
            }
            "before" => {
                p.push(Sql::Integer(bound(v)?));
                "e.utc_start < ?".into()
            }
            "text" => {
                p.push(Sql::Text(like(v.as_str().ok_or_else(|| bad("text"))?)));
                "e.text_t LIKE ? ESCAPE '\\'".into()
            }
            "title" => {
                p.push(Sql::Text(like(v.as_str().ok_or_else(|| bad("title"))?)));
                "e.title_t LIKE ? ESCAPE '\\'".into()
            }
            _ => return Err(MErr("unsupportedFilter", format!("unsupported filter {k}"))),
        });
    }
    Ok(if c.is_empty() {
        "1".into()
    } else {
        format!("({})", c.join(" AND "))
    })
}

fn order_sql(args: &Value) -> Result<String, MErr> {
    let sorts = match &args["sort"] {
        Value::Array(a) if !a.is_empty() => a.clone(),
        _ => return Ok("e.id".into()),
    };
    let mut parts = vec![];
    for s in sorts {
        let col = match s["property"].as_str() {
            Some("start") | Some("utcStart") => "e.utc_start",
            Some("created") => "e.created",
            Some("updated") => "e.updated",
            Some("title") => "e.title_t",
            _ => return Err(MErr("unsupportedSort", "unsupported sort property".into())),
        };
        parts.push(format!(
            "{col} {}",
            if s["isAscending"].as_bool().unwrap_or(true) {
                "ASC"
            } else {
                "DESC"
            }
        ));
    }
    parts.push("e.id".into());
    Ok(parts.join(", "))
}

pub fn event_query(s: &Store, acct: u32, args: &Value) -> M {
    s.ensure_default_calendar(acct)?;
    let tz = check_time_zone(args)?;
    if args["expandRecurrences"].as_bool() == Some(true) {
        return Err(MErr(
            "invalidArguments",
            "recurrence expansion is not supported; expand the series on the client".into(),
        ));
    }
    let mut p = vec![Sql::Integer(acct as i64)];
    let filt = match &args["filter"] {
        Value::Null => "1".to_string(),
        f => filter_sql(f, &mut p, tz.as_deref())?,
    };
    let order = order_sql(args)?;
    let where_ = format!("e.account_id = ? AND {filt}");
    let pos = args["position"].as_i64().unwrap_or(0);
    let limit = args["limit"]
        .as_u64()
        .unwrap_or(MAX_QUERY as u64)
        .min(MAX_QUERY as u64);
    let (ids, total, position) = s.read(|c| {
        let total: i64 = c.query_row(
            &format!("SELECT COUNT(*) FROM calendar_events e WHERE {where_}"),
            params_from_iter(p.iter()),
            |r| r.get(0),
        )?;
        let position = if pos < 0 { (total + pos).max(0) } else { pos };
        let mut q = p.clone();
        q.extend([Sql::Integer(limit as i64), Sql::Integer(position)]);
        let mut st = c.prepare(&format!(
            "SELECT e.id FROM calendar_events e WHERE {where_} ORDER BY {order} LIMIT ? OFFSET ?"
        ))?;
        let ids: Vec<u64> = st
            .query_map(params_from_iter(q.iter()), |r| {
                Ok(r.get::<_, i64>(0)? as u64)
            })?
            .collect::<std::result::Result<_, _>>()?;
        Ok((ids, total, position))
    })?;
    Ok(
        json!({"accountId": args["accountId"], "queryState": s.state(acct, TY_CALEVENT)?.to_string(), "canCalculateChanges": false, "position": position,
        "ids": ids.into_iter().map(|i| id('v', i)).collect::<Vec<_>>(), "total": total}),
    )
}

// ---- the small objects Bulwark asks for around events ----

/// Who made a change that arrived by mail, and what they said about it.
pub(crate) struct Remote {
    pub by_name: Option<String>,
    pub by_email: String,
    pub comment: Option<String>,
    /// `updated`, or `destroyed` for a cancellation.
    pub kind: &'static str,
}

/// Newest notifications kept per account; older ones are dropped.
const MAX_NOTIFICATIONS: i64 = 500;

/// Change the event with this uid because of a scheduling message (an update from the organizer, an attendee's reply, a cancellation), and leave a
/// notification. `f` sees the event as clients see it and returns its new body, or None to leave it alone; it runs under the store's lock, so it must not call the store.
/// Returns whether the event was changed.
pub(crate) fn remote_change(
    s: &Store,
    acct: u32,
    uid: &str,
    f: impl FnOnce(&Map<String, Value>) -> Option<(Map<String, Value>, Remote)>,
) -> StoreResult<bool> {
    s.txn(|t| {
        let Some(n) = t.tx.query_row("SELECT id FROM calendar_events WHERE account_id=? AND uid=?", params![acct, uid], |r| r.get::<_, i64>(0)).optional()? else { return Ok(false) };
        let Some(row) = load_event(&t.tx, acct, n as u64)? else { return Ok(false) };
        let Some((mut ev, who)) = f(&row.json().as_object().cloned().unwrap_or_default()) else { return Ok(false) };
        for k in SERVER_OWNED.iter().chain(CLIENT_ONLY.iter()) {
            ev.remove(*k);
        }
        ev.entry("@type").or_insert(json!("Event"));
        if validate(&ev).is_err() || serde_json::to_string(&ev).map_or(0, |x| x.len()) > MAX_EVENT {
            return Ok(false);
        }
        let ts = now();
        if write_event(t, acct, row.id, &row.uid, &ev, &row.cals, row.created, ts, false)?.is_err() {
            return Ok(false);
        }
        t.change(acct, TY_CALEVENT, row.id, Kind::Updated);
        let after = load_event(&t.tx, acct, row.id)?.map(|r| r.json()).unwrap_or(Value::Null);
        let nid = t.next_id(acct, TY_CALNOTE)?;
        t.tx.execute(
            "INSERT INTO calendar_notifications VALUES (?,?,?,?,?,?,?,?,?)",
            params![acct, nid as i64, ts, who.kind, row.id as i64, who.by_name, who.by_email, who.comment, after.to_string()],
        )?;
        t.change(acct, TY_CALNOTE, nid, Kind::Created);
        // Only the newest are kept.
        let old: Vec<i64> = {
            let mut st = t.tx.prepare("SELECT id FROM calendar_notifications WHERE account_id=? ORDER BY id DESC LIMIT -1 OFFSET ?")?;
            st.query_map(params![acct, MAX_NOTIFICATIONS], |r| r.get(0))?.collect::<std::result::Result<_, _>>()?
        };
        for o in old {
            t.tx.execute("DELETE FROM calendar_notifications WHERE account_id=? AND id=?", params![acct, o])?;
            t.change(acct, TY_CALNOTE, o as u64, Kind::Destroyed);
        }
        Ok(true)
    })
}

/// The event with this uid as clients see it, if the account has one.
#[cfg(test)]
pub(crate) fn event_by_uid(
    s: &Store,
    acct: u32,
    uid: &str,
) -> StoreResult<Option<Map<String, Value>>> {
    s.read(|c| {
        let Some(n) = c
            .query_row(
                "SELECT id FROM calendar_events WHERE account_id=? AND uid=?",
                params![acct, uid],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
        else {
            return Ok(None);
        };
        Ok(load_event(c, acct, n as u64)?.and_then(|r| r.json().as_object().cloned()))
    })
}

fn notification_json(r: &rusqlite::Row) -> rusqlite::Result<Value> {
    let (id_, created, kind, event_id): (i64, i64, String, Option<i64>) =
        (r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?);
    let (name, email, comment, event): (Option<String>, String, Option<String>, String) =
        (r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?);
    Ok(
        json!({"id": id('n', id_ as u64), "created": rfc3339(created), "type": kind, "calendarEventId": event_id.map(|e| id('v', e as u64)), "changedBy": {"name": name, "email": email},
        "comment": comment, "isDraft": false, "event": serde_json::from_str::<Value>(&event).unwrap_or(Value::Null)}),
    )
}

const NOTIFICATION_COLS: &str = "id, created, kind, event_id, by_name, by_email, comment, event";

/// RFC 9553-style notifications about changes other participants made to events in the account (replies, updates, cancellations that arrived by mail).
pub fn notification_query(s: &Store, acct: u32, args: &Value) -> M {
    let asc = args["sort"]
        .as_array()
        .and_then(|a| a.first())
        .map_or(true, |x| x["isAscending"].as_bool().unwrap_or(true));
    let (pos, limit) = (
        args["position"].as_i64().unwrap_or(0).max(0),
        args["limit"]
            .as_u64()
            .unwrap_or(MAX_QUERY as u64)
            .min(MAX_QUERY as u64),
    );
    let (ids, total): (Vec<i64>, i64) = s.read(|c| {
        let total = c.query_row("SELECT COUNT(*) FROM calendar_notifications WHERE account_id=?", [acct], |r| r.get(0))?;
        let mut st = c.prepare(&format!("SELECT id FROM calendar_notifications WHERE account_id=? ORDER BY created {0}, id {0} LIMIT ? OFFSET ?", if asc { "ASC" } else { "DESC" }))?;
        let ids = st.query_map(params![acct, limit as i64, pos], |r| r.get(0))?.collect::<std::result::Result<_, _>>()?;
        Ok((ids, total))
    })?;
    Ok(
        json!({"accountId": args["accountId"], "queryState": s.state(acct, TY_CALNOTE)?.to_string(), "canCalculateChanges": false, "position": pos, "ids": ids.into_iter().map(|i| id('n', i as u64)).collect::<Vec<_>>(), "total": total}),
    )
}

pub fn notification_get(s: &Store, acct: u32, args: &Value) -> M {
    let keep: Option<Vec<&str>> = args["properties"]
        .as_array()
        .map(|p| p.iter().filter_map(Value::as_str).collect());
    let pick = |mut v: Value| {
        if let (Some(k), Some(o)) = (&keep, v.as_object_mut()) {
            o.retain(|name, _| name == "id" || k.contains(&name.as_str()));
        }
        v
    };
    let (mut list, mut not_found) = (vec![], vec![]);
    s.read(|c| {
        match args["ids"].as_array() {
            None => {
                let mut st = c.prepare(&format!("SELECT {NOTIFICATION_COLS} FROM calendar_notifications WHERE account_id=? ORDER BY id LIMIT ?"))?;
                for r in st.query_map(params![acct, MAX_OBJECTS as i64], notification_json)? {
                    list.push(pick(r?));
                }
            }
            Some(ids) if ids.len() > MAX_OBJECTS => return Err("requestTooLarge".into()),
            Some(ids) => {
                for raw in ids.iter().filter_map(Value::as_str) {
                    let n = parse_id('n', raw).and_then(|n| c.query_row(&format!("SELECT {NOTIFICATION_COLS} FROM calendar_notifications WHERE account_id=? AND id=?"), params![acct, n as i64], notification_json).optional().ok().flatten());
                    match n {
                        Some(v) => list.push(pick(v)),
                        None => not_found.push(raw.to_string()),
                    }
                }
            }
        }
        Ok(())
    })
    .map_err(|e| if e.to_string() == "requestTooLarge" { MErr("requestTooLarge", "ask for fewer notifications".into()) } else { MErr::from(e) })?;
    Ok(
        json!({"accountId": args["accountId"], "state": s.state(acct, TY_CALNOTE)?.to_string(), "list": list, "notFound": not_found}),
    )
}

/// Notifications are only ever acknowledged (deleted) by the user.
pub fn notification_set(s: &Store, acct: u32, args: &Value) -> M {
    let old = s.state(acct, TY_CALNOTE)?;
    let (mut destroyed, mut not_destroyed) = (vec![], Map::new());
    s.txn(|t| {
        for raw in args["destroy"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            let n = parse_id('n', raw);
            let gone = n
                .map(|n| {
                    t.tx.execute(
                        "DELETE FROM calendar_notifications WHERE account_id=? AND id=?",
                        params![acct, n as i64],
                    )
                })
                .transpose()?
                .unwrap_or(0)
                > 0;
            if gone {
                t.change(acct, TY_CALNOTE, n.unwrap_or(0), Kind::Destroyed);
                destroyed.push(raw.to_string());
            } else {
                not_destroyed.insert(raw.to_string(), json!({"type": "notFound"}));
            }
        }
        Ok(())
    })?;
    let refused = |k: &str| -> Map<String, Value> {
        args[k]
            .as_object()
            .into_iter()
            .flatten()
            .map(|(c, _)| (c.clone(), json!({"type": "forbidden"})))
            .collect()
    };
    Ok(
        json!({"accountId": args["accountId"], "oldState": old.to_string(), "newState": s.state(acct, TY_CALNOTE)?.to_string(), "created": null, "updated": null,
        "destroyed": if destroyed.is_empty() { Value::Null } else { json!(destroyed) }, "notCreated": nul(refused("create")), "notUpdated": nul(refused("update")), "notDestroyed": nul(not_destroyed)}),
    )
}

/// `CalendarEvent/parse`: read uploaded `.ics` files (or the calendar part of a received message) as events. Each event carries the iTIP `method` if the file had one.
pub fn event_parse(s: &Store, acct: u32, args: &Value) -> M {
    let ids = args["blobIds"].as_array().ok_or_else(|| bad("blobIds"))?;
    if ids.len() > MAX_OBJECTS {
        return Err(MErr("requestTooLarge", "too many blobIds".into()));
    }
    let (mut parsed, mut not_parsable, mut not_found) = (Map::new(), vec![], vec![]);
    for raw in ids.iter().filter_map(Value::as_str) {
        match crate::jmap::load_blob(s, acct, raw)? {
            None => not_found.push(raw.to_string()),
            Some((bytes, _)) => match std::str::from_utf8(&bytes)
                .ok()
                .and_then(|t| crate::icsparse::parse(t).ok())
                .filter(|c| !c.events.is_empty())
            {
                None => not_parsable.push(raw.to_string()),
                Some(c) => {
                    let events: Vec<Value> = c
                        .events
                        .into_iter()
                        .map(|p| {
                            let mut e = p.event;
                            if let Some(m) = &c.method {
                                e.insert("method".into(), json!(m));
                            }
                            Value::Object(e)
                        })
                        .collect();
                    parsed.insert(raw.to_string(), Value::Array(events));
                }
            },
        }
    }
    Ok(
        json!({"accountId": args["accountId"], "parsed": nul(parsed), "notParsable": not_parsable, "notFound": not_found}),
    )
}

/// The addresses the account may invite from: its own and its aliases, as `mailto:` scheduling addresses.
pub fn identity_get(s: &Store, acct: u32, args: &Value) -> M {
    let idents = s.identities(acct)?;
    let all: Vec<Value> = idents.iter().enumerate().map(|(i, (ident, email))| json!({"id": ident, "name": "", "sendTo": {"imip": format!("mailto:{email}")}, "isDefault": i == 0})).collect();
    let (list, not_found): (Vec<Value>, Vec<Value>) = match args["ids"].as_array() {
        None => (all, vec![]),
        Some(ids) => {
            let (mut found, mut missing) = (vec![], vec![]);
            for raw in ids.iter().filter_map(Value::as_str) {
                match all.iter().find(|x| x["id"] == raw) {
                    Some(x) => found.push(x.clone()),
                    None => missing.push(json!(raw)),
                }
            }
            (found, missing)
        }
    };
    Ok(json!({"accountId": args["accountId"], "state": "0", "list": list, "notFound": not_found}))
}

/// The default participant identity is the account's own address; choosing another is accepted but not remembered.
pub fn identity_set(args: &Value) -> M {
    let forbidden: Map<String, Value> = args["create"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(k, _)| (k.clone(), json!({"type": "forbidden"})))
        .collect();
    Ok(
        json!({"accountId": args["accountId"], "oldState": "0", "newState": "0", "created": null, "updated": null, "destroyed": null, "notCreated": nul(forbidden)}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_are_parsed_strictly() {
        for (s, secs) in [
            ("PT0S", 0),
            ("PT1H", 3600),
            ("PT1H30M", 5400),
            ("P1D", 86_400),
            ("P1DT2H30M15S", 86_400 + 9015),
            ("P1W", 604_800),
            ("P2W3D", 2 * 604_800 + 3 * 86_400),
            ("PT90M", 5400),
            ("P0D", 0),
        ] {
            assert_eq!(duration_secs(s), Some(secs), "{s}");
        }
        for s in [
            "",
            "P",
            "PT",
            "1H",
            "P1Y",
            "P1M",
            "PT1H1D",
            "PT1M1H",
            "P-1D",
            "P1.5D",
            "P1DT",
            "PTH",
            "P1D1D",
            "pt1h",
            "P1S",
            "PT1",
            "P99999999999999999999D",
        ] {
            assert_eq!(duration_secs(s), None, "{s} must be refused");
        }
    }

    #[test]
    fn local_times_become_utc_with_the_rules_of_their_zone() {
        let at = |s: &str, z: Option<&str>| local_to_utc(s, z).unwrap();
        let iso = |t: i64| rfc3339(t);
        assert_eq!(
            iso(at("2026-03-01T10:00:00", Some("Europe/Berlin"))),
            "2026-03-01T09:00:00Z"
        ); // winter: UTC+1
        assert_eq!(
            iso(at("2026-07-01T10:00:00", Some("Europe/Berlin"))),
            "2026-07-01T08:00:00Z"
        ); // summer: UTC+2
        assert_eq!(iso(at("2026-03-01T10:00:00", None)), "2026-03-01T10:00:00Z"); // floating is read as UTC
        assert_eq!(
            iso(at("2026-03-08T02:30:00", Some("America/New_York"))),
            "2026-03-08T07:30:00Z"
        ); // does not exist: moves forward to 03:30 EDT
        assert_eq!(
            iso(at("2026-11-01T01:30:00", Some("America/New_York"))),
            "2026-11-01T05:30:00Z"
        ); // happens twice: the earlier (EDT)
        assert_eq!(
            iso(at("2026-03-01T10:00", Some("Asia/Kolkata"))),
            "2026-03-01T04:30:00Z"
        ); // half-hour zone, no seconds
        for bad in [
            "2026-03-01T10:00:00Z",
            "2026-03-01",
            "garbage",
            "2026-13-01T10:00:00",
            "",
        ] {
            assert!(local_to_utc(bad, None).is_err(), "{bad}");
        }
        assert!(local_to_utc("2026-03-01T10:00:00", Some("Mars/Olympus")).is_err());
    }

    #[test]
    fn timing_covers_all_day_series_and_tasks() {
        let m = |v: Value| v.as_object().unwrap().clone();
        let all_day = timing(&m(
            json!({"start": "2026-03-02T00:00:00", "duration": "P1D", "showWithoutTime": true}),
        ))
        .unwrap();
        assert_eq!(
            (all_day.0.map(rfc3339), all_day.1.map(rfc3339), all_day.2),
            (
                Some("2026-03-02T00:00:00Z".into()),
                Some("2026-03-03T00:00:00Z".into()),
                false
            )
        );
        let series = timing(&m(json!({"start": "2026-03-02T10:00:00", "timeZone": "Europe/Berlin", "duration": "PT1H", "recurrenceRule": {"frequency": "weekly", "until": "2026-04-30T10:00:00"}}))).unwrap();
        assert_eq!(
            (series.2, series.3.map(rfc3339)),
            (true, Some("2026-04-30T08:00:00Z".into()))
        );
        let by_list = timing(&m(json!({"start": "2026-03-02T10:00:00", "recurrenceRules": [{"frequency": "daily", "count": 5}]}))).unwrap();
        assert_eq!((by_list.2, by_list.3), (true, None)); // counted, not dated: treated as running on
        let task = timing(&m(json!({"@type": "Task", "due": "2026-03-02T10:00:00"}))).unwrap();
        assert_eq!((task.0, task.1, task.2), (None, None, false));
        assert!(
            timing(&m(
                json!({"start": "2026-03-02T10:00:00", "duration": "1 hour"})
            ))
            .is_err()
        );
        assert!(
            timing(&m(
                json!({"start": "2026-03-02T10:00:00", "timeZone": "Nope/Nope"})
            ))
            .is_err()
        );
    }

    #[test]
    fn only_the_probe_id_looks_synthetic() {
        assert!(looks_synthetic("h333333") && looks_synthetic("h0a1b2c"));
        for s in ["v1", "vzzzz", "h", "h33", "hello", "h33333g", "c1", ""] {
            assert!(!looks_synthetic(s), "{s}");
        }
    }
}
