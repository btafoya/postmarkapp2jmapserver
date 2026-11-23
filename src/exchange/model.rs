//! What EWS, ActiveSync and MAPI share (DESIGN-exchange.md sections 4 to 7): an account's folders and items seen through the JMAP method layer, the change
//! feed, and the iCalendar/vCard adapters. Nothing here reads a mail, calendar or contact table: every read and write is a `jmap_mail::call`, so quota, sharing,
//! recovery and the change log behave as they do for JMAP.

use crate::{
    jmap::account_id,
    jmap_mail::{self, MErr},
    store::{Store, TY_ABOOK, TY_CALENDAR, TY_CALEVENT, TY_CONTACT, TY_EMAIL, TY_MAILBOX},
};
use calcard::{icalendar::ICalendar, jscalendar::JSCalendar, jscontact::JSContact, vcard::VCard};
use serde_json::{Map, Value, json};

/// One signed-in account, as the protocols see it.
#[derive(Clone, Copy)]
pub struct Acct<'a> {
    pub store: &'a Store,
    pub id: u32,
}

impl Acct<'_> {
    /// One JMAP method call; `accountId` is filled in. Err is `"<type>: <description>"`, fit for logs, never for the client.
    pub fn call(&self, method: &str, mut args: Value) -> Result<Value, String> {
        args["accountId"] = json!(account_id(self.id));
        jmap_mail::call(self.store, self.id, method, &args)
            .map_err(|MErr(t, d)| format!("{t}: {d}"))
    }

    /// The JMAP state of a data type, which is the sync watermark (`Email`, `Mailbox`, `CalendarEvent`, `Calendar`, `ContactCard`, `AddressBook`).
    pub fn state(&self, ty: &str) -> Result<String, String> {
        let t = match ty {
            "Email" => TY_EMAIL,
            "Mailbox" => TY_MAILBOX,
            "CalendarEvent" => TY_CALEVENT,
            "Calendar" => TY_CALENDAR,
            "ContactCard" => TY_CONTACT,
            "AddressBook" => TY_ABOOK,
            _ => return Err(format!("no state for {ty}")),
        };
        self.store
            .state(self.id, t)
            .map(|s| s.to_string())
            .map_err(|e| e.to_string())
    }

    /// What changed in a data type since a state. Err("cannotCalculateChanges..") means the client must resync in full.
    pub fn changes(&self, ty: &str, since: &str) -> Result<Changes, String> {
        let r = self.call(&format!("{ty}/changes"), json!({"sinceState": since}))?;
        let ids = |k: &str| {
            r[k].as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default()
        };
        Ok(Changes {
            created: ids("created"),
            updated: ids("updated"),
            destroyed: ids("destroyed"),
            state: r["newState"].as_str().unwrap_or(since).to_string(),
            more: r["hasMoreChanges"].as_bool().unwrap_or(false),
        })
    }
}

#[derive(Debug, Default, PartialEq)]
pub struct Changes {
    pub created: Vec<String>,
    pub updated: Vec<String>,
    pub destroyed: Vec<String>,
    pub state: String,
    pub more: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Mail,
    Calendar,
    Contacts,
    Tasks,
    Notes,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Folder {
    /// The JMAP id of a mail folder, calendar or address book; a Tasks folder is `t` plus its calendar's digits.
    pub id: String,
    pub name: String,
    pub kind: Kind,
    /// JMAP role of a mail folder (`inbox`, `sent`, ...).
    pub role: Option<String>,
    pub default: bool,
}

/// All folders of an account. Tasks are shown as one folder over the default calendar's tasks (a calendar holds events and tasks; `Kind::Calendar` lists only events).
pub fn folders(a: &Acct) -> Result<Vec<Folder>, String> {
    let list = |m: &str| -> Result<Vec<Value>, String> {
        Ok(a.call(m, json!({"ids": null}))?["list"]
            .as_array()
            .cloned()
            .unwrap_or_default())
    };
    let mut out = Vec::new();
    for m in list("Mailbox/get")? {
        let role = m["role"].as_str().map(String::from);
        out.push(Folder {
            id: m["id"].as_str().unwrap_or_default().into(),
            name: m["name"].as_str().unwrap_or_default().into(),
            kind: if role.as_deref() == Some("notes") {
                Kind::Notes
            } else {
                Kind::Mail
            },
            default: role.as_deref() == Some("inbox"),
            role,
        });
    }
    for c in list("Calendar/get")? {
        let (id, default) = (
            c["id"].as_str().unwrap_or_default().to_string(),
            c["isDefault"].as_bool().unwrap_or(false),
        );
        let name = c["name"].as_str().unwrap_or_default().to_string();
        if default {
            out.push(Folder {
                id: format!("t{}", &id[1..]),
                name: "Tasks".into(),
                kind: Kind::Tasks,
                role: None,
                default: true,
            });
        }
        out.push(Folder {
            id,
            name,
            kind: Kind::Calendar,
            role: None,
            default,
        });
    }
    for b in list("AddressBook/get")? {
        out.push(Folder {
            id: b["id"].as_str().unwrap_or_default().into(),
            name: b["name"].as_str().unwrap_or_default().into(),
            kind: Kind::Contacts,
            role: None,
            default: b["isDefault"].as_bool().unwrap_or(false),
        });
    }
    Ok(out)
}

/// The notes folder of an account, made when a client first needs it (decided: folders appear only when asked for).
pub fn ensure_notes(a: &Acct) -> Result<String, String> {
    let id = a
        .store
        .mailbox_id_or_create(a.id, "notes", "Notes")
        .map_err(|e| e.to_string())?;
    Ok(format!("m{id:x}"))
}

/// The ids of the items in a folder. Mail and notes are mailbox members; contacts are an address book's cards; events and tasks are a calendar's objects of that `@type`.
pub fn members(a: &Acct, f: &Folder) -> Result<Vec<String>, String> {
    let ids = |r: Value| {
        r["ids"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default()
    };
    match f.kind {
        Kind::Mail | Kind::Notes => Ok(ids(a.call(
            "Email/query",
            json!({"filter": {"inMailbox": f.id}, "limit": 10000}),
        )?)),
        Kind::Contacts => Ok(ids(a.call(
            "ContactCard/query",
            json!({"filter": {"inAddressBook": f.id}, "limit": 10000}),
        )?)),
        Kind::Calendar | Kind::Tasks => {
            let (cal, want) = if f.kind == Kind::Tasks {
                (format!("c{}", &f.id[1..]), "Task")
            } else {
                (f.id.clone(), "Event")
            };
            let all = ids(a.call(
                "CalendarEvent/query",
                json!({"filter": {"inCalendars": [cal]}, "limit": 10000}),
            )?);
            let got = a.call(
                "CalendarEvent/get",
                json!({"ids": all, "properties": ["@type"]}),
            )?;
            Ok(got["list"]
                .as_array()
                .map(|l| {
                    l.iter()
                        .filter(|o| o["@type"].as_str().unwrap_or("Event") == want)
                        .filter_map(|o| o["id"].as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default())
        }
    }
}

// --- iCalendar and vCard adapters (DESIGN-exchange.md section 6) ---

/// Keys the server owns or derives; not part of the object a client exchanges.
const SERVER_KEYS: [&str; 5] = ["id", "calendarIds", "utcStart", "utcEnd", "iCalendar"];

fn obj(v: &Value) -> Result<Map<String, Value>, String> {
    v.as_object()
        .cloned()
        .ok_or_else(|| "not an object".to_string())
}

/// A stored JSCalendar object (event or task) as iCalendar text. calcard wants the JSCalendar 2.0 draft shapes: one `recurrenceRule` and `calendarAddress` on
/// participants, where the store keeps RFC 8984 lists and `email`/`sendTo`.
pub fn jscal_to_ical(v: &Value) -> Result<String, String> {
    let mut o = obj(v)?;
    for k in SERVER_KEYS {
        o.remove(k);
    }
    for (plural, singular) in [
        ("recurrenceRules", "recurrenceRule"),
        ("excludedRecurrenceRules", "excludedRecurrenceRule"),
    ] {
        if let Some(Value::Array(rules)) = o.remove(plural) {
            if let Some(first) = rules.into_iter().next() {
                o.entry(singular).or_insert(first);
            }
        }
    }
    if let Some(Value::Object(reply)) = o.remove("replyTo") {
        if let Some(addr) = reply.get("imip").cloned() {
            o.entry("organizerCalendarAddress").or_insert(addr);
        }
    }
    if let Some(Value::Object(ps)) = o.get_mut("participants") {
        for p in ps.values_mut().filter_map(Value::as_object_mut) {
            if !p.contains_key("calendarAddress") {
                if let Some(e) = p.get("email").and_then(Value::as_str) {
                    let addr = format!("mailto:{e}");
                    p.insert("calendarAddress".into(), json!(addr));
                }
            }
            p.remove("sendTo");
        }
    }
    let text = serde_json::to_string(&Value::Object(o)).map_err(|e| e.to_string())?;
    let js =
        JSCalendar::<String, String>::parse(&text).map_err(|e| format!("jscalendar: {e:?}"))?;
    Ok(js
        .into_icalendar()
        .map_err(|e| format!("icalendar: {e:?}"))?
        .to_string())
}

/// iCalendar text as the JSCalendar objects the store keeps (one per UID; a series and its changed occurrences are one).
pub fn ical_to_jscal(text: &str) -> Result<Vec<Value>, String> {
    let ic = ICalendar::parse(text).map_err(|e| format!("icalendar: {e:?}"))?;
    let js = serde_json::to_value(&ic.into_jscalendar::<String, String>().0)
        .map_err(|e| e.to_string())?;
    let entries = match js.get("entries") {
        Some(Value::Array(e)) => e.clone(),
        _ => vec![js],
    };
    entries.iter().map(|e| back_to_store(obj(e)?)).collect()
}

fn back_to_store(mut o: Map<String, Value>) -> Result<Value, String> {
    o.remove("iCalendar");
    if let Some(r) = o.remove("recurrenceRule") {
        o.insert("recurrenceRules".into(), json!([r]));
    }
    if let Some(r) = o.remove("excludedRecurrenceRule") {
        o.insert("excludedRecurrenceRules".into(), json!([r]));
    }
    if let Some(Value::String(addr)) = o.remove("organizerCalendarAddress") {
        o.insert("replyTo".into(), json!({"imip": addr}));
    }
    if let Some(Value::Object(ps)) = o.get_mut("participants") {
        for p in ps.values_mut().filter_map(Value::as_object_mut) {
            p.remove("iCalendar");
            if let Some(Value::String(addr)) = p.get("calendarAddress").cloned() {
                let e = addr.strip_prefix("mailto:").unwrap_or(&addr).to_string();
                p.entry("email").or_insert(json!(e));
                p.entry("sendTo").or_insert(json!({"imip": addr}));
            }
        }
    }
    Ok(Value::Object(o))
}

/// A stored JSContact card as vCard text.
pub fn jscontact_to_vcard(v: &Value) -> Result<String, String> {
    let mut o = obj(v)?;
    for k in ["id", "addressBookIds"] {
        o.remove(k);
    }
    let text = serde_json::to_string(&Value::Object(o)).map_err(|e| e.to_string())?;
    let js = JSContact::<String, String>::parse(&text).map_err(|e| format!("jscontact: {e:?}"))?;
    Ok(js
        .into_vcard()
        .map_err(|e| format!("vcard: {e:?}"))?
        .to_string())
}

/// vCard text as a JSContact card, without calcard's `vCard` bookkeeping.
pub fn vcard_to_jscontact(text: &str) -> Result<Value, String> {
    let v = VCard::parse(text).map_err(|e| format!("vcard: {e:?}"))?;
    let mut o = obj(
        &serde_json::to_value(&v.into_jscontact::<String, String>().0)
            .map_err(|e| e.to_string())?,
    )?;
    o.remove("vCard");
    Ok(Value::Object(o))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn acct() -> (tempfile::TempDir, Store, u32) {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(dir.path()).unwrap();
        s.create_domain("d.org").unwrap();
        let a = s.create_account("uma@d.org").unwrap();
        (dir, s, a)
    }

    #[test]
    fn a_weekly_meeting_survives_ical_and_back() {
        let ev = json!({"@type": "Event", "uid": "u1", "title": "Standup", "start": "2026-03-02T10:00:00", "timeZone": "Europe/Berlin", "duration": "PT1H",
            "recurrenceRules": [{"@type": "RecurrenceRule", "frequency": "weekly", "until": "2026-04-30T10:00:00"}],
            "replyTo": {"imip": "mailto:ann@x.test"},
            "alerts": {"a1": {"@type": "Alert", "trigger": {"@type": "OffsetTrigger", "offset": "-PT15M"}, "action": "display"}},
            "participants": {"p1": {"@type": "Participant", "name": "Ann", "email": "ann@x.test", "roles": {"owner": true}, "sendTo": {"imip": "mailto:ann@x.test"}},
                             "p2": {"@type": "Participant", "name": "Bob", "email": "bob@x.test", "roles": {"attendee": true}, "participationStatus": "needs-action", "expectReply": true}},
            "id": "v1", "calendarIds": {"c1": true}, "utcStart": "2026-03-02T09:00:00Z"});
        let ical = jscal_to_ical(&ev).unwrap();
        assert!(
            ical.contains("RRULE:FREQ=WEEKLY")
                && ical.contains("ATTENDEE")
                && ical.contains("ORGANIZER"),
            "{ical}"
        );
        let back = ical_to_jscal(&ical).unwrap().remove(0);
        assert_eq!(back["title"], "Standup");
        assert_eq!(back["recurrenceRules"][0]["frequency"], "weekly");
        assert_eq!(back["replyTo"]["imip"], "mailto:ann@x.test");
        let emails: Vec<_> = back["participants"]
            .as_object()
            .unwrap()
            .values()
            .map(|p| p["email"].as_str().unwrap().to_string())
            .collect();
        assert!(
            emails.contains(&"bob@x.test".to_string())
                && emails.contains(&"ann@x.test".to_string()),
            "{back}"
        );
        assert!(
            back.get("id").is_none()
                && back.get("iCalendar").is_none()
                && back.get("recurrenceRule").is_none()
        );
    }

    #[test]
    fn what_outlook_sends_becomes_what_the_store_keeps() {
        let ics = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:o1\r\nDTSTART:20260302T100000Z\r\nDTEND:20260302T110000Z\r\nSUMMARY:M\r\nORGANIZER;CN=Ann:mailto:ann@x.test\r\nATTENDEE;CN=Bob;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:bob@x.test\r\nRRULE:FREQ=DAILY;COUNT=3\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let ev = ical_to_jscal(ics).unwrap().remove(0);
        assert_eq!(
            (
                ev["uid"].as_str(),
                ev["recurrenceRules"][0]["count"].as_i64()
            ),
            (Some("o1"), Some(3))
        );
        assert_eq!(ev["replyTo"]["imip"], "mailto:ann@x.test");
        assert!(
            ev["participants"]
                .as_object()
                .unwrap()
                .values()
                .any(|p| p["email"] == "bob@x.test" && p["sendTo"]["imip"] == "mailto:bob@x.test"),
            "{ev}"
        );
    }

    #[test]
    fn tasks_all_day_events_and_contacts_round_trip() {
        let task = jscal_to_ical(&json!({"@type": "Task", "uid": "t1", "title": "Do it", "due": "2026-03-05T09:00:00", "timeZone": "UTC", "progress": "needs-action", "percentComplete": 0})).unwrap();
        assert!(task.contains("BEGIN:VTODO"), "{task}");
        let t = ical_to_jscal(&task).unwrap().remove(0);
        assert_eq!(
            (t["@type"].as_str(), t["title"].as_str()),
            (Some("Task"), Some("Do it"))
        );
        let day = jscal_to_ical(&json!({"@type": "Event", "uid": "u3", "title": "Off", "start": "2026-03-02T00:00:00", "duration": "P1D", "showWithoutTime": true})).unwrap();
        assert_eq!(ical_to_jscal(&day).unwrap()[0]["showWithoutTime"], true);

        let card = json!({"@type": "Card", "version": "1.0", "uid": "c1", "kind": "individual", "name": {"full": "Ann Lee", "components": [{"kind": "given", "value": "Ann"}, {"kind": "surname", "value": "Lee"}]},
            "emails": {"e1": {"address": "ann@x.test", "contexts": {"work": true}}}, "phones": {"p1": {"number": "+15551234", "features": {"mobile": true}}},
            "media": {"m1": {"kind": "photo", "uri": "data:image/png;base64,iVBORw0KGgo="}}, "id": "k1", "addressBookIds": {"r1": true}});
        let v = jscontact_to_vcard(&card).unwrap();
        let back = vcard_to_jscontact(&v).unwrap();
        assert_eq!(
            (
                back["emails"]["e1"]["address"].as_str(),
                back["media"]["m1"]["uri"].as_str()
            ),
            (
                Some("ann@x.test"),
                Some("data:image/png;base64,iVBORw0KGgo=")
            )
        );
        assert!(back.get("vCard").is_none() && back.get("id").is_none());
    }

    #[test]
    fn folders_list_mail_calendars_books_and_a_tasks_folder() {
        let (_d, s, id) = acct();
        let a = Acct { store: &s, id };
        let f = folders(&a).unwrap();
        assert!(
            f.iter()
                .any(|f| f.kind == Kind::Mail && f.role.as_deref() == Some("inbox") && f.default)
        );
        let cal = f
            .iter()
            .find(|f| f.kind == Kind::Calendar && f.default)
            .expect("default calendar");
        let tasks = f
            .iter()
            .find(|f| f.kind == Kind::Tasks)
            .expect("tasks folder");
        assert_eq!(&tasks.id[1..], &cal.id[1..]);
        assert!(f.iter().any(|f| f.kind == Kind::Contacts && f.default));
        assert!(
            !f.iter().any(|f| f.kind == Kind::Notes),
            "notes appear only when a client asks"
        );
        let notes = ensure_notes(&a).unwrap();
        assert_eq!(ensure_notes(&a).unwrap(), notes);
        assert!(
            folders(&a)
                .unwrap()
                .iter()
                .any(|f| f.kind == Kind::Notes && f.id == notes)
        );
    }

    #[test]
    fn members_split_events_from_tasks_and_changes_follow_the_log() {
        let (_d, s, id) = acct();
        let a = Acct { store: &s, id };
        let f = folders(&a).unwrap();
        let cal = f
            .iter()
            .find(|f| f.kind == Kind::Calendar && f.default)
            .unwrap()
            .clone();
        let tasks = f.iter().find(|f| f.kind == Kind::Tasks).unwrap().clone();
        let before = a.state("CalendarEvent").unwrap();
        let r = a
            .call("CalendarEvent/set", json!({"create": {
                "e": {"@type": "Event", "title": "Lunch", "start": "2026-03-02T12:00:00", "duration": "PT1H", "calendarIds": {cal.id.clone(): true}},
                "t": {"@type": "Task", "title": "Pay", "due": "2026-03-05T09:00:00", "calendarIds": {cal.id.clone(): true}}}}))
            .unwrap();
        assert!(
            r["notCreated"].is_null()
                || r["notCreated"]
                    .as_object()
                    .map(|o| o.is_empty())
                    .unwrap_or(true),
            "{r}"
        );
        assert_eq!(members(&a, &cal).unwrap().len(), 1);
        assert_eq!(members(&a, &tasks).unwrap().len(), 1);
        let ch = a.changes("CalendarEvent", &before).unwrap();
        assert_eq!(ch.created.len(), 2);
        assert_eq!(
            a.changes("CalendarEvent", &ch.state).unwrap(),
            Changes {
                state: ch.state.clone(),
                ..Default::default()
            }
        );
    }
}
