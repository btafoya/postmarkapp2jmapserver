//! Email reminders: an event alert with `"action": "email"` is mailed to the account's own address when it falls due.
//! ponytail: single events only; a recurring series would need the occurrence expansion the server leaves to clients (upgrade: expand next occurrences here).

use crate::store::{Result, Store, now};
use rusqlite::params;
use serde_json::{Map, Value};

/// Alerts further than this before the event are ignored, and so are events further away: it bounds the scan.
const HORIZON: i64 = 30 * 86_400;
/// Pages of events looked at per pass; the rest wait for the next pass (a minute later), so a huge calendar cannot make every pass expensive.
const MAX_PAGES: usize = 10;

/// Where the last pass stopped: (utc_start, account, event).
pub struct Cursor(i64, i64, i64);

impl Default for Cursor {
    fn default() -> Self {
        Cursor(i64::MIN, 0, 0)
    }
}
/// Events scanned per pass.
#[cfg(not(test))]
const BATCH: i64 = 500;
#[cfg(test)]
const BATCH: i64 = 2;

/// When an alert fires (epoch seconds), or None if it is not an email alert or cannot be understood.
fn fire_time(alert: &Value, start: i64, end: i64) -> Option<i64> {
    if alert.get("action").and_then(Value::as_str) != Some("email")
        || alert.get("acknowledged").is_some()
    {
        return None;
    }
    let t = alert.get("trigger")?;
    if let Some(when) = t.get("when").and_then(Value::as_str) {
        return crate::jmap_mail::parse_rfc3339(when);
    }
    let off = t.get("offset")?.as_str()?;
    let (neg, digits) = match off.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, off.strip_prefix('+').unwrap_or(off)),
    };
    let secs = crate::calendar::duration_secs(digits)?.min(HORIZON);
    let base = if t.get("relativeTo").and_then(Value::as_str) == Some("end") {
        end
    } else {
        start
    };
    Some(if neg { base - secs } else { base + secs })
}

fn body(ev: &Map<String, Value>, start: i64) -> String {
    let text = |k: &str| {
        ev.get(k)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    };
    let mut out = format!(
        "{}\nStarts: {} UTC",
        text("title").unwrap_or("Event"),
        crate::jmap_mail::rfc3339(start)
            .replace('T', " ")
            .trim_end_matches('Z')
    );
    if let (Some(s), Some(z)) = (text("start"), text("timeZone")) {
        out.push_str(&format!(" ({} {z})", s.replace('T', " ")));
    }
    let places: Vec<&str> = ev
        .get("locations")
        .and_then(Value::as_object)
        .into_iter()
        .flat_map(|m| m.values())
        .filter_map(|l| l.get("name").and_then(Value::as_str))
        .collect();
    if !places.is_empty() {
        out.push_str(&format!("\nWhere: {}", places.join("; ")));
    }
    if let Some(d) = text("description") {
        out.push_str(&format!("\n\n{}", d.chars().take(2000).collect::<String>()));
    }
    out
}

impl Store {
    /// Mail every email alert that has come due and not been mailed yet. Returns how many were queued.
    /// An alert is recorded as handled only after it is queued, so a failure is retried on the next pass until the event is over.
    #[cfg(test)]
    pub fn send_due_reminders(&self, at: i64) -> Result<usize> {
        self.send_due_reminders_from(at, &mut Cursor::default())
    }

    /// One bounded pass: at most `MAX_PAGES` pages of events, continuing from where the last pass stopped (the cursor wraps to the start when the end is reached).
    pub fn send_due_reminders_from(&self, at: i64, cursor: &mut Cursor) -> Result<usize> {
        use mail_builder::MessageBuilder;
        let mut sent = 0;
        let mut capped: Vec<u32> = vec![];
        // Walked in pages by a cursor, so events already dealt with cannot fill a page and hide the ones behind them (one account cannot starve another).
        let mut pages = 0;
        loop {
            if pages == MAX_PAGES {
                break; // the next pass carries on from the cursor
            }
            pages += 1;
            let rows: Vec<(u32, i64, String, i64, i64)> = self.read(|c| {
            let mut st = c.prepare(
                "SELECT account_id, id, event, utc_start, COALESCE(utc_end, utc_start) FROM calendar_events
                 WHERE recurring=0 AND utc_start IS NOT NULL AND utc_start<=? AND COALESCE(utc_end, utc_start)>? AND instr(event, '\"email\"')>0
                   AND (utc_start, account_id, id) > (?,?,?) ORDER BY utc_start, account_id, id LIMIT ?",
            )?;
            Ok(st.query_map(params![at + HORIZON, at, cursor.0, cursor.1, cursor.2, BATCH], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))?.collect::<std::result::Result<_, _>>()?)
        })?;
            let Some(&(la, li, _, ls, _)) = rows.last() else {
                *cursor = Cursor::default(); // reached the end: start again next pass
                break;
            };
            *cursor = Cursor(ls, la as i64, li);
            for (acct, id, json, start, end) in rows {
                if capped.contains(&acct) {
                    continue; // before parsing: an account at its hourly cap costs nothing more
                }
                let Ok(Value::Object(ev)) = serde_json::from_str::<Value>(&json) else {
                    continue;
                };
                if ev.get("status").and_then(Value::as_str) == Some("cancelled") {
                    continue;
                }
                for (alert_id, alert) in ev
                    .get("alerts")
                    .and_then(Value::as_object)
                    .into_iter()
                    .flatten()
                {
                    let Some(fire) = fire_time(alert, start, end) else {
                        continue;
                    };
                    // Not yet due, or so long overdue that its record would already be pruned (which would send it again).
                    if fire > at || fire < at - HORIZON {
                        continue;
                    }
                    let done = self.read(|c| Ok(c.query_row("SELECT COUNT(*) FROM calendar_reminders WHERE account_id=? AND event_id=? AND alert_id=? AND fire_at=?", params![acct, id, alert_id, fire], |r| r.get::<_, i64>(0))? > 0))?;
                    if done {
                        continue;
                    }
                    if !self.take_auto_slot(acct, "reminder")? {
                        capped.push(acct);
                        break;
                    }
                    let me: String = self.read(|c| {
                        Ok(
                            c.query_row("SELECT email FROM accounts WHERE id=?", [acct], |r| {
                                r.get(0)
                            })?,
                        )
                    })?;
                    let title = ev
                        .get("title")
                        .and_then(Value::as_str)
                        .unwrap_or("Event")
                        .chars()
                        .take(200)
                        .collect::<String>()
                        .replace(['\r', '\n'], " ");
                    let domain = me.split_once('@').map_or("localhost", |(_, d)| d);
                    let raw = MessageBuilder::new()
                        .from(me.clone())
                        .to(me.clone())
                        .subject(format!("Reminder: {title}"))
                        .message_id(format!(
                            "reminder-{}@{domain}",
                            crate::store::random_hex(8)?
                        ))
                        .date(at as u64)
                        .text_body(body(&ev, start))
                        .write_to_vec()?;
                    match crate::outbound::queue_many(self, acct, &raw, &me, &[me.clone()]) {
                        Ok(()) => {
                            self.txn(|t| {
                                t.tx.execute(
                                    "INSERT OR IGNORE INTO calendar_reminders VALUES (?,?,?,?)",
                                    params![acct, id, alert_id, fire],
                                )?;
                                // Records of events that are long over are not kept.
                                t.tx.execute(
                                    "DELETE FROM calendar_reminders WHERE fire_at<?",
                                    [at - 2 * HORIZON],
                                )?;
                                Ok(())
                            })?;
                            sent += 1;
                        }
                        Err(e) => tracing::warn!("reminder for event {id} not queued: {e}"),
                    }
                }
            }
        }
        Ok(sent)
    }
}

/// Check for due reminders every minute.
pub async fn run(store: std::sync::Arc<Store>) {
    let mut cursor = Cursor::default();
    loop {
        let s = store.clone();
        let c = std::mem::take(&mut cursor);
        match tokio::task::spawn_blocking(move || {
            let mut c = c;
            let r = s.send_due_reminders_from(now(), &mut c);
            (r, c)
        })
        .await
        {
            Ok((r, c)) => {
                cursor = c;
                match r {
                    Ok(n) if n > 0 => tracing::info!("queued {n} reminder(s)"),
                    Err(e) => tracing::warn!("reminders: {e}"),
                    _ => {}
                }
            }
            Err(e) => tracing::warn!("reminders: {e}"),
        }
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn setup() -> (tempfile::TempDir, Store, u32, String) {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(dir.path()).unwrap();
        let a = s.create_account("bob@example.com").unwrap();
        let cal = crate::calendar::calendar_get(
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

    fn create(s: &Store, a: u32, cal: &str, start: &str, extra: Value) {
        let mut ev = json!({"calendarIds": {cal: true}, "title": "Dentist\nBcc: x@evil.example", "start": start, "timeZone": "UTC", "duration": "PT1H"});
        ev.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let r = crate::calendar::event_set(s, a, &json!({"accountId": "x", "create": {"e": ev}}))
            .ok()
            .unwrap();
        assert!(r["created"]["e"].is_object(), "{}", r["notCreated"]);
    }

    fn queued(s: &Store) -> i64 {
        s.read(|c| Ok(c.query_row("SELECT COUNT(*) FROM submissions", [], |r| r.get(0))?))
            .unwrap()
    }

    #[test]
    fn email_alerts_are_mailed_once_when_due_and_only_to_the_owner() {
        let (_d, s, a, cal) = setup();
        let t0 = crate::jmap_mail::parse_rfc3339("2030-06-01T10:00:00Z").unwrap();
        let email = |off: &str| json!({"a1": {"trigger": {"offset": off, "relativeTo": "start"}, "action": "email"}});
        create(
            &s,
            a,
            &cal,
            "2030-06-01T10:00:00",
            json!({"alerts": email("-PT30M"), "locations": {"l": {"name": "Room 4"}}, "description": "Bring the X-rays"}),
        );
        // other kinds of alert, a series, and a cancelled event never produce mail
        create(
            &s,
            a,
            &cal,
            "2030-06-01T10:00:00",
            json!({"alerts": {"d": {"trigger": {"offset": "-PT30M"}, "action": "display"}}}),
        );
        create(
            &s,
            a,
            &cal,
            "2030-06-01T10:00:00",
            json!({"alerts": email("-PT30M"), "recurrenceRule": {"frequency": "weekly"}}),
        );
        create(
            &s,
            a,
            &cal,
            "2030-06-01T10:00:00",
            json!({"alerts": email("-PT30M"), "status": "cancelled"}),
        );

        assert_eq!(s.send_due_reminders(t0 - 31 * 60).unwrap(), 0); // not due yet
        assert_eq!(queued(&s), 0);
        assert_eq!(s.send_due_reminders(t0 - 29 * 60).unwrap(), 1);
        assert_eq!(queued(&s), 1);
        assert_eq!(s.send_due_reminders(t0 - 20 * 60).unwrap(), 0); // once only
        assert_eq!(s.send_due_reminders(t0 + 3 * 3600).unwrap(), 0); // and not after the event is over
        assert_eq!(queued(&s), 1);

        // what was queued: from and to the owner only
        let (from, rcpts): (String, String) = s
            .read(|c| {
                Ok(
                    c.query_row("SELECT from_email, rcpts FROM submissions", [], |r| {
                        Ok((r.get(0)?, r.get(1)?))
                    })?,
                )
            })
            .unwrap();
        assert_eq!(
            (from.as_str(), rcpts.as_str()),
            ("bob@example.com", r#"["bob@example.com"]"#)
        );
    }

    #[test]
    fn handled_events_cannot_hide_others_and_a_stale_absolute_alert_is_not_resent() {
        let (_d, s, a, cal) = setup();
        let t0 = crate::jmap_mail::parse_rfc3339("2030-06-01T10:00:00Z").unwrap();
        let email = json!({"a1": {"trigger": {"offset": "-PT30M"}, "action": "email"}});
        // more due events than a page holds, then one that is only due later in the same pass
        for _ in 0..3 {
            create(
                &s,
                a,
                &cal,
                "2030-06-01T10:00:00",
                json!({"alerts": email, "duration": "P2D"}),
            );
        }
        create(
            &s,
            a,
            &cal,
            "2030-06-01T10:05:00",
            json!({"alerts": email, "duration": "P2D"}),
        );
        assert_eq!(s.send_due_reminders(t0 - 10 * 60).unwrap(), 4); // all four, though a page holds two
        assert_eq!(s.send_due_reminders(t0 - 9 * 60).unwrap(), 0);
        // an absolute alert from years ago on a long event: ignored, and never sent again on later passes
        let (_d2, s2, a2, cal2) = setup();
        create(
            &s2,
            a2,
            &cal2,
            "2030-06-01T10:00:00",
            json!({"duration": "P900D", "alerts": {"w": {"trigger": {"when": "2030-01-01T00:00:00Z"}, "action": "email"}}}),
        );
        let late = crate::jmap_mail::parse_rfc3339("2030-06-01T10:00:00Z").unwrap() + 200 * 86_400;
        for i in 0..3 {
            assert_eq!(s2.send_due_reminders(late + i * 60).unwrap(), 0);
        }
    }

    #[test]
    fn a_pass_is_bounded_and_the_next_pass_carries_on() {
        let (_d, s, a, cal) = setup();
        let t0 = crate::jmap_mail::parse_rfc3339("2030-06-01T10:00:00Z").unwrap();
        let email = json!({"a1": {"trigger": {"offset": "-PT30M"}, "action": "email"}});
        let n = BATCH as usize * MAX_PAGES + 3; // more than one pass looks at
        for i in 0..n {
            create(
                &s,
                a,
                &cal,
                &format!("2030-06-01T10:{:02}:{:02}", i / 60, i % 60),
                json!({"alerts": email}),
            );
        }
        let mut cur = Cursor::default();
        let first = s.send_due_reminders_from(t0, &mut cur).unwrap();
        assert_eq!(first, BATCH as usize * MAX_PAGES);
        let second = s.send_due_reminders_from(t0, &mut cur).unwrap();
        assert_eq!(first + second, n);
        assert_eq!(s.send_due_reminders_from(t0, &mut cur).unwrap(), 0); // wrapped round: nothing left
    }

    #[test]
    fn offsets_relative_to_end_absolute_times_and_bad_alerts() {
        let (s, e) = (1_000_000i64, 1_003_600i64);
        let f = |a: Value| fire_time(&a, s, e);
        assert_eq!(
            f(json!({"action": "email", "trigger": {"offset": "-PT10M"}})),
            Some(s - 600)
        );
        assert_eq!(
            f(json!({"action": "email", "trigger": {"offset": "PT5M", "relativeTo": "end"}})),
            Some(e + 300)
        );
        assert_eq!(
            f(json!({"action": "email", "trigger": {"when": "2030-06-01T10:00:00Z"}})),
            crate::jmap_mail::parse_rfc3339("2030-06-01T10:00:00Z")
        );
        assert_eq!(
            f(json!({"action": "email", "trigger": {"offset": "-P999999D"}})),
            Some(s - HORIZON)
        ); // capped, not overflowing
        for bad in [
            json!({"action": "display", "trigger": {"offset": "-PT10M"}}),
            json!({"action": "email", "trigger": {"offset": "garbage"}}),
            json!({"action": "email"}),
            json!({"action": "email", "acknowledged": "2030-01-01T00:00:00Z", "trigger": {"offset": "-PT10M"}}),
        ] {
            assert_eq!(f(bad.clone()), None, "{bad}");
        }
    }
}
