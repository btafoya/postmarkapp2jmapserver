//! Audit copies of deleted events, contacts and tasks (REQUIREMENTS-exchange.md: "permanent delete, soft delete for auditing where law requires").
//!
//! Off by default: a domain with no `domain_retention` row deletes for good, as before. A domain with a row keeps the last stored object of everything
//! deleted from its accounts, through any protocol, for `days`. Only a superadmin reads the copies (each read is audited in the web UI), nobody restores
//! them, and nothing purges them but their own expiry, so a hold cannot be bypassed. Mail has its own recovery window (recovery.rs) and is not kept here.

use crate::store::{Result, Store};
use rusqlite::{Connection, OptionalExtension, params};

pub const MIN_DAYS: i64 = 30;
pub const MAX_DAYS: i64 = 3650;
/// What the form suggests: seven years.
pub const DEFAULT_DAYS: i64 = 2555;

/// Keep the stored object of an event or a contact that is about to be deleted. Called inside the deleting transaction, so either both happen or neither.
/// `kind` is `event` (events and tasks) or `contact`.
pub fn keep(c: &Connection, acct: u32, kind: &str, id: i64, now: i64) -> Result<()> {
    let days: Option<i64> = c
        .query_row(
            "SELECT r.days FROM accounts a JOIN domain_retention r ON r.domain_id=a.domain_id WHERE a.id=?",
            [acct],
            |r| r.get(0),
        )
        .optional()?;
    let Some(days) = days else { return Ok(()) };
    let sql = match kind {
        "event" => "SELECT uid, event FROM calendar_events WHERE account_id=? AND id=?",
        "contact" => "SELECT uid, card FROM contacts WHERE account_id=? AND id=?",
        _ => return Err(format!("unknown kind {kind}").into()),
    };
    let Some((uid, body)) = c
        .query_row(sql, params![acct, id], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })
        .optional()?
    else {
        return Ok(());
    };
    c.execute(
        "INSERT OR REPLACE INTO deleted_objects (account_id, kind, id, uid, deleted_at, expires_at, payload) VALUES (?,?,?,?,?,?,?)",
        params![acct, kind, id, uid, now, now + days * 86_400, body],
    )?;
    Ok(())
}

pub struct Kept {
    pub account: String,
    pub kind: String,
    pub uid: String,
    pub deleted_at: i64,
    pub expires_at: i64,
    pub payload: String,
}

impl Store {
    /// The retention of a domain in days; None = deletes are permanent.
    pub fn domain_retention(&self, domain_id: u32) -> Result<Option<i64>> {
        self.read(|c| {
            Ok(c.query_row(
                "SELECT days FROM domain_retention WHERE domain_id=?",
                [domain_id],
                |r| r.get(0),
            )
            .optional()?)
        })
    }

    /// Turn audit copies on for a domain (30 to 3650 days) or off (None). Copies already kept stay until they expire.
    pub fn set_domain_retention(
        &self,
        domain_id: u32,
        days: Option<i64>,
    ) -> std::result::Result<(), String> {
        let es = |e: Box<dyn std::error::Error + Send + Sync>| e.to_string();
        match days {
            Some(d) if !(MIN_DAYS..=MAX_DAYS).contains(&d) => Err(format!("Retention must be {MIN_DAYS} to {MAX_DAYS} days.")),
            Some(d) => self.read(|c| Ok(c.execute("INSERT INTO domain_retention VALUES (?,?) ON CONFLICT(domain_id) DO UPDATE SET days=excluded.days", params![domain_id, d])?)).map(|_| ()).map_err(es),
            None => self.read(|c| Ok(c.execute("DELETE FROM domain_retention WHERE domain_id=?", [domain_id])?)).map(|_| ()).map_err(es),
        }
    }

    /// Newest first. The caller audits the read.
    pub fn kept_objects(&self, limit: u32) -> Result<Vec<Kept>> {
        self.read(|c| {
            let mut st = c.prepare(
                "SELECT COALESCE(a.email, '#' || d.account_id), d.kind, d.uid, d.deleted_at, d.expires_at, d.payload
                 FROM deleted_objects d LEFT JOIN accounts a ON a.id=d.account_id ORDER BY d.deleted_at DESC, d.id DESC LIMIT ?",
            )?;
            let rows = st.query_map([limit], |r| {
                Ok(Kept { account: r.get(0)?, kind: r.get(1)?, uid: r.get(2)?, deleted_at: r.get(3)?, expires_at: r.get(4)?, payload: r.get(5)? })
            })?;
            Ok(rows.collect::<std::result::Result<_, _>>()?)
        })
    }

    /// Forget copies whose retention ended. Returns how many. The only way a copy goes.
    pub fn purge_kept(&self, now: i64) -> Result<usize> {
        self.read(|c| Ok(c.execute("DELETE FROM deleted_objects WHERE expires_at <= ?", [now])?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jmap_mail::call;
    use serde_json::json;

    fn setup() -> (tempfile::TempDir, Store, u32, u32) {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(dir.path()).unwrap();
        let dom = s.create_domain("d.org").unwrap();
        let a = s.create_account("uma@d.org").unwrap();
        (dir, s, a, dom)
    }

    /// Create one event and one contact, return their JMAP ids.
    fn make(s: &Store, a: u32) -> (String, String) {
        let acc = crate::jmap::account_id(a);
        let cal = call(
            s,
            a,
            "Calendar/get",
            &json!({"accountId": acc, "ids": null}),
        )
        .ok()
        .unwrap()["list"][0]["id"]
            .as_str()
            .unwrap()
            .to_string();
        let book = call(
            s,
            a,
            "AddressBook/get",
            &json!({"accountId": acc, "ids": null}),
        )
        .ok()
        .unwrap()["list"][0]["id"]
            .as_str()
            .unwrap()
            .to_string();
        let ev = call(s, a, "CalendarEvent/set", &json!({"accountId": acc, "create": {"e": {"@type": "Event", "title": "Audit me", "start": "2026-03-02T12:00:00", "duration": "PT1H", "calendarIds": {cal: true}}}})).ok().unwrap();
        let ct = call(s, a, "ContactCard/set", &json!({"accountId": acc, "create": {"c": {"@type": "Card", "version": "1.0", "name": {"full": "Ann"}, "addressBookIds": {book: true}}}})).ok().unwrap();
        (
            ev["created"]["e"]["id"].as_str().unwrap().to_string(),
            ct["created"]["c"]["id"].as_str().unwrap().to_string(),
        )
    }

    fn destroy(s: &Store, a: u32, ev: &str, ct: &str) {
        let acc = crate::jmap::account_id(a);
        let r = call(
            s,
            a,
            "CalendarEvent/set",
            &json!({"accountId": acc, "destroy": [ev]}),
        )
        .ok()
        .unwrap();
        assert_eq!(r["destroyed"], json!([ev]));
        let r = call(
            s,
            a,
            "ContactCard/set",
            &json!({"accountId": acc, "destroy": [ct]}),
        )
        .ok()
        .unwrap();
        assert_eq!(r["destroyed"], json!([ct]));
    }

    #[test]
    fn off_by_default_deletes_are_permanent() {
        let (_d, s, a, _) = setup();
        let (ev, ct) = make(&s, a);
        destroy(&s, a, &ev, &ct);
        assert!(s.kept_objects(10).unwrap().is_empty());
    }

    #[test]
    fn a_domain_with_retention_keeps_deleted_events_and_contacts_until_they_expire() {
        let (_d, s, a, dom) = setup();
        s.set_domain_retention(dom, Some(DEFAULT_DAYS)).unwrap();
        let (ev, ct) = make(&s, a);
        destroy(&s, a, &ev, &ct);
        let kept = s.kept_objects(10).unwrap();
        assert_eq!(kept.len(), 2);
        assert!(kept.iter().any(|k| k.kind == "event"
            && k.account == "uma@d.org"
            && k.payload.contains("Audit me")));
        assert!(
            kept.iter()
                .any(|k| k.kind == "contact" && k.payload.contains("Ann"))
        );
        assert_eq!(
            kept[0].expires_at - kept[0].deleted_at,
            DEFAULT_DAYS * 86_400
        );
        // nothing but expiry removes a copy
        assert_eq!(s.purge_kept(crate::store::now()).unwrap(), 0);
        assert_eq!(
            s.purge_kept(crate::store::now() + DEFAULT_DAYS * 86_400 + 1)
                .unwrap(),
            2
        );
        assert!(s.kept_objects(10).unwrap().is_empty());
    }

    #[test]
    fn retention_is_per_domain_and_bounded() {
        let (_d, s, a, dom) = setup();
        let other = s.create_domain("e.org").unwrap();
        s.set_domain_retention(other, Some(60)).unwrap();
        let (ev, ct) = make(&s, a); // uma is in d.org, which has no retention
        destroy(&s, a, &ev, &ct);
        assert!(s.kept_objects(10).unwrap().is_empty());
        assert!(
            s.set_domain_retention(dom, Some(29)).is_err()
                && s.set_domain_retention(dom, Some(3651)).is_err()
        );
        s.set_domain_retention(dom, Some(30)).unwrap();
        assert_eq!(s.domain_retention(dom).unwrap(), Some(30));
        s.set_domain_retention(dom, None).unwrap();
        assert_eq!(s.domain_retention(dom).unwrap(), None);
    }
}
