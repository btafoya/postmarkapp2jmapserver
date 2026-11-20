//! Deleted-item recovery (F25): a message the user deletes stays restorable for a retention window (`P2J_RECOVERY_DAYS`, default 30, 0 = off).
//! JMAP clients see an ordinary deletion; restoring is a page of the web UI. Spam quarantine has its own retention and is not kept here.
//! ponytail: blobs are never deleted anywhere (see `purge_quarantine`), so keeping a message is just keeping this row.

use crate::{
    mail::{self, EmailMeta},
    store::{Result, Store},
};
use rusqlite::{Connection, OptionalExtension, params};

pub struct Deleted {
    pub id: u64,
    pub subject: String,
    pub sender: String,
    pub received_at: i64,
    pub deleted_at: i64,
    pub size: i64,
}

/// Newest deletions shown on the page.
const LIST_LIMIT: i64 = 500;

/// Remember a message that is about to be deleted. Called inside the deleting transaction, so either both happen or neither.
pub fn archive(c: &Connection, acct: u32, m: &EmailMeta, days: u64, now: i64) -> Result<()> {
    if days == 0 {
        return Ok(());
    }
    let sender = m.from.first().map(|a| a.email.clone()).unwrap_or_default();
    c.execute(
        "INSERT OR REPLACE INTO deleted_emails VALUES (?,?,?,?,?,?,?,?,?,?)",
        params![
            acct,
            m.id as i64,
            m.blob_id,
            m.received_at,
            now,
            m.size as i64,
            m.subject,
            sender,
            serde_json::to_string(&m.keywords)?,
            serde_json::to_string(&m.mailbox_ids)?
        ],
    )?;
    // Kept mail does not count against the quota (a user at their limit must be able to free space by deleting), so it is capped at the quota instead:
    // the oldest deleted messages go first, which bounds what an account can hold on disk by deleting and re-adding.
    let limit: Option<i64> = c
        .query_row("SELECT bytes FROM quotas WHERE account_id=?", [acct], |r| {
            r.get(0)
        })
        .optional()?;
    if let Some(q) = limit {
        while c.query_row(
            "SELECT COALESCE(SUM(size), 0) FROM deleted_emails WHERE account_id=?",
            [acct],
            |r| r.get::<_, i64>(0),
        )? > q
        {
            if c.execute("DELETE FROM deleted_emails WHERE account_id=?1 AND id=(SELECT id FROM deleted_emails WHERE account_id=?1 ORDER BY deleted_at, id LIMIT 1)", [acct])? == 0 {
                break;
            }
        }
    }
    Ok(())
}

impl Store {
    pub fn deleted_list(&self, acct: u32) -> Result<Vec<Deleted>> {
        self.read(|c| {
            let mut st = c.prepare("SELECT id, subject, sender, received_at, deleted_at, size FROM deleted_emails WHERE account_id=? ORDER BY deleted_at DESC, id DESC LIMIT ?")?;
            let rows = st.query_map(params![acct, LIST_LIMIT], |r| Ok(Deleted { id: r.get::<_, i64>(0)? as u64, subject: r.get(1)?, sender: r.get(2)?, received_at: r.get(3)?, deleted_at: r.get(4)?, size: r.get(5)? }))?;
            Ok(rows.collect::<std::result::Result<_, _>>()?)
        })
    }

    /// Put a deleted message back, in the mailbox it came from if that still exists (the Inbox otherwise), with its keywords. Returns whether there was such a message.
    /// The row is claimed (deleted) first, so two requests at once restore it once.
    pub fn restore_deleted(&self, acct: u32, id: u64) -> Result<bool> {
        type Row = (String, i64, i64, i64, String, String, String, String);
        let row: Option<Row> = self.txn(|t| {
            Ok(t.tx
                .query_row("DELETE FROM deleted_emails WHERE account_id=? AND id=? RETURNING blob_id, received_at, deleted_at, size, subject, sender, keywords, mailbox_ids", params![acct, id as i64], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?))
                })
                .optional()?)
        })?;
        let Some(row) = row else { return Ok(false) };
        let (blob, received_at, _, _, _, _, keywords, mailboxes) = row.clone();
        let put_back = |this: &Store| -> Result<()> {
            let raw = this.blob(&blob)?.ok_or("the stored message is missing")?;
            // Kept mail is outside the quota, so coming back must fit in it: otherwise delete-and-restore would double what an account can hold.
            if let Some(q) = this.quota(acct)? {
                if this.used_bytes(acct)? + raw.len() as u64 > q {
                    return Err(
                        "restoring this message would put the account over its storage limit"
                            .into(),
                    );
                }
            }
            // ponytail: checked before the delivery transaction, like every mail quota check here, so concurrent restores can overshoot by the messages in flight.
            let wanted: Vec<u64> = serde_json::from_str(&mailboxes)?;
            let have = this.mailboxes(acct)?;
            let target = wanted
                .iter()
                .find(|w| have.iter().any(|m| m.id == **w))
                .copied()
                .or_else(|| {
                    have.iter()
                        .find(|m| m.role.as_deref() == Some("inbox"))
                        .map(|m| m.id)
                })
                .ok_or("no mailbox to restore into")?;
            mail::deliver(
                this,
                mail::Delivery {
                    acct,
                    raw: &raw,
                    mailbox_ids: vec![target],
                    received_at,
                    spam_score: None,
                    keywords: serde_json::from_str(&keywords)?,
                    new_mail: false,
                    dedupe: None,
                },
            )?
            .ok_or("not stored")?;
            Ok(())
        };
        if let Err(e) = put_back(self) {
            // Put the claim back: a failed restore must not lose the message.
            self.read(|c| {
                Ok(c.execute(
                    "INSERT OR IGNORE INTO deleted_emails VALUES (?,?,?,?,?,?,?,?,?,?)",
                    params![
                        acct, id as i64, row.0, row.1, row.2, row.3, row.4, row.5, row.6, row.7
                    ],
                )?)
            })?;
            return Err(e);
        }
        Ok(true)
    }

    /// Forget deleted messages older than the retention window. Returns how many.
    pub fn purge_deleted(&self, now: i64) -> Result<usize> {
        let cutoff = now - self.recovery_days() as i64 * 86_400;
        self.read(|c| Ok(c.execute("DELETE FROM deleted_emails WHERE deleted_at <= ?", [cutoff])?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jmap_mail::{email_set, id};
    use serde_json::json;

    fn put(s: &Store, acct: u32, subject: &str, mailbox: u64, keywords: &[&str]) -> u64 {
        let raw = format!(
            "From: Ann <ann@x.org>\r\nTo: bob@example.com\r\nSubject: {subject}\r\nMessage-ID: <{subject}@x.org>\r\n\r\nbody of {subject}\r\n"
        );
        mail::deliver(
            s,
            mail::Delivery {
                acct,
                raw: raw.as_bytes(),
                mailbox_ids: vec![mailbox],
                received_at: 1_700_000_000,
                spam_score: None,
                keywords: keywords.iter().map(|k| k.to_string()).collect(),
                new_mail: false,
                dedupe: None,
            },
        )
        .unwrap()
        .unwrap()
    }

    fn setup() -> (tempfile::TempDir, Store, u32) {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(dir.path()).unwrap();
        let a = s.create_account("bob@example.com").unwrap();
        (dir, s, a)
    }

    fn destroy(s: &Store, a: u32, e: u64) {
        let r = email_set(s, a, &json!({"accountId": "x", "destroy": [id('e', e)]}))
            .ok()
            .unwrap();
        assert_eq!(r["destroyed"], json!([id('e', e)]), "{r}");
    }

    #[test]
    fn deleted_mail_can_be_restored_once_to_where_it_was_and_only_by_its_owner() {
        let (_d, s, a) = setup();
        let eve = s.create_account("eve@example.com").unwrap();
        let inbox = s.mailbox_by_role(a, "inbox").unwrap().unwrap().id;
        let e1 = put(&s, a, "Contract", inbox, &["$seen", "$flagged"]);
        destroy(&s, a, e1);
        assert!(mail::email(&s, a, e1).unwrap().is_none());
        let list = s.deleted_list(a).unwrap();
        assert_eq!(
            (
                list.len(),
                list[0].subject.as_str(),
                list[0].sender.as_str()
            ),
            (1, "Contract", "ann@x.org")
        );
        assert!(s.deleted_list(eve).unwrap().is_empty()); // nobody else sees it
        assert!(!s.restore_deleted(eve, e1).unwrap()); // nor restores it
        assert_eq!(s.deleted_list(a).unwrap().len(), 1);

        assert!(s.restore_deleted(a, e1).unwrap());
        assert!(!s.restore_deleted(a, e1).unwrap()); // once
        let back = mail::query_mailbox(&s, a, inbox).unwrap();
        assert_eq!(back.len(), 1);
        let m = mail::email(&s, a, back[0]).unwrap().unwrap();
        assert_eq!(
            (m.subject.as_str(), m.received_at),
            ("Contract", 1_700_000_000)
        );
        assert!(
            m.keywords.contains(&"$flagged".to_string())
                && m.keywords.contains(&"$seen".to_string())
        );
        assert!(s.deleted_list(a).unwrap().is_empty());
        assert_eq!(
            mail::query_mailbox(
                &s,
                eve,
                s.mailbox_by_role(eve, "inbox").unwrap().unwrap().id
            )
            .unwrap()
            .len(),
            0
        );
    }

    #[test]
    fn a_folder_deleted_with_its_mail_is_recoverable_into_the_inbox() {
        let (_d, s, a) = setup();
        let r = crate::jmap_mailbox::mailbox_set(
            &s,
            a,
            &json!({"accountId": "x", "create": {"f": {"name": "Projects"}}}),
        )
        .ok()
        .unwrap();
        let folder = r["created"]["f"]["id"].as_str().unwrap().to_string();
        let (fid, inbox) = (
            crate::jmap_mail::parse_id('m', &folder).unwrap(),
            s.mailbox_by_role(a, "inbox").unwrap().unwrap().id,
        );
        let (e1, kept) = (put(&s, a, "Plan", fid, &[]), put(&s, a, "Kept", inbox, &[]));
        let r = crate::jmap_mailbox::mailbox_set(
            &s,
            a,
            &json!({"accountId": "x", "destroy": [folder], "onDestroyRemoveEmails": true}),
        )
        .ok()
        .unwrap();
        assert_eq!(r["destroyed"], json!([folder]));
        assert_eq!(s.deleted_list(a).unwrap().len(), 1); // only the message that lived nowhere else
        assert!(mail::email(&s, a, kept).unwrap().is_some());
        assert!(s.restore_deleted(a, e1).unwrap());
        let back = mail::query_mailbox(&s, a, inbox).unwrap();
        assert_eq!(back.len(), 2); // the folder is gone, so it came back to the inbox
    }

    #[test]
    fn retention_quota_and_switching_it_off() {
        let (_d, s, a) = setup();
        let inbox = s.mailbox_by_role(a, "inbox").unwrap().unwrap().id;
        let e1 = put(&s, a, "Old", inbox, &[]);
        let used = s.used_bytes(a).unwrap();
        destroy(&s, a, e1);
        assert_eq!(s.used_bytes(a).unwrap(), 0); // deleting frees quota at once: kept mail does not count
        assert!(used > 0);
        let deleted_at = s.deleted_list(a).unwrap()[0].deleted_at;
        assert_eq!(s.purge_deleted(deleted_at + 29 * 86_400).unwrap(), 0);
        assert_eq!(s.purge_deleted(deleted_at + 30 * 86_400).unwrap(), 1);
        assert!(s.deleted_list(a).unwrap().is_empty());
        // off: deleted is deleted
        s.set_recovery_days(0);
        let e2 = put(&s, a, "Gone", inbox, &[]);
        destroy(&s, a, e2);
        assert!(s.deleted_list(a).unwrap().is_empty());
        s.set_recovery_days(7);
        let e3 = put(&s, a, "Week", inbox, &[]);
        destroy(&s, a, e3);
        let at = s.deleted_list(a).unwrap()[0].deleted_at;
        assert_eq!(
            (
                s.purge_deleted(at + 6 * 86_400).unwrap(),
                s.purge_deleted(at + 7 * 86_400).unwrap()
            ),
            (0, 1)
        );
    }

    #[test]
    fn kept_mail_is_capped_at_the_quota_oldest_first_and_never_blocks_a_user_at_their_limit() {
        let (_d, s, a) = setup();
        let inbox = s.mailbox_by_role(a, "inbox").unwrap().unwrap().id;
        let ids: Vec<u64> = (0..4)
            .map(|i| put(&s, a, &format!("m{i}"), inbox, &[]))
            .collect();
        let one = mail::email(&s, a, ids[0]).unwrap().unwrap().size as u64;
        s.set_quota("bob@example.com", Some(one * 2 + one / 2))
            .unwrap(); // room for two
        for (i, e) in ids.iter().enumerate() {
            s.read(|c| {
                Ok(c.execute(
                    "UPDATE emails SET received_at=received_at WHERE id=?",
                    [*e as i64],
                )?)
            })
            .unwrap();
            destroy(&s, a, *e);
            s.read(|c| {
                Ok(c.execute(
                    "UPDATE deleted_emails SET deleted_at=? WHERE account_id=? AND id=?",
                    params![1000 + i as i64, a, *e as i64],
                )?)
            })
            .unwrap();
        }
        let kept: Vec<String> = s
            .deleted_list(a)
            .unwrap()
            .into_iter()
            .map(|d| d.subject)
            .collect();
        assert!(
            kept.len() <= 2 && kept.contains(&"m3".to_string()),
            "{kept:?}"
        ); // the newest survive
        assert!(!s.over_quota(a).unwrap()); // and what is kept does not count as use
    }

    #[test]
    fn restoring_must_fit_in_the_quota_and_stays_listed_until_it_does() {
        let (_d, s, a) = setup();
        let inbox = s.mailbox_by_role(a, "inbox").unwrap().unwrap().id;
        let (e1, e2) = (
            put(&s, a, "First", inbox, &[]),
            put(&s, a, "Second", inbox, &[]),
        );
        let size = mail::email(&s, a, e1).unwrap().unwrap().size as u64;
        s.set_quota("bob@example.com", Some(size * 2 + size / 2))
            .unwrap(); // room for two
        destroy(&s, a, e1);
        let _e3 = put(&s, a, "Third", inbox, &[]); // with Second, fills the room that deleting freed
        assert!(s.restore_deleted(a, e1).is_err());
        assert_eq!(
            s.deleted_list(a).unwrap().len(),
            1,
            "a refused restore keeps the message listed"
        );
        destroy(&s, a, e2);
        let first = s
            .deleted_list(a)
            .unwrap()
            .into_iter()
            .find(|d| d.subject == "First")
            .unwrap()
            .id;
        assert!(s.restore_deleted(a, first).unwrap()); // room again
        assert!(!s.over_quota(a).unwrap());
    }

    #[test]
    fn a_restore_that_fails_keeps_the_message_recoverable() {
        let (_d, s, a) = setup();
        let inbox = s.mailbox_by_role(a, "inbox").unwrap().unwrap().id;
        let e1 = put(&s, a, "Fragile", inbox, &[]);
        destroy(&s, a, e1);
        // a row whose message file is gone
        s.read(|c| Ok(c.execute("UPDATE deleted_emails SET blob_id='0000'", [])?))
            .unwrap();
        assert!(s.restore_deleted(a, e1).is_err());
        let list = s.deleted_list(a).unwrap();
        assert_eq!((list.len(), list[0].subject.as_str()), (1, "Fragile")); // still listed, with its details
    }
}
