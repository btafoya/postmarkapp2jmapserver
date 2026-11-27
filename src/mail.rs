use crate::store::*;
use mail_parser::MessageParser;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Addr {
    pub name: Option<String>,
    pub email: String,
}

#[derive(Clone, Debug, Default)]
pub struct EmailMeta {
    pub id: u64,
    pub blob_id: String,
    pub thread_id: u64,
    pub mailbox_ids: Vec<u64>,
    pub keywords: Vec<String>,
    pub received_at: i64,
    pub size: usize,
    pub message_id: Option<String>,
    pub subject: String,
    pub from: Vec<Addr>,
    pub to: Vec<Addr>,
    pub cc: Vec<Addr>,
    pub preview: String,
    pub has_attachment: bool,
    pub spam_score: Option<f64>,
}

pub struct Delivery<'a> {
    pub acct: u32,
    pub raw: &'a [u8],
    pub mailbox_ids: Vec<u64>,
    pub received_at: i64,
    pub spam_score: Option<f64>,
    pub keywords: Vec<String>,
    /// Mail arriving from outside (an inbound message, a bounce notice) as opposed to something the user did (a draft, an import, a sent copy).
    /// Only this raises the EmailDelivery state that push notifications follow.
    pub new_mail: bool,
    /// Checked and recorded in the same transaction as the message, so a retry can never duplicate it.
    /// Several keys: a message seen under any of them is a duplicate (Postmark id and Message-ID, section 5 of DESIGN-mail-dns.md).
    pub dedupe: Option<Vec<Vec<u8>>>,
}

fn addrs(a: Option<mail_parser::AddressList>) -> Vec<Addr> {
    a.map(|a| {
        a.mailboxes()
            .filter_map(|x| {
                Some(Addr {
                    name: x.name().map(Into::into),
                    email: x.address()?.into(),
                })
            })
            .collect()
    })
    .unwrap_or_default()
}

/// Most body text indexed per message (and read for snippets); the rest of a huge message is not searchable.
const MAX_INDEXED_BODY: usize = 1 << 20;

/// What the full-text index holds for a message: its readable text (HTML converted) and the people on it.
pub fn search_fields(msg: &mail_parser::Message) -> (String, String) {
    let mut body = msg.text_bodies().collect::<Vec<_>>().join("\n");
    if body.len() > MAX_INDEXED_BODY {
        let mut end = MAX_INDEXED_BODY;
        while !body.is_char_boundary(end) {
            end -= 1;
        }
        body.truncate(end);
    }
    let people = [msg.from(), msg.to(), msg.cc()]
        .into_iter()
        .flat_map(addrs)
        .map(|a| format!("{} {}", a.name.unwrap_or_default(), a.email))
        .collect::<Vec<_>>()
        .join(" ");
    (body, people)
}

/// The searchable body text of a stored message.
pub fn body_text(raw: &[u8]) -> String {
    MessageParser::default()
        .parse(raw)
        .map(|m| search_fields(&m).0)
        .unwrap_or_default()
}

fn j(v: &[Addr]) -> String {
    serde_json::to_string(v).unwrap()
}

/// Store one message. Returns None when `dedupe` was already seen.
pub fn deliver(store: &Store, d: Delivery) -> Result<Option<u64>> {
    let msg = MessageParser::default()
        .parse(d.raw)
        .ok_or("unparseable message")?;
    let blob_id = store.put_blob(d.raw)?; // durable before any row names it

    // Thread: first known Message-ID among our own, In-Reply-To and References.
    // ponytail: no subject fallback; add if clients show split conversations.
    let mut refs: Vec<String> = msg.message_id().map(String::from).into_iter().collect();
    for l in [msg.in_reply_to(), msg.references()].into_iter().flatten() {
        refs.extend(l.iter().map(String::from));
    }
    let ref_hashes: Vec<Vec<u8>> = refs.iter().map(|r| hash(&[&r.to_lowercase()])).collect();

    let from = j(&addrs(msg.from()));
    let to = j(&addrs(msg.to()));
    let cc = j(&addrs(msg.cc()));
    let preview = msg
        .body_preview(256)
        .map(|p| p.trim().to_string())
        .unwrap_or_default();
    let has_attachment = msg.attachments().len() > 0;
    let (body, people) = search_fields(&msg);

    store.txn(|t| {
        // Every key is recorded even when an earlier one was a duplicate, so the other path's key is known next time.
        let mut seen = false;
        for k in d.dedupe.iter().flatten() {
            seen |= t.tx.execute(
                "INSERT OR IGNORE INTO dedupe VALUES (?,?)",
                params![k, d.received_at],
            )? == 0;
        }
        if seen {
            return Ok(None);
        }
        let id = t.next_id(d.acct, TY_EMAIL)?;
        let mut thread = None;
        for h in &ref_hashes {
            thread =
                t.tx.query_row(
                    "SELECT thread_id FROM msgids WHERE account_id=? AND hash=?",
                    params![d.acct, h],
                    |r| r.get::<_, i64>(0),
                )
                .optional()?;
            if thread.is_some() {
                break;
            }
        }
        let (thread_id, new_thread) = match thread {
            Some(t) => (t as u64, false),
            None => (t.next_id(d.acct, TY_THREAD)?, true),
        };
        for h in &ref_hashes {
            t.tx.execute(
                "INSERT OR IGNORE INTO msgids VALUES (?,?,?)",
                params![d.acct, h, thread_id as i64],
            )?;
        }
        t.change(
            d.acct,
            TY_THREAD,
            thread_id,
            if new_thread {
                Kind::Created
            } else {
                Kind::Updated
            },
        );

        t.tx.execute(
            "INSERT INTO emails VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            params![
                d.acct,
                id as i64,
                blob_id,
                thread_id as i64,
                d.received_at,
                d.raw.len() as i64,
                msg.message_id(),
                msg.subject().unwrap_or_default(),
                from,
                to,
                cc,
                preview,
                has_attachment,
                d.spam_score
            ],
        )?;
        let rowid = t.tx.last_insert_rowid();
        t.tx.execute(
            "INSERT INTO email_fts(rowid, acct, subject, body, addrs) VALUES (?,?,?,?,?)",
            params![
                rowid,
                format!("a{}", d.acct),
                msg.subject().unwrap_or_default(),
                body,
                people
            ],
        )?;
        let mut notify = false;
        for m in &d.mailbox_ids {
            t.tx.execute(
                "INSERT OR IGNORE INTO email_mailboxes VALUES (?,?,?,?)",
                params![d.acct, *m as i64, d.received_at, id as i64],
            )?;
            t.change(d.acct, TY_MAILBOX, *m, Kind::Updated); // counts changed
            // The inbox and the user's own folders announce new mail; Junk, Quarantine, Trash, Drafts and Sent never do.
            let role: Option<String> = t.tx.query_row(
                "SELECT role FROM mailboxes WHERE account_id=? AND id=?",
                params![d.acct, *m as i64],
                |r| r.get(0),
            )?;
            notify |= role.is_none() || role.as_deref() == Some("inbox");
        }
        if d.new_mail && notify {
            t.change(d.acct, TY_DELIVERY, id, Kind::Created);
        }
        for k in &d.keywords {
            t.tx.execute(
                "INSERT OR IGNORE INTO email_keywords VALUES (?,?,?)",
                params![d.acct, id as i64, k],
            )?;
        }
        t.change(d.acct, TY_EMAIL, id, Kind::Created);
        Ok(Some(id))
    })
}

impl Store {
    /// Rebuild the full-text index from the stored messages (after an upgrade from before it existed, or if it is lost).
    /// Returns how many messages were indexed. Safe to run while the server is up: it works in small transactions.
    pub fn reindex_search(&self) -> Result<usize> {
        self.txn(|t| {
            Ok(t.tx.execute("INSERT INTO email_fts(email_fts) VALUES('delete-all')", [])?)
        })?;
        let (mut last, mut n) = (0i64, 0);
        loop {
            let batch: Vec<(i64, u32, String)> = self.read(|c| {
                let mut s = c.prepare("SELECT rowid, account_id, blob_id FROM emails WHERE rowid>? ORDER BY rowid LIMIT 200")?;
                Ok(s.query_map([last], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<std::result::Result<_, _>>()?)
            })?;
            let Some(&(end, _, _)) = batch.last() else {
                return Ok(n);
            };
            for (rowid, acct, blob) in batch {
                let Some(bytes) = self.blob(&blob)? else {
                    continue;
                };
                let Some(msg) = MessageParser::default().parse(&bytes) else {
                    continue;
                };
                let (body, people) = search_fields(&msg);
                self.txn(|t| {
                    // A delivery that raced us may have indexed this row already.
                    t.tx.execute("DELETE FROM email_fts WHERE rowid=?", [rowid])?;
                    t.tx.execute("INSERT INTO email_fts(rowid, acct, subject, body, addrs) VALUES (?,?,?,?,?)", params![rowid, format!("a{acct}"), msg.subject().unwrap_or_default(), body, people])?;
                    Ok(())
                })?;
                n += 1;
            }
            last = end;
        }
    }

    /// Was a message with this dedupe key already stored?
    pub fn delivered(&self, key: &[u8]) -> Result<bool> {
        self.read(|c| {
            Ok(
                c.query_row("SELECT 1 FROM dedupe WHERE key=?", [key], |_| Ok(()))
                    .optional()?
                    .is_some(),
            )
        })
    }

    /// Per-domain thresholds on X-Spam-Score; None turns a tier off. Quarantined mail is purged after `days`.
    pub fn set_spam(
        &self,
        domain: &str,
        junk: Option<f64>,
        discard: Option<f64>,
        days: i64,
    ) -> Result<()> {
        let id = self.domain_id(domain)?.ok_or("no such domain")?;
        self.read(|c| {
            Ok(c.execute(
                "INSERT INTO spam_settings VALUES (?1,?2,?3,?4)
                 ON CONFLICT(domain_id) DO UPDATE SET junk=?2, discard=?3, quarantine_days=?4",
                params![id, junk, discard, days],
            )?)
        })?;
        Ok(())
    }

    /// Mailbox (role, name) a message with `score` belongs in: score >= discard is quarantined, >= junk is junk.
    pub fn spam_target(
        &self,
        acct: u32,
        score: Option<f64>,
    ) -> Result<(&'static str, &'static str)> {
        let Some(s) = score else {
            return Ok(("inbox", "Inbox"));
        };
        let (junk, discard): (Option<f64>, Option<f64>) = self.read(|c| {
            Ok(c.query_row(
                "SELECT junk, discard FROM spam_settings WHERE domain_id=(SELECT domain_id FROM accounts WHERE id=?)",
                [acct],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .unwrap_or((None, None)))
        })?;
        Ok(if discard.is_some_and(|d| s >= d) {
            ("quarantine", "Quarantine")
        } else if junk.is_some_and(|j| s >= j) {
            ("junk", "Junk")
        } else {
            ("inbox", "Inbox")
        })
    }

    /// Id of the account's mailbox with `role`, created on first use (Quarantine is not made with the account).
    pub fn mailbox_id_or_create(&self, acct: u32, role: &str, name: &str) -> Result<u64> {
        self.txn(|t| {
            if let Some(id) =
                t.tx.query_row(
                    "SELECT id FROM mailboxes WHERE account_id=? AND role=?",
                    params![acct, role],
                    |r| r.get::<_, i64>(0),
                )
                .optional()?
            {
                return Ok(id as u64);
            }
            let id = t.next_id(acct, TY_MAILBOX)?;
            t.tx.execute(
                "INSERT INTO mailboxes VALUES (?,?,?,?)",
                params![acct, id as i64, name, role],
            )?;
            t.change(acct, TY_MAILBOX, id, Kind::Created);
            Ok(id)
        })
    }

    /// Delete quarantined mail older than its domain's window (default 30 days). Returns how many were removed.
    // ponytail: blob files are left behind, like every other deletion; sweep with refcounts later.
    pub fn purge_quarantine(&self, now: i64) -> Result<usize> {
        self.txn(|t| {
            let old: Vec<(u32, i64, i64)> = {
                let mut s = t.tx.prepare(
                    "SELECT em.account_id, em.email_id, em.mailbox_id FROM email_mailboxes em
                     JOIN mailboxes m ON m.account_id=em.account_id AND m.id=em.mailbox_id AND m.role='quarantine'
                     JOIN accounts a ON a.id=em.account_id
                     LEFT JOIN spam_settings s ON s.domain_id=a.domain_id
                     WHERE em.received_at < ?1 - COALESCE(s.quarantine_days, 30) * 86400",
                )?;
                s.query_map([now], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<std::result::Result<_, _>>()?
            };
            for &(acct, email, mbox) in &old {
                for tbl in ["email_keywords", "email_mailboxes"] {
                    t.tx.execute(&format!("DELETE FROM {tbl} WHERE account_id=? AND email_id=?"), params![acct, email])?;
                }
                t.tx.execute("DELETE FROM emails WHERE account_id=? AND id=?", params![acct, email])?;
                t.change(acct, TY_EMAIL, email as u64, Kind::Destroyed);
                t.change(acct, TY_MAILBOX, mbox as u64, Kind::Updated);
            }
            Ok(old.len())
        })
    }
}

/// Email ids in a mailbox, newest first.
pub fn query_mailbox(store: &Store, acct: u32, mbox: u64) -> Result<Vec<u64>> {
    store.read(|c| {
        let mut s = c.prepare("SELECT email_id FROM email_mailboxes WHERE account_id=? AND mailbox_id=? ORDER BY received_at DESC, email_id DESC")?;
        let rows = s.query_map(params![acct, mbox as i64], |r| Ok(r.get::<_, i64>(0)? as u64))?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    })
}

pub fn email(store: &Store, acct: u32, id: u64) -> Result<Option<EmailMeta>> {
    store.read(|c| email_tx(c, acct, id))
}

/// Same, on any connection or open transaction.
pub fn email_tx(c: &rusqlite::Connection, acct: u32, id: u64) -> Result<Option<EmailMeta>> {
    {
        let parse = |s: String| -> Vec<Addr> { serde_json::from_str(&s).unwrap_or_default() };
        let row = c
            .query_row(
                "SELECT blob_id, thread_id, received_at, size, message_id, subject, from_addrs, to_addrs, cc_addrs, preview, has_attachment, spam_score
                 FROM emails WHERE account_id=? AND id=?",
                params![acct, id as i64],
                |r| {
                    Ok(EmailMeta {
                        id,
                        blob_id: r.get(0)?,
                        thread_id: r.get::<_, i64>(1)? as u64,
                        received_at: r.get(2)?,
                        size: r.get::<_, i64>(3)? as usize,
                        message_id: r.get(4)?,
                        subject: r.get(5)?,
                        from: parse(r.get(6)?),
                        to: parse(r.get(7)?),
                        cc: parse(r.get(8)?),
                        preview: r.get(9)?,
                        has_attachment: r.get(10)?,
                        spam_score: r.get(11)?,
                        ..Default::default()
                    })
                },
            )
            .optional()?;
        let Some(mut m) = row else { return Ok(None) };
        let mut s =
            c.prepare("SELECT mailbox_id FROM email_mailboxes WHERE account_id=? AND email_id=?")?;
        m.mailbox_ids = s
            .query_map(params![acct, id as i64], |r| Ok(r.get::<_, i64>(0)? as u64))?
            .collect::<std::result::Result<_, _>>()?;
        let mut s =
            c.prepare("SELECT keyword FROM email_keywords WHERE account_id=? AND email_id=?")?;
        m.keywords = s
            .query_map(params![acct, id as i64], |r| r.get(0))?
            .collect::<std::result::Result<_, _>>()?;
        Ok(Some(m))
    }
}
