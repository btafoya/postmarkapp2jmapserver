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
    pub mailbox_id: u64,
    pub received_at: i64,
    pub spam_score: Option<f64>,
    pub keywords: Vec<String>,
    /// Checked and recorded in the same transaction as the message, so a retry can never duplicate it.
    pub dedupe: Option<Vec<u8>>,
}

fn addrs(a: Option<mail_parser::AddressList>) -> Vec<Addr> {
    a.map(|a| {
        a.mailboxes()
            .filter_map(|x| Some(Addr { name: x.name().map(Into::into), email: x.address()?.into() }))
            .collect()
    })
    .unwrap_or_default()
}

fn j(v: &[Addr]) -> String {
    serde_json::to_string(v).unwrap()
}

/// Store one message. Returns None when `dedupe` was already seen.
pub fn deliver(store: &Store, d: Delivery) -> Result<Option<u64>> {
    let msg = MessageParser::default().parse(d.raw).ok_or("unparseable message")?;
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
    let preview = msg.body_preview(256).map(|p| p.trim().to_string()).unwrap_or_default();
    let has_attachment = msg.attachments().len() > 0;

    store.txn(|t| {
        if let Some(k) = &d.dedupe {
            if t.tx.execute("INSERT OR IGNORE INTO dedupe VALUES (?,?)", params![k, d.received_at])? == 0 {
                return Ok(None);
            }
        }
        let id = t.next_id(d.acct, TY_EMAIL)?;
        let mut thread = None;
        for h in &ref_hashes {
            thread = t
                .tx
                .query_row("SELECT thread_id FROM msgids WHERE account_id=? AND hash=?", params![d.acct, h], |r| r.get::<_, i64>(0))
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
            t.tx.execute("INSERT OR IGNORE INTO msgids VALUES (?,?,?)", params![d.acct, h, thread_id as i64])?;
        }
        t.change(d.acct, TY_THREAD, thread_id, if new_thread { Kind::Created } else { Kind::Updated });

        t.tx.execute(
            "INSERT INTO emails VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            params![
                d.acct, id as i64, blob_id, thread_id as i64, d.received_at, d.raw.len() as i64, msg.message_id(),
                msg.subject().unwrap_or_default(), from, to, cc, preview, has_attachment, d.spam_score
            ],
        )?;
        t.tx.execute(
            "INSERT INTO email_mailboxes VALUES (?,?,?,?)",
            params![d.acct, d.mailbox_id as i64, d.received_at, id as i64],
        )?;
        for k in &d.keywords {
            t.tx.execute("INSERT OR IGNORE INTO email_keywords VALUES (?,?,?)", params![d.acct, id as i64, k])?;
        }
        t.change(d.acct, TY_EMAIL, id, Kind::Created);
        t.change(d.acct, TY_MAILBOX, d.mailbox_id, Kind::Updated); // counts changed
        Ok(Some(id))
    })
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
        let mut s = c.prepare("SELECT mailbox_id FROM email_mailboxes WHERE account_id=? AND email_id=?")?;
        m.mailbox_ids = s.query_map(params![acct, id as i64], |r| Ok(r.get::<_, i64>(0)? as u64))?.collect::<std::result::Result<_, _>>()?;
        let mut s = c.prepare("SELECT keyword FROM email_keywords WHERE account_id=? AND email_id=?")?;
        m.keywords = s.query_map(params![acct, id as i64], |r| r.get(0))?.collect::<std::result::Result<_, _>>()?;
        Ok(Some(m))
    }
}
