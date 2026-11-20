//! Sieve filtering at delivery (`sieve` crate, AGPL). Scripts live in `sieve_scripts`; one per account is active.
use crate::store::*;
use mail_builder::{MessageBuilder, headers::text::Text};
use mail_parser::MessageParser;
use rusqlite::{OptionalExtension, params};
use sieve::{
    Compiler, Envelope, Event, Input, Mailbox as SieveMailbox, Recipient, Runtime, SpamStatus,
};
use std::collections::HashMap;

/// Score at which `spamtest` reports "spam" (SpamAssassin's usual default). Spam is never auto-replied to or forwarded.
// ponytail: fixed; follow the domain's junk threshold if scripts need to.
const SPAM_AT: f64 = 5.0;
/// Automatic sends (vacation replies, redirects) per account per hour, each kind counted separately.
const MAX_AUTO_PER_HOUR: i64 = 50;
/// Added once per forwarding hop with the forwarding account; seeing our own account, or this many hops, means a loop.
const LOOP_HEADER: &str = "X-P2J-Redirect";
const MAX_HOPS: usize = 8;
const DEFAULT_VACATION: &str = "I am out of the office and will reply when I return.";

pub struct ScriptInfo {
    pub id: u64,
    pub name: String,
    pub active: bool,
}

pub fn validate(script: &str) -> std::result::Result<(), String> {
    Compiler::new()
        .compile(script.as_bytes())
        .map(|_| ())
        .map_err(|e| format!("line {}: {:?}", e.line_num(), e.error_type()))
}

enum Send {
    /// A message the script built (vacation reply), sent as is.
    Built { to: String, raw: Vec<u8> },
    /// The incoming message, forwarded.
    Redirect { to: String },
}

#[derive(Default)]
struct Plan {
    keep: bool,
    folders: Vec<(String, bool)>,
    flags: Vec<String>,
    sends: Vec<Send>,
    /// The script did something we cannot carry out (reject, notify, include, ...).
    unsupported: bool,
}

struct Ctx<'a> {
    store: &'a Store,
    acct: u32,
    /// The account's own address: the script's user, and the From of anything it sends.
    me: &'a str,
    /// The address the message was sent to (an alias or plus-address included).
    rcpt: &'a str,
    sender: &'a str,
}

fn run(
    c: &Ctx,
    text: &str,
    raw: &[u8],
    score: Option<f64>,
    boxes: &[Mailbox],
) -> std::result::Result<Plan, String> {
    let script = Compiler::new()
        .compile(text.as_bytes())
        .map_err(|e| format!("{e:?}"))?;
    let runtime = Runtime::new();
    let mut inst = runtime.filter(raw);
    inst.set_user_address(c.me);
    inst.set_envelope(Envelope::From, c.sender);
    inst.set_envelope(Envelope::To, c.rcpt);
    if let Some(s) = score {
        inst.set_spam_status(if s >= SPAM_AT {
            SpamStatus::Spam
        } else if s <= 0.0 {
            SpamStatus::Ham
        } else {
            SpamStatus::MaybeSpam((s / SPAM_AT).clamp(0.2, 0.9))
        });
    }
    let mut input = Input::script("main", script);
    let mut p = Plan::default();
    let mut built: HashMap<usize, Vec<u8>> = HashMap::new();
    while let Some(ev) = inst.run(input) {
        input = true.into();
        match ev.map_err(|e| format!("{e:?}"))? {
            // Copies of messages the script built (vacation :fcc) are not the incoming message.
            Event::Keep { message_id, .. } | Event::FileInto { message_id, .. }
                if message_id > 0 => {}
            Event::Keep { flags, .. } => {
                p.keep = true;
                p.flags.extend(flags);
            }
            Event::FileInto {
                folder,
                flags,
                create,
                ..
            } => {
                p.folders.push((folder, create));
                p.flags.extend(flags);
            }
            Event::Discard => {}
            Event::CreatedMessage {
                message_id,
                message,
            } => {
                built.insert(message_id, message);
            }
            Event::SendMessage {
                recipient: Recipient::Address(to),
                message_id,
                ..
            } => {
                p.sends.push(match built.remove(&message_id) {
                    Some(raw) if message_id > 0 => Send::Built { to, raw },
                    _ => Send::Redirect { to },
                });
            }
            Event::MailboxExists { mailboxes, .. } => {
                let has = |n: &str| boxes.iter().any(|b| b.name.eq_ignore_ascii_case(n));
                input = mailboxes
                    .iter()
                    .all(|m| matches!(m, SieveMailbox::Name(n) if has(n)))
                    .into();
            }
            // Vacation asks this once per sender; `duplicate` asks it for its own ids.
            Event::DuplicateId { id, expiry, .. } => {
                input = c
                    .store
                    .seen(c.acct, &id, expiry)
                    .map_err(|e| e.to_string())?
                    .into()
            }
            Event::ListContains { .. } => input = false.into(),
            _ => {
                p.unsupported = true;
                input = false.into();
            }
        }
    }
    Ok(p)
}

/// Make script `id` the account's only active one (None: none). Returns the ids whose state changed.
pub fn set_active(t: &mut Txn, acct: u32, id: Option<u64>) -> Result<Vec<u64>> {
    let prev =
        t.tx.query_row(
            "SELECT id FROM sieve_scripts WHERE account_id=? AND active=1",
            [acct],
            |r| r.get::<_, i64>(0),
        )
        .optional()?
        .map(|i| i as u64);
    if prev == id {
        return Ok(vec![]);
    }
    t.tx.execute(
        "UPDATE sieve_scripts SET active=0 WHERE account_id=?",
        [acct],
    )?;
    if let Some(i) = id {
        if t.tx.execute(
            "UPDATE sieve_scripts SET active=1 WHERE account_id=? AND id=?",
            params![acct, i as i64],
        )? == 0
        {
            return Err("no such sieve script".into());
        }
    }
    let changed: Vec<u64> = prev.into_iter().chain(id).collect();
    for c in &changed {
        t.change(acct, TY_SIEVE, *c, Kind::Updated);
    }
    Ok(changed)
}

/// Sieve flag to JMAP keyword.
fn keyword(flag: &str) -> Option<String> {
    let f = flag.trim().to_lowercase();
    match f.as_str() {
        "\\seen" => Some("$seen".into()),
        "\\flagged" => Some("$flagged".into()),
        "\\answered" => Some("$answered".into()),
        "\\draft" => Some("$draft".into()),
        "" | "\\deleted" | "\\recent" => None,
        _ => Some(f.trim_start_matches('\\').to_string()),
    }
}

/// The incoming message as a new one from `from`, with the sender in Reply-To and the loop header set.
/// Postmark only sends from verified addresses, so the original From cannot be kept.
// ponytail: inline images arrive as plain attachments; nested messages are not unpacked.
fn redirect_message(raw: &[u8], from: &str, to: &str, marks: &[String]) -> Option<Vec<u8>> {
    let msg = MessageParser::default().parse(raw)?;
    let orig = msg.from().and_then(|a| a.first());
    let who = orig
        .and_then(|o| o.name().filter(|n| !n.is_empty()).or(o.address()))
        .unwrap_or("sender");
    let mut b = MessageBuilder::new()
        .from((format!("{who} via {from}"), from.to_string()))
        .to(to.to_string())
        .subject(msg.subject().unwrap_or_default().to_string());
    // The whole chain travels with the message, so a loop through several accounts is still seen.
    for m in marks.iter().map(String::as_str).chain([from]) {
        b = b.header(LOOP_HEADER, Text::new(m.to_string()));
    }
    if let Some(a) = orig.and_then(|o| o.address()) {
        b = b.reply_to(a.to_string());
    }
    if let Some(t) = msg.body_text(0) {
        b = b.text_body(t.into_owned());
    }
    if let Some(h) = msg.body_html(0) {
        b = b.html_body(h.into_owned());
    }
    for a in msg.attachments() {
        let ty = a
            .content_type()
            .map(|c| format!("{}/{}", c.ctype(), c.subtype().unwrap_or("octet-stream")))
            .unwrap_or_else(|| "application/octet-stream".into());
        b = b.attachment(
            ty,
            a.attachment_name().unwrap_or("attachment").to_string(),
            a.decoded().to_vec(),
        );
    }
    b.write_to_vec().ok()
}

/// Every account that has already forwarded this message, oldest first.
fn loop_marks(raw: &[u8]) -> Vec<String> {
    let Some(msg) = MessageParser::default().parse(raw) else {
        return vec![];
    };
    msg.headers()
        .all(LOOP_HEADER)
        .filter_map(|h| h.value().as_text().map(|t| t.trim().to_lowercase()))
        .collect()
}

/// Who the message came from: Return-Path if present, else From; empty for the null sender (`Return-Path: <>`),
/// which vacation never answers.
// ponytail: no SPF/DKIM check, so a forged sender can still draw one vacation reply (capped and once per sender).
fn envelope_sender(raw: &[u8]) -> String {
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(raw.len());
    if String::from_utf8_lossy(&raw[..end])
        .lines()
        .any(|l| l.trim().eq_ignore_ascii_case("return-path: <>"))
    {
        return String::new();
    }
    MessageParser::default()
        .parse(raw)
        .and_then(|m| m.return_address().map(str::to_lowercase))
        .unwrap_or_default()
}

impl Store {
    /// Keep a script's text as a blob the account may download (JMAP `blobId`). Returns the blob id.
    pub fn script_blob(&self, acct: u32, content: &[u8]) -> Result<String> {
        let blob = self.put_blob(content)?;
        self.read(|c| {
            Ok(c.execute(
                "INSERT OR IGNORE INTO uploads VALUES (?,?,?,'application/sieve')",
                params![acct, blob, content.len() as i64],
            )?)
        })?;
        Ok(blob)
    }

    /// Validate, then store under `name`, replacing the text if it exists. Does not change which script is active.
    pub fn put_script(&self, acct: u32, name: &str, content: &str) -> Result<()> {
        validate(content).map_err(|e| format!("invalid sieve script: {e}"))?;
        let blob = self.script_blob(acct, content.as_bytes())?;
        self.txn(|t| {
            let cur = t.tx.query_row("SELECT id FROM sieve_scripts WHERE account_id=? AND name=?", params![acct, name], |r| r.get::<_, i64>(0)).optional()?;
            match cur {
                Some(id) => {
                    t.tx.execute("UPDATE sieve_scripts SET blob_id=? WHERE account_id=? AND id=?", params![blob, acct, id])?;
                    t.change(acct, TY_SIEVE, id as u64, Kind::Updated);
                }
                None => {
                    let id = t.next_id(acct, TY_SIEVE)?;
                    t.tx.execute("INSERT INTO sieve_scripts (account_id, id, name, blob_id) VALUES (?,?,?,?)", params![acct, id as i64, name, blob])?;
                    t.change(acct, TY_SIEVE, id, Kind::Created);
                }
            }
            Ok(())
        })
    }

    /// Make `name` the active script, or turn filtering off with None.
    pub fn activate_script(&self, acct: u32, name: Option<&str>) -> Result<()> {
        self.txn(|t| {
            let id = match name {
                None => None,
                Some(n) => Some(
                    t.tx.query_row(
                        "SELECT id FROM sieve_scripts WHERE account_id=? AND name=?",
                        params![acct, n],
                        |r| r.get::<_, i64>(0),
                    )
                    .optional()?
                    .ok_or_else(|| format!("no sieve script {n:?}"))? as u64,
                ),
            };
            set_active(t, acct, id)?;
            Ok(())
        })
    }

    /// Sieve text for the account's out-of-office reply, if it is enabled and today is inside its dates.
    // ponytail: plain text only; htmlBody is stored for clients but never sent.
    fn vacation_prelude(&self, acct: u32) -> Result<Option<String>> {
        type Row = (
            bool,
            Option<i64>,
            Option<i64>,
            Option<String>,
            Option<String>,
        );
        let row: Option<Row> = self.read(|c| {
            Ok(c.query_row("SELECT enabled, from_at, to_at, subject, text_body FROM vacation WHERE account_id=?", [acct], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))).optional()?)
        })?;
        let Some((true, from, to, subject, body)) = row else {
            return Ok(None);
        };
        let n = now();
        if from.is_some_and(|f| n < f) || to.is_some_and(|t| n >= t) {
            return Ok(None);
        }
        let q = |s: &str| format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""));
        let subject = subject
            .filter(|s| !s.is_empty())
            .map(|s| format!(":subject {} ", q(&s)))
            .unwrap_or_default();
        let body = body
            .filter(|b| !b.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_VACATION.into());
        Ok(Some(format!(
            "require \"vacation\";\nvacation :days 1 {subject}{};\n",
            q(&body)
        )))
    }

    /// The account's scripts by name, with which one is active.
    pub fn scripts(&self, acct: u32) -> Result<Vec<ScriptInfo>> {
        self.read(|c| {
            let mut s = c.prepare(
                "SELECT id, name, active FROM sieve_scripts WHERE account_id=? ORDER BY name",
            )?;
            let r = s.query_map([acct], |r| {
                Ok(ScriptInfo {
                    id: r.get::<_, i64>(0)? as u64,
                    name: r.get(1)?,
                    active: r.get(2)?,
                })
            })?;
            Ok(r.collect::<std::result::Result<_, _>>()?)
        })
    }

    pub fn script_text(&self, acct: u32, id: u64) -> Result<Option<String>> {
        let blob: Option<String> = self.read(|c| {
            Ok(c.query_row(
                "SELECT blob_id FROM sieve_scripts WHERE account_id=? AND id=?",
                params![acct, id as i64],
                |r| r.get(0),
            )
            .optional()?)
        })?;
        Ok(match blob {
            Some(b) => self
                .blob(&b)?
                .map(|bytes| String::from_utf8_lossy(&bytes).into_owned()),
            None => None,
        })
    }

    /// Delete a script that is not active. False when it is active or does not exist.
    pub fn delete_script(&self, acct: u32, id: u64) -> Result<bool> {
        self.txn(|t| {
            let n = t.tx.execute(
                "DELETE FROM sieve_scripts WHERE account_id=? AND id=? AND active=0",
                params![acct, id as i64],
            )?;
            if n > 0 {
                t.change(acct, TY_SIEVE, id, Kind::Destroyed);
            }
            Ok(n > 0)
        })
    }

    fn active_script(&self, acct: u32) -> Result<Option<String>> {
        let blob: Option<String> = self.read(|c| {
            Ok(c.query_row(
                "SELECT blob_id FROM sieve_scripts WHERE account_id=? AND active=1",
                [acct],
                |r| r.get(0),
            )
            .optional()?)
        })?;
        Ok(match blob {
            Some(b) => self
                .blob(&b)?
                .map(|bytes| String::from_utf8_lossy(&bytes).into_owned()),
            None => None,
        })
    }

    /// Has `id` been seen and not yet expired? If not, remember it for `expiry` seconds.
    fn seen(&self, acct: u32, id: &str, expiry: u64) -> Result<bool> {
        let n = now();
        self.txn(|t| {
            let live = t.tx.query_row("SELECT expires_at > ? FROM sieve_seen WHERE account_id=? AND id=?", params![n, acct, id], |r| r.get::<_, bool>(0)).optional()?.unwrap_or(false);
            if !live {
                t.tx.execute(
                    "INSERT INTO sieve_seen VALUES (?1,?2,?3) ON CONFLICT DO UPDATE SET expires_at=excluded.expires_at",
                    params![acct, id, n.saturating_add(expiry.min(i64::MAX as u64 / 2) as i64)],
                )?;
            }
            Ok(live)
        })
    }

    /// Count one automatic send of `kind` unless the account is already at its hourly cap.
    pub(crate) fn take_auto_slot(&self, acct: u32, kind: &str) -> Result<bool> {
        let n = now();
        self.txn(|t| {
            let used: i64 = t.tx.query_row(
                "SELECT COUNT(*) FROM auto_sent WHERE account_id=? AND kind=? AND at>?",
                params![acct, kind, n - 3600],
                |r| r.get(0),
            )?;
            if used >= MAX_AUTO_PER_HOUR {
                return Ok(false);
            }
            t.tx.execute("DELETE FROM auto_sent WHERE at<=?", [n - 3600])?;
            t.tx.execute(
                "INSERT INTO auto_sent VALUES (?,?,?)",
                params![acct, kind, n],
            )?;
            Ok(true)
        })
    }

    /// Mailbox with this name (case-insensitive), optionally created without a role.
    pub(crate) fn mailbox_named(&self, acct: u32, name: &str, create: bool) -> Result<Option<u64>> {
        self.txn(|t| {
            let found =
                t.tx.query_row(
                    "SELECT id FROM mailboxes WHERE account_id=? AND name=? COLLATE NOCASE",
                    params![acct, name],
                    |r| r.get::<_, i64>(0),
                )
                .optional()?;
            if let Some(id) = found {
                return Ok(Some(id as u64));
            }
            if !create {
                return Ok(None);
            }
            let id = t.next_id(acct, TY_MAILBOX)?;
            t.tx.execute(
                "INSERT INTO mailboxes VALUES (?,?,?,NULL)",
                params![acct, id as i64, name],
            )?;
            t.change(acct, TY_MAILBOX, id, Kind::Created);
            Ok(Some(id))
        })
    }

    /// Run the account's active script on an incoming message: None = drop it, else (mailbox ids, keywords).
    /// `rcpt` is the address it was sent to, `msg_key` the Postmark MessageID (so a webhook retry forwards nothing twice).
    /// A script error, or an action we cannot carry out, delivers to `default`: never lose mail.
    pub fn sieve_route(
        &self,
        acct: u32,
        raw: &[u8],
        score: Option<f64>,
        default: u64,
        rcpt: &str,
        msg_key: &str,
    ) -> Result<Option<(Vec<u64>, Vec<String>)>> {
        let fallback = Ok(Some((vec![default], vec![])));
        // The vacation responder runs in front of the user's script (several `require` lines are allowed at the top).
        let text = match (self.vacation_prelude(acct)?, self.active_script(acct)?) {
            (None, None) => return fallback,
            (p, u) => p.unwrap_or_default() + &u.unwrap_or_default(),
        };
        let me: String = self.read(|c| {
            Ok(
                c.query_row("SELECT email FROM accounts WHERE id=?", [acct], |r| {
                    r.get(0)
                })?,
            )
        })?;
        // A message we (or another account here) already forwarded is kept, never forwarded again and never dropped:
        // the marker is just a header, so anyone can forge it.
        let marks = loop_marks(raw);
        let looped = marks.len() >= MAX_HOPS || marks.contains(&me.to_lowercase());
        let sender = envelope_sender(raw);
        let ctx = Ctx {
            store: self,
            acct,
            me: &me,
            rcpt,
            sender: &sender,
        };
        let mut plan = match run(&ctx, &text, raw, score, &self.mailboxes(acct)?) {
            Ok(p) if !p.unsupported => p,
            Ok(_) => return fallback,
            Err(e) => {
                tracing::warn!("sieve for account {acct}: {e}");
                return fallback;
            }
        };
        let spam = score.is_some_and(|s| s >= SPAM_AT);
        for s in std::mem::take(&mut plan.sends) {
            let (kind, to, raw_out) = match s {
                Send::Built { to, raw } => ("vacation", to, Some(raw)),
                Send::Redirect { to } => ("redirect", to, None),
            };
            if kind == "redirect" && looped {
                tracing::warn!(
                    "sieve for {me}: forwarding loop, message kept instead of forwarded"
                );
                plan.keep = true;
                continue;
            }
            // Anything that cannot be sent is not an error for the mail itself; a redirect that fails keeps the message here.
            let key = hash(&["redirect", msg_key, &me, &to]);
            let already = kind == "redirect"
                && self.read(|c| {
                    Ok(
                        c.query_row("SELECT 1 FROM dedupe WHERE key=?", [&key], |_| Ok(()))
                            .optional()?
                            .is_some(),
                    )
                })?;
            let sent = !already
                && !spam
                && self.take_auto_slot(acct, kind)?
                && match raw_out.or_else(|| redirect_message(raw, &me, &to, &marks)) {
                    Some(m) => crate::outbound::queue_auto(self, acct, &m, &me, &to)
                        .map_err(|e| tracing::warn!("sieve {kind} for {me}: {e}"))
                        .is_ok(),
                    None => false,
                };
            if sent && kind == "redirect" {
                // Recorded after queueing: a crash in between forwards twice on retry rather than never.
                self.read(|c| {
                    Ok(c.execute(
                        "INSERT OR IGNORE INTO dedupe VALUES (?,?)",
                        params![key, now()],
                    )?)
                })?;
            }
            if !sent && !already && kind == "redirect" {
                plan.keep = true;
            }
        }
        let mut ids = vec![];
        let mut push = |id: u64| {
            if !ids.contains(&id) {
                ids.push(id)
            }
        };
        if plan.keep {
            push(default);
        }
        for (folder, create) in &plan.folders {
            let folder = if folder.eq_ignore_ascii_case("inbox") {
                "Inbox"
            } else {
                folder
            };
            // A folder that does not exist and may not be created falls back to the default, as RFC 5228 asks.
            push(
                self.mailbox_named(acct, folder, *create)?
                    .unwrap_or(default),
            );
        }
        if ids.is_empty() {
            return Ok(None);
        }
        let mut keywords: Vec<String> = plan.flags.iter().filter_map(|f| keyword(f)).collect();
        keywords.sort();
        keywords.dedup();
        Ok(Some((ids, keywords)))
    }
}
