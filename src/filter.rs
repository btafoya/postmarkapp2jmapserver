//! Sieve filtering at delivery (`sieve` crate, AGPL). Scripts live in `sieve_scripts`; one per account is active.
use crate::store::*;
use mail_builder::{MessageBuilder, headers::text::Text};
use mail_parser::MessageParser;
use rusqlite::{OptionalExtension, params};
use sieve::{Compiler, Envelope, Event, Input, Mailbox as SieveMailbox, Recipient, Runtime, SpamStatus};
use std::collections::HashMap;

/// Score at which `spamtest` reports "spam" (SpamAssassin's usual default). Spam is never auto-replied to or forwarded.
// ponytail: fixed; follow the domain's junk threshold if scripts need to.
const SPAM_AT: f64 = 5.0;
/// Automatic sends (vacation replies, redirects) per account per hour, each kind counted separately.
const MAX_AUTO_PER_HOUR: i64 = 50;
/// Marks a message we forwarded; seeing our own account in it again means a loop.
const LOOP_HEADER: &str = "X-P2J-Redirect";

pub fn validate(script: &str) -> std::result::Result<(), String> {
    Compiler::new().compile(script.as_bytes()).map(|_| ()).map_err(|e| format!("line {}: {:?}", e.line_num(), e.error_type()))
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

fn run(c: &Ctx, text: &str, raw: &[u8], score: Option<f64>, boxes: &[Mailbox]) -> std::result::Result<Plan, String> {
    let script = Compiler::new().compile(text.as_bytes()).map_err(|e| format!("{e:?}"))?;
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
            Event::Keep { message_id, .. } | Event::FileInto { message_id, .. } if message_id > 0 => {}
            Event::Keep { flags, .. } => {
                p.keep = true;
                p.flags.extend(flags);
            }
            Event::FileInto { folder, flags, create, .. } => {
                p.folders.push((folder, create));
                p.flags.extend(flags);
            }
            Event::Discard => {}
            Event::CreatedMessage { message_id, message } => {
                built.insert(message_id, message);
            }
            Event::SendMessage { recipient: Recipient::Address(to), message_id, .. } => {
                p.sends.push(match built.remove(&message_id) {
                    Some(raw) if message_id > 0 => Send::Built { to, raw },
                    _ => Send::Redirect { to },
                });
            }
            Event::MailboxExists { mailboxes, .. } => {
                let has = |n: &str| boxes.iter().any(|b| b.name.eq_ignore_ascii_case(n));
                input = mailboxes.iter().all(|m| matches!(m, SieveMailbox::Name(n) if has(n))).into();
            }
            // Vacation asks this once per sender; `duplicate` asks it for its own ids.
            Event::DuplicateId { id, expiry, .. } => input = c.store.seen(c.acct, &id, expiry).map_err(|e| e.to_string())?.into(),
            Event::ListContains { .. } => input = false.into(),
            _ => {
                p.unsupported = true;
                input = false.into();
            }
        }
    }
    Ok(p)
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
fn redirect_message(raw: &[u8], from: &str, to: &str) -> Option<Vec<u8>> {
    let msg = MessageParser::default().parse(raw)?;
    let orig = msg.from().and_then(|a| a.first());
    let who = orig.and_then(|o| o.name().filter(|n| !n.is_empty()).or(o.address())).unwrap_or("sender");
    let mut b = MessageBuilder::new()
        .from((format!("{who} via {from}"), from.to_string()))
        .to(to.to_string())
        .subject(msg.subject().unwrap_or_default().to_string())
        .header(LOOP_HEADER, Text::new(from.to_string()));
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
        let ty = a.content_type().map(|c| format!("{}/{}", c.ctype(), c.subtype().unwrap_or("octet-stream"))).unwrap_or_else(|| "application/octet-stream".into());
        b = b.attachment(ty, a.attachment_name().unwrap_or("attachment").to_string(), a.decoded().to_vec());
    }
    b.write_to_vec().ok()
}

/// True when the header block already carries our loop header for this account.
fn is_loop(raw: &[u8], me: &str) -> bool {
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap_or(raw.len());
    let head = String::from_utf8_lossy(&raw[..end]).to_lowercase();
    head.contains(&format!("{}: {}", LOOP_HEADER.to_lowercase(), me.to_lowercase()))
}

impl Store {
    /// Validate, then store (replacing the same name). Does not change which script is active.
    pub fn put_script(&self, acct: u32, name: &str, content: &str) -> Result<()> {
        validate(content).map_err(|e| format!("invalid sieve script: {e}"))?;
        self.read(|c| {
            Ok(c.execute(
                "INSERT INTO sieve_scripts (account_id, name, content) VALUES (?1,?2,?3)
                 ON CONFLICT(account_id, name) DO UPDATE SET content=?3",
                params![acct, name, content],
            )?)
        })?;
        Ok(())
    }

    /// Make `name` the active script, or turn filtering off with None.
    pub fn activate_script(&self, acct: u32, name: Option<&str>) -> Result<()> {
        self.txn(|t| {
            t.tx.execute("UPDATE sieve_scripts SET active=0 WHERE account_id=?", [acct])?;
            if let Some(n) = name {
                if t.tx.execute("UPDATE sieve_scripts SET active=1 WHERE account_id=? AND name=?", params![acct, n])? == 0 {
                    return Err(format!("no sieve script {n:?}").into());
                }
            }
            Ok(())
        })
    }

    fn active_script(&self, acct: u32) -> Result<Option<String>> {
        self.read(|c| Ok(c.query_row("SELECT content FROM sieve_scripts WHERE account_id=? AND active=1", [acct], |r| r.get(0)).optional()?))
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
    fn take_auto_slot(&self, acct: u32, kind: &str) -> Result<bool> {
        let n = now();
        self.txn(|t| {
            let used: i64 = t.tx.query_row("SELECT COUNT(*) FROM auto_sent WHERE account_id=? AND kind=? AND at>?", params![acct, kind, n - 3600], |r| r.get(0))?;
            if used >= MAX_AUTO_PER_HOUR {
                return Ok(false);
            }
            t.tx.execute("DELETE FROM auto_sent WHERE at<=?", [n - 3600])?;
            t.tx.execute("INSERT INTO auto_sent VALUES (?,?,?)", params![acct, kind, n])?;
            Ok(true)
        })
    }

    /// Mailbox with this name (case-insensitive), optionally created without a role.
    fn mailbox_named(&self, acct: u32, name: &str, create: bool) -> Result<Option<u64>> {
        self.txn(|t| {
            let found = t.tx.query_row("SELECT id FROM mailboxes WHERE account_id=? AND name=? COLLATE NOCASE", params![acct, name], |r| r.get::<_, i64>(0)).optional()?;
            if let Some(id) = found {
                return Ok(Some(id as u64));
            }
            if !create {
                return Ok(None);
            }
            let id = t.next_id(acct, TY_MAILBOX)?;
            t.tx.execute("INSERT INTO mailboxes VALUES (?,?,?,NULL)", params![acct, id as i64, name])?;
            t.change(acct, TY_MAILBOX, id, Kind::Created);
            Ok(Some(id))
        })
    }

    /// Run the account's active script on an incoming message: None = drop it, else (mailbox ids, keywords).
    /// `rcpt` is the address it was sent to, `msg_key` the Postmark MessageID (so a webhook retry forwards nothing twice).
    /// A script error, or an action we cannot carry out, delivers to `default`: never lose mail.
    pub fn sieve_route(&self, acct: u32, raw: &[u8], score: Option<f64>, default: u64, rcpt: &str, msg_key: &str) -> Result<Option<(Vec<u64>, Vec<String>)>> {
        let fallback = Ok(Some((vec![default], vec![])));
        let Some(text) = self.active_script(acct)? else { return fallback };
        let me: String = self.read(|c| Ok(c.query_row("SELECT email FROM accounts WHERE id=?", [acct], |r| r.get(0))?))?;
        if is_loop(raw, &me) {
            tracing::warn!("sieve for {me}: forwarding loop, message dropped");
            return Ok(None);
        }
        let sender = MessageParser::default().parse(raw).and_then(|m| m.from().and_then(|a| a.first()).and_then(|a| a.address()).map(str::to_lowercase)).unwrap_or_default();
        let ctx = Ctx { store: self, acct, me: &me, rcpt, sender: &sender };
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
            // Anything that cannot be sent is not an error for the mail itself; a redirect that fails keeps the message here.
            let key = hash(&["redirect", msg_key, &me, &to]);
            let already = kind == "redirect" && self.read(|c| Ok(c.query_row("SELECT 1 FROM dedupe WHERE key=?", [&key], |_| Ok(())).optional()?.is_some()))?;
            let sent = !already
                && !spam
                && self.take_auto_slot(acct, kind)?
                && match raw_out.or_else(|| redirect_message(raw, &me, &to)) {
                    Some(m) => crate::outbound::queue_auto(self, acct, &m, &me, &to).map_err(|e| tracing::warn!("sieve {kind} for {me}: {e}")).is_ok(),
                    None => false,
                };
            if sent && kind == "redirect" {
                // Recorded after queueing: a crash in between forwards twice on retry rather than never.
                self.read(|c| Ok(c.execute("INSERT OR IGNORE INTO dedupe VALUES (?,?)", params![key, now()])?))?;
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
            let folder = if folder.eq_ignore_ascii_case("inbox") { "Inbox" } else { folder };
            // A folder that does not exist and may not be created falls back to the default, as RFC 5228 asks.
            push(self.mailbox_named(acct, folder, *create)?.unwrap_or(default));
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
