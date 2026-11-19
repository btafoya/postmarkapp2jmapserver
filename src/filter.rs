//! Sieve filtering at delivery (`sieve` crate, AGPL). Scripts live in `sieve_scripts`; one per account is active.
use crate::store::*;
use rusqlite::{OptionalExtension, params};
use sieve::{Compiler, Event, Input, Mailbox as SieveMailbox, Runtime, SpamStatus};

/// Score at which `spamtest` reports "spam" (SpamAssassin's usual default).
// ponytail: fixed; follow the domain's junk threshold if scripts need to.
const SPAM_AT: f64 = 5.0;

pub fn validate(script: &str) -> std::result::Result<(), String> {
    Compiler::new().compile(script.as_bytes()).map(|_| ()).map_err(|e| format!("line {}: {:?}", e.line_num(), e.error_type()))
}

#[derive(Default)]
struct Plan {
    keep: bool,
    folders: Vec<(String, bool)>,
    flags: Vec<String>,
    /// The script did something we cannot carry out yet (redirect, vacation, reject, ...).
    unsupported: bool,
}

fn run(text: &str, raw: &[u8], score: Option<f64>, boxes: &[Mailbox]) -> std::result::Result<Plan, String> {
    let script = Compiler::new().compile(text.as_bytes()).map_err(|e| format!("{e:?}"))?;
    let runtime = Runtime::new();
    let mut inst = runtime.filter(raw);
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
    while let Some(ev) = inst.run(input) {
        input = true.into();
        match ev.map_err(|e| format!("{e:?}"))? {
            Event::Keep { flags, .. } => {
                p.keep = true;
                p.flags.extend(flags);
            }
            Event::FileInto { folder, flags, create, .. } => {
                p.folders.push((folder, create));
                p.flags.extend(flags);
            }
            Event::Discard => {}
            Event::MailboxExists { mailboxes, .. } => {
                let has = |n: &str| boxes.iter().any(|b| b.name.eq_ignore_ascii_case(n));
                input = mailboxes.iter().all(|m| matches!(m, SieveMailbox::Name(n) if has(n))).into();
            }
            Event::ListContains { .. } | Event::DuplicateId { .. } => input = false.into(),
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

    /// Run the account's active script on an incoming message: None = discard, else (mailbox ids, keywords).
    /// A script error, or an action we cannot carry out yet, delivers to `default`: never lose mail.
    pub fn sieve_route(&self, acct: u32, raw: &[u8], score: Option<f64>, default: u64) -> Result<Option<(Vec<u64>, Vec<String>)>> {
        let fallback = Ok(Some((vec![default], vec![])));
        let Some(text) = self.active_script(acct)? else { return fallback };
        let plan = match run(&text, raw, score, &self.mailboxes(acct)?) {
            Ok(p) if !p.unsupported => p,
            Ok(_) => return fallback,
            Err(e) => {
                tracing::warn!("sieve for account {acct}: {e}");
                return fallback;
            }
        };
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
