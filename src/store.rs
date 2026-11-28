use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

// Changelog / counter types.
pub const TY_EMAIL: u8 = 1;
pub const TY_MAILBOX: u8 = 2;
pub const TY_THREAD: u8 = 3;
pub const TY_SUBM: u8 = 4;
pub const TY_SIEVE: u8 = 5;
pub const TY_VACATION: u8 = 6;
/// RFC 8621 §1.5 EmailDelivery: moves only when new mail lands in the inbox or a custom folder, never for spam, drafts, sent copies or imports.
pub const TY_DELIVERY: u8 = 7;
/// Contacts (RFC 9610): address books and the cards in them.
pub const TY_ABOOK: u8 = 8;
pub const TY_CONTACT: u8 = 9;
/// Files and folders (JMAP FileNode).
pub const TY_FILENODE: u8 = 10;
/// Calendars and the events (and tasks) in them.
pub const TY_CALENDAR: u8 = 11;
pub const TY_CALEVENT: u8 = 12;
/// Changes other participants made to events, which arrived as scheduling mail (CalendarEventNotification).
pub const TY_CALNOTE: u8 = 13;
pub const K_ACCOUNT: u8 = 0; // counter only

#[derive(Clone, Debug)]
pub struct Mailbox {
    pub id: u64,
    pub name: String,
    pub role: Option<String>,
}

#[derive(Clone, Copy)]
pub enum Kind {
    Created,
    Updated,
    Destroyed,
}

#[derive(Default)]
struct Change {
    created: Vec<u64>,
    updated: Vec<u64>,
    destroyed: Vec<u64>,
}

pub(crate) const SCHEMA: &str = "
-- Setup state for the Cloudflare + Postmark wizard; `setup` is the JSON report of the last run.
CREATE TABLE IF NOT EXISTS domains (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, cf_zone_id TEXT, pm_server_id INTEGER, pm_domain_id INTEGER,
  inbound_hash TEXT, inbound_name TEXT, setup TEXT);
-- role: user or superadmin. Domain admins are rows in domain_admins. enabled=0 refuses mail and sign-in.
CREATE TABLE IF NOT EXISTS accounts (
  id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE, password_hash TEXT,
  domain_id INTEGER NOT NULL DEFAULT 0, role TEXT NOT NULL DEFAULT 'user', enabled INTEGER NOT NULL DEFAULT 1,
  totp_secret BLOB, totp_on INTEGER NOT NULL DEFAULT 0, totp_last INTEGER NOT NULL DEFAULT 0);
-- One-time recovery codes for TOTP: only the hash is stored, a used code is deleted.
CREATE TABLE IF NOT EXISTS recovery_codes (hash BLOB PRIMARY KEY, account_id INTEGER NOT NULL);
-- Web UI sessions: only a hash of the cookie value is stored.
CREATE TABLE IF NOT EXISTS ui_sessions (hash BLOB PRIMARY KEY, account_id INTEGER NOT NULL, csrf TEXT NOT NULL, expires_at INTEGER NOT NULL, flash TEXT);
CREATE TABLE IF NOT EXISTS domain_admins (account_id INTEGER, domain_id INTEGER, PRIMARY KEY (account_id, domain_id)) WITHOUT ROWID;
-- address is local@domain, or *@domain for the catch-all; targets is a JSON array of account ids.
CREATE TABLE IF NOT EXISTS aliases (address TEXT PRIMARY KEY, domain_id INTEGER NOT NULL, targets TEXT NOT NULL);
-- kind: api (long-lived, CLI), access and refresh (OAuth). expires_at 0 = never.
CREATE TABLE IF NOT EXISTS tokens (
  hash BLOB PRIMARY KEY, account_id INTEGER NOT NULL, kind TEXT NOT NULL DEFAULT 'api', expires_at INTEGER NOT NULL DEFAULT 0,
  client_id TEXT, scope TEXT);
-- first_party (explicit, default 0): the operator's own app (Bulwark). Its tokens always carry JMAP scopes; others must request them.
CREATE TABLE IF NOT EXISTS oauth_clients (client_id TEXT PRIMARY KEY, redirect_uris TEXT NOT NULL, first_party INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS oauth_codes (
  hash BLOB PRIMARY KEY, account_id INTEGER NOT NULL, client_id TEXT NOT NULL, redirect_uri TEXT NOT NULL,
  challenge TEXT NOT NULL, scope TEXT NOT NULL, nonce TEXT, expires_at INTEGER NOT NULL);
-- Who did what in the admin UI (credential changes, wizard steps).
CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, actor TEXT NOT NULL, event TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS secrets (name TEXT PRIMARY KEY, value BLOB NOT NULL);
-- Admin Log and Stats pages (events.rs), kept 30 days. signin_events: names that match an account (via = ui|passkey|oauth|jmap|smtp|exchange);
-- signin_unknown: names that match none, counted per day, path and IP so a flood cannot grow it; mail_events: inbound and outbound results.
CREATE TABLE IF NOT EXISTS signin_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, via TEXT NOT NULL, account_id INTEGER NOT NULL, domain_id INTEGER,
  name TEXT NOT NULL, result TEXT NOT NULL, ip TEXT);
CREATE INDEX IF NOT EXISTS signin_at ON signin_events (at);
CREATE INDEX IF NOT EXISTS signin_acct ON signin_events (account_id, at);
CREATE TABLE IF NOT EXISTS signin_unknown (day INTEGER NOT NULL, via TEXT NOT NULL, ip TEXT NOT NULL, n INTEGER NOT NULL, PRIMARY KEY (day, via, ip)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS mail_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, domain_id INTEGER, account_id INTEGER, kind TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS mail_at ON mail_events (at);
CREATE INDEX IF NOT EXISTS mail_dom ON mail_events (domain_id, at);
CREATE TABLE IF NOT EXISTS counters (account_id INTEGER, kind INTEGER, next INTEGER NOT NULL, PRIMARY KEY (account_id, kind));
CREATE TABLE IF NOT EXISTS mailboxes (
  account_id INTEGER, id INTEGER, name TEXT NOT NULL, role TEXT, PRIMARY KEY (account_id, id));
CREATE TABLE IF NOT EXISTS emails (
  account_id INTEGER, id INTEGER, blob_id TEXT NOT NULL, thread_id INTEGER NOT NULL,
  received_at INTEGER NOT NULL, size INTEGER NOT NULL, message_id TEXT, subject TEXT NOT NULL,
  from_addrs TEXT NOT NULL, to_addrs TEXT NOT NULL, cc_addrs TEXT NOT NULL,
  preview TEXT NOT NULL, has_attachment INTEGER NOT NULL, spam_score REAL,
  PRIMARY KEY (account_id, id));
CREATE INDEX IF NOT EXISTS emails_thread ON emails (account_id, thread_id);
-- received_at is copied here so mailbox listing is one index range scan.
CREATE TABLE IF NOT EXISTS email_mailboxes (
  account_id INTEGER, mailbox_id INTEGER, received_at INTEGER, email_id INTEGER,
  PRIMARY KEY (account_id, mailbox_id, received_at DESC, email_id DESC)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS email_mailboxes_email ON email_mailboxes (account_id, email_id);
CREATE TABLE IF NOT EXISTS email_keywords (
  account_id INTEGER, email_id INTEGER, keyword TEXT, PRIMARY KEY (account_id, email_id, keyword)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS msgids (account_id INTEGER, hash BLOB, thread_id INTEGER NOT NULL, PRIMARY KEY (account_id, hash)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS changes (
  account_id INTEGER, type INTEGER, seq INTEGER, created TEXT NOT NULL, updated TEXT NOT NULL, destroyed TEXT NOT NULL,
  PRIMARY KEY (account_id, type, seq)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS uploads (account_id INTEGER, blob_id TEXT, size INTEGER NOT NULL, type TEXT NOT NULL, PRIMARY KEY (account_id, blob_id)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS submissions (
  account_id INTEGER, id INTEGER, email_id INTEGER NOT NULL, thread_id INTEGER NOT NULL, from_email TEXT NOT NULL,
  rcpts TEXT NOT NULL, status TEXT NOT NULL, undo_status TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
  next_try INTEGER NOT NULL, send_at INTEGER NOT NULL, pm_message_id TEXT, delivery TEXT NOT NULL, error TEXT,
  PRIMARY KEY (account_id, id));
CREATE INDEX IF NOT EXISTS submissions_due ON submissions (status, next_try);
CREATE INDEX IF NOT EXISTS submissions_pm ON submissions (pm_message_id);
-- Audit copies of deleted events and contacts (softdelete.rs): a domain with a row here keeps them for `days`; no row = deletes are permanent.
CREATE TABLE IF NOT EXISTS domain_retention (domain_id INTEGER PRIMARY KEY, days INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS domain_mail (
  domain_id INTEGER PRIMARY KEY,
  mode TEXT NOT NULL DEFAULT 'postmark',
  spf_all TEXT NOT NULL DEFAULT '~all',
  dmarc_policy TEXT NOT NULL DEFAULT 'none',
  dmarc_pct INTEGER NOT NULL DEFAULT 100,
  dmarc_sp TEXT,
  mtasts_mode TEXT NOT NULL DEFAULT 'testing',
  mtasts_max_age INTEGER NOT NULL DEFAULT 86400,
  report_account INTEGER,
  caa_manage INTEGER NOT NULL DEFAULT 1,
  greylist INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS dns_proposals (
  id INTEGER PRIMARY KEY, domain_id INTEGER NOT NULL, kind TEXT NOT NULL, name TEXT NOT NULL,
  record_id TEXT, current TEXT, record_hash BLOB, proposed TEXT NOT NULL,
  state TEXT NOT NULL DEFAULT 'open', created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS dmarc_reports (
  id INTEGER PRIMARY KEY, domain_id INTEGER NOT NULL, org TEXT NOT NULL, report_id TEXT NOT NULL,
  begin_at INTEGER NOT NULL, end_at INTEGER NOT NULL, received_at INTEGER NOT NULL,
  UNIQUE (domain_id, org, report_id));
CREATE TABLE IF NOT EXISTS dmarc_rows (
  report INTEGER NOT NULL, source_ip TEXT NOT NULL, count INTEGER NOT NULL,
  disposition TEXT NOT NULL, dkim TEXT NOT NULL, spf TEXT NOT NULL, header_from TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS dmarc_rows_report ON dmarc_rows(report);
CREATE TABLE IF NOT EXISTS tlsrpt_reports (
  id INTEGER PRIMARY KEY, domain_id INTEGER NOT NULL, org TEXT NOT NULL, report_id TEXT NOT NULL,
  begin_at INTEGER NOT NULL, end_at INTEGER NOT NULL, received_at INTEGER NOT NULL,
  UNIQUE (domain_id, org, report_id));
CREATE TABLE IF NOT EXISTS tlsrpt_rows (
  report INTEGER NOT NULL, policy_type TEXT NOT NULL, policy_domain TEXT NOT NULL,
  success INTEGER NOT NULL, failure INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS tlsrpt_rows_report ON tlsrpt_rows(report);
CREATE TABLE IF NOT EXISTS mx_stats (day INTEGER, domain_id INTEGER, kind TEXT, n INTEGER, PRIMARY KEY (day, domain_id, kind)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS deleted_objects (
  account_id INTEGER NOT NULL, kind TEXT NOT NULL, id INTEGER NOT NULL, uid TEXT NOT NULL, deleted_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
  payload TEXT NOT NULL, PRIMARY KEY (account_id, kind, id));
CREATE INDEX IF NOT EXISTS deleted_objects_expiry ON deleted_objects (expires_at);
-- Account photo for the Exchange address lists (photos.rs): one JPEG or PNG, at most 256 KiB.
CREATE TABLE IF NOT EXISTS account_photos (account_id INTEGER PRIMARY KEY, mime TEXT NOT NULL, bytes BLOB NOT NULL, updated INTEGER NOT NULL);
-- Exchange clients (exchange.rs): one app password per device, pinned to its account; the client signs in with the account's email and this password.
CREATE TABLE IF NOT EXISTS exchange_credentials (
  id INTEGER PRIMARY KEY AUTOINCREMENT, account_id INTEGER NOT NULL, name TEXT NOT NULL, password_hash TEXT NOT NULL,
  created INTEGER NOT NULL, last_used INTEGER, UNIQUE (account_id, name));
-- ActiveSync (exchange/eas): the sync key and JMAP watermark per device and folder (folder '' = the folder list, `state` then holds its snapshot), what each
-- device holds (`eas_view`), the last Sync response (`eas_replay`, sent again when the client repeats a request whose answer was lost) and per-device settings.
CREATE TABLE IF NOT EXISTS eas_sync (
  account_id INTEGER NOT NULL, device_id TEXT NOT NULL, folder TEXT NOT NULL, key INTEGER NOT NULL, state TEXT NOT NULL, filter INTEGER NOT NULL DEFAULT 0,
  updated INTEGER NOT NULL, PRIMARY KEY (account_id, device_id, folder));
CREATE TABLE IF NOT EXISTS eas_view (
  account_id INTEGER NOT NULL, device_id TEXT NOT NULL, folder TEXT NOT NULL, item TEXT NOT NULL,
  PRIMARY KEY (account_id, device_id, folder, item)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS eas_replay (
  account_id INTEGER NOT NULL, device_id TEXT NOT NULL, req TEXT NOT NULL, response BLOB NOT NULL, updated INTEGER NOT NULL,
  PRIMARY KEY (account_id, device_id));
CREATE TABLE IF NOT EXISTS eas_device (
  account_id INTEGER NOT NULL, device_id TEXT NOT NULL, device_type TEXT NOT NULL, heartbeat INTEGER NOT NULL DEFAULT 0, ping_folders TEXT NOT NULL DEFAULT '',
  first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, PRIMARY KEY (account_id, device_id));
-- MAPI over HTTP (exchange/mapi): properties no JMAP field holds (reminder state, categories, client settings), per item and tag, deleted with the item
-- (kind 'n' with id '' is the account's named-property map: `tag` is the assigned property id, `value` the canonical key); `mapi_state` is the last ICS state
-- a client acknowledged for a folder, so a restart does not make cached mode download again.
CREATE TABLE IF NOT EXISTS exchange_props (
  account_id INTEGER NOT NULL, kind TEXT NOT NULL, id TEXT NOT NULL, tag INTEGER NOT NULL, value BLOB NOT NULL,
  PRIMARY KEY (account_id, kind, id, tag)) WITHOUT ROWID;
-- Folders Outlook makes below a mail folder (Conflicts below Sync Issues and the like): JMAP mailboxes are flat, so they live here, hold no items, and are listed as MAPI folders only.
CREATE TABLE IF NOT EXISTS mapi_folders (
  id INTEGER PRIMARY KEY AUTOINCREMENT, account_id INTEGER NOT NULL, parent TEXT NOT NULL, name TEXT NOT NULL, UNIQUE (account_id, parent, name));
CREATE TABLE IF NOT EXISTS mapi_state (
  account_id INTEGER NOT NULL, device_id TEXT NOT NULL, folder TEXT NOT NULL, idset BLOB NOT NULL, updated INTEGER NOT NULL,
  PRIMARY KEY (account_id, device_id, folder)) WITHOUT ROWID;
-- SMTP submission for local applications (smtp.rs): one login per app, pinned to a mailbox account and one From address; the log has one row per message that reached DATA.
CREATE TABLE IF NOT EXISTS smtp_credentials (
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, account_id INTEGER NOT NULL, from_email TEXT NOT NULL,
  password_hash TEXT NOT NULL, per_hour INTEGER NOT NULL, created INTEGER NOT NULL, last_used INTEGER);
CREATE TABLE IF NOT EXISTS smtp_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, credential_id INTEGER NOT NULL, account_id INTEGER NOT NULL, from_email TEXT NOT NULL,
  rcpts TEXT NOT NULL, size INTEGER NOT NULL, outcome TEXT NOT NULL, submission_id INTEGER);
CREATE INDEX IF NOT EXISTS smtp_log_cred ON smtp_log (credential_id, at);
-- Per-domain spam tiers on X-Spam-Score: >= discard goes to Quarantine (kept quarantine_days), >= junk to Junk; NULL = tier off.
CREATE TABLE IF NOT EXISTS spam_settings (domain_id INTEGER PRIMARY KEY, junk REAL, discard REAL, quarantine_days INTEGER NOT NULL DEFAULT 30);
-- Sieve scripts; at most one per account is active (the unique index enforces it).
-- The script text is a blob (so JMAP can download it); a dev database from before stage 3.5b-3 needs `DROP TABLE sieve_scripts`.
CREATE TABLE IF NOT EXISTS sieve_scripts (account_id INTEGER, id INTEGER, name TEXT NOT NULL, blob_id TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (account_id, id)) WITHOUT ROWID;
CREATE UNIQUE INDEX IF NOT EXISTS sieve_name ON sieve_scripts (account_id, name);
CREATE UNIQUE INDEX IF NOT EXISTS sieve_active ON sieve_scripts (account_id) WHERE active=1;
-- Vacation once-per-sender and `duplicate` ids (live until expires_at), and automatic sends counted for the hourly cap.
-- The JMAP VacationResponse singleton; delivery runs it as a generated Sieve prelude while enabled and inside its dates.
CREATE TABLE IF NOT EXISTS vacation (account_id INTEGER PRIMARY KEY, enabled INTEGER NOT NULL DEFAULT 0, from_at INTEGER, to_at INTEGER, subject TEXT, text_body TEXT, html_body TEXT);
-- Display name and signatures a user set on one of their sending addresses (JMAP Identity/set); the addresses themselves are fixed.
CREATE TABLE IF NOT EXISTS identity_props (account_id INTEGER, email TEXT, name TEXT NOT NULL DEFAULT '', text_sig TEXT NOT NULL DEFAULT '', html_sig TEXT NOT NULL DEFAULT '', PRIMARY KEY (account_id, email)) WITHOUT ROWID;
-- Storage limit in bytes for an account; no row = unlimited.
CREATE TABLE IF NOT EXISTS quotas (account_id INTEGER PRIMARY KEY, bytes INTEGER NOT NULL);
-- Full-text index over subject, body text and people, keyed by emails.rowid. `acct` holds a token like a7 so a search is scoped to one account inside the index. Contentless: it stores tokens only (rebuild with `reindex`).
CREATE VIRTUAL TABLE IF NOT EXISTS email_fts USING fts5(acct, subject, body, addrs, content='', contentless_delete=1, tokenize='unicode61 remove_diacritics 2');
CREATE TRIGGER IF NOT EXISTS email_fts_delete AFTER DELETE ON emails BEGIN DELETE FROM email_fts WHERE rowid=old.rowid; END;
-- JMAP PushSubscriptions: an HTTPS endpoint (a relay) that is sent StateChange messages once the client has proven it received the verification code.
CREATE TABLE IF NOT EXISTS push_subscriptions (id INTEGER PRIMARY KEY AUTOINCREMENT, account_id INTEGER NOT NULL, device_client_id TEXT NOT NULL, url TEXT NOT NULL,
  verification_code TEXT NOT NULL, verified INTEGER NOT NULL DEFAULT 0, verify_sent INTEGER NOT NULL DEFAULT 0, verify_attempts INTEGER NOT NULL DEFAULT 0,
  expires_at INTEGER NOT NULL, types TEXT, last_states TEXT NOT NULL DEFAULT '{}', failures INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS push_by_account ON push_subscriptions (account_id);
-- JMAP Contacts. `card` is the JSContact object as the client sent it (without the server-owned id, uid, addressBookIds, created, updated);
-- the *_t columns are lowercase search text derived from it.
CREATE TABLE IF NOT EXISTS address_books (account_id INTEGER, id INTEGER, name TEXT NOT NULL, description TEXT, sort_order INTEGER NOT NULL DEFAULT 0, color TEXT,
  is_default INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (account_id, id)) WITHOUT ROWID;
CREATE UNIQUE INDEX IF NOT EXISTS address_book_default ON address_books (account_id) WHERE is_default=1;
CREATE TABLE IF NOT EXISTS contacts (account_id INTEGER, id INTEGER, uid TEXT NOT NULL, kind TEXT NOT NULL, card TEXT NOT NULL, created INTEGER NOT NULL, updated INTEGER NOT NULL,
  name_t TEXT NOT NULL, email_t TEXT NOT NULL, phone_t TEXT NOT NULL, org_t TEXT NOT NULL, text_t TEXT NOT NULL, PRIMARY KEY (account_id, id)) WITHOUT ROWID;
CREATE UNIQUE INDEX IF NOT EXISTS contact_uid ON contacts (account_id, uid);
CREATE TABLE IF NOT EXISTS contact_books (account_id INTEGER, contact_id INTEGER, book_id INTEGER, PRIMARY KEY (account_id, contact_id, book_id)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS contact_books_by_book ON contact_books (account_id, book_id, contact_id);
-- JMAP FileNode: a folder has no blob_id. parent_id 0 is the root. Names are unique within a folder, ignoring case.
CREATE TABLE IF NOT EXISTS file_nodes (account_id INTEGER, id INTEGER, parent_id INTEGER NOT NULL DEFAULT 0, name TEXT NOT NULL, blob_id TEXT, media_type TEXT,
  size INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL, modified INTEGER NOT NULL, PRIMARY KEY (account_id, id)) WITHOUT ROWID;
CREATE UNIQUE INDEX IF NOT EXISTS file_node_name ON file_nodes (account_id, parent_id, name COLLATE NOCASE);
-- JMAP Calendars. `event` is the JSCalendar object as sent (without the server-owned id, uid, calendarIds, created, updated, utcStart, utcEnd).
-- utc_start/utc_end are computed from start, timeZone and duration; a recurring event keeps its first start and, if its rule has an end, rec_until.
CREATE TABLE IF NOT EXISTS calendars (account_id INTEGER, id INTEGER, name TEXT NOT NULL, description TEXT, color TEXT, sort_order INTEGER NOT NULL DEFAULT 0, is_visible INTEGER NOT NULL DEFAULT 1,
  is_default INTEGER NOT NULL DEFAULT 0, include_in_availability TEXT NOT NULL DEFAULT 'all', time_zone TEXT, alerts_time TEXT, alerts_notime TEXT, PRIMARY KEY (account_id, id)) WITHOUT ROWID;
CREATE UNIQUE INDEX IF NOT EXISTS calendar_default ON calendars (account_id) WHERE is_default=1;
CREATE TABLE IF NOT EXISTS calendar_events (account_id INTEGER, id INTEGER, uid TEXT NOT NULL, kind TEXT NOT NULL, event TEXT NOT NULL, created INTEGER NOT NULL, updated INTEGER NOT NULL,
  utc_start INTEGER, utc_end INTEGER, recurring INTEGER NOT NULL DEFAULT 0, rec_until INTEGER, title_t TEXT NOT NULL, text_t TEXT NOT NULL, PRIMARY KEY (account_id, id)) WITHOUT ROWID;
CREATE UNIQUE INDEX IF NOT EXISTS calendar_event_uid ON calendar_events (account_id, uid);
CREATE INDEX IF NOT EXISTS calendar_event_start ON calendar_events (account_id, utc_start);
-- Messages deleted by the user, kept for the retention window so they can be restored (the blob stays on disk; the row is what makes it recoverable). Counted against the quota.
-- Passkeys (WebAuthn credentials) of an account: P-256 public key, the authenticator's signature counter, and a name the user gave it.
CREATE TABLE IF NOT EXISTS passkeys (account_id INTEGER NOT NULL, cred_id BLOB NOT NULL, public_key BLOB NOT NULL, sign_count INTEGER NOT NULL, name TEXT NOT NULL, created INTEGER NOT NULL, PRIMARY KEY (account_id, cred_id));
CREATE UNIQUE INDEX IF NOT EXISTS passkeys_cred ON passkeys (cred_id);
-- One-time challenges for registering or using a passkey; each is deleted when used and they expire after a few minutes.
CREATE TABLE IF NOT EXISTS webauthn_challenges (id TEXT PRIMARY KEY, account_id INTEGER NOT NULL, kind TEXT NOT NULL, challenge BLOB NOT NULL, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS deleted_emails (account_id INTEGER, id INTEGER, blob_id TEXT NOT NULL, received_at INTEGER NOT NULL, deleted_at INTEGER NOT NULL, size INTEGER NOT NULL,
  subject TEXT NOT NULL, sender TEXT NOT NULL, keywords TEXT NOT NULL, mailbox_ids TEXT NOT NULL, PRIMARY KEY (account_id, id)) WITHOUT ROWID;
-- Mailboxes shared with other users: `rights` is a bit set (see sharing.rs); a mailbox's shares go when it does. Principal ids are the random names users know each other by.
CREATE TABLE IF NOT EXISTS mailbox_shares (account_id INTEGER, mailbox_id INTEGER, grantee INTEGER, rights INTEGER NOT NULL, subscribed INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (account_id, mailbox_id, grantee)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS mailbox_shares_grantee ON mailbox_shares (grantee, account_id);
-- Who sent a submission on behalf of the account (a user with the maySubmit right on a shared mailbox): the Sender header, and a re-check of the right at send time.
CREATE TABLE IF NOT EXISTS submission_senders (account_id INTEGER, submission_id INTEGER, delegate INTEGER NOT NULL, sender TEXT NOT NULL, PRIMARY KEY (account_id, submission_id)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS principals (account_id INTEGER PRIMARY KEY, pid TEXT NOT NULL UNIQUE);
-- Email alerts already mailed (keyed by when they fell due, so moving an event makes its alert fire again).
CREATE TABLE IF NOT EXISTS calendar_reminders (account_id INTEGER, event_id INTEGER, alert_id TEXT, fire_at INTEGER, PRIMARY KEY (account_id, event_id, alert_id, fire_at)) WITHOUT ROWID;
-- Replies, updates and cancellations from other participants that were applied to an event, for the user to acknowledge.
CREATE TABLE IF NOT EXISTS calendar_notifications (account_id INTEGER, id INTEGER, created INTEGER NOT NULL, kind TEXT NOT NULL, event_id INTEGER, by_name TEXT, by_email TEXT NOT NULL,
  comment TEXT, event TEXT NOT NULL, PRIMARY KEY (account_id, id)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS calendar_event_cals (account_id INTEGER, event_id INTEGER, calendar_id INTEGER, PRIMARY KEY (account_id, event_id, calendar_id)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS calendar_event_cals_by_cal ON calendar_event_cals (account_id, calendar_id, event_id);
CREATE TABLE IF NOT EXISTS sieve_seen (account_id INTEGER, id TEXT, expires_at INTEGER NOT NULL, PRIMARY KEY (account_id, id)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS auto_sent (account_id INTEGER NOT NULL, kind TEXT NOT NULL, at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS auto_sent_recent ON auto_sent (account_id, kind, at);
CREATE TABLE IF NOT EXISTS dedupe (key BLOB PRIMARY KEY, at INTEGER NOT NULL) WITHOUT ROWID;
";

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// `n` random bytes from the OS.
pub fn random_bytes(n: usize) -> Result<Vec<u8>> {
    let mut b = vec![0u8; n];
    std::io::Read::read_exact(&mut fs::File::open("/dev/urandom")?, &mut b)?;
    Ok(b)
}

/// `n` random bytes as lowercase hex.
pub fn random_hex(n: usize) -> Result<String> {
    Ok(random_bytes(n)?
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect())
}

pub fn hash(parts: &[&str]) -> Vec<u8> {
    let mut h = Sha256::new();
    for p in parts {
        h.update((p.len() as u64).to_be_bytes());
        h.update(p.as_bytes());
    }
    h.finalize().to_vec()
}

pub struct Store {
    // ponytail: one connection behind a mutex (SQLite has one writer anyway); add a read pool if reads contend.
    conn: Mutex<Connection>,
    blobs: PathBuf,
    /// Free bytes the data disk must keep; below it inbound mail is refused with a 5xx so Postmark retries (N2).
    min_free: AtomicU64,
    /// Whether scheduling mail (replies, updates, cancellations) must come with a valid DKIM signature from the sender's own domain before it changes an event.
    imip_auth: std::sync::atomic::AtomicBool,
    /// Days deleted messages stay restorable; 0 turns recovery off (deleted is deleted).
    recovery_days: AtomicU64,
    /// The site's public origin (https://host[:port]): what a passkey is bound to. Set once at start-up.
    public_origin: std::sync::OnceLock<String>,
    /// Account ids whose data just changed (sent after the commit); the EventSource streams listen to it.
    events: tokio::sync::broadcast::Sender<u32>,
}

pub struct Txn<'a> {
    pub tx: Transaction<'a>,
    chg: HashMap<(u32, u8), Change>,
}

impl Store {
    pub fn open(dir: &Path) -> Result<Store> {
        fs::create_dir_all(dir.join("blobs"))?;
        let conn = Connection::open(dir.join("db.sqlite"))?;
        // WAL + FULL: a commit is durable before we answer 200 to Postmark.
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.execute_batch(SCHEMA)?;
        Ok(Store {
            conn: Mutex::new(conn),
            blobs: dir.join("blobs"),
            min_free: AtomicU64::new(100 << 20),
            imip_auth: std::sync::atomic::AtomicBool::new(true),
            recovery_days: AtomicU64::new(30),
            public_origin: std::sync::OnceLock::new(),
            events: tokio::sync::broadcast::channel(256).0,
        })
    }

    /// Wake the push worker (account 0 stands for "look for pending work", which no real account has).
    pub fn wake_push(&self) {
        let _ = self.events.send(0);
    }

    /// Hear about every committed change, as the account id it touched.
    pub fn subscribe(&self) -> tokio::sync::broadcast::Receiver<u32> {
        self.events.subscribe()
    }

    pub fn set_min_free(&self, bytes: u64) {
        self.min_free.store(bytes, Ordering::Relaxed);
    }

    pub fn set_public_origin(&self, origin: &str) {
        let _ = self
            .public_origin
            .set(origin.trim_end_matches('/').to_string());
    }

    /// (relying party id, origin) for passkeys: the host name and the origin, from the public URL.
    pub fn passkey_site(&self) -> Option<(String, String)> {
        let origin = self.public_origin.get()?.clone();
        let host = origin
            .split_once("://")?
            .1
            .split(['/', ':'])
            .next()?
            .to_string();
        Some((host, origin))
    }

    pub fn set_recovery_days(&self, days: u64) {
        self.recovery_days.store(days, Ordering::Relaxed);
    }

    pub fn recovery_days(&self) -> u64 {
        self.recovery_days.load(Ordering::Relaxed)
    }

    pub fn set_imip_auth(&self, required: bool) {
        self.imip_auth.store(required, Ordering::Relaxed);
    }

    pub fn imip_auth_required(&self) -> bool {
        self.imip_auth.load(Ordering::Relaxed)
    }

    /// False when the data disk has less free space than `min_free`: mail we cannot store must not be acknowledged.
    pub fn has_space(&self) -> Result<bool> {
        use std::os::unix::ffi::OsStrExt;
        let path = std::ffi::CString::new(self.blobs.as_os_str().as_bytes())?;
        let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statvfs(path.as_ptr(), &mut s) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(s.f_bavail as u64 * s.f_frsize as u64 >= self.min_free.load(Ordering::Relaxed))
    }

    /// Copy the database (`VACUUM INTO`, consistent) and the blobs into `dest`, which must not hold a backup already.
    /// Blobs are immutable and written before the rows that name them, so copying them after the database captures every one it needs.
    // ponytail: VACUUM holds the write lock for the whole database copy; switch to the online backup API if that stalls webhooks on a big store.
    pub fn backup(&self, dest: &Path) -> Result<()> {
        let db = dest.join("db.sqlite");
        if db.exists() {
            return Err(
                format!("{} already exists; refusing to overwrite it", db.display()).into(),
            );
        }
        fs::create_dir_all(dest.join("blobs"))?;
        self.read(|c| {
            Ok(c.execute(
                "VACUUM INTO ?",
                [db.to_str().ok_or("backup path is not UTF-8")?],
            )?)
        })?;
        for shard in fs::read_dir(&self.blobs)? {
            let shard = shard?;
            if !shard.file_type()?.is_dir() {
                continue;
            }
            let out = dest.join("blobs").join(shard.file_name());
            fs::create_dir_all(&out)?;
            for f in fs::read_dir(shard.path())? {
                let f = f?;
                let to = out.join(f.file_name());
                if !f.file_name().to_string_lossy().starts_with('.') && !to.exists() {
                    fs::copy(f.path(), &to)?;
                }
            }
        }
        Ok(())
    }

    pub fn read<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        f(&self.conn.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// Run `f` in one SQLite transaction; changelog entries and state bumps commit with it.
    pub fn txn<T>(&self, f: impl FnOnce(&mut Txn) -> Result<T>) -> Result<T> {
        let mut c = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut t = Txn {
            tx: c.transaction()?,
            chg: HashMap::new(),
        };
        let out = f(&mut t)?; // an Err drops the transaction: rollback
        let touched: std::collections::HashSet<u32> = t.chg.keys().map(|(a, _)| *a).collect();
        for ((acct, ty), ch) in std::mem::take(&mut t.chg) {
            let seq: i64 = t.tx.query_row(
                "SELECT COALESCE(MAX(seq), 0) + 1 FROM changes WHERE account_id=? AND type=?",
                params![acct, ty],
                |r| r.get(0),
            )?;
            t.tx.execute(
                "INSERT INTO changes VALUES (?,?,?,?,?,?)",
                params![
                    acct,
                    ty,
                    seq,
                    json(&ch.created),
                    json(&ch.updated),
                    json(&ch.destroyed)
                ],
            )?;
        }
        t.tx.commit()?;
        for a in touched {
            let _ = self.events.send(a); // nobody listening is fine
        }
        Ok(out)
    }

    pub fn state(&self, acct: u32, ty: u8) -> Result<u64> {
        self.read(|c| {
            Ok(c.query_row(
                "SELECT COALESCE(MAX(seq), 0) FROM changes WHERE account_id=? AND type=?",
                params![acct, ty],
                |r| r.get::<_, i64>(0),
            )? as u64)
        })
    }

    // ---- blobs: content-addressed files, written before the DB row that names them ----

    /// Returns the blob id. fsyncs file and directory so a committed row never points at a lost file.
    pub fn put_blob(&self, bytes: &[u8]) -> Result<String> {
        let id = format!(
            "b{}",
            Sha256::digest(bytes)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        );
        let path = self.blob_path(&id);
        if path.exists() {
            return Ok(id);
        }
        let dir = path.parent().unwrap();
        fs::create_dir_all(dir)?;
        let tmp = dir.join(format!(".{id}.tmp"));
        let mut f = fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        fs::rename(&tmp, &path)?;
        fs::File::open(dir)?.sync_all()?;
        // ponytail: orphaned blobs from failed commits are never collected; add a sweep with refcounts later.
        Ok(id)
    }

    pub fn blob(&self, id: &str) -> Result<Option<Vec<u8>>> {
        if !id.starts_with('b') || !id[1..].bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(None); // ids come from clients: never build a path from arbitrary text
        }
        match fs::read(self.blob_path(id)) {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn blob_path(&self, id: &str) -> PathBuf {
        self.blobs.join(&id[1..3]).join(&id[3..])
    }

    // ---- accounts ----

    /// A superadmin who belongs to no domain and has no mailbox. The login is a username, not an address (no `@`), and the
    /// account is for the web UI only: `is_console` accounts are refused wherever mail or JMAP is reached.
    pub fn create_console_admin(&self, username: &str) -> Result<u32> {
        let name = username.trim().to_lowercase();
        if !crate::directory::valid_username(&name) {
            return Err(
                "a username is 3 to 32 of a-z, 0-9, dot, underscore and hyphen (no @)".into(),
            );
        }
        self.txn(|t| {
            let id = t.next_id(0, K_ACCOUNT)? as u32;
            t.tx.execute(
                "INSERT INTO accounts (id, email, domain_id, role) VALUES (?,?,0,'superadmin')",
                params![id, name],
            )
            .map_err(|e| format!("account {name}: {e}"))?;
            Ok(id)
        })
    }

    pub fn is_console(&self, acct: u32) -> Result<bool> {
        self.read(|c| {
            Ok(c.query_row(
                "SELECT instr(email, '@')=0 FROM accounts WHERE id=?",
                [acct],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(false))
        })
    }

    pub fn create_account(&self, email: &str) -> Result<u32> {
        let email = email.to_lowercase();
        let (_, domain) = crate::directory::split_email(&email).ok_or("invalid email address")?;
        self.txn(|t| {
            t.tx.execute("INSERT OR IGNORE INTO domains (name) VALUES (?)", [domain])?;
            let did: i64 =
                t.tx.query_row("SELECT id FROM domains WHERE name=?", [domain], |r| {
                    r.get(0)
                })?;
            if t.tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM aliases WHERE address=?)",
                [&email],
                |r| r.get::<_, bool>(0),
            )? {
                return Err(format!("{email} is already an alias").into());
            }
            let id = t.next_id(0, K_ACCOUNT)? as u32;
            t.tx.execute(
                "INSERT INTO accounts (id, email, domain_id) VALUES (?,?,?)",
                params![id, email, did],
            )
            .map_err(|e| format!("account {email}: {e}"))?;
            for (name, role) in [
                ("Inbox", "inbox"),
                ("Drafts", "drafts"),
                ("Sent", "sent"),
                ("Junk", "junk"),
                ("Trash", "trash"),
            ] {
                let mid = t.next_id(id, TY_MAILBOX)?;
                t.tx.execute(
                    "INSERT INTO mailboxes VALUES (?,?,?,?)",
                    params![id, mid as i64, name, role],
                )?;
                t.change(id, TY_MAILBOX, mid, Kind::Created);
            }
            Ok(id)
        })
    }

    /// Register or update a public OAuth client. Redirect URIs are matched exactly at sign-in. `first_party` is
    /// opt-in: None keeps the existing flag (new clients are third-party), so re-registering never changes privileges.
    pub fn register_client(
        &self,
        client_id: &str,
        redirect_uris: &[String],
        first_party: Option<bool>,
    ) -> Result<()> {
        if client_id.is_empty() || redirect_uris.is_empty() {
            return Err("a client needs an id and at least one redirect URI".into());
        }
        for u in redirect_uris {
            let scheme = u
                .split_once(':')
                .map(|(s, _)| s.to_lowercase())
                .unwrap_or_default();
            if scheme.is_empty()
                || u.contains('#')
                || ["javascript", "data", "vbscript"].contains(&scheme.as_str())
            {
                return Err(format!("unacceptable redirect URI {u:?}").into());
            }
        }
        let json = serde_json::to_string(redirect_uris)?;
        let fp = first_party.map(i64::from);
        self.read(|c| {
            Ok(c.execute(
                "INSERT INTO oauth_clients (client_id, redirect_uris, first_party) VALUES (?1, ?2, COALESCE(?3, 0))
                 ON CONFLICT(client_id) DO UPDATE SET redirect_uris = excluded.redirect_uris, first_party = COALESCE(?3, first_party)",
                params![client_id, json, fp],
            )?)
        })?;
        Ok(())
    }

    pub fn account_by_email(&self, email: &str) -> Result<Option<u32>> {
        self.read(|c| {
            Ok(c.query_row(
                "SELECT id FROM accounts WHERE email=?",
                [email.to_lowercase()],
                |r| r.get(0),
            )
            .optional()?)
        })
    }

    pub fn mailboxes(&self, acct: u32) -> Result<Vec<Mailbox>> {
        self.read(|c| {
            let mut s =
                c.prepare("SELECT id, name, role FROM mailboxes WHERE account_id=? ORDER BY id")?;
            let rows = s.query_map([acct], |r| {
                Ok(Mailbox {
                    id: r.get::<_, i64>(0)? as u64,
                    name: r.get(1)?,
                    role: r.get(2)?,
                })
            })?;
            Ok(rows.collect::<std::result::Result<_, _>>()?)
        })
    }

    pub fn mailbox_by_role(&self, acct: u32, role: &str) -> Result<Option<Mailbox>> {
        Ok(self
            .mailboxes(acct)?
            .into_iter()
            .find(|m| m.role.as_deref() == Some(role)))
    }

    /// Long-lived opaque bearer token (CLI, tests); only its hash is stored.
    pub fn create_token(&self, acct: u32) -> Result<String> {
        self.issue_token(acct, "api", 0, None, None)
    }

    /// Opaque token of `kind` valid for `ttl` seconds (0 = forever). Only the hash is stored.
    pub fn issue_token(
        &self,
        acct: u32,
        kind: &str,
        ttl: i64,
        client: Option<&str>,
        scope: Option<&str>,
    ) -> Result<String> {
        let token = random_hex(32)?;
        let exp = if ttl == 0 { 0 } else { now() + ttl };
        self.read(|c| {
            Ok(c.execute(
                "INSERT INTO tokens VALUES (?,?,?,?,?,?)",
                params![hash(&[&token]), acct, kind, exp, client, scope],
            )?)
        })?;
        Ok(token)
    }
}

fn json(v: &[u64]) -> String {
    serde_json::to_string(v).unwrap()
}

impl Txn<'_> {
    /// Next id for (account, kind), monotonic and gap-free per transaction.
    pub fn next_id(&mut self, acct: u32, kind: u8) -> Result<u64> {
        Ok(self.tx.query_row(
            "INSERT INTO counters VALUES (?,?,2) ON CONFLICT DO UPDATE SET next = next + 1 RETURNING next - 1",
            params![acct, kind],
            |r| r.get::<_, i64>(0),
        )? as u64)
    }

    pub fn change(&mut self, acct: u32, ty: u8, id: u64, kind: Kind) {
        let c = self.chg.entry((acct, ty)).or_default();
        match kind {
            Kind::Created => c.created.push(id),
            Kind::Updated => c.updated.push(id),
            Kind::Destroyed => c.destroyed.push(id),
        }
    }
}

#[cfg(test)]
mod tests {
    /// A rollback runs the previous binary on a database the newer one has already opened, so every schema change must be additive.
    #[test]
    fn the_schema_only_adds_things_so_an_older_binary_can_still_open_it() {
        let code: String = SCHEMA
            .lines()
            .filter(|l| !l.trim_start().starts_with("--"))
            .collect::<Vec<_>>()
            .join("\n");
        let up = code.to_uppercase();
        for forbidden in ["DROP ", "ALTER ", "RENAME "] {
            assert!(
                !up.contains(forbidden),
                "the schema must not contain {forbidden:?}"
            );
        }
        // every statement is a CREATE ... IF NOT EXISTS (a trigger body ends in `; END`, which is the same statement)
        for stmt in code
            .split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("END"))
        {
            let head: String = stmt.chars().take(120).collect::<String>().to_uppercase();
            assert!(
                head.starts_with("CREATE ") && head.contains(" IF NOT EXISTS "),
                "not additive: {stmt:.80}"
            );
        }
    }

    use super::*;

    #[test]
    fn backup_restores_database_and_blobs_and_never_overwrites() {
        let (src, out) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let s = Store::open(src.path()).unwrap();
        let a = s.create_account("ann@example.com").unwrap();
        let blob = s.put_blob(b"message body").unwrap();
        let dest = out.path().join("b1");
        s.backup(&dest).unwrap();
        assert!(s.backup(&dest).is_err()); // a second run into the same place is refused

        let r = Store::open(&dest).unwrap(); // the backup is a working data directory
        assert_eq!(r.account_by_email("ann@example.com").unwrap(), Some(a));
        assert_eq!(r.blob(&blob).unwrap().unwrap(), b"message body");

        // a blob written after the first backup is copied by the next one into a fresh place
        let later = s.put_blob(b"later").unwrap();
        s.backup(&out.path().join("b2")).unwrap();
        assert_eq!(
            Store::open(&out.path().join("b2"))
                .unwrap()
                .blob(&later)
                .unwrap()
                .unwrap(),
            b"later"
        );
    }

    #[test]
    fn disk_guard_follows_the_free_space_threshold() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(dir.path()).unwrap();
        s.set_min_free(1);
        assert!(s.has_space().unwrap());
        s.set_min_free(u64::MAX);
        assert!(!s.has_space().unwrap());
    }

    #[test]
    fn accounts_ids_state_blobs_and_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(dir.path()).unwrap();
        let a = s.create_account("Ann@Example.com").unwrap();
        assert_eq!(s.account_by_email("ann@example.com").unwrap(), Some(a));
        assert!(s.create_account("ann@example.com").is_err());
        let b = s.create_account("bob@example.com").unwrap();
        assert_eq!((a, b), (1, 2)); // the failed create rolled back and burned no id
        assert_eq!(s.mailboxes(a).unwrap().len(), 5);
        assert!(s.mailbox_by_role(a, "inbox").unwrap().is_some());
        assert_eq!(s.state(a, TY_MAILBOX).unwrap(), 1); // one commit, one state bump

        // a failed transaction changes nothing
        let r: Result<()> = s.txn(|t| {
            t.change(a, TY_EMAIL, 1, Kind::Created);
            Err("boom".into())
        });
        assert!(r.is_err());
        assert_eq!(s.state(a, TY_EMAIL).unwrap(), 0);

        let id = s.put_blob(b"hello").unwrap();
        assert_eq!(s.put_blob(b"hello").unwrap(), id); // content-addressed
        assert_eq!(s.blob(&id).unwrap().unwrap(), b"hello");
        assert!(s.blob("b../../etc/passwd").unwrap().is_none());

        drop(s);
        let s = Store::open(dir.path()).unwrap();
        assert_eq!(s.account_by_email("ann@example.com").unwrap(), Some(a));
    }
}
