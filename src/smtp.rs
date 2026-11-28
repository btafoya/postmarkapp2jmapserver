//! SMTP submission for local applications (DESIGN-smtp-submission.md).
//!
//! A submission-only listener on local addresses: an app logs in with a credential made on `/ui/smtp`, may send only as the one address that credential is
//! pinned to, and its message goes through `outbound::queue_many_id` like any other server-side send (Sent copy, queue, Postmark). No inbound mail, no relay.
//! Plain SMTP on purpose: it never leaves the host and the app has no TLS listener.

use crate::{
    auth::{Limiter, SmtpLogin, login_smtp},
    outbound,
    secrets::Vault,
    store::{Result, Store, now, random_hex},
    wizard,
};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use rusqlite::params;
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    sync::{Notify, Semaphore},
    time::timeout,
};

/// A command line (RFC 5321 asks for 512; AUTH continuation lines need room).
const MAX_LINE: usize = 1024;
const MAX_RCPTS: usize = 50;
const MAX_CONNS: usize = 32;
/// Connections one source address may hold at once (a container is one address), so one noisy app cannot take every slot.
const MAX_PER_IP: usize = 8;
/// Memory reserved for message bodies in flight, in KiB: each transfer reserves one full message, the rest are told to retry (451).
const DATA_BUDGET_KIB: usize = 128 * 1024;
const MAX_BAD: u32 = 10;
const MAX_AUTH_FAILS: u32 = 3;
const LOG_KEEP_SECS: i64 = 30 * 24 * 3600;
pub const DEFAULT_PER_HOUR: i64 = 100;

/// One app login, as the listener needs it.
#[derive(Clone, Debug)]
pub struct Cred {
    pub id: i64,
    pub acct: u32,
    pub from: String,
    pub hash: String,
    pub per_hour: i64,
}

pub struct CredRow {
    pub id: i64,
    pub name: String,
    pub account: String,
    pub from: String,
    pub per_hour: i64,
    pub sent_hour: i64,
    pub last_used: Option<i64>,
    /// The account can still send as the login's address (an alias may have been deleted or pointed elsewhere since).
    pub usable: bool,
}

pub struct LogRow {
    pub at: i64,
    pub credential: String,
    pub from: String,
    pub rcpts: String,
    pub size: i64,
    pub outcome: String,
    /// The queued message's own state (pending, sent, failed) and error, when it got that far.
    pub status: Option<String>,
    pub error: Option<String>,
}

fn es(e: impl std::fmt::Display) -> String {
    e.to_string()
}

pub fn valid_login(n: &str) -> bool {
    (3..=32).contains(&n.len())
        && n.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

impl Store {
    /// Make a credential; returns its generated password (shown once, only its Argon2 hash is kept). Err carries a message fit to show.
    pub fn smtp_credential_create(
        &self,
        name: &str,
        account_email: &str,
        from: &str,
        per_hour: i64,
    ) -> std::result::Result<String, String> {
        let name = name.trim().to_lowercase();
        if !valid_login(&name) {
            return Err(
                "The login name must be 3 to 32 of a-z, 0-9, dot, underscore and hyphen.".into(),
            );
        }
        if !(1..=10_000).contains(&per_hour) {
            return Err("Sends per hour must be between 1 and 10000.".into());
        }
        let account_email = account_email.trim().to_lowercase();
        let acct = self
            .account_by_email(&account_email)
            .map_err(es)?
            .ok_or("No mailbox account has that address.")?;
        let from = match from.trim() {
            "" => account_email.clone(),
            f => f.to_lowercase(),
        };
        if !self.can_send_as(acct, &from) {
            return Err("That account cannot send as that address: use its own address or an alias that delivers to it.".into());
        }
        let pw = random_hex(24).map_err(es)?;
        let hash = crate::auth::hash_password(&pw).map_err(es)?;
        let n = self
            .read(|c| {
                Ok(c.execute(
                    "INSERT OR IGNORE INTO smtp_credentials (name, account_id, from_email, password_hash, per_hour, created) VALUES (?,?,?,?,?,?)",
                    params![name, acct, from, hash, per_hour, now()],
                )?)
            })
            .map_err(es)?;
        if n == 0 {
            return Err("A login with that name already exists.".into());
        }
        Ok(pw)
    }

    pub fn smtp_credentials(&self) -> Result<Vec<CredRow>> {
        let mut rows = self.read(|c| {
            let mut st = c.prepare(
                "SELECT c.id, c.name, a.email, c.from_email, c.per_hour,
                        (SELECT COUNT(*) FROM smtp_log l WHERE l.credential_id=c.id AND l.outcome='queued' AND l.at>?1), c.last_used, c.account_id
                 FROM smtp_credentials c JOIN accounts a ON a.id=c.account_id ORDER BY c.name",
            )?;
            let rows = st.query_map([now() - 3600], |r| {
                Ok((CredRow { id: r.get(0)?, name: r.get(1)?, account: r.get(2)?, from: r.get(3)?, per_hour: r.get(4)?, sent_hour: r.get(5)?, last_used: r.get(6)?, usable: true }, r.get::<_, u32>(7)?))
            })?;
            Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
        })?;
        // (the store lock is not held here: `sendable` takes it itself)
        for (row, acct) in rows.iter_mut() {
            row.usable = self.can_send_as(*acct, &row.from);
        }
        Ok(rows.into_iter().map(|(r, _)| r).collect())
    }

    /// Can this account still send as this address (its own, or an alias that delivers to it)?
    pub fn can_send_as(&self, acct: u32, from: &str) -> bool {
        self.sendable(acct)
            .is_ok_and(|a| a.iter().any(|x| x.eq_ignore_ascii_case(from)))
    }

    pub fn smtp_credential_delete(&self, id: i64) -> Result<bool> {
        self.read(|c| Ok(c.execute("DELETE FROM smtp_credentials WHERE id=?", [id])? == 1))
    }

    /// The credential a login name belongs to, if its account is still enabled.
    pub fn smtp_credential_for_login(&self, name: &str) -> Result<Option<Cred>> {
        use rusqlite::OptionalExtension;
        self.read(|c| {
            Ok(c.query_row(
                "SELECT c.id, c.account_id, c.from_email, c.password_hash, c.per_hour FROM smtp_credentials c JOIN accounts a ON a.id=c.account_id WHERE c.name=? AND a.enabled=1",
                [name],
                |r| Ok(Cred { id: r.get(0)?, acct: r.get(1)?, from: r.get(2)?, hash: r.get(3)?, per_hour: r.get(4)? }),
            )
            .optional()?)
        })
    }

    pub fn smtp_touch(&self, id: i64) -> Result<()> {
        self.read(|c| {
            Ok(c.execute(
                "UPDATE smtp_credentials SET last_used=? WHERE id=?",
                params![now(), id],
            )?)
        })
        .map(|_| ())
    }

    /// Does this login still exist with its account enabled? (Checked again while a connection is open, so deleting a login takes effect at once.)
    pub fn smtp_login_active(&self, id: i64) -> Result<bool> {
        self.read(|c| {
            Ok(c.query_row(
                "SELECT EXISTS(SELECT 1 FROM smtp_credentials c JOIN accounts a ON a.id=c.account_id WHERE c.id=? AND a.enabled=1)",
                [id],
                |r| r.get(0),
            )?)
        })
    }

    pub fn smtp_sent_last_hour(&self, id: i64) -> Result<i64> {
        self.read(|c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM smtp_log WHERE credential_id=? AND outcome='queued' AND at>?",
                params![id, now() - 3600],
                |r| r.get(0),
            )?)
        })
    }

    /// One row per message that reached DATA; old rows are dropped as new ones come in.
    pub fn smtp_log_add(
        &self,
        cred: &Cred,
        rcpts: &[String],
        size: usize,
        outcome: &str,
        submission: Option<u64>,
    ) -> Result<()> {
        self.read(|c| {
            c.execute("DELETE FROM smtp_log WHERE at<?", [now() - LOG_KEEP_SECS])?;
            c.execute(
                "INSERT INTO smtp_log (at, credential_id, account_id, from_email, rcpts, size, outcome, submission_id) VALUES (?,?,?,?,?,?,?,?)",
                params![now(), cred.id, cred.acct, cred.from, rcpts.join(", "), size as i64, outcome, submission.map(|s| s as i64)],
            )?;
            Ok(())
        })
    }

    pub fn smtp_recent(&self, n: u32) -> Result<Vec<LogRow>> {
        self.read(|c| {
            let mut st = c.prepare(
                "SELECT l.at, COALESCE(k.name,'(removed)'), l.from_email, l.rcpts, l.size, l.outcome, s.status, s.error
                 FROM smtp_log l LEFT JOIN smtp_credentials k ON k.id=l.credential_id
                 LEFT JOIN submissions s ON s.account_id=l.account_id AND s.id=l.submission_id ORDER BY l.id DESC LIMIT ?",
            )?;
            let rows = st.query_map([n], |r| {
                Ok(LogRow { at: r.get(0)?, credential: r.get(1)?, from: r.get(2)?, rcpts: r.get(3)?, size: r.get(4)?, outcome: r.get(5)?, status: r.get(6)?, error: r.get(7)? })
            })?;
            Ok(rows.collect::<std::result::Result<_, _>>()?)
        })
    }
}

// ---- addresses to listen on ----

fn is_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            !v.is_unspecified() && (v.is_loopback() || v.is_private() || v.is_link_local())
        }
        IpAddr::V6(v) => {
            v.is_loopback()
                || (v.segments()[0] & 0xfe00) == 0xfc00
                || (v.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// `ADDR:PORT[,ADDR:PORT...]`. Only loopback, private and link-local addresses: the listener serves this host and its containers, never the internet.
pub fn parse_listen(list: &str) -> std::result::Result<Vec<SocketAddr>, String> {
    let mut out = vec![];
    for item in list.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let a: SocketAddr = item
            .parse()
            .map_err(|_| format!("{item:?} is not an address and port like 127.0.0.1:2525"))?;
        if !is_local(a.ip()) {
            return Err(format!(
                "{a} is not a local address: the SMTP listener only serves this host (loopback, or a private/docker address), never 0.0.0.0 or a public one"
            ));
        }
        out.push(a);
    }
    if out.is_empty() {
        return Err("no address given; use ADDR:PORT[,ADDR:PORT...] like 127.0.0.1:2525".into());
    }
    Ok(out)
}

// ---- the listener ----

/// How long a client may take. `idle` is per command; `pre_auth` is the whole time allowed to log in (a connection that has not authenticated is the
/// cheapest way to hold a slot); `data_total` bounds one message transfer; `session_max` bounds the connection.
#[derive(Clone, Debug)]
pub struct Timeouts {
    pub idle: Duration,
    pub pre_auth: Duration,
    pub data_total: Duration,
    pub session_max: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Timeouts {
            idle: Duration::from_secs(60),
            pre_auth: Duration::from_secs(30),
            data_total: Duration::from_secs(300),
            session_max: Duration::from_secs(3600),
        }
    }
}

#[derive(Clone)]
pub struct Server {
    pub store: Arc<Store>,
    pub vault: Vault,
    pub limiter: Arc<Limiter>,
    /// Wakes the send worker when a message is queued.
    pub notify: Arc<Notify>,
    pub max_message: usize,
    pub timeouts: Timeouts,
    /// Messages being received per login, so the hourly cap holds across connections that are mid-transfer.
    inflight: Arc<Mutex<HashMap<i64, i64>>>,
    /// Bytes (KiB) of message bodies in flight, across all connections.
    data_budget: Arc<Semaphore>,
}

impl Server {
    pub fn new(
        store: Arc<Store>,
        vault: Vault,
        limiter: Arc<Limiter>,
        notify: Arc<Notify>,
    ) -> Server {
        Server {
            store,
            vault,
            limiter,
            notify,
            max_message: outbound::MAX_MESSAGE,
            timeouts: Timeouts::default(),
            inflight: Default::default(),
            data_budget: Arc::new(Semaphore::new(DATA_BUDGET_KIB)),
        }
    }
}

/// A message counted against its login's hourly cap while it is being received and queued.
struct Reserved {
    map: Arc<Mutex<HashMap<i64, i64>>>,
    id: i64,
}

impl Drop for Reserved {
    fn drop(&mut self) {
        let mut m = self.map.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = m.get_mut(&self.id) {
            *n -= 1;
            if *n <= 0 {
                m.remove(&self.id);
            }
        }
    }
}

/// Take a place under the cap: `sent` messages are already logged this hour, the ones in flight count too. None when the login is at its cap.
fn reserve(srv: &Server, cred: &Cred, sent: i64) -> Option<Reserved> {
    let mut m = srv.inflight.lock().unwrap_or_else(|e| e.into_inner());
    let now_in_flight = m.get(&cred.id).copied().unwrap_or(0);
    if sent + now_in_flight >= cred.per_hour {
        return None;
    }
    *m.entry(cred.id).or_insert(0) += 1;
    Some(Reserved {
        map: srv.inflight.clone(),
        id: cred.id,
    })
}

/// Open connections per source address.
#[derive(Default)]
pub(crate) struct Peers(Mutex<HashMap<IpAddr, usize>>);

pub(crate) struct PeerGuard {
    peers: Arc<Peers>,
    ip: IpAddr,
}

impl Drop for PeerGuard {
    fn drop(&mut self) {
        let mut m = self.peers.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = m.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.ip);
            }
        }
    }
}

impl Peers {
    pub(crate) fn enter(self: &Arc<Self>, ip: IpAddr, max: usize) -> Option<PeerGuard> {
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let n = m.entry(ip).or_insert(0);
        if *n >= max {
            return None;
        }
        *n += 1;
        Some(PeerGuard {
            peers: self.clone(),
            ip,
        })
    }
}

pub(crate) async fn refuse_connection(mut sock: tokio::net::TcpStream, text: &str) {
    let _ = timeout(
        Duration::from_secs(1),
        sock.write_all(format!("{text}\r\n").as_bytes()),
    )
    .await;
}

/// Bind, retrying every `every` (a docker bridge address may come up after the service); logs once.
pub(crate) async fn bind_retrying(addr: SocketAddr, every: Duration) -> tokio::net::TcpListener {
    let mut warned = false;
    loop {
        match tokio::net::TcpListener::bind(addr).await {
            Ok(l) => return l,
            Err(e) => {
                if !warned {
                    tracing::warn!("smtp: cannot listen on {addr} yet ({e}); retrying");
                    warned = true;
                }
                tokio::time::sleep(every).await;
            }
        }
    }
}

/// Accept connections: at most `max_per_ip` from one address and as many in all as `permits` allows; the rest are told to come back later.
async fn accept_loop(
    listener: tokio::net::TcpListener,
    srv: Server,
    permits: Arc<Semaphore>,
    peers: Arc<Peers>,
    max_per_ip: usize,
) {
    loop {
        let Ok((sock, peer)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(200)).await;
            continue;
        };
        let Some(guard) = peers.enter(peer.ip(), max_per_ip) else {
            refuse_connection(sock, "421 4.7.0 too many connections from your address").await;
            continue;
        };
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            refuse_connection(sock, "421 4.3.2 busy, try again later").await;
            continue;
        };
        let srv = srv.clone();
        tokio::spawn(async move {
            session(&srv, sock, Some(peer.ip())).await;
            drop((permit, guard));
        });
    }
}

// ponytail: deviates from "no SMTP" (REQUIREMENTS: Transport): submission only, local addresses only, no TLS; upgrade path is STARTTLS if a non-local bind is ever wanted.
/// Listen on every address; one that is not up yet is retried, it does not stop the others or the server.
pub async fn run(srv: Server, addrs: Vec<SocketAddr>) {
    let permits = Arc::new(Semaphore::new(MAX_CONNS));
    let peers = Arc::new(Peers::default());
    for addr in addrs {
        let (srv, permits, peers) = (srv.clone(), permits.clone(), peers.clone());
        tokio::spawn(async move {
            let listener = bind_retrying(addr, Duration::from_secs(10)).await;
            tracing::info!("smtp submission listening on {addr}");
            accept_loop(listener, srv, permits, peers, MAX_PER_IP).await;
        });
    }
}

/// What `doctor` adds when it finds the listener on a non-loopback address: containers also need the host firewall to let them in.
pub fn reach_hint(addr: SocketAddr) -> Option<String> {
    (!addr.ip().is_loopback()).then(|| {
        format!(
            "containers reach {addr} only if the host firewall allows it (for ufw: ufw allow from <the app's docker subnet> to {} port {} proto tcp)",
            addr.ip(),
            addr.port()
        )
    })
}

pub(crate) async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f).await.expect("smtp worker")
}

pub(crate) async fn say<W: AsyncWrite + Unpin>(w: &mut W, text: &str) -> bool {
    w.write_all(format!("{text}\r\n").as_bytes()).await.is_ok() && w.flush().await.is_ok()
}

pub(crate) enum Line {
    Ok(Vec<u8>),
    Eof,
    TooLong,
}

/// One line including its newline, never holding more than `max` bytes (plus what one read returned): a client cannot make us buffer without limit.
pub(crate) async fn read_line<R: AsyncBufRead + Unpin>(
    r: &mut R,
    max: usize,
) -> std::io::Result<Line> {
    let mut buf = Vec::new();
    loop {
        let avail = r.fill_buf().await?;
        if avail.is_empty() {
            return Ok(Line::Eof);
        }
        match avail.iter().position(|&b| b == b'\n') {
            Some(i) => {
                buf.extend_from_slice(&avail[..=i]);
                r.consume(i + 1);
                return Ok(if buf.len() > max {
                    Line::TooLong
                } else {
                    Line::Ok(buf)
                });
            }
            None => {
                let n = avail.len();
                buf.extend_from_slice(avail);
                r.consume(n);
                if buf.len() > max {
                    return Ok(Line::TooLong);
                }
            }
        }
    }
}

struct Sess {
    started: Instant,
    helo: bool,
    cred: Option<Cred>,
    from: Option<String>,
    rcpts: Vec<String>,
    bad: u32,
    auth_fails: u32,
    ip: Option<IpAddr>,
}

impl Sess {
    fn new(ip: Option<IpAddr>) -> Sess {
        Sess {
            started: Instant::now(),
            helo: false,
            cred: None,
            from: None,
            rcpts: vec![],
            bad: 0,
            auth_fails: 0,
            ip,
        }
    }
}

/// How long to wait for the client's next line: the idle time, cut short by the session limit and, until it has logged in, by the time allowed to log in.
fn wait_for(srv: &Server, st: &Sess) -> Duration {
    let (t, spent) = (&srv.timeouts, st.started.elapsed());
    let mut wait = t.idle.min(t.session_max.saturating_sub(spent));
    if st.cred.is_none() {
        wait = wait.min(t.pre_auth.saturating_sub(spent));
    }
    wait
}

/// `FROM:<a@b> params` / `TO:<a@b>`: the address and whatever follows it.
pub(crate) fn path(arg: &str, kw: &str) -> Option<(String, String)> {
    let arg = arg.trim_start();
    if !arg.get(..kw.len())?.eq_ignore_ascii_case(kw) {
        return None;
    }
    let rest = arg[kw.len()..].trim_start().strip_prefix('<')?;
    let end = rest.find('>')?;
    Some((rest[..end].to_string(), rest[end + 1..].trim().to_string()))
}

pub(crate) fn valid_addr(a: &str) -> bool {
    a.len() <= 254
        && a.is_ascii()
        && a.matches('@').count() == 1
        && !a.starts_with('@')
        && !a.ends_with('@')
        && a.bytes()
            .all(|b| b > b' ' && b != 0x7f && !b"<>(),;:\\\"[]".contains(&b))
}

/// One SMTP conversation. Generic over the stream so tests run it on an in-memory pipe.
pub async fn session<S: AsyncRead + AsyncWrite + Unpin>(srv: &Server, io: S, peer: Option<IpAddr>) {
    let (rd, mut wr) = tokio::io::split(io);
    let mut rd = BufReader::new(rd);
    let mut st = Sess::new(peer);
    if !say(&mut wr, "220 postmark2jmap ESMTP").await {
        return;
    }
    loop {
        let wait = wait_for(srv, &st);
        if wait.is_zero() {
            say(&mut wr, "421 4.4.2 time limit reached, closing").await;
            return;
        }
        let line = match timeout(wait, read_line(&mut rd, MAX_LINE)).await {
            Ok(Ok(Line::Ok(l))) => l,
            Ok(Ok(Line::TooLong)) => {
                say(&mut wr, "500 5.5.2 line too long").await;
                return;
            }
            Ok(_) => return,
            Err(_) => {
                say(&mut wr, "421 4.4.2 timeout, closing").await;
                return;
            }
        };
        let text = String::from_utf8_lossy(&line)
            .trim_end_matches(['\r', '\n'])
            .to_string();
        let (verb, arg) = match text.split_once(' ') {
            Some((v, a)) => (v.to_ascii_uppercase(), a.trim().to_string()),
            None => (text.to_ascii_uppercase(), String::new()),
        };
        let go = match verb.as_str() {
            "EHLO" => {
                st.helo = true;
                say(
                    &mut wr,
                    &format!(
                        "250-postmark2jmap\r\n250-SIZE {}\r\n250-8BITMIME\r\n250 AUTH PLAIN LOGIN",
                        srv.max_message
                    ),
                )
                .await
            }
            "HELO" => {
                st.helo = true;
                say(&mut wr, "250 postmark2jmap").await
            }
            "AUTH" => auth(srv, &mut rd, &mut wr, &mut st, &arg).await,
            "MAIL" => mail(srv, &mut wr, &mut st, &arg).await,
            "RCPT" => rcpt(&mut wr, &mut st, &arg).await,
            "DATA" => data(srv, &mut rd, &mut wr, &mut st).await,
            "RSET" => {
                (st.from, st.rcpts) = (None, vec![]);
                say(&mut wr, "250 2.0.0 ok").await
            }
            "NOOP" => say(&mut wr, "250 2.0.0 ok").await,
            "QUIT" => {
                say(&mut wr, "221 2.0.0 bye").await;
                return;
            }
            "VRFY" | "EXPN" | "STARTTLS" => say(&mut wr, "502 5.5.1 not available").await,
            _ => {
                st.bad += 1;
                if st.bad >= MAX_BAD {
                    say(&mut wr, "421 4.7.0 too many bad commands, closing").await;
                    return;
                }
                say(&mut wr, "500 5.5.1 command not recognised").await
            }
        };
        if !go {
            return;
        }
    }
}

async fn prompt<R: AsyncBufRead + Unpin>(rd: &mut R, wait: Duration) -> Option<String> {
    match timeout(wait, read_line(rd, MAX_LINE)).await {
        Ok(Ok(Line::Ok(l))) => Some(String::from_utf8_lossy(&l).trim().to_string()),
        _ => None,
    }
}

fn b64_text(s: &str) -> Option<String> {
    String::from_utf8(B64.decode(s.trim()).ok()?).ok()
}

async fn auth<R: AsyncBufRead + Unpin, W: AsyncWrite + Unpin>(
    srv: &Server,
    rd: &mut R,
    wr: &mut W,
    st: &mut Sess,
    arg: &str,
) -> bool {
    if !st.helo {
        return say(wr, "503 5.5.1 say EHLO first").await;
    }
    if st.cred.is_some() {
        return say(wr, "503 5.5.1 already authenticated").await;
    }
    let (mech, init) = match arg.split_once(' ') {
        Some((m, i)) => (m.to_ascii_uppercase(), Some(i.trim().to_string())),
        None => (arg.to_ascii_uppercase(), None),
    };
    let (user, pass) = match mech.as_str() {
        "PLAIN" => {
            let b = match init {
                Some(i) => i,
                None => {
                    if !say(wr, "334 ").await {
                        return false;
                    }
                    let Some(l) = prompt(rd, wait_for(srv, st)).await else {
                        return false;
                    };
                    l
                }
            };
            if b == "*" {
                return say(wr, "501 5.0.0 cancelled").await;
            }
            let Some(raw) = b64_text(&b) else {
                return say(wr, "501 5.5.2 invalid base64").await;
            };
            let parts: Vec<&str> = raw.split('\0').collect();
            match parts.as_slice() {
                [authzid, user, pass] if authzid.is_empty() || authzid == user => {
                    (user.to_string(), pass.to_string())
                }
                _ => return say(wr, "501 5.5.2 invalid AUTH PLAIN response").await,
            }
        }
        "LOGIN" => {
            let u = match init {
                Some(i) => i,
                None => {
                    if !say(wr, "334 VXNlcm5hbWU6").await {
                        return false;
                    }
                    let Some(l) = prompt(rd, wait_for(srv, st)).await else {
                        return false;
                    };
                    l
                }
            };
            if u == "*" {
                return say(wr, "501 5.0.0 cancelled").await;
            }
            if !say(wr, "334 UGFzc3dvcmQ6").await {
                return false;
            }
            let Some(p) = prompt(rd, wait_for(srv, st)).await else {
                return false;
            };
            if p == "*" {
                return say(wr, "501 5.0.0 cancelled").await;
            }
            let (Some(u), Some(p)) = (b64_text(&u), b64_text(&p)) else {
                return say(wr, "501 5.5.2 invalid base64").await;
            };
            (u, p)
        }
        _ => return say(wr, "504 5.5.4 mechanism not supported").await,
    };
    let (s2, ip, name) = (srv.clone(), st.ip, user.clone());
    let attempt = blocking(move || {
        let r = login_smtp(&s2.store, &s2.limiter, &user, &pass);
        let out = match &r {
            Ok(SmtpLogin::Ok(c)) => Some(crate::events::Outcome::Ok(c.acct)),
            Ok(SmtpLogin::Invalid) => Some(crate::events::Outcome::Rejected),
            Ok(SmtpLogin::Locked) => Some(crate::events::Outcome::Locked),
            Err(_) => None,
        };
        if let Some(out) = out {
            crate::events::signin(&s2.store, crate::events::Via::Smtp, ip, &name, out);
        }
        r
    })
    .await;
    match attempt {
        Ok(SmtpLogin::Ok(c)) => {
            st.cred = Some(c);
            say(wr, "235 2.7.0 authenticated").await
        }
        Ok(SmtpLogin::Locked) => say(wr, "454 4.7.0 too many attempts, try again later").await,
        Ok(SmtpLogin::Invalid) => {
            st.auth_fails += 1;
            if st.auth_fails >= MAX_AUTH_FAILS {
                say(wr, "421 4.7.0 too many failed logins, closing").await;
                return false;
            }
            say(wr, "535 5.7.8 authentication failed").await
        }
        Err(e) => {
            tracing::warn!("smtp: login failed to run: {e}");
            say(wr, "454 4.7.0 temporary authentication failure").await
        }
    }
}

/// Does the login still exist, with its account enabled?
async fn login_active(srv: &Server, cred: &Cred) -> bool {
    let (s2, id) = (srv.clone(), cred.id);
    blocking(move || s2.store.smtp_login_active(id).unwrap_or(false)).await
}

fn domain_ready(srv: &Server, from: &str) -> bool {
    let domain = from.rsplit('@').next().unwrap_or("");
    !wizard::sending_blocked(&srv.store, domain)
        && srv
            .vault
            .get(&srv.store, &wizard::server_token_name(domain))
            .ok()
            .flatten()
            .is_some()
}

async fn mail<W: AsyncWrite + Unpin>(srv: &Server, wr: &mut W, st: &mut Sess, arg: &str) -> bool {
    if !st.helo {
        return say(wr, "503 5.5.1 say EHLO first").await;
    }
    let Some(cred) = st.cred.clone() else {
        return say(wr, "530 5.7.0 authentication required").await;
    };
    if st.from.is_some() {
        return say(wr, "503 5.5.1 a message is already being sent; RSET first").await;
    }
    let Some((addr, params)) = path(arg, "FROM:") else {
        return say(wr, "501 5.5.4 syntax: MAIL FROM:<address>").await;
    };
    if addr.is_empty() {
        return say(wr, "553 5.7.1 a sender address is required").await;
    }
    if !valid_addr(&addr) {
        return say(wr, "553 5.1.7 bad sender address").await;
    }
    for p in params.split_whitespace() {
        let up = p.to_ascii_uppercase();
        if let Some(n) = up.strip_prefix("SIZE=") {
            match n.parse::<usize>() {
                Ok(n) if n > srv.max_message => {
                    return say(wr, "552 5.3.4 message size exceeds the limit").await;
                }
                Ok(_) => {}
                Err(_) => return say(wr, "501 5.5.4 bad SIZE").await,
            }
        }
    }
    if !addr.eq_ignore_ascii_case(&cred.from) {
        return say(
            wr,
            &format!("553 5.7.1 this login may only send as {}", cred.from),
        )
        .await;
    }
    // A login deleted or disabled while this connection was open stops here, not whenever the client hangs up.
    if !login_active(srv, &cred).await {
        say(wr, "421 4.7.0 this login is no longer valid, closing").await;
        return false;
    }
    // The pinned address may be an alias: if it was deleted or now delivers elsewhere, say so here rather than queue mail the send worker would refuse.
    let (s2, acct, pinned) = (srv.clone(), cred.acct, cred.from.clone());
    if !blocking(move || s2.store.can_send_as(acct, &pinned)).await {
        return say(
            wr,
            "553 5.7.1 this login's address is no longer allowed for its account",
        )
        .await;
    }
    let (s2, from) = (srv.clone(), addr.clone());
    if !blocking(move || domain_ready(&s2, &from)).await {
        return say(wr, "451 4.3.0 this domain is not set up for sending yet").await;
    }
    st.from = Some(addr.to_lowercase());
    say(wr, "250 2.1.0 ok").await
}

async fn rcpt<W: AsyncWrite + Unpin>(wr: &mut W, st: &mut Sess, arg: &str) -> bool {
    if st.from.is_none() {
        return say(wr, "503 5.5.1 MAIL FROM first").await;
    }
    let Some((addr, _)) = path(arg, "TO:") else {
        return say(wr, "501 5.5.4 syntax: RCPT TO:<address>").await;
    };
    if !valid_addr(&addr) {
        return say(wr, "553 5.1.3 bad recipient address").await;
    }
    if st.rcpts.len() >= MAX_RCPTS {
        return say(wr, "452 4.5.3 too many recipients (50 at most)").await;
    }
    st.rcpts.push(addr.to_lowercase());
    say(wr, "250 2.1.5 ok").await
}

async fn data<R: AsyncBufRead + Unpin, W: AsyncWrite + Unpin>(
    srv: &Server,
    rd: &mut R,
    wr: &mut W,
    st: &mut Sess,
) -> bool {
    let Some(cred) = st.cred.clone() else {
        return say(wr, "530 5.7.0 authentication required").await;
    };
    if st.from.is_none() {
        return say(wr, "503 5.5.1 MAIL FROM first").await;
    }
    if st.rcpts.is_empty() {
        return say(wr, "554 5.5.1 no valid recipients").await;
    }
    if !login_active(srv, &cred).await {
        say(wr, "421 4.7.0 this login is no longer valid, closing").await;
        return false;
    }
    // Memory first: only as many transfers at once as the budget holds; the rest retry.
    let kib = (srv.max_message / 1024 + 1) as u32;
    let Ok(_memory) = srv.data_budget.clone().try_acquire_many_owned(kib) else {
        return say(
            wr,
            "451 4.3.2 busy receiving other messages, try again shortly",
        )
        .await;
    };
    let (s2, id) = (srv.clone(), cred.id);
    let sent = match blocking(move || s2.store.smtp_sent_last_hour(id)).await {
        Ok(n) => n,
        Err(_) => return say(wr, "451 4.3.0 try again later").await,
    };
    // Held until the message is queued: transfers still in progress count against the hourly cap too.
    let Some(_slot) = reserve(srv, &cred, sent) else {
        return say(
            wr,
            "450 4.7.1 too many messages this hour for this login, try later",
        )
        .await;
    };
    if !say(wr, "354 end data with <CR><LF>.<CR><LF>").await {
        return false;
    }
    let max = srv.max_message;
    let deadline = Instant::now() + srv.timeouts.data_total;
    let mut body: Vec<u8> = Vec::new();
    loop {
        let room = (max + 3).saturating_sub(body.len()).max(8);
        let wait = srv
            .timeouts
            .idle
            .min(deadline.saturating_duration_since(Instant::now()));
        let line = match timeout(wait, read_line(rd, room)).await {
            Ok(Ok(Line::Ok(l))) => l,
            Ok(Ok(Line::TooLong)) => {
                say(wr, "552 5.3.4 message too large").await;
                return false;
            }
            Ok(_) => return false,
            Err(_) => {
                say(wr, "421 4.4.2 timeout, closing").await;
                return false;
            }
        };
        if line == b".\r\n" || line == b".\n" {
            break;
        }
        body.extend_from_slice(line.strip_prefix(b".").unwrap_or(&line));
        if body.len() > max {
            say(wr, "552 5.3.4 message too large").await;
            return false;
        }
    }
    let rcpts = std::mem::take(&mut st.rcpts);
    st.from = None;
    let reply = accept(srv, &cred, rcpts, body).await;
    say(wr, &reply).await
}

/// Check the message against the credential, store it in the account's Sent folder and queue it. Returns the SMTP reply.
async fn accept(srv: &Server, cred: &Cred, rcpts: Vec<String>, body: Vec<u8>) -> String {
    let (srv, cred) = (srv.clone(), cred.clone());
    blocking(move || {
        let size = body.len();
        let refuse = |reply: String, logged: &str| {
            let _ = srv.store.smtp_log_add(&cred, &rcpts, size, logged, None);
            reply
        };
        if let Err((kind, why)) = outbound::build_payload(&body, &cred.from, Some(rcpts.clone())) {
            return match kind {
                "forbiddenFrom" => refuse(
                    format!("550 5.7.1 the From header must be {}", cred.from),
                    "refused: From header is not the login's address",
                ),
                "tooManyRecipients" => {
                    refuse(format!("452 4.5.3 {why}"), &format!("refused: {why}"))
                }
                _ => refuse(format!("554 5.6.0 {why}"), &format!("refused: {why}")),
            };
        }
        match outbound::queue_many_id(&srv.store, cred.acct, &body, &cred.from, &rcpts) {
            Ok(id) => {
                let _ = srv
                    .store
                    .smtp_log_add(&cred, &rcpts, size, "queued", Some(id));
                srv.notify.notify_one();
                format!("250 2.0.0 queued as s{id}")
            }
            Err(e) => {
                tracing::warn!("smtp: could not queue a message from {}: {e}", cred.from);
                refuse(
                    "451 4.3.0 could not store the message, try again".into(),
                    &format!("store error: {e}"),
                )
            }
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{DuplexStream, ReadHalf, WriteHalf};

    struct Env {
        _dir: tempfile::TempDir,
        srv: Server,
        acct: u32,
    }

    fn setup() -> Env {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path()).unwrap());
        store.create_domain("d1.org").unwrap();
        let acct = store.create_account("uma@d1.org").unwrap();
        let vault = Vault::for_tests();
        vault
            .put(&store, &wizard::server_token_name("d1.org"), "server-token")
            .unwrap();
        let mut srv = Server::new(
            store,
            vault,
            Arc::new(Limiter::default()),
            Arc::new(Notify::new()),
        );
        srv.max_message = 100_000;
        Env {
            _dir: dir,
            srv,
            acct,
        }
    }

    struct Client {
        rd: BufReader<ReadHalf<DuplexStream>>,
        wr: WriteHalf<DuplexStream>,
    }

    fn connect(srv: &Server) -> Client {
        let (a, b) = tokio::io::duplex(1 << 20);
        let srv = srv.clone();
        tokio::spawn(async move { session(&srv, b, None).await });
        let (rd, wr) = tokio::io::split(a);
        Client {
            rd: BufReader::new(rd),
            wr,
        }
    }

    impl Client {
        /// One reply (all its lines); panics if the server closes first.
        async fn reply(&mut self) -> String {
            let mut out = String::new();
            loop {
                let mut l = String::new();
                let n = timeout(Duration::from_secs(5), self.rd.read_line(&mut l))
                    .await
                    .expect("no reply")
                    .unwrap();
                assert!(
                    n > 0,
                    "the server closed the connection; got so far: {out:?}"
                );
                out.push_str(&l);
                if l.as_bytes().get(3) != Some(&b'-') {
                    return out.trim_end().to_string();
                }
            }
        }
        async fn raw(&mut self, text: &str) {
            self.wr.write_all(text.as_bytes()).await.unwrap();
        }
        /// Like `raw`, but a server that already hung up (after telling us why) is not an error.
        async fn try_raw(&mut self, text: &str) {
            let _ = self.wr.write_all(text.as_bytes()).await;
        }
        async fn cmd(&mut self, text: &str) -> String {
            self.raw(&format!("{text}\r\n")).await;
            self.reply().await
        }
        async fn closed(&mut self) -> bool {
            let mut l = String::new();
            matches!(
                timeout(Duration::from_secs(5), self.rd.read_line(&mut l)).await,
                Ok(Ok(0)) | Ok(Err(_))
            )
        }
        async fn login(&mut self, user: &str, pw: &str) -> String {
            self.reply().await; // banner
            self.cmd("EHLO app").await;
            self.cmd(&format!(
                "AUTH PLAIN {}",
                B64.encode(format!("\0{user}\0{pw}"))
            ))
            .await
        }
    }

    fn msg(from: &str, to: &str, body: &str) -> String {
        format!(
            "From: {from}\r\nTo: {to}\r\nSubject: hi\r\nMessage-ID: <1@d1.org>\r\n\r\n{body}\r\n.\r\n"
        )
    }

    fn submissions(e: &Env) -> i64 {
        e.srv
            .store
            .read(|c| {
                Ok(c.query_row(
                    "SELECT COUNT(*) FROM submissions WHERE account_id=?",
                    [e.acct],
                    |r| r.get(0),
                )?)
            })
            .unwrap()
    }

    #[tokio::test]
    async fn an_app_logs_in_sends_as_its_address_and_the_message_is_queued_with_a_sent_copy() {
        let e = setup();
        let pw = e
            .srv
            .store
            .smtp_credential_create("seafile", "uma@d1.org", "", 100)
            .unwrap();
        let mut c = connect(&e.srv);
        assert!(c.login("seafile", &pw).await.starts_with("235"));
        assert!(
            c.cmd("MAIL FROM:<uma@d1.org> SIZE=500")
                .await
                .starts_with("250")
        );
        assert!(c.cmd("RCPT TO:<Bob@Example.com>").await.starts_with("250"));
        assert!(c.cmd("DATA").await.starts_with("354"));
        c.raw(&msg(
            "Uma <uma@d1.org>",
            "bob@example.com",
            "..dot-stuffed line",
        ))
        .await;
        let r = c.reply().await;
        assert!(r.starts_with("250 2.0.0 queued as s"), "{r}");
        assert_eq!(submissions(&e), 1);
        let sent = e
            .srv
            .store
            .mailbox_by_role(e.acct, "sent")
            .unwrap()
            .unwrap()
            .id;
        assert_eq!(
            crate::mail::query_mailbox(&e.srv.store, e.acct, sent)
                .unwrap()
                .len(),
            1,
            "a copy is kept in Sent"
        );
        let log = e.srv.store.smtp_recent(10).unwrap();
        assert!(
            log.len() == 1
                && log[0].outcome == "queued"
                && log[0].rcpts == "bob@example.com"
                && log[0].status.as_deref() == Some("pending"),
            "{:?}",
            log.iter().map(|l| &l.outcome).collect::<Vec<_>>()
        );
        // dot-unstuffing: the stored message has the single-dot line
        let raw = e
            .srv
            .store
            .read(|cn| {
                Ok(cn.query_row(
                    "SELECT blob_id FROM emails WHERE account_id=? LIMIT 1",
                    [e.acct],
                    |r| r.get::<_, String>(0),
                )?)
            })
            .unwrap();
        let bytes = e.srv.store.blob(&raw).unwrap().unwrap_or_default();
        assert!(String::from_utf8_lossy(&bytes).contains("\r\n.dot-stuffed line"));
        // a second message on the same connection works, QUIT ends it
        assert!(c.cmd("MAIL FROM:<uma@d1.org>").await.starts_with("250"));
        assert!(c.cmd("QUIT").await.starts_with("221"));
        assert!(c.closed().await);
    }

    #[tokio::test]
    async fn nothing_works_before_a_good_login_and_failures_close_the_connection() {
        let e = setup();
        let pw = e
            .srv
            .store
            .smtp_credential_create("seafile", "uma@d1.org", "", 100)
            .unwrap();
        let mut c = connect(&e.srv);
        c.reply().await;
        assert!(c.cmd("MAIL FROM:<uma@d1.org>").await.starts_with("503")); // no EHLO yet
        c.cmd("EHLO app").await;
        assert!(c.cmd("MAIL FROM:<uma@d1.org>").await.starts_with("530"));
        assert!(c.cmd("DATA").await.starts_with("530"));
        assert!(c.cmd("AUTH CRAM-MD5").await.starts_with("504"));
        // a wrong password and an unknown login look the same
        let bad = |u: &str, p: &str| format!("AUTH PLAIN {}", B64.encode(format!("\0{u}\0{p}")));
        assert!(c.cmd(&bad("seafile", "wrong")).await.starts_with("535"));
        assert!(c.cmd(&bad("nobody", "wrong")).await.starts_with("535"));
        assert!(c.cmd("MAIL FROM:<uma@d1.org>").await.starts_with("530"));
        assert!(c.cmd(&bad("seafile", "wrong")).await.starts_with("421"));
        assert!(c.closed().await);
        // AUTH LOGIN works too, step by step
        let mut c = connect(&e.srv);
        c.reply().await;
        c.cmd("EHLO app").await;
        assert!(c.cmd("AUTH LOGIN").await.starts_with("334 VXNlcm5hbWU6"));
        assert!(
            c.cmd(&B64.encode("seafile"))
                .await
                .starts_with("334 UGFzc3dvcmQ6")
        );
        assert!(c.cmd(&B64.encode(&pw)).await.starts_with("235"));
        assert!(c.cmd("AUTH PLAIN x").await.starts_with("503"));
        // an authorization id that is not the login is refused
        let mut c = connect(&e.srv);
        c.reply().await;
        c.cmd("EHLO app").await;
        assert!(
            c.cmd(&format!(
                "AUTH PLAIN {}",
                B64.encode(format!("someone\0seafile\0{pw}"))
            ))
            .await
            .starts_with("501")
        );
        // a disabled account's logins stop working
        e.srv.store.set_enabled("uma@d1.org", false).unwrap();
        let mut c = connect(&e.srv);
        assert!(c.login("seafile", &pw).await.starts_with("535"));
    }

    #[tokio::test]
    async fn a_login_can_send_only_as_its_own_address() {
        let e = setup();
        e.srv.store.create_account("bob@d1.org").unwrap();
        let pw = e
            .srv
            .store
            .smtp_credential_create("seafile", "uma@d1.org", "", 100)
            .unwrap();
        let mut c = connect(&e.srv);
        assert!(c.login("seafile", &pw).await.starts_with("235"));
        assert!(
            c.cmd("MAIL FROM:<bob@d1.org>")
                .await
                .starts_with("553 5.7.1"),
            "another address is refused"
        );
        assert!(
            c.cmd("MAIL FROM:<>").await.starts_with("553"),
            "no null sender"
        );
        assert!(c.cmd("MAIL FROM:uma@d1.org").await.starts_with("501"));
        assert!(c.cmd("MAIL FROM:<uma@d1.org>").await.starts_with("250"));
        c.cmd("RCPT TO:<bob@example.com>").await;
        c.cmd("DATA").await;
        // the envelope is right but the header names someone else: refused after DATA, nothing queued
        c.raw(&msg("bob@d1.org", "bob@example.com", "spoof")).await;
        let r = c.reply().await;
        assert!(r.starts_with("550 5.7.1"), "{r}");
        assert_eq!(submissions(&e), 0);
        assert!(
            e.srv.store.smtp_recent(5).unwrap()[0]
                .outcome
                .starts_with("refused")
        );
        // RCPT before MAIL, DATA without a recipient, a bad recipient
        assert!(c.cmd("RCPT TO:<x@y.org>").await.starts_with("503"));
        c.cmd("MAIL FROM:<uma@d1.org>").await;
        assert!(c.cmd("DATA").await.starts_with("554"));
        assert!(c.cmd("RCPT TO:<a b@y.org>").await.starts_with("553"));
        assert!(c.cmd("RCPT TO:a@y.org").await.starts_with("501"));
    }

    #[tokio::test]
    async fn a_login_pinned_to_an_alias_sends_as_it_and_stops_when_the_alias_goes() {
        let e = setup();
        let s = &e.srv.store;
        // an alias that delivers to someone else's mailbox cannot be given to uma's login
        s.create_account("bob@d1.org").unwrap();
        s.set_alias("alerts@d1.org", &["bob@d1.org".to_string()])
            .unwrap();
        assert!(
            s.smtp_credential_create("alerts", "uma@d1.org", "alerts@d1.org", 100)
                .is_err()
        );
        s.set_alias("alerts@d1.org", &["uma@d1.org".to_string()])
            .unwrap();
        let pw = s
            .smtp_credential_create("alerts", "uma@d1.org", "Alerts@d1.org", 100)
            .unwrap();
        let mut c = connect(&e.srv);
        assert!(c.login("alerts", &pw).await.starts_with("235"));
        assert!(
            c.cmd("MAIL FROM:<uma@d1.org>")
                .await
                .starts_with("553 5.7.1"),
            "the login is pinned to the alias, not to the mailbox address"
        );
        assert!(c.cmd("MAIL FROM:<alerts@d1.org>").await.starts_with("250"));
        c.cmd("RCPT TO:<bob@example.com>").await;
        c.cmd("DATA").await;
        c.raw(&msg("alerts@d1.org", "bob@example.com", "disk is full"))
            .await;
        let r = c.reply().await;
        assert!(r.starts_with("250 2.0.0 queued as s"), "{r}");
        let sent = s.mailbox_by_role(e.acct, "sent").unwrap().unwrap().id;
        assert_eq!(
            crate::mail::query_mailbox(s, e.acct, sent).unwrap().len(),
            1,
            "the copy is kept in the mailbox the alias delivers to"
        );
        // the alias is deleted: the next MAIL FROM says so, nothing more is queued, and the page shows the login as broken
        let mut c = connect(&e.srv);
        assert!(c.login("alerts", &pw).await.starts_with("235"));
        assert!(s.smtp_credentials().unwrap()[0].usable);
        s.delete_alias("alerts@d1.org").unwrap();
        let r = c.cmd("MAIL FROM:<alerts@d1.org>").await;
        assert!(r.starts_with("553 5.7.1") && r.contains("no longer"), "{r}");
        assert_eq!(submissions(&e), 1);
        assert!(!s.smtp_credentials().unwrap()[0].usable);
        // the same alias pointed back at uma works again without a new login
        s.set_alias("alerts@d1.org", &["uma@d1.org".to_string()])
            .unwrap();
        assert!(c.cmd("MAIL FROM:<alerts@d1.org>").await.starts_with("250"));
    }

    #[tokio::test]
    async fn size_recipient_and_hourly_limits_are_enforced() {
        let mut e = setup();
        e.srv.max_message = 2_000;
        let pw = e
            .srv
            .store
            .smtp_credential_create("seafile", "uma@d1.org", "", 1)
            .unwrap();
        let mut c = connect(&e.srv);
        c.login("seafile", &pw).await;
        assert!(
            c.cmd("MAIL FROM:<uma@d1.org> SIZE=999999")
                .await
                .starts_with("552")
        );
        assert!(c.cmd("MAIL FROM:<uma@d1.org>").await.starts_with("250"));
        for i in 0..50 {
            assert!(
                c.cmd(&format!("RCPT TO:<r{i}@example.com>"))
                    .await
                    .starts_with("250"),
                "{i}"
            );
        }
        assert!(
            c.cmd("RCPT TO:<one-too-many@example.com>")
                .await
                .starts_with("452")
        );
        c.cmd("RSET").await;
        // the body over the cap: refused and the connection is closed
        c.cmd("MAIL FROM:<uma@d1.org>").await;
        c.cmd("RCPT TO:<bob@example.com>").await;
        c.cmd("DATA").await;
        c.raw(&msg("uma@d1.org", "bob@example.com", &"x".repeat(5_000)))
            .await;
        assert!(c.reply().await.starts_with("552"));
        assert!(c.closed().await);
        assert_eq!(submissions(&e), 0);
        // the hourly cap: one message, then 450 before DATA is even accepted
        let mut c = connect(&e.srv);
        c.login("seafile", &pw).await;
        c.cmd("MAIL FROM:<uma@d1.org>").await;
        c.cmd("RCPT TO:<bob@example.com>").await;
        c.cmd("DATA").await;
        c.raw(&msg("uma@d1.org", "bob@example.com", "one")).await;
        assert!(c.reply().await.starts_with("250"));
        c.cmd("MAIL FROM:<uma@d1.org>").await;
        c.cmd("RCPT TO:<bob@example.com>").await;
        assert!(c.cmd("DATA").await.starts_with("450"));
        assert_eq!(submissions(&e), 1);
    }

    #[tokio::test]
    async fn a_domain_that_cannot_send_yet_is_refused_at_mail_from() {
        let e = setup();
        let pw = e
            .srv
            .store
            .smtp_credential_create("seafile", "uma@d1.org", "", 100)
            .unwrap();
        crate::secrets::remove(&e.srv.store, &wizard::server_token_name("d1.org")).unwrap();
        let mut c = connect(&e.srv);
        c.login("seafile", &pw).await;
        assert!(
            c.cmd("MAIL FROM:<uma@d1.org>")
                .await
                .starts_with("451 4.3.0")
        );
    }

    #[tokio::test]
    async fn hostile_input_is_cut_off() {
        let e = setup();
        let mut c = connect(&e.srv);
        c.reply().await;
        c.raw(&format!("EHLO {}\r\n", "a".repeat(5_000))).await;
        assert!(c.reply().await.starts_with("500 5.5.2"));
        assert!(c.closed().await);
        // a flood of unknown commands ends the session
        let mut c = connect(&e.srv);
        c.reply().await;
        let mut last = String::new();
        for _ in 0..MAX_BAD {
            last = c.cmd("WHAT").await;
        }
        assert!(last.starts_with("421"), "{last}");
        assert!(c.closed().await);
        // STARTTLS is not offered, VRFY says no
        let mut c = connect(&e.srv);
        c.reply().await;
        assert!(
            c.cmd("EHLO a").await.contains("AUTH PLAIN LOGIN")
                && !c.cmd("EHLO a").await.contains("STARTTLS")
        );
        assert!(c.cmd("STARTTLS").await.starts_with("502"));
        assert!(c.cmd("VRFY uma").await.starts_with("502"));
    }

    #[tokio::test]
    async fn a_login_deleted_or_disabled_mid_connection_is_cut_off() {
        let e = setup();
        let s = &e.srv.store;
        let pw = s
            .smtp_credential_create("seafile", "uma@d1.org", "", 100)
            .unwrap();
        let mut c = connect(&e.srv);
        assert!(c.login("seafile", &pw).await.starts_with("235"));
        assert!(c.cmd("MAIL FROM:<uma@d1.org>").await.starts_with("250"));
        c.cmd("RSET").await;
        let id = s.smtp_credential_for_login("seafile").unwrap().unwrap().id;
        s.smtp_credential_delete(id).unwrap();
        assert!(
            c.cmd("MAIL FROM:<uma@d1.org>")
                .await
                .starts_with("421 4.7.0")
        );
        assert!(c.closed().await);
        // the account disabled between RCPT and DATA
        let pw = s
            .smtp_credential_create("seafile2", "uma@d1.org", "", 100)
            .unwrap();
        let mut c = connect(&e.srv);
        assert!(c.login("seafile2", &pw).await.starts_with("235"));
        c.cmd("MAIL FROM:<uma@d1.org>").await;
        c.cmd("RCPT TO:<bob@example.com>").await;
        s.set_enabled("uma@d1.org", false).unwrap();
        assert!(c.cmd("DATA").await.starts_with("421 4.7.0"));
        assert!(c.closed().await);
        assert_eq!(submissions(&e), 0);
    }

    /// Next reply if one arrives within `ms`, else None (the server is still waiting).
    async fn reply_within(c: &mut Client, ms: u64) -> Option<String> {
        timeout(Duration::from_millis(ms), c.reply()).await.ok()
    }

    #[tokio::test]
    async fn time_limits_hold_even_against_a_client_that_keeps_talking() {
        let mut e = setup();
        let pw = e
            .srv
            .store
            .smtp_credential_create("seafile", "uma@d1.org", "", 100)
            .unwrap();
        // silence: the idle limit
        e.srv.timeouts = Timeouts {
            idle: Duration::from_millis(300),
            pre_auth: Duration::from_secs(30),
            data_total: Duration::from_secs(30),
            session_max: Duration::from_secs(30),
        };
        let mut c = connect(&e.srv);
        c.reply().await;
        assert!(c.reply().await.starts_with("421 4.4.2"));
        assert!(c.closed().await);
        // a client that never logs in cannot hold the connection by sending a harmless command every 100 ms
        e.srv.timeouts = Timeouts {
            idle: Duration::from_millis(400),
            pre_auth: Duration::from_millis(700),
            data_total: Duration::from_secs(30),
            session_max: Duration::from_secs(30),
        };
        let mut c = connect(&e.srv);
        c.reply().await;
        let started = std::time::Instant::now();
        let mut cut = false;
        for _ in 0..40 {
            c.try_raw("NOOP\r\n").await;
            let r = c.reply().await;
            if r.starts_with("421") {
                cut = true;
                break;
            }
            assert!(r.starts_with("250"), "{r}");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(
            cut && started.elapsed() < Duration::from_secs(3),
            "{:?}",
            started.elapsed()
        );
        // a message transfer has its own total limit, however steadily the lines arrive
        e.srv.timeouts = Timeouts {
            idle: Duration::from_millis(400),
            pre_auth: Duration::from_secs(30),
            data_total: Duration::from_millis(900),
            session_max: Duration::from_secs(60),
        };
        let mut c = connect(&e.srv);
        assert!(c.login("seafile", &pw).await.starts_with("235"));
        c.cmd("MAIL FROM:<uma@d1.org>").await;
        c.cmd("RCPT TO:<bob@example.com>").await;
        assert!(c.cmd("DATA").await.starts_with("354"));
        let mut cut = None;
        for _ in 0..40 {
            c.try_raw("X-Filler: x\r\n").await;
            if let Some(r) = reply_within(&mut c, 100).await {
                cut = Some(r);
                break;
            }
        }
        assert!(
            cut.is_some_and(|r| r.starts_with("421")),
            "the transfer is cut off"
        );
        assert_eq!(submissions(&e), 0);
        // a logged-in client is held to the session limit
        e.srv.timeouts = Timeouts {
            idle: Duration::from_millis(400),
            pre_auth: Duration::from_secs(30),
            data_total: Duration::from_secs(30),
            session_max: Duration::from_secs(3),
        };
        let mut c = connect(&e.srv);
        assert!(c.login("seafile", &pw).await.starts_with("235"));
        let mut cut = false;
        for _ in 0..100 {
            c.try_raw("NOOP\r\n").await;
            if c.reply().await.starts_with("421") {
                cut = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(
            cut,
            "even a busy, logged-in connection ends at the session limit"
        );
    }

    #[tokio::test]
    async fn transfers_in_progress_count_against_the_hourly_cap() {
        let e = setup();
        let pw = e
            .srv
            .store
            .smtp_credential_create("seafile", "uma@d1.org", "", 1)
            .unwrap();
        let mut a = connect(&e.srv);
        let mut b = connect(&e.srv);
        for c in [&mut a, &mut b] {
            assert!(c.login("seafile", &pw).await.starts_with("235"));
            c.cmd("MAIL FROM:<uma@d1.org>").await;
            c.cmd("RCPT TO:<bob@example.com>").await;
        }
        assert!(
            a.cmd("DATA").await.starts_with("354"),
            "the first transfer starts"
        );
        assert!(
            b.cmd("DATA").await.starts_with("450"),
            "nothing is logged yet, but the one in flight already uses the cap"
        );
        a.raw(&msg("uma@d1.org", "bob@example.com", "one")).await;
        assert!(a.reply().await.starts_with("250"));
        assert!(b.cmd("DATA").await.starts_with("450"));
        assert_eq!(submissions(&e), 1);
    }

    #[tokio::test]
    async fn message_memory_is_budgeted_across_connections() {
        let mut e = setup();
        e.srv.data_budget = Arc::new(Semaphore::new(100_000 / 1024 + 1)); // room for one message at a time
        let pw = e
            .srv
            .store
            .smtp_credential_create("seafile", "uma@d1.org", "", 100)
            .unwrap();
        let mut a = connect(&e.srv);
        let mut b = connect(&e.srv);
        for c in [&mut a, &mut b] {
            assert!(c.login("seafile", &pw).await.starts_with("235"));
            c.cmd("MAIL FROM:<uma@d1.org>").await;
            c.cmd("RCPT TO:<bob@example.com>").await;
        }
        assert!(a.cmd("DATA").await.starts_with("354"));
        assert!(
            b.cmd("DATA").await.starts_with("451 4.3.2"),
            "no memory left: try again shortly"
        );
        a.raw(&msg("uma@d1.org", "bob@example.com", "one")).await;
        assert!(a.reply().await.starts_with("250"));
        assert!(
            b.cmd("DATA").await.starts_with("354"),
            "the memory came back"
        );
        b.raw(&msg("uma@d1.org", "bob@example.com", "two")).await;
        assert!(b.reply().await.starts_with("250"));
        assert_eq!(submissions(&e), 2);
    }

    async fn dial(addr: SocketAddr) -> BufReader<tokio::net::TcpStream> {
        BufReader::new(tokio::net::TcpStream::connect(addr).await.unwrap())
    }

    async fn first_line(s: &mut BufReader<tokio::net::TcpStream>) -> String {
        let mut l = String::new();
        timeout(Duration::from_secs(5), s.read_line(&mut l))
            .await
            .expect("no greeting")
            .unwrap();
        l.trim_end().to_string()
    }

    #[tokio::test]
    async fn the_listener_limits_connections_per_address_and_in_total() {
        let e = setup();
        // per address: a third connection from 127.0.0.1 is refused until one closes
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(accept_loop(
            l,
            e.srv.clone(),
            Arc::new(Semaphore::new(10)),
            Arc::new(Peers::default()),
            2,
        ));
        let mut a = dial(addr).await;
        let mut b = dial(addr).await;
        assert!(first_line(&mut a).await.starts_with("220"));
        assert!(first_line(&mut b).await.starts_with("220"));
        a.get_mut().write_all(b"NOOP\r\n").await.unwrap();
        assert!(
            first_line(&mut a).await.starts_with("250"),
            "a real TCP session works"
        );
        let mut third = dial(addr).await;
        assert!(first_line(&mut third).await.starts_with("421 4.7.0"));
        drop((a, third));
        let mut again = None;
        for _ in 0..40 {
            let mut c = dial(addr).await;
            let l = first_line(&mut c).await;
            if l.starts_with("220") {
                again = Some(c);
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            again.is_some(),
            "a slot comes back when a connection closes"
        );
        // in total: the connection beyond the permits is told to come back later
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(accept_loop(
            l,
            e.srv.clone(),
            Arc::new(Semaphore::new(2)),
            Arc::new(Peers::default()),
            10,
        ));
        let mut held = vec![dial(addr).await, dial(addr).await];
        for h in &mut held {
            assert!(first_line(h).await.starts_with("220"));
        }
        let mut over = dial(addr).await;
        assert!(first_line(&mut over).await.starts_with("421 4.3.2"));
    }

    #[tokio::test]
    async fn a_listener_waits_for_its_address_to_come_up() {
        let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = occupied.local_addr().unwrap();
        let waiting = tokio::spawn(bind_retrying(addr, Duration::from_millis(50)));
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert!(
            !waiting.is_finished(),
            "still retrying while the address is taken"
        );
        drop(occupied);
        let l = timeout(Duration::from_secs(3), waiting)
            .await
            .expect("it binds once the address is free")
            .unwrap();
        assert_eq!(l.local_addr().unwrap(), addr);
    }

    #[test]
    fn a_firewall_hint_is_given_for_non_loopback_addresses_only() {
        assert!(reach_hint("127.0.0.1:2525".parse().unwrap()).is_none());
        let h = reach_hint("172.18.0.1:2525".parse().unwrap()).unwrap();
        assert!(
            h.contains("ufw allow from") && h.contains("172.18.0.1") && h.contains("2525"),
            "{h}"
        );
    }

    #[test]
    fn only_local_addresses_may_be_listened_on() {
        for ok in [
            "127.0.0.1:2525",
            "172.17.0.1:2525",
            "10.0.0.5:25,[::1]:2525",
            "192.168.1.2:587",
            "[fd00::1]:2525",
        ] {
            assert!(parse_listen(ok).is_ok(), "{ok}");
        }
        assert_eq!(
            parse_listen("127.0.0.1:2525, 172.17.0.1:2525")
                .unwrap()
                .len(),
            2
        );
        for bad in [
            "0.0.0.0:2525",
            "[::]:2525",
            "8.8.8.8:2525",
            "1.2.3.4:25,127.0.0.1:25",
            "nonsense",
            "127.0.0.1",
            "",
            " , ",
        ] {
            assert!(parse_listen(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn credentials_are_checked_when_made_and_the_password_is_only_kept_hashed() {
        let e = setup();
        let s = &e.srv.store;
        s.create_account("bob@d1.org").unwrap();
        for (name, acct, from, per, why) in [
            ("ab", "uma@d1.org", "", 5, "name"),
            ("Bad Name", "uma@d1.org", "", 5, "name"),
            ("app", "nobody@d1.org", "", 5, "account"),
            ("app", "uma@d1.org", "bob@d1.org", 5, "address"),
            ("app", "uma@d1.org", "", 0, "hour"),
        ] {
            assert!(
                s.smtp_credential_create(name, acct, from, per).is_err(),
                "{why}"
            );
        }
        let pw = s
            .smtp_credential_create("App", "uma@d1.org", "UMA@d1.org", 5)
            .unwrap();
        assert_eq!(pw.len(), 48);
        let c = s.smtp_credential_for_login("app").unwrap().unwrap();
        assert!(
            c.hash != pw
                && crate::auth::verify_password(&pw, &c.hash)
                && !crate::auth::verify_password("x", &c.hash)
        );
        assert!(
            s.smtp_credential_create("app", "uma@d1.org", "", 5)
                .unwrap_err()
                .contains("already")
        );
        assert_eq!(s.smtp_credentials().unwrap().len(), 1);
        assert!(s.smtp_credential_delete(c.id).unwrap());
        assert!(s.smtp_credential_for_login("app").unwrap().is_none());
    }
}
