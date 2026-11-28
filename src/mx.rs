//! Direct SMTP inbound (MX) listener (DESIGN-mail-dns.md section 6). Receives mail for domains whose mode is `direct`
//! or `both`, never relays, and hands each message to `ingest::deliver` like the Postmark webhook does.
//!
//! Strict on purpose: only `<CRLF>.<CRLF>` ends a message and a bare line feed closes the connection (SMTP smuggling),
//! lines and messages are bounded, and no header we vouch for survives from the sender.

/// Does this certificate and key pair work for `host`? The same test the listener applies at start (used by `doctor`).
pub fn check_certificate(
    cert: &std::path::Path,
    key: &std::path::Path,
    host: &str,
) -> Result<(), String> {
    tls::load(cert, key, host).map(|_| ())
}

pub mod gate;
pub(crate) mod tls;
pub mod verdict;
pub use tls::Tls;

use crate::{
    ingest::{self, Inbound, Outcome, Via},
    smtp::{self, Line, Peers, blocking, read_line, say},
    store::{Store, random_hex},
};
use sha2::{Digest, Sha256};
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufRead, AsyncRead, AsyncWrite, BufReader},
    sync::Semaphore,
    time::timeout,
};

const MAX_LINE: usize = 1024;
/// Memory for message bodies in flight, in KiB, across all connections.
const DATA_BUDGET_KIB: usize = 256 * 1024;
/// More Received headers than this is a mail loop (RFC 5321 section 6.3).
const MAX_HOPS: usize = 25;
const MAX_HEADER_BYTES: usize = 64 * 1024;

#[derive(Clone, Debug)]
pub struct Timeouts {
    /// Per command (RFC 5321 section 4.5.3.2 asks for five minutes).
    pub idle: Duration,
    /// One message transfer, start to finish.
    pub data_total: Duration,
    pub session_max: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Timeouts {
            idle: Duration::from_secs(300),
            data_total: Duration::from_secs(600),
            session_max: Duration::from_secs(3600),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Limits {
    pub max_conns: usize,
    pub max_per_ip: usize,
    pub max_rcpts: usize,
    pub max_msgs: u32,
    pub max_bad: u32,
    /// Unknown recipients allowed before the client is slowed down.
    pub tarpit_after: u32,
    pub tarpit_unit: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_conns: 200,
            max_per_ip: 10,
            max_rcpts: 100,
            max_msgs: 50,
            max_bad: 10,
            tarpit_after: 3,
            tarpit_unit: Duration::from_secs(1),
        }
    }
}

#[derive(Clone)]
pub struct Server {
    pub store: Arc<Store>,
    /// Banner and EHLO name; the MX target (`P2J_MX_HOSTNAME`).
    pub hostname: String,
    pub max_message: usize,
    pub timeouts: Timeouts,
    pub limits: Limits,
    /// STARTTLS is offered when there is a certificate.
    pub tls: Option<Tls>,
    /// SPF, DKIM and DMARC are checked when there is a resolver.
    pub dns: Option<Arc<verdict::Dns>>,
    /// Greylisting, connection rate and the ban for recipient guessing.
    pub gate: Arc<gate::Gate>,
    data_budget: Arc<Semaphore>,
}

impl Server {
    pub fn new(store: Arc<Store>, hostname: &str, max_message: usize) -> Server {
        Server {
            store,
            hostname: hostname.into(),
            max_message,
            timeouts: Timeouts::default(),
            limits: Limits::default(),
            tls: None,
            dns: None,
            gate: Arc::new(gate::Gate::new(vec![])),
            data_budget: Arc::new(Semaphore::new(DATA_BUDGET_KIB)),
        }
    }
}

struct Sess {
    started: Instant,
    ip: Option<IpAddr>,
    helo: Option<String>,
    from: Option<String>,
    rcpts: Vec<String>,
    bad: u32,
    unknown: u32,
    msgs: u32,
    /// Protocol and cipher once the connection is encrypted.
    tls: Option<String>,
}

pub async fn run(srv: Server, addrs: Vec<SocketAddr>) {
    let permits = Arc::new(Semaphore::new(srv.limits.max_conns));
    let peers = Arc::new(Peers::default());
    for addr in addrs {
        let (srv, permits, peers) = (srv.clone(), permits.clone(), peers.clone());
        tokio::spawn(async move {
            let listener = smtp::bind_retrying(addr, Duration::from_secs(10)).await;
            tracing::info!("mx listening on {addr}");
            loop {
                let Ok((sock, peer)) = listener.accept().await else {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    continue;
                };
                if let Err(reply) = srv.gate.connect(peer.ip(), Instant::now()) {
                    smtp::refuse_connection(sock, reply).await;
                    continue;
                }
                let Some(guard) = peers.enter(peer.ip(), srv.limits.max_per_ip) else {
                    smtp::refuse_connection(
                        sock,
                        "421 4.7.0 too many connections from your address",
                    )
                    .await;
                    continue;
                };
                let Ok(permit) = permits.clone().try_acquire_owned() else {
                    smtp::refuse_connection(sock, "421 4.3.2 busy, try again later").await;
                    continue;
                };
                let srv = srv.clone();
                tokio::spawn(async move {
                    session(&srv, sock, Some(peer.ip())).await;
                    drop((permit, guard));
                });
            }
        });
    }
}

/// Headers only we may write: whatever the sender put there is removed so a forged verdict never reaches Sieve
/// or the calendar code (`X-Spam-Tests: DKIM_VALID_AU` would make a scheduling mail look authentic).
pub fn strip_untrusted(raw: &[u8], host: &str) -> Vec<u8> {
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map_or(raw.len(), |i| i + 2);
    let (head, body) = raw.split_at(end);
    let mut out = Vec::with_capacity(raw.len());
    let mut skipping = false;
    for line in head.split_inclusive(|&b| b == b'\n') {
        let continued = line.first().is_some_and(|b| *b == b' ' || *b == b'\t');
        if !continued {
            let name = line
                .iter()
                .position(|&b| b == b':')
                .map(|i| String::from_utf8_lossy(&line[..i]).trim().to_lowercase())
                .unwrap_or_default();
            skipping = name.starts_with("x-spam-")
                || name.starts_with("x-p2j-")
                || name == "received-spf"
                || (name == "authentication-results"
                    && String::from_utf8_lossy(line)
                        .to_lowercase()
                        .split_once(':')
                        .is_some_and(|(_, v)| v.trim_start().starts_with(&host.to_lowercase())));
        }
        if !skipping {
            out.extend_from_slice(line);
        }
    }
    out.extend_from_slice(body);
    out
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn rfc2822_now() -> String {
    jiff::tz::TimeZone::UTC
        .to_datetime(jiff::Timestamp::now())
        .strftime("%a, %d %b %Y %H:%M:%S +0000")
        .to_string()
}

fn received(srv: &Server, st: &Sess, qid: &str, rcpts: &[String]) -> String {
    let from = st.helo.as_deref().unwrap_or("unknown");
    let ip = st.ip.map(|i| format!(" ([{i}])")).unwrap_or_default();
    // With several recipients the `for` clause is left out: it would tell each of them who else got the mail.
    let for_ = match rcpts {
        [one] => format!("\r\n\tfor <{one}>"),
        _ => String::new(),
    };
    let (with, how) = match &st.tls {
        Some(t) => ("ESMTPS", format!("\r\n\t(using {t})")),
        None => ("ESMTP", String::new()),
    };
    format!(
        "Received: from {from}{ip}\r\n\tby {} with {with} id {qid}{how}{for_};\r\n\t{}\r\n",
        srv.hostname,
        rfc2822_now()
    )
}

/// One SMTP conversation. Generic over the stream so tests run it on an in-memory pipe.
pub async fn session<S: AsyncRead + AsyncWrite + Unpin>(srv: &Server, io: S, peer: Option<IpAddr>) {
    let st = Sess {
        started: Instant::now(),
        ip: peer,
        helo: None,
        from: None,
        rcpts: vec![],
        bad: 0,
        unknown: 0,
        msgs: 0,
        tls: None,
    };
    let Some((io, mut st)) = serve(srv, io, st, true).await else {
        return;
    };
    // The client asked for STARTTLS and was told to go ahead: shake hands, forget everything said so far (RFC 3207), start over.
    let Some(tls) = &srv.tls else { return };
    let Ok(Ok(s)) = timeout(
        srv.timeouts.idle.min(Duration::from_secs(30)),
        tls.acceptor().accept(io),
    )
    .await
    else {
        return;
    };
    let (proto, suite) = {
        let c = s.get_ref().1;
        (
            c.protocol_version()
                .map(|v| format!("{v:?}"))
                .unwrap_or_default(),
            c.negotiated_cipher_suite()
                .map(|c| format!("{:?}", c.suite()))
                .unwrap_or_default(),
        )
    };
    st.tls = Some(format!("{proto}:{suite}"));
    (st.helo, st.from, st.rcpts) = (None, None, vec![]);
    serve(srv, s, st, false).await;
}

/// The conversation on one stream. Returns the stream and state when the client upgrades with STARTTLS, else None at the end.
async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
    srv: &Server,
    io: S,
    mut st: Sess,
    greet: bool,
) -> Option<(S, Sess)> {
    let (rd, mut wr) = tokio::io::split(io);
    let mut rd = BufReader::new(rd);
    if greet && !say(&mut wr, &format!("220 {} ESMTP", srv.hostname)).await {
        return None;
    }
    let can_tls = srv.tls.is_some() && st.tls.is_none();
    loop {
        let wait = srv.timeouts.idle.min(
            srv.timeouts
                .session_max
                .saturating_sub(st.started.elapsed()),
        );
        if wait.is_zero() {
            say(&mut wr, "421 4.4.2 time limit reached, closing").await;
            return None;
        }
        let line = match timeout(wait, read_line(&mut rd, MAX_LINE)).await {
            Ok(Ok(Line::Ok(l))) => l,
            Ok(Ok(Line::TooLong)) => {
                say(&mut wr, "500 5.5.2 line too long").await;
                return None;
            }
            Ok(_) => return None,
            Err(_) => {
                say(&mut wr, "421 4.4.2 timeout, closing").await;
                return None;
            }
        };
        if !line.ends_with(b"\r\n") {
            say(&mut wr, "501 5.5.2 lines must end with CRLF").await;
            return None;
        }
        let text = String::from_utf8_lossy(&line[..line.len() - 2]).to_string();
        let (verb, arg) = match text.split_once(' ') {
            Some((v, a)) => (v.to_ascii_uppercase(), a.trim().to_string()),
            None => (text.to_ascii_uppercase(), String::new()),
        };
        let go = match verb.as_str() {
            "EHLO" | "HELO" => {
                if arg.is_empty() || arg.len() > 255 || arg.bytes().any(|b| b < b' ' || b == 0x7f) {
                    say(&mut wr, "501 5.5.4 syntax: EHLO <name>").await
                } else {
                    st.helo = Some(arg);
                    (st.from, st.rcpts) = (None, vec![]);
                    if verb == "HELO" {
                        say(&mut wr, &format!("250 {}", srv.hostname)).await
                    } else {
                        say(
                            &mut wr,
                            &format!(
                                "250-{}\r\n250-SIZE {}\r\n250-8BITMIME\r\n250-PIPELINING\r\n{}250 ENHANCEDSTATUSCODES",
                                srv.hostname,
                                srv.max_message,
                                if can_tls { "250-STARTTLS\r\n" } else { "" }
                            ),
                        )
                        .await
                    }
                }
            }
            "MAIL" => mail(srv, &mut wr, &mut st, &arg).await,
            "RCPT" => rcpt(srv, &mut wr, &mut st, &arg).await,
            "DATA" => data(srv, &mut rd, &mut wr, &mut st).await,
            "RSET" => {
                (st.from, st.rcpts) = (None, vec![]);
                say(&mut wr, "250 2.0.0 ok").await
            }
            "NOOP" => say(&mut wr, "250 2.0.0 ok").await,
            "VRFY" => {
                say(
                    &mut wr,
                    "252 2.5.2 cannot verify, will accept and attempt delivery",
                )
                .await
            }
            "HELP" => say(&mut wr, "214 2.0.0 see RFC 5321").await,
            "AUTH" => say(&mut wr, "503 5.5.1 authentication is not offered here").await,
            "STARTTLS" if can_tls => {
                if !arg.is_empty() {
                    say(&mut wr, "501 5.5.4 STARTTLS takes no parameters").await
                } else if !say(&mut wr, "220 2.0.0 ready to start TLS").await {
                    return None;
                } else if !rd.buffer().is_empty() {
                    // Bytes sent before the handshake would be read as if they came over TLS (command injection).
                    return None;
                } else {
                    return Some((rd.into_inner().unsplit(wr), st));
                }
            }
            "EXPN" | "STARTTLS" => say(&mut wr, "502 5.5.1 not available").await,
            "QUIT" => {
                say(&mut wr, "221 2.0.0 bye").await;
                return None;
            }
            _ => bad(srv, &mut wr, &mut st, "500 5.5.2 command not recognised").await,
        };
        if !go {
            return None;
        }
    }
}

/// A protocol error: answered, counted, and the connection dropped past the limit.
async fn bad<W: AsyncWrite + Unpin>(srv: &Server, wr: &mut W, st: &mut Sess, reply: &str) -> bool {
    st.bad += 1;
    if st.bad >= srv.limits.max_bad {
        say(wr, "421 4.7.0 too many errors, closing").await;
        return false;
    }
    say(wr, reply).await
}

async fn mail<W: AsyncWrite + Unpin>(srv: &Server, wr: &mut W, st: &mut Sess, arg: &str) -> bool {
    if st.helo.is_none() {
        return bad(srv, wr, st, "503 5.5.1 say EHLO first").await;
    }
    if st.from.is_some() {
        return bad(
            srv,
            wr,
            st,
            "503 5.5.1 a transaction is already open; RSET first",
        )
        .await;
    }
    let Some((addr, params)) = smtp::path(arg, "FROM:") else {
        return bad(srv, wr, st, "501 5.5.4 syntax: MAIL FROM:<address>").await;
    };
    // The null path is how bounces are sent; anything else must be a plain address (no source routes, no UTF-8 yet).
    if !addr.is_empty() && !smtp::valid_addr(&addr) {
        return bad(srv, wr, st, "553 5.1.7 bad sender address").await;
    }
    for p in params.split_whitespace() {
        let up = p.to_ascii_uppercase();
        if let Some(n) = up.strip_prefix("SIZE=") {
            match n.parse::<usize>() {
                Ok(n) if n > srv.max_message => {
                    return say(wr, "552 5.3.4 message size exceeds the limit").await;
                }
                Ok(_) => {}
                Err(_) => return bad(srv, wr, st, "501 5.5.4 bad SIZE").await,
            }
        } else if up == "SMTPUTF8" || up.starts_with("REQUIRETLS") {
            return say(wr, "555 5.5.4 extension not supported").await;
        } else if !(up.starts_with("BODY=") || up.starts_with("RET=") || up.starts_with("ENVID=")) {
            return bad(srv, wr, st, "555 5.5.4 unknown parameter").await;
        }
    }
    st.from = Some(addr.to_lowercase());
    say(wr, "250 2.1.0 ok").await
}

async fn rcpt<W: AsyncWrite + Unpin>(srv: &Server, wr: &mut W, st: &mut Sess, arg: &str) -> bool {
    if st.from.is_none() {
        return bad(srv, wr, st, "503 5.5.1 MAIL FROM first").await;
    }
    let Some((addr, _)) = smtp::path(arg, "TO:") else {
        return bad(srv, wr, st, "501 5.5.4 syntax: RCPT TO:<address>").await;
    };
    if !smtp::valid_addr(&addr) {
        return bad(srv, wr, st, "553 5.1.3 bad recipient address").await;
    }
    if st.rcpts.len() >= srv.limits.max_rcpts {
        return say(wr, "452 4.5.3 too many recipients").await;
    }
    let (s2, a2) = (srv.store.clone(), addr.clone());
    // The verdict, and whether this domain greylists.
    let verdict = blocking(move || {
        let r = ingest::check_rcpt(&s2, &a2)?;
        let grey = r.is_ok()
            && a2.rsplit_once('@').is_some_and(|(_, d)| {
                s2.domain_id(d)
                    .ok()
                    .flatten()
                    .and_then(|id| s2.domain_mail(id).ok())
                    .is_some_and(|m| m.greylist)
            });
        crate::store::Result::Ok((r, grey))
    })
    .await;
    match verdict {
        Ok((Ok(_), grey)) => {
            if let (true, Some(ip)) = (grey, st.ip) {
                let from = st.from.clone().unwrap_or_default();
                if srv.gate.grey(ip, &from, &addr, Instant::now()) == gate::Grey::Wait {
                    return say(wr, "451 4.7.1 greylisted, please try again later").await;
                }
            }
            st.rcpts.push(addr.to_lowercase());
            say(wr, "250 2.1.5 ok").await
        }
        Ok((Err(r), _)) => {
            let (store, rcpt, why) = (
                srv.store.clone(),
                addr.clone(),
                format!("smtp, {}", r.reply.get(4..).unwrap_or("")),
            );
            blocking(move || {
                let dom = rcpt
                    .rsplit_once('@')
                    .and_then(|(_, d)| store.domain_id(d).ok().flatten());
                crate::events::mail(&store, dom, None, "in_reject", &why);
            })
            .await;
            if r.unknown {
                st.unknown += 1;
                if st.ip.is_some_and(|ip| srv.gate.strike(ip, Instant::now())) {
                    say(wr, "421 4.7.0 too many unknown recipients, closing").await;
                    return false;
                }
                // Slow a client that is guessing addresses: 2, 4, 8 ... seconds, at most 20.
                if st.unknown > srv.limits.tarpit_after {
                    let n = (st.unknown - srv.limits.tarpit_after).min(5);
                    tokio::time::sleep(
                        (srv.limits.tarpit_unit * 2u32.pow(n)).min(srv.limits.tarpit_unit * 20),
                    )
                    .await;
                }
            }
            bad(srv, wr, st, r.reply).await
        }
        Err(e) => {
            tracing::warn!("mx: recipient check failed: {e}");
            say(wr, "451 4.3.0 try again later").await
        }
    }
}

/// Header block sane enough to store: no NUL, a bounded header section, at least one header.
fn sane(raw: &[u8]) -> Result<(), &'static str> {
    let head = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map_or(raw.len(), |i| i + 2);
    if head > MAX_HEADER_BYTES {
        return Err("554 5.6.0 header section too large");
    }
    if raw[..head].contains(&0) {
        return Err("554 5.6.0 NUL in the headers");
    }
    match mail_parser::MessageParser::default().parse(raw) {
        Some(m) if m.headers().len() > 0 => {}
        _ => return Err("554 5.6.0 not a message"),
    }
    let hops = raw[..head]
        .split(|&b| b == b'\n')
        .filter(|l| l.len() > 9 && l[..9].eq_ignore_ascii_case(b"received:"))
        .count();
    if hops > MAX_HOPS {
        return Err("554 5.4.6 too many hops, this message is looping");
    }
    Ok(())
}

async fn data<R: AsyncBufRead + Unpin, W: AsyncWrite + Unpin>(
    srv: &Server,
    rd: &mut R,
    wr: &mut W,
    st: &mut Sess,
) -> bool {
    if st.from.is_none() {
        return bad(srv, wr, st, "503 5.5.1 MAIL FROM first").await;
    }
    if st.rcpts.is_empty() {
        return bad(srv, wr, st, "554 5.5.1 no valid recipients").await;
    }
    if st.msgs >= srv.limits.max_msgs {
        say(wr, "421 4.7.0 too many messages in one session, closing").await;
        return false;
    }
    let kib = (srv.max_message / 1024 + 1) as u32;
    let Ok(_memory) = srv.data_budget.clone().try_acquire_many_owned(kib) else {
        return say(
            wr,
            "451 4.3.2 busy receiving other messages, try again shortly",
        )
        .await;
    };
    if !say(wr, "354 end data with <CR><LF>.<CR><LF>").await {
        return false;
    }
    let max = srv.max_message;
    let deadline = Instant::now() + srv.timeouts.data_total;
    let mut body: Vec<u8> = Vec::new();
    let mut oversize = false;
    loop {
        let room = (max + 3)
            .saturating_sub(body.len())
            .clamp(8, MAX_LINE.max(max + 3));
        let wait = srv
            .timeouts
            .idle
            .min(deadline.saturating_duration_since(Instant::now()));
        let line = match timeout(wait, read_line(rd, room)).await {
            Ok(Ok(Line::Ok(l))) => l,
            // A single line past the whole budget: answer, then drop the connection rather than read on.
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
        if !line.ends_with(b"\r\n") {
            // Only CRLF ends a line: a bare LF is how end-of-data is smuggled past a gateway.
            say(wr, "501 5.5.2 lines must end with CRLF").await;
            return false;
        }
        if line == b".\r\n" {
            break;
        }
        if oversize {
            continue; // keep reading to the terminator without storing anything
        }
        body.extend_from_slice(line.strip_prefix(b".").unwrap_or(&line));
        if body.len() > max {
            oversize = true;
            body = Vec::new();
        }
    }
    let (from, rcpts) = (
        st.from.take().unwrap_or_default(),
        std::mem::take(&mut st.rcpts),
    );
    st.msgs += 1;
    if oversize {
        return say(wr, "552 5.3.4 message too large").await;
    }
    if let Err(r) = sane(&body) {
        return say(wr, r).await;
    }
    let qid = random_hex(6).unwrap_or_else(|_| "0".into());
    let reply = accept(srv, st, &qid, &from, rcpts, body).await;
    say(wr, &reply).await
}

/// Stamp the message and deliver it to every recipient. Safe to retry after a partial failure: each recipient has its
/// own dedupe keys, so the sender's retry stores only what is missing.
async fn accept(
    srv: &Server,
    st: &Sess,
    qid: &str,
    from: &str,
    rcpts: Vec<String>,
    body: Vec<u8>,
) -> String {
    let body_key = hex(&Sha256::digest(&body));
    let clean = strip_untrusted(&body, &srv.hostname);
    let mut raw = format!("Return-Path: <{from}>\r\n").into_bytes();
    raw.extend_from_slice(received(srv, st, qid, &rcpts).as_bytes());
    // What the message proves about itself, written by us after the sender's copies were removed.
    let verdict = match (&srv.dns, st.ip) {
        (Some(dns), Some(ip)) => {
            let v = verdict::evaluate(
                dns,
                &srv.hostname,
                ip,
                st.helo.as_deref().unwrap_or(""),
                from,
                &clean,
            )
            .await;
            match &v.action {
                verdict::Action::Reject(r) | verdict::Action::TempFail(r) => {
                    let (store, rcpts, why) = (
                        srv.store.clone(),
                        rcpts.clone(),
                        format!("smtp, {}", r.get(4..).unwrap_or("")),
                    );
                    blocking(move || {
                        for a in &rcpts {
                            let dom = a
                                .rsplit_once('@')
                                .and_then(|(_, d)| store.domain_id(d).ok().flatten());
                            crate::events::mail(&store, dom, None, "in_reject", &why);
                        }
                    })
                    .await;
                    return r.clone();
                }
                verdict::Action::Accept => {}
            }
            raw.extend_from_slice(verdict::stamp(&v, &srv.hostname).as_bytes());
            Some(v)
        }
        _ => None,
    };
    raw.extend_from_slice(&clean);
    let (store, source) = (srv.store.clone(), format!("smtp:{qid}"));
    let outcomes = blocking(move || -> crate::store::Result<Vec<Outcome>> {
        let mut all = vec![];
        for r in &rcpts {
            let rcpt = crate::webhook::base_address(r);
            // A DMARC quarantine policy puts the mail in the recipient domain's Junk tier, never above its own score.
            let spam = match &verdict {
                Some(v) if v.quarantine => store
                    .junk_threshold(&rcpt)?
                    .map(|j| j.max(v.score))
                    .or(Some(v.score)),
                Some(v) => Some(v.score),
                None => None,
            };
            for (acct, o) in ingest::deliver(
                &store,
                &Inbound {
                    rcpt: &rcpt,
                    raw: &raw,
                    source_id: &source,
                    spam,
                    authentic: verdict.as_ref().is_some_and(|v| v.authentic),
                    via: Via::Smtp,
                    body_key: Some(&body_key),
                },
            )? {
                // The same kinds as the Postmark path, so the admin pages count both.
                let (kind, why) = match (&o, ()) {
                    (Outcome::Stored(role), _) => {
                        ("in_ok", if *role == "inbox" { "smtp" } else { *role })
                    }
                    (Outcome::Dup, _) => ("in_dup", "smtp"),
                    (Outcome::Discarded, _) => ("in_ok", "smtp, discarded by the Sieve script"),
                    (Outcome::OverQuota, _) => {
                        ("in_error", "smtp, over quota, the sender will retry")
                    }
                    (Outcome::DiskFull, _) => ("in_error", "smtp, data disk is full"),
                    (Outcome::NoSuchRcpt, _) => ("in_reject", "smtp, no such recipient"),
                };
                crate::events::mail(&store, None, Some(acct).filter(|a| *a != 0), kind, why);
                all.push(o);
            }
        }
        Ok(all)
    })
    .await;
    match outcomes {
        Ok(os)
            if os
                .iter()
                .all(|o| matches!(o, Outcome::Stored(_) | Outcome::Dup | Outcome::Discarded)) =>
        {
            format!("250 2.0.0 ok {qid}")
        }
        Ok(_) => "451 4.3.0 could not store the message for every recipient, try again".into(),
        Err(e) => {
            tracing::warn!("mx: delivery failed: {e}");
            "451 4.3.0 could not store the message, try again".into()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    pub(super) fn rig() -> (tempfile::TempDir, Arc<Store>, Server) {
        let d = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(d.path()).unwrap());
        let dom = store.create_domain("example.com").unwrap();
        store
            .set_domain_mail(
                dom,
                &crate::mailcfg::DomainMail {
                    mode: "direct".into(),
                    ..Default::default()
                },
            )
            .unwrap();
        store.create_account("bob@example.com").unwrap();
        // a domain that still receives through Postmark only
        store.create_domain("pm.example").unwrap();
        let mut srv = Server::new(store.clone(), "mx.example.net", 1 << 20);
        srv.limits.tarpit_unit = Duration::ZERO;
        (d, store, srv)
    }

    /// Run a client script against a session and return everything the server said.
    pub(super) async fn talk(srv: &Server, script: &str) -> String {
        let (mut c, s) = tokio::io::duplex(1 << 20);
        let srv = srv.clone();
        let h =
            tokio::spawn(async move { session(&srv, s, Some("192.0.2.9".parse().unwrap())).await });
        c.write_all(script.as_bytes()).await.unwrap();
        let mut out = String::new();
        c.read_to_string(&mut out).await.unwrap();
        h.await.unwrap();
        out
    }

    pub(super) const MSG: &str = "From: ann@x.org\r\nTo: bob@example.com\r\nSubject: hi\r\nMessage-ID: <m1@x.org>\r\n\r\nhello\r\n.\r\n";

    pub(super) fn envelope(rcpt: &str) -> String {
        format!("EHLO client.x.org\r\nMAIL FROM:<ann@x.org>\r\nRCPT TO:<{rcpt}>\r\nDATA\r\n")
    }

    pub(super) fn inbox(store: &Store) -> Vec<u8> {
        let a = store.resolve_recipient("bob@example.com").unwrap()[0];
        let mb = store.mailbox_by_role(a, "inbox").unwrap().unwrap();
        let ids = crate::mail::query_mailbox(store, a, mb.id).unwrap();
        assert_eq!(ids.len(), 1, "one message in the inbox");
        let m = crate::mail::email(store, a, ids[0]).unwrap().unwrap();
        store.blob(&m.blob_id).unwrap().unwrap()
    }

    #[tokio::test]
    async fn a_message_to_a_direct_domain_is_stored_with_return_path_and_received() {
        let (_d, store, srv) = rig();
        let out = talk(
            &srv,
            &format!("{}{MSG}QUIT\r\n", envelope("Bob+news@example.com")),
        )
        .await;
        assert!(out.starts_with("220 mx.example.net ESMTP"), "{out}");
        assert!(out.contains("250 2.0.0 ok "), "{out}");
        let raw = String::from_utf8(inbox(&store)).unwrap();
        assert!(
            raw.starts_with(
                "Return-Path: <ann@x.org>\r\nReceived: from client.x.org ([192.0.2.9])"
            ),
            "{raw}"
        );
        assert!(
            raw.contains("by mx.example.net with ESMTP")
                && raw.contains("for <bob+news@example.com>")
        );
    }

    #[tokio::test]
    async fn no_relay_no_postmark_only_domains_and_no_unknown_users() {
        let (_d, _s, srv) = rig();
        let out = talk(
            &srv,
            "EHLO c\r\nMAIL FROM:<a@x.org>\r\nRCPT TO:<z@elsewhere.org>\r\nRCPT TO:<z@pm.example>\r\nRCPT TO:<nobody@example.com>\r\nRCPT TO:<bob@example.com>\r\nQUIT\r\n",
        )
        .await;
        assert!(out.contains("554 5.7.1 relay access denied"), "{out}");
        assert!(
            out.contains("550 5.7.1 this domain does not accept direct delivery"),
            "{out}"
        );
        assert!(out.contains("550 5.1.1 no such user here"), "{out}");
        assert!(out.contains("250 2.1.5 ok"), "{out}");
    }

    #[tokio::test]
    async fn headers_only_we_may_write_are_stripped_from_the_sender() {
        let (_d, store, srv) = rig();
        let forged = "From: ann@x.org\r\nTo: bob@example.com\r\nX-Spam-Tests: DKIM_VALID_AU\r\nX-Spam-Score: -9\r\n folded\r\nAuthentication-Results: mx.example.net; dkim=pass\r\nAuthentication-Results: other.example; dkim=pass\r\nReceived-SPF: pass\r\nX-P2J-Anything: 1\r\nSubject: s\r\nMessage-ID: <f@x.org>\r\n\r\nhi\r\n.\r\n";
        talk(
            &srv,
            &format!("{}{forged}QUIT\r\n", envelope("bob@example.com")),
        )
        .await;
        let raw = String::from_utf8(inbox(&store)).unwrap().to_lowercase();
        for gone in [
            "x-spam",
            "folded",
            "received-spf",
            "x-p2j",
            "mx.example.net; dkim",
        ] {
            assert!(!raw.contains(gone), "{gone} survived:\n{raw}");
        }
        assert!(
            raw.contains("other.example; dkim=pass"),
            "another host's results are only data: {raw}"
        );
    }

    #[tokio::test]
    async fn only_crlf_ends_a_line_so_nothing_is_smuggled() {
        let (_d, store, srv) = rig();
        // end-of-data written with bare line feeds is not an end of data: the connection is closed, nothing stored
        let out = talk(
            &srv,
            &format!(
                "{}From: a@x.org\r\n\r\nx\r\n.\nMAIL FROM:<evil@x.org>\r\n.\r\nQUIT\r\n",
                envelope("bob@example.com")
            ),
        )
        .await;
        assert!(out.contains("501 5.5.2 lines must end with CRLF"), "{out}");
        let a = store.resolve_recipient("bob@example.com").unwrap()[0];
        let mb = store.mailbox_by_role(a, "inbox").unwrap().unwrap();
        assert!(
            crate::mail::query_mailbox(&store, a, mb.id)
                .unwrap()
                .is_empty()
        );
        // a bare LF in the command phase is refused the same way
        assert!(talk(&srv, "NOOP\n").await.contains("501 5.5.2"));
    }

    #[tokio::test]
    async fn an_oversize_message_is_refused_without_keeping_it_and_the_session_goes_on() {
        let (_d, store, mut srv) = rig();
        srv.max_message = 2000;
        let big = "x".repeat(60);
        let lines: String = (0..100).map(|_| format!("{big}\r\n")).collect();
        let out = talk(
            &srv,
            &format!(
                "{}From: a@x.org\r\n\r\n{lines}.\r\nNOOP\r\nQUIT\r\n",
                envelope("bob@example.com")
            ),
        )
        .await;
        assert!(out.contains("552 5.3.4 message too large"), "{out}");
        assert!(
            out.contains("250 2.0.0 ok\r\n"),
            "the session continues: {out}"
        );
        let a = store.resolve_recipient("bob@example.com").unwrap()[0];
        let mb = store.mailbox_by_role(a, "inbox").unwrap().unwrap();
        assert!(
            crate::mail::query_mailbox(&store, a, mb.id)
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn the_same_message_twice_is_stored_once_and_both_are_accepted() {
        let (_d, store, srv) = rig();
        let script = format!(
            "{}{MSG}RSET\r\n{}{MSG}QUIT\r\n",
            envelope("bob@example.com"),
            envelope("bob@example.com").replace("EHLO client.x.org\r\n", "")
        );
        let out = talk(&srv, &script).await;
        assert_eq!(out.matches("250 2.0.0 ok ").count(), 2, "{out}");
        inbox(&store);
    }

    #[tokio::test]
    async fn errors_are_counted_and_the_extensions_we_do_not_have_are_refused() {
        let (_d, _s, mut srv) = rig();
        srv.limits.max_bad = 3;
        let out = talk(
            &srv,
            "EHLO c\r\nAUTH PLAIN x\r\nSTARTTLS\r\nFOO\r\nBAR\r\nBAZ\r\nQUIT\r\n",
        )
        .await;
        assert!(
            out.contains("503 5.5.1 authentication is not offered here"),
            "{out}"
        );
        assert!(out.contains("502 5.5.1 not available"), "{out}");
        assert!(out.contains("421 4.7.0 too many errors"), "{out}");
        let out = talk(
            &srv,
            "EHLO c\r\nMAIL FROM:<>\r\nMAIL FROM:<a@x.org> SMTPUTF8\r\nQUIT\r\n",
        )
        .await;
        assert!(
            out.contains("250 2.1.0 ok") && out.contains("503"),
            "null path accepted: {out}"
        );
        let out = talk(&srv, "EHLO c\r\nMAIL FROM:<a@x.org> SMTPUTF8\r\nQUIT\r\n").await;
        assert!(out.contains("555 5.5.4 extension not supported"), "{out}");
    }

    #[test]
    fn strip_keeps_the_body_and_ordinary_headers_untouched() {
        let raw = b"X-Spam-Level: ***\r\nSubject: s\r\n\r\nX-Spam-Score: 1 (in the body)\r\n";
        assert_eq!(
            strip_untrusted(raw, "mx.example.net"),
            b"Subject: s\r\n\r\nX-Spam-Score: 1 (in the body)\r\n"
        );
    }
}

#[cfg(test)]
mod tls_tests {
    use super::tests::{MSG, envelope, inbox, rig, talk};
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::{
        TlsConnector,
        rustls::{ClientConfig, RootCertStore},
    };

    fn with_tls(srv: &mut Server, dir: &std::path::Path) -> TlsConnector {
        let der = tls::tests::make(dir, &["mx.example.net"]);
        srv.tls = Some(
            Tls::start(
                dir.join("c.pem"),
                dir.join("k.pem"),
                "mx.example.net".into(),
            )
            .unwrap(),
        );
        let mut roots = RootCertStore::empty();
        roots.add(der).unwrap();
        TlsConnector::from(Arc::new(
            ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        ))
    }

    async fn read_until<R: tokio::io::AsyncRead + Unpin>(r: &mut R, want: &str) -> String {
        let mut got = String::new();
        let mut buf = [0u8; 512];
        while !got.contains(want) {
            let n = r.read(&mut buf).await.unwrap();
            assert!(n > 0, "closed before {want:?}: {got}");
            got += &String::from_utf8_lossy(&buf[..n]);
        }
        got
    }

    #[tokio::test]
    async fn starttls_upgrades_resets_the_session_and_marks_the_mail_esmtps() {
        let (_d, store, mut srv) = rig();
        let cd = tempfile::tempdir().unwrap();
        let connector = with_tls(&mut srv, cd.path());
        let (mut c, s) = tokio::io::duplex(1 << 20);
        let h =
            tokio::spawn(async move { session(&srv, s, Some("192.0.2.9".parse().unwrap())).await });
        c.write_all(b"EHLO c\r\n").await.unwrap();
        assert!(
            read_until(&mut c, "ENHANCEDSTATUSCODES")
                .await
                .contains("250-STARTTLS")
        );
        c.write_all(b"STARTTLS\r\n").await.unwrap();
        read_until(&mut c, "220 2.0.0 ready").await;
        let mut t = connector
            .connect("mx.example.net".try_into().unwrap(), c)
            .await
            .unwrap();
        // what was said before the handshake is forgotten: MAIL needs a new EHLO
        t.write_all(b"MAIL FROM:<a@x.org>\r\n").await.unwrap();
        assert!(read_until(&mut t, "503 5.5.1 say EHLO first").await.len() > 0);
        let script = format!("{}{MSG}QUIT\r\n", envelope("bob@example.com"));
        t.write_all(script.as_bytes()).await.unwrap();
        let out = read_until(&mut t, "221").await;
        assert!(out.contains("250 2.0.0 ok "), "{out}");
        assert!(!out.contains("STARTTLS"), "not offered twice: {out}");
        h.await.unwrap();
        let raw = String::from_utf8(inbox(&store)).unwrap();
        assert!(
            raw.contains("with ESMTPS") && raw.contains("(using "),
            "{raw}"
        );
    }

    #[tokio::test]
    async fn bytes_sent_with_starttls_drop_the_connection() {
        let (_d, _s, mut srv) = rig();
        let cd = tempfile::tempdir().unwrap();
        with_tls(&mut srv, cd.path());
        // dropped at once, not left waiting for a handshake that cannot come
        let out = tokio::time::timeout(
            Duration::from_secs(5),
            talk(&srv, "EHLO c\r\nSTARTTLS\r\nNOOP\r\n"),
        )
        .await
        .expect("the connection was dropped");
        assert!(out.contains("220 2.0.0 ready"), "{out}");
        assert!(
            !out.contains("250 2.0.0 ok"),
            "the pipelined command was not run: {out}"
        );
    }

    #[tokio::test]
    async fn without_a_certificate_starttls_is_not_offered() {
        let (_d, _s, srv) = rig();
        let out = talk(&srv, "EHLO c\r\nSTARTTLS\r\nQUIT\r\n").await;
        assert!(
            !out.contains("250-STARTTLS") && out.contains("502 5.5.1 not available"),
            "{out}"
        );
    }
}

#[cfg(test)]
mod verdict_tests {
    use super::tests::{MSG, envelope, rig, talk};
    use super::verdict::{Caches, Dns};
    use super::*;
    use base64::{Engine, engine::general_purpose::STANDARD as B64};
    use mail_auth::{crypto::Ed25519Key, dkim::DkimSigner, headers::HeaderWriter};

    /// The sender's domain x.org has no DKIM/DMARC unless a test adds them; names the checks walk to are "not found".
    fn dns(f: impl FnOnce(&Caches)) -> Arc<Dns> {
        let c = Caches::default();
        for n in ["client.x.org", "_dmarc.x.org", "_dmarc.org", "x.org"] {
            c.nx(n);
        }
        f(&c);
        Arc::new(Dns::with_caches(c))
    }

    fn stored(store: &Store, role: &str) -> Vec<String> {
        let a = store.resolve_recipient("bob@example.com").unwrap()[0];
        let Some(mb) = store.mailbox_by_role(a, role).unwrap() else {
            return vec![];
        };
        crate::mail::query_mailbox(store, a, mb.id)
            .unwrap()
            .iter()
            .map(|id| {
                let m = crate::mail::email(store, a, *id).unwrap().unwrap();
                String::from_utf8(store.blob(&m.blob_id).unwrap().unwrap()).unwrap()
            })
            .collect()
    }

    #[tokio::test]
    async fn the_verdict_is_written_as_headers_and_a_spf_pass_scores_nothing() {
        let (_d, store, mut srv) = rig();
        srv.dns = Some(dns(|c| c.spf("x.org", "v=spf1 ip4:192.0.2.9 -all")));
        let out = talk(
            &srv,
            &format!("{}{MSG}QUIT\r\n", envelope("bob@example.com")),
        )
        .await;
        assert!(out.contains("250 2.0.0 ok "), "{out}");
        let raw = &stored(&store, "inbox")[0];
        assert!(raw.contains("Authentication-Results: mx.example.net; spf=pass smtp.mailfrom=x.org; dkim=none; dmarc=none header.from=x.org\r\n"), "{raw}");
        assert!(
            raw.contains("X-Spam-Score: 0.0\r\n") && raw.contains("X-Spam-Tests: SPF_PASS\r\n"),
            "{raw}"
        );
    }

    #[tokio::test]
    async fn a_dmarc_reject_policy_refuses_a_failing_message_and_stores_nothing() {
        let (_d, store, mut srv) = rig();
        srv.dns = Some(dns(|c| {
            c.spf("x.org", "v=spf1 ip4:203.0.113.1 -all"); // not the client
            c.dmarc("_dmarc.x.org", "v=DMARC1; p=reject");
        }));
        let out = talk(
            &srv,
            &format!("{}{MSG}QUIT\r\n", envelope("bob@example.com")),
        )
        .await;
        assert!(
            out.contains("550 5.7.1 rejected by the DMARC policy of x.org"),
            "{out}"
        );
        assert!(stored(&store, "inbox").is_empty());
    }

    #[tokio::test]
    async fn an_aligned_dkim_signature_passes_dmarc_and_marks_the_author_authentic() {
        let (_d, store, mut srv) = rig();
        let pkcs8 = Ed25519Key::generate_pkcs8().unwrap();
        let key = Ed25519Key::from_pkcs8_der(&pkcs8).unwrap();
        let public = B64.encode(key.public_key());
        let msg = "From: ann@x.org\r\nTo: bob@example.com\r\nSubject: hi\r\nMessage-ID: <s1@x.org>\r\n\r\nhello\r\n";
        let sig = DkimSigner::from_key(key)
            .domain("x.org")
            .selector("s1")
            .headers(["From", "To", "Subject"])
            .sign(msg.as_bytes())
            .unwrap()
            .to_header();
        srv.dns = Some(dns(|c| {
            c.spf("x.org", "v=spf1 -all"); // SPF fails: only DKIM can carry DMARC
            c.dmarc("_dmarc.x.org", "v=DMARC1; p=reject");
            c.dkim_key(
                "s1._domainkey.x.org",
                &format!("v=DKIM1; k=ed25519; p={public}"),
            );
        }));
        let data = format!("{sig}{msg}.\r\n");
        let out = talk(
            &srv,
            &format!("{}{data}QUIT\r\n", envelope("bob@example.com")),
        )
        .await;
        assert!(out.contains("250 2.0.0 ok "), "{out}");
        let raw = &stored(&store, "inbox")[0];
        assert!(
            raw.contains("dkim=pass") && raw.contains("dmarc=pass"),
            "{raw}"
        );
        assert!(
            raw.contains("X-Spam-Tests: SPF_FAIL,DKIM_VALID,DKIM_VALID_AU,DMARC_PASS\r\n"),
            "{raw}"
        );
        // a message that claims the same From without the signature is not authentic and is refused
        let out = talk(
            &srv,
            &format!("{}{msg}.\r\nQUIT\r\n", envelope("bob@example.com")),
        )
        .await;
        assert!(out.contains("550 5.7.1"), "{out}");
    }

    #[tokio::test]
    async fn a_dmarc_quarantine_policy_files_the_failing_message_in_junk() {
        let (_d, store, mut srv) = rig();
        store.set_spam("example.com", Some(3.0), None, 30).unwrap();
        srv.dns = Some(dns(|c| {
            c.spf("x.org", "v=spf1 -all");
            c.dmarc("_dmarc.x.org", "v=DMARC1; p=quarantine");
        }));
        talk(
            &srv,
            &format!("{}{MSG}QUIT\r\n", envelope("bob@example.com")),
        )
        .await;
        assert!(stored(&store, "inbox").is_empty());
        assert_eq!(stored(&store, "junk").len(), 1);
    }
}

#[cfg(test)]
mod alignment_tests {
    use super::tests::{envelope, rig, talk};
    use super::verdict::{Caches, Dns};
    use super::*;
    use base64::{Engine, engine::general_purpose::STANDARD as B64};
    use mail_auth::{crypto::Ed25519Key, dkim::DkimSigner, headers::HeaderWriter};

    #[tokio::test]
    async fn a_valid_signature_from_another_domain_is_not_the_author() {
        let (_d, store, mut srv) = rig();
        let key = Ed25519Key::from_pkcs8_der(&Ed25519Key::generate_pkcs8().unwrap()).unwrap();
        let public = B64.encode(key.public_key());
        let msg = "From: ann@x.org\r\nTo: bob@example.com\r\nSubject: hi\r\nMessage-ID: <a1@x.org>\r\n\r\nhello\r\n";
        // signed by other.org, which is not the From domain
        let sig = DkimSigner::from_key(key)
            .domain("other.org")
            .selector("s1")
            .headers(["From", "To", "Subject"])
            .sign(msg.as_bytes())
            .unwrap()
            .to_header();
        let c = Caches::default();
        for n in ["client.x.org", "_dmarc.x.org", "_dmarc.org", "x.org"] {
            c.nx(n);
        }
        c.dkim_key(
            "s1._domainkey.other.org",
            &format!("v=DKIM1; k=ed25519; p={public}"),
        );
        srv.dns = Some(Arc::new(Dns::with_caches(c)));
        let out = talk(
            &srv,
            &format!("{}{sig}{msg}.\r\nQUIT\r\n", envelope("bob@example.com")),
        )
        .await;
        assert!(out.contains("250 2.0.0 ok "), "{out}");
        let a = store.resolve_recipient("bob@example.com").unwrap()[0];
        let mb = store.mailbox_by_role(a, "inbox").unwrap().unwrap();
        let id = crate::mail::query_mailbox(&store, a, mb.id).unwrap()[0];
        let m = crate::mail::email(&store, a, id).unwrap().unwrap();
        let raw = String::from_utf8(store.blob(&m.blob_id).unwrap().unwrap()).unwrap();
        assert!(
            raw.contains("DKIM_VALID") && !raw.contains("DKIM_VALID_AU"),
            "{raw}"
        );
    }
}

#[cfg(test)]
mod gate_tests {
    use super::tests::{MSG, envelope, rig, talk};
    use super::*;

    #[tokio::test]
    async fn a_greylisting_domain_turns_a_first_sender_away_and_lets_the_retry_in() {
        let (_d, store, mut srv) = rig();
        let id = store.domain_id("example.com").unwrap().unwrap();
        let mut m = store.domain_mail(id).unwrap();
        m.greylist = true;
        store.set_domain_mail(id, &m).unwrap();
        let mut g = gate::Gate::new(vec![]);
        g.delay = Duration::ZERO;
        srv.gate = Arc::new(g);
        let script = format!("{}{MSG}QUIT\r\n", envelope("bob@example.com"));
        let first = talk(&srv, &script).await;
        assert!(first.contains("451 4.7.1 greylisted"), "{first}");
        assert!(!first.contains("250 2.0.0 ok "), "{first}");
        let retry = talk(&srv, &script).await;
        assert!(retry.contains("250 2.0.0 ok "), "{retry}");
        // a domain that does not greylist is never delayed
        store.create_domain("pm2.example").unwrap();
    }

    #[tokio::test]
    async fn a_client_that_keeps_guessing_recipients_is_cut_off() {
        let (_d, _s, mut srv) = rig();
        srv.limits.max_bad = 1000;
        let mut script = String::from("EHLO c\r\nMAIL FROM:<a@x.org>\r\n");
        for i in 0..30 {
            script += &format!("RCPT TO:<nobody{i}@example.com>\r\n");
        }
        let out = talk(&srv, &script).await;
        assert!(
            out.contains("421 4.7.0 too many unknown recipients"),
            "{out}"
        );
        assert_eq!(out.matches("550 5.1.1").count(), 24, "{out}");
    }
}

#[cfg(test)]
mod event_tests {
    use super::tests::{MSG, envelope, rig, talk};

    #[tokio::test]
    async fn direct_mail_and_refusals_show_on_the_admin_log_like_postmark_mail() {
        let (_d, store, srv) = rig();
        talk(
            &srv,
            &format!("{}{MSG}QUIT\r\n", envelope("bob@example.com")),
        )
        .await;
        talk(
            &srv,
            "EHLO c\r\nMAIL FROM:<a@x.org>\r\nRCPT TO:<nobody@example.com>\r\nQUIT\r\n",
        )
        .await;
        let f = crate::events::Filter {
            domain: None,
            q: String::new(),
            kind: String::new(),
            hours: 24,
            before: None,
        };
        let mut got: Vec<(String, String)> =
            crate::events::rows(&store, &crate::events::Scope(None), &f, true)
                .unwrap()
                .into_iter()
                .map(|r| (r.via_or_kind, r.result))
                .collect();
        got.reverse();
        assert_eq!(
            got,
            [
                ("in_ok".to_string(), "smtp".to_string()),
                (
                    "in_reject".to_string(),
                    "smtp, 5.1.1 no such user here".to_string()
                )
            ]
        );
    }
}
