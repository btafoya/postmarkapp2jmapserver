# Design: direct SMTP inbound (MX) and full DNS management

Implements `REQUIREMENTS-smtp-inbound.md`, `REQUIREMENTS-dns.md` and `REQUIREMENTS-servanago.md` in one pass: one change set, one schema addition, one test suite. No staging. Where the design deviates from a requirement it says so under **Deviations**.

**Revision 2 (ServanaGo):** every web, certificate and HTTP-route need is delegated to ServanaGo over its MCP endpoint (section 21). This replaces the earlier design's mail-host A/AAAA step, the autodiscover/exchange/mta-sts CNAMEs, the hand-made per-domain proxy sites, and the in-app certificate file handling (now an export directory). Sections 6, 11, 12, 13.1, 13.3, 13.5, 13.6, 16 and 18 to 20 are changed accordingly; section 21 is new.

## 1. Findings that shape the design

1. **Delivery is already one loop, but it lives inside the webhook handler** (`webhook.rs` `inbound`: resolve recipient, dedupe, quota, spam tier, Sieve, `mail::deliver`, iMIP). The MX listener must run exactly that logic, so it is extracted to `ingest.rs` and both callers use it. Nothing else in the delivery path changes.
2. **Postmark's `MessageID` is not the RFC 5322 Message-ID.** The webhook dedupe key is `hash(PostmarkMessageID, rcpt, acct)`. A Postmark-path copy and an SMTP-path copy of the same mail therefore never collide today. Cross-path dedupe needs a second key built from the Message-ID header of the raw message (section 5).
3. **Content-hash fallback cannot work across paths.** `RawEmail` from Postmark carries headers Postmark added (Received, X-Spam-*), so hashes differ from our copy. The fallback only dedupes SMTP retries. A message with no Message-ID arriving on both paths in `both` mode is stored twice. Accepted: near-universal Message-ID, and the loss is a duplicate, not a lost mail. (Corrects acceptance test A7: it assumes a Message-ID.)
4. **`cloudflare::same()` matches on type and name only**, ignoring content. That is right for MX/DKIM/CNAME today, but wrong for apex TXT, where verification tokens, SPF and others share one name: a foreign `google-site-verification` TXT would register as an SPF "conflict". Records need a match key (section 9).
5. **`existing()` lists per type and name**, and cannot see a TXT sitting where a CNAME is wanted. Listing per name (all types) fixes cross-type clashes and cuts API calls.
6. **`wizard::Status` is serialized into `domains.setup`** and the upgrade rollback runs the old binary on the new database. A new enum variant would make an old binary fail to parse the row. New outcomes reuse `Blocked` plus a new `#[serde(default)]` field.
7. **Schema must stay additive.** `domains` cannot gain columns (no `ALTER`), so per-domain mail settings go in a new table.
8. **`mail-auth` 0.16.0** (checked on crates.io and docs.rs): `Apache-2.0 OR MIT`; features `arc`, `dns-hickory`, `rust-crypto` or `aws-lc-rs`, `test`; `MessageAuthenticator` exposes `verify_spf`, `verify_dkim`, `verify_dmarc`, `verify_iprev`, `authorized_report_addresses`, `txt_lookup`, `mx_lookup`, `ptr_lookup`, `ipv4_lookup`, `ipv6_lookup`, `exists`. Use `rust-crypto` (pure Rust, no C build). It pulls the `rsa` crate; the known Marvin timing advisory concerns private-key operations, and we only verify (moderate confidence; check `cargo audit` at implementation). `mail-auth` pulls `sha2 0.11` beside our 0.10: two versions coexist, harmless.
9. **Mail-host and web hostnames belong to ServanaGo, not to our DNS planner.** For any hostname a ServanaGo site serves, ServanaGo writes the A/AAAA (comment `managed by servanago`) and issues the certificate. A CNAME written by us at the same name would clash, so this app creates a ServanaGo site for those hostnames and never writes their address or CNAME records (section 21). The host-level concept survives as host-level *sites* (the mail host), which a per-domain cleanup never removes.
11. **ServanaGo has no REST API, only MCP** (Streamable HTTP, `Stateless: true`, one server-wide bearer token, no scopes). It is written in Go with the official MCP SDK; POST responses may arrive as SSE frames. Its embedded Caddy serves 80/443 only, so port-25 STARTTLS stays in this app, with the certificate exported by ServanaGo (C1).
10. **Comment limit** 100 characters on Cloudflare Free (500 paid), no newlines. We use 100 everywhere for portability.

## 2. Module map

New:

| File | Purpose |
|---|---|
| `src/ingest.rs` | Shared delivery: `Inbound`, `check_rcpt`, `deliver`. Extracted from `webhook.rs`. |
| `src/mx.rs` | Listener, accept loop, session state machine, STARTTLS upgrade, commands. |
| `src/mx/tls.rs` | rustls `ServerConfig` from files, hot reload on change. |
| `src/mx/verdict.rs` | `mail-auth` calls, DMARC decision, score, header stamping and stripping. |
| `src/mx/gate.rs` | Greylist (memory), DNSBL, per-IP and per-sender rate state, tarpit. |
| `src/mx/idn.rs` | SMTPUTF8 / IDNA address normalisation. |
| `src/dnsmgr.rs` | Owner tag, record model, desired-set builders, planner, proposals, cleanup, take-over. |
| `src/spf.rs` | Parse, merge and count lookups for SPF. |
| `src/mtasts.rs` | Policy text, id, `/.well-known/mta-sts.txt` handler (Host-routed). |
| `src/reports.rs` | DMARC aggregate and TLS-RPT parsing, caps, storage, summary queries. |
| `src/ui/dns.rs` | `/ui/domains/{id}/dns` and `/ui/domains/{id}/mail` pages (askama templates `dns.html`, `mail.html`). |
| `src/dns.rs` | `Dns` trait (our lookups) plus a production impl over `MessageAuthenticator` and a test mock. |
| `src/servanago.rs` | MCP client for ServanaGo (JSON-RPC over HTTP), site model, error classes, `pub(crate)` mock server for tests. |
| `src/web_sites.rs` | The `web` wizard step: desired ServanaGo sites per domain and host, ownership marker, plan and cleanup. |

Changed: `webhook.rs` (calls `ingest`), `mail.rs` (`Delivery.dedupe` becomes a list), `cloudflare.rs` (record model, per-name listing, comment helper), `wizard.rs` (new steps, owner, modes), `doctor.rs` (new checks), `ui/stats.rs` (report panels), `main.rs` (env, spawn, router merge), `install.rs` / `upgrade.rs` (port 25 capability), `store.rs` (schema), `events.rs` (new kinds).

Dependencies added to `Cargo.toml`: `mail-auth` (`default-features = false`, features `rust-crypto`, `dns-hickory`, `arc`), `tokio-rustls` (with `rustls` `ring`-free provider chosen to match `reqwest`'s), `rustls-pki-types` (PEM reading via its `pem` feature, so no `rustls-pemfile`), `idna`, `flate2`, `zip` (read, deflate only), `quick-xml`. Dev: `mail-auth` `test` feature (mock records). All permissive licences; record each in a Cargo.toml comment. Confirm `rustls`'s crypto provider is the same one `reqwest 0.13` selects, so only one provider is linked.

## 3. Shared delivery (`ingest.rs`)

```
struct Inbound<'a> {
    rcpt: &'a str,            // envelope recipient, already lowercased
    raw: &'a [u8],            // message as it will be stored
    source_id: &'a str,       // Postmark MessageID, or "smtp:<session-id>"
    rfc_id: Option<String>,   // Message-ID header, trimmed, lowercased
    spam: Option<f64>,
    authentic: bool,          // valid signature from the author's own domain
    via: Via,                 // Postmark | Smtp
}
enum Outcome { Stored, Dup, Discarded, NoSuchRcpt, OverQuota, DiskFull, Error(String) }
fn check_rcpt(store, domain_mode_ok, rcpt) -> Result<Vec<u32>, Reject>   // RCPT-time: targets, disabled, quota
fn deliver(store, &Inbound) -> Result<Vec<(u32, Outcome)>>               // one outcome per target
```

`deliver` is the current loop body, unchanged in behaviour: `resolve_recipient`, per target dedupe check, `over_quota`, `spam_target`, `mailbox_id_or_create`, `sieve_route` (skipped for quarantine), `mail::deliver`, `process_itip` for inbox mail only, `events::mail`. The webhook handler keeps its auth, payload parsing and status-code mapping, and maps `Outcome` to 200/403/503/500 as now. All existing webhook tests must pass unchanged; they are the regression guard for the extraction.

`mail::Delivery.dedupe` becomes `Vec<Vec<u8>>` (all keys checked and recorded in the same transaction). Callers that pass `None` (23, mostly tests) become `vec![]`: mechanical.

## 4. Per-domain inbound mode and settings (schema, additive)

```sql
CREATE TABLE IF NOT EXISTS domain_mail (
  domain_id INTEGER PRIMARY KEY,
  mode TEXT NOT NULL DEFAULT 'postmark',          -- postmark | direct | both
  spf_all TEXT NOT NULL DEFAULT '~all',           -- ~all | -all
  dmarc_policy TEXT NOT NULL DEFAULT 'none',      -- none | quarantine | reject
  dmarc_pct INTEGER NOT NULL DEFAULT 100,
  dmarc_sp TEXT,                                  -- optional subdomain policy
  mtasts_mode TEXT NOT NULL DEFAULT 'testing',    -- testing | enforce | none
  mtasts_max_age INTEGER NOT NULL DEFAULT 86400,
  report_account INTEGER,                         -- account receiving dmarc@ and tlsrpt@
  caa_manage INTEGER NOT NULL DEFAULT 1,
  greylist INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS dns_proposals (
  id INTEGER PRIMARY KEY, domain_id INTEGER NOT NULL, kind TEXT NOT NULL, name TEXT NOT NULL,
  record_id TEXT, current TEXT, record_hash BLOB, proposed TEXT NOT NULL,
  state TEXT NOT NULL DEFAULT 'open',             -- open | adopted | skipped | stale
  created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS dmarc_reports (
  id INTEGER PRIMARY KEY, domain_id INTEGER NOT NULL, org TEXT NOT NULL, report_id TEXT NOT NULL,
  begin_at INTEGER NOT NULL, end_at INTEGER NOT NULL, received_at INTEGER NOT NULL,
  UNIQUE (domain_id, org, report_id));
CREATE TABLE IF NOT EXISTS dmarc_rows (
  report INTEGER NOT NULL, source_ip TEXT NOT NULL, count INTEGER NOT NULL,
  disposition TEXT NOT NULL, dkim TEXT NOT NULL, spf TEXT NOT NULL, header_from TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS tlsrpt_reports (
  id INTEGER PRIMARY KEY, domain_id INTEGER NOT NULL, org TEXT NOT NULL, report_id TEXT NOT NULL,
  begin_at INTEGER NOT NULL, end_at INTEGER NOT NULL, received_at INTEGER NOT NULL,
  UNIQUE (domain_id, org, report_id));
CREATE TABLE IF NOT EXISTS tlsrpt_rows (
  report INTEGER NOT NULL, policy_type TEXT NOT NULL, policy_domain TEXT NOT NULL,
  success INTEGER NOT NULL, failure INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS dmarc_rows_report ON dmarc_rows(report);
CREATE INDEX IF NOT EXISTS tlsrpt_rows_report ON tlsrpt_rows(report);
CREATE TABLE IF NOT EXISTS mx_stats (day INTEGER, domain_id INTEGER, kind TEXT, n INTEGER, PRIMARY KEY (day, domain_id, kind)) WITHOUT ROWID;
```

Absence of a `domain_mail` row means `postmark` with defaults (today's behaviour), so existing databases behave identically after upgrade. Reports and `mx_stats` are pruned to 30 days on every 256th insert (same helper as `events`). Greylist, rate state and DNS caches are in memory.

## 5. Dedupe

Keys for a delivery to one target (all recorded in one transaction):

- Postmark path: `hash(["pm", MessageID, rcpt, acct])` (the existing key, so in-flight retries across an upgrade still dedupe) and `hash(["rfc", rfc_id, rcpt, acct])` when the raw message has a Message-ID.
- SMTP path: `hash(["rfc", rfc_id, rcpt, acct])`, else `hash(["body", sha256(raw before stamping), rcpt, acct])`.

`rfc_id` is parsed with `mail-parser` (`message_id()`), lowercased, angle brackets stripped. A forged repeated Message-ID suppresses only later mail carrying that same id to the same recipient, which is a cost the sender can impose only on its own mail.

## 6. Listener and session (`mx.rs`)

### Configuration (env, all read at start; a bad value stops the start)

| Variable | Meaning |
|---|---|
| `P2J_MX_LISTEN` | Comma list of `ip:port` (public allowed, unlike `P2J_SMTP_LISTEN`). Off when unset. |
| `P2J_MX_HOSTNAME` | Banner and EHLO name, MX target, certificate subject. Required when listening. |
| `P2J_MX_CERT`, `P2J_MX_KEY` | PEM files; required when listening. Default `/var/lib/servanago-certs/<P2J_MX_HOSTNAME>.crt` and `.key` (ServanaGo's export, section 21.4). |
| `P2J_PUBLIC_IP`, `P2J_PUBLIC_IP6` | Public addresses passed to ServanaGo as the mail host site's `record_ip`/`record_ip6`; this app writes no address records itself. |
| `P2J_SERVANAGO_URL` | Default `http://127.0.0.1:8080/mcp`; loopback or private addresses only. Token in the vault (`servanago_token`). |
| `P2J_SERVANAGO_ALLOW_FULL_TOKEN` | `on` lets the app hold an unscoped ServanaGo token (`doctor` warns). Default off. |
| `P2J_HOSTNAME` | Owner tag host; default host of `P2J_PUBLIC_URL`. |
| `P2J_CAA_ISSUERS` | Default `letsencrypt.org`. |
| `P2J_DNSBL` | `zone:weight,...`; default empty. |
| `P2J_MX_MAX_MESSAGE_MB` | Default 50, hard ceiling 150. |

Listening needs `P2J_MX_HOSTNAME`, cert and key; the certificate must parse and cover the hostname, else the start fails with that message (F16).

### Structure

`mx::run(Server, addrs)` mirrors `smtp::run`: bind with retry, `Semaphore` for `MAX_CONNS` (default 200), `Peers` per-IP limit (`MAX_PER_IP` 10), `refuse_connection` with `421 4.3.2`. Reuse `smtp::{Peers, read_line, say, bind_retrying, refuse_connection}` by making them `pub(crate)`; do not copy them. `mx::Timeouts` (idle 300 s per RFC 5321 §4.5.3.2 minimum 5 min for commands, data block 3 min, data total 600 s, session 3600 s) is separate from submission's and shrinkable in tests (`srv.timeouts`, `srv.data_budget` pattern).

The session is generic over `S: AsyncRead + AsyncWrite + Unpin` and returns a `Next`:

```
enum Next<S> { Done, StartTls(S, SessionMemo) }
async fn session_loop<S>(srv, io: S, st: State) -> Next<S>
async fn session(srv, tcp) {
    match session_loop(srv, tcp, State::new()).await {
        Next::StartTls(tcp, memo) => { let tls = acceptor.accept(tcp).await?;
            session_loop(srv, tls, State::after_tls(memo)).await; }
        Next::Done => {} } }
```

At STARTTLS the loop first answers `220 2.0.0 ready`, then checks that the read buffer is empty; a non-empty buffer is a STARTTLS command-injection attempt: drop the connection (A9). After the handshake all state is reset (greeting, sender, recipients, flags), TLS facts (protocol, cipher) go into `memo` for the `Received` header, and `tokio::io::duplex` tests run the loop with a TLS pair from `tokio-rustls` using a throwaway certificate (`rcgen` dev-dependency).

### Commands

`EHLO/HELO` (RFC 5321 §4.1.1.1; extensions advertised: `SIZE <max>`, `8BITMIME`, `PIPELINING`, `ENHANCEDSTATUSCODES`, `CHUNKING` (BDAT, see below), `STARTTLS` (until upgraded), `SMTPUTF8` (after TLS only, deliberate, section 11)); `MAIL FROM:<..> [SIZE= BODY= SMTPUTF8 REQUIRETLS-not-offered]`; `RCPT TO:<..>`; `DATA`; `BDAT n [LAST]`; `RSET`; `NOOP`; `VRFY` answers `252 2.5.2` (neutral); `EXPN` `502`; `HELP` `214`; `QUIT`; `STARTTLS`; `AUTH` is `503 5.5.1` (belongs to submission, F17). Unknown command `500 5.5.2`; syntax `501 5.5.4`; out of sequence `503 5.5.1`; more than 10 consecutive errors: `421 4.7.0` and drop.

Parsing is strict about `<` `>` and the null path `<>` (accepted for MAIL FROM; for RCPT only `<postmaster>` or `<postmaster@domain>` case-insensitively without a domain, per §4.5.1). Source routes are rejected as obsolete (`550 5.1.0`) rather than honoured.

`BDAT` shares the data-size, time and `Received`-header logic with `DATA`; implemented because RFC 3030 is cheap once the message sink is a trait (`Sink` collects up to the limit). Mixing `BDAT` and `DATA` in one transaction is `503`.

### RCPT-time policy (`ingest::check_rcpt` plus gate)

In order, each with a named test:

1. Domain is local and its mode is `direct` or `both` (else `550 5.7.1`; a `postmark` domain answers `550 5.7.1 domain does not accept direct delivery`, A6; non-local domain `554 5.7.1` no relay, A3).
2. Recipient resolves (`resolve_recipient`; plus-tags to the base address as in `base_address`). Unknown: `550 5.1.1`, counts toward the per-IP error budget and tarpit. Postmaster and abuse addresses resolve to the domain's report account, or the first domain admin, when no account or alias exists.
3. Target accounts enabled; over quota: `452 4.2.2` (temporary; the sender retries while the owner frees space); disk below `min_free`: `452 4.3.1`.
4. Greylist (section 8). Max 100 recipients (`452 4.5.3`).

### DATA / BDAT

`354`, then read dot-stuffed lines with `read_line` bounds, up to `min(SIZE, max)`; oversize `552 5.3.4` after draining the remaining lines through the bounded reader without storing them (the connection stays usable, no unbounded buffering), trickle hits `data_total`. After the terminating dot: Received-count loop check (more than 25: `554 5.4.6`), header and structure sanity (no NUL, header block under 64 KiB, parse with `mail-parser` must produce a message with at least one header, else `554 5.6.0`), then the verdict pipeline (section 7), then `ingest::deliver`. Reply:

- all outcomes `Stored`/`Dup`/`Discarded` give `250 2.0.0 ok <queue id>`;
- any `OverQuota`/`DiskFull`/`Error` after earlier targets stored: `451 4.3.0` for the whole message. Safe because every target has its own dedupe keys: the sender's retry stores only the missing targets and `Dup`s the rest (the same reasoning as the webhook's 5xx retry).

A 2xx is sent only after `mail::deliver` returns, which fsyncs the blob before the row commits (N2, unchanged code).

### Received header (RFC 5321 §4.4)

`Received: from <ehlo> (<rdns or [ip]>) by <P2J_MX_HOSTNAME> with ESMTP[S][A] id <queue id> for <rcpt only when one recipient>; <RFC 5322 date>` plus a folded comment with TLS version and cipher when encrypted. Per-recipient `for` is omitted with multiple recipients (privacy and §4.4 allows it). `Return-Path: <mail from>` is prepended first.

### Abuse limits

All named constants in `Limits`, shrinkable in tests: 200 connections, 10 per IP, 30 connections per minute per IP, 100 recipients per message, 50 messages per session, 10 protocol errors, tarpit of `min(2^errors, 20)` seconds after the third unknown recipient, 24-hour ban at 25 unknown-recipient errors from one IP via the existing `Limiter` key `mx:{ip}`. No AUTH, so there is nothing to brute force.

## 7. Verdict pipeline (`mx/verdict.rs`)

Input: peer IP, EHLO name, envelope sender, raw message, TLS facts. Output: `Verdict { results, authentic, spam, action }` and the stamped message.

1. **Strip** from the received header block, before anything is computed: every `Authentication-Results` whose authserv-id equals `P2J_MX_HOSTNAME`, every `X-Spam-*`, `X-P2J-*` and `Received-SPF` header. (A client-supplied `X-Spam-Tests: DKIM_VALID_AU` must never survive: A4.)
2. **SPF**: `verify_spf` for MAIL FROM (or HELO when the path is null), result recorded. Temp error `4xx` only when DMARC could depend on it (see 4).
3. **DKIM**: `verify_dkim` over the stripped raw message. RSA and Ed25519.
4. **DMARC**: `verify_dmarc` with the From domain, SPF and DKIM outputs, published policy and alignment. ARC: `verify_arc` and record `arc=` in Authentication-Results only; v1 never lets ARC override a DMARC failure (no trusted-sealer list).
5. **DNS failures**: a temporary lookup failure while evaluating a published `p=reject` or `p=quarantine` domain answers `451 4.7.0` (try again) rather than guessing; permanent absence of records is `none`.
6. **Decision**:
   - DMARC `fail` with effective policy `reject` (honouring `pct` by deterministic sampling on the queue id): `550 5.7.1 rejected by DMARC policy of <domain>` after the data terminator, before 250 (headers are needed, so it cannot be earlier).
   - DMARC `fail` with `quarantine`: score floor = the domain's `junk` threshold (see Deviations), no SMTP error.
   - Otherwise accept.
7. **Score** (additive, capped at 10.0, named constants): SPF fail 2.0, softfail 1.0, none/neutral 0.3; DMARC fail with `p=none` 1.0; DKIM none and SPF not pass 0.5; no PTR on the client IP 1.0; PTR not forward-confirmed 0.5; HELO is a bare IP literal or never resolves 0.5; each DNSBL hit its configured weight. A valid aligned DKIM or SPF pass subtracts nothing (we never lower a score).
8. **Authentic** (for `itip::author_authenticated`): the DKIM result is `pass` with `d=` aligned (relaxed) to the From domain. This is the same meaning as Postmark's `DKIM_VALID_AU`. The bool is passed to `ingest::Inbound.authentic`.
9. **Stamp**, prepended in this order: `Return-Path`, `Received`, `Authentication-Results: <host>; spf=..; dkim=..; dmarc=..; arc=..; iprev=..` (RFC 8601), `X-Spam-Score: <n.n>`, `X-Spam-Tests: <comma list>` where the list holds `SPF_PASS|SPF_FAIL|SPF_SOFTFAIL`, `DKIM_VALID`, `DKIM_VALID_AU` (when authentic), `DMARC_PASS|DMARC_FAIL`, `RBL_<zone>`, `NO_PTR`. Sieve scripts, which see headers, then behave as with Postmark mail. One `X-Spam-Tests` copy, so `author_authenticated`'s "every copy must say so" holds.

`both` mode, honestly stated: the DMARC rejection and greylisting exist only on the SMTP path. Mail arriving through the Postmark MX (priority 20 backup, or any sender that ignores priorities) takes the existing webhook path with Postmark's own spam score and headers. A spammer can target the backup MX deliberately. The owner accepted this (the plan); `doctor` states it in one line when a domain is in `both`.

## 8. Gate: greylist, DNSBL, rate state (`mx/gate.rs`)

- **Greylist**, in memory, per domain switch `greylist` (setting in `domain_mail`: add `greylist INTEGER NOT NULL DEFAULT 0` to the table above; off by default, since it delays first mail). Key `(client /24 or /64, sha256(mail from), rcpt)`. First sight: `451 4.7.1 greylisted, try again later`, delay 5 minutes (named constant), a retry between 5 minutes and 24 hours passes; passing a triplet whitelists the client network for 36 days (RFC 6647 practice). Bypass: authenticated-pass senders cannot be known at RCPT time (no headers yet), so bypass is by IP allow-list only (`P2J_MX_ALLOW` comma list of CIDRs) and by an earlier pass of the same network. Bounded: 100k entries, oldest evicted.
- **DNSBL**: at connect, `A`-query `<reversed ip>.<zone>` per configured zone with a 2-second budget (all in parallel, results cached by TTL, bounded cache), listed with answer in `127.0.0.0/8` only (return codes outside it, such as Spamhaus's `127.255.255.x` "query refused/over limit", are ignored, never counted as listings). Result feeds the score only (decision). IPv6 supported with nibble reversal.
- **Per-IP state**: counters for the abuse limits above.

## 9. Bounces: no DSN generator

Decided with the owner: DSN generation (F19, F20) is dropped from this change. Every failure is decided in-session (`4xx`/`5xx` before the final reply) and storage is synchronous, so no accepted message is ever bounced later and a generator would have no caller. Add it when an asynchronous post-accept path exists. Consequence: this server never emits backscatter.

## 10. SMTPUTF8 and IDNA (`mx/idn.rs`)

Advertised after TLS only. `MAIL FROM ... SMTPUTF8` is required for any UTF-8 local part or domain in the envelope (A11). Domains: `idna::domain_to_ascii` for routing and lookup (`xn--` form stored as the canonical domain; `domains.name` is already ASCII), local parts compared case-insensitively on their NFC-normalised form. `resolve_recipient` is called with the normalised address, so accounts must be created with the normalised local part; `store::create_account` normalises (NFC, lowercase) and rejects local parts with controls or `@`. Stored messages keep the raw headers; `mail-parser` decodes UTF-8 headers. The store index fields (`search_fields`) already hold arbitrary UTF-8. Downgrade to a non-SMTPUTF8 peer is not needed (we only receive).

Account email with UTF-8 local part also affects JMAP and the sign-in lookups; the normalisation function is called at the two entry points that take an email (`Store::account_by_email`, `resolve_recipient`), nowhere else.

## 11. TLS (`mx/tls.rs`)

`rustls::ServerConfig`: TLS 1.2 and 1.3, default cipher suites of the chosen provider (no custom list), no client certificates, session tickets on, ALPN none. The loader reads `P2J_MX_CERT`/`P2J_MX_KEY` (by default the files ServanaGo exports, section 21.4; this app never writes there and never obtains certificates itself), builds an `Arc<ServerConfig>` held in a `tokio::sync::watch`; a background task checks both files' mtime every 60 seconds and swaps the config on a good parse (a bad parse keeps the old config and logs, so a half-written renewal never takes the listener down). Certificate expiry within 14 days is a `doctor` warning and a `/ui` banner. The key file is `0640 servanago:certs` and the service user is in `certs`; `doctor` checks that the key is not world-readable and is readable by the service user. A ServanaGo that is down does not affect this listener: the last good certificate keeps serving (SN2).

## 12. Port 25 and systemd (`install.rs`, `upgrade.rs`)

The unit gets `AmbientCapabilities=CAP_NET_BIND_SERVICE` and `CapabilityBoundingSet=CAP_NET_BIND_SERVICE` only when `P2J_MX_LISTEN` names a port below 1024 (install `--mx-listen`), so the static `postmark2jmap` user stays unprivileged. `install` also adds that user to the `certs` group (created if missing, never an existing group modified beyond membership) so it can read ServanaGo's certificate export; `--dry-run` writes nothing, as for every install step. `upgrade` preserves the unit file's capability lines (never overwrites an existing file, per the install rules). `doctor` checks: listener bound, the capability present, ufw allows the port, cert valid for the hostname, mode of the key file, PTR/FCrDNS for each configured public IP, and states the `both`-mode caveat. The `install`/`doctor` test fixtures get a stand-in for these probes (`P2J_*` overrides, same pattern as `P2J_SYSTEMCTL`).

## 13. DNS management

### 13.1 Owner tag (`dnsmgr::Owner`)

```
const PREFIX: &str = "managed by postmark2jmap @ ";
struct Owner { tag: String }
impl Owner { fn new(host) -> Result<Owner, TagError> }   // ASCII, lowercased, punycode, tag.len() <= 100
enum Own { Ours, Legacy, Other(String), Servanago, Foreign }
impl Owner { fn classify(&self, comment: Option<&str>) -> Own }
```

`Own::Legacy` is exactly the old string `managed by postmark2jmap`. `Other(host)` is a comment starting with `PREFIX` but naming another host. `Foreign` is everything else (including no comment). Behaviour:

| State | Read | Update | Delete |
|---|---|---|---|
| Ours | yes | yes | only through explicit cleanup |
| Legacy | yes | adoption patch changes only the comment, content and TTL untouched | explicit cleanup, domain-scoped |
| Other(host) | reported as "owned by host" | never | never |
| Servanago (comment `managed by servanago`) | reported as "written by ServanaGo" | never | never |
| Foreign | reported as conflict | never (SPF/DMARC via proposals, below) | never |

`Owner::new` fails at start with "set a shorter P2J_HOSTNAME" if the tag exceeds 100 (decision: no truncation). A changed `P2J_HOSTNAME` shows as `Other(old)` records, which the take-over action re-tags.

`cloudflare::OWNER` (constant) is removed; every writer takes an `&Owner`. `Record::ours()` goes away in favour of `owner.classify(&r.comment)`. The mock in `cloudflare::tests` already stores comments; it gains `ttl`, `proxied` and per-name listing.

### 13.2 Record model

```
struct Desired { kind, name, content, priority: Option<u16>, proxied: bool, key: Key }
enum Key { Exact,            // same type + name + content + priority identifies it (MX, A, AAAA, CAA, TLSA)
           Name,             // one record per type+name (CNAME, MTA-STS CNAME, DKIM)
           Prefix(&'static str) } // one TXT per name with this starting token (v=spf1, v=DMARC1, v=STSv1, v=TLSRPTv1)
```

`compare()` selects the existing candidates by `(type, name)` then by `Key`:
- `Exact`: candidates with identical content and priority are `Ok`; otherwise `Missing`, and any foreign record with the same type+name is irrelevant (multi-valued sets coexist).
- `Name`: as today (`Ok`, `Changed` for ours, `Conflict` for foreign).
- `Prefix(p)`: the candidate is the TXT whose unquoted content starts with `p` (case-insensitive); other TXT records at that name are invisible. More than one candidate with the prefix (an RFC violation for SPF) is a `Conflict` ("two SPF records: remove one", never touched).

Cross-type: before planning, `existing()` lists every record at each wanted name once (one list call per name, no type filter). A wanted CNAME where any non-CNAME record exists, or a wanted non-CNAME where a CNAME exists, is a `Conflict` regardless of owner (a CNAME cannot coexist with anything, RFC 1034 §3.6.2). Wildcards are noted in the report as informational and are never treated as a conflict.

### 13.3 Desired sets

`dnsmgr::desired(domain, mode, settings, env) -> Vec<Desired>`; mail records for a domain `D`:

| Record | postmark | direct | both |
|---|---|---|---|
| MX at the inbound name | `inbound.postmarkapp.com` 10 | `<MX host>` 10 | `<MX host>` 10, `inbound.postmarkapp.com` 20 |
| Postmark DKIM TXT, Return-Path CNAME | yes | no | yes |
| SPF TXT at apex | include `spf.mtasv.net` (Postmark docs, `docs/external/postmark`) | no sender includes needed (inbound only) unless DSNs send, then the same include | same as postmark |
| DMARC TXT `_dmarc` | yes | yes | yes |
| `_mta-sts` TXT | no | yes | yes |
| `_smtp._tls` TXT | no | yes | yes |
| CAA (apex) | when `caa_manage` | same | same |

The mode change from `postmark` to `direct`: the old Postmark MX (ours) is "owned but no longer wanted". It is demoted to priority 90 immediately (a patch to our own record, avoids a split at equal priority) and listed for deletion in the cleanup (section 13.6); Postmark's `InboundDomain` setting stays as is, harmless. The wizard's MX step uses the existing "foreign MX is never overwritten" rule unchanged.

This table lists only records in the mail domain's zone that this app owns. Address and CNAME records for web hostnames are **not** in it: `autodiscover.<d>`, `exchange.<d>`, `mta-sts.<d>` and the mail host (`P2J_MX_HOSTNAME`) are served by ServanaGo sites, and ServanaGo writes their A/AAAA (section 21). `wizard::desired_records`' autodiscover/exchange CNAME loop and `autodiscover_target` are removed. A record of ours at one of those names (an older version's CNAME) is "owned but no longer wanted": the cleanup action removes it, then `resync_dns` lets ServanaGo write the A record (section 21.6).

### 13.4 SPF (`spf.rs`)

Our own small parser (term list; qualifiers; mechanisms `all ip4 ip6 a mx ptr exists include`; modifiers `redirect exp`), not `mail-auth`, because we must edit and count, not evaluate. Rules:

- Build: `v=spf1` plus our includes plus the existing mechanisms plus the all-term (`~all` or `-all`, one only, last).
- Merge into a foreign record: keep every existing term except a trailing `all` (re-added from settings only if the existing one is weaker or absent; an existing `-all` is never loosened to `~all`), add our `include`s if absent.
- Lookup count: terms `include a mx ptr exists redirect` count 1 each; includes are resolved through the `Dns` trait recursively (depth 10, total terms 10) to count the real total. A merge whose count would exceed 10 is refused with the count and the offending includes shown. A string over 255 characters is split into multiple quoted strings (Cloudflare accepts this form).
- `ptr` is flagged as deprecated and never added.

### 13.5 DMARC, MTA-STS, TLS-RPT, CAA, TLSA

- **DMARC**: `v=DMARC1; p=<policy>; pct=<n>; [sp=<..>;] rua=mailto:dmarc@<domain>` with `pct` omitted at 100 and `fo` omitted. A raised policy never auto-lowers. An existing foreign DMARC goes through a proposal. Report mailbox `dmarc@<domain>` is local so no external authorization record is needed. `mail-auth`'s `authorized_report_addresses` is used by `doctor` only if someone points `rua` elsewhere.
- **MTA-STS**: policy text
  ```
  version: STSv1
  mode: <testing|enforce>
  mx: <P2J_MX_HOSTNAME>
  mx: inbound.postmarkapp.com      (only in both mode)
  max_age: <n>
  ```
  `id` is the first 16 hex of `sha256(policy)`, so it changes exactly when the policy does (DA7). `enforce` is never allowed in `both` mode (owner decision: Postmark's backup MX TLS is unverified); the setting is rejected by the store function and the UI. A `both` domain stays in `testing` or `none`; `doctor` still probes what Postmark's MX presents, as information. Served by `mtasts::router`: `GET /.well-known/mta-sts.txt`, selected by the `Host` header `mta-sts.<domain>` for a domain with mode `direct`/`both` and `mtasts_mode != none`, `text/plain`, `Cache-Control: max-age=3600`; every other host or path 404. Router merged only when `P2J_MX_LISTEN` is set. The `mta-sts.<domain>` hostname is part of the domain's ServanaGo site (section 21.3), created and certified by ServanaGo with no manual proxy work; `doctor` fetches `https://mta-sts.<domain>/.well-known/mta-sts.txt` and reports a failure.
- **TLS-RPT**: `v=TLSRPTv1; rua=mailto:tlsrpt@<domain>`.
- **CAA**: when no CAA record exists at the apex, write one `0 issue "<issuer>"` per `P2J_CAA_ISSUERS` entry; if any CAA exists that is not ours, do nothing and `doctor` warns when none authorizes the configured issuer. Changing `P2J_CAA_ISSUERS` patches our own records. `iodef` not written.
- **TLSA**: report-only. `doctor` checks zone DNSSEC (Cloudflare zone `DNSSEC` status endpoint) and compares any `_25._tcp.<mx host>` TLSA with the served certificate's SPKI SHA-256; it warns about renewal impact. The wizard writes none.

### 13.6 Wizard integration, proposals, cleanup, take-over

New steps in `wizard::run`, after the existing ones and in this order, each idempotent and stopping at its first unfinishable condition as today: `mail_dns` (the sets above, replacing `step_dns`'s hard-wired list), `web` (ServanaGo sites for the domain's hostnames and, once per server, the mail host site; section 21), `reports` (the two aliases, created only when `report_account` is set). `web` runs before `mail_dns` is considered finished for MTA-STS, because the policy host must exist; it never blocks MX/SPF/DKIM steps (they are independent).

`StepReport` gains `#[serde(default)] decision: bool`. A step needing the owner's answer returns `Out::Stop(Status::Blocked, text)` with `decision: true`; old binaries read it as an ordinary blocked step. A foreign SPF/DMARC creates a `dns_proposals` row (kind, name, record id, `record_hash` = sha256 of the current content, proposed content) in the same step.

`/ui/domains/{id}/dns` (superadmin writes, domain admin reads, `ui::gated`): table of wanted records with state (ok, missing, changed, conflict, owned by other host, legacy, extra owned) plus open proposals. Actions, all POST with CSRF, same-origin, escaped output:
- **Adopt** (proposal): re-reads the record by id; if `sha256(content) != record_hash` marks the proposal `stale`, regenerates it, and changes nothing (DA3). Otherwise PATCHes content and comment, marks `adopted`, writes `audit` and `mail_events`.
- **Edit then Adopt**: the owner edits the proposed text; it is validated by the SPF/DMARC grammar and lookup counts before any write; same re-read check.
- **Skip**: state `skipped` remembered by (domain, name, hash of the proposed value); the step then reports Skipped-as-info and `doctor` warns instead of problem.
- **Take over**: lists every record in this domain's wanted names tagged `Other(old)` (and Legacy), names the old host, one confirmation re-tags all (PATCH comment only), audited. It is shown only when classification found `Other(host)` records on names this domain wants (by the topology decision, one server owns a domain, so these are stale, not another live owner).
- **Clean up**: lists owned records no longer wanted (after a mode change, or the set at domain removal) and owned ServanaGo sites no longer wanted (feature switched off, domain removed), count named in the confirm, one Cloudflare batch of record deletes then `delete_site` calls (without `delete_dns`, because ServanaGo removes its own rows). `Own::Ours` and `Own::Legacy` for this domain's names only. The host-level mail host site, SPF, DMARC and CAA are excluded unless the owner chose "remove domain" and ticked them individually. Records and sites owned by ServanaGo (`Own::Servanago`) are never listed. A test asserts that no delete id belongs to a record with another comment (DA10).

`Batch.deletes` finally carries ids; `Cloudflare::apply` already runs deletes first.

### 13.7 Reading the truth (`doctor`, `/ui`)

The `Dns` trait (`src/dns.rs`): `txt`, `mx`, `a`, `aaaa`, `ptr`, `exists`, each async, with the production implementation delegating to a shared `MessageAuthenticator` (`new_system_conf`, bounded cache) and a test mock holding maps. `doctor` verifies served DNS (not the Cloudflare API): MX, A/AAAA, SPF lookup count and `all` term, DMARC, MTA-STS record and HTTPS policy, TLS-RPT, CAA, TLSA (report-only), PTR (forward-confirmed, `verify_iprev` semantics) for each public IP. `--offline` skips them as today.

## 14. Reports (`reports.rs`)

- **Routing**: `ingest::deliver` calls `reports::tap(store, domain, rcpt, raw)` after a successful store when `rcpt` equals the domain's `dmarc@` or `tlsrpt@` alias. `tap` runs in `spawn_blocking`, is best effort, and never fails delivery (D25).
- **Parsing**: attachments via `mail-parser`; accepted content types: `application/gzip`, `application/zip`, `application/x-gzip`, `text/xml`, `application/json`, `application/tlsrpt+gzip`, `application/tlsrpt+json`. Decompression through a reader wrapped in `take(MAX_UNPACKED = 16 MiB)` and a compressed ceiling of 4 MiB; if the unpacked reader hits its cap the report is skipped (zip bomb guard, never reads past it). zip: first entry only, entry count one. XML via `quick-xml` event reader with entity expansion disabled; fields read: `report_metadata/{org_name,report_id,date_range}`, per `record`: `source_ip`, `count`, `policy_evaluated/{disposition,dkim,spf}`, `identifiers/header_from`. JSON TLS-RPT: `organization-name`, `report-id`, `date-range`, per policy `policy.policy-type`, `policy-domain`, `summary.total-successful-session-count`, `total-failure-session-count`.
- **Validation**: the report's `policy_domain`/`header_from` must be the domain the alias belongs to; a report for another domain is ignored (a leaked alias cannot write into another domain's stats). Duplicate `(domain, org, report_id)` is ignored by the UNIQUE index.
- **Sender check**: none required; a forged report only adds forged rows to the stats of the recipient domain, and the UI labels the figures as reported, not verified.
- **Display**: `/ui/stats` panels per domain (existing `events::Scope`): DMARC pass/fail by source and disposition (last 30 days), top failing sources, TLS-RPT successes and failures by policy type, last report date. Superadmin sees all, domain admin their own, others 404.

## 15. Events and statistics

`events::mail` kinds added: `mx_ok`, `mx_reject` (detail: reason such as `no such recipient`, `dmarc reject`, `relay denied`, `greylisted`, `oversize`, `bad sequence`), `mx_tempfail`. `signin_unknown`-style counters are not needed (no sign-in on this listener). `mx_stats` holds per-day counts for `/ui/stats`; client IPs go through the existing `events` path only for rejects, 30-day pruning as today.

## 16. Process wiring (`main.rs`)

At `serve`: parse the MX env (all or nothing); build `Owner`; build the TLS config and the `MessageAuthenticator`; spawn `mx::run`; merge `mtasts::router` into the HTTP app only when `P2J_MX_LISTEN` is set (otherwise `/.well-known/mta-sts.txt` answers 404 like any unknown path); `Integrations` gains `owner: Owner`, `mx_host`, `public_ip`, `public_ip6`, `caa_issuers`, `servanago: Option<servanago::Client>` (built from `P2J_SERVANAGO_URL` and the vault token; absent when no token is set, which leaves the `web` step Blocked with "enter the ServanaGo token on /ui/integrations"). CLI: `postmark2jmap domain-mode <domain> <postmark|direct|both>` and `postmark2jmap domain-mail <domain> <key> <value>` (dmarc_policy, mtasts_mode, report account, greylist) for scripting; the UI uses the same store functions.

## 17. Security review notes

- Trust boundary: inbound mail on this port is fully untrusted; the only trusted stamps are those the verdict step writes after stripping lookalikes. The Postmark path remains trusted by its Basic-auth hook secret, as before.
- Header-injection: envelope values are checked (no CR, LF, NUL) before they reach any header or log.
- DNS: all lookups have a 5-second budget and a bounded cache; DNSBL and SPF evaluation never recurse past 10 lookups (SPF cap by `mail-auth`, our counter by section 13.4); a client cannot make the server issue unbounded queries (one SPF, one DKIM per signature up to 5 signatures, one DMARC, up to N DNSBL zones per connection).
- Resource: bounded lines, headers, recipients, data size; the verdict step runs after receipt with the message in memory up to the SIZE cap (50 MiB default), so concurrent in-flight data is bounded by `MAX_CONNS * max_message` budget: `DATA_BUDGET_KIB` pattern from submission is reused so the total in-flight data is capped, not only per message.
- SMTP smuggling (end-of-data sequence confusion, 2023): only the strict `<CRLF>.<CRLF>` terminator is accepted; a bare-LF dot line is treated as data, bare `\n` line endings are rejected (`501 5.5.2`), which closes the smuggling class.
- Report parsing is the one place we decompress attacker-supplied data: bounded as in section 14.
- Secrets: the TLS key is read once into rustls and never logged; owner tags and DNS comments contain only the hostname.

## 18. Tests (all in the existing `#[cfg(test)]` style, tempdir stores, `tokio::io::duplex`)

Named guard tests, each with a mutation check recorded as `// MUTATION` until reverted:

- Session: no relay for non-local domain; `postmark` domain refuses; unknown recipient `550 5.1.1`; oversize `552` without buffering; trickle hits `data_total`; STARTTLS resets state and rejects pipelined commands; AUTH refused; bare-LF rejected; null path rules; recipient and message limits; error budget tarpit and ban; 451 on partial delivery then a retry stores only the missing target.
- Verdicts (with `mail-auth` `test` feature mock records): SPF pass/fail/softfail; DKIM pass with RSA and Ed25519; DMARC reject, quarantine (junk tier), none; DNS temp failure `451`; forged `X-Spam-Tests`, `Authentication-Results`, `Received-SPF` stripped; iMIP acts only when `authentic`; both-mode caveat documented in a test name.
- Dedupe: same Message-ID over webhook then SMTP stores once; absent Message-ID on SMTP retry stores once; the old Postmark key still dedupes after the upgrade.
- Gate: greylist triplet flow and eviction; DNSBL reply filtering (`127.255.255.x` ignored); `P2J_MX_ALLOW` bypass.
- MTA-STS: `enforce` rejected for a `both` domain (store and UI).
- UTF-8: SMTPUTF8 required for UTF-8 envelope; normalisation to routing key.
- TLS: loader rejects mismatch, hot reload keeps the old config on a bad parse.
- DNS: classify (Ours/Legacy/Other/Foreign); legacy adoption leaves content and TTL; foreign host untouched and named; hostname over 100 refused; `Key::Prefix` ignores a verification TXT; cross-type CNAME clash; SPF build, merge, never loosen `-all`, lookup ceiling, 255-character split; DMARC proposal compare-and-set (stale case); MTA-STS id changes only with policy; mode change demotes and then cleans; cleanup deletes only owned records of the domain (negative test for another host's and foreign records); host records survive a domain cleanup; schema additive test extended; `Status` rollback compatibility (old struct deserialises a new `StepReport`).
- Reports: DMARC gzip and zip, TLS-RPT gzip JSON, bomb skipped, wrong domain ignored, duplicate ignored, delivery unaffected by a parse failure; stats scoping (superadmin, domain admin, other 404).
- Doctor: fixtures for port, capability, cert, PTR, MTA-STS fetch, certificate directory permissions, ServanaGo version and reachability.
- ServanaGo (mock MCP server, no real ServanaGo): JSON and SSE response framing; `tools/call` error mapping (Auth, Unreachable, Rejected, Timeout); site create when absent, no call when fields match (idempotent rerun makes zero writes); notes marker found after a crash with no local state; foreign and other-host marked sites reported and untouched; hostname already used by a foreign site; cleanup deletes only marker-owned sites and omits `delete_dns`; `Own::Servanago` records never written or deleted; old own CNAME at an autodiscover name blocks, cleanup then `resync_dns`; version below minimum blocks the `web` step; full token refused without `P2J_SERVANAGO_ALLOW_FULL_TOKEN`; ServanaGo down gives Waiting, never Failed; token never appears in logs, audit rows or error text.
- TLS reload from the export directory: renewed files picked up within 60 seconds; half-written or mismatched pair keeps the old config.

Everything runs offline: DNS mocks (`mail-auth` test feature, `Dns` mock), the Cloudflare mock, no real network.

## 19. Deviations from the requirements

1. **DMARC `p=quarantine` goes to Junk, not the Quarantine mailbox.** In this store Quarantine is the `discard` tier (purged after N days). DMARC quarantine means "treat as suspicious", which is Junk. The score floor uses the domain's `junk` threshold; if a domain has no tiers configured the policy only shows in `Authentication-Results`. Say if you want the Quarantine mailbox instead.
2. **DSN generation (F19, F20) is dropped** by owner decision (section 9): no post-accept failure path exists.
3. **Content-hash dedupe works only within the SMTP path** (finding 3); A7 holds for mail with a Message-ID.
4. **MTA-STS `enforce` is never allowed in `both` mode** (owner decision).
5. **Greylist bypass is by IP/prior pass only**, not by "authenticated sender", which cannot be known at RCPT time.
6. **The mail host is a host-level ServanaGo site, excluded from per-domain cleanup**, which the requirements do not distinguish (it replaces the earlier host-level A/AAAA records).
7. **No MCP DNS tools are used.** `REQUIREMENTS-servanago.md` allows either; DNS state is read and written through our own Cloudflare client (it already sees comments and ids, and the scoped token has no zone access).
8. **Cross-repo dependency**: the `web` and TLS features cannot work until ServanaGo C1 (certificate export), C2 (scoped token), C3 (read timeout) and C6 (version field) exist. Until then the `web` step stays Blocked with a precise message, and the rest of this design (listener, verdicts, DNS, reports) works with a manually provided certificate (`P2J_MX_CERT`/`P2J_MX_KEY` pointing anywhere) and hand-made proxy sites.

## 20. Unverified assumptions to check while building

- `mail-auth` 0.16 feature names and the `test` feature's mock API (docs.rs confirmed the method names and feature list, not the mock signatures).
- `rustls` provider alignment with `reqwest 0.13` (avoid linking two providers).
- Cloudflare DNSSEC status endpoint path and the list-by-name endpoint accepting no type filter (the `cloudflare` docs under `docs/external/cloudflare` show the list method; confirm there).
- `rsa` crate advisory scope under verify-only use (`cargo audit`).
- ServanaGo MCP wire details: stateless `tools/call` without a prior `initialize`, SSE or JSON response, structured versus text tool results, and the exact field names of `create_site`/`update_site`/`get_site`/`list_sites` (read from `docs/mcp.md`; confirm against `internal/web/mcp.go` and the C-items once written).
- Confirmed in `../Servanago/internal/web/mcp.go`: stateless Streamable HTTP; `siteView` returns `notes` (the marker works); a loopback peer without `X-Forwarded-For` reaches `/mcp` without `SERVANAGO_MCP_PUBLIC`; a wrong token answers 401 and spends one of five attempts per 15 minutes per IP, so the client never retries after `Auth` (a retry loop would lock itself out). Still to confirm: `extra_routes` empty is accepted with a read timeout, and SSE versus JSON framing of the SDK's POST responses.

## 21. ServanaGo integration (`servanago.rs`, `web_sites.rs`)

### 21.1 Client

`servanago::Client { http: reqwest::Client, url, token }`, built from `P2J_SERVANAGO_URL` (validated loopback or private, redirects disabled, 30-second timeout, 1 MiB response cap) and the vault entry `servanago_token`. One method, `call(tool, args) -> Result<Value, SgError>`:

- Request: `POST <url>`, `Authorization: Bearer <token>`, `Content-Type: application/json`, `Accept: application/json, text/event-stream`, body `{"jsonrpc":"2.0","id":<n>,"method":"tools/call","params":{"name":<tool>,"arguments":<args>}}`.
- Response: either `application/json` (one JSON-RPC message) or `text/event-stream` (read the first `data:` frame whose `id` matches; ignore comments and pings). The Go SDK in stateless mode needs no `initialize`; if the server answers that it is required, the client sends `initialize` plus `notifications/initialized` once and retries (kept as a fallback, covered by the mock).
- Result: JSON-RPC `error` or `result.isError == true` gives `Rejected(first text content)`; otherwise `structuredContent` when present, else `content[0].text` parsed as JSON.
- Errors: `Auth` (401), `Unavailable` (404 = MCP off or not served here; connect refused; timeout; 5xx), `RateLimited(secs)` (429), `Rejected(msg)`. Messages never carry the token. Results are treated as data; only expected fields are read, unknown fields ignored (`serde(default)`).

Typed wrappers: `version()`, `list_sites()`, `get_site(id)`, `create_site(&Spec)`, `update_site(id, &Patch)`, `delete_site(id, delete_dns)`, `resync_dns(id)`. The site model holds only: `id`, `hostnames`, `kind`, `upstream_host`, `upstream_port`, `scheme`, `enabled`, `notes`, `record_ip`, `record_ip6`, `cert_export` (C1), and the per-hostname DNS rows (`hostname`, `family`, `state`, `error`) that `get_site` already returns. Field names follow `docs/mcp.md`; the cross-repo items below fix the names of the new ones.

`pub(crate) mod tests` holds a mock MCP server (axum, like `cloudflare::tests`) that speaks both framings, holds sites in memory, enforces hostname uniqueness, honours the marker scope for a "scoped" token and can be told to be down or slow.

### 21.2 Ownership marker

The site `notes` start with two lines:

```
managed by postmark2jmap @ <host>
role: domain <d> | role: mailhost
```

Classification mirrors DNS: `Ours` (marker with our host), `Other(host)`, `Foreign` (no marker). The scoped ServanaGo token (C2) can only see and change sites whose notes start with the prefix `managed by postmark2jmap @ `; the role line lets the app find "its" site for a domain with no local state (SN1) and never relies on a stored site id. A hand-made site (for example the existing `mail.tafoya.id` site with manual `extra_routes`) has no marker and is out of the scoped token's reach: adoption is the owner pasting the two marker lines into that site's notes in ServanaGo once, after which the app takes over and sets `extra_routes` empty. `/ui` shows the exact text to paste.

### 21.3 Desired sites

Per mail domain `D` (one site):
- Hostnames: `autodiscover.D` and `exchange.D` when Exchange is on; `mta-sts.D` when the domain's mode is `direct` or `both` and `mtasts_mode != none`. Empty set means no site (an owned existing one goes to cleanup).
- `kind proxy`, `scheme http`, upstream `127.0.0.1:<port of P2J_LISTEN>`, `extra_routes` empty (every path reaches this app, which routes on `Host`), `record_ip`/`record_ip6` from `P2J_PUBLIC_IP`/`P2J_PUBLIC_IP6`, enabled, no timeout setting (ServanaGo renders none, so MAPI, EWS streaming, ActiveSync Ping and NotificationWait long polls pass; pinned by a ServanaGo test). ServanaGo's protection layers stay at its defaults; `doctor` warns if `get_site` reports a WAF in block mode on these sites (binary Exchange bodies produce false positives).

Once per server (`role: mailhost`): hostnames `P2J_MX_HOSTNAME` and the host of `P2J_PUBLIC_URL` (one site when they are equal), same upstream, all paths, `cert_export` on for the MX hostname. It must not use ServanaGo's own panel host; ServanaGo rejects that and the message is shown as is.

### 21.4 Certificate export (contract with C1)

ServanaGo writes `/var/lib/servanago-certs/<host>.crt` (full chain) and `<host>.key` for every site hostname with `cert_export` on, atomically, on first issue and on each renewal, directory `0750`, files `0640 servanago:certs`. This app's listener reads them (section 11); it only toggles `cert_export` via `update_site`, never copies key material over MCP (tool results carry no secrets, which ServanaGo guarantees). `doctor` checks the directory exists, the pair parses, the certificate covers `P2J_MX_HOSTNAME`, expiry, and whether the issuer is a public CA (ServanaGo's internal CA yields a warning).

### 21.5 The `web` wizard step

1. No client (no token): `Blocked` "enter the ServanaGo token on /ui/integrations".
2. `version()` below the minimum (C6) or MCP unavailable: `Waiting` (unavailable) or `Blocked` (too old) with the required version.
3. Desired sites from 21.3; existing from `list_sites` filtered by marker and `role`.
4. Per desired site: absent gives `create_site`; present gives `update_site` with only the differing fields; equal gives no call (zero writes on rerun, SA2). A `Rejected` "hostname in use" on create is `Blocked` naming the hostname, showing the foreign site when visible, and the paste-marker text if it is an unmarked hand-made site (21.2).
5. After a write: `get_site` and read the DNS rows; every row synced gives `Done`; pending gives `Waiting`; an error row (for example a clashing CNAME) is shown verbatim and `Blocked`.
6. Removing a feature or a domain never deletes by itself: the owned site appears in the cleanup list (13.6).

A wizard retry (`retry_waiting`, five minutes) repeats the step; every call is idempotent.

### 21.6 Migrating the previous CNAMEs

Older versions wrote `autodiscover.<d>` and `exchange.<d>` CNAMEs with the owner comment. They are `Ours` but no longer wanted, so the DNS cleanup lists them (13.6); after the owner confirms, the `web` step calls `resync_dns` for the domain's site so ServanaGo writes the A/AAAA. This app never calls ServanaGo's `take_dns` (it overwrites foreign records).

### 21.7 Security

- The vault holds the token; the full (unscoped) token is refused unless `P2J_SERVANAGO_ALLOW_FULL_TOKEN=on`, and `doctor` flags either state; scope is learned from the version/read tool (C6 returns `{version, scope}`).
- The URL check rejects public addresses and non-http(s); the request carries no cookies; redirects are disabled so the token cannot be forwarded.
- Every write (tool, site id, hostnames) goes to the existing `audit` table and `events`; arguments are never logged beyond hostnames.
- A compromised ServanaGo could point our hostnames elsewhere: this app trusts its certificate export only as far as the certificate covers `P2J_MX_HOSTNAME`, and mail delivery does not depend on any ServanaGo response.

### 21.8 `/ui/integrations` and doctor

A ServanaGo row beside Postmark and Cloudflare: token entry (write-only), a test button (calls `version()`, shows version and scope), and the status of the last `web` run. `doctor` adds: endpoint reachable and loopback, token accepted, version and scope, mail host site present and routes proving (a request to `https://<mail host>/healthz` answers `ok`), `autodiscover.<d>`/`mta-sts.<d>` serve our app (a probe with the right `Host`), certificate export, WAF warning.

### 21.9 What this design requires from ServanaGo (cross-repo, separate plan in `../Servanago`)

| Item | Needed by this design |
|---|---|
| C1 certificate export | `cert_export` on `create_site`/`update_site`/`get_site`; files as 21.4; atomic; on renewal; opt-in per hostname |
| C2 scoped token | second token type, restricted to sites whose notes start with `managed by postmark2jmap @ `; tools: `list_sites`, `get_site`, `create_site`, `update_site`, `delete_site`, `resync_dns`, version read; nothing else; distinct audit actor |
| C3 read timeout | dropped: ServanaGo sets no proxy timeouts, so 15-minute long polls already pass; pinned by a ServanaGo test. The `read_timeout` field and the `read_timeout` mentions above are not needed. |
| C4 retire mail | remove the mail bridge, its tables (a new migration), tools and docs |
| C6 version | a read tool returning `{version, scope}` usable with the scoped token |

Until C1 to C3 and C6 exist, deviation 8 applies.
