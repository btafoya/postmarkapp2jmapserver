# postmark2jmap — Architecture Design

Status: draft for approval (2026-11-11). Inputs: `REQUIREMENTS.md`, `docs/`. No implementation code here; interface sketches only.

## 1. Key decisions (ADRs)

| # | Decision | Why | Ceiling / revisit |
|---|---|---|---|
| D1 | One crate, one binary, modules by layer (`store`, `mail`, `jmap`, `auth`, `integrations`, `web`) | Single-binary goal; fewest moving parts | Split `store` into its own crate if build times hurt (dependency compile times) |
| D2 | tokio + axum 0.8 (HTTP/1.1, plain, behind Caddy), reqwest (rustls) for Postmark/Cloudflare, askama templates + htmx | Mainstream, small, no JS build | n/a |
| D3 | SQLite (`rusqlite`, bundled, WAL, `synchronous=FULL`) is the only database; message and file bodies are content-addressed files in `blobs/` beside it, written and fsynced before the row that names them | One embedded file, real transactions, SQL for the JMAP query surface, no C++ toolchain needed | One writer at a time (fine at webhook rates); add a read pool, or move to Postgres, if write contention shows up |
| D4 | JMAP state = per-account, per-type monotonic changelog sequence | Direct fit for `/changes`, `/queryChanges`, push | Changelog trimmed after retention window → `cannotCalculateChanges` |
| D5 | Full-text and header sort/filter use SQL indexes and SQLite FTS5 (no hand-built inverted index) | Removes the largest custom component; same file, same backup | Revisit if p95 >200 ms at 1M messages/account (N6) |
| D6 | Sieve via `sieve-rs` (AGPL-3.0-only); the project is therefore **AGPL-3.0** | You required the crate; no permissive equivalent in the list | Alternatives: buy Stalwart's commercial licence, or write an interpreter (large) |
| D7 | Secrets (Account token, Cloudflare token, VAPID key, TOTP seeds) encrypted with XChaCha20-Poly1305; data key from a root-only key file or systemd credential, never in SQLite | Matches Secrets decision | Key rotation command later |
| D8 | Outbound is a durable queue in SQLite drained by a worker; `EmailSubmission` is the queue record | Postmark failures/429 need retry; survives restart | n/a |
| D9 | Delivery recipient = `OriginalRecipient`, not To/Cc | Postmark's JSON omits Bcc in most cases (`user-guide_inbound_parse-an-email`) | **Spike**: confirm whether a message to N local recipients arrives as N POSTs or one (affects F3/F5) |

## 2. System context

```mermaid
flowchart LR
  subgraph Internet
    PM[Postmark inbound]:::ext
    CF[Cloudflare DNS API]:::ext
    PMAPI[Postmark Account + Server API]:::ext
    BW[Bulwark / MailCraft / JMAP clients]
    OP[Operator browser]
  end
  CD[Caddy: TLS, proxy]
  subgraph BIN[postmark2jmap single binary]
    WEB[web: UI + OIDC + webhooks + JMAP HTTP]
    CORE[mail core: ingest, submission, sieve, spam, search]
    INT[integrations: postmark, cloudflare]
    STORE[(SQLite + blob files)]
  end
  PM -->|POST inbound/events| CD
  BW --> CD
  OP --> CD
  CD --> WEB
  WEB --> CORE --> STORE
  INT --> STORE
  CORE --> INT
  INT --> PMAPI
  INT --> CF
  classDef ext fill:#eee,stroke:#999;
```

## 3. Module layout (inside the one crate)

```
src/
  main.rs            config load, systemd notify, runtime, graceful shutdown
  config.rs          TOML + env; public_base_url, listen addr, key file, trusted proxy
  store/             SQLite open + schema, Txn (counters, changelog), blob files, backup
  model/             Account, Domain, Alias, Mailbox, Email, Thread, Identity, Submission, Sieve, ...
  mail/
    ingest.rs        webhook payload -> message -> spam -> sieve -> deliver (see §6)
    spam.rs          score parse + per-domain thresholds + quarantine
    sieve_host.rs    sieve-rs host: runs scripts, collects actions
    threading.rs     Message-ID/References/subject threading
    submit.rs        EmailSubmission -> mail-builder -> outbound queue
    search.rs        tokenizer, postings, query planner
  jmap/
    session.rs  core.rs (get/set/changes/query/copy generic)  methods/{mailbox,email,thread,identity,submission,vacation,sieve,blob,mdn,contacts,calendars,files,sharing,x_selfservice}
    push.rs (EventSource, WebPush)  blob_http.rs (upload/download)  cors.rs
  auth/
    password.rs (argon2)  oidc.rs (provider)  webauthn.rs  totp.rs  sessions.rs  app_passwords.rs  rbac.rs
  integrations/
    postmark/ {account.rs server.rs webhooks.rs send.rs errors.rs}
    cloudflare/ {zones.rs records.rs batch.rs}
    wizard.rs        domain lifecycle state machine
    reconcile.rs     desired vs actual (DNS, Postmark, webhooks)
  web/               axum routes, askama templates, htmx fragments, embedded assets (Bootstrap 5.3, htmx)
```

Dependencies added beyond your list (justified): `tokio`, `axum`, `reqwest`, `askama`, `serde`/`serde_json`, `postcard` (compact record encoding), `argon2`, `webauthn-rs` (MPL-2.0), `totp-rs`, `web-push`, `chacha20poly1305`, `sha2`, `rust-embed`, `tracing`, `metrics`. All permissive except MPL-2.0 (file-level copyleft; fine within AGPL project).

## 4. Storage design (SQLite)

One SQLite database (`db.sqlite`, WAL mode, `synchronous=FULL`) plus content-addressed blob files under `blobs/`. The authoritative schema is `SCHEMA` in `src/store.rs`. IDs are per-account `u64` counters; JMAP ids are a type letter plus hex of the counter (`e`, `m`, `t`, `b`).

| Table | Key | Holds |
|---|---|---|
| `counters` | (account, kind) | next id per account and object type |
| `accounts` | id; unique email | account, domain, password hash, roles, quota, 2FA state |
| `tokens` | hash | opaque access/refresh/app-password tokens (hashed) |
| `domains` | id; unique name | Cloudflare zone, Postmark server, inbound hash, stream, thresholds, limits, wizard state |
| `addr` | (domain, local part) | routing target: account(s), alias, or catch-all |
| `mailboxes` | (account, id) | name, parent, role, sort order, rights |
| `emails` | (account, id) | blob id, thread id, received_at, size, subject, address lists, preview, attachment flag, spam score |
| `email_mailboxes` | (account, mailbox, received_at desc, email) | hot path: `Email/query inMailbox sort receivedAt` is one index range scan |
| `email_keywords` | (account, email, keyword) | `$seen`, `$flagged`, and so on |
| `msgids` | (account, message-id hash) | threading |
| `fts` (FTS5) | rowid = email | subject, from, to, body text for `Email/query` text filters and `SearchSnippet` |
| `changes` | (account, type, seq) | JMAP changelog; `state` = latest seq (D4) |
| `submissions` | (account, id) | outbound queue: status, attempts, next try, Postmark message id (D8) |
| `dedupe` | hash(MessageID, recipient) | inbound idempotency (F3); pruned after 14 days |
| `sieve`, `vacation_log` | (account, script) / (account, sender) | scripts and auto-reply history |
| `contacts`, `calendars`, `file_nodes` | (account, id) | JSContact / JSCalendar / FileNode objects, each with its own changelog type (F17) |
| `push_subscriptions` | (account, id) | WebPush and EventSource subscriptions (F53) |
| `sessions` | id | web sessions, OAuth codes, refresh tokens |
| `audit` | (time, seq) | superadmin audit log |

- **Write path:** one connection behind a mutex. A mutation runs in one SQL transaction that writes data, indexes, the changelog entry and counters together, then publishes the new state to the push hub.
- **Blobs:** written to a temporary file, fsynced, renamed into place, and the directory fsynced, all before the transaction that references them. Orphans from failed commits are swept later.
- **Backup:** SQLite online backup (`VACUUM INTO`) plus a copy of `blobs/`.
- **Disk guard:** ingest checks free space and returns 5xx below a threshold, so Postmark retries instead of mail being lost.

## 5. JMAP design

- **Session** (`/jmap/session`, served directly; `/.well-known/jmap` redirects): capabilities `core`, `mail`, `submission`, `vacationresponse`, `blob`, `mdn`, `sieve`, plus contacts/calendars/files capabilities pinned from Bulwark's requests. URLs are all on the public base URL origin (F54). Limits: `maxSizeUpload` = per-domain configured limit; `maxSizeAttachmentsPerEmail` ≤ 10 MB (Postmark); `maxObjectsInGet/Set` sane defaults.
- **Generic method engine** (`jmap/core.rs`): a `trait DataType { get, set, changes, query, query_changes, copy }` implemented per type; objects parsed/patched with `jmap-tools` (JSON Pointer patch for `Foo/set update`). Back-references resolved in the request executor.
- **State**: each type has `changelog` per account; `state` string = latest seq; `/changes` reads the range; `/queryChanges` re-runs the query and diffs against client's `sinceQueryState` using the changelog (collapse threshold → `cannotCalculateChanges`).
- **Email/query planner**: filter AST → postings. Fast path: single `inMailbox` + sort `receivedAt` walks `idx_mailbox` with `position/limit/anchor`. Text filters intersect `fts` postings first, then verify. `Email/queryChanges` supported; `calculateTotal` uses count with a cap.
- **Email/set**: keywords and mailbox moves update indexes + changelog atomically; `destroy` decrements blob refs (deleted-item recovery = move to Trash + retention job, F25). **Email/import / Email/parse / Blob/copy** via `mail-parser`.
- **Sharing (F18/F24)**: ACL stored per Mailbox (`rights`); shared accounts exposed as additional `accounts` in the session with `isReadOnly` / `accountCapabilities` per the mail-sharing draft.
- **Push**: in-process `broadcast` hub keyed by account; `EventSource` streams `StateChange`; WebPush worker encrypts (RFC 8291) and signs (VAPID) and posts to the subscription endpoint, pruning on 404/410; spam excluded from `emailPush`-style notifications (F50).
- **x: methods**: `jmap/methods/x_selfservice.rs` holds only the methods Bulwark is observed to call (app passwords, API keys, password change, account settings). Discovered in the compatibility spike (§11).
- **HTTP details (F54)**: CORS layer on session/api/upload/download/eventsource, `Retry-After` exposed and sent on 429/503.

## 6. Core flows

### 6.1 Inbound

```mermaid
sequenceDiagram
  participant P as Postmark
  participant W as web /hooks/inbound
  participant I as mail::ingest
  participant S as store
  participant Z as sieve+spam
  P->>W: POST JSON (basic auth in URL)
  W->>W: verify auth, size cap, disk guard
  W->>I: payload
  I->>S: ingest_dedupe(MessageID, OriginalRecipient)?
  alt seen
    I-->>W: 200 (no-op)
  else new
    I->>I: resolve recipient (addr table): account(s) | catch-all | none
    alt none
      I-->>W: 403 (permanent; Postmark stops, Inbound Error)
    else resolved
      I->>I: raw = RawEmail; parse with mail-parser
      I->>Z: spam score from X-Spam-* vs domain thresholds
      Z-->>I: deliver | junk | quarantine
      I->>Z: run active Sieve (spamtest available)
      Z-->>I: actions (fileinto, flags, redirect, vacation, discard)
      I->>S: one transaction: blob file, email, indexes, fts, thread, changelog, dedupe
      I-->>W: 200
      I-)I: enqueue redirect/vacation submissions; notify push hub
    end
  end
```

Failure semantics: parse error or storage error → 5xx (Postmark retries ~10.4 h); permanent unknown recipient → 403. Webhook handler must finish well inside Postmark's timeout; sieve redirect/vacation sends are queued, never inline.

### 6.2 Outbound

```mermaid
sequenceDiagram
  participant C as JMAP client
  participant J as jmap EmailSubmission/set
  participant Q as submissions queue
  participant W as worker
  participant P as Postmark Server API
  C->>J: create submission (emailId, identityId)
  J->>J: check identity ownership / delegate rule, domain verified, limits (10 MB, 50 rcpt)
  J->>Q: record(status=pending), changelog
  W->>Q: pop due
  W->>W: build message (mail-builder), set Sender for delegates
  W->>P: POST /email (or /email/batch)
  alt 200
    W->>Q: status=sent, pm_message_id
  else 429/5xx
    W->>Q: attempts+1, next_try = backoff
  else 406/403/422
    W->>Q: status=failed + typed error
  end
  P-->>W: delivery/bounce/spam-complaint webhook (async)
  W->>Q: update deliveryStatus; bounce -> synthetic DSN email in sender's Inbox
```

### 6.3 Add-domain wizard (state machine in `domains.wizard_state`)

States, each idempotent and resumable: `select_zone → create_pm_server → set_inbound (hook URL, RawEmail, threshold) → add_pm_domain → check_existing_mx (stop on conflict) → write_dns (batch, tagged) → verify_dkim/returnpath (poll) → create_webhooks → ready`. Each transition stores the Postmark/Cloudflare ids first (so a retry finds existing objects instead of duplicating). Delete runs the reverse with explicit per-resource confirmation.

`reconcile.rs` runs on demand and on a timer: compares desired state (derived from `domains` + app-owned DNS records tagged by comment) with Cloudflare, Postmark server settings, and webhooks; reports drift; "fix" re-applies. DKIM re-check interval default 6 h.

## 7. Auth and security design

- **Roles**: superadmin, domain_admin(domain_id[]), user. Enforced in one `rbac::authorize(actor, action, resource)` used by web and JMAP.
- **Web sessions**: secure, HttpOnly, SameSite=Lax cookie; CSRF token in htmx headers; login rate limit per IP and account; 2FA step (TOTP or passkey) required for superadmin, optional others; recovery codes.
- **OIDC provider**: `/.well-known/openid-configuration`, `/oauth/authorize` (login + 2FA), `/oauth/token` (code+PKCE, refresh), `/oauth/jwks` (Ed25519 or RS256 key in `secrets`), `/oauth/revoke`, `/oauth/userinfo`. Access tokens are opaque (stored, revocable) or JWT; decision in implementation, opaque preferred (revocation is trivial with SQLite).
- **JMAP auth**: `Authorization: Bearer` (OIDC access token) or Basic with app password (non-superadmin only). Account resolved once per request; `x:` and Files obey the same checks.
- **Webhooks**: Postmark inbound and event endpoints require basic auth embedded in the configured URL; constant-time compare; separate secret per Postmark server; optional IP allowlist.
- **Secrets at rest**: D7. Audit log records credential changes, wizard actions, role changes.

## 8. Web UI

Server-rendered pages with htmx fragments (Bootstrap 5.3 + htmx embedded via `rust-embed`).

| Route | Role | Content |
|---|---|---|
| `/login`, `/2fa`, `/security` | all | password, TOTP, passkeys, recovery codes |
| `/domains`, `/domains/new`, `/domains/{d}` | super/domain admin | wizard progress (htmx polling), health tiles per integration |
| `/domains/{d}/dns` | | desired vs actual, fix |
| `/domains/{d}/postmark` | | server, stream, webhooks, bounces, suppressions, inbound errors + retry |
| `/domains/{d}/accounts`, `/aliases` | | CRUD, quota, enable/disable, catch-all |
| `/domains/{d}/spam` | | thresholds, quarantine retention |
| `/me/sieve`, `/domains/{d}/sieve` | user / admin | editor, validate, activate |
| `/admin/credentials`, `/admin/audit`, `/admin/status`, `/admin/gdpr` | super | tokens, audit log, system, data removal |

## 9. Deployment

- systemd: `Type=notify`, `User=postmark2jmap`, `StateDirectory=postmark2jmap`, `LoadCredential=datakey`, hardening (`NoNewPrivileges`, `ProtectSystem=strict`, `PrivateTmp`, `MemoryDenyWriteExecute`), `ExecStop` flushes WAL.
- Config (TOML): `listen = "127.0.0.1:8080"`, `public_base_url`, `data_dir`, `trusted_proxy = ["127.0.0.1"]`, limits, log level.
- Caddyfile:
  ```
  mail.example.com {
    encode zstd gzip
    reverse_proxy 127.0.0.1:8080 {
      flush_interval -1        # EventSource / streaming
    }
  }
  ```
- Build: `rusqlite` with the bundled SQLite C source (a `cc` compile of about a minute, no clang); glibc dynamic link documented, musl optional.

## 10. Staging (maps to requirements §8)

1. **Core + mail + Postmark in/out**: store, ids, changelog, JMAP core + Mailbox/Email/Thread/Identity/EmailSubmission, ingest, outbound queue, webhooks (A1, A2, A5).
2. **Auth + Bulwark mail**: password/Basic, OIDC provider, session/CORS, Bulwark mail tab (A4 partial) and MailCraft smoke.
3. **Web UI + automation**: wizard, Cloudflare, reconcile, accounts/aliases, spam settings (A7).
4. **Sieve, MDN, push, search polish**: Sieve host and JMAP Sieve, vacation, WebPush, FTS tuning (A3).
5. **Sharing/delegation**: ACLs, send-as/Sender (A6).
6. **Contacts, Calendars (iMIP), Files**, then `x:` methods as Bulwark requires.

Cut line: stages 1–3 are the first usable release; 4–5 next; 6 is the largest unknown and ships last.

## 11. Spikes (do before committing the design)

1. **Postmark multi-recipient delivery**: one POST or N for a message to N local addresses; effect on D9, F3, F5.
2. **Bulwark compatibility pass**: run the pinned Bulwark against a stub JMAP endpoint; log every method and capability it requests; fix the `x:` method list and required capabilities.
3. **SQLite at scale**: load 1M small messages + 50 GB of blob files; measure webhook ack latency during WAL checkpoints, `Email/query` p95, FTS postings size; decides D3/D5 ceilings.
4. **`sieve-rs` host API**: confirm current crate version (1.0.x vs the archived 0.7.3 repo), required extensions (vacation, spamtest, include, editheader, ManageSieve not needed), and AGPL consequences you accept.
5. **Sandbox inbound**: whether Postmark sandbox servers fire inbound hooks (affects e2e design).

## 12. Resolved design questions
1. Licence: the project is AGPL-3.0 (D6 accepted; no commercial licence).
2. Access tokens: opaque, stored in SQLite, revocable by deletion.
3. Crate layout: single crate until build times hurt (D1).

Next: spikes (§11) and `/sc:implement`. Per the user, work stops here until asked.
