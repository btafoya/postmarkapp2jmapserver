# postmark2jmap — Requirements

Status: discovery complete (2026-11-11). Reference material in `docs/`. Requirement IDs are stable; gaps are removed items.

## 1. Goal
Single Rust binary, run as a systemd service, with embedded SQLite storage. Sends mail via the Postmark API, receives it via Postmark inbound webhooks, and exposes it over JMAP so that Bulwark Mail works at full feature parity. A domain-centric web UI manages everything.

## 2. Decisions
| Topic | Decision |
|---|---|
| Client scope | Full Bulwark: Mail, Sieve, Contacts, Calendar, Files |
| Tenancy | Multi-user, multi-domain, local accounts in SQLite |
| Deployment | One binary, systemd unit, no external DB or MTA |
| Transport | Postmark only (no inbound SMTP, no relay, no IMAP, no CalDAV). One exception: an optional submission-only SMTP listener on local addresses for apps on the same host, feeding the Postmark queue (`DESIGN-smtp-submission.md`) |
| Postmark control | App manages Postmark via Account API + Server API (§3.2a) |
| Postmark topology | One Postmark server per domain (inbound domain/hook is per server, 1 Inbound stream per server) |
| DNS | Cloudflare DNS API; one `Zone:DNS:Edit` token; operator pre-creates zones; app never creates zones. Public hostname/DNS for Caddy is handled by the separate Servanago project |
| TLS | Caddy reverse proxy terminates inbound TLS; the app listens on plain HTTP. Outbound API calls (Postmark, Cloudflare) are ordinary HTTPS client calls from the app |
| Spam | Postmark never blocks (`InboundSpamThreshold` at max); local per-domain thresholds on `X-Spam-Score`: deliver / Junk / discard-above-cutoff with quarantine |
| UI | Server-rendered HTML + htmx, Bootstrap 5.3 and htmx embedded in the binary |
| UI roles | Superadmin, domain admin, user self-service |
| Login security | Password + TOTP and passkeys (WebAuthn); superadmin must enroll |
| Aliases | Alias → 1..n accounts (doubles as distribution list), optional per-domain catch-all, plus-addressing delivers to base user, owners may send as alias |
| Secrets | Postmark Account token + Cloudflare token entered in UI, encrypted in SQLite, key from root-only file or systemd credential; superadmin-only |
| Code origin | Written from scratch. Stalwart is not part of the project: only its published crates (the listed libs) are dependencies; no Stalwart server, crates beyond the list, or source copied |
| Bulwark target | Bulwark 1.19.1 (pinned 2026-11-11), re-tested on each upgrade; recipe and results in `docs/compat/bulwark.md` |
| Storage | SQLite (WAL, FULL sync) + content-addressed blob files; scale: hundreds of accounts, ~1 TB. |
| Push | EventSource + WebPush (VAPID) in v1 |

## 3. Functional requirements

### 3.1 Inbound (Postmark → server)
- F1. HTTPS webhook endpoint (via Caddy) accepting the Postmark inbound JSON payload.
- F2. Authenticate webhooks (HTTP basic auth in URL and/or shared secret). Reject unauthenticated.
- F3. Idempotent on (`MessageID`, `OriginalRecipient`) because the same message may be delivered to several local recipients; Postmark retries must not duplicate mail.
- F4. Rebuild the RFC 5322 message from `RawEmail` (see F29) with `mail-parser`; preserve headers, attachments, Postmark spam headers.
- F5. Route by recipient to local account/alias; unknown recipient → reject with 403 by default (message stays recoverable in Postmark as Inbound Error); a per-domain catch-all may override. Postmark cannot bounce to the sender from a webhook: non-200 triggers up to 10 retries over ~10.4 h (1m, 5m, 10m×3, 15m, 30m, 1h, 2h, 6h), 403 stops retries, and the message then sits as "Inbound Error" in Postmark. Return 403 for permanent rejects, 5xx only for transient failures.
- F6. Run the account's active Sieve script (`sieve` crate) at delivery: fileinto, discard, redirect, vacation, flags.
- F6a. Delivery order: (1) spam threshold (discard-above-cutoff goes to Quarantine), (2) Sieve with `spamtest` access; Sieve may file or flag but cannot resurrect a quarantined message.
- F6b. Sieve `vacation`: once per sender per configurable days, never to bulk/list/auto-submitted mail. Sieve `redirect`: per-account rate cap, original preserved, loop header added and message dropped on detection. Both obey F33 limits and F9 sender verification (envelope from a verified domain).
- F7. Inbound attachments total max 35 MB, outbound max 10 MB (F33), so received mail can exceed what the user can forward. No silent truncation.

### 3.2 Outbound (server → Postmark)
- F8. JMAP `EmailSubmission/set` sends via the Postmark API (single, batch if useful), built with `mail-builder`.
- F9. From must match an Identity of the account and a Postmark-verified domain or Sender Signature (From max 255 chars). Alias: From may be an alias the user owns. Delegate (shared mailbox with send right): From is the mailbox, `Sender` is the delegate.
- F10. Map Postmark failures (auth, 429, inactive recipient 406, size) to JMAP `EmailSubmission` status and typed errors; retry with backoff on 5xx/429.
- F11. Consume Postmark delivery/bounce/spam-complaint webhooks: update submission status, surface bounces to the sender as mail, show suppressions in the UI. SpamComplaint suppressions can't be deleted, so the UI doesn't offer reactivation for them.

### 3.2a Postmark management (Account API + Server API)
Docs: `docs/external/postmark/`.
- F27. Credentials: Account token (`X-Postmark-Account-Token`) and per-server tokens (`X-Postmark-Server-Token`), stored per the Secrets decision; never logged; rotatable without restart.
- F28. Account API: create/edit servers; add/verify domains; manage sender signatures.
- F29. Inbound is server settings, not a `/webhooks` trigger. Via Account API (`PUT /servers/{id}`) set `InboundHookUrl` (basic-auth in URL), `RawEmailEnabled=true` (adds `RawEmail` to the payload), and `InboundSpamThreshold` to max; diff against desired state and report drift. Inbound-rule triggers via Server API.
- F30. Server API `/webhooks` per `MessageStream` (with `HttpAuth`): Delivery, Bounce, SpamComplaint. Idempotent reconcile. Stuck inbound messages: `POST /messages/inbound/{id}/retry` and `/bypass`.
- F31. Message streams: max 10 per server; **1 Inbound stream per server**; Broadcast requires unsubscribe management. Each domain binds to one outbound stream.
- F31a. `DeliveryType` (`Live`/`Sandbox`) is immutable after server creation. A sandbox server is used for dev and e2e tests.
- F31b. Domains: create, verify DKIM and Return-Path, rotate DKIM (`DKIMPendingHost`/`DKIMPendingTextValue`), request a new key when `WeakDKIM`. `DKIMVerified` stays true after the DNS record is removed, so re-check DNS periodically. `SPFVerified` is deprecated; don't gate on it.
- F33. Enforce locally before calling the API: **10 MB total after Base64, 5 MB each for text/HTML body, max 50 recipients across To+Cc+Bcc, subject max 2000 chars**; batch: 500 messages / 50 MB. Advertise these in the JMAP session limits so Bulwark rejects oversize drafts early. Postmark rejects disallowed attachment extensions. JMAP advertises per-domain upload/attachment limits (superadmin sets a global default, domain admin may override); email attachments are capped at Postmark's 10 MB regardless, Files (FileNode) uploads may be larger.
- F37. Handle HTTP 429 with adaptive backoff (no published numeric limit) and Postmark `ErrorCode`s. If Postmark IP allowlisting is on, report 403 "not authorized from your current IP" clearly in the UI status.

### 3.2b Domain-centric management Web UI
Everything hangs off a domain. Docs: `docs/external/cloudflare/`.
- F40. Embedded UI served by the same binary, Bootstrap 5.3 and htmx vendored (no CDN). Honor `X-Forwarded-*` only from the trusted proxy; generate absolute URLs (JMAP session, OAuth endpoints, webhook URL) from a configured public base URL.
- F41. "Add domain" wizard, idempotent and resumable, each step shown with status: (1) select the existing Cloudflare zone, (2) create a Postmark server (Account API), (3) set inbound settings (F29), (4) add the domain in Postmark, (5) write DNS to Cloudflare (MX → `inbound.postmarkapp.com` 10, DKIM TXT, Return-Path CNAME), (6) poll DKIM/Return-Path verification, (7) create webhooks (F30), (8) ready. Delete reverses it with confirmation and never deletes Postmark servers or DNS records without an explicit choice. If the zone already has MX records the wizard stops, lists them, and never overwrites: the operator chooses an inbound subdomain MX or removes the old MX and confirms explicitly.
- F42. Cloudflare DNS: list/create/update/delete records via the batch endpoint, drift detection, only touch records the app owns (tag via comment). MX/TXT are never proxied; limit 1,200 requests/5 min per user across all tokens and the dashboard. Optional per-domain: SPF, DMARC, MTA-STS/TLS-RPT.
- F43. Accounts: multiple `user@domain` per domain; password (argon2), quota, enabled/disabled. First superadmin bootstrapped by one CLI command.
- F44. Aliases per the §2 Aliases decision; an alias is selectable as a JMAP Identity for sending.
- F46. Spam: store `X-Spam-Score`/`X-Spam-Status` with each message and expose them to Sieve (`spamtest`) and the UI. Per-domain thresholds (overridable) decide deliver / Junk / discard. Discard keeps a copy in a per-user Quarantine mailbox for a configurable window (default 30 days), visible in the UI and JMAP.
- F47. UI sections: Domains (status per integration), DNS (desired vs actual, fix), Postmark (server, streams, webhooks, bounces/suppressions, inbound errors with retry), Accounts and aliases, Sieve (editor, validate with the `sieve` crate, activate), Spam settings, Audit log, System status. Superadmin action: GDPR data removal (Postmark Data Removals API, account token) plus local account/message deletion tooling.
- F48. Roles: superadmin (credentials, all domains, audit), domain admin (accounts, aliases, spam, Sieve for own domains), user (own password, aliases/identities, Sieve). Secure-cookie sessions, CSRF protection, login rate limiting.
- F50. Bulwark compatibility (`docs/external/bulwark/`): Bulwark talks only to the JMAP endpoint. Its admin console is its own app and is irrelevant here. It was written against Stalwart, so compatibility is defined by what Bulwark actually requests, not by Stalwart: derive the required JMAP methods, capabilities and custom `x:` methods (self-service portal: app passwords, API keys, password change, account settings) by reading Bulwark's open-source client code and running Bulwark against this server, then implement only what it needs; unneeded features stay unimplemented and Bulwark degrades. Web push excludes spam (the `emailPush` filter behaviour Bulwark expects). Files are FileNodes uploaded to the JMAP upload URL; advertise the size limit.
- F54. JMAP HTTP behaviour (from `docs/mailcraft/jmap.md`, a second client to test against: a Rust JMAP client, read-only so far, Basic or bearer auth): CORS for browser clients (answer `OPTIONS` preflight for GET/POST allowing `Authorization`, `Content-Type`, `Accept`; `Access-Control-Allow-Origin` on every answer including session, API and downloads; `Access-Control-Expose-Headers: Retry-After`); all URLs the session names (api, download, upload, eventSource) on the same origin as the session URL; the session must be served directly at the advertised session URL, with `/.well-known/jmap` allowed to redirect only for clients that follow it; `Retry-After` on 429/503. Test target alongside Bulwark.
- F51. Login 2FA: TOTP and passkeys (WebAuthn) with recovery codes (required for superadmin, optional otherwise). Bulwark JMAP sign-in uses OAuth2 or revocable app passwords, which bypass 2FA by design. The superadmin role may not use app passwords or Basic auth for JMAP: only OAuth bearer tokens issued after 2FA.
- F53. WebPush (RFC 8030/8291/8292 VAPID): VAPID keys stored encrypted, subscription storage with expiry and verification, payload encryption, cleanup of dead subscriptions. EventSource also supported.

### 3.3 JMAP surface
- F13. RFC 8620 core: session, `/get /changes /set /query /queryChanges /copy`, blob upload/download, back-references, state strings.
- F14. RFC 8621 mail: Mailbox, Thread, Email, SearchSnippet, Identity, EmailSubmission, VacationResponse.
- F16. RFC 9404 Blob, RFC 9007 MDN, RFC 9661 Sieve (also used by the UI Sieve editor).
- F17. Contacts (JSContact/RFC 9610), Calendars (JSCalendar/RFC 8984 + JMAP Calendars), Files (FileNode); exact specs Bulwark expects are pinned during design.
- F18. Stalwart mail-sharing draft (`docs/rfc/jmap-mail-sharing`) for delegates and shared/team inboxes.
- F19. Calendar scheduling via iMIP over mail: inbound invites parsed, outbound invites sent via Postmark.
- F20. `jmap-tools` for object parsing and JSON-pointer patching.

### 3.4 Auth and data
- F22. Basic credentials are accepted on JMAP but never advertised in `WWW-Authenticate` (CSRF via cached browser credentials); the API requires `Content-Type: application/json`; password attempts are counted before verification and concurrent hashing is capped.
- F22. Full OIDC provider for local accounts: discovery document, authorization code + PKCE, ID tokens, JWKS, refresh tokens (`offline_access`), revocation, scopes `openid profile email offline_access urn:ietf:params:jmap:core`, 2FA at the authorize step, HTTP Basic/app passwords for non-superadmin users.
- F24. Delegation and shared mailboxes with ACLs.
- F25. Import/export, deleted-item recovery (retention window).

### 3.5 Search
- F26. Email full-text and filter queries, `SearchSnippet`.

## 4. Non-functional requirements
- N1. Single binary; one TOML config + env; systemd `Type=notify`, hardening flags, graceful shutdown (flush WAL).
- N2. Durability: no HTTP 200 to a webhook before the message is committed (fsync policy documented). Disk-space guard: return 5xx (Postmark retries) instead of accepting mail it can't store.
- N3. Storage: SQLite in WAL mode with `synchronous=FULL`, indexed tables for mailbox/sort/filter, FTS5 for search, blob bodies as fsynced files; WAL checkpointing and busy timeouts tuned so a ~1 TB store does not stall webhook acknowledgement; online backup (`VACUUM INTO` + `blobs/` copy) command.
- N4. No TLS listener in the app (Caddy terminates inbound TLS). App binds to localhost/unix socket; ship a documented Caddyfile; push (EventSource/WebSocket) must survive proxying unbuffered.
- N5. Security: rate-limit auth, constant-time secret compares, SSRF-safe link/attachment handling, secrets never logged.
- N6. Scale: hundreds of accounts, ~1 TB total, 1M+ messages per account; `Email/query` p95 under 200 ms; full-text indexing in the background without blocking delivery.
- N7. Observability: structured logs (tracing), Prometheus metrics, health endpoint.
- N8. Tests: JMAP conformance against spec examples; e2e against a mock Postmark.

## 5. Dependencies
`mail-parser`, `mail-builder`, `jmap-tools`, `sieve`, `encodify`, `hashify`, `rusqlite` (bundled SQLite). Licenses (verified on crates.io, 2026-11-11): `sieve-rs` is **AGPL-3.0-only** (commercial licence from Stalwart Labs available), so the combined binary is AGPL-3.0 and its source must be offered to network users; `mail-parser`, `mail-builder`, `jmap-tools`, `encodify`, `hashify` are Apache-2.0 OR MIT; `rusqlite` is MIT and SQLite is public domain. `sieve` and `jmap-tools` repos are archived (development moved into the Stalwart monorepo); the published crates still work. `jmap-server` (AGPL-3.0) is reference only.

## 6. Acceptance criteria
- A0. Each of F13-F26 and F53 passes the examples of its RFC (8620, 8621, 9404, 9007, 9661, 9610, 8984, 8030/8291/8292) and works in both Bulwark (pinned release) and MailCraft. Performance: `Email/query` p95 under 200 ms at 1M messages per account and webhook acknowledgement under 500 ms at 50 messages/s, on a reference VPS stated at design time.
- A1. Postmark POSTs an inbound mail with 2 attachments → appears in the Inbox via `Email/query` within 1 s; re-POSTing the same payload creates no duplicate.
- A2. Bulwark sends a reply from an identity → Postmark receives it with correct `In-Reply-To`/`References`; status updates on the delivery webhook.
- A3. A Sieve `fileinto "Receipts"` rule files an inbound message; vacation auto-reply goes out via Postmark, rate-limited per sender.
- A4. Bulwark connects in OAuth mode, passes its setup wizard JMAP check, and shows mail, calendar, contacts and files tabs without errors.
- A5. `kill -9` during a webhook burst → on restart no acknowledged message is lost or duplicated.
- A6. A delegate opens a shared mailbox and sends on its behalf; ACLs are enforced.
- A7. "Add domain" on a pre-created Cloudflare zone ends with verified DKIM/Return-Path, inbound settings and webhooks set, and no manual Postmark step.

## 7. Risks
1. **Bulwark was built for Stalwart.** It checks server versions and may use custom `x:` methods (F50). With no Stalwart server in the project, the contract is discovered from Bulwark's own code and by running it against this server; the unknowns are unbounded until the first compatibility pass. Biggest risk; confidence high.
2. **Scope.** Mail + Sieve + Contacts + Calendar + Files + OAuth + UI is effectively re-implementing Stalwart: months, not weeks.
3. **Inbound failures are silent to senders** (F5). A down server means ~10.4 h of Postmark retries, then "Inbound Error"; recoverable via `retry`, never bounced.
4. **Postmark is the only transport.** No other MTAs/clients, and Postmark's terms (transactional use, sender verification, account approval) constrain a general mailbox. DNS stays external to Postmark; Cloudflare automation covers it.
5. **Account token is a master key** (create/delete servers and domains), and the running service holds it by decision. Mitigate with encrypted storage, superadmin-only access, audit log.
6. **Single writer.** SQLite serializes writes; fine at webhook rates, revisit (read pool or Postgres) if contention appears.

## 8. Next step
`/sc:design`. Suggested staging: (1) core + mail + Postmark in/out, (2) auth/OAuth + Bulwark mail working, (3) web UI + Cloudflare/Postmark automation, (4) Sieve + MDN + push, (5) sharing, (6) contacts/calendar/files.
