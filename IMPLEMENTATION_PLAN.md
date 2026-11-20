# Implementation plan — Stage 1 (core + mail + Postmark in/out)

Delete this file when all stages are complete.

## Stage 1.1: Store
**Goal**: SQLite `Store` with accounts, tokens, mailboxes, atomic `Txn` (data + counters + per-type changelog).
**Success Criteria**: changelog states advance only on commit; ids monotonic; reopen keeps data.
**Tests**: `store::tests`
**Status**: Complete

## Stage 1.2: Ingest + inbound webhook
**Goal**: Postmark inbound JSON → parsed email in Inbox; dedupe on (MessageID, OriginalRecipient); 403 for unknown recipient; 200 on repeat.
**Success Criteria**: A1/A5 subset (POST twice → one email).
**Tests**: `webhook::tests`
**Status**: Complete

## Stage 1.3: JMAP core + mail
**Goal**: session, Mailbox/get|changes, Email/query|get|changes|set, Thread/get, Identity/get, blob download, back-references.
**Status**: Complete
**Skipped (ponytail)**: Mailbox/set, Email/set create (lands with 1.4), Email/queryChanges, `header:*` properties, eventSourceUrl and push (stage 4), Basic auth (auth stage), full-body text search (FTS5, stage 4).

## Stage 1.4: Outbound
**Goal**: EmailSubmission/set → queue → Postmark `/email` worker with retry; delivery webhook updates status.
**Status**: Complete
**Skipped (ponytail)**: per-domain Postmark tokens and streams (stage 3), `envelope.mailFrom` other than the identity, multiple mailboxes on draft create, `bodyStructure`/`header:*` on create, spam-complaint events, Postmark batch endpoint, `onSuccess*` applied when queued (not when Postmark accepts), at-least-once send on a crash mid-request (duplicates over loss).
**Verify later**: Postmark rewrites Message-ID, so replies to sent mail may thread separately; check against a real account.

Deviations from DESIGN.md (ponytail): one connection behind a mutex; blobs as content-addressed files; hex ids with a type letter. Upgrade when profiling says so.

# Stage 2 — Auth and sign-in for Bulwark/MailCraft

## Stage 2.1: Passwords + Basic auth
**Goal**: argon2 passwords, HTTP Basic on JMAP endpoints, login rate limit, `password` CLI.
**Tests**: `auth::tests`, basic-auth cases in `jmap::tests`
**Status**: Complete

## Stage 2.2: OIDC provider
**Goal**: discovery, authorize (login form), token (code+PKCE, refresh rotation), ID token (ES256) + JWKS, userinfo, revoke, logout; client registry via CLI.
**Tests**: `oauth::tests` (full flow, PKCE and redirect_uri refusals, replay, rotation, revoke)
**Status**: Complete

## Stage 2.3: Client compatibility pass
**Goal**: run Bulwark/MailCraft against the server, log requested methods, fix gaps (incl. `x:` method list).
**Status**: Complete (Bulwark 1.19.1; results and recipe in `docs/compat/bulwark.md`). MailCraft not run: it has no JMAP desktop client yet.
**Skipped (ponytail)**: 2FA/passkeys at authorize and superadmin role limits (stage 3 with the web UI), app passwords (need `x:` methods), signing key encrypted at rest (stage 3 secrets).

# Stage 3 — Web UI and domain automation

## Stage 3.1: Domains, aliases, roles, routing
**Goal**: `domains`, `aliases` (alias → 1..n accounts, per-domain catch-all), account roles (superadmin, domain admin, user) and enabled flag; inbound routing through aliases/catch-all with per-target dedupe; aliases usable as sending identities; `admin` CLI to promote a superadmin.
**Tests**: `store`/`webhook` routing cases, Identity/get with aliases, From check for aliases.
**Status**: Complete

## Stage 3.2: Web UI shell and sessions
**Goal**: Bootstrap 5.3 + htmx vendored and embedded, askama templates, cookie sessions with CSRF, login/logout, RBAC, domains/accounts/aliases pages, self-service password change.
**Tests**: session, CSRF and RBAC refusals; domain admin cannot touch another domain.
**Status**: Complete (domains, accounts, aliases, admins, self-service password; verified in a real browser)

## Stage 3.3: 2FA
**Goal**: TOTP with recovery codes (required for superadmin), also at the OIDC authorize step; passkeys (WebAuthn) after.
**Status**: TOTP complete; passkeys (WebAuthn) deferred
**Done**: TOTP (RFC 6238) enrol/disable on `/ui/me`, 8 hashed one-time recovery codes, replay guard, per-account attempt limit; code asked at UI sign-in and OIDC authorize; superadmins are confined to `/ui/me` until enrolled (refused at authorize); Basic is refused for superadmins and 2FA accounts (use OAuth); CLI `totp-reset <email>`.
**ponytail**: secret stored unencrypted in `accounts` (the vault key is optional); no QR image (manual key/URI). Passkeys need a WebAuthn crate or hand-rolled CBOR/COSE: take them as 3.3b.

## Stage 3.4: Secrets, Cloudflare, Postmark automation
**Goal**: encrypted secrets store (Postmark Account token, Cloudflare token), Cloudflare DNS client, Postmark Account/Server API client, the add-domain wizard (idempotent, resumable, existing-MX stop), reconcile/drift view.
**Status**: Complete (slices below)
**Not built**: per-domain Postmark server tokens for sending (`P2J_POSTMARK_TOKEN` is still global), bounces/suppressions and inbound-error retry UI, GDPR removal, quota.

## Stage 3.5: Spam, quarantine, Sieve
**Goal**: per-domain spam thresholds and Quarantine mailbox, Sieve scripts (editor, validate, activate, run at delivery), JMAP Sieve.
**Status**: In Progress
- 3.5a Spam tiers + Quarantine: Complete. Per-domain `spam_settings` (junk / discard thresholds, retention days, default 30), routing in the inbound webhook, Quarantine mailbox created on first use (role `quarantine`, non-registry), hourly purge, CLI `spam <domain> <junk|-> <discard|-> [days]`. Not built: spam settings page in the UI, Quarantine view in the UI (visible over JMAP only), `spamtest` for Sieve.
- 3.5b Sieve: In Progress
  - 3.5b-1 Script table, validation, run at delivery: Complete. `filter.rs` (`sieve-rs`, AGPL), `sieve_scripts` table (one active per account), `Store::put_script` validates, runs in the inbound webhook after spam routing; fileinto (`:create`), keep, discard, flags, `spamtest` (fixed 5.0 threshold) work; quarantined mail skips the script (F6a); a script error or an unsupported action delivers normally instead of losing mail. `Delivery` now takes `mailbox_ids`. CLI `sieve <email> <file|-|off>`.
  - 3.5b-2 vacation and redirect through the outbound queue: Complete. Vacation replies are built by the sieve crate (it skips lists, bulk, auto-submitted, mailer-daemon) and sent once per sender per `:days` (`sieve_seen`); redirect forwards the message as a new one from the account's own address (Reply-To is the original sender, `X-P2J-Redirect` marks it; a marked message returning drops it). Both go through `outbound::queue_auto` (same checks as a user send, copy kept in Sent), at most 50 of each kind per account per hour (`auto_sent`). Spam (score >= 5) is never auto-replied to or forwarded; a redirect that cannot be sent keeps the message locally; a Postmark webhook retry forwards nothing twice. The hourly cap has no test yet.
  - Known limits: the envelope sender is the From header (no Return-Path), the original From cannot be kept on a redirect (Postmark sends only from verified addresses), inline images arrive as attachments, vacation/redirect copies show up in Sent.
  - Review fixes after 3.5b-2: a forwarding-loop marker no longer drops mail (it is only a header, so anyone can forge it): the message is kept and not forwarded again; forwarded messages carry every earlier `X-P2J-Redirect` mark and 8 hops count as a loop; the sender is Return-Path when present (else From) and `Return-Path: <>` gets no vacation. Postmark's docs do not say whether `RawEmail` includes Return-Path, so that part is unverified; there is no SPF/DKIM check.
  - 3.5b-3 JMAP Sieve (RFC 9661): Complete. `jmap_sieve.rs`: SieveScript/get, set (create/update/destroy, `onSuccessActivateScript`/`onSuccessDeactivateScript` with the implicit set response, `scriptIsActive`), query, validate, changes; capability and account capability in the session. Script text is a blob (`sieve_scripts.blob_id`), ids are `x`-prefixed. Limits: 100 KB per script, 50 scripts, 255-char names. A dev database made before this needs `DROP TABLE sieve_scripts`. Advertised `sieveExtensions` is the tested subset only, so scripts needing other extensions are refused at save time. Not run against Bulwark yet.
  - 3.5b-4 UI editor: Complete. `/ui/me/sieve` (linked from My account): script list, editor, "check and save" (an invalid script is refused on the same page with what was typed kept), activate or turn filtering off, delete (not while active). Scripts are addressed by id and scoped to the signed-in account; all posts go through `gated` (origin, session, CSRF). Not built: renaming a script, syntax highlighting, a UI for domain-wide or global scripts.
  - Stage 3.5 (spam tiers, quarantine, Sieve) is complete except the spam settings and Quarantine pages in the UI (3.5a "Not built") and a Bulwark run against the JMAP Sieve methods.
  - Not built: reject/notify/include/editheader, flags are unioned across actions rather than per action, scripts are compiled on every delivery.

## Stage 3.4 slices
- 3.4.1 Secrets vault (XChaCha20-Poly1305, key file / systemd credential), integrations page, audit log: Complete
- 3.4.2 Cloudflare DNS client (zones, records, batch, ownership tag) against a mock: Complete
- 3.4.3 Postmark Account/Server API (hand-written: the `postmark` crate cannot set or read the inbound settings) against a modelling mock: Complete
- 3.4.4 Add-domain wizard (idempotent, resumable, existing-MX stop) + drift view in the UI: Complete. Not built: reversing a setup (delete domain), per-domain hook secrets, Postmark message-stream management

# Stage 4 — Sieve, push, search, JMAP completeness, ops

## Stage 4.1: JMAP completeness
**Goal**: `Mailbox/set`, `Email/queryChanges`, `Email/copy|import|parse`, `VacationResponse`, `Blob/*`, MDN; `header:*` properties.
**Success Criteria**: Bulwark flows that use them work; RFC 8620/8621/9404/9007 examples pass.
**Status**: In Progress
**Order comes from Bulwark's own docs (`docs/external/bulwark`), per F50**: it uses VacationResponse (out-of-office), `SearchSnippet/get` (search highlighting), Sieve, import/export, display name (`Identity/set`) and storage quota (`Quota/get`). `Mailbox/set`, `queryChanges`, `Email/parse|copy`, `Blob/*` are not named anywhere in those docs.
- 4.1a VacationResponse get/set: Complete. One object per account (`vacation` table); while enabled and inside `fromDate`/`toDate` delivery prepends a generated `vacation` command to the user's active script, so both run. Text body only (`htmlBody` is stored and returned, never sent); subject <= 200 and text <= 3000 bytes (Sieve string cap is 4096); the singleton cannot be created or destroyed. Reply behaviour (once per sender per day, no lists/bulk/spam, hourly cap) is the Sieve one. No `VacationResponse/changes` (not in the RFC). Not run against Bulwark.
- 4.1b `SearchSnippet/get`: Complete. Terms come from the filter's `text`/`body`/`subject` (not under NOT); subject and preview are HTML-escaped with matches in `<mark>`, ASCII case-insensitive like the LIKE the search uses, overlapping terms merged, null when nothing matches, `notFound` for unknown ids. The preview is the stored 255-character preview, because that is all the search scans; FTS5 (4.3) should switch it to the full body. Not run against Bulwark.
- 4.1c `Identity/set` and `Quota/get` (+ the quota itself): Complete. `jmap_account.rs`. Identity/set updates `name`, `textSignature`, `htmlSignature` per sending address (`identity_props`); create and destroy are `forbidden` because identities follow the account's address and aliases (a free-form sending address would bypass sender verification); `email`/`id`/unknown properties are `invalidProperties`; `replyTo`/`bcc` accept only null (not stored). The Identity state now moves with names and signatures. Per-account storage limit (`quotas`, CLI `quota <email> <megabytes|->`): used = sum of message sizes; inbound over the limit gets a 503 (Postmark retries about 10 hours, and a freed mailbox then succeeds; targets already delivered are skipped by their dedupe key); `Quota/get` returns one `storage` object (octets, hardLimit, used) and none while unlimited. `used_bytes` is a sum over the account's messages, so a counter is needed past roughly 100k messages on a limited account. Not built: refusing drafts, uploads or `Email/set` over quota (`overQuota`), `Quota/changes|query`, per-domain default quotas, a quota field in the UI. Not run against Bulwark.
- Review fix after 4.1c: over-quota is judged per recipient. An alias with one full mailbox still delivers to the others and the webhook answers 503 at the end; a recipient whose dedupe key exists is skipped before the quota check, so delivering a message can no longer block its own retry (that bug was real: filling a mailbox made every later retry fail).
- 4.1d `Mailbox/set`, `Email/import`, `Email/queryChanges`: Complete (`jmap_mailbox.rs`). Mailbox/set: create custom folders (one level, name 1-255 characters, case-insensitively unique, no role or parent), rename custom folders, destroy (built-ins refused; a folder with mail needs `onDestroyRemoveEmails`, and mail that also lives in another folder just leaves this one); at most 200 folders (`overQuota`). `isSubscribed` and `sortOrder` are accepted but not stored (every folder reads as subscribed). `myRights` now says mayRename/mayDelete for custom folders and the session says `mayCreateTopLevelMailbox: true`. Email/import: uploaded blob to chosen folders with keywords and `receivedAt`, errors `blobNotFound`, `invalidProperties`, `invalidEmail`, `overQuota` (enforced against the account's limit, 35 MB cap). `Email/queryChanges` answers `cannotCalculateChanges` (query results are not versioned, consistent with `canCalculateChanges: false`), which clients handle by re-querying. Quota is still not enforced on drafts, uploads or `Email/set` create. Not run against Bulwark.
- 4.1 is complete; what remains from it is a Bulwark run (needs Docker) and `Blob/*`, `Email/parse|copy`, `header:*` (not named in Bulwark's docs).

## Stage 4.2: Push
**Goal**: `eventSourceUrl` + EventSource (unbuffered through Caddy); WebPush (VAPID keys encrypted, subscriptions with expiry, payload encryption, dead-subscription cleanup); spam excluded from `emailPush`.
**Status**: In Progress
- 4.2a EventSource: Complete (`jmap_events.rs`). `GET /jmap/eventsource/?types=&closeafter=&ping=` (the session now advertises `eventSourceUrl`): `state` events carry a StateChange with the new state of each changed type among Email, Mailbox, Thread, EmailSubmission, SieveScript, VacationResponse (the states match what `/get` returns); `types` filters, `closeafter=state` ends after one event, `ping=N` (1 to 3600 seconds) sends `ping` events on a fixed deadline that other accounts' traffic cannot postpone. The store broadcasts the account id after every commit; a stream compares states, so a missed or lagged notification still yields the right event. Auth is the API's (Bearer or Basic, so browser `EventSource` without headers cannot connect; fetch-based clients can). Limits: 8 open streams per account and 1000 in total (503 with `Retry-After`; the per-account cap stops one account crowding out the rest, added after a security review), a stream ends after 30 minutes so a revoked token cannot listen long (clients reconnect), `X-Accel-Buffering: no` and the Caddyfile's `flush_interval -1` keep proxies from buffering. Checked over real HTTP with `curl` as well as in tests. Not built: `Identity` state events, an initial event on connect (the RFC does not require one), the 30-minute lifetime has no test. Not run against Bulwark.
- 4.2b JMAP push to a relay: Complete as far as Bulwark needs it (`push.rs`). **Decision (F53 vs F50)**: Bulwark does not have the mail server do browser Web Push; its apps register a JMAP PushSubscription that points at a relay (github.com/bulwarkmail/relay), and the relay talks to FCM, Apple and the browsers with its own keys. The relay's source shows what it accepts from the server: plain JSON over HTTPS, `PushVerification` (reads `verificationCode`) and `StateChange` (reads `changed`), no signature and no encryption. So VAPID keys and RFC 8291 payload encryption (F53) are not built, and subscriptions that ask for encryption (`keys`) are refused with `invalidProperties`; build them if a client needs direct browser push.
  - `PushSubscription/get` and `/set` (no accountId: they belong to the user): create with `deviceClientId`, `url`, optional `expires` (capped at 30 days) and `types`; a code is POSTed as a `PushVerification` and the client confirms it with `update {verificationCode}` (compared in constant time); `url`, `keys` and the code are never returned by `/get`; at most 20 per account; other users see and change nothing. Verified subscriptions get a `StateChange` for the types they asked for, starting from the states at confirmation.
  - **EmailDelivery** (RFC 8621 §1.5), also available to EventSource: its state moves only for new mail that lands in the inbox or a custom folder, never for Junk, Quarantine, Trash, Drafts, Sent copies or imports (`Delivery.new_mail`, set by inbound mail and bounce notices only). That is how spam stays out of notifications, for subscriptions that ask for it. Subscriptions to Email, Mailbox or Thread still hear about spam arriving, as with any state change; what Bulwark's relay subscribes to is not confirmed.
  - **SSRF** (the URL is the client's): https only, no credentials or fragment, ports 443 and 8443 only, no single-label or local names (`.local`, `.lan`, `.internal`, `localhost`, `home.arpa`, ...), no private, loopback, link-local, shared, reserved, multicast or documentation addresses (IPv4 and IPv6, including IPv4-mapped, NAT64 and 6to4; disguised forms such as `2130706433` and `0x7f.1` are normalised by the URL parser and caught); checked at creation and again at every send, where the name is resolved, every answer must be public, the connection is pinned to the checked address, redirects and proxies are off, with a 10 second limit.
  - Worker: state changes per account (from the store's commit broadcast), verification retries (5 tries), 410/404 removes a subscription at once, 5 failures in a row remove it (the baseline is kept, so the next push reports what was missed), expired ones are deleted.
  - Review fixes after 4.2b: a password change or session revocation (`revoke_sessions`) and disabling an account delete that account's push subscriptions, and the worker skips disabled accounts; failed-push messages and logs no longer contain the URL (reqwest quotes it, and it carries the relay's push key) , only the subscription id; pushes now run concurrently (16 at once, 20 seconds per job, DNS lookup 5 seconds) so one slow endpoint does not delay the rest. Subscriptions are not tied to the individual token that created them (a revoked single token leaves its subscription until the next revoke-all, disable or failure cleanup).
  - Not built / unverified: VAPID, RFC 8291 encryption, `EmailPush` (a body type the relay also accepts; how a client asks for it is not documented), retry beyond the next change, concurrent sending, **the DNS-resolution check has no test** (it needs a name that resolves to a private address; the address and URL checks are tested), not run against Bulwark or its relay.

## Stage 4.3: Search
**Goal**: FTS5 full-text index built in the background, `SearchSnippet`.
**Success Criteria**: `Email/query` p95 < 200 ms at 1M messages (A0).
**Status**: Complete except the 1M-message proof (measured at 100k-400k only, see below)
**Done**: `email_fts` (FTS5, contentless, `unicode61 remove_diacritics 2`) keyed by `emails.rowid`, filled by `deliver` (the only insert path) and emptied by a delete trigger (three delete paths exist); columns `acct` (a token like `a7`), `subject`, `body` (all text parts, HTML converted, capped at 1 MiB), `addrs` (names and addresses). `text`, `body` and `subject` filters are now full-text: every word must match, each as a prefix ("quart" finds "quarterly", "cafe" finds "Café", an address is searchable by its parts); the text cannot become query syntax (words are split on non-alphanumerics and quoted); punctuation-only text falls back to a LIKE on subject and preview. `from`/`to`/`cc` filters still use LIKE (address substrings). `SearchSnippet/get` now highlights from the whole body with "…" lead-in and cut, so a match deep in a long message shows. CLI `reindex` rebuilds the index from stored mail (needed once on a database from before this stage; it works in small transactions, so the server can stay up).
**Account isolation**: the `acct` token is inside the match, so a search lists only that account's rows; tests check that two accounts holding the same words never see each other's mail on the plain, AND, NOT and OR paths and after a reindex.
**Measured** (sqlite3 3.45 CLI, synthetic, 2 slow cores, newest 50 of the matches; not the app): 5 accounts x 100k messages: a word in 1 of 17 messages 10 ms, a rare word 1 ms, a word in every message of the account 82 ms (149 ms with the first query shape, which listed every account's matches and scanned the account). One account of 400k messages: rare 1 ms, 1-in-17 21 ms, prefix plus word 63 ms, word in every message 186 ms. Positive full-text terms (alone, or inside AND) make the index drive the lookup (`+e.account_id`); with OR or NOT the planner is left alone, because forcing it there would scan every account.
**Behaviour change**: matching is by word prefix, not substring, so "port" no longer finds "report" (it did with the old LIKE on the preview).
**Not built / ceiling**: indexing runs inside delivery (parsing is already done there) rather than in a background worker; no stemming or phrase search; a query whose words appear in nearly every message of a 1M-message account will take on the order of 800 ms (cost grows with the number of matches, since they are sorted); no measurement at 1M messages, no per-request timing in the app.

## Stage 4.4: Ops
**Goal**: TOML config + env, systemd unit (`Type=notify`, hardening), Caddyfile, health endpoint, Prometheus metrics, disk-space guard (5xx instead of accepting unstorable mail), online backup (`VACUUM INTO` + `blobs/`), quota, `kill -9` burst test (A5).
**Status**: In Progress
**Done**: `/healthz` (database answers and disk has room); inbound refuses with 503 below `P2J_MIN_FREE_MB` (default 100) so Postmark retries; `postmark2jmap backup <dir>` (`VACUUM INTO` + blob copy, refuses to overwrite, restore = point `P2J_DATA` at it); SIGTERM shutdown (systemd sends it; only Ctrl-C was handled before); `READY=1` to systemd; `deploy/` has a hardened unit, env example and Caddyfile (Caddyfile validated with `caddy validate`, unit with `systemd-analyze verify`; neither run as a service here).
**Not built**: TOML config (environment only), Prometheus metrics, the `kill -9` burst test (A5) (quota moved to 4.1c), WAL checkpoint on exit. `VACUUM INTO` holds the write lock while it copies, so a very large store needs the online backup API.

## Stage 4.5: Passkeys (3.3b)
**Goal**: WebAuthn enrol/sign-in, also at OIDC authorize.
**Status**: Not Started

# Stage 5 — Sharing
**Goal**: delegation and shared mailboxes with ACLs (mail-sharing draft), send-on-behalf with `Sender`, deleted-item recovery, import/export (A6).
**Status**: Not Started

# Stage 6 — Contacts, Calendar, Files
**Goal**: JSContact (RFC 9610), JSCalendar/JMAP Calendars, FileNode, iMIP over mail; Bulwark contacts/calendar/files tabs without errors (A4).
**Status**: In Progress. Order: 6a Contacts, 6b Files, 6c Calendar, 6d iMIP. Bulwark gates each app on its own capability, so one can ship without the others.
- 6a Contacts: Complete (`contacts.rs`). Built from what Bulwark's own client code calls (read from github.com/bulwarkmail/webmail; only parts of its large `client.ts` were read, so a call outside the contacts code may be missing from this list): capability `urn:ietf:params:jmap:contacts` in the account capabilities and primary accounts; `AddressBook/get|set|changes`, `ContactCard/get|set|query|changes`.
  - Every account gets a default "Personal Address Book" on first use. It cannot be deleted; `onSuccessSetIsDefault` moves it (with the implicit set response).
  - AddressBook set: name, description, sortOrder, color; `isSubscribed` is accepted but not stored; `isDefault` and `shareWith` are refused with `invalidProperties`. Destroying a book with cards needs `onDestroyRemoveContents` (else `addressBookHasContents`); a card that is also in another book only leaves this one.
  - ContactCard: JSContact is stored as sent (unknown and vendor properties kept; the shapes of the known maps, `kind`, `keywords` and `members` are checked; 2 MB cap). `uid` is generated as `urn:uuid:...` when absent and is immutable afterwards. At least one existing address book is required. `id`, `created`, `updated` and `addressBookIds` are server-owned. Update takes whole-property replacement (null removes) and JSON-pointer patches (object paths only, `invalidPatch` otherwise), including `addressBookIds/{id}`.
  - Query filters: `inAddressBook`, `uid`, `kind`, `hasMember`, `text`, `name`, `name/given`, `name/surname`, `email`, `phone`, `organization`, `createdBefore|After`, `updatedBefore|After`, with AND/OR/NOT. Sorts: `created`, `updated`, `name/given`, `name/surname`. `total` is always sent (Bulwark reads it without asking).
  - Groups are `kind: "group"` cards with `members`; categories are `keywords`; Trusted Senders is just another address book. EventSource and push know `AddressBook` and `ContactCard`.
  - **Not built**: sharing of address books (stage 5; `shareWith` is null and `mayShare` false), `ContactCard/queryChanges` (answers `cannotCalculateChanges`), `copy`, `parse`, `AddressBook/query`, checking `blobId` photos (a `media` entry with one is stored as is), JSContact validation beyond shapes, a card-level text index (search is a LIKE over derived lowercase columns: fine for thousands of cards per account, not for millions), vCard import/export (Bulwark does that in the browser). Not run against Bulwark.
- 6b Files (FileNode): Complete (`filenode.rs`), from Bulwark's client code (read from github.com/bulwarkmail/webmail; its `client.ts` was read in chunks with gaps, so a call outside what was read may be missing). Capability `urn:ietf:params:jmap:filenode` with the naming rules Bulwark reads: `maxSizeFileNodeName` 255 bytes, `maxFileNodeDepth` 32, `forbiddenNameChars` `/\`, `forbiddenNodeNames` (the reserved device names). `supportedNodeTypes` is left out on purpose so Bulwark uses the older create shape (`type` + `blobId`, a node without a blob is a folder); the newer `@type`/`mediaType` shape is accepted too, and both are returned.
  - Methods: `FileNode/get` (ids null returns everything up to 500 nodes, else `requestTooLarge`, which Bulwark answers by paging `FileNode/query`), `query` (filters `parentId` with null = root, `name`, `type`, `hasBlobId`, `minSize`, `maxSize`, `modifiedAfter|Before`, AND/OR/NOT; sorts name, size, created, modified, type; pages up to 5000 ids; `total` always sent), `set`, `changes`; `queryChanges` answers `cannotCalculateChanges`. Bulwark uses neither `changes`, `queryChanges` nor `copy`.
  - Set: create folders and files (the content is a blob uploaded earlier; the size comes from the blob, not the client; the media type from the request or the upload); `onExists: "rename"` numbers a clashing name (`a (1).txt`) and otherwise the error says "already exists", the wording Bulwark retries on; update renames, moves (not into itself, not too deep, `depth` in the message for Bulwark's "too deep"), replaces content (`modified: null` stamps the date, and the stamped value is returned) and changes the media type; destroy of a folder with content needs `onDestroyRemoveChildren` (else `nodeHasChildren`) and removes the whole subtree. Names are unique per folder ignoring case and are checked against the rules above (control characters too). Files can only use blobs the account uploaded itself, so another user's blob id is `blobNotFound`.
  - Trash, starred and recent are client-side in Bulwark (a hidden `.Trash` folder, localStorage), so the server needs nothing for them. Files count against the account's quota together with mail (`overQuota`).
  - Upload size: the upload endpoint's limit is now configurable (`P2J_MAX_UPLOAD_MB`, default 10, at most 100; advertised as `maxSizeUpload`); email attachments are still held to Postmark's 10 MB at send time. Uploads are held in memory while they arrive, which is why the ceiling is 100 MB, not more.
  - **Not built**: sharing (stage 5: `shareWith` null, `mayShare` false), `copy`, symlinks (`nodeType` is only `file` or `directory`), `accessed`/`executable`/`isSubscribed` (accepted, not stored), per-domain upload limits, garbage collection of blobs whose nodes were deleted (blobs stay on disk, like other deleted content), streaming uploads, WOPI/office editing (Bulwark's own server brokers that). Not run against Bulwark.
  - Review fixes after 6b: (1) numbering a clashing name could loop forever under the store's lock when the extension left no room for " (1)" (a name like `a.` plus 253 characters), freezing the whole server: it now always terminates (the whole name is cut instead of the stem when the extension is too long); the regression test fails by hanging with the old code. (2) the quota figure is read inside the transaction, under the lock that protects the inserts (`used_bytes_in`), not before it. (3) `maxObjectsInSet` (500) is now enforced for every `*/set` method in one place before any work, with `requestTooLarge`; exactly 500 still works. Quota enforcement elsewhere (inbound mail, `Email/import`) still checks before it writes, so concurrent writers can overshoot it by a message; that is not fixed.
- 6c Calendar (JMAP Calendars, JSCalendar, recurrence), 6d iMIP: Not Started.
