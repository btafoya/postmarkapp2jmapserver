# Exchange protocol support: requirements

Status: brainstorm output. No design or code yet. Next: `/sc:design`, then `/sc:workflow`.

## Goal
Serve MAPI over HTTP (EMSMDB, NSPI), EWS (Exchange 2010 SP2 to 2016 schemas), ActiveSync 14.1/16.1 and Autodiscover (POX, SOAP, JSON) on the same HTTPS port as JMAP and the web UI, so Outlook (Windows, Mac), Apple apps, iOS/Android mail, Thunderbird, Evolution, eM Client and exchangelib connect with an address and a password. JMAP behaviour is unchanged.

## Decisions (from discovery)
1. **Delivery**: all four protocols as one deliverable. Internal stages are allowed, but nothing is released until all four work together. Risk accepted: MAPI is the largest part and cannot be tested in CI.
2. **Reuse**: git dependency on Stalwart `exchange-proto`, pinned to tag `v1.2.0` (licence `AGPL-3.0-only OR SEL`, compatible with this project's `AGPL-3.0-only`). Server logic is ported by hand onto the SQLite store, using Stalwart's `exchange` crate as reference. It is not a dependency, because it is welded to Stalwart's store, groupware and registry crates.
3. **Auth**: per-device app passwords (modelled on `smtp_credentials`: Argon2 hash, shown once, revocable, own rate limiter). A Basic challenge is sent on Exchange paths only. The JMAP and UI guard and the "never advertise Basic" rule stay as they are.
4. **Notes**: ordinary emails (class `IPM.StickyNote`) in a `Notes` mailbox, ingested through the normal mail path. No notes table. JMAP mail clients such as Bulwark will list the mailbox.

## Functional requirements
- **Autodiscover**: POX, SOAP, JSON (v2); `/autodiscover` and `/Autodiscover` path variants; MobileSync response for ActiveSync.
- **ActiveSync 14.1 and 16.1**: FolderSync, Sync, Ping (long poll), Provision, GetItemEstimate, ItemOperations, MeetingResponse, Search, ResolveRecipients, Settings (out of office), MoveItems, SendMail, SmartReply, SmartForward. Mail, calendar, contacts, tasks, notes.
- **EWS**: mail, calendar, contacts, tasks, folders, sharing and delegates, free/busy, inbox rules, out of office, name resolution, distribution lists, pull and streaming notifications.
- **MAPI over HTTP**: EMSMDB (Connect, Execute with ROPs, NotificationWait), NSPI (GAL, address book), OAB download; cached and online mode; incremental sync (ICS/FX); delegates and shared mailboxes; rules; junk settings; reminders; search folders; read receipts; mail, calendars, contacts, tasks, notes.
- Exchange mail is the same mail as JMAP: one mailbox, one quota, one set of sharing rights. Sending goes through `outbound::queue_many_id`, so Postmark rules (verified domain, queued with a reason) apply unchanged.
- Off unless enabled (flag, for example `P2J_EXCHANGE`). When off, the Exchange paths answer 404.

## Non-functional requirements
- Additive schema only (guard test stays green); `upgrade` rollback must still work.
- JMAP, web UI and SMTP behaviour unchanged. The only visible effect is the `Notes` mailbox.
- Long-held requests (Ping, EWS streaming, NotificationWait) with bounded time, count and memory, fed from the existing change feed.
- Every access guard (ownership, sharing rights, quota, auth) gets a named test and a mutation check.
- Deploy: ServanaGo `extra_routes` must send `/mapi /EWS /Microsoft-Server-ActiveSync /autodiscover /Autodiscover /OAB` (prefix kept) and allow long-held requests. `doctor` checks this. DNS and TLS for `autodiscover.<domain>` (Cloudflare wizard can create the record).
- Needs rustc at the version `exchange-proto` requires (2024 edition); project is already on 1.100.

## Accepted gaps (decided)
No public folders; rules on the Inbox only; no send on behalf for delegates; no device policy or remote wipe; no EWS push subscriptions (pull and streaming only).
Also accepted: one out-of-office reply for all senders (existing `vacation` table).

## Gaps to close (decided)
- **Deletes**: events, contacts and tasks are permanently deleted by default, but a soft-delete (kept, auditable, restorable) mode applies where law requires. This extends the existing `deleted_emails` recovery pattern (retention setting, not counted in quota but capped, restore re-checks quota) to calendar events, contacts and tasks. Exchange clients and JMAP see the item as deleted; only recovery/audit reads it.
- **User photos**: EWS `GetUserPhoto`/`SetUserPhoto`, MAPI/NSPI thumbnail photo and ActiveSync contact photos are served. Contact photos come from the contact card; account (GAL) photos need a place to live.

## Folder and property decisions
- **Folders** are created only when a client asks for them (Notes, Tasks, hidden Outlook settings folders); accounts that never use Exchange see no change.
- **MAPI extended properties** live in a separate additive table keyed by item.

## More decisions
- **Test rigs available**: Windows machine/VM with classic Outlook, Android device. Not available: iPhone/iPad, Mac. iOS and Mac clients are verified through exchangelib and protocol traces only, so those acceptance criteria are weaker.
- **Session state**: ActiveSync sync keys and MAPI change tracking persisted (additive tables); EWS subscriptions and MAPI sessions in memory, rebuilt by clients after a restart.
- **Autodiscover**: the Cloudflare wizard creates an idempotent `autodiscover.<domain>` record (ownership comment, foreign records never touched); TLS and routing stay in ServanaGo/Caddy; `doctor` reports what is missing.

## Acceptance (draft)
- exchangelib passes mail, calendar, contact, task, folder, notification, free/busy and out-of-office flows against a test instance.
- A real classic Outlook for Windows profile (cached and online mode) is created from address and app password, syncs mail, calendar, contacts, tasks and notes, and sends mail.
- iOS and Android ActiveSync accounts sync all five data types and receive Ping pushes.
- Mac Mail/Calendar/Contacts and Thunderbird (EWS) connect by Autodiscover.
- The `mapi-client` crate (MIT/Apache, client side) is evaluated as a test client for MAPI conformance tests in CI.

## Open questions
None blocking. Deferred to implementation: release binary size and build time with `exchange-proto` linked (the spike measured debug builds only).

## Resolved in discovery
- **Soft-delete retention**: default 7 years (2555 days) when a domain turns it on; range 30 to 3650 days per domain is my proposal (not asked).
- **Account photo limits**: JPEG or PNG, 256 KiB, 648x648 pixels at most, decoded and validated on upload; anything else refused.
- **Soft delete trigger**: per-domain setting, off by default, with a retention period. Audit copies are readable by superadmin only, every read is written to the `audit` table, and they are purged only when retention expires (no manual purge, so a hold cannot be bypassed; users cannot restore).
- **Account photos**: uploaded on `/ui/me`, stored in a new additive table, used for `GetUserPhoto`/`SetUserPhoto` and NSPI thumbnails. No outside lookups.
- **iOS and Mac verification**: weaker verification accepted (exchangelib, protocol traces, recorded fixtures). Real-device checks happen later.

## Build spike result (done)
Run in a scratch crate outside the repo, rustc 1.100.0, edition 2024.
- `exchange-proto = { git = "https://github.com/stalwartlabs/stalwart", tag = "v1.2.0" }` resolves and builds (113 crates, 1m26s cold, debug). Cargo finds the workspace member in the git checkout (about 92 MB under `~/.cargo/git`); its path dependency `calcard` (also from that checkout) comes along with the default `convert` feature.
- A copy of this repo's `Cargo.toml`/`Cargo.lock` plus that dependency passes `cargo check` (5 s after the dependency build). No version conflict. Cargo keeps two copies of some crates (`jiff` 0.2 and 1.0.1, `mail-builder` 0.5 and 2.0.1, `hashify` 0.2 and 0.3), which costs build time and binary size only.
- Smoke test: `parse_pox_request` accepts an Outlook Autodiscover POX request, and a binary FolderSync request decodes through `eas::wbxml::dom::Document` and re-encodes byte for byte.
- Not tested: EWS, MAPI and the converters (no data to run them against yet); the upstream test suite (needs their whole workspace); release binary size.
- Consequences: builds need network access to GitHub for the first fetch (vendor or `cargo vendor` for offline deploy builds); the pin is the tag's commit `b2d3df9a`.
