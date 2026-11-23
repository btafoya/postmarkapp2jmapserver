# Exchange protocols: design

Input: `REQUIREMENTS-exchange.md` (decisions and build spike). One deliverable, one pass: no stages, no intermediate release. Nothing here changes JMAP behaviour except the one marked hook in section 9.

## 1. The idea in one paragraph

The Exchange layer is a **protocol translator that calls the JMAP method layer in-process**. It never touches SQLite tables for mail, contacts or calendars directly. Every read and write goes through `jmap_mail::call(store, acct, "Email/set", args)` (or `sharing::call(store, who, owner, ..)` for shared mailboxes). So quota, sharing rights, recovery, `$seen` and flag rules, sieve, push wake-ups and the `changes` log all behave exactly as they do for Bulwark. The wire formats come from Stalwart's `exchange-proto`; the translation between wire models and JMAP JSON is the code we write.

Consequences: the Exchange layer is a pure client of existing code (small, additive); "no change to JMAP" holds by construction; a bug in Exchange cannot bypass an access guard, because the guards live below it.

## 2. Files (all new, under `src/exchange/`)

| File | Job |
|---|---|
| `mod.rs` | router, feature flag, auth gate, limits, long-poll budget |
| `ids.rs` | id mapping (section 4) |
| `folders.rs` | folder tree over mailboxes, calendars, address books (section 5) |
| `items.rs` | item translation: mail, event, contact, task, note (section 6) |
| `sync.rs` | change tracking and sync state (section 7) |
| `autodiscover.rs` | POX, SOAP, JSON |
| `eas.rs` | ActiveSync commands |
| `ews.rs` | EWS operations |
| `mapi.rs` | EMSMDB (Connect, Execute/ROPs, NotificationWait), NSPI, OAB |
| `directory.rs` | GAL, OAB, name resolution, photos |
| `softdelete.rs` | audit copies (section 9) |

Plus: Cargo dependency `exchange-proto` (git tag `v1.2.0`), `[dev-dependencies]` `mapi-client` (MIT/Apache; test client only, to be confirmed in use). Estimate: 15 to 25k lines, MAPI about half. Confidence: low; it depends on how much of the ROP set Outlook really exercises.

## 3. Wiring and auth

- `main.rs` merges `exchange::router(j)` only when `P2J_EXCHANGE=on`. Off: the paths answer 404, as if the code did not exist.
- Paths (prefix not stripped by ServanaGo): `/autodiscover/*` and `/Autodiscover/*` (also `autodiscover.xml`, `autodiscover.json`), `/EWS/Exchange.asmx`, `/Microsoft-Server-ActiveSync`, `/mapi/emsmdb`, `/mapi/nspi`, `/OAB/*`.
- **Auth** (`exchange::gate`): runs before any handler. Accepts only `Basic` against `exchange_credentials` (below). No Bearer, no account password. Missing or wrong: `401` with `WWW-Authenticate: Basic realm=...` (this challenge exists only on these paths; the global "never advertise Basic" rule in JMAP/UI is untouched). Console accounts refused. Rate limit through the existing `Limiter` under key `ex:{credential_id}`; `forget_verified` and `revoke` on password change or disable, like SMTP logins.
- **App passwords** (`exchange_credentials`): per device, pinned to one account, Argon2 hash, shown once, name, last_used, created. Made on `/ui/me` by the user (superadmins and 2FA accounts included, which is the point); revocable; deleted with the account. Pattern copied from `smtp_credentials`.
- The gate resolves `acct`. Every handler takes `acct` from the gate, never from the request body or URL. Shared mailboxes are reached through `sharing::call(who=acct, owner=..)`, never by switching `acct`.

## 4. Ids

Exchange wants stable 64-bit or opaque ids; we have per-account counters (`counters`) with a type letter.

- Internal item key: `(kind, id)` where kind is one of `m` mailbox, `e` email, `a` address book, `c` contact, `l` calendar, `v` event, `t` task, `n` note-as-email (an email id).
- MAPI FID/MID: `(replid=1) << 48 | (kind_tag << 40) | id` (kind_tag fixes the namespace, so ids never collide across kinds). EWS ItemId/FolderId: base64 of `acct:kind:id`; the account is checked against the gate's `acct` and the sharing rules on every use. EAS ServerId: `kind:id`.
- ids of other accounts' shared folders carry the owner account in the EWS and MAPI forms, so the same translator serves both.
- Nothing is invented that JMAP does not already have, so a restore or a re-import keeps ids.

## 5. Folder model

A folder is a view, not a stored object.

| Exchange folder | Source |
|---|---|
| Inbox, Sent Items, Drafts, Deleted Items, Junk Email, Archive and any other mail folder | `Mailbox` rows (role maps to Exchange's well-known folder; Notes is role `notes`) |
| Calendar (default and secondary) | `Calendar` rows (kind event) |
| Contacts (default and secondary) | `AddressBook` rows |
| Tasks | the default calendar's `kind=task` objects, shown as one Tasks folder per calendar that holds tasks |
| Notes | emails in the `Notes` mailbox |
| Outlook hidden folders (Conversation Action Settings, Quick Step, ...) | created as ordinary mailboxes only when a client creates them (decided) |
| Search folders | stored as a saved restriction on a hidden mailbox-like row; evaluated as `Email/query` when read |
| Public folders | not offered (decided) |

Calendars, address books and task folders are not nested (known gap, same as Stalwart). Mail moves between mail folders only; items stay in folders of their own kind.

## 6. Item translation

All translation is pure functions: wire model <-> JMAP JSON, unit-testable with no store.

- **Mail**: the Exchange client needs a MIME body. Read: `Email/get` then the blob via `Store::blob`, converted with `exchange_proto::convert::mime` to the protocol's message model (EAS Body, EWS Message, MAPI properties). Write (draft, send, flag, move, categories, read state): `Email/set` and `EmailSubmission/set`; MIME from `convert::mime::import` and `mail-builder`. Sending goes through the normal submission path, so Postmark checks and the queue apply. A received message's subject, body and recipients stay read-only (decided, same as Stalwart).
- **Event / task**: store holds JSCalendar JSON (`calendar_events.event`). Chain: wire model <-> iCalendar (`exchange_proto::convert::ical`) <-> JSCalendar (`calcard`) <-> `CalendarEvent/set`. Meeting requests and responses go through the existing `itip` and outbound paths, not a new one. Reminders map to JSCalendar alerts.
- **Contact**: wire model <-> vCard (`convert::vcard`) <-> JSContact (`calcard`) <-> `ContactCard/set`. Photo goes in the card's `media`.
- **Note**: wire model <-> RFC 5322 message (class `IPM.StickyNote`) in the `Notes` mailbox, via `Email/import` and `Email/set` (decided).
- **MAPI extended properties** that no JMAP field holds (reminder state, categories not stored as keywords, Outlook client settings): table `exchange_props(account_id, kind, id, tag, value)`, deleted with the item (explicit delete in the same transaction as the item destroy hook, see 9).

**Verified (spike, calcard 1.2.0, our own event and contact shapes):** calcard does not round-trip our stored JSON as is, so `items.rs` carries one small normalising adapter (about 100 lines, pure functions, unit-tested both ways):

| Our stored JSON | calcard |
|---|---|
| `recurrenceRules: [..]` (plural, RFC 8984); the singular `recurrenceRule` we also accept is fine | plural is written as an opaque `JSPROP` line, not `RRULE`. Adapter hands calcard the first rule as `recurrenceRule`, and on the way back emits both forms, as `calendar.rs` already does |
| participant `email`, `sendTo.imip`, top-level `replyTo` | calcard exports them as `PARTICIPANT` sub-components with `JSPROP`, with no `ATTENDEE` or `ORGANIZER` line, which is what `exchange-proto` and Outlook read. It wants `calendarAddress` (`mailto:..`) per participant and `organizerCalendarAddress`. Adapter maps both ways |
| a single object | calcard returns a `Group` (`{"entries":[..],"version":"2.0"}`); adapter unwraps one entry |
| none | extra `iCalendar` and `vCard` bookkeeping objects appear on the way back; adapter drops them (`calendar.rs` validates known keys) |
| `timeZone: "UTC"` | comes back as `Etc/UTC`; harmless, kept |

Checked and lossless: weekly recurrence with `until`, alerts (`OffsetTrigger`), all-day events, tasks (`due`, `progress`, `percentComplete`), contacts (names, emails, phones, organisations, photo as `data:` URI in `media`). An Outlook-style iCal (ORGANIZER, ATTENDEE with PARTSTAT/RSVP, RRULE) imports to JSCalendar correctly except for the `calendarAddress` naming above.

## 7. Change tracking, sync and notification

The JMAP `changes` table (`type`, `seq`, created/updated/destroyed ids) is the one source of change truth. Exchange asks `*/changes` through `jmap_mail::call` and filters by folder.

- **ActiveSync**: SyncKey is the per-folder, per-device `seq`. A lost response is handled by persisting the previous key: table `eas_sync(account_id, device_id, folder, key, prev_seq, sent_seq, updated)`. A client sending the previous key gets the same batch again; an unknown key gets status 3 (full resync). `Ping` and `Sync` wait: held open on the store's broadcast (`store.subscribe()`, the same source `jmap_events` uses), bounded by the heartbeat limits (`HeartbeatInterval` clamp 60 to 3540 s) and by the global stream budget (below).
- **EWS**: `SyncFolderItems`/`SyncFolderHierarchy` state is the `seq` encoded in the SyncState string. Pull subscription = in-memory `{id, acct, folders, watermark, expires}` (decided: lost on restart, clients resubscribe). Streaming = `GetStreamingEvents` held on the broadcast, connection capped at 30 min, like `jmap_events` (`MAX_LIFETIME`).
- **MAPI**: ICS state is exchange-proto's idset; "changes since" is computed from the same `seq`. EMSMDB sessions and the `NotificationWait` long poll live in memory (decided); Connect after a restart works from the client's persisted ICS state. Persisted: `mapi_state(account_id, device_id, folder, idset)`, a client's last acknowledged ICS state, so cached mode does not redownload after a restart.
- **Shared limits** (one struct in `mod.rs`): total held connections, per account, per credential, max memory for in-flight bodies (the `DATA_BUDGET_KIB` pattern from `smtp.rs`), bounded request body size per protocol, bounded WBXML and XML depth (exchange-proto's own limits, set explicitly, not left at defaults).
- A destroyed item has no folder any more in the log; deletions are announced to every folder of that kind and clients ignore unknown ids (ceiling: extra traffic on very large accounts; upgrade path: store the folder in the log row).

## 8. Per-protocol surface (what is implemented, mapped to what it calls)

- **Autodiscover**: POX (Outlook and mobilesync schemas), SOAP, v2 JSON. Returns the `/mapi`, `/EWS` and `/Microsoft-Server-ActiveSync` URLs built from `P2J_PUBLIC_URL`. Answers only for addresses of this server (`account_by_email` or an alias), and the same answer for "no such address" and "wrong password" is `401`, so addresses are not enumerable.
- **ActiveSync 14.1, 16.1**: FolderSync, FolderCreate/Update/Delete, Sync (all five classes), GetItemEstimate, ItemOperations, MoveItems, MeetingResponse, Search (mailbox and GAL), ResolveRecipients, Settings (out of office = `VacationResponse`, user info), SendMail, SmartReply, SmartForward, Ping, Provision (returns an empty policy: no enforcement, no wipe, decided). Versions below 14.1 get `400`.
- **EWS (2010 SP2 to 2016)**: GetFolder, FindFolder, CreateFolder, DeleteFolder, MoveFolder, CopyFolder (mail only), UpdateFolder, FindItem, GetItem, CreateItem, UpdateItem, DeleteItem, MoveItem, CopyItem, SendItem, SyncFolderItems, SyncFolderHierarchy, GetAttachment, CreateAttachment, DeleteAttachment, ResolveNames, ExpandDL, GetUserAvailability, Get/SetUserOofSettings, Get/Set/Create/DeleteInboxRules (`UpdateInboxRules`), delegates (`Get/Add/Update/RemoveDelegate`), sharing folder operations, Subscribe/GetEvents/GetStreamingEvents/Unsubscribe (pull and streaming only), GetUserPhoto/SetUserPhoto, ConvertId. Anything else answers `ErrorInvalidOperation` (never a silent success).
- **MAPI over HTTP**: EMSMDB `Connect`, `Disconnect`, `Execute` (the ROPs Outlook uses in cached and online mode: logon, folder and message open/create/save/delete, tables and sorting, contents and hierarchy sync, FX transfer, recipients, attachments, properties, restrictions, rules, permissions, submit, read receipts, search folders, notifications), `NotificationWait`, `Bind`, `Unbind` and NSPI (`GetMatches`, `QueryRows`, `GetProps`, `ResolveNames`, `GetTemplateInfo`, `GetAddressBookUrl`), OAB download. Unsupported ROPs return the proper `ecNotSupported`/`ecError` code in the response, never drop the connection.
- **Free/busy**: a calendar query over the participants' calendars through the same availability rules JMAP uses (`include_in_availability`). Only same-domain users (the existing sharing rule); a user with no right sees only busy/free, never details.
- **Inbox rules**: translated to and from the account's active Sieve script (`jmap_sieve`), Inbox only; rules with no server-side form are kept in `exchange_props` and never run (decided gap).
- **Out of office**: `VacationResponse`. One reply for all senders (decided).
- **Delegates and shared mailboxes**: derived from `mailbox_shares` through `sharing.rs` (principal ids stay random; no enumeration). Delegates cannot send on behalf (decided). A hidden thing answers "not found", never "forbidden", as everywhere else.
- **GAL / OAB / name resolution**: from `accounts`, `aliases` and `principals`, same-domain only. OAB is generated on demand per domain from that list, cached by its change `seq`. Distribution lists are the existing aliases that have more than one target.
- **Junk email settings**: MAPI junk-rule properties read and write through `exchange_props`; actual filtering stays the existing spam tiers (decided: no new per-user filter).
- **Reminders**: JSCalendar alerts; the existing alert mailer is unchanged.
- **Read receipts**: when the incoming message asks for one at exactly one address that matches its return path, the server answers it automatically; otherwise the client asks the user (same rule as Stalwart). **Verified:** the JMAP side has no MDN support today (no `MDN/send`, no `$mdnsent` handling; only an empty `mdnBlobIds` field in `outbound.rs`). So the Exchange layer builds the receipt itself with `exchange_proto::convert::mime::mdn`, queues it through the normal submission path (Postmark rules apply), and sets the standard JMAP keyword `$mdnsent` on the message with `Email/set`. No JMAP change.

## 9. Soft delete and photos (the two requirements that reach below the translator)

- **Soft delete** (per-domain setting, off by default, default retention 2555 days, range 30 to 3650): a new table `deleted_objects(account_id, kind, id, deleted_at, expires_at, payload, deleted_by)` holds the last JMAP JSON of an event, contact or task before it is destroyed. The hook sits in the **destroy path of `calendar::event_set` and `contacts::contact_set`**, next to the way `recovery::archive` is called for mail. This is the single deliberate touch of existing code, and it is a no-op when the domain setting is off, so default behaviour is identical. It applies to every protocol, JMAP included, because "where law requires" cannot depend on which client deleted the item. Readable by superadmin only through a `/ui` page; every read writes an `audit` row; purge only by expiry (`purge_deleted` pattern); no restore by users. Domain setting table: `domain_retention(domain_id, kind_mask, days)`.
- **Photos**: `account_photos(account_id, mime, bytes, updated)`. Upload on `/ui/me`: JPEG or PNG, 256 KiB, at most 648x648, decoded and checked before it is stored, CSRF and session as every `/ui` page. Served by `GetUserPhoto`, MAPI/NSPI thumbnail, and ActiveSync `Search` GAL results (`Picture`). Same-domain visibility only. No outside lookups. Contact photos come from the card (`media`), no new table.

## 10. Schema (additive only, `CREATE ... IF NOT EXISTS`, covered by the existing additive-schema guard test)

`exchange_credentials`, `eas_sync`, `mapi_state`, `exchange_props`, `deleted_objects`, `domain_retention`, `account_photos`. No existing table or column changes, so `upgrade` rollback to the old binary keeps working.

## 11. Deploy and operations

- `install`/`upgrade`: env example gets `P2J_EXCHANGE` (off), nothing else. `doctor` gains: flag state; whether `/mapi`, `/EWS`, `/Microsoft-Server-ActiveSync`, `/autodiscover`, `/OAB` are reachable through the public URL (same check style as the existing route checks); whether `autodiscover.<domain>` resolves; whether the proxy lets a long request live (probe with the heartbeat floor).
- ServanaGo `extra_routes`: add `/mapi /EWS /Microsoft-Server-ActiveSync /autodiscover /Autodiscover /OAB`, prefix kept, with read timeouts of at least 15 minutes on them (Ping and streaming).
- Cloudflare wizard: one idempotent step creating `autodiscover.<domain>` (CNAME to the mail host), ownership comment, foreign records never changed, `doctor` reports a conflicting existing record. TLS for that name stays in ServanaGo/Caddy.
- CLAUDE.md gets an "Exchange" section after implementation (guards, test names, quirks found), as other features did.

## 12. Tests and guards (each guard gets a named test and a mutation check)

Named guard tests: `exchange_off_answers_404`; `basic_challenge_only_on_exchange_paths`; `account_password_refused_app_password_accepted`; `app_password_pinned_to_its_account`; `console_and_disabled_account_refused`; `revoked_credential_stops_open_long_poll`; `autodiscover_does_not_reveal_unknown_address`; `foreign_account_id_in_ews_mapi_is_not_found`; `shared_mailbox_rights_checked_per_operation`; `delegate_cannot_send_on_behalf`; `rules_only_on_inbox`; `quota_applies_to_exchange_writes`; `soft_delete_off_is_permanent_and_on_keeps_copy`; `deleted_objects_readable_by_superadmin_only_and_audited`; `photo_rejects_wrong_type_size_dimensions`; `long_poll_caps_total_account_and_time`; `body_size_and_xml_wbxml_depth_limits`; `schema_stays_additive`.

Layers of test:
1. Pure translators: round trips with exchange-proto fixtures (iCal, vCard, MIME, TNEF, RTF, WBXML), no store.
2. Handlers: drive the axum router with `tower::oneshot` against a `tempfile` store, like the webhook and UI tests, using recorded request/response bodies for EAS, EWS, Autodiscover.
3. MAPI: `mapi-client` 0.4.0 (client-side, MIT/Apache, Rust 1.97) as a dev-dependency over a loopback listener. **Verified from its source and README:** it takes an explicit `.endpoint(url)`, sends Basic credentials preemptively, has `danger_allow_plaintext_http()` for a loopback test, covers Connect, `RopLogon`, folders, tables, message and attachment streams, named properties and writes, and its own tests use recorded Autodiscover XML. **Not verified:** that it talks successfully to our server (nothing to talk to yet); it was written against real Exchange. Fallback: recorded ROP buffers.
4. Manual acceptance (owner, once): classic Outlook on Windows in cached and online mode, one Android device. iOS and Mac are verified through recorded traffic only (decided weaker verification).

## 13. Risks and known ceilings

- MAPI is the schedule risk: Outlook fails on one wrong property or ROP code and gives a vague error. Mitigation: unsupported things answer their proper error code, a per-session ROP trace behind `RUST_LOG` (not stored), and the recorded-buffer tests.
- Chain conversions (wire <-> iCal/vCard <-> JSCalendar/JSContact) can lose properties Exchange has and JSCalendar does not; those go to `exchange_props` where listed in 6.
- Binary size and release build time with `exchange-proto` (unmeasured, deferred): measure on the first complete build; if the cost is too high, split the three protocol modules behind Cargo features, ponytail-style, only then.
- Folder in the change log (7): extra traffic on very large accounts.
- Verified in research: calcard flavour needs the adapter in section 6; JMAP has no MDN so the Exchange layer builds receipts (section 8); `mapi-client` can be pointed at a loopback endpoint with Basic (section 12).
- Still unverified: that `mapi-client` completes Connect and a sync against our server; the release size cost; how much of Outlook's ROP set is exercised in practice.
- Deviations from `DESIGN.md` get a `ponytail:` comment in code and a line in `IMPLEMENTATION_PLAN.md` when implementation starts.

## 14. Build order inside the one pass (dependency order, not stages)

`ids` and `folders`, then `items` and `sync`, then `gate` and `autodiscover`, then `eas`, `ews`, `mapi`, `directory`; schema, `softdelete` hook, photo upload, doctor, wizard step and docs alongside. Everything lands together behind `P2J_EXCHANGE`, off by default. The first thing built and tested is the calcard adapter (section 6), with the spike's JSON samples as its first test cases.

## 15. Implementation status (what shipped, what did not)
All four protocols are implemented behind `P2J_EXCHANGE=on` and covered by tests (314 in the suite, guards mutation-checked). None has been run against a real client yet: classic Outlook, Android, iOS and Mac checks are still owed (REQUIREMENTS-exchange.md, acceptance).

Not done, or simplified (each is marked `ponytail:` in the code):
- **MAPI**: no rules translation to Sieve (rules are kept, never run); search folders (`SetSearchCriteria` answers ecNotSupported); FAI messages are not stored; fast-transfer copy, OpenEmbeddedMessage, ImportHierarchyChange, ImportMessageMove, CopyFolder, expand/collapse rows answer ecNotSupported; only flat mail folders can be created; a shared mailbox syncs new and deleted items only; change numbers are one per batch; limits are per account, not per credential (`gate` returns only the account); `exchange_props` rows are orphaned by deletes made through JMAP or by account deletion. The MDN is hand-built because `exchange_proto::convert::mime::mdn` is private.
- **EWS**: no SetUserPhoto (the codec has no request type); recurrence limited to daily, weekly, absolute monthly and yearly; received mail read-only apart from flags and categories; shared mailboxes mail only (2000-item snapshot); rules a restricted subset in the Sieve script `ews-rules`; delegates on the Inbox only; streaming connections do not end when an app password is revoked (they end at 30 minutes or when the account is disabled); free/busy reads the other user's calendar without a rights check; no sharing-folder operations, GetUserConfiguration, GetMailTips, MarkAsJunk, ArchiveItem.
- **ActiveSync**: no Find, gzip, free/busy in ResolveRecipients, calendar `FilterType`, drafts through Sync Add; a note edit changes its id; the Sent copy is always made; the Notes mailbox is created at a device's first FolderSync; `eas_*` rows are not removed with an account.
- **Soft delete and photos**: as designed (sections 9). Account deletion removes neither audit copies nor photos.
- **Not measured**: binary size delta (release build is 35 MB now) and build time before/after.
