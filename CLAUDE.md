# postmark2jmap

Rust single-binary mail server: Postmark in/out, SQLite (rusqlite), JMAP (Bulwark/MailCraft clients). Read `REQUIREMENTS.md`, `DESIGN.md`, `IMPLEMENTATION_PLAN.md` first; reference docs live in `docs/`.

## Commands
- `cargo test` - all tests (inline `#[cfg(test)]`, tempdir stores)
- `cargo build` - a full clean build takes about 1 min; `target/` stays around 350 MB
- Local server to click through: `P2J_DATA=<dir> P2J_KEY_FILE=<dir>/key P2J_PUBLIC_URL=http://127.0.0.1:18111 P2J_LISTEN=127.0.0.1:18111 target/debug/postmark2jmap serve` (`keygen`, then `domain <name>`, `account <email>`, `P2J_PASSWORD=.. password <email>` first). Superadmins cannot reach the admin pages without enrolling 2FA, so test those as a domain admin: `sqlite3 <dir>/db.sqlite "INSERT INTO domain_admins SELECT id, domain_id FROM accounts WHERE email='..'"`
- Browser checks (Playwright): assets are served `max-age=86400`, so re-check a changed asset with `?v=2`; a failed login swaps in a fresh form with the email field empty

## Gotchas
- mail-parser 1.x: addresses via `AddressList::mailboxes()` (`name()`/`address()`), `In-Reply-To`/`References` are `Option<TextList>` (`.iter()`), attachments via `attachments().len()`; there is no `MimeHeaders`
- rusqlite cannot bind `u64`/`usize`; cast ids and sizes to `i64` in `params![]`
- serde `rename_all = "PascalCase"` turns `message_id` into `MessageId`; Postmark sends `MessageID`, so rename it explicitly

## Git
- `origin` is `btafoya/postmarkapp2jmapserver`, branch `main`
- Commit only after `cargo test` passes; terse bullet messages, author Brian Tafoya, no attribution lines
- After `cargo fmt` reflows a file, re-read it before an `Edit` that spans reflowed lines (the match fails otherwise)
- Mutation checks: mark the break with `// MUTATION`, then `grep -rn MUTATION src/` before committing
- Background security-review findings: verify each against the code first; if valid fix it with a regression test and its own commit, if not say why (several were not exploitable as stated)
- `docs/` is 27 MB of scraped third-party pages (incl. Stalwart's own `docs/rfc/CLAUDE.md`); keep those in their own commit. `docs/RELEASING.md` and `docs/compat/` are ours and commit with the code

## Environment
- Needs rustc >= 1.98 (mail-parser 1.x); on bee the default is 1.97.1, so use `cargo +1.100.0 ...` (`rustup update stable` was avoided)
- Code is rustfmt-clean (default settings): run `cargo +1.100.0 fmt` before committing; `.git-blame-ignore-revs` hides the baseline commit (`git config blame.ignoreRevsFile .git-blame-ignore-revs`)
- Machine (bee): 16 cores, 30 GB RAM, `/home` ~78% full; builds use every core (no `.cargo/config.toml`)
- Piping cargo into `tail` hides its exit status; capture `$?` or `set -o pipefail`
- Long cargo runs: use `run_in_background`; the editor's rust-analyzer `cargo check` also holds the target lock, so builds queue behind it
- The sandbox refuses `rm -f "$VAR/..."`; write `"${VAR:?}/..."` or a literal path. A quoted `*.db` in `sqlite3` creates a file with that literal name
- Never `pkill -f cargo` (the pattern matches the shell running it); kill by PID or anchored `pgrep -f '^/.*bin/cargo test$'`

## Postmark inbound (verified in `docs/external/postmark/`)
- Route on `OriginalRecipient`, not To/Cc (Bcc is mostly absent); plus-tags deliver to the base user
- Dedupe key is (`MessageID`, `OriginalRecipient`), not `MessageID` alone
- Webhook replies: 200 ok/duplicate, 403 permanent reject (Postmark stops retrying), 5xx transient (retries ~10.4 h)
- `RawEmail` is only present when `RawEmailEnabled` is set on the Postmark server; missing it is a 5xx config error

## Integrations
- Env: `P2J_KEY_FILE` (or systemd credential `p2j-key`; create with `keygen <path>`), `P2J_POSTMARK_URL` (default api.postmarkapp.com, used for sending and management), `P2J_CLOUDFLARE_URL` (default api.cloudflare.com/client/v4), `P2J_PUBLIC_URL` must be https for Postmark webhooks. No Postmark/Cloudflare env vars exist: the Account and Cloudflare tokens are entered on `/ui/integrations`, and per domain the wizard stores `pm_server_token/<domain>` (read at send time) and `pm_hook_secret/<domain>` (hook Basic login: user = the domain, and a hook may only touch that domain's mail) in the vault
- Console admin (`init`): a superadmin with no domain, no mailbox and a username login (no `@`; `Store::is_console`); `authenticate_header` refuses it on JMAP/userinfo, `sendable` is empty for it. Domain mail goes out only when the From domain has a server token and, if a setup report exists, DKIM/Return-Path are verified (`wizard::sending_blocked`); otherwise it stays queued with a reason
- Wizard (`wizard.rs`): idempotent steps, stops at the first one that cannot finish; Cloudflare records we create carry the ownership comment and are the only ones ever changed; a foreign MX is never overwritten (use an inbound subdomain); Postmark rejects `InboundDomain` (error 610) until the MX is visible, so DNS is written first
- Test mocks for both APIs live in `cloudflare::tests` and `pm_admin::tests` (`pub(crate)`). Never lock the same std Mutex twice in one expression: it deadlocks and hangs the run
- The `postmark` crate is not used: it cannot set or read the inbound settings

## SMTP submission (`smtp.rs`, `DESIGN-smtp-submission.md`)
- Optional listener for apps on the same host, off unless `P2J_SMTP_LISTEN` (loopback/private addresses only; a bad value stops the start). Logins live in `smtp_credentials` (superadmin makes them on `/ui/smtp`): each is pinned to a mailbox account and ONE From address, so mail is stored in that account's Sent and queued under it via `outbound::queue_many_id`
- Guards, each with a named test in `smtp::tests`: auth before MAIL, MAIL FROM = the login's address (an alias of the mailbox is fine; re-checked with `can_send_as` at every MAIL FROM), From header checked by `build_payload`, domain must be ready (`domain_ready`), 50 recipients, size cap, hourly cap from `smtp_log`. Never buffer past a cap: `read_line` bounds every line. The session is generic over the stream, so tests use `tokio::io::duplex`
- Limits live in `Timeouts` (idle / pre-login / transfer / session), `MAX_PER_IP`, `MAX_CONNS`, `DATA_BUDGET_KIB`; tests shrink `srv.timeouts` and `srv.data_budget`. Containers need a host firewall rule (v1 runs ufw) and `doctor` says so; a trickling client must hit a total deadline, not only the per-line idle timeout
- Plain SMTP by design (no TLS in the app); do not add a public bind address

## Exchange protocols (`src/exchange.rs`, `src/exchange/`, `DESIGN-exchange.md`, `REQUIREMENTS-exchange.md`)
- Off unless `P2J_EXCHANGE=on` (main.rs merges the router only then; off, every path answers 404). Wire formats come from Stalwart's `exchange-proto` and `calcard` (git dependency, tag v1.2.0, `AGPL-3.0-only OR SEL`; ported Stalwart logic keeps its SPDX copyright line and `AGPL-3.0-only`). Needs network for the first fetch; `cargo vendor` for offline builds
- Everything is a translator onto the JMAP method layer: reads and writes go through `exchange::model::Acct::call` (= `jmap_mail::call`), never straight to mail, calendar or contact tables, so quota, sharing, recovery and the `changes` log apply. Sync watermarks are JMAP states (`Acct::state`, `Acct::changes`). The only existing code touched on purpose: `softdelete::keep` in the destroy path of `calendar::event_set` and `contacts::contact_set` (a no-op unless the domain has a `domain_retention` row)
- Auth: `exchange::gate` = HTTP Basic with the account's email and an app password (`exchange_credentials`, Argon2, shown once, made on `/ui/exchange` or `postmark2jmap exchange <email> <device>`). The account password is never accepted here; the Basic challenge is sent on these paths only; limiter key `ex:{email}`
- Autodiscover: POX (Outlook and MobileSync), SOAP, JSON v2 (JSON needs no sign-in, like Microsoft's). An address is answered only for the account's own address or an alias that delivers to it; anything else answers like an unknown address (`owns`)
- Notes are emails in the mailbox with role `notes` (`model::ensure_notes`, made only when a client asks); a Tasks folder is the default calendar's `Task` objects (`t` + the calendar id's digits). calcard wants the JSCalendar 2.0 draft shapes, the store keeps RFC 8984 ones: `model::{jscal_to_ical, ical_to_jscal}` normalise (plural `recurrenceRules` vs `recurrenceRule`, `email`/`sendTo` vs `calendarAddress`, `Group` wrapper)
- Audit copies (`softdelete.rs`): per-domain retention (30 to 3650 days, off by default), superadmin reads them on `/ui/retention` (each read audited), purged only by expiry. Account photos (`photos.rs`): JPEG or PNG, 256 KiB, 648 px, set on `/ui/exchange`, header-checked not decoded
- Wizard adds `autodiscover.<domain>` and `exchange.<domain>` (Evolution's default host; CNAME to the public host, ownership comment, a foreign record is a conflict) only when `Integrations.exchange` is on; `doctor` probes the Exchange paths for a 404 and `autodiscover.<domain>` DNS only when `P2J_EXCHANGE=on`
- ServanaGo `extra_routes` must also send `/mapi /EWS /Microsoft-Server-ActiveSync /autodiscover /Autodiscover /OAB` (prefix kept) with a read timeout of at least 15 minutes (Ping, EWS streaming, NotificationWait). Each mail domain also needs its OWN proxy site for `autodiscover.<domain>` (same upstream and routes, own TLS certificate): the wizard adds only the DNS record, and without the site the handshake fails (seen on v1)
- Debugging a client: `RUST_LOG=info,postmark2jmap=debug` (a systemd drop-in) logs every MAPI ROP and each failing one; the HTTP log shows only status codes. A ROP that "succeeds" can still carry per-property problems (the Outlook "no permissions" error was access-denied on SetProperties). The admin CLI needs `sudo -u postmark2jmap env P2J_DATA=/var/lib/postmark2jmap postmark2jmap ...`: without `P2J_DATA` it opens an empty `./data`
- Windows Outlook needs classic (not "new Outlook"); setup found Autodiscover only with `ExcludeExplicitO365Endpoint=1`, `ExcludeLastKnownGoodUrl=1`, `ExcludeHttpsRootDomain=0`, `AlwaysUseMSOAuthForAutoDiscover=0` under `HKCU\Software\Microsoft\Office\16.0\Outlook\AutoDiscover`

## Web UI
- 2FA (`totp.rs`): superadmins are confined to `/ui/me` until enrolled (`gated` vs `gated_open`); Basic auth is refused for superadmins and 2FA accounts; `login_2fa` is the one sign-in path for UI and OAuth. Tests enrol superadmins via `enrol()` and compute codes with `totp::code_at`
- `/ui/*` (Bootstrap 5.3 + htmx, askama templates in `templates/`, assets vendored in `assets/` with `SHA256SUMS`); every page goes through `ui::gated` (origin, session, CSRF, then handler). Flash messages live in the session row, never in URLs
- Session login paths: `auth::login_2fa` (password + code/passkey) and `auth::login_with_passkey` (alone) both end in `ui::new_session`; any new sign-in path must too, and must count attempts on the `2fa:{acct}` limiter key
- Anything that changes a password or disables an account must call `limiter.forget_verified()` and `revoke_sessions`, or cached logins keep working for 60 s
- Queued mail re-checks the account and sending address at send time (`send_due`)

## Stats and log (`src/events.rs`, `src/ui/stats.rs`, `DESIGN-stats.md`)
- `/ui/stats` and `/ui/log`: superadmin sees all, a domain admin only their domains (scope is applied in SQL via `events::Scope`), anyone else 404. Tables `signin_events`, `signin_unknown` (names with no account: counted per day, path and IP, never stored), `mail_events`; 30 days, pruned on every 256th insert
- `events::signin` / `events::mail` are best effort and never fail the caller. Sign-in hooks sit at the call sites (ui login and passkey, oauth, `jmap::auth`, userinfo, `exchange::gate`, smtp AUTH), not inside `auth::login`; `Login::BadCode` is a password-right, code-wrong result that callers treat like `Invalid`
- Client IP: `events::stamp` middleware sets the `x-p2j-client-ip` header (strips any client-sent copy) from the peer, or from the LAST `X-Forwarded-For` entry when the peer is loopback; read it with `events::ip_of(&headers)`. Tests have no middleware, so they set the header themselves
- Inline SVG and `<style>` in served assets are blocked by the CSP (`style-src 'self'`): use presentation attributes plus classes in `ui.css`; no inline `on*` handlers either
- A plain form POST arrives with `Origin: null` (Referrer-Policy no-referrer), so `hx-boost` on login is what makes `same_origin` pass; `nav.js` swaps 4xx HTML bodies in so failed sign-ins show their message

## Sharing, calendar, recovery
- Sharing (`sharing.rs`): every method still runs against ONE account; a request for another user's account goes through `sharing::call`, which re-reads rights per request. Rights must hold in EVERY mailbox a message is in; hidden things answer `notFound`, never `forbidden`/`invalidProperties` (no existence oracle). Mailbox ids named in filters are rewritten by `narrow_filter`
- Same-domain only; principal ids are random (no enumeration); `principals:owner` is NOT advertised (Bulwark reads it as a Stalwart-1.0 marker)
- iMIP inbound (`itip::process_itip`): sender must equal organizer/attendee, mail needs `DKIM_VALID_AU` in EVERY `X-Spam-Tests` copy, exactly one From address; `P2J_IMIP_AUTH=off` disables the check
- Deleted mail is kept in `deleted_emails` (`P2J_RECOVERY_DAYS`, default 30, 0 = off), NOT counted in quota but capped at it; restore re-checks quota
- Schema must stay additive (`CREATE ... IF NOT EXISTS` only): a test guards it because `upgrade` rollback runs the old binary on a newer database
- Passkeys: two uses. Second factor: carried in the `code` field as `passkey:<json>` (OAuth page, changing passkeys; adding/removing needs password AND the existing second factor). Alone: `/ui/login/passkey/{options,finish}` (`login_with_passkey`), discoverable credential with user verification required (`require_uv`), challenges kept under account 0 (`ANONYMOUS`); registration asks for `residentKey: required`. `assets/passkey.js` changes must update `assets/SHA256SUMS`

## Deploy commands (`install.rs`, `doctor.rs`, `init.rs`, `upgrade.rs`, `uninstall.rs`)
- Static system user `postmark2jmap` (not DynamicUser); env file is 0600 root (systemd reads it as root); admin CLI runs as the service user via `runuser` so the DB is never root-owned
- Never overwrite, `--dry-run` writes nothing, secrets never printed; `doctor` opens the DB `immutable=1` and reads only the STATUS of Postmark's `GET /server` (its body lists API tokens)
- All have run on a real host (v1, Ubuntu 24.04) except the `upgrade` rollback path, which is covered only by tests: never run it against the live service
- Real-host quirks: systemd hands a `User=` service its credential as 0440 root:root plus an ACL (no 0600 check on that path); `P2J_LISTEN` in the env file overrides the unit's `Environment=` (use `install --listen` when 8080 is taken); `doctor` opens the DB with `mode=ro` when `-wal`/`-shm` exist (a live service), `immutable=1` only when stopped; `upgrade --force` goes past health-check problems
- Production: v1 runs it at `mail.tafoya.id` (127.0.0.1:18097) with Bulwark in `/opt/stacks/bulwark` (127.0.0.1:18098) behind one ServanaGo site whose `extra_routes` send `/jmap /oauth /ui /hooks /.well-known/{jmap,openid-configuration,oauth-authorization-server}` to the app (the prefix is not stripped). Deploy = `cargo +1.100.0 build --release`, `scp` to `v1:/tmp/postmark2jmap.new`, then `ssh v1 'chmod +x /tmp/postmark2jmap.new && sudo /tmp/postmark2jmap.new upgrade --yes; sudo postmark2jmap doctor'` (no tty needed; `doctor` shows 32 Exchange DNS warnings and 0 problems, 0 problems is the pass mark). After a tagged release, `curl -fsSL https://raw.githubusercontent.com/btafoya/postmarkapp2jmapserver/main/install.sh | bash` on v1 does the same upgrade. Secret steps (`init` password, Bulwark `.env`) are the owner's; `init` needs a real terminal (`ssh -t` from a shell, not the `!` prefix)
- Tests use a staged `--root` temp tree with stand-in `systemctl`/`useradd`/`runuser` scripts (`install::tests::fixture`, `doctor::tests::fixture`, `script()`); overrides `P2J_SYSTEMCTL|USERADD|USERDEL|RUNUSER|JOURNALCTL`

## Release (`.github/workflows/release.yml`, `install.sh`, `scripts/release.sh`, `docs/RELEASING.md`)
- `scripts/release.sh X.Y.Z` bumps `Cargo.toml`, runs fmt and test, commits and tags; push `main` and the tag. The workflow fails if the tag differs from the `Cargo.toml` version
- CI builds static musl binaries for x86_64 and aarch64 on native runners (musl-tools), checks them with `install --dry-run --root <tmp>` (the binary has no `--version`), and publishes them with `SHA256SUMS` and `install.sh`
- `install.sh` (served from `main`): verifies the checksum, then `install --yes` on a fresh host or `upgrade --yes` plus `doctor` where the binary exists. Flags other than `--version` pass through to the binary, and `upgrade` rejects install-only flags
- Release profile has lto and strip; mimalloc is the global allocator (musl's is slow)
- Ran: v0.2.0 (both musl builds pass the static + `install --dry-run` check). `file` reports musl PIE as "static-pie linked", not "statically linked" (the check accepts both). v0.2.0 was retagged once after that fix; no release existed for the old tag
- Not yet run: `install.sh` against a published release, and a live `upgrade` rollback through it

## Direct SMTP inbound and DNS ownership (`DESIGN-mail-dns.md`, `REQUIREMENTS-{smtp-inbound,dns,servanago}.md`)
- Delivery is one function, `ingest::deliver`, shared by the Postmark webhook and the MX listener (`mx.rs`). Dedupe keys: Postmark id (old key, kept) plus the Message-ID header, so a mail seen on both paths is stored once; `Delivery.dedupe` is `Option<Vec<key>>`. Tests that reuse one raw message under many Postmark ids must vary its Message-ID (`webhook::tests::post` does)
- Per domain `domain_mail` (mode postmark|direct|both, SPF all, DMARC, MTA-STS, report account, greylist; no row = Postmark defaults), edited at `/ui/domains/{id}/mail` or `domain-mode` / `domain-mail`. A report account gets `dmarc@` and `tlsrpt@` aliases; `reports.rs` reads what arrives there (bounded unpack, 30 days). `enforce` MTA-STS is refused in `both`
- MX listener (off unless `P2J_MX_LISTEN`; needs `P2J_MX_HOSTNAME` and a certificate pair that only gets read, default ServanaGo's export dir): strict CRLF (bare LF closes), sender-supplied `X-Spam-*`, `X-P2J-*`, `Received-SPF` and our own `Authentication-Results` are stripped before `verdict.rs` (mail-auth: SPF, DKIM, DMARC) stamps its own. Reject comes after DATA (550 for DMARC reject, 451 for a DNS temp error); `p=quarantine` raises the score to the domain's Junk threshold. `gate.rs`: greylist, connection rate, ban after 25 unknown recipients; `P2J_MX_ALLOW`. Events reuse `in_ok`/`in_reject`... with detail starting `smtp`
- Not done (ponytail): ARC, reverse-DNS and DNSBL scoring, DMARC `pct`, SMTPUTF8, BDAT, certificate expiry and PTR checks in `doctor`, ServanaGo clean-up in the UI (`web_sites::remove` exists), a `decision` flag on step reports. Content-hash dedupe only matches SMTP retries
- DNS: every record we write carries `managed by postmark2jmap @ <host>` (`dnsmgr::Owner`, host = `P2J_HOSTNAME` or the public URL host, refused over 100 chars). Only Ours and Legacy (host-less) are ever changed or deleted; other-host, ServanaGo and foreign records are reported. `cloudflare::Key` (Name | Set | Prefix) decides how a wanted record finds its counterpart; a CNAME never shares a name with another type. Wizard step 9 `Mail DNS` (SPF, DMARC, TLS-RPT, MTA-STS id, CAA) never gates `Report::ready` (only the first 8 steps do); a foreign SPF/DMARC becomes a proposal (`dnsprop.rs`, adopt re-reads the record: compare-and-set). Mode changes demote our Postmark MX (20 in both, 90 in direct); clean-up lists owned unwanted records, SPF/DMARC/CAA only on request; take-over re-tags only the comment
- ServanaGo (`servanago.rs`, `web_sites.rs`, step 10): scoped MCP token in the vault (`servanago_token`), contract in `../Servanago/docs/contract`; sites are ours when the first notes line is our owner comment and the second `role: ...`. With a token the Exchange CNAMEs are not written (ServanaGo writes the addresses); without one Exchange behaves as before. Its mock (`servanago::tests`) answers in SSE like the real one
- Flaky under parallel `cargo test`: tests that run freshly written scripts (`install`, `uninstall`) can hit "text file busy"; rerun before suspecting a change

## Docs
- `docs/compat/bulwark.md`: how to run the pinned Bulwark against the server (Docker + single-origin Caddy) and what it needs
- `docs/compat/mailcraft.md`: MailCraft (<https://mailcraft.dev>) over Exchange EWS (Autodiscover must give an `EXPR` block with `EwsUrl`; `EXHTTP` is ignored) and JMAP
- `docs/external/{postmark,cloudflare,bulwark}`: Postmark/Bulwark pages are raw HTML (no pandoc; strip with `perl -0pe 's/<[^>]+>/ /g'`), Cloudflare pages are markdown via `<url>index.md`
- `docs/mailcraft/`: a second JMAP client to test against (needs CORS, same-origin session URLs)

## Disk hygiene
- After every `cargo build|test|check`: `cargo clean -p postmark2jmap && rm -rf target/debug/incremental` (keeps compiled deps)
- `.claude/cleanup.sh` does this automatically via a PostToolUse hook; it skips when a build holds the lock
- A bare `cargo clean` is fine when idle (rebuild is minutes now that RocksDB is gone); dev profile uses line-tables-only debug info to keep `target/` small

## Conventions
- No TLS listener in the app (Caddy terminates inbound TLS); outbound HTTPS to Postmark/Cloudflare uses reqwest with rustls as normal
- License is AGPL-3.0 (sieve-rs); project and dependencies must stay AGPL-compatible
- Ids are hex with a type letter (e/m/t/b); one SQLite connection behind a mutex; schema in `src/store.rs`; blobs are fsynced files under `<data>/blobs/` written before the row that names them
- CLI: `serve|keygen|account|password|client|token|domain|alias|admin|quota|spam|sieve|reindex|backup|export|import|totp-reset|exchange|install|doctor|init|upgrade|uninstall`; `install|doctor|init|upgrade|uninstall` are dispatched in `main.rs` before `Store::open` so they never create a `data/` dir; `password` reads `P2J_PASSWORD` or stdin (never argv); `client [--first-party] <id> <redirect_uri>...` registers a public OIDC client (exact redirect match, PKCE S256 only; first-party is opt-in and a re-registration keeps the flag)
- Auth: Basic is accepted but never advertised in `WWW-Authenticate` (a challenge makes browsers cache and replay credentials cross-site); `POST /jmap` requires `Content-Type: application/json`
- Tests: store/ingest tests use `tempfile` stores; webhook tests drive the axum router with `tower::ServiceExt::oneshot`
- Guards (access, ownership, quota, trust) get a mutation check: break the guard, confirm a named test fails (a survivor means the test is weak or the guard is redundant: say which). Software authenticator for passkey tests: `webauthn::tests::Authenticator`
- `txn` closures hold the store lock: never call store methods or `read` inside one
- Editing: perl replacement text with `$1{...}` is read as a hash subscript (use `${1}` or the Edit tool); askama escapes `<` as `&#60;`
- Deviations from DESIGN.md are marked `ponytail:` in code; the plan lists them in `IMPLEMENTATION_PLAN.md`
