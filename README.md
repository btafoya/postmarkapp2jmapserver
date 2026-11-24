# postmark2jmap

A single-binary mail server for people who already use [Postmark](https://postmarkapp.com) for sending and receiving. Mail comes in through Postmark's inbound webhooks, goes out through the Postmark API, lives in an embedded SQLite database, and is served to clients over [JMAP](https://jmap.io). It is built to work with [Bulwark Mail](https://github.com/bulwarkmail/webmail) (pinned at 1.19.1) and MailCraft.

> **Status: pre-release, private.** Every stage in [`IMPLEMENTATION_PLAN.md`](IMPLEMENTATION_PLAN.md) is built and has tests (170+), but it has **not yet been run against real Bulwark, a real Postmark account, or on a real host**. See [Known gaps](#known-gaps) before trusting it with mail you care about.

## What it is

- **No MTA, no IMAP, no CalDAV, no external database** (Exchange protocols are optional, see below). Postmark is the only transport (apps on the same host can submit by SMTP, optionally). One process, one SQLite file (WAL, `synchronous=FULL`), content-addressed blob files on disk.
- **Multi-user, multi-domain.** Local accounts, aliases and distribution lists, per-domain catch-all, plus-addressing, per-domain spam thresholds.
- **Domain-centric web UI** (`/ui`, server-rendered HTML + htmx, Bootstrap embedded in the binary) for superadmins, domain admins and users.
- **Hands-off Postmark and DNS setup**: the setup wizard creates the Postmark server, domain, inbound settings and webhooks, and writes the DNS records through the Cloudflare API.
- **TLS is Caddy's job.** The app speaks plain HTTP on localhost behind a reverse proxy.

## Features

| Area | What you get |
|---|---|
| **Mail** | JMAP Mail (RFC 8620/8621): mailboxes, emails, threads, search with snippets, identities, submission, vacation, quota, blob upload/download, import |
| **Filtering** | Sieve (RFC 9661) with a script editor in the UI; spam score thresholds → Junk or quarantine, with retention |
| **Contacts / Files / Calendar** | JSContact address books, FileNode files, JMAP Calendars with JSCalendar events and tasks |
| **Scheduling** | iMIP both ways: invitations, updates, cancellations and replies as real mail; calendar replies update the organizer's event and leave a notification; email reminders for single events |
| **Sharing** | Per-mailbox sharing with other users of the same domain (read, add, remove, keywords, submit); send-as with a `Sender` header; deleted-item recovery; mbox import/export |
| **Sign-in** | Password + TOTP or passkeys (WebAuthn), recovery codes, OIDC provider (code + PKCE) for JMAP clients, API tokens; superadmins must enrol a second factor |
| **Exchange protocols** | Optional (`P2J_EXCHANGE=on`): Autodiscover (POX, SOAP, JSON), ActiveSync 14.1/16.1, EWS (2010 SP2 to 2016) and MAPI over HTTP (EMSMDB, NSPI, offline address book), on the same port, for classic Outlook, Apple, Android, Thunderbird and exchangelib. Devices sign in with the account's email and an app password; everything is a translator onto the JMAP layer, so JMAP behaves as before. See [Exchange protocols](#exchange-protocols) |
| **Audit copies and photos** | Per-domain retention of deleted events and contacts (off by default, read by superadmins only, expires on its own); account photos uploaded on `/ui/exchange` |
| **Push** | EventSource and push subscriptions |
| **Operations** | `install`, `doctor`, `init`, `upgrade` (with backup and automatic rollback), `uninstall`; `/healthz`; online backup |

## How it fits together

```
 sender ──► Postmark ──webhook──► Caddy (TLS) ──► postmark2jmap ──► SQLite + blobs
                ▲                                     │   ▲
                └───────── send API ◄─────────────────┘   └── JMAP / OAuth / UI ◄── Bulwark, MailCraft, browser
```

One origin serves JMAP, OAuth, the UI and the hooks. Inbound mail is routed on Postmark's `OriginalRecipient`, deduplicated on (`MessageID`, `OriginalRecipient`), and acknowledged only after it is committed: a failure returns 5xx so Postmark retries instead of losing it.

## Requirements

- Linux with systemd (for the service; it also runs fine in the foreground).
- Rust ≥ 1.98 to build (`rustup update stable`).
- A Postmark account (its Account API token) and a Cloudflare token (Zone:DNS:Edit) for the zones you add. Both are entered in the web UI, not in the env file.
- A reverse proxy that terminates TLS (see [`deploy/Caddyfile`](deploy/Caddyfile)). `P2J_PUBLIC_URL` must be `https://` because Postmark only calls HTTPS hooks.

## Quick start

```sh
cargo build --release

# 1. put the service on the host (creates the postmark2jmap user, unit, env file, key; starts nothing)
sudo ./target/release/postmark2jmap install --dry-run        # see every step first
sudo ./target/release/postmark2jmap install \
     --public-url https://mail.example.com      # add --listen 127.0.0.1:PORT if 8080 is taken

# 2. check it, then start it
sudo postmark2jmap doctor --offline
sudo systemctl enable --now postmark2jmap

# 3. the first administrator: a username and password, no domain (password from P2J_PASSWORD or a prompt, never the command line)
sudo postmark2jmap init

# 4. sign in at https://mail.example.com/ui and enrol two-factor; under Integrations add the Postmark Account token
#    and the Cloudflare token; under Domains add a domain and run its Setup page
```

Nothing about Postmark or Cloudflare goes in the env file. Setup for each domain creates its Postmark server, a webhook login of its own, and the DNS records; every domain then sends and receives through its own server. The administrator made by `init` signs in with a username (no `@`) and can use the web UI only: it has no mailbox and is refused by JMAP and OAuth. A lost password or authenticator is fixed on the host with `postmark2jmap password <username>` or `totp-reset <username>`.

Then point Caddy at `127.0.0.1:8080`, run `doctor` again without `--offline`, and sign in from Bulwark (see [`docs/compat/bulwark.md`](docs/compat/bulwark.md) for the single-origin Docker recipe).

`install` never overwrites an existing file; a different unit or binary is reported and left alone. Later: `postmark2jmap upgrade` (backs up, swaps the binary, restarts, rolls back if the service is not healthy) and `postmark2jmap uninstall` (keeps your data unless `--purge`, which asks you to type the data path).

## Exchange protocols

Off unless `P2J_EXCHANGE=on` (then restart); off, every Exchange path answers 404. Design and the list of gaps: [`DESIGN-exchange.md`](DESIGN-exchange.md) and [`REQUIREMENTS-exchange.md`](REQUIREMENTS-exchange.md).

1. **Proxy.** Send `/mapi /EWS /Microsoft-Server-ActiveSync /autodiscover /Autodiscover /OAB` to the app (prefix kept) with a read timeout of at least 15 minutes (Ping, EWS streaming and notification waits hold requests open). Each mail domain also needs its own proxy site, with its own TLS certificate, for `autodiscover.<domain>`; the setup wizard adds only its DNS record (a CNAME to the public host) and never overwrites a record it did not create.
2. **App password.** Each device gets its own on `/ui/exchange`, or `postmark2jmap exchange <email> <device name>`. It is shown once and only works on the Exchange paths; the account password is refused there.
3. **Client.** Add an Exchange account with the email address and the app password. Windows needs classic Outlook, not the "new Outlook". If Outlook goes to a Microsoft sign-in, set `ExcludeExplicitO365Endpoint=1`, `ExcludeLastKnownGoodUrl=1`, `ExcludeHttpsRootDomain=0` and `AlwaysUseMSOAuthForAutoDiscover=0` (DWORD) under `HKCU\Software\Microsoft\Office\16.0\Outlook\AutoDiscover`.
4. **Check.** `postmark2jmap doctor` probes the paths and the `autodiscover.<domain>` DNS record. `RUST_LOG=info,postmark2jmap=debug` logs every MAPI operation and the failing ones.

Audit copies of deleted events and contacts are set per domain on `/ui/retention` (30 to 3650 days, off by default).

## Configuration

Environment only (the unit reads `/etc/postmark2jmap.env`, mode 600). See [`deploy/postmark2jmap.env.example`](deploy/postmark2jmap.env.example).

| Variable | Meaning |
|---|---|
| `P2J_PUBLIC_URL` | Public `https://` address of this server. **Required** |
| `P2J_DATA` | Data directory (default `data`; the unit sets `/var/lib/postmark2jmap`) |
| `P2J_LISTEN` | Listen address (default `127.0.0.1:8080`) |
| `P2J_SMTP_LISTEN` | Optional. `ADDR:PORT[,ADDR:PORT...]` (conventionally port 2525) for SMTP submission by apps on this host (Docker stacks, local processes); loopback, private and link-local addresses only. Logins are made on `/ui/smtp`; containers need the host firewall to allow their subnet to that port and should each use their own compose network (see `DESIGN-smtp-submission.md`) |
| `P2J_EXCHANGE` | `on` serves the Exchange protocols (Autodiscover, ActiveSync, EWS, MAPI over HTTP); anything else leaves them off |
| `P2J_KEY_FILE` | Key for encrypting stored integration tokens (the unit passes it as a systemd credential; create with `keygen <path>`) |
| `P2J_MIN_FREE_MB` | Refuse inbound mail (so Postmark retries) below this free disk (default 100) |
| `P2J_MAX_UPLOAD_MB` | Upload size cap |
| `P2J_RECOVERY_DAYS` | How long deleted mail can be restored (default 30; 0 = off) |
| `P2J_IMIP_AUTH` | `off` accepts calendar replies from unauthenticated senders (insecure) |
| `P2J_POSTMARK_URL`, `P2J_CLOUDFLARE_URL` | API base URLs (defaults are the real services; useful for tests) |
| `P2J_PASSWORD` | Password for `password` and `init` (read from here or stdin, never argv) |

## Command line

```
postmark2jmap serve                                   run the server (the default)
postmark2jmap install | doctor | init | upgrade | uninstall
postmark2jmap domain <name> | account <email> | password <email> | admin <email>
postmark2jmap alias <address|*@domain> <account>...   quota <email> <MB|->   spam <domain> <junk|-> <discard|-> [days]
postmark2jmap sieve <email> <file|-|off>   client [--first-party] <id> <redirect_uri>...   token <email>
postmark2jmap backup <empty-dir>   export <email> <new-dir>   import <email> <mailbox> <file.mbox>
postmark2jmap keygen <path>   reindex   totp-reset <email>   exchange <email> <device name>
```

Run any command with wrong arguments for its usage line.

## Security model, briefly

- Secrets (Postmark account token, Cloudflare token) are encrypted in SQLite; the key lives in a root-only file or a systemd credential. Hook and API secrets are never logged or printed.
- Basic auth is accepted but never advertised (a challenge makes browsers cache credentials); it is refused for superadmins and 2FA accounts. JMAP POST requires `Content-Type: application/json`.
- Inbound calendar replies change an event only if the sender matches the organizer/attendee and Postmark reports a valid DKIM signature from the sender's own domain.
- Sharing is checked on every request against rights that must hold in every mailbox a message is in; anything a user cannot see answers "not found".
- The service runs as an unprivileged system user with systemd hardening; admin commands run as that user so the database is never root-owned.

## Known gaps

- **Not verified in the field:** real Bulwark and MailCraft sessions, a real Postmark inbound payload (the iMIP trust check relies on `X-Spam-Tests`/`DKIM_VALID_AU`), the `Sender` header on delegated sends, Gmail/Outlook rendering of invitations, a real browser and authenticator for passkeys (`assets/passkey.js` has never run), and every deploy command on a real host.
- **Exchange protocols are barely field-tested:** classic Outlook for Windows signs in and opens the mailbox over MAPI; mail, calendar and contact sync in Outlook, sending, and every other client (Android, iOS, macOS, Thunderbird, Evolution, eM Client) have not been run against a real server. Not built: public folders, rules other than on the Inbox, send-on-behalf for delegates, device policy and remote wipe, EWS push subscriptions, rules translated to Sieve for MAPI. Full list: section 15 of [`DESIGN-exchange.md`](DESIGN-exchange.md).
- Recurring calendar series get no email reminders and recurrence is expanded by the client, not the server.
- Calendar and contacts sharing, `ShareNotification`, and push for shared accounts are not built.
- Postmark is the only transport: no inbound SMTP, no relay, no IMAP or CalDAV, by design. The one SMTP listener is submission-only for apps on the same host (`P2J_SMTP_LISTEN`); it queues into the Postmark send path, with no TLS because it never leaves the host.

Every slice records its own ceilings in [`IMPLEMENTATION_PLAN.md`](IMPLEMENTATION_PLAN.md).

## Development

```sh
cargo test      # everything: inline #[cfg(test)] modules, tempdir stores, mocked Postmark/Cloudflare
cargo build
```

- Start with [`REQUIREMENTS.md`](REQUIREMENTS.md), [`DESIGN.md`](DESIGN.md) and [`IMPLEMENTATION_PLAN.md`](IMPLEMENTATION_PLAN.md); reference material is in [`docs/`](docs/) (about 27 MB of scraped third-party pages, kept in its own commits).
- [`CLAUDE.md`](CLAUDE.md) holds the working conventions (commit rules, gotchas, test patterns).
- Guards (access, ownership, quota, trust) are tested by breaking each one and confirming a named test fails.
- The schema only ever adds (`CREATE ... IF NOT EXISTS`); a test enforces it so `upgrade` can roll back safely.

## License

AGPL-3.0-only (the Sieve engine, `sieve-rs`, is AGPL-3.0; the project and its dependencies must stay AGPL-compatible). See `Cargo.toml`. There is no `LICENSE` file in the repository yet.
