# postmark2jmap

A single-binary mail server for people who already use [Postmark](https://postmarkapp.com) for sending and receiving. Mail comes in through Postmark's inbound webhooks, goes out through the Postmark API, lives in an embedded SQLite database, and is served to clients over [JMAP](https://jmap.io). It is built to work with [Bulwark Mail](https://github.com/bulwarkmail/webmail) (pinned at 1.19.1) and [MailCraft](https://mailcraft.dev) (JMAP, or Exchange EWS through Autodiscover).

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

## Install

Static binaries for x86_64 and aarch64 Linux (musl) come with each [release](https://github.com/btafoya/postmarkapp2jmapserver/releases), with a `SHA256SUMS` file that `install.sh` checks.

```sh
curl -fsSL https://raw.githubusercontent.com/btafoya/postmarkapp2jmapserver/main/install.sh | bash -s -- --public-url https://mail.example.com
```

On a fresh host this runs `install --yes` with the flags you pass (see step 1 below); where `/usr/local/bin/postmark2jmap` already exists it runs `upgrade --yes` (backup, swap, restart, rollback if unhealthy) and then `doctor`. Pin a version with `--version vX.Y.Z`. Read the script before piping it to a shell if you prefer: it is [`install.sh`](install.sh). Maintainers: [`docs/RELEASING.md`](docs/RELEASING.md).

## Quick start (from source)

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

What you need first: a working install with at least one domain and one mailbox account (everything above), a public `https://` address, and a proxy you control. Nothing here changes JMAP, the UI or the hooks.

### 1. Turn it on

Add `P2J_EXCHANGE=on` to `/etc/postmark2jmap.env` and `sudo systemctl restart postmark2jmap`. Check from outside: `https://mail.example.com/autodiscover/autodiscover.json/v1.0/you@example.com?Protocol=ActiveSync` answers JSON, and `/Microsoft-Server-ActiveSync` answers 401 (it answers 404 while the switch is off).

### 2. Proxy

- Send these prefixes to the app, prefix kept (this is automatic if the proxy sends the whole host to the app, as [`deploy/Caddyfile`](deploy/Caddyfile) does): `/mapi`, `/EWS`, `/Microsoft-Server-ActiveSync`, `/autodiscover`, `/Autodiscover`, `/OAB` and `/oab`. If the proxy matches paths by prefix, list both spellings.
- Read timeout of at least 15 minutes: ActiveSync Ping, EWS streaming and MAPI notification waits hold a request open. Caddy sets none; ServanaGo and nginx need it set.
- **Give every mail domain its own sites for `autodiscover.<domain>` and `exchange.<domain>`** (same upstream, own TLS certificate; the Caddyfile has a commented example). Outlook, iOS and Android look at `autodiscover.` first, Evolution defaults to `exchange.` (`https://exchange.<domain>/EWS/Exchange.asmx`), and without a certificate the handshake fails.

### 3. DNS

`autodiscover.<domain>` and `exchange.<domain>` must be CNAMEs to the mail host. With Exchange on, the domain's Setup page (Run setup, needs the Cloudflare token) adds both, and re-running setup on an existing domain adds only what is missing. The wizard never overwrites a record it did not create: a foreign `autodiscover` record is reported as a conflict and you remove it yourself. Without Cloudflare, create the CNAME by hand. `postmark2jmap doctor` checks the paths and the record.

### 4. One app password per device

Sign in to `/ui`, open **Exchange devices** (`/ui/exchange`), name the device and create it; or on the host `sudo -u postmark2jmap env P2J_DATA=/var/lib/postmark2jmap postmark2jmap exchange you@example.com "Work laptop"`. The password is shown once and is stored hashed; it works on the Exchange paths only, and the account password is refused there. Delete it on the same page to revoke the device. A photo for the account (JPEG or PNG, up to 256 KiB and 648 by 648) is uploaded on that page too.

### 5. Add the account on the device

Use the full email address as the user name and the app password as the password. Only classic Outlook for Windows has been run against this server; the other rows are the clients' normal Exchange flows and may need adjusting. The server name is found by Autodiscover; if a client asks, it is `mail.example.com`.

| Client | How |
|---|---|
| **Outlook for Windows** | Classic Outlook only (turn off "New Outlook"). File, Add Account (or Control Panel, Mail, E-mail Accounts, New), enter the address and the app password. If it goes to a Microsoft sign-in, set these DWORD values under `HKCU\Software\Microsoft\Office\16.0\Outlook\AutoDiscover` and restart Outlook: `ExcludeExplicitO365Endpoint=1`, `ExcludeLastKnownGoodUrl=1`, `ExcludeHttpsRootDomain=0`, `AlwaysUseMSOAuthForAutoDiscover=0`. It uses MAPI over HTTP, then EWS |
| **iPhone, iPad** | Settings, Mail, Accounts, Add Account, Microsoft Exchange; email and password, then Configure Manually if asked and enter `mail.example.com` (ActiveSync) |
| **Android** (Gmail, Samsung Email, Nine) | Add account, Exchange or "Exchange and Office 365"; email, app password, then **Manual setup / Advanced settings**. User name is the full email address (`you@example.com`); the **Domain** field can stay empty (a `DOMAIN\user` sign-in is accepted too: `example.com\you` and `example.com\you@example.com` both mean `you@example.com`). Server `mail.example.com`, SSL on |
| **Mac** (Mail, Calendar, Contacts) and **Outlook for Mac** | Add an Exchange account with the address and app password (EWS) |
| **Thunderbird, Evolution, eM Client** | Exchange (EWS) account; Thunderbird calendars and contacts need TbSync (ActiveSync) |
| **[MailCraft](https://mailcraft.dev)** (desktop) | Add an Exchange (EWS) account with the address and app password; it finds `https://mail.example.com/EWS/Exchange.asmx` through Autodiscover (`EXPR` block), so leave Server settings empty. Works against this server (verified on v1). Its GitHub page: <https://github.com/ZIDAN44/mailcraft> |
| **exchangelib** | `Credentials(email, app_password)` with `Configuration(service_endpoint="https://mail.example.com/EWS/Exchange.asmx", auth_type=BASIC)` |

An address is answered only for the account's own address or an alias that delivers to it. Notes appear as a Notes folder (emails in a mailbox with role `notes`, made when a client first asks); tasks are the default calendar's tasks.

### 6. Audit copies (optional)

Where the law requires a record of deleted events and contacts, open **Audit copies** (`/ui/retention`) as a superadmin and set days for the domain (30 to 3650; 2555 is seven years; empty is off). The last stored version of everything deleted from the domain's accounts, by any client, is kept until it expires; only a superadmin can read it, each read is audited, and nobody can restore or remove a copy early. Deletions made before it was turned on leave nothing.

### Troubleshooting

- 404 on every path: `P2J_EXCHANGE` is not `on` or the service was not restarted. 401 on a path with a browser: normal, the client sends credentials.
- TLS error on `autodiscover.<domain>`: no site or certificate for that host (step 2). Check with `curl -v https://autodiscover.<domain>/`.
- A client signs in but shows nothing or an odd error: `RUST_LOG=info,postmark2jmap=debug` in a systemd drop-in logs every MAPI operation and the failing ones; the normal log shows only HTTP status codes.
- Android Exchange cannot sign in: open Advanced settings, set the user name to the full email address (Domain empty, or the mail domain) and use an app password, not the account password.
- MailCraft says "The server answered without the address of Exchange Web Services": the server is older than the fix that sends the EWS URL in an `EXPR` block (MailCraft ignores `EXHTTP`); upgrade, or type `https://mail.example.com/EWS/Exchange.asmx` under Server settings.
- The CLI says "No mailbox account has that address" for an account that exists: `P2J_DATA` was not set, so it opened an empty `./data`.
- Status and gaps: [`DESIGN-exchange.md`](DESIGN-exchange.md) section 15 and the Known gaps below.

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

AGPL-3.0-only (the Sieve engine, `sieve-rs`, is AGPL-3.0; the project and its dependencies must stay AGPL-compatible). See [`LICENSE`](LICENSE) and `Cargo.toml`.
