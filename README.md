# postmark2jmap

A small mail server for people who already use [Postmark](https://www.postmarkapp.com/?via=tafoya). [Postmark](https://www.postmarkapp.com/?via=tafoya) receives and sends your mail. postmark2jmap stores it in SQLite and serves it to your mail client over [JMAP](https://jmap.io).

A single binary mail server for use with [Postmark](https://www.postmarkapp.com/?via=tafoya) for sending and receiving. Mail comes in through [Postmark](https://www.postmarkapp.com/?via=tafoya)'s inbound webhooks, goes out through the [Postmark](https://www.postmarkapp.com/?via=tafoya) API, lives in an embedded SQLite database, and is served to clients over [JMAP](https://jmap.io). It is built to work with Outlook 365, Evolution, [Bulwark Mail](https://github.com/bulwarkmail/webmail) and [MailCraft](https://mailcraft.dev) (JMAP, or Exchange EWS through Autodiscover).

## What you get

- **Many users and domains.** Accounts, aliases, distribution lists, catch-all, plus-addressing and per-domain spam thresholds.
- **A web UI at `/ui`** for superadmins, domain admins and users. It is plain server-rendered HTML with htmx, built into the binary.
- **Setup that does itself.** The wizard creates the [Postmark](https://www.postmarkapp.com/?via=tafoya) server, domain, inbound settings and webhooks, and writes the DNS records through Cloudflare.
- **Mail, contacts, files and calendars** over JMAP: mailboxes, search, identities, submission, vacation replies, quota, contacts, files, and calendars with real invitation emails (iMIP) in both directions.
- **Filtering.** Sieve scripts with an editor in the UI, plus spam thresholds that send mail to Junk or quarantine.
- **Sharing.** Share a mailbox with other users on the same domain, send as someone else, restore deleted mail, import and export mbox files.
- **Sign-in options.** Password with TOTP or passkeys, recovery codes, an OIDC provider for JMAP clients, and API tokens. Superadmins must enrol a second factor.
- **Exchange protocols (optional).** Autodiscover, ActiveSync, EWS and MAPI over HTTP, for classic Outlook, Apple, Android and Thunderbird. See [docs/exchange.md](docs/exchange.md).
- **SMTP and MX (optional).** Apps on the same host can submit mail by SMTP. A direct MX listener can receive mail without [Postmark](https://www.postmarkapp.com/?via=tafoya). Both are off unless you turn them on.
- **Operations.** `install`, `doctor`, `init`, `upgrade` (with backup and automatic rollback) and `uninstall`; a `/healthz` endpoint; online backup.

TLS is Caddy's job. The app speaks plain HTTP on localhost behind a reverse proxy.

## How it fits together

```
 sender ──► Postmark ──webhook──► Caddy (TLS) ──► postmark2jmap ──► SQLite + blobs
                ▲                                     │   ▲
                └───────── send API ◄─────────────────┘   └── JMAP / OAuth / UI ◄── Bulwark, MailCraft, browser
```

One origin serves JMAP, OAuth, the UI and the webhooks. Inbound mail is routed on [Postmark](https://www.postmarkapp.com/?via=tafoya)'s `OriginalRecipient` and deduplicated on (`MessageID`, `OriginalRecipient`). The server answers [Postmark](https://www.postmarkapp.com/?via=tafoya) only after the mail is committed. If anything fails it returns 5xx, so [Postmark](https://www.postmarkapp.com/?via=tafoya) retries instead of losing the message.

## Before you start

You need:

- A Linux host with systemd. The server also runs fine in the foreground.
- A [Postmark](https://www.postmarkapp.com/?via=tafoya) account and its Account API token.
- A Cloudflare token with Zone:DNS:Edit for the zones you add.
- A reverse proxy in front of the app. It is required: the app has no TLS of its own. Caddy, NGINX and [ServanaGo](https://github.com/Servanago/Servanago) work; see [docs/proxy.md](docs/proxy.md) for what the proxy must do and a config for each.
- A public `https://` address for the server. [Postmark](https://www.postmarkapp.com/?via=tafoya) only calls HTTPS webhooks.

You enter the two tokens in the web UI later. They do not go in the env file.

## Install

Each [release](https://github.com/btafoya/postmarkapp2jmapserver/releases) ships static binaries for x86_64 and aarch64 Linux, with a `SHA256SUMS` file that `install.sh` checks.

```sh
curl -fsSL https://raw.githubusercontent.com/btafoya/postmarkapp2jmapserver/main/install.sh | bash -s -- --public-url https://mail.example.com
```

On a fresh host this runs `install --yes`. It creates the `postmark2jmap` user, the systemd unit, the env file and the encryption key, and starts nothing. If `/usr/local/bin/postmark2jmap` already exists, the script runs `upgrade --yes` instead (backup, swap, restart, roll back if unhealthy) and then `doctor`.

**Debian and Ubuntu:** nothing extra to install beyond `curl`. The release binaries are static (musl), so they have no glibc requirement and run on any Debian or Ubuntu release with systemd. There is no `.deb`; `install.sh` and `postmark2jmap upgrade` handle installing and upgrading.

Pin a version with `--version vX.Y.Z`. Add `--listen 127.0.0.1:PORT` if port 8080 is taken. To read the script before running it, see [`install.sh`](install.sh).

## Set it up

1. **Check, then start the service.**

   ```sh
   sudo postmark2jmap doctor --offline
   sudo systemctl enable --now postmark2jmap
   ```

2. **Create the first administrator.** Pick a username (no `@`) and a password. The password comes from `P2J_PASSWORD` or a prompt, never the command line.

   ```sh
   sudo postmark2jmap init
   ```

   This administrator uses the web UI only. It has no mailbox, and JMAP and OAuth refuse it.

3. **Set up the reverse proxy.** Send the whole host to `127.0.0.1:8080` (or your `--listen` address), with TLS, no response buffering and `X-Forwarded-For` added. Copy [`deploy/Caddyfile`](deploy/Caddyfile) or [`deploy/nginx.conf`](deploy/nginx.conf), or follow [docs/proxy.md](docs/proxy.md) for ServanaGo. Then run `sudo postmark2jmap doctor` again without `--offline`.

4. **Sign in at `https://mail.example.com/ui`** and enrol two-factor.

5. **Add your tokens.** Under **Integrations**, enter the [Postmark](https://www.postmarkapp.com/?via=tafoya) Account token and the Cloudflare token.

6. **Add a domain.** Under **Domains**, add it and run its **Setup** page. Setup creates a [Postmark](https://www.postmarkapp.com/?via=tafoya) server for the domain, a webhook login of its own, and the DNS records. After that the domain sends and receives through its own server.

7. **Create a mailbox account**, then sign in from Bulwark. [`docs/compat/bulwark.md`](docs/compat/bulwark.md) has a single-origin Docker recipe.

If you lose a password or authenticator, fix it on the host with `postmark2jmap password <username>` or `postmark2jmap totp-reset <username>`.

To uninstall, run `postmark2jmap uninstall`. It keeps your data unless you pass `--purge`, which asks you to type the data path.

### Build from source

You need Rust 1.98 or newer (`rustup update stable`).

```sh
cargo build --release
sudo ./target/release/postmark2jmap install --dry-run   # list every step first
sudo ./target/release/postmark2jmap install --public-url https://mail.example.com
```

Then continue with [Set it up](#set-it-up). `install` never overwrites an existing file. A different unit or binary is reported and left alone.

## Optional features

### Exchange protocols

Set `P2J_EXCHANGE=on` and restart. Without it, every Exchange path answers 404. Setup, proxy rules, DNS, the per-client table and troubleshooting are in [docs/exchange.md](docs/exchange.md).

### SMTP submission for local apps

Set `P2J_SMTP_LISTEN` (for example `127.0.0.1:2525`) to let Docker stacks and local processes send mail through the [Postmark](https://www.postmarkapp.com/?via=tafoya) path. It accepts loopback, private and link-local addresses only, and has no TLS because it never leaves the host. Create logins on `/ui/smtp`. Each login is tied to one mailbox and one From address. See [`DESIGN-smtp-submission.md`](DESIGN-smtp-submission.md).

### Direct MX inbound

Receive mail over SMTP on port 25, instead of or beside [Postmark](https://www.postmarkapp.com/?via=tafoya).

1. Set `P2J_MX_LISTEN` (normally `0.0.0.0:25`) and `P2J_MX_HOSTNAME`, the name in your MX record. Or pass `install --mx-listen ... --mx-host ...`, which also grants the bind capability for ports below 1024.
2. Give it a certificate and key for that hostname with `P2J_MX_CERT` and `P2J_MX_KEY`. The app only reads these files. A missing, mismatched or wrong-name pair stops the start.
3. Open the port in the host firewall.
4. Switch a domain over: `postmark2jmap domain-mode <domain> direct` (or `both`), then run the domain's Setup again. You can also change the mode at `/ui/domains/{id}/mail`.

Each message is checked for SPF, DKIM and DMARC. A DMARC `reject` policy rejects the message after DATA. Greylisting, connection rate limits and bans for repeated unknown recipients apply. `P2J_MX_ALLOW` takes a list of networks that skip these limits, and `P2J_MX_MAX_MESSAGE_MB` caps message size. Mail seen by both [Postmark](https://www.postmarkapp.com/?via=tafoya) and the listener is stored once.

Per-domain SPF, DMARC, MTA-STS and TLS-RPT records can be managed from the same page. Design: [`DESIGN-mail-dns.md`](DESIGN-mail-dns.md).

## Configuration

Settings are environment variables only. The unit reads `/etc/postmark2jmap.env` (mode 600). A template is in [`deploy/postmark2jmap.env.example`](deploy/postmark2jmap.env.example).

| Variable | Meaning |
|---|---|
| `P2J_PUBLIC_URL` | Public `https://` address of this server. **Required** |
| `P2J_DATA` | Data directory (default `data`; the unit sets `/var/lib/postmark2jmap`) |
| `P2J_LISTEN` | Listen address (default `127.0.0.1:8080`) |
| `P2J_KEY_FILE` | Key for encrypting stored tokens. The unit passes it as a systemd credential; create one with `keygen <path>` |
| `P2J_EXCHANGE` | `on` serves the Exchange protocols |
| `P2J_SMTP_LISTEN` | `ADDR:PORT[,ADDR:PORT...]` for SMTP submission by local apps (conventionally port 2525). Containers need a host firewall rule for their subnet |
| `P2J_MX_LISTEN`, `P2J_MX_HOSTNAME` | Direct MX listener address and the hostname in the MX record |
| `P2J_MX_CERT`, `P2J_MX_KEY` | Certificate and key files for the MX hostname (read only) |
| `P2J_MX_ALLOW`, `P2J_MX_MAX_MESSAGE_MB` | CIDRs that skip greylisting and rate limits; message size cap (default 50, max 150) |
| `P2J_HOSTNAME` | Name in the ownership comment on DNS records (default: host of `P2J_PUBLIC_URL`) |
| `P2J_MIN_FREE_MB` | Refuse inbound mail (so [Postmark](https://www.postmarkapp.com/?via=tafoya) retries) below this free disk (default 100) |
| `P2J_MAX_UPLOAD_MB` | Upload size cap |
| `P2J_RECOVERY_DAYS` | How long deleted mail can be restored (default 30; 0 turns it off) |
| `P2J_IMIP_AUTH` | `off` accepts calendar replies from unauthenticated senders (insecure) |
| `P2J_POSTMARK_URL`, `P2J_CLOUDFLARE_URL` | API base URLs. The defaults are the real services; change them for tests |
| `P2J_PASSWORD` | Password for `password` and `init`, read from here or stdin, never argv |

## Command line

Run any command with wrong arguments to see its usage line.

```
postmark2jmap serve                                   run the server (the default)
postmark2jmap install | doctor | init | upgrade | uninstall
postmark2jmap domain <name> | account <email> | password <email> | admin <email>
postmark2jmap alias <address|*@domain> <account>...   quota <email> <MB|->   spam <domain> <junk|-> <discard|-> [days]
postmark2jmap sieve <email> <file|-|off>   client [--first-party] <id> <redirect_uri>...   token <email>
postmark2jmap backup <empty-dir>   export <email> <new-dir>   import <email> <mailbox> <file.mbox>
postmark2jmap keygen <path>   reindex   totp-reset <email>   exchange <email> <device name>
```

## Security

- [Postmark](https://www.postmarkapp.com/?via=tafoya) and Cloudflare tokens are encrypted in SQLite. The key lives in a root-only file or a systemd credential. Webhook and API secrets are never logged or printed.
- Basic auth is accepted but never advertised, because a challenge makes browsers cache credentials. It is refused for superadmins and for accounts with two-factor. JMAP POST requires `Content-Type: application/json`.
- An inbound calendar reply changes an event only if the sender matches the organizer or attendee and [Postmark](https://www.postmarkapp.com/?via=tafoya) reports a valid DKIM signature from the sender's own domain.
- Sharing is checked on every request. Anything a user cannot see answers "not found".
- The service runs as an unprivileged system user with systemd hardening. Admin commands run as that user, so the database is never root-owned.

## Known gaps

- **Exchange:** public folders, rules other than on the Inbox, send-on-behalf for delegates, device policy and remote wipe, EWS push subscriptions. See [docs/exchange.md](docs/exchange.md#not-built).
- Recurring calendar series get no email reminders. The client expands recurrence, not the server.
- Calendar and contacts sharing, `ShareNotification`, and push for shared accounts are not built.
- There is no relay, IMAP or CalDAV, by design. The SMTP listener is submission-only and the MX listener is receive-only.

Each slice records its own ceilings in [`IMPLEMENTATION_PLAN.md`](IMPLEMENTATION_PLAN.md).

## Development

```sh
cargo test      # inline #[cfg(test)] modules, tempdir stores, mocked Postmark and Cloudflare
cargo build
```

- Start with [`REQUIREMENTS.md`](REQUIREMENTS.md), [`DESIGN.md`](DESIGN.md) and [`IMPLEMENTATION_PLAN.md`](IMPLEMENTATION_PLAN.md). Reference material is in [`docs/`](docs/) (about 27 MB of scraped third-party pages, kept in their own commits).
- [`CLAUDE.md`](CLAUDE.md) holds the working conventions: commit rules, gotchas, test patterns.
- Guards (access, ownership, quota, trust) are tested by breaking each one and confirming a named test fails.
- The schema only ever adds (`CREATE ... IF NOT EXISTS`). A test enforces this so `upgrade` can roll back safely.
- Releases: [`docs/RELEASING.md`](docs/RELEASING.md).

## Credits

postmark2jmap stands on other people's work.

**[Stalwart Labs](https://stalw.art).** The mail core comes from their crates: [`mail-parser`](https://crates.io/crates/mail-parser), [`mail-builder`](https://crates.io/crates/mail-builder), [`mail-auth`](https://crates.io/crates/mail-auth) (SPF, DKIM, DMARC) and [`sieve-rs`](https://crates.io/crates/sieve-rs) (the reason this project is AGPL-3.0). The Exchange wire formats come from [`exchange-proto`](https://github.com/stalwartlabs/stalwart) and `calcard`, and parts of the Exchange behaviour are ported from Stalwart's `exchange` crate. Ported files keep Stalwart's copyright and `AGPL-3.0-only` lines.

**Rust crates.** The server is built on [tokio](https://tokio.rs), [axum](https://github.com/tokio-rs/axum), [rusqlite](https://github.com/rusqlite/rusqlite) (with bundled SQLite), [askama](https://github.com/askama-rs/askama), [reqwest](https://github.com/seanmonstar/reqwest), [rustls](https://github.com/rustls/rustls) and the [RustCrypto](https://github.com/RustCrypto) crates (`argon2`, `chacha20poly1305`, `p256`, `sha2`), with [mimalloc](https://github.com/microsoft/mimalloc) as the allocator. Every crate in the release build, with its license text, is listed in [THIRD_PARTY.md](THIRD_PARTY.md).

**Front end.** [Bootstrap](https://getbootstrap.com) 5.3.3 (MIT) and [htmx](https://htmx.org) 2.0.4 are vendored in `assets/`, with checksums in `assets/SHA256SUMS`.

**Services and clients.** [Postmark](https://www.postmarkapp.com/?via=tafoya) for mail transport, [Cloudflare](https://www.cloudflare.com) for DNS, [Caddy](https://caddyserver.com) for TLS, [ServanaGo](https://github.com/Servanago/Servanago) for hosting sites, and [Bulwark Mail](https://github.com/bulwarkmail/webmail) and [MailCraft](https://mailcraft.dev) as the clients this server is built to work with.

**Standards.** [JMAP](https://jmap.io) (RFC 8620, 8621, 9610, 9670), Sieve (RFC 9661), JSContact (RFC 9553), JSCalendar (RFC 8984), iCalendar and iMIP (RFC 5545, 5546), SPF, DKIM and DMARC, MTA-STS (RFC 8461), TOTP (RFC 6238), OAuth/OIDC with PKCE (RFC 7636) and WebAuthn, plus Microsoft's open Exchange protocol specifications (MS-OXCMAPIHTTP for MAPI over HTTP, MS-ASCMD for ActiveSync).

## License

AGPL-3.0-only. The Sieve engine, `sieve-rs`, is AGPL-3.0, so the project and its dependencies must stay AGPL-compatible. See [`LICENSE`](LICENSE) and `Cargo.toml`.
