# Exchange protocols

postmark2jmap can speak Exchange as well as JMAP, so classic Outlook, Apple Mail, Android, Thunderbird and similar clients can connect. It supports Autodiscover (POX, SOAP, JSON), ActiveSync 14.1/16.1, EWS (2010 SP2 to 2016) and MAPI over HTTP (EMSMDB, NSPI, offline address book), all on the same port as everything else.

The feature is off by default. With it off, every Exchange path answers 404. Nothing here changes JMAP, the web UI or the [Postmark](https://www.postmarkapp.com/?via=tafoya) hooks: each Exchange protocol is a translator onto the JMAP layer.

For design and the list of gaps, see [`DESIGN-exchange.md`](../DESIGN-exchange.md) and [`REQUIREMENTS-exchange.md`](../REQUIREMENTS-exchange.md).

## Before you start

You need a working install with at least one domain and one mailbox account, a public `https://` address, and a reverse proxy you control.

## 1. Turn it on

Add `P2J_EXCHANGE=on` to `/etc/postmark2jmap.env`, then restart:

```sh
sudo systemctl restart postmark2jmap
```

Check from outside:

- `https://mail.example.com/autodiscover/autodiscover.json/v1.0/you@example.com?Protocol=ActiveSync` answers JSON.
- `https://mail.example.com/Microsoft-Server-ActiveSync` answers 401. (It answers 404 while the switch is off.)

## 2. Set up the proxy

- Send these prefixes to the app with the prefix kept: `/mapi`, `/EWS`, `/Microsoft-Server-ActiveSync`, `/autodiscover`, `/Autodiscover`, `/OAB` and `/oab`. This happens automatically if the proxy sends the whole host to the app, as [`deploy/Caddyfile`](../deploy/Caddyfile) does. If your proxy matches paths by prefix, list both spellings.
- Set a read timeout of at least 15 minutes. ActiveSync Ping, EWS streaming and MAPI notification waits hold a request open. Caddy sets no timeout; ServanaGo and nginx need one.
- Give every mail domain its own sites for `autodiscover.<domain>` and `exchange.<domain>`, with the same upstream and their own TLS certificate. The Caddyfile has a commented example. Outlook, iOS and Android look at `autodiscover.` first, and Evolution defaults to `exchange.` (`https://exchange.<domain>/EWS/Exchange.asmx`). Without a certificate the TLS handshake fails.

## 3. DNS

`autodiscover.<domain>` and `exchange.<domain>` must be CNAMEs to the mail host.

With Exchange on, the domain's Setup page (**Run setup**, needs the Cloudflare token) adds both. Re-running setup on an existing domain adds only what is missing. The wizard never overwrites a record it did not create: a foreign `autodiscover` record is reported as a conflict and you remove it yourself. Without Cloudflare, create the CNAMEs by hand.

`postmark2jmap doctor` checks the paths and the records.

## 4. Create one app password per device

Each device gets its own app password. It works on the Exchange paths only; the account password is refused there.

- In the web UI: sign in at `/ui`, open **Exchange devices** (`/ui/exchange`), name the device and create it.
- On the host: `sudo -u postmark2jmap env P2J_DATA=/var/lib/postmark2jmap postmark2jmap exchange you@example.com "Work laptop"`

The password is shown once and stored hashed. Delete it on the same page to revoke the device. You can also upload a photo for the account there (JPEG or PNG, up to 256 KiB and 648 by 648 pixels).

## 5. Add the account on the device

Use the full email address as the user name and the app password as the password. The server name is found by Autodiscover; if a client asks, it is `mail.example.com`.

Only the Microsoft 365 desktop Outlook app (classic Outlook for Windows) has been run against this server. The other rows are the clients' normal Exchange flows and may need adjusting.

| Client | How |
|---|---|
| **Outlook for Windows** | Classic Outlook only (turn off "New Outlook"). File, Add Account (or Control Panel, Mail, E-mail Accounts, New), enter the address and the app password. If it goes to a Microsoft sign-in, set these DWORD values under `HKCU\Software\Microsoft\Office\16.0\Outlook\AutoDiscover` and restart Outlook: `ExcludeExplicitO365Endpoint=1`, `ExcludeLastKnownGoodUrl=1`, `ExcludeHttpsRootDomain=0`, `AlwaysUseMSOAuthForAutoDiscover=0`. It uses MAPI over HTTP, then EWS |
| **iPhone, iPad** | Settings, Mail, Accounts, Add Account, Microsoft Exchange. Enter email and password, then choose Configure Manually if asked and enter `mail.example.com` (ActiveSync) |
| **Android** (Gmail, Samsung Email, Nine) | Add account, Exchange or "Exchange and Office 365"; email, app password, then **Manual setup / Advanced settings**. User name is the full email address (`you@example.com`); the **Domain** field can stay empty. A `DOMAIN\user` sign-in is accepted too: `example.com\you` and `example.com\you@example.com` both mean `you@example.com`. Server `mail.example.com`, SSL on |
| **Mac** (Mail, Calendar, Contacts) and **Outlook for Mac** | Add an Exchange account with the address and app password (EWS) |
| **Thunderbird, Evolution, eM Client** | Exchange (EWS) account. Thunderbird calendars and contacts need TbSync (ActiveSync) |
| **[MailCraft](https://mailcraft.dev)** (desktop) | Add an Exchange (EWS) account with the address and app password. It finds `https://mail.example.com/EWS/Exchange.asmx` through Autodiscover (`EXPR` block), so leave Server settings empty. Verified on v1. Its GitHub page: <https://github.com/ZIDAN44/mailcraft> |
| **exchangelib** | `Credentials(email, app_password)` with `Configuration(service_endpoint="https://mail.example.com/EWS/Exchange.asmx", auth_type=BASIC)` |

An address is answered only for the account's own address or an alias that delivers to it. Notes appear as a Notes folder (emails in a mailbox with role `notes`, made when a client first asks). Tasks are the default calendar's tasks.

## 6. Audit copies (optional)

Where the law requires a record of deleted events and contacts, open **Audit copies** (`/ui/retention`) as a superadmin and set a number of days for the domain (30 to 3650; 2555 is seven years; empty is off).

The last stored version of everything deleted from the domain's accounts, by any client, is kept until it expires. Only a superadmin can read it, each read is audited, and nobody can restore or remove a copy early. Deletions made before you turned it on leave nothing.

## Troubleshooting

- **404 on every path:** `P2J_EXCHANGE` is not `on`, or the service was not restarted. A 401 in a browser is normal: the client sends credentials.
- **TLS error on `autodiscover.<domain>`:** no site or certificate for that host (step 2). Check with `curl -v https://autodiscover.<domain>/`.
- **A client signs in but shows nothing, or an odd error:** put `RUST_LOG=info,postmark2jmap=debug` in a systemd drop-in. It logs every MAPI operation and the failing ones; the normal log shows only HTTP status codes.
- **Android cannot sign in:** open Advanced settings, set the user name to the full email address (Domain empty, or the mail domain) and use an app password, not the account password.
- **MailCraft says "The server answered without the address of Exchange Web Services":** the server is older than the fix that sends the EWS URL in an `EXPR` block (MailCraft ignores `EXHTTP`). Upgrade, or type `https://mail.example.com/EWS/Exchange.asmx` under Server settings.
- **The CLI says "No mailbox account has that address" for an account that exists:** `P2J_DATA` was not set, so the CLI opened an empty `./data`.

## Not built

Public folders, rules other than on the Inbox, send-on-behalf for delegates, device policy and remote wipe, EWS push subscriptions, and rules translated to Sieve for MAPI. The full list is in section 15 of [`DESIGN-exchange.md`](../DESIGN-exchange.md).
