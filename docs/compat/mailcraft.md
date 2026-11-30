# MailCraft

[MailCraft](https://mailcraft.dev) ([source](https://github.com/ZIDAN44/mailcraft)) is a desktop mail client. It can reach this server two ways.

## Exchange (EWS), verified

Needs `P2J_EXCHANGE=on` and an app password (`/ui/exchange`, or `postmark2jmap exchange <email> <device>`); the account password is refused on Exchange paths.

1. Add account, Exchange (EWS), the full email address, the app password.
2. Leave Server settings empty. MailCraft asks `https://autodiscover.<domain>/autodiscover/autodiscover.xml`, then `https://<domain>/autodiscover/autodiscover.xml`, and reads `EwsUrl` from the first `Protocol` block of type `EXPR`, `EXCH` or `WEB`. It ignores `EXHTTP`.
3. The server therefore sends the EWS address as an `EXPR` block to every client that is not MAPI-over-HTTP Outlook (`exchange::outlook`, test `pox_names_ews_as_expr_for_non_mapi_clients`).

Needs `autodiscover.<domain>` to resolve and have its own TLS site (see the README, Exchange protocols).

Without Autodiscover, type `https://mail.example.com/EWS/Exchange.asmx` under Server settings.

### Error: "The server answered without the address of Exchange Web Services"

Autodiscover answered but had no `EXPR`/`EXCH`/`WEB` block with an `EwsUrl`. Upgrade the server (fixed in `ed0a12c`), or type the EWS URL by hand.

## JMAP

MailCraft's JMAP account type needs CORS and same-origin session URLs; notes in `docs/mailcraft/jmap.md`.
