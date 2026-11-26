# Admin statistics and event log (web UI)

Requirements settled in discussion; this is the design. Built in one pass (one change set, one commit), no stages.

## Scope

- Log: sign-in attempts on all five paths (UI, OAuth, JMAP Basic, SMTP, Exchange) and mail-flow events (inbound webhook results, outbound transitions).
- Stats: mail volume per domain (with one SVG trend chart), storage against quota, account and sign-in activity, queue and delivery health.
- Pages `/ui/stats` and `/ui/log`. Superadmin (including the console admin) sees everything; a domain admin sees only rows of the domains they administer; a plain user gets 404 and no nav link.
- 30 days retention, fixed. No backfill: pages start empty at deploy. Client IP recorded. Unknown account names are counted per day and IP, never stored.

## Data (additive: `CREATE ... IF NOT EXISTS` only, so `upgrade` rollback keeps working)

```sql
-- Sign-ins for names that match an account (bounded: the limiter caps failures per account).
CREATE TABLE IF NOT EXISTS signin_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL,
  via TEXT NOT NULL,            -- ui | passkey | oauth | jmap | smtp | exchange
  account_id INTEGER NOT NULL,  -- for smtp: the credential's mailbox account
  domain_id INTEGER,            -- denormalised at write time; NULL for the console admin
  name TEXT NOT NULL,           -- what was typed (email, or SMTP login name), lowercased, max 128
  result TEXT NOT NULL,         -- ok | wrong_password | locked | disabled | no_password | bad_code | busy
  ip TEXT);                     -- NULL when unknown
CREATE INDEX IF NOT EXISTS signin_at ON signin_events (at);
CREATE INDEX IF NOT EXISTS signin_acct ON signin_events (account_id, at);

-- Names that match no account: one row per day, via and IP. A flood cannot grow the table.
CREATE TABLE IF NOT EXISTS signin_unknown (
  day INTEGER NOT NULL, via TEXT NOT NULL, ip TEXT NOT NULL, n INTEGER NOT NULL,
  PRIMARY KEY (day, via, ip)) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS mail_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL,
  domain_id INTEGER,            -- from the recipient/sender domain when it is one of ours; NULL otherwise (superadmin only)
  account_id INTEGER,
  kind TEXT NOT NULL,           -- in_ok | in_dup | in_reject | in_error | out_queued | out_sent | out_failed
  detail TEXT NOT NULL DEFAULT '');  -- short reason, max 200; never addresses' content, subjects or bodies
CREATE INDEX IF NOT EXISTS mail_at ON mail_events (at);
CREATE INDEX IF NOT EXISTS mail_dom ON mail_events (domain_id, at);
```

`day` = `at / 86400`. Dates are shown in UTC. Pruning: `events::add` keeps a process-wide `AtomicU32`; every 256th insert runs `DELETE ... WHERE at < now-30d` on the three tables (`signin_unknown` by `day`). No ticker.

## New module `src/events.rs` (the only writer)

- `Via` enum with `as_str`; `Result_` strings as constants.
- `signin(store, via, ip: Option<IpAddr>, name: &str, outcome: Outcome)`: `Outcome` is `Ok(acct)`, `Locked`, `Busy`, `Rejected`. For `Rejected` it classifies with ONE extra SELECT on the failure path (account by email, or SMTP credential by login name): none → upsert `signin_unknown`; exists but disabled / no password / wrong password → `signin_events`. A bad 2FA code is reported by the caller as `bad_code` because only `login_2fa`'s caller can tell (password verified, code wrong): the helper tests `login()` result separately, see hooks.
- `mail(store, domain_id, account_id, kind, detail)`.
- Best effort: every function swallows its own error with `tracing::warn!` and returns `()`. A logging failure never fails a login, a delivery or a send. No call holds a `txn` closure (store lock rule); each is one short `store.read`.
- Success dedup for the per-request paths (`jmap`, `exchange`, `smtp`): insert an `ok` row only if none exists for (account, via) in the last hour. UI, passkey and OAuth successes always insert (rare, human).
- Login names stored: truncated to 128 chars, control characters removed. Passwords, codes, tokens and passkey payloads never reach this module.

## Client IP

- `main.rs`: serve with `app.into_make_service_with_connect_info::<SocketAddr>()`; a small middleware next to `access_log` turns the peer plus `X-Forwarded-For` into an `Extension<ClientIp(Option<IpAddr>)>`. The header is trusted only when the direct peer is loopback; then the RIGHTMOST entry is used (the one our own proxy appended). A non-loopback peer: the peer address itself.
- Handlers take `Option<Extension<ClientIp>>` so the `oneshot` tests, which have no connection, still run (they get `None`).
- SMTP already knows the peer `IpAddr` per session (`Peers::enter`); pass it to `login_smtp` and the helper.
- Open check at deploy: confirm ServanaGo sets `X-Forwarded-For` the way the rule assumes (look at the first real row on v1). If it does not, the IP column shows the proxy, which is visible and harmless.

## Hook points (each already has the result in hand)

| Path | Where | Notes |
|---|---|---|
| UI password and code | `ui::login_submit` (ui.rs:654) | `Login::Ok/Invalid/Locked/Busy`; if `login()` succeeded but the code failed, record `bad_code` |
| Passkey | `ui::login_passkey_finish` (ui.rs:736) | account known from the credential when it exists |
| OAuth page | `oauth.rs:280` | same shape as the UI |
| JMAP Basic | `jmap.rs:152` and userinfo `oauth.rs:472` | only when the Authorization header is Basic; bearer token use is not a sign-in |
| Exchange | `exchange.rs:186` | name is `sign_in_name(user)` |
| SMTP | `smtp.rs:746` | `login_smtp` gains an `ip` argument; wrong password against a real login name is `wrong_password` |

Not recorded in v1: password re-checks inside signed-in pages (password change, 2FA enrol, ui.rs:1910+). They share the limiter but are not sign-ins.

Mail-flow hooks:
- Inbound, `webhook.rs` result mapping: 200 stored → `in_ok`; duplicate → `in_dup`; 403 → `in_reject` with the reason; 5xx → `in_error`. Domain from the `OriginalRecipient` domain when it is ours.
- Outbound, `outbound.rs`: queue insert (line ~778 and `queue_many_id`) → `out_queued`; `send_due` outcomes (lines ~1069, ~1076) → `out_sent` / `out_failed` with the Postmark error text, truncated.

## Pages (`src/ui.rs` + `templates/stats.html`, `templates/log.html`)

- Both go through `ui::gated` (origin, session, CSRF, 2FA gate), GET only. Handler first computes `Scope`: superadmin → all; domain admin → `a.domains`; anyone else → `Out::Deny(404)`. A console admin is a superadmin, so it sees all.
- Scope is applied in SQL (`domain_id IN (...)`), never by filtering rows afterwards. `signin_unknown` and `mail_events` rows with `domain_id IS NULL` are superadmin only.
- Nav: one item "Stats" and one "Log" in the admin group of `base.html`, shown when `ctx.is_manager && !ctx.locked`.
- Log page: tabs Sign-ins | Mail. Filters (GET query): domain, account (substring), result or kind, range 1 h / 24 h / 7 d / 30 d. Newest first, 100 per page, `?before=<id>` keyset paging. Superadmin Sign-ins also shows the unknown-name counts table (day, via, IP, n).
- Stats page, server-rendered numbers and lists:
  1. Mail volume per domain: main chart, last 30 days, daily `in_ok`, `out_sent` and failures (`in_reject` + `in_error` + `out_failed`) for the selected domain (default: all in scope). One inline SVG built in Rust: polyline points as an attribute string, hairline grid, mono muted axis labels, one accent for the lead series and neutral steps for the rest. Presentation attributes and CSS classes from `ui.css` only: the CSP blocks `<style>` and `style=`.
  2. Storage: per account `used_bytes` (`jmap_account::used_bytes_in`) against `quota`, sorted by fullness, top 20; per domain totals; SQLite file size from `PRAGMA page_count * page_size`.
  3. Accounts: counts of accounts, with 2FA, with passkeys; last `ok` sign-in per account (`MAX(at)` on `signin_events`); failed sign-ins in 24 h; accounts currently locked, from a new `Limiter::locked_count(now)`.
  4. Queue: `submissions` pending count, oldest `next_try`, count and latest `error` of `failed` in 24 h, `out_failed` ratio over 7 days.
- Empty states say "No events yet, collected from <deploy date>".

## Security

- Logs hold IPs and email addresses: admin-only, no export endpoint, no content from mail ever.
- Sign-in names are escaped by askama; display truncated.
- No existence oracle: the UI response to a failed login is unchanged; classification only changes what is stored.
- Table growth is bounded: failures for real accounts by the limiter, unknown names by the aggregate key, successes by the dedup rule, everything by the 30-day prune.

## Tests (named, each with a mutation check of its guard)

- `signin_events::` unknown name upserts one counter row and no event row; ten attempts from one IP on one day make `n=10`.
- A wrong password for a real account, a disabled account and a locked account each store the right `result`; a correct password with a bad code stores `bad_code`.
- Success dedup: two JMAP Basic successes within an hour store one row; a UI success twice stores two.
- A logging failure (table dropped in the test) leaves login, webhook delivery and `send_due` working.
- Scope: a domain admin's Log and Stats contain none of another domain's rows or the unknown-name table; a plain user and an unauthenticated request get 404 and a redirect; unenrolled superadmin is gated to `/ui/me`.
- XFF: trusted from a loopback peer (rightmost entry), ignored from a non-loopback peer, `None` without connection info.
- Prune: rows older than 30 days are removed by the 256th insert, newer rows stay.
- Stats arithmetic: seeded events and accounts give exact totals and chart points.
- The additive-schema guard test keeps passing; `SHA256SUMS` unchanged unless an asset is added (the chart needs none).

## Build order (one pass, one commit; this is the order to write it in, not stages to ship)

1. `events.rs` and schema, with its unit tests.
2. `ClientIp` middleware and `into_make_service_with_connect_info`.
3. Hooks on the six sign-in paths and the two mail-flow sites.
4. `Limiter::locked_count`, stats queries.
5. Templates, handlers, routes, nav, SVG chart, scope tests.
6. `cargo test`, browser check of both pages as superadmin, domain admin and plain user, fmt, one commit.

## ponytail notes

- No rollup tables: the chart and counts query 30 days of events directly (`mail_at` index). Ceiling: tens of thousands of events per day; add a daily rollup table past that.
- Prune on every 256th insert, not on a timer: one fewer task, bounded cost.
- UTC dates only, no per-viewer timezone.
- No export, no alerting, no live refresh.
