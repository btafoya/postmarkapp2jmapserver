# SMTP submission for local applications

A deviation from "no SMTP" (REQUIREMENTS: Transport). It is a **submission-only** listener: no inbound mail, no relaying, no delivery to remote hosts.
Apps on the host (Docker stacks, host processes) hand mail to it; it goes into the same Postmark send queue as mail sent from Bulwark.

## Decisions (settled in the brainstorm)
- Off unless `P2J_SMTP_LISTEN` is set: `ADDR:PORT[,ADDR:PORT...]`, conventionally port 2525. Each address must be loopback or private (RFC 1918, link-local, IPv6 ULA); `0.0.0.0`/`::` and public addresses are refused at startup. A docker bridge address that is not up yet is retried every 10 s, it does not stop the server.
- Plain SMTP, no TLS and no STARTTLS (the app has no TLS listener; traffic never leaves the host). `AUTH PLAIN` and `AUTH LOGIN` are offered in the clear for that reason only.
- Per-app credentials, created and revoked by a superadmin on `/ui/smtp`. A credential is a login name, a generated password (shown once, stored as an Argon2 hash), a **mailbox account** and **one exact From address** of that account (`sendable`). It needs a mailbox because the message is stored in that account's Sent folder and queued under it; an app that sends as `alerts@x.org` needs an `alerts` mailbox.
- The From address may be an alias that delivers to the login's mailbox (`Store::can_send_as`, the same `sendable` list the send worker uses). It is checked when the login is made and again at every `MAIL FROM`: a deleted or re-pointed alias answers `553 5.7.1` and queues nothing, and `/ui/smtp` flags the login as "address no longer allowed". Restoring the alias makes the login work again, no new password.
- Limits: Postmark's own (10 MB, 50 recipients) plus a per-credential sends-per-hour cap (default 100, set at creation). Over the cap answers `450 4.7.1`.
- The message goes through `outbound::queue_many` (the Sieve/iMIP path): Sent copy, `build_payload` checks, queue row, the send-time re-check of the account, address and domain readiness.

## Data (additive, `store.rs` SCHEMA)
- `smtp_credentials (id, name UNIQUE, account_id, from_email, password_hash, per_hour, created, last_used)`
- `smtp_log (id, at, credential_id, account_id, from_email, rcpts, size, outcome, submission_id)`: one row per message that reached DATA (`queued` or the reason it was refused); rows older than 30 days are pruned on insert. The web UI joins the submission's own status and error. The hourly cap counts `queued` rows of the last hour, so it needs no in-memory state.

## Session (`smtp.rs`, one tokio task per connection, max 32 at once)
`220` banner; `EHLO/HELO` (SIZE, 8BITMIME, AUTH PLAIN LOGIN); `AUTH`; `MAIL FROM` (must be the credential's address, `<>` refused, SIZE checked, domain must be ready to send: server token present and DKIM/Return-Path verified, else `451`); `RCPT TO` (max 50, syntax checked); `DATA`; `RSET`; `NOOP`; `QUIT`. `VRFY/EXPN/STARTTLS` answer `502`. Auth first: everything but EHLO/NOOP/QUIT/RSET before it answers `530`.
Hardening: command lines are capped at 1024 bytes and read without buffering past the cap; DATA is read line by line against a running size cap (an overrun answers `552` and closes); every read has a 60 s idle timeout; 3 failed AUTHs or 10 bad commands close the connection; failed logins count on the shared `Limiter` per login name (`smtp:<name>`), and an unknown name costs the same Argon2 verify as a wrong password.
Limits added after the review: a connection that has not logged in has 30 s in all (`pre_auth`), a message transfer 5 min (`data_total`), a connection 1 h (`session_max`; `Timeouts` in `smtp.rs`); at most 8 connections per source address and 32 in all; transfers in progress count against the login's hourly cap (`reserve`), so parallel connections cannot overshoot it; bodies in flight share a 128 MiB budget (a full message is reserved per transfer, the rest get `451 4.3.2` and retry); a login deleted or an account disabled while a connection is open is refused at the next `MAIL FROM` or `DATA` with `421` and the connection closed.
After DATA: `build_payload` maps to `550 5.7.1` (From header is not the credential's address), `554` (unparseable, too large, no recipients) or `452` (too many recipients); a store failure is `451` (the app retries). Success is `250 2.0.0 queued as s<id>` and wakes the send worker.

## Reaching it from containers
- **Host firewall:** a container connecting to a bridge address is incoming traffic to the host. With `ufw` on (v1 allows only 22 and 443) it is dropped until the subnet is allowed: `ufw allow from <the app's docker subnet> to <bridge address> port 2525 proto tcp`. `doctor` repeats this on its "answers" line for any non-loopback address, because it runs on the host and cannot see what a container sees. `127.0.0.1` is not reachable from a bridge network at all.
- **Network layout:** the login travels in clear text across the bridge. A container with raw-network capability on a bridge it shares with another app can read that app's login. Give each stack its own compose network (the default: one bridge per compose project) and bind that network's gateway address; do not share `docker0`. The damage from a leaked login is one From address, the hourly cap, and one delete in `/ui/smtp`.

## Operations
`install --smtp-listen LIST` writes the env line; `doctor` validates it, reports whether the first address answers with a `220` banner, and warns about a stale listener. Nothing else changes for installs that do not set it.

## Not built
STARTTLS and non-local listening (needs a TLS stack and a certificate story), CLI credential management (web UI only), per-credential recipient allow-lists, DSN/bounce mail back to the app (a failed send shows in the log and in the Sent/queue state as for any message).
