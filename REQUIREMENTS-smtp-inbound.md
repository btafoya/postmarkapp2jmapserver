# Requirements: direct SMTP inbound (MX)

Status: requirements only (brainstorm output). Design goes in `DESIGN-smtp-inbound.md` via `/sc:design`.

## Goal

Accept mail for local domains directly over SMTP on a public port, as an alternative to Postmark inbound. Both paths feed the same delivery code (`mail::deliver`), so sieve, spam tiers, quota, sharing, recovery and the JMAP `changes` log apply unchanged.

## Decisions (settled with the owner)

1. **Role**: runs beside Postmark. Per domain, inbound mode is `postmark`, `direct` or `both`. Default stays `postmark`; nothing changes until a domain is flipped.
2. **TLS**: in-process STARTTLS (RFC 3207) with rustls. This reverses "no TLS in the app" for the MX listener only; the submission listener and HTTP stay as they are.
3. **LMTP**: out of scope entirely (no server, no client).
4. **Verdicts**: native SPF, DKIM and DMARC (candidate: Stalwart `mail-auth`, to be checked for AGPL compatibility and maintenance). The listener writes `Authentication-Results` and synthesizes `X-Spam-Tests` tokens (`DKIM_VALID_AU`, `SPF_PASS`, ...) and `X-Spam-Score`, so `itip::author_authenticated` and the per-domain spam tiers work unchanged. No content-based spam scoring in v1.
5. **DMARC policy**: honored at SMTP time. `p=reject` failure gets a 5xx in-session; `p=quarantine` failure goes to the quarantine tier; otherwise accept.
6. **Extras in v1**: SMTPUTF8 (RFC 6531), DSN generation (RFC 3464), greylisting and DNSBL, MTA-STS / DANE / TLS-RPT publishing.
7. **Enablement**: `P2J_MX_LISTEN` turns the listener on (off by default; a bad value stops the start). Per-domain switch controls which domains use it.

## Functional requirements

### Protocol baseline
- F1. RFC 5321 SMTP and RFC 5322 message format; EHLO/HELO, MAIL, RCPT, DATA, RSET, NOOP, VRFY (refuse or neutral), QUIT. Pipelining (RFC 2920), 8BITMIME (RFC 6152), SIZE (RFC 1870), ENHANCEDSTATUSCODES (RFC 2034/3463), STARTTLS (RFC 3207), CHUNKING/BDAT optional.
- F2. Reply codes follow RFC 5321: 4xx transient, 5xx permanent, with enhanced status codes.
- F3. Dot-stuffing, line length (998), and message size cap enforced; never buffer past a cap.
- F4. Adds a `Received` header (RFC 5321 §4.4) including TLS info (RFC 8314 style `with ESMTPS`); loop detection by Received count (default 25).
- F5. Null reverse path `<>` accepted (bounces). Postmaster and abuse addresses per RFC 5321 §4.5.1 deliverable per domain.

### Recipients and routing
- F6. RCPT validated at RCPT time: local domain, existing account or alias (plus-tags deliver to the base user, matching the webhook path). Unknown user: 550 5.1.1. Never accept-then-bounce for unknown users.
- F7. Not an open relay: unauthenticated sessions can only deliver to local domains in `direct` or `both` mode. Relay for authenticated users stays on the submission listener.
- F8. Per-recipient quota and disabled-account checks at RCPT or DATA time (452/552, not post-accept bounce).
- F9. Dedupe uses the same `dedupe` table; key for direct mail is (`Message-ID`, recipient) so a Postmark+SMTP overlap in `both` mode does not double-deliver. To be confirmed in design (Message-ID can be absent or forged).

### Authentication and policy
- F10. SPF check on MAIL FROM/HELO (RFC 7208), DKIM verify (RFC 6376, RSA and Ed25519 per RFC 8463), DMARC evaluate (RFC 7489) including organizational domain lookup. ARC verification optional (RFC 8617).
- F11. Results recorded in `Authentication-Results` (RFC 8601) with our hostname as authserv-id; any inbound copy of that header claiming our authserv-id is stripped.
- F12. Synthetic `X-Spam-Tests` / `X-Spam-Score` generated only by us on direct mail, and any client-sent copies are stripped first (they are forgeable otherwise; this is a trust boundary for iMIP).
- F13. DMARC reject/quarantine per decision 5; DNS temp errors give 4xx, not accept.
- F14. Greylisting (per client-IP/sender/recipient triplet, configurable delay and retention; bypass for authenticated-pass senders and allow-listed IPs). DNSBL lookups at connect or RCPT, configurable list set and weights; a listed IP raises score or rejects per setting.
- F15. Reverse DNS / HELO sanity checks are scoring signals, not hard rejects.

### TLS and transport security
- F16. STARTTLS with rustls; TLS 1.2 minimum, 1.3 preferred; certificate and key from files, re-read on change (ACME via Caddy dir works). Missing/invalid cert at start with MX enabled: stop the start with a clear message.
- F17. No auth offered on the MX listener (AUTH belongs to submission).
- F18. MTA-STS (RFC 8461): serve the policy file at `https://mta-sts.<domain>/.well-known/mta-sts.txt` and wizard emits the `_mta-sts` TXT record. TLS-RPT (RFC 8460): wizard emits `_smtp._tls` TXT; receiving and storing reports is optional and for the design to scope. DANE (RFC 7672): wizard can emit TLSA records only for domains with DNSSEC; off otherwise.

### Bounces and DSNs
- F19. Prefer rejecting in-session (5xx/4xx) so no DSN is needed. DSNs (RFC 3464, multipart/report) are generated only for conditions found after the final 250, with rate limiting, never sent to a null path, never to a message that was itself an auto-reply or DSN, and sent through the existing outbound queue (Postmark).
- F20. DSN sending respects domain readiness (`sending_blocked`) and quota; a domain that cannot send logs the DSN as dropped, with a reason.

### Internationalization
- F21. SMTPUTF8 (RFC 6531/6532): advertised only on TLS or always (design decision); UTF-8 local parts and domains (IDNA) accepted, normalised for routing; mail-parser and the store must hold UTF-8 addresses. Downgrade for outbound is out of scope (Postmark path).

### Abuse limits
- F22. Max connections, max per IP, per-IP connection rate, max recipients per message (100), max messages per session, command/line/data idle and total deadlines, size cap per domain or global. All named in a `Timeouts`-style struct so tests shrink them (same pattern as `smtp.rs`).
- F23. Tarpit/slowdown after repeated errors (unknown RCPTs); ban after threshold via the existing limiter.
- F24. Banner/EHLO hostname from config (`P2J_MX_HOSTNAME`), must match PTR for deliverability; `doctor` warns when not.

### Operations
- F25. `doctor` checks: listener bound, port 25 reachable (best effort), certificate valid and matches hostname, MX/PTR/A/SPF/MTA-STS DNS per direct domain, firewall rule (ufw), `P2J_MX_LISTEN` sanity.
- F26. Wizard step: per-domain `direct` mode writes MX (Cloudflare, ownership comment, never overwrite a foreign MX), SPF include note, MTA-STS and TLS-RPT TXT; flipping back to `postmark` restores the Postmark MX.
- F27. `/ui` (superadmin): per-domain inbound mode, MX stats (connections, accepts, rejects by reason, greylist hits), listener health; events recorded in `mail_events` / `signin_unknown`-style counters, pruned like existing 30-day events.
- F28. Schema additive only (`CREATE ... IF NOT EXISTS`); guarded by the existing schema test (rollback runs the old binary on a newer database).
- F29. Systemd: binding port 25 needs `CAP_NET_BIND_SERVICE` or a socket unit; `install` and `upgrade` must handle it without running as root.

## Non-functional requirements

- N1. Security: no open relay; no buffering beyond caps; header-injection safe; synthetic trust headers only from us; DNS timeouts bounded; resolver must not block the runtime (async, cached).
- N2. Reliability: a 2xx only after the blob is fsynced and the DB row committed (same ordering as the webhook path). Disk-full returns 452 so senders retry (existing `min_free` check).
- N3. Performance: 100 concurrent sessions on the 16-core host without starving JMAP; DNS caching with TTL; single SQLite connection stays the write bottleneck, so delivery is one transaction per message with N recipients.
- N4. Licensing: new dependencies must stay AGPL-compatible; record each in Cargo.toml comment.
- N5. Testability: session generic over the stream (`tokio::io::duplex`), mock resolver injected (no real DNS in tests), named guard tests with mutation checks per CLAUDE.md.
- N6. Observability: structured logs per session id; no message content or secrets logged.

## Acceptance criteria (samples)

- A1. A `direct` domain accepts a well-formed message for an existing mailbox; JMAP `Email/get` returns it with `Authentication-Results` set.
- A2. Unknown recipient gets 550 5.1.1 at RCPT; no message stored; no DSN generated.
- A3. Unauthenticated session addressing a non-local domain gets 554 5.7.1 (no relay).
- A4. Client-supplied `X-Spam-Tests: DKIM_VALID_AU` is stripped; an iMIP message without a valid DKIM signature does not change an event.
- A5. Sender with DMARC `p=reject` and failing alignment is rejected with 550 5.7.1 during the session.
- A6. A domain in `postmark` mode refuses SMTP delivery (550 5.7.1 or 551) and still accepts the webhook.
- A7. Message sent over SMTP and again via webhook in `both` mode is stored once.
- A8. First contact from an unknown triplet is greylisted 451 4.7.1, and accepted on retry after the delay.
- A9. STARTTLS upgrades; commands pipelined before TLS completes are rejected (STARTTLS injection); the session state resets after the upgrade.
- A10. Message over the size cap gets 552 5.3.4 without reading the body to the end; trickle client hits the total deadline.
- A11. A UTF-8 local part is accepted only when SMTPUTF8 was negotiated on MAIL FROM.
- A12. A post-accept failure creates exactly one rate-limited DSN, never to `<>`.

## Design-phase changes (see `DESIGN-mail-dns.md`)

- DSN generation (F19, F20) dropped by owner decision; no post-accept failure path exists.
- DMARC `p=quarantine` maps to the Junk tier.
- MTA-STS `enforce` is never allowed in `both` mode.
- Missing Message-ID in `both` mode may store a duplicate (accepted).

## Resolved open questions

2. Dedupe in `both` mode: (`Message-ID`, recipient), with a content-hash fallback (raw message minus our added headers) when Message-ID is missing.
3. Greylist state: in memory, lost on restart; no schema.
4. MTA-STS host: this app behind the proxy, one `mta-sts.<domain>` site per domain (see `REQUIREMENTS-dns.md`).
5. TLS-RPT: published, received and parsed, shown on `/ui/stats` (see `REQUIREMENTS-dns.md` D22 to D24).
6. DANE: report-only in v1 (see `REQUIREMENTS-dns.md`).
7. DNSBL: score-only, `P2J_DNSBL` comma list with weights, default empty (off).
8. Port 25 on v1 is free and allowed, PTR is settable; `both` is a permanent supported mode. `doctor` still checks them.

1. Verification library: depend on `mail-auth` (0.16.0 at 2026-11-22, `Apache-2.0 OR MIT`, AGPL-compatible, about 783k downloads; hickory-based resolver, not yet confirmed from its dependency list). Wrap its resolver behind our own trait so tests mock DNS; confirm the dependency tree in design.

No open questions remain; design decisions are next.

## Open questions (original wording)

1. `mail-auth` choice: confirm license (Apache-2.0 OR MIT) and its resolver (hickory), or hand-roll SPF/DKIM verification with our own resolver. Hand-rolling is large; recommendation is to depend on it.
2. Dedupe key in `both` mode: Message-ID can be missing or forged; is a content-hash fallback acceptable?
3. Greylist storage: SQLite table (additive) vs in-memory with loss on restart. In-memory is simpler and acceptable; confirm.
4. MTA-STS HTTPS policy host: needs `mta-sts.<domain>` TLS site (same issue as `autodiscover.<domain>`: a separate ServanaGo proxy site per domain). Is the owner willing to add it per domain, or should the wizard only warn?
5. TLS-RPT: only publish the record, or also receive and show reports on `/ui`?
6. DANE: skip unless the domain has DNSSEC; do you want a DNSSEC check in `doctor`?
7. DNSBL list defaults (Spamhaus ZEN needs a data-query key for volume): which lists, and reject vs score?
8. Port 25 on v1 (Ubuntu 24.04): is the port free, is the ISP/host allowing inbound 25, and is a PTR set for the mail host?
9. Should `both` mode be allowed per domain permanently, or only as a migration step?

## Out of scope

- LMTP (server or client), IMAP/POP3, outbound MX delivery (Postmark remains the outbound path), content spam scoring (bayes/rspamd), per-user spam filters, mailing-list handling, SRS/forwarding.

## Next step

`/sc:design` for `DESIGN-smtp-inbound.md` (listener/module split, resolver abstraction, schema, wizard and doctor changes), then `/sc:workflow` for a staged plan in `IMPLEMENTATION_PLAN.md`.
