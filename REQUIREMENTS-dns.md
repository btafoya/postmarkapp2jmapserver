# Requirements: full DNS management and host-tagged ownership

Status: requirements only (brainstorm output). Companion to `REQUIREMENTS-smtp-inbound.md`. Design goes in `DESIGN-dns.md` via `/sc:design`.

## Goal

The wizard manages every DNS record a domain needs for mail (Postmark mode and direct SMTP mode) in Cloudflare, and every record it writes names the server that owns it, so several servers running this app against one Cloudflare account never confuse each other's records.

## Current state (reviewed in `src/cloudflare.rs`, `src/wizard.rs`)

- Managed today: inbound MX (apex or inbound subdomain) to `inbound.postmarkapp.com`, Postmark DKIM TXT, Return-Path CNAME, `autodiscover.<domain>` and `exchange.<domain>` CNAMEs when Exchange is on.
- Ownership: constant `OWNER = "managed by postmark2jmap"`, matched exactly by `Record::ours()`. Records without it are never changed. No hostname in it.
- `plan()` creates, patches or reports a conflict; `Batch.deletes` exists but is never filled. A foreign record at the same type and name stops the run (Blocked).
- Not managed: SPF, DMARC, direct-mode MX and mail-host A/AAAA, MTA-STS, TLS-RPT, TLSA, CAA. PTR is not a Cloudflare record (hosting provider), so it can only be checked.
- Cloudflare limits (Cloudflare docs via context7): comment 100 characters on Free, 500 on Pro and up, no newline or CR; tags are paid-only, so the comment is the portable carrier.

## Decisions (settled with the owner)

1. **Topology**: different domains per server. A domain is managed by exactly one server; no shared records between servers. The hostname comment exists to show who owns what and to stop one server touching another's records, not to coordinate shared records.
2. **Record scope** (all created with the owner comment, none overwrites a foreign record): SPF, DMARC, direct-mode MX plus mail-host A/AAAA, MTA-STS, TLS-RPT, DANE TLSA, CAA. Existing Postmark and autodiscover records stay as they are.
3. **Foreign SPF/DMARC**: never touched silently. The wizard proposes the merged value with a diff and asks interactively in `/ui`; on approval it rewrites the record keeping the existing mechanisms and re-comments it with our owner tag.
4. **Deletes**: only on an explicit action (domain mode flipped back to `postmark`, domain removed, or a "clean up" button). The action lists the owned records first and asks. Never automatic, never a record owned by another host or without our comment.
5. **Owner comment**: `managed by postmark2jmap @ <host>`. `<host>` is `P2J_HOSTNAME` if set, else the host of `P2J_PUBLIC_URL`. Legacy records carrying the old exact comment are adopted once by the server that finds them and re-commented on the next run; a comment naming another host is foreign (conflict, never changed).
6. **Reports**: DMARC `rua` and TLS-RPT `rua` go to per-domain mailboxes (default `dmarc@<domain>` and `tlsrpt@<domain>`, local aliases to an account chosen by the superadmin). The app also parses the reports and shows a summary on `/ui/stats` per domain.

## Functional requirements

### Ownership and safety
- D1. One function builds the owner comment; every create and patch uses it. Format `managed by postmark2jmap @ <host>`; host lowercased, ASCII only (IDN host punycoded), trimmed so the whole comment stays within 100 characters.
- D2. `ours(record)` is true only when the comment equals this server's owner comment. `legacy(record)` (old exact comment) is adopted with a patch that sets the new comment and changes nothing else; this is reported as "adopted", not as drift.
- D3. A record whose comment starts with `managed by postmark2jmap @ ` but names another host is reported as "owned by <host>" (not a generic conflict), and nothing is changed.
- D4. Changing `P2J_HOSTNAME` orphans nothing silently: `doctor` and the wizard report records owned by the old name and offer a one-click "take over" (explicit, per domain).
- D5. The "never overwrite a foreign record" rule applies to every new record type; creation uses the same compare/plan flow, so the idempotent steps and the drift view (`wizard::drift`) cover them.
- D6. Cloudflare token scope stays `Zone:DNS:Edit` for the one zone; the app never creates zones.

### Records per mode
- D7. **postmark mode**: unchanged set (inbound MX, DKIM, Return-Path, autodiscover). SPF gets the Postmark include; DMARC and CAA as below.
- D8. **direct or both mode**: apex or chosen host MX to the mail host (hostname `P2J_MX_HOSTNAME`), and A/AAAA for that hostname pointing at the server's public addresses (given by config or detected, never guessed from an outgoing connection). `proxied: false` always for mail records. In `both` mode MX priorities are chosen so direct is preferred and Postmark is backup (design to decide); a foreign MX is never overwritten (existing rule).
- D9. **SPF** (RFC 7208, moderate-high confidence on rules): exactly one TXT at the apex starting `v=spf1`; built from the senders in use (`include:spf.mtasv.net` for Postmark when sending is on; `ip4`/`ip6` of the direct host when direct sending DSNs is added, otherwise not needed); ends `~all` by default, `-all` when the owner chooses; the app counts DNS-lookup mechanisms and refuses to produce a record over 10 lookups or over 255 characters per string (splits into multiple quoted strings when needed).
- D10. **DMARC** (RFC 7489): `_dmarc.<domain>` TXT `v=DMARC1; p=none; rua=mailto:dmarc@<domain>` as the initial value; the owner raises `p=` in `/ui` (quarantine, reject) with `pct` and a prominent note that reject should follow a clean report period; subdomain policy `sp=` optional. Cross-domain `rua` needs the external report authorization record (`<domain>._report._dmarc.<dest>`); not needed while the mailbox is local.
- D11. **MTA-STS** (RFC 8461): `_mta-sts.<domain>` TXT `v=STSv1; id=<id>`, where `id` changes whenever the policy changes (derived from a hash of the policy); `mta-sts.<domain>` CNAME or A to the host that serves `/.well-known/mta-sts.txt` with `mode: testing` first, `enforce` on owner request, `mx:` lines matching the actual MX set, `max_age` set to start at one day (testing) and raised later. The policy is served by the app on that host and needs its own HTTPS certificate (same per-domain proxy-site issue as `autodiscover.<domain>`, which the wizard can only warn about).
- D12. **TLS-RPT** (RFC 8460): `_smtp._tls.<domain>` TXT `v=TLSRPTv1; rua=mailto:tlsrpt@<domain>`.
- D13. **DANE TLSA** (RFC 7672/6698): written only when the zone has DNSSEC enabled (checked via the Cloudflare zone info) and the certificate is stable. Record `_25._tcp.<mx host>` with `3 1 1` (DANE-EE, SPKI, SHA-256) using the SPKI hash of the cert. Must publish the next key's record before rotation (two-record rollover) or the app rotates the cert key only on a schedule it controls; otherwise a cert renewal breaks delivery for DANE senders. Default off; moderate confidence on rollover details, to verify in design.
- D14. **CAA** (RFC 8659): `0 issue` for the CA(s) the owner uses (configured; default Let's Encrypt `letsencrypt.org`), `0 iodef` optional. A foreign CAA set is never changed (it is security policy); we report only when it forbids our CA.
- D15. Records for subdomains the app needs (`autodiscover`, `exchange`, `mta-sts`, mail host) follow the same rules; CNAME never coexists with another type at the same name (conflict check includes cross-type, which today's per-type compare does not do).
- D16. Wildcards: if a wildcard record covers a name we want, we write an explicit record only when the types do not clash; reported as informational.

### Interactive proposals (`/ui`)
- D17. Where a foreign SPF or DMARC exists, the wizard stops that step as "Needs your decision" (new status), shows current value, proposed value and a diff (added mechanisms highlighted), and offers Adopt, Edit then Adopt, or Skip. Adopt re-reads the record first and refuses if it changed since the proposal (compare-and-set), so a concurrent edit is never lost.
- D18. Skip is remembered per record and per value; the step shows as Skipped, not Failed, and `doctor` warns instead of reporting a problem.
- D19. All proposal text and values are escaped (askama); the proposal and approval go through `ui::gated` (origin, session, CSRF), superadmin only (domain admins may view).

### Deletes
- D20. Delete actions list owned records (this host only) and require confirmation naming the count. Executed as one Cloudflare batch, audited as an event. Records adopted from legacy count as owned.
- D21. Switching a domain `direct` to `postmark` offers to delete direct-mode MX and A/AAAA and restores the Postmark MX; it never deletes SPF, DMARC, CAA (they stay useful).

### Reports (DMARC rua, TLS-RPT)
- D22. Per-domain report mailboxes are local addresses routed to a chosen account (alias), created by the wizard on request; the alias is removed only with the domain.
- D23. Incoming aggregate reports (gzip/zip XML for DMARC, gzip JSON for TLS-RPT) are recognized by content type and sender when they land, parsed with strict size and decompression-ratio caps (zip bomb guard), and stored as counts per day, source and result in additive tables. Original mail is kept as ordinary mail.
- D24. `/ui/stats` (existing scoping: superadmin all, domain admin own) shows per domain: DMARC pass/fail by source and disposition, TLS-RPT success/failure counts by policy type, last report date. 30-day retention like the existing events tables, pruned on insert.
- D25. Parsing is best effort and never fails delivery of the report mail.

### Verification (read side)
- D26. `doctor` and the wizard verify what DNS actually serves, independent of Cloudflare's API: MX, A/AAAA, SPF (lookup count), DMARC, MTA-STS (record and the HTTPS policy fetch), TLS-RPT, TLSA match the served certificate, CAA, plus reverse DNS (PTR) of each mail host address matching `P2J_MX_HOSTNAME` (forward-confirmed), which the app can only check, not create. Uses a resolver abstraction that tests mock.
- D27. Propagation waits use the existing Waiting status with retry (`retry_waiting`).

## Non-functional requirements

- DN1. Idempotent: every step can run again without duplicates; two servers running at once on different domains of one zone must not clash (Cloudflare batch is per request; compare uses only names we own).
- DN2. API usage: respect Cloudflare rate limits (429 handling exists); records for one domain are read once per run, not once per desired record (today's `existing()` lists per type and name).
- DN3. Security: tokens stay in the vault; comments contain no secrets; the SPF/DMARC value is the only place user input reaches DNS, so it is validated against the record grammar before any write.
- DN4. Additive schema only (guarded by the existing test); no new env vars beyond `P2J_HOSTNAME` (owner tag) and the MX settings from the inbound spec.
- DN5. Tests use the Cloudflare mock in `cloudflare::tests`, extended to hold comments, and named guard tests with mutation checks: owner string, foreign host, legacy adoption, cross-type CNAME clash, SPF lookup ceiling, DMARC compare-and-set, delete scope.

## Acceptance criteria (samples)

- DA1. A record created by server A carries `managed by postmark2jmap @ a.example`; server B (different host) running the wizard on the same zone for another domain leaves it untouched and reports it as owned by `a.example` if its name ever collides.
- DA2. An existing record with the old exact comment is adopted once and re-commented; its content and TTL are unchanged.
- DA3. A foreign SPF TXT produces "Needs your decision" with a diff; Adopt writes the merged value and the new comment; if the record changed between proposal and approval, Adopt is refused and the proposal is regenerated.
- DA4. A merged SPF that would exceed 10 DNS lookups is refused with the lookup count shown.
- DA5. Flipping a domain to `direct` creates MX and A/AAAA with the owner comment; flipping back lists exactly those records for deletion and removes nothing else.
- DA6. A CNAME wanted at a name that has an owned or foreign TXT is a conflict, not a write.
- DA7. MTA-STS `id` changes when and only when the policy text changes.
- DA8. A DMARC aggregate report mail lands in the alias account and its counts appear on `/ui/stats` within a minute; an oversized or malformed attachment is skipped with a logged reason and the mail is still delivered.
- DA9. `doctor` flags a PTR that does not match `P2J_MX_HOSTNAME`.
- DA10. No test or code path deletes a record whose comment does not equal this server's owner comment.

## Resolved open questions

1. Long host: refuse with "set a shorter P2J_HOSTNAME"; no truncation (a truncated tag could collide between hosts).
2. `both` mode MX: direct priority 10, Postmark priority 20 as backup. Consequence: the Postmark MX is a backdoor that bypasses our greylist and DMARC-reject, so policy for Postmark-path mail is whatever Postmark's webhook path already enforces; design must state this plainly.
3. Public IPs: explicit `P2J_PUBLIC_IP` and `P2J_PUBLIC_IP6`; no detection, no outbound lookup. `doctor` warns when unset or when an address is not bound locally.
4. DANE: report-only in v1 (DNSSEC state, TLSA vs served certificate); the wizard writes no TLSA. D13 is downgraded accordingly.
5. CAA: `P2J_CAA_ISSUERS`, default `letsencrypt.org`; a foreign CAA set is never changed.
6. MTA-STS policy: served by this app behind the proxy; one ServanaGo site `mta-sts.<domain>` per domain (the wizard writes DNS and warns when the site is missing).
7. Reports: DMARC aggregate and TLS-RPT both parsed in v1 (answered earlier).
8. Take-over after a hostname change: one click per domain, listing every old-name record first.

## Open questions (original wording, all answered above)

1. **Cloudflare plan**: free-plan comment limit is 100 characters; very long hostnames get truncated or rejected? Proposal: refuse start with a clear message when `<host>` makes the comment over 100.
2. **Both mode MX priorities** and whether Postmark MX stays as lower-priority backup (it conflicts with a single-host direct strategy and with greylisting behavior).
3. **Public IP source** for A/AAAA: explicit `P2J_PUBLIC_IP`/`P2J_PUBLIC_IP6`, or detect by asking a trusted service (outbound call leaking IP, avoid)?
4. **DANE rollover**: accept the cost of two-record rollover management, or ship TLSA as report-only until the cert story (ACME via Caddy) is clear?
5. **CAA CA list**: default Let's Encrypt only, or read what issued the current certificate?
6. **MTA-STS host**: serve the policy from this app's own HTTPS (needs `mta-sts.<domain>` proxy site per domain on v1), or from a Cloudflare Worker the wizard deploys (new Cloudflare scope, not planned)?
7. **Report parsing scope**: DMARC aggregate only in v1 (XML), TLS-RPT parsing in v1.1? Both were requested; confirm both in v1.
8. **Take-over flow** after a hostname change (D4): one click per domain, or per record?

## Out of scope

- Zone creation, other DNS providers (Cloudflare only), DNSSEC enabling (we only read its state), BIMI/VMC, DMARC forensic (`ruf`) reports, PTR management, shared records across servers, automatic deletes.

## Cross-reference changes to `REQUIREMENTS-smtp-inbound.md`

- F18 and F26 are specified here (D11, D12, D13, D8). Open questions 4, 5, 6 there are answered here in part (D11, D22 to D24, D13).
- Open question 5 (TLS-RPT receive and show) is resolved: parse and show (D23, D24).

## Next step

`/sc:design` for `DESIGN-dns.md` (record model beyond `Desired`, owner tagging module, resolver abstraction, report tables, `/ui` proposal flow), designed together with `DESIGN-smtp-inbound.md`, then `/sc:workflow` for staged plans.
