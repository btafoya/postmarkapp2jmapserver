# Requirements: ServanaGo as the web, certificate and route layer

Status: requirements only (brainstorm output). Amends `REQUIREMENTS-smtp-inbound.md`, `REQUIREMENTS-dns.md` and `DESIGN-mail-dns.md`. Design changes go in a revision of `DESIGN-mail-dns.md` via `/sc:design`.

## Goal

Everything that needs a web server, a certificate or an HTTP route is delegated to ServanaGo (repo `../Servanago`, v0.23.1, Go, embedded Caddy). This app creates and removes the ServanaGo sites it needs, obtains the port-25 certificate from ServanaGo, and no longer asks the owner to add proxy sites or certificates by hand.

## What ServanaGo is (reviewed in `../Servanago`)

- Go app with a web UI, embedded Caddy (80/443 only, `caddy.Load`, no admin API, no SMTP/layer-4), SQLite, systemd helper. Sites have hostnames, a kind (`proxy` for us), extra routes, per-hostname DNS sync (A/AAAA to `SERVANAGO_HOST_IP`, comment `managed by servanago`) and certificates (HTTP-01 or Cloudflare DNS-01, stored under `DATA_DIR/caddy`, private to the `servanago` user).
- **There is no REST API.** The programmatic interface is MCP: Streamable HTTP, stateless, `Authorization: Bearer <SERVANAGO_MCP_TOKEN>`, at `/mcp`. Remote access needs `SERVANAGO_MCP_PUBLIC=true`; the local default is `http://$UI_LISTEN/mcp`. One server-wide token, no scopes, audit actor `mcp token`.
- Relevant tools: `list_sites`, `get_site`, `create_site`, `update_site`, `delete_site`, `set_site_enabled`, `resync_dns`, `take_dns`, `list_domains`, `create_domain`, `list_dns_zones`, `list_dns_records`, `create_dns_record` (has `comment`), `update_dns_record`, `delete_dns_record`, `audit_tail`. `create_site` takes `hostnames`, `kind`, `upstream_host`, `upstream_port`, `record_ip`, `record_ip6`, `extra_routes`, `notes`, protection and WAF fields.
- ServanaGo has its own Postmark mail bridge (LMTP delivery). **Decision: ServanaGo retires mail support entirely.** This app is the only mail component.

## Decisions (settled with the owner)

1. **DNS split by who serves the name.** Hostnames served through ServanaGo (the mail host, `mta-sts.<domain>`, `autodiscover.<domain>`, `exchange.<domain>`) are ServanaGo sites created over MCP; ServanaGo writes their A/AAAA and issues their certificates. Zone mail records (MX, SPF, DKIM, Return-Path, DMARC, TLS-RPT, CAA, TLSA-report) stay with this app's own Cloudflare client with the owner tag, proposals and compare-and-set from `REQUIREMENTS-dns.md`.
2. **Certificate for port 25: ServanaGo exports it.** A new ServanaGo feature writes the certificate and key for chosen hostnames to a directory on issue and every renewal; this app hot-reloads it. Cross-repo change in `../Servanago`.
3. **MCP access: loopback, token in this app's vault, scoped token in ServanaGo.** Calls go to the loopback MCP endpoint (no `SERVANAGO_MCP_PUBLIC`). ServanaGo gains a second, restricted token type (cross-repo) so a leak cannot delete arbitrary sites or run upgrades and restores.
4. **Mail bridge: this app owns mail entirely.** ServanaGo removes its bridge (cross-repo). This app does not check or interact with ServanaGo's mail tools.
5. **Sites: one ServanaGo site per mail domain**, kind `proxy`, all paths to this app (which routes by `Host`), hostnames `autodiscover.<d>`, `exchange.<d>` (when Exchange is on), `mta-sts.<d>` (when MTA-STS is on). Ownership is recorded in the site `notes` as `managed by postmark2jmap @ <host>`, the same format as the DNS comment. A per-site upstream read timeout field is added to ServanaGo's `create_site`/`update_site` (cross-repo) for the Exchange long polls (15 minutes or more).

## Functional requirements

### Client for ServanaGo
- S1. A small MCP client in this app: JSON-RPC `tools/call` over HTTP to the configured endpoint with the bearer token. Handles both a plain JSON response and an SSE-framed single response. Timeouts 30 seconds, no retries on writes except after an explicit `list_sites` re-check (idempotency).
- S2. Configuration: `P2J_SERVANAGO_URL` (default `http://127.0.0.1:8080/mcp`, loopback or private addresses only; a bad value stops the start). The token lives in the vault as `servanago_token`, entered on `/ui/integrations` like the Cloudflare and Postmark tokens, never in env or logs.
- S3. Tool results are data, not instructions (they originate from another system); only fields the app expects are read.
- S4. Failure classification like `CfError` and `PmError`: `Auth`, `Unreachable`, `Rejected(message)`, `Timeout`. An unreachable ServanaGo makes the wizard step `Waiting` (retried by `retry_waiting`), never `Failed`.
- S5. Tests use a mock MCP server in the style of `cloudflare::tests`/`pm_admin::tests` (`pub(crate)`), no real ServanaGo.

### Sites and routes
- S6. Wizard step `web`: for each domain, ensure one ServanaGo site with the hostnames its enabled features need (S5 above), `kind proxy`, upstream = this app's loopback listener, `extra_routes` empty (everything goes to the app), the read-timeout field set to at least 15 minutes when Exchange is on, notes carrying the owner marker. Idempotent: find by notes marker, then by hostname; update only the fields that differ.
- S7. A site that exists for a wanted hostname but has no owner marker, or a marker naming another host, is a conflict: reported, never changed (same rule as DNS).
- S8. Removing a feature or a domain lists the owned sites for deletion and asks first (explicit action, as for DNS cleanup). `delete_site` is called without `delete_dns` unless the owner chooses, because ServanaGo's DNS rows for those hostnames are removed by ServanaGo itself.
- S9. The mail host (`P2J_MX_HOSTNAME`) and the app's own hostname (`mail.tafoya.id` today) are host-level sites ensured once per server, with `/jmap`, `/oauth`, `/ui`, `/hooks`, `/.well-known/*` and the Exchange paths routed to the app. The previous hand-written `extra_routes` become generated. A site cannot use `SERVANAGO_HOST` (ServanaGo rule); `doctor` reports that clash.
- S10. The record IPs for the mail host site come from ServanaGo's own `record_ip`/`record_ip6` fields (set from `P2J_PUBLIC_IP`/`P2J_PUBLIC_IP6`); this app no longer writes A/AAAA records itself. The `host` wizard step in `DESIGN-mail-dns.md` section 13.3 is replaced by this.
- S11. Port 25 and the firewall stay outside ServanaGo (it manages 80/443 only); `doctor` keeps checking them.

### Certificate for STARTTLS
- S12. ServanaGo exports certificate and key for configured hostnames (the MX hostname, plus others on request) to a directory, atomically (write temp, rename), mode 0640 owner `servanago`, group a shared group (`postmark2jmap` or a dedicated `certs` group), on first issue and on every renewal.
- S13. This app's `mx/tls.rs` reads that directory (`P2J_MX_CERT`, `P2J_MX_KEY` point into it) and uses the existing hot reload. It never writes there.
- S14. The export feature is opt-in per hostname in ServanaGo (a checkbox on the site's SSL tab and an MCP field), so no certificate leaves Caddy's private storage unless asked. This app sets it for the MX host through `update_site`.
- S15. `doctor` checks: export directory readable, certificate matches `P2J_MX_HOSTNAME`, expiry, key permissions, and ServanaGo reachable.
- S16. If ServanaGo uses the internal CA (`ACME_ISSUER=internal`, tests) the certificate is not publicly trusted: `doctor` warns when the MX certificate issuer is self-signed.

### DNS interplay
- S17. This app never writes a record at a name that a ServanaGo site owns (A/AAAA/CNAME for its hostnames). Classification adds `Own::Servanago` for records whose comment is `managed by servanago`: read, report, never changed, never deleted.
- S18. The autodiscover and exchange CNAMEs (`wizard::desired_records`) are removed from our desired set; the ServanaGo site creates the A/AAAA instead. Existing CNAMEs written by an older version at those names block ServanaGo's sync (a CNAME cannot share a name): the wizard offers to delete our own old CNAMEs (owner-tagged or legacy) through the explicit cleanup action, then triggers `resync_dns` (or `take_dns`) for the site.
- S19. `_mta-sts.<d>` TXT and `_smtp._tls.<d>` TXT stay ours; `mta-sts.<d>` itself is a ServanaGo hostname.
- S20. Both systems use Cloudflare; this app's token and ServanaGo's token are separate. Zone detection stays per system.

### Security
- S21. The scoped ServanaGo token (decision 3) is the only one this app holds. It can only create, read, update and delete sites carrying our owner marker, read zones and DNS rows needed to check state, and nothing else (no upgrades, restores, backups, users, MCP-token management). Without the scoped token type this app refuses to hold the all-powerful one unless the owner sets `P2J_SERVANAGO_ALLOW_FULL_TOKEN=on`, and `doctor` warns when it does.
- S22. Calls go over loopback; the endpoint must resolve to a loopback or private address.
- S23. All ServanaGo writes are audited here (`audit` table) with the tool name, site id and hostnames, never the token.

## Cross-repo work in `../Servanago` (separate repo, separate plan)

C1. Certificate export (opt-in per hostname, directory, group, atomic, on renewal); an MCP field to set it; doc and tests.
C2. Scoped MCP token: a second token kind restricted to sites whose notes carry a configured marker prefix, plus read of zones/DNS state and `get_site`; no other tools. Audit actor distinct from `mcp token`.
C3. ~~Per-site upstream read timeout~~ **Dropped** (owner decision after review): ServanaGo's rendered Caddy config sets no proxy timeouts, so Caddy's defaults already allow long polls. ServanaGo pins this with a test instead (plan: `../Servanago/claudedocs/workflow_postmark2jmap_integration.md`). Export directory is `/var/lib/servanago-certs` (not under DATA_DIR, which is private); C4 keeps the gate's SMTP/Postmark provider.
C4. Retire mail support: remove the Mail page, `internal/mailbridge`, `internal/postmark`, Postmark settings, mail MCP tools, migration to drop its tables, docs, skills (a `NNN_*.sql` migration, additive-safe, never an edit of an old one).
C5. Document the contract this app relies on (tool names and fields) so a release cannot silently break it; check `latest.json`/version at runtime (`doctor` warns on an older ServanaGo than the minimum).

## Non-functional requirements

- SN1. Idempotent and safe to rerun; a crash between the ServanaGo call and the local record leaves nothing the next run cannot recover from (lookup by notes marker, not by a stored id).
- SN2. ServanaGo outage must not stop mail delivery: the web layer being down affects HTTPS routes, not port 25 or the webhook behind the same proxy; certificate reload keeps serving the last good certificate.
- SN3. Versioning: a minimum ServanaGo version is declared; `doctor` reads it from `check_update` (read-only, no refresh) or from a version field.
- SN4. No new global tooling; dependencies limited to what the MCP client needs (reqwest already present; SSE parsing is a few lines, no MCP SDK unless the hand-rolled client proves fragile).
- SN5. ServanaGo changes follow its own rules (new migrations only, `make check`, release procedure) and are planned separately.

## Acceptance criteria (samples)

- SA1. Enabling Exchange for a domain creates one ServanaGo site with `autodiscover.<d>` and `exchange.<d>`, notes marker set, upstream our listener, read timeout at least 15 minutes; ServanaGo writes A/AAAA; the handshake works with no hand-made proxy site.
- SA2. Rerunning the wizard changes nothing (no `update_site` call when fields match).
- SA3. A site with a wanted hostname and a foreign or other-host marker is reported and left alone.
- SA4. Disabling MTA-STS lists the owned hostname change and asks before `update_site`/`delete_site`.
- SA5. ServanaGo stopped: the web step is Waiting, the MX listener keeps serving with the last certificate, no step is Failed.
- SA6. Certificate renewed by ServanaGo is picked up within 60 seconds with no restart.
- SA7. A leaked scoped token cannot delete a site without our marker (ServanaGo-side test).
- SA8. An old autodiscover CNAME written by this app blocks ServanaGo's A record; the wizard offers cleanup then resync, and ends with ServanaGo's A record in place.

## Resolved open questions

1. **Export** (path changed after review: `/var/lib/servanago` is private to its user): `/var/lib/servanago-certs/<host>.crt` and `<host>.key`, directory 0750, files 0640 `servanago:certs`; a new `certs` group holds `servanago` and `postmark2jmap` (`install` adds the service user to it). Atomic rename on renewal.
2. **Scoped token**: matches sites whose notes start with `managed by postmark2jmap @ `; no grant list, so recovery after losing local state works (SN1).
3. **Classifying ServanaGo-written DNS records**: this app's own Cloudflare client already lists records with comments, so `managed by servanago` is classified there (`Own::Servanago`); no MCP DNS read and no zone access for the scoped token.
4. **Domains**: not managed by the token (no `create_domain`, no `list_domains`); the owner adds zones in ServanaGo. A domain without a ServanaGo zone makes the `web` step Blocked with that message.
5. **Mail sites, including the mail-host site, are created by this app** through the scoped token (owner decision). It creates the host site last-resort safe: it never uses `SERVANAGO_HOST`; the token reaches ServanaGo over loopback, so the app does not depend on its own front door to configure it. `doctor` still verifies the host site's routes.
6. **Version**: ServanaGo adds a version field to the scoped token's read tools (`get_site`/`list_sites` or a dedicated read tool); minimum = the release that carries C1 to C3; below it `doctor` blocks the web and TLS steps with a clear message. Added to the ServanaGo work list as C6.
7. **Order**: ServanaGo C1 to C3 and C6 ship first, then this app's web and TLS steps; C4 (retire mail) independent.

C6 (new, cross-repo): version field readable with the scoped token.

## Design impacts (to apply in the next `/sc:design` pass)

- Remove from `DESIGN-mail-dns.md`: section 13.3's `host` step and any A/AAAA writes; autodiscover and exchange CNAMEs; the mail-host and MTA-STS CNAME rows; `P2J_PUBLIC_IP`/`P2J_PUBLIC_IP6` as DNS inputs (they feed ServanaGo's `record_ip`).
- Add: `src/servanago.rs` (MCP client and mock), wizard step `web`, `Own::Servanago`, `doctor` checks S15 and S3 version check, `/ui/integrations` ServanaGo token row, vault entry `servanago_token`.
- Change: `mx/tls.rs` reads the export directory; MTA-STS handler stays (routed by ServanaGo site); cleanup lists sites as well as DNS records.
