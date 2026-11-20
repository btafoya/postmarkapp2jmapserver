# Bulwark compatibility pass (stage 2.3)

Target: Bulwark **1.19.1** (`ghcr.io/bulwarkmail/webmail:1.19.1`), pinned 2026-11-11. Re-run on every Bulwark upgrade.

## Recipe
Bulwark's browser code talks to the JMAP server directly and its CSP is `connect-src 'self' https:`, so a plain
`http://127.0.0.1` JMAP URL is blocked by Bulwark itself. Put both behind one origin (as Caddy does in production):

```
# Caddyfile (local, no TLS)         # server env: P2J_PUBLIC_URL=http://localhost:3001
:3001 {
  @p2j path /jmap /jmap/* /.well-known/jmap /.well-known/openid-configuration /.well-known/oauth-authorization-server /oauth/* /hooks/*
  handle @p2j { reverse_proxy 127.0.0.1:18090 { flush_interval -1 } }
  handle { reverse_proxy 127.0.0.1:3000 }
}
```
```
postmark2jmap account bob@example.test; P2J_PASSWORD=... postmark2jmap password bob@example.test
postmark2jmap client --first-party webmail http://localhost:3001/auth/callback http://localhost:3001/en/auth/callback
docker run -d --name bw-test --network host -e PORT=3000 -e HOSTNAME=127.0.0.1 \
  -e JMAP_SERVER_URL=http://localhost:3001 -e SESSION_SECRET=$(openssl rand -hex 32) \
  -e ADMIN_PASSWORD=$(openssl rand -hex 12) [-e OAUTH_ENABLED=true -e OAUTH_CLIENT_ID=webmail] \
  ghcr.io/bulwarkmail/webmail:1.19.1
```
`JMAP_SERVER_URL` skips Bulwark's setup wizard. The server logs one line per request and per JMAP method
(`jmap: Email/query -> ok|error type: description`); that log is the compatibility oracle. Redirect URIs are
`/<locale>/auth/callback`. Delete the throwaway data dir when the schema changes.

## Results
Working: Basic sign-in; OIDC SSO (discovery via `/.well-known/oauth-authorization-server`, PKCE S256, code
exchange); inbox list with unread counts and all five folders; opening a message (raw `.eml` download); compose,
save draft, send (`Email/set` create with its own `messageId`, `EmailSubmission/set` with `onSuccessUpdateEmail`
moving the draft to Sent).

Methods Bulwark called: Mailbox/get, Mailbox/changes, Email/query, Email/get, Email/changes, Email/set,
Thread/get, Identity/get, EmailSubmission/query, EmailSubmission/get, EmailSubmission/set.

Gaps found and fixed in this pass: `inMailboxOtherThan` filter, `EmailSubmission/query` (with AND/OR/NOT filter
nodes), `POST /jmap/` trailing slash, `messageId`/`sentAt`/`receivedAt`/`sender` on draft create, per-request Basic
verification cost (verified logins are cached 60 s), first-party OAuth clients (Bulwark requests only
`openid email profile`, so its tokens must still carry JMAP scopes).

## Still open
- Contacts, Calendar, Settings pages: Bulwark redirects to login when the matching capability is absent (stage 6;
  Settings security pages need the Stalwart `x:` methods, not yet observed).
- Bulwark's "Stalwart admin check" POSTs a Stalwart-specific probe to `/jmap/` and gets 400, so it treats the user
  as non-admin. Harmless.
- No `offline_access` by default, so no refresh token: sessions last one hour unless the operator sets
  `OAUTH_SCOPES` to include `offline_access`.
- EventSource push exists now (stage 4.2a) but has not been run against Bulwark; WebPush is not built.
