# Design: Postmark and Cloudflare managed from the web UI

Amends DESIGN.md (decision D7 and the wizard) and removes the deviation noted in `main.rs` ("one Postmark server token for all sending; per-domain tokens are not built").

## Goal

A fresh install starts with only a listen address, a public URL and an encryption key. It holds no Postmark value, no hook secret and no domain. A superadmin signs in, enters the Postmark Account token and the Cloudflare token on `/ui/integrations`, and adds domains on `/ui/domains`. Setup for a domain creates its Postmark server and its Cloudflare DNS records, and from then on that domain sends and receives through its own server.

## Decisions

| # | Decision |
|---|---|
| D1 | `P2J_POSTMARK_TOKEN` is removed from `serve`, `install`, `doctor`, the env template and the README. |
| D2 | Sending uses the server token of the From address's domain, read from the vault. |
| D3 | Each domain has its own hook secret in the vault. `P2J_INBOUND_AUTH` is removed. |
| D4 | A submission for a domain that cannot send yet stays pending and is retried, with a visible reason. |
| D5 | `init` creates a superadmin that belongs to no domain and makes no Postmark or Cloudflare calls. |
| D6 | That superadmin signs in with a username (3-32 of `a-z 0-9 . _ -`, no `@`), recovered only through the CLI (`password`, `totp-reset`). |

## Data

No schema change. Everything new lives in the existing encrypted `secrets` table and in `accounts`.

| Name | Where | Content |
|---|---|---|
| `postmark_account_token`, `cloudflare_token` | secrets (exists) | entered on Integrations |
| `pm_server_token/<domain>` | secrets (exists, written by the wizard, now also read when sending) | the domain's Postmark server token |
| `pm_hook_secret/<domain>` | secrets (new name) | 32 random hex characters, created once and reused |
| console account | `accounts` row: `email` = username (no `@`), `domain_id` = 0, `role` = superadmin, no default mailboxes | |

A console account is any account whose `email` has no `@`. One predicate, `Store::is_console(acct)`, is the single definition.

The schema stays additive, so `upgrade` can still roll back to the previous binary. An old binary needs `P2J_POSTMARK_TOKEN` and `P2J_INBOUND_AUTH` in the env file. `install` never rewrites an existing env file, so a rollback on a host installed before this change keeps working.

## Components

### 1. Hook authentication (`webhook.rs`, `wizard.rs`)

`Hooks` carries the `Vault` instead of one `inbound_auth` string. `authorize(headers) -> Option<String>` returns the authenticated domain:

1. Decode Basic, split at the first `:` into user and password. The user is the domain name.
2. Look up `pm_hook_secret/<user>`. If there is none, compare against a fixed dummy value so the work done is the same.
3. Compare in constant time (existing routine). Return the domain on success.

A failure answers 401, as today.

The domain also becomes an authorisation scope:

- **Inbound:** the base address of `OriginalRecipient` must be in the authenticated domain, or the hook answers 403 (permanent, Postmark stops retrying). A leaked secret for one domain can then not inject mail into another.
- **Events:** `on_event(store, domain, ev)` updates only submissions whose `from_email` is in that domain.

The wizard writes the secret in its server step (create-if-absent, so a retry reuses it). `inbound_hook_url` and the webhook step take user and password from the vault instead of `cfg.hook_auth`. The "already set" comparison of the inbound URL stays and will now trigger a one-time correction for any server configured with the old URL.

### 2. Sending (`outbound.rs`, `main.rs`)

`Postmark { http, base, token }` becomes a token-less client: `send(token, payload)`.

`send_due(store, vault, api, now)` resolves the token per submission:

1. Domain = part after `@` in `from_email`.
2. In the blocking prep step, read `pm_server_token/<domain>` from the vault. Cache per pass in a map.
3. No vault, no token, or the domain's setup is incomplete: leave the submission `pending`, set `error = 'domain not set up for sending'`, set `next_try = now + 60`, and do not count an attempt. When the wizard finishes it sends on the next pass. The JMAP view shows it as queued.
4. Otherwise send exactly as today. Account-enabled and sender-allowed re-checks stay.

`serve` no longer reads any Postmark variable. `P2J_POSTMARK_URL` stays (it is the API base, also used by the wizard).

### 3. Console superadmin (`store.rs`, `auth.rs`, `init.rs`, `ui.rs`, `main.rs`)

- `Store::create_console_admin(username)` validates the username, inserts the account with `domain_id` 0 and role superadmin, creates no mailboxes.
- `init` asks for a username (flag or prompt) and a password (`P2J_PASSWORD` or prompt, never argv), creates no domain, and prints the UI next steps: sign in, enrol 2FA, Integrations, Domains. An existing install of the old form (domain plus email superadmin) is untouched, and `init` stays idempotent.
- The sign-in form field is "Email or username".
- A console account is for the web UI only. It is refused on Basic and Bearer for JMAP (`basic_refused` extended, and the token lookup rejects it), and refused where OAuth authorisation and token issuing call `login_2fa`. It has no identities and nothing to send as (`identities` and `sendable` return empty).
- `password`, `totp-reset`, `admin` and `token` accept a username, because they look up by the `email` column. `admin` and `create_account` keep requiring a real address for non-console accounts.

### 4. Setup flow in the UI (`ui.rs`, `templates/domain.html`)

Behaviour stays. The Setup page gains a prerequisites line above the step list: Account token set, Cloudflare token set, zone found, each linking to Integrations where it is missing. Missing prerequisites stop the wizard with that message instead of a failed step.

### 5. Install, doctor, docs

- **Env template and `install`:** drop `P2J_POSTMARK_TOKEN` and `P2J_INBOUND_AUTH`. The `--postmark-token-file` flag is removed. The to-do list printed by `install` no longer mentions a Postmark token.
- **`doctor`:** drops the two env checks and the online server-token check. It warns if either variable is still present ("no longer used; remove"). It reports whether the Account and Cloudflare tokens are set (presence from the database, no decryption), the number of domains, and how many are fully set up.
- **README, env example, `deploy/` files, CLAUDE.md:** updated to the UI-first flow.

## Security notes

- A hook secret now protects one domain, and the authenticated domain bounds what the hook can do (above). Rotating one domain's secret does not affect the others.
- The Account token stays a master key held by the running service, encrypted at rest, superadmin-only. That is the existing accepted risk.
- A console account cannot reach JMAP or OAuth, so a stolen console login reaches only the admin UI (still behind 2FA, enforced as for any superadmin).
- Username login uses the same limiter and constant-work dummy hash as email login.

## Test plan (test first, mutation check on each guard)

1. Hook with the right domain secret is accepted; wrong secret, unknown user and another domain's secret are 401.
2. Inbound for a recipient in another domain is 403 and stores nothing. Events change only that domain's submissions.
3. Two domains, two tokens: each submission is sent with its own domain's token (mock Postmark records the token header).
4. A domain with no token: the submission stays pending with the reason, no attempt is counted, and it is sent after the token is stored.
5. `serve` and `doctor` are green with an env file that has no Postmark lines; `doctor` warns when the old lines remain.
6. Console admin: username validation (length, characters, `@`, case), sign-in with 2FA, refused on JMAP Basic, Bearer and OAuth, no identities, CLI `password` and `totp-reset` work, and `init` is idempotent.
7. Full mock path: Account token saved, domain added, Setup runs, server and DNS created with the per-domain secret in the hook URLs.
8. A test that the schema stays additive still passes.

## Build order (each step a commit with `cargo test` green)

1. Per-domain hook secret and scoped hooks (component 1).
2. Per-domain sending with the queued-until-ready behaviour (component 2).
3. Remove the env variables from `serve`, `install`, `doctor` and the docs (component 5).
4. Console superadmin and `init` (component 3).
5. Setup prerequisites line (component 4).
6. Deploy to v1 with `upgrade`, then continue the install test: ServanaGo site, DNS, Bulwark and the real wizard run.

## Risks

- Step 1 changes the URL Postmark calls, so any server configured earlier needs Setup re-run. None exists yet on v1.
- A username without `@` may reach code that splits the address. The audit found parsers in `directory.rs`, `outbound.rs`, `webhook.rs`, `reminders.rs` and `itip.rs`. Console accounts must never reach them, and the JMAP and OAuth refusal is what guarantees it. A test must prove that refusal at every entry point.
- Moving the vault lookup into the send path adds one decrypt per domain per pass. It is cached within a pass, so the cost is negligible at this scale.
