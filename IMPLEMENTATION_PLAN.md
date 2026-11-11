# Implementation plan — Stage 1 (core + mail + Postmark in/out)

Delete this file when all stages are complete.

## Stage 1.1: Store
**Goal**: SQLite `Store` with accounts, tokens, mailboxes, atomic `Txn` (data + counters + per-type changelog).
**Success Criteria**: changelog states advance only on commit; ids monotonic; reopen keeps data.
**Tests**: `store::tests`
**Status**: Complete

## Stage 1.2: Ingest + inbound webhook
**Goal**: Postmark inbound JSON → parsed email in Inbox; dedupe on (MessageID, OriginalRecipient); 403 for unknown recipient; 200 on repeat.
**Success Criteria**: A1/A5 subset (POST twice → one email).
**Tests**: `webhook::tests`
**Status**: Complete

## Stage 1.3: JMAP core + mail
**Goal**: session, Mailbox/get|changes, Email/query|get|changes|set, Thread/get, Identity/get, blob download, back-references.
**Status**: Not Started

## Stage 1.4: Outbound
**Goal**: EmailSubmission/set → queue → Postmark `/email` worker with retry; delivery webhook updates status.
**Status**: Not Started

Deviations from DESIGN.md (ponytail): one connection behind a mutex; blobs as content-addressed files; hex ids with a type letter. Upgrade when profiling says so.
