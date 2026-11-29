# Notification inbox Implementation Plan

> **For agentic workers:** Execute this plan task by task. Each task ends with focused verification; keep failures owner-scoped and content-free.

**Goal:** Add a durable per-account inbox for app lifecycle and worker job failures.

**Architecture:** Store only fixed event types and source IDs in SQLite, creating rows in the same transaction as terminal job failure. Authenticated APIs list and mark a user's notifications read; they never accept arbitrary content or recipients.

**Tech Stack:** Go, `database/sql`, SQLite, HomeOS device-proof authentication, OpenAPI 3.1.

## Global Constraints

- Notification access is scoped to the authenticated OIDC subject.
- Only fixed internal event types may be created.
- Never copy error text, prompts, job inputs, logs, or resource telemetry into notifications.
- List at most 100 rows per request; retain at most 500 per user and 90 days.
- The package has no push delivery or UI/UX changes.

---

## File map

- `homeos/internal/store/store.go`: schema version 29 and notification type.
- `homeos/internal/store/notifications.go`: notification insertion, list, and owner-scoped read operations.
- `homeos/internal/store/notifications_test.go`: privacy, bounds, idempotence, retention and migration tests.
- `homeos/internal/store/store.go` and `homeos/internal/store/worker_jobs.go`: insert records in the same transaction as terminal failed states.
- `homeos/internal/api/server.go`: route registration and repository interface methods.
- `homeos/internal/api/notifications.go`: authenticated list/read handlers.
- `homeos/internal/api/notifications_test.go`: endpoint ownership, authentication, validation and response tests.
- `homeos/api/openapi.yaml`: public contract.
- `homeos/docs/OPERATIONS.md`, root `PLAN.md`, and `CHECKLIST.md`: support boundary and evidence.

## Task 1: Add the schema and notification store

- [x] Add the `notifications` table with foreign key to `household_users`, fixed event-type check, source ID, created/read timestamps, unique `(user_subject,event_type,source_id)`, and `(user_subject,created_at,notification_id)` index.
- [x] Raise `schemaVersion` to 29 without rewriting existing tables or deleting existing data.
- [x] Define `Notification` with only `ID`, `Type`, `SourceID`, `CreatedAt`, and optional `ReadAt` public fields; keep `UserSubject` out of JSON. Notification IDs are random 128-bit hex values to avoid exposing global sequence gaps.
- [x] Implement `ListNotifications(ctx, subject, beforeID, limit)` with `limit` 1–100, stable `createdAt` plus random-ID cursor ordering, and owner filtering.
- [x] Implement `MarkNotificationRead(ctx, subject, id, now)` as an owner-scoped idempotent update; return `sql.ErrNoRows` for an unknown or foreign-owned ID.
- [x] Implement an internal transaction helper that deletes rows older than 90 days, inserts one fixed notification with `ON CONFLICT DO NOTHING`, then removes rows after the newest 500 for that account.
- [x] Add migration, account isolation, duplicate insertion, 90-day retention, 500-row cap, cursor, and mark-read tests.

## Task 2: Create notifications atomically with app lifecycle failures

- [x] Update `TransitionJob` to fetch `requested_by` after a successful `failed` transition, then insert a fixed `app-job-failed` notification keyed by the existing job ID before commit.
- [x] Ensure non-failed transitions do not insert notifications and transaction failure leaves the lifecycle row unchanged.
- [x] Add tests for a failed transition, a successful transition, a conflicting retry, and injected notification insertion failure.

## Task 3: Create notifications atomically when worker jobs exhaust attempts

- [x] Update `expireWorkerJobs` to select the owner and IDs of leased jobs whose final attempt expired.
- [x] For each terminal failed job, insert the fixed `worker-job-failed` event in the same transaction as the state update; route status reads through the same expiry helper.
- [x] Preserve retry behavior for jobs with attempts remaining and keep lease/token rules unchanged.
- [x] Test final-attempt notification, non-final retry without notification, and transaction rollback on insertion failure.

## Task 4: Add authenticated inbox endpoints

- [x] Extend the API repository interface with list and mark-read methods.
- [x] Register `GET /api/v1/notifications` and `POST /api/v1/notifications/{notificationID}/read`.
- [x] Require `authenticate(..., false)` for listing and `authenticate(..., true)` for mark-read.
- [x] Parse `before` as a 32-character random hex cursor, default to 100 rows, and return a stable response object with `notifications` and optional `nextBefore`.
- [x] Return identical not-found responses for nonexistent and cross-account IDs; do not write notification fields into audit targets.
- [x] Add API tests for auth, CSRF/device proof, validation, account privacy, idempotence, and redacted fixed-field responses.

## Task 5: Publish and record the contract

- [x] Add OpenAPI schemas and responses for list/read operations with `additionalProperties: false` and exact enum values.
- [x] Document that this inbox is local-only and does not deliver push or email.
- [x] Update `PLAN.md` and `CHECKLIST.md` with implementation and verification evidence; leave UI integration and additional producers open.
- [x] Run focused store/API tests, the full Go suite, `go vet`, OpenAPI parsing, and package checks before claiming the slice complete. Follow-up failure-injection coverage passes in the focused store suite.

## Plan self-review

- Source failures are inserted transactionally for both job families; tests cover rollback and deduplication.
- Every API operation derives account scope from the authenticated session and uses the enrolled-device proof path.
- The only public fields are fixed metadata, so source error details and private inputs cannot leak through the inbox.
- Storage bounds, pagination bounds, access denial and migration compatibility are covered by explicit tasks.
- The UI, push delivery and additional producers remain outside this slice.
