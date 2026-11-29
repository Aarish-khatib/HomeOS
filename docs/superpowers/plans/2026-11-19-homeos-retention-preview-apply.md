# HomeOS expired metadata retention preview and apply Implementation Plan

> **For agentic workers:** UI/UX is user-owned. Implement only the API and store behavior in the approved design; keep every deletion constrained to fixed expired metadata classes.

**Goal:** Provide an audited, explicit preview/apply API for the existing expiration rules on notifications, resource samples, and terminal worker jobs.

**Architecture:** Persist a short-lived, one-use preview bound to the requesting subject/device, fixed class selection, stored expiration cutoffs, policy revision, and expected counts. Apply rechecks counts and performs allowlisted deletions, preview consumption, and the audit record in one SQLite transaction.

**Tech Stack:** Go, `database/sql`, SQLite, `net/http`, existing HomeOS authz/device-proof/CSRF/idempotency middleware, OpenAPI 3.1.

## Global Constraints

- Only `notifications`, `resource_samples`, and terminal `worker_jobs` are eligible.
- Expiration is fixed at 90 days, seven days, and 30 days respectively; callers cannot choose a cutoff.
- Worker jobs are eligible only in `succeeded`, `failed`, or `cancelled` states.
- Audit rows, Minecraft jobs/uploads, apps, identities, secrets, volumes, provider copies, and all other tables are excluded.
- Only fixed code branches may select SQL; no caller-supplied table names, SQL, or policy values.
- Preview and apply require global Admin access, device proof, CSRF, idempotency, exact confirmation, and same subject/device binding.
- A deletion and its audit row either commit together or both roll back.
- UI/UX is out of scope.

## File map

- Modify `internal/store/store.go`: advance schema to 33 and migrate previews table.
- Create `internal/store/data_retention.go`: fixed class policy, preview types, count, create, stale-check, and apply transaction.
- Create `internal/store/data_retention_test.go`: migrations, boundaries, isolation, rollback, and concurrency fixtures.
- Modify `internal/api/server.go`: repository interface and route registration.
- Create `internal/api/data_retention.go`: strict request/response types and handlers.
- Create `internal/api/data_retention_test.go`: authenticated endpoint behavior and failure cases.
- Modify `internal/api/server_test.go` only if shared request helpers or repository setup require route-level wiring.
- Modify `api/openapi.yaml`: exact request/response/error schemas and two paths.
- Modify `docs/DATA-GOVERNANCE.md`, `docs/DATA-MAP.md`, and `docs/OPERATIONS.md`: describe the limited scope and exclusion of provider/app copies.
- Modify root `CHECKLIST.md` and `PLAN.md`: record implementation separately from household-wide deletion and external qualification.

## Tasks

### Task 1: Add schema-33 preview storage

**Files:** `internal/store/store.go`, `internal/store/data_retention_test.go`

- [x] Add `data_retention_previews` with a 32-hex primary key, subject/device binding, unique per-subject create request key, canonical selection, `expired-metadata-v1` revision, fixed serialized cutoffs and expected counts, created/expiry timestamps, consumed/applied timestamps, optional apply request key, and fixed apply result. Cap at 128 retained previews per subject and prune only previews older than the 24-hour replay grace window.
- [x] Add schema migration 33 using the existing transaction pattern; preserve all schema-32 tables and rows.
- [x] Add a fixture migrating a schema-32 database and assert notifications, resource samples, worker jobs, audit rows, and their indexes remain unchanged while schema version becomes 33.
- [x] Run `go test ./internal/store -run 'RetentionPreviewSchema' -count=1` and confirm pass (covered by the focused `DataRetention` store suite).

### Task 2: Implement fixed retention policy and counts

**Files:** `internal/store/data_retention.go`, `internal/store/data_retention_test.go`

- [x] Define the three accepted class constants, fixed retention durations, policy revision, ten-minute preview lifetime, and typed preview/count records.
- [x] Implement canonical selection validation: non-empty, allowed values only, no duplicates, deterministic ordering.
- [x] Implement per-class cutoff calculation from the supplied nonzero UTC `now`; use strict `< cutoff` eligibility to match existing pruning code.
- [x] Implement a fixed-branch counter: notification `created_at`, resource sample `observed_at`, and terminal worker job `updated_at` with exact terminal states.
- [x] Test exact cutoff boundary behavior, invalid class names, duplicate/empty selection, and that active worker states never count.
- [x] Run `go test ./internal/store -run 'RetentionPolicy|RetentionCount' -count=1` and confirm pass (covered by the focused `DataRetention` store suite).

### Task 3: Implement preview creation

**Files:** `internal/store/data_retention.go`, `internal/store/data_retention_test.go`

- [x] Implement `CreateDataRetentionPreview(ctx, subject, deviceID, requestKey, classes, now, audit)` to validate fields, lock with a transaction, replay identical subject/key/selection requests, conflict on key/body mismatch, count selected rows, generate a random ID, persist fixed metadata, and insert the preview audit in the same transaction.
- [x] Return only preview ID, selected class counts, cutoffs, policy revision, creation/expiry time, and required phrase; never select row bodies.
- [x] Test that a preview changes no eligible records, records no contents, binds subject/device, expires at exactly ten minutes, and rolls back if preview insertion or audit insertion fails.
- [x] Run `go test ./internal/store -run 'CreateDataRetentionPreview' -count=1` and confirm pass (covered by the focused `DataRetention` store suite).

### Task 4: Implement atomic apply

**Files:** `internal/store/data_retention.go`, `internal/store/data_retention_test.go`

- [x] Implement `ApplyDataRetentionPreview(ctx, subject, deviceID, requestKey, previewID, confirmation, now, audit)` with constant-time confirmation comparison, same-subject/device checks, replay of same-key/same-body results, and conflict on key/body mismatch.
- [x] In one transaction, load unused unexpired preview state, re-count all selected classes at stored cutoffs, and consume a stale preview with a fixed stale audit result without deleting rows when counts differ.
- [x] For an exact count match, execute only the three allowlisted delete statements, require deleted row counts to equal expected counts, mark the preview applied, and write the audit row before commit.
- [x] Test correct deletion, preservation of new rows, preservation of all excluded tables, wrong phrase, wrong subject/device, expired/reused preview, stale count, deletion-trigger failure, audit-trigger failure, concurrent apply, exact replay, and idempotency-key/body mismatch.
- [x] Add a concurrent two-caller test proving at most one apply commits.
- [x] Run `go test ./internal/store -run 'ApplyDataRetentionPreview' -count=1` and confirm pass (covered by the focused `DataRetention` store suite).

### Task 5: Add authenticated API routes

**Files:** `internal/api/server.go`, `internal/api/data_retention.go`, `internal/api/data_retention_test.go`

- [x] Add repository methods matching the store preview/apply signatures and register `POST /api/v1/data-retention/previews` plus `POST /api/v1/data-retention/previews/{previewID}/apply`.
- [x] Require `authorizeRequest(w, r, "", authz.Admin, true)` and a valid `Idempotency-Key` for both routes before invoking the repository.
- [x] Strictly decode a class list for preview and a confirmation phrase for apply; bind audit records to session subject, authenticated device, request ID and idempotency-derived operation target.
- [x] Return bounded fixed-class summaries, generic errors, `409` for stale/consumed previews, and never serialize request bodies, DB errors, deleted rows, input text, or result JSON.
- [x] Test unauthenticated, non-admin, missing device proof, missing CSRF, missing idempotency, malformed/duplicate class, wrong phrase, stale preview, successful apply, and response redaction.
- [x] Run `go test ./internal/api -run 'DataRetention' -count=1` and confirm pass.

### Task 6: Publish API and governance contract

**Files:** `api/openapi.yaml`, `docs/DATA-GOVERNANCE.md`, `docs/DATA-MAP.md`, `docs/OPERATIONS.md`

- [x] Add the two paths with exact request bodies, response shapes, auth requirements, fixed policy revision, and `400`, `401`, `403`, `409`, and generic `500` responses.
- [x] Document the 90-day, seven-day and 30-day expiration cutoffs and the explicit non-coverage of audit rows, Minecraft records, app volumes, derived copies, backups and providers.
- [x] Parse OpenAPI 3.1 YAML; the retention component references resolve to the declared schemas and shared IdempotencyKey parameter.
- [x] Compare docs against implementation and assert no claim of household-wide erasure.

### Task 7: Full verification and release notes

**Files:** root `CHECKLIST.md`, root `PLAN.md`, `dist/RELEASE-CURRENT.md` when a package is built.

- [x] Run `go test ./... -count=1` and `go vet -p 1 ./...` from Ubuntu 24.04 WSL.
- [x] Parse OpenAPI 3.1 YAML and verify the package's five extracted systemd units.
- [x] Build amd64 and arm64 packages, verify SHA-256 sidecars, package metadata, and embedded docs.
- [x] Upgrade Ubuntu 24.04 WSL and verify `dpkg --audit`, unchanged metadata DB hash, and disabled/inactive services.
- [x] Mark only this implemented expired-metadata slice complete; leave household-wide deletion, external copies, app-provider deletion, UI/UX, and native target qualification open.
