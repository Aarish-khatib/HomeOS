# Minecraft client job notifications Implementation Plan

> **For agentic workers:** Execute each task as a bounded code and verification change. UI/UX is user-owned and excluded.

**Goal:** Add account-private inbox notifications for Minecraft desktop job failures and uncertain outcomes.

**Architecture:** Extend the fixed notification event enum in schema 31. The signed worker completion transaction inserts a notification using the persisted job owner and ID for `failed` and `needs-reconciliation`; success and cancellation remain silent. The API continues exposing only fixed notification metadata.

**Tech Stack:** Go, SQLite, OpenAPI 3.1, Debian packages.

## Global Constraints

- Never place error codes, profile names, instance IDs, worker IDs, paths, logs, or job input in a notification.
- Preserve the existing notification owner scope, retention, cap, cursor, and mark-read behavior.
- A notification insertion failure must roll back the job completion and completion audit.
- Do not enable HomeOS services during package qualification.

---

### Task 1: Extend notification schema and projection

**Files:** `internal/store/store.go`, `internal/store/notifications.go`, `internal/store/notifications_test.go`, `api/openapi.yaml`.

- [x] Add `minecraft-client-job-failed` and `minecraft-client-job-reconciliation` to the strict store and OpenAPI enums.
- [x] Raise the schema version to 31; rebuild `notifications` transactionally for databases below 31 and preserve all rows and read timestamps.
- [x] Verify schema-30 migration, existing event preservation, new event insertion, bounded listing, and unchanged notification fields.

### Task 2: Emit events atomically from Minecraft completion

**Files:** `internal/store/minecraft_client_jobs.go`, `internal/store/minecraft_client_jobs_test.go`.

- [x] After a valid `failed` or `needs-reconciliation` result updates a leased job, insert the matching notification using the persisted job owner and ID before commit. Also notify in the same transaction when cancellation or final-attempt lease expiry changes a job to `needs-reconciliation`.
- [x] Keep succeeded and cancelled outcomes silent; leave invalid/unauthorized/stale completion attempts unable to insert notifications.
- [x] Test both notification types, silent success/cancellation, cancellation/final-attempt expiry, and trigger-injected insertion failure rolling back job state, lease, and audit.

### Task 3: Publish and qualify

**Files:** `docs/superpowers/specs/2026-11-19-minecraft-job-notifications-design.md`, `docs/superpowers/plans/2026-11-19-minecraft-job-notifications.md`, `docs/OPERATIONS.md`, `CHECKLIST.md`, root `PLAN.md`, package artifacts.

- [x] Update inbox and Minecraft operational docs with the two fixed events and privacy boundary.
- [x] Run focused tests, full Go tests, `go vet`, and OpenAPI YAML parsing.
- [x] Build matched amd64/arm64 packages; verify checksums, metadata, docs, and units; install amd64 in Ubuntu 24.04 WSL and verify services/timer remain inactive and disabled.
- [x] Record that native target-host and real Minecraft gameplay qualification remain open.

## 2026-11-19 closeout evidence

- Focused store tests cover the schema-30 to schema-31 event migration, worker-reported failure and uncertainty, silent success/cancellation, cancellation expiry and exhausted-lease expiry. Injected notification-write failures roll back the completion or expiry transition.
- `go test -p 1 -timeout=300s ./... -count=1`, `go vet -p 1 ./...`, and OpenAPI YAML parsing pass in Ubuntu 24.04 WSL.
- Matched `.138` amd64/arm64 Debian packages validate against their checksum sidecars and metadata. Packaged OpenAPI/OPERATIONS documents match source; amd64 systemd units verify.
- Ubuntu 24.04 WSL upgraded `.137` to `.138` with clean `dpkg --audit`; all HomeOS services/timer remain inactive and disabled and the pre-existing DB SHA-256 is unchanged. The migration was exercised against a disposable schema-30 fixture, not the installed WSL database.
- Native target-host, Microsoft sign-in, gameplay, push delivery, and UI remain outside this slice.
