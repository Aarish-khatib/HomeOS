# Catalog install plan notifications Implementation Plan

> **For agentic workers:** Execute each task as an independently verified change. UI/UX is user-owned and excluded.

**Goal:** Surface catalog app-install failures, completed rollbacks, and uncertain outcomes through the existing private notification inbox.

**Architecture:** Add one fixed event type in schema 32. Store transitions and startup recovery insert it in the same transaction as the plan state update using `requested_by` and the existing random plan ID. The existing notification API exposes only fixed metadata.

**Tech Stack:** Go, SQLite, OpenAPI 3.1, Debian packages.

## Global Constraints

- No arbitrary message, error, manifest, app ID, package name, source URL, or plan contents enter the notification.
- Preserve notification account scoping, 90-day retention, 500-row cap, pagination, and mark-read behavior.
- Event insertion failure rolls back the plan state change and preserves app claims.
- Keep all HomeOS units disabled during package qualification.

---

### Task 1: Add the fixed notification event and migration

**Files:** `internal/store/store.go`, `internal/store/notifications.go`, `internal/store/notifications_test.go`, `api/openapi.yaml`.

- [x] Add `catalog-install-plan-attention` to the strict store and OpenAPI enums.
- [x] Raise the schema to 32 and preserve all rows/read timestamps in the migration.
- [x] Test old event preservation and insertion/listing of the new event.

### Task 2: Emit from plan transitions and restart recovery

**Files:** `internal/store/install_plans.go`, `internal/store/store_test.go`.

- [x] On `failed`, `rolled-back`, or `needs-reconciliation`, load `requested_by` from the persisted plan and insert one notification before commit.
- [x] Add the same insertion to `MarkInterruptedInstallPlansForReconciliation` for each plan changed during restart recovery.
- [x] Verify success/cancellation/progress remain silent, repeated attention states deduplicate, and trigger-injected insert failure rolls back plan state and preserves claims.

### Task 3: Publish and qualify

**Files:** `docs/OPERATIONS.md`, `CHECKLIST.md`, root `PLAN.md`, `research/implementation-readiness-2026-11-18.md`, `dist/RELEASE-CURRENT.md`, package artifacts.

- [x] Document the fixed event and privacy boundary.
- [x] Run focused tests, full Go tests, `go vet`, and OpenAPI YAML parsing.
- [x] Build and verify amd64/arm64 packages; install amd64 in Ubuntu 24.04 WSL and verify all units stay inactive/disabled.
- [x] Keep native target-host and UI/UX qualification open and documented.
