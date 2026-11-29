# Historical resource monitoring Implementation Plan

> **For agentic workers:** Implement the bounded sampler and history API in task order. Keep sampling read-only, preserve current one-shot endpoints, and never store raw helper output.

**Goal:** Add local, retained host and per-app resource history backed by SQLite and authenticated read-only APIs.

**Architecture:** A cancellation-aware sampler calls existing fixed host-helper resource operations, validates output through the Compose parsers, and persists successful snapshots. Store queries enforce a seven-day retention window and a 100,000-row cap; the API authorizes system and per-app history separately.

**Tech Stack:** Go, SQLite (`modernc.org/sqlite`), existing host-helper RPC and Compose parsers, `net/http`, OpenAPI YAML.

## Global Constraints

- Sample host resources every 60 seconds and running-app Compose stats every 300 seconds.
- Retain at most seven days and 100,000 rows globally.
- Store at most 64 KiB of validated JSON payload per sample.
- System history requires owner/admin authorization; app history requires the existing app-scoped read permission.
- Return at most 1,000 points per API request and paginate with a strict `before` cursor.
- No UI, raw Docker output, Docker privileges in the API, remote metrics export, or resource enforcement.

---

### Task 1: Add bounded SQLite resource history

**Files:**
- Modify: `internal/store/store.go`
- Create: `internal/store/resource_samples.go`
- Modify: `internal/store/store_test.go`

**Interfaces:**
- Add `store.ResourceSample` with `Scope`, `AppID`, `ObservedAt`, and JSON `Payload`.
- Add `RecordResourceSample(context.Context, ResourceSample) error`, `PruneResourceSamples(context.Context, time.Time) error`, and `ListResourceSamples(context.Context, string, string, time.Time, time.Time, *time.Time, int) ([]ResourceSample, bool, error)`.
- Bump schema to 12 and add a table with scope/app consistency checks, an observation uniqueness constraint, and time indexes using fixed-width fractional UTC timestamps; normalize existing schema-11 timestamps before queries use them.

- [x] Add tests for valid/invalid scopes, app identity, bounded JSON, UTC timestamp ordering across fractional and whole-second bounds, duplicate sample keys, ordering, and cursor pagination.
- [x] Add tests proving explicit cleanup removes old rows even without a new sample and oldest rows beyond 100,000 are removed.
- [x] Implement schema migration and store methods with prepared statements and checked row limits.
- [x] Run `go test ./internal/store`.

### Task 2: Implement host and running-app sampler

**Files:**
- Create: `internal/monitor/sampler.go`
- Create: `internal/monitor/sampler_test.go`
- Modify: `cmd/homeosd/main.go`

**Interfaces:**
- `type Repository interface { ListApps(context.Context) ([]store.App, error); RecordResourceSample(context.Context, store.ResourceSample) error; PruneResourceSamples(context.Context, time.Time) error }`.
- `type HostCaller interface { Call(context.Context, hostrpc.Operation, *manifest.Manifest, string) (hostrpc.Response, error) }`.
- `func (s *Sampler) Run(context.Context, func(error))` performs an immediate host sample, then a host sample every 60 seconds and running-app samples every 300 seconds.

- [x] Test immediate host sampling, fixed collection cadence, running-only app sampling, cancellation, helper errors, malformed payloads, and database errors.
- [x] Add collision-resistant request IDs and per-call timeouts without logging sample payloads.
- [x] Implement bounded app concurrency of four workers; stop admitting work if the collection context is cancelled.
- [x] Wire the sampler and independent retention cleanup into the control-service lifetime and log only source/error metadata.
- [x] Run `go test ./internal/monitor ./cmd/homeosd`.

### Task 3: Add role-scoped history API and OpenAPI contract

**Files:**
- Modify: `internal/api/server.go`
- Modify: `internal/api/server_test.go`
- Modify: `api/openapi.yaml`

**Interfaces:**
- Add `GET /api/v1/system/resources/history` for owner/admin.
- Add `GET /api/v1/apps/{appID}/resource-usage/history` for app-scoped read permission.
- Both use optional RFC3339 `from`, `to`, and `before`, plus `limit`; return `observedAt`, scope identity, `samples`, and nullable `nextBefore`.

- [x] Test role gates, app isolation, timestamp validation, maximum range/limit, pagination without duplicates, and empty history.
- [x] Implement one shared query parser and stable ascending output while fetching the newest bounded page.
- [x] Document status/error responses and validate OpenAPI YAML parsing.
- [x] Run `go test ./internal/api ./internal/store`.

### Task 4: Document and qualify the backend feature

**Files:**
- Modify: `docs/OPERATIONS.md`, `docs/SECURITY.md`, root `CHECKLIST.md`, root `PLAN.md`.

- [x] Document fixed intervals, seven-day/100,000-row limits, permission model, pagination, and native Compose qualification gate.
- [x] Run `go test -p 1 -timeout=120s ./cmd/... ./internal/...` and `go vet ./cmd/... ./internal/...`.
- [x] Build matched amd64/arm64 Debian packages, validate checksums and metadata, and compare packaged API/operations/security docs with sources.
- [ ] Keep native Ubuntu collection load and retention behavior as a target-host release gate.

## Follow-up verification (2026-11-15)

- [x] Store tests verify schema-10 to 12 migration, schema-11 variable-precision timestamp normalization, idempotent duplicate handling, retention without a new poll, row-cap eviction, chronological ordering at fractional-second boundaries, and exclusive-cursor pagination.
- [x] Sampler tests verify host cadence independent from app polling, immediate host sample, running-only app samples, bounded call deadlines, cancellation, helper/parser/storage failures, and retention cleanup.
- [x] API tests verify owner/admin system scope, app-only read grants, unrelated-app denial, invalid ranges/cursors/limits/query fields, empty results, and multi-page results without duplicates.
- [x] OpenAPI YAML parses as 3.1.0 and contains both history routes.
- [x] Full `go test -p 1 -timeout=120s ./cmd/... ./internal/...` and `go vet ./cmd/... ./internal/...` pass.
- [x] Matched `0.1.0+updates.31` packages include orderly sampler shutdown, schema-12 timestamp normalization, and current API/operations/security docs. amd64 SHA-256 `caeb629464e2187e1a2ffe00663f29e2bb8d96dbf51a0eea5c77174232a94ba3`; arm64 SHA-256 `04c6789751216708595a10516b3bce9f5eedce695b11bf493949f113a490d868`. Both sidecars and package metadata validate; packaged OpenAPI, operations, and security files match source.
- [ ] Native Docker/Compose sampling cost, installed migration, and long-duration retention remain target-Ubuntu qualification gates.
