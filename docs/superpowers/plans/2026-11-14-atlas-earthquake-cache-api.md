# Atlas Earthquake Cache and API Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Persist a bounded USGS earthquake history and expose cached records through an authenticated API without making API reads depend on network availability.

**Architecture:** Add schema-8 SQLite methods for atomic observation snapshots and source status, including source-generated time and freshness. A cancellable one-minute background service refreshes from the fixed USGS client; a read-only `atlas`-scoped API route serves the last validated snapshot and freshness/availability metadata.

**Tech Stack:** Go, existing SQLite store, existing device-proof/session/authorization middleware, USGS adapter, OpenAPI 3.1.

## Global Constraints

- API reads never fetch data or accept a URL.
- The background source is fixed to the USGS earthquake summary adapter and has no credentials.
- Only schema-v2 USGS earthquake evidence is persisted.
- Retention is seven days or 10,000 observations, whichever bound is reached first; API reads are limited to 5,000 rows.
- Refresh failures preserve the prior snapshot and store only a generic status, not raw upstream errors.
- The endpoint requires `atlas` read permission and does not alter UI/UX.

---

### Task 1: Add schema-8 snapshot persistence

**Files:**
- Modify: `internal/store/store.go`
- Create: `internal/store/atlas_earthquakes.go`
- Modify: `internal/store/store_test.go`

**Interfaces:**
- `SaveUSGSEarthquakeSnapshot(ctx, checkedAt, generatedAt, freshness, records) error` validates schema/source/IDs and atomically upserts at most 5,000 records, prunes rows older than seven days, caps the table at 10,000, and stores online state plus feed metadata.
- `RecordUSGSEarthquakeFailure(ctx, checkedAt) error` records offline status while preserving records and last-success metadata.
- `LoadUSGSEarthquakeSnapshot(ctx, limit) (records, sourceState, error)` enforces a 1–5,000 read limit and returns a deterministic event-time order.

- [x] Add migration and persistence tests for schema-6 upgrade, valid upsert, duplicates, invalid source/schema/ID, atomic failure, retention and read bounds.
- [x] Run `go test ./internal/store`.
- [x] Implement schema version 8 and SQL transactions with normalized timestamps and bounded JSON rows.
- [x] Run `go test ./internal/store` and `go vet ./internal/store`.

### Task 2: Add the cancellable refresh service

**Files:**
- Create: `internal/atlas/earthquakes/service.go`
- Create: `internal/atlas/earthquakes/service_test.go`

**Interfaces:**
- `type Feed interface { FetchSnapshot(context.Context) (usgs.FeedSnapshot, error) }` retains source generation and freshness metadata.
- `type Repository interface { SaveUSGSEarthquakeSnapshot(context.Context, time.Time, time.Time, string, []evidence.Observation) error; RecordUSGSEarthquakeFailure(context.Context, time.Time) error; LoadUSGSEarthquakeSnapshot(context.Context, int) ([]evidence.Observation, store.AtlasSourceState, error) }`.
- `func (s *Service) Run(ctx context.Context, reportError func(error))` refreshes immediately and on a 60-second ticker, with a ten-second context deadline per attempt.
- `func (s *Service) Snapshot(ctx context.Context) (Snapshot, error)` reads cache only and recalculates output availability/freshness without altering stored records.

- [x] Test immediate first refresh, cancellation, serialized refresh, fetch failure preserving records, and offline/stale snapshot state.
- [x] Implement refresh-loop and cached snapshot shaping.
- [x] Run `go test ./internal/atlas/...`.

### Task 3: Wire authenticated cached API and service lifecycle

**Files:**
- Modify: `internal/api/server.go`
- Create: `internal/api/atlas_earthquakes.go`
- Modify: `internal/api/server_test.go`
- Modify: `cmd/homeosd/main.go`
- Modify: `api/openapi.yaml`
- Modify: `docs/ATLAS-EVIDENCE.md`, `docs/OPERATIONS.md`, `PLAN.md`, `CHECKLIST.md`

**Interfaces:**
- Add optional `Config.AtlasEarthquakes` reader dependency to `api.NewServer`.
- Register `GET /api/v1/modules/atlas/earthquakes`; authorize with scope `atlas` and `authz.Read` before reading cached data.
- Return snapshot metadata and a bounded evidence array; map no snapshot/storage failure to generic `503`.
- Start the refresh service with the daemon context so shutdown cancels it.

- [x] Test signed-device authorization, denial for unrelated app grants, no source fetch during GET, cached offline responses, empty-cache `503`, and storage-error redaction.
- [x] Implement route, lifecycle wiring, OpenAPI response schemas, and operational/source documentation.
- [x] Parse OpenAPI 3.1, run `go test -p 1 -timeout=120s ./cmd/... ./internal/...`, and run `go vet ./cmd/... ./internal/...`.
- [x] Build matched Linux amd64/arm64 Debian packages, inspect route docs and checksums, then update `PLAN.md` and `CHECKLIST.md` with verified scope and remaining UI/target-host gates.
