# Atlas aircraft feed Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or **Use superpowers:executing-plans**. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add an opt-in, bounded ADSB.lol aircraft feed with authenticated cache-only API reads and no historical aircraft trails.

**Architecture:** A fixed-origin ADSB.lol client normalizes only current area aircraft into the Atlas evidence schema. A dedicated service refreshes a replace-only SQLite snapshot every five minutes and preserves the last good snapshot on errors; startup respects the persisted poll interval and rate-limit `Retry-After`. An authenticated Atlas route reads only the local cache.

**Tech Stack:** Go, standard `net/http`, existing `internal/atlas/evidence`, SQLite store, HomeOS config and authenticated API.

## Global Constraints

- Aircraft integration is disabled unless all three area settings are explicitly configured.
- The only upstream origin is `https://api.adsb.lol`; redirects are rejected.
- Polling is no more frequent than every five minutes, including across restarts; `Retry-After` is honored.
- The query center/radius are private configuration and never appear in responses, logs, or errors.
- Retain only the newest snapshot, at most 1,000 current aircraft, and no tracks or raw responses.
- Filter aircraft flagged PIA/LADD, preserve ODbL attribution, and do not wire OpenSky without written authorization.
- API reads require Atlas read permission and never initiate upstream access.

---

### Task 1: Area configuration and pure ADSB.lol normalization

**Files:**
- Modify: `internal/config/config.go`
- Modify: `internal/config/config_test.go`
- Create: `internal/atlas/adsblol/feed.go`
- Create: `internal/atlas/adsblol/feed_test.go`
- Modify: `internal/atlas/evidence/evidence.go` only if the existing aircraft/uncertainty contract rejects a required safe record shape.

**Interfaces:**
- `config.Config` gains `AtlasAircraftLatitude`, `AtlasAircraftLongitude` as `*float64` and `AtlasAircraftRadiusNM` as `int`.
- `adsblol.Query` contains `Latitude float64`, `Longitude float64`, `RadiusNM int`.
- `adsblol.FeedSnapshot` contains `CachedAt time.Time` and `Observations []evidence.Observation`.
- `adsblol.Client` uses a fixed origin and no credentials in this initial implementation. Its public method is `FetchSnapshot(context.Context, Query) (FeedSnapshot, error)`.

- [x] Test that no area env values disables the source; partial values, NaN/infinity, invalid WGS84 coordinates, and radius outside 1–250 fail configuration.
- [x] Test fixed endpoint construction, no redirect, bounded body/timeout, 429 `Retry-After`, malformed JSON, count mismatch, duplicate IDs, unsafe strings, invalid coordinates/age/containment radius, and PIA/LADD filtering.
- [x] Normalize the bounded valid items into evidence observations with source attribution/ODbL terms, provider cache time, reported radius-of-containment when valid, unknown-measurement notes otherwise, and no raw payload or caller-supplied fields.
- [x] Run focused tests for config, ADSB.lol, and evidence.

### Task 2: Durable latest-snapshot cache and cadence

**Files:**
- Modify: `internal/store/store.go`
- Create: `internal/store/atlas_aircraft.go`
- Create: `internal/store/atlas_aircraft_test.go`
- Create: `internal/atlas/aircraft/service.go`
- Create: `internal/atlas/aircraft/service_test.go`

**Interfaces:**
- `store.AtlasAircraftSourceState` contains source ID, check/success times, provider cache time, availability, freshness, and record count.
- `SaveADSBLolAircraftSnapshot(ctx, checkedAt, cachedAt, []evidence.Observation) error` transactionally replaces all previous aircraft rows and updates source state.
- `RecordADSBLolAircraftFailure(ctx, checkedAt, retryAfterAt) error` updates availability without deleting last-good data.
- `LoadADSBLolAircraftSnapshot(ctx) ([]evidence.Observation, AtlasAircraftSourceState, error)` returns a bounded deterministic snapshot.
- `aircraft.NewService(repository, feed, query) (*Service, error)`, `Refresh(ctx) error`, `Snapshot(ctx) (Snapshot, error)`, `Run(ctx, reportError)` coordinate cache and feed.
- `aircraft.Service.Run` observes persisted `LastCheckedAt` on startup and respects a longer validated `Retry-After`.

- [x] Migrate schema 8 to 9 with dedicated aircraft snapshot/state tables; keep existing earthquake data and migrations unchanged.
- [x] Test atomic replace, empty valid snapshots, 1,000-record cap, duplicate/source validation, failure preservation, stale/malformed cache rejection, migration from schema 8, and concurrent access.
- [x] Test service cache-only reads, fetch/save success, failure with preserved observations, persisted cadence after service recreation, and `Retry-After` scheduling.
- [x] Run `go test ./internal/store ./internal/atlas/aircraft`.

### Task 3: Authenticated cache API and daemon wiring

**Files:**
- Modify: `internal/api/server.go`
- Create: `internal/api/atlas_aircraft.go`
- Modify: `internal/api/server_test.go`
- Modify: `api/openapi.yaml`
- Modify: `cmd/homeosd/main.go`
- Modify: `docs/ATLAS-EVIDENCE.md`
- Modify: `../CHECKLIST.md`

**Interfaces:**
- `api.Config` adds optional `AtlasAircraftReader interface { Snapshot(context.Context) (aircraft.Snapshot, error) }`.
- `GET /api/v1/modules/atlas/aircraft` requires `atlas:read`, returns cached `aircraft.Snapshot`, and never fetches.
- `homeosd` starts the aircraft service only if validated query-area configuration is complete. The feed client is fixed-origin and does not log query URLs.

- [x] Test denied unrelated module access, authorized cached reads, and sanitized read failures. The service's cache-only contract prevents feed calls from API reads.
- [x] Add the OpenAPI operation and schemas including source attribution, freshness, availability, bounded aircraft observations and generic errors, without documenting private area coordinates in the response.
- [x] Wire optional source startup; no aircraft service is created unless area configuration is complete, and coordinates are not logged.
- [x] Run the full Go suite, vet, supported Linux amd64/arm64 builds, and OpenAPI YAML parsing.
- [ ] Record live-fetch, ODbL, and target-host checks as external release gates; do not claim those checks passed from fixture tests.
