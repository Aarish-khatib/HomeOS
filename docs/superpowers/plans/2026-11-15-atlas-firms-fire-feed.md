# Atlas FIRMS fire feed Implementation Plan

> **Goal:** Add an opt-in NASA FIRMS hotspot layer with bounded collection, durable cache state, and authenticated cache-only reads.

**Architecture:** A fixed-origin client fetches one configured FIRMS product for an explicit bounded WGS84 rectangle. It normalizes CSV rows into the existing Atlas evidence contract; a serialized service replaces a durable SQLite snapshot every fifteen minutes and preserves the last good snapshot on errors. The API exposes only the cached snapshot and source state, never the configured area or MAP_KEY.

**Tech Stack:** Go 1.27, standard `net/http`, `encoding/csv`, existing `internal/atlas/evidence`, SQLite through `internal/store`, current HomeOS authz/API/OpenAPI patterns.

## Global Constraints

- Use `https://firms.modaps.eosdis.nasa.gov/api/area/csv/` only, with fixed product `VIIRS_NOAA20_NRT` and one-day range.
- Enable only when both `HOMEOS_ATLAS_FIRMS_MAP_KEY` and `HOMEOS_ATLAS_FIRMS_AREA` are set; never infer or default the area.
- The area is `west,south,east,north`, WGS84, no antimeridian crossing, at most 30 degrees wide and high and at most 300 square degrees.
- Poll every 15 minutes minimum across restarts; bound HTTP time to 10 seconds, bytes to 8 MiB, and stored observations to 1,000.
- Retain no raw CSV, API key, configured area, or aircraft-like tracks; delete fire observations older than 72 hours.
- A failed refresh preserves the last successful snapshot and marks source availability offline; API reads never fetch upstream.
- A thermal hotspot is a satellite detection, not a confirmed fire perimeter or ground-truth incident. Do not invent uncertainty radii from scan/track pixel sizes.
- No live key or live upstream API request may be used in tests.

---

### Task 1: Implement the bounded FIRMS client and parser

**Files:**
- Create: `internal/atlas/firms/feed.go`
- Create: `internal/atlas/firms/feed_test.go`

**Interfaces:**
- `type Area struct { West, South, East, North float64 }`
- `func ParseArea(string) (Area, error)` parses exactly four finite decimal values in west,south,east,north order.
- `func (Area) Validate() error` checks coordinate ranges, strict ordering, width/height <=30 degrees, and area <=300 square degrees.
- `func (Area) String() string` returns a canonical, two-decimal coordinate string used only to build the upstream request.
- `type Snapshot struct { Observations []evidence.Observation; RetrievedAt time.Time }`
- `type Client struct { httpDoer HTTPDoer; now func() time.Time }`; production construction fixes transport, origin, no redirects, and ten-second timeout; same-package tests inject an HTTPDoer and clock.
- `func (Client) FetchSnapshot(context.Context, string, Area) (Snapshot, error)` validates a 32-character hexadecimal MAP_KEY and Area before constructing a fixed-origin `GET /api/area/csv/{key}/VIIRS_NOAA20_NRT/{area}/1`; sanitized errors must never include request URL, key, or area.
- A parsed row maps to `evidence.Observation` with source ID `firms-fire-detections`, subject kind `natural-hazard`, stable SHA-256-derived ID, source-reported UTC acquisition time and coordinates, NASA FIRMS/NOAA-20 attribution, reported confidence category in the claim, `source-reported` confidence basis, and an uncertainty note stating that pixel dimensions are not a location error radius and the anomaly is not a confirmed fire perimeter.

- [x] Add fixture-based tests for required CSV headers, valid/empty snapshots, accepted confidence codes `n`, `l`, `h`, duplicate IDs, malformed/extra columns, invalid timestamp/coordinates/numerics, future timestamps, and 1,001+ rows.
- [x] Add HTTP tests for fixed-origin behavior, redirects, key/area/path sanitization, non-200 status, wrong MIME type, oversized body, nil response, cancellation, and bounded `Retry-After` errors.
- [x] Implement strict parsing and stable normalization; never preserve the raw row or API URL in returned records/errors.
- [x] Run `go test ./internal/atlas/firms`.

### Task 2: Persist and serve a recent fire snapshot

**Files:**
- Modify: `internal/store/store.go` (schema version 10 and fire tables)
- Create: `internal/store/atlas_fires.go`
- Create: `internal/store/atlas_fires_test.go`
- Create: `internal/atlas/fires/service.go`
- Create: `internal/atlas/fires/service_test.go`

**Interfaces:**
- `const MaxStoredFIRMSFireObservations = 1000` and `const FIRMSFireRetention = 72 * time.Hour`.
- `store.SaveFIRMSFireSnapshot(ctx, checkedAt, []evidence.Observation) error` validates every record's source/subject/status/ID/time, deletes records older than the 72-hour cutoff, atomically replaces the current bounded snapshot, and writes source success state.
- `store.RecordFIRMSFireFailure(ctx, checkedAt, retryAfter) error` only updates source availability/scheduling; it does not delete the cache.
- `store.LoadFIRMSFireSnapshot(ctx) ([]evidence.Observation, AtlasFIRMSFireSourceState, error)` decodes with `evidence.Decode`, validates stored count, and returns deterministic newest-first order.
- `type Feed interface { FetchSnapshot(context.Context, string, firms.Area) (firms.Snapshot, error) }` and `type Repository interface { SaveFIRMSFireSnapshot(context.Context, time.Time, []evidence.Observation) error; RecordFIRMSFireFailure(context.Context, time.Time, time.Time) error; LoadFIRMSFireSnapshot(context.Context) ([]evidence.Observation, store.AtlasFIRMSFireSourceState, error) }`.
- `fires.NewService(repo, feed, mapKey, area) (*Service, error)`, `Refresh(context.Context) error`, `Snapshot(context.Context) (Snapshot, error)`, and `Run(context.Context, func(error))` mirror existing earthquake/aircraft service behavior. The key and area stay in unexported service fields.
- Poll scheduling uses stored `LastCheckedAt`, minimum interval 15 minutes, and a provider `Retry-After` capped at 24 hours. Source freshness is current through 30 minutes after last success, then stale; no successful snapshot yields `ErrNoSnapshot`.

- [x] Test schema-9 to schema-10 migration and successful snapshot storage.
- [x] Test invalid records, duplicate IDs, record caps and transaction atomicity on an injected SQL failure.
- [x] Test failed refresh preserves previous data and updates offline/retry state without exposing error/key/area content.
- [x] Test `Snapshot` reads cache only, computes stale/offline separately, and rejects first-run empty cache.
- [x] Verify restart scheduling uses persisted cadence and provider `Retry-After` without starting early.
- [x] Implement schema, store, and service following the existing `atlas_aircraft` and `aircraft.Service` patterns.
- [x] Run `go test ./internal/store ./internal/atlas/firms ./internal/atlas/fires`.

### Task 3: Add opt-in daemon configuration and API contract

**Files:**
- Modify: `internal/config/config.go` and `internal/config/config_test.go`
- Modify: `cmd/homeosd/main.go`
- Modify: `internal/api/server.go`, `internal/api/atlas_fires.go`, and API tests
- Modify: `api/openapi.yaml`
- Modify: `docs/ATLAS-EVIDENCE.md`, `docs/OPERATIONS.md`, root `CHECKLIST.md`, and root `PLAN.md`

**Interfaces:**
- Add `AtlasFIRMSMapKey string` and `AtlasFIRMSArea *firms.Area` to config; require key and area together, validate key format/area during config load, and never include values in validation errors.
- Add optional `AtlasFiresReader interface { Snapshot(context.Context) (fires.Snapshot, error) }` to API config/server.
- Register `GET /api/v1/modules/atlas/fires`, require `atlas:read`, use a five-second request context, return cached snapshot only, and return the same generic unavailable response for an absent service/cache; no upstream fetch or source secrets are exposed.
- Add OpenAPI `AtlasFIRMSFireSnapshot` and `AtlasFIRMSFireSourceState` schemas. Source state may contain source ID, online/offline, current/stale/unknown, check/success/retry timestamps, and count. It must not have key, area, or query coordinates.
- The daemon creates/runs the service only when both optional settings are valid and supplies the read interface to API. It may log that the source is enabled/disabled but never its configuration.

- [x] Test config partial settings, malformed key/area, boundary boxes, and secret/area-free errors.
- [x] Test API permission denial, missing service, cache failure, cache-only behavior, and serialized output has no key/area.
- [x] Add the OpenAPI route/schema and parse the full contract.
- [x] Update operator docs with required key provisioning, exact environment variable names, explicit area syntax, cadence, privacy behavior, attribution, data limitations, and opt-out behavior.
- [x] Run the full Go suite, vet, OpenAPI parsing, Linux amd64/arm64 builds, and package-content verification.

## Release gates

- The operator must register a real MAP_KEY and review current product-specific terms before enabling a live source.
- Target Ubuntu must be measured for request response sizes, SQLite growth, refresh latency, and memory/CPU use.
- UI/map rendering and styling are reserved for the user and are outside this implementation plan.
