# USGS Earthquake Adapter Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Fetch the fixed USGS M2.5+ past-day GeoJSON feed safely and normalize it into deterministic, attributed HomeOS evidence records without inventing uncertainty values.

**Architecture:** Evolve the evidence value types to schema v2 with optional numeric accuracy/uncertainty while preserving strict v1 validation. A new isolated `internal/atlas/usgs` package owns fixed-endpoint HTTP retrieval and pure bounded GeoJSON normalization; it does not depend on persistence, APIs, or UI code.

**Tech Stack:** Go standard library HTTP/JSON/time; existing `internal/atlas/evidence` validators; table-driven Go tests.

## Global Constraints

- The only network origin is `https://earthquake.usgs.gov` and the feed path is fixed to `/earthquakes/feed/v1.0/summary/2.5_day.geojson`.
- Redirects are rejected; requests time out after 8 seconds; response bodies are limited to 8 MiB; at most 5,000 features are accepted.
- USGS summary coordinates are source-reported epicenters, but no numeric horizontal error is inferred from them.
- Output records carry USGS attribution and separate feed freshness from event time.
- A failed fetch or malformed feed returns no partial observations.
- No persistence, API endpoint, UI, credential, or caller-controlled URL is added.

---

### Task 1: Evolve evidence uncertainty without losing v1 records

**Files:**
- Modify: `internal/atlas/evidence/evidence.go`
- Modify: `internal/atlas/evidence/evidence_test.go`
- Modify: `docs/ATLAS-EVIDENCE.md`

**Interfaces:**
- `Location.AccuracyMetres` becomes `*float64`; nil means a numeric radius is unknown.
- `Uncertainty.TimeSeconds` becomes `*int64`; nil means time error is unknown.
- `Uncertainty.LocationMetres` becomes `*float64`; nil means location error is unknown.
- `Observation.Validate()` accepts schema 1 only with all original numeric measures populated; schema 2 may omit them, but a nonempty bounded note is required for unknown measurements.

- [x] Add tests for v1 compatibility, v2 known and unknown accuracy, and rejection of unknown measurements without a note.
- [x] Run `go test ./internal/atlas/evidence`; tests now cover schema v1 and v2 validation.
- [x] Implement pointer-valued measures and schema-specific validation while retaining existing finite-number and upper-bound checks.
- [x] Run `go test ./internal/atlas/evidence`.
- [x] Document schema v2's explicit unknown-value behavior.

### Task 2: Add the bounded USGS summary feed parser

**Files:**
- Create: `internal/atlas/usgs/feed.go`
- Create: `internal/atlas/usgs/feed_test.go`

**Interfaces:**
- `const FeedURL = "https://earthquake.usgs.gov/earthquakes/feed/v1.0/summary/2.5_day.geojson"`.
- `type Client struct { HTTPDoer HTTPDoer; Now func() time.Time }` with an injectable transport for tests and a default eight-second no-redirect client.
- `func (c Client) Fetch(ctx context.Context) ([]evidence.Observation, error)` reads and validates one bounded snapshot.
- `func Parse(data []byte, now time.Time) ([]evidence.Observation, error)` is deterministic and performs no I/O.

- [x] Add parser tests for event identity/time/coordinates, missing quantitative uncertainty, attribution, freshness, stable sorting, duplicate IDs/keys, malformed records, and size/count bounds.
- [x] Run `go test ./internal/atlas/usgs`; the parser suite passes.
- [x] Implement strict root/feature structure validation, stable observation mapping, and all-or-error parsing.
- [x] Run `go test ./internal/atlas/usgs ./internal/atlas/evidence`.

### Task 3: Add fixed-origin HTTP retrieval and operational documentation

**Files:**
- Modify: `internal/atlas/usgs/feed.go`
- Modify: `internal/atlas/usgs/feed_test.go`
- Modify: `docs/ATLAS-EVIDENCE.md`
- Modify: `PLAN.md`
- Modify: `CHECKLIST.md`

**Interfaces:**
- `HTTPDoer` exposes `Do(*http.Request) (*http.Response, error)` for deterministic tests.
- Default requests use `http.Client{Timeout: 8 * time.Second}` with redirect refusal.
- Response validation checks the expected request host/path, 200 status, JSON media type, content length and bounded actual reads.

- [x] Test redirect response, final-endpoint mismatch, non-200 status, bad content type, cancellation, and oversized-body behavior.
- [x] Implement safe fixed-origin fetching with no partial results and deterministic errors.
- [x] Run `go test ./internal/atlas/...`, `go test -p 1 -timeout=120s ./cmd/... ./internal/...`, and `go vet ./cmd/... ./internal/...`.
- [x] Document the adapter's limits, attribution, freshness rules, and explicit non-goals.
- [x] Record verification and known release gates in the project plan and checklist.

## Live-source qualification (2026-11-19)

- [x] In Ubuntu 24.04 WSL, make one live request through the production fixed-origin `usgs.NewClient`, normalize the complete response, and validate every observation with the HomeOS evidence contract. The run returned 43 observations, marked the feed current, and reported source generation `2026-11-18T22:40:29Z` / retrieval `2026-11-18T22:40:41Z`. The check emitted only aggregate count and timestamps and retained no source data. Focused `go test -p 1 ./internal/atlas/usgs ./internal/atlas/evidence -count=1` passes.
- [ ] Qualify the daemon/cache/API path and resource behavior on the target Ubuntu hardware. The WSL live-source check is not target-host qualification.
