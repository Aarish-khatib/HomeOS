# Host disk capacity estimate Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a bounded Owner/Admin-only API that estimates when the HomeOS root filesystem may reach 90% use from existing host resource history.

**Architecture:** The API reads at most 12,000 recent system samples through the existing repository pagination method. It decodes the current host snapshot format, groups stable-capacity observations into hourly medians, and returns a typed linear trend estimate without storing new state or causing host actions.

**Tech Stack:** Go, existing HomeOS API/store and `compose.HostResources`, OpenAPI 3.1 YAML.

## Global Constraints

- Use only existing `system` resource samples retained for at most seven days.
- Read no more than 12,000 samples, in pages of at most 1,000.
- Require Owner/Admin authorization; deny before querying samples.
- Make no writes, notifications, or host calls.
- Exclude named-volume usage, inode exhaustion, and workload forecasting claims.
- Keep native Ubuntu and target-hardware measurements as release gates.

---

### Task 1: Implement the bounded trend calculation

**Files:**
- Create: `internal/api/capacity_forecast.go`
- Create: `internal/api/capacity_forecast_test.go`

**Interfaces:**
- Consumes: `store.ResourceSample` pages and `compose.ParseHostResources`.
- Produces: `hostCapacityForecast` JSON response and `forecastHostCapacity([]store.ResourceSample, time.Time) hostCapacityForecast`.

- [x] Add cases for a stable capacity epoch with positive linear growth, flat/shrinking use, already-at-threshold use (including one-sample history), beyond-horizon projection, stale input, insufficient history, capacity resize, outlier spikes, and invalid JSON.
- [x] Implement fixed statuses and response fields from `docs/superpowers/specs/2026-11-20-host-capacity-forecast-design.md`.
- [x] Compute hourly medians and least-squares slope with no external dependency; validate time and stored-sample boundaries.
- [x] Run focused API tests.

### Task 2: Add the protected API route

**Files:**
- Modify: `internal/api/server.go`
- Modify: `internal/api/capacity_forecast.go`
- Modify: `internal/api/capacity_forecast_test.go`

**Interfaces:**
- Consumes: `Server.authorizeRequest`, `Repository.ListResourceSamples`, and the forecast function from Task 1.
- Produces: `GET /api/v1/system/capacity-forecast`.

- [x] Register the route and require Owner/Admin authorization before repository access.
- [x] Retrieve the last seven days in bounded pages, stopping at 12,000 samples.
- [x] Return `Cache-Control: private, no-store` and `503 capacity_forecast_unavailable` for repository or sample-integrity failures.
- [x] Verify Viewer denial, Admin success, empty-history response, and no query after denial.
- [x] Run focused API tests.

### Task 3: Document and verify

**Files:**
- Modify: `api/openapi.yaml`
- Modify: `docs/OPERATIONS.md`
- Modify: `../../CHECKLIST.md`
- Modify: `../../PLAN.md`

- [x] Document the route, exact statuses, model limits, and the distinction between root-filesystem capacity and named-volume disk use.
- [x] Parse OpenAPI, run `go test -p 1 -timeout=300s ./... -count=1`, and run `go vet -p 1 ./...`.
- [x] Record implementation evidence and leave native-host and actual 8 GB target measurements open.
