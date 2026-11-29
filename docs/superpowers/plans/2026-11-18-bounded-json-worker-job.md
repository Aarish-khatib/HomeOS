# Bounded JSON Worker Job Implementation Plan

> **For agentic workers:** Execute the checked tasks inline in order; keep each component independently tested.

**Goal:** Add a deterministic, bounded JSON structure summary to the signed HomeOS worker protocol without returning JSON keys or values.

**Architecture:** `internal/workerjob` will perform pure bounded parsing and result computation. The coordinator will validate input and recompute completion results; the Linux agent will execute the same operation inside its existing fixed-job loop. Schema 27 expands only the fixed job-type constraint and preserves existing rows.

**Tech Stack:** Go standard library `encoding/json`, SQLite migration, existing signed worker protocol, OpenAPI 3.1, Debian package tooling.

## Global Constraints

- Keep input at or below 32 KiB of valid UTF-8 and results at or below 8 KiB.
- Limit traversal to depth 32 and 8,192 values; reject duplicate decoded object keys.
- Never return source keys or scalar values; object member names count separately from string values.
- Keep the job type fixed and capability-gated; do not permit shell, files, paths, URLs or plugins.
- Preserve existing authorization, lease/retry, audit, cancellation, retention and privacy rules.
- Keep HomeOS services disabled during WSL package installation; WSL does not prove native systemd state or filesystem durability.

---

### Task 1: Pure bounded JSON summary

**Files:**
- Modify: `homeos/internal/workerjob/jobs.go`
- Modify: `homeos/internal/workerjob/jobs_test.go`

**Interfaces:**
- Add `JSONSummaryType = "text.json-summary"`, `MaxJSONDepth = 32`, and `MaxJSONValues = 8192`.
- Add `JSONSummary` with counters `objects`, `arrays`, `strings`, `numbers`, `booleans`, `nulls`, `objectKeys`, and `maxDepth`.
- Extend `Result` with optional `JSONSummary *JSONSummary`.
- Extend `ValidateInput` and `Compute`; preserve the existing word-count and CSV result shapes exactly.

- [x] Test scalar/root/container counts, empty containers, nesting depth, numeric lexemes, escaped duplicate keys, Unicode, and absence of source values in marshaled results.
- [x] Test invalid UTF-8/JSON, empty/trailing input, duplicate decoded keys, depth 33 and 8,193 values; prove exact accepted limits and unchanged word-count/CSV JSON.
- [x] Implement a token-recursive decoder using `UseNumber`, per-object duplicate-name sets, bounded counters and a single-root EOF check.
- [x] `go test ./internal/workerjob -count=1` passes.

### Task 2: Schema 27 and coordinator enforcement

**Files:**
- Modify: `homeos/internal/store/store.go`
- Modify: `homeos/internal/store/worker_jobs.go`
- Modify: `homeos/internal/store/worker_jobs_test.go`

**Interfaces:**
- Add the third type to exported store constants and to Linux compatibility mapping `data.json-summary`.
- Claim selection considers each fixed type only when the worker has its matching capability.
- Schema 27 recreates `worker_jobs` with exactly three allowed types, copies all columns, and restores `worker_jobs_claim_idx` and `worker_jobs_owner_idx`.

- [x] Add a migration fixture at schema 26 containing queued, leased, succeeded CSV-summary and terminal word-count rows; assert exact row preservation, index SQL, schema 27, JSON acceptance and arbitrary-type rejection.
- [x] Add create/claim/completion/recompute tests, wrong-result lease preservation, incompatible capability skipping, and successful stored-result revalidation.
- [x] Implement the v26-to-v27 migration and update every type dispatch/query.
- [x] Focused migration tests and the full `go test ./internal/store` suite pass.

### Task 3: Owner API and OpenAPI contract

**Files:**
- Modify: `homeos/internal/api/worker_job_protocol.go`
- Modify: `homeos/internal/api/worker_jobs_test.go`
- Modify: `homeos/api/openapi.yaml`

- [x] Add signed end-to-end JSON-summary creation, claim, valid completion and owner status tests.
- [x] Reject malformed JSON before storage and reject incorrect result counters without consuming the lease.
- [x] Require the matching capability and document all fixed types and the JSON result fields in OpenAPI; keep request bodies strict.
- [x] OpenAPI YAML parses and focused API tests pass.

### Task 4: Linux worker dispatch and documentation

**Files:**
- Modify: `homeos/internal/workeragent/client_linux.go`
- Modify: `homeos/internal/workeragent/jobs_linux.go`
- Modify: `homeos/internal/workeragent/jobs_linux_test.go`
- Modify: `homeos/docs/WORKER-AGENT.md`
- Modify: `homeos/docs/WORKERS.md`
- Modify: `homeos/docs/OPERATIONS.md`
- Modify: `homeos/docs/SECURITY.md`

- [x] Advertise `data.json-summary`, decode only the fixed operation, validate bounded input, compute locally, and submit the existing signed completion format.
- [x] Test valid summary dispatch and reject malformed/oversized/unknown-field claims; assert no source JSON strings appear in completion results.
- [x] Document limits, counts, key/value redaction, retention, selected-worker disclosure, and the untrusted compatibility-label model.

### Task 5: Release verification and status

**Files:**
- Modify: `CHECKLIST.md`
- Modify: `PLAN.md`
- Modify: `homeos/dist/RELEASE-CURRENT.md`

- [x] Run focused workerjob/store/API/agent tests, the full Go command/internal suite, `go vet`, OpenAPI parsing, and Linux ARM64 test-package compilation.
- [x] Build matched amd64/arm64 packages; validate checksums, metadata and embedded docs/units; install amd64 in Ubuntu 24.04 WSL with a clean package audit and unchanged database hash.
- [x] Record native host, cross-platform and physical worker qualification as open; do not call the worker system generally qualified.

## Self-Review

- The spec’s parser, limits, capability, result privacy, schema migration, worker dispatch, API and external gates each map to a task above.
- Root depth is explicitly 1; member names are counted only as `objectKeys`; scalar strings include JSON string values only.
- Duplicate keys are rejected after escape decoding; unknown job types remain rejected at both validation and SQLite boundaries.
