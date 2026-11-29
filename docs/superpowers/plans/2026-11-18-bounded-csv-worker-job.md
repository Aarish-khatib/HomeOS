# Bounded CSV worker job Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a deterministic, bounded CSV-summary operation to the signed HomeOS worker protocol without permitting arbitrary tasks or filesystem access.

**Architecture:** A pure `internal/workerjob` package validates and computes both fixed text operations. The coordinator uses it for creation and exact completion verification; the Linux agent uses the same contracts to execute claims. Schema 26 expands the fixed job type constraint without changing existing data.

**Tech Stack:** Go standard library (`encoding/csv`, `unicode/utf8`), SQLite migrations, existing signed worker API, OpenAPI 3.1.

## Global Constraints

- CSV input remains UTF-8 text and is capped at 32 KiB.
- Limit CSV input to 64 columns, 1,000 data rows and 4,096 bytes per field; serialized results are capped at 8 KiB.
- Keep job types fixed to `text.word-count` and `text.csv-summary`; never add shell, script, path, file, or URL execution.
- Capability labels are compatibility hints only and never grant permissions.
- Preserve existing leases, retries, cancellation, audit and result retention.
- Keep HomeOS services and timers disabled during package qualification.

---

### Task 1: Define deterministic fixed worker job computations

**Files:**
- Create: `homeos/internal/workerjob/jobs.go`
- Create: `homeos/internal/workerjob/jobs_test.go`

**Interfaces:**
- `Compute(jobType, text string) (Result, error)` returns the exact expected output for a supported operation.
- `Result` contains the existing words/runes/bytes counters and optional `CSVSummary` containing row count and ordered `{index, nonEmpty}` column counts. Do not echo CSV headers or cell values.
- `ValidateInput(jobType, text string) error` checks bounds and rejects unknown job types.

- [x] Add cases for empty input, quoted commas/newlines, Unicode headers/values, blank data lines, whitespace-only values, duplicate/empty/padded/oversize headers, invalid UTF-8, malformed quotes, ragged rows, 64/65 columns, 1,000/1,001 data rows, 4,096/4,097-byte fields and 32-KiB input; verify no header or cell value is returned.
- [x] Implement header validation and a bounded `encoding/csv.Reader` loop that rejects unsupported operations and records only ordered summary counts.
- [x] Ensure the word-count result and existing zero-input behavior retain their exact JSON shape.

### Task 2: Expand store constraints without losing jobs

**Files:**
- Modify: `homeos/internal/store/store.go`
- Modify: `homeos/internal/store/worker_jobs.go`
- Modify: `homeos/internal/store/worker_jobs_test.go`

**Interfaces:**
- Bump schema to 26 and rebuild `worker_jobs` with its job type constrained to the two fixed operation strings.
- Add `workerSupportsJobType(Worker, string) bool`; require Linux plus `cpu.word-count` or `data.csv-summary` for the matching operation.
- Use `workerjob.Compute` to validate input on creation/completion and stored successful results.

- [x] Verify schema-25 migration preserves every job column across queued, leased, succeeded, failed and cancelled rows and recreates both indexes.
- [x] Add tests for CSV/word-count capability gating, incompatible claim skipping, and existing word-count history.
- [x] Implement migration and typed result checks using the pure workerjob package.

### Task 3: Extend owner and worker API contracts

**Files:**
- Modify: `homeos/internal/api/worker_job_protocol.go`
- Modify: `homeos/internal/api/worker_jobs_test.go`
- Modify: `homeos/api/openapi.yaml`

**Interfaces:**
- Keep `POST /api/v1/workers/{workerID}/jobs` as a strict `{type,text}` request.
- For `text.csv-summary`, require `data.csv-summary`; for word count, require `cpu.word-count`.
- Return the existing word-count shape and a documented CSV summary shape through the same bounded result field.

- [x] Add signed end-to-end tests for CSV creation, claim, exact completion and owner result; existing cancellation paths remain covered by the worker-job API/store suite, and store tests verify type-specific capability skipping.
- [x] Prove bad CSV is rejected before job creation and a wrong worker result leaves the lease unchanged.
- [x] Update OpenAPI schemas/descriptions for both supported job types and strict result variants; parse YAML and validate the API contract.

### Task 4: Implement Linux agent dispatch

**Files:**
- Modify: `homeos/internal/workeragent/client_linux.go`
- Modify: `homeos/internal/workeragent/jobs_linux.go`
- Modify: `homeos/internal/workeragent/jobs_linux_test.go`
- Modify: `homeos/docs/WORKER-AGENT.md`
- Modify: `homeos/docs/WORKERS.md`
- Modify: `homeos/docs/SECURITY.md`

**Interfaces:**
- Advertise both fixed compatibility labels.
- Decode only the supported claim types, validate each with `workerjob.ValidateInput`, and compute results through `workerjob.Compute`.
- Continue signing every claim/completion request and never access external resources while processing a job.

- [x] Add tests for both job types and strict rejection of an unsupported operation, unknown JSON fields, invalid CSV and out-of-bounds claims.
- [x] Document the new summary, exact limits and retained-input privacy boundary.

### Task 5: Verify and record release evidence

**Files:**
- Modify: `CHECKLIST.md`
- Modify: `PLAN.md`
- Modify: `homeos/dist/RELEASE-CURRENT.md`

- [x] Run focused `workerjob`, worker-agent, store, API and live-restore tests, the full Go suite, `go vet -p 1 ./...`, OpenAPI parsing and amd64/arm64 package builds.
- [x] Build matching amd64/arm64 packages, validate checksums/metadata/embedded docs/units, and upgrade in Ubuntu 22.04/24.04 WSL with HomeOS services disabled.
- [x] Record unchanged existing database hashes and keep physical device/cross-platform/native Ubuntu qualification as external gates.
