# Bounded Log Summary Worker Job Implementation Plan

> **For agentic workers:** Execute the approved design in `homeos/docs/superpowers/specs/2026-11-18-bounded-log-summary-design.md` task by task. Each implementation step ends with a focused verification before continuing.

**Goal:** Add the approved local-only `text.log-summary` worker operation and preserve all existing worker-job wire contracts and schema-27 history.

**Architecture:** Extend the fixed in-process workerjob parser and its typed result, reuse existing owner-selected signed leases and coordinator-side recomputation, and add a preserving schema-28 migration. A log result is a distinct exact `logSummary`-only object; existing word, CSV, and JSON result shapes remain byte-for-byte compatible.

**Tech Stack:** Go standard library, SQLite through `modernc.org/sqlite`, Linux worker agent, OpenAPI 3.1 YAML, Debian amd64/arm64 packaging.

## Global Constraints

- Accept only explicitly submitted valid UTF-8 text with a maximum of 32 KiB and 4,096 logical lines.
- Keep the worker local-only: no filesystem, log-file, host-identity, command, or network access while computing a summary.
- Recognize only exact `[TRACE]`, `[DEBUG]`, `[INFO]`, `[WARN]`, `[ERROR]`, and `[FATAL]` prefixes followed by end-of-line, ASCII space, or tab.
- The `logSummary` fields are exactly `lines`, `blankLines`, `unclassifiedLines`, `trace`, `debug`, `info`, `warn`, `error`, and `fatal`; category counts sum to `lines`.
- Preserve the result JSON shapes for `text.word-count`, `text.csv-summary`, and `text.json-summary`.
- Schema 28 adds only `text.log-summary`; schema-27 rows, all columns, and both worker-job indexes survive migration.
- The required Linux worker compatibility label is `data.log-summary`; labels do not grant permissions.
- Tests use in-memory or disposable fixture state. Physical worker and native-host qualification remain external gates.
- This workspace has no Git repository, so changes are recorded in the plan, checklist, and release notes rather than commits.

---

### Task 1: Implement bounded log parsing and exact result encoding

**Files:**
- Modify: `homeos/internal/workerjob/jobs.go`
- Modify: `homeos/internal/workerjob/jobs_test.go`

**Interfaces:**
- Add `LogSummaryType = "text.log-summary"` and `MaxLogSummaryLines = 4096`.
- Add `LogSummary` with the nine integer JSON fields from the approved spec and `Result.LogSummary *LogSummary`.
- Extend `ValidateInput` and `Compute` without changing existing operation outputs.
- Make result decoding retain the wire field set so `EqualResults` rejects omitted or extra fields for each operation; JSON encoding for a valid log result emits only `{"logSummary":{...}}`.

- [x] Write table-driven tests for empty text, empty lines, LF, CRLF, final newline, unterminated final line, bare CR, ASCII space/tab-only blank lines, indentation, every severity token, case mismatch, token-boundary mismatch, unknown prefixes, and Unicode content.
- [x] Test exactly 4,096 lines succeeds; 4,097 lines, over-32-KiB input, invalid UTF-8, and malformed result JSON fail.
- [x] Assert every valid line contributes to exactly one count, severity plus blank plus unclassified counts equal `lines`, serialized log results contain exactly the nine fields, no common text counters, and no source marker strings.
- [x] Assert word-count, CSV-summary, and JSON-summary result JSON remains unchanged.
- [x] Run `go test ./internal/workerjob -count=1` and require all focused tests to pass.

### Task 2: Extend store validation, capability scheduling, and schema 28

**Files:**
- Modify: `homeos/internal/store/store.go`
- Modify: `homeos/internal/store/worker_jobs.go`
- Modify: `homeos/internal/store/worker_jobs_test.go`

**Interfaces:**
- Add `WorkerJobLogSummaryType` and use `workerjob.ValidateInput`/`Compute` for creation, stored-row validation, and result verification.
- Require `data.log-summary` on an active Linux worker before creating or claiming this job.
- Add migration `schema 27 -> 28` by rebuilding `worker_jobs`, preserving all columns and rows, and recreating `worker_jobs_claim_idx` and `worker_jobs_owner_idx` with their current definitions.

- [x] Add store tests for valid job creation, malformed/oversized input rejection, incompatible capability rejection, selection of a compatible queued job, and wrong summary rejection without consuming the lease.
- [x] Build a schema-27 migration fixture with queued, leased, succeeded, failed, and cancelled jobs across word-count, CSV-summary, and JSON-summary; reopen it and compare every row and both index definitions.
- [x] Verify schema 28 accepts `text.log-summary` and rejects arbitrary job types.
- [x] Run `go test ./internal/store -count=1`.

### Task 3: Add API and Linux-agent end-to-end coverage

**Files:**
- Modify: `homeos/internal/api/worker_job_protocol.go`
- Modify: `homeos/internal/api/worker_jobs_test.go`
- Modify: `homeos/internal/workeragent/client_linux.go`
- Modify: `homeos/internal/workeragent/jobs_linux.go`
- Modify: `homeos/internal/workeragent/client_linux_test.go`
- Modify: `homeos/internal/workeragent/jobs_linux_test.go`

**Interfaces:**
- Preserve the existing owner-only `{type,text}` create body, signed claim/completion transport, one-use lease, cancellation, audit, retention, and coordinator result recomputation.
- Advertise `data.log-summary` from the opt-in Linux worker and compute only the new fixed result after strict claim decoding.
- Require exact result fields at the completion boundary; a wrong or extra-field result must leave the lease available for a valid retry.

- [x] Add signed API and store coverage for owner-created jobs, capability mismatch rejection/claim skipping, and compatible active Linux-worker selection.
- [x] Complete the job with a wrong count and with an extra `words` field; assert both are rejected without consuming the lease, then complete with the exact summary and assert status returns no input text or severity suffixes.
- [x] Test worker pairing advertises the new compatibility label and the worker agent computes/sends the exact result while rejecting malformed claims.
- [x] Run focused API, worker-agent, and store test packages.

### Task 4: Update OpenAPI and operator documentation

**Files:**
- Modify: `homeos/api/openapi.yaml`
- Modify: `homeos/docs/WORKERS.md`
- Modify: `homeos/docs/WORKER-AGENT.md`
- Modify: `homeos/docs/OPERATIONS.md`
- Modify: `PLAN.md` and `CHECKLIST.md`

- [x] Add the fourth fixed operation and its exact log-summary result schema to the create, claim, completion, and owner-status OpenAPI contracts.
- [x] Document that the owner explicitly supplies text, HomeOS never reads host log files, output consists only of counts, and severity prefixes are informational rather than security evidence.
- [x] Document that cancellation, worker pause, or revocation cannot recall text already delivered to a worker.
- [x] Parse OpenAPI 3.1 (81 paths) and inspect docs; they explicitly reject filesystem log discovery and trusted severity interpretation.

### Task 5: Verify and release the worker operation

**Files:**
- Modify: `homeos/dist/RELEASE-CURRENT.md`
- Modify: `PLAN.md` and `CHECKLIST.md`

- [x] Run the full Go command/internal suite and `go vet -p 1 ./cmd/... ./internal/...` in Ubuntu 24.04 WSL.
- [x] Cross-compile the ARM64 workerjob, store, workeragent, API tests and build matched amd64/arm64 Debian `.124` packages.
- [x] Verify package checksums, Debian version/architecture metadata, embedded docs, OpenAPI parsing, and packaged systemd units.
- [x] Upgrade the amd64 package in Ubuntu 24.04 WSL; `dpkg --audit` is clean, the existing database hash remains unchanged, and all HomeOS services/timer remain inactive and disabled. No live backup restore was run and no service was enabled.
- [x] Record physical worker, native Ubuntu, cross-platform worker, resource-use, and target-hardware qualification as open release gates.

## Self-Review

- Parser tests cover all line splitting, blank handling, prefix casing/boundaries, Unicode, and input limits in the approved contract.
- Result encoding and exact field validation cover the nonstandard `logSummary`-only result while preserving the three older result envelopes.
- Store migration and test preserve schema-27 job states, columns, and indexes while rejecting unrecognized job types.
- API and agent tests cover capability scheduling, strict claims, coordinator recomputation, lease preservation after wrong results, and source-text privacy.
- OpenAPI and docs explicitly state the operation does not read local logs and does not treat severity text as trust evidence.
- Release checks distinguish WSL package evidence from native and physical-worker qualification.

## Release evidence

Matched HomeOS `0.1.124` amd64/arm64 packages include this operation. Their checksum sidecars and Debian architecture/version metadata validate; packaged OpenAPI, OPERATIONS, WORKERS, and WORKER-AGENT files match their sources; all packaged systemd units pass verification. The full Go command/internal suite, `go vet -p 1 ./cmd/... ./internal/...`, ARM64 test-binary compilation for workerjob/store/workeragent/API, and OpenAPI 3.1 parsing pass. Ubuntu 24.04 WSL upgraded `.123` to `.124` with clean `dpkg --audit`, unchanged database SHA-256 `c5af0063cc923cc19710e2c71941c4dffe4a3ab0916f9d09789dee8d85941ea8`, and all HomeOS units inactive/disabled. Native Ubuntu and physical worker qualification remain open.
