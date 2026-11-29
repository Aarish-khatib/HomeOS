# Bounded Markdown heading-summary worker Implementation Plan

> **For agentic workers:** UI/UX is user-owned. Preserve the fixed in-memory worker boundary and never return source Markdown content.

**Goal:** Add a portable `text.markdown-heading-summary` operation that returns only ATX heading-level counts from bounded owner-supplied text.

**Architecture:** Implement one strict deterministic parser in `internal/workerjob`; carry its typed result through the existing job schema, coordinator recomputation, and Linux/Windows agents. Migrate only the worker-job type constraint while preserving existing history.

**Tech Stack:** Go, SQLite, `net/http`, existing Linux/Windows worker agents, OpenAPI 3.1.

## Global Constraints

- Input is valid UTF-8, at most 32 KiB and 4,096 logical lines.
- Parse only top-level ATX headings outside bounded backtick/tilde fenced blocks.
- Return only line and level counts; never return Markdown text, heading names, paths or hashes.
- The coordinator recomputes and compares the exact typed result.
- Worker operation remains in memory with no file, process, network, model or database access.
- Preserve all existing worker job IDs, states, indexes, limits, retries and result JSON shapes.
- UI/UX is out of scope.

## File map

- Modify `internal/workerjob/jobs.go` and `jobs_test.go`: parser, limits, exact result shape and edge tests.
- Modify `internal/store/store.go`: schema 34 type constraint migration and fresh schema.
- Modify `internal/store/worker_jobs.go` and `worker_jobs_test.go`: fixed type/capability dispatch, coordinator recomputation, migration fixture.
- Modify `internal/workeragent/jobs_test.go`, `client_linux_test.go`, and `client_windows_test.go`: both agents advertise, claim and complete the new type.
- Modify `api/openapi.yaml`: owner create request, worker claim type and result schemas.
- Modify `docs/WORKERS.md`, `docs/WORKER-AGENT.md`, `docs/OPERATIONS.md`, root `CHECKLIST.md`, and root `PLAN.md`.
- Update `dist/RELEASE-CURRENT.md` after packages build and qualify.

## Tasks

### Task 1: Implement the bounded parser

**Files:** `internal/workerjob/jobs.go`, `internal/workerjob/jobs_test.go`

- [x] Add operation constant, 4,096-line bound, `MarkdownSummary` fields, and a `Result.MarkdownSummary` pointer.
- [x] Implement line splitting with the documented LF, CRLF, trailing-LF and unterminated-line behavior.
- [x] Implement fence-state tracking for valid backtick/tilde openers and matching closers; ignore all fenced content through an unclosed fence.
- [x] Count only 0–3-space top-level ATX headings with 1–6 hashes and end/space/tab boundary; preserve no source text.
- [x] Wire the type into `ValidateInput`, `Compute`, exact result marshal/unmarshal, and `validResultFieldSet` without changing legacy output.
- [x] Test empty input, heading levels, malformed boundaries, indentation, fenced code, unclosed fence, 32 KiB and line boundaries, exact fields, and no text leakage.
- [x] Run `go test ./internal/workerjob -run 'Markdown' -count=1` and confirm pass as part of focused/full suite.

### Task 2: Extend schema and coordinator validation

**Files:** `internal/store/store.go`, `internal/store/worker_jobs.go`, `internal/store/worker_jobs_test.go`

- [x] Add `text.markdown-heading-summary` to the fresh `worker_jobs.job_type` constraint and add migration 34 that rebuilds only that table while copying every column/state and restoring both indexes.
- [x] Add `WorkerJobMarkdownHeadingSummaryType`, require `data.markdown-heading-summary`, include the type in capability recognition and claim selection, and retain the existing Linux/Windows platform boundary.
- [x] Use `workerjob.ValidateInput` and `workerjob.Compute` as the sole coordinator validator/recomputer; reject wrong or incomplete typed summaries.
- [x] Test create/claim/complete/recompute and wrong-summary rejection; legacy worker rows and indexes survive migration through schema 34.
- [x] Run `go test ./internal/store -run 'Markdown|WorkerJobSchema' -count=1` and confirm pass as part of focused/full suite.

### Task 3: Advertise from Linux and Windows agents

**Files:** `internal/workeragent/client.go`, `internal/workeragent/client_linux_test.go`, `internal/workeragent/client_windows_test.go`, `internal/workeragent/jobs_test.go`

- [x] Add the fixed `data.markdown-heading-summary` compatibility label to Linux and Windows enrollment payloads.
- [x] Test the Linux agent claims the fixed operation, computes the shared typed result and submits it without echoing source text; coordinator tests reject mismatching results.
- [x] Keep the operation in the shared pure-compute package with no subprocess/filesystem/network dependency.
- [x] Run the full workeragent suite in Ubuntu 24.04 WSL and as a Windows amd64 test binary on Windows; both pass.

### Task 4: Publish the protocol and limits

**Files:** `api/openapi.yaml`, `docs/WORKERS.md`, `docs/WORKER-AGENT.md`, `docs/OPERATIONS.md`

- [x] Add the operation enum, `WorkerMarkdownHeadingSummaryResult` exact object, and compatibility label to OpenAPI worker owner/create/claim/completion schemas.
- [x] Document accepted ATX/fence syntax, omitted Markdown forms, UTF-8/byte/line bounds, in-memory processing, coordinator recomputation, and non-recallability after delivery.
- [x] Parse OpenAPI 3.1 YAML and confirm the new result schema is present; existing result schemas remain in the union.

### Task 5: Full verification and package record

**Files:** root `CHECKLIST.md`, root `PLAN.md`, `dist/RELEASE-CURRENT.md`.

- [x] Run the full Go suite and `go vet -p 1 ./...` on Ubuntu 24.04 WSL; run the Windows amd64 worker-agent suite on Windows.
- [x] Build and checksum amd64/arm64 Debian packages; verify package metadata and embedded docs; verify extracted unit files.
- [x] Install the amd64 package in WSL; verify clean `dpkg --audit`, unchanged DB hash, and disabled/inactive HomeOS units.
- [x] Record the implemented fixed operation while leaving physical worker qualification and UI/UX open.
