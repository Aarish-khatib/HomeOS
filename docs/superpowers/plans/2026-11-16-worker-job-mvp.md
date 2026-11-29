# HomeOS fixed worker job MVP implementation plan

> **For agentic workers:** This plan is implemented and qualified for `.70`; native Ubuntu and physical-device worker tests remain open.

**Goal:** Ship one safe end-to-end worker job: owner-submitted UTF-8 word count on a selected enrolled Linux worker.

**Architecture:** A dedicated SQLite table stores owner-scoped jobs and short leases. Owner routes require owner authorization, device signatures, and transactional audit. Worker claim/completion routes reuse Ed25519 request proofs and heartbeat replay protection. The agent implements exactly one pure-Go operation and never invokes a subprocess.

**Tech Stack:** Go standard library, SQLite through the existing HomeOS store, Go `net/http`, Ed25519, existing OpenAPI 3.1 schema, Debian/systemd packaging.

## Global constraints

- Text input is valid UTF-8 and at most 32 KiB; result JSON is at most 1 KiB.
- Only `text.word-count` is executable. No shell, paths, URLs, binaries, plugins, subprocesses, file transfer, Docker, or helper calls.
- Claims last two minutes, are pinned to one worker, use one-use random tokens stored as hashes, and allow at most three attempts.
- Owner job limits are 64 active jobs; global retained job limit is 10,000; terminal jobs older than 30 days may be pruned.
- Poll every 15 seconds and heartbeat every 60 seconds; no new service is enabled by installation.
- New storage uses schema migration 15; only the selected worker receives the input, via its existing HTTPS connection.

---

### Task 1: Durable worker-job records and leases

**Files:**
- Modify: `internal/store/store.go` (schema version and migration 15 table/index)
- Create: `internal/store/worker_jobs.go` (record type, validation, create/read/cancel/claim/complete/expire/prune methods)
- Create: `internal/store/worker_jobs_test.go` (migration, ownership, state, concurrency, lease, retention tests)
- Modify: `internal/store/workers.go` (worker-active checks exposed internally to job transactions as needed)

**Interfaces:**
- `CreateWorkerJob(ctx, WorkerJob, AuditEvent) (WorkerJob, error)` persists only a valid owner job and audit row atomically.
- `ClaimWorkerJob(ctx, workerID, now, leaseTokenHash) (WorkerJob, bool, error)` expires/retries old leases and atomically selects at most one eligible job for that worker.
- `CompleteWorkerJob(ctx, workerID, jobID, leaseTokenHash, result, event) error` requires current active worker, live matching lease, and inserts result plus audit atomically.
- `CancelWorkerJob(ctx, owner, workerID, jobID, event) error` changes queued/leased jobs to canceled only for the owning household.

- [x] Add constraints for job IDs, type, UTF-8 input bytes, states, attempt range, token digest, canonical timestamps, and bounded result fields.
- [x] Add worker and owner indexes; ensure a worker can hold at most one live lease.
- [x] Add transaction helpers that reuse `hasActiveWorkerOwner` and verify worker state and owner disablement at every worker mutation; consume proof nonces in the same transaction as claim/completion.
- [x] Add race tests with concurrent claimers and concurrent duplicate completions; require exactly one winner.
- [x] Test expiry, two retries, terminal failure, owner isolation, cancellation and active/paused/revoked checks.
- [x] Run `go test ./internal/store -count=1` and `go vet ./internal/store`.

### Task 2: Owner job API

**Files:**
- Create: `internal/api/worker_jobs.go` (owner handlers and bounded request/response structs)
- Modify: `internal/api/server.go` (routes and repository interface)
- Modify: `internal/api/server_test.go` or create `internal/api/worker_jobs_test.go` (auth, audit, privacy, limits)
- Modify: `api/openapi.yaml` (owner job routes and schemas)

**Interfaces:**
- `POST /api/v1/workers/{workerID}/jobs` accepts `{ "type": "text.word-count", "text": "..." }`, requires owner role and signed device mutation, and returns `202` plus a job ID/state.
- `GET /api/v1/workers/{workerID}/jobs/{jobID}` returns state, timestamps, attempt count, and result; it never returns input or lease token.
- `POST /api/v1/workers/{workerID}/jobs/{jobID}/cancel` requires owner role and device signature, returns the terminal state, and is audited transactionally.

- [x] Revalidate owner, enrolled device, worker ownership/state, escaped JSON wire size (bounded at 200 KiB), exact fixed type, non-empty job ID, and decoded UTF-8 input size (32 KiB) before database write.
- [x] Cap active owner jobs at 64 and fail closed if the audit cannot commit.
- [x] Map absent/wrong-owner worker/job to a generic not-found response; do not disclose lease secrets or job input. On owner status reads, reconcile expired leases for that selected worker and return the resulting queued/failed state.
- [x] Add API tests for unauthenticated/viewer/wrong-owner access, malformed/oversized input, audit failure, cancel races, and output privacy.
- [x] Add OpenAPI request/response/status/error contracts and validate the YAML.
- [x] Run focused API/store tests and `go vet`.

### Task 3: Authenticated worker claim and completion API

**Files:**
- Modify: `internal/api/workers.go` or create `internal/api/worker_job_protocol.go` (proof verification and protocol handlers)
- Modify: `internal/api/server.go` (worker routes and interfaces)
- Modify: `internal/api/server_test.go` or `internal/api/worker_jobs_test.go` (signatures, nonce replay, lease attacks)
- Modify: `api/openapi.yaml` (worker routes)

**Interfaces:**
- `POST /api/v1/worker/{workerID}/jobs/claim` requires a signed worker proof and empty JSON object; returns `204` if no job or a bounded job plus a one-use lease token.
- `POST /api/v1/worker/{workerID}/jobs/{jobID}/complete` requires a signed worker proof and `{ "leaseToken": "...", "result": { "words": n, "runes": n, "bytes": n } }`.

- [x] Reuse the heartbeat request signature, timestamp, request ID, body digest, and nonce replay checks; never accept owner session credentials as worker proof.
- [x] Generate a 32-byte lease token from system crypto randomness, return it once, and store only SHA-256.
- [x] Claim atomically only for active workers with active owners and enforce one lease per worker.
- [x] Validate complete requests against worker/job/expiry/token and exact bounded result schema; reject duplicate/stale completion.
- [x] Ensure every response is bounded (up to 200 KiB for claim text) and does not reveal unknown-job vs other-worker state.
- [x] Add tests for bad signature, replay, expired lease, stale token, wrong worker, pause/revoke/disable, duplicate completion, and audit-write failure.
- [x] Validate API schema and run focused tests.

### Task 4: Deterministic worker execution

**Files:**
- Create: `internal/workeragent/jobs_linux.go` (poll, decode, validate, execute, complete loop)
- Modify: `internal/workeragent/client_linux.go` (15-second job polling alongside 60-second heartbeat)
- Create or modify: `internal/workeragent/jobs_linux_test.go` (fake coordinator and fixed operation tests)
- Modify: `cmd/homeos-worker/main.go` only if a separate `run` orchestration change is needed

**Interfaces:**
- `countWords(text string) (result, error)` uses Go UTF-8 validation, `utf8.RuneCountInString`, byte length, and `strings.Fields`.
- `pollOnce(ctx, config, key, client, now)` sends one signed claim, validates one claimed operation, runs only `text.word-count`, and sends one signed completion.

- [x] Decode strict JSON, reject unknown fields, oversized bodies, invalid UTF-8, invalid lease token, unsupported operation, and expired claims before work.
- [x] Use only in-process bounded string operations; do not import process, filesystem, Docker, or network execution packages for job handlers.
- [x] Poll immediately after a successful completion and every 15 seconds otherwise; keep the existing immediate/60-second heartbeat behavior.
- [x] On transient errors, log only a stable error category and retry on the next interval; never log payload, token, or full URL.
- [x] Test empty text, whitespace, punctuation, multilingual text, 32 KiB boundary, unsupported types, malformed replies, timeout, TLS policy, and request signatures.
- [x] Run focused workeragent tests.

### Task 5: Release and operator handoff

**Files:**
- Modify: `docs/WORKERS.md` and `docs/WORKER-AGENT.md` (owner flow, job lifecycle, data/privacy limits)
- Modify: `docs/SECURITY.md` and `docs/OPERATIONS.md` (worker permissions, local DB retention, disabled unit)
- Modify: `research/worker-device-architecture.md`, root `PLAN.md`, and `CHECKLIST.md` (implemented and remaining work)
- Modify: `api/openapi.yaml` (final protocol docs)

- [x] State plainly that text is stored locally by HomeOS and sent to the selected worker, and that already delivered text cannot be recalled by later pause/revoke/cancel.
- [x] Build and checksum `.70` Debian packages for amd64 and arm64; confirm `homeos-worker` remains disabled by default.
- [x] Install on Ubuntu 24.04 WSL, verify schema migration, systemd units, OpenAPI parsing, package ownership/modes, and packaged documentation.
- [x] Run full Go tests, `go vet ./...`, Linux amd64/arm64 command builds, and integration tests through a fake worker coordinator.
- [x] Record real-device pairing and native Ubuntu qualification as remaining release gates.
