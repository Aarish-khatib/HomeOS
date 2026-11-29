# HomeOS opt-in worker capability pooling implementation plan

**Design:** `homeos/docs/superpowers/specs/2026-11-26-worker-capability-pooling-design.md`

**Goal:** Let an owner explicitly route one bounded deterministic text job to one of several selected paired workers, with server-side capability checks, single-worker leases, privacy-preserving retries, and no resource telemetry upload.

**Architecture:** Preserve the existing pinned worker-job path. Add per-job pool endpoints and a normalized candidate table. Workers keep using their current outbound signed poll; the coordinator atomically leases a pool job to its first eligible candidate and sends text only to that claimant. Only the existing five fixed in-process text operations can be pooled. Minecraft remains device-bound.

**Tech Stack:** Go, SQLite schema migration 40, existing `net/http` routes, existing Ed25519 worker proofs and lease tokens, existing bounded `internal/workerjob` handlers, OpenAPI 3.1, Linux/Windows worker agents.

**Implementation status:** Store migration, fixed-job pool creation/read/cancel, worker claim/completion integration, pause/revoke/retry behavior, owner API routes, focused regression tests, and operator documentation are implemented in the shared workspace. Focused WSL store and API test suites pass. OpenAPI and release checklist updates are intentionally left to the root agent; no physical-device qualification is claimed.

## Global constraints

- Pooling is an explicit per-job owner choice. Require a named candidate list of 2–64 workers; do not default to a pool or select every device automatically.
- Preserve the current pinned worker API and behavior for existing integrations.
- Do not add arbitrary remote execution, subprocesses, paths, URLs, binaries, plugins, file transfer, Docker access, host-helper calls, or model-controlled commands.
- Pool only the five existing deterministic text jobs. Keep Minecraft client/server operations bound to their named host.
- Revalidate same-owner ownership, worker active state, platform, server-side fixed capability mapping, owner activity, signed proof nonce, and lease token on the relevant transaction.
- Keep each job single-lease/single-claimant, allow one live lease per worker, and retain the existing two-minute lease and three-attempt ceiling.
- Send only the claimed operation and input to the claimant; never include pool candidates in a worker response.
- Do not send CPU, memory, battery, heat, foreground-app, disk, network, or GPU metrics to HomeOS or add a telemetry endpoint.
- Keep current active/retained job limits, input/result caps, retention, audit policy, disabled-by-default worker installation, and no-UI scope.

---

## Task 1: Version-40 schema and migration

**Files:**

- Modify `homeos/internal/store/store.go` (schema version, baseline worker-job schema, `worker_job_candidates`, migration from v39).
- Modify `homeos/internal/store/worker_jobs_test.go` (migration, foreign keys, retention/cascade, prior job preservation).
- Modify `homeos/internal/store/workers_test.go` if worker-state migration fixtures need update.

**Implementation details:**

1. Add `routing_mode` to `worker_jobs`, with `pinned` as the default for legacy records, and permit a nullable `worker_id` only for unassigned pool jobs. Add checks for pinned ID presence and existing state/lease/result invariants.
2. Create `worker_job_candidates(job_id, worker_id)` with unique `(job_id, worker_id)`, foreign keys, and a worker-first claim index. Keep candidate insertion and deletion inside existing store transactions.
3. Bump `schemaVersion` to 40. Make fresh baseline schemas include all new structures. In the `<40` migration, inspect `PRAGMA table_info(worker_jobs)` to distinguish a fresh current baseline from an existing v39 table.
4. For old tables, rebuild transactionally, copying all existing job fields unchanged and setting every preexisting row to `routing_mode='pinned'`. Preserve indexes and foreign keys. Leave the candidate table empty.
5. Verify rollback behavior, foreign-key integrity, current five job-type constraints, candidate cascade after terminal-record pruning, and that the 64/10,000 limits remain effective.

**Acceptance:** Migrations from the oldest supported worker-job schema and v39 preserve every row and lease field; a new database is not rebuilt incorrectly; `PRAGMA foreign_key_check` is empty; the migration record advances only on commit.

## Task 2: Store-level pool creation, inventory, and cancellation

**Files:**

- Modify `homeos/internal/store/store.go` (worker-job fields only if declared there).
- Modify `homeos/internal/store/worker_jobs.go` (pool creation/read/cancel methods, scans, expiry/retry, claim selection and compatibility validation).
- Modify `homeos/internal/store/worker_jobs_test.go` (same-owner, allowlist, caps, concurrency, lease and retry behavior).
- Modify `homeos/internal/store/workers.go` and `homeos/internal/store/workers_test.go` (pause/revoke interactions with pooled leases and queued candidates).

**Interfaces and invariants:**

- Add a pool creation method accepting the job, candidate IDs, and owner audit event. It validates 2–64 unique IDs; same owner; active state; Linux/Windows platform; and the existing exact fixed compatibility label for that job type. Reject the whole request when any named candidate is invalid. Insert job, candidates, and audit in one transaction after applying existing pruning and capacity limits.
- Add owner-scoped pool read and cancellation methods keyed by job ID. The read returns owner-visible candidate IDs and current/last assigned ID, but strips input and lease hashes. Cancellation invalidates the live token and writes its audit event transactionally.
- Extend store scans and validation so a pool job may have no assigned worker while queued, but pinned jobs and leased jobs always identify their fixed/current worker. Keep all existing records pinned after migration.
- Extend worker claim selection to consider a pool job only when the polling worker is in that job's candidate table, active, same-owner, and server-compatible. Assign the worker ID and lease in one transaction. Revalidate those rules at claim time rather than trusting declarations from job creation.
- Extend expiry so a retryable pool job clears its assignment before returning to `queued`; keep pinned assignments unchanged. Exhausted jobs fail and use one notification. Keep the one-live-lease limit and oldest-eligible ordering.
- Preserve an immutable candidate set. Paused candidates cannot claim; pausing the current claimant invalidates and requeues a retryable pool lease. Revoking the claimant requeues only when retries remain and some candidate is not revoked; otherwise fail. If revocation leaves a queued pool job with only revoked candidates, fail it and notify. Paused-only pools remain queued for resume. Pinned pause/revoke behavior stays unchanged.

**Acceptance:** Store tests prove one concurrent winner, no noncandidate claim, no cross-owner routing, incompatibility rejection at create and claim, revalidation after pause/revoke, stale-token rejection, cross-worker retry, retry count, terminal notification uniqueness, and unchanged pinned behavior.

## Task 3: Owner pool API and OpenAPI contract

**Files:**

- Modify `homeos/internal/api/server.go` (repository interface and three pool routes).
- Create `homeos/internal/api/worker_job_pool.go` (strict bounded request decoding, explicit owner response DTOs, handlers and stable error mapping).
- Modify `homeos/internal/api/worker_jobs_test.go` (owner auth, privacy, auditing, request validation and pool status/cancel).
- Modify `homeos/api/openapi.yaml` (pool create/read/cancel routes, schemas, status and error responses).

**Interfaces:**

- `POST /api/v1/workers/pool/jobs` accepts fixed `type`, bounded UTF-8 `text`, and 2–64 unique `eligibleWorkerIds`.
- `GET /api/v1/workers/pool/jobs/{jobID}` returns only the owner job summary, results, candidates, assigned/last worker, and timestamps.
- `POST /api/v1/workers/pool/jobs/{jobID}/cancel` requires an empty body and transactionally audits cancellation.

**Acceptance:** Tests cover malformed JSON, duplicate/unknown fields, invalid UTF-8, escaped JSON wire limit, zero/one/65 candidates, duplicate IDs, invalid worker IDs, wrong owner, paused/revoked/incompatible candidates, owner/viewer/operator/unauthenticated access, missing CSRF/signature, failed audit write, idempotent/terminal cancellation, and output redaction. Validate OpenAPI YAML.

## Task 4: Worker polling and completion through a pooled lease

**Files:**

- Modify `homeos/internal/api/worker_job_protocol.go` only if claim responses need explicit current-worker binding checks or improved tests.
- Modify `homeos/internal/api/worker_jobs_test.go` (two or more independently paired keys polling the same pool job).
- Modify `homeos/internal/workeragent/jobs_test.go` and `homeos/internal/workeragent/client_windows_test.go` only for regressions in the unchanged worker wire contract.
- Modify `homeos/internal/workeragent/jobs.go` only if the current client cannot accept the same bounded five-operation response; do not add a remote execution surface.

**Acceptance:** Existing agents need no candidate-list or scheduling knowledge. Simulated workers send their ordinary signed empty-body poll; only one receives the input and token; a different candidate cannot complete that lease; an expired lease can be claimed by another candidate with a fresh token; every completion is recomputed by HomeOS; no result or input is echoed to other candidates.

## Task 5: Documentation and operator contract

**Files:**

- Modify `homeos/docs/WORKERS.md` (explicit pool opt-in, candidate rules, text disclosure, retry behavior, no telemetry, limits and exclusions).
- Modify `homeos/docs/WORKER-AGENT.md` only if polling documentation changes; preserve local-only resource policy.
- Modify `homeos/docs/SECURITY.md` or `homeos/docs/OPERATIONS.md` only if the security boundary or operator workflow needs to be stated there.
- Modify `homeos/CHECKLIST.md` and `homeos/PLAN.md` only when implementation and evidence are actually complete.
- Ensure package documentation copies are generated from, or exactly match, source documents according to the current packaging verifier.

**Acceptance:** Documentation clearly says the owner selects eligible devices, exactly one worker receives an input per attempt, retries may send it to another selected device, cancellation cannot recall already-delivered input, worker labels are not permissions, local resource readings remain local, Minecraft is excluded, and no UI or real-device qualification is implied.

## Task 6: Workspace verification and qualification record

**Files:**

- No additional implementation files unless an acceptance check finds a defect.
- Update `homeos/docs/superpowers/plans/2026-11-26-worker-capability-pooling.md` with completed check results and still-open external qualification only after evidence exists.

**Checks:**

1. Focused store, API, worker-agent, and migration tests, including race-enabled multi-poller tests with separate test clients and keys.
2. Full Go test suite and `go vet ./...`.
3. OpenAPI 3.1 parse/validation.
4. Linux amd64 and arm64 builds, Windows amd64 compile, package/source parity, and disabled-by-default worker service verification.
5. Re-run existing pinned worker and Minecraft job suites to guard against accidental pool expansion.
6. Review all claim paths for same-owner candidate validation, capability allowlist, token secrecy, replay nonce transaction, lease bound, output privacy, and absence of new resource-sample/telemetry writes.

**Acceptance:** All checks complete without changing the fixed-operation boundary or existing pinned behavior. Report physical multi-device pairing/reconnect tests separately; do not claim them from `httptest` or cross-compilation.

## Safe work in this workspace without physical devices

All planned implementation code can be built here without access to a household worker: transactional SQLite schema and store logic; API handlers and signed-request tests; independent fake workers with distinct Ed25519 keys; simultaneous claim/lease/retry races; fixed-operation recomputation; owner isolation and privacy tests; migration, pruning, audit, and notification checks; Linux/Windows compile checks; OpenAPI validation; package/document parity; and static security review. These tests prove coordinator logic and protocol contracts against controlled fixtures.

The following still require external device qualification: pairing two separate real machines over the intended household network; Linux and Windows agents running concurrently against one HomeOS server; real TLS/DNS/firewall/reconnect behavior; local CPU/memory admission behavior on representative hardware; sleep/wake and clock-skew behavior; and actual operator confirmation that text may be processed by each selected device. Simulated protocol tests do not prove those environmental behaviors. No cloud account, public internet exposure, paid compute, or physical device is required to implement or unit-test the pool.

## Implementation and qualification record — 2026-11-26

The opt-in capability-pool implementation is complete for the five fixed text operations. Schema v40 preserves existing pinned jobs. Pool creation requires an explicit list of 2–64 unique, active, same-owner workers, and validates every candidate's platform and compatibility label before creating a job. Signed polling atomically assigns one candidate per attempt; the one-use lease is worker-bound, completion is recomputed by HomeOS, and retries stay within the existing three-attempt limit. Owner-scoped status/cancel, pause/revoke handling, failure notifications, migration preservation, and redaction are covered. Pooling sends no resource telemetry and never accepts Minecraft jobs.

Focused store/API and race-enabled tests passed, including concurrent candidate claims, wrong-worker completion refusal, retry reassignment, pause/revoke behavior, and exhausted-attempt notification. The complete serial Go suite passed in Ubuntu 24.04 WSL; `go vet -p 1 ./...` passed. The API suite was rerun after the OpenAPI edits and passed; Redocly validates all 131 operations. Matched `.194` amd64/arm64 Debian qualification packages pass checksum, architecture, and shipped-document/systemd verification. Packages are unsigned and uninstalled. Real multiple-device pairing, sleep/wake, transport/TLS behavior on the intended LAN, operator review of text disclosure, and target hardware remain open.
