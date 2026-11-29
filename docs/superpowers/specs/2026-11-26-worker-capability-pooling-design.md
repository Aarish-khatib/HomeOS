# HomeOS opt-in capability-based worker pooling design

## Status

Implemented in the shared workspace and locally qualified with focused WSL store/API tests. OpenAPI and release checklist integration remain with the root agent; physical-device qualification has not been performed.

## Goal

Let an owner explicitly submit one existing bounded text job to a selected pool of that owner's paired workers. Any active, compatible member may claim the job through its existing signed outbound poll. HomeOS assigns the job atomically to the first eligible poller, and only that worker receives the input and one-use lease. This is a convenience and availability feature for fixed deterministic work; it is not general remote execution or transparent hardware pooling.

## Current behavior and compatibility

Today `POST /api/v1/workers/{workerID}/jobs` pins each fixed text job to one selected worker. The coordinator authenticates every poll with the worker's Ed25519 proof, admits one lease per worker, allows at most three attempts, and independently recomputes each bounded result. Existing worker labels are compatibility labels only. Linux and Windows agents advertise the five supported labels and locally apply CPU/memory admission; they do not send those readings to HomeOS.

Keep the existing pinned endpoint, its request and response contract, retry behavior, and existing Minecraft job routes. Add separate pool endpoints, so an owner must deliberately choose pool placement and name the eligible workers for each job. Do not silently change existing jobs or default new jobs to pooling. Only the five pure, deterministic text operations are poolable: `text.word-count`, `text.csv-summary`, `text.json-summary`, `text.log-summary`, and `text.markdown-heading-summary`. Minecraft client and server jobs remain bound to their named device because they access device-local files or perform side effects.

## Owner API contract

Add the following routes:

- `POST /api/v1/workers/pool/jobs` accepts `{ "type": <fixed-job-type>, "text": <bounded-UTF-8>, "eligibleWorkerIds": [<worker-id>, ...] }`. Require 2 through 64 unique IDs. Every named worker must belong to the authenticated owner, be active at creation, run a currently supported worker platform, and advertise the server-allowlisted compatibility label for the requested fixed job type. Reject the entire request if any candidate fails validation; do not silently shrink the named pool.
- `GET /api/v1/workers/pool/jobs/{jobID}` returns the owner-scoped job summary, original eligible worker IDs, current/last assigned worker ID if any, attempt, state, expiry, result, and timestamps. It never returns input text, lease material, public keys, or worker resource readings.
- `POST /api/v1/workers/pool/jobs/{jobID}/cancel` accepts an empty body, cancels a queued or leased pool job, invalidates its current lease, and is audited transactionally.

All owner routes use the existing owner-role check, enrolled-device signature and CSRF protection. Create/cancel audit rows commit with their state changes. Status access uses the existing signed owner read path and its audit behavior. A wrong owner or missing job gets the same not-found response.

Worker routes and payloads do not change. A worker polls `POST /api/v1/worker/{workerID}/jobs/claim` over its outbound HTTPS connection. Claim selection includes pinned jobs for that worker plus pool jobs whose immutable candidate relation includes that worker. The coordinator rechecks owner activity, worker state, candidate membership, platform, and fixed capability compatibility in the claim transaction. The first eligible candidate poller that commits wins. The job is assigned to that worker in the same transaction, with the existing random one-use lease token hash and two-minute expiry. The worker receives only the job ID, fixed operation, text, attempt, lease token, and expiry. The assigned worker must submit completion using its existing signed request and current token; HomeOS recomputes the exact expected result before accepting it.

## Placement, retries, and worker-state changes

- Pooling is per job and opt-in. The owner names the full eligible set; there is no implicit “all devices” pool, global switch, or automatic use of an unselected worker.
- A pool job's input remains local to HomeOS until a candidate claims it. Only the successful claimant receives the text. If an expired lease is retried on another candidate, that candidate receives the same input. Cancellation, pause, or revocation cannot recall text already delivered.
- The job remains single-lease and single-winner. SQLite transaction serialization plus a conditional `queued` to `leased` update prevents two workers from receiving the same live lease. Existing per-worker one-live-lease checks still apply.
- Preserve the three-total-attempt limit. Expired pool leases with attempts remaining return to `queued` and clear the assigned worker ID so another candidate can claim. An exhausted lease becomes `failed` and uses the existing failure notification path. Pinned retries remain pinned.
- A paused pool candidate cannot claim or complete. If it owns an active pool lease when paused, invalidate that lease and requeue the job if attempts remain; another active candidate may claim it. If every remaining candidate is paused, the job remains queued and can resume when one candidate is resumed. A pinned job retains existing pause behavior.
- A revoked candidate can never claim or complete. If the revoked candidate owns a pool lease, invalidate it and requeue only when attempts remain and at least one non-revoked candidate remains; otherwise fail the job. When revocation removes the last non-revoked candidate from a queued pool job, fail it and create the existing bounded failure notification. Other active candidates keep the job eligible. Revocation of a worker still cancels that worker's pinned jobs as it does today.
- Keep the originally authorized candidate list for the job's history. Current active/revoked status is checked from worker inventory at claim time; candidate IDs are visible only through the owner's pool-job endpoints.
- Keep retention and limits unchanged: at most 64 active jobs per owner, 10,000 retained worker-job rows globally, terminal records older than 30 days eligible for pruning, 32 KiB maximum UTF-8 input, and the existing result limit. Candidate rows cascade when their job is pruned or removed.
- Scheduling is pull-based. A worker that polls sooner may receive more jobs, but each can hold at most one live lease and the coordinator selects the oldest eligible job for each poll. Do not upload CPU, memory, battery, temperature, foreground-app, disk, network, or GPU readings. Do not add a utilization or fairness telemetry channel. Continue to use worker-local admission policy only.

## Persistence and migration

Bump the SQLite schema from 39 to 40. Extend `worker_jobs` with `routing_mode` (`pinned` or `pool`) and make `worker_id` nullable only for an unassigned pool job. For pinned rows, `worker_id` remains the required fixed worker. For pool rows, it is null while queued before first assignment or after a retry; during a lease and after terminal completion it is the assigned/last worker. Add database checks for allowed routing modes, the existing fixed job-type allowlist, worker-job state/lease/result consistency, and the rule that pinned jobs always have a worker ID.

Add `worker_job_candidates(job_id, worker_id)` with a composite primary key, foreign keys to the job and paired worker, and an index beginning with `(worker_id, job_id)` for claims. Candidate creation occurs in the same transaction as the pool job and owner audit. The store additionally verifies every candidate has the same owner as the job, is active, and supports its fixed job type. There is no candidate-edit endpoint.

For databases older than 40, rebuild `worker_jobs` inside the existing migration transaction to remove the old `worker_id NOT NULL` restriction and add `routing_mode`; copy every existing column verbatim and set all existing rows to `pinned`. Preserve job IDs, inputs, states, attempts, lease hashes/expiries, results, owners, timestamps, indexes, and foreign-key relationships. Create the candidate table empty. Inspect the actual table columns before rebuilding so a fresh database whose baseline schema already has the version-40 columns is not rebuilt a second time. Run `PRAGMA foreign_key_check` in migration tests and verify a failed migration leaves the old database usable and its migration version unchanged.

## Security and privacy invariants

1. A pool job can be created only by its owning household owner using the existing enrolled-device signed mutation path; all candidate IDs are same-owner and explicitly supplied.
2. Worker-declared capabilities are never permissions. Server code maps the five job types to exact compatibility labels, platforms, and in-process handlers. Unknown types fail before persistence and at claim/completion.
3. No shell, command, script, binary, plugin, URL, path, file transfer, Docker action, or arbitrary worker-selected task is accepted. No model or worker can expand the operation allowlist.
4. The worker key and proof establish which paired worker polled; they do not make the worker trustworthy. Store only the lease-token hash. Return the raw token once to the claimant and never include it in owner responses, logs, audit, or error text.
5. A candidate can only claim a job for its own household while active, with a still-valid capability, and after the owner is revalidated as active. A claim sets the assigned worker atomically and consumes the signed request nonce in the same transaction.
6. Completion is accepted only from the assigned worker with the matching unexpired one-use lease, active owner/worker, valid signed proof, bounded strict result, and coordinator-recomputed result. A stale claimant cannot complete after reassignment.
7. Job text is only returned to the single claimant in the worker protocol. Owner endpoints return fixed summaries and results, not text or secrets. Already-delivered text cannot be recalled, including after cancellation or state change.
8. No worker resource telemetry is sent to HomeOS or added to heartbeats, job results, logs, notifications, or audit. Presence timestamps and fixed job lifecycle metadata remain as they are today.
9. Minecraft and other side-effectful device operations cannot enter this pool by setting a capability string. They require their own explicitly designed placement and recovery protocol.

## Failure behavior

Malformed or oversized JSON, invalid UTF-8, duplicate candidate IDs, more than 64 candidates, fewer than two candidates, cross-owner IDs, paused/revoked/incompatible candidates, unsupported types, audit failure, storage errors, and capacity exhaustion fail closed without creating a partial job. A claim database failure returns no payload and does not run the job. Concurrent claims have one winner. If a candidate disconnects, its lease expires and the ordinary bounded retry policy applies. If all candidates become permanently revoked, the queued job becomes failed instead of remaining unclaimable forever. If all candidates are merely paused, the job stays queued until resume or owner cancellation.

## Acceptance criteria

1. Existing pinned API, worker polls, completion, and migration fixtures continue to behave identically.
2. Pool creation requires explicit owner opt-in, two to 64 same-owner active compatible candidates, and one existing bounded text operation.
3. Owners cannot create or inspect another household's jobs or include another household's worker. Viewers, operators, unauthenticated callers, revoked devices, missing CSRF, and failed audit writes are denied consistently with current worker routes.
4. A candidate that is unsupported, incompatible, paused, revoked, cross-owner, or not in the candidate table cannot claim or complete. A non-candidate poller receives no pool job.
5. Many concurrent eligible pollers produce exactly one lease and one raw-token recipient. Completion by the selected worker succeeds once; completion by another candidate, an expired worker, or a stale lease fails.
6. Pool lease expiry requeues to any remaining eligible candidate without exceeding three total attempts; final expiry fails once and emits at most one notification. Pinned jobs retain their existing worker affinity.
7. Pause, resume, revoke, and cancellation races follow the state rules above, invalidate old tokens, and preserve the audit/notification transaction boundaries.
8. Status and error responses never expose input text, public keys, raw tokens, database errors, or device telemetry. Claim responses never expose the full candidate list.
9. Pool-candidate rows are removed by job retention/pruning; active and retained-job caps remain enforced under concurrent creates.
10. Tests prove no subprocess, file, network, Docker, or host-helper execution is added to fixed handlers.
11. OpenAPI 3.1 validates; full Go tests and vet pass; Linux amd64/arm64 and Windows amd64 compile; package contents and worker disabled-by-default policy remain intact.

## Explicit exclusions

No UI or UX, automatic pool selection, all-device default, resource telemetry, coordinator-side resource scoring, worker capacity promises, arbitrary task execution, cloud/VPS execution, cross-household sharing, Minecraft pooling, batch progress, distributed job splitting, and new worker operating systems. Physical multi-device qualification remains separate from deterministic in-process and simulated coordinator tests.
