# HomeOS fixed worker job MVP

## Goal

Let the owner submit a small text word-count job to one explicitly selected, enrolled Linux worker and inspect or cancel it from HomeOS. This proves the coordinator-to-worker job lifecycle without granting a worker general code execution or access to HomeOS files.

## Chosen approach

Add a separate durable worker-job queue to HomeOS, with signed worker requests using the existing Ed25519 device-proof scheme. The worker polls over its existing outbound HTTPS connection, claims one job for a two-minute lease, runs the built-in deterministic `text.word-count` operation, and submits a bounded result. Keep this protocol and database separate from app lifecycle jobs. The Linux worker agent remains disabled by default.

An owner may submit only `text.word-count`, explicitly choose an active Linux worker advertising the `cpu.word-count` compatibility label, and supply at most 32 KiB of valid UTF-8 text. That label is not a permission and does not prove a worker is trustworthy; it prevents dispatch to the old heartbeat-only agent and to unsupported platforms. The result contains Unicode rune count, whitespace-delimited word count, and UTF-8 byte count. Input is stored in HomeOS's local database and sent only to the selected worker. Do not accept paths, URLs, shell text, arbitrary binaries, plug-ins, scripts, or user-selected code.

## Lease and state rules

- A claim is an atomic database transition from `queued` to `leased`, pinned to the selected worker, with a random one-use lease token returned only to that worker. Store only the token hash.
- Lease lifetime is two minutes. Each claim increments the attempt count. The next poll requeues an expired job only while attempts are below three; otherwise it marks the job `failed`.
- Claim and completion consume the signed request's replay nonce in the same SQLite transaction as the lease/result change. A storage failure therefore cannot burn a request ID without the requested transition.
- Completion requires the active worker's Ed25519 proof, matching worker and job IDs, the current lease token, an unexpired lease, and a valid bounded result. Completion and any audit insertion are one transaction.
- Owner cancellation is audited and terminal. Pause, revoke, or disablement prevents further claims and completions. An already delivered input cannot be recalled; this limitation is stated in the owner-facing API docs.
- The worker executes one job at a time and polls every 15 seconds, immediately after each completion. Heartbeats continue every 60 seconds. The operation has no subprocess, filesystem, network, Docker, or host-helper calls.
- Request nonce replay protection remains shared with heartbeat requests. Polling responses are bounded; TLS is mandatory except literal loopback development HTTP as in the existing agent.
- The owner endpoint rejects invalid UTF-8 in the raw JSON body, allows enough bounded wire size for control characters to be escaped (up to 6 bytes per input byte), then independently enforces 32 KiB on decoded UTF-8 text. Worker response parsing allows the same bounded expansion.
- Expired leases are reconciled lazily inside a worker claim or owner job-status read. There is no background expiry service. Status reads for the selected worker may therefore requeue an expired job or mark it failed.

## API surface

- Owner device, owner role, signed mutation, and audit required: create a word-count job for a worker; read that owner's job status; cancel a queued or leased job.
- Worker Ed25519 proof required: poll/claim one job; complete one currently leased job.
- Job IDs and lease tokens are cryptographically random. Owner responses omit input text and lease secrets. Worker claim replies include only the selected job's input, operation, expiry, and lease token.
- No new listener, inbound worker connection, arbitrary scheduling API, data-transfer API, or UI is included.

## Persistence and limits

Use schema migration 15 and a dedicated `worker_jobs` table. Store owner, worker, type, bounded input, state, attempt, lease hash/expiry, bounded result, and timestamps. Index worker/state/creation for claim and owner/creation for inventory. Cap active jobs at 64 per owner, retained records at 10,000 globally with conservative pruning of terminal records older than 30 days, input at 32 KiB, and result at 1 KiB. If the global cap is still full after pruning eligible terminal records, reject creation with a typed capacity error and preserve all remaining history. Do not log input or lease tokens.

## Failure behavior

Malformed input is rejected before persistence. If SQLite cannot durably claim or complete a job, the worker receives an error and does not run or report success. A disconnected worker leaves a lease that expires and can be retried because word count is deterministic and side-effect free. Unknown worker, paused/revoked worker, wrong owner, expired lease, stale token, duplicate completion, and invalid proof fail closed. Owner audit failures prevent job creation or cancellation.

## Acceptance criteria

1. Owner can submit a valid job only to an active worker they own and read its state without receiving the text payload.
2. Unpaired, paused, revoked, or wrong-owner workers cannot claim or complete jobs.
3. Simultaneous claims cannot lease the same job twice; only the matching unexpired token can complete it once.
4. Lease expiry retries at most twice after the first claim and then terminates as failed.
5. Cancellation, pause, revoke, and owner disablement stop later claim/completion; all owner mutations are audited transactionally.
6. Word counts cover Unicode, empty text, punctuation, and upper size boundary deterministically.
7. The worker agent tests cover polling, lease handling, completion proof, bounded parsing, timeout/retry behavior, and no subprocess execution.
8. Full Go tests/vet, Linux amd64/arm64 builds, OpenAPI parsing, and package install checks pass. The worker service remains disabled in the package.

## Explicit exclusions

No arbitrary shell, Python, WASM, Docker, filesystem task, file transfer, AI inference, media conversion, cross-platform worker, worker-selected task type, resource pooling, percentage progress, or automatic worker enrollment. Add a new job type only with its own bounded handler and security review.
