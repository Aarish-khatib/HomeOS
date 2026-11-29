# Minecraft Client Backup Jobs Implementation Plan

> **For agentic workers:** Use the approved design at `homeos/docs/superpowers/specs/2026-11-18-minecraft-client-backup-jobs-design.md`. Implement each task independently and run its focused test cycle before continuing.

**Goal:** Let HomeOS owners queue, track and restore private Minecraft client profile snapshots through the already-paired Linux worker, without sending profile files or paths through HomeOS.

**Architecture:** Add two fixed job types to the existing SQLite/API/worker job spine. The worker executes the local safe backup store and journals replay state. HomeOS binds restore requests to a previously succeeded backup job from the same owner, worker and instance; uncertain restore publication is held for reconciliation rather than replayed.

**Tech Stack:** Go, SQLite migrations, OpenAPI 3.1 YAML, TypeScript/Node.js, Linux descriptor-relative safe filesystem adapter, existing Ed25519 worker proofs and job lease protocol.

## Global Constraints

- Keep UI/UX out of scope; the user owns it.
- Reuse the existing signed worker proof, live lease token, idempotency and owner/admin authorization contracts.
- Accept only fixed operation types and strict typed JSON; never accept host paths or arbitrary commands.
- Keep backup bytes local to the paired desktop and result payloads below 2 KiB.
- Restore only to an absent profile after the durable session registry reports `stopped`.
- Never prune backups automatically, never overwrite a profile, and never blindly replay an uncertain restore.
- Current local backup store limits are 8 GiB per profile, 100,000 file/directory entries, 32 backups and 16 GiB aggregate.

---

## File map

- `homeos/internal/store/minecraft_client_jobs.go`: job type constants, strict input/result decoding, idempotent creation, source-backup binding, lease expiry and operation-specific recovery behavior.
- `homeos/internal/store/store.go`: SQLite schema version and table/index migration for fixed job-type constraint changes.
- `homeos/internal/store/minecraft_client_jobs_test.go`: store creation, owner/worker/source binding, replay, migration and lease-expiry tests.
- `homeos/internal/api/minecraft_client_jobs.go`: owner/admin creation, status and cancellation handlers, audit-before-response behavior.
- `homeos/internal/api/server.go`: route registration for backup/restore creation.
- `homeos/internal/api/minecraft_client_profile_install_test.go` or a focused new `minecraft_client_backup_jobs_test.go`: HTTP authorization, proof, CSRF, idempotency and cross-owner cases.
- `homeos/api/openapi.yaml`: request/claim/result schemas, route descriptions and error responses.
- `homeos/minecraft/client-engine/src/desktop-job-client.ts`: claim decoding, job dispatch, lease renewal and typed completion.
- `homeos/minecraft/client-engine/src/desktop-job-journal.ts`: durable backup/restore operation identities and recovery states.
- `homeos/minecraft/client-engine/src/desktop-client-backup-adapter.ts`: worker-facing orchestration around `MinecraftClientBackupStore`, idempotent backup IDs, verification and restore reconciliation.
- `homeos/minecraft/client-engine/src/client-backup.ts`: expose deterministic job-bound backup IDs and verified already-published snapshot lookup without weakening existing CLI behavior.
- `homeos/minecraft/client-engine/src/desktop-agent-cli.ts`: construct backup adapter and wire it into the paired desktop worker.
- `homeos/minecraft/client-engine/test/desktop-client-backup-adapter.test.ts`: local job journal replay, failure, cancellation boundary and uncertain publish cases.
- `homeos/minecraft/client-engine/test/desktop-job-client.test.ts`: strict claim dispatch and lease/completion behavior.
- `homeos/minecraft/client-engine/package.json`: register any new client tests in the existing full suite.
- `homeos/minecraft/client-engine/CLIENT-BACKUPS.md`: document HomeOS job commands/API contract, local storage, retention and recovery behavior.

## Task 1: Add store types, validation and schema migration

**Files:** Modify `homeos/internal/store/minecraft_client_jobs.go`, `store.go`, and `minecraft_client_jobs_test.go`.

**Interfaces:**
- Add `MinecraftClientBackupProfile` and `MinecraftClientRestoreProfile` constants.
- Backup input is `{instanceId, expectedUpdatedAt, instance}`.
- Restore input is `{sourceBackupJobId, instanceId, expectedUpdatedAt, instance}`; the store derives the backup ID from the completed source result.
- Backup result is `{status:"backed-up", instanceId, backupId, fileCount, totalBytes, completedAt}`.
- Restore result is `{status:"restored", instanceId, backupId, completedAt}`; failures use existing bounded error codes.
- Add a store operation that creates restore only after checking source owner, worker, instance, success state and profile revision in one transaction.

- [x] Add tests for valid backup input, malformed profile snapshot, oversized result, wrong source owner/worker/instance, and non-succeeded source job. (Tests are implemented; they were not all written first as a failing-test pass.)
- [x] Add a migration test that upgrades the previous schema with queued, leased, succeeded and failed rows and preserves their exact states.
- [x] Extend the job table's fixed `job_type` check using a table rebuild migration; copy every existing column, row and index without resetting job state.
- [x] Implement strict backup/restore input and result validators and route all job completion through them.
- [x] Implement same-transaction source-backup lookup and restore job insertion with required audit event and idempotency key.
- [x] Update lease expiry so uncertain restore side effects move to `needs-reconciliation` and are not automatically requeued. Keep backup retry idempotent by the job-bound backup identity.
- [x] Run focused and full Go tests plus `go vet -p 1 ./cmd/... ./internal/...`.

## Task 2: Add owner API routes and OpenAPI contract

**Files:** Modify `homeos/internal/api/minecraft_client_jobs.go`, `server.go`, `homeos/api/openapi.yaml`; add focused API tests.

**Interfaces:**
- Add `POST /api/v1/minecraft/workers/{workerID}/instances/{instanceID}/backups` to queue backup.
- Add `POST /api/v1/minecraft/workers/{workerID}/instances/{instanceID}/backups/{sourceBackupJobID}/restore` to queue restore from the source job.
- Reuse the existing owner/admin `minecraft` permission, CSRF, enrolled-device proof and `Idempotency-Key` behavior.
- Responses use the existing public owner job projection; never include internal job input, session data or local paths.

- [x] Add HTTP tests for missing Admin grant, invalid device proof, missing CSRF, malformed body, absent worker/profile, and idempotent replay.
- [x] Add restore tests for another owner's backup job, another worker, another instance, unsuccessful source job and missing source result; verify no audit-success response or job row escapes.
- [x] Implement handlers using the validated store operations; audit before returning created job details.
- [x] Register routes without changing existing endpoints.
- [x] Add OpenAPI schemas and exact route/error descriptions; validate the document with the existing OpenAPI YAML parser.
- [x] Run focused API tests and the full Go suite.

## Task 3: Add durable local worker execution

**Files:** Modify `desktop-job-client.ts`, `desktop-job-journal.ts`, `client-backup.ts`, `desktop-agent-cli.ts`; create `desktop-client-backup-adapter.ts` and its test; register the new test in `package.json`.

**Interfaces:**
- Claim types are exactly `minecraft.client.backup-profile` and `minecraft.client.restore-profile` with the typed input above.
- Backup adapter returns only the typed backup result. Restore adapter accepts only the source job's pinned backup ID and validated profile snapshot.
- Use `DesktopJobJournal` with states `prepared`, `backing-up`, `backed-up`, `restoring`, `restored`, `failed`, and `needs-reconciliation`.
- The worker uses the existing backup store and session index; no archive or profile bytes pass to HomeOS.

- [x] Add strict-decoder tests for unknown fields, path injection, mismatched instance ID, invalid backup ID, and wrong snapshot revision.
- [x] Add adapter tests for backup replay before publication, replay after atomic publication but before acknowledgment, and restore to an absent profile.
- [x] Add restore restart/reconciliation tests for a worker restart before publish, replay after atomic publish but before journal commit, and a target containing unexpected bytes; ambiguous outcomes remain held for reconciliation.
- [x] Add a stable job-bound backup ID reservation to the local job journal before profile bytes are copied; on replay, verify and return the same published backup.
- [x] Wire backup/restore dispatch and lease renewals to the existing signed worker transport. Do not enable leased cancellation in this increment.
- [x] Wire HomeOS job result completion and typed failure mapping; never submit a result until the local journal confirms the durable outcome.
- [x] Run the focused Linux tests, `npm run typecheck`, and `npm run build` from the client-engine workspace.

## Task 4: Failure, retry and security qualification

**Files:** Modify the focused Go and TypeScript tests; update `CLIENT-BACKUPS.md` and operational docs.

- [x] Test expired backup and restore claims before local dispatch; neither operation touches local files and both report `needs-reconciliation`.
- [x] Simulate lease loss after an interrupted backup staging entry exists; preserve the ambiguous data, persist `needs-reconciliation`, reject stale completion, and hold retry without publishing a duplicate snapshot.
- [x] Test backup lease loss after atomic publication and before completion acknowledgment; stale completion is rejected and replay returns the same single published snapshot.
- [x] Test restore lease loss before staging; it does not create or publish a profile and is held for reconciliation.
- [ ] Exercise actual lease expiry during an in-progress file copy at each filesystem boundary and qualify process termination/power-loss behavior on target hardware.
- [x] Simulate lease renewal loss after atomic publish with the real local adapter; the worker submits only `needs-reconciliation` under the now-stale lease, the fake coordinator rejects it, and the durable `restored` journal plus exact profile data remain available for verified replay. This is deterministic transport/clock coverage, not process-kill or server power-loss qualification.
- [x] Test invalid source backup ID/result, tampered files/directories, missing session index, active/unknown session, existing profile and quota boundaries across the store, decoder, and adapter tests; assert existing data remains unchanged.
- [x] Update docs with retention, local plaintext storage, restore-to-absent-only behavior, status/result shapes, and recovery instructions.
- [x] Run the full Go suite and vet, full Linux client suite, client typecheck/build, and OpenAPI parse. (Counts and platform coverage are recorded in the follow-up below.)
- [x] Rebuild and verify the matched amd64/arm64 HomeOS packages if Go/API/schema files changed; install only in disposable WSL and keep all HomeOS services/timers disabled. The later `.121` matched package build includes the subsequent worker/API/schema changes; checksums and Debian metadata validate, embedded docs match source, systemd units verify, and amd64 `.121` upgraded `.120` in Ubuntu 24.04 WSL with a clean package audit and unchanged metadata DB hash. This is package evidence, not a native-service qualification.
- [x] Record native target-device, real-world backup/restore and power-loss drills as external release gates; do not claim WSL as native qualification.

## Task 5: Review and handoff contract

- [x] Independently review the API/store transaction and worker replay logic for owner isolation, requeue safety, session races and data loss. (Code review completed; physical-device behavior remains an external gate.)
- [x] Record the precise request/response, job states, failure states, permission gates, progress fields and retention limits in the API handoff notes.
- [x] Leave actual screen layout, visual styling, flows and frontend implementation to the user.
- [x] Do not call this feature release-ready until all workspace tests pass and the external native target-host restore gate is recorded; the feature remains explicitly unqualified until the external gate is complete.

## Follow-up verification (2026-11-18)

- Added `TestMinecraftClientBackupLeaseExpiryReclaimsSameJob`: after the first lease expires, the next worker claim receives the same backup job ID and pinned input with attempt incremented from 1 to 2; the reclaimed job completes and stores its result.
- Existing `desktop-client-backup-adapter.test.ts` coverage verifies replay before publication, after publication but before journal commit, and after journal loss. Each replay returns the job-bound backup ID and leaves exactly one backup directory.
- Added adapter-level restore outcomes: a fresh worker resumes a durable `restoring` journal before publication, tampered source data is reported as `backup_invalid` without creating a profile, and unknown session state reports `session_active_or_unknown` while leaving the target absent.
- Verified with focused store/API tests and vet, the full Go command/internal suite and `go vet -p 1 ./cmd/... ./internal/...` in WSL Ubuntu 24.04. The client-engine build and typecheck pass; recorded full client runs are Linux 284 passed/3 skipped and Windows 142 passed/85 platform-skipped.
- Re-ran the complete Linux client-engine test glob after the new adapter cases: 290 passed, 3 skipped, 0 failed. Typecheck and production TypeScript build passed.
- Added a dispatch-time expiry check so a decoded but already-expired backup/restore claim cannot begin local work. Tests cover both operation types. A worker-level interrupted-staging fixture now verifies lease-loss reconciliation, preservation of ambiguous staging data, stale-completion rejection, and retry hold. The full Linux client-engine run passes with 295 passed, 3 skipped, 0 failed; typecheck and production build pass.
- Added an interrupted-staging fixture: an incomplete private staging entry is preserved, the local backup journal and worker result use `needs-reconciliation`, a repeated attempt is held, and no final backup is published. This verifies fail-closed behavior for a staging ambiguity, but it does not inject a true process exit during copy or expiration at every filesystem boundary.
- Added a worker-level restore lease-loss fixture using the real local backup adapter: after the atomic profile publish and durable journal commit, a rejected renewal results in `needs-reconciliation`; the fake coordinator rejects the stale completion, and replay verifies the existing target without replacing it. This does not simulate process exit or production server expiry.
- The later matched `.121` amd64/arm64 package build and disposable Ubuntu 24.04 WSL upgrade also satisfy this plan's package verification item; the installed metadata DB hash was unchanged and the package audit was clean.
- Refreshed the root and client release-checklist totals so they match the latest recorded client runs.
- This closes lease requeue/reclaim and local idempotent replay coverage for the tested paths. It does not simulate a single end-to-end lease expiration during each local filesystem phase, native Windows/macOS execution, or power loss; those qualification items remain open.
