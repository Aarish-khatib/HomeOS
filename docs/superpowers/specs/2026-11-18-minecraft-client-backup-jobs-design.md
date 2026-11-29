# Minecraft Client Backup Jobs Design

**Status:** Working technical design under the user's standing authorization for non-UI HomeOS work. UI/UX remains user-owned.

## Goal

Connect the existing private local Minecraft profile backup/verify/restore store to HomeOS's signed, durable Minecraft worker jobs so the later UI can request and inspect backup and restore operations without receiving filesystem paths, game credentials, or archive bytes.

## Existing system

- HomeOS already has owner/admin, device-proof, CSRF-protected client-job creation/status/cancel routes and signed worker claim, lease renewal, progress and completion routes.
- The SQLite `minecraft_client_jobs` table constrains job types and validates operation-specific inputs and results. Existing jobs bind immutable profile snapshots and selected workers.
- The Linux x86-64 desktop agent already journals jobs, renews leases, reports progress, and runs profile install, Java provisioning, Modrinth import and session controls.
- `MinecraftClientBackupStore` now provides bounded local backup, verification, and restore-to-absent-profile commands. It checks active sessions, uses a checksummed session index with legacy migration, verifies SHA-256 file and directory inventories, and never prunes backups automatically. These snapshots are local and unencrypted.

## Design

Add two fixed job types: `minecraft.client.backup-profile` and `minecraft.client.restore-profile`. Both are admin-authorized HomeOS actions bound to an active paired Linux client worker and an exact immutable profile snapshot. Inputs remain small JSON; HomeOS never reads or transfers local profile data.

A backup request identifies the instance and profile revision. The worker takes the existing instance lock, snapshots the profile into its private local state directory, and reports only an opaque backup ID, file count, byte count, and completion time. The worker journals a deterministic per-job backup identity before publishing so a lease retry can verify and return the same completed backup instead of consuming quota twice. A retry may not create a second snapshot for the same job.

A restore request references a previously succeeded backup job ID. In one store transaction, HomeOS verifies that the source job belongs to the same owner, worker, instance and profile lineage, is succeeded, and contains a valid opaque backup ID. The resulting restore lease contains the pinned backup ID and profile snapshot; it contains no local path. The worker verifies the exact backup and restores only when the profile target is absent. It checks the persistent session registry and refuses active or unknown sessions. The existing target is never overwritten.

Restore is non-replayable after an uncertain side effect. A durable local journal must distinguish prepared, restoring, restored, and failed/uncertain states. If publication succeeds but completion is not acknowledged, a retry may return success only after verifying that the published profile matches the selected backup; otherwise the job moves to `needs-reconciliation`. Lease expiry must not blindly rerun an uncertain restore. Backup retries are idempotent by job-derived backup ID and can recover a fully published snapshot after a lost completion.

Queued jobs can be cancelled using the existing safe cancellation behavior. Leased cancellation is not exposed in this increment. Restore jobs do not automatically remove or replace a profile, and no API exposes backup files or raw paths. Job result retention currently lasts 30 days; restores through HomeOS are therefore limited to retained successful backup jobs. A separate durable backup inventory is a later design if longer-lived discovery is required.

## Trust and resource limits

- Reuse the existing signed worker proof, live lease, one-use token, owner/worker checks, audits, idempotency keys, per-owner queue caps and profile snapshot validation.
- The existing local store caps each profile snapshot at 8 GiB and 100,000 total file/directory entries, permits at most 32 snapshots and 16 GiB aggregate without pruning, refuses symlinks/special files, and stores plaintext under owner-only local directories.
- Result payloads remain below 2 KiB and inputs below the current 64 KiB limit.
- The worker supports Linux x86-64 only. Cross-platform workers, scheduled client backups, encryption, persistent catalog/inventory UI, and restore-into-existing-profile are out of scope.

## Failure behavior

- Invalid, foreign, stale, corrupted, or unknown session/backup state returns a typed failure and leaves existing profile data untouched.
- A lost or expired backup lease reuses the same job-bound backup identity; if a published snapshot verifies, return its result, otherwise the journal determines whether safe retry is possible.
- A lost or expired restore lease never starts a second restore blindly. Verified already-published output may complete idempotently; ambiguous output is held for owner recovery.
- Audit failure prevents job creation or result release according to existing HomeOS job semantics.

## Acceptance criteria

1. Admin/device-proof/API routes create and read both jobs with owner isolation, CSRF, idempotency, audit, and exact profile revision checks.
2. A restore request cannot reference a backup job from another owner, worker, instance, or unsuccessful state.
3. SQL migration adds only the two fixed operation types and preserves all existing job rows/states.
4. Worker claims validate the exact discriminated inputs and never accept caller-supplied local paths, arbitrary filenames, Java arguments, or backup contents.
5. Retrying a completed or interrupted backup job creates at most one retained backup.
6. Restore verifies content and durable session status, refuses an existing target, and is not blindly replayed after an uncertain publish.
7. Existing Linux client and Go test suites, vet, OpenAPI parsing, package metadata checks, typecheck and production build pass.
8. WSL fault tests cover lease expiry/completion loss before and after atomic backup publication and restore publication; native target-device qualification remains an external release gate.

## Alternatives considered

- **Keep backup/restore as local commands only:** smallest and already implemented, but cannot be driven or tracked through HomeOS and leaves the later user UI without an API contract.
- **Transfer profile archives through HomeOS:** rejected because it would send large private world/profile data through the server and expand the API's data and disk exposure.
- **Add a separate backup inventory service first:** useful for long-term listing, but adds another persistence subsystem; the first increment binds restore to a succeeded backup job and avoids duplicate inventory state.

## Known limits

This work does not make client snapshots encrypted or available on another device. It does not implement UI/UX. HomeOS job history retains the source backup reference for 30 days; longer-term restore requires a later inventory design. If the session index, its version marker, and every active record are all manually removed, prior process state cannot be reconstructed.
