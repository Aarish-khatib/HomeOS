# Safe app updates Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Implement a root-only offline-catalog app update transaction with preserved data, health validation, and conservative crash recovery.

**Architecture:** A Linux-only `homeos-app-update` command uses existing signed catalog verification, SQLite state, Compose execution, and age-encrypted schema-4 app-volume backup/restore primitives. A durable per-app update transaction claim and journal keep API lifecycle work blocked while a transaction is uncertain; the network-facing helper remains unchanged.

**Tech Stack:** Go, SQLite (`modernc.org/sqlite`), Docker Compose v2, Ed25519 signed catalog packages, Linux descriptor-relative filesystem operations, existing `internal/appbackup` and `internal/volumearchive` packages.

## Global Constraints

- Update execution is root-only and requires both `homeos.service` and `homeos-host.service` inactive.
- The command accepts an exact catalog source, app ID, and target version; it does not accept arbitrary manifests, Compose arguments, Docker hosts, or image tags.
- The target app must retain the same app ID, publisher, source, complete Compose service-name set, volume names, and container mount paths, and the target version must be strictly newer.
- Pre-update data snapshots use encrypted, signed schema-4 archives. `--prepare` requires a protected age recipient file and matching offline identity; `--apply` and `--rollback` require that identity to reverify or restore the snapshot.
- No Compose mutation begins before the complete verified backup and synced transaction journal exist.
- Ambiguous runtime, journal, or volume state is preserved and requires explicit local reconciliation; update commands are never replayed automatically.
- The network-facing helper's empty capability set and filesystem restrictions remain unchanged.
- Native Ubuntu/Docker crash and power-loss drills remain release gates.

---

### Task 1: Add update transaction state and exclusive app claims

**Files:**
- Modify: `internal/store/store.go`
- Create: `internal/store/app_updates.go`
- Modify: `internal/store/store_test.go`

**Interfaces:**
- Add `store.AppUpdateTransaction` containing `ID`, `AppID`, old/new manifest JSON and digests, source/index generation/index digest/package digest, backup path/digest, phase, error, and timestamps.
- Add `CreateAppUpdateTransaction(context.Context, AppUpdateTransaction) error`, `GetAppUpdateTransaction(context.Context, string) (AppUpdateTransaction, error)`, `GetActiveAppUpdate(context.Context, string) (AppUpdateTransaction, error)`, and `SetAppUpdatePhase(context.Context, string, string, string) error`.
- Add `CommitAppUpdate(context.Context, string, manifest.Manifest, store.AuditEvent) error` to update the app row and transaction phase/audit atomically.
- Active transactions use phases `prepared`, `snapshotted`, `applying`, `verifying`, `committing`, `rolling-back`, or `needs-reconciliation`; terminal phases are `committed` and `rolled-back`.

- [x] Write store tests proving one active update claim per app, immutable transaction identity, legal phase transitions, and atomic app/digest/audit commit (`TestAppUpdateTransactionClaimsAndAtomicCommit`, digest-drift and audit-failure cases).
- [x] Run `go test ./internal/store`; implementation and transition assertions pass. The original red-test ordering is historical and is not used as current completion evidence.
- [x] Add the table and methods with SQL transactions; reject empty IDs, malformed digests, invalid manifests, duplicate claims, and invalid phase changes.
- [x] Run focused store tests and confirm transition and rollback assertions pass.

### Task 2: Revalidate a precise signed catalog update candidate

**Files:**
- Create: `internal/update/candidate_linux.go`
- Create: `internal/update/candidate_linux_test.go`
- Modify: `internal/catalog/cache.go` only if descriptor-safe package reads need a bounded helper.

**Interfaces:**
- `type CandidateInput struct { SourceID, AppID, Version string }`.
- `type Candidate struct { Entry catalog.IndexEntry; Index catalog.VerifiedIndex; Package catalog.VerifiedPackage; PackageDigest string }`.
- `func LoadCandidate(ctx context.Context, cacheDirectory string, keys []catalog.TrustedKey, generations catalog.GenerationStore, input CandidateInput, now time.Time) (Candidate, error)`.
- Reverify the accepted index bytes and generation, entry membership, package bytes digest, and publisher signature at command time.
- Compare semantic versions using strict major/minor/patch and prerelease ordering; reject equal versions, downgrades, and ambiguous version strings.

- [x] Test missing sources, expired/stale accepted indexes, source/key substitution, cached digest mismatch, publisher-signature failure, version mismatch, equal version, and downgrade (`TestLoadCandidateReverifiesAcceptedIndexAndSignedPackage`, `TestLoadCandidateRejectsTamperedCachedPackageAndExpiredIndex`, `TestLoadCandidateRechecksPublisherSignatureAgainstAcceptedIndex`, and `TestValidateUpdateRequiresStoppedSameIdentityAndStorageLayout`).
- [x] Run focused update tests; accepted-index/package verification and expired/tampered-input rejection pass. The broader adversarial case matrix above remains open.
- [x] Implement `LoadCandidate` over accepted signed indexes, cached package bytes, and indexed package signature verification.
- [x] Run focused update tests; they pass in Ubuntu 24.04 WSL. The broader adversarial case matrix above remains incomplete.

### Task 3: Compare installed and target manifests before touching data

**Files:**
- Create: `internal/update/policy_linux.go`
- Create: `internal/update/policy_linux_test.go`

**Interfaces:**
- `func ValidateUpdate(current store.App, target manifest.Manifest, targetDigest string) error`.
- Accept only the same app ID, publisher, manifest source, strictly newer version, `stopped` app state, exact equality of the complete Compose service-name set, and exact equality of persistent volume names and normalized container mount paths.
- Reject services that request unsupported secrets or any target that exceeds the existing Compose policy.

- [x] Test identity changes, invalid app state, storage-layout changes, and valid service/image changes in `TestValidateUpdateRequiresStoppedSameIdentityAndStorageLayout`.
- [x] Run focused policy/update tests; policy rejection occurs before transaction runtime or store mutation.
- [x] Implement the pure manifest-policy comparison and canonical volume-layout representation.
- [x] Run `go test ./internal/update ./internal/manifest ./internal/runtime/compose` in Ubuntu 24.04 WSL.

### Task 4: Stage a protected update transaction and snapshot stopped volumes

**Files:**
- Create: `internal/update/transaction_linux.go`
- Create: `internal/update/transaction_linux_test.go`
- Modify: `internal/appbackup/backup_linux.go` and `restore_linux.go` only to expose a narrowly typed verified snapshot/restore handle without weakening current CLI checks.

**Interfaces:**
- `type Manager struct { Apps AppRepository; Store UpdateRepository; Executor compose.Executor; ComposeBin, ProjectRoot, CacheDir, TransactionDir string; TrustedKeys []catalog.TrustedKey; Now func() time.Time }`.
- `func (m Manager) Prepare(ctx context.Context, input CandidateInput) (store.AppUpdateTransaction, error)`.
- Write a root-owned mode-0700 transaction directory with an exclusive synced journal containing the old/new manifests, catalog provenance, exact backup identity/digest, and volume inodes before calling Compose.
- Snapshot only the stopped app's exact managed local volumes; verify the created backup before advancing to `snapshotted`.
- Stage target Compose files in a transaction-specific directory and validate them with `docker compose config`; do not overwrite the active project during preparation.

- [x] Test exclusive transaction claims, journal tampering, no-overwrite backup publication, running attachments, path substitution, and pre-Compose failure behavior. `TestConcurrentAppUpdateClaimsAllowOnlyOneTransaction` rejects concurrent duplicate app claims; `TestCreatePublishesVerifiedBackupWithoutOverwriting` forces a backup-ID collision and proves the prior snapshot remains unchanged; `TestVerifyVolumeRejectsMountpointAndFilesystemPathSubstitution` rejects foreign mountpoints and symlinked data paths; `TestPrepareRejectsUnverifiedSnapshotsWithoutClaimingApp` covers backup create/signature failures, wrong app/digest, missing volumes, malformed digest, unchanged app metadata, no transaction/journal, and zero project Compose calls. Journal tests reject symlink replacement, unknown phases, and changed manifest-digest binding. The native subprocess/crash/power-loss matrix remains open.
- [x] Run focused update tests, including their encrypted app-backup integration case, in Ubuntu 24.04 WSL; preparation validates the signed target and stopped app before snapshot or Compose mutation.
- [x] Implement protected journal publication, safe backup binding, and staged Compose validation.
- [x] Run `go test ./internal/update ./internal/store ./internal/runtime/compose` in Ubuntu 24.04 WSL. The broader no-overwrite, path-substitution, and per-failure preparation matrix remains open.

### Task 5: Apply the new version and commit only after health success

**Files:**
- Modify: `internal/runtime/compose/runner.go`
- Create: `internal/update/apply_linux.go`
- Create: `internal/update/apply_linux_test.go`
- Modify: `internal/store/app_updates.go`

**Interfaces:**
- `func (m Manager) Apply(ctx context.Context, transactionID string, audit store.AuditEvent) error`.
- Update only the transaction-specific Compose project; preserve the HomeOS project name and stable named volume names so Docker reuses the validated data volumes.
- Inspect the complete service set, require every declared health check healthy, then atomically commit the new manifest/digest, success audit, and `committed` phase.
- If application or health fails, establish that all target services are stopped before restore; otherwise leave the app claim and backup in `needs-reconciliation`.

- [x] Test successful health-gated commit and unhealthy-target rollback with a fake executor; command ordering and complete service-set validation are asserted.
- [x] Run focused update, store, and owner-recovery tests; all passed, including apply and rollback cases.
- [x] Implement separate project-directory execution and health-gated atomic commit.
- [x] Run `go test ./internal/update ./internal/jobs ./internal/runtime/compose ./internal/store`; full source-tree tests and `go vet` were rerun after command-gate coverage was added.

### Task 6: Restore old data and reconcile interrupted updates conservatively

**Files:**
- Create: `internal/update/recovery_linux.go`
- Create: `internal/update/recovery_linux_test.go`
- Modify: `cmd/homeosd/main.go`
- Modify: `internal/jobs/lifecycle.go`
- Modify: `internal/jobs/install_plan.go`

**Interfaces:**
- `func (m Manager) ReconcileRollback(ctx context.Context, transactionID string, audit store.AuditEvent) error`.
- Verify transaction journal, exact old/new manifest digest, backup manifest/digest, full Compose service set, managed volume labels and canonical paths, and live volume detachment before mutation.
- Block lifecycle and catalog install-plan admission for apps with an active update claim; startup records interrupted transactions as needing reconciliation and never starts/replays them.
- Rollback restores the verified stopped-volume snapshot using existing durable multi-volume restore mechanics, starts the old manifest only after restore, checks its health, and then records `rolled-back`.

- [x] Inject process crashes across snapshot completion, project staging, `up`, health success, database commit, and rollback rename steps; native filesystem/process/power-loss drills remain open. `TestUpdateJournalSurvivesSubprocessExitAfterAtomicPublication` covers durable journal creation/phase updates. `TestPrepareProcessExitAfterSnapshotPublicationLeavesNoClaim` exits after the snapshot has been published but before verification or transaction reservation, then confirms the installed app is unchanged and no claim or journal remains. `TestApplyProcessExitAfterStagedProjectPublicationRequiresExplicitRollback` exits after the generated staged `compose.json` is published but before Docker validation/start, then confirms interruption marking, snapshot restoration, and the old app remaining stopped. `TestApplyProcessExitAfterComposeUpRequiresAndCompletesExplicitRollback` covers the actual `Compose up` boundary and explicit rollback. `TestApplyProcessExitAfterHealthyTargetStopRequiresExplicitRollback` exits a child after target readiness and stop but before commit, then verifies startup interruption marking and restoration of the old stopped app. `TestRollbackProcessExitDuringSnapshotRestoreCanBeReconciled` exits the child during snapshot restore, verifies durable `rolling-back` state, then re-holds and completes an explicit rollback. `TestApplyProcessExitAfterDatabaseCommitFinalizesJournalOnNextCommand` exits immediately after SQLite commit and verifies the next root-only update-command recovery finalizes only the matching `committing` journal. The opt-in `TestRealDockerUpdateProcessCrashRollback` passes against WSL Docker 29.1.3: the child exits after actual Compose `up`, the target survives the parent process, and explicit recovery restores original volume data and leaves the old app stopped. `TestFinalizeCommittedJournalRepairsOnlyDatabaseCommitCrashWindow` verifies idempotence, while the unexpected-phase test verifies fail-closed behavior. `go test ./internal/update -count=1` passes in Ubuntu 24.04 WSL. After the related app-volume restore process-exit case was added, the full serial `go test -p 1 -timeout=300s ./... -count=1` and `go vet -p 1 ./...` also passed. Native filesystem/power-loss drills and other crash points remain open.
- [x] Simulate an interrupted target-running transaction and verify explicit reconciliation restores the verified snapshot, health-checks the old version, leaves it stopped, and finalizes the journal/store atomically.
- [x] Inject commit/audit write failures: SQLite commit/rollback metadata remains atomic, and a failed update commit leaves the target stopped with matching database/journal state held for explicit reconciliation.
- [x] Test active update claims block lifecycle jobs and catalog install plans; lifecycle admission resumes after commit or rollback, and catalog admission proceeds to the existing duplicate-installed-app policy (`internal/store/store_test.go`).
- [x] Implement conservative rollback reconciliation and active-claim checks without replaying Compose operations on startup.
- [x] Focused update/store tests pass for transaction claims, interrupted-transaction holding, and explicit reconciliation behavior.

### Task 7: Package the local command and document operator recovery

**Files:**
- Create: `cmd/homeos-app-update/main_linux.go`
- Create: `cmd/homeos-app-update/main_linux_test.go`
- Modify: `deploy/build-deb.sh`
- Modify: `docs/OPERATIONS.md`, `docs/CATALOG.md`, `docs/RECOVERY.md`, `docs/APP-BACKUP.md`, `CHECKLIST.md`, and `PLAN.md`.

**Interfaces:**
- Command modes: `--prepare --app APP_ID --source SOURCE_ID --version VERSION --backup-dir ABSOLUTE_DIR --recipient-file ABSOLUTE_FILE --identity-file ABSOLUTE_FILE`; `--apply TRANSACTION_ID --identity-file ABSOLUTE_FILE`; `--reconciliations`; and explicit `--rollback TRANSACTION_ID --identity-file ABSOLUTE_FILE`.
- Reject non-root execution, active HomeOS units, unsafe state/backup paths, remote Docker contexts, unknown flags, and positional arguments.
- Package the binary and publish exact manual rollback/reconciliation steps, backup-retention behavior, and current Ubuntu qualification gates. No API update route is added in this release.

- [x] Test operation exclusivity, required options/key paths, unknown/positional arguments, normalized journal paths, root-only gating, and both HomeOS service-inactive checks. Transaction behavior is covered by update/store integration tests; normal command results emit no secrets.
- [x] Run `go test -p 1 -timeout=120s ./cmd/... ./internal/...` and `go vet ./cmd/... ./internal/...`; both pass.
- [x] Build every Linux command for amd64/arm64 and build/inspect both Debian packages.
- [x] Write and review the operational, recovery, catalog, backup, and update documentation; the checklist distinguishes implemented code from target-host drills.
- [x] Build the matching `0.1.0+updates.5` package pair, inspect package metadata, and verify both Debian package checksums.
- [ ] Run real Docker update/rollback and process/power-loss drills on a disposable Ubuntu host before calling the release qualified.

## Follow-up verification (2026-11-14)

- [x] Added direct command tests for argument validation and the root/service gates. Production checks still inspect the fixed `/usr/bin/systemctl` path; tests exercise the same decision logic with controlled service states.
- [x] `go test -p 1 -timeout=120s ./cmd/... ./internal/...` and `go vet ./cmd/... ./internal/...` pass.
- [x] Built `homeos-app-update` for Linux amd64 and arm64 and built matched Debian `0.1.0+updates.20` packages. Both include the updater binary and `APP-UPDATES.md`; package metadata and SHA-256 sidecars verified. Package SHA-256: amd64 `27dd5039c5df75db03a93025691eab5f8093fd0c4e3d6fb4c228e8e6bcdc3c97`, arm64 `7c80de89ec7e1b7aedc9fc39f7de1ff3300f587d3a8e9c9a8723e9522c94a457`.
- [ ] Real Docker update/rollback and process/power-loss drills remain release gates because this workspace has no disposable native Ubuntu Docker host.

## Follow-up verification (2026-11-15)

- [x] The matched `0.1.0+updates.27` amd64 and arm64 packages retain the root-local updater command; the amd64 package also contains `APP-UPDATES.md`. Both package SHA-256 sidecars validate, and package architecture/version fields report amd64/arm64 and `0.1.0+updates.27`.
- [x] Full `go test -p 1 -timeout=120s ./cmd/... ./internal/...` and `go vet ./cmd/... ./internal/...` pass with update and recovery coverage.
- [ ] Native Ubuntu real-Docker update/rollback and process/power-loss drills remain release gates. The opt-in WSL Docker run now qualifies the full automatic health-failure rollback path, but WSL does not qualify native-host crash or filesystem durability behavior.

## 2026-11-20 WSL real-Docker rollback qualification

- [x] Add opt-in `TestRealDockerUpdateHealthRollback`, isolated under a random app ID, temporary database, signed catalog, protected journal, encrypted age backup and disposable Docker volume. A concurrent watcher confirms the updated Compose service actually changes the volume marker before failing health; the real manager restores the snapshot, rolls the metadata and journal back to the old version, and leaves the old service set stopped. The test passed against Docker 29.1.3 in Ubuntu 24.04 WSL (40.04s); cleanup left no containers, volumes, temp backup directories or project roots.
- [ ] Native Ubuntu update/reconciliation and process/power-loss drills remain open; this WSL test does not establish native filesystem durability.

## Follow-up verification (2026-11-18)

- [x] Revalidated updater implementation with `go test -p 1 ./internal/update ./internal/store ./internal/runtime/compose -count=1` and `go test -p 1 ./cmd/homeos-app-update -count=1` in Ubuntu 24.04 WSL. The verified `0.1.126` amd64 package contains both `/usr/lib/homeos/homeos-app-update` and `APP-UPDATES.md`.
- [x] Added preparation failure cases proving failed snapshot creation, signature verification, app/digest binding, missing-volume, and malformed-digest outcomes leave the installed app unchanged, unclaimed, and without a transaction journal. The focused update/store/Compose suites pass in Ubuntu 24.04 WSL.
- [x] Expanded journal tamper checks to reject symlink replacement, unknown phases, and a modified new-manifest digest binding; the focused update suite passes in Ubuntu 24.04 WSL.
- [x] Added direct publisher-signature rejection and stale accepted-generation checks to candidate revalidation. The complete focused update package passes in Ubuntu 24.04 WSL.
- [x] Added app-backup path-substitution tests for a foreign Docker mountpoint and a symlink replacing the volume data directory; focused appbackup/update suites pass in Ubuntu 24.04 WSL.
- [x] Added a concurrent store claim test proving only one of two simultaneous update transactions can reserve the same app. Focused store/update/appbackup suites pass in Ubuntu 24.04 WSL.
- [x] Forced a duplicate backup publication ID and verified that the existing snapshot manifest remains unchanged after the collision. Focused appbackup/update/store suites pass in Ubuntu 24.04 WSL.
- [x] Added subprocess-exit checks after journal creation and phase publication. The parent observes exit code 73, reads the expected durable journal phase, and confirms no temporary publication files remain; focused appbackup/update/store suites and targeted vet pass in Ubuntu 24.04 WSL.
- [x] Re-ran `go test -p 1 -timeout=240s ./... -count=1` and `go vet -p 1 ./...` after the new failure-path tests; both complete successfully in Ubuntu 24.04 WSL.
- [x] Expanded candidate/preparation fault matrices and WSL real-Docker update/rollback plus process-crash recovery are qualified; native Ubuntu filesystem and power-loss drills remain release gates; WSL unit tests and package inspection do not qualify native crash behavior.
