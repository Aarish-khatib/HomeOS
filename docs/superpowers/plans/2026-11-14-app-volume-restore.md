# HomeOS app-volume restore Implementation Plan

> **For agentic workers:** Implement and verify the descriptor-relative restore path task by task. Never extract archive paths with ordinary host path joins, never overwrite an unrecognized transaction artifact, and never discard original data before a durable commit marker.

**Goal:** Restore a verified HomeOS app-volume backup through a staged, journaled, recoverable transaction.

**Architecture:** Upgrade new volume archives to schema 2 so tar headers retain numeric UID/GID while preserving schema 1 verification. Add a Linux restore manager that verifies first, hashes private root-owned archive copies, extracts into a private transaction directory using `openat`/`O_NOFOLLOW`, swaps all stopped local volume data directories, and keeps originals until commit. A root-only CLI flag recovers interrupted transactions by rolling back pre-commit work or finishing cleanup after commit.

**Tech Stack:** Go, Linux `golang.org/x/sys/unix`, Docker CLI via the existing Compose executor, SQLite app snapshot reader, tar, SHA-256.

## Global Constraints

- Run restore only as effective UID 0, with both HomeOS services inactive and every declared app service stopped.
- Require a matching explicit `--confirm APP_ID` value before restore.
- Require the backup's exact app digest to equal the current stored app digest; the operator must reinstall the backup's app version before restoring its data.
- Require a local Unix-socket Docker context, exact HomeOS volume labels and mountpoints, and no running volume attachment.
- Verify all backup files and tar records before any volume directory is renamed.
- Keep archive descriptors opened during verification alive while creating private root-owned transaction copies; verify each copy's SHA-256 and extract/recheck that same copy.
- Restore only schema-version-2 archives; schema-version-1 archives remain verifiable but cannot be restored because source ownership was discarded.
- Accept only bounded regular files, directories, and symlinks; reject absolute/traversal paths, hardlinks, devices, FIFOs, duplicate paths, and nested entries without directory parents.
- Preserve numeric UID/GID from new archives, preserve only mode bits `0777`, and never restore setuid/setgid bits.
- Preserve each volume root directory's UID/GID/mode in the schema-2 manifest and apply it to the staged root only after child creation.
- Stage and publish all volume trees on one filesystem; fail before swaps if volume parent devices differ from the transaction directory.
- Use `fstatfs` and checked arithmetic to require free bytes of `sum(DataBytes) + 4096*Entries + ArchiveBytes + 16 MiB` before staging; the original data trees are renamed, not copied.
- Keep each original volume tree until a durable committed journal has been published and synced.
- Recovery may mutate only transaction paths whose names, types, ownership, and journal state validate exactly.
- Recursive cleanup checks statx mount IDs and refuses to cross nested mount boundaries. If commit-journal sync fails, a durable rollback intent must be recorded before rollback mutates volume paths.
- Do not start services after restore; native Ubuntu/Docker drills remain required before release.

## File Map

- `homeos/internal/volumearchive/archive_linux.go`: report volume-root UID/GID/mode and write entry UID/GID into schema-2 tar headers.
- `homeos/internal/volumearchive/archive_linux_test.go`: test ownership capture, safe extraction, modes, links, and rejected archive types/paths.
- `homeos/internal/appbackup/backup_linux.go`: write schema 2; keep schema 1 verifiable and add same-directory-FD backup reading helpers only where needed.
- `homeos/internal/appbackup/verify_linux.go`: verify schema 1 and 2, validate schema-specific UID/GID, and expose an internal verifier that accepts an already-open backup directory FD and retains each verified archive FD for restore.
- `homeos/internal/appbackup/restore_linux.go`: preflight app/runtime/volume state, extract all stage trees, journal the transaction, swap, rollback, and recover interrupted work.
- `homeos/internal/appbackup/restore_linux_test.go`: fake executor/app reader cases and injected filesystem/journal failure points.
- `homeos/cmd/homeos-app-backup/main.go`: parse mutually exclusive create/verify/restore/recover modes, require explicit app confirmation, and print non-secret results.
- `homeos/internal/appbackup/backup_linux_test.go`: assert new backups use schema 2 and schema 1 verification remains supported.
- `CHECKLIST.md`, `PLAN.md`, `research/homeos-security-review.md`, `research/backup-recovery.md`: record implemented scope, plaintext limitation, and target-host release gates.
- `homeos/docs/superpowers/specs/2026-11-14-app-volume-restore-design.md`: accepted design and transaction invariants.

## Tasks

### Task 1: Version archive ownership metadata

- [x] Extend the archive writer to serialize numeric UID/GID from opened file and directory stat records; continue zeroing names and stripping special mode bits.
- [x] Make new backup manifests schema version 2 and record volume-root UID/GID/mode; require schema 1 root metadata to be zero and schema 2 root mode to contain only `0777` bits.
- [x] Update archive verification to accept versions 1 and 2, require UID/GID zero for schema 1, and bound schema-2 UID/GID to unsigned 32-bit values.
- [x] Update fixtures and tests to prove schema 2 round-trips ownership, schema 1 remains verifiable, and malformed ownership is rejected by validation.

### Task 2: Safe extraction primitive

- [x] Add a restore primitive that accepts a still-open, already-verified archive FD, an opened private destination directory FD, root UID/GID/mode metadata, and explicit entry/data/path limits; the manager creates a private root-owned archive copy, checks its digest, extracts from it, and rechecks it after extraction.
- [x] Parse tar records in order after digest/structure verification; create directories and regular files with exclusive no-follow `openat`; defer symlinks until all non-symlink entries exist; then apply numeric ownership and safe modes through opened handles. Apply directories deepest-first and apply `fchown` before `fchmod`; use `fchownat(..., AT_SYMLINK_NOFOLLOW)` for symlink ownership.
- [x] Sync each regular file, created directory, and parent directory before returning; reject hardlinks, special types, duplicate or unconfined paths, and UID/GID overflow.
- [x] Test exact file bytes, directory/file modes, UID/GID on Linux, symlink preservation without following, entry bounds, special files, and malicious paths.

### Task 3: Descriptor-pinned app restore transaction

- [x] Open the backup directory once without following symlinks and run the full verifier against that same descriptor; reject schema 1 for restoration.
- [x] Reuse backup preflight logic for effective UID, inactive HomeOS services, stopped Compose state, exact stored manifest/digest, local Docker endpoint, ownership labels, canonical mountpoints, and no running attachments.
- [x] Create a root-owned mode-0700 `.homeos-apprestore-<random>` directory below Docker `volumes`; open it by handle and prove every target volume parent is on the same device before mutation. Require target filesystem free space of at least `sum(DataBytes) + 4096*Entries + ArchiveBytes + 16 MiB` using checked arithmetic and `fstatfs`.
- [x] Extract every archive into a distinct staged data tree; do not rename current volume data until every volume has passed extraction and integrity checks.
- [x] Durably journal `staging`, `swapping`, `rolling-back`, `committed`, and per-volume rename phases using synced temp-file write, atomic rename, and transaction-directory fsync.
- [x] For each volume, persist intent, rename original `_data` to the transaction's old path, fsync both source and destination parents, persist `old-moved`, rename stage to canonical `_data`, fsync both parents, then persist `new-moved`.
- [x] Before commit, recheck that HomeOS is inactive, Compose services remain stopped, and no volume has running attachments.
- [x] On any pre-commit error, roll back from the journal; reconcile crashes between rename and journal update only through the exact old/stage/target inode states. Remove a new target only when the original tree is present and the target is proven to be this transaction's staged tree; retain the transaction if any identity is ambiguous.
- [x] After a durable commit record, preserve restored trees and remove old snapshots; if cleanup is interrupted, recovery finishes cleanup.
- [x] Add `RecoverRestores` that scans transaction names, validates journals and directory identities, rolls back uncommitted transactions, cleans committed transactions, and preserves ambiguous states.

### Task 4: Root-only CLI and adversarial recovery tests

- [x] Add `--restore BACKUP_DIRECTORY --confirm APP_ID` and `--recover-restore`; reject mixed flags and extra positional arguments.
- [x] Require exact confirmation against the verified backup app ID and existing HomeOS app record.
- [x] Complete end-to-end fault-injection coverage for every pre-swap validation/write/fsync failure and rename-parent sync boundary. Added three-volume recovery cases for all 18 durable journal/rename events around the six volume swaps, plus an ambiguous later-volume case that proves rollback preserves foreign and displaced staged paths and does not mutate earlier volumes before rejecting it. A 14-point manager-level journal-publication failure matrix covers every pre-commit journal write in a two-volume restore; a first-write failure exposed and fixed a closed-descriptor cleanup defect. Manager-level injection covers four transaction/staging/archive directory-sync boundaries, plaintext and encrypted archive-copy partial writes, and private snapshot file-sync failures. The extraction primitive also injects partial file writes and file-sync failure. A preflight matrix proves active HomeOS services, running and malformed Compose status, remote Docker contexts, mismatched volume labels, attached volumes, and changed app state/digest/manifest fail without changing either live tree or creating a transaction. Manager-level parent-sync failures cover all four forward rename syncs in the two-volume transaction and recovery-retention behavior after failures at the final staged publication boundary. A child-process crash matrix now exits after each of the four forward rename-parent syncs in a two-volume manager restore (first original rename, first staged publication, second original rename, second staged publication); recovery restores both original device/inode identities and contents at every boundary, then removes the recorded transaction. The focused crash matrix, full `internal/appbackup` suite, and appbackup vet pass in the official Go 1.27.4 Linux container with `/run` mounted as tmpfs. A trusted signed backup restore through the actual CLI and single-volume Docker engine passes in Ubuntu 24.04 WSL. Recovery also passes an opt-in real Docker WSL test that creates a durable two-volume `swapping`/`new-moved` state beneath Docker's actual volume root, runs `--recover-restore` with live Docker inspection, restores both original trees, and leaves the containers stopped. `TestRollbackRestoreProcessExitAfterOriginalRenameCanBeRecovered` separately covers process exit after an original `_data` rename and before parent-directory sync. These tests do not prove native-host power-loss durability. Root-only command-level interrupted-restore recovery now passes in `TestRecoverRestoreCLIRecoversInterruptedVolumeSwap`, and the opt-in real-Docker CLI integration also passes in Ubuntu 24.04 WSL. Native Ubuntu qualification and power-loss drills remain open. Existing unit tests also cover both single-volume rename crash windows, unknown target preservation, resumable committed cleanup, the empty-stage mkdir crash window, source archive mutation detection, commit-sync rollback-intent gating, mount-ID refusal, malformed duplicate-field journal preservation, and rejection of a symlinked transaction path.
- [x] Keep restore/recovery CLI operations from starting or stopping services and print only operation status; argument-combination rejection tests cover incomplete and conflicting create, verify, restore, and recovery modes. Signed-backup CLI tests prove intact bundles verify and tampered archives fail before runtime access. A disposable signed-backup restore test exercises the confirmed CLI against a real Docker volume and confirms the app remains stopped. Both simulated and real-Docker interrupted-swap fixtures confirm `--recover-restore` rolls back two volumes and removes only the recorded transaction while containers stay stopped.
- [x] Run `go test ./...`, `go vet ./...`, amd64/arm64 Linux command builds, amd64/arm64 Debian package builds, package-content checks, and package SHA-256 verification.
- [x] Update status documents; keep native Ubuntu/Docker multi-volume restore and crash-recovery drills open until executed on the target host.

## Plan Self-Review

- Spec coverage: schema compatibility and ownership are Task 1; extraction is Task 2; volume preflight, same-filesystem staging, journaled publication, rollback and recovery are Task 3; confirmation, CLI integration, adversarial tests, builds, docs and target-host gates are Task 4.
- Data-loss boundary: original `_data` directories stay in the transaction directory until a synced commit state is observed; unknown transaction objects are preserved, never deleted.
- Platform scope: this implementation remains Linux-only like the current archive and CLI; no non-Linux restore claim is made.

## Real Docker qualification (2026-11-18)

- [x] Added opt-in disposable Docker integration tests. In Ubuntu 24.04 WSL they generated random HomeOS app IDs, started and stopped real Compose services with two named volumes, backed up both volumes, changed marker files, and restored the original bytes through both the production manager and signed, explicitly confirmed CLI. The tests verified both restored markers, transaction removal and the stopped-app state; cleanup removes only each generated Compose project and volume.
- [ ] Native Ubuntu/Docker qualification and process-crash/power-loss drills remain open; command-level interrupted-restore recovery is covered by `TestRecoverRestoreCLIRecoversInterruptedVolumeSwap` and the opt-in real-Docker CLI integration. WSL Docker qualification is useful integration evidence but does not prove the target host filesystem's durability behavior.

## Follow-up verification (2026-11-15; updated 2026-11-18)

- [x] Added an end-to-end two-volume backup/restore test and a missing-second-volume preflight test that verifies the first volume is unchanged and no restore transaction is created.
- [x] `go test ./internal/appbackup -run "TestRollbackRestore(RecoversMultiVolumeJournalAndRenameBoundaries|PreservesAmbiguousLaterVolumeBeforeChangingEarlierVolumes)$" -count=1` passes on Ubuntu 24.04 WSL.
- [x] New pre-first-rename and interrupted-`journal.next` recovery cases pass, along with the existing 18 multi-volume journal/rename boundaries; full `go test ./internal/appbackup -count=1` and `go vet ./internal/appbackup` pass on Ubuntu 24.04 WSL.
- [x] Full `go test -p 1 -timeout=120s ./cmd/... ./internal/...` and `go vet ./cmd/... ./internal/...` pass after the added rollback cases.
- [x] Added CLI argument-combination tests proving incomplete/conflicting restore, verify, recovery, and create modes are rejected before configuration or runtime operations. `go test ./cmd/homeos-app-backup -count=1`, `go test ./internal/appbackup -count=1`, and `go vet ./internal/appbackup` pass in Ubuntu 24.04 WSL.
- [x] Injected short-write, file-sync, close, atomic-rename, and post-rename directory-sync failures into the journal writer. The tests prove the prior journal remains readable before rename, a failed rename leaves only a private cleanup-safe temporary, and a post-rename sync error returns the visible new state for conservative reconciliation. `go test -p 1 -timeout=120s ./cmd/... ./internal/...` and `go vet ./cmd/... ./internal/...` pass in Ubuntu 24.04 WSL.
- [x] Added real `Manager.Restore` fault injection for failure before its first rename, after an original-volume rename but before parent-directory sync, after staged publication but before parent-directory sync, and during rollback sync. The tests verify original device/inode and live contents, transaction cleanup, and retained-transaction recovery. `go test ./internal/appbackup -run "TestManagerRestoreInjectsRealRenameAndParentSyncFailures" -count=1`, the complete appbackup package suite, and `go vet ./internal/appbackup` pass on Ubuntu 24.04 WSL.
- [x] Added manager-level injection for archive extraction and durable journal writes. A 14-point matrix fails each pre-commit journal publication in a two-volume restore and proves original device/inode and contents are restored. The first point exposed a cleanup bug: the transaction descriptor was closed before its identity was read, leaving the empty transaction behind when the initial journal write failed. Cleanup now inspects/removes the transaction before closing the descriptor. Extraction and journal failures preserve the originals and clean transaction state. The focused matrix, full appbackup tests, full Go command/internal suite, full Go vet, and Linux ARM64 test-package cross-compile pass on Ubuntu 24.04 WSL.
- [x] Added manager-level injection for all three explicit transaction/staging directory fsync boundaries. Each injected error aborts before a live-volume rename, preserves the original trees, and removes the transaction. The focused manager matrix, full Go command/internal suite, full Go vet, and Linux ARM64 appbackup test-package cross-compile pass on Ubuntu 24.04 WSL.
- [x] Added partial archive-copy write failures for plaintext and encrypted backup inputs, private archive snapshot file-sync failures, and extraction primitive partial-write/file-sync failures. Each manager failure occurs before a live-volume rename and verifies originals remain intact with no transaction left behind. The focused package tests, full Go command/internal suite, full Go vet, and Linux ARM64 appbackup test-package cross-compile pass in Ubuntu 24.04 WSL.
- [x] Added end-to-end manager preflight failures for active HomeOS services, running Compose services, remote Docker contexts, mismatched managed-volume ownership labels, and attached volumes. Every case verifies both live volume identities/contents remain unchanged and no transaction directory is created.
- [x] Extended manager preflight coverage to malformed Compose status and an installed app whose state, digest, or stored manifest no longer matches the backup. Every case checks both original live volume identities and contents and confirms no transaction directory is created. The focused preflight test, full `go test ./internal/appbackup -count=1`, and `go vet ./internal/appbackup` pass in the official Go 1.27.4 Linux container with `/run` mounted as tmpfs.
- [x] Added a signed backup CLI verification test using a real generated creator key and a fixture runtime: the command entrypoint accepts the trusted signed archive, then rejects it after archive tampering. Added opt-in command-level real-Docker restore execution with a signed backup, explicit app confirmation, marker verification, stopped-app check, and exact disposable-resource cleanup. Full Go command/internal tests and vet pass; root-only command-level recovery and opt-in real-Docker interrupted-swap CLI recovery pass. Native qualification remains open.
- [x] Built matched `.116` amd64/arm64 Debian packages. Checksums and architecture/version metadata pass; packaged APP-BACKUP, OPERATIONS, RECOVERY and systemd sources match, both architecture binaries identify correctly, and `systemd-analyze verify` passes. Upgraded `.115` to `.116` in Ubuntu 24.04 WSL; package audit is clean, all HomeOS services/timer remain inactive/disabled, and the metadata DB hash is unchanged.
- [x] Re-ran the full Go command/internal suite, `go vet -p 1 ./cmd/... ./internal/...`, and Linux ARM64 appbackup test-package cross-compile after adding manager-level preflight failures for five unsafe states. Built `.117` amd64/arm64 packages, validated checksum sidecars, Debian metadata, packaged docs/unit contents and `systemd-analyze verify`, then upgraded `.116` to `.117` in Ubuntu 24.04 WSL. Package audit is clean; HomeOS services/timer remain inactive/disabled and the metadata DB hash is unchanged.
