# Portable App Import Crash Recovery Implementation Plan

> **For agentic workers:** Follow the tasks in order. Keep every recovery decision bound to the durable journal and verified inode identities.

**Goal:** Recover interrupted encrypted subtree imports by rolling back before a durable commit and finishing cleanup after commit.

**Architecture:** Replace the unjournaled `.homeos-import-*` stage with `.homeos-appimport-<id>` transaction directories containing a synced `journal.json` and a staged `payload/`. Share the existing restore flock, verify the exact installed manifest and managed Docker volume during recovery, and add a separate root-only `--recover-import` command. Unknown or ambiguous objects remain untouched.

**Tech Stack:** Go, Linux `openat`/`renameat2`, `fsync`, Docker Compose inspection, existing `appbackup` and `volumearchive` code.

## Global Constraints

- Require root and inactive HomeOS services for import and recovery.
- Never start app services, merge data, overwrite a non-empty target, or accept host paths from the journal.
- Bind journal targets to exact installed app ID/digest, signed `volumeExports`, HomeOS Docker labels and inode identities.
- Reuse `.homeos-apprestore.lock`; preserve unknown, malformed and ambiguous transaction contents.
- Keep old unjournaled `.homeos-import-*` paths blocked for manual inspection.
- Add regression and disposable real-Docker verification; do not use installed household data.

---

### Task 1: Define and persist the import journal

**Files:**
- Create: `internal/appbackup/import_journal_linux.go`
- Modify: `internal/appbackup/backup_linux.go`
- Modify: `internal/appbackup/import_linux.go`
- Create: `internal/appbackup/import_journal_linux_test.go`

**Interfaces:**
- Add `portableImportJournal` with schema version, ID, app ID/digest, export name, volume name, relative subpath, state, creation time, original target identity/metadata, and payload identity.
- Add `Manager.RecoverImports(context.Context) error` in Task 2.
- Add private `portableImportFilesystemOperations` for injected rename, directory sync, archive extraction, journal write, and identity-checked removal.

- [x] Implement strict schema/ID/state/relative-subpath validation; allow missing payload identity only in the initial `staging` journal.
- [x] Implement atomic journal persistence through `journal.next`, mode `0600`, complete write, file sync, rename, and transaction-directory sync. Failures before rename leave the old journal intact; if directory sync fails after rename, return an error and require the caller to stop so recovery can follow the complete visible journal. The persistent outcome after power loss remains unqualified.
- [x] Add tests for valid journals, unknown/trailing JSON, bad identifiers/subpaths, illegal state/identity combinations, unsafe journal files, and interrupted `journal.next` publication. Injected create, partial-write, file-sync, close, rename, and directory-sync errors verify the visible journal and temporary-file state.
- [x] Verify `go test ./internal/appbackup ./cmd/homeos-app-backup -count=1` and focused `go vet` pass in an official Go 1.27.4 Linux container with `/run` mounted as tmpfs.

### Task 2: Journal portable import publication

**Files:**
- Modify: `internal/appbackup/import_linux.go`
- Modify: `internal/appbackup/restore_linux.go`
- Modify: `internal/appbackup/import_linux_test.go`

**Interfaces:**
- Replace the import stage at `.homeos-import-<token>` with `.homeos-appimport-<id>/payload` and a journal.
- Keep the selected target path solely in `volumeExports`; store only its logical volume name and declared relative subpath.

- [x] Create and sync the protected transaction directory, write initial `staging` journal, create/sync `payload`, then persist its device/inode before extraction.
- [x] After bounded extraction, persist `ready`; before the exchange, recheck target, app state, Compose state, volume attachment, transaction ID and payload ID, then persist `swapping`.
- [x] Exchange `payload` with the existing empty target, sync both parents, validate both inode identities, and persist `committed` before deleting the old empty target.
- [x] Make commit cleanup idempotent; after `committed`, preserve the imported target and retain the transaction journal if cleanup or directory sync fails.
- [x] Update the shared conflicting-transaction detector to block new volume operations on both `.homeos-appimport-*` journals and legacy `.homeos-import-*` directories.
- [x] Add injected-failure coverage at each journal publication, extraction, exchange, parent-sync, commit, and cleanup boundary; assert the target and transaction are either recoverable or preserved without touching siblings. The matrix covers initial/payload/ready/swapping/commit journal writes, extraction, atomic exchange, post-exchange parent sync, committed old-target removal, and committed cleanup directory sync. Every case runs recovery and checks the target state, sibling preservation, and transaction cleanup/preservation. Low-level journal publication failures are covered separately in Task 1. Native Ubuntu, power-loss, and real storage fault qualification remain open.

### Task 3: Add deterministic import recovery and CLI

**Files:**
- Modify: `internal/appbackup/import_journal_linux.go`
- Modify: `internal/appbackup/import_journal_linux_test.go`
- Modify: `cmd/homeos-app-backup/main.go`
- Modify: `cmd/homeos-app-backup/main_linux_test.go`

**Interfaces:**
- Add root-only CLI mode `homeos-app-backup --recover-import` with no positional arguments or extra restore/export/import/identity options.
- `RecoverImports` takes the same global app restore lock as import and full-volume recovery.

- [x] Recover `staging`/`ready` only when the target is still the recorded empty inode; remove only the verified private transaction.
- [x] For `swapping`, remove staged data when exchange never happened; if exchange happened, reverse it, sync both parents, verify the original empty target is back, then remove only the imported stage.
- [x] For `committed`, preserve the staged inode at the target and finish removal of only the recorded old empty directory and transaction.
- [x] Reject and preserve mismatched app digest, missing/removed app, changed Docker volume, changed target parent/mount, running attachment, malformed journal, unexpected child paths, non-empty old target, or unknown identities. Focused tests now cover changed app digest, foreign volume labels, running attachment, malformed journal, unexpected transaction entries, non-empty target, and ambiguous target identity; other invalid paths are guarded by recovery's exact manifest/volume/parent/mount and inode checks.
- [x] Leave legacy `.homeos-import-*` trees untouched and report that they require manual inspection; the focused test verifies legacy payload bytes remain unchanged.
- [x] Test every recovery layout, ambiguous identity preservation, repeated recovery idempotence, root/service/lock gates, and exact CLI option conflicts. The focused app-backup/CLI suites cover staging/ready/swapping/committed layouts, repeated committed recovery, ambiguous and malformed identity preservation, legacy-stage preservation, non-root refusal, active HomeOS service refusal, lock contention, and conflicting CLI arguments.

### Task 4: Process-exit and real-Docker qualification

**Files:**
- Modify: `internal/appbackup/syncthing_disposable_test.go`
- Modify: `docs/superpowers/plans/2026-11-20-portable-import-crash-recovery.md`

- [x] Add import-path child-process exits during partial extraction, transaction-parent sync, and remaining intermediate file/directory syncs; these boundaries are covered by the ten-point disposable real-Docker crash matrix below, which verifies recovery at each resulting transaction layout.
- [x] Opt-in WSL disposable Docker child process exits after initial staging journal, `ready`, `swapping`, actual `RENAME_EXCHANGE`, and target-parent sync. Fresh recovery rolls each uncommitted transaction back to the empty target and preserves sibling config.
- [x] Opt-in WSL disposable Docker child process exits immediately after `committed` and immediately after old-target deletion. Fresh recovery preserves imported data and finishes transaction cleanup in both layouts.
- [x] Add a child-process exit immediately after recovery removes an uncommitted staged tree; a fresh manager run safely completes rollback and preserves the target and sibling data.
- [x] Extend the opt-in disposable Syncthing+Quantum Docker qualification: child importers exit at ten publication, extraction, sync, and cleanup boundaries on real managed volumes. New manager runs roll back pre-commit states and preserve post-commit data; stopped-service and sibling-data checks pass. This includes partial extraction, actual archive extraction before `ready`, post-exchange transaction-parent sync, and both post-commit cleanup boundaries. Run passed on Ubuntu 24.04 WSL with disposable Docker in 140.75 seconds.
- [x] Extend the real-Docker crash test to invoke the packaged CLI at each covered boundary. The opt-in Ubuntu 24.04 WSL test now calls the installed `/usr/lib/homeos/homeos-app-backup --recover-import` command after each injected import-process exit, using a separate protected temporary SQLite database seeded with the exact stopped app manifest. The ten-boundary disposable Syncthing+Quantum Docker qualification passes in 138.45 seconds; rollback, committed-data retention, sibling preservation, stopped services, and transaction cleanup are verified. The system had HomeOS package `0.1.167`; no `filesqa` Docker volumes or `.homeos-appimport-*` transactions remained after the run. This verifies the packaged recovery command on WSL, not native Ubuntu or power-loss durability.
- [x] Run focused appbackup/CLI tests, the full Go suite, full vet, OpenAPI parsing, and disposable Docker qualification in Ubuntu 24.04 WSL. Native Ubuntu filesystem and power-loss qualification remain open.

### Task 5: Document and release

**Files:**
- Modify: `docs/APP-BACKUP.md`
- Modify: `docs/DATA-GOVERNANCE.md`
- Modify: root `PLAN.md`
- Modify: root `CHECKLIST.md`
- Modify: `dist/RELEASE-CURRENT.md`

- [x] Document the separate `--recover-import` command, rollback/commit outcomes, ambiguous-path preservation, legacy stage limitation and stopped-app behavior.
- [x] Build matched amd64/arm64 `.166` packages; validate checksums, metadata, embedded APP-BACKUP documentation and systemd units.
- [x] Upgrade only the inactive `.165` Ubuntu 24.04 WSL installation; verify package audit, unchanged database hash and disabled/inactive services.
- [ ] Keep native Ubuntu, power-loss durability, and any pre-existing legacy `.homeos-import-*` cleanup as explicit open gates.
