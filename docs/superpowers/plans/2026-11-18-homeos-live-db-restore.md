# HomeOS Live Metadata Database Restore Implementation Plan

> **For agentic workers:** Execute this plan inline using the approved design in `homeos/docs/superpowers/specs/2026-11-18-homeos-live-db-restore-design.md`. Keep each task fixture-only and run its focused tests before the next task.

**Goal:** Install a fully verified encrypted HomeOS metadata backup at the fixed live SQLite path with retained rollback, deterministic crash recovery, and explicit operator acceptance.

**Architecture:** A root-only CLI verifies and stages the incoming database before any live-path change. A root-owned lock and transient systemd masks prevent concurrent HomeOS activation; a durable identity-bound journal plus same-filesystem `RENAME_EXCHANGE` makes the file swap recoverable. API startup runs a privileged recovery gate before opening SQLite; explicit rollback and accept modes retain operator control over the prior database.

**Tech Stack:** Go, `modernc.org/sqlite`, `golang.org/x/sys/unix`, systemd unit files, Debian package scripts.

## Global Constraints

- Live target is always `/var/lib/homeos/homeos.db` in production; no command-line target override exists.
- Mutating modes require effective UID 0 and `--confirm-live-database`.
- `restore-live` requires `homeos.service` and `homeos-host.service` inactive before and after lock acquisition; it never stops or starts either service.
- All restore, rollback, and recovery tests use a disposable temporary state directory and fake service controller.
- No mutation follows symlinks or acts on a file without matching the durable journal's device/inode/size/digest identity.
- Services remain disabled or inactive throughout WSL package qualification; never restore the installed database.
- A committed prior database remains until the operator explicitly runs `accept-live` after verifying HomeOS startup and SQLite integrity.

---

### Task 1: Add strict command modes and fixture seams

**Files:**
- Modify: `homeos/cmd/homeos-db-backup/main.go`
- Create: `homeos/cmd/homeos-db-backup/live_restore_linux.go`
- Test: `homeos/cmd/homeos-db-backup/main_linux_test.go`
- Create: `homeos/cmd/homeos-db-backup/live_restore_linux_test.go`

**Interfaces:**
- Add `--confirm-live-database` boolean and modes `restore-live`, `recover-live`, `rollback-live`, and `accept-live`.
- Introduce a private `liveRestoreConfig` with `stateDir`, `journalName`, `units`, and injected fault callback; production construction fixes the database target to `config.DefaultStateDir/homeos.db` and systemd unit names to `homeos.service` and `homeos-host.service`.
- Add a `liveRestoreUnits` interface with `ActiveState`, `RuntimeMasked`, `MaskRuntime`, and `UnmaskRuntime`; the production implementation invokes only the fixed `/usr/bin/systemctl` path and the two fixed unit names.
- Keep the current `snapshot`, `create`, `verify`, and staging-only `restore` flag contracts byte-for-byte compatible.

- [x] Add mode-contract tests for required confirmation, contradictory options, fixed `--database`, output options, bundle/identity misuse and unrelated trust/key settings. The CLI rejects positional arguments before opening paths.
- [x] Require effective UID 0 in every mutating operation and use fake unit controllers to prove active-unit rejection leaves fixture state untouched.
- [x] Implement strict mode parsing and fixed production paths; reject unknown arguments before opening backup or state paths.
- [x] Run focused HomeOS DB-backup mode and live restore tests.

### Task 2: Implement protected journal and identity-bound recovery matrix

**Files:**
- Create: `homeos/cmd/homeos-db-backup/live_restore_linux.go`
- Test: `homeos/cmd/homeos-db-backup/live_restore_linux_test.go`

**Interfaces:**
- Persist a strict version-1 `liveRestoreJournal` containing transaction ID, phase, live/stage/rollback basenames, and complete old/new file identities (device, inode, size, SHA-256, UID, GID, mode).
- Phases are `prepared`, `exchanged`, and `committed`; recovery of `prepared` or `exchanged` restores the old DB, while `committed` preserves the new DB and exact old rollback file.
- Journal write uses root-owned mode `0600` exclusive temporary file, file fsync, atomic same-directory rename, then directory fsync; journal reads reject symlink, wrong owner/mode, unknown JSON fields, invalid names, and trailing data.
- No journal field contains an absolute path or executable name; every operation is descriptor-relative to one verified state-directory file descriptor.

- [x] Add durable-boundary recovery tests for masking, rollback snapshot publication, prepared, exchanged, committed, rollback exchange and accept cleanup. Ambiguous file identities fail closed and retain the journal.
- [x] Add journal parser tests for unknown fields, invalid phase/transaction/digest, oversized JSON, wrong owner/mode, symlink, hardlink and trailing JSON.
- [x] Implement no-follow file inspection, hashing with before/after `fstat` identity checks, durable journal replacement, and no-follow cleanup of only journal-authorized files.
- [x] Run focused journal/recovery tests as part of the command package suite.

### Task 3: Implement verified restore with an atomic exchange

**Files:**
- Modify: `homeos/cmd/homeos-db-backup/live_restore_linux.go`
- Test: `homeos/cmd/homeos-db-backup/live_restore_linux_test.go`

**Interfaces:**
- Implement `restoreLiveDatabase(ctx, bundlePath, identityPath string, config liveRestoreConfig) error`.
- Verify exact backup members, trusted Ed25519 signature, ciphertext digest, age decryption, and SQLite integrity before creating any state-directory stage.
- Require a real protected state directory and exact existing live DB owner/group/mode; reject any `homeos.db-wal` or `homeos.db-shm` entry, including symlink or non-regular objects.
- Create a consistent rollback DB with the existing SQLite snapshot helper; preserve it mode `0600`, fsync it and the state directory, and record its identity before exchange.
- Copy verified plaintext into a unique exclusive same-directory stage file; verify SQLite integrity again; apply the old DB's exact UID/GID/mode; record its identity; persist `prepared` journal; exchange only with `unix.RENAME_EXCHANGE`; verify identities; fsync directory; persist `committed`.
- Acquire `appbackup.DefaultMaintenanceLockPath` before checks/mutation; this is the existing lock shared with scheduled backups and app-runtime operations. Runtime-mask the fixed service units while this lock is held; remove only transaction-owned masks on clean completion. Do not stop/start services or change persistent enablement.

- [x] Build signed age-encrypted fixtures from disposable SQLite databases and assert committed rows appear in the replacement and preserved rollback fixtures. Existing backup tests separately verify committed WAL rows survive `VACUUM INTO`; live restore deliberately refuses present WAL/SHM sidecars.
- [x] Test active services, maintenance-lock contention, tampered bundle, SQLite sidecar, unsafe journal and unexpected live DB changes. The shared encrypted-backup verifier covers signature, identity, decryption and integrity failures before state mutation.
- [x] Implement staging, pre-mutation bundle verification, rollback snapshot, exact identity journaling, atomic exchange, service masking, and fail-closed cleanup.
- [x] Run focused live restore success, rejection, exchange and recovery tests.

### Task 4: Add explicit recovery, rollback, accept, and startup gate

**Files:**
- Modify: `homeos/cmd/homeos-db-backup/live_restore_linux.go`
- Modify: `homeos/cmd/homeos-db-backup/main.go`
- Modify: `homeos/deploy/systemd/homeos.service`
- Test: `homeos/cmd/homeos-db-backup/live_restore_linux_test.go`
- Test: `homeos/deploy/systemd` unit contract tests

**Interfaces:**
- `recover-live` verifies and deterministically rolls back every incomplete transaction before SQLite opens; a committed journal is validated and left intact.
- `rollback-live` requires confirmation and inactive services, then atomically exchanges the exact retained old DB back to the live name and records the rolled-back terminal state.
- `accept-live` requires confirmation and inactive services; it runs SQLite `integrity_check`, verifies the journal and exact rollback identity, then removes only the retained rollback DB and journal with directory fsync.
- Add `ExecStartPre=+/usr/lib/homeos/homeos-db-backup --mode recover-live` before `homeosd` in `homeos.service`; the `+` prefix runs only this fixed recovery check with the privileges needed by root-owned journal files.

- [x] Add injected interruption tests at durable restore, rollback and accept boundaries and call recovery in fresh invocations.
- [x] Assert recovery preserves complete old/new SQLite rows and retains ambiguous changed identities; all tests use disposable paths.
- [x] Add rollback/accept success and interruption tests plus inactive-service checks.
- [x] Assert the privileged recovery gate precedes `ExecStart` and the daemon.
- [x] Run focused restore/recovery tests and verify the packaged systemd unit.

### Task 5: Document recovery, package, and qualify

**Files:**
- Modify: `homeos/docs/APP-BACKUP.md`
- Modify: `homeos/docs/OPERATIONS.md`
- Modify: `homeos/docs/SECURITY.md`
- Modify: `homeos/deploy/build-deb.sh`
- Modify: `homeos/docs/superpowers/specs/2026-11-18-encrypted-homeos-db-backup-design.md`
- Modify: `homeos/docs/superpowers/plans/2026-11-18-homeos-live-db-restore.md`
- Modify: `PLAN.md` and `CHECKLIST.md`

- [x] Document exact root-only CLI invocations and the maintenance-window sequence: stop both units, verify the signed bundle, restore, start normally for health review, then explicitly accept or roll back while both units are inactive.
- [x] Document startup recovery, ambiguity blocking, WAL/SHM refusal, rollback retention and that the tool never starts services.
- [x] Run focused command tests, the full Go suite and `go vet -p 1 ./...`.
- [x] Build matched amd64/arm64 Debian packages, verify checksum sidecars/metadata/embedded docs/systemd unit, and upgrade amd64 `.108` in Ubuntu 22.04/24.04 WSL with all HomeOS services disabled/inactive.
- [x] Verify the Ubuntu 24.04 WSL package upgrade leaves the existing metadata DB hash unchanged. Never invoked live restore/rollback/accept against an installed database.
- [x] Record native power-loss, real target host, production key custody and a real operator restore rehearsal as external release gates; the feature and full project are not labeled 100% qualified.

## Self-review

- The five tasks cover every approved design requirement: strict CLI, full backup verification, exact live-path boundary, retained consistent rollback DB, atomic same-filesystem exchange, crash recovery before startup, explicit rollback/accept, service activation protection, tests, docs and package checks.
- The command boundary introduces no HTTP routes, no host shell or database path input, and no automatic service start or stop.
- Every mutation and recovery assertion is fixture-only. The installed WSL database may only be read for upgrade-hash qualification.
- Native power-loss qualification remains an explicit external gate because WSL cannot prove target filesystem durability.

## Follow-up safety review (2026-11-18)

- An independent review found a crash window when only the first runtime systemd mask had been created. The journal recorded ownership before both mask operations, but recovery required both masks even while still in the pre-mutation `masking` phase.
- Recovery now permits partial masks only in the `masking`, `committed`, or `rolled-back` phases, where the live database is untouched or durably terminal. It removes only masks that are present and covered by the transaction's durable `MaskHeld` intent. Phases that may exchange or remove the live/rollback database continue to require both masks.
- Fixture tests prove first-mask interruption removes the partial mask and journal without changing the database, while a partial mask is rejected for a mutation-capable phase. Focused command tests, the full Go command/internal suite, and vet pass.
- Matched `.121` amd64/arm64 packages validate; the amd64 package upgraded `.120` in Ubuntu 24.04 WSL with a clean package audit, services/timer inactive and disabled, and the existing database hash unchanged. No live database restore, rollback or acceptance was run.
- Matched `.122` amd64/arm64 packages add fixture-only CLI execution coverage for snapshot, encrypted create, verify and staging restore. Invalid live-mode arguments are exercised before production paths are loaded. The full Go command/internal suite, vet, ARM64 test-binary cross-compile, OpenAPI parsing, package checksums/metadata, embedded-doc comparisons, systemd verification and safe `.121`→`.122` WSL upgrade pass; the installed database hash is unchanged and services/timer remain inactive/disabled. No live database restore, rollback or acceptance was run.
- Matched `.123` amd64/arm64 packages add a pre-exchange state-directory path identity check. A fixture replaces the configured state-directory path after staging and proves restore refuses to exchange through its pinned descriptor; after restoring the original path, fixture recovery succeeds with the old database intact. The full Go command/internal suite and vet pass; package checksums/metadata, systemd verification and safe `.122`→`.123` WSL upgrade pass with a clean package audit, unchanged installed database hash, and services/timer inactive/disabled. No live database restore, rollback or acceptance was run.
- Native systemd activation races, filesystem power-loss behavior, production key custody, and a real operator restore rehearsal remain external release gates.
