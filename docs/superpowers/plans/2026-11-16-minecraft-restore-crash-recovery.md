# Minecraft Restore Crash Recovery Implementation Plan

> **For agentic workers:** Implement this plan inline under the user's standing authorization for HomeOS non-UI/UX work. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Make every interrupted Hearthside server-directory restore recover deterministically before Minecraft starts, preserving the prior world and preventing ambiguous folder states from being served.

**Architecture:** Add a strict atomic journal under Hearthside's private state directory and keep all swap paths as validated basenames under the active server's parent. A shared backup-operation lock runs recovery before every serialized backup operation, and the Minecraft systemd unit runs recovery as its first `ExecStartPre`; a one-use boot-bound permit allows only the restore controller's deliberate readiness start while it holds the operation lock. Ambiguous state fails closed and prevents the game server from starting.

**Tech Stack:** Python 3 standard library, Linux `flock`, filesystem `rename`, `fsync`, systemd `ExecStartPre`, pytest.

## Global Constraints

- Hearthside remains the only process that reads backup archives or server/world data.
- HomeOS continues to send only a typed backup ID and exact confirmation; no API, HostRPC, or socket shape changes are required.
- Restore stages on the active server filesystem, checks profile identity and disk space, and produces a verified safety archive before changing the active directory.
- The Minecraft service must not launch while a restore journal is unresolved or filesystem state is ambiguous.
- Recovery may only operate on validated sibling names beneath the resolved server parent; journal data never supplies an absolute path or command.
- The dashboard, gameplay UI, and Minecraft settings remain unchanged.

---

### Task 1: Implement the durable filesystem journal

**Files:**
- Create: `Minecraft server/launcher/restore_transaction.py`
- Create: `Minecraft server/tests/test_restore_transaction.py`

**Interfaces:**
- `persist_journal(journal_path: Path, record: dict[str, object]) -> None` writes a strict schema-1 JSON record through an exclusive mode-0600 temporary file, fsyncs the file, atomically replaces the journal, and fsyncs the state directory.
- `remove_journal(journal_path: Path) -> None` unlinks the journal and fsyncs the state directory.
- `fsync_tree(root: Path) -> None` fsyncs every regular file and directory in a no-follow walk, failing on symlinks, special files, or I/O errors.
- `recover(journal_path: Path, server_path: Path) -> str` validates journal ownership schema, fixed active basename, transaction ID, stage/previous/failed basename formats, and every existing object before applying a deterministic repair; it never follows symlinks.

- [x] Write tests for schema rejection, mode-0600 atomic publication, parent-directory fsync, symlink/special-file refusal, and tree fsync order.
- [x] Write recovery-matrix tests for no mutation (`prepared`, active + stage), old renamed (no active + previous + staged), new renamed (active + previous, staged absent), rollback started (active absent + previous + failed), rollback completed (active + failed, previous absent), committed restore (active + previous), and every impossible combination.
- [x] Run `python3 -m pytest tests/test_restore_transaction.py -q` and confirm the behavior tests fail before implementation.
- [x] Implement strict journal parsing and atomic persistence using only Python standard-library primitives.
- [x] Implement recovery so uncommitted states return the previous directory to the active basename, move a failed new world to the recorded failed basename when necessary, preserve the verified safety archive, and remove the journal only after parent-directory fsync.
- [x] Run `python3 -m pytest tests/test_restore_transaction.py -q` and require all cases to pass.

### Task 2: Connect restore commits and automatic recovery

**Files:**
- Modify: `Minecraft server/launcher/serverkit.py`
- Modify: `Minecraft server/tests/test_restore_backup.py`

**Interfaces:**
- Add `recover_pending_restore() -> str`, which executes under the existing cross-process backup lock and calls `restore_transaction.recover` for the current resolved server directory.
- Add CLI mode `--recover-pending-restore`; it prints the recovery outcome and exits nonzero if the journal is invalid or reconciliation cannot safely finish.
- Extend `serial_backup_operation` to acquire the existing lock, reconcile any pending restore, then invoke the wrapped operation. The recovery CLI entry must skip recursive recovery while it holds that lock.
- Restore journal record fields are exactly: `schema`, `transaction_id`, `phase`, `was_active`, `active_name`, `stage_name`, `previous_name`, and `failed_name`; phases are `prepared`, `new-active`, `ready`, and `rolling-back`.
- Start-permit fields are exactly `schema`, `transaction_id`, and Linux `boot_id`; the permit can be consumed once only when it matches a `new-active` journal for the current boot.

- [x] Add fault-injection tests for interruption after each journal fsync and each directory rename; invoke recovery in a fresh call and verify the resulting active world contains the complete expected old or committed new marker.
- [x] Add tests that recovery runs before later backup operations, one-use permits authorize only the matching current-boot readiness start, and corrupt journals or symlinked swap entries leave the Minecraft service untouched.
- [x] Update `restore_backup` to fsync the extracted tree, persist `prepared` before the first rename, persist `new-active` after the second rename, and persist `ready` only after successful readiness (or after the durable swap when the service was initially inactive).
- [x] Route ordinary readiness failures through the journaled `rolling-back` sequence; preserve failed/restored copies until the rollback state is durably complete.
- [x] Keep the old directory until `ready` is durable; then remove it and the staging root, fsync the parent, and remove the journal last.
- [x] Run `python3 -m pytest tests/test_restore_transaction.py tests/test_restore_backup.py -q`.

### Task 3: Gate Minecraft startup on recovery

**Files:**
- Modify: `Minecraft server/launcher/serverkit.py`
- Modify: `Minecraft server/systemd/minecraft-server-kit.service`
- Modify: `Minecraft server/tests/test_install_recovery.py`
- Modify: `Minecraft server/tests/test_restore_backup.py`

**Interfaces:**
- The first `ExecStartPre` invokes `/usr/bin/python3 /opt/minecraft-server-kit/launcher/serverkit.py --recover-pending-restore` before preflight, RCON setup, or the Java wrapper.
- Recovery exits 0 only when there is no journal or a complete deterministic repair; invalid or ambiguous state exits nonzero so systemd does not execute Minecraft.

- [x] Add a unit contract test that recovery is the first `ExecStartPre` and precedes `ExecStart`; the preflight must acquire the file lock or consume the matching one-use permit when the restore controller holds the lock.
- [x] Add CLI tests for no-journal, successful rollback, committed restore cleanup, and corrupt-journal failure exit behavior.
- [x] Run the focused restore and install-recovery tests.
- [x] Verify both Hearthside systemd units with `systemd-analyze verify` in Ubuntu 24.04 WSL.

### Task 4: Document recovery and release evidence

**Files:**
- Modify: `homeos/docs/superpowers/specs/2026-11-16-minecraft-homeos-backup-restore-design.md`
- Modify: `homeos/docs/RECOVERY.md`
- Modify: `homeos/docs/OPERATIONS.md`
- Modify: `Minecraft server/homeos_adapter/README.md`
- Modify: `PLAN.md`
- Modify: `CHECKLIST.md`

- [x] Replace the current unjournaled-restore limitation with exact automatic boot recovery behavior, operator steps for an invalid journal, preserved-copy locations, and the fact that ambiguous states block Minecraft startup.
- [x] Run the full Hearthside Python suite, the HomeOS Go suite, focused `go vet`, OpenAPI YAML parsing, installer shell syntax, and both affected unit verifiers. The full Python suite reported 157 passes and one WSL environment failure: the distro exposes `/` as mode `0777`, which the root-helper correctly rejects. Focused restore/recovery tests pass 33/33.
- [ ] Install/reinstall the updated Hearthside files in a disposable Ubuntu 24.04 WSL kit instance. A fresh RC.32 Debian package-install smoke now passes in a disposable Ubuntu 24.04 container with dependencies, checksum verification, and first-install no-server guards; the container was removed. Full WSL kit installation/reinstallation and boot-recovery qualification remain open because no Hearthside kit is installed in the WSL distro.
- [x] Record unresolved native Ubuntu, storage-device, real-world data, forced power-loss, and target-hardware drills as release gates; do not describe WSL fault injection as proof of physical power-loss durability.

## Self-review

- The data-path boundary stays inside Hearthside; HomeOS does not gain a filesystem API.
- The journal contains validated sibling names, not arbitrary paths, and malformed or contradictory state prevents startup.
- Every directory transition is paired with durable journal and parent-directory fsync ordering, with recovery tests for interrupted boundaries.
- The verified pre-restore archive remains an independent rollback copy while the swap transaction is unresolved.
- A simulated exception/fault-injection test demonstrates deterministic software recovery but does not replace a real power-cut drill on the supported target filesystem.
