# Scheduled app-volume backups Implementation Plan

> **For agentic workers:** Implement this plan inline in task order. Steps use checkbox syntax for tracking.

**Goal:** Add an opt-in weekly root-local service that creates encrypted backups for selected apps already stopped in HomeOS and safely prunes only the configured number of verified scheduler-owned backup directories.

**Architecture:** A versioned root-only JSON file defines app IDs, the fixed backup root, recipient file, and retention count. A standalone scheduler command captures and pauses only HomeOS service units, uses the existing stopped-app backup manager, then restores prior service activity; a durable root-only state file journals retention and interrupted prune work. A disabled-by-default systemd timer invokes the fixed command weekly.

**Tech Stack:** Go 1.27 Linux, existing `internal/appbackup`, `golang.org/x/sys/unix`, systemd oneshot/timer units, existing age-encrypted schema-3 backups.

## Global Constraints

- Require root and exact `/usr/bin/systemctl` and `/usr/bin/docker` paths.
- Schedule configuration is `/etc/homeos/backup-schedule.json`, root-owned mode `0600`; reject symlinks, duplicate JSON fields, unknown fields, malformed IDs, and unbounded lists.
- Require a pre-existing root-owned mode-`0700` backup root on a filesystem separate from `/` and a root-owned recipient file not writable by group or other users.
- Use the existing encrypted backup format; do not put a private age identity on the server.
- Back up only apps already marked stopped whose full Compose service set is stopped and whose volumes have no running attachments.
- Pause and restart only `homeos.service` and `homeos-host.service`, restoring only services observed active before the run.
- Do not enable the timer during package installation; default schedule is Sunday at 02:00 local time with persistent catch-up.
- Retain 2 through 52 backups per app; remove only root-state-recorded direct child directories after device/inode checks.
- Do not add API, UI, app stop/start operations, or remote scheduler controls.

---

### Task 1: Define strict schedule configuration and protected state files

**Files:**
- Create: `internal/appbackup/schedule_linux.go`
- Create: `internal/appbackup/schedule_linux_test.go`

**Interfaces:**
- `type ScheduleConfig struct { Version int; BackupRoot string; RecipientFile string; AppIDs []string; RetainPerApp int }` with JSON names `version`, `backupRoot`, `recipientFile`, `appIds`, `retainPerApp`.
- `func LoadScheduleConfig(path string) (ScheduleConfig, error)` requires a root-owned protected regular file, bounded size, strict JSON, normalized absolute paths, unique manifest-valid app IDs, 1–64 app IDs, and retention 2–52.
- `type ScheduleState struct { Version int; Backups []ScheduledBackup; Recovery *ServiceRecoveryRecord }`; each scheduled backup records app ID, direct-child backup leaf, created timestamp, device, inode, and pending-delete intent. The recovery record stores prior service activity, timestamp, and Linux boot ID.
- State read validates ownership/mode, duplicate entries, app IDs, direct-child leaf syntax, timestamps, device/inode identities, and the recovery record. State write uses a root-owned mode-`0600` temp file, fsync, atomic rename, and parent-directory fsync.

- [x] Add tests for config schema, normalized paths and IDs, duplicate IDs/JSON keys, unknown fields, symlink, and protected modes.
- [x] Add tests for atomic state serialization round-trip and malformed/duplicate state rejection.
- [x] Implement strict bounded config/state parse and protected descriptor-relative file access.
- [x] Run `go test ./internal/appbackup -run Schedule -count=1`.

### Task 2: Implement safe retention and crash-repeatable pruning

**Files:**
- Modify: `internal/appbackup/schedule_linux.go`
- Modify: `internal/appbackup/schedule_linux_test.go`
- Reuse: `internal/appbackup/restore_linux.go` `removeTreeAtExpected` after checking its exact contract.

**Interfaces:**
- `func PruneScheduledBackups(root string, statePath string, config ScheduleConfig) error` sorts per-app state by creation time, marks excess records pending in a synced state write, removes only exact root-owned mode-`0700` directories whose device/inode match, then removes completed pending entries and atomically writes state.
- Orphan directories not listed in state are never deleted. A missing pending-delete leaf is treated as already removed. Any replacement or mismatch stops that prune and retains the entry.

- [x] Test retention ordering and independent per-app limits.
- [x] Test missing pending leaf and changed directory identity; replacement paths are preserved.
- [x] Implement pending-delete journal transitions with synced intent and descriptor-relative deletion.
- [x] Run schedule retention tests under Linux.
- [x] Add deterministic state-write and directory-delete interruption injection; verify that delete intent is durable before removal, recoverable after interrupted deletion or final-state-write failure, and nested mounts are rejected in Ubuntu 24.04 WSL.
- [ ] Repeat the nested-mount adversarial pruning drill on a disposable native Ubuntu host.

### Task 3: Coordinate service pause, backup, and restoration

**Files:**
- Modify: `internal/appbackup/schedule_linux.go`
- Modify: `internal/appbackup/schedule_linux_test.go`

**Interfaces:**
- `type UnitController interface { ActiveState(context.Context, string) (string, error); Stop(context.Context, string) error; Start(context.Context, string) error }`.
- `type ScheduledBackupRunner interface { Create(context.Context, string, string) (string, error) }`.
- `type Scheduler struct { Config ScheduleConfig; StatePath string; Units UnitController; Backups ScheduledBackupRunner; StopTimeout, StartTimeout time.Duration }`.
- `func (s Scheduler) Run(ctx context.Context) error` validates all paths before service mutation, accepts only `active`/`inactive` states, stops active API then helper, attempts each configured app while collecting safe app-specific failures, restores helper then API only if previously active, records each published backup before retention, and joins restart/backup errors.

- [x] Test inactive/prior-active service states, stop/start order, stop failure, backup failure, recovery idempotency, stale boot markers, and successful publication.
- [x] Implement bounded state capture and deferred restart using a fresh cleanup context; systemd post-stop retries restoration after an interrupted process.
- [x] Journal each complete published backup before retention runs.
- [x] Run `go test ./internal/appbackup -run Schedule -count=1`.
- [x] Add deterministic cancellation and repeated service-start failure coverage; confirm canceled work uses a fresh cleanup context and preserves the recovery journal until both prior-active units restart.
- [ ] Exercise cancellation and repeated service-start failures with live systemd/Docker on a disposable native Ubuntu host.

### Task 4: Add root-only scheduler command and fixed systemd units

**Files:**
- Create: `cmd/homeos-app-backup-scheduler/main_linux.go`
- Create: `cmd/homeos-app-backup-scheduler/main_linux_test.go`
- Create: `deploy/systemd/homeos-app-backup-scheduled.service`
- Create: `deploy/systemd/homeos-app-backup.timer`
- Modify: `deploy/build-deb.sh`

**Interfaces:**
- Command accepts no arguments and reads only `/etc/homeos/backup-schedule.json`, `/var/lib/homeos-app-backup/schedule-state.json`, `/var/lib/homeos/homeos.db`, `/var/lib/homeos-projects`, `/mnt/homeos-backups`, `/etc/homeos/backup-recipients.txt`, `/usr/bin/systemctl`, and `/usr/bin/docker`.
- Production unit uses `Type=oneshot`, root identity, `UMask=0077`, `TimeoutStartSec=12h`, local systemd service protections, and the required writable backup/state paths. Timer uses `OnCalendar=Sun *-*-* 02:00:00`, `Persistent=true`, and is not enabled during package install.
- Package setup creates the root-owned scheduler state directory but does not create or populate schedule credentials/configuration.

- [x] Test root/argument gates, fixed service/action allowlists, scheduler lock serialization, and backup preflight requirements.
- [x] Add fixed service/timer units with hardening, timeout and persistent calendar; installation does not enable the timer.
- [x] Add command to package build and create protected state directory in package post-install.
- [x] Run command tests and cross-build all commands for Linux amd64/arm64.

### Task 5: Document setup, recovery, and verify packages

**Files:**
- Modify: `docs/APP-BACKUP.md`
- Modify: `docs/OPERATIONS.md`
- Modify: `deploy/PACKAGE.md`
- Modify: root `CHECKLIST.md` and `PLAN.md`

- [x] Document schedule configuration, recipient provisioning, separate output mount, timer activation, outage window, already-stopped-app rule, retention, monitoring, recovery and disable steps.
- [x] Run full `go test -p 1 -timeout=120s ./cmd/... ./internal/...` and `go vet ./cmd/... ./internal/...`.
- [x] Cross-build Linux amd64/arm64, verify systemd units in a temporary Linux unit root, build matched Debian packages, and validate checksums, metadata and payload contents.
- [x] Record native Ubuntu/Docker timer, multi-volume restore, power-loss retention replay and service restart drills as release gates.
