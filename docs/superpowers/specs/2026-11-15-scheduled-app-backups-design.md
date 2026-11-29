# Scheduled app-volume backups design

## Goal

Add an opt-in weekly backup job for selected HomeOS apps whose containers are already stopped. It must preserve the existing encrypted backup format and recovery rules while restarting HomeOS services to their prior active state after each run.

## Operator contract

- Scheduling is disabled after package installation. An administrator installs a protected schedule file and explicitly enables `homeos-app-backup.timer`.
- The default timer runs Sundays at 02:00 local system time and catches up once after a powered-off period.
- The schedule file is root-owned mode `0600`, versioned JSON, and names a fixed backup root, an age recipient file, a bounded list of app IDs, and a per-app retention count from 2 through 52.
- The backup root must already exist, be root-owned mode `0700`, and be on a filesystem separate from `/`. The recipient file is root-owned and not group/other writable.
- Every selected app must already be marked stopped in HomeOS, have all Compose services stopped, and have no running volume attachments. A running or uncertain app is skipped and reported as a failure; the scheduler never stops app containers.
- The coordinator records whether `homeos.service` and `homeos-host.service` were active, together with the current Linux boot ID, stops only those services in dependency order, runs each selected backup, and starts previously active services in dependency order even if a backup fails. It never starts a service that was inactive before the run. A marker from an earlier boot is cleared without changing service state.
- A protected `flock` serializes scheduled runs and recovery commands against their shared state journal.
- The coordinator has a bounded stop/start timeout and an unbounded backup runtime with an overall systemd timeout of 12 hours. Failure to inspect or stop services aborts backup work. Restart failures are surfaced as a failed scheduled run.
- Newly created encrypted backups are retained by a bounded per-app count. Pruning uses a root-only schedule state journal, exact backup path/owner/mode/device/inode identities, and descriptor-relative no-follow removal. State transitions make interrupted pruning repeatable; unknown or changed directory identities are preserved and cause a failure.
- The feature adds no API or user interface. Systemd journal records only app IDs and safe outcome summaries, never recipient contents or private identities.

## Components

- `internal/appbackup/schedule_linux.go`: strict schedule/state schemas, root-owned file reading and atomic publication, boot-bound service recovery journal, service controller and scheduled coordinator interfaces, backup loop, identity-bound retention cleanup.
- `cmd/homeos-app-backup-scheduler/main_linux.go`: root-only command that serializes run/recovery with a protected lock, loads fixed configuration, creates the existing backup manager, checks the fixed systemd service states, and delegates the run.
- `deploy/systemd/homeos-app-backup-scheduled.service` and `.timer`: opt-in root oneshot and persistent Sunday timer, with the fixed output root and required Docker/socket access.
- `deploy/build-deb.sh` and `docs/APP-BACKUP.md`: package the coordinator and publish setup, recovery, retention, outage, and failure behavior.

## Failure behavior

Configuration and protected-path validation happen before stopping services. The coordinator captures both service states before mutation. It stops the API before its helper, then starts the helper before the API. Deferred restart attempts use a fresh bounded context, run for every previously active service, and are combined with any backup error. If a process is killed, systemd's post-stop recovery command retries restoration under the same process lock. Recovery markers include the boot ID, so a later boot clears stale intent without overriding service choices made after reboot. The scheduler does not guess whether a partially written backup is complete: the existing create path publishes only complete backups, and incomplete temporary directories are cleaned by that path.

Retention uses a journal with `pendingDelete` entries. The coordinator durably records a candidate backup's path leaf and filesystem identity before removing it; after a crash, it checks the same identity before deletion. A missing pending entry is treated as already deleted. A mismatched path or identity is retained for manual review. The state journal is atomically replaced and synced after each publication or prune transition.

## Verification

Tests use fake systemd and backup dependencies plus temporary protected directories. Cover strict config parsing and file ownership, disabled-by-default systemd installation, service stop/start ordering, pre-existing inactive states, partial stop/start errors, backup failures, running app failures, retention, symlink/path replacement, journal crash recovery, and secret-free diagnostics. Build Linux amd64/arm64 packages and inspect timer/service/config/docs payloads. Native Ubuntu/Docker timer and restore drills remain release gates.

## Self-review

- This is one bounded subsystem: root-local orchestration plus fixed systemd units and operator instructions; no web API, UI, app lifecycle mutation, or new encryption format.
- The app state rule is explicit: only already-stopped apps qualify. Control services are briefly unavailable during each run and are restored to the observed prior state.
- Retention can remove backup data, so it is opt-in, bounded, preceded by durable intent, constrained to recorded direct children of a protected root, and guarded by device/inode identity.
- The timer can run without a configured file only if manually enabled; the command fails before service mutation. Installation does not enable it.
