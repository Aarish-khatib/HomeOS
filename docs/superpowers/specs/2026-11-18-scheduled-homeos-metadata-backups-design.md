# Scheduled HomeOS metadata backups design

## Status

Implemented in source and covered by focused scheduler tests. Matched package rebuild and WSL installation are complete; the actual metadata scheduler remains opt-in and has not been run because no household schedule/key configuration is provisioned. Native qualification remains open. This is an optional extension to the approved disabled-by-default scheduled app-backup path.

## Goal

Let the existing weekly scheduler create encrypted and creator-signed HomeOS database bundles alongside selected stopped-app backups, with independent bounded retention and crash-safe deletion. Keep the new behavior opt-in in the root-owned schedule file.

## Operator contract

- A schedule with no `metadataRetain` setting continues to run app-volume backups only.
- Setting `metadataRetain` to an integer from 2 to 52 enables one encrypted/signed metadata bundle per run, using the existing root-managed age recipients/signing key, protected backup root, `/run` tmpfs plaintext snapshot, and database-read group.
- Metadata creation runs only after both HomeOS services are inactive, as part of the existing maintenance window. It never modifies the live database or stops app containers.
- The published bundle is recorded by exact directory name, creation time, device, and inode in the existing scheduler state file. Retention is independent from app retention and removes only older scheduler-recorded metadata bundles after writing durable `pendingDelete` intent.
- A partial create is not inventoried. The database command publishes only a complete bundle. Unknown bundle names, symlinks, changed inodes, or unexpected owners/modes fail closed and preserve data for manual review.
- Metadata backup failure is reported as a scheduled-run failure while the scheduler continues the configured app backups and restores HomeOS service states to their prior values.
- The timer and service remain disabled by package installation. No API or UI is added.

## Components

- `internal/appbackup/schedule_linux.go`: optional config field, metadata backup state rows, separate identity-bound pruning, and a typed optional runner operation. Keep the current state version and accept existing v1 schedule/state files without edits.
- `cmd/homeos-app-backup-scheduler/main_linux.go`: preflight signing/recipient/root/tmpfs requirements before stopping services; invoke the installed `homeos-db-backup --mode create` only after the maintenance window begins; validate the returned name and directory identity before journaling it.
- `internal/appbackup/schedule_linux_test.go` and scheduler command tests: disabled default, enabled-retention validation, database command arguments, failure continuation, independent retention, interrupted-delete retry, changed-inode preservation, and no accidental app-backup pruning.
- `docs/backup-schedule.example.json`, `docs/APP-BACKUP.md`, and package checks: describe the optional setting, independent retention, encryption/signature/key custody, and current native-host gates.

## Failure behavior

- Malformed or out-of-range `metadataRetain` rejects the schedule before service mutation.
- Missing/invalid signing key, recipient file, protected destination, or `/run` tmpfs rejects preflight before stopping either service.
- If metadata creation fails, no database bundle is added to schedule state; configured app backups still run, and the whole service result remains failed.
- Retention records a pending deletion before unlink and uses device/inode identity. Any mismatch stops pruning and retains the object for review.
- Service recovery remains the existing boot-bound durable journal and post-stop path; metadata retention does not change recovery order.

## Verification

Focused tests cover disabled-default config compatibility, retention bounds, the scheduler's database command arguments, metadata-before-app ordering and journaling, metadata failure continuation, independent retention, injected delete-journal interruption/retry, and changed-inode preservation. The encrypted database command independently passes its disposable WAL create/verify/staging-restore tests. Matched amd64/arm64 packages validate, include source-matching operator docs, and upgraded both WSL Ubuntu environments; packaged service/timer units verify and remain disabled. The actual weekly metadata timer has not been enabled because this workspace has no household schedule/recipient configuration. Native weekly timer firing, native Ubuntu crash/power-loss, media failure, and live metadata restore remain external release gates.

## Self-review

- The new job reuses the already reviewed root-only database-read group, approved scheduler maintenance window, existing signing/age keys, and encrypted metadata-bundle format.
- Missing configuration preserves current behavior; the weekly timer is still disabled by default, so package installation changes no household backup behavior.
- Database retention is stored separately from app retention and never prunes manual metadata bundles or unknown directories.
- The scheduler command receives no new Docker permissions and introduces no API surface.
