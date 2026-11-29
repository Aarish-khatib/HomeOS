# Scheduled-backup database read access design

## Status

Approved by the user on 2026-11-16 and implemented. The packaged `.47` systemd scheduler passed three WSL runs; two retained archives verified with the offline age identity, and fixture cleanup completed. Native Ubuntu timer, crash/power-loss, storage, network, and target-hardware checks remain open.

## Goal

Let the opt-in scheduled app-backup service read the HomeOS metadata database under its existing empty-capability systemd sandbox, without making the database or other HomeOS state writable by the scheduler. Keep the timer disabled until the packaged systemd execution path passes on the qualification host.

## Current behavior and failure

The scheduled service runs as root with `CapabilityBoundingSet=` empty. It can write only to its declared systemd paths and cannot use DAC-bypass capabilities. `/var/lib/homeos` and `homeos.db` are currently `homeos:homeos` mode `0700` and `0600`, so the scheduler cannot traverse the directory or read the database. Direct backup execution succeeds when run outside this sandbox; the actual packaged unit fails at the database path check.

The app-backup command does not open the live database with the normal writable store. It validates the protected database path, invokes `homeos-db-backup`, and that helper opens SQLite with `mode=ro`, creates a consistent private snapshot below `/run`, verifies its integrity, and publishes it mode `0600`. The scheduler pauses both HomeOS services before backup, so there is no active writer during the snapshot.

## Selected design

Create a dedicated system group named `homeos-backup-read` for this one boundary. Do not reuse `homeos`: the privileged host helper already runs with primary group `homeos`, so that group would extend database read access to another system service. Add only `SupplementaryGroups=homeos-backup-read` to the scheduled-backup unit. Keep its primary group as root and retain the empty capability set, `NoNewPrivileges`, `ProtectSystem=strict`, and its current writable-path allowlist.

Use these exact permissions for the live state database boundary:

- `/var/lib/homeos`: owner `homeos`, group `homeos-backup-read`, mode `02750` (the setgid bit makes new direct children inherit the dedicated group). The `homeos` service continues to access the directory as its owner.
- `/var/lib/homeos/homeos.db`: owner `homeos`, group `homeos-backup-read`, mode `0640`.
- Existing SQLite `-wal` and `-shm` sidecars, if present: regular files owned by `homeos:homeos-backup-read`, mode `0640`. The owner can write; the backup group can only read. Never grant group write access.
- The persistent session key, bootstrap token, catalog cache, other private state files, schedule file, age recipients/identities, scheduler journal, backup data, and app project files keep their existing private ownership and modes.

Update `store.Open` so starting HomeOS preserves the intended `0640` database mode rather than resetting it to `0600`; ensure new database and WAL/SHM files inherit the dedicated GID through the state directory's setgid bit and receive owner-write/group-read permissions without following symlinks. Set `StateDirectoryMode=02750` and create the directory at that mode on fresh install. During package upgrade, create the dedicated system group, safely inspect the existing state directory/database/sidecars without following symlinks, change only correctly owned HomeOS objects to the approved owner/group/modes, and fail closed on unexpected owners or object types rather than recursively changing state.

Narrow `homeos-app-backup`'s database validation to the exact supported owner/group/mode combination (`homeos` owner, `homeos-backup-read` GID, state directory mode `02750`, database and present sidecars mode `0640`) and continue rejecting symlinks, non-regular files, group/other write access, unexpected owners, and broader permission masks. Do not weaken the general `OpenProtectedDirectory` rules used by other backup paths. The SQLite helper remains read-only against the live database; temporary and published metadata snapshots stay root-owned mode `0600`.

Only the scheduled backup unit receives the `homeos-backup-read` supplementary group. `homeos.service`, `homeos-host.service`, root-local app updates, and unrelated systemd units do not gain it. The group remains a system service group and must not be assigned to ordinary household users.

## Failure behavior

- Missing or mismatched group membership, ownership, permissions, database, or required sidecars fails closed before any volume backup is published.
- The scheduler never changes the live database permissions at runtime, temporarily grants DAC capabilities, or reads a private credential file.
- SQLite snapshot creation fails closed if it cannot obtain a consistent read-only view. A leftover or inaccessible WAL/SHM file must not be ignored if doing so could produce a stale or inconsistent snapshot.
- HomeOS services are restored to their pre-run state through the existing recovery journal and `ExecStopPost` path. The scheduled-backup timer remains opt-in and disabled by package installation.

## Verification

Add coverage for the exact accepted and rejected directory/database/sidecar ownership and permission combinations. Verify that the normal HomeOS service can write the database, the scheduler can read it only through its `homeos-backup-read` supplementary group, a cap-less process without that group cannot read it, and a group member cannot write the database or sidecars. Include a WAL-mode database with sidecars and compare the produced metadata snapshot with SQLite integrity checks and expected rows. An isolated Ubuntu 24.04 WSL probe has already confirmed that the packaged read-only snapshot helper can snapshot a database plus mode-0640 WAL/SHM sidecars from a mode-02750 `homeos:homeos-backup-read` directory when the process has no Linux capabilities and only the `homeos-backup-read` supplementary group. A capability-free root process without that group was denied, and the output snapshot was root-owned mode `0600` with the expected WAL row.

Build matching amd64 and arm64 packages, inspect their service-unit and documentation payloads, install the amd64 package in Ubuntu 24.04 WSL with services left disabled, and invoke the packaged systemd scheduler with disposable app, SQLite, recipient, and backup-mount fixtures. Verify encrypted backup integrity, retention, service-state recovery, secret-file denial, empty capabilities, and fixture cleanup. Keep native Ubuntu timer, crash, power-loss, and target-device qualification as release gates.

## Acceptance criteria

- The packaged scheduler completes a real systemd-managed encrypted backup using the read-only metadata snapshot path.
- The root scheduler receives no Linux capabilities and gains no write permission on `/var/lib/homeos` or the SQLite database/sidecars.
- Only the scheduler receives the `homeos-backup-read` supplementary group; all non-database state files remain private and inaccessible through that grant, including to the host helper which uses primary group `homeos`.
- SQLite WAL sidecars, if present, are either read consistently under the exact approved permissions or cause a clear fail-closed error.
- The systemd timer remains disabled by default, and operations/security documentation describes the access boundary and qualification status accurately.
- Services are inactive and disposable app/database/schedule/backup fixtures are removed after the qualification run.

## Self-review

- The design fixes the observed DAC failure using a new group granted only to the scheduled-backup unit, avoiding host-helper access through its existing `homeos` primary group, with explicit read-only database modes and no capability broadening.
- The additional permissions are confined to database metadata needed for app lookup. Session keys, bootstrap state, catalog artifacts, credentials, and app data keep their current private modes.
- The service-level access change is local and typed: no network API, host-helper operation, or Docker privilege change is introduced.
- The WAL/SHM behavior was confirmed with an isolated WSL probe. The updated app-backup validator, live database boundary, package migration, and actual packaged systemd scheduler have now passed WSL qualification.
- Upgrade migration checks must preserve unexpected files and ownership, and the design explicitly fails package configuration rather than guessing when an object is not the expected service-owned database state.
