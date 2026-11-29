# HomeOS live metadata database restore design

## Status

Approved by the user on 2026-11-18. The initial implementation was fixture/package-qualified in `.108`; independent safety reviews led to `.113` startup-order, service-identity and durable-mask-ownership fixes, then `.121` fixed recovery after partial runtime-mask acquisition/removal. Recovery runs before both the host helper and API can access HomeOS state, production checks enforce the exact `homeos` UID and `homeos-backup-read` GID/modes, and fixtures cover active-state refusal, host `ExecStartPre` recovery, owner/group mismatches, invalid mask journals, and a crash after only the first runtime mask. The installed `/var/lib/homeos/homeos.db` and HomeOS services were never used for a restore drill. Native power-loss, real-host rehearsal, and production key custody remain external gates.

## Goal

Allow a root operator to install one fully verified encrypted HomeOS metadata backup into the fixed live SQLite location while preserving an exact rollback copy and deterministic recovery from process exit or power loss.

## Operator interface

- Add `homeos-db-backup --mode restore-live --verify BUNDLE --identity-file ID --confirm-live-database`.
- The target is compiled as `filepath.Join(config.DefaultStateDir, "homeos.db")`; no CLI flag can redirect a live restore to another path.
- Add `--mode recover-live` for explicit interrupted-transaction recovery. The same mode runs as a privileged `ExecStartPre` check before `homeos.service` opens SQLite.
- Add `--mode rollback-live --confirm-live-database` to explicitly exchange the preserved prior DB back into the live name after a failed startup/schema migration.
- Add `--mode accept-live --confirm-live-database` to discard the preserved prior DB after an operator has verified HomeOS startup and database integrity.
- These modes require effective UID 0, reject incompatible flags, require the exact confirmation flag for mutations, and never start or stop services.
- `restore-live` requires both `homeos.service` and `homeos-host.service` to be inactive before and after acquiring the exclusive restore lock. It rejects a pre-existing runtime mask, durably records mask ownership, temporarily runtime-masks both units to prevent an activation race, and removes only masks this transaction created after a durable success or recovery. It preserves each unit's persistent enabled/disabled state.

## Transaction and recovery

1. Validate all flags, root identity, protected state directory, fixed live DB file, exact DB owner/group/mode, service states and absence of SQLite `-wal`/`-shm` sidecars before live mutation.
2. Acquire HomeOS's existing root-only maintenance lock at `appbackup.DefaultMaintenanceLockPath`, which serializes restore against scheduled backups and app-runtime mutations; write a minimal durable journal recording that this transaction owns the runtime masks; runtime-mask the two units; recheck their state before allowing any DB work.
3. Verify the selected bundle's trusted Ed25519 signature, ciphertext digest, age decryption, exact members and SQLite integrity into a private `/run` directory. Do not mutate the live state path until this has passed.
4. Produce a consistent SQLite `VACUUM INTO` rollback snapshot of the current DB. Publish that old snapshot under a unique root-managed name in the state directory with mode `0600`, sync its file and directory, and retain its exact device/inode/size/digest in the journal.
5. Copy the verified incoming DB into an exclusive root-only same-filesystem stage file, re-run SQLite integrity validation, then set the exact live DB UID/GID/mode. Record its device/inode/size/digest and the rollback identity in an atomically replaced, fsynced mode-`0600` journal.
6. Use Linux `renameat2(RENAME_EXCHANGE)` to atomically exchange the stage and live names. The stage name now holds the exact previous live DB; verify both identities, sync the state directory, and persist the committed journal phase. Do not remove the prior DB on this path.
7. On a pre-commit error or interrupted transaction, recovery compares only journal-bound device/inode/size/digest identities and either exchanges the exact old DB back or reports an ambiguous state without touching unknown files. Never overwrite an unexpected file, follow symlinks, remove unknown sidecars, or start a service.
8. `recover-live` runs before the API process opens SQLite. Uncommitted operations are rolled back. A committed restore remains in place, with its rollback DB retained. `rollback-live` swaps that exact rollback DB back; `accept-live` checks current SQLite integrity, removes the exact rollback file and journal, syncs the directory, and unblocks service activation by removing only transaction-owned runtime masks.

The shared maintenance lock serializes restore against scheduled backups and app-runtime mutations. Runtime masks prevent systemd from starting either service during the live transaction. The journal records mask ownership before issuing `systemctl mask --runtime`, so a process exit between the journal and mask calls remains recoverable; an existing runtime mask is rejected before this point. Both `homeos-host.service` and `homeos.service` run the fixed recovery command with systemd's `+` execution prefix before their helper or API process can open state. The host service gate is first because the API unit requires the host helper; the API gate is an idempotent second check. Recovery permits only both services stopped with transaction masks held, or the host service's own `activating` pre-start state while the API remains inactive. Production checks require state directory owner `homeos`, group `homeos-backup-read`, mode `02750`, and database owner/group/mode `homeos:homeos-backup-read`, `0640`. The command never claims application-level schema compatibility; successful startup and migration are checked by the operator before `accept-live`.

## Files and component boundaries

- `cmd/homeos-db-backup/main.go`: strict flag contracts and four new root-only modes; retain the existing snapshot, create, verify and staging restore behavior.
- `cmd/homeos-db-backup/live_restore_linux.go`: fixed-path restore controller, lock and systemd-unit boundary, exact service-account/group checks, protected same-filesystem staging, atomic exchange, journal, rollback, accept and deterministic recovery.
- `cmd/homeos-db-backup/live_restore_linux_test.go`: fixture state directory, fake unit controller, injected journal/filesystem boundaries, encrypted signed disposable backups and SQLite assertions.
- `deploy/systemd/homeos-host.service` and `homeos.service`: add the exact privileged `ExecStartPre=+/usr/lib/homeos/homeos-db-backup --mode recover-live` gate before either process can open the DB; the host gate must run first because the API service requires the helper.
- `api/openapi.yaml`: no change; live restore is local-only.
- `docs/APP-BACKUP.md`, `docs/OPERATIONS.md`, `docs/SECURITY.md`: document operator sequence, root-only local access, runtime masks, rollback/accept steps, WAL/SHM refusal, crash recovery and explicit non-claims.
- Debian build and package tests: include and verify the new Linux source/binary behavior and unit pre-start command.

## Failure behavior and safety limits

- Missing confirmation, non-root invocation, active units, a held lock, missing/unsafe DB, WAL/SHM sidecars, malformed journal, bad key/identity, untrusted signer, tampering, failed decryption/integrity, or incompatible filesystem support fails before exchange.
- Every stage and rollback name is generated by HomeOS and validated against a strict pattern. Journal fields contain names and file identities, never arbitrary paths or commands.
- Restore and recovery never follow symlinks. Live DB and stage are regular single-link files. Only the explicitly journaled stage, rollback and live names may be changed.
- `RENAME_EXCHANGE` support is required; there is no fallback sequence with a missing live filename.
- Any identity mismatch or contradictory journal/file state preserves all files and keeps service activation blocked for manual review.
- The persistent rollback copy remains until `rollback-live` or explicit `accept-live`; package installation does not invoke these commands.
- Native power-loss behavior is not proven by WSL and remains an external release gate.

## Fixture-only verification

- Valid restore from a signed encrypted backup containing distinct rows; verify exact live target, expected owner/group/mode, SQLite integrity, retained old DB and no service start.
- WAL fixture with committed rows: rollback snapshot contains every committed row; refuse a sidecar symlink or unexpected sidecar without mutation.
- Reject wrong identity, unknown signer, modified manifest/signature/payload, malformed journal, wrong confirmation, non-root, active fake unit, lock contention, wrong DB mode/owner, symlink/hard-link substitutions, pre-existing stage/rollback names, and unsupported `RENAME_EXCHANGE`.
- Inject process errors after snapshot, each journal write/sync, before and after exchange, directory sync, commit, rollback and accept. Run recovery in a fresh call; assert the live file is the complete old or new DB dictated by the durable journal and that ambiguous identities cause no mutation.
- Verify idempotent recovery, rollback and accept; prove a second restore is refused until the previous committed transaction is accepted or rolled back.
- Run focused command tests, full Go tests and vet, OpenAPI parse, package metadata/checksums/embedded docs/systemd verification, and safe WSL package upgrade with services inactive. Never invoke restore-live against the installed database.

## Self-review

- No remote API or UI is introduced; all database replacement remains a root-local operation.
- The atomic exchange avoids an intermediate missing `homeos.db`; a durable journal plus startup gate addresses interruption between exchange and commit.
- Sidecars are rejected before mutation instead of being moved or deleted without a proven mapping to the old/new database.
- Rollback data is not discarded on successful file exchange. Only a separate explicit accept command removes it after the operator checks actual HomeOS startup and SQLite integrity.
- WSL fault injection cannot establish native filesystem power-loss guarantees; that limitation is explicit and is not counted as complete qualification.
