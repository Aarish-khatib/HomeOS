# Encrypted HomeOS database backup design

## Status

Implemented in source and packaged in HomeOS `0.1.99`. Focused WAL-mode create/verify/staging-restore tests and the full Go suite/vet pass; matched amd64/arm64 packages were installed in Ubuntu 22.04 and 24.04 WSL with services disabled. This does not claim native-host or live database replacement qualification.

The separately reviewed guarded live replacement workflow is specified in `2026-11-18-homeos-live-db-restore-design.md` and is being added in `.108`. That workflow retains a rollback file and does not change the original staging restore contract. Native power-loss and target-host restore qualification remain open.

## Goal

Make recoverable HomeOS SQLite metadata backups confidential, creator-authenticated, independently verifiable, and restorable to a new staging file without writing to the live database. Keep this separate from app-volume scheduling and retention until the standalone recovery path is proven.

## Operator contract

- `homeos-db-backup --create --output-dir DIR --recipient-file FILE` creates one uniquely named backup directory. Creation uses the existing exact source database boundary (`homeos:homeos-backup-read`, mode `0640`, parent mode `02750`), rejects symlinks and unexpected SQLite sidecars, and obtains a consistent `VACUUM INTO` snapshot.
- A created bundle contains exactly `manifest.json`, `metadata.db.age`, and `backup.sig`. The SQLite payload is encrypted directly to age recipients; plaintext exists only in a mode-`0700` directory on `/run` tmpfs and is removed on success or failure. Creation fails closed if `/run` is not tmpfs. The backup destination receives only encrypted payload and signed metadata. The manifest binds schema version, creation time, payload name, ciphertext byte count, and SHA-256 digest. An Ed25519 signature from the root-managed HomeOS backup signing key covers the exact manifest bytes with a database-backup-specific domain separator.
- The output directory must be an existing protected directory on a filesystem selected by the operator. A new bundle is assembled in a private sibling directory, synced, and atomically published without replacing an existing backup. Output identity and unexpected entries are rejected.
- `--verify BUNDLE --identity-file FILE` verifies the manifest signature against the root-managed trust directory, checks the ciphertext digest and exact bundle contents, decrypts into a private temporary file, and runs SQLite integrity validation. It never modifies HomeOS state or extracts to the backup directory.
- `--restore BUNDLE --identity-file FILE --output NEW_PATH` performs the same full verification and publishes a mode-`0600` SQLite snapshot to a new, absent path on a protected filesystem. Restore refuses the configured live database path, symlinked parents, existing destinations, and non-normalized paths. The command never stops services or replaces the live database.
- The existing internal `--database ... --output ...` snapshot invocation remains compatible for the app-volume backup pipeline; it remains a transient plaintext snapshot under `/run`, not an operator archival format.
- The age private identity stays offline. The server stores only public recipients and its existing signing key. Retention and timer integration are explicitly deferred until create/verify/staging-restore recovery has been exercised.

## Components

- `cmd/homeos-db-backup`: preserve the existing internal snapshot mode and add strict create, verify, and staging-restore modes with disjoint flag sets.
- A focused Linux-only package under `internal/dbbackup` (or equivalent small module) owns the bounded manifest, bundle path validation, ciphertext streaming, detached signature, full verification, and no-overwrite publication. Reuse the existing protected age-key readers and signing-key/trust loaders; do not duplicate their filesystem trust checks.
- `deploy/build-deb.sh`: package any new command dependencies or additional executables only if required; keep one installed binary when subcommands suffice.
- `docs/DB-BACKUP.md`, `docs/APP-BACKUP.md`, and packaged copies: document setup, offline identity custody, verification, staging restore, exact limits, and the fact that this command does not replace the live DB.
- `cmd/homeos-db-backup` tests: use disposable SQLite databases, temporary age and Ed25519 keys, root-owned temp key fixtures, and isolated output trees. Never reference `/var/lib/homeos` in tests.

## Failure behavior and limits

- Invalid source ownership, permissions, WAL/SHM sidecars, recipient files, signing keys, or output roots fail before publication.
- A signature, manifest, ciphertext, identity, decryption, or SQLite integrity failure produces no restored output.
- Restore is no-overwrite and stages only to the explicitly named new path. Live DB replacement remains a separately reviewed, stopped-service recovery operation.
- Temporary plaintext snapshots are confined to a mode-`0700` `/run` tmpfs directory, files are mode `0600`, and cleanup is attempted and reported on every exit path. No plaintext snapshot is staged on the selected backup filesystem.
- Bundle publication is atomic at the directory level. A sync error after rename is reported as published-but-not-confirmed; retry must use a new name and verify the existing bundle first.
- No automatic retention is added. No API exposes recipients, identities, backup paths, or database contents.

## Verification

Tests must cover: WAL-mode snapshots preserving committed rows; valid create/verify/restore-to-staging round trip; wrong identity; unknown signing key; modified manifest/signature/ciphertext; malformed and oversized manifests; extra bundle entries and symlink replacement; invalid source directory/database/sidecar ownership and modes; output collision; live-database path rejection; destination symlink and existing-file rejection; SQLite integrity failure; and temporary plaintext cleanup. Then run focused tests, the complete Go suite, `go vet`, OpenAPI/document/package checks, and matched amd64/arm64 package builds. WSL evidence does not close native Ubuntu, real off-host media, power-loss, or production recovery qualification.

## Self-review

- The implementation reuses existing identity, recipient, and signature trust boundaries and gives metadata backups their own signature domain so an app-volume manifest cannot be replayed as a database backup.
- Verification does not trust a filename or ciphertext digest alone: creator signature, ciphertext hash, age authentication, and SQLite integrity are all checked.
- Staging restore is intentionally not a live DB swap. It preserves the existing no-overwrite and service-stop boundaries and gives an operator a reviewable artifact before a separately controlled recovery.
- Scheduling is deferred to avoid coupling two destructive/recovery-sensitive workflows before the standalone path is proven.
- Remaining risks are native filesystem crash durability, off-host retention/media correctness, operator key custody, and live restore procedure qualification; these remain explicit release gates.
