# Encrypted app backup design

## Goal

Make new HomeOS app-volume backups encrypted by default while retaining verification and restore support for existing schema-1 and schema-2 plaintext backups.

## Chosen approach

Use the upstream `filippo.io/age` Go library and its interoperable X25519 recipients. Backup creation receives one or more public recipients from a protected root-owned recipient file. The matching private identity is kept offline and is supplied only to verify or restore. This supports unattended encryption without placing a decryption secret on the server. Age is a streaming format and its encrypted payload is authenticated, which allows each volume archive to be encrypted as it is produced without writing a plaintext archive to the backup filesystem. The project uses the official BSD-3-Clause implementation and pins the library version in `go.mod`.

## Backup layout and formats

- Schema 1 and 2 remain readable, verifiable, and restorable under their current rules.
- New default backups use schema 3. The manifest is stored as `backup.json.age`; each volume archive is stored as `volume-NNN.tar.age` with zero-padded ordinal names so app and Docker volume identifiers are not exposed in filenames.
- The app ID, app version and digest, volume identities, paths, archive sizes, counts, and per-ciphertext SHA-256 values stay inside the encrypted manifest. The outer directory name uses a neutral `homeos-<UTC timestamp>-<random ID>` form.
- `backup.json.age` and volume files are individually finalized, synced, and mode `0600` before the containing directory is atomically published without replacement.
- Volume archives stream from the existing descriptor-safe archiver through age into the final encrypted file. No plaintext archive is written during backup creation.
- The encrypted manifest contains the exact age format identifier, schema version, recipient-independent backup ID, ciphertext digests, and existing volume ownership/count metadata. Decrypted bytes are validated against strict existing limits before use.

## Key handling and CLI

- `homeos-app-backup` creates schema-3 backups by default and requires `--recipient-file ABSOLUTE_PATH`. The file must be a root-owned regular file, mode `0644` or stricter, opened without following symlinks; it contains one or more age X25519 public recipients, one per line, with blank lines and `#` comments allowed.
- `--plaintext` explicitly opts into schema-2 creation for compatibility and migration. It cannot be combined with `--recipient-file`.
- `--verify` and `--restore` accept `--identity-file ABSOLUTE_PATH` for schema-3 data. The identity is opened without following symlinks, must be a root-owned regular file with mode `0600` or stricter, and is read only into process memory. The CLI never prints key material or includes it in command arguments to another process.
- The private identity must be backed up offline before enabling encrypted backups. Losing every matching identity makes those backups unrecoverable. Adding or rotating public recipients affects only new backups; existing backups retain their original recipients.
- `--verify` decrypts and validates the encrypted manifest and every archive in a streaming pass. `--restore` retains the existing full preflight, pinned-descriptor, safe-extraction, multi-volume journal, and rollback behavior. It decrypts a verified archive into a private root-owned transaction file before extraction; recovery removes that file only when its recorded identity matches.

## Authenticity boundary

Age detects ciphertext modification and wrong identities; it does not authenticate who created a backup. Schema 3 therefore improves confidentiality and tamper detection but does not claim publisher authenticity. The detached backup-provenance signature remains a separate follow-up; until then, the operator must protect the backup directory and offline key independently. Restore still validates the app ID/digest, exact volume set, archive hashes, archive structure, and file limits before changing data.

## Failure and recovery

Recipient or identity parse errors fail before Docker inspection or filesystem mutation. Any encryption, write, sync, close, age authentication, archive validation, cancellation, or publication failure removes only the private unpublished stage. A published backup is never overwritten. A wrong or missing identity cannot fall back to plaintext or schema-2 parsing. Existing restore journals retain their current crash rules; new encrypted snapshots bind the decrypted temporary archive's device/inode/size in the journal before extraction. Ambiguous or changed identities are preserved for explicit reconciliation.

## Verification

Go tests cover key-file ownership/mode/path handling, multiple recipients, wrong/missing identities, ciphertext corruption, modified encrypted manifest, truncated age streams, archive tampering, streaming size limits, no plaintext creation during backup, schema-1/2 compatibility, atomic publication, interrupted encrypted restore cleanup, and no-follow temporary paths. Run the full Go test/vet set, Linux amd64/arm64 builds, Debian package inspection, and existing client-engine checks. Native Docker/Ubuntu restore and power-loss tests remain release gates.
