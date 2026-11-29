# Encrypted app backups Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Encrypt new app-volume backups with age public recipients by default and preserve verified restore support for legacy plaintext backups.

**Architecture:** Add age as a pinned Go library. Stream each schema-3 volume tar directly through an age writer into a private encrypted archive, encrypt the schema-3 manifest, verify/decrypt using a caller-supplied offline identity, and reuse the existing descriptor-pinned restore journal with a private identity-bound plaintext staging archive. The root CLI reads recipient and identity files through protected no-follow paths; plaintext schema-2 creation remains an explicit compatibility option.

**Tech Stack:** Go 1.27.4, `filippo.io/age`, Linux descriptor-relative filesystem access, existing `volumearchive`, `appbackup`, and Debian package tooling.

## Global Constraints

- New backups are schema 3 and encrypted by default; plaintext creation requires an explicit `--plaintext` flag.
- Public age recipients are read from a root-owned regular file with mode `0644` or stricter; private identities are read only for verify/restore from a root-owned regular file with mode `0600` or stricter.
- Private identities never appear in arguments to child processes, logs, metadata, or backup artifacts.
- Schema-1 and schema-2 verification and restoration remain supported.
- Creation streams volume tar bytes into age and never writes plaintext archives to the backup target.
- Verification and restoration authenticate all age streams and validate the complete backup before publishing/restoring data.
- Existing root-only, stopped-app, local-Docker, exact-volume, no-follow, atomic-publish, and crash-recovery invariants remain intact.
- Age encryption does not authenticate the creator; documentation must preserve this limitation.

---

### Task 1: Add age-backed schema-3 streaming primitives

**Files:**
- Modify: `go.mod`, `go.sum`
- Create: `internal/appbackup/encryption_linux.go`
- Create: `internal/appbackup/encryption_linux_test.go`
- Modify: `internal/appbackup/backup_linux.go`

**Interfaces:**
- `parseRecipients([]string) ([]age.Recipient, error)` accepts only age X25519 recipient strings.
- `encryptFileAt(directoryFD int, name string, recipients []age.Recipient, write func(io.Writer) error) (int64, string, error)` publishes ciphertext to a new mode-0600 file, finalizes/syncs it, and returns ciphertext byte count and SHA-256.
- `Manager.Create` selects schema 3 when recipients are provided and schema 2 only for explicit plaintext mode.

- [x] Pin the upstream age library, parse X25519 recipients, and stream archive bytes through encryption without a plaintext intermediate.
- [x] Write each volume archive to `volume-%03d.tar.age`, record ciphertext size/hash, encrypt `backup.json` to `backup.json.age`, sync all files and publish the neutral directory name atomically.
- [x] Retain a separate explicit plaintext path that emits schema 2 with the existing safety checks.
- [x] Add focused encryption primitive tests for malformed and duplicate recipients, ciphertext bounds, encryption/decryption round trip, exclusive output creation, and an age finalization failure after the plaintext writer callback succeeds; the partial ciphertext file is removed.

### Task 2: Read/decrypt schema-3 backups safely

**Files:**
- Create: `internal/appbackup/identity_linux.go`
- Create: `internal/appbackup/identity_linux_test.go`
- Modify: `internal/appbackup/verify_linux.go`
- Modify: `internal/appbackup/backup_linux_test.go`

**Interfaces:**
- `loadIdentitiesAt(path string) ([]age.Identity, error)` opens a protected root-owned regular file without following symlinks and parses age identities.
- `VerifyWithIdentity(directory, identityPath string) (Verification, error)` authenticates and validates schema 3 while `Verify(directory)` continues to support legacy formats.
- `verifyBackupDirectoryFD(fd int, identities []age.Identity)` detects plaintext versus encrypted layouts by exact directory members and fully consumes every decrypted stream before success.

- [x] Test missing/wrong identity behavior, encrypted recipient round trip, tampered encrypted manifest/archive rejection, unexpected entries, legacy compatibility, legacy-schema encryption-metadata mismatch, cumulative ciphertext limits, and age finalization failure cleanup. The cumulative limit is checked before any archive is opened or decrypted.
- [x] Require age authentication and manifest/archive structural validation to reach EOF successfully; reject nonzero data after tar end markers and unlisted directory entries.
- [x] Keep verified ciphertext descriptors pinned for restore and bind the authenticated manifest to the open volume descriptors.

### Task 3: Restore encrypted archives through existing recovery journal

**Files:**
- Modify: `internal/appbackup/restore_linux.go`
- Modify: `internal/appbackup/restore_linux_test.go`

**Interfaces:**
- `Manager.Restore(ctx, backupDirectory, confirmAppID)` uses `Manager.IdentityFiles` for schema 3 and preserves schema-1/2 behavior.
- Encrypted source data is decrypted from the verified pinned descriptor into a transaction-owned mode-0600 temporary archive; the journal records device/inode/size before extraction.

- [x] Add a multi-volume encrypted restore and assert wrong identity fails before Docker or volume mutation. The test restores both encrypted volumes and proves a wrong identity performs zero fake-Docker calls and leaves both changed volumes untouched.
- [x] Exercise encrypted restore fault boundaries for partial decrypted stream writes, private snapshot sync, transaction/staging directory sync, staged journal publication, every pre-commit journal publication plus the commit record, archive extraction, initial rename, and parent-directory sync/rollback recovery. Every case preserves the original volume identities/data and either removes the transaction or retains it for explicit recovery; committed-cleanup recovery is separately covered by `TestCommittedCleanupCanResumeAfterAnOldTreeWasAlreadyRemoved`.
- [x] Decrypt only from verified pinned descriptors into an exclusive mode-0600 transaction file and reuse the identity-checked restore journal; ambiguous transactions remain preserved by existing recovery logic.

### Task 4: Root CLI key-file support and package documentation

**Files:**
- Modify: `cmd/homeos-app-backup/main.go`
- Modify: `cmd/homeos-app-backup/main_test.go`
- Modify: `docs/APP-BACKUP.md`, `docs/RECOVERY.md`, `docs/OPERATIONS.md`, `deploy/PACKAGE.md`
- Modify: `CHECKLIST.md`, `PLAN.md`

**Interfaces:**
- Create: `--recipient-file ABSOLUTE_PATH` and explicit compatibility flag `--plaintext`.
- Verify/restore add `--identity-file ABSOLUTE_PATH`; root-only protected-file validation precedes database, Docker, or backup operations.
- CLI output reports only backup path, app ID, counts, and success/failure; it never outputs recipients or identities.

- [x] Add protected root-owned recipient/identity file loading and CLI mode checks; dedicated CLI parser and adversarial key-path test cases remain to add.
- [x] Document offline key generation, independent recovery copy, multiple recipients, host-loss recovery, plaintext opt-in, and unsigned provenance limitation.
- [x] Build Linux amd64/arm64 packages at `0.1.0+updates.24`; inspect package fields, included guides and SHA-256 sidecars.

### Task 5: Full verification and target-host gate

**Files:**
- No implementation files unless a verification finding requires a fix.

- [x] Run `go test -p 1 -timeout=120s ./cmd/... ./internal/...` as root on Linux.
- [x] Run `go vet ./cmd/... ./internal/...` and build every packaged command for Linux amd64 and arm64.
- [x] Rerun the client-engine typecheck and supported test suites: Windows passed 147 with 88 Linux-only skips; a separate Linux dependency install in a clean WSL copy passed 295 with 4 environment-only skips. Typecheck passed on both operating systems.
- [ ] Record that native Docker multi-volume restore and process/power-loss drills remain required on disposable Ubuntu before production use.
