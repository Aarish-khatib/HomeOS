# App Backup Creator Signatures Implementation Plan

> **For agentic workers:** This plan is implemented and qualified for `.69`; native Ubuntu and hardware recovery drills remain release gates.

**Goal:** Add root-managed Ed25519 creator signatures to new app backups and require trust verification before restore.

**Architecture:** Schema 4 uses a detached signature over the exact manifest bytes; the manifest already binds every volume archive digest. Root creates a signing key, HomeOS verifies against one or more root-managed public keys, and CLI restore requires an explicit legacy override for unsigned schemas 2/3.

**Tech Stack:** Go 1.27.4, Ed25519, Linux descriptor-relative file access, existing age encryption and appbackup validators, Debian/systemd.

## Global Constraints

- Preserve verification of schemas 1–3 while reporting that legacy backups lack creator authentication.
- Schema-4 restore fails closed unless its signature validates against a root-installed public key.
- Verify the signature and all archive hashes before Docker inspection or mutation.
- The private key is root-owned mode 0600 and is never packaged or included in an archive.
- A root compromise remains outside the authenticity guarantee.

---

### Task 1: Key lifecycle and signing format

**Files:**
- Create: `cmd/homeos-backup-signing-keygen/main.go`
- Create: `internal/appbackup/signing_linux.go`
- Modify: `internal/appbackup/backup_linux.go`

- [x] Add protected key generation, public-key ID validation, trusted-key loading, domain-separated manifest signing, and schema-4 archive creation.
- [x] Test key files, signature envelope, key rotation, encrypted/plaintext metadata.

### Task 2: Verify-before-restore enforcement

**Files:**
- Modify: `internal/appbackup/verify_linux.go`
- Modify: `internal/appbackup/restore_linux.go`
- Modify: `cmd/homeos-app-backup/main.go`
- Modify: `internal/appbackup/restore_linux_test.go`

- [x] Verify signatures and digests before Docker calls; expose creator authentication in verification output.
- [x] Require explicit legacy restore opt-in and preserve schema-1 non-restorable behavior.
- [x] Test missing/bad/unknown signatures, tampered manifests/archives, and that failures precede runtime calls.

### Task 3: Package integration and operations

**Files:**
- Modify: `cmd/homeos-app-backup-scheduler/main.go`
- Modify: `deploy/build-deb.sh`
- Modify: `docs/APP-BACKUP.md`
- Modify: `docs/RECOVERY.md`
- Modify: `docs/SECURITY.md`
- Modify: `../PLAN.md`
- Modify: `../CHECKLIST.md`

- [x] Package the key-generation command and root-managed trust directory without creating a signing key automatically.
- [x] Document key provisioning, off-host public-key handling, rotation, and legacy restore override.
- [x] Run full Go tests, vet, Linux amd64/arm64 builds, build/checksum `.69` packages, install in WSL, and verify services remain inactive.
