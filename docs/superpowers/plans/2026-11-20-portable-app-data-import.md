# Portable app-data import Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Import an encrypted portable export into the exact matching installed app's empty declared data subtree.

**Architecture:** Add a Linux-only Manager.Import operation beside portable export. It validates the stopped app and signed manifest declaration, decrypts and strictly validates a bounded portable tar in private temporary storage, extracts with the existing descriptor-relative extractor, and atomically exchanges the staged directory with the verified empty target. Extend the root CLI with a separate `--import` mode.

**Tech Stack:** Go, age X25519 encryption, Linux `openat`/`renameat2`, existing appbackup and volumearchive packages, Docker Compose v2.

## Global Constraints

- Root-only; both HomeOS services must be inactive.
- Exact app manifest digest, app ID, version, and signed export declaration must match the portable metadata.
- Existing target must be empty; source encrypted archive is never modified.
- No arbitrary host paths, service startup, merge, overwrite of non-empty data, or cross-version migration.
- Archive and path processing uses existing configured bounds and no-follow descriptor traversal.

---

### Task 1: Add strict portable archive preflight and import policy

**Files:**
- Modify: `internal/appbackup/export_linux.go`
- Create: `internal/appbackup/import_linux.go`
- Test: `internal/appbackup/import_linux_test.go`

**Interfaces:**
- `func (m Manager) Import(ctx context.Context, appID, exportName, inputPath string) (ImportResult, error)`.
- `ImportResult` reports app ID, export name, entry count, data bytes, and archive bytes only.
- Reuse `portableExportManifest`; reject unknown JSON fields, trailing JSON, metadata mismatch, unsupported schema, and invalid creation times.

- [x] Add strict JSON and escaping-symlink archive tests; matching installed digest/version/declaration is checked before data mutation.
- [x] Implement no-follow source opening, protected identity loading, bounded age decryption to private `/run` tmpfs, and strict first-member metadata validation.
- [x] Focused portable import tests pass.

### Task 2: Safely stage and atomically publish selected subtree

**Files:**
- Modify: `internal/appbackup/import_linux.go`
- Test: `internal/appbackup/import_linux_test.go`
- Reuse: `internal/volumearchive/restore_linux.go`

**Interfaces:**
- Resolve only the selected volume/subpath from the exact installed manifest and verified Docker volume.
- Extract into a unique private sibling directory on the same filesystem, with root metadata copied from the empty destination.
- Publish only with `renameat2(RENAME_EXCHANGE)` after inode rechecks and emptiness validation.

- [x] Test successful extraction, non-empty target refusal, sibling preservation, wrong identity, strict archive metadata and escaping symlink rejection.
- [x] Add stopped-app, Compose, no-running-attachment, HomeOS-inactive, shared restore-lock, same-filesystem and inode checks; sync both parent directories after exchange.
- [x] Focused appbackup and volumearchive suites pass.

### Task 3: Expose import through the root-only CLI and operator docs

**Files:**
- Modify: `cmd/homeos-app-backup/main.go`
- Modify: `cmd/homeos-app-backup/main_linux_test.go`
- Modify: `docs/APP-BACKUP.md`
- Modify: `docs/DATA-GOVERNANCE.md`

**Interfaces:**
- CLI: `homeos-app-backup --import EXPORT_NAME --input ABSOLUTE_FILE --identity-file ABSOLUTE_FILE APP_ID`.
- Import flags cannot be combined with export, full-volume backup/restore, verify, or recovery flags.

- [x] Test exact CLI mode combinations and required identity/input fields.
- [x] Document exact-build matching, empty target requirement, offline identity handling, interrupted staging behavior, and the preserved stopped state.

### Task 4: End-to-end qualification and release

**Files:**
- Modify: `internal/appbackup/syncthing_disposable_test.go`
- Modify: `docs/superpowers/plans/2026-11-20-portable-app-data-import.md`
- Modify: `../../../../PLAN.md`, `../../../../CHECKLIST.md`, and `dist/RELEASE-CURRENT.md`

- [x] Extend the disposable Syncthing+Quantum Docker test to export, clear the exact declared subtree, import, verify the content, and prove sibling config unchanged. The real-Docker run passed in Ubuntu 24.04 WSL.
- [x] Focused Go tests and the full repository Go suite pass. Full `go vet -p 1 ./...` passes from a Linux-filesystem source copy; running it directly on the Windows-mounted workspace was interrupted after hanging on I/O. OpenAPI and manifest schema parse, and package validation passes.
- [x] Matched amd64/arm64 `.165` packages built; checksums, Debian metadata, packaged docs and systemd units validate.
- [x] Upgrade Ubuntu 24.04 WSL `.164`→`.165`; `dpkg --audit` is clean, the database SHA-256 is unchanged, all HomeOS units remain inactive/disabled, and no disposable import artifacts remain.
