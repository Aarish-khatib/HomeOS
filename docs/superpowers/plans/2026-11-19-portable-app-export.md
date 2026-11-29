# Portable Declared App-Data Export Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use inline execution with review checkpoints; this workspace is not a Git repository.

**Goal:** Export one signed-manifest-declared app data subtree as a bounded, age-encrypted portable tar file.

**Architecture:** Add a no-follow subpath archive entry point to `volumearchive`, then add a distinct export operation to the existing root-only app-backup manager and CLI. Resolve all app, manifest, volume, Docker, stopped-state, and output checks using the existing app-backup trust boundary; never reuse the full-volume restore format.

**Tech Stack:** Go, `archive/tar`, age X25519 encryption, Linux `openat`/`O_NOFOLLOW`, existing Compose/Docker and manifest validation.

## Global Constraints

- Only a signed installed manifest's exact `volumeExports` entry may select source data.
- Require the app and all declared Compose services stopped, HomeOS services inactive, a local Docker Unix socket context, and no running volume attachments.
- Never follow symlinks while traversing archive source paths.
- Encrypt by default with configured age recipients; no plaintext mode.
- Publish only a new mode-0600 `.tar.age` file atomically without overwriting.
- Keep HomeOS configuration, credentials, and sibling volume contents out of the export.
- Preserve the existing `homeos-app-backup` create, verify, restore, and recovery behavior.

---

### Task 1: Add a manifest-declared subpath archiver

**Files:**
- Modify: `homeos/internal/volumearchive/archive_linux.go`
- Modify: `homeos/internal/volumearchive/archive_linux_test.go`

**Interfaces:**
- Add `ArchiveSubpath(volumeRoot, relativeSubpath string, destination io.Writer, limits Limits, firstEntryName string, firstEntry []byte) (Report, error)`.
- It accepts a safe non-empty POSIX relative subpath, opens each component without following symlinks, writes one bounded metadata regular-file entry first, then archives the selected directory contents relative to that directory.

- [x] Add tests for relative root paths, metadata entry order/content, sibling exclusion, symlink components and leaf, unsafe path rejection, and archive limits.
- [x] Run focused `go test ./internal/volumearchive -count=1` in Ubuntu 24.04 WSL.
- [x] Implement with existing secure descriptor traversal and ensure report counts apply only to selected user data.
- [x] Rerun focused tests and inspect resulting tar member names.

### Task 2: Add the encrypted export operation

**Files:**
- Create: `homeos/internal/appbackup/export_linux.go`
- Create: `homeos/internal/appbackup/export_linux_test.go`
- Modify: `homeos/internal/appbackup/backup_linux.go` only if a small existing helper must be shared

**Interfaces:**
- Add `Export(ctx context.Context, appID, exportName, outputPath string) (ExportResult, error)` on `Manager`.
- `Manager` reuses its `Apps`, `Executor`, `ComposeBin`, `ProjectRoot`, `Recipients`, `OutputFS`, `Limits`, `Now`, and `EffectiveUID` fields.
- `ExportResult` contains only the output basename, app ID, logical export name, entry count, data byte count, and encrypted size.

- [x] Add disposable tests for successful exact subpath export, excluded sibling/config data, encrypted age output, unknown export, non-stopped app, active HomeOS/Compose services, running attachments and state changes during export, output no-overwrite, and absence of partial output on refusal. Follow-up failure injection now covers a partial encrypted write, encrypted-file sync, staging-directory sync, post-publication directory sync, and no-replace rename; each failure leaves no output behind and low-level I/O errors are not returned.
- [x] Run focused appbackup and volumearchive tests in WSL and extend the disposable Docker app fixture to exercise an actual Compose/volume export.
- [x] Implement strict app/manifest digest checks, export-name allowlisting, managed volume identity checks, stopped-state checks, bounded encrypted streaming, and no-overwrite publication.
- [x] Verify the decrypted tar includes the fixed manifest and only paths rooted at the selected export.

### Task 3: Wire the root-only CLI and docs

**Files:**
- Modify: `homeos/cmd/homeos-app-backup/main.go`
- Modify: `homeos/cmd/homeos-app-backup/main_linux_test.go`
- Modify: `homeos/docs/APP-BACKUP.md`
- Modify: `homeos/docs/DATA-EXPORT.md`
- Modify: `CHECKLIST.md`
- Modify: `PLAN.md`
- Modify: `research/implementation-readiness-2026-11-18.md`
- Modify: `homeos/deploy/build-deb.sh` only if the new public command requires packaging changes

**Interfaces:**
- CLI operation: `homeos-app-backup --export EXPORT_NAME --output ABSOLUTE_FILE --recipient-file ABSOLUTE_FILE APP_ID`.
- Reject conflicting backup/verify/restore flags and positional arguments other than the exact app ID.
- Print only app ID, logical export name, output basename, entry count, data bytes, and encrypted bytes.

- [x] Add CLI tests for required flags and conflicting modes; root/recipient/output safety is enforced and directly covered by manager/recipient tests. The follow-up matrix covers missing output/recipient/app ID, extra app IDs, restore/verify/recovery/create conflicts, plaintext, legacy mode, identity, custom signing/trust paths, and output without export; every invalid request fails before privileged manager creation.
- [x] Document decrypting the tar, the metadata entry, included/excluded data, and the stopped-app requirements.
- [x] Update checklist/readiness/plan to distinguish portability exports from recovery backups.
- [x] Run the full HomeOS Go suite, `go vet`, OpenAPI parse, and Debian amd64/arm64 package/checksum/doc verification. Upgrade `.152`→`.153` in Ubuntu 24.04 WSL with clean package audit, unchanged database, and all HomeOS services/timer inactive and disabled.

## 2026-11-20 CLI coverage follow-up

- `GOTOOLCHAIN=go1.27.4 go test ./cmd/homeos-app-backup ./internal/appbackup ./internal/volumearchive -count=1` passes in Ubuntu 24.04 WSL after expanding the portable-export argument/conflict matrix.

## 2026-11-20 filesystem failure coverage

- The new `TestExportFilesystemFailuresRemovePartialOutput` found that a directory-sync error after atomic publication left the newly published archive visible. The file was safe to remove, but rename changed ctime and the older identity check incorrectly treated the published inode as a different object. Cleanup now compares stable device/inode identity and the file's protected mode, link count, ownership, size, and modification time before removing it.
- Injected partial ciphertext writes, file sync, pre-publication directory sync, post-publication directory sync, and no-replace rename failures all pass and leave no partial output. A replacement-inode race case confirms cleanup preserves a foreign file that appears at the output name after publication. The focused test passes in Ubuntu 24.04 WSL.
- The full serial Go suite and `go vet -p 1 ./...` passed after the implementation; the test-only redaction assertion was then added and its focused test rerun successfully.
- Matched `.163` amd64/arm64 Debian packages were built and checksum/metadata validated. The amd64 package upgraded WSL `.162` with clean package audit, unchanged database hash, packaged docs matching source, systemd units verified, and all HomeOS units/timer inactive and disabled. The final foreign-inode test change affects tests only; the production source and package contents did not change afterward. Native filesystem and power-loss behavior remain open.

