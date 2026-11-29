# HomeOS Native Data Export Implementation Plan

> **For agentic workers:** Implement this plan task by task with review checkpoints. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a root-only Linux command that writes a selected, encrypted, portable JSON export of bounded HomeOS-owned datasets.

**Architecture:** `internal/dataexport` opens SQLite read-only, reads selected allowlisted projections in one read transaction, constructs schema-1 records, and encrypts the bounded result to age recipients. The CLI validates arguments and delegates to the package; same-directory no-overwrite publication uses Linux directory/file descriptors.

**Tech Stack:** Go 1.27, `database/sql` with existing modernc SQLite driver, `filippo.io/age`, `golang.org/x/sys/unix`, JSON/OpenAPI-adjacent operator docs, Debian packaging.

## Global Constraints

- Only exact dataset names `household`, `apps`, `activity`, `workers`, and `atlas` are accepted.
- Dataset selection is mandatory; duplicate and unknown selections fail before output creation.
- Require root, an absolute new output file, a root-owned mode-0700 parent directory, and a valid age recipient file.
- Use a single read-only, query-only SQLite transaction for all selected datasets.
- Include only the explicit projections in the design; never include public keys, raw manifests, secrets, paths, error text, worker job input/result bodies, logs, or private identity/session material.
- Cap each dataset at 100,000 records and the complete plaintext JSON at 64 MiB; never write plaintext to disk.
- Publish encrypted output with mode 0600, fsync, and no-overwrite rename; failures leave no published partial file.
- Preserve all separate project scope; app-volume, Minecraft client, provider-held data, retention/deletion and migration connectors remain open.

---

### Task 1: Build deterministic dataset projections

**Files:**
- Create: `internal/dataexport/export_linux.go`
- Create: `internal/dataexport/export_linux_test.go`

**Interfaces:**
- `type DatasetName string` with constants `Household`, `Apps`, `Activity`, `Workers`, and `Atlas`.
- `type Options struct { DatabasePath string; RecipientFile string; OutputPath string; Datasets []DatasetName; Now func() time.Time; MaxRows int; MaxBytes int64 }`.
- `func Export(ctx context.Context, options Options) (Result, error)` where `Result` returns only output basename, selected dataset/count pairs and encrypted byte count.
- Each dataset query is a separate function over the same read-only `*sql.Tx`, returning typed records in deterministic order. The digest is SHA-256 over the exact JSON encoding of the `records` array.

- [x] Add fixtures with records in all five groups and exact JSON field-set assertions for each record type, including nested Atlas evidence fields; the GDACS fixture is normalized through the production parser and validated store path.
- [x] Implement strict dataset-name validation, stable lexical dataset order, read-only SQLite setup, `PRAGMA query_only`, schema-state check, integrity check and one read transaction.
- [x] Implement typed allowlisted projections for users/roles; app metadata; fixed activity and notification metadata; worker inventory; and normalized Atlas evidence from USGS, aircraft, FIRMS and GDACS tables.
- [x] Add per-dataset row caps, deterministic ordering, canonical records-array digests and the schema-1 top-level document; reject output over 64 MiB before encryption.
- [x] Verify every selected dataset returns a deterministic empty array when its tables are empty, and prove unselected groups are never queried by dropping all their tables before reading the selected group.
- [x] Complete the database-backed excluded-field sentinel matrix: manifests/errors/event messages, audit request IDs, device and worker public keys, bootstrap/recovery/pairing/proof material, secret references, private update/Minecraft paths and tokens, worker input/results, and telemetry payloads all contain unique markers that must not appear in plaintext exports. OS-managed secret files and external logs are outside the exporter's fixed SQLite query set and remain documented exclusions.
- [x] Test a writer changing rows during export cannot produce a mixed-snapshot dataset set; assert multiple selected datasets share one SQLite transaction snapshot.
- [x] Run `go test ./internal/dataexport -count=1`.

### Task 2: Encrypt and safely publish the export

**Files:**
- Modify: `internal/dataexport/export_linux.go`
- Modify: `internal/dataexport/export_linux_test.go`

**Interfaces:**
- Export plaintext is streamed from the bounded in-memory canonical JSON into `age.Encrypt` using recipients parsed from the root-owned recipient file.
- The output directory is opened with `O_DIRECTORY|O_NOFOLLOW`; verify root ownership and exact mode 0700. Create a random same-directory temp with `O_CREAT|O_EXCL|O_NOFOLLOW`, mode 0600; fsync the file and directory; publish with `renameat2(RENAME_NOREPLACE)`.

- [x] Add tests for valid one-recipient and multi-recipient decryption, authenticated corruption and truncation rejection, and decrypted schema/count/digest verification.
- [x] Add failure-injection tests for recipient read/parse, encryption write, file sync, directory sync, publish collision and cleanup; assert the existing output is unchanged and the temp file is removed. Tests use a private hook seam with production defaults fixed to the real age writer, file sync, directory sync and no-overwrite rename.
- [x] Add path tests for relative database/recipient/output paths, symlinked database/recipient/output and parent paths, wrong parent owner/mode, pre-existing output and output-directory misuse; assert no outside path is followed or changed.
- [x] Confirm plaintext never appears in the output directory after success or injected failure.
- [x] Run `go test ./internal/dataexport -count=1`.

### Task 3: Add and document the Linux CLI

**Files:**
- Create: `cmd/homeos-data-export/main.go`
- Create: `cmd/homeos-data-export/main_linux_test.go`
- Create: `docs/DATA-EXPORT.md`
- Modify: `deploy/build-deb.sh`

**Interfaces:**
- Required flags: `--database ABSOLUTE_PATH`, `--output ABSOLUTE_NEW_FILE`, `--recipient-file ABSOLUTE_FILE`, `--datasets comma,separated,names`.
- No flag may accept a plaintext-output mode, output overwrite, arbitrary SQL, table names, SQL predicates, or include-private-fields switch.
- Success output includes only the destination basename, sorted dataset names/counts and ciphertext byte count.

- [x] Test root gate, required and repeated flags, empty selection, unknown/duplicate datasets, and successful fixed-argument delegation using injected process identity and exporter.
- [x] Build docs with exact CLI syntax, age decrypt/read instructions, supported dataset fields, metadata export versus restore backup, and exclusions/limitations.
- [x] Add `homeos-data-export` to the Debian build loop and install `DATA-EXPORT.md` into the package documentation.
- [x] Run `go test ./cmd/homeos-data-export ./internal/dataexport -count=1` and `go vet -p 1 ./...`.

### Task 4: Release and qualify

**Files:**
- Modify: `api/openapi.yaml` only if a future API is added; this CLI slice adds no network route.
- Modify: `PLAN.md`
- Modify: `CHECKLIST.md`
- Modify: `dist/RELEASE-CURRENT.md`

- [x] Run full `go test -p 1 -timeout=300s ./... -count=1` and `go vet -p 1 ./...` in Ubuntu 24.04 WSL.
- [x] Build matched amd64/arm64 Debian packages; verify checksums, package metadata, and packaged `DATA-EXPORT.md`.
- [x] Run a root-only disposable WSL fixture export with a throwaway age recipient; decrypt in process memory and verify all five dataset counts/digests, excluded fields, source immutability, no-overwrite and size-limit cleanup. Test fixture and generated keys are removed by the temporary-directory test harness.
- [x] Upgrade/reinstall only the Ubuntu 24.04 WSL qualification package; confirm clean `dpkg --audit`, unchanged database bytes, and all HomeOS services/timer inactive and disabled.
- [x] Record release evidence and explicitly leave native Ubuntu, owner-managed export keys, target-hardware behavior, arbitrary app-volume export and deletion/retention connectors open.

## Self-review

- Every design dataset has an explicit typed projection and a test task.
- Encryption, source immutability, no-overwrite behavior, data/path exclusions and release packaging each have tests or inspection steps.
- The scope intentionally does not claim full household data portability; unsupported application-owned and device-local data remain clearly documented as gaps.

## Remaining release gates

- The full selected-dataset fixture matrix remains incomplete. Output tests reject relative and symlinked database/recipient/output paths, symlinked parent directories, non-root-owned or non-0700 output directories, pre-existing files, and directory destinations without changing outside markers. Failure injection covers recipient read/parse, encryption write, file sync, directory sync, publish collision and staging cleanup; ciphertext corruption and truncation are rejected, and tests search for plaintext envelopes after success and failure.
- Only Ubuntu 24.04 WSL was qualified; native Ubuntu and target-laptop filesystem/resource behavior remain open.
- Production recipient-key lifecycle and import tooling are not implemented. App/service exports, Minecraft client profiles, retention/deletion, derived-data cleanup and migration connectors remain outside schema 1.

