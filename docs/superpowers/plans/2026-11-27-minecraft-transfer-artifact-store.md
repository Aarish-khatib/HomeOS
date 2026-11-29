# Minecraft Encrypted Transfer Artifact Store Implementation Plan

> **For agentic workers:** Execute the tasks in order. Keep the store private and unexposed until the signed API and Hearthside adapters are implemented. Track each step with the checkboxes below.

**Goal:** Persist bounded encrypted Minecraft transfer chunks privately, then publish a single complete ciphertext artifact only after the whole-file size and SHA-256 match the active transfer metadata.

**Architecture:** Add a Linux server-side encrypted transit cache beneath `internal/minecraft/remote` at `/var/lib/homeos/minecraft/transfers`, using descriptor-relative `openat` operations with `O_NOFOLLOW` and `renameat2(RENAME_NOREPLACE)`. It stores one digest-checked chunk per file in a private per-transfer directory, assembles chunks through a private temporary file, rechecks the complete ciphertext digest, and publishes only the verified ciphertext artifact. Hearthside remains the authority for world files, archive validation, and final destination staging. The module is not an API route, does not update SQLite, decrypts no data, and cannot start Minecraft; callers must supply metadata loaded from the durable transfer journal and commit receipts only after the corresponding chunk is durable.

**Tech Stack:** Go 1.27.4, `golang.org/x/sys/unix` descriptor-relative file operations, the existing `internal/minecraft/remote/transfer_chunk.go` frame parser, Linux WSL test environment.

## Global Constraints

- Every transfer ID is exactly 32 lowercase hexadecimal characters; filenames are constructed only from validated IDs and numeric chunk indexes.
- Each binary frame is decoded by `DecodeTransferChunk` with the active journal's transfer ID, ciphertext length, digest, and `MaxEncryptedTransferBytes` limit.
- Each chunk file and final artifact is regular, private mode `0600`; each transfer directory and the configured root are private mode `0700` and owned by the effective service UID.
- Chunk payloads never enter SQLite, logs, audit events, or JSON/base64 requests; the only stored values in SQLite remain the existing receipt digest and size.
- A chunk receipt may be committed only after `PutChunk` returns successfully and the data and containing directory have been synced.
- `receipts-complete` is not an artifact verification result. `Assemble` must read every exact index, verify total bytes and whole ciphertext SHA-256, and only then create the final `artifact.enc`.
- A failed write before publication leaves no final artifact. If a response is lost after publication, the next call reopens and rehashes the published bytes before returning them. A crash-left temporary file is never treated as a complete chunk or artifact.
- The configured root must be exactly `/var/lib/homeos/minecraft/transfers`, beneath the existing HomeOS service write allowance. The package creates and validates `/var/lib/homeos/minecraft` as service-owned, primary-group-owned, mode `0700`, so the artifact-store child does not inherit the state directory's `homeos-backup-read` group or setgid bit. `OpenTransferArtifactStore` validates that parent, creates the cache child if absent, enforces owner-only mode `0700`, and keeps an exclusive `flock` for the store lifetime; tests may inject a private temporary root. Transfer directories, temporary files, chunks, and artifacts are effective-UID-owned and mode `0700`/`0600` as appropriate.
- The Linux implementation is the only supported implementation. A non-Linux stub preserves cross-platform package compilation and returns `ErrTransferArtifactStoreUnsupported` for every operation.
- Filesystem data is committed before its SQLite receipt. A crash between those commits leaves an orphan file; retry must validate and reuse identical bytes before the database can record the receipt. If SQLite reports a receipt but the file is missing or corrupt, assembly fails and the caller must retry the authenticated frame or abort and clean the transfer.
- The artifact store cannot query SQLite. `Assemble` accepts a value snapshot populated directly from the transfer journal and refuses unless it says `receipts-complete`, the expected/received chunk counts match the protocol-derived count, and the received byte count equals the total. Every production caller must read that snapshot from the current authenticated journal and recheck placement/epoch before and after assembly.
- The per-artifact encrypted-size cap is `MaxEncryptedTransferBytes`. The artifact-store component does not enforce aggregate quotas; schema v46 now enforces a separate logical global byte reservation in the transfer journal. No route-level authorization, per-owner or session count, rate/concurrency limit, completed-artifact retention/disposal, or production route is implemented, so integration must add those controls before exposure.
- The store performs no decryption, archive extraction, server stop/start, placement transition, network call, or Oracle action.
- Keep the store uncalled by production routes until a later reviewed integration adds request proof, transfer authorization, quotas, and abort cleanup.

---

## File map

- Added `homeos/internal/minecraft/remote/transfer_artifact_store.go`: shared types, errors, metadata validation, and platform-dispatched operations.
- Added `homeos/internal/minecraft/remote/transfer_artifact_store_linux.go`: descriptor-relative Linux implementation using `golang.org/x/sys/unix`.
- Added `homeos/internal/minecraft/remote/transfer_artifact_store_other.go`: compile-compatible fail-closed stub for non-Linux builds.
- Added `homeos/internal/minecraft/remote/transfer_artifact_store_linux_test.go`: private-root checks, chunk idempotency/conflict cases, assembly integrity, crash leftovers, symlink/type rejection, cleanup, concurrency, and race coverage. The `_linux_test.go` suffix excludes Linux-specific filesystem tests from non-Linux builds.
- Modify `homeos/internal/minecraft/remote/transfer_chunk_test.go` only if a reusable binary-frame fixture is needed; keep protocol behavior tests with their existing implementation.
- Modify `homeos/docs/MINECRAFT.md`, `homeos/docs/OPERATIONS.md`, and `CHECKLIST.md` to record that a private ciphertext artifact store exists but no transfer route or migration workflow is available.

## Interfaces

```go
import (
	"errors"
	"os"
	"sync"
)

type TransferArtifactStore struct {
	rootFD int
	mu     sync.Mutex
	closed bool
}

type VerifiedTransferArtifact struct {
	TransferID string
	Bytes      uint64
	SHA256     string
	file       *os.File
}

type TransferArtifactMetadata struct {
	TransferID         string
	State              string
	TotalBytes         uint64
	SHA256             string
	ExpectedChunkCount uint64
	ReceivedChunkCount uint64
	ReceivedBytes      uint64
}

var ErrTransferArtifactStoreUnsupported = errors.New("Minecraft transfer artifact storage is unsupported on this platform")

func OpenTransferArtifactStore() (*TransferArtifactStore, error)
func (s *TransferArtifactStore) PutChunk(metadata TransferArtifactMetadata, frame []byte) (alreadyStored bool, err error)
func (s *TransferArtifactStore) Assemble(metadata TransferArtifactMetadata) (*VerifiedTransferArtifact, error)
func (a *VerifiedTransferArtifact) Read(p []byte) (int, error)
func (a *VerifiedTransferArtifact) Close() error
func (s *TransferArtifactStore) Remove(transferID string) error
func (s *TransferArtifactStore) Close() error
```

The Linux test file uses the unexported `openTransferArtifactStoreAtForTest(root string)` constructor. Production code has no API for selecting an arbitrary filesystem path.

`PutChunk` accepts `metadata.State == "active"` or `"receipts-complete"` so a lost response can be retried after the database committed the final receipt. It validates the protocol-derived expected chunk count, decodes the complete frame using the metadata's transfer ID/size/digest, then creates `chunk-%05d` with exclusive `openat(O_NOFOLLOW)` in the descriptor-held transfer directory. It publishes the file with Linux `renameat2(RENAME_NOREPLACE)` and syncs both the file and directory before returning. An identical already-durable chunk returns `alreadyStored=true`; changed bytes at the same index fail without replacing the prior file. `Assemble` requires `metadata.State == "receipts-complete"`, exact expected/received chunk counts, and `ReceivedBytes == TotalBytes`; it then reads the exact contiguous indexes, writes one private temporary artifact, syncs it, hashes the complete bytes with `HashEncryptedTransfer`, calls `ValidateCompletedTransfer`, publishes with Linux `renameat2(RENAME_NOREPLACE)`, and syncs the transfer directory. The store verifies the supplied snapshot's shape but does not authenticate it or query SQLite; the caller is responsible for obtaining it from the journal and checking workflow/epoch. If the artifact already exists, the method rehashes it and returns it only when the metadata matches. `Remove` deletes only recognized store-owned filenames via `unlinkat` and refuses symlinks, non-regular files, or unexpected entries. Every directory open uses `O_DIRECTORY|O_NOFOLLOW`; every file open uses `O_NOFOLLOW`; ownership and mode are rechecked using `fstat` on the opened descriptor, so same-UID path replacement cannot redirect operations to another transfer directory. Interrupted `.part` files are removed only when their names, owner, type, and mode match the store's exact temporary-file pattern; final chunk files with no committed receipt remain reusable only after digest verification.

## Task 1: Implement confined private chunk storage

**Files:** Create `homeos/internal/minecraft/remote/transfer_artifact_store.go`; create `homeos/internal/minecraft/remote/transfer_artifact_store_linux_test.go`.

- [x] Open the packaged private `/var/lib/homeos/minecraft` parent with `O_DIRECTORY|O_NOFOLLOW`, verify its service UID/GID and exact mode `0700`, create `transfers` through `mkdirat`, and validate the private child with `fstat`. The unexported test constructor performs equivalent owner/mode checks for its private temporary root. The package upgrade script creates the parent without expanding the top-level state whitelist.
- [x] Define and validate `TransferArtifactMetadata`; derive expected chunk count from `TotalBytes`, allow `active` or `receipts-complete` for an exact idempotent `PutChunk` retry, and require `receipts-complete` plus exact received/expected counts and total bytes for `Assemble`.
- [x] Decode a complete frame with `DecodeTransferChunk`; check available destination space before writing; persist only its exact `Data` bytes into an exclusive temporary regular file, sync it, close it, publish the numeric chunk filename with `renameat2(RENAME_NOREPLACE)`, and sync both transfer and parent directories before returning success.
- [x] For same-index retries, open the existing file with `openat(O_NOFOLLOW)`, check regular-file type, owner UID, mode, length, and byte equality; return idempotent success only for identical content. A crash-left final chunk with no database receipt is reusable only after this exact validation; a conflicting file is never overwritten.
- [x] Test valid chunk round-trip, same-content retry, changed-content retry, truncated frame, wrong transfer ID/total, index/count/size boundary checks in the frame parser, symlinked root, group/other-readable root, a transfer-ID directory replaced by a symlink, and special-file cleanup refusal.
- [x] Run the focused transfer-store test suite and confirm rejection cases fail closed.

## Task 2: Assemble and publish only whole-file-verified ciphertext

**Files:** Modify `homeos/internal/minecraft/remote/transfer_artifact_store.go`; extend its test file.

- [x] Derive the expected chunk count from the protocol's 1 MiB size and require every index from zero through the final index with its exact expected length.
- [x] Open each chunk without following links, write it into a same-directory mode-0600 temporary artifact using bounded streaming, sync and close the artifact, then hash the persisted temporary bytes with `HashEncryptedTransfer` and `ValidateCompletedTransfer` before publication.
- [x] Check available filesystem space for a second full ciphertext copy before assembly. Publish `artifact.enc` with Linux `renameat2(RENAME_NOREPLACE)` and sync the transfer directory. If `artifact.enc` already exists, rehash it and accept only an exact size/digest match.
- [x] Return a seeked, read-only handle that the caller can stream without receiving a filesystem path. Close the handle exactly once and reject operations after store close.
- [x] On missing, reordered, truncated, tampered, oversized, or extra chunk data, remove only the unpublished temporary artifact and preserve existing chunk evidence for a safe retry or explicit abort. A file receipt with missing or corrupt bytes blocks assembly and forces authenticated resend or explicit abort.
- [x] Test multi-chunk/final-short-chunk integrity, interrupted assembly, whole-file digest mismatch, existing correct/corrupt artifact replay, and publication/retry boundaries.
- [x] Run the transfer-store suite and race detector.

## Task 3: Add bounded, symlink-safe cleanup and record the boundary

**Files:** Modify `homeos/internal/minecraft/remote/transfer_artifact_store.go`; extend its test file; modify `homeos/docs/MINECRAFT.md`, `homeos/docs/OPERATIONS.md`, and root `CHECKLIST.md`.

- [x] `Remove` accepts only a validated transfer ID, opens its directory through the held root, refuses unknown names and non-regular entries, removes recognized files through the directory handle, syncs the root, and syncs an already-absent directory entry before reporting idempotent success.
- [x] Test removal of partial and corrupted published artifacts, repeated removal, unexpected files, symlinked entries, FIFO refusal, and a transfer directory replaced with a symlink. Concurrent remove/write operations are serialized. Crash-point hooks cover pre/post publication, directory sync, unlink and cleanup retry.
- [x] Document that the artifact store is a private source building block only; signed API transport, quota/reservation policy, database receipt integration, HomeOS-to-Hearthside byte transport, recipient decryption, archive validation, publication into the server data root, remote start, cutover, reverse transfer, and Oracle qualification remain absent.
- [x] Focused package tests, transfer-store race test, store vet, Windows cross-compile, and package contract test pass.
- [x] Review the implementation boundary: `receipts-complete` is not a usable Minecraft world migration and no production route calls the store.

- [ ] Before any API route can call this store, add route-level authorization, per-owner and concurrent-session quotas, request-rate limits, and bounded artifact retention/disposal. Schema v46 now supplies a global logical ciphertext-byte reservation and retry-safe aborted-transfer cleanup acknowledgment; this is not physical disk preallocation. Actual free space is checked at each artifact write/assembly, and the HomeOS transit cache stores ciphertext only without replacing Hearthside's private import staging authority.

## Acceptance boundary

This plan is complete when the store can safely persist and reassemble encrypted chunks with crash-safe publication, byte-for-byte integrity, private filesystem permissions, idempotent retry, and safe cleanup under focused tests and race testing. It does not make any HTTP endpoint callable, does not execute a runner job, and does not allow a Minecraft server start or placement cutover. A later plan must integrate the store with durable authorization and Hearthside's fixed export/staging sockets before it can be described as end-to-end transfer.

On non-Linux systems, the public API compiles but each operation returns `ErrTransferArtifactStoreUnsupported`. The production constructor accepts only `/var/lib/homeos/minecraft/transfers`; an unexported test constructor may accept a private temporary directory. The store's mutex serializes write, assembly, and cleanup within the process, while `.store.lock` with nonblocking exclusive `flock` prevents a second process or store instance from mutating the cache. Transfer-directory entries are synced before a chunk write can succeed; an absent-directory cleanup retry also syncs the root before reporting success. Its callers must enforce journal snapshot validity, placement phase, runner identity, epoch, owner authorization, and request nonce consumption; the filesystem module enforces none of those database facts.
