# Minecraft Runner Transfer Chunk Ingress Implementation Plan

> **For agentic workers:** Execute the tasks in order. The endpoint accepts only authenticated runner ciphertext for an already-created `from-runner` journal entry; it does not enable world migration or a browser upload path.

**Goal:** Join signed Minecraft runner chunk uploads to the private ciphertext store and durable receipt journal with an exact bounded binary contract and crash-safe retry semantics.

**Architecture:** A runner signs a raw fixed-size chunk frame for a dedicated `PUT` route. HomeOS authenticates the enrolled runner's Ed25519 signature over the exact method/path/body, rejects query parameters and oversized bodies, and limits concurrent ingress. The store reads the runner-scoped transfer journal, writes and syncs ciphertext through `TransferArtifactStore.PutChunk`, then commits the signed nonce and receipt in SQLite. A database failure after the filesystem write leaves only an idempotently reusable orphan file; a receipt is never recorded before bytes are durable.

**Tech Stack:** Go 1.27.4, existing Ed25519 runner request protocol, SQLite transfer journal, Linux private `TransferArtifactStore`, OpenAPI 3.1, Ubuntu 24.04 WSL test/package qualification.

## Global Constraints

- The only route is `PUT /api/v1/minecraft/runner/{runnerID}/transfers/{transferID}/chunks`; it accepts the fixed binary transfer frame, not JSON, base64, an archive path, or a browser session.
- The request must have no query string, must use the exact transfer-frame media type, and must carry a valid signed request envelope for the enrolled runner identity.
- The frame body is at most `TransferChunkSize + 108` bytes; it must pass the existing transfer-frame parser against the current durable journal's transfer ID, ciphertext length, digest, state, and expected chunk shape.
- Only `from-runner` transfers may upload through this endpoint. Owner authorization, placement epoch, runner identity, fresh timestamp, replay nonce, current placement, and duplicate/conflicting receipt rules remain enforced by the existing store transaction.
- Persist and sync the artifact chunk before committing its SQLite receipt. On journal failure, keep the unreceipted file for exact safe retry or explicit abort cleanup; never roll it back by deleting a file that may be shared with a committed receipt.
- Reject new work when the fixed global chunk-ingress concurrency bound is full. Keep response bodies bounded and disclose only transfer ID, fixed state, receipt count, byte count, and replay status.
- The endpoint does not assemble/decrypt archives, ask Hearthside for export/import, start a server, change placement, or implement retention. It is not the missing end-to-end return-to-local workflow.

---

## File map

- Modify `homeos/internal/store/minecraft_transfers.go`: define the artifact-writer interface, add the durable `PersistMinecraftTransferChunk` orchestration, runner-scoped journal lookup, and make the receipt-only transaction helper private so production callers cannot accidentally record before storage.
- Modify `homeos/internal/store/minecraft_transfers_test.go`: replace receipt-only calls with a fake artifact writer and prove write-before-receipt, no receipt after write failure, replay behavior, conflict behavior, and direction/state rejection.
- Create `homeos/internal/api/minecraft_transfer_chunks.go`: define the strict binary body reader, runner-authenticated route handler, bounded ingress semaphore, safe error mapping, and minimal response.
- Modify `homeos/internal/api/server.go`: add the artifact-writer dependency, bounded semaphore, and route registration.
- Modify `homeos/internal/api/minecraft_transfer_chunks_test.go` and existing runner test helpers as needed: verify signatures, body digest, path, request ID, timestamp, content type, query/body/size limits, concurrency rejection, unauthorized runner, invalid transfer, durable retry, and response privacy.
- Modify `homeos/cmd/homeosd/main.go`: open the packaged artifact store once, inject it into API configuration when available, keep the daemon usable with the feature disabled when the cache is unavailable, and close the store after HTTP shutdown.
- Modify `homeos/api/openapi.yaml`, `homeos/docs/MINECRAFT.md`, root `PLAN.md`, root `CHECKLIST.md`, and `homeos/dist/RELEASE-CURRENT.md`: document exact route/limits, evidence, and the still-missing source export/import, download, decryption, destination staging, and placement orchestration.

## Interfaces

```go
type MinecraftTransferArtifactWriter interface {
    PutChunk(remote.TransferArtifactMetadata, []byte) (bool, error)
}

func (s *Store) PersistMinecraftTransferChunk(
    ctx context.Context,
    artifacts MinecraftTransferArtifactWriter,
    request MinecraftTransferChunkRequest,
    now time.Time,
) (transfer MinecraftTransfer, replayed bool, err error)
```

The persisted method accepts only an enrolled runner proof and `from-runner` transfer. It loads the row by both transfer ID and runner ID, writes the validated file first, and then consumes the nonce and records the receipt inside the existing transaction. A retry uses a fresh signed request ID with the exact same frame; it is accepted idempotently. Replaying an already-consumed request envelope is rejected, and an altered frame for a committed index conflicts.

## Task 1: Make file-before-receipt a required store path

**Files:** Modify `homeos/internal/store/minecraft_transfers.go` and `homeos/internal/store/minecraft_transfers_test.go`.

- [x] Add `MinecraftTransferArtifactWriter` and a runner-scoped transfer lookup that returns not-found on runner mismatch.
- [x] Add `PersistMinecraftTransferChunk`; require non-nil artifact writer, a valid runner proof, a valid opaque transfer ID, a nonzero time, the matching runner, an active or receipts-complete `from-runner` transfer, and valid transfer metadata.
- [x] Build `remote.TransferArtifactMetadata` only from the loaded journal row, call `PutChunk` with the signed binary frame, and invoke the existing receipt/nonce transaction only after `PutChunk` succeeds.
- [x] Rename the receipt-only method to a private helper and update same-package tests so all exported production entry points enforce file-before-receipt ordering.
- [x] Test writer failure leaves zero chunk receipts and permits exact retry; successful write commits the receipt; duplicate index/same bytes replays; changed bytes conflicts; and `to-runner` direction is refused before writing.
- [x] Run focused transfer journal tests in Ubuntu 24.04 WSL.

## Task 2: Add signed bounded runner upload endpoint

**Files:** Modify `homeos/internal/api/server.go` and `homeos/cmd/homeosd/main.go`; create `homeos/internal/api/minecraft_transfer_chunks.go`; add handler tests.

- [x] Register only `PUT /api/v1/minecraft/runner/{runnerID}/transfers/{transferID}/chunks`.
- [x] Require an exact binary media type, reject query strings and transfer IDs outside the lowercase 32-hex format, and read no more than `TransferChunkSize+108` bytes through `http.MaxBytesReader`.
- [x] Verify the existing signed runner envelope against the enrolled Ed25519 public key and bind it to the exact binary body before invoking the repository.
- [x] Add a two-slot per-API ingress semaphore; reject when saturated without reading or persisting the submitted frame.
- [x] Inject the production artifact store into the API from `homeosd`; if it cannot be opened, keep the API alive but return a fixed unavailable response for chunk ingress. The artifact store closes during daemon teardown after HTTP shutdown.
- [x] Return a fixed bounded JSON summary and map unauthorized, malformed, missing, conflicting, capacity, and storage errors to stable status/error codes without exposing paths, digests, database text, or ciphertext.
- [ ] Extend tests to cover successful HTTP persistence against a real transfer journal/artifact store, no repository, aborted state, and the full error mapping. Current HTTP tests cover both signed dispatch through a stubbed repository and the expected unknown-transfer result from the real store, as well as invalid signatures, queries, media type, oversize, unknown-length and empty bodies, concurrency saturation, and unavailable storage. Store tests cover durable write/retry ordering.
- [x] Run focused API and store tests in Ubuntu 24.04 WSL.

## Task 3: Document and qualify the narrow ingress

**Files:** Modify `homeos/api/openapi.yaml`, `homeos/docs/MINECRAFT.md`, root `PLAN.md`, root `CHECKLIST.md`, and `homeos/dist/RELEASE-CURRENT.md`.

- [x] Add the exact runner-authenticated binary endpoint, media type, frame cap, response schema, fixed error codes, and no-query rule to OpenAPI 3.1.
- [x] Record in `docs/MINECRAFT.md`, the root plan/checklist, and `dist/RELEASE-CURRENT.md` that only existing `from-runner` ciphertext can be received; no transfer creation, source export, assembly/decryption, Hearthside staging/import, owner acceptance, placement transition, or Oracle operation is enabled.
- [x] Run `go test -p 1 -timeout=600s -count=1 ./...`, `go vet -p 1 ./...`, focused transfer ingress/store race tests, and OpenAPI parsing in Ubuntu 24.04 WSL.
- [x] Build and verify matched amd64/arm64 `.207` packages after packaged docs are final; verify packaged OpenAPI/Minecraft-document parity, keep packages unsigned/uninstalled, and leave services inactive.

## Acceptance boundary

This block is complete only when a signed enrolled runner can durably upload an exact bounded ciphertext frame through the fixed route, receipts cannot become durable before the encrypted bytes are synced, replay/conflict/concurrency/error behavior is tested, and matched source-qualification packages pass. It does not make world migration usable: no source export or target pull, decryption, safe destination publication, start/cutover/return, or operational Oracle offload is part of this block.
