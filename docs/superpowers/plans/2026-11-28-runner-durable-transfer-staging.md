# Runner Durable Transfer Staging Implementation Plan

> **For agentic workers:** Implement each task against the design at `homeos/docs/superpowers/specs/2026-11-28-runner-durable-transfer-staging-design.md`. Keep each step independently testable and do not introduce decryption, import, or server-start behavior.

**Goal:** Persist and verify a complete signed Minecraft transfer ciphertext on the paired runner before sending HomeOS the completion receipt that permits source cleanup.

**Architecture:** Add a Linux-only, descriptor-relative store below the runner's protected state directory. A one-shot runner command uses the paired control client to download, durably publish ciphertext and a strict signed recovery record, then send a fresh signed completion request; retries validate and reuse the same local object. Systemd and package rules grant write access only to the exact transfer subdirectory.

**Tech Stack:** Go, Linux `openat`/`renameat2`/`fsync`/`flock`, Ed25519 signed HomeOS requests, existing HTTPS `runnerclient.ControlClient`, signed transfer manifests, SQLite-backed HomeOS completion endpoint, systemd, Debian packaging, Go tests.

**Implementation status (2026-11-28):** The source implementation, focused runner/CLI/deploy tests, runnerclient transfer race tests, full serial HomeOS Go suite, and repository-wide `go vet` pass in Ubuntu 24.04 WSL. Staging has a no-eviction aggregate bound of four maximum encrypted objects and 64 directories. The source has not been repackaged or installed; there is no operator cleanup/consumption workflow, import/decryption, target start/cutover, Oracle operation, or native runner qualification.

## Global Constraints

- Use the existing `/var/lib/homeos-minecraft-runner` identity and its pinned HomeOS transfer key; never accept a signing key or age recipient from command-line input.
- Write only below `/var/lib/homeos-minecraft-runner/transfers`; do not make the identity file or parent state directory writable by the service.
- Publish only regular owner-only files with one hard link; reject symlinks, special files, unknown fields and unknown directory entries.
- Never acknowledge before ciphertext and its canonical recovery record are synced and revalidated.
- Preserve verified ciphertext after acknowledgement; do not decrypt, import, start, or alter Minecraft placement in this plan.
- On every uncertain network result, preserve a `ready` record and retry the exact size/digest with a fresh signed request ID.
- Bound retained transfer state to four times `MaxEncryptedTransferBytes` and 64 transfer directories. Never evict acknowledged files; fail closed at the cap until a separate cleanup/consumption design exists.

---

### Task 1: Define the durable record and staging API

**Files:**
- Create: `homeos/internal/minecraft/runnerclient/transfer_stage_linux.go`
- Create: `homeos/internal/minecraft/runnerclient/transfer_stage_linux_test.go`
- Modify: `homeos/internal/minecraft/runnerclient/transfer_download_linux.go`

**Interfaces:**
- `type transferStageRecord struct { Version uint32; State string; TransferID string; Manifest minecraftremote.TransferManifest; Signature string; CiphertextBytes uint64; CiphertextSHA256 string; ChunkCount uint64; CreatedAt time.Time; UpdatedAt time.Time }`
- `type MinecraftTransferStageStore struct { rootFD int; lockFD int; closed bool }`
- `func OpenMinecraftTransferStageStore(stateDir string) (*MinecraftTransferStageStore, error)` opens exactly the fixed `transfers` child below the supplied protected runner state directory.
- `func (s *MinecraftTransferStageStore) Close() error`
- `func (s *MinecraftTransferStageStore) Begin(ctx context.Context, transferID string) (*MinecraftTransferStage, error)` acquires the exclusive store lock and creates or opens only the ID-bound private transfer directory.
- `type MinecraftTransferStage struct { TransferID string; File *os.File; dirFD int; fileName string; ... }`
- `func (s *MinecraftTransferStage) Publish(result MinecraftTransferDownloadResult, now time.Time) (transferStageRecord, error)` syncs and validates the exact written bytes, publishes the artifact and record without replacement, and syncs the directory.
- `func (s *MinecraftTransferStage) LoadReady(transferID string) (transferStageRecord, *os.File, error)` requires exact canonical record and validated ciphertext bytes.
- `func (s *MinecraftTransferStage) MarkAcknowledged(record transferStageRecord, now time.Time) error` atomically rewrites the record only from `ready` to `acknowledged` for the same identity and digest.

- [ ] Write validation tests for 32-character lowercase transfer IDs, strict record fields, supported state values, signed-manifest consistency, digest format, ciphertext limits, canonical JSON, and timestamp bounds.
- [ ] Run the focused test and confirm the new store has no network or server-control dependencies.
- [ ] Implement descriptor-relative directory/file open, exclusive lock, private modes, file and directory sync, no-replace rename, and exact inode checks.
- [ ] Add failure injection points for partial write, file sync, record write, rename, and directory sync; ensure any injected error leaves no acknowledged record.
- [ ] Test lock exclusion, symlink/hard-link/FIFO/unknown-entry rejection, and that failures preserve or remove only the exact known partial inode.
- [ ] Run `go test ./internal/minecraft/runnerclient -run 'TestMinecraftTransferStage' -count=1` and `gofmt -d` on changed Go files.

### Task 2: Make the existing downloader publish and recover durable ciphertext

**Files:**
- Modify: `homeos/internal/minecraft/runnerclient/transfer_download_linux.go`
- Modify: `homeos/internal/minecraft/runnerclient/transfer_download_linux_test.go`
- Test: `homeos/internal/minecraft/runnerclient/transfer_stage_linux_test.go`

**Interfaces:**
- Add `func (c *ControlClient) StageMinecraftTransfer(ctx context.Context, stateDir, transferID string) (MinecraftTransferDownloadResult, bool, error)`.
- The boolean is true only when an already-published `ready` or `acknowledged` object was revalidated and reused.
- The method must retain the verified manifest and signature in the local record; it must not call HomeOS completion.

- [ ] Add a local TLS fixture with a signed manifest and two framed chunks; stream the decoded payload directly into the exclusive stage file.
- [ ] Test exact final ciphertext, record manifest/signature, file mode/link count, and chunk digest/byte count after publication.
- [ ] Test interruption after each chunk and verify no record reaches `ready`; retry removes only the known partial and downloads again.
- [ ] Test a crash-shaped final artifact without record; adopt it only after fetching and matching the same signed manifest and whole-file digest.
- [ ] Test wrong pin, changed recipient, changed signed manifest, corrupted ready file, unknown transfer-directory entry, and mismatched record all fail closed without overwriting existing data.
- [ ] Test simultaneous calls for one transfer serialize through the store lock and produce one immutable artifact.
- [ ] Run `go test ./internal/minecraft/runnerclient -run 'TestDownloadMinecraftTransfer|TestMinecraftTransferStage' -count=1` and the focused race tests.

### Task 3: Add signed completion acknowledgement and retry state

**Files:**
- Modify: `homeos/internal/minecraft/runnerclient/transfer_download_linux.go`
- Modify: `homeos/internal/minecraft/runnerclient/transfer_download_linux_test.go`
- Verify: `homeos/internal/api/minecraft_transfer_complete.go`

**Interfaces:**
- `func (c *ControlClient) AcknowledgeMinecraftTransferDownload(ctx context.Context, record transferStageRecord) error`
- Internal request JSON: `{"ciphertextBytes":<uint64>,"ciphertextSha256":"<64 lowercase hex>"}`.
- Endpoint: `POST /api/v1/minecraft/runner/{runnerID}/transfers/{transferID}/complete`.
- Signed request uses the exact method, escaped path, body digest, a unique 16-byte lowercase-hex request ID, and current UTC Unix timestamp.
- Success response is strict JSON `{ "transferId": "...", "state": "downloaded", "replayed": true|false }` with HTTP 200, exactly one `Cache-Control: private, no-store`, exactly one `Content-Type: application/json; charset=utf-8`, exactly one `X-Content-Type-Options: nosniff`, and no content encoding.

- [ ] Implement a bounded request helper that signs only the exact completion URL/body and rejects query, redirect, proxy, malformed status, invalid response headers, oversized JSON, unknown fields, wrong transfer ID, or non-`downloaded` state.
- [ ] Add tests for valid acknowledgement, unique IDs on retries, HomeOS exact replay after lost response, invalid signature/time, response header/body mismatches, oversized responses, and cancellation.
- [ ] In `StageMinecraftTransfer`, first load/revalidate a ready record or download/publish a new one, then call acknowledgement; change the record to `acknowledged` only after a valid response.
- [ ] Test that transport failure leaves a valid `ready` record and never removes the local ciphertext; retry must reuse the file and issue a new signed request ID.
- [ ] Test that if HomeOS commits and drops the response, a second invocation reuses the verified object, receives terminal replay, and marks local state `acknowledged`.
- [ ] Test that an already `acknowledged` local object is revalidated and causes no network request.
- [ ] Run the focused runnerclient suite and `go test -race ./internal/minecraft/runnerclient -run 'Test.*Transfer' -count=1`.

### Task 4: Add the one-shot runner command

**Files:**
- Modify: `homeos/cmd/homeos-minecraft-runner/main_linux.go`
- Modify: `homeos/cmd/homeos-minecraft-runner/main_linux_test.go`
- Modify: `homeos/internal/minecraft/runnerclient/control_linux.go`

**Interfaces:**
- Command: `homeos-minecraft-runner receive-transfer --transfer-id <32-lowercase-hex> --state-dir <protected-state-dir>`.
- The command loads only a paired identity, creates a bounded HTTPS control client, invokes `StageMinecraftTransfer`, closes all key and file handles, and prints JSON containing `transferId`, `state`, `ciphertextBytes`, and `reused` only.
- `run` and `enroll` command behavior remains unchanged.

- [ ] Add CLI parsing tests for missing/duplicate/unknown flags, invalid transfer IDs, invalid state directory, and pending/unpaired identity.
- [ ] Add command tests with a local signed TLS server; confirm the CLI never prints the age identity, signing key, local path, archive name, or error response body.
- [ ] Test cancellation, server timeout, and exact replay behavior without invoking Hearthside or systemd.
- [ ] Run `go test ./cmd/homeos-minecraft-runner ./internal/minecraft/runnerclient -count=1`.

### Task 5: Package the exact writable directory and verify the unit

**Files:**
- Modify: `homeos/deploy/build-deb.sh`
- Modify: `homeos/deploy/systemd/homeos-minecraft-runner.service`
- Modify: `homeos/deploy/systemd_contract_test.go`
- Modify: `homeos/deploy/PACKAGE.md`
- Modify: `homeos/docs/MINECRAFT.md`

**Interfaces:**
- Package-owned store directory is exactly `/var/lib/homeos-minecraft-runner/transfers`, owner/group `homeos-minecraft-runner:homeos-minecraft-runner`, mode `0700`.
- Unit adds `ReadWritePaths=/var/lib/homeos-minecraft-runner/transfers` and retains read-only `/var/lib/homeos-minecraft-runner` for identity and all other objects.
- Package script refuses symlinked, non-directory, wrong-owner, wrong-group, wrong-mode, or unexpected existing transfer-state objects; it does not delete user data.

- [ ] Add package script checks for absent, valid, symlinked, and wrong-mode transfer directories in the existing disposable package test harness.
- [ ] Update the systemd contract test to require the exact narrow write path and preserve Docker/Hearthside/HomeOS socket denial.
- [ ] Document the one-shot command, exact owner export prerequisite, retry behavior, retained encrypted file, and explicit absence of import/start behavior.
- [ ] Run shell syntax checks, systemd contract tests, OpenAPI parser, and all package-script checks.

### Task 6: Final transfer-stage verification

**Files:**
- Verify all Task 1–5 files.
- Update: `homeos/CHECKLIST.md` and `homeos/dist/RELEASE-CURRENT.md` only after all evidence is collected.

- [ ] Run focused runnerclient and CLI tests, focused race tests, full serial `go test -p 1 -count=1 ./...`, repository-wide `go vet -p 1 ./...`, and `gofmt -d` over all changed Go files.
- [ ] Run the complete Hearthside Python suite only if Hearthside code changed; otherwise carry forward the recorded 466-pass/one-skip evidence as historical and do not call it a current test run.
- [ ] Build matched unsigned amd64 and arm64 source-qualification packages; verify checksums, Debian metadata, ELF architecture, embedded documentation, maintainer scripts, and systemd unit contents without installing or starting a service.
- [ ] Record that native runner setup, real TLS transfer, actual disk full/power-loss recovery, decryption/import, target Minecraft service, Oracle, gameplay, production signing, and UI/UX remain unqualified or unimplemented.
