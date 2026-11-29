# Minecraft Encrypted Source Export Implementation Plan

> **Execution boundary:** Implement [`2026-11-28-minecraft-encrypted-source-export-design.md`](../specs/2026-11-28-minecraft-encrypted-source-export-design.md). This plan creates a durable encrypted source transfer for an already stopped local placement. It does not start or cut over the remote server.

**Goal:** Owner-authorized export of the exact verified Hearthside placement backup, encrypted to the paired runner, durably published and retrievable as a signed manifest and bounded ciphertext chunks.

**Architecture:** Keep Hearthside archive access behind the root-only control socket. Hearthside returns a revalidated read-only descriptor with `SCM_RIGHTS`; the root helper validates the pinned target recipient, signs the manifest and encrypts the archive; only ciphertext crosses to `homeosd`. A durable export intent bridges SQLite/filesystem crash boundaries. The artifact store has a pending ciphertext state, and a transfer becomes active only after the final ciphertext is durable.

**Tools and libraries:** Go, SQLite, Unix domain sockets/`SCM_RIGHTS`, age X25519, Python Hearthside adapter, OpenAPI 3.1, systemd.

## Task 1: Trusted source metadata and Hearthside descriptor export

**Files:** `Minecraft server/homeos_adapter/control_socket.py`, `Minecraft server/launcher/serverkit.py`, related Hearthside tests, `Minecraft server/homeos_adapter/README.md`, and the RC release metadata/scripts.

Add the packaged Hearthside build to the durable placement-backup sidecar and validated metadata response. Add strict `open-placement-backup` request and result validation. Under existing placement/action locks, require the exact `staging-target` gate, selected ready profile, inactive service/no pending job/no Java process, matching job/epoch/backup sidecar and fresh exact archive size/SHA/profile validation. Resolve only the sidecar-bound archive through safe directory-relative open calls. Pass a read-only descriptor with `SCM_RIGHTS`, return sanitized metadata only, and close all unused descriptors on every failure. Keep the operation root-only and do not grant `homeosd` the broad Hearthside-control group.

## Task 2: Typed Hearthside client and helper-to-daemon encrypted stream

**Files:** `homeos/internal/minecraft/hearthside/control.go`, `homeos/internal/hostrpc/protocol.go`, `client.go`, `server.go`, `cmd/homeos-host/main.go`, their focused tests, and service/package files if the fixed stream needs an isolated socket.

Implement descriptor receipt with `recvmsg`/`SCM_RIGHTS`, strict metadata validation, descriptor type/owner/mode/size checks, rewind, deadline, and closure. Add a fixed metadata-read operation so the API can obtain the signed-backup build metadata before constructing its canonical v2 transfer manifest; the root helper opens and validates the archive descriptor, returns only metadata, and closes the descriptor. Then implement a separate typed streaming HostRPC operation with a bounded length-prefixed header and ciphertext frames/footer. Verify the manifest with the HomeOS transfer-authority key and verify the runner's age-recipient binding separately with the paired runner signing key carried in the request. Compare every manifest archive/profile/game-version/job/epoch/target field with Hearthside metadata. Encrypt the descriptor with the existing age implementation through a ciphertext-size-limited writer. Prove the exact plaintext byte count and SHA-256 while streaming; any error terminates the response without claiming success. Preserve the ordinary HostRPC JSON request/response wire format and maximum sizes.

## Task 3: Recoverable ciphertext staging and export-intent schema

**Files:** `homeos/internal/minecraft/remote/transfer_artifact_store.go`, Linux and non-Linux implementations/tests, `homeos/internal/store/migrations.go`, `minecraft_transfers.go` and tests.

Add private `artifact.pending` streaming preparation and verified idempotent promotion to `artifact.enc`. Enforce total encrypted-byte caps while receiving, SHA/size calculation, exclusive temporary creation, descriptor-relative no-follow, exact owner/mode/link checks, file and directory sync, no-replace rename, free-space checks, and strict cleanup of only known files. Add durable export-intent schema and store transactions binding owner/device/runner/profile/job/revision/epoch/backup/recipient/request digests, stable transfer and manifest IDs, signed manifest, ciphertext metadata and phase. Persist maximum capacity before source streaming, then release that provisional reservation atomically when the active transfer reservation is created at twice actual ciphertext size. Add atomic transition helpers and recovery lookup that refuses mismatched or missing committed bytes.

## Task 4: Owner export API and signed runner manifest read

**Files:** Add `homeos/internal/api/minecraft_transfer_export.go` and tests; modify `server.go`, store/repository interfaces, `homeos/api/openapi.yaml`, and Minecraft/operations/security/checklist docs.

Add strict owner/device/CSRF and Admin authorization, target/recipient verification, exact owner confirmation, current `staging-target` and fresh stopped checks, one-export concurrency admission, audit-before-effect, durable intent, stream encryption, staged artifact recovery, final transfer creation and exact idempotency replay. Add a runner-signed bodyless GET for the exact active transfer's stored manifest/signature. It must verify active owner target and current placement/backup binding in the store transaction and consume the replay nonce. Existing GET chunks remain available only after the final artifact and active row both exist. No runner import/start/cutover call is allowed.

## Task 5: Verification and release evidence

Run affected Go unit/race/vet tests; full HomeOS Go tests and vet; full Hearthside Python tests; OpenAPI parsing; Linux/Windows cross-compilation; and matched source package checks. Inject failure at every sidecar, descriptor, helper stream, staging sync, intent update, publish, active-row, audit and response boundary. Verify exact retry, tamper refusal, capacity release, no plaintext persistence, no target start and no placement ownership change. Update `CHECKLIST.md` and release notes with exact evidence and explicitly retain native-host, signing, runner receipt/import, Oracle and gameplay gates.

## Acceptance

- Only the exact verified stopped source backup can be exported, and no caller can select an archive path or target recipient.
- Hearthside and root validate all placement, archive and key bindings; only ciphertext enters HomeOS transfer staging.
- The published signed manifest and each downloaded chunk refer to the same immutable backup, target, workflow, epoch and transfer.
- Durable retries recover the same ciphertext and never activate a transfer before its final bytes are durable.
- The complete HomeOS and Hearthside source test suites and static checks pass. No deployment or live migration claim is made until later target/import/cutover/return/Oracle gates pass.
