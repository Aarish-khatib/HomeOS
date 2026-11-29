# Minecraft Target Attestation Implementation Plan

> **For agentic workers:** Implement the approved non-UI design task-by-task. Keep every task independently testable, preserve the target-staged gate, and do not enable long-running worker imports.

**Goal:** Have HomeOS atomically accept an owner-authorized Hearthside-signed inactive-candidate receipt bound to the exact downloaded transfer and placement workflow.

**Architecture:** Hearthside maintains a target-specific Ed25519 key outside profile backups, exposes only its public key locally, and signs a durable receipt after revalidating the candidate tree under the existing placement/mutation locks. HomeOS pins that key only through an owner/device-confirmed API, verifies the signed receipt inside a runner-authenticated completion request, and performs transfer checks, placement CAS, nonce consumption, idempotency, and audit in one SQLite transaction.

**Tech Stack:** Go 1.27, SQLite, Python 3.10+, `python3-cryptography`, Ed25519, Unix sockets, strict JSON, pytest.

## Implementation status (2026-11-28)

Tasks 1–5 are implemented in the workspace source: Hearthside key provisioning and receipt journaling; protocol-v2 signed receipts; HomeOS owner key pinning and rotation; transactional receipt verification/placement advancement; and runner submission over its paired signed HTTPS channel. The runner reports placement advancement only after checking HomeOS's exact returned transfer, candidate, placement, job, request ID, and receipt digest. Full HomeOS Go tests and repository-wide vet pass; target-import Python tests and full Hearthside tests pass; focused store/API/runner/systemd race checks pass; the OpenAPI YAML parses. Hearthside RC.48 has been built and verified. HomeOS 0.1.218 package builds and verification are underway. No services or household Minecraft worlds were installed or started.

Task 6 is not complete. The source workflow still ends at an inactive, unregistered `installing` candidate and `target-staged` placement; target configuration/start/cutover, rollback, return-to-local, transfer cleanup, Oracle provisioning, native target qualification, real gameplay, and UI/UX remain separate work or release gates.

## Global constraints

- Keep the runner private key separate from the Hearthside target attestation key.
- Keep target private material at `/var/lib/minecraft-server-kit/homeos-attestation/`, never in `/srv/minecraft-server-kit` world/profile backups.
- Never trust the runner's unsigned socket response as target evidence.
- Require an exact current target key pin and signed receipt before `ActionTargetStaged`.
- Recheck pin, transfer, placement and nonce in the same SQLite transaction as the state transition.
- Keep imported candidate state `installing`, inactive and unregistered; never start Minecraft or alter the active link.
- Retain encrypted transfer and candidate until a separate durable cleanup contract exists.
- Keep long-running import out of the 30-second/90-second runner job system.

---

### Task 1: Hearthside durable target identity and public-key endpoint

**Files:**
- Create `Minecraft server/homeos_adapter/target_attestation.py`.
- Modify `Minecraft server/launcher/serverkit.py` to initialize and expose the read-only loopback key endpoint.
- Modify `Minecraft server/scripts/build_deb.py` to depend on `python3-cryptography`.
- Modify `Minecraft server/desktop/root_helper.py` and `Minecraft server/install.sh` to create/validate the target key directory with exact owner/mode during install and upgrade.
- Add `Minecraft server/tests/test_target_attestation.py` and package dependency/path contract assertions.

Implement Ed25519 raw 32-byte keys using `cryptography`. The path `/var/lib/minecraft-server-kit/homeos-attestation/` must be a real, non-symlink mode-0700 directory owned by the service account `minecraft-kit`. Create it safely from the root helper/package lifecycle. Create the private key with `O_CREAT|O_EXCL|O_NOFOLLOW`, mode 0600, file fsync, and directory fsync. Load only regular single-link private files with exact owner/mode and 32-byte length. Never overwrite or repair malformed existing key files. Add GET `/api/v1/homeos/attestation-key` on the loopback dashboard; return only `publicKey`, `keyId` and `fingerprint` with `Cache-Control: no-store`, reject query parameters, and do not include private bytes.

Run: `python3 -m pytest tests/test_target_attestation.py tests/test_deb_package.py -q`.

### Task 2: Candidate tree receipt and socket protocol v2

**Files:**
- Modify `Minecraft server/launcher/target_import.py` to return the verified `candidateTreeSha256` and durably journal the target-signed receipt for exact replay, upgrading existing schema-1 completed journals without changing candidate identity or tree contents.
- Modify `Minecraft server/homeos_adapter/target_import_socket.py` to sign and return protocol-v2 target-stage receipts after the inactive gate and tree revalidation.
- Modify the `serverkit.py` stage callback to pass only validated identity and candidate receipt data.
- Extend target import/socket tests with canonical signing vector, key mismatch, tree tampering, retry and changed-field rejection.

Canonicalize only the exact receipt field set from the spec with sorted ASCII JSON keys and compact separators. Include stable owner ID, target, profile, job, epoch, transfer, manifest ID/hash, source backup ID/hash/bytes, candidate ID/tree hash, `installing`, inactive service assertion, key ID, and timestamp. Use the fixed purpose and version constants. Persist the signed receipt durably in the import journal before returning it. An exact retry must return identical receipt bytes and signature, after revalidating the candidate tree and current gate.

Run: `python3 -m pytest tests/test_target_attestation.py tests/test_target_import.py tests/test_target_import_socket.py tests/test_homeos_placement_gate.py -q`.

### Task 3: HomeOS key pin store and owner APIs

**Files:**
- Modify `homeos/internal/store/store.go` for schema v50 target-key records and strict migration.
- Create `homeos/internal/store/minecraft_target_attestation.go` and tests for pin, rotation, active-workflow refusal, exact replay, owner binding and migration preservation.
- Create `homeos/internal/api/minecraft_target_attestation_key.go` and tests for owner/admin/device/CSRF/idempotency/audit/fingerprint behavior.
- Modify `homeos/internal/api/server.go` and `homeos/api/openapi.yaml` to expose owner pin and explicit rotation routes.

Pin 32-byte Ed25519 public keys by owner subject and active runner ID. Compute the key ID as lowercase SHA-256 of the raw public key. Require the submitted fingerprint and confirmation text to match. Same-key replay returns the original record; replacement requires the expected old key ID and a separate exact rotation confirmation. Refuse rotation during any nonterminal Minecraft placement workflow or active transfer for that runner. Persist the pin mutation and audit event in one transaction.

Run: `CGO_ENABLED=0 go test -count=1 ./internal/store ./internal/api`.

### Task 4: Atomic HomeOS target-stage commit

**Files:**
- Extend `MinecraftPlacementTransitionRequest` and add `CommitMinecraftTargetStage` in `homeos/internal/store/minecraft_placement.go` or a focused sibling file.
- Modify `homeos/internal/api/minecraft_target_stage.go` and add API/store integration tests.
- Modify `homeos/internal/api/minecraft_runner_control.go` only to reuse its existing runner signature verifier.
- Add the runner receipt operation to `homeos/api/openapi.yaml`.

Accept only a runner-signed request for its own runner ID and transfer path. Verify the pinned Hearthside Ed25519 signature over canonical receipt bytes and compare every receipt field with a single SQLite transaction's current placement, pinned key, runner, and downloaded `to-runner` transfer. The transfer must exactly match profile, target, owner ID, workflow job/kind, epoch, manifest ID/digest, and backup ID/hash/bytes. Derive `CandidateStaged` and remote-stopped evidence only from the signed receipt. Commit `ActionTargetStaged`, runner nonce, stable idempotency record, receipt digest and audit atomically. Exact replay returns the original placement job; different receipt bytes for the same transfer conflict. `TargetReady` remains reserved for a later runnable-profile proof.

Run: `CGO_ENABLED=0 go test -count=1 ./internal/store ./internal/api`.

### Task 5: Runner posts the signed receipt after staging

**Files:**
- Modify `homeos/internal/minecraft/runnerclient/transfer_import_linux.go` to retain the strict target receipt envelope.
- Modify `homeos/internal/minecraft/runnerclient/control_linux.go` or a focused transfer-completion client file to POST the envelope to the fixed paired HomeOS API route using the existing signed-request protocol.
- Modify `homeos/cmd/homeos-minecraft-runner/main_linux.go` and CLI tests; update the systemd stage unit only for the pinned HTTPS request and Unix target socket.
- Update HomeOS and Hearthside operating documentation.

After Hearthside returns the signed receipt, the runner posts only the envelope and exact transfer ID. Use the paired origin and pinned TLS, no redirects, bounded request/response bodies and timeouts, a deterministic idempotency key derived from the transfer ID and receipt digest, and a fresh signed request nonce per attempt. Keep ciphertext on any uncertain outcome. JSON output distinguishes `candidateStaged` from `placementAdvanced`, and reports success only after HomeOS returns the exact `target-staged` transition. Never claim completion from the local socket response alone.

Run focused runnerclient/CLI/API tests and focused Go race checks.

### Task 6: Full verification and source-qualification packages

Run Hearthside's complete Python suite, full HomeOS serial Go suite, repository vet, focused race tests, OpenAPI YAML parsing, Hearthside package tests/build/release checksum+CRC, HomeOS amd64/arm64 package build, `deploy/verify-runner-packages.sh`, and schema migration tests from v49. Verify packaged docs/units and both trust-key paths. Do not install packages or touch live services. Record exact hashes and clearly state that target start, cutover, rollback, return, transfer cleanup, Oracle operation, native target and gameplay qualification remain outside this receipt slice.
