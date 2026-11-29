# HomeOS Transfer Age-Recipient Pin Implementation Plan

> **For agentic workers:** Execute this plan inline in order. The workspace is not a Git repository, so source changes cannot be committed here.

**Goal:** Give HomeOS a protected local age identity for receiving Minecraft transfers, and let paired runners verify its public recipient through the already pinned transfer-signing authority.

**Architecture:** A root-only, no-replace key generator stores one canonical age secret identity and random recipient ID in `/etc/homeos/minecraft-transfer-age.key`. The root helper validates the file, derives only the public recipient, constructs an `entityId: homeos` age binding, and signs it with the existing root-only Ed25519 transfer key. The helper's read-only trust RPC returns the public signing pin and optional signed age binding; `homeosd` verifies the binding before passing it to the API. The existing TLS-protected pairing challenge carries the binding, and the runner validates and persists only public metadata.

**Tech Stack:** Go, Ed25519, age X25519, Unix-socket host RPC, Linux `openat`/`O_NOFOLLOW`, systemd package, OpenAPI 3.1.

## Global Constraints

- The HomeOS age secret is root:root mode `0600`, single-link, regular, no-follow, in a root-owned non-group/world-writable directory.
- Key creation is root-only, exclusive, durable, and never replaces an existing file.
- The API, pairing challenge, runner state, logs, audit, and package metadata never contain the age secret identity.
- The signed binding uses entity ID `homeos`, the exact transfer-signing key ID, recipient ID, recipient string, and recipient protocol version.
- Missing age identity remains a supported state: runner pairing and transfer-signing-key pinning work, while return-to-HomeOS encryption remains unavailable.
- No key is created by package installation, no transfer is started, and no package or service is installed or activated.

---

### Task 1: Store and provision the HomeOS age identity

**Files:**
- Create `internal/minecraft/remote/transfer_age_key_linux.go`.
- Create `internal/minecraft/remote/transfer_age_key_other.go`.
- Create `internal/minecraft/remote/transfer_age_key_linux_test.go`.
- Create `cmd/homeos-minecraft-transfer-age-keygen/main.go` and its tests.
- Modify `deploy/build-deb.sh` and `deploy/verify-runner-packages.sh` to package and architecture-check the key generator.

**Interfaces:**
- `type MinecraftTransferAgeRecipient struct { KeyID string; Recipient string }` contains public metadata only.
- `LoadMinecraftTransferAgeRecipient(path string) (MinecraftTransferAgeRecipient, error)` validates root-owned storage and derives only the public recipient.
- `CreateMinecraftTransferAgeIdentity(path, keyID, secretIdentity string) error` creates the strict one-time identity file.
- The command accepts only `--identity PATH`, defaults to `DefaultMinecraftTransferAgeIdentity`, requires effective UID zero, and prints only the recipient ID and public recipient.

- [x] Test valid create/load, file owner/mode/link count, duplicate creation preservation, missing/malformed identity, unsafe parent, symlink, hard link, and non-root refusal.
- [x] Implement the strict bounded file format and exclusive, synced publication using the established Linux key-file helpers; non-Linux calls return `ErrMinecraftTransferAgeKeyUnsupported`.
- [ ] Build the command into both package architectures and assert its ELF architecture in the package verifier.

### Task 2: Sign and transport the HomeOS public recipient binding

**Files:**
- Modify `internal/hostrpc/protocol.go`, `internal/hostrpc/server.go`, `internal/hostrpc/client.go`, and host-RPC tests.
- Modify `cmd/homeos-host/main.go` and `cmd/homeosd/main.go`.
- Modify `internal/api/server.go`, `internal/api/minecraft_runners.go`, and their tests.

**Interfaces:**
- `hostrpc.Response` carries optional `minecraftTransferAgeBinding` and `minecraftTransferAgeBindingSignature` alongside the existing transfer-signing public pin.
- `hostrpc.Client.CallMinecraftTransferTrustPin(ctx, requestID)` returns a typed public trust pin and verifies the age-binding signature against the Ed25519 key before returning.
- The root helper returns either no age binding or one complete valid binding; partial or invalid binding state fails closed.
- `api.Config` accepts the already verified optional binding; `NewServer` revalidates it against the configured transfer-signing public key before storing it.

- [x] Extend the Unix-socket integration fixture with a valid HomeOS age recipient binding and verify the non-root client receives only public metadata.
- [x] Test missing, partial, wrong-entity, wrong-key-ID, changed-recipient, malformed-signature, and unavailable-key cases.
- [x] Test that API pairing returns the binding only in the `private, no-store` TLS challenge and that absence remains compatible.

### Task 3: Pin and preserve the HomeOS recipient on runners

**Files:**
- Modify `internal/minecraft/remote/recipient_challenge.go` and tests.
- Modify `internal/minecraft/runnerclient/client_linux.go`, `state_linux.go`, and tests.
- Modify `api/openapi.yaml`, `docs/OPERATIONS.md`, `docs/SECURITY.md`, `docs/MINECRAFT.md`, and package/release records.

**Interfaces:**
- The challenge adds optional `homeosTransferRecipientBinding` plus `homeosTransferRecipientBindingSignature`.
- Runner identity persists the binding and signature but no local HomeOS secret.
- `Identity.HomeOSTransferRecipientBinding()` returns a value copy of the validated public binding.

- [x] Test pairing with and without the optional HomeOS binding, protected identity persistence/reload, and rejection before redemption for malformed or mismatched binding data.
- [x] Document one-time key creation, protected offline recovery, pairing behavior, and the fact that this still does not implement transfers.
- [x] Run focused tests/race checks, full serial Go tests, repository vet, OpenAPI parsing, shell syntax, and build/verify matched `.211` amd64/arm64 packages. `CGO_ENABLED=0 go test -p 1 -timeout=600s -count=1 ./...`, `CGO_ENABLED=0 go vet -p 1 ./...`, six focused `-race` pairing/trust tests, OpenAPI YAML parsing, `bash -n` for both package scripts, and `deploy/verify-runner-packages.sh 0.1.211` all pass in Ubuntu 24.04 WSL. The Debian verifier confirms both package checksums, metadata, amd64/AArch64 ELF architecture, packaged documents, maintainer scripts, and systemd units. Packages remain unsigned, uninstalled, and inactive; no HomeOS or Minecraft services were started.

## Acceptance

This slice is complete only when the root helper derives and signs the HomeOS recipient binding from a valid root-only key, the typed client independently verifies it, and a paired runner persists the public binding. A missing identity must not prevent ordinary pairing. No claim of return-to-local or operational migration is allowed until authenticated transfer creation, byte transport, decryption, Hearthside import, placement cutover, recovery, and target qualification are implemented.
