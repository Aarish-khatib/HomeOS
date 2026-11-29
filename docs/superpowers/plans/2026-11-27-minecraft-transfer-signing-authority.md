# Minecraft Transfer Signing Authority Implementation Plan

> **For agentic workers:** Execute this plan inline in order. The workspace is not a Git repository, so source changes cannot be committed here.

**Goal:** Add a root-only HomeOS Ed25519 key for transfer-manifest signatures and a fixed host-helper operation that signs only validated manifests.

**Architecture:** Keep the transfer private key in `/etc/homeos/minecraft-transfer-signing.key` as root:root mode `0600`; the API service never reads it. `homeos-host` loads the key at startup and exposes one bounded `sign-minecraft-transfer-manifest` host-RPC operation to the already UID-restricted HomeOS socket. The helper validates a strict typed manifest and calls the existing canonical `remote.SignTransferManifest`; the caller receives only the signature and must verify it against the separately loaded public key. The keygen command creates the key pair once and never replaces an existing path.

**Tech Stack:** Go 1.27.4, Ed25519, existing Minecraft `TransferManifest` canonical-signing code, Unix-domain host RPC, Linux `openat`/`O_NOFOLLOW` file handling, Debian package tooling, Ubuntu 24.04 WSL.

## Global Constraints

- Do not expose the transfer private key to `homeos.service`, SQLite, API responses, audit rows, logs, pairing request bodies, or runner files.
- Store the private key as a root-owned regular non-symlink file with mode `0600`, one link, and exactly `ed25519.PrivateKeySize` bytes.
- Store the public key as a root-owned regular non-symlink file with mode `0644`, one link, and canonical raw-base64url encoding plus one newline.
- Key generation is root-only, exclusive, synced, and fails without replacing either existing key path.
- The helper accepts only a strict JSON `remote.TransferManifest`, capped at 4 KiB, with no duplicate keys, unknown fields, trailing JSON, unrelated request fields, or arbitrary command/path input.
- The signing RPC returns only a canonical base64url Ed25519 signature in a typed response field; errors are fixed and disclose no key paths or key bytes.
- The manifest's `TransferSigningKeyID` must equal the key derived from the loaded public key; all existing manifest validation remains enforced by `remote.SignTransferManifest`.
- This plan does not add an API endpoint, create a transfer journal row, export a backup, transport ciphertext, decrypt an archive, or advance placement.

---

## File map

- Create `internal/minecraft/remote/transfer_signing_key_linux.go` and `transfer_signing_key_other.go` for root-only key-pair creation and loading.
- Create `cmd/homeos-minecraft-transfer-keygen/main.go`, Linux tests, and a non-Linux stub so the package builds on every supported Go target.
- Modify `internal/hostrpc/protocol.go` to add the fixed operation, typed request field, typed response signature, strict validation, and strict manifest decoding.
- Modify `internal/hostrpc/client.go` and `server.go` to send the fixed request and dispatch only through a `MinecraftTransferManifestSigner` interface.
- Modify `cmd/homeos-host/main.go` to load and clear the root-only key and inject the signer; failure disables only signing and is logged without key/path details.
- Modify `deploy/build-deb.sh` and command tests to package the keygen utility.
- Modify `docs/OPERATIONS.md`, `docs/SECURITY.md`, and `docs/MINECRAFT.md` with key creation, recovery/rotation limits, trust boundaries, and the explicit unfinished transfer boundary.
- Add focused tests to `internal/minecraft/remote`, `cmd/homeos-minecraft-transfer-keygen`, and `internal/hostrpc`.

## Task 1: Add root-only transfer-key storage

**Interfaces:**

```go
func LoadMinecraftTransferSigningKeyPair(privatePath, publicPath string) (ed25519.PrivateKey, ed25519.PublicKey, error)
func CreateMinecraftTransferSigningKeyPair(privatePath, publicPath string, privateKey ed25519.PrivateKey) (string, error)
```

- [x] Add tests for a valid key pair, exact ownership/modes, mismatch, truncated/oversized files, symlinks, hard links, writable parent directories, duplicate creation, partial-pair cleanup, and missing files.
- [x] Implement descriptor-relative parent traversal using the existing safe placement-key primitives, but require root:root `0600` for the private key.
- [x] Implement exclusive pair creation with `O_EXCL`, fsync of both files and the parent directory, cleanup on partial publication, and no overwrite.
- [x] Add non-Linux stubs that return a fixed unsupported error.
- [x] Run focused key storage tests under Ubuntu 24.04 WSL.

## Task 2: Add the root-only key-generation command

**Command contract:** `homeos-minecraft-transfer-keygen [--private-key PATH] [--public-key PATH]`; defaults are `/etc/homeos/minecraft-transfer-signing.key` and `/etc/homeos/minecraft-transfer-signing.pub`. It accepts no positional arguments, requires effective UID zero, generates a fresh Ed25519 pair, writes once, clears private bytes, and prints only the key ID and safe operator guidance.

- [x] Add tests for root requirement, no positional arguments, duplicate-path refusal without replacement, failed partial creation cleanup, and successful reload of the generated pair.
- [x] Implement the command using `remote.CreateMinecraftTransferSigningKeyPair` and `crypto/ed25519.GenerateKey(rand.Reader)`.
- [x] Register the command in `deploy/build-deb.sh` and verify amd64/arm64 builds.
- [x] Run focused command tests and command package builds.

## Task 3: Add a fixed signing host-RPC operation

**Interfaces:**

```go
type MinecraftTransferManifestSigner interface {
    SignMinecraftTransferManifest(context.Context, minecraftremote.TransferManifest) (string, error)
}

type Server struct {
    // Existing fields remain unchanged.
    MinecraftTransferSigner             MinecraftTransferManifestSigner
    MinecraftTransferSigningPublicKey  ed25519.PublicKey
}

type Request struct {
    // Existing fields remain unchanged.
    MinecraftTransferManifest json.RawMessage `json:"minecraftTransferManifest,omitempty"`
}

type Response struct {
    // Existing fields remain unchanged.
    MinecraftTransferManifestSignature string `json:"minecraftTransferManifestSignature,omitempty"`
}
```

- [x] Add protocol tests that reject missing/oversized manifests, duplicate keys, unknown fields, trailing data, invalid manifest fields, and unrelated operation fields; confirm existing operations still reject the new field.
- [x] Add a client method that marshals the typed manifest, validates the request, sends only `SignMinecraftTransferManifest`, and accepts only a bounded canonical signature field.
- [x] Add server dispatch that requires the signer interface and 32-byte public key, strict-decodes the manifest, signs with the root-loaded key, verifies the returned signature against the loaded public key before responding, and emits fixed errors.
- [x] Add Unix-socket integration tests with a fake signer for valid signing, helper unavailable, malformed manifest, bad signature, request replay envelope, and no response leakage.
- [x] Load the key pair in `homeos-host`; keep the private key only in that root process and clear it on shutdown. Missing key keeps other helper operations available but makes signing fail closed.
- [x] Run focused host-RPC and host-helper tests plus `go vet` for changed packages.

## Task 4: Document and qualify the key boundary

- [x] Document the two key paths, file ownership/modes, key creation, backup/rotation requirement, and trusted distribution of the public key.
- [x] Document that the runner must separately pin the transfer-signing public-key ID before it accepts signed transfer manifests.
- [x] Document that this signer alone does not create transfers or authorize placement changes.
- [x] Run `go test -p 1 -timeout=600s -count=1 ./...`, `go vet -p 1 ./...`, focused key/RPC race tests, and OpenAPI YAML parsing (OpenAPI remains unchanged by this host-only operation).
- [x] Build and verify matched unsigned amd64/arm64 packages; verify packaged docs and command presence; leave packages uninstalled and services inactive.

## Acceptance boundary

This plan is complete only when a root-only transfer key can be created and safely loaded, the root host helper can sign a strictly validated transfer manifest through one fixed RPC, the caller can verify the signature against the public key, and matched packages pass qualification. The project remains unable to migrate a world until pairing pins the transfer key, source export and transfer creation exist, both byte directions are wired, Hearthside staging/import is qualified, and placement/cutover/recovery workflows are implemented.
