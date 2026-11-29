# Minecraft transfer-signing key pinning plan

> **For agentic workers:** Execute this plan inline in order. The workspace is not a Git repository, so source changes cannot be committed here.

**Goal:** Pin the HomeOS transfer-manifest Ed25519 public key into each runner's protected identity during authenticated pairing, without exposing the private key to `homeosd`.

**Trust path:** `homeos-host` loads and validates the root-only pair. A new read-only host-RPC operation returns only the public key and derived key ID to the unprivileged API. The pairing challenge carries that pin over the runner's already pinned TLS origin. The runner validates the canonical encoding/key ID and persists it in its existing private identity file. If no complete root key pair is loaded, the pin is omitted and legacy status/stop pairing remains available; transfer verification is unavailable.

**Limits:** This does not create transfer journal entries, verify runner manifests, export/import archives, or enable migration. The API never reads the transfer private-key file. No public HTTP endpoint exposes the trust pin outside the existing no-store signed pairing challenge.

## Work

- [x] Add a fixed, argument-free host-RPC pin-read operation and typed client method. It returns only a canonical 32-byte Ed25519 public key and SHA-256 key ID when the root helper loaded a valid matching pair; all unrelated request fields are rejected.
- [x] Add runner-client pairing challenge fields, validate them as a matched optional pair, and persist the pin through pending/paired identity writes and identity reload.
- [x] Have `homeosd` request the public pin from `homeos-host` at startup and pass the copied public key to the API; absence remains a fixed informational state and never exposes private-key bytes.
- [x] Add pairing and host-RPC tests for configured/missing keys, malformed/canonical mismatch, non-root caller access, no-store behavior, identity persistence, and compatibility with no pin.
- [x] Update OpenAPI and operator/security documentation; run focused tests, full serial Go tests/vet, OpenAPI parse, shell syntax checks, and build/verify matched packages. `.210` amd64/arm64 packages pass verification. Packages remain uninstalled and services inactive.

## Acceptance

This slice is complete only when a valid loaded root key can be returned through local read-only RPC, pinned by the runner during pairing, and preserved on disk with strict validation, while the API process never loads or receives the private key. The overall migration workflow remains unavailable until durable journal-bound transfer creation, byte movement, archive verification/import, placement transitions, and target qualification exist.
