# Assistant Transcription Rate Limit Plan

**Goal:** Bound push-to-talk transcription resource use per enrolled device.

**Architecture:** Keep at most three accepted request timestamps per device in a rolling minute in a mutex-protected 1,024-device in-memory map. Return HTTP 429 plus `Retry-After` when a device exceeds its quota or the map is full. Retain the global one-request-at-a-time gate.

## Tasks

- [x] Implement a deterministic-clock rolling-window limiter with expiry pruning and fail-closed map capacity.
- [x] Test the three-request limit, exact expiry, per-device isolation, and capacity behavior.
- [x] Apply the limiter after valid bounded audio and global-slot acquisition but before audit/ASR, clear rate-rejected audio, and return `429` plus `Retry-After`.
- [x] Add signed API-level coverage proving the fourth request is rejected before ASR.
- [x] Document the policy in OpenAPI and operations/security docs.
- [x] Run the full Go suite/vet, parse OpenAPI 3.1, build matching amd64/arm64 `.106` packages, verify checksums/metadata/embedded docs/systemd units, and upgrade `.105` to `.106` in Ubuntu 22.04/24.04 WSL with clean dpkg state and services inactive.
