# Private Push-to-Talk Transcription Plan

**Goal:** Add a no-retention, authenticated audio-to-text route for local HomeOS push-to-talk, with mandatory user review before assistant actions.

**Architecture:** Add a small bounded Wyoming TCP client, configure it only for literal loopback, inject it into the API, and expose a CSRF/device-proof-protected raw PCM route. The route returns transcript-only JSON and never invokes the assistant model or tools.

## Tasks

- [x] Add strict loopback-only Wyoming client with bounded frames, PCM chunks, timeout, transcript validation, and no raw error propagation.
- [x] Add tests for allowed/denied addresses, request event order, exact PCM delivery, chunk caps, transcript validation, invalid audio, and cancellation while waiting for the service.
- [x] Add an opt-in `HOMEOS_WYOMING_STT_ADDRESS` setting and fail-closed address validation.
- [x] Add authenticated, CSRF-protected, single-slot `/api/v1/assistant/transcribe` route with 20-second PCM limit, memory clearing, metadata-only audit, and no-store response.
- [x] Test route success, size/content-type rejection, audit failure withholding, and transcript response.
- [x] Document the endpoint and review-before-action safety boundary in OpenAPI, operations, security, project plan, and checklist.
- [x] Run the full Go suite/vet, parse OpenAPI 3.1 (81 paths), build matching amd64/arm64 `.106` packages, verify checksums/metadata/embedded docs/systemd units, and upgrade `.105` to `.106` in Ubuntu 22.04/24.04 WSL with clean dpkg state and services inactive.
- [ ] Qualify on target Ubuntu with a real Wyoming ASR service and phone microphone capture; assess CPU/memory and microphone formats.
