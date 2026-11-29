# Minecraft Target Import Runner Client Implementation Plan

**Goal:** Let a paired HomeOS runner send one verified, acknowledged local-to-target backup to Hearthside's fixed streaming socket, submit Hearthside's signed inactive-candidate receipt to HomeOS, and report success only after HomeOS commits and confirms the exact `target-staged` transition.

**Architecture:** The runner holds the existing per-transfer lock, validates the pinned HomeOS manifest and decrypted archive before opening the fixed Unix socket, then decrypts a second time directly into the bounded stream. Hearthside enforces the stopped `staging-target` gate, publishes a new inactive candidate, and returns a durable signed receipt. The runner submits the receipt through the authenticated HTTPS control client; HomeOS atomically verifies it against the pinned target key, exact transfer, and stopped placement before advancing to `target-staged`. This transition never authorizes a start or cutover.

**Tech Stack:** Go 1.27, Ed25519, age, Unix sockets, `encoding/json`, Python 3.10+, pytest.

**Status:** The initial receipt flow was packaged in HomeOS `.218` / Hearthside RC.48; runtime-bound target preparation and HomeOS receipt v3 verification are now packaged in `.219` / RC.49. Full HomeOS tests/vet, focused suites, OpenAPI parsing, Hearthside full tests, both package verifiers, and a matched-current-source disposable-Docker backup/restore/import-recovery check pass in Ubuntu 24.04 WSL. Release artifacts are unsigned and uninstalled; no native target, service, or Minecraft world was used. The target profile is ready but unselected and inactive. Target start, cutover, return, rollback, and consumed-transfer cleanup remain separate incomplete workflows.

## Global Constraints

- Never accept an archive path, socket path, recipient, target, profile, job, epoch, backup identity, or owner ID from command-line input.
- Derive every import binding from the verified signed manifest and the requested transfer ID.
- Require the transfer record to be `acknowledged` and validate the archive before connecting to Hearthside.
- Stream plaintext directly from age decryption to the fixed Unix socket; never write plaintext to runner storage.
- Retain the encrypted transfer after staging for exact retry; advance placement only after HomeOS accepts the verified target receipt; never choose a profile or start Minecraft in this operation.
- Treat missing, malformed, mismatched, or lost responses as uncertain and preserve data for exact retry.
- Return only a bounded signed receipt whose identity exactly matches the verified manifest and candidate. Treat it as untrusted until HomeOS accepts it over the authenticated HTTPS API.

## Implemented file map

- `homeos/internal/api/minecraft_transfer_export.go` and its tests use and assert the same canonical transfer ID in the API resource and signed manifest.
- `homeos/internal/minecraft/runnerclient/transfer_import_linux.go` validates the pinned manifest and archive, performs bounded fixed-socket streaming, submits the signed target receipt, and waits for exact HomeOS confirmation.
- `homeos/internal/minecraft/runnerclient/transfer_import_linux_test.go` covers the one-shot client, retry behavior, receipt binding, and confirmation failures with local fixtures.
- `homeos/internal/api/minecraft_target_stage.go`, `homeos/internal/store/minecraft_target_stage.go`, and their tests implement owner-pinned receipt verification and atomic `target-staged` commit.
- `homeos/cmd/homeos-minecraft-runner/main_linux.go` exposes the fixed `stage-target-candidate` operation using only transfer ID and state directory inputs.
- `homeos/deploy/systemd/homeos-minecraft-stage-target@.service` is disabled by default, runs as the unprivileged runner, grants only its Hearthside socket group, and permits the Unix/IPv4/IPv6 families needed by the local socket and pinned HTTPS origin.
- `Minecraft server/launcher/target_import.py`, `Minecraft server/homeos_adapter/target_import_socket.py`, and tests bind the stable owner identifier as `ownerId`, sign durable candidate receipts, and replay identical receipts.
- The target-import/attestation designs, HomeOS and Hearthside operating/release docs, package guide, and `homeos/dist/RELEASE-CURRENT.md` describe the implemented stage transition and its remaining release limits.

## Implementation and verification record

- [x] Use one canonical export ID in the URL and signed manifest.
- [x] Require the stable owner ID in Hearthside protocol v2, stream only to the fixed local socket, and return a durable signed receipt for the exact inactive candidate.
- [x] Add the unprivileged paired-runner one-shot. It revalidates the signed transfer and archive, writes no plaintext to runner storage, and preserves ciphertext for an exact retry.
- [x] Add the owner-pinned target key and atomic API/store transition. The transition binds the exact transfer, export intent, stopped placement, revision, runner nonce, idempotency record, and audit event.
- [x] Require exact authenticated HTTPS confirmation before the runner reports placement advancement; uncertain or mismatched responses preserve ciphertext and do not claim success.
- [x] Add target-store/API/runner/systemd race coverage, run the full HomeOS Go suite and vet, run the full Hearthside suite (503 passed, 1 skipped) and focused package tests (8 passed), parse OpenAPI, and verify `.218` amd64/arm64 plus RC.48 checksums/package metadata/ZIP CRC in Ubuntu 24.04 WSL.
- [x] Record package sizes, hashes, source-qualification limits, and the remaining migration steps in `homeos/dist/RELEASE-CURRENT.md`.

## Release boundary

This plan completes only target receipt verification and the `target-staged` state transition. It does not create runnable target configuration, authorize or perform target start, cut over the single writer, implement rollback or return-to-local migration, clean consumed transfers, provision Oracle, qualify a native host, production-sign packages, or complete universal AI and the wider non-UI scope. These omitted capabilities are not complete and must not be presented as deploy-ready.
