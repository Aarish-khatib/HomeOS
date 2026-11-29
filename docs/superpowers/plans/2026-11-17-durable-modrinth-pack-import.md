# Durable Modrinth Client Pack Import Plan

> Execute the approved HomeOS-wide implementation direction in staged, reviewable slices. UI/UX is user-owned.

## Phase 1: Durable upload and inspection

- [x] Add the streaming device-proof v3 contract that binds content length and SHA-256 without reading the archive into memory.
- [x] Add a private, atomic archive spool with size/hash verification, idempotent publication, and orphan cleanup. Daemon startup now opens it under the state directory and removes stale upload temps.
- [x] Add upload metadata, immutable inspection report storage, owner/worker bindings, quotas, audit and schema migration. Store coverage includes upload quota/replay cleanup, reference-aware expiry, and migration preservation.
- [x] Add owner upload and paginated report APIs, exact MIME/length/hash checks, CSRF/device proof and OpenAPI.
- [x] Verify malformed archives, interrupted upload cleanup, digest mismatch, owner isolation, symlink resistance, migration preservation, cleanup, replay and report pagination.

## Phase 2: Reviewed durable jobs

- [x] Add immutable selection records for exact optional paths and dependency decisions, with report/archive digest binding.
- [x] Add `minecraft.client.import-modrinth-pack` job validation, worker capability matching, signed claim and job audit.
- [x] Add a lease-scoped worker stream for the exact archive and bounded immutable report/selection transfer; keep tokens out of URLs.
- [x] Add strict progress/completion/reconciliation rules and cooperative cancellation after stage cleanup.
- [x] Verify idempotency, cross-owner/worker references, replay, cancellation, live-lease resource access, and database upgrades.

## Phase 3: Desktop import and release

- [x] Use the bounded server-side Modrinth parser for inspection and the Linux x86-64 descriptor-relative safe filesystem adapter for staging; no separate parser subprocess is needed. Dependency downloads use the fixed allowlist and verify declared hashes.
- [x] Refactor the nonvisual importer to support a caller-owned fresh profile stage and preserve a single atomic whole-profile publish. The standalone importer also removes its private unpublished stage after failures.
- [x] Add operation-journal reconciliation, pack provenance, strict worker dispatch and a separate streaming archive download path.
- [x] Verify the API upload-to-live-lease worker handoff, inspect/report paging, explicit selection, durable import completion contract, cancellation cleanup, atomic desktop publication, and crash/retry reconciliation. API and desktop-agent tests exercise the two sides separately.
- [x] Build matched amd64/arm64 HomeOS packages, verify checksums/metadata/docs/OpenAPI/units, and install the matching amd64 `.136` package over `.135` in Ubuntu 24.04 WSL. `dpkg --audit` is clean, all HomeOS services and the backup timer remain inactive and disabled, and the existing metadata DB hash is unchanged.
- [x] Add a single Linux x86-64 harness that drives an uploaded pack through the live in-process HomeOS coordinator and paired production desktop agent into a profile-list assertion. It verifies the real signed claim, progress, streamed archive, report/selection fetches, vanilla artifact installation from fixtures, atomic profile publication and exact profile-list result.

## 2026-11-19 coordinator-to-desktop integration

- The integrated run exposed and fixed three seams that separate API and desktop tests had missed: archive-stream proof timestamps now use the verifier's whole-second canonical form; persisted pack-import progress is accepted when re-reading a job; and an empty optional-file selection remains a JSON array instead of becoming `null`.
- The E2E test passes under Ubuntu 24.04 WSL with the production `runMinecraftClientAgent` and `createDesktopMinecraftPackImportAdapter`, mocked Mojang artifact responses, and a disposable API database/profile/data root. The uploaded archive contains a vanilla 1.21.1 pack with a hash-checked override; the final HomeOS profile list contains exactly that imported profile.
- Full Go tests and `go vet -p 1 ./...` pass. Minecraft TypeScript typecheck passes; focused job-client and pack-importer suites pass 18 tests with no skips.
- Matched HomeOS `0.1.146` amd64 and arm64 packages were built; SHA-256 sidecars and Debian metadata validate. Installed `.146` package docs match source byte-for-byte, and all packaged systemd units pass `systemd-analyze verify`. Ubuntu 24.04 WSL upgraded `.145` to `.146`; `dpkg --audit` is clean, the metadata database hash is unchanged (`c5af0063cc923cc19710e2c71941c4dffe4a3ab0916f9d09789dee8d85941ea8`), and package setup did not enable HomeOS. This is WSL/package evidence, not native Ubuntu or target-laptop qualification.
- Real Microsoft sign-in, gameplay, selected third-party mod downloads/dependency closure, offline gameplay, target laptop and native Ubuntu qualification remain open.

## 2026-11-19 verification reconciliation

- In Ubuntu 24.04 WSL, `go test ./internal/store -run 'TestMinecraftPack|TestMinecraftPackSelection' -count=1` and `go test ./internal/api -run 'TestMinecraftPack' -count=1` pass.
- On Windows, the targeted desktop-engine run reported 15 passed, 0 failed, and 26 skipped; native filesystem and Linux-only behavior require the Linux x86-64 adapter. The full Linux client suite was separately qualified earlier in this work session (295 passed, 0 failed, 4 environment skips).
- Current `.136` amd64 package was checksum-verified, upgraded over `.135`, and left all services disabled/inactive; the metadata DB SHA-256 remained `c5af0063cc923cc19710e2c71941c4dffe4a3ab0916f9d09789dee8d85941ea8`.
- No production Microsoft client registration or native target gameplay/restore qualification is claimed.

## 2026-11-20 WSL end-to-end requalification

- The Linux x86-64 coordinator-to-desktop-agent end-to-end test now passes in Ubuntu 24.04 WSL from the mounted Windows workspace: `TestMinecraftPackImportCoordinatorToLinuxDesktopAgentEndToEnd` (21.96s). The required Linux client dependencies were available, so the earlier WSL environment skip is no longer applicable.
- The complete HomeOS Go test suite passes without exclusions, and `go vet -p 1 ./...` passes. The integrated test continues to use mocked Mojang artifact responses and disposable database/profile/data paths; it proves the signed coordinator-to-agent handoff and atomic profile publication, not Microsoft sign-in, live gameplay, native Ubuntu behavior, or target-hardware performance.
- Microsoft sign-in, Java/Bedrock gameplay, native desktop launch, selected third-party mod dependency closure, offline gameplay, target laptop and physical backup/restore qualification remain open.

## 2026-11-20 Linux client-suite follow-up

- Linux TypeScript typecheck passes in Ubuntu 24.04 WSL. The account-auth and desktop-session suites pass together (21 tests, 0 failures) when run as an unprivileged user with the already-provisioned Linux-native test bindings.
- The full Linux client suite is not yet clean in this WSL host: the Forge/NeoForge processor integration cases fail closed because the WSL user systemd manager cannot enforce the required resource limits. One concurrent backup storage-cap assertion failed once under the full suite and passed in the next full run; five additional focused repetitions passed. Keep it under observation, but current evidence does not reproduce a product defect. This environment result does not justify weakening the processor sandbox or treating the full client suite as passed.

## 2026-11-20 full-suite E2E harness correction

- The first full HomeOS Go-suite rerun failed the pack-import E2E because its Node child inherited the Windows esbuild package selection from the mounted workspace and made no coordinator requests before the timeout. The harness now sets `ESBUILD_BINARY_PATH` to the already-provisioned Linux x86-64 test binary and skips only when that exact binary is unavailable.
- The E2E test passed standalone after the fix (22.58s), and the complete serial Go suite then passed, including the E2E test. Full `go vet -p 1 ./...` also completed successfully. This corrects the test environment; it does not qualify native desktop launch or gameplay.
