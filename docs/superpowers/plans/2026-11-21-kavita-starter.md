# Kavita Starter Candidate Implementation Plan

> **For agentic workers:** UI/UX is user-owned. Keep this app unsigned, offline, and outside the accepted production catalog. Do not mount over the image's `/tmp`.

**Goal:** Add a secure, optional Kavita v0.9.1.4 catalog candidate over HomeOS's managed shared media export.

**Architecture:** A fixed CHOWN-only setup service initializes one managed config volume, then Kavita runs as UID/GID 1000 on the internal app network with no capabilities. It reads the Syncthing `Sync` export read-only and serves its upstream reader only through the current HomeOS gateway. A Kavita-only tmpfs profile omits HomeOS's default `/tmp` tmpfs so the image-baked entrypoint config remains available.

**Tech Stack:** Go manifest validation and Compose generation, JSON Schema v1, signed offline catalog bundles, Docker Engine, Ubuntu 24.04 WSL qualification.

## Global Constraints

- Pin image-index digest `sha256:31181a32f0dda73cae68721867028a7253d57881b58bea5754cd9e578e75421a` and use only the v0.9.1.4 stable image revision.
- Mount `syncthing-files` export `media` (`data`/`Sync`) only at `/library` and always read-only.
- Persist only `/kavita/config` in a Kavita-managed volume; the setup helper may only CHOWN that volume.
- Run the server as UID/GID `1000:1000`, with all capabilities dropped, `no-new-privileges`, and a read-only root.
- Use only the internal `app` network, gateway-only TCP 5000, and no internet/LAN grant or host port.
- Do not mount over `/tmp`; retain the image-baked `/tmp/config/appsettings.json`. Mount only `/tmp/kavita-tmp` as `rw,noexec,nosuid,nodev,size=64m` and set `TMPDIR=/tmp/kavita-tmp` so SQLite can write temporary files with the root filesystem read-only.
- Keep manual updates, `keep-data` removal, and the candidate unsigned/outside production trust.
- Make no UI/UX changes and do not claim native-host or target-device qualification.

---

## Files

- Modify `homeos/internal/manifest/schema-v1.json`: add only the fixed `kavita-preserve-tmp` profile token.
- Modify `homeos/internal/manifest/manifest.go` and `manifest_test.go`: validate exact Kavita service/helper/data and `TMPDIR` contracts and allow the fixed profile only for the Kavita server; reject it on other apps.
- Modify `homeos/internal/runtime/compose/project.go` and `project_test.go`: replace the generic `/tmp` tmpfs with the fixed bounded Kavita scratch subdirectory when the validated profile is present, while retaining every other default Compose restriction.
- Create `homeos/catalog/starter/manifests/kavita.json`; modify `homeos/catalog/starter/manifests_test.go` for catalog inventory and strict Kavita manifest/Compose mutation checks.
- Modify `homeos/deploy/build-starter-catalog.sh` and package-count references to include the candidate deterministically.
- Create `homeos/internal/api/kavita_docker_test.go`: opt-in disposable signed install, gateway/revocation, media read-only, and retained-volume checks.
- Update `homeos/catalog/starter/README.md`, `homeos/docs/CATALOG.md`, `homeos/docs/DATA-MAP.md`, `research/app-data-declarations-2026-11-20.md`, `research/app-storage-inventory-2026-11-20.md`, the root `CHECKLIST.md`, and `PLAN.md`.

## Task 1: Add the fixed runtime tmpfs profile

- [x] Extend the schema enum with `kavita-preserve-tmp`.
- [x] In Compose generation, detect that exact profile and omit the default `/tmp:rw,noexec,nosuid,size=64m` for that service; do not add another writable tmpfs.
- [x] Add a Compose test showing ordinary apps still get default `/tmp`, Kavita does not, and all remaining security fields stay unchanged.
- [x] Reject duplicate/unknown profiles and reject `kavita-preserve-tmp` when the app/service is not Kavita's `kavita` server.

## Task 2: Add and constrain the candidate manifest

- [x] Add the two services, exact pinned image, CHOWN-only config setup, UID 1000 server, `/api/health`, TCP 5000 gateway port, app-only network, no `/tmp` mount, read-only Syncthing export, fixed resource contract, manual update, keep-data removal, and one sensitive config data declaration.
- [x] Add strict tests that mutate image/version, helper command/capabilities/mount, server UID/capabilities/port/network/profile, read-only media source, health contract, resource policy, update/removal policy, and declaration coverage; every unsafe mutation must fail `Manifest.Validate`.
- [x] Verify the Kavita and Syncthing dependency closure with `ValidateVolumeShareClosure` and render the Compose project; require no `ports`, the `private` internal network, `read_only: true`, `cap_drop: [ALL]`, and no `/tmp` tmpfs on the Kavita service.
- [x] Update global candidate inventory expectations from 12/20/23 to 13/21/24 and confirm all declared volumes still have data declarations.

## Task 3: Exercise install, gateway, revocation, and keep-data removal

- [x] Add an opt-in test gated by `HOMEOS_TEST_DOCKER_KAVITA=1`; inspect the exact disposable app IDs, Docker project/container/volume/network names, and target directories before creating any resource, and skip on collision.
- [x] Build a temporary signed source snapshot with a throwaway Ed25519 key and only the Syncthing Files plus Kavita dependency closure; import into an isolated repository and execute the actual authenticated HomeOS install plan.
- [x] Wait for healthy `storage-init` and Kavita services; verify server UID/GID, effective/permitted/ambient capability sets, `NoNewPrivs`, read-only root, no published ports, no internet/LAN network, and the image-baked `/tmp/config/appsettings.json` is visible.
- [x] Put a harmless marker and generated one-page CBZ in the disposable Syncthing `Sync` volume; prove Kavita reads it, cannot modify the source, and indexes the synthetic series after a first-use admin/library setup.
- [x] Exchange a HomeOS app access ticket, call `/api/health` through the gateway, revoke the test device, and verify the same request is denied.
- [x] Remove Kavita through HomeOS with `keep-data`; assert its config volume remains, then clean only the disposable catalog projects, volumes, network, temporary keys, and tree in test cleanup.
- [x] Collect one idle resource sample and label it as WSL observation, not a target-device benchmark.

## Task 4: Bundle, document, and verify

- [x] Add `kavita` to both deterministic package and index order in the starter catalog builder; update package counts and current data inventory paths/totals without rewriting historical release notes.
- [x] Document version, image digest, source, license, image layout, no `/tmp` tmpfs constraint, offline limitations, private gateway, read-only media, data-volume retention, and upstream migration-risk backup requirement.
- [x] Build/verify a throwaway-signed 13-app starter bundle and check architecture descriptors, dependency resolution, package/index signatures, and stable ordering; delete only the throwaway signing artifacts.
- [x] Run focused manifest/catalog/Compose tests, the opt-in exact-image signed-install test, full serial Go tests, `go vet`, and OpenAPI 3.1 parsing in Ubuntu 24.04 WSL.
- [x] Verify no disposable Docker resources or key/tree artifacts remain; preserve accepted production catalog state and signing keys unchanged.
- [x] Record results and remaining native Ubuntu, target hardware, real library scanning, app backup/restore and browser-ingress gates in `PLAN.md` and `CHECKLIST.md`.

## Qualification result (2026-11-22)

The opt-in signed-catalog install/gateway test passed twice in Ubuntu 24.04 WSL; the hardened pass completed in 82.85 seconds. It verified the Syncthing dependency install, Kavita health, internal-only network, zero host port bindings, UID/GID 1000, zero effective/permitted/ambient capabilities, `NoNewPrivs=1`, read-only root, image-baked `/tmp/config/appsettings.json`, persisted `kavita.db`, read-only media marker access, authenticated `/api/health`, device-revocation denial, and config-volume retention after `keep-data` removal. An idle sample used 322.2 MiB of the 1 GiB cap. Post-test inspection found no disposable app containers, volumes, networks, keys or data tree.

**2026-11-23 extension — SQLite scratch fix and synthetic scan:** a first-use run found that a read-only root alone caused `SQLite Error 10: disk I/O error` during default-reading-profile insertion. A paired exact-image check confirmed that `TMPDIR=/tmp/kavita-tmp` plus a 64 MiB tmpfs at that subdirectory allows registration while preserving `/tmp/config/appsettings.json`; the root stays read-only. The validated manifest now permits exactly that environment value, and Compose emits the exact bounded, `noexec,nosuid,nodev` subdirectory mount. The opt-in signed HomeOS install test now registers a throwaway admin, creates a Comic library, scans a generated one-page CBZ from the shared Syncthing export, and confirms the indexed record belongs to the test library and folder. Full opt-in HomeOS/Docker test passes in 85.75s, including marker read-only enforcement, gateway ticket, device revocation, keep-data removal, and cleanup. Post-test resource checks found no disposable containers, volumes, networks, keys, or test tree. This still does not qualify native Ubuntu, household data, backup/restore, production signing/import, browser ingress, or target-device resources; see `research/kavita-homeos-compatibility-2026-11-21.md`.