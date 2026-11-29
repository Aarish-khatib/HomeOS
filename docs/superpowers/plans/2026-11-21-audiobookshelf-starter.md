# Audiobookshelf starter catalog implementation plan

**Goal:** Add and qualify an optional, rootless Audiobookshelf v2.37.2 app candidate in the HomeOS starter catalog.

**Architecture:** Run the upstream OCI image under Docker Compose on the private app network. Mount the `syncthing-files` `media` export read-only at `/data/library`, keep SQLite state and metadata in separate HomeOS-managed volumes, and expose the app only through the existing HomeOS gateway. Do not grant internet or LAN access in this slice.

**Tech Stack:** HomeOS JSON manifest/schema, Compose renderer, signed offline catalog builder, Go manifest/API tests, WSL Docker Engine.

## Global Constraints

- Keep the candidate unsigned and out of the accepted production catalog.
- Pin the exact v2.37.2 image-index digest for Linux amd64 and arm64; do not use a mutable tag in the manifest.
- Preserve the user's UI/UX ownership; do not create or change HomeOS screens.
- Use only disposable data, accounts, and signing keys in tests; preserve unrelated Docker state.
- Keep the app's audiobook/media export read-only and never expose Syncthing config or host paths.
- Do not grant internet access until app-egress enforcement is implemented and qualified.
- Keep app state under HomeOS managed volumes, manual updates, and `keep-data` removal.
- Do not claim native Ubuntu, actual family media setup, online podcast downloads, production signing, target-host resources, or power-loss qualification from WSL evidence.

---

## Files

- Create `catalog/starter/manifests/audiobookshelf.json`: exact rootless service graph, two writable volumes, shared read-only media export, private app network, health check, resources, and data declarations.
- Modify `catalog/starter/manifests_test.go`: assert the fixed image/version/network/service/storage/data contract and reject unsafe mutations.
- Modify `catalog/starter/README.md`, `docs/CATALOG.md`, and `docs/OPERATIONS.md`: document first-run setup, library path scope, no-egress limits, resource caps, and removal/backup semantics.
- Modify `deploy/build-starter-catalog.sh`: include the candidate package in complete bundle builds.
- Create `internal/api/audiobookshelf_docker_test.go`: opt-in signed catalog installation, health/gateway access, read-only shared-media behavior, resource observation, and disposable cleanup.
- Modify `CHECKLIST.md` and root `PLAN.md`: record current evidence and remaining release gates.

## Task 1: Pin upstream package facts and validate the manifest

- [x] Add the manifest with image `ghcr.io/advplyr/audiobookshelf@sha256:b897c33f05972fb1bf484f7487bc878fa91ec8691335c1db6e2929c3a7658efa`, service version `2.37.2`, architectures `amd64`/`arm64`, and `GPL-3.0` license.
- [x] Define one `storage-init` service using the same pinned image, root UID/GID, only `CHOWN`, and a fixed command that changes ownership of `/config` and `/metadata` only; mount only those app-owned volumes and wait for its healthy ownership check before startup.
- [x] Define one `audiobookshelf` service at UID/GID `1000:1000`, read-only root, no capabilities, no-new-privileges, only port 80 on the `app` network, and `wget` readiness at `http://127.0.0.1/ping`.
- [x] Mount `/config` and `/metadata` as app-owned managed volumes; mount `syncthing-files` export `media` from volume `data`, subpath `Sync`, at `/data/library` read-only.
- [x] Set conservative service limits of idle/expected/max memory 128/384/1024 MiB, expected/max disk 256/8192 MiB, CPU 1.0; set total app limits to include the 64 MiB setup service and 0.1 CPU.
- [x] Add exact data declarations for private configuration/account/database state and sensitive app metadata/cache/backup state; declare `/data/library` only as shared source data and never as app-owned storage.
- [x] Add mutation tests rejecting changed image/version, extra ports or network grants, writable shared media, arbitrary mounts, root server identity, extra capabilities, and changed update/removal policies. Focused candidate and API package tests pass; `go vet` passes for the touched packages.
- [x] Run `go test ./catalog/starter ./internal/manifest -count=1` and `go vet ./internal/manifest` in Ubuntu 24.04 WSL; both test packages and vet pass.

## Task 2: Add documentation and bundle inclusion

- [x] Add Audiobookshelf to the candidate table and explain that its app account setup remains upstream-managed.
- [x] Document `/data/library` as the complete read-only `Sync` share, with guidance to create Audiobookshelf libraries only for intended audiobook/podcast directories.
- [x] State that podcast URL downloads, online metadata retrieval, and public network access are disabled until the HomeOS app-egress feature is implemented.
- [x] Document that `/config` holds the database/account state, `/metadata` holds generated metadata/cache/logs/backups, and app removal preserves both managed volumes.
- [x] Add the manifest to the starter bundle builder's package and index lists; keep the accepted catalog and signing keys unchanged.
- [x] Run the builder's local validation with a throwaway signing key; it verified all 12 packages and the index. The temporary key and bundle were removed; production trust state is unchanged.

## Task 3: Qualify the candidate through HomeOS and Docker

- [x] Create a guarded opt-in test using fixed project IDs and inspect all container, volume, and network names before creation; it skips safely if a collision or Docker inspection error exists.
- [x] Qualify the pinned image in disposable Ubuntu 24.04 WSL Docker: the CHOWN-only initializer set both managed volumes to 1000:1000; the server passed `/ping` as UID/GID 1000 on an internal network with a read-only root, dropped capabilities, no-new-privileges, and no public egress.
- [x] Create a throwaway Ed25519 signer and temporary signed dependency closure; import it into an isolated repository and run the real HomeOS install-plan executor against Docker.
- [x] Wait for both services to satisfy their health contract, issue a HomeOS access ticket, exchange it, and verify the authenticated gateway reaches Audiobookshelf `/ping`.
- [x] Create a marker inside the disposable source `Sync` export and prove Audiobookshelf can read it but cannot create a file there.
- [x] Inspect both Audiobookshelf services to confirm identities, read-only roots, capabilities, and no host-published ports; collect a disposable server resource sample.
- [x] Revoke the test device and verify the gateway denies subsequent access.
- [x] Remove Audiobookshelf through the Compose removal path and verify its two managed volumes remain; the test cleanup then removes only the disposable projects and data. A post-run inventory confirmed no test containers, volumes, or networks remain.
- [x] Run `HOMEOS_TEST_DOCKER_AUDIOBOOKSHELF=1 go test -p 1 ./internal/api -run '^TestAudiobookshelfSignedCatalogInstallAndGatewayDisposableDocker$' -count=1 -v`; it passed in Ubuntu 24.04 WSL in 47.95s. The sample showed 0.04% CPU and 89.09 MiB memory at the observation point; this is one idle sample, not a target resource benchmark.

## Task 4: Final verification and status

- [x] Run `go test -p 1 -timeout=300s ./... -count=1`, `go vet -p 1 ./...`, and parse `api/openapi.yaml` as OpenAPI 3.1 YAML in Ubuntu 24.04 WSL; all pass.
- [x] Rebuild and verify a throwaway-signed starter bundle containing 12 candidates; the accepted production catalog digest and trust key were not changed.
- [x] Update the spec, this plan, root `PLAN.md`, and `CHECKLIST.md` with observed pass/fail evidence and remaining native, owner, network-policy, family setup, and target-resource gates.
- [x] Leave the catalog candidate unsigned and do not claim production-ready distribution.
