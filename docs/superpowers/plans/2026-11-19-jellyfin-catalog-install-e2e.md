# Jellyfin Signed-Catalog Install E2E Plan

> **For agentic workers:** HomeOS UI/UX is user-owned. Keep this qualification disposable and opt-in.

**Goal:** Qualify a real HomeOS catalog install plan that installs the exact `syncthing-files` → Jellyfin dependency closure and proves the shared media mount is readable by Jellyfin but not writable.

**Architecture:** Extend the existing root-only real-Docker gateway integration harness. It will create unique temporary source and consumer app IDs, sign both unchanged candidate manifests with a throwaway Ed25519 key, import the exact dependency-locked bundle, and install Jellyfin through the authenticated API. The test will inspect actual container health and mounts, verify source media visibility and write denial, and exercise the authenticated app gateway before exact cleanup.

**Tech Stack:** Go integration test, HomeOS signed catalog/import and install-plan API, Docker Compose, existing `appbackup.Manager` endpoint resolver.

## Global Constraints

- Require `HOMEOS_TEST_DOCKER_FILES_GATEWAY=1`, root, local Docker, and inactive HomeOS services before creating disposable resources.
- Generate random app/project/volume names; never use or import the production signing key or accepted catalog.
- Do not publish app ports on the host or create arbitrary host-path mounts.
- Jellyfin may read only the source manifest's exact `media` export (`data` / `Sync`); the generated mount must remain external and read-only.
- Always remove both Compose projects, managed volumes, bundle/cache, and temporary files, including on test failure.
- Do not claim native Ubuntu, real playback, production signing/import, browser-ingress, or target-hardware qualification from WSL evidence.

---

### Task 1: Exercise the dependency-locked signed bundle through HomeOS

**Files:**
- Modify: `homeos/internal/api/syncthing_quantum_docker_test.go`

- [x] Parse the starter `syncthing-files` and `jellyfin` manifests, replace only app/dependency/export-reference IDs with unique disposable IDs, and validate the resulting closure.
- [x] Sign both package manifests with a throwaway Ed25519 key and create an index whose Jellyfin entry locks the exact source app version.
- [x] Import the temporary bundle, create an authenticated install plan rooted at Jellyfin, and assert both source and consumer reach `running` through real Compose health checks.
- [x] Ensure cleanup tears down both projects and removes their managed volumes even when an assertion fails; post-run Docker inventory showed no candidate containers, networks, or volumes.

### Task 2: Verify the live read-only integration and gateway

**Files:**
- Modify: `homeos/internal/api/syncthing_quantum_docker_test.go`

- [x] Seed a synthetic media marker only in the Syncthing `Sync` directory; use Docker inspection to assert Jellyfin's `/data/media` mount references the exact managed source volume/subpath and has `RW=false`.
- [x] Verify Jellyfin can read the marker and cannot create or modify files through `/data/media`.
- [x] Inspect host port bindings, resolve Jellyfin's live private-network endpoint through the existing host helper path, obtain and exchange its authenticated gateway ticket, and retrieve Jellyfin's public server-info endpoint without publishing a host port.
- [x] Keep the existing Quantum file-isolation and device-revocation assertions intact and verify revocation denies both apps.

### Task 3: Verify and record the qualification

**Files:**
- Modify: `homeos/docs/superpowers/plans/2026-11-19-jellyfin-catalog-install-e2e.md`
- Modify: `research/implementation-readiness-2026-11-18.md`
- Modify: `CHECKLIST.md`
- Modify: `PLAN.md`

- [x] Run the opt-in WSL Docker test twice; the final run passed in 33.96 seconds. Focused API and starter-catalog packages pass; the full suite and vet were not repeated because only the opt-in integration harness changed.
- [x] Mark only signed-catalog install, actual read-only mount, no-host-port behavior, and gateway reachability complete; preserve native-host, real playback, production-key, browser-ingress and target-resource gates.

## Qualification record

Ubuntu 24.04 WSL with Docker Engine 29.1.3 imported an Ed25519-signed two-package fixture using a throwaway key, requested a Jellyfin-rooted HomeOS install plan, and started the real Syncthing/Quantum and digest-pinned Jellyfin containers to healthy state. Docker inspection confirmed Jellyfin mounts `homeos_<disposable-source-id>_data` at `/data/media` with `RW=false` and no host port bindings. Jellyfin read a synthetic marker from the synchronized subpath; a write probe failed and the source remained unchanged. The gateway returned JSON from `/System/Info/Public`; revoking the test device denied both Quantum and Jellyfin routes. Cleanup removed all test projects, containers, networks, volumes, and temporary files. This does not qualify real media playback, production catalog signing/import, native Ubuntu, public browser ingress, or target-hardware resource use. The workspace has no Git metadata, so no commit was created.
