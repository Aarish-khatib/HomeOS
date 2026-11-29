# Syncthing starter app implementation plan

> **For agentic workers:** Execute this plan inline task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add an optional, digest-pinned Syncthing starter app that uses HomeOS-managed storage and explicitly published network access.

**Architecture:** Extend signed service manifests with a capability list constrained to `CHOWN`, `KILL`, `SETGID`, and `SETUID`; Compose continues to drop every capability and adds only validated entries. Add `/var/syncthing` to the storage allowlist and package the official Syncthing image with a loopback GUI, LAN sync ports, and its upstream health check. KILL is required for the pinned upstream init process to forward stop signals after dropping to UID/GID 1000. Document bridge discovery, managed-volume, backup, and signing-key limits.

**Tech Stack:** Go 1.27.4; JSON Schema 2020-12; Docker Compose v2; official Syncthing 2.1.7 OCI image; Bash starter-catalog builder; SHA-256-pinned manifests.

## Global Constraints

- Pin `syncthing/syncthing:2.1.7` to OCI index digest `sha256:2b71da7c0d0a91a6ae5285ad079226fecc0a365d08b27720e1f7037b018f7546`.
- Every service keeps `cap_drop: [ALL]` and `no-new-privileges:true`; only the fixed set `CHOWN`, `KILL`, `SETGID`, `SETUID` may be added.
- Do not add host networking, host-path mounts, privileged mode, Docker socket access, arbitrary Compose fragments, or other Linux capabilities.
- Persist data only in a HomeOS-managed volume mounted at `/var/syncthing`.
- Bind GUI TCP 8384 to loopback; bind sync TCP and UDP 22000 only to the explicitly configured private LAN address.
- Do not expose UDP 21027 because bridge networking does not carry Syncthing's normal local broadcast/multicast discovery.
- Describe synchronization as separate from backup; deletions can propagate and independent backups remain required.
- Do not publish a trusted signed bundle without the existing external `homeos-default` release key.

---

### Task 1: Constrain manifest capabilities and storage paths

**Files:**
- Modify: `homeos/internal/manifest/manifest.go`
- Modify: `homeos/internal/manifest/schema-v1.json`
- Test: `homeos/internal/manifest/manifest_test.go`

**Interfaces:** Add `Capabilities []string` to `manifest.Service` as JSON `capabilities`. Validate only unique members of `{CHOWN, KILL, SETGID, SETUID}`. Extend `safeContainerPath` and the schema pattern to permit `/var/syncthing` and descendants.

- [x] Add tests accepting each allowed capability and the full Syncthing set; reject `SYS_ADMIN`, lowercase variants, duplicates, and non-string entries.
- [x] Accept `/var/syncthing` and `/var/syncthing/config`; reject `/var/syncthing/../etc` and `/var/syncthingevil`.
- [x] Implement the allowlist and storage-path extension in Go and the embedded schema.
- [x] Run `go test ./internal/manifest`.

Expected: the Go validator and JSON Schema accept the same capability/path contract.

### Task 2: Preserve isolation in Compose rendering

**Files:**
- Modify: `homeos/internal/runtime/compose/project.go`
- Test: `homeos/internal/runtime/compose/project_test.go`

**Interfaces:** Add `CapAdd []string` to internal `serviceFile`; copy only `manifest.Service.Capabilities`. Keep `CapDrop: []string{"ALL"}` and `no-new-privileges:true`.

- [x] Assert ordinary apps have `cap_drop: [ALL]`, no `cap_add`, and `no-new-privileges:true`.
- [x] Assert a Syncthing service gets exactly the four fixed capabilities and retains all other restrictions.
- [x] Assert `Build` rejects an invalid directly constructed manifest before serialization.
- [x] Run `go test ./internal/runtime/compose ./internal/manifest`.

Expected: ordinary apps gain no capabilities; only validated startup capabilities reach Compose.

### Task 3: Add and validate the Syncthing manifest

**Files:**
- Create: `homeos/catalog/starter/manifests/syncthing.json`
- Test: `homeos/internal/runtime/compose/starter_test.go`

**Interfaces:** Manifest ID `syncthing`, version `2.1.7`, source `https://github.com/syncthing/syncthing`, license `MPL-2.0`, architectures `amd64`/`arm64`, and one service using the pinned image digest.

- [x] Add one volume at `/var/syncthing`, networks `lan` and `internet`, and exactly `CHOWN`, `KILL`, `SETGID`, `SETUID`.
- [x] Map GUI TCP 8384 to loopback as a web port; map TCP and UDP 22000 to LAN; do not map UDP 21027.
- [x] Add exec-form health check `curl -fkLsS -m 2 127.0.0.1:8384/rest/noauth/health`, interval 60s, timeout 10s, three retries, start period 30s.
- [x] Add a fixture test that validates the manifest fields and confirms Compose binds GUI to loopback and sync ports to a supplied private LAN IP.
- [x] Validate generated Compose syntax with Docker Compose.

Run: `go test ./internal/runtime/compose -run TestSyncthingStarterManifest -v`
Expected: with test bind IP `192.168.1.20`, mappings are `127.0.0.1:8384`, `192.168.1.20:22000/tcp`, and `192.168.1.20:22000/udp` only.

### Task 4: Include the app in catalog tooling and operator docs

**Files:**
- Modify: `homeos/deploy/build-starter-catalog.sh`
- Modify: `homeos/catalog/starter/README.md`
- Modify: `homeos/docs/CATALOG.md`, `homeos/docs/OPERATIONS.md`, `CHECKLIST.md`, `homeos/dist/RELEASE-CURRENT.md`

**Interfaces:** The starter builder packages `actual-budget`, `memos`, `syncthing`, and `uptime-kuma` into one signed index. Signing uses only the existing trusted private key outside the repository and host.

- [x] Add Syncthing to the package loop and signed-index package list.
- [x] Document ports, manual peer address, bridge discovery limits, internet discovery/relay behavior, storage boundary, deletion propagation, and the independent-backup requirement.
- [x] Document the fixed capability allowlist and unchanged default isolation for other apps.
- [x] Check the documented release-key directory; it contains only the public trust key, so no production bundle was signed or published and the key gate is recorded.
- [x] Confirm the builder app list and README match; validate docs and schema parsers.

When the trusted key exists, run `bash deploy/build-starter-catalog.sh` with that key's actual protected path, the next positive generation number, and a new absolute output directory. Do not use a development key as the HomeOS trust root.
Expected: a signed bundle verifies, or no bundle is published and the key gate is recorded.

### Task 5: Qualify the exact constrained runtime

**Files:**
- Record: `homeos/dist/RELEASE-CURRENT.md`

**Interfaces:** Use the pinned image with read-only root, the four declared capabilities, `no-new-privileges`, bounded resources, no host network, and a disposable named volume.

- [x] Confirm startup succeeds, Syncthing runs as UID/GID 1000, and that user can write the volume.
- [x] Confirm read-only root and health endpoint response `{"status":"OK"}`.
- [x] Inspect `/proc/1/status`; verify steady-state effective capabilities are empty and `NoNewPrivs` is enabled.
- [x] Remove only the named disposable Syncthing container and test volumes after recording evidence.
- [x] Run `go test ./...` and `go vet ./...`; record digest, test results, target-host qualification limits, and signing-key status.

Expected: tests pass; no production catalog bundle is published without the trusted key.
