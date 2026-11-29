# Ordered app startup and volume subpaths Implementation Plan

> **For agentic workers:** Implement inline task by task. Keep the candidate app outside the accepted signed catalog until all runtime gates pass.

**Goal:** Add safe service dependencies and managed-volume subpaths, then use them to qualify the Syncthing plus Quantum files workspace.

**Architecture:** Extend the signed manifest schema with validated relative volume subpaths and dependency conditions. Render these as Docker Compose long volume syntax and structured `depends_on`. The files workspace uses a read-only internal setup service to idempotently configure Syncthing before Quantum receives only the `Sync` subpath.

**Tech Stack:** Go, JSON Schema, Docker Compose, Syncthing 2.1.7 CLI, File Browser Quantum pinned image.

## Global Constraints

- Never permit host-path mounts, arbitrary Compose fragments, privileged containers, or unrestricted Linux capabilities.
- Preserve read-only roots, `cap_drop: [ALL]`, `no-new-privileges:true`, bounded memory/CPU/PIDs, named HomeOS volumes, and pinned image digests.
- Keep the Syncthing API key inside its private volume/container context; never return or log it.
- Quantum must only mount the `Sync` volume subpath at `/srv` and must have no outbound network or direct host port.
- Do not publish a production signed catalog without the existing trusted private release key.

---

### Task 1: Manifest and schema contracts

**Files:**
- Modify: `homeos/internal/manifest/manifest.go`
- Modify: `homeos/internal/manifest/schema-v1.json`
- Test: `homeos/internal/manifest/manifest_test.go`

**Interfaces:** Add `StorageMount.Subpath string`, `StorageMount.ReadOnly bool`, `Service.DependsOn []ServiceDependency`, and `ServiceDependency{Service string, Condition string}`. Validate normalized relative subpaths; unique dependency names; valid references and conditions; and an acyclic dependency graph.

- [x] Add parser tests for accepted simple subpaths, rejected traversal/absolute/empty/backslash/repeated-separator values, duplicate/unknown/self dependencies, and cycles.
- [x] Extend the JSON schema with exact fields and enums, retaining `additionalProperties:false`.
- [x] Implement cross-service validation and run `go test ./internal/manifest`.

### Task 2: Safe Compose rendering

**Files:**
- Modify: `homeos/internal/runtime/compose/project.go`
- Test: `homeos/internal/runtime/compose/project_test.go`

**Interfaces:** Render named volumes with long syntax only when subpath or read-only options require it; continue current short syntax otherwise. Render dependency conditions as Compose's structured `depends_on` entries.

- [x] Add Compose JSON assertions for a named read-only subpath mount and both dependency conditions.
- [x] Implement dedicated serializable volume-mount and dependency types.
- [x] Confirm no manifest data can populate host `source`, bind `type`, volume driver/options, or unvalidated target paths.
- [x] Run `go test ./internal/runtime/compose`.

### Task 3: Syncthing and Quantum setup candidate

**Files:**
- Modify: `homeos/catalog/starter/manifests/syncthing-files.json`
- Modify: `homeos/catalog/starter/starter_test.go`
- Modify: `research/homeos-file-workspace-integration.md`

**Interfaces:** Keep the pinned Syncthing 2.1.7 and Quantum image digests. Add an internal setup service that waits for Syncthing health, mounts Syncthing data read-only, validates or adds the exact `homeos-sync` folder, writes a readiness marker under `/tmp`, then stays alive. Quantum mounts `data:Sync` at `/srv`, points its sole source to `/srv`, and waits for setup health.

- [x] Replace the stale split-state environment configuration with the standard Syncthing home volume and the verified initializer arrangement.
- [x] Make initializer setup idempotent; treat an existing folder ID with a different path as failure.
- [x] Assert no initializer/Quantum host ports, no setup internet/LAN network, no extra capabilities, private config exclusion from Quantum, and exact aggregate resource limits.
- [x] Update the design and operator docs to explain Syncthing 2.x default-folder removal and the startup ordering.
- [x] Run manifest and starter catalog tests.

### Task 4: Runtime and lifecycle qualification

**Files:**
- Modify: `homeos/cmd/homeos-compose-validate-tmp/main.go` (remove after qualification)
- Modify: `PLAN.md`
- Modify: `CHECKLIST.md`

**Interfaces:** Use a disposable Compose project and explicitly named disposable volumes. Verify `config`, initial `up --wait`, all service health, Syncthing folder config, mounted source confinement, file write/sync path, and persistence after stop/start and forced recreation.

- [x] Add runtime checks for read-only Syncthing setup mount, folder path verification, proxy identity and authorization, Quantum `/srv` scope, no outbound network, UID/GID write, and persistence.
- [x] Inject a wrong folder path into a disposable instance and prove setup fails closed without starting Quantum.
- [x] Remove the temporary runner and all named QA containers, networks, and volumes after the final verification run.
- [x] Update release/operator docs only with directly observed outcomes; keep the accepted catalog unchanged.

### Task 5: Broad regression and release evidence

**Files:**
- Verify: all files changed above, OpenAPI/schema, release docs and build scripts.

- [x] Run full `go test ./... -count=1` and `go vet ./...` in Ubuntu 24.04 WSL after the latest changes; both pass on the maintained source tree.
- [x] Run generated Compose `config --quiet` against the candidate and check the exact rendered subpath/dependencies.
- [x] Recheck catalog signature availability; no trusted production private key is present, and no substitute key was used.
- [x] Record package/build status accurately; the candidate remains unsigned and not installable from the accepted index.

## Disposable WSL qualification record

- Exact pinned Syncthing and Quantum images passed ordered Compose startup and health checks. The setup service is nonroot, read-only on the shared volume, and has no published ports or outbound network. Quantum's only content mount is the `Sync` volume subpath at `/srv`; config/key siblings are not visible.
- Verified unauthenticated proxy requests fail and the fixed HomeOS identity succeeds; both services can see shared writes. Stop/start preserves volume state, and graceful shutdown succeeds with the fixed KILL capability present only on Syncthing.
- Changing the configured folder path caused setup to fail with a generic error before Quantum became healthy. Disposable containers, networks, and volumes were removed by the qualification helper.
- An opt-in real-Docker test starts the actual candidate, stops it, creates an encrypted HomeOS app backup of the Syncthing data and Quantum state volumes, changes both datasets, restores both through `appbackup.Manager`, verifies both original markers and stopped service state, then removes the disposable resources. It passed in Ubuntu 24.04 WSL Docker.
- This is WSL Docker evidence, not native Ubuntu, real LAN peer, gateway/browser, or production signed-catalog qualification.

## Plan self-review

- Manifest rules, Compose rendering, app integration, runtime failure cases, regression checks and signed-catalog limits are covered.
- The API key is read and used only by the constrained setup container; logs and outputs contain no key.
- Current supported all-services-ready behavior is preserved by keeping setup healthy and running after idempotent initialization.
