# Signed App Config and Gateway Identity Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add signed public service config files and opt-in server-derived opaque app identities, then prepare the Quantum/Syncthing file workspace when qualification proves it safe.

**Architecture:** A signed manifest may declare small UTF-8 config files mounted read-only from a HomeOS-generated file below the protected app project directory. An opted-in web service receives a fixed `X-HomeOS-User` header only after the gateway validates the current app session and grant; the value is a stable opaque hash of app ID and OIDC subject. HomeOS roles and raw subjects never enter the app.

**Tech Stack:** Go, JSON Schema 2020-12, SQLite-backed app authorization, Docker Compose, signed HomeOS app manifests, File Browser Quantum and Syncthing containers.

## Global Constraints

- Preserve `cap_drop: [ALL]`, `no-new-privileges:true`, read-only container roots, explicit app networks, resource caps, and loopback-only web ingress.
- Config content is public, bounded, signed manifest data. Credentials use existing declared file-backed secrets.
- Config host paths are always generated under the protected HomeOS app project directory.
- No manifest-provided host paths, scripts, entrypoint overrides, or identity header names.
- App gateway authorization is rechecked for every request. Never forward raw OIDC subjects, display names, device IDs, or roles.
- Keep services disabled and do not install packages or alter the installed HomeOS database.
- Do not sign or import a new catalog snapshot without the trusted release private key.

---

### Task 1: Extend app manifest with bounded config files and identity opt-in

**Files:**
- Modify: `homeos/internal/manifest/manifest.go`
- Modify: `homeos/internal/manifest/schema-v1.json`
- Test: `homeos/internal/manifest/manifest_test.go`

**Interfaces:**
- `Service.ConfigFiles []ConfigFile` decodes signed `{name, containerPath, content}` entries.
- `Service.HomeOSIdentity bool` opts one web service into the fixed server-derived identity header.
- `ConfigFile` is a plain manifest value with `Name`, `ContainerPath`, and `Content` string fields.

- [x] Add schema definitions with `additionalProperties:false`, at most 8 files per service, 32 KiB content per file, 128 KiB total per app, bounded UTF-8 strings, and canonical absolute destinations.
- [x] Add Go validation for aggregate content size, UTF-8, NUL/control bytes, unique names and paths, path traversal, overlap with storage targets and `/run/secrets/<name>`, and `homeOSIdentity` requiring that same service to own the single valid web port.
- [x] Add valid and invalid manifest cases for bounds, duplicate names, colliding mount targets, invalid content, and identity opt-in without a valid web port.
- [x] Run `go test ./internal/manifest`; all cases pass.

### Task 2: Persist generated app config files and expose read-only Compose mounts

**Files:**
- Modify: `homeos/internal/runtime/compose/project.go`
- Modify: `homeos/internal/runtime/compose/project_test.go`
- Modify: `homeos/internal/runtime/compose/starter_test.go`

**Interfaces:**
- `Build(app, policy)` returns Compose JSON with top-level named `configs` whose sources are fixed files below the protected app project directory.
- `WriteProjectWithPolicy(root, app, policy)` atomically writes immutable content-addressed config files under `root/<appID>/config/<service>/` with mode `0444` before publishing `compose.json`.

- [x] Add service config mounts to generated Compose with project-relative generated sources and explicit targets.
- [x] Write immutable content-addressed config artifacts with `CreateTemp`, `Chmod(0444)`, `Write`, `Sync`, `Close`, and `Rename`; reject symlink, non-regular, or unsafe existing targets and sync the parent after publication.
- [x] Preserve the existing Compose document until every new config file has been safely staged; failed generation removes only newly created artifacts.
- [x] Add tests for exact source/target, read-only mode, service scoping, file mode, immutable replacement, and unsafe targets.
- [x] Run `go test ./internal/runtime/compose`; Docker Compose `config --quiet` accepts the generated candidate project.

### Task 3: Inject opaque HomeOS identity at the app gateway

**Files:**
- Modify: `homeos/internal/api/app_gateway.go`
- Modify: `homeos/internal/api/app_gateway_test.go`
- Modify: `homeos/internal/manifest/manifest.go`

**Interfaces:**
- `opaqueAppUsername(appID, subject string) (string, error)` returns `homeos_` plus lowercase hex SHA-256 over an unambiguous length-prefixed app ID and subject.
- The app gateway determines whether the web service opted in by reading the validated manifest service associated with `WebPort()`.

- [x] Derive the opaque alias only from the verified HomeOS app session and non-empty subject after authorization succeeds.
- [x] In the reverse-proxy rewrite, always delete inbound `X-HomeOS-User` headers; set one server-derived value only when the signed service opted in.
- [x] Preserve X-Forwarded normalization and app cookies; do not pass roles, device IDs, display names, raw subject, or a configurable header value.
- [x] Test identity-header stripping/injection, alias stability and scope, and denial after grant revocation.
- [x] Run the focused API/manifest tests and full repository `go test` and `go vet` successfully.

### Task 4: Add Quantum/Syncthing candidate and complete release artifacts

**Files:**
- Create: `homeos/catalog/starter/manifests/syncthing-files.json`
- Modify: `homeos/deploy/build-starter-catalog.sh`
- Modify: `homeos/catalog/starter/README.md`
- Modify: `homeos/docs/CATALOG.md`
- Modify: `homeos/docs/OPERATIONS.md`
- Modify: `homeos/internal/runtime/compose/starter_test.go`
- Modify: `CHECKLIST.md`
- Modify: `PLAN.md`

**Interfaces:**
- One `syncthing-files` app has three services and two managed volumes: Syncthing mounts `data` at `/var/syncthing`; a read-only UID 1000 setup service ensures the stable folder path after Syncthing health; Quantum mounts only `data:Sync` at `/srv` plus its `state` at `/home/filebrowser/data`. Compose health dependencies order Syncthing → setup → Quantum.
- The setup service uses a non-root custom entrypoint with an idempotent folder-path check; its Syncthing API key stays in the read-only mounted volume and is never printed. A mismatched existing folder path fails setup readiness.
- The Quantum config file declares exactly `/srv` (the restricted `Sync` subpath mount root), fixed proxy auth header `X-HomeOS-User`, disabled password auth and signup, explicit ordinary-user permissions, and no Quantum administrator access. Its disk-backed cache and database live under the separate state volume.
- Quantum's one web port is loopback-only and the service uses only the internal `app` network; Syncthing keeps the already-qualified `lan`/`internet` network and explicit LAN peer ports.

- [x] Add a candidate manifest using pinned image digests and bounded resource caps, no extra Quantum capabilities, no direct Quantum LAN port, and the fixed identity opt-in. The candidate is not signed or accepted into the catalog.
- [x] Add starter assertions for the shared synced-data volume, isolated Syncthing config and Quantum state volumes, and generated mounts/config/auth/network policy.
- [x] Extend the catalog builder to include both Syncthing candidates, including `syncthing-files`, in a future higher-generation bundle. Update starter/catalog/operator docs to say both remain untrusted until a release operator signs with the already trusted key and imports the index.
- [x] Run full Go tests/vet (current source), focused manifest/Compose tests, JSON Schema/manifest and OpenAPI parsing, the catalog builder with a disposable key, matched amd64/arm64 package builds and Debian metadata checks, and exact packaged CATALOG/OPERATIONS byte-match verification. The temporary signing key and bundle were removed; no production key was used. `.136` was built but not installed.
- [x] Finish isolated Docker qualification of both pinned images for ordered startup, folder path initialization/refusal, shared-file edits in both directions, Quantum source/config confinement, direct proxy header behavior, restart persistence, graceful stop, and no egress from setup/Quantum. Packaged Quantum behind the real HomeOS gateway, LAN peer sync and app backup/restore remain open.
- [x] Add an API integration test that loads the exact `syncthing-files` candidate manifest, issues and exchanges a HomeOS access ticket, verifies the gateway replaces a spoofed `X-HomeOS-User` with the app-scoped opaque identity, then revokes the enrolled device and proves the next request is denied before reaching the upstream. Focused gateway tests pass with the race detector, `go vet -p 1 ./internal/api` passes, the full API package tests pass, and the candidate Compose-manifest test passes.
- [x] Qualify the current candidate through the real HomeOS install-plan API and disposable Docker: the installed services reach healthy state with no host web-port binding, the authenticated gateway reaches the actual upstream, and device revocation denies the next request. Stop the services and verify backup/restore of both actual managed data and state volumes. Disposable Docker and WSL qualification only; the accepted catalog remains untouched.
- [ ] Finish native Ubuntu host qualification, real peer synchronization with another household device, browser ingress, and release-operator signing/import. The candidate remains unsigned and absent from the accepted catalog until those release gates are complete.
