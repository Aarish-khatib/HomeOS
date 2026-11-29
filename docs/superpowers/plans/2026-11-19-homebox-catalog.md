# Homebox catalog integration implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a pinned, rootless Homebox household-inventory candidate to the signed HomeOS starter catalog and qualify its secret and gateway boundaries.

**Architecture:** A signed manifest describes the upstream multi-platform rootless container, one persistent managed data volume, gateway-only HTTP access, no outbound network, and one file-backed pepper secret. The reproducible catalog builder packages the manifest; the existing opt-in real-Docker API install test exercises it using disposable signing material and data.

**Tech Stack:** Go manifest/Compose/catalog packages, JSON Schema, Docker Compose, shell builder, Ubuntu 24.04 WSL Docker qualification.

## Global Constraints

- Never place the API-key pepper in public manifest environment settings, a package, logs, or container command arguments.
- Keep Homebox on the isolated internal app network, without published host ports, host paths, extra capabilities, or Docker socket access.
- Preserve HomeOS default read-only root filesystem, dropped capabilities, no-new-privileges, resource ceilings, and managed-volume ownership.
- Do not use or change the accepted production catalog key or trusted catalog state.
- Keep UI/UX outside this task.

---

### Task 1: Add source candidate and catalog packaging

**Files:**
- Create: `catalog/starter/manifests/homebox.json`
- Modify: `catalog/starter/manifests_test.go`
- Modify: `deploy/build-starter-catalog.sh`
- Modify: `catalog/starter/README.md`

**Interfaces:**
- Consumes: existing schema-1 manifest, app-secret, Compose, and catalog bundle builder contracts.
- Produces: an `appId=homebox`, `version=0.27.1` manifest that parses and generates bounded Compose configuration; a reproducible package entry in the builder.

- [x] Add the manifest pinned to the inspected rootless image digest with amd64/arm64 support, fixed API-health check, `/data` managed volume, gateway-only TCP 7745, analytics disabled, internal-only network, bounded resources, manual updates, and keep-data removal.
- [x] Declare `api-key-pepper` as a file-backed secret; use a fixed shell wrapper that checks length, exports only the upstream-required variable, clears the temporary value, and execs the upstream binary.
- [x] Add manifest/Compose assertions proving the secret bytes do not enter generated config, the container remains restricted, and the web port is not published.
- [x] Include Homebox in every package and index command of the starter bundle builder.
- [x] Document upstream/license, secret setup and persistence, data boundaries, and unqualified target gates.

### Task 2: Qualify the signed HomeOS install path

**Files:**
- Modify: `internal/api/syncthing_quantum_docker_test.go`

**Interfaces:**
- Consumes: the Homebox source manifest, existing disposable signer/importer, authenticated install-plan API, Compose runner, secret root, and app access gateway.
- Produces: opt-in real-Docker evidence for Homebox install health, secret mount, disabled analytics, no host-published port, app-gateway response, and revocation denial.

- [x] Add Homebox as an independent root to the existing throwaway signed catalog alongside the files/Jellyfin dependency closure.
- [x] Create only a disposable test pepper with root-owned private parent directories and the exact runtime file mode.
- [x] Install through the real HomeOS authenticated install-plan API and assert running state plus the upstream status endpoint.
- [x] Inspect Docker mounts and environment to prove the pepper is read-only, not in the environment, and the managed `/data` volume is writable.
- [x] Verify there are no host port bindings and gateway requests are denied after device revocation.
- [x] Clean all Homebox containers, networks, volumes, project files, and temporary signer artifacts.

### Task 3: Reconcile project status

**Files:**
- Modify: `CHECKLIST.md`
- Modify: `PLAN.md`
- Modify: `research/implementation-readiness-2026-11-18.md`

**Interfaces:**
- Consumes: passing manifest, focused test, full Go suite, vet, and opt-in Docker API test output.
- Produces: auditable source-candidate and remaining release-gate status.

- [x] Run the focused starter/API tests and the opt-in Homebox real-Docker install qualification.
- [x] Run the full Go suite and vet if focused checks pass.
- [x] Mark only demonstrated gates complete; keep production signing, real household migration, secret backup custody, native Ubuntu, gateway browser ingress, and target-hardware qualification open.

## Self-review

- Every design requirement maps to Tasks 1 or 2; deferred product and host gates remain explicit in Task 3.
- No accepted production key, trusted index, or catalog cache is mutated.
- The test-only secret is injected through the exact existing file-secret path; no test needs a production credential.
