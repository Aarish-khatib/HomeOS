# Uptime Kuma catalog refresh and qualification implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Refresh the Uptime Kuma starter candidate to the 2.5.11 rootless release and qualify its HomeOS install, health, gateway, and revocation path.

**Architecture:** Keep Uptime Kuma as an isolated Compose app with one managed `/app/data` volume, an internal app-network web port, and internet egress for owner-defined monitor targets. Use the upstream image's rootless Docker stage and built-in health command; exercise the existing signed-catalog install executor and private HomeOS gateway in an opt-in disposable Docker test.

**Tech Stack:** Go manifest and Compose tests, Docker Compose, Uptime Kuma OCI image, disposable Ed25519 catalog package/index signing, HomeOS install-plan and app-access APIs.

## Global Constraints

- Pin version `2.5.11` with rootless tag image-index digest `sha256:d213a1d2b6a7d7c00afbcb936b53f585afea3e1620432b3a161b68bfffa13dac`.
- Support Linux `amd64` and `arm64`; runtime user is upstream `node` (UID/GID 1000).
- Persist only `/app/data` in a HomeOS-managed volume; publish no app port on the host.
- Keep internet egress because user-configured monitors need to contact external endpoints.
- Preserve upstream Docker health check: `extra/healthcheck`, 60-second interval, 30-second timeout, 180-second start period, five retries.
- Do not alter production signing keys or accepted catalog state; use disposable test data and signing keys.
- Keep UI/UX and monitor/credential migration out of this slice.

---

### Task 1: Refresh and assert the starter manifest

**Files:**
- Modify: `catalog/starter/manifests/uptime-kuma.json`
- Modify: `catalog/starter/manifests_test.go`
- Modify: `catalog/starter/README.md`

**Interfaces:**
- Consumes: manifest schema, Compose policy, existing starter metadata format.
- Produces: a pinned rootless Uptime Kuma candidate whose Compose health check is inherited from the upstream image.

- [x] Update version and OCI index digest; retain private port, managed storage, app/internet networks, resource ceilings, manual updates, and keep-data removal policy.
- [x] Assert exact version/digest, amd64/arm64, port/data declarations, and generated Compose healthcheck preservation.
- [x] Document the security refresh, rootless UID, network need, dedicated gateway hostname/WebSocket requirement, and unqualified fresh-volume-only scope.

### Task 2: Qualify signed-catalog install and gateway access

**Files:**
- Modify: `internal/api/syncthing_quantum_docker_test.go`

**Interfaces:**
- Consumes: the current disposable package signer/importer, authenticated install-plan executor, Compose runtime, access-ticket exchange, private app gateway, and device-revocation checks.
- Produces: opt-in real-Docker evidence for Uptime Kuma readiness, rootless/read-only/no-host-port runtime, HTTP and WebSocket gateway access, revocation denial, and cleanup.

- [x] Add Uptime Kuma as an independent signed package/root with a unique app ID and project directory.
- [x] Require install-plan success and a healthy running container; verify UID 1000, read-only root, and zero host port bindings.
- [x] Configure the disposable SQLite database through the authenticated per-app gateway and wait for app initialization.
- [x] Request the app setup endpoint and Socket.IO WebSocket endpoint through the authenticated per-app gateway; require successful HTTP and WebSocket upgrade responses.
- [x] Verify access is denied after device revocation and remove all disposable Compose resources.

### Task 3: Verify and reconcile project records

**Files:**
- Modify: `CHECKLIST.md`
- Modify: `PLAN.md`
- Modify: `research/implementation-readiness-2026-11-18.md`
- Modify: `catalog/starter/README.md`

- [x] Run full Go tests/vet and disposable starter-bundle verification with a throwaway signer; the verified seven-package index contains `uptime-kuma@2.5.11`, and temporary signing artifacts were removed.
- [x] Run focused manifest/API checks and the opt-in real-Docker API-path test; record WSL qualification precisely and retain production trust/import, migrated existing volumes, browser ingress, monitor setup, native Ubuntu, and target-device gates.

## Self-review

- The test proves a fresh rootless install only; it does not prove migration of data from the former root-based candidate.
- The existing gateway's WebSocket behavior is tested against the real Uptime Kuma endpoint, not just a synthetic service.
- The accepted production catalog and trust key are outside the test flow.
