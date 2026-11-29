# Memos catalog refresh and qualification implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Refresh Memos to the current stable upstream image and qualify its HomeOS health-gated install and access path.

**Architecture:** Update the existing signed manifest to the 26.11.1 OCI index digest, retaining the narrow managed-volume and gateway boundaries; add the upstream `/healthz` command. Extend the existing opt-in disposable API install test with an independent Memos package and app.

**Tech Stack:** Go manifest/Compose tests, Docker Compose, upstream Memos image, disposable Ed25519 catalog signing, HomeOS install-plan and gateway APIs.

## Global Constraints

- Keep Memos non-root at UID/GID 10001 and persist only `/var/opt/memos` in its managed volume.
- Do not publish TCP 5230 on the host or grant host paths, Docker access, extra capabilities, or HomeOS identity headers.
- Keep manual updates and the app's own authentication; do not claim HomeOS-native notes or OIDC integration.
- Do not mutate production catalog trust, keys, or user note data.
- Keep UI/UX outside this task.

---

### Task 1: Refresh pinned image and health check

**Files:**
- Modify: `catalog/starter/manifests/memos.json`
- Modify: `catalog/starter/manifests_test.go`
- Modify: `catalog/starter/README.md`

**Interfaces:**
- Consumes: existing schema-1 healthCheck, managed storage, network, and Compose generation contract.
- Produces: an exact `memos@26.11.1` candidate whose Compose health check queries `/healthz`.

- [x] Pin v26.11.1 to the inspected image-index digest and retain amd64/arm64 support and current fixed non-root/data/resource settings.
- [x] Declare the upstream `/healthz` check with bounded interval, timeout, retry, and start-period values.
- [x] Add manifest and generated-Compose assertions for digest/version/user/data/port/health contract.
- [x] Confirm a fresh read-write data volume and `/healthz` response on the exact image under HomeOS read-only-root restrictions.
- [x] Update the catalog guide with release and migration notes.

### Task 2: Qualify the HomeOS install and gateway path

**Files:**
- Modify: `internal/api/syncthing_quantum_docker_test.go`

**Interfaces:**
- Consumes: existing throwaway signer/importer, authenticated install-plan executor, Compose runner, health readiness, and app-access gateway.
- Produces: real-Docker evidence for Memos install, health, no host binding, gateway response, revocation denial, and cleanup.

- [x] Add Memos as an independent root in the disposable signed catalog and install plan.
- [x] Assert running state and Compose health `healthy`.
- [x] Verify `/healthz` locally and through the HomeOS gateway, with no host-published port.
- [x] Verify a revoked device cannot reach the Memos route.
- [x] Remove all Memos resources and temporary signer data through test cleanup.

### Task 3: Verify and reconcile project records

**Files:**
- Modify: `CHECKLIST.md`
- Modify: `PLAN.md`
- Modify: `research/implementation-readiness-2026-11-18.md`

- [x] Run focused manifest/API tests, the full Go suite/vet, signed starter-bundle verification, and disposable-Docker cleanup check.
- [x] Record this as WSL/API-path qualification; retain production signing/import, backup restore, browser, native Ubuntu, and target-device gates.

## Self-review

- The release's stated database migration requirement is called out; the test proves only a fresh install, not an upgrade.
- The source catalog candidate is not trusted until an operator signs/imports a higher generation through the existing trust key.
- All gateway and data paths stay bounded to the existing HomeOS app model.
