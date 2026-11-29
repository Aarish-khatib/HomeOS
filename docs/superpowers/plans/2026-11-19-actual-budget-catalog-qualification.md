# Actual Budget catalog qualification implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Qualify Actual Budget's existing starter-catalog package through HomeOS's health-gated authenticated install-plan and private gateway path.

**Architecture:** Add the official upstream health command to the signed manifest, then include a disposable Actual Budget instance as an independent root in the existing throwaway catalog API test. Keep data in the managed `/data` volume and the web endpoint private behind HomeOS.

**Tech Stack:** Go manifest and API tests, Docker Compose, pinned Actual Server image, Ed25519 disposable test catalog.

## Global Constraints

- Retain the exact official digest pin and amd64/arm64 declaration.
- Keep UID/GID 1001:1001, managed `/data`, HomeOS resource caps, and no host-published web port.
- Do not access external bank accounts or insert test financial data.
- Do not change production catalog keys, accepted snapshots, or user data.
- Keep UI/UX outside this task.

---

### Task 1: Declare and test Actual readiness

**Files:**
- Modify: `catalog/starter/manifests/actual-budget.json`
- Modify: `catalog/starter/manifests_test.go`

**Interfaces:**
- Consumes: existing schema-1 healthCheck declaration and Compose readiness contract.
- Produces: an `actual-budget` manifest whose generated health check invokes the upstream validation script.

- [x] Add `node src/scripts/health-check.js` with 30-second interval, 10-second timeout, three retries, and 20-second start period.
- [x] Assert the digest, numeric user, data volume, internal gateway-only web port, and generated Compose health command.
- [x] Confirm the command and `/health` response against the pinned image on a disposable container.

### Task 2: Qualify authenticated installation and access

**Files:**
- Modify: `internal/api/syncthing_quantum_docker_test.go`

**Interfaces:**
- Consumes: disposable signer/import, authenticated catalog install-plan API, and app gateway test harness.
- Produces: passing install/readiness, no-host-port, gateway, and revocation assertions for Actual Budget.

- [x] Add Actual Budget as an independent root in the throwaway signed catalog.
- [x] Assert running state and healthy container after the real HomeOS install plan.
- [x] Verify upstream `/health` locally and through the HomeOS app gateway.
- [x] Verify the web port is not host-published and device revocation denies future access.
- [x] Clean all disposable containers, volumes, networks, catalog data, and keys.

### Task 3: Reconcile status

**Files:**
- Modify: `CHECKLIST.md`
- Modify: `PLAN.md`
- Modify: `research/implementation-readiness-2026-11-18.md`

- [x] Run focused manifest/API tests, full Go tests/vet, and verify disposable Docker cleanup.
- [x] Record only the qualifications proved; keep real finances, bank integrations, production signing, browser ingress, and native target gates open.

## Self-review

- Health readiness is distinct from successful financial configuration; no claims of the latter are made.
- All runtime service endpoints remain behind the HomeOS gateway and no new host privileges are added.
- Temporary signing material and test data are isolated and removed.
