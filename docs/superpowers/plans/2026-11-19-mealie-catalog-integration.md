# Mealie catalog integration implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add Mealie v3.31.0 as a HomeOS starter candidate and qualify its rootfs-safe, constrained root-setup-to-UID-911 startup through the authenticated signed-catalog install path.

**Architecture:** Reuse the official multi-platform Mealie image, one app-owned `/app/data` volume, and its upstream health script. A new narrow `startupUser` catalog rule lets a fixed root setup wrapper chown only declared writable managed volumes, then requires `setpriv` to clear capabilities and groups before dropping to UID/GID 911. A disposable signed-catalog test validates actual HomeOS Compose install, health, API gateway, revocation, and cleanup.

**Tech Stack:** Go manifest/Compose tests, Docker Compose, Mealie OCI image, disposable Ed25519 catalog signing/import, HomeOS install-plan and app-access APIs.

## Global Constraints

- Pin Mealie v3.31.0 to `ghcr.io/mealie-recipes/mealie@sha256:97e21ac96e9a8d1ee15aaf558ba3f14998936b9d6f334e40ebb4c6c2127dc12f` for amd64 and arm64.
- Record license `AGPL-3.0-or-later`.
- Use only managed `/app/data`; app port 9000 is gateway-only; keep `app` and `internet` networks.
- The constrained root startup wrapper may `chown` only declared writable managed volumes, then must use `setpriv` to clear capabilities/groups and run Mealie as UID/GID 911; the app process must have zero effective and permitted capabilities.
- Retain read-only root, no-new-privileges, and only `CHOWN`, `SETGID`, and `SETUID` startup capabilities.
- Do not configure an RFC1918/private-host egress allowlist, provider credentials, OIDC secret, host paths, privileged mode, or Docker socket.
- Do not mutate production catalog trust, accepted catalog state, or real household data; keep UI/UX out of scope.

---

### Task 1: Add the rootfs-safe Mealie manifest

**Files:**
- Create: `catalog/starter/manifests/mealie.json`
- Modify: `catalog/starter/manifests_test.go`
- Modify: `deploy/build-starter-catalog.sh`
- Modify: `catalog/starter/README.md`

**Interfaces:**
- Consumes: manifest schema, fixed capability allowlist, Compose service health contract, current app/internet networks.
- Produces: digest-pinned Mealie 3.31.0 candidate with a fixed root-to-911 data-volume entrypoint and upstream health script.

- [x] Declare exact image/license/version/platforms, numeric startup identity/capabilities, fixed entrypoint args, `/app/data`, 9000 gateway port, and conservative 1 GiB/1 CPU limits.
- [x] Assert generated Compose keeps root read-only and no-new-privileges, grants only CHOWN/SETGID/SETUID, emits the exact upstream health command under UID 911, exposes but does not publish port 9000, and keeps internet egress.
- [x] Add Mealie to the reproducible starter bundle list and document the fixed startup path, AGPL terms, first-party account boundary, and egress requirement.

### Task 2: Qualify authenticated Mealie install and gateway access

**Files:**
- Modify: `internal/api/syncthing_quantum_docker_test.go`

**Interfaces:**
- Consumes: disposable catalog signing/import, install-plan executor, Compose runner, app access ticket, private gateway, and device revocation.
- Produces: real-Docker evidence for rootfs-safe startup, data-volume ownership, readiness, authenticated app API access, and cleanup.

- [x] Add Mealie as an independent signed root with unique app ID and deterministic Compose directory.
- [x] Verify app running/healthy, API version, container root read-only, no host port, managed `/app/data` owned by 911:911, and the actual Mealie process UID/GID 911 with `CapEff=0` and `CapPrm=0`.
- [x] Verify `/api/app/about` through the authenticated HomeOS gateway and confirm revocation denies subsequent access.
- [x] Remove every disposable Mealie container, volume, network, and signer fixture.

### Task 3: Verify and update project records

**Files:**
- Modify: `CHECKLIST.md`
- Modify: `PLAN.md`
- Modify: `research/implementation-readiness-2026-11-18.md`

- [x] Run full Go tests and vet plus throwaway-key starter bundle verification; the generation-2 bundle contains eight verified packages including Mealie, and all temporary signing artifacts were removed.
- [x] Record WSL evidence precisely; keep trusted production signing/import, real data backup/restore, browser ingress, native Ubuntu, and target-device resource checks open.

## Self-review

- Upstream's regular root entrypoint is bypassed intentionally because it mutates `/etc` and recursively chowns `/app`, which conflicts with the HomeOS read-only root boundary.
- The replacement touches only the declared managed data mount and uses `setpriv` to clear the three startup capabilities before launching Mealie as UID/GID 911.
- Qualification proves a clean install and health/API/gateway path, not user migration, OIDC, recipe import from external sites, or UI behavior.
