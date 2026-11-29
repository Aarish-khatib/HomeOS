# HomeOS starter catalog Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add three digest-pinned upstream app packages to the trusted HomeOS catalog and make the signed bundle reproducibly buildable.

**Architecture:** Keep application definitions as signed HomeOS manifests, separate from upstream source code and OCI layers. Use the existing catalog package/index tools and a public trust key installed by the Debian package; retain its private key only in protected release storage.

**Tech Stack:** Go catalog commands, JSON manifests, Ed25519 signatures, Bash release script, Debian packaging.

## Global Constraints

- Pin each OCI image to its exact multi-platform SHA-256 digest.
- Keep services loopback-only and run under current read-only, no-capability Compose defaults.
- Use only declared HomeOS-managed named volumes; do not grant host filesystem or Docker socket access.
- Keep the catalog signing private key outside the repository and target host.
- State clearly that registry access is required for first image pulls and target-host app operation is not yet qualified.

---

### Task 1: Add reviewed app manifests

**Files:**
- Create: `catalog/starter/manifests/actual-budget.json`
- Create: `catalog/starter/manifests/memos.json`
- Create: `catalog/starter/manifests/uptime-kuma.json`
- Test: `go test ./internal/manifest ./internal/runtime/compose`

**Interfaces:**
- Consumes: manifest schema v1 and Compose policy.
- Produces: three schema-valid manifests with explicit source, license, architectures, image digest, port, storage, network, and resources.

- [x] Add Actual Budget `26.11.0`, Memos `26.11.0`, and Uptime Kuma `2.5.5` at verified image-index digests.
- [x] Use loopback ports 5006, 5230, and 3001; explicitly grant outbound `internet` access to all three packages because HomeOS's `app` network is internal and cannot publish these web services to loopback.
- [x] Preserve data on removal and require manual upgrades.

### Task 2: Add the reproducible signed-bundle builder

**Files:**
- Create: `deploy/build-starter-catalog.sh`
- Create: `catalog/starter/README.md`
- Create: `docs/superpowers/specs/2026-11-16-homeos-starter-catalog-design.md`
- Create: `docs/superpowers/plans/2026-11-16-homeos-starter-catalog.md`

**Interfaces:**
- Consumes: private key, positive generation, and nonexistent absolute output directory.
- Produces: signed `index.json` and content-addressed `packages/*.hospkg`, expiring within 30 days.

- [x] Build only in a private temporary directory and publish without replacing an existing bundle.
- [x] Verify the key file is a regular non-symlink with mode `0600`.
- [x] Include precise image-cache, loopback-only, and target-qualification limits in the README.

### Task 3: Package the catalog trust anchor

**Files:**
- Create: `deploy/catalog-keys/homeos-default.pub`
- Modify: `deploy/build-deb.sh`
- Modify: `deploy/PACKAGE.md`
- Modify: `docs/CATALOG.md`

**Interfaces:**
- Consumes: public key corresponding to the local release-only private key.
- Produces: root-owned package trust anchor at `/etc/homeos/catalog-keys/homeos-default.pub`.

- [x] Install only public `.pub` files into the package; never copy any private key.
- [x] Mark the default public key as a Debian conffile and preserve services-disabled package staging.

### Task 4: Build and verify the catalog

**Files:**
- Modify: `PLAN.md`
- Modify: `CHECKLIST.md`

- [x] Build generation 2 using the protected release key; the catalog import tool verified the signed index and all three package signatures.
- [x] Build matching amd64/arm64 Debian artifacts as `0.1.0+updates.72`; install the amd64 package in disposable Ubuntu 24.04 WSL and confirm its packaged public-key digest matches the release key.
- [x] Import the generation-2 bundle into a disposable WSL state directory; HomeOS accepted generation 2 and reported 3 packages (Actual Budget 26.11.0, Memos 26.11.0, Uptime Kuma 2.5.5).
- [x] Pull and smoke-start all three pinned images with HomeOS-equivalent container restrictions; Actual and Memos returned HTTP 200 and Uptime Kuma reached setup (HTTP 302). Remove smoke containers, volumes, and networks afterward.
- [x] Confirm packaged systemd unit syntax and verify all packaged service/timer units remain disabled and inactive after package installation.
- [ ] Qualify install, update, backup/restore, LAN access, and operation on target hardware; the original image smoke test does not qualify those flows. The HomeOS isolated app gateway was implemented later: signed web ports are private to each app network and proxied only after current device/app authorization, with real disposable-Docker coverage recorded in `CHECKLIST.md` and `PLAN.md`. First image pulls still require registry access. Native target-host operation, real LAN use, browser ingress, and device qualification remain open.
