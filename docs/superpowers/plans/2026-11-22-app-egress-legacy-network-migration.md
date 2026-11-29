# App Egress Legacy Network Migration Implementation Plan

> **For agentic workers:** Implement this plan inline, task by task, and keep each task's tests green before proceeding.

**Goal:** Safely migrate existing HomeOS Docker bridge networks into the durable app-egress registry without removing volumes, silently restarting apps, or leaving unknown networks outside policy.

**Architecture:** A root-only migration command inventories Docker's exact `homeos_<appID>_{app,lan,internet}` networks, validates each network's observed IPAM against host routes and Docker pools, and supports a read-only preview before explicit apply. Existing private IPv4 ranges and absent IPv6 are preserved as imported assignments; the migration writes the root-owned registry atomically and applies one nftables transaction before the package startup dependency can be enabled. The Debian pre-install guard independently verifies that every existing HomeOS network is represented by an exact registry assignment and refuses drift or unknown names.

**Tech Stack:** Go 1.27, Docker CLI `network inspect`, existing nftables applier, systemd/Debian maintainer scripts, Go unit tests, disposable Docker qualification.

**Status (2026-11-22):** The migration path and pre-install registry coverage guard are implemented. Focused and full Go tests plus vet pass. A read-only preview against the available WSL daemon intentionally refused `homeos_envcheck_app` because its Compose project label is `tmp`; no network or firewall state was changed. An opt-in live adoption rehearsal passed in a fresh privileged Docker-in-Docker sandbox using only uniquely named disposable dual-stack networks: preview was read-only, apply wrote the expected imported registry entries and nftables table, and both Docker network IDs remained unchanged. The actual WSL daemon and its pre-existing networks were not touched. Native-host qualification remains open.

## Global Constraints

- Keep `homeos-app-egress.service` limited to `CAP_NET_ADMIN`; it must not receive Docker socket access.
- Keep Docker-owned nftables/iptables tables unchanged.
- The migration command and existing typed socket protocol accept only HomeOS app IDs, fixed network names, and observed canonical private CIDRs; callers cannot supply nftables text, interfaces, arbitrary commands, or network names.
- The preview path performs no writes and changes no Docker or firewall state.
- Applying migration must not remove Docker networks or volumes and must not stop, restart, or recreate containers.
- Unknown, malformed, overlapping, public, or uninspectable managed networks fail closed before any durable or firewall change.
- A failed nftables apply restores the exact prior registry state, or removes only the newly created registry when none existed.
- Package and service behavior remains disabled until an administrator explicitly completes migration and installs/enables the package.

---

### Task 1: Represent imported network ranges without weakening new allocations

**Files:**
- Modify: `internal/appegress/registry.go`
- Modify: `internal/appegress/rules.go`
- Modify: `internal/runtime/compose/project.go`
- Test: `internal/appegress/registry_test.go`
- Test: `internal/appegress/rules_test.go`
- Test: `internal/runtime/compose/project_test.go`

**Interfaces:**
- Add `Imported bool` to `appegress.NetworkAssignment`.
- Imported assignments allow only canonical private RFC1918 IPv4 prefixes and optional canonical RFC4193 ULA IPv6 `/64`; new assignments retain the existing fixed-pool `/24` plus ULA `/64` checks.
- `compose.NetworkAssignment.IPv6 == ""` means preserve an IPv4-only existing network; it must not enable Docker IPv6 or emit an empty IPv6 IPAM entry. nftables generation must also omit every rule that references a nonexistent IPv6 set.

- [x] Add validation tests proving normal allocations keep exact pool constraints and imported assignments accept safe observed private ranges, including IPv4-only ranges.
- [x] Add rejection tests for imported public IPv4, IPv4-mapped IPv6, non-ULA IPv6, malformed prefixes, duplicate/overlapping assignments, and imported ranges that collide with managed allocations.
- [x] Update ruleset generation and Compose rendering to omit empty IPv6 sets/IPAM while preserving policy for IPv4.
- [x] Run `go test ./internal/appegress ./internal/runtime/compose` and verify existing tests still prove dual-stack new allocation behavior.

### Task 2: Add atomic registry adoption and typed control operation

**Files:**
- Modify: `internal/appegress/registry.go`
- Modify: `internal/appegress/manager.go`
- Modify: `internal/appegress/socket_linux.go`
- Test: `internal/appegress/manager_test.go`
- Test: `internal/appegress/socket_linux_test.go`

**Interfaces:**
- Add `Manager.Adopt(ctx context.Context, appID string, grants Grants, assignments []NetworkAssignment) (AppAssignment, error)`.
- Add `Client.Adopt` using a protocol-versioned `operation:"adopt"` request and a bounded list of observed assignments.
- An app must have exactly `app`, plus `lan` and/or `internet` only when present in its derived grants. An existing app may be re-adopted only with byte-for-byte equivalent normalized grants and ranges.

- [x] Test adoption success for IPv4-only and dual-stack existing ranges and idempotent repeat adoption.
- [x] Test refusal of missing/extra network roles, invalid/duplicate app IDs, duplicate roles, cross-app overlap, unowned host-route overlap, changed grants, and replacing durable imported CIDRs.
- [x] Test nft apply failure rollback, including cleanup of a first-import registry.
- [x] Test the socket decoder rejects unknown fields and oversized assignment arrays and that unprivileged peers cannot adopt.
- [x] Run `go test ./internal/appegress`.

### Task 3: Add safe preview/apply migration command

**Files:**
- Modify: `cmd/homeos-app-egress/main_linux.go`
- Create: `cmd/homeos-app-egress/migrate_linux.go`
- Test: `cmd/homeos-app-egress/main_linux_test.go`
- Create: `cmd/homeos-app-egress/migrate_linux_test.go`
- Modify: `deploy/build-deb.sh`
- Modify: `deploy/systemd_contract_test.go`

**Interfaces:**
- Add `homeos-app-egress migrate-existing [--apply]`.
- Default mode prints a deterministic, secret-free plan and exits without writing files, applying nftables, or stopping Docker.
- `--apply` requires effective UID 0, a running inspectable Docker daemon and nft binary, and an exact inventory of canonical HomeOS network names and IPAM subnets. It adopts all inventory records as one registry transaction, verifies policy application, and prints only the migrated app/network counts.
- Docker inspection is injected behind a test interface; production invokes the fixed Docker binary with fixed arguments and bounded output/time.

- [x] Add tests for read-only preview, exact network-name/grant mapping, refusal of unknown suffixes and malformed/unpreservable observed networks. The Docker object-shaped inspect response has a regression test.
- [x] Test unavailable Docker, malformed/array/mismatched inspect output, host-route collision, and apply-failure rollback; public/overlap/missing-IPAM cases have unit coverage. Imported CIDRs may overlap configured Docker allocation pools because they are already Docker-owned observed bridges; unowned host-route overlap is rejected.
- [x] Add and run an opt-in Linux/Docker qualification using only uniquely named disposable networks in an isolated Docker-in-Docker sandbox. Preview reported one app/two networks without writing state; explicit apply wrote the expected imported IPv4/IPv6 assignments and nftables policy, and both network IDs remained unchanged. The actual WSL Docker daemon and its pre-existing networks were not touched.
- [x] Package the migration command in the existing binary and add operator instructions that require preview review before `--apply`.
- [x] Run focused package tests and systemd/packaging tests; isolated live adoption qualification passed. Native-host boot and target qualification remain open.

### Task 4: Make package preflight prove registry coverage

**Files:**
- Modify: `deploy/build-deb.sh`
- Modify: `cmd/homeos-app-egress/main_linux_test.go`
- Modify: `deploy/systemd_contract_test.go`
- Modify: `CHECKLIST.md`
- Modify: `PLAN.md`
- Modify: `docs/superpowers/specs/2026-11-21-app-egress-enforcement-design.md`

- [x] Replace the current “registry exists, skip inspection” pre-install shortcut with a fixed Python preflight that inventories every `homeos_*` Docker network and confirms exact name, IPv4/IPv6 CIDR, app, and network-role coverage in the existing registry.
- [x] Require a matching observed network to have the same imported CIDRs or the same normal allocated CIDRs; allow reserved registry assignments with no corresponding Docker network, but reject any Docker network absent from the registry.
- [x] Preserve the no-network/no-registry path while requiring an inspectable running Docker daemon before package changes.
- [x] Add behavioral preflight fixture tests for exact matches, missing registry, extra network, stale subnet, malformed registry, Docker unavailable, and Compose-label mismatch. The checker is read-only and changes no Docker state; package contract tests verify that the tested source is embedded in `preinst`.
- [x] Build final matched amd64/arm64 `.181` packages, verify metadata, architecture, checksum sidecars, shell syntax and embedded Python syntax. SHA-256: amd64 `4362e53d12e3ddb2a35ca8f3d1bf83ba90e56c57c20096e74b3ad6e38d9e2b2c`; arm64 `4fedab32826ec27289af6ea4df637b74f725b1f7fc50efeea5562d225dcc3954`.

## Self-review

- The plan covers observed network preservation, transaction rollback, typed service boundary, preview/apply workflow, package preflight coverage and explicit no-restart/no-delete constraints.
- New allocations keep their existing stricter address-pool rules; only assignments explicitly marked as imported can use observed legacy prefixes.
- The current WSL daemon contains pre-existing qualification networks that are not backed by a known HomeOS install inventory. The successful migration rehearsal ran against an isolated inner daemon; it did not adopt, stop, or remove any WSL network.
- Existing host target boot and IPv6 packet qualification remain external release gates after this implementation.
- The current WSL daemon's `homeos_envcheck_app` network is an unrelated disposable qualification network with a mismatched Compose project label; the read-only preview refuses it. Do not include it in adoption or attempt to clean it up.
