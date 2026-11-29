# FreshRSS starter package implementation plan

**Goal:** Add and qualify official FreshRSS 1.30.4 as an optional, isolated HomeOS catalog package with no default account, bounded outbound feed refresh, and no host-published web port.

**Architecture:** One Apache/PHP service and one low-privilege 30-minute refresh worker share a single managed `/data` volume. A tightly constrained root bootstrap handles only volume ownership and runtime tmpfs setup, then drops to UID/GID 33. The web process receives only the single container-network capability needed to bind the image's fixed port 80. The refresh worker runs as UID/GID 33 with no added capabilities.

## Work

- [x] Add exact FreshRSS startup-contract validation and mutation tests; reject capability use outside the exact service/UID/entrypoint/data-volume/port/network/health contract.
- [x] Add the digest-pinned manifest and starter-catalog builder inclusion; validate fixed version, license, networks, data boundary, services, and health checks.
- [x] Extend the opt-in real-Docker signed-catalog integration to install FreshRSS through HomeOS and verify process identity, capability limits, read-only root, no host port, gateway first-run access, revocation denial, both services healthy, same live data volume, and cleanup. Test-only upstream CLI provisioning creates a disposable account and imports the RSS Advisory Board sample via OPML; the authenticated FreshRSS reader API lists the feed and its expected article through HomeOS. The updater script also runs once in the rootless refresh container. This exposed and fixed the missing `DATA_PATH=/data` in that service. A creator-signed backup of the configured `/data` volume restores a removed marker; after healthy restart, the account and article remain readable through the gateway. The final opt-in run passed in 186.74s with no disposable containers or volumes left. Exact 30-minute cadence remains open.
- [x] Add the signed-manifest data declarations for per-user feed/article state and sensitive account/settings state. Both declarations reference the exact shared web/refresh managed-volume boundary where applicable. Upstream's official backup and article-retention guides support the declared manual SQL export and configurable retention fields; HomeOS labels the claims unverified and does not infer a full deletion workflow.
- [x] Update starter-catalog and operations documentation, research evidence, checklist, and planning log.
- [x] Run full Go tests and vet, OpenAPI 3.1 YAML parse (94 paths), starter-catalog sign/verify with a disposable signer (nine entries including FreshRSS), and rerun the opt-in real-Docker test after final assertion updates. All passed; disposable containers, volumes, signing key, and bundle were removed.

## Release gates

Native Ubuntu, real account/feed onboarding, actual target-hardware resource measurements, production signing/import, and browser ingress remain open after WSL qualification.
