# App Egress Enforcement Design

**Status:** Design approved by the owner on 2026-11-21. Dual-stack policy, Compose integration, the least-privilege service, Docker startup ordering, package integration, root-only legacy-network migration, and reservation release after verified explicit app removal are implemented. Failed-install and rollback cleanup retain reservations. HomeOS `.202` adds a strict read-only `inspect` socket operation; uninstall now retrieves the saved assignment without allocating or changing state, validates the exact app/grants/network set, removes only the assigned empty networks, verifies Docker no longer reports them, and releases last. Focused tests, race tests for egress/Compose/host RPC, and a disposable live-Docker removal test pass in Ubuntu 24.04 WSL; cleanup found no test container or network. The matched `.202` packages pass checksum, metadata, architecture, embedded-document and systemd verification but remain unsigned and uninstalled. The package preflight checks existing Docker network ownership and IPAM against the registry before unpacking the Docker guard. Existing-network migration is intentionally fail-closed when names or Compose metadata do not match. The WSL read-only preview refused an unrelated `homeos_envcheck_app` network with a `tmp` project label; no network state was changed. An isolated Docker-in-Docker migration rehearsal passed read-only preview and explicit apply on unique disposable networks, without touching WSL-host Docker state. Representative packet checks cover public IPv4, IPv4/IPv6 host-local blocking, LAN-only and dual-grant access to routed private endpoints, public-only denial, representative IANA special-prefix behavior and external DNS rebinding. IPv4/IPv6 loopback packets, broader IPv6 link-local and IANA-prefix matrices, public IPv6, installed-package/native Ubuntu boot and reboot, and target-host qualification remain open.

## Goal

Enforce catalog app network grants at the HomeOS host. An app with the `internet` grant may connect to public Internet destinations but must not connect to loopback, private, link-local, metadata, HomeOS-management, or other non-globally-reachable destinations. A separately declared `lan` grant retains local-device access. The policy must work for IPv4 and IPv6 and remain active before Docker can restart `unless-stopped` containers during boot.

The enforcement is destination-address based. It must block a private address even when a public DNS name, redirect, or DNS-rebinding response resolves to that address. It does not claim to stop an app from using a public proxy or encrypted tunnel whose public endpoint relays traffic to a private destination; that requires application-layer proxy controls and is outside this design.

## Current state and constraints

- `internal/runtime/compose/project.go` creates an app-specific bridge for each declared `app`, `lan`, or `internet` network, but Docker dynamically chooses each subnet and the Compose service restart policy is `unless-stopped`.
- `deploy/systemd/homeos-host.service` starts after Docker. Start/Install RPC-time rules alone therefore leave a boot interval in which Docker can restart containers.
- The host helper is root-run but has an empty capability bounding set and a narrow `AF_UNIX` address-family allowlist. It cannot directly manage netfilter. The enforcement component must have a distinct, minimal privilege boundary.
- The current Ubuntu 24.04 WSL Docker qualification environment reports Docker Engine 29.1.3 using its iptables backend; IPv6 forwarding was disabled. This environment is useful for functional tests but does not qualify dual-stack behavior on native Ubuntu.
- Docker documents `DOCKER-USER` as the iptables insertion point, but its experimental nftables backend has no `DOCKER-USER` chain and requires custom rules in a separate table. HomeOS must not modify Docker-owned tables.

## Selected architecture

Use a dedicated, root-owned **HomeOS app-egress service** with a narrow `CAP_NET_ADMIN` bounding set. It owns a private Unix control socket and the durable network registry. It has no Docker socket, app secrets, HomeOS database, or general-purpose shell/RPC operation. The `homeos-host` process receives access only to a dedicated control group and sends a strict typed request containing an app ID and requested manifest grants; it never sends CIDRs, nftables text, interface names, or commands.

The service allocates stable per-app IPv4 and IPv6 subnets from configured HomeOS pools. The initial IPv4 pool is `10.240.0.0/12`, divided into `/24` networks; the administrator can select another RFC 1918 pool before activation if it overlaps a host route, Docker network, or LAN. This avoids the observed stock Docker bridge and user-network ranges in the current qualification environment, which occupy `172.17.0.0/16` and adjacent `172.x` networks; every install still checks the actual host and Docker configuration before activation. The IPv6 pool is a per-installation RFC 4193 ULA `/48`, with a `/64` per managed bridge; the random Global ID is created once, stored in the protected registry, and rejected if it overlaps a host route. Before returning an assignment, the service checks the pool against host routes, configured Docker address pools, existing Docker networks reported by the host helper during migration, and all current registry assignments. It refuses overlap or exhaustion. Allocation is persisted atomically in a root-owned, non-symlink registry before the service publishes a successful response. Subnets remain reserved while an app or Docker network can still reference them; a failed install does not free them. The default IPv4 pool has 4,096 `/24` assignments, sufficient for 1,365 apps each using all three named app bridges; exhaustion fails closed.

The HomeOS Compose builder receives the reserved subnet assignment and writes explicit Docker IPAM configuration for every managed app bridge. `internet` and `lan` networks are dual-stack and receive stable IPv4 and IPv6 CIDRs; internal `app` networks retain `internal: true` and are not given external routes. The registry records the exact grants for each app. An app that has both `internet` and `lan` receives both declared grants; no runtime may infer a `lan` grant from an `internet` grant. Because a multi-homed container may route a local destination through its selected default gateway, an explicit `lan` grant is an app-scoped exception that permits local destinations from that app's registered networks. HomeOS management addresses and metadata endpoints remain blocked from every grant. The dedicated LAN test below must prove local reachability for both LAN-only and dual-grant apps.

The egress service installs its rules in a HomeOS-owned nftables table, separate from Docker-owned tables. It uses `inet` family input and forward base chains so both IP families are covered. Its rules:

1. Apply rules only to source CIDRs registered for HomeOS-managed app networks; never rewrite Docker-owned tables.
2. For apps with `internet` and without `lan`, drop traffic to loopback, private/shared, link-local, unspecified, broadcast, multicast, benchmarking, documentation, reserved, unique-local, and other IANA special-purpose destinations not marked globally reachable. More-specific IANA globally reachable exceptions are evaluated by longest prefix rather than hidden by a broader deny block.
3. An app with an explicit `lan` grant may reach local destinations from its registered networks, including when Docker selects the `internet` network as its default route. This exception does not apply to HomeOS management destinations or metadata endpoints.
4. Always drop app traffic to host-local addresses and configured HomeOS management CIDRs, even when the app has a `lan` grant.
5. Always drop cloud metadata ranges, including IPv4 link-local metadata services and the documented IPv6 metadata endpoint; block IPv4-mapped IPv6 and the well-known/local-use NAT64 translation prefixes so those common representations cannot bypass IPv4 destination checks.
6. Leave public unicast destinations and their ports unrestricted for apps with an `internet` grant, as selected by the owner.

Forward-chain drops apply after destination NAT so port-mapped private or HomeOS destinations are checked as the final destination. Input-chain rules reject attempts to reach host-local services through the Docker bridge. The ruleset is replaced as one nftables transaction; a failed update leaves the prior ruleset intact and the request fails. Every update reconciles the full registry rather than incrementally appending rules.

## Startup and lifecycle ordering

- `homeos-app-egress.service` loads and validates the root-owned registry, installs the complete IPv4/IPv6 ruleset, binds its protected control socket, then reports ready.
- A Docker service drop-in requires and orders Docker after this egress service. If registry validation, nftables availability, or rule installation fails, the egress service fails and Docker is not started; this deliberately prevents automatic container restarts without the policy.
- The registry is durable across daemon restarts. Rule reconciliation after Docker restart uses the pre-existing CIDR registry and does not depend on Docker's dynamic network IDs or bridge-interface names.
- Before HomeOS creates or recreates an app network, the host helper requests a stable assignment and the egress service persists/applies the policy. Only after that succeeds may Compose create the network or start containers.
- On app removal, the host helper stops the app and removes managed networks first. The egress service releases a subnet only after a Docker inspection confirms no network or endpoint still references it and the app is no longer installed. Otherwise it remains reserved.
- Existing installations are migrated while Docker is available: the host helper inventories the exact `homeos_<appID>_{app,lan,internet}` networks recorded in HomeOS app state, and the egress service records observed subnets and applies protection before enabling the Docker dependency. If Docker is running, first activation installs the migrated policy immediately without restarting Docker as a package side effect. A later daemon start/reboot is ordered behind the guard. Unknown, malformed, overlapping, or uninspectable managed networks prevent migration completion. The migration must not delete volumes or silently restart apps; any necessary network recreation is a separate stopped-app operation using a verified Compose definition.

## Failure handling and recovery

- Registry files must be root-owned, mode `0600`, bounded, strictly decoded, versioned, and atomically replaced with file and parent-directory synchronization. Symlinks, duplicate JSON fields, unknown fields, malformed prefixes, duplicate app IDs, overlaps, stale format versions, or invalid grant combinations fail closed.
- On startup failure, Docker remains stopped. The egress service logs only a fixed error category and non-sensitive app ID where needed; it does not log secrets or arbitrary request fields.
- On an app network update failure, Compose is not invoked. The previous registry and active firewall remain in force. Repeated typed requests are idempotent.
- Recovery is root-only and limited to validating/rebuilding the registry from HomeOS-managed app state and Docker network inspection. There is no public API to disable or clear the firewall. Disabling enforcement requires an explicit administrator package/system configuration change and stopping managed app containers first.
- Existing Docker networks created outside HomeOS are not added to the managed app policy. App containers cannot access Docker control and cannot create or attach networks.

## Address policy source

The versioned blocked-prefix data is derived from the IANA IPv4 and IPv6 Special-Purpose Address Registries, using their destination and globally-reachable flags with explicit more-specific exceptions. It also includes HomeOS management CIDRs, host-local destinations, and current cloud metadata endpoint ranges. The data source and review timestamp are checked into the repository; updates require tests for additions, removals, and more-specific exceptions. IANA notes that registered special-purpose prefixes are not guaranteed routability in every local or global context, so the security rule is based on the registry's flags plus explicit HomeOS/metadata ranges rather than the registry name alone.

## Verification and acceptance

Unit and integration tests must cover:

- strict registry parsing, permissions, symlink rejection, atomic-write failures, crash recovery, overlap/collision detection, stable allocation, exhaustion, and safe release;
- exact Compose IPAM output for app/internet/lan grants, IPv4 and IPv6, multi-service apps, and migration from existing dynamically assigned bridges;
- rule generation for both address families, IANA exceptions, HomeOS/local-host ranges, IPv4-mapped addresses, metadata ranges, and no changes to Docker-owned tables;
- start-order proof that Docker does not start when the egress service fails and that rules are active before Docker restarts an `unless-stopped` container;
- disposable real-Docker attempts to reach loopback, the bridge gateway, host services on other addresses, RFC1918/CGNAT destinations, link-local and metadata addresses, other app networks, IPv6 ULA/link-local/loopback, redirected private URLs, and DNS names rebound to private IPs; each must fail on public-only apps;
- successful public HTTPS/DNS on public-only apps, and successful permitted LAN-device reachability for apps with an explicit `lan` grant while HomeOS management and metadata destinations remain blocked;
- Docker network create/recreate, app update, daemon restart, service failure, repeated install, and removal/cleanup without subnet reuse while a stale Docker endpoint exists.

The suite must run on disposable Ubuntu 24.04 with Docker's iptables backend and with IPv6 enabled, then on a separate Docker nftables-backend environment if HomeOS claims support for that backend. It must prove the active policy through observed packet outcomes and inspect the actual ruleset and bridge CIDRs; merely testing a CIDR helper or HTTP URL validator is insufficient. Native Ubuntu, target-hardware, reboot-order, IPv6, external-LAN, and DNS-rebinding qualifications remain release gates until run on the supported target.

## Out of scope

- Restricting public destination ports, application protocols, or public proxy services.
- TLS interception, application-layer URL allowlists, or guarantees against public relays/tunnels that access private destinations on the app's behalf.
- Changing an app to a new LAN or internet grant without an explicit catalog/owner decision.
- UI/UX changes. The later UI must accurately show the grants and errors but is user-owned.

## Primary references

- [IANA IPv4 Special-Purpose Address Registry](https://www.iana.org/assignments/iana-ipv4-special-registry)
- [IANA IPv6 Special-Purpose Address Registry](https://www.iana.org/assignments/iana-ipv6-special-registry)
- [Docker with iptables](https://docs.docker.com/engine/network/firewall-iptables/)
- [Docker with nftables](https://docs.docker.com/engine/network/firewall-nftables/)
- [Docker bridge driver and network isolation](https://docs.docker.com/engine/network/drivers/bridge/)
- [Docker Compose network IPAM](https://docs.docker.com/reference/compose-file/networks/#ipam)
