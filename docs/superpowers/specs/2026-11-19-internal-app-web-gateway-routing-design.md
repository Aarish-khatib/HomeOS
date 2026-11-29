# Internal App Web Gateway Routing

## Goal

Make HomeOS's authenticated app gateway reach web services that stay on the isolated `app` network, without publishing a host port or granting the app outbound network access.

## Current failure

The app network is a Docker `internal` bridge. A disposable Docker qualification confirmed that Docker accepts a published port in Compose configuration but leaves its endpoint port binding unavailable for a container attached only to that internal network. The existing gateway dials `127.0.0.1:<hostPort>`, so it cannot reach those containers. The same boundary is required by the Syncthing plus Quantum file workspace.

## Contract

- A manifest web port is a TCP container port marked `web: true` with `exposure: loopback`. `hostPort: 0` means gateway-only and causes Compose to expose the container port internally without publishing it on the host. Existing nonzero loopback web host ports remain accepted during migration but are not used by the gateway.
- A web service must join the internal `app` network, either explicitly or through the existing default. This ensures its HomeOS gateway endpoint is always found on the private network.
- Add fixed read-only HostRPC operation `resolve-app-web-endpoint`. It receives the exact installed signed manifest and digest. The root helper inspects only the deterministic Compose container for the manifest's single web service. It returns the app ID, manifest digest, private container IPv4 address observed on `homeos_<appID>_app`, and the exact manifest container port; it requires a running container and exact HomeOS app/service labels.
- The helper rejects missing/stopped containers, invalid or non-private addresses, absent private-network attachment, label mismatch, malformed output, and manifest mismatch. It never accepts a caller-supplied container name, address, port, hostname, or network.
- The API verifies the response against the installed app ID/digest and the manifest's exact container port, then proxies only after current app-session/grant checks. The transport uses the literal validated container IP and port, with no DNS, redirects, or client-controlled target. Resolve the endpoint per request to follow container IP changes.
- The public URL, ticket, identity-header stripping/injection, origin checks, response-header filtering, and grant revocation checks remain unchanged. The user cannot reach the container directly from LAN; app containers retain only their manifest-granted networks.

## Failure behavior

If endpoint resolution fails, HomeOS returns the existing generic `app_upstream_unavailable` or service-unavailable response and does not attempt a fallback to a host port. No private endpoint is returned to the browser or logged. A stale endpoint returns a generic upstream failure; the next request performs a new resolution.

## Verification

Add manifest, Compose, HostRPC, API and appbackup tests. The opt-in Docker integration test starts the actual pinned Syncthing+Quantum candidate on its internal network, checks the root helper resolves the correct private endpoint, confirms host ports are not published, verifies the real Quantum authenticated resource API works only through the HomeOS gateway and sees only `/srv`, and confirms revocation blocks the next request. Run the full Go suite/vet, OpenAPI parsing, amd64/arm64 package checks, packaged docs/units, and safe WSL upgrade with services inactive and database unchanged.

## Status

Implemented and verified in `.150` under the user's standing authorization for non-UI/UX implementation. No data migration is needed; older manifests keep their current fields and gain the private-network route automatically after package upgrade. WSL Docker qualification passed; see the implementation plan for the evidence and remaining native-host/ingress gates.
