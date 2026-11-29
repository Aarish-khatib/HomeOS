# Internal App Web Gateway Routing Implementation Plan

**Goal:** Route authenticated HomeOS app pages to containers on the isolated internal app network without host-port publication.

**Design:** `docs/superpowers/specs/2026-11-19-internal-app-web-gateway-routing-design.md`.

## Tasks

1. [x] Adjust web-port manifest validation and Compose rendering so gateway-only web ports can use `hostPort: 0`, must join `app`, and are internally exposed without host publication. Update the Quantum candidate and starter tests.
2. [x] Add `ResolveWebEndpoint` to the app-backup manager using exact stored-manifest binding, deterministic container/service identity, HomeOS labels, running-state checks, and strict private IP validation.
3. [x] Add bounded `resolve-app-web-endpoint` HostRPC types, strict decoder, client route, server authorization/dispatch, and socket tests.
4. [x] Update the app gateway to resolve and validate a fresh private endpoint through HostRPC, and proxy to the manifest's container port while preserving existing identity, authorization, cookie, and header controls.
5. [x] Update API/Compose docs and add actual Quantum real-Docker gateway qualification, including no published ports, authenticated file listing, source isolation, and revocation.
6. [x] Run focused/full tests, vet, OpenAPI parsing; build amd64/arm64 packages, validate checksums/docs/systemd, upgrade WSL with services inactive and DB unchanged, and record external qualification gates.

## Qualification record

- The opt-in Docker test passed in Ubuntu 24.04 WSL. It resolved Quantum's current private app-network address through the app-backup manager, confirmed Docker had no host port bindings, fetched the actual Quantum file listing through the HomeOS gateway, verified the synced marker was visible while Syncthing's private config marker stayed hidden, and confirmed device revocation denied the next request. Cleanup left no test containers or networks.
- The `.152` qualification extends that test through the authenticated catalog install-plan API: it signs and imports a disposable bundle, runs the production plan executor against actual Compose services, waits for readiness, then performs the gateway/isolation/revocation checks. The disposable signer/cache, services, volumes, networks and temporary tree are removed; accepted catalog state is unchanged.
- Full `go test -p 1 -timeout=300s ./... -count=1`, `go vet -p 1 ./...`, and OpenAPI YAML parsing pass. Both `.150` package architectures have valid SHA-256 sidecars and Debian metadata; packaged operations/security/catalog docs match source and systemd units verify.
- Ubuntu 24.04 WSL upgraded `.149`→`.150`, `dpkg --audit` is clean, metadata DB SHA-256 remains `c5af0063cc923cc19710e2c71941c4dffe4a3ab0916f9d09789dee8d85941ea8`, and all five HomeOS units remain inactive and disabled.
- Native Ubuntu/Docker, real LAN peer exchange, configured wildcard DNS/TLS ingress and phone browser, trusted release-key signing/import, and target-device behavior remain release gates. WSL qualification does not replace them.
