# Uptime Kuma catalog refresh and qualification design

## Goal

Refresh the HomeOS Uptime Kuma starter candidate to the current stable security-fixed release and prove that HomeOS can install and gate access to it through its authenticated signed-catalog flow.

## Current state

The source manifest pinned Uptime Kuma 2.5.5, ran the default root-based image, and had no explicit health check. Upstream has released 2.5.11 with a security fix. The versioned `2.5.11-rootless` OCI index supports Linux amd64 and arm64. Its image config runs as `node` (UID/GID 1000) and carries the upstream health command `extra/healthcheck` with a 60-second interval, 30-second timeout, 180-second start period, and five retries. A disposable WSL Docker run confirmed the check succeeds with a read-only root filesystem, dropped capabilities, no-new-privileges, and a fresh managed data volume.

Uptime Kuma's upstream reverse-proxy instructions require WebSocket upgrade support and a dedicated hostname rather than a URL subpath. HomeOS's app gateway already supports WebSocket upgrade and gives each app a dedicated origin.

## Design

- Pin `louislam/uptime-kuma:2.5.11-rootless` by the OCI index digest `sha256:d213a1d2b6a7d7c00afbcb936b53f585afea3e1620432b3a161b68bfffa13dac`; declare amd64 and arm64.
- Retain the single managed `/app/data` volume and TCP 3001 app endpoint. Keep the port private to the app network and HomeOS gateway, with outbound internet access because monitors may probe owner-configured destinations.
- Preserve the upstream image health check instead of replacing it with an HTTP-only probe. Require the generated Compose service to retain it.
- Extend the existing opt-in disposable signed-catalog test to install Uptime Kuma as an independent root. Verify running/healthy status, UID 1000, read-only root, no host-published port, the upstream `/` response through the authenticated HomeOS gateway, a real WebSocket upgrade through that gateway, and access denial after device revocation.
- Keep updates manual. Do not claim HomeOS-native monitoring, import monitor targets, create third-party monitor credentials, or change UI/UX.

## Safety and migration

The 2.5.11 image is rootless and writes app state as UID/GID 1000. HomeOS's existing starter catalog snapshot does not include this candidate, and the current candidate is not trusted by the installed production key. The test therefore uses a fresh disposable volume and does not assert migration from a previously root-owned Uptime Kuma volume. Any future operator-created installation from the older source candidate must be backed up and ownership-migrated before switching to this rootless image; this refresh does not mutate production catalog state or user data.

## Acceptance evidence

- The pinned index resolves to Linux amd64 and arm64 manifests.
- Manifest and Compose tests assert the exact version/digest, rootless user, managed data path, private gateway port, required internet network, and built-in health check.
- The opt-in WSL real-Docker test installed the app through HomeOS's authenticated install-plan API, completed first-run SQLite configuration in its disposable volume, checked the rootless/read-only runtime and health state, received an HTTP response and real WebSocket 101 through the authenticated gateway, denied later access after device revocation, and left no candidate Docker resources.
- Focused manifest/API checks, the full `go test -p 1 -timeout=300s ./... -count=1` suite, and `go vet -p 1 ./...` pass. The disposable starter builder produced and verified a seven-package bundle with `uptime-kuma@2.5.11`; its throwaway key and bundle were removed. Native Ubuntu, trusted production signing/import, browser ingress, monitor setup, and target-device monitoring load remain release gates.
