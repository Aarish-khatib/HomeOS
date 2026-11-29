# Navidrome Music Server Design

## Context

HomeOS already offers Jellyfin over the Syncthing `Sync` library. Navidrome adds a focused music library and Subsonic-compatible API for music clients while keeping its upstream web app behind HomeOS's existing device-authorized gateway. Official Navidrome release `0.64.2` is licensed GPL-3.0 and publishes Linux amd64 and arm64 images. Its official container runs as root by default and initializes `/data` as root-owned, so HomeOS prepares the declared named volume in a fixed helper service before starting the unprivileged server.

## Design

1. Add a `navidrome` signed-catalog candidate depending on `syncthing-files`. It consumes only the existing publisher-signed `media` export (`data/Sync`) at `/music`, read-only. Navidrome owns one persistent `/data` volume; no host path or Docker socket is exposed.
2. Pin the official `ghcr.io/navidrome/navidrome:0.64.2` multi-architecture image index at `sha256:38dc2727bfcfd5ede290f8ada114fc90368146f265ae4701ddddbcbe2a44ee52`. A fixed `data-setup` helper mounts only Navidrome's writable `/data` volume, runs the exact `chown 1000:1000 /data` command with only `CHOWN`, then waits on an ownership health check. The server waits for that helper, runs directly as UID/GID 1000 with no added capabilities, and has its own non-root health check.
3. Extend the manifest validator with exact contracts for both Navidrome services: the pinned image; setup helper's root identity, exact command, single `/data` volume, no ports/shares/secrets/config, app-only networking, `CHOWN` allowlist and ownership health check; server's user `1000:1000`, writable `/data`, read-only `/music` signed export, loopback web port 4533, app-only network, disabled insight collector, setup dependency, and exact health check. Any deviation is rejected.
4. Disable the upstream insight collector. Do not grant internet or LAN networking. Keep web access gateway-only on TCP 4533. The native Subsonic API is not yet authorized through HomeOS device-bound sessions; do not claim native mobile-client access until an authenticated API bridge is implemented and qualified.
5. Include the candidate in the source starter bundle and document that it remains unsigned and unimported until the release operator signs and imports a higher-generation catalog.

## Safety and failure behavior

- The music server can read synchronized files but cannot modify them. It can write only to its own managed data volume.
- Docker drops every capability by default. The data-setup helper receives only `CHOWN` and mounts only the app-owned `/data` volume. Navidrome and its health check run with UID/GID 1000 and no capabilities.
- HomeOS publishes no host port for Navidrome. The app web endpoint is reachable only through the existing gateway and its current per-device `Operate` authorization.
- If the owner revokes the gateway device, later browser-gateway requests are denied. Native Subsonic clients are not exposed directly.
- The catalog candidate does not alter accepted catalog trust or signing state.

## Acceptance

- Strict manifest parsing accepts the exact candidate and rejects mutations to every startup, identity, capability, data, network, port, image, and health boundary.
- Compose output is read-only-root, grants `CHOWN` only to the exact data helper, publishes no host ports, owns only `/data`, starts the server after helper health, and mounts the Syncthing export read-only at `/music`.
- A disposable signed install through HomeOS reaches healthy state, proves the server process is UID/GID 1000 with zero effective/permitted/ambient capabilities, confirms its data volume is writable and media is readable but not writable, exercises the authenticated browser gateway, and verifies denial after device revocation.
- Full Go tests/vet, OpenAPI and catalog bundle validation pass. Native Ubuntu, real library scan/playback, production catalog signing/import, browser ingress, native Subsonic client authorization, and target-hardware qualification remain release gates.
