# FreshRSS starter package design

## Goal

Qualify FreshRSS 1.30.4 as an optional, digest-pinned HomeOS RSS reader package. Preserve the default all-capabilities-dropped, read-only-root Compose policy and keep feed-refresh traffic inside the app's outbound-enabled network. The package is separate from HomeOS and does not copy FreshRSS source into the HomeOS codebase.

## Verified upstream/runtime facts

- The upstream release is FreshRSS 1.30.4, licensed AGPL-3.0, and its official GHCR image-index digest is `sha256:af44385229541bee24aa9148d0ff8f3b40e095373c63a2c0f74e09a27d3c59df` (linux/amd64 and linux/arm64).
- The official image entrypoint writes `/etc/localtime`, `/etc/timezone`, PHP settings and Apache configuration, then runs ownership preparation. It is incompatible with a read-only root filesystem when used unchanged.
- The official image uses `/var/www/FreshRSS/data` by default and supports `DATA_PATH` to select a different writable data path. `./cli/prepare.php` initializes that data path. SQLite is an upstream-supported built-in database.
- A disposable WSL Docker probe confirmed that running the default image entrypoint as UID 33 fails against HomeOS's fresh root-owned named volume. A second isolated probe bypassed the mutating upstream entrypoint, initialized `/data` after a constrained ownership step, started Apache as UID/GID 33 with only `CAP_NET_BIND_SERVICE` ambient, used a read-only root and no network, and received HTTP 302 from FreshRSS's first-run route. Disposable container and volume were removed.

## Package boundary

- Pin only the official FreshRSS 1.30.4 image-index digest; do not use `edge` or a mutable tag in the signed manifest.
- Persist one HomeOS-managed `data` volume mounted at `/data`; set `DATA_PATH=/data`. Do not mount host paths, Docker socket, or external databases.
- The web service uses UID/GID 33 after a root-only bootstrap. The bootstrap is a new, exact manifest contract for this image: root with only CHOWN/SETGID/SETUID/NET_BIND_SERVICE chowns only the declared `/data` volume and prepares two `/run` tmpfs directories, then `setpriv` clears groups and passes only ambient NET_BIND_SERVICE to UID/GID 33. The fixed process initializes FreshRSS data and runs Apache. Apache error output is redirected to a bounded `/tmp` file because the upstream image's `/dev/stderr` target cannot be opened by its non-root process in the observed container runtime. No other manifest may request NET_BIND_SERVICE through this contract.
- A separate refresh worker uses the same image and exact managed data volume as UID/GID 33, with no added capabilities or web port. It waits for the web service's healthy state, then invokes the upstream `app/actualize_script.php` every 30 minutes. Its output is discarded so feed URLs, user names, or upstream error payloads do not enter HomeOS's container log endpoint.
- The web and refresh services use the `app` and `internet` networks. Feed fetching requires outbound access; no inbound host port is published. The web service's only browser path is the authenticated HomeOS app gateway.
- Use the upstream setup page for account creation; do not package a default administrator or password. A health check accepts only the expected first-run HTTP 200/302 response. After setup it verifies the app route remains available.

## Security and failure behavior

- Keep `read_only`, `no-new-privileges`, PID/memory/CPU limits, bounded logs and all-capabilities-dropped defaults.
- Any additional capability is tied to the exact FreshRSS UID, volume path, fixed entrypoint and capability list; reject mismatches, undeclared writable paths, extra capabilities and changes to the privilege-drop sequence.
- The root bootstrap exits through `setpriv`; the long-running Apache workers must run as UID/GID 33 and retain only NET_BIND_SERVICE. The health check also drops to UID/GID 33 before making its local HTTP request.
- The refresh service never executes user-provided input as a command and uses the same isolated image, data volume and outbound network as the web application.
- Installation fails health readiness when initialization or Apache fails. Removing the app preserves the data volume under the existing `keep-data` policy. Manual update and existing stopped-app backup/restore paths apply.

## Qualification gates

- Manifest parsing rejects every altered bootstrap target, volume path, service UID, capability, startup mode and health check.
- Disposable real-Docker qualification covers container health, first-run setup through the authenticated HomeOS gateway, Apache UID/GID and effective/permitted capability masks, read-only root, no published host ports, writable HomeOS-managed `/data`, shared web/worker volume, worker identity/capabilities/health, and device-revocation denial. The opt-in integration provisions a throwaway account with the upstream CLI, subscribes to the RSS Advisory Board sample feed through FreshRSS’s authenticated reader API over the HomeOS gateway, and confirms an expected article is returned. It runs `actualize_script.php` once as UID/GID 33 in the refresh worker. This exposed and fixed a missing `DATA_PATH=/data`; the prior worker ran against the image's unmounted default path. The rootless updater now exits successfully against the shared volume. A creator-signed backup of configured `/data` restores a removed marker; after healthy restart, the account and article remain readable. This does not prove the full 30-minute cadence or real household feeds. Both-architecture runtime, native Ubuntu, browser ingress, and target hardware remain open. The integration fixture is removed on completion. A separate disposable container probe confirmed a first-run HTTP response.
- Full Go tests, vet, OpenAPI YAML parsing, starter-bundle verification with a throwaway signer, and package/document comparison run after implementation.
- Native Ubuntu, actual household feed import, target-hardware resource measurements, browser ingress/phone access, and production signing/import remain release gates.

## Non-goals

- No UI/UX changes.
- No HomeOS-owned feed crawler, feed-proxy, or import of private feed URLs into HomeOS metadata.
- No default credentials, external database, plugin/extensions volume, public listener, or general NET_BIND_SERVICE capability grant.
- No claim that WSL qualification proves native Ubuntu or real household feed behavior.
