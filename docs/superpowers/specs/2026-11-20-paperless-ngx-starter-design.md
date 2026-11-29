# Paperless-ngx starter integration design

## Goal

Add Paperless-ngx as an optional, unmodified upstream app in the HomeOS source catalog for a private household document archive with OCR, indexing, and export. This design covers the service package and its non-UI runtime contract; HomeOS UI/UX remains user-owned.

## Selected upstream release

- Product: Paperless-ngx v3.5.0, GPL-3.0-only, official image `ghcr.io/paperless-ngx/paperless-ngx`.
- Multi-platform image index: `sha256:8c1e2c4e0abb50576c7a09f062ed581e2d955e298a302e1e196a35338639005e`.
- Linux amd64 child: `sha256:ff26c0dcc2340d5021502be51ee92e97da2e2f6bbcd9c4a3b298b254a3d17d0f`.
- Linux arm64 child: `sha256:894eaaf5f6eeb7ee57c59569f984abbcd0dfc2d902ab5733a7390460b5713818`.
- Verify all digests and architecture children again before producing a signed candidate bundle.

## Architecture

One Paperless web/application service, one PostgreSQL service, and one Valkey broker service run on HomeOS's internal app network. Only the Paperless TCP 8000 web endpoint is exposed to the HomeOS gateway. No service publishes a host port or receives LAN, internet, host filesystem, device, or Docker socket access. PostgreSQL 18.7 and Valkey 9.2.0 are pinned to verified official multi-architecture image digests: PostgreSQL index `sha256:e754b839f447639b7004895f4d8a4bfcb4e9dbe3a1bc035f27f646562a16fd61` (amd64 `sha256:12060a1464f232e4f8c721538b342687c6f17cead32a389586cd683262b1d848`, arm64 `sha256:c8ef910c2dda25b4e3aeeb11c915caf6cfcf94ab2e3dc4c45f2f8fdb221ef606`); Valkey index `sha256:c8e2d17498838af5d91e12eb7c11220b3434a7b7131a333e3af52ad5e0b80882` (amd64 `sha256:e99efc1c5573be5e444c9ddeef424ad65f15b5e948206159274a2ca1c01f5541`, arm64 `sha256:94ccdde9df9e8e5b25d0fa13423c1494c838aa4fda36ec2c06d9b5dad35bcb26`). They use image-defined unprivileged identities and persist only to their own HomeOS-managed volumes.

Paperless runs as UID/GID 1000:1000 with a read-only root filesystem, default all-capabilities drop, `no-new-privileges`, bounded PID/CPU/memory/log settings, HomeOS's `/tmp` tmpfs, and a fixed executable 16 MiB `/run` tmpfs required by s6. The pinned image's s6 supervisor must be PID 1; Docker's injected init wrapper makes s6 exit with status 100. The manifest therefore declares `noInit: true` only on the fixed Paperless web service. This exception is reserved to the exact Paperless contract and rejected on other apps and services; PostgreSQL and Valkey retain Docker init. PostgreSQL uses a separate fixed 16 MiB `/run/postgresql` tmpfs (UID/GID 999, mode 3775) because its official entrypoint chmods the socket directory. Four separate volumes are mounted only into the Paperless service: `data`, `media`, `consume`, and `export`, at `/usr/src/paperless/{data,media,consume,export}`. PostgreSQL uses its own `database` volume at `/var/lib/postgresql`; Valkey uses `broker-data` at `/data`.

The web service waits for healthy PostgreSQL and Valkey. PostgreSQL initializes database/user `paperless` using `POSTGRES_PASSWORD_FILE=/run/secrets/database-password`. Paperless connects to PostgreSQL and Valkey with fixed public endpoint names and obtains the password using `PAPERLESS_DBPASS_FILE`; its stable Django key is read with `PAPERLESS_SECRET_KEY_FILE`. HomeOS's existing file-backed app-secret storage supplies both values; neither secret is in the signed manifest, generated public Compose environment, app metadata, or logs. No credentials are generated or embedded at build time. Owner account creation remains an upstream first-run flow.

The web service explicitly selects `PAPERLESS_DBENGINE=postgresql`; it retains upstream defaults for OCR language configuration and omits Tika/Gotenberg, mail intake, external processors, plugins, remote OCR, and host-folder consume mounts. The application's existing web upload and API intake remain available through its own upstream app after the owner configures the account.

## Data, backups, and privacy

- Declare each managed volume as sensitive household data with its exact service/volume reference.
- Keep the original ingested documents and derived OCR/index data in Paperless's managed volumes.
- Treat Paperless document content and backups as unencrypted unless an independently qualified HomeOS encrypted-storage layer is active. Upstream documents plain-file media storage.
- A consistent restore must include PostgreSQL plus Paperless data and media volumes; consume/export and Valkey data are also included in the app's declared managed data set. Do not claim a single-volume copy is a verified restore.
- Keep the existing `keep-data` removal behavior. Do not delete the user's documents when uninstalling the container package.

## Narrow manifest change

Extend the container storage-path allowlist only for the four fixed `/usr/src/paperless/{data,media,consume,export}` paths and their safe descendants. The existing `/var/lib/postgresql/...` allowance covers PostgreSQL's image-defined data root. Do not allow general `/usr/src`, `/usr`, or arbitrary absolute paths. Add a manifest-specific contract for the `paperless-ngx` app ID which fixes the three service names, image digests, identities, the web-only `noInit` exception, ports, networks, secret declarations, dependencies, health checks, environment and storage boundaries. Any deviations must fail closed.

## Error and failure behavior

- Missing or unsafe secrets prevent service start; reads and status remain possible according to existing app runtime behavior.
- Failed database or broker health prevents Paperless startup through Compose health dependencies.
- Failed Paperless health prevents the install plan from succeeding and uses the existing reverse-order compensation path; data volumes stay preserved.
- Secret update recreates only the services that declare that exact secret; database password rotation is a coordinated PostgreSQL and Paperless operation and is not presented as a routine single-secret replacement until tested.
- No HomeOS operation introspects or returns document text or file contents.

## Qualification

1. Manifest tests enforce exact identity, digest, paths, service graph, networks, secrets, resources, health checks, read-only root assumptions, and absence of host/LAN/internet grants. Mutation tests reject broadened paths, extra services, extra volumes, altered secret paths, altered image digests, host publication, network expansion, and capability requests.
2. Compose tests prove each service receives only its intended managed volumes and secrets and that only Paperless exposes the gateway web port.
3. A disposable Docker Compose probe verified all three services became healthy and migrations completed with mounted secrets. A harmless generated image was consumed through the managed inbox, its OCR text was indexed and returned through Paperless's authenticated API search, and the indexed record remained after web-container recreation. All services used rootless identities, read-only roots, zero effective capabilities, no host ports, and one internal-only network; no secret values appeared in Paperless logs. Compose shutdown retained all six volumes before cleanup. A malformed preliminary PDF was rejected; it was removed from the inbox and is not counted as a pass.
4. An opt-in disposable HomeOS integration test imports a throwaway-signed Paperless package, submits the authenticated install plan, waits through transient `created`/`restarting` states and declared health checks, exchanges an app access ticket, and reaches Paperless through the HomeOS gateway. It then stops the app, creates and verifies a creator-signed backup containing all six real Docker volumes, removes a harmless consume-volume marker, restores the six-volume backup, and verifies the marker returned. The test removes only its collision-checked project resources. This WSL result does not qualify native Ubuntu, real household data, browser ingress, power-loss restore, or target-device resource use.
5. Run the focused manifest/catalog/runtime tests, full Go suite and vet, OpenAPI YAML parse, and a throwaway-key signed-bundle build/verify. Do not use production signing keys or import the candidate into the accepted catalog.
6. One post-OCR memory sample in WSL showed approximately 560 MiB for Paperless, 54 MiB for PostgreSQL, and 5 MiB for Valkey; it was not a peak workload measurement. It does not qualify both architectures, native Ubuntu, real household scans, target hardware, large-document corpus load, browser ingress, or power-loss restore.

## Release boundary and open qualification

The source manifest and catalog integration are implemented as an unsigned candidate only. It is not in the accepted signed catalog and is not a production-ready household data service. The disposable WSL install/gateway/signed-backup/restore rehearsal passes; native Ubuntu, both-architecture runtime, target-device resource measurements, real household onboarding, production catalog signing/import, external browser ingress, and power-loss restore qualification remain release gates.

## References

- [Paperless-ngx repository and license](https://github.com/paperless-ngx/paperless-ngx)
- [Official Docker setup](https://github.com/paperless-ngx/paperless-ngx/blob/dev/docs/setup.md)
- [Official PostgreSQL/Valkey Compose example](https://github.com/paperless-ngx/paperless-ngx/blob/dev/docker/compose/docker-compose.postgres.yml)
- [Official package versions](https://github.com/paperless-ngx/paperless-ngx/pkgs/container/paperless-ngx/versions)
- [Official FAQ on document storage and export](https://github.com/paperless-ngx/paperless-ngx/blob/dev/docs/faq.md)


## 2026-11-21 requalification record

The opt-in `TestPaperlessSignedCatalogInstallAndGatewayDisposableDocker` passed in Ubuntu 24.04 WSL in 140.006 seconds. It exercised the throwaway-signed catalog import and authenticated install plan, readiness through transient startup states, app-ticket exchange, real gateway access, and creator-signed backup/restore across all six managed volumes. The disposable restore recovered the removed consume-volume marker. Its own containers, network, and volumes were cleaned up. A separate older stopped Paperless probe (project `homeos-paperless-probe-35ab2ef6dd`) was detected during preflight and left untouched. This is a source/runtime check on WSL Docker; it does not establish native Ubuntu, target-resource, ingress, production catalog trust, real-household corpus, or power-loss qualification.
