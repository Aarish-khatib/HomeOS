# Audiobookshelf starter catalog candidate design

**Status:** Source-candidate design; not signed or accepted into the production catalog.

## Goal

Add the upstream Audiobookshelf server as an optional HomeOS catalog candidate for household audiobook and locally stored podcast libraries, using HomeOS's existing signed catalog, Compose runtime, per-app gateway, data declarations, backups, and removal rules.

## Chosen approach

Three approaches were considered: install Audiobookshelf directly on the Ubuntu host; expose the whole media share to a Compose app; or use a narrowly scoped read-only HomeOS shared-volume mount. The third fits the current platform boundary and remains independently removable. The manifest mounts the existing `syncthing-files` `media` export at one read-only library path, and gives Audiobookshelf separate managed `/config` and `/metadata` volumes. Its web service stays private behind the authenticated HomeOS app gateway, with no host port, LAN grant, or internet grant.

The first candidate supports files already present in the shared media tree. Podcast URL downloads, online metadata lookups, and other public-network access stay unavailable until the reviewed app-egress enforcement is implemented and qualified. The app can still manage local audiobooks and podcast files. This constraint is explicit so the manifest does not grant unrestricted internet as a shortcut.

## Runtime contract

- Pin `ghcr.io/advplyr/audiobookshelf:2.37.2` to the verified multi-platform image-index digest `sha256:b897c33f05972fb1bf484f7487bc878fa91ec8691335c1db6e2929c3a7658efa`; qualify Linux amd64 and arm64 descriptors.
- Run the server as UID/GID `1000:1000`, with all capabilities dropped, `no-new-privileges`, a read-only root, and no host networking or host paths. A fixed root setup service may change ownership only on the two app-owned volumes before the unprivileged server starts.
- Store SQLite configuration/database at `/config`, app metadata/covers/logs/cache at `/metadata`, and mount only the signed `syncthing-files` `media` export read-only. Do not expose Syncthing's device config or another app's state.
- Keep port 80 on the isolated app network and route browser traffic only through the existing HomeOS gateway after normal device/app authorization. Preserve Audiobookshelf's own user setup and user permissions.
- Use the upstream `GET /ping` response as a bounded install-readiness check with `wget`, which the upstream image includes. It is an install gate, not a claim that repeated health probes recover a crashed process.
- Set conservative initial resource budgets and measure a synthetic library scan before treating them as target-laptop limits. Keep manual updates and `keep-data` removal.
- Declare configuration/account state and metadata/cache/backup state as sensitive managed-volume data. Do not add a HomeOS recipe/library API, data migration adapter, custom interface, or media import path in this slice.

## Security and compatibility notes

The current upstream stable release is v2.37.2. Upstream's Docker guide documents `/config`, `/metadata`, optional media mounts, port 80, and running under an explicitly selected numeric user. The pinned v2.37.2 release is newer than the published fixes for the reviewed path traversal, image-resize exhaustion, refresh-token, collection-authorization, and stored-XSS advisories; candidate qualification must still review the pinned release and keep it behind the private gateway. The upstream project is GPL-3.0. HomeOS packages image references and metadata only and does not bundle or modify its source.

Read-only exposure of the whole existing `Sync` export is limited to the shared household file area but is broader than audiobook-only access. This candidate must disclose that scope, and operators should configure Audiobookshelf libraries only for intended media directories. A narrower dedicated audio export is a separate source-manifest change and is not silently introduced here.

## Acceptance evidence

- Manifest/schema and Compose tests enforce the exact image, services, mounts, dependency, no-egress network, health route, privilege limits, resources, and data declarations.
- A disposable signed HomeOS catalog install reaches readiness, serves `/ping` through the authenticated gateway, and cannot modify the shared library mount. Device revocation blocks gateway access.
- A real Docker probe confirms rootless startup with read-only root, only the two declared writable volumes, correct shared-volume labels, and no published host ports. Test-owned containers, project network, and volumes are removed after proof.
- Candidate bundle verification includes the package, but accepted production trust/key state is unchanged.
- Native Ubuntu, production catalog signing/import, family account setup, actual audiobook/podcast clients, online podcast fetching, real library scan performance, target hardware, and browser ingress remain release gates.

## Qualification update (2026-11-21)

The strict manifest mutation tests and Compose contract tests pass. The 12-package starter candidate bundle verifies with a disposable signing key; the accepted production snapshot and trust key are unchanged. `TestAudiobookshelfSignedCatalogInstallAndGatewayDisposableDocker` passes in Ubuntu 24.04 WSL: HomeOS imports a throwaway-signed dependency closure, installs both Syncthing Files and Audiobookshelf through its real install-plan executor, observes health, reads a marker from the source `Sync` export while rejecting writes, serves `/ping` through the authenticated gateway, denies the same device after revocation, and preserves `/config` and `/metadata` volumes on removal. The test also checks service identity, read-only roots, capabilities, no published app ports, and records one idle resource sample (0.04% CPU, 89.09 MiB RSS). It removes all test-owned containers, volumes, and networks. The full serial Go suite and repository vet also pass in Ubuntu 24.04 WSL. These results are WSL disposable-environment evidence, not native Ubuntu, household-data, target-device, or power-loss qualification.

## Upstream evidence

- Docker installation, path layout, ports, user configuration, and healthcheck note: <https://audiobookshelf.org/docs/documentation/install/docker/>.
- v2.37.2 release notes: <https://github.com/advplyr/audiobookshelf/releases/tag/v2.37.2>.
- API `/ping`: <https://api.audiobookshelf.org/#ping-the-server>.
- Security advisories: <https://github.com/advplyr/audiobookshelf/security/advisories>.
- Source license: <https://github.com/advplyr/audiobookshelf/blob/master/LICENSE>.
