# Kavita ebook and comics server candidate

## Goal

Add Kavita as an optional, unsigned HomeOS catalog candidate for reading household-managed ebooks, comics, and manga. Use its upstream web reader behind HomeOS's existing device-authorized app gateway. Do not change HomeOS screens, publish a host port, or add the candidate to the accepted production catalog.

## Approach

Use the official Docker Hub stable image `jvmilazz0/kavita:0.9.1`, pinned to multi-platform index digest `sha256:31181a32f0dda73cae68721867028a7253d57881b58bea5754cd9e578e75421a`. The pinned OCI image revision is `d77d956b9551227d8be2ee488b08f14aa3a341e5`, whose official GitHub commit is the v0.9.1.4 hotfix. The release post confirms the patch release and says earlier versions were affected by a critical vulnerability. The server listens on container TCP 5000; `/api/health` is its health endpoint, and `/kavita/config` is its required persistent configuration/database path.

An alternative LinuxServer.io image offers stable tags and familiar PUID/PGID handling, but adds its own init/s6 layer and a second image-maintainer contract. A native host install removes the container boundary. The official upstream image is selected because its exact stable image has now passed a disposable HomeOS-like boundary probe with UID/GID 1000, no capabilities, `no-new-privileges`, a read-only root, a private config bind, and read-only media.

## Runtime contract

- Pin the exact image-index digest above for amd64 and arm64; verify both descriptors in the candidate bundle. Do not use a mutable tag in the manifest.
- Provide two services using the exact same image. `storage-init` runs as `0:0`, mounts only Kavita's managed `config` volume at `/kavita/config`, has only `CHOWN`, sets that directory to `1000:1000`, then idles behind an ownership health check. The `kavita` server waits for this helper and runs directly as `1000:1000` with no added capabilities.
- The `kavita` service has only one writable mount (`/kavita/config`) and reads only the signed `syncthing-files` `media` export (`data`/`Sync`) at `/library`, read-only. It has no host paths, Docker socket, secret files, LAN grant, internet grant, or other app data mounts.
- Keep the app on the internal `app` network and expose TCP 5000 only to HomeOS's authenticated per-app gateway. Compose must not publish a host port.
- Do not mount tmpfs over `/tmp`: the official image includes `/tmp/config/appsettings.json`, which its entrypoint reads during startup. HomeOS's generic `/tmp` tmpfs masks that file. The fixed `kavita-preserve-tmp` profile instead mounts only `/tmp/kavita-tmp` as `rw,noexec,nosuid,nodev,size=64m`, sets `TMPDIR=/tmp/kavita-tmp`, and preserves the read-only root and the image-baked file. A paired disposable API check confirmed first-admin SQLite writes fail without that scratch path and succeed with it.
- Use the bounded health check `curl -fsS http://127.0.0.1:5000/api/health`. Pin manual updates and `keep-data` removal. Require a verified stopped-app backup before an operator applies an update because Kavita has documented major-migration data-loss incidents.
- Initial maximum service memory is 1,024 MiB, expected 512 MiB, CPU 1 core, and expected/maximum managed disk 256/8,192 MiB. These are conservative admission ceilings, not target-device measurements. A disposable idle sample measured about 330 MiB RSS under WSL.
- Keep the app offline for this slice. Local browsing works; Kavita+ metadata/scrobbling and online lookups do not. Do not weaken HomeOS's public-only egress policy to make those features work.
- Declare the config/database/account/library-definition and reading-progress state as sensitive managed-volume data. Shared source media is not Kavita-owned or included in its app volume declaration.

## Security and release status

HomeOS packages only the upstream OCI reference and metadata; it does not copy or modify Kavita source. Keep Kavita outside accepted production trust until an operator explicitly reviews and signs/imports a higher-generation catalog. Retain the upstream migration-risk note and require a backup before changing the pinned release. This candidate does not qualify native Ubuntu, real household library scanning, reader clients, browser ingress, or target-hardware load.

## Acceptance

- Strict manifest validation accepts only the fixed Kavita service graph, image digest, helper identity/capability/command, managed and shared mounts, tmpfs profile, health check, port, networks, resource bounds, data declaration, and manual/keep-data policy. Mutation tests reject deviations.
- Compose output does not cover `/tmp`; it mounts only the fixed scratch subdirectory, remains read-only-root, has dropped capabilities and no-new-privileges, exposes the app port without publishing a host port, and mounts media read-only.
- A disposable HomeOS signed-catalog install reaches healthy state, reads a marker from the Syncthing export but cannot write it, reaches `/api/health` through the authorized gateway, is denied after device revocation, and keeps its config volume when the app is removed with `keep-data`.
- A throwaway-signed source bundle contains the candidate and its dependency closure. Production trust keys and accepted catalog state are unchanged, and all test-created containers, networks, volumes, data, keys, and files are removed.
- The disposable signed-install test registers an isolated admin, creates a Comic library, scans a generated one-page CBZ, and verifies the indexed series while retaining the runtime and gateway checks above.
- Full Go tests/vet, catalog bundle validation, package checks, and OpenAPI parsing pass. Native Ubuntu, source media/library behavior, backup/restore with household data, browser ingress, production signing/import, and target-resource qualification remain release gates.

## Upstream evidence

- [Kavita stable releases](https://github.com/Kareadita/Kavita/releases), including v0.9.1.4.
- [The exact image source revision](https://github.com/Kareadita/Kavita/commit/d77d956b9551227d8be2ee488b08f14aa3a341e5), titled “v0.9.1.4 - Hardcover Recommendations + Hotfix”.
- [Official DockerHub installation](https://wiki.kavitareader.com/installation/docker/dockerhub/) and [official image layout guide](https://wiki.kavitareader.com/installation/docker/).
- [Official server settings](https://wiki.kavitareader.com/guides/admin-settings/general/) document Docker's default port 5000.
- [Upstream v0.8 migration/data-loss notice](https://github.com/Kareadita/Kavita/discussions/2851) demonstrates why HomeOS updates require a verified backup and manual review.

## Disposable runtime evidence

In Ubuntu 24.04 WSL Docker, the pinned image starts healthy with UID/GID 1000, a read-only root, all capabilities dropped, `no-new-privileges`, no network, no host port, a writable private config bind, and a read-only media bind. It returns `Ok` from `/api/health`, reads a library marker, denies library/root writes, and reports `CapEff=0` and `NoNewPrivs=1`. A direct first-admin request exposed the need for a writable SQLite temporary directory: `TMPDIR=/tmp/kavita-tmp` with a bounded tmpfs at only that subpath allows first-use writes, while preserving the image-baked `/tmp/config/appsettings.json` and read-only root. The synthetic signed-install test scans a generated one-page CBZ successfully. One scan-time WSL observation was about 370.5 MiB of the 1 GiB cap; it is not a household workload or target-hardware benchmark. No `/run` tmpfs was needed. Full test evidence and cleanup are in `research/kavita-homeos-compatibility-2026-11-21.md`.
