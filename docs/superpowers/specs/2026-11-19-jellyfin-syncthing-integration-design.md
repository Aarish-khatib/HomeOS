# Jellyfin read-only Syncthing media integration

**Status:** Approved for implementation under the user's standing authorization for HomeOS non-UI/UX work.

## Goal

Add an unsigned HomeOS catalog candidate for Jellyfin that reads media synchronized by the existing `syncthing-files` app through the signed, read-only managed-volume export contract.

## Upstream research

- Jellyfin's official server repository is GPL-2.0 licensed and published at `https://github.com/jellyfin/jellyfin`.
- The official container image is `jellyfin/jellyfin`; the official installation guide documents `/config`, `/cache`, and read-only media mounts. The official image sets `JELLYFIN_DATA_DIR=/config` and `JELLYFIN_CACHE_DIR=/cache`, and its health endpoint is `/health` on port 8096.
- Docker Hub's `12.4` tag metadata reports the multi-architecture image index digest `sha256:fea863d0cd9ec445985d9c75fc6ed64e38a1d2766cf0c250a33d553f4fc1b771`, with Linux amd64 and arm64 images. The manifest pins the index digest, not a mutable tag.
- Primary references: [Jellyfin source and license](https://github.com/jellyfin/jellyfin), [official container guide](https://jellyfin.org/docs/general/installation/container/), [official configuration directories](https://jellyfin.org/docs/general/administration/configuration/), [official packaging Dockerfile](https://github.com/jellyfin/jellyfin-packaging/blob/master/docker/Dockerfile), and [official Docker Hub tags](https://hub.docker.com/r/jellyfin/jellyfin/tags?name=12.4).

## Design

1. Extend `syncthing-files` with one publisher-signed export named `media`, backed by its existing `data` managed volume at subpath `Sync`. Keep the existing folder setup and File Browser behavior unchanged.
2. Add a separate `jellyfin` app manifest depending on the exact `syncthing-files` app. Jellyfin gets a persistent `/config` managed volume and one `/data/media` `sharedStorage` mount referencing the `media` export. HomeOS generates the source volume as external and read-only; Jellyfin cannot write, delete, or alter synchronized media.
3. Pin the official 12.4 multi-architecture image-index digest. Publish only TCP 8096 on the HomeOS loopback address as the app's web port. Use the app network plus internet egress for the server's optional metadata providers; never use host networking, direct host paths, Docker socket access, elevated capabilities, or device mappings.
4. Give Jellyfin separate managed `/config` and `/cache` volumes, matching the official image's data/cache layout. Leave hardware transcoding unsupported because HomeOS has no safe GPU-device grant in this app contract; software transcoding remains governed by declared CPU/memory limits.
5. Add Jellyfin to the starter bundle builder and publisher documentation, but keep the bundle unsigned and unimported. The only release signing key remains the existing operator-controlled key; no private key or trust change is introduced.

## Safety and failure behavior

- Catalog verification must find `syncthing-files` in the signed dependency closure and confirm the named export exactly matches `data` plus `Sync` before any install plan is stored or executed.
- Compose mounts the media source read-only and external. Consumer backup, restore and removal include only Jellyfin's own `/config` volume.
- If the managed source volume or exported subpath is missing, Compose installation fails closed. HomeOS refuses to remove or update the source in a way that invalidates Jellyfin while the consumer is installed.
- Jellyfin has no host path, privileged flag, added Linux capabilities, direct device mapping, public port, or write access to the source files.
- This remains an unsigned candidate requiring native Ubuntu, actual two-app signed install, target resource, gateway/browser, playback and media-format qualification.

## Acceptance

- Both manifests parse under the strict v1 schema; the source export is valid and the consumer's exact dependency closure verifies.
- Tests assert the Jellyfin media mount is read-only/external, the persistent `/config` volume is consumer-owned, and no host path or device access is generated.
- The disposable signing workflow builds and verifies a temporary six-app candidate bundle with a throwaway key; the key and bundle are removed and no production trust is changed.
- Full Go tests, vet, OpenAPI parsing, both `.deb` architectures, and WSL package upgrade checks pass before release evidence is recorded.
