# Syncthing starter app integration design

## Status

Proceeding under the user's standing authorization to complete non-UI/UX HomeOS work and choose implementation details. No signed release index is claimed until the trusted `homeos-default` release key is available to its operator.

## Goal

Add Syncthing as an optional, digest-pinned HomeOS starter app for encrypted, device-to-device file synchronization, using only HomeOS-managed storage, loopback-only GUI access, explicit LAN sync ports, and the existing container isolation defaults.

## Current constraints and evidence

- HomeOS Compose services are read-only, initialized, resource-limited, run with `no-new-privileges`, and drop all Linux capabilities by default. Apps receive only named HomeOS-managed volumes and explicitly granted networks/ports.
- The manifest currently has no capability field and only permits app data mounts under a fixed container-path allowlist; `/var/syncthing` is not yet allowed.
- Official Syncthing image `syncthing/syncthing:2.1.7` is multi-architecture and is pinned by OCI index digest `sha256:2b71da7c0d0a91a6ae5285ad079226fecc0a365d08b27720e1f7037b018f7546`.
- The upstream container entrypoint defaults to PUID/PGID 1000 and `/var/syncthing`, changes the volume ownership and drops to that account. A disposable HomeOS-like container with all capabilities dropped failed at `chown` and `setgroups`; setting the runtime user to `1000:1000` also failed because a fresh Docker volume is root-owned. Adding only `CHOWN`, `SETGID`, and `SETUID` allowed startup, left the service running as UID/GID 1000, made the volume writable to that account, and returned `{"status":"OK"}` from the upstream health endpoint. These checks used `--network none`, read-only root, no-new-privileges, and bounded resources.
- A disposable Compose stop/restart exposed that upstream `tini` cannot forward its stop signal to the UID/GID 1000 Syncthing process when `CAP_KILL` is absent. The process restarts cleanly but exits with `Operation not permitted`. Granting only `KILL` to the Syncthing container is the narrow fix: it permits signaling processes within that container's PID namespace and does not grant host process access. Requalify graceful stop and restart with this capability.
- Syncthing bridge networking does not provide its normal LAN broadcast/multicast discovery. The initial integration will use the Docker bridge and explicit TCP/UDP 22000 LAN mappings; peers can be configured with `tcp://<HomeOS-LAN-IP>:22000`. Discovery/relay behavior needs internet access. Host networking is not allowed.
- Synchronization propagates remote deletions and modifications. It is not a backup product; use independent backup tooling. The starter manifest will not claim backup protection.

## Selected design

Add an optional `capabilities` list to each service manifest, but validate it against the exact fixed allowlist `CHOWN`, `KILL`, `SETGID`, and `SETUID`, reject duplicates, and limit the list to four entries. Render validated values as Compose `cap_add`; keep `cap_drop: [ALL]` and `no-new-privileges:true` on every service. Existing manifests without the field receive no added capabilities. Syncthing requests the three startup capabilities used by its upstream entrypoint plus `KILL` for graceful signal forwarding after the child drops to UID/GID 1000. No arbitrary Compose fragments or other Linux capabilities are introduced.

Add `/var/syncthing` to the storage path allowlist. The starter manifest pins the official `2.1.7` multi-architecture image digest; declares one persistent `data` volume at `/var/syncthing`; requests 512 MiB memory and one CPU core; exposes GUI TCP 8384 only on loopback as a web port; exposes TCP and UDP 22000 only on the explicitly configured private LAN address; and grants only `lan` and `internet` networks. An exec-form health check calls the image's existing `curl` against `/rest/noauth/health`. Keep upstream defaults for UID/GID 1000 and GUI binding inside the container; HomeOS port binding protects the host GUI port.

Update the starter-catalog builder and catalog README to package Syncthing. Do not add local-discovery UDP 21027 because container bridge broadcast/multicast is not supported by this deployment. Document manual peer addresses, the internet dependency for discovery/relays, the loopback-only GUI, managed-volume data boundary, sync-versus-backup limitation, initial image-download requirement, and manual update flow.

## Alternatives considered

1. **Narrow manifest capability allowlist (selected):** small change to the existing validated manifest/Compose boundary; grants only the four startup/signal capabilities Syncthing needs and preserves `cap_drop: ALL` for every undeclared capability.
2. **Host-helper volume initializer:** add a new privileged typed operation or privileged init container to chown the volume, then run Syncthing as UID 1000. This adds a new host operation/service lifecycle and a broader correctness surface for one catalog app.
3. **Run Syncthing as a fixed non-root UID with current runtime:** rejected by a disposable test because Docker's fresh named volume is root-owned and the service cannot create `/var/syncthing/config`.

## Safety and limits

- No host paths, host network, Docker socket, privileged mode, or unrestricted capability field.
- Capability grant is signed catalog metadata, constrained by the HomeOS parser and runtime builder; it is not inferred from image content.
- Sync ingress is explicitly published on the configured LAN IP. Operators choose and review the host port; the GUI remains loopback-only.
- Syncthing-managed files are isolated to its named volume. Existing host folders are not imported or mounted by HomeOS.
- A trusted signed starter bundle can only be published by a release operator holding the external `homeos-default` private key. Development signing keys must never replace the production trust root.

## Acceptance criteria

1. Manifest parsing accepts only unique members of the four-capability allowlist and accepts `/var/syncthing`; all other capabilities and unsafe storage paths fail closed.
2. Compose always retains `cap_drop: [ALL]` and `no-new-privileges:true`, adding only a service's validated capabilities. LAN mappings bind to the explicitly configured private LAN address, while GUI mappings bind to loopback.
3. The Syncthing manifest passes validation and Compose generation, including its digest-pinned image, health check, data volume, networks, and TCP/UDP port rules.
4. A disposable runtime using the exact pinned image starts with only the declared capabilities, read-only root, no-new-privileges, bounded resources, and no host network; the process drops to UID/GID 1000, the health endpoint reports ready, and Compose stop completes without a signal-forwarding error.
5. The catalog builder includes Syncthing and the README accurately states limitations. A production signed bundle is published only with the trusted release key.
6. Full Go tests and vet pass; OpenAPI/catalog/package formats remain valid.

## Upstream references

- [Syncthing official Dockerfile](https://github.com/syncthing/syncthing/blob/main/Dockerfile)
- [Syncthing official Docker README](https://github.com/syncthing/syncthing/blob/main/README-Docker.md)
- [Syncthing official Docker entrypoint](https://github.com/syncthing/syncthing/blob/main/script/docker-entrypoint.sh)
- [Syncthing versioning documentation](https://docs.syncthing.net/users/versioning.html)
