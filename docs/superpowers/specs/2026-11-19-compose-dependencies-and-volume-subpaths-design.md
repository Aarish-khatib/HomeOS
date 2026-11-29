# Ordered app startup and volume subpaths

## Status

Proceeding under the user's standing authorization to complete the non-UI/UX HomeOS work and choose safe technical details. This design addresses the verified Syncthing 2.x behavior that no default `Sync` folder is created at first startup.

## Goal

Let signed apps express validated service startup ordering and mount a directory inside a HomeOS-managed volume without exposing sibling directories. Use these primitives to initialize Syncthing's fixed `Sync` folder before the file-manager service starts.

## Current evidence

- Syncthing v2 intentionally no longer creates a default folder. Its supported CLI can add folders through the running service API.
- A disposable instance of the pinned Syncthing 2.1.7 image accepted `syncthing cli config folders add --id homeos-sync --label "Home Files" --path /var/syncthing/Sync`. Its generated API key is readable only by Syncthing UID 1000; the test ran the CLI as that UID.
- Compose volume `subpath` failed when the directory did not yet exist. The ordered startup primitive must create and verify the folder before Compose creates the file-manager container.
- The current app runtime assumes every declared service remains running. The initializer will therefore remain as a small, healthy, unprivileged process after an idempotent setup rather than use a successful-exit job.

## Design

Add two bounded manifest properties:

1. A storage mount may specify one normalized relative `subpath` inside its named volume and may be read-only. Reject absolute paths, empty or dot segments, parent traversal, backslashes, duplicate separators, and unsupported paths. Preserve current behavior when neither property is set.
2. A service may list dependencies by service name with one of `service_started` or `service_healthy`. Require references to declared services, reject self-dependencies, duplicates, unknown conditions, and cycles. Render only Docker Compose's structured `depends_on` form.

Render subpath mounts with Compose's long volume syntax. Keep volumes named and HomeOS-managed; never allow a host path, bind mount, volume driver, or arbitrary Compose fragment. Keep the platform defaults (`read_only`, all capabilities dropped, no-new-privileges, resource bounds) on each service.

For the files workspace, keep Syncthing's config, keys, database, and synced files in its own named volume at `/var/syncthing`. Add a pinned-image setup service using the same volume read-only and only the internal `app` network. It waits for Syncthing's health endpoint, reads the API key inside the container as UID 1000, and uses the supported CLI to ensure the stable `homeos-sync` folder points exactly to `/var/syncthing/Sync`. It must reject an existing folder ID with a different path. After setup, it stays alive with a bounded health marker so HomeOS's existing all-services-ready model remains accurate. It receives no published ports, no internet/LAN network, and no Linux capabilities.

Quantum mounts only the `Sync` subpath at `/srv`, has its own state volume, and depends on the setup service becoming healthy. Its only source is `/srv`. Thus it cannot read Syncthing config, device keys, database, or adjacent volume paths.

## Failure behavior

- Missing or unhealthy Syncthing blocks setup, which blocks Quantum startup.
- Missing API key, failed folder creation, wrong existing path, or API timeout leaves setup unhealthy and causes the HomeOS install readiness check to fail. The existing install cleanup retains managed volumes for retry and diagnosis.
- Existing correct folder configuration is an idempotent success; missing configuration is created. Wrong configuration never gets overwritten.
- Stop, restart, and update preserve persistent data and rerun the idempotent setup before Quantum is considered ready.
- No app or user API receives the Syncthing API key.

## Verification

- Manifest/schema tests reject invalid subpaths, invalid dependencies, self-dependency, cycles, and invalid conditions; valid cases preserve old manifest behavior.
- Compose tests assert named-volume long syntax, exact subpath, read-only mounts, dependency conditions, and retained runtime restrictions.
- Docker Compose config accepts the generated project.
- Disposable pinned-image qualification covers first-run setup, repeated setup, wrong-path refusal, mount confinement, Quantum proxy identity, Syncthing write access, persistence across project recreation, and no outbound network from setup/Quantum.
- Full Go tests, vet, OpenAPI/schema checks and package checks pass before updating release notes. The candidate stays outside the accepted signed catalog until the production trust key and all runtime gates are available.

## Upstream references

- [Syncthing v2.0 release notes: default folder removal](https://github.com/syncthing/syncthing/blob/main/relnotes/v2.0.md)
- [Syncthing Docker image](https://github.com/syncthing/syncthing/blob/main/README-Docker.md)
- [Syncthing CLI and configuration](https://docs.syncthing.net/users/syncthing)
- [Docker Compose service dependencies](https://docs.docker.com/compose/how-tos/startup-order/)
- [Docker Compose volume subpaths](https://docs.docker.com/compose/compose-file/07-volumes/)
