# Signed App Config and Gateway Identity Design

## Goal

Let trusted signed app packages provide bounded public configuration files and let opted-in web apps receive a stable opaque username derived from the authenticated HomeOS app session. This enables upstream apps with reverse-proxy authentication to use HomeOS login while keeping public configuration, secret delivery, app data, and identity authority separate.

## Scope

- Extend signed service manifests with bounded configuration-file declarations and an opt-in `homeOSIdentity` flag.
- Generate configuration files only inside the root-managed app Compose project directory and mount them read-only into the declaring service.
- Strip any client-supplied `X-HomeOS-User` on every app gateway request; when the signed web service opts in, set it to a deterministic opaque alias derived from the verified session subject and app ID.
- Keep the current app grant check on every request. Do not pass raw OIDC subjects, display names, device IDs, or HomeOS roles to the app.
- Add a digest-pinned Quantum plus Syncthing candidate using a validated Docker named-volume subpath so Quantum mounts only Syncthing's `Sync` folder, not its config and keys.

## Out of scope

- Arbitrary host bind mounts, shell hooks, entrypoint overrides, mutable remote configuration, and app-provided executable config.
- Forwarding owner/admin/operator role claims or granting upstream app administrator status from HomeOS roles.
- Changing the app gateway cookie, app access duration, or app authorization policy.
- Letting app config contain credentials. Existing file-backed app secrets remain the credential path.
- Building HomeOS UI/UX or the upstream file manager UI.

## Manifest contract

`service.homeOSIdentity` is an optional boolean, default false. It is valid only on the single service that declares the app's fixed loopback TCP `web` port. The value is signed with the manifest. No configurable header name or identity fields are accepted.

`service.configFiles` is an optional bounded list of `{name, containerPath, content}` records. Names are unique per service and use the existing lowercase service-name character set. Container paths must be absolute, canonical, non-root, and unique across config, storage, and secret targets for that service. The content must be valid UTF-8, contain no NUL or disallowed control characters, remain at most 32 KiB per file, and remain at most 128 KiB for all config files in one app. These files are public signed package content; credential material is rejected by policy/documentation and must use declared secrets.

The Compose writer creates `config/<service>/<name>` beneath the protected app project directory using a durable temporary-file-and-rename write, owner-only project directories, and file mode `0444`. Compose mounts each generated file read-only at its declared in-container path. The Compose bind source is always the generated project-relative path; manifests cannot supply host paths.

## Identity flow

1. The existing app gateway validates the app cookie, app ID, device, current HomeOS `Operate` grant, running app, and origin.
2. Before proxying, it always deletes the inbound `X-HomeOS-User` header.
3. If the signed web service opted in, the gateway hashes the length-delimited app ID and verified OIDC subject with SHA-256, prefixes the lowercase hex digest with `homeos_`, and sets that value as `X-HomeOS-User`.
4. The gateway forwards no HomeOS role or raw identity data. Quantum proxy authentication auto-creates the alias with only the public-configured ordinary file permissions.
5. If the HomeOS app grant is revoked, every subsequent gateway request is denied before upstream forwarding. The app's own cookie cannot bypass the HomeOS gateway because the app has no LAN or external port.

The trust model treats users with local host shell access as server administrators. They can reach a loopback-bound app port directly and can therefore forge a proxy-auth header. Remote browsers can reach the app only through the HomeOS gateway when wildcard ingress is configured. The operations guide must state this explicitly.

## File Browser Quantum + Syncthing integration boundary

- Pin a supported multi-architecture Quantum image and the existing Syncthing image by immutable digests.
- Put Syncthing, a fixed folder-setup service, and Quantum in one HomeOS app. Syncthing keeps its normal config, keys, database and files in the app-scoped `data` volume at `/var/syncthing`; setup reads that volume read-only and uses the supported Syncthing CLI to ensure `homeos-sync` points at `/var/syncthing/Sync`; Quantum mounts only `data:Sync` at `/srv` and its private `state` volume at `/home/filebrowser/data`.
- Add cycle-checked Compose service dependencies and validated managed-volume subpaths so Syncthing health gates setup, setup health gates Quantum, and Quantum cannot mount the sibling config/key directory.
- Configure exactly one Quantum source at `/srv`, the root of the mounted Syncthing `Sync` subpath; place its database and disk-backed cache under the separate `state` mount.
- Disable password auth, signup, public shares, and direct LAN ports. Use the fixed `X-HomeOS-User` proxy-auth header.
- Give each created proxy user only explicit file view/download/modify/create/delete permissions on the one configured source. Do not grant Quantum admin based on HomeOS roles.
- Quantum connects only to its internal app network; its single web port is loopback-bound and marked `web`.
- Syncthing retains its already-qualified private LAN TCP/UDP 22000 peer traffic. The GUI remains loopback-only.

## Failure behavior

- Invalid config declarations or identity opt-in fail manifest parsing and package import before any runtime change.
- Config file publication failure aborts project generation before Compose runs and leaves the prior active Compose/config files intact where atomic rename semantics permit.
- Missing or invalid app sessions never reach the proxy. If the app is identity-enabled, the gateway derives identity only from the verified session; empty or invalid subjects fail closed.
- A non-opted-in app never receives `X-HomeOS-User`, even if the client submits it.
- Config content or an existing generated path that fails no-follow/regular-file checks fails project generation; it is never followed or mounted.
- Existing app-secret stop/replace semantics are unchanged.

## Qualification

- Manifest/schema validation covers bounds, duplicate names, invalid UTF-8/control bytes, destination collisions, invalid paths, and identity opt-in without a web port.
- Compose output proves config sources stay under the private project directory, targets are read-only, app-scoped volume names match across services, and other app IDs receive different volumes.
- Gateway tests prove client-supplied identity headers are removed for every app, opted-in services receive only the deterministic opaque alias, non-opted-in services receive no identity, and revocation blocks before upstream forwarding.
- Docker qualification verifies Quantum proxy login and user permissions, HomeOS gateway-only remote access, shared-volume file synchronization, no Syncthing metadata visibility, persistence, backup/restore, and separate admin/config state.
- Run full Go tests/vet, OpenAPI/schema checks, Compose config validation, and matched package metadata/checksum/doc verification before publishing a package. Do not sign or import a catalog snapshot without the trusted release private key.

## Self-review

- The identity value is pseudonymous, stable for one app/user pair, and contains no raw OIDC subject.
- Role forwarding is deliberately excluded, avoiding stale upstream administrator state after HomeOS grant changes.
- Config bytes are package-signed public content; secret values remain in the existing secret mechanism.
- Host mount sources are derived from protected HomeOS project state and never come from the manifest.
- The file manager app remains non-installable until disposable runtime qualification succeeds.
