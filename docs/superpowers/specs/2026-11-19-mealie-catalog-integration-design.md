# Mealie household recipe catalog integration design

## Goal

Add Mealie as a digest-pinned HomeOS starter app candidate for household recipes, meal planning, and shopping lists, and qualify its signed-catalog install and gateway API path without building HomeOS UI/UX.

## Upstream review

Mealie v3.31.0 is the current upstream release on 2026-11-19. It includes security fixes for cross-household data access, private recipe exposure, password-reset links, and oversized uploads. The exact release license is GNU AGPL v3 or later. The OCI index `ghcr.io/mealie-recipes/mealie:v3.31.0` is pinned as `sha256:97e21ac96e9a8d1ee15aaf558ba3f14998936b9d6f334e40ebb4c6c2127dc12f` and lists Linux amd64 and arm64 images.

The upstream image includes `/app/healthcheck.sh`, exposes TCP 9000, stores app data under `/app/data`, and creates an `abc` identity with UID/GID 911. Its normal entrypoint runs as root, modifies `/etc` user/group state, recursively changes `/app` ownership, and then drops privileges. Those rootfs modifications are incompatible with HomeOS's read-only container root. A fresh Docker named volume mounted at `/app/data` is root-owned, so a direct UID 911 start cannot initialize Mealie's directories.

## Design

- Package the unchanged upstream v3.31.0 image and one managed `/app/data` volume on HomeOS app and internet networks. Internet access is required for recipe imports and images; no HomeOS host paths, shared databases, Docker socket, callback routes, or extra app secrets are added.
- Add a narrow `startupUser` manifest field for the single fixed root setup mode. The manifest must declare runtime user `911:911`, startup user `0:0`, a bash entrypoint, exactly `CHOWN`, `SETGID`, and `SETUID`, at least one writable managed volume, and a wrapper that changes ownership only on each declared writable volume before calling `setpriv` to clear inherited/permitted capabilities, clear groups, and switch to UID/GID 911. The validator rejects other startup identities, users, capabilities, storage targets, and privilege-drop commands. Compose uses root only for this bounded setup phase.
- For Mealie, source the image's existing `/opt/mealie/bin/activate`, chown only `/app/data`, then exec `setpriv --reuid=911 --regid=911 --clear-groups --inh-caps=-all --ambient-caps=-all -- mealie`. The actual Mealie Python process must run as UID/GID 911 with `CapEff=0` and `CapPrm=0`; read-only root, no-new-privileges, and the fixed HomeOS `/tmp` policy stay enabled.
- Retain the upstream health script and run it through the same `setpriv` identity/capability drop.
- Keep the web port on the private app network and HomeOS gateway only. Do not add `HTTP_ALLOW_LIST`, broad reverse-proxy authentication, OIDC secrets, or AI-provider credentials. Upstream's own accounts and household security remain active.
- Add Mealie as an independent package to the opt-in disposable signed-catalog API test. Verify health, UID/GID, zero effective capabilities, read-only root, writable managed volume ownership, no host port, the upstream `/api/app/about` response through the authenticated gateway, access denial after device revocation, and cleanup.
- Keep manual updates and keep-data removal semantics. Record the AGPL license. Do not claim native HomeOS meal planning or recipe APIs.

## Security and data boundaries

The entrypoint is a constant signed-manifest argument vector; it does not interpolate user-controlled shell input. Its only ownership operation targets `/app/data`, the app's dedicated managed volume. Mealie's public-internet recipe-fetch policy remains at upstream defaults; no private-address allowlist is configured. Imported recipes, household memberships, passwords, and recipe media stay in Mealie's volume and are subject to Mealie's own account model and the HomeOS stopped-app backup system.

## Acceptance evidence

- Current release, AGPL-3.0-or-later license, OCI digest, and amd64/arm64 manifests are checked against upstream.
- Manifest and Compose tests assert fixed image, startupUser rules, privilege-drop contract, capabilities, health command, data path, network, port, and resource declarations; negative tests reject malformed root-startup contracts.
- Disposable real-Docker qualification installs Mealie via the authenticated HomeOS plan API, finds the actual Mealie Python process (not the Docker init process), verifies UID/GID 911 and zero permitted/effective capabilities, checks health and writable volume ownership, verifies gateway auth/revocation, and confirms cleanup.
- Full Go tests and vet pass, and a throwaway-key starter bundle verifies. Native Ubuntu, account/recipe migration, backup/restore with real data, real recipe egress, browser ingress, and target hardware remain release gates.
