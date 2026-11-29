# Homebox starter-catalog integration

## Goal

Make Homebox available as a HomeOS signed-catalog candidate for household inventory, warranties, and maintenance records, while preserving HomeOS's package trust, secret, network, and storage boundaries.

## Chosen approach

Package the unmodified upstream Homebox rootless OCI image as a single-service app. Pin the multi-platform image index by digest; support amd64 and arm64; persist only `/data` in a HomeOS-managed named volume; disable analytics; attach the service only to HomeOS's isolated internal `app` network; and expose its web port only to the HomeOS app gateway. Keep manual updates and keep data on app removal.

Homebox v0.26+ requires a random API-key pepper of at least 32 bytes. Declare one fixed HomeOS secret name, mount it read-only at `/run/secrets/api-key-pepper`, and use an exec-safe `/bin/sh -ec` wrapper to read it, enforce the minimum length, export the required upstream environment variable, clear the temporary shell variable, and exec `/app/api /data/config.yml`. The secret value must not appear in the signed manifest, generated Compose environment, package, audit output, or logs. Owners set and retain the same value outside this package; the HomeOS app backup/export path does not currently back up secret files.

The Linux container stays non-root at upstream UID/GID 65532, with HomeOS's default dropped capabilities, read-only root filesystem, `no-new-privileges`, memory/CPU/PID limits, private logs, and `/tmp` tmpfs. The fresh Docker named volume must inherit `/data` ownership via image copy-up; verify this against the pinned image before adopting the candidate.

## Boundaries and behavior

- No host port publication, host mount, Docker socket, extra Linux capability, external network, or HomeOS identity-forwarding header.
- Homebox's own account/authentication remains enabled. HomeOS gateway authentication adds a separate perimeter; no OIDC integration is claimed.
- Homebox records, uploaded attachments, database, and generated configuration remain within its declared `/data` app volume. This integration does not create a HomeOS-native inventory schema or UI.
- The package is metadata only; Docker retrieves the upstream image at install time.
- License is AGPL-3.0-only. The package does not modify or bundle upstream source.

## Failure handling

The service must fail Compose startup when the required secret is missing or shorter than 32 bytes. Existing HomeOS secret path checks reject unset, symlinked, or incorrectly permissioned files. The health check gates install completion. A failed health check uses the existing install-plan compensation path. Removing the app preserves its managed data volume by policy.

## Verification

1. Parse and validate the source manifest and assert the exact image digest, architecture, license, resource limits, health check, data volume, gateway-only port, internal-only network, analytics setting, and declared pepper secret.
2. Inspect generated Compose to prove read-only root/default dropped-capability restrictions, no host port binding, exact managed volume, read-only secret mount, and absence of secret bytes or a public pepper environment variable.
3. On disposable Docker, prove the rootless image's fresh named-volume ownership, writable `/data`, health endpoint, and analytics-disabled status.
4. Through the authenticated HomeOS catalog install-plan API with a disposable signer and disposable pepper, prove the package reaches healthy state, has no host-published port, uses read-only secret mount, serves through the app gateway, and denies gateway access after device revocation.
5. Do not import the candidate into accepted production trust state or use/generate the release signing key.

## Deferred gates

Actual Homebox account setup and family workflows, import of household records, backup/restore including secret custody, browser ingress and target-phone access, native Ubuntu deployment, and target-laptop performance/resource qualification remain release work.
