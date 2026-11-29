# Actual Budget catalog qualification

## Goal

Close the first HomeOS API install and health-readiness qualification for the existing Actual Budget starter candidate.

## Chosen approach

Keep the existing digest-pinned upstream Actual Server image and resource policy. Add the upstream health-check executable to the signed manifest so HomeOS install plans wait for the service's own readiness check. Extend the opt-in disposable signed-catalog integration test to install Actual Budget as an independent root beside the existing Syncthing+Quantum/Jellyfin and Homebox candidates.

The actual server stores its data only in `/data`, runs as the candidate's fixed UID/GID 1001, and exposes TCP 5006 through the private HomeOS app network and app gateway. The app keeps its existing `app` plus outbound `internet` network membership so any owner-configured bank connections can work; those connections remain optional and the app is not granted host access. The app retains its own setup/authentication. HomeOS gateway access is an additional authorization boundary, not a claim of OIDC integration.

## Failure behavior and boundaries

- Compose reports `healthy` only when the upstream `node src/scripts/health-check.js` passes; failed startup follows HomeOS install-plan compensation.
- No host-published app web port, host mount, Docker socket, extra capability, or integration-managed financial data access is added.
- The test uses a disposable catalog signer and temporary app data; it never changes the accepted catalog, its trust key, or user budget data.
- This verifies container install/readiness and gateway transport. It does not verify bank-provider credentials, financial imports, encryption/sync, budget migration, browser ingress, or target hardware.

## Verification

1. Parse and validate the manifest and assert the pinned image, non-root UID, `/data` managed volume, gateway-only web port, and exact health-check command.
2. On a disposable container from the pinned image, show that the upstream health script succeeds after startup and `/health` returns `200` with `{"status":"UP"}` under the HomeOS read-only-root and non-root settings.
3. Include Actual Budget in the throwaway signed bundle; install it via the authenticated HomeOS catalog install-plan API and wait for Compose health.
4. Inspect that no host port is published, serve `/health` through the HomeOS app gateway, and verify device revocation blocks subsequent requests.
5. Confirm cleanup removes every disposable container, network, volume, catalog cache, and signer artifact.

## Deferred gates

Production catalog signing/import, initial account setup, owner-performed finance workflows, browser ingress, native Ubuntu, resource measurement on the target laptop, data backup/restore rehearsal, and integrations beyond the upstream product remain open.
