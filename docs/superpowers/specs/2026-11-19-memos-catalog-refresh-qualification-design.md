# Memos catalog refresh and install qualification

## Goal

Refresh the existing Memos candidate to upstream 26.11.1 and qualify health-gated installation through HomeOS's authenticated signed-catalog plan and private app gateway.

## Chosen approach

Pin the official 26.11.1 multi-platform image index by digest and keep the existing fixed non-root UID/GID 10001, managed `/var/opt/memos` volume, gateway-only TCP 5230 web port, outbound Internet network, and existing CPU/memory/disk limits. Add the upstream `/healthz` check as the Compose health gate. Install a disposable Memos app as an independent root in the throwaway signed catalog integration test.

Memos 26.11.1's release notes call out an attachment-index database migration that requires stopping all writers and backing up before upgrade. HomeOS's app update process stops the app and creates the existing signed app-data backup before applying an update. This candidate keeps manual updates and one Memos replica; target-host migration and recovery still require operator qualification before relying on the candidate for irreplaceable data.

## Boundaries

- Do not publish the web port on the host; only the HomeOS app gateway may route it after its normal authorization checks.
- Do not add host mounts, Docker socket access, extra capabilities, or HomeOS data access.
- Keep the upstream authentication enabled. HomeOS gateway access is an additional boundary, not a claim of OIDC integration.
- The instance's default private access mode is retained; no public instance URL is injected.
- The test uses temporary data and a disposable catalog signer; it does not mutate the accepted catalog or user notes.

## Verification

1. Parse the manifest and assert v26.11.1, exact digest, supported architectures, non-root UID, persistent data path, gateway-only port, and generated `/healthz` Compose health check.
2. Verify the pinned image starts as UID/GID 10001 on a read-only root with a fresh persistent volume and returns `Service ready.` from `/healthz`.
3. Install through the authenticated HomeOS plan API using a temporary signed catalog and require `healthy` state.
4. Verify `/healthz` through HomeOS gateway, confirm no host port publication, and check device revocation blocks access.
5. Verify every disposable app resource and temporary catalog artifact is removed.

## Deferred gates

Production catalog signing/import, content migration, family account workflows, backup/restore rehearsal, browser ingress, native Ubuntu, update migration on a target, and target-laptop resource measurement remain open.
