# HomeOS starter catalog design

## Goal

Ship a first useful set of upstream applications through the existing signed offline catalog, so the install-plan/runtime path contains real packages rather than only catalog tooling.

## Scope and package choices

The first source snapshot includes three actively maintained, MIT-licensed projects with official multi-architecture container images and a single persistent data directory: Actual Budget, Memos, and Uptime Kuma. Each manifest pins the OCI image-index digest, declares amd64/arm64 support, declares a bounded resource budget, and uses a unique loopback TCP port. All three receive outbound internet access; Uptime Kuma needs it for user-configured monitoring targets, and Actual/Memos may use optional remote providers. Actual and Memos set a fixed non-root numeric container identity so their startup scripts do not require UID/GID-changing Linux capabilities.

This slice packages signed manifests and indexes only. It does not redistribute OCI layers, integrate app identities with HomeOS, or add app-specific secret/configuration APIs. A first install requires registry access. Existing containers can continue running offline after their images are present. The app web pages are loopback-only until HomeOS provides a reviewed identity-aware LAN gateway.

## Trust and release

The `homeos-default` Ed25519 public key is packaged under `/etc/homeos/catalog-keys/`. The matching private key stays outside the repository and HomeOS host, protected on a release machine. A source bundle is built from the three reviewed manifest files, signs each package and a monotonic generation index, and is imported through the existing verifier. The import process accepts no package source URLs and caches immutable package/index bytes by digest.

New applications must continue to satisfy the current manifest and Compose security policy. No raw Compose input, Docker socket mount, privileged mode, extra Linux capability, arbitrary host path, or embedded credential is accepted. Apps that need those behaviors require a separately designed narrow capability and review.

## Validation and limits

Release acceptance: parse and validate all manifests; build signed packages and a higher-generation index; import the bundle using only the packaged public trust key; confirm exact package versions/digests and architecture declarations; build both HomeOS architectures; inspect the `.deb` trust-key ownership/mode and verify services remain disabled. The package is an integration milestone, not proof of target-host app operation: first-run app behavior, app-specific setup, native Ubuntu resource use, and image startup under HomeOS hardening remain open.

The declared resource values are admission estimates and Docker memory/CPU limits; disk values are planning bounds and do not impose filesystem quotas. The local ports are not reachable from other household devices until a later authenticated gateway is designed.
