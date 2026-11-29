# Public manifest environment settings

## Status

Approved by the user's standing authorization to complete all non-UI/UX HomeOS work and choose technical implementation details. This design adds a bounded app-configuration capability without adding arbitrary Compose input or changing how secrets are delivered.

## Problem

HomeOS manifests can declare a fixed command, container user, ports, storage, networks, health checks, and file-backed secrets, but they cannot pass ordinary application configuration. Many upstream services require non-secret settings such as locale, feature flags, or listener options. Without a typed field, a package must either omit that configuration or bypass HomeOS's constrained manifest model.

## Decision

Add an optional `environment` array to each service in manifest schema v1. Each entry has a `name` and `value`. HomeOS translates these entries into the Compose service's `environment` mapping. The field is for public, non-secret configuration only; it is included in the signed manifest and API package bytes. Credentials continue to use the existing root-managed, file-backed secret mechanism.

Approaches considered:

1. **Static public values in the signed manifest (selected):** small, inspectable, deterministic, and usable offline. Values are public because the package and its signatures are readable; never place secrets there.
2. **Arbitrary Compose fragments:** rejected because they bypass HomeOS validation and can add mounts, host networking, capabilities, or other privileged behavior.
3. **General environment secret injection:** deferred because it changes secret lifecycle, runtime rendering, Docker inspection exposure, and service restart semantics; the existing file-backed secret design remains the only secret path.

## Contract and validation

- `environment` is optional. Existing schema-v1 manifests that omit it keep their current interpretation.
- An entry is `{ "name": "UPPER_SNAKE_CASE", "value": "..." }`; names match `[A-Za-z_][A-Za-z0-9_]{0,127}` and are unique within a service.
- At most 64 entries are allowed per service. Each value is valid UTF-8, at most 4096 bytes, and contains no NUL, CR, LF, or other control character.
- Values are public data and are covered by the manifest digest and package signature. Documentation must say never to put passwords, tokens, API keys, private keys, or other credentials in this field.
- Before writing the Compose project, double every `$` in values so Compose does not interpolate `${NAME}` or `$NAME` against the host environment. The container receives the original literal value.
- The generated Compose service uses a mapping keyed by the validated variable name. No environment values are added to API responses, audit events, logs, or health/status output by this change.
- The field does not grant host access, create ports, change networks, alter storage, or modify the existing secret mount behavior.

## Files and behavior

- `homeos/internal/manifest/manifest.go`: typed value, name/duplicate/value validation, and Compose interpolation escaping helper.
- `homeos/internal/manifest/schema-v1.json`: optional bounded array schema.
- `homeos/internal/manifest/manifest_test.go`: valid settings, duplicate/invalid names, bounds, control characters, UTF-8 and literal-dollar cases.
- `homeos/internal/runtime/compose/project.go`: deterministic conversion to Compose `environment` mapping.
- `homeos/internal/runtime/compose/project_test.go`: generated Compose contract and non-interpolation behavior.
- `homeos/docs/CATALOG.md`, `homeos/docs/SECURITY.md`, and `homeos/docs/OPERATIONS.md`: public-setting versus secret boundary and publisher guidance.

## Compatibility and failure behavior

The optional field does not alter existing manifests or database rows. A package that uses the new field requires a HomeOS build containing this reader; older strict readers reject the unknown field before staging or runtime calls. Invalid entries fail manifest parsing, so no Docker operation occurs. Existing secret mounts remain unchanged.

## Verification

Run focused manifest and Compose tests, the full Go suite, `go vet`, OpenAPI/schema checks, and a disposable Linux `docker compose config --format json` check. The latter must prove literal `$HOME` and `${HOST_VALUE}` reach the generated Compose config unchanged and no host variable is substituted. Do not use production catalog signing keys or alter a live catalog snapshot for this feature.

## Explicit limits

This change does not add secret environment injection, templates, variable substitution, raw Compose, host paths, or runtime configuration editing. Public manifest values remain visible to anyone who can read the signed package.
