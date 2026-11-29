# Authenticated App Backup API Implementation Plan

**Goal:** Add Manage-authorized app backup inventory and asynchronous backup creation using the existing signed/encrypted backup engine and fixed root-helper operations.

**Architecture:** The API queues a `backup` lifecycle job. Existing per-app job serialization prevents concurrent lifecycle changes. The root helper validates the exact installed manifest and stopped runtime, then writes only to the fixed protected backup mount using root-managed keys. The API stores a small metadata record and exposes ordinary job polling. No filesystem path or private age identity crosses the API boundary.

**Scope boundary:** Restore and deletion remain operator-only because restore requires an offline age identity and deletion/retention has separate data-loss controls.

## Task 1: Persist backup inventory

- Add schema migration/table for opaque backup ID, originating job ID, app ID, manifest digest, created time, and signing key ID.
- Add transactional methods to record and list records by app ID with bounded page size and deterministic ordering.
- Add tests for uniqueness, app/digest binding, malformed IDs, ordering, page caps, migration and transaction rollback.

## Task 2: Add a narrowly typed host-helper operation

- Add `CreateAppBackup` request/operation with exact installed manifest and no path/config inputs; also add a typed read of the durable request journal for explicit reconciliation.
- Validate only the operation-specific fields; ensure all backup ID, confirmation, and Minecraft fields are rejected where irrelevant.
- Implement a root manager that loads only existing root-managed backup configuration, checks the configured root-owned mounted backup storage and protected recipient/signing/trust files, and acquires a nonblocking lock shared with scheduled backups and all mutating app runtime helper operations.
- Allow this helper-only manager path to run while HomeOS services are active, while retaining all app-stopped, live Compose, manifest digest, managed-volume and no-running-attachment checks. Keep the standalone CLI's inactive-service requirement.
- Write a durable root-owned job journal before publication; bind job ID to the exact app/digest/reserved backup name and phase. Retry returns the same verified archive or moves to reconciliation, never emits a duplicate.
- Return only strict bounded `{backupId, signingKeyId}` JSON correlated with the request. Add protocol/server/client, journal crash-window, and lock tests.

## Task 3: Execute and persist backup jobs

- Extend lifecycle job validation/state rules for `backup`; allow only an installed `stopped` app and preserve its stopped state.
- Call only the typed helper operation, validate returned metadata, and atomically persist inventory, job result/success, and completion audit. Request audit and job creation are atomic too.
- On uncertain helper result or database failure after archive publication, retain the archive and use the root journal for explicit reconciliation; never retry with a new backup ID.
- Add tests proving per-app serialization with stop/start/remove and no app state change on success/failure.

## Task 4: Add authenticated API routes and contract

- Add Manage-authorized, audited, app-scoped list and create routes; create requires CSRF, signed device proof, and an idempotency key.
- Return job status for creation and bounded metadata for listing. Never expose archive paths, key files, archive contents, or raw helper errors.
- Add OpenAPI request/response schemas and tests for authorization, audit failure, app isolation, idempotent requests, list pagination, and body/field limits.

## Task 5: Package, document and verify

- Update systemd helper write access only for the configured backup mount and lock/journal directory; package docs and setup checklist for mount, recipient, creator key and trust key.
- Document that restore and deletion remain root-only, and that API inventory includes only API-created backups.
- Run focused tests, full Go suite/vet, OpenAPI YAML parsing, unit verification, Linux amd64/arm64 builds, matched package checksums, package installation with services disabled, and mounted-backup-directory tests.
- Record native Ubuntu/Docker, power-loss, and actual external backup-device qualification as open release gates.
