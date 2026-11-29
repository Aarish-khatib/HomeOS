# Authenticated App Backup Inventory and Create API

## Goal

Expose the existing signed, encrypted backup engine through HomeOS for an installed app, so an authorized client can list backups created through the API and request a backup without exposing filesystem paths, Docker commands, signing keys, or recipient files.

## Scope

- `GET /api/v1/apps/{appID}/backups` returns bounded backup metadata recorded by HomeOS.
- `POST /api/v1/apps/{appID}/backups` queues an idempotent backup job and returns its existing lifecycle job record.
- The job is serialized with app start/stop/restart/remove operations for that app. Backup creation requires the database state to be `stopped`, live Compose services to be fully stopped, managed volumes to match the signed manifest, and no running container attached to those volumes.
- New backups use the existing schema-4 creator signature and age encryption. The helper loads the existing root-managed schedule config, recipient file, signing key, and trust directory; callers cannot supply or override any of those paths. The configured backup filesystem must already be mounted separately from `/` and root-owned mode `0700`.
- HomeOS persists only an opaque backup directory ID, app ID, exact app digest, creator key ID, creation time, and originating job ID. API responses never contain archive paths or backup contents.

## Security and concurrency

- Both routes require the app-scoped `Manage` permission; create also requires device proof, CSRF, an idempotency key, and a durable success audit before queueing.
- The helper accepts only a signed installed manifest plus typed operation; app ID, backup ID, output path, executable, and recipient path are never caller-selected.
- The root helper revalidates the stored app ID/digest/state, current manifest, fixed backup directory ownership/mount, recipient file, signing key, stopped Compose state, and volume ownership before writing.
- The backup operation shares the lifecycle engine's per-app serialization and a root-owned global `flock` with the scheduled backup coordinator and every mutating app runtime helper call. This prevents the weekly coordinator from stopping HomeOS during a Compose mutation and prevents API operations during scheduled maintenance. Lock contention fails without mutation; the persistent weekly timer retries its next scheduled occurrence.
- The root helper performs backup creation while HomeOS remains active. The existing standalone backup CLI keeps its inactive-service requirement. Only the typed helper implementation may run during HomeOS service activity, and it must still recheck persisted app state, exact manifest digest, fully stopped Compose services, managed-volume ownership/mounts, and absence of running attachments immediately before archiving.
- Listing is limited to backup records created through the API. Existing manual and scheduled archives are not inferred from filenames because encrypted manifests conceal app identity; they remain available through the operator workflow until a separately verified inventory index exists.
- Restore is deliberately excluded from the HTTP API. Encrypted restore requires a private age identity that remains offline; users restore through the existing root-only command after confirming the exact stopped app digest. Do not upload, log, persist, or transmit that identity through the browser API.

## Persistence and job results

- Add an app-backup metadata table keyed by opaque backup ID and unique originating job ID, with app ID, exact manifest digest, creation time, and signing key ID. Enforce unique backup IDs and app/digest binding in SQLite.
- Extend lifecycle operation validation/execution for `backup`; it leaves app state stopped, never runs readiness checks, and records a job result only after the helper returns a strictly validated backup ID.
- The helper output is bounded strict JSON containing only backup ID and signing key ID; the API validates output size, schema, and correlation with the request before persistence.
- Before archive publication, the root helper writes a durable root-only request journal keyed by lifecycle job ID. It binds app ID/digest to a reserved backup ID/name and records phases through publication. A retry may return the same complete publication only after verifying it against the journal; incomplete, conflicting, or corrupt journal/archive pairs are held for explicit reconciliation and never overwritten or deleted.
- The API persists the inventory row, lifecycle job result/success transition, and completion audit in one SQLite transaction. If publication succeeds but this transaction fails, the durable helper journal provides the ID and outcome for explicit reconciliation; unknown outcomes never silently create another archive.

## Failure behavior

- Missing/unmounted backup storage, absent recipient/signing keys, scheduled maintenance lock, running app, unhealthy/mismatched volumes, or insufficient free space fail closed before publication.
- Request audit and idempotent job creation are one SQLite transaction; an audit failure prevents queueing. An uncertain filesystem publication or database commit becomes an explicit reconciliation state; data archives are not deleted automatically.
- API users cannot delete backups, choose arbitrary targets, change retention, or request plaintext backups.

## Acceptance

- Store migrations and tests cover backup metadata app/digest binding, uniqueness, pagination limits, and transactional job completion/failure.
- Host-helper tests prove unknown fields, arbitrary paths, mismatched manifests, running apps, wrong app IDs, missing keys, bad mount ownership, and lock contention cannot create a backup. Scheduler/API and runtime-helper lock contention is tested in both directions.
- API tests prove Manage authorization, CSRF/device proof, exact app scope, idempotency, audit-before-queue, no path leakage, list filtering, and job polling.
- Integration tests use temporary Docker roots and protected signing/recipient fixtures to prove only a stopped app's managed volumes are archived and the app remains stopped. Fault injection covers crashes before/after publication, journal persistence errors, SQLite commit failure after publication, and idempotent retry without duplicate archives.
- Full Go tests/vet, OpenAPI parsing, Linux amd64/arm64 builds, matched package checksums, and package installation pass. Native Ubuntu/Docker qualification and actual mounted-backup-device testing remain release gates.
