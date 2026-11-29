# HomeOS expired metadata retention preview and apply

**Status:** Approved under the user's standing authorization to complete all non-UI HomeOS work and choose technical implementation details.

## Goal

Let an authenticated HomeOS administrator inspect and explicitly apply the existing expiration rules for three HomeOS-owned SQLite classes. The first slice makes existing delayed pruning available on demand; it does not add arbitrary deletion or change retention periods.

## Current behavior and scope

- Notifications expire 90 days after `created_at`; insertion currently performs the pruning.
- Resource samples expire seven days after `observed_at`; recording and the sampler perform the pruning, with a 100,000-row ceiling.
- Worker jobs expire 30 days after `updated_at`, but only in `succeeded`, `failed`, or `cancelled` states; job creation currently performs the pruning.
- Audit events, Minecraft client jobs and pack uploads/reports/selections, app records, backup/update transactions, identities, grants, device keys/nonces, secrets, app volumes, Atlas caches/evidence, local worker files, Minecraft profiles, external backups and provider-held copies are excluded.

The preview/apply API operates only on rows already past these fixed expiration thresholds. No user-supplied SQL, table names, time cutoffs, retention changes, background deletion, or application/provider deletion is supported. Active/queued/leased/reconciliation-required worker jobs cannot be selected.

## API and authorization

Add two authenticated HomeOS endpoints:

- `POST /api/v1/data-retention/previews` accepts a non-empty, duplicate-free list chosen from `notifications`, `resource-samples`, and `terminal-worker-jobs`.
- `POST /api/v1/data-retention/previews/{previewID}/apply` accepts the exact confirmation phrase returned by the preview and applies that one preview.

Both endpoints require the global `Admin` authorization, a valid device proof, CSRF protection, and an idempotency key. Preview creation is audited before its result is returned. Apply binds the preview to its creating subject and device. Responses contain only fixed class IDs, counts, cutoff time, expiry, status, and confirmation phrase; they never return deleted row contents, job input/results, notification text, or raw database errors.

## Preview state and apply transaction

Schema 33 adds a `data_retention_previews` table containing a random 32-hex preview ID, subject, device ID, create request key, canonical selection, policy revision (`expired-metadata-v1`), one fixed UTC cutoff per selected class, expected counts, creation/expiry timestamps, one-use consumed/applied timestamps, an optional apply request key, and the bounded fixed-class apply result. Unique per-subject request keys make retries idempotent: repeating a key with the same body returns the original result; using it with a different body conflicts. A preview expires after ten minutes. At most 128 previews are retained per subject; creation removes that subject's previews after a 24-hour replay grace period. Inputs are validated against a compile-time enum; SQL is selected only by fixed code branches.

Creation computes counts and writes the preview plus its audit event in one SQLite transaction. The returned phrase is `DELETE EXPIRED DATA <previewID>`.

Apply validates the exact phrase, same subject/device, Admin authorization, idempotency key, policy revision, unused state, and expiry. In one transaction it re-counts each selected class at the stored cutoff. If counts differ, it deletes nothing, consumes the stale preview, stores a fixed stale result, and requires a new preview. If counts match, it deletes only the exact eligible rows, marks the preview used, stores the fixed apply result, and records an audit event with fixed class/count metadata in the same transaction. Any SQL or audit failure rolls back all deletions and leaves the preview unconsumed. Replays with the same key and request return the stored result without deleting twice; a different request conflicts.

The confirmation is intentionally an explicit user action. This feature does not run at service startup or on a schedule.

## Failure behavior and audit

Malformed selections/IDs/phrases receive bounded client errors. Missing, expired, consumed, cross-device, or stale previews fail closed. Database and audit errors return generic service errors without SQL details. A deletion never commits without its audit record. Audit history itself is immutable through this feature.

## Verification

Tests cover schema-32 preservation, fixed expiration boundaries, invalid/duplicate selections, read-only previews, no preview leakage, owner/device separation, expiry, wrong confirmation, stale-count refusal, deletion of only expired selected rows, preservation of fresh rows and all excluded tables, terminal-only worker job deletion, audit atomicity, injected delete/audit failures, double-apply/concurrent apply, and idempotent replay. API tests verify role/device/CSRF/idempotency gates, response redaction, exact confirmation and OpenAPI alignment. Full Go tests, vet, OpenAPI parsing, and package verification are required before release.

## Future work deliberately excluded

User-directed early deletion, account-erasure workflows, derived-data and replica discovery, app-volume/provider deletion, retention-policy editing, and portable deletion receipts need separate designs. This slice must not imply that deleting these three expired metadata classes fulfills a household-wide erasure request.
