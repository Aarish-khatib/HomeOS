# Minecraft client job notifications design

## Goal

Surface failed and uncertain Minecraft desktop operations in the existing account-private notification inbox so owners can notice install, launch, Java, import, backup, restore, and session-control problems without polling job status.

## Behavior

- Insert `minecraft-client-job-failed` when a signed desktop worker reports the fixed terminal `failed` outcome.
- Insert `minecraft-client-job-reconciliation` when a signed worker reports `needs-reconciliation`, or when HomeOS expires a cancellation lease or final-attempt lease and cannot know the local outcome.
- Do not create notifications for success, an acknowledged cancellation, cancellation requests before expiry, queued/leased transitions, or invalid completion requests. If a cancellation request expires without worker cleanup acknowledgement, notify only when the job enters `needs-reconciliation`.
- Use the persisted job owner and job ID as the account scope and opaque source reference. Never include error codes, profile names, instance IDs, worker IDs, paths, logs, or job input in the notification.
- Insert the notification in the same SQLite transaction as the job-state transition. For worker-reported completion, keep the completion audit in that transaction too. If notification insertion fails, roll back the state transition and preserve the lease or cancellation marker for an explicit retry.
- Extend the notification event-type constraint through schema migration 31, preserving all existing rows and read timestamps. Keep existing owner scope, 90-day retention, 500-row cap, cursor, and mark-read behavior.
- Add the two closed event types to OpenAPI and operator/privacy documentation. No push transport, recipient settings, or UI is part of this change.

## Verification

- Store tests cover worker-reported failure, worker-reported uncertainty, cancellation-lease expiry, exhausted final-attempt expiry, no event for success/cancellation, insertion-failure rollback, account scoping, and schema-30 migration preserving older rows.
- Existing API notification tests continue to prove that only the fixed event projection is returned and account ownership is enforced.
- Run full Go tests and vet, parse OpenAPI, build matched packages, and qualify the amd64 package in Ubuntu 24.04 WSL with services disabled.

## Security review

The producer is reachable only after the existing worker signature, one-use request proof, active-worker ownership, live lease, strict result schema, and completion audit checks pass. The notification is created from the loaded job row, not caller-selected owner or source fields. A unique owner/type/source constraint makes insertion idempotent; transaction rollback prevents a completion without its notification.
