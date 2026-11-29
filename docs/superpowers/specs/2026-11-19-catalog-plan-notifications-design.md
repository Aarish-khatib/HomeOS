# Catalog install plan notifications design

## Goal

Notify the account that requested a catalog install when its durable multi-app plan fails, rolls back, or needs operator reconciliation.

## Behavior

- Add one fixed `catalog-install-plan-attention` notification event, keyed by the requested plan's opaque 32-character ID.
- Create it when a plan transitions to `failed`, `rolled-back`, or `needs-reconciliation`, including restart recovery from interrupted staging/starting operations.
- Do not notify on queueing, normal progress, success, cancellation, or the start of a rollback. If a plan later reaches another attention state, the existing owner/type/source uniqueness rule keeps one inbox event.
- Derive the account from `catalog_install_plans.requested_by`; never accept a recipient from a caller or worker.
- Commit the event in the same SQLite transaction as the plan state change. A notification write failure must roll back the state change and retain existing app claims.
- Expose only the fixed event type, opaque plan ID, and timestamps. Do not copy package names, errors, manifests, app IDs, source URLs, or plan contents.
- Extend schema 31 to 32 while preserving notification rows/read timestamps. Keep the current owner scope, 90-day retention, 500-row cap, pagination, and read behavior.

## Verification

- Store tests cover failed/rolled-back/reconciliation outcomes, one-event idempotence across repeated attention states, silent success/cancellation, restart recovery, account scope, migration preservation, and rollback when insertion fails.
- Existing API notification tests continue proving that only fixed metadata is returned and account ownership is enforced.
- Run focused and full Go tests, `go vet`, OpenAPI YAML parsing, matched package builds, package/unit/doc verification, and an amd64 WSL upgrade with services disabled.

## Privacy review

The producer uses the existing owner persisted on the plan row. Event creation receives no user-supplied text and occurs only inside the transaction that records an actionable terminal or uncertain result. The plan ID is an opaque random identifier already returned to its owner by the authenticated catalog plan API.
