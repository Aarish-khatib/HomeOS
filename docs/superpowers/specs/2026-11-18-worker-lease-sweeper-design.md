# Worker lease recovery sweep design

## Status

Implemented and verified in source. Matched `.101` package rebuild and Ubuntu 22.04/24.04 WSL install checks pass; native sleep/reconnect qualification remains open.

## Problem

Word-count and Minecraft client job leases are currently reconciled when a worker polls or an owner reads job status. If both sides remain idle after a worker disappears, an expired job can remain leased and consume capacity until another request arrives.

## Design

- Add `Store.ReconcileExpiredWorkerJobs(ctx, now)` in `internal/store`. It validates its inputs, takes the existing worker-job mutex, starts one SQLite transaction, selects at most 256 distinct worker IDs with expired leases in either worker-job table, applies the existing `expireWorkerJobs` and `expireMinecraftClientJobs` rules for each selected worker, and commits atomically.
- Reuse current transitions exactly: ordinary jobs requeue below the attempt limit and fail at the limit; cancelled or outcome-uncertain Minecraft operations, including restore, remain held in `needs-reconciliation` where existing code requires it. The sweep never starts work or invents a result.
- Start a cancellable coordinator loop from `homeosd` after opening the store. Run one sweep immediately, then every 15 seconds. Log failures and retry on the next interval; service shutdown cancels the loop.
- Keep worker authentication, job APIs, lease lengths, capability checks, and user-visible payloads unchanged.

## Bounds and failure behavior

- Process no more than 256 worker IDs per transaction. Expired rows for later IDs remain eligible on a subsequent tick.
- Database or transaction errors roll back the entire pass and are logged without terminating HomeOS.
- An invalid/zero timestamp is rejected before database mutation.
- The sweep uses the same store mutex as worker and Minecraft client job operations to serialize local transitions.

## Verification

- Store tests prove expired word-count leases requeue, attempts at the limit fail, and invalid time is rejected.
- Store tests prove expired Minecraft restore/cancelled operations retain the existing reconciliation state instead of being replayed.
- Coordinator loop test proves an immediate pass, periodic retries after a reported error, and prompt context cancellation.
- Run focused tests, full Go suite, `go vet`, and build the HomeOS command/package version after the change.

## Self-review

- The sweep calls existing transition helpers, so it does not fork retry or uncertainty semantics.
- The worker limit bounds IDs per pass; expired rows are no longer eligible once handled, allowing later IDs to progress on the next tick.
- No API schema, permissions, credentials, or persistent database schema changes are required.
