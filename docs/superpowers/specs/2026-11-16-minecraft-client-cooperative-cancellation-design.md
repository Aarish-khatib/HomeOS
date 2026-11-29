# Minecraft Client Cooperative Cancellation Design

## Goal

Let an authorized Minecraft administrator request cancellation of a leased profile install or managed-Java provisioning job, and let the paired desktop stop work, clean unpublished staging data, and confirm cancellation through the existing signed worker protocol.

## Contract

- Keep immediate cancellation for queued jobs. For a leased `minecraft.client.install-profile` or `minecraft.client.provision-java` job, persist a cancellation request without invalidating the current lease; return `cancel-requested` until the worker acknowledges it.
- Reject cancellation requests for leased short operations that have no cooperative renewal loop. A successful request means the worker was notified through persisted state, not that the operation already stopped.
- Add a non-null cancellation flag to the Minecraft client job record. Schema migration preserves every existing job and initializes the flag to false.
- Lease renewal remains worker-proof- and lease-token-protected. When cancellation is pending, consume the fresh proof, return the current lease expiry plus `cancelRequested: true`, and do not extend the lease.
- The desktop renewer aborts the active operation when it receives the cancellation flag. It reports the closed result `{status:"cancelled", instanceId}` only after the engine returns from its abort cleanup. The HomeOS store accepts that result only when cancellation was requested and terminally records the job as cancelled.
- If the worker is unreachable or the operation outcome is uncertain, do not record confirmed cancellation. Existing lease-expiry and reconciliation rules continue to apply.
- Owner status includes `cancelRequested`; API and OpenAPI distinguish a completed queued cancellation from an accepted leased cancellation request.
- The existing four-hour operation deadline, one-use request proof, bounded progress, private desktop profile root, and no-arbitrary-command rules remain unchanged.

## Alternatives

1. Keep queued-only cancellation: simple, but cannot stop the long install and Java jobs this feature is meant to control.
2. Revoke the lease immediately: prevents the desktop from completing cleanly and turns a requested stop into an uncertain operation.
3. Persist a cooperative flag returned by lease renewal (chosen): keeps the current worker authoritative until it confirms cleanup, while making lost connectivity and delayed acknowledgement explicit.

## Failure handling

The worker checks the flag on its existing 30-second renewal cadence. It aborts network downloads and engine work, waits for the adapter's existing staging cleanup, then sends one signed terminal result. A malformed renewal response or failed renewal remains `outcome_uncertain`; the worker does not invent a cancellation result. If the engine completed before it observed cancellation, the actual success result may still win the race and is recorded as success.

## Verification

Store and API tests cover schema migration, queued cancellation, accepted leased requests only for cancellable job types, duplicate requests, proof/lease validation, no lease extension after cancellation, cancelled-result validation, and success-versus-cancel races. Desktop tests verify cancellation aborts the adapter, cleanup completes before acknowledgement, and malformed or missing cancellation fields fail closed. OpenAPI, operations/security guidance, full Go tests/vet, desktop tests/typecheck/build, matched release packages, and inactive systemd units are checked.

## Limits

This does not interrupt a short launch/status/stop operation after it is leased, force-kill desktop processes, guarantee instant cancellation while the worker is offline, or claim cancellation before the worker confirms cleanup. The UI remains user-owned.
