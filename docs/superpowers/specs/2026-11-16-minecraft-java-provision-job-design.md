# Minecraft Java Provisioning Job Design

## Goal

Make managed Java provisioning a HomeOS-authorized, durable worker operation while retaining the existing local installer and keeping filesystem paths and runtime URLs on the paired desktop.

## Contract

- Add the fixed job type `minecraft.client.provision-java` to the existing signed Minecraft worker queue.
- Owner request: `POST /api/v1/workers/{workerID}/minecraft-java-provisions` with `{instanceId, expectedUpdatedAt}`, existing `minecraft` Admin authorization, CSRF protection, and required `Idempotency-Key`.
- HomeOS loads the canonical Minecraft profile snapshot, checks the expected revision, and queues only profiles whose Java source is `managed`, whose Java target is exactly `runtime/java-<majorVersion>`, and whose declared runtime path matches that target.
- The signed worker claim carries `{instanceId, expectedUpdatedAt, instance}`. No caller-controlled path, URL, Java component, or installer option is accepted.
- The desktop requires Linux x86-64, reads `profile.json` beneath the private per-instance root with the safe filesystem adapter, validates the profile, and requires the complete local snapshot to match the claim before touching the Java directory.
- The installer derives Mojang component and target path from the validated local profile, enforces its existing manifest/hash/file-count/size bounds, downloads into private staging, checks the executable Java version, and atomically publishes. A valid existing runtime is success; a non-empty invalid target is preserved and rejected.
- The existing owner status route exposes queue state and bounded progress. Java progress uses fixed phases and byte counters only; progress is informational and does not renew leases or alter terminal state.
- Success result is exactly `{status:"provisioned", instanceId, javaMajorVersion, completedAt}`. Failure results expose only a fixed error code; no host paths, raw process output, or upstream response bodies are returned.
- A durable desktop journal binds job ID, worker ID, operation type, profile ID, and canonical input digest. Retried jobs may safely reuse a verified runtime. A mismatch or uncertain journal outcome fails closed.
- SQLite schema migration preserves every queued, leased, terminal, and progress-bearing existing job while widening the type constraint.

## Failure and recovery

- Reject missing profiles, stale profile revisions, system Java, wrong-worker ownership, unsupported workers, invalid inputs, and capacity overflow before installation.
- Lease expiry retains the existing bounded retry and reconciliation behavior. The local Java installer lock serializes retries; atomic runtime publication ensures a retry either reuses a verified runtime or performs a fresh staged install.
- Worker shutdown aborts downloads and cleans unpublished stages. The existing queued-only cancellation behavior remains unchanged in this slice.
- If profile verification, runtime validation, journal persistence, or completion becomes uncertain, report only `outcome_uncertain`; never overwrite a non-empty invalid runtime.

## Verification

- Store tests cover strict managed-runtime validation, exact result shapes, idempotency, audit atomicity, expiry/reconciliation, and migration preservation.
- API tests cover authorization, CSRF, stale profile, system-Java rejection, worker compatibility/ownership, replay, and redacted status/progress.
- Client tests cover strict claim decoding, local snapshot mismatch, private profile handles, fixed target derivation, bounded progress, journal replay, successful reuse after a lost completion, and preserved corrupt targets.
- Run the full HomeOS Go suite and vet, OpenAPI parsing, client typecheck/build, and full native Ubuntu 22.04 WSL client suite. Real Mojang downloads through the new job and native target-device qualification remain external release gates.

## Scope boundary

This adds only an owner-authorized job for managed Java provisioning. It does not add UI, automatic Java installation during profile creation, system-Java mutation, Windows/macOS workers, or a new active-cancellation protocol.
