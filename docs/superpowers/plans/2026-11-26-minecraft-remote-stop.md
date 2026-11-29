# Minecraft Remote Stop Implementation Plan

> **Status:** The owner route, signed stop execution, and signed ambiguity reconciliation described here have since been implemented in source. This plan is a historical implementation record; production use remains blocked on owner-managed key provisioning and native target qualification. See `docs/MINECRAFT.md` for the current feature boundary.

> **For agentic workers:** Use the approved Oracle Minecraft runner design at `docs/superpowers/specs/2026-11-26-oracle-minecraft-runner-design.md` as the protocol authority. Implement and review this plan task by task; do not expand it into backup transfer, remote start, return migration, or Oracle provisioning.

**Goal:** Let the authenticated HomeOS owner stop a running server profile already placed on one paired runner, and record `stopped` only after Hearthside verifies systemd and the Java cgroup are inactive.

**Architecture:** The owner API durably advances the exact profile placement to `stopping-target` and creates one immutable `stop` job in a single SQLite transaction. The job carries a purpose-bound, short-lived HomeOS signature over runner, profile, placement job, workload epoch, and stop action. The runner validates the server authorization, asks a narrowly typed local root gate helper to install the exact stopping gate, then calls Hearthside's existing `stop-selected` socket. The runner submits a signed result; HomeOS consumes its request nonce and atomically records both job completion and placement completion. Any missing, stale, or ambiguous stop proof leaves placement fenced and uncertain; no path restarts the server.

**Tech Stack:** Go, SQLite transactions and migrations, Ed25519 signatures, strict JSON over authenticated HTTPS and Unix sockets, Hearthside Python/systemd adapter.

**Historical status before the 2026-11-27 integration:** Purpose-bound stop permits, atomic begin/completion store transactions, and schema v42 migration groundwork were implemented with focused and migration coverage; the end-to-end slice was not operational at that point. The owner API route, stop-capable runner claim/executor, dedicated root target gate helper, Hearthside package integration, and independent reconciliation were completed in subsequent work. Do not advertise or enable remote stop in production before owner-managed key provisioning and native target qualification pass. World offload remains unavailable.

## Global Constraints

- Remote stop only applies when the current durable placement is stable, `activeLocation=remote`, `runtimeState=running`, and `targetId` is the paired runner selected by the owner.
- The profile ID is the Hearthside server profile ID. No desktop client instance ID is accepted.
- The runner receives no shell, arbitrary process, Docker, filesystem-path, OCI-credential, or general-purpose host operation.
- The HomeOS permit uses a purpose-specific canonical encoding and binds the exact runner, profile, placement job ID, next workload epoch, issue/expiry times, and one-time permit ID. Its lifetime is at most two minutes, with at most 15 seconds of future-clock skew, matching the existing start-permit verifier.
- The local target gate helper accepts only an unexpired, correctly signed `remote-stop` permit matching its root-owned runner/profile configuration and current durable gate; it atomically writes only the `stopping-target` projection.
- A remote-stop retry must reuse the original permit ID, target, profile, job ID, and epoch. The original expiry still applies: no replacement permit may be issued for an active or uncertain stop. After expiry, placement stays fenced until an independently authenticated status report reconciles it. The separate reconciliation route is now implemented; it remains unqualified for production pending native target qualification.
- The existing Hearthside stop socket remains fixed-operation and proves both the systemd unit is inactive/failed and the Java process is absent from the fixed service cgroup before returning success.
- A stop request is owner-confirmed, device-authorized, CSRF-protected, idempotent, audited without request bodies or signatures, and serialized with every placement mutation.
- A lost response never reverts to `running` or releases the target fence. Reconciliation requires a fresh signed `status` result for the same target/profile/epoch.
- No Oracle account, tenancy key, instance provisioning, world transfer, start permit, return migration, or live target qualification is part of this slice.

## File Map

- Modify `internal/minecraft/remote/placement.go` and add `internal/minecraft/remote/stop_permit.go` for purpose-bound signed stop permits and placement evidence.
- Modify `internal/store/minecraft_placement.go` and `internal/store/minecraft_remote_jobs.go` so owner enqueue and signed runner completion update the placement and immutable job atomically; extend `internal/store/minecraft_placement_test.go` and `internal/store/minecraft_remote_jobs_test.go`.
- Modify `internal/api/server.go`, `internal/api/minecraft_runner_control.go`, and add `internal/api/minecraft_remote_stop.go` for the owner route and its strict input/output contract; extend `internal/api/minecraft_runner_control_test.go` and add `internal/api/minecraft_remote_stop_test.go`.
- Modify `internal/minecraft/runnerclient/control_linux.go`, `service_linux.go`, and `state_linux.go`, plus their tests, to validate and execute only the typed stop operation.
- Add a dedicated local gate RPC contract and client under `internal/minecraft/runnerclient/`; add the matching fixed operation to the packaged target helper and its deployment unit. The helper must verify the signed permit itself before writing root-owned state.
- Modify the Hearthside source under `Minecraft server/homeos_adapter/runner_control_socket.py`, `placement_gate.py`, its systemd/package builders, and focused Python tests only where needed to install a verified gate and call `stop-selected` safely. Rebuild the RC package/source archive and update `Minecraft server/docs/user/RELEASE-STATUS.md`.
- Update `api/openapi.yaml`, `docs/ASSISTANT.md` only if assistant behavior changes (this plan does not add an assistant stop tool), `docs/OPERATIONS.md`, `dist/RELEASE-CURRENT.md`, `CHECKLIST.md`, and `PLAN.md` after implementation evidence exists.

## Tasks

### Task 1: Define and verify the stop authorization

- Add a separate `RemoteStopPermit` type; do not reuse `StartPermit` or transfer-manifest signatures.
- Canonically encode the fixed protocol version, purpose string `remote-stop`, permit ID, opaque owner ID, runner ID, server profile ID, placement job ID, workload epoch, issue time, and expiry time with length-prefixed fields.
- Sign and verify with the existing owner-provisioned HomeOS placement-signing key. Reject unknown protocol versions, malformed IDs, noncanonical encodings, expired permits, permits more than 15 seconds in the future, and lifetimes over two minutes.
- Add unit tests for each field mutation, wrong purpose, wrong key, expiry, future timestamp, maximum lifetime, and canonical encoding ambiguity.

### Task 2: Atomically begin an owner-confirmed stop

- Add `POST /api/v1/modules/minecraft/server-profiles/{profileID}/placement/remote-stop` with a strict JSON body containing `targetId`, `expectedRevision`, `expectedEpoch`, and `confirm=true`; require one idempotency key and the existing signed-device/CSRF authorization.
- In one repository transaction, verify effective owner and active paired runner ownership; compare the exact stable remote/running placement; require a fresh heartbeat and target-reported same profile/epoch; advance `ActionBeginRemoteStop`; create the signed permit and `stop` job; and write the audit event.
- Return the immutable placement job and current placement without exposing owner subject, device ID, request digest, private key material, or local filesystem data. The permit's public signing-key ID is safe to carry in its signed contract.
- Add tests for non-owner, missing/revoked device, wrong target, stale revision/epoch, local or uncertain placement, paused/revoked/stale runner, absent confirmation, malformed idempotency key, replay with same payload, conflicting replay, and transaction rollback if job, permit, or audit persistence fails.

### Task 3: Make the target runner stop only through the guarded local path

- Extend the heartbeat capability list and claim decoder to allow `stop` only when the response contains a structurally valid permit whose runner/profile/job/epoch exactly match the claimed job and configured identity.
- Before any side effect, report a typed stopping phase, then send the signed permit through the dedicated local gate-helper socket. The gate helper verifies the HomeOS signature and target binding, atomically installs the expected `stopping-target` gate, and rejects replay, stale epoch, wrong profile/target, or any other operation.
- Call only the existing Hearthside `stop-selected` socket with the same profile/target/job/epoch and, for `remote-stop`, the matching `permitId`; return migration retains its permit-free socket request. Hearthside accepts an exact unexpired retry while the placement is `stopping-target` or uncertain, but rejects a missing or different permit ID. After permit expiry, the planned independently authenticated status reconciliation is not implemented in the production API, so the placement remains fenced and this slice remains unusable. Require the fixed `stopped` response; never invoke `systemctl`, shell, or another local control path from Go.
- Return a minimal result `{code:"stopped", runtimeState:"stopped", profileId, workloadEpoch}` only after both local gate and Hearthside checks succeed. On timeout, malformed response, revoked runner, or ambiguous outcome, submit no success claim and preserve `stopping-target`.
- Add fake Unix-socket tests proving exact request fields, permit verification before socket access, wrong-peer denial, no fallback, context cancellation, idempotent retry, and no second start/stop operation.

### Task 4: Atomically accept the signed stop result

- The node-result route verifies the enrolled runner signature and exact job lease, then the store consumes the request nonce, validates owner/target/profile/phase/job/epoch/permit binding, marks the remote job terminal, advances `ActionRemoteStopped`, and appends the audit event in one transaction.
- A failed or expired stop job never transitions placement to idle/stopped. It remains fenced in `stopping-target` or becomes `uncertain`; a fresh signed status result is required before reconciliation can assert stopped.
- Add tests for wrong signer, invalid/replayed nonce, expired lease, stale attempt, changed profile/epoch/job, claimed result without local gate acknowledgement, failed stop after partial execution, duplicate result, store rollback, audit failure, and crash/replay idempotency.

### Task 5: Publish contracts and qualify source artifacts

- Add the owner route and stop-permit/result fields to OpenAPI, including 400/401/403/404/409/429/503 responses, CSRF, idempotency, and bounded error schemas.
- Document that remote stop is an owner action for an already remote server, that it stops gameplay, that it never restarts automatically, and that uncertain results require reconciliation.
- Run focused Go tests and race tests for remote permit/store/API/runner packages; run the complete serial Go suite and repository vet; run Hearthside Python tests for the modified gate/socket; validate OpenAPI and systemd/package declarations.
- Build matched amd64/arm64 HomeOS qualification packages and Hearthside artifacts with checksums; verify packaged/source parity. Keep all artifacts unsigned and uninstalled until release signing and native target acceptance.

## Completion Boundary

This slice is complete only when the owner route, atomic store transition, permit verification, target gate operation, Hearthside stop call, signed result, and failure/replay tests work together against disposable fakes. It does not make Minecraft offload operational: backup export, chunk transfer, target staging, owner-confirmed start, return migration, rollback, Oracle availability/cost, real gameplay, and native-host qualification remain separate requirements.
