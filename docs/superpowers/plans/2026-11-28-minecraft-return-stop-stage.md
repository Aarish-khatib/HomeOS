# Minecraft Return Stop Stage Implementation Plan

> **For agentic workers:** Implement this plan inline in order. The parent design is `docs/superpowers/specs/2026-11-26-oracle-minecraft-runner-design.md`; this slice only starts a return workflow and proves the remote server stopped.

**Goal:** Add the owner-authenticated transition from stable remote placement to `staging-return`, with the remote-stop job and signed stopped result committed against the durable return workflow.

**Architecture:** The owner route verifies exact profile/target/revision/epoch, typed local stopped evidence, and exact confirmation before a store transaction advances `ActionBeginReturn` and queues one fixed stop job. The runner reports the stop through its existing signed node protocol; HomeOS checks a fresh local stopped observation and atomically consumes the node nonce, advances `ActionTargetStopped`, and completes that exact lease. The existing placement gate is synchronized before success is returned. No backup, transfer, import, or start operation is enabled by this slice.

**Tech Stack:** Go, SQLite, existing Minecraft placement state machine, signed runner request protocol, typed HostRPC status, OpenAPI 3.1.

## Global Constraints

- Keep the active placement remote until an explicit later start-authorized transition; never start either copy during this slice.
- Bind all work to the enrolled owner, exact profile, exact runner, workflow ID, epoch, lease, and expected placement revision.
- Require exact confirmation `RETURN <profileID> TO LOCAL`, an idempotency key, device-signed mutation proof, and audited intent/result.
- Require a fresh local Hearthside observation proving the corresponding local profile is stopped before both transitions.
- Consume runner nonces in the same SQLite transaction as each accepted result; reject replay, stale lease, changed result, wrong runner, wrong epoch, and stale placement.
- Preserve `JobRemoteStop` semantics and its permit checks; return uses `JobReturn` with the existing signed `RemoteStopPermit` bound to the exact return workflow and epoch.
- Do not describe `staging-return` as a completed return or usable world transfer.

---

### Task 1: Begin return atomically and queue the exact remote stop

**Files:**
- Create `internal/store/minecraft_remote_return.go` and `internal/store/minecraft_remote_return_test.go`.
- Modify `internal/store/minecraft_remote_jobs.go` only where shared validation needs a return-stop invariant.
- Create `internal/api/minecraft_remote_return.go` and `internal/api/minecraft_remote_return_test.go`.
- Modify `internal/api/server.go` to register the owner route.
- Modify `api/openapi.yaml` to specify request, response, confirmation, idempotency, and error behavior.

**Behavior:** The route accepts only an authenticated owner, a fresh stopped local selected profile, a currently enrolled target with a fresh heartbeat for this profile and workload epoch, expected placement revision/epoch, and the exact confirmation string. It creates the existing Ed25519-signed `RemoteStopPermit` bound to the return workflow ID, target, profile, and next workload epoch. The store rechecks owner/device/target/placement/heartbeat and the verified permit, then in one transaction advances `ActionBeginReturn`, persists the permit binding in the stopping placement, writes the immutable placement job, queues one `MinecraftRemoteJobStop` bound to `JobReturn` and `PhaseStoppingTarget` with that exact permit, and records the audit event. An identical idempotent retry returns the same durable placement/runner jobs; a changed body under the same idempotency key conflicts.

### Task 2: Complete the signed return stop as a single-writer fence

**Files:**
- Modify `internal/store/minecraft_remote_stop_complete.go` and its tests, or add `internal/store/minecraft_remote_return_complete.go` if the shared transaction becomes less clear.
- Modify `internal/api/minecraft_remote_stop.go` or add a focused `internal/api/minecraft_remote_return.go` handler and tests.
- Modify `internal/api/server.go` and `api/openapi.yaml` for the return-stop result endpoint.
- Update `docs/MINECRAFT.md`, `docs/OPERATIONS.md`, `docs/SECURITY.md`, and `CHECKLIST.md` with this exact scope and remaining transfer gaps.

**Behavior:** The runner result must match the enrolled runner, return placement workflow, profile, current epoch, exact live job lease, and stored signed stop permit. HomeOS verifies the local server is still stopped before the store call. The transaction consumes the signed nonce, advances only `ActionTargetStopped` to `PhaseStagingReturn`, clears only the consumed stop-permit fields, writes the placement result, completes the remote stop job, and records audit data atomically. Replays with identical durable results are idempotent; any altered result or lease is rejected. Hearthside's root-owned gate verifies the permit and stopped process, then advances to the same `staging-return` projection without releasing the migration lock. A failure to synchronize the root-owned gate returns a repair-required error and does not claim the workflow is ready for export.

### Task 3: Verify the boundary

**Commands:**
- `CGO_ENABLED=0 go test -p 1 -count=1 ./internal/store ./internal/api ./internal/minecraft/remote`
- `CGO_ENABLED=0 go vet -p 1 ./internal/store ./internal/api ./internal/minecraft/remote`
- Parse `api/openapi.yaml` with the repository's existing YAML/OpenAPI validation path.

**Required cases:** Wrong owner/device/runner; stale heartbeat/profile/epoch/revision; local profile mismatch or running/unknown process; incorrect confirmation; missing idempotency key; altered replay body; duplicate request nonce; stale or wrong lease; wrong result profile/epoch; runner pause/revocation; gate sync failure; transaction failure before commit; idempotent begin/result retries; preserve current remote placement and block local start after any uncertain stop.

---

## Acceptance

- A valid owner request durably moves only from stable remote placement into `return/stopping-target` and queues exactly one stop job carrying a signed, target/profile/workflow/epoch-bound permit.
- Only a valid signed stopped result plus a fresh local stopped observation advances to `return/staging-return`.
- Rejected or uncertain work cannot release the remote ownership fence or authorize local start.
- The full return transfer, backup export, both-way byte transport, decryption, import, local start permit, rollback, Oracle qualification, native qualification, and UI/UX remain explicitly open.
