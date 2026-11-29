# Minecraft Local Offload Begin and Source Stop Implementation Plan

> **Implementation boundary:** Execute the reviewed design in `docs/superpowers/specs/2026-11-28-minecraft-local-offload-source-stop-design.md`, under the parent Oracle runner design. This slice begins an offload and proves the local source stopped so the existing backup stage can run. It does not transfer or start a server.

**Goal:** Add an owner/device-authorized, durable, idempotent local offload begin/source-stop API that advances only to `snapshotting` after independent fresh systemd and Java-cgroup proof.

**Architecture:** Use the existing placement state machine for `ActionBeginOffload` and `ActionSourceStopped`. Install the source-stop gate with a new fixed HostRPC operation that compares the existing gate under the shared lock and writes only the exact next projection. A separate fixed HostRPC stop operation reaches a separate narrow Hearthside controller method. Hearthside stops only `minecraft-server-kit.service` under the profile-bound shared gate lock. HomeOS independently rereads fresh status and cgroup proof before committing `ActionSourceStopped`. Exact retries recover immutable saved transition jobs through deterministic, domain-separated internal idempotency keys.

**Tech stack:** Go, SQLite, strict JSON HostRPC, Python Hearthside adapter, systemd, cgroup v2, OpenAPI 3.1.

## Scope and constraints

- Add `POST /api/v1/modules/minecraft/server-profiles/{profileID}/placement/offload` with exactly `targetId`, `expectedRevision`, `expectedEpoch`, and `confirmation`.
- Require exact confirmation `OFFLOAD <profileID> TO <targetID>`, valid external idempotency key, authenticated owner and enrolled-device proof, CSRF, an active owner-bound runner, exact selected ready local profile, stable local/running/idle durable placement, and fresh initial status proving the same profile is running and cgroup-verified.
- Persist `ActionBeginOffload` with a random 32-lowercase-hex job ID before the source-stop effect. Preserve local data ownership, set runtime unknown, and fence starts in `stopping-source`.
- Add a root-owned local-mutation barrier shareable with the Hearthside service group. Existing local operations acquire shared placement, then shared mutation barrier, then revalidate the gate; source-gate install and source-stop acquire shared placement then exclusive mutation barrier. Gate install drains prior mutations, persists `stopping-source`, and prevents new local operations from entering. Source-stop holds the exclusive barrier through stop proof. `run_active_profile.py` keeps a shared mutation lock from admission through launch preparation, rechecks the gate immediately before `exec`, and lets close-on-exec release the barrier while Java inherits the placement lock. It never starts from a pre-fence gate snapshot. Source-stop never takes `backup-operation.lock`; the normal order is placement, mutation barrier, backup lock.
- Use a dedicated root-gate `install-source-stop` operation modeled on `install-remote-stop`, under the existing shared placement lock and exclusive mutation barrier, with exact old/new projection CAS and idempotent exact retry. Bind the expected state to `local/running/idle` and the next state to the exact profile/target/job/epoch/offload tuple. Do not weaken or repurpose generic `write-state`.
- Use a dedicated fixed-unit stop operation with strict tuple validation, pending systemd-job checks, ordered profile/mutation locking, bounded stop/wait, and Java cgroup-v2 verification.
- Require a new fresh HomeOS status after the stop before committing `ActionSourceStopped`. Advance one revision only, then synchronize the root gate to `snapshotting`.
- Map one external key deterministically to the 20+ character store-safe begin and final internal keys. Use distinct action/body digests. Replay the completed final job before side effects and return the original job only after current placement validation and successful current gate synchronization.
- Keep failure states fenced. Never infer process state from API context cancellation, a timeout, an RPC success string alone, or a stale status response.
- Add no export, byte transport, transfer creation, decryption, import, target start/cutover, return workflow, Oracle provisioning, or UI.

## Task 1: Hearthside source-stop gate and fixed operation

**Files:** Modify `Minecraft server/homeos_adapter/placement_gate.py`; add focused coverage in `Minecraft server/tests/test_homeos_placement_gate.py`; add a fixed stop adapter/contract test in the existing Hearthside tests where needed; update `Minecraft server/homeos_adapter/README.md` and package allowlists only for this operation.

Create and validate a separate root-owned `.homeos-local-operation.lock`, with the same owner/group/mode and anti-symlink checks as the placement lock. `initialize_lock` creates or verifies both lock files. Update `local_placement_operation` so its lock order is placement shared, mutation barrier shared, then gate revalidation; always release both. This final check is mandatory to reject a caller that was waiting while the source-stop gate was installed. Update `acquire_start_lock` and `run_active_profile.py` to hold the mutation barrier shared while validating and preparing the launch; perform a final gate check immediately before `exec`, keep the placement FD inheritable, and make the mutation FD close-on-exec. Add an offload-source context that acquires placement shared, then mutation barrier exclusive with a bounded wait, and only then checks the exact gate tuple. Profile-selection continues to serialize on the exclusive placement lock.

Implement strict bounded JSON decoders for the expected and next gate projections and for the source-stop tuple. `install-source-stop` verifies the root-owned marker, validates both states, requires the old projection to be stable `local/running/idle` with no job, verifies same profile and selected profile, exact one-revision advance, same epoch, active local location, no pending location, runtime unknown, `stopping-source`, `offload`, exact target/job, and no permit or backup. It acquires placement shared then mutation barrier exclusive, compares every field of the current state with the supplied expected projection, writes atomically, and accepts an exact already-installed next projection as replay. The operation must not acquire `backup-operation.lock`.

Implement `stop-source-for-offload` with strict field allowlist and profile/target/job/epoch validation. Hold placement shared then mutation barrier exclusive for the complete operation; verify marker, exact gate tuple and selected profile. Query only `minecraft-server-kit.service` and parse bounded systemd properties with duplicate/unknown rejection. Refuse if a pending Job exists. Stop only the fixed unit when active; for an already inactive/failed unit, skip another stop. Poll with a monotonic deadline until systemd is inactive/failed with no Job and `process_evidence.java_process_in_unit` proves no Java in the fixed cgroup. Recheck selected profile. Return a fixed success/failure envelope without paths or command output. The package must include the existing process-evidence module; no dynamic import from the runner socket is needed.

## Task 2: Typed HostRPC and root-controller separation

**Files:** Modify `homeos/internal/hostrpc/protocol.go`, `client.go`, `server.go`, and focused tests; modify `homeos/internal/minecraft/hearthside/control.go` and tests; update fixed helper dispatch in `homeos/cmd/homeos-host` or the existing adapter boundary only as required.

Add strict operation names for installing the source-stop gate and stopping the source. Gate install accepts exact expected and next typed projections and returns the exact installed projection; the HostRPC server verifies result equality. Stop accepts exactly profile ID, target ID, placement job ID and epoch, returning only an affirmative typed stopped result. Route stop through a dedicated `MinecraftSourceOffloadController` interface separate from generic `MinecraftController` profile control. The Hearthside controller invokes the fixed allowlisted Python gate operations with bounded input, output, deadline and systemd-run arguments. Keep unrelated-field rejection and typed response decoder tests exhaustive.

## Task 3: Durable owner API and two-stage idempotency

**Files:** Add `homeos/internal/api/minecraft_placement_offload.go` and focused tests; modify `homeos/internal/api/server.go`, API mocks, `homeos/api/openapi.yaml`, and `homeos/docs/MINECRAFT.md`, `homeos/docs/OPERATIONS.md`, `homeos/docs/SECURITY.md`, and `homeos/CHECKLIST.md` as needed.

Use existing owner authorization, raw-query rejection, strict request decoding, audit, placement repository, active-runner lookup, status freshness, and gate sync patterns. On first application, validate exact request and stable local placement, selected profile, fresh initial runtime agreement, then advance `ActionBeginOffload` with random job ID and exact evidence. Construct internal request keys from a fixed action prefix plus SHA-256 of the caller key; hash the exact request body under distinct versioned begin/stopped domains. First look up `ActionBeginOffload` so a retry can recover its original workflow ID; then look up `ActionSourceStopped`. A completed final transition is validated against its immutable job and current durable placement, the root gate is synchronized to current state, and the route returns without calling Hearthside. Otherwise require the current placement to equal the saved begin result, install or replay the exact source gate, call the fixed stop RPC, and obtain fresh independent status. Advance `ActionSourceStopped` with exact evidence under its own internal key and synchronize the root gate to the new durable projection. Do not accept API request cancellation as stopped proof. Keep `stopping-source` on failure and permit only exact-key recovery.

The API response contains only the immutable placement job, path-free placement projection and replay marker. OpenAPI and docs state the seven-minute operation budget, exact retry rule, local-stop semantics, and that no data transfer or target start occurs.

## Task 4: Focused verification

**Go:** From Ubuntu 24.04 WSL, run `CGO_ENABLED=0 go test -p 1 -count=1 ./internal/hostrpc ./internal/minecraft/hearthside ./internal/minecraft/remote ./internal/store ./internal/api` and `CGO_ENABLED=0 go vet -p 1 ./internal/hostrpc ./internal/minecraft/hearthside ./internal/minecraft/remote ./internal/store ./internal/api` in `homeos`.

**Hearthside:** Run focused placement-gate/control tests, then the full Python suite if focused tests pass. OpenAPI must parse through the repository's existing YAML validation path.

Cover invalid JSON, extra/duplicate fields, query/body/confirmation/idempotency issues, unauthorized owner/device, disabled or foreign target, wrong initial phase/runtime/revision/epoch, selected profile mismatch, fresh-status errors, gate CAS conflict/replay, lock contention, pending systemd job, stop timeout/failure, inactive/failed retry, Java remaining in cgroup, cgroup/systemd probe error, changed profile, HostRPC malformed replies, store conflict after stop, lost response/exact retry, final gate sync recovery, and no second stop after completed replay. Existing stable-local start/selection rules must still pass.

## Acceptance

- A valid owner request creates exactly one offload workflow and a root-owned start-blocking `stopping-source` fence before the Minecraft stop is attempted.
- Hearthside can only stop the fixed Minecraft systemd unit for the exact selected profile, target, job and epoch; it reports success only after systemd and cgroup-v2 agree that the source is stopped.
- HomeOS independently observes fresh stopped status and advances exactly to `snapshotting`; no backup, export, transfer, or remote start is triggered here.
- Same-key exact retries recover the original begin/final jobs and do not create a new workflow or re-stop after final completion; changed requests conflict.
- Any ambiguous failure keeps local starts and profile changes fenced; gate-sync failures are recoverable only through an exact retry.
- Documentation clearly states that snapshotting plus the backup stage is not an operational world migration or qualified Oracle deployment.
