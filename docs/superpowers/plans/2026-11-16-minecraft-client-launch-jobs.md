# Minecraft Desktop Launch Jobs Implementation Plan

> **For agentic workers:** Implement the tasks in order in this plan. The user has authorized non-UI HomeOS implementation; do not create UI or UX.

**Goal:** Launch an already-installed Minecraft instance on its paired Linux x86-64 desktop through an owner-authorized, durable HomeOS job.

**Architecture:** HomeOS reuses its paired-worker identity but stores Minecraft launch jobs in a dedicated typed job table and exposes separate owner and worker endpoints. A separate Node process runs in the logged-in desktop user session, resolves the selected private local profile and keyring account, and invokes the existing client engine. A fsynced local journal makes retries idempotent.

**Tech Stack:** Go 1.27, SQLite, Go `net/http`, Ed25519 worker proofs, TypeScript/Node.js 20+, existing XMCL client engine, Linux x86-64 N-API safe-filesystem adapter, Linux systemd user service.

## Global Constraints

- This slice supports only Linux x86-64 desktops with the native safe-filesystem addon and user-session Secret Service; unsupported platforms fail closed.
- The Java process runs only in the enrolled desktop user's session; HomeOS server services and `homeos-worker.service` never launch Java.
- The only job type in this slice is `minecraft.client.launch-existing`.
- Job inputs contain validated instance ID, account ID, session mode, and the metadata revision; they contain no caller paths, command text, executable path, Java arguments, environment values, or account secrets.
- HomeOS authorizes each job using the requesting user's current `minecraft` Admin permission and requires the selected active worker to belong to that same owner and declare `minecraft.client`.
- Worker capability labels are compatibility declarations only and never replace owner authorization or the fixed job allowlist.
- Online refresh credentials stay in the desktop OS keyring; offline launch uses only a Minecraft identity previously verified online.
- Job and audit responses exclude access tokens, refresh tokens, usernames, process IDs, absolute paths, command arguments, and raw exception text.
- Job leases are two minutes, attempts are capped at three, and repeated delivery is handled by the desktop's fsynced job journal before invoking Java.
- Do not mark the whole launcher, HomeOS project, or UI/UX handoff ready after this slice; the other requirements remain active in `CHECKLIST.md`.

---

### Task 1: Add durable typed Minecraft client jobs

**Files:**
- Modify: `internal/store/store.go` — schema migration to version 17 and row/API types.
- Create: `internal/store/minecraft_client_jobs.go` — create, claim, complete, get, cancel, and expiration reconciliation.
- Create: `internal/store/minecraft_client_jobs_test.go` — transaction, lease, ownership, replay, and strict-result tests.

**Interfaces:**
- Job type: `minecraft.client.launch-existing`.
- Input: `{ "instanceId": string, "accountId": string, "sessionMode": "online"|"offline", "expectedUpdatedAt": RFC3339Nano, "instance": { schemaVersion, id, gameVersion, loader, java, memory, paths, migration?, createdAt, updatedAt } }`.
- Result: `{ "status": "started", "instanceId": string, "sessionMode": "online"|"offline", "startedAt": RFC3339Nano }`.
- Store methods: `CreateMinecraftClientJob(ctx, job, event)`, `GetMinecraftClientJob(ctx, owner, jobID)`, `ClaimMinecraftClientJob(ctx, workerID, requestID, leaseHash, now)`, `CompleteMinecraftClientJob(ctx, workerID, jobID, requestID, leaseHash, result, now, event)`, and `CancelMinecraftClientJob(ctx, owner, workerID, jobID, event)`.

- [x] **Step 1: Add schema-17 tables and indexes.** Added bounded durable job storage, owner/request idempotency, per-worker queue indexes, and owner history indexes.
- [x] **Step 2: Test job creation and idempotency.** Tests cover audit/job atomicity, same-key replay, and changed worker/profile/account/mode/revision conflicts.
- [x] **Step 3: Implement strict store validation.** Snapshot and result decoders reject unknown fields and bind profile ID, account ID, session mode, metadata revision, and exact result fields. Non-success results use the closed error-code enum.
- [x] **Step 4: Test owner, worker, capability, and lease rules.** Active owner/worker, ownership, `minecraft.client`, replay proof, two-minute lease, three-attempt expiration, pause/revoke, and queue cancellation are covered.
- [x] **Step 5: Implement atomic completion and cancellation.** `started`, `failed`, and `needs-reconciliation` are separate terminal states; completion and audit commit together; only queued jobs can be cancelled.
- [x] **Step 6: Run focused store tests.** `go test ./internal/store -run MinecraftClientJob -count=1` passes in Ubuntu 22.04 WSL.

### Task 2: Add owner-facing launch and durable job APIs

**Files:**
- Create: `internal/api/minecraft_client_jobs.go` — strict owner and worker create/read/cancel/claim/complete handlers.
- Modify: `internal/api/server.go` — route registration and repository methods.
- Modify: `api/openapi.yaml` — owner launch, job status, and cancel contracts.
- Create: `internal/api/minecraft_client_jobs_test.go` — owner-to-worker launch protocol coverage.

**Interfaces:**
- `POST /api/v1/workers/{workerID}/minecraft-jobs`: owner `Admin`, signed device proof, CSRF, required `Idempotency-Key`; request body includes `instanceId`, `accountId`, `sessionMode`, and `expectedUpdatedAt`.
- `GET /api/v1/workers/{workerID}/minecraft-jobs/{jobID}`: `Read` permission scoped to `minecraft`; returns explicit public fields only.
- `POST /api/v1/workers/{workerID}/minecraft-jobs/{jobID}/cancel`: owner `Admin`, signed proof and CSRF; only queued jobs can cancel.

- [x] **Step 1: Test authorization and request validation.** The end-to-end API test proves owner job creation, redacted owner response, signed claim, fixed operation, lease, completion, and safe status result. Store tests cover wrong owner/capability and strict payload rejection.
- [x] **Step 2: Implement queue creation.** Loads the worker through the atomic store operation, binds current owner/capability, resolves profile metadata server-side, checks the requested revision, and supports idempotent replay.
- [x] **Step 3: Implement public job responses.** Owner responses omit input and lease secrets; worker claims receive only the strict typed snapshot and raw one-use token.
- [x] **Step 4: Implement status and cancel authorization.** Status and cancellation use the owner's `minecraft` permission; cancellation is audited and applies only while queued.
- [x] **Step 5: Add OpenAPI schemas and errors.** Owner and worker routes document strict launch snapshots, closed result/error shapes, authentication, CSRF, idempotency, and status codes.
- [x] **Step 6: Run focused API tests.** `go test ./internal/api -run MinecraftClient -count=1` passes in Ubuntu 22.04 WSL.

### Task 3: Add signed worker claim and complete endpoints

**Files:**
- Implemented in `internal/api/minecraft_client_jobs.go` — worker-specific claim/complete handlers.
- Modify: `api/openapi.yaml` — document worker-only job schemas and signatures.
- Covered by `internal/api/minecraft_client_jobs_test.go` and store lease/proof tests.

**Interfaces:**
- `POST /api/v1/worker/{workerID}/minecraft-jobs/claim`: worker Ed25519 proof; returns `204` for no work or one strict typed claim.
- `POST /api/v1/worker/{workerID}/minecraft-jobs/{jobID}/complete`: worker proof plus `{leaseToken, result}`; returns `204` only after atomic completion.
- Claim fields: `jobId`, `type`, `attempt`, `leaseToken`, `leaseExpiresAt`, and strict `input`.

- [x] **Step 1: Test authorization and claim/completion behavior.** Store coverage exercises replay, worker ownership/capability/state, lease expiry, wrong token, and result mismatch; API flow covers signed claim and completion.
- [x] **Step 2: Implement claim proof and one-use leases.** Reuses worker proof verification and nonce consumption; the job operation is fixed server-side.
- [x] **Step 3: Implement strict result completion.** Bounds JSON, rejects unknown/trailing fields, verifies proof plus one-use lease, and calls atomic completion.
- [x] **Step 4: Verify response minimization.** Owner output omits input and lease secrets; claim returns typed input and only the raw short-lived lease token.
- [x] **Step 5: Run focused API tests.** `go test ./internal/api -run MinecraftClient -count=1` passes in Ubuntu 22.04 WSL.

### Task 4: Build the Linux x86-64 desktop job client

**Files:**
- Create: `minecraft/client-engine/src/desktop-job-client.ts` — HTTPS client, Ed25519 proof, bounded claim/complete decoding.
- Create: `minecraft/client-engine/src/desktop-job-client.test.ts` — injected HTTP transport and proof tests.
- Modify: `minecraft/client-engine/src/index.ts` — export the supported job-client API.
- Modify: `minecraft/client-engine/package.json` — build command for distributable JavaScript.
- Modify: `minecraft/client-engine/tsconfig.json` — emit a private `dist` tree without changing upstream package sources.

**Interfaces:**
- `runMinecraftClientAgent(options: { coordinator: string; workerId: string; stateDirectory: string; privateKey: KeyObject; engine: MinecraftLaunchAdapter; signal: AbortSignal }): Promise<void>`.
- `MinecraftLaunchAdapter.launchExisting(input, jobId): Promise<{ startedAt: string }>`.
- Coordinator must be HTTPS; redirects and environment proxies are rejected; HTTP is allowed only for literal loopback development.

- [x] **Step 1: Test Ed25519 request payloads.** Canonical proof binds method, exact path, request ID, timestamp, and body digest; malformed IDs, stale timestamps, and non-HTTPS non-loopback coordinators are rejected.
- [x] **Step 2: Test strict claim/result decoding.** Unknown fields, duplicate/trailing JSON values, oversized bodies, invalid dates, invalid lease lengths, malformed IDs, and other job types are rejected.
- [x] **Step 3: Implement bounded HTTP.** No-proxy transport, fixed timeout, no redirects, bounded responses, TLS validation, and signed proof are used for claim/completion.
- [x] **Step 4: Test poll lifecycle.** No-work polling uses jitter and respects abort; transport failures retry polling; a claim is dispatched once and completion sends only the safe result and lease token.
- [x] **Step 5: Add build output.** `pnpm run build` emits the client engine and desktop-job modules into `dist`.
- [x] **Step 6: Run focused TypeScript checks.** `pnpm run typecheck`, four focused desktop-job/adapter tests, and `pnpm run build` pass on Windows.

### Task 5: Add private local launch journal and engine adapter

**Files:**
- Create: `minecraft/client-engine/src/desktop-launch-adapter.ts` — deterministic instance root, profile snapshot checks, keyring account restore, engine dispatch.
- Create: `minecraft/client-engine/src/desktop-job-journal.ts` — atomic private per-job journal.
- Create: `minecraft/client-engine/src/desktop-launch-adapter.test.ts` — injected filesystem, credential service, and launch engine.
- Modify: `minecraft/client-engine/src/launch.ts` only if a safe launch-result hook is needed; preserve existing pinned executable/cwd behavior.

**Interfaces:**
- `launchExisting(input, jobId): Promise<{ startedAt: string }>` returns after Java spawn is confirmed.
- Local root: `${XDG_DATA_HOME:-$HOME/.local/share}/homeos/minecraft/instances/{instanceId}`; code derives it from the validated ID and never accepts an absolute path from HomeOS.
- Journal entry: schema version, job ID, worker ID, input digest, instance ID, state `started|failed`, start timestamp, and bounded error code; no credentials or raw exception.

- [x] **Step 1: Test local path derivation.** The adapter rejects unsafe profile roots, symlinks, permissive Linux directories, and profile snapshot mismatches before launch.
- [x] **Step 2: Test account modes.** Online and offline restore use the account service/keyring; missing account or unverified offline identity fails without launching.
- [x] **Step 3: Test idempotent job handling.** A fsynced `prepared`→`launching` journal prevents duplicate Java spawns; interrupted `launching` becomes `needs-reconciliation`; changed job bindings conflict.
- [x] **Step 4: Implement safe launch adapter.** Launch parameters derive from the validated snapshot and deterministic private profile root, then dispatch only through the existing loader-specific engine.
- [x] **Step 5: Test secret and path redaction.** Bounded outcomes, the local journal, and transport contain no raw exceptions or credentials; private local paths do not cross the HomeOS API.
- [x] **Step 6: Run focused engine checks.** Typecheck, four focused desktop-job/adapter tests, and production build pass on Windows.

### Task 6: Add a user-session agent command and operating guide

**Files:**
- Create: `minecraft/client-engine/src/desktop-agent-cli.ts` — `pair`, `run`, and `status` commands; no UI.
- Create: `deploy/systemd/user/homeos-minecraft-client.service` — user-session unit, not a system unit.
- Create: `docs/MINECRAFT-CLIENT-AGENT.md` — pairing, keyring, supported platform, operation, revocation, and removal.
- Modify: `deploy/build-deb.sh` only to build a separate desktop agent artifact if the root `.deb` can safely include it without enabling a service; never add this unit to system services.
- Modify: `api/openapi.yaml` — final operation documentation if schema generation requires a synchronized copy.

- [x] **Step 1: Test command safety.** CLI accepts only `pair`, `run`, and local `status`; pairing hides its one-use code, refuses overwrite, writes owner-only key/config under the default XDG state path, and advertises only `minecraft.client`.
- [x] **Step 2: Implement session lifecycle.** `run` composes the keyring, journal, signed polling client, and fixed launch adapter. The optional user unit has `NoNewPrivileges=true`, `ProtectSystem=strict`, `ProtectHome=read-only`, explicit state/profile write paths, and no capabilities or host-helper access.
- [x] **Step 3: Document pairing/revocation.** The operator guide covers pairing, local profile prerequisite/synchronization gap, keyring, user-session operation, pause/revoke, removal, and supported platform limits.
- [x] **Step 4: Validate unit and CLI.** Typecheck, all client-engine tests, and production build pass. `systemd-analyze --user verify` parses the unit in Ubuntu 22.04 WSL; it warns that the source file appears executable/world-writable on the Windows-mounted checkout, so package/deployment file modes and actual systemd mount behavior still require native Linux qualification.

### Task 7: End-to-end, release and scope bookkeeping

**Files:**
- Modify: `api/openapi.yaml`, `docs/MINECRAFT-CLIENT-AGENT.md`, `PLAN.md`, `CHECKLIST.md`.
- Test: `internal/store/minecraft_client_jobs_test.go`, API tests, client-engine tests, desktop user-service smoke.

- [x] **Step 1: Run full Go checks.** `go test -p 1 -timeout=240s ./...` and `go vet -p 1 ./...` pass in Ubuntu 22.04 WSL.
- [x] **Step 2: Run full desktop-engine checks.** Windows typecheck and production build pass. The complete Ubuntu 22.04 WSL Linux x86-64 suite passes with the native addon built from source (197 passed, 2 platform-only skips), including the session pidfd/process-safety cases.
- [x] **Step 3: Run an end-to-end local job.** `go test -p 1 -timeout=240s ./internal/api -run TestMinecraftClientDesktopAgentAgainstCoordinator -count=1` passed in Ubuntu 24.04 WSL Linux x86-64. It creates the job through the owner API, runs the built desktop agent against the real local HTTP coordinator with an injected child-process stub standing in for Java, verifies owner-visible `started` state and exactly one completion audit, re-polls after completion, and replays the old completion proof (HTTP 409) without a second spawn. This exposed and fixed a millisecond-versus-second timestamp mismatch in signed worker proofs. No Microsoft account or game binary was used.
- [x] **Step 4: Verify packaging and secrets.** HomeOS `.81` amd64/arm64 checksums and Debian metadata validate; the HomeOS server package does not install or enable the separate user-session Minecraft agent; test coverage confirms keyring values and process secrets are excluded from job results; Ubuntu 22.04 WSL upgraded to `.81` with all HomeOS system services and the backup timer inactive/disabled.
- [x] **Step 5: Keep remaining launch requirements open.** Profile installation/synchronization, account lifecycle, Java provisioning, stop/status, pack import, restore, cross-platform support, target device, real gameplay, Microsoft app registration, and 8 GB measurement remain open in `CHECKLIST.md`.
- [x] **Step 6: Record exact evidence.** Test commands, `.81` package checksums, Linux x86-64 support boundary, WSL/target-hardware limits, and remaining release gates are recorded in `PLAN.md` and `CHECKLIST.md`.
