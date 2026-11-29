# Minecraft Desktop Profile Installation Implementation Plan

> **For agentic workers:** Implement only the typed profile install operation in this plan. The user authorized non-UI HomeOS work. Do not create UI/UX or arbitrary worker operations.

**Goal:** Install a HomeOS Minecraft profile and its selected loader on its paired Linux x86-64 desktop so the existing launch job can run it.

**Architecture:** Add `minecraft.client.install-profile` to the existing durable Minecraft job table and strict claim/completion protocol. The desktop creates a private staged profile root, installs through existing pinned XMCL adapters, writes the exact server metadata, and publishes the root atomically. Worker leases renew every 30 seconds for at most four hours from claim.

**Tech Stack:** Go 1.27, SQLite, Go `net/http`, Ed25519 worker proof, TypeScript/Node.js 20+, existing Linux x86-64 N-API safe-filesystem adapter, existing XMCL/Mojang/Fabric/Quilt/Forge/NeoForge installers.

## Global Constraints

- The only added operation is `minecraft.client.install-profile`; the existing `minecraft.client.launch-existing` behavior remains unchanged.
- The desktop agent and native safe-filesystem adapter support Linux x86-64 only; unsupported platforms fail closed.
- HomeOS authorizes each install using the caller's current `minecraft` Admin permission and binds the selected active worker to that owner.
- Worker capabilities are compatibility declarations only; the job type is a server-side fixed allowlist.
- Jobs contain a validated profile ID, metadata revision, and server-sourced profile snapshot. They contain no caller paths, URLs, executable paths, arbitrary commands, or secrets.
- Artifact count and total bytes remain bounded by the existing engine (`MAX_MINECRAFT_ARTIFACTS` and `MAX_MINECRAFT_INSTALL_BYTES`, currently 8 GiB).
- Existing local profile content is never overwritten; publication of a new profile root is atomic and exclusive.
- Worker lease renewal uses the same one-use lease token and a fresh signed request proof. Renewal is capped at four hours from the initial claim.
- Do not claim profile edit propagation, pack imports, account lifecycle, Java provisioning, restore, gameplay, or HomeOS completion based on this slice.

---

### Task 1: Generalize durable Minecraft job storage and renewable leases

**Files:**
- Modify: `internal/store/store.go` — schema version 18, fixed two-operation check, `lease_started_at`, v17 migration.
- Modify: `internal/store/minecraft_client_jobs.go` — strict launch/install input and result unions, install create, lease renewal, operation-specific expiry reconciliation.
- Modify: `internal/store/workers.go` — retain queued-job revocation behavior for both fixed types.
- Modify: `internal/store/minecraft_client_jobs_test.go` and `internal/store/workers_test.go` — migration, operation validation, renewal, deadline, expiry, cancellation.

**Interfaces:**
- Job type constants: `MinecraftClientLaunchExisting = "minecraft.client.launch-existing"`; `MinecraftClientInstallProfile = "minecraft.client.install-profile"`.
- Install input: `{ "instanceId": string, "expectedUpdatedAt": RFC3339Nano, "instance": profile.Instance }`.
- Launch input remains unchanged.
- Install success: `{ "status":"installed", "instanceId": string, "gameVersion": string, "loader": string, "completedAt": RFC3339Nano }`.
- Launch result remains unchanged. Failure/reconciliation outputs remain strict per operation.
- New method: `ExtendMinecraftClientJobLease(ctx, workerID, jobID, requestID, leaseTokenHash string, now time.Time) (time.Time, error)`.
- Renewal expiry is `min(now + 2m, lease_started_at + 4h)` and is accepted only while the current lease is live and worker/owner are active.

- [x] **Step 1: Add failing migration and lease tests.** Verify v17 rows and indexes survive migration, leased rows receive a start time, renewals reject bad/replayed proofs or lease hashes, expiry never exceeds four hours, and cancellation/revocation rules still hold.
- [x] **Step 2: Add failing strict install job tests.** Verify a canonical profile snapshot is accepted only for `minecraft.client.install-profile`; reject account/session fields, unknown fields, invalid profile revisions, unknown job types, and result/input mismatches.
- [x] **Step 3: Implement schema-18 migration.** Rebuild the constrained job table transactionally, preserve v17 records/results/audits, set `lease_started_at` from `updated_at` only for existing leased jobs, and recreate indexes.
- [x] **Step 4: Implement typed operation validation.** Preserve launch validation and add exact install snapshot/result schemas with a closed error-code enum and a bounded 2 KiB result.
- [x] **Step 5: Implement lease renewal.** Consume a signed request nonce, recheck active worker/owner and current token hash, update the bounded expiry and worker activity atomically.
- [x] **Step 6: Run focused store tests.** Run `go test ./internal/store -run 'MinecraftClientJob|WorkerValidationAndSchemaMigration' -count=1`.

### Task 2: Add owner install creation and worker lease-renewal API

**Files:**
- Modify: `internal/api/minecraft_client_jobs.go` — strict install-create route and lease-renewal handler.
- Modify: `internal/api/server.go` — route and repository registration.
- Modify: `api/openapi.yaml` — install request/result/renewal schemas.
- Create or modify: `internal/api/minecraft_client_profile_install_test.go` — authorization, stale revision, idempotency, renewal proof/lease.

**Interfaces:**
- `POST /api/v1/workers/{workerID}/minecraft-installs`: owner `Admin`, signed device proof, CSRF, required `Idempotency-Key`; body `{instanceId, expectedUpdatedAt}`; server loads the profile snapshot and creates the fixed install job.
- Existing `GET /api/v1/workers/{workerID}/minecraft-jobs/{jobID}` and cancel route return or cancel either fixed operation.
- `POST /api/v1/worker/{workerID}/minecraft-jobs/{jobID}/lease`: signed worker proof; body `{leaseToken}`; returns `{leaseExpiresAt}`.
- Lease token remains opaque; server stores only its hash.

- [x] **Step 1: Test owner install route failures.** Reject viewer permission, invalid worker, foreign/inactive worker, missing capability, unknown fields, and stale metadata without queueing.
- [x] **Step 2: Implement install job creation.** Bind idempotency to owner, worker, profile ID, and revision; load the full profile only from `minecraftProfiles`; queue the fixed install job.
- [x] **Step 3: Test lease renewal route.** Verify invalid signature, replayed request ID, bad token, expired lease, and wrong worker fail; valid renewal returns only expiry.
- [x] **Step 4: Implement signed renewal route.** Bound strict JSON, verify device proof, hash the raw 32-byte token, call the atomic store method, and return no internal worker/job fields.
- [x] **Step 5: Add exact OpenAPI schemas.** Document install and lease routes with `additionalProperties: false`, auth/CSRF, body limits, result enums, and response codes.
- [x] **Step 6: Run focused API tests.** Run `go test ./internal/api -run 'MinecraftClient|MinecraftInstall' -count=1` and parse `api/openapi.yaml`.

### Task 3: Implement private staged desktop profile installation

**Files:**
- Create: `minecraft/client-engine/src/desktop-install-adapter.ts` — fixed loader dispatch, safe stage root, exact profile metadata, atomic publication.
- Create: `minecraft/client-engine/test/desktop-install-adapter.test.ts` — injected safe filesystem, installer adapters, Java resolver, and journal.
- Modify: `minecraft/client-engine/src/desktop-job-journal.ts` — bind operation type and persist `installing|installed` without changing launch replay behavior.
- Modify: `minecraft/client-engine/src/index.ts`, `package.json`, and `tsconfig.json` only as required for exports/build/tests.

**Interfaces:**
- `installProfile(input: MinecraftClientInstallInput, jobId: string, signal: AbortSignal): Promise<MinecraftClientInstallResult>`.
- `MinecraftClientInstallInput = { instanceId: string; expectedUpdatedAt: string; instance: Record<string, unknown> }`.
- Supported loader dispatch: `vanilla -> installVanillaVersion`; `fabric -> installFabricVersion`; `quilt -> installQuiltVersion`; `forge -> installForgeProfile`; `neoforge -> installNeoForgeProfile`.
- The final local tree is `${XDG_DATA_HOME:-$HOME/.local/share}/homeos/minecraft/instances/{instanceId}`; the worker never accepts an absolute path from the job.

- [x] **Step 1: Test input and root validation.** Reject non-x64/non-Linux platforms, unknown fields/loaders, bad metadata revisions, unsafe or conflicting existing roots, and path traversal before any network access.
- [x] **Step 2: Test loader-specific dispatch.** Verify each loader calls only its pinned adapter with the snapshot's game and loader versions; Forge/NeoForge fail with `runtime_unavailable` without trusted Java.
- [x] **Step 3: Test atomic profile publication.** Create a private temporary root through injected safe operations, write canonical directories and exact `profile.json`, publish exclusively, and prove failure leaves no visible partial profile.
- [x] **Step 4: Implement bounded install adapter.** Use existing official catalogs and installer functions; pass AbortSignal/progress hooks; map all upstream exceptions to closed error codes.
- [x] **Step 5: Test idempotency and user-data protection.** Same installed snapshot returns installed without a second download; conflicting local content is preserved and rejected; journal interruption reports reconciliation rather than re-running.
- [x] **Step 6: Run focused engine tests.** Run the install-adapter and journal test files, then `pnpm run typecheck` and `pnpm run build`.

### Task 4: Extend the desktop worker for install dispatch and renewals

**Files:**
- Modify: `minecraft/client-engine/src/desktop-job-client.ts` — decode install claims/results and renew leases while work runs.
- Modify: `minecraft/client-engine/src/desktop-agent-cli.ts` — compose both adapters.
- Modify: `minecraft/client-engine/test/desktop-job-client.test.ts` and add `test/desktop-install-job.test.ts` — renewal and dispatch.

- [x] **Step 1: Test typed install claim and result decoding.** Reject unknown job types, duplicate fields, mismatched metadata, invalid expiry, unknown result fields, and non-allowlisted errors.
- [x] **Step 2: Test bounded renewal loop.** Renew every 30 seconds using fresh signed request IDs; abort installation when renewal fails; never exceed the server's deadline or claim another job while active.
- [x] **Step 3: Implement operation dispatch.** Route only launch-existing to the launch adapter and install-profile to the install adapter; completion binds exact operation result.
- [x] **Step 4: Test install replay and secret redaction.** No credentials, absolute paths, raw error messages, or commands appear in job payloads/results; uncertain journal state never repeats installation.
- [x] **Step 5: Run desktop checks.** Windows typecheck/build pass. The complete Linux x86-64 client suite passes in Ubuntu 22.04 WSL with the native addon built from source (197 passed, 2 platform-only skips); live Vanilla artifact installation and second-run verification also pass in WSL.

### Task 5: Verify integration and preserve remaining scope

**Files:**
- Modify: `docs/MINECRAFT-CLIENT-AGENT.md`, `docs/superpowers/specs/2026-11-16-minecraft-client-launch-job-design.md`, `PLAN.md`, `CHECKLIST.md`.
- Test: Go full suite/vet, desktop tests/typecheck/build, OpenAPI YAML, and Linux user-unit verification.

- [x] **Step 1: Document install prerequisites and recovery.** Explain loader support, long-download renewal, Java requirement for Forge/NeoForge, local profile publication, interruption reconciliation, and worker revocation.
- [x] **Step 2: Run focused and full Go checks.** Run focused store/API tests, then `go test -p 1 -timeout=240s ./...` and `go vet -p 1 ./...` in WSL.
- [x] **Step 3: Run desktop checks.** Run `pnpm test`, `pnpm run typecheck`, and `pnpm run build`.
- [x] **Step 4: Verify contract and service.** Parse OpenAPI and run `systemd-analyze --user verify` on the optional desktop user service.
- [x] **Step 5: Update project status honestly.** Keep native target-device install/gameplay, Microsoft app registration, profile edit sync, account lifecycle, durable pack import, client restore, 8 GB measurement, and all other unchecked HomeOS areas open.
