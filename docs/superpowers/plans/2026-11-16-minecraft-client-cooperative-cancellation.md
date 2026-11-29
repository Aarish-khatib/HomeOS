# Minecraft Client Cooperative Cancellation Implementation Plan

> **For agentic workers:** Implement the typed cooperative cancellation design in this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Allow HomeOS owners to request and confirm cancellation of long-running Minecraft profile installation, managed-Java provisioning, and Modrinth pack-import jobs.

**Architecture:** Store a cancellation flag on the existing durable job row. Owner cancellation immediately finishes queued jobs but marks eligible leased jobs as cancel-requested. The signed lease-renewal response carries that flag; the desktop aborts its existing engine signal, waits for cleanup, and submits a strict cancelled result that the store accepts only after a request was recorded.

**Tech Stack:** Go 1.27, SQLite schema migration, HomeOS worker Ed25519 proof and lease protocol, TypeScript/Node desktop agent, OpenAPI 3.1, Debian packaging.

## Global Constraints

- Only `minecraft.client.install-profile`, `minecraft.client.provision-java`, and `minecraft.client.import-modrinth-pack` may be cooperatively cancelled after lease.
- The desktop remains responsible for its local files and confirms cancellation only after its adapter returns from cleanup.
- A `cancel-requested` reply is not proof that work has stopped.
- Do not revoke the active lease, repeat an uncertain operation, add arbitrary worker operations, or expose paths, tokens, or raw errors.
- Preserve existing 30-second renewals, two-minute lease duration, four-hour maximum, worker proof replay protection, and owner/device authorization.

---

### Task 1: Add durable cancellation state and strict terminal handling

**Files:**
- Modify: `homeos/internal/store/store.go` — schema version and migration.
- Modify: `homeos/internal/store/minecraft_client_jobs.go` — job scan/create/claim/lease/cancel/completion validation.
- Modify: `homeos/internal/store/minecraft_client_jobs_test.go` — migration, cancellation, lease and result tests.

**Interfaces:**
- Add `CancelRequested bool` to `MinecraftClientJob`; the database column is `cancel_requested INTEGER NOT NULL DEFAULT 0 CHECK(cancel_requested IN (0,1))`.
- Change `ExtendMinecraftClientJobLease(...)` to return `(time.Time, bool, error)` for `(expiry, cancelRequested, error)`.
- Change `CancelMinecraftClientJob(...)` to return `("cancelled"|"cancel-requested", error)`.
- Cancelled worker result is exactly `{status:"cancelled", instanceId:string}` with no error code.

- [x] Write migration tests from the current schema with queued, leased, terminal, and progress-bearing rows; all migrated rows get `cancel_requested=false`.
- [x] Write store tests proving queued work is cancelled immediately; leased install/provision work is flagged; leased short operations conflict; repeated owner requests remain safe; and the cancellation audit commits with the state transition. Retries return the existing cancelled/requested state; an audit failure rolls back the state change.
- [x] Write lease tests proving a pending request consumes worker proof, returns the unchanged lease expiry and `cancelRequested=true`, and never extends the lease.
- [x] Write completion tests proving `{status:"cancelled"}` is rejected without a stored request, accepted with the request, and a valid success result can still win if it races with the request.
- [x] Implement the schema migration, scan/create/claim field handling, cancellation state transition, renewal response, and strict result-to-terminal-state mapping.
- [x] Run `go test ./internal/store -run 'MinecraftClientJob|WorkerValidationAndSchemaMigration' -count=1` in Ubuntu 24.04 WSL.

### Task 2: Expose truthful owner and worker API responses

**Files:**
- Modify: `homeos/internal/api/minecraft_client_jobs.go` — cancel and lease renewal handlers/status DTO.
- Modify: `homeos/internal/api/server.go` — repository interface signature.
- Modify: `homeos/internal/api/minecraft_client_jobs_test.go` and `homeos/internal/api/minecraft_client_profile_install_test.go` — HTTP contracts.
- Modify: `homeos/api/openapi.yaml` — cancel, status, renewal, completion schemas.

**Interfaces:**
- Owner cancel returns `{jobId,state}` where state is `cancelled` for queued work or `cancel-requested` for a leased cancellable operation.
- Owner job status adds `cancelRequested:boolean`.
- Lease renewal returns exactly `{leaseExpiresAt,cancelRequested}`.
- Completion accepts the cancelled result only under the store rule from Task 1.

- [x] Test owner permission and CSRF, queued cancel, accepted leased install/provision cancel, rejection for leased short jobs, and idempotent retry without leaking lease data.
- [x] Test lease response includes `cancelRequested=false` with a future renewal and `true` with the original expiry after owner request.
- [x] Implement response DTOs and status propagation; preserve audit-before-state mutation.
- [x] Update OpenAPI schemas and descriptions to distinguish request acceptance from completed cancellation.
- [x] Run focused Minecraft API tests and parse the OpenAPI YAML.

### Task 3: Stop desktop work and acknowledge after cleanup

**Files:**
- Modify: `homeos/minecraft/client-engine/src/desktop-job-client.ts` — typed renewals and cancel outcomes.
- Modify: `homeos/minecraft/client-engine/test/desktop-job-client.test.ts`, `desktop-install-job.test.ts`, and `desktop-java-provision-job.test.ts` — cancellation tests.
- Modify: `homeos/minecraft/client-engine/src/desktop-install-adapter.ts` and `desktop-java-provision-adapter.ts` only if current abort paths fail to finish cleanup before returning.

**Interfaces:**
- Worker renewal parser requires exactly `leaseExpiresAt` and `cancelRequested`.
- Cancel acknowledgement uses the existing signed completion endpoint and exact result `{status:"cancelled",instanceId}`.
- `safeOutcome` emits cancelled only when the renewal loop observed the server flag; local shutdown and transport failure remain uncertain.

- [x] Test cancellation response aborts the active install/Java signal and allows adapter cleanup to finish before completion is submitted.
- [x] Test normal renewals, missing/extra response fields, malformed booleans, cancellation without a request, and completion replay behavior.
- [x] Implement cancellation propagation while keeping ordinary lease renewal and progress reporting unchanged.
- [x] Run focused client job suites, full `pnpm test`, typecheck, and production build. Windows reports 147 passed, 88 Linux-only skips; native Linux client suite execution still requires Linux-compatible Node dependencies.

### Task 4: Document and release

**Files:**
- Modify: `homeos/docs/MINECRAFT-CLIENT-AGENT.md`, `homeos/docs/OPERATIONS.md`, `homeos/docs/SECURITY.md`, `PLAN.md`, and `CHECKLIST.md`.

- [x] Explain that leased install/Java/Modrinth-import cancellation is cooperative and confirmed only after desktop cleanup; document offline/uncertain outcomes.
- [x] Run all Go package tests and vet, full desktop checks, and OpenAPI parsing. Full Go tests/vet pass in Ubuntu 24.04 WSL; current Windows desktop checks pass with the platform skips above.
- [x] Record native Linux desktop and interrupted-device qualification as remaining release gates.
- [x] Rebuild matched `.127` amd64/arm64 Debian packages from the current source; verify both SHA-256 sidecars and Debian metadata, compare packaged OpenAPI/WORKERS/OPERATIONS/SECURITY docs, verify packaged systemd units, and upgrade `.126` to `.127` in Ubuntu 24.04 WSL with a clean `dpkg --audit`, unchanged metadata DB hash, and all HomeOS units inactive/disabled.
