# Minecraft Install Progress Implementation Plan

> **For agentic workers:** Implement the checked tasks in order, reviewing each independently.

**Goal:** Report bounded Minecraft install progress from a paired desktop to the job owner.

**Architecture:** Persist the latest validated progress independently of job results and expose it through the owner status projection. The desktop reports a small typed payload through the existing signed worker proof mechanism, bound to the live job lease.

**Tech Stack:** Go, SQLite, HTTP/OpenAPI, TypeScript, Node test runner, existing HomeOS worker proof and job lease protocol.

## Global Constraints

- Only `minecraft.client.install-profile` and `minecraft.client.provision-java` jobs report progress.
- Progress contains a finite phase and optional bounded integer counters; no free-form worker text or filesystem data.
- File counts are capped at 100,000 and total bytes at 8 GiB, matching the existing installer ceilings.
- A progress update never extends a lease or changes terminal job result/retention timestamps.
- UI and UX are out of scope.

---

### Task 1: Persist validated progress under the current lease

**Files:** `homeos/internal/store/store.go`, `homeos/internal/store/minecraft_client_jobs.go`, and their tests.

**Interfaces:** Add a typed progress value and a store operation that accepts job ID, worker ID, lease token, and progress. Require an active install job and current unexpired lease; preserve proof nonce transactional semantics at the API layer.

- [x] Add schema migration for bounded progress JSON and its separate timestamp, preserving existing job data across migrations.
- [x] Validate finite phases, exact fields, safe integer counters, counter consistency, and hard byte/file ceilings.
- [x] Add store tests for valid writes, unsupported job types, wrong worker/token, expired/replaced leases, rate limits, and unchanged job/terminal timestamps.

### Task 2: Expose signed worker endpoint and owner projection

**Files:** `homeos/internal/api/minecraft_client_jobs.go`, `homeos/internal/api/server.go`, API tests, and `homeos/api/openapi.yaml`.

**Interfaces:** Add one proof-protected worker POST route; consume proof nonce and validate owner, worker, job, live lease, and bounded JSON before storing. Add only sanitized progress and timestamp to owner job status.

- [x] Reject malformed, oversized, unknown-field, invalid-phase, inconsistent, stale, replayed, and unsupported-job reports.
- [x] Test that only the job owner sees progress and that secrets/private input remain absent.
- [x] Document request/response schemas, proof headers, job types and limits in OpenAPI.

### Task 3: Thread progress through the desktop install path

**Files:** `homeos/minecraft/client-engine/src/desktop-install-adapter.ts`, `desktop-job-client.ts`, installer callback surfaces, and their tests.

**Interfaces:** Give the install adapter an optional `(progress) => Promise<void>` callback and define one shared strict progress type. The runner posts it on the existing signed worker transport with a separate progress route.

- [x] Emit phase transitions for preparing, downloading/installing, publishing, and verifying.
- [x] Coalesce count updates while immediately sending phase changes.
- [x] Do not fail local installation if a progress report fails; preserve lease renewal, cancellation, journaling, and terminal result behavior.
- [x] Test report payloads, coalescing, failure isolation, lease renewal, cancellation, and terminal completion for install and Java provisioning jobs.

### Task 4: Verify integration and update operator documentation

**Files:** `homeos/docs/MINECRAFT-CLIENT-AGENT.md`, `homeos/docs/MINECRAFT.md`, and root `PLAN.md`/`CHECKLIST.md`.

- [x] Run focused Go store/API tests and full Go tests/vet in Ubuntu 24.04 WSL.
- [x] Run client typecheck/build and focused desktop install/Java progress tests. An isolated Linux x86-64 dependency tree with the native filesystem adapter built reports 295 passed, 0 failed, 4 environment skips; Windows-hosted client tests report 147 passed, 0 failed, 88 Linux-only skips.
- [x] Record completed implementation and remaining external qualification: real account/app registration, gameplay, native target laptop, resource budget, and target-device worker pairing.
