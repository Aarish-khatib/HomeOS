# Minecraft Java Provisioning Job Implementation Plan

**Goal:** Queue and execute safe managed-Java installation as a signed HomeOS Minecraft worker job.

**Architecture:** Extend the existing owner-authorized Minecraft job API, SQLite queue, and signed worker claim protocol with one fixed operation. Reuse the local bounded Mojang runtime installer, but require exact local-profile/snapshot agreement and durable operation-bound retry handling.

**Tech Stack:** Go, SQLite, OpenAPI 3.1, TypeScript/Node.js, XMCL Mojang runtime metadata, Linux native safe-filesystem adapter.

## Global Constraints

- No request or job input may include a filesystem path, runtime download URL, Java component, or arbitrary command.
- Only `managed` Java with the canonical `runtime/java-<majorVersion>` target is eligible.
- Existing owner authorization, CSRF, worker proof, idempotency, lease, retention, and audit rules remain in force.
- Results and progress must be bounded, exact-schema, and free of paths, tokens, or raw installer output.
- Uncertain or failed installs must preserve non-empty invalid runtime data and retain existing files.

---

### Task 1: Extend the durable store contract and migration

**Files:** `internal/store/minecraft_client_jobs.go`, `internal/store/store.go`, `internal/store/minecraft_client_jobs_test.go`.

- [x] Add the fixed job constant and strict managed-profile input validator.
- [x] Add exact provisioned/failure result validation, fixed error codes, progress eligibility, and lease-expiry reconciliation behavior.
- [x] Add the schema migration and mixed-state migration coverage; the current store schema includes later job types beyond this plan's original migration-21 target.
- [x] Test valid/invalid managed targets, strict result fields, replay/conflict, lease expiry, audit failure, and migration with mixed states/progress.

### Task 2: Add the owner API and OpenAPI route

**Files:** `internal/api/minecraft_client_jobs.go`, `internal/api/server.go`, `internal/api/minecraft_client_jobs_test.go`, `api/openapi.yaml`.

- [x] Add the Admin/CSRF/idempotent create endpoint with stale-revision, managed-Java, worker ownership/compatibility, and queue-capacity checks.
- [x] Reuse existing claim, lease, complete, progress, cancel, and owner-read paths with type-specific validation.
- [x] Define exact request, result, error, and progress schemas and document that no host path is accepted or returned.
- [x] Test unauthorized/CSRF, stale profile, system Java, other owner/incompatible worker, replay, status redaction, and progress.

### Task 3: Implement the desktop worker operation

**Files:** `minecraft/client-engine/src/desktop-job-client.ts`, `desktop-job-journal.ts`, `desktop-agent-cli.ts`, new `desktop-java-provision-job.ts`, and related tests.

- [x] Decode only the exact new job type and profile snapshot; dispatch to the injected Java-provision adapter.
- [x] Require the held local `profile.json` to match the complete claimed snapshot before resolving the target runtime directory.
- [x] Journal the operation with job/worker/profile/input digest; allow safe retry after atomic runtime publication and reuse valid installed Java.
- [x] Renew the lease and send bounded byte progress through the existing signed progress endpoint; sanitize failure outcomes.
- [x] Test platform rejection, snapshot/path mismatch, bad target preservation, successful installation, retry/reuse, lease failure, and result validation.

### Task 4: Document, package, and qualify

**Files:** `docs/MINECRAFT-CLIENT-AGENT.md`, root `PLAN.md`, root `CHECKLIST.md`, release metadata and generated package artifacts.

- [x] Document the route/CLI behavior, fixed runtime path, retry guarantees, and remaining target qualification in `docs/MINECRAFT-CLIENT-AGENT.md` and the Minecraft release checklist.
- [x] Run Go tests/vet, OpenAPI parsing, TypeScript checks/build, and the full Ubuntu WSL client suite. Current HomeOS Go tests and vet were rechecked on 2026-11-21; the client-engine suite/typecheck/build and package evidence are recorded in `minecraft/client-engine/RELEASE-CHECKLIST.md` and `dist/RELEASE-CURRENT.md`.
- [x] Build matched amd64/arm64 HomeOS packages, validate checksums/metadata/docs, and qualify an inactive-service amd64 WSL package upgrade; the current package is `.174`. The per-user Minecraft desktop agent is installed separately from the HomeOS server package.
- [x] Record real Mojang target download, live end-to-end provisioning, and native device/gameplay as open qualification gates. They remain release gates and are not claimed complete.

## Remaining qualification

The managed-Java implementation and its automated API/agent coverage are complete. The exact operation has not been exercised through a live enrolled desktop worker against a real Mojang runtime download on the target laptop. Native Ubuntu, Microsoft sign-in/entitlement, resource measurements, and real gameplay remain open; see `minecraft/client-engine/RELEASE-CHECKLIST.md`.
