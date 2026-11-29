# Assistant App Lifecycle Actions Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let authorized assistant turns queue explicit app start/stop/restart requests through HomeOS lifecycle jobs.

**Architecture:** Add one strictly typed assistant tool in the API layer. It rechecks app-scoped `Operate` authorization, records request intent, and submits through the existing durable lifecycle engine; the assistant model never accesses the host helper directly.

**Tech Stack:** Go, existing HomeOS assistant broker, authorization manager, SQLite audit repository, lifecycle jobs, OpenAPI YAML.

## Global Constraints

- Keep every model tool argument a strict bounded JSON object with `additionalProperties: false`.
- Recheck current enrolled-device and app-scoped permission at execution time.
- Permit only `start`, `stop`, and `restart`; never expose `remove`, install, update, arbitrary commands or host access.
- Record intent before queue submission; report only job ID and queued state, never claim execution completed.
- Never return a tool result when its required audit write fails.

---

### Task 1: Add lifecycle action tool tests

**Files:**
- Modify: `homeos/internal/api/assistant_test.go`

**Interfaces:**
- Consumes the existing test API request signer, `assistant.Tool`, app repository, and role-grant setup.
- Produces tests for the single `request_app_action` tool contract.

- [x] Test that a caller with an app-scoped operator grant receives the tool and can queue `restart` for an installed app.
- [x] Test that a viewer does not receive the tool; a revoked operator grant is rejected when the tool callback runs.
- [x] Test strict argument parsing rejects unknown fields, missing fields, `remove`, and an invalid app ID; assert no job is created.
- [x] Test that a missing app and failed pre-submit audit prevent job submission, while a durable queued job remains visible to the caller if the supplementary post-submit audit fails.
- [x] Test the tool result contains only `appId`, `operation`, `jobId`, and `state`; the API returns a typed action item separately from generated prose.

### Task 2: Implement the fixed authorized action

**Files:**
- Modify: `homeos/internal/api/assistant.go`
- Modify: `homeos/internal/assistant/client.go`

**Interfaces:**
- Consumes: `jobs.Engine.Submit(ctx, appID, requestKey, operation, actor)` and `authz.Manager.Authorize(ctx, subject, deviceID, appID, authz.Operate)`.
- Produces: `request_app_action` with the exact input shape and an accepted job summary.

- [x] Add the tool only if the jobs engine exists and at least one installed app is operable by the caller; recheck the exact requested app grant inside `Run`.
- [x] Parse exactly `{appId, operation}` and reject anything outside `start|stop|restart` before repository or job effects.
- [x] Load the app using its validated ID and write a durable intent audit before generating a cryptographically random 24-byte hex idempotency key and submitting the lifecycle job.
- [x] Write a separate queued/queue-failed audit outcome; require the pre-submit intent audit, but preserve and return a durable job ID if only the supplementary post-submit audit fails.
- [x] Select the model system instruction from the actual tool set: read-only mode has the existing no-state-change language; action mode allows only a direct user-requested start/stop/restart and requires describing the result as queued until status confirms completion.

### Task 3: Update API contract and operations/security docs

**Files:**
- Modify: `homeos/api/openapi.yaml`
- Modify: `homeos/docs/SECURITY.md`
- Modify: `homeos/docs/OPERATIONS.md`
- Modify: `CHECKLIST.md`

**Interfaces:**
- Consumes the current `/assistant/turn` request/result schema and job status route.
- Produces updated tool behavior documentation with explicit scope limits.

- [x] Document that tools are permission-scoped and that the only mutating assistant action queues start/stop/restart under current `Operate` grant; updates, removal, direct runtime access, and job completion are excluded.
- [x] Describe request and outcome audit events and how to inspect the returned job through `GET /api/v1/jobs/{jobID}`.
- [x] Update the Jarvis checklist to state app lifecycle requests are available while install/update, repair, voice, and workload scheduling remain open.

### Task 4: Verify the feature

**Files:**
- Verify: `homeos/internal/api/assistant_test.go`, `homeos/internal/assistant/client_test.go`, and full Go package suite.

**Interfaces:**
- Consumes the completed API tool and test changes.
- Produces passing focused/full tests, vet, and OpenAPI parse evidence.

- [x] Run focused assistant/API tests and fix failures.
- [x] Run `go test ./...` and `go vet ./...` with the project Go 1.27 toolchain.
- [x] Parse the OpenAPI document as valid OpenAPI 3.1 (69 paths) and verify `/assistant/turn` still documents session, device-proof, and CSRF requirements.
- [x] Build/verify/install `.85` and record the behavior plus remaining AI release gates in `PLAN.md`.
