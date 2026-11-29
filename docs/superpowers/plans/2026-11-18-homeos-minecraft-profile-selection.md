# HomeOS Minecraft Server Profile Selection Implementation Plan

> **For agentic workers:** Implement each task in sequence. Keep service start separate from profile selection.

**Goal:** Expose Hearthside's existing safe profile-selection flow through an authenticated, explicitly confirmed HomeOS API.

**Architecture:** HomeOS binds the profile ID and identical confirmation into a fixed HostRPC operation. The root helper calls the private Hearthside Unix socket, which invokes the existing profile-selection routine under Hearthside's action lock and returns sanitized profile summaries. Selection requires the server stopped, makes a safety backup, runs readiness preflight, rolls back selection on failure, and never starts the server.

**Tech Stack:** Go API/HostRPC, Python Hearthside adapter/socket, SQLite-backed audit, OpenAPI 3.1, Debian packages.

## Global Constraints

- Require the `minecraft` Admin grant, enrolled-device proof, CSRF proof, and exact body/path confirmation.
- Accept only the fixed `minecraft-select-profile` / `select-profile` operations and a validated profile ID; never accept a path, unit, command, or arbitrary route.
- Keep the service stopped throughout the operation and do not auto-start it.
- Reuse Hearthside's existing safety backup, atomic selection, readiness preflight, and rollback semantics.
- Return no directory paths, Java arguments, credentials, world contents, or process output.
- Bound socket and API calls to 31 minutes.

---

### Task 1: Strict typed HostRPC contract

**Files:**
- Modify: `homeos/internal/hostrpc/protocol.go`
- Modify: `homeos/internal/hostrpc/client.go`
- Modify: `homeos/internal/hostrpc/server.go`
- Test: `homeos/internal/hostrpc/protocol_test.go`
- Test: `homeos/internal/hostrpc/server_linux_test.go` and protocol/client tests

**Interfaces:**
- Add `SelectMinecraftProfile` operation, `MinecraftProfileID`, and `MinecraftProfileConfirmation` fields.
- Extend `MinecraftController` with `SelectMinecraftProfile(context.Context, string, string) ([]byte, error)`.
- Bind both IDs through the existing fixed-operation client call.

- [x] Write tests for valid equal IDs, mismatch, invalid ID, fields on other operations, and fixed dispatch.
- [x] Run focused HostRPC tests and confirm the new contract fails before implementation.
- [x] Implement strict validation and dispatch only to `MinecraftController.SelectMinecraftProfile`.
- [x] Run focused HostRPC tests.

### Task 2: Hearthside socket request and profile switch

**Files:**
- Modify: `Minecraft server/homeos_adapter/control_socket.py`
- Modify: `Minecraft server/launcher/serverkit.py`
- Test: `Minecraft server/tests/test_homeos_control.py`
- Test: existing Hearthside profile-selection tests under `Minecraft server/tests/`

**Interfaces:**
- Socket request: `{"version":1,"requestId":"<32 lowercase hex>","operation":"select-profile","profileId":"<valid ID>","confirmProfileId":"<same valid ID>"}`.
- Socket result: `profiles` containing the existing sanitized profile shape.
- Inject a `select_profile(profile_id, confirmation_id)` callback into `HomeOSControlSocket`.

- [x] Test strict request fields, ID format, exact confirmation, root-only peer, and sanitized response.
- [x] Extract the local API switch behavior into a reusable function; the HomeOS path requires the service to be fully inactive.
- [x] Invoke that function from both the local dashboard handler and the private socket callback; ensure no-op selection skips backup and no branch starts systemd.
- [x] Add failure-path tests for running-service refusal, backup failure, readiness failure with previous-selection rollback, and successful selection.
- [x] Run focused Hearthside control and profile tests.

### Task 3: Host-side socket controller

**Files:**
- Modify: `homeos/internal/minecraft/hearthside/backups.go`
- Modify: `homeos/internal/minecraft/hearthside/control.go`
- Test: `homeos/internal/minecraft/hearthside/backups_test.go`

**Interfaces:**
- Implement `SystemdController.SelectMinecraftProfile(ctx, profileID, confirmationID)`.
- Return a versioned profile-list envelope after validating its bounded schema and confirming exactly one active profile matches `profileID`.

- [x] Test exact socket request, confirmation mismatch rejection before dial, malformed result rejection, and target-not-active rejection.
- [x] Implement the bounded call using the 31-minute profile-operation timeout.
- [x] Run focused Hearthside Go tests.

### Task 4: Authenticated API endpoint and audit

**Files:**
- Modify: `homeos/internal/api/minecraft_backups.go`
- Modify: `homeos/internal/api/server.go`
- Modify: `homeos/internal/api/server_test.go`
- Modify: `homeos/api/openapi.yaml`

**Interfaces:**
- `POST /api/v1/modules/minecraft/server-profiles/{profileID}/select`
- Exact request schema: `{ "confirmProfileId": "<path profileID>" }`.
- Success returns `{moduleId, selectedProfile, completed, completedAt}` with sanitized profile fields only.

- [x] Test no grant, viewer grant, missing CSRF, invalid/mismatched profile ID, audit failure, host failure, success, and active-profile reconciliation after retry.
- [x] Implement Admin/device/CSRF authorization, intent audit before HostRPC, fixed public error mapping, bounded timeout, and completion audit.
- [x] Add OpenAPI path, request, and response schemas and parse the document.
- [x] Run focused API tests.

### Task 5: Documentation, release packages, and end-to-end verification

**Files:**
- Modify: `homeos/docs/MINECRAFT.md`
- Modify: `Minecraft server/homeos_adapter/README.md`
- Modify: `PLAN.md`
- Modify: `CHECKLIST.md`
- Modify: `homeos/dist/RELEASE-CURRENT.md`
- Modify: `Minecraft server/scripts/build_deb.py` and release docs if the Hearthside payload contract changed.

- [x] Document authorization, confirmation, safety backup, rollback, stopped-service behavior, retry reconciliation, and the fact that selection never starts the game.
- [x] Run the full HomeOS Go suite and `go vet`; run the full Hearthside Python suite.
- [x] Build and verify matched HomeOS amd64/arm64 packages; upgrade the disposable Ubuntu 24.04 WSL installation while confirming its DB is unchanged and units remain inactive.
- [x] Build Hearthside only if its packaged adapter or launcher payload changed; inspect and import-check the extracted package.
- [x] Record evidence and leave native hardware/gameplay qualification open.
