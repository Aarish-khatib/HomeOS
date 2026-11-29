# HomeOS Minecraft backup listing and restore Implementation Plan

> **For agentic workers:** Implement inline in task order. Steps use checkbox syntax for tracking.

**Goal:** Add authenticated HomeOS backup listing and explicitly confirmed restore for Hearthside while keeping all archive and world access in the existing Minecraft service account.

**Architecture:** HomeOS exposes typed module API routes and sends fixed operations over its existing peer-UID-checked HostRPC socket. The root helper connects to a second private Unix socket owned by the Hearthside dashboard process; that process calls the existing list and restore functions while holding its shared dashboard lock. A dedicated system group grants only socket traversal/connection to the two service processes.

**Tech Stack:** Go 1.27, Python 3.10+, Unix domain sockets, systemd, existing Hearthside `serverkit.py` backup resolver and restore routine.

## Global Constraints

- Do not change UI/UX files or visual flows.
- Do not grant `homeosd` direct access to Minecraft files, backup mounts, or archives.
- Do not accept caller-provided paths, shell commands, systemd unit names, or raw storage mountpoints.
- `homeos-host.service` receives `homeos-minecraft-control`, never `homeos-backup-read`.
- The dedicated group must have no ordinary account members; grant it through systemd service configuration only.
- Restore requires an exact matching confirmation ID and an authenticated module-admin request with a pre-operation audit event.
- Keep the existing HomeOS and backup-timer disabled-by-default installation behavior.
- Document that restore is recoverable from ordinary exceptions but power-loss recovery across every directory rename is not yet qualified.

---

### Task 1: Add the private Hearthside control socket

**Files:**
- Modify: `../Minecraft server/launcher/serverkit.py`
- Create: `../Minecraft server/tests/test_homeos_control.py`
- Modify: `../Minecraft server/systemd/minecraft-server-kit-ui.service`
- Modify: `../Minecraft server/install.sh`

**Interfaces:**
- `backup_id(storage_id: str, name: str) -> str` returns the lowercase 32-hex SHA-256 prefix of `storage_id + NUL + name`.
- Control request schema: `{version: 1, requestId: 32-hex, operation: "list-backups"}` or `{version: 1, requestId: 32-hex, operation: "restore-backup", backupId: 32-hex, confirmBackupId: same}`.
- List response rows contain only `{backupId, name, location, sizeBytes, modified}`; cap the response at 128 rows and 64 KiB.
- Socket path: `/run/minecraft-server-kit-control/control.sock`; mode `0660`, owner `minecraft-kit`, group `homeos-minecraft-control`.

- [x] Write failing tests for backup ID stability/uniqueness, strict request schemas, size limits, peer UID rejection, sanitized list output, stale ID rejection, exact confirmation and serialized restore dispatch.
- [x] Run the new tests against temporary directories and injected backup/service functions; verify the expected initial failures.
- [x] Implement the same-process threaded Unix socket listener and start it beside the existing dashboard server. Validate peer credentials with `SO_PEERCRED`; serialize every socket request with the existing `ACTION_LOCK`; rely on `restore_backup`'s existing cross-process lock for archive writers.
- [x] Resolve a restore ID by re-enumerating `list_backups`, match exactly one current entry, and call `restore_backup(name, storage_id)` only after exact confirmation equality.
- [x] Restrict and safely remove only a socket inode owned by the current service; reject symlinked, non-socket, or unexpected-owner paths.
- [x] Create the empty system group in the Hearthside installer and add only the dashboard service's supplementary membership. Configure a private runtime directory with group traversal and strict socket mode.
- [x] Run the focused Python tests and `python3 -m compileall` on touched modules.

### Task 2: Add strict HostRPC backup operations

**Files:**
- Modify: `internal/hostrpc/protocol.go`
- Modify: `internal/hostrpc/protocol_test.go`
- Modify: `internal/hostrpc/server.go`
- Modify: `internal/hostrpc/server_linux_test.go`
- Modify: `internal/minecraft/hearthside/control.go`
- Create: `internal/minecraft/hearthside/backups.go`
- Create: `internal/minecraft/hearthside/backups_test.go`

**Interfaces:**
- Add operations `ListMinecraftBackups` and `RestoreMinecraftBackup`.
- Add request fields `MinecraftBackupID` and `MinecraftRestoreConfirmation`; reject either field on all unrelated operations.
- Extend `MinecraftController` with `ListMinecraftBackups(context.Context) ([]byte, error)` and `RestoreMinecraftBackup(context.Context, string, string, string) error`.
- Go socket client dials only the constant socket path, uses a 15-second list timeout and 31-minute restore timeout, checks Unix peer credentials only on the server side, sends one strict JSON frame, and decodes a bounded versioned response.
- Decode backup rows strictly and validate the opaque ID, exact basename format, display-label bounds, positive size, and RFC3339 timestamp before returning them to the API.

- [x] Write protocol tests for accepted list/restore inputs, missing confirmation, mismatch, malformed IDs, unexpected payload fields and valid operation timestamps.
- [x] Write fake Unix server tests for bounded connection, request ID match, oversize/malformed response and unavailable socket.
- [x] Implement fixed socket path and operation allowlists; never pass through user-provided command, unit, path or mountpoint.
- [x] Add tests for fixed systemctl mappings continuing to work and for backup operations reaching only the typed socket client.
- [x] Run `go test ./internal/hostrpc ./internal/minecraft/hearthside` in Ubuntu WSL.

### Task 3: Add authenticated HomeOS API routes and audit

**Files:**
- Modify: `internal/api/server.go`
- Modify: `internal/api/minecraft_profiles.go` or create `internal/api/minecraft_backups.go`
- Modify: `internal/api/server_test.go`
- Modify: `api/openapi.yaml`

**Interfaces:**
- Add `GET /api/v1/modules/minecraft/backups`, requiring the `minecraft` read grant and returning only the validated backup list.
- Add `POST /api/v1/modules/minecraft/backups/{backupID}/restore`, requiring the `minecraft` admin grant, CSRF protection, JSON `{confirmBackupId: string}`, and byte-for-byte matching route/body IDs.
- The restore API writes `minecraft.backup.restore.request` audit before HostRPC and `minecraft.backup.restore` outcome audit after HostRPC. If the request audit fails, the host is not called.
- Restore remains synchronous with a 32-minute deadline independent of browser disconnect after accepting the audited request; all errors exposed to the client are fixed sanitized codes/messages.

- [x] Write failing API tests for read/admin authorization, CSRF, malformed/unknown body fields, mismatched route/body confirmation, no-host, audit failure before call, restore failure, success and audit failure after completion.
- [x] Implement backup list response and restore route with exact ID validation and bounded context.
- [x] Ensure both audit rows identify actor/device and the opaque ID without recording archive paths or content.
- [x] Update OpenAPI with schemas, error codes, security grants, CSRF and audit behavior.
- [x] Run API and package tests; parse OpenAPI YAML.

### Task 4: Provision the socket group and package systemd changes

**Files:**
- Modify: `deploy/systemd/homeos-host.service`
- Modify: `deploy/build-deb.sh`
- Modify: `internal/minecraft/hearthside` unit verification tests as needed

- [x] Add `homeos-minecraft-control` as a system group in package setup; fail installation if it has persistent ordinary members.
- [x] Add only `SupplementaryGroups=homeos-minecraft-control` to `homeos-host.service` and install/reload it through the existing package path. Keep `homeos-backup-read` absent.
- [x] Verify upgrade behavior with HomeOS services initially inactive and confirm install does not enable/start HomeOS, its backup scheduler, or timers.
- [x] Build matched amd64/arm64 packages, inspect payload and mode/group metadata, validate checksum sidecars, and run `systemd-analyze verify` for HomeOS and Hearthside units in WSL.

### Task 5: Document limits and qualify integration

**Files:**
- Modify: `docs/MINECRAFT.md`
- Modify: `docs/OPERATIONS.md`
- Modify: `docs/SECURITY.md`
- Modify: `docs/RECOVERY.md`
- Modify: `../Minecraft server/homeos_adapter/README.md`
- Modify: root `CHECKLIST.md` and `PLAN.md`

- [x] Document the list/restore API and grants, exact confirmation, data boundaries, socket group and audit trail.
- [x] Document safety-copy/rollback behavior, recovery steps when Hearthside reports incomplete recovery, and the unqualified power-loss rename boundary.
- [x] Run the Hearthside Python suite, full Go command/internal tests, `go vet`, OpenAPI parsing and package verification.
- [x] Install the package in Ubuntu 24.04 WSL only with HomeOS services/timer left inactive; validate group membership, socket path/mode/peer checks with a disposable fake Hearthside control listener.
- [x] Record native Ubuntu, real backup restore, active-world readiness/rollback, crash/power-loss and target-device validation as release gates.
