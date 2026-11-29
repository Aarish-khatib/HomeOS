# Runtime App Data Storage Inventory Implementation Plan

> **For agentic workers:** Use this plan task-by-task. Each task ends with focused verification.

**Goal:** Extend the Admin-only runtime inventory to report managed-volume state and safe presence status for manifest-declared secret files.

**Architecture:** Reuse the encrypted app-backup manager's exact manifest binding and volume ownership/path checks. Expose typed read-only HostRPC observations; the root helper checks secret metadata without opening values or creating paths. The API independently matches both result arrays to the installed manifest and returns logical names/statuses only.

**Tech Stack:** Go, SQLite-backed app metadata, Unix-socket HostRPC, Docker CLI, OpenAPI 3.1, Debian packages.

## Global Constraints

- Only a global Owner or Admin may read household runtime storage evidence.
- The host helper receives a digest-matched installed manifest and performs read-only Docker inspection.
- The operation must not stop/start apps or read their volume contents.
- Response statuses are exactly `verified`, `missing`, and `unverified`; helper failures return no partial response.
- Responses never include host/container paths, labels, secrets, file names, or raw runtime errors.
- The existing `/api/v1/data-inventory` contract remains unchanged.
- Secret presence checks never create directories or read secret bytes; missing paths report `unset`, while unsafe permissions or symlinks fail closed.

---

### Task 1: Implement bounded volume observation in appbackup

- [x] Implement `Manager.ObserveStorage` and cover verified, missing, and mismatched-volume results.

**Files:**
- Modify `internal/appbackup/backup_linux.go`
- Modify `internal/appbackup/backup_linux_test.go`

Add `Manager.ObserveStorage(ctx, app)` that validates the stored manifest digest, lists Docker volume names once, and reuses `inspectVolume` and `verifyVolume` for expected managed volumes. Report empty output for apps without persistent storage. Cover verified, missing, and present-but-unverified cases with the existing fake executor; make fake `volume ls` output derive from its disposable volume root.

### Task 2: Add strict HostRPC request and response contracts

- [x] Add the fixed request, response decoder, validation limits, socket route, and protocol tests.

**Files:**
- Modify `internal/hostrpc/protocol.go`
- Modify `internal/hostrpc/client.go`
- Modify `internal/hostrpc/server.go`
- Modify HostRPC protocol/client/socket tests

Add `ReadAppStorage`, `CallAppStorage`, an `AppStorageController` method, and bounded `AppStorageInventory` JSON decoding. Validate app ID, lowercase manifest digest, observation timestamp, maximum 128 unique logical volume names, exact status enum, unknown fields, trailing JSON, and response byte cap. Route only this operation through the app-manifest verifier and controller; do not acquire a mutation lock or change runtime state.

### Task 3: Wire the privileged controller

- [x] Wire the host controller to the existing managed-volume verifier and return only bounded logical results.

**Files:**
- Modify `cmd/homeos-host/main.go`
- Modify host-helper controller tests

Use the configured appbackup manager to obtain observations. Marshal only the typed logical response with UTC observation time and the digest of the requested manifest. Do not pass Docker output or host error text to the API.

### Task 4: Add the global Admin API and contract

- [x] Add the Admin-only audited endpoint, OpenAPI schemas, governance documentation, and API redaction/error tests.

**Files:**
- Create `internal/api/data_storage.go`
- Create `internal/api/data_storage_test.go`
- Modify `internal/api/server.go`
- Modify `api/openapi.yaml`
- Modify `docs/DATA-GOVERNANCE.md`

Register `GET /api/v1/apps/{appID}/data-storage`. Require signed-device authentication and global Owner/Admin authorization, verify the stored manifest digest, write the audit event before helper access, use one fixed HostRPC call, validate app ID/digest in the response, and return no partial results. Add a documented bounded response schema and safe errors. Test role denial, audit failure, stale/mismatched helper output, host failure, exact success response, and path/content redaction.

### Task 5: Extend the evidence to manifest-declared secrets

- [x] Add side-effect-free secret-file presence checks, bounded sorted HostRPC entries, exact manifest matching, API schema and documentation.

**Files:**
- Modify `internal/appsecrets/store.go` and tests
- Modify `internal/hostrpc/protocol.go` and tests
- Modify `cmd/homeos-host/main.go`
- Modify `internal/api/data_storage.go` and tests
- Modify `api/openapi.yaml`, `docs/DATA-GOVERNANCE.md`, and `docs/DATA-MAP.md`

Return only `set`/`unset` for deduplicated secret names declared by the installed manifest. The helper must verify safe directory/file types and exact modes without opening secret content; HomeOS rechecks canonical ordering and exact manifest membership.

### Task 6: Verify and package

- [x] Focused tests, full Go tests, vet, OpenAPI parse, package checks, doc comparisons, systemd verification, and inactive-service WSL upgrade passed for `.149`.

Run appbackup/HostRPC/host-helper/API suites, full Go tests and vet, and OpenAPI parsing. Build `.149` amd64/arm64 packages, verify checksums and metadata, compare packaged governance/API docs, verify units, and upgrade the inactive Ubuntu 24.04 WSL package while checking the database hash and service states. Record native Ubuntu and target-device qualification as open.
