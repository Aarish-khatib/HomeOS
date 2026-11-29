# Household Data Inventory Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Execute this plan task-by-task with review checkpoints. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Add signed app data-practice declarations and a paginated Owner/Admin inventory that labels all declarations as unverified and reports missing or invalid manifests explicitly.

**Architecture:** Keep declarations in the existing signed app manifest v1 and derive inventory pages from installed app rows, so no database migration or new runtime is needed. A separate authenticated API route performs a global Owner/Admin check, seals subject/device-bound cursors using the existing session codec, and writes a read audit before returning data.

**Tech Stack:** Go 1.27, JSON Schema draft 2020-12, SQLite repository interface, Go `net/http`, OpenAPI 3.1, standard HomeOS test helpers.

## Global Constraints

- Manifest v1 remains backward compatible; missing `dataDeclarations` means `not_declared`.
- Cap data declarations at 32 per manifest, locations at 8 per declaration, and external processors at 8 per declaration.
- Inventory pages contain at most 100 rows; default page size is 50.
- Only Owner/Admin global authorization may read this household-wide endpoint.
- Every declared row says `publisher_declared_unverified`; no row claims verified storage or completed export, retention, or deletion.
- Return logical service, volume, secret-name, and provider references only; never return host paths, container paths, raw manifests, secrets, config contents, or error details.
- Do not add a database migration, change app runtime behavior, install unsigned packages, or implement UI.
- Audit the read before writing the response; an audit failure returns no inventory data.

---

### Task 1: Add bounded data declarations to manifest v1

**Files:**
- Modify: `internal/manifest/manifest.go`
- Modify: `internal/manifest/schema-v1.json`
- Modify: `internal/manifest/manifest_test.go`
- Modify: `catalog/starter/manifests/*.json` only if publisher evidence supports each declaration; do not change accepted signed bundles without the release key

**Interfaces:**
- `Manifest.DataDeclarations []DataDeclaration` is optional.
- `DataDeclaration` fields are `id`, `class`, `description`, `purpose`, `locations`, `sensitivity`, `retention`, `export`, `deletion`, and `externalProcessors`.
- `DataLocation` is one of `managed-volume`, `app-secret`, `container-ephemeral`, or `external-provider`; each kind permits only its matching logical reference fields.

- [x] Add a compatibility test proving an existing manifest without `dataDeclarations` still parses.
- [x] Add a valid fixture with a managed volume, a logical secret, and an external provider; assert the typed declaration values round-trip.
- [x] Add table-driven rejection cases for duplicate dataset IDs, unknown class/location/policy values, nonexistent service/volume/secret references, mismatched location fields, host paths, oversized lists/strings, and unknown JSON fields.
- [x] Add schema definitions and typed fields with the exact caps and enums from the design; keep the property optional.
- [x] Extend `Manifest.Validate` to enforce uniqueness and cross-reference each declared service, storage mount, and logical secret without reading any secret value.
- [x] Run `go test ./internal/manifest ./internal/catalog -count=1` and confirm old signed package fixtures still verify.

### Task 2: Build inventory rows and a stable opaque cursor

**Files:**
- Create: `internal/api/data_inventory.go`
- Create: `internal/api/data_inventory_test.go`
- Modify: `internal/api/server.go` only for route registration and handler delegation

**Interfaces:**
- `GET /api/v1/data-inventory?limit=<1..100>&cursor=<opaque>` returns `{snapshotDigest, items, nextCursor}`.
- A declared item includes app ID/state/provenance, declaration metadata, logical locations, and `evidenceStatus: publisher_declared_unverified`.
- Apps with no declarations yield one row with `declarationStatus: not_declared`; invalid stored manifests yield one row with `declarationStatus: manifest_invalid` and no raw error.
- Cursor claims bind version, subject, device ID, snapshot digest, app ID, and declaration ID with `sessions.SealOpaque("data-inventory-cursor-v1", ...)`.

- [x] Test deterministic ordering, default limit 50, max limit 100, correct next cursor, and an empty final page.
- [x] Test that a cursor from another subject/device is rejected and malformed/oversized/repeated query parameters fail closed.
- [x] Test that changing an app state, package digest, or manifest between pages returns a fixed `inventory_changed` conflict and no partial page.
- [x] Implement a flattened, bounded row builder over `Repository.ListApps`; omit removed apps; retain other lifecycle states in `appState`.
- [x] Hash ordered app ID/state/package digest/manifest-byte digest into the page snapshot; seal and validate keyset cursor claims with the existing session codec.
- [x] Represent absent/empty declarations and strict-parse failures with explicit synthetic status rows; never expose raw manifest bytes or parse errors.
- [x] Run `go test ./internal/api -run 'DataInventory' -count=1`.

### Task 3: Add global authorization, audit-before-response, and the public contract

**Files:**
- Modify: `internal/api/server.go`
- Modify: `internal/api/server_test.go`
- Modify: `api/openapi.yaml`
- Create: `docs/DATA-GOVERNANCE.md`

**Interfaces:**
- The route requires an authenticated signed device and `authz.Admin` against the global scope (`appID == ""`). A per-app grant does not authorize it.
- The handler records `data.inventory.read` for the authenticated subject/device before responding; an audit write error returns a fixed 500 response with no inventory body.
- OpenAPI documents the query bounds, cursor conflict, status enums, provenance fields, and explicit unverified evidence semantics.

- [x] Test anonymous and invalid-device denial, Owner/Admin success, and Viewer/Operator/per-app-only denial.
- [x] Test audit-before-response by injecting audit-store failure and asserting no inventory rows are returned.
- [x] Test response redaction: no host paths, container paths, secret values, config contents, raw manifest JSON, or untrusted parse text appear.
- [x] Register `GET /api/v1/data-inventory` and delegate to the bounded inventory builder only after global Admin authorization.
- [x] Record the audit result before `writeJSON`; fail closed on audit persistence errors.
- [x] Add OpenAPI request/response/error schemas and docs that clearly distinguish signed publisher claims from verified runtime observations.
- [x] Parse OpenAPI YAML and run `go test ./internal/manifest ./internal/catalog ./internal/api -count=1` plus `go vet -p 1 ./...`.

### Task 4: Package and record release evidence

**Files:**
- Modify: `PLAN.md`
- Modify: `CHECKLIST.md`
- Modify: `dist/RELEASE-CURRENT.md`

- [x] Build matched HomeOS amd64/arm64 Debian packages for version `0.1.132`.
- [x] Verify both checksum sidecars, Debian version/architecture fields, packaged OpenAPI and docs, and systemd units.
- [x] Upgrade installed Ubuntu 24.04 WSL `.131` amd64 to `.132`; verify clean `dpkg --audit`, unchanged metadata DB hash, and all HomeOS services/timer inactive and disabled.
- [x] Record exact test/package evidence and retain native Ubuntu, physical owner/device use, publisher-signed declarations, and actual service deletion/export/retention qualification as open gates.

## Execution notes

This workspace has no Git metadata, so repository commits are unavailable. Do not add sample declarations to publisher packages unless their data behavior is supported by primary documentation; existing packages without claims must remain explicitly `not_declared`.

