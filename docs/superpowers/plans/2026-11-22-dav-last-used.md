# DAV Credential Last-Used Implementation Plan

> **For agentic workers:** Execute these steps in order in the current HomeOS workspace. Do not install packages or change the live HomeOS database.

**Goal:** Add a privacy-minimal `lastUsedAt` timestamp to household DAV credential listings when a request passes current credential, device, account, and grant checks and is ready to forward.

**Architecture:** Add a nullable-by-convention RFC3339Nano text field in schema 36, migrate existing records to empty, and expose a repository operation that monotonically advances the field. The DAV proxy records the timestamp only after app health, authorization, and audit checks pass; management responses expose only the timestamp, never the password hash or request content.

**Tech Stack:** Go, `database/sql`, SQLite, `net/http`, OpenAPI YAML, existing HomeOS test helpers.

## Global Constraints

- Keep the DAV credential password hash out of management responses and list queries.
- Do not store DAV request paths, query values, calendar/contact payloads, or usernames in this timestamp feature.
- Keep audit-before-forward behavior and current per-request account/device/grant checks.
- Preserve old schema 35 databases by applying a transactional migration.
- Do not install the built HomeOS package or modify the installed WSL database.

---

### Task 1: Store last-use timestamps

**Files:**
- Modify: `homeos/internal/store/store.go`
- Modify: `homeos/internal/store/dav_credentials.go`
- Modify: `homeos/internal/store/dav_credentials_test.go`

**Interfaces:**
- Add `LastUsedAt time.Time` to `store.DAVCredential`.
- Add `MarkDAVCredentialUsed(context.Context, string, time.Time) error` on `*store.Store`.

- [x] Add a schema 36 migration adding `dav_credentials.last_used_at TEXT NOT NULL DEFAULT ''`; inspect table columns first so down-versioned upgrade fixtures that already contain it remain safe.
- [x] Extend create replay, list, and single-credential scans to parse the optional timestamp.
- [x] Implement a monotonic update that rejects malformed IDs and zero timestamps.
- [x] Test empty initial state, update, monotonic behavior, list/get visibility, and existing credential metadata preservation.
- [x] Run focused store tests.

### Task 2: Record and expose successful DAV use

**Files:**
- Modify: `homeos/internal/api/dav_proxy.go`
- Modify: `homeos/internal/api/dav_credentials.go`
- Modify: `homeos/internal/api/dav_proxy_test.go`
- Modify: `homeos/internal/api/dav_credentials_test.go`

**Interfaces:**
- Add optional `lastUsedAt *time.Time` to credential management views.
- Require the repository timestamp writer for a credential request that has passed authorization, app health, endpoint resolution, and audit checks.

- [x] Persist `LastUsedAt` immediately before forwarding, after audit succeeds; return a generic service-unavailable error if this metadata write fails.
- [x] Include the timestamp in own-device and authorized household-admin list/create metadata when present; omit it before first use.
- [x] Test that valid forwarded DAV use updates it, invalid/revoked requests do not, and secret hashes remain absent.
- [x] Run focused DAV API tests.

### Task 3: Document the API and verify the release source

**Files:**
- Modify: `homeos/api/openapi.yaml`
- Modify: `homeos/docs/superpowers/specs/2026-11-21-household-dav-gateway-design.md`
- Modify: `CHECKLIST.md`
- Modify: `PLAN.md`

- [x] Add `lastUsedAt` as an optional date-time in the DAV credential response schema and document its meaning and sensitivity.
- [x] Update the approved design's credential-list response and current implementation notes.
- [x] Run focused Go tests, the full serial Go suite, `go vet -p 1 ./...`, and OpenAPI YAML parsing.
- [x] Build matched amd64/arm64 `.182` packages and verify metadata, sidecars, and packaged OpenAPI equality; leave them uninstalled.
- [x] Record the result while leaving native ingress, production key custody, Apple clients, native Ubuntu, and target-host qualification open.
