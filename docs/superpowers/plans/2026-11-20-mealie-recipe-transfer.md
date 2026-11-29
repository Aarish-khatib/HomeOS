# Mealie Recipe Transfer Implementation Plan

> **For agentic workers:** Implement this reviewed backend plan task by task. UI/UX is user-owned.

**Goal:** Add bounded signed HomeOS export, preview and one-use import for structured Mealie recipes.

**Architecture:** A focused `internal/mealie` package validates deterministic ZIP bundles, normalizes portable recipe records, binds short-lived previews, and calls only fixed endpoints on the exact installed Mealie build. HomeOS API routes supply authorization, audit, app resolution and one-use mutation control. Imports are one upstream recipe creation at a time and may finish partially or with an unknown result.

**Tech Stack:** Go `net/http`, `archive/zip`, signed HomeOS API requests, pinned Mealie 3.31.0 Docker image.

## Global Constraints

- Exact app `mealie`, version `3.31.0`, signed image digest, service `mealie`, internal port `9000`.
- Archive limits are 8 MiB compressed, 32 MiB expanded, 25 recipes, and 2 MiB per recipe.
- Never persist credentials, archive contents, recipes, user slugs, or upstream response bodies in audit/logs/previews.
- Import only the structured JSON route with an empty URL; never invoke URL, HTML, AI, or image import behavior.
- Existing-target and duplicate-bundle recipe slugs use fixed `SKIP`; previews are owner/device/account/build/digest bound and expire after five minutes.
- Consume previews before the first mutation. Report `complete`, `partial`, or `unknown`; never retry a consumed preview.
- No changes to accepted catalog trust, live household data, or UI/UX.

---

### Task 1: Portable bundle and bounded Mealie client — implemented

**Files:** Create `internal/mealie/archive.go`, `archive_test.go`, `client.go`, and `client_test.go`.

Implement deterministic ZIP output (`manifest.json`, `recipes/000001.json`…), strict archive/member/count/JSON bounds, duplicate-key and trailing-value rejection, safe member paths, ZIP CRC verification, and export normalization. Remove `image`, `assets`, `comments`, `userId`, and `householdId`; remove nested owner IDs; replace the root group ID with the neutral UUID `00000000-0000-4000-8000-000000000000`; keep recipe content and importer-required ingredient references. Reject records that are not recognized complete Mealie exports. The client uses a fixed base URL, bearer PAT, disabled redirects/proxies, fixed GET `/api/recipes/{slug}` and POST `/api/recipes/create/html-or-json`, bounded response reads and no arbitrary URL handling.

Unit tests cover stable archive bytes, Unicode, full structured-field preservation, forbidden data omission, malformed JSON, traversal/symlink/duplicate ZIP members, compressed/expanded limits, redirects, wrong media/status, token redaction, timeout and unknown create outcomes.

### Task 2: One-use import previews — implemented

**Files:** Create `internal/mealie/previews.go` and `previews_test.go`.

Provide a concurrency-safe capped manager. Claims contain owner, device, authenticated Mealie account UUID, installed manifest digest, archive/preview digest, upload-independent sanitized recipe names/slugs, conflict decisions and expiry only. No recipe body or PAT survives preview creation. Bind exact identities, expire after five minutes, and atomically consume at `BeginCommit`.

Test mismatch, expiry, capacity, concurrent consume and replay denial.

### Task 3: Signed HomeOS API routes — implemented; broaden edge-case coverage

**Files:** Create `internal/api/mealie_transfer.go` and `mealie_transfer_test.go`; modify API server route registration/state and `api/openapi.yaml`.

Add Operate export/preview/commit routes. Resolve Mealie only through `loadProxyableApp`, require running signed exact build/service/port, use the app web endpoint, and authorize before upstream calls. Export accepts 1–25 bounded slugs and PAT, returns validated no-store ZIP, and fails the whole request if any selected recipe is inaccessible or malformed. Preview parses bounded multipart, authenticates the target PAT with `/api/users/self`, binds its account UUID, probes slug conflicts, produces names/counts only, and issues a no-body one-use claim. Commit requires fresh PAT, explicit confirmation and digest, rechecks account/build and target conflicts, audits before mutation, consumes claim, and posts sequential recipe JSON. A certain per-recipe rejection after previous creates is partial; a timeout/connection loss after possible application is unknown. Record precise API errors without upstream detail.

API tests exercise signed export, preview, create, unknown dropped response, and replay denial. Additional signed API assertions cover wrong-account binding, path/body preview-ID mismatch, dropped create responses, redaction, and replay denial. The opt-in exact-image signed-route Docker test passes live export, conflict `SKIP`, commit, portable-field sanitization, target account ownership, and a create whose response is deliberately dropped after upstream application; it verifies the outcome is unknown and replay is denied. OpenAPI 3.1 parses and the multipart order matches the handler.

### Task 4: Exact-image adapter and signed-route qualification — complete in WSL

**Files:** Added opt-in `internal/mealie/client_docker_test.go` plus records in `docs/CATALOG.md`, `CHECKLIST.md`, root `PLAN.md`, and research.

Opt-in disposable Docker tests create two Mealie accounts and a structured source recipe. The adapter test verifies cross-account content and ownership; the signed HomeOS API test verifies export sanitization, live conflict preservation, commit, and a dropped response after an applied create producing `unknown` with replay denied. Both clean up their containers and networks. Full serial Go tests, repository vet, OpenAPI parsing, and matched `.172` package checksum/metadata/documentation/systemd verification pass. Packages were not installed. Native/target qualification remains open; UI/UX is user-owned.
