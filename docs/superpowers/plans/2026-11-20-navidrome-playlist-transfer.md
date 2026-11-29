# Navidrome Playlist Transfer Implementation Plan

**Status:** Backend implementation, focused and full source qualification, exact-image Docker qualification, and `.168` matched amd64/arm64 package verification are complete. Native Ubuntu, installed-build mismatch, target-hardware and UI integration gates remain open.

> **For agentic workers:** Implement the reviewed requirements in this plan task by task. The route surface is backend-only; the user owns UI/UX.

**Goal:** Provide bounded owner-authenticated export and previewed, additive import of Navidrome playlists through HomeOS.

**Architecture:** A focused `internal/navidrometransfer` package owns Subsonic authentication, JSON protocol validation, M3U/ZIP handling, exact track matching, and one-use preview claims. Three HomeOS routes resolve only the installed signed Navidrome endpoint, authorize the current app operator, audit before upstream work, and require fresh account authentication at commit. Import creates only non-conflicting playlists and reports partial or unknown results without claiming rollback.

**Tech Stack:** Go, `net/http`, `archive/zip`, SHA-256, `crypto/md5` for the legacy Subsonic token scheme only, HomeOS API authorization/audit, pinned Navidrome 0.64.2 Docker image.

## Global Constraints

- Support only app ID `navidrome`, signed manifest version `0.64.2`, the exact pinned image digest, internal service name `navidrome`, and port `4533`.
- Never accept a caller-supplied host, port, path, Docker service, command, or filesystem path.
- Never retain credentials, playlist paths, archive bytes, or source track metadata in audit, logs, or preview claims.
- Use one fresh random Subsonic salt per call and POST the username, token, salt, protocol version, client ID, and format in the form body; never send credentials in a URL.
- Authenticate with the supplied password only in request memory, derive `md5(password || salt)`, and clear mutable credential buffers as soon as possible.
- Enforce 8 MiB compressed, 32 MiB expanded, 32 playlists, 4 MiB per playlist, 500 total tracks, 1 MiB upstream JSON, 25 search results, one concurrent transfer, and a five-minute preview lifetime.
- Name conflict policy is fixed `SKIP`; commit only creates new playlists and may be partial or unknown.
- All export, preview, and commit routes require the existing streaming auth, device proof, CSRF, idempotency, audit, and `Cache-Control: no-store` protections.
- Do not change app data, database schema, Docker permissions, or upstream user accounts.

## File Map

- `homeos/internal/navidrometransfer/client.go`: fixed-origin Subsonic client, fresh-salt authentication, bounded JSON API operations.
- `homeos/internal/navidrometransfer/archive.go`: deterministic M3U8 ZIP export and bounded in-memory archive parsing/validation.
- `homeos/internal/navidrometransfer/matching.go`: normalized track matching, conflict counts, and resolved import plan.
- `homeos/internal/navidrometransfer/previews.go`: capacity-bounded owner/device/username/build/digest-bound one-use preview claims.
- `homeos/internal/navidrometransfer/*_test.go`: protocol, archive, matching, preview, and result tests.
- `homeos/internal/api/navidrome_transfer.go`: authenticated export, import-preview, and import-commit handlers plus exact app endpoint validation.
- `homeos/internal/api/server.go`: inject optional test HTTP doer, initialize bounded preview/slot state, and register the three routes.
- `homeos/internal/api/navidrome_transfer_test.go`: route authorization, audit, redaction, preview, conflict, partial, unknown, and no-store tests.
- `homeos/internal/api/navidrome_transfer_docker_test.go`: opt-in exact-image owner-to-owner disposable Docker round trip.
- `homeos/api/openapi.yaml`: document request, response, limits, and error contracts.
- `homeos/docs/CATALOG.md`: describe the Navidrome transfer API and limitations.
- `CHECKLIST.md` and `PLAN.md`: record implementation and qualification accurately.

## Task 1: Subsonic protocol client

**Files:** Create `homeos/internal/navidrometransfer/client.go` and `client_test.go`.

**Interfaces:** `NewClient(address string, port int, doer HTTPDoer) (*Client, error)` accepts only a parsed IP and port. `Credentials{Username, Password string}` is input-only. `Client.Ping`, `Client.ListPlaylists`, `Client.GetPlaylist`, `Client.SearchSongs`, and `Client.CreatePlaylist` accept credentials per call. Returned models contain only fields required by transfer.

- [x] Add a test server that records method, URL, form body, and call count; assert fixed `/rest/<method>.view` POSTs and absence of password/`p=` in URLs.
- [x] Verify each request uses a new six-byte-minimum cryptographically random salt and the lowercase MD5 of UTF-8 password plus salt.
- [x] Decode only `f=json` Subsonic envelopes; reject wrong status/version, API error envelope, duplicate/unknown-sensitive fields, trailing JSON, oversized body, unexpected media type, and redirect.
- [x] Implement `getPlaylists`, `getPlaylist`, `search3`, `createPlaylist`, and `ping` with fixed methods and parameters. Do not expose a generic endpoint or arbitrary query parameter API.
- [x] Test credential bounds, control characters, Unicode username/password, password clearing behavior where mutable bytes are held, upstream timeouts, and generic errors without response-body leakage.
- [x] Run `go test ./internal/navidrometransfer -run 'TestSubsonic' -count=1`.

## Task 2: Bounded playlist archive and matching

**Files:** Create `archive.go`, `matching.go`, `archive_test.go`, and `matching_test.go`.

**Interfaces:** `BuildArchive([]Playlist) ([]byte, error)` emits deterministic ZIP/M3U8 plus versioned metadata. `ParseArchive([]byte) ([]ImportedPlaylist, error)` returns only validated in-memory playlist names and bounded tracks. `ResolveTracks(ctx, client, credentials, playlists) (Preview, ResolvedPlan, error)` searches the destination with a fixed query budget and returns aggregate-only preview data plus private resolved song IDs held only until commit.

- [x] Test deterministic ZIP ordering/timestamps and UTF-8 M3U8 output with names, durations, stable source IDs, and portable relative paths.
- [x] Implement a ZIP reader that rejects oversized compressed or expanded content, excess entries, encrypted members, symlinks/directories, unsupported compression, duplicate normalized names, invalid UTF-8, traversal, absolute paths, NUL/control characters, and unsupported file types before returning any playlist.
- [x] Parse HomeOS metadata only when its schema and exact field set validate; parse external M3U8 with bounded `#EXTINF` title data and preserve duplicate playlist names for deterministic preview handling.
- [x] Match HomeOS entries only on exact normalized title, artist, and album; match external M3U entries on the exact normalized fields they provide, and treat a full search page as ambiguous when it could hide another exact result. Report skipped conflicts separately from unmatched tracks, without exposing paths in the preview.
- [x] Enforce 500 total tracks and one `search3` call per input track; cap candidates at 25 and reject an upstream response that exceeds the call's byte/count limits.
- [x] Compare normalized destination names and bundle names; assign the fixed `SKIP` policy to existing targets and later duplicate bundle names, reporting the conflict source. Build a commit plan with only playlist names and destination song IDs; preserve track order and duplicates.
- [x] Test unicode normalization, punctuation, empty/oversized fields, duplicate song entries, zero-match playlists, all-unmatched archives, duplicate target and bundle names, and exact count bounds.
- [x] Run `go test ./internal/navidrometransfer -run 'TestArchive|TestMatch|TestResolve' -count=1`.

## Task 3: One-use import previews

**Files:** Create `previews.go` and `previews_test.go`.

**Interfaces:** `PreviewManager.Issue(Claims) (id string, err error)`, `Lookup(id, subject, device, username, buildDigest, previewDigest string) (Claims, error)`, and `BeginCommit(...) (Claims, error)` are concurrency-safe, capacity-bounded, expire after five minutes, and consume a preview before mutation.

- [x] Bind subject, device ID, username, installed manifest digest, deterministic preview digest, safe playlist summaries, and private resolved IDs; never store credentials or input paths.
- [x] Test subject/device/username/build/digest mismatch, expiration, capacity exhaustion, concurrent duplicate begin-commit, and one-use consumption.
- [x] Ensure a failed upstream operation after `BeginCommit` cannot make the same preview reusable.
- [x] API regression test injects a lost `createPlaylist` response, verifies the result is marked `unknown` without exposing the upstream error, and confirms replay cannot dispatch another mutation.
- [x] Run focused preview tests with the package suite.

## Task 4: Authenticated API routes

**Files:** Create `homeos/internal/api/navidrome_transfer.go` and `navidrome_transfer_test.go`; modify `server.go` and `api/openapi.yaml`.

**Interfaces:** Register `POST /api/v1/apps/navidrome/portable-export`, `POST /api/v1/apps/navidrome/portable-imports`, and `POST /api/v1/apps/navidrome/portable-imports/{previewID}/commit`. All request bodies use existing signed streaming request handling and require `authz.Operate` on app `navidrome`.

- [x] Add `NavidromeHTTPDoer` test injection, a one-slot transfer limiter, a preview manager, and route registration without changing defaults for other APIs.
- [x] Resolve the installed app only through `loadProxyableApp`; require running state, exact version, image, service, and port; construct the client from `resolveAppWebEndpoint` and disable proxies/redirects.
- [x] Implement export by authenticating, listing only the caller's playlists, fetching each bounded playlist, producing the validated archive, recording audit before upstream activity, and returning ZIP with no-store/nosniff headers.
- [x] Implement preview using bounded multipart parsing; authenticate before search, parse the complete archive, resolve tracks, compute digest, issue bound preview, and return playlist names plus matched/unmatched/ambiguous/conflict counts only.
- [x] Implement commit with fresh credentials, explicit `confirm:true`, exact preview/digest binding, a second account ping, audit before mutation, and one-use consumption before first `createPlaylist` call. Return `complete`, `partial`, or `unknown` without raw upstream errors.
- [x] Ensure audit data and all client errors omit credentials, paths, track metadata, upstream response text, and archive bytes; test every failure path with sentinels.
- [x] Test authorization-before-upstream, signed body/CSRF/device proof, missing/invalid app build, audit failure, slot exhaustion, wrong owner/device/build, stale preview, no-store headers, and idempotency behavior.
- [x] Add OpenAPI schemas with exact bounds, fixed `SKIP` policy, per-playlist results, and explicit non-atomic/unknown outcome semantics; parse the OpenAPI document in tests.
- [x] Run API and transfer package tests plus `go vet ./internal/api ./internal/navidrometransfer`.

## Task 5: Pinned Docker qualification and release notes

**Files:** Create `homeos/internal/api/navidrome_transfer_docker_test.go`; modify `homeos/docs/CATALOG.md`, `CHECKLIST.md`, and `PLAN.md`.

- [x] Add and run `TestNavidromePlaylistRoutesAgainstDisposableDocker` with the exact pinned image digest, a disposable data volume, and a generated one-second WAV track. The test creates the first admin through Navidrome's one-time bootstrap route, waits for scanning, and uses only disposable resources.
- [x] Create a source playlist through the Subsonic API; export through the signed HomeOS route; preview and commit the import into a second, regular disposable account; verify the copied playlist's song ID through Subsonic. Unit and fake-upstream API tests separately cover missing/ambiguous tracks, existing/duplicate-name `SKIP`, and bounded/redacted preview behavior.
- [x] Extend live qualification to a pre-existing destination-name collision, invalid target credentials, and uncertain upstream write outcomes. The test confirms the same-name target is unchanged, rejects a bad password before mutation, simulates losing the response after the pinned service creates the other playlist, verifies HomeOS reports `unknown`, and proves replay does not issue a second create.
- [x] Verify a wrong installed Navidrome version is rejected before any upstream call with an API regression test. The live test separately proves a bad target password is rejected before mutation; it does not alter signed app metadata or the running pinned container.
- [x] Confirm the opt-in test removes the generated archive from memory on request completion and leaves no matching container or volume after normal completion. `t.Cleanup` also schedules container/volume removal on failure; the temporary music fixture uses `t.TempDir` cleanup.
- [x] Run the opt-in Docker qualification against the exact signed-image digest for Navidrome `0.64.2` in Ubuntu 24.04 WSL. Cross-account transfer, `SKIP` conflict preservation, lost-response `unknown`, one-use replay denial, and cleanup all passed; this does not qualify native host or target hardware.
- [x] Run `go test -p 1 -timeout=300s ./... -count=1` and `go vet -p 1 ./...` in Ubuntu 24.04 WSL; record results and remaining gates. The full Go suite passed, including the opt-in test's default skipped path; the live test was run separately with its opt-in flag and passed. Repository vet returned successfully.
- [x] Build matched `.168` amd64/arm64 Debian packages. Checksums, package version/architecture metadata, packaged OpenAPI/CATALOG/DATA-GOVERNANCE source parity, expected executables and systemd unit presence all validate. The package pair was not installed.

## Self-review

- Every spec component maps to Tasks 1–5; the API never receives an external origin or invokes arbitrary commands.
- Import is explicitly non-atomic; preview IDs are consumed before mutation, and timeouts surface an unknown outcome rather than inviting unsafe replay.
- The plan contains bounded file/entry/query work and tests for privacy, owner binding, collision policy, and partial failure.
- Device-specific audio behavior and native Ubuntu filesystem durability remain external qualification gates and are not represented as complete by Docker tests.
