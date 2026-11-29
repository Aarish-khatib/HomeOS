# Navidrome Playlist Transfer Design

## Goal

Add owner-authenticated playlist export and import for the installed, signed Navidrome app. Transfers use bounded M3U8 bundles, resolve tracks against the destination library, preview unmatched and ambiguous tracks plus name conflicts, and make additive imports only after explicit confirmation.

## Context and upstream contract

The installed candidate is Navidrome `0.64.2`, pinned by its signed manifest. Navidrome implements Subsonic REST API `1.16.1` and exposes `getPlaylists`, `getPlaylist`, `search3`, and `createPlaylist`. Subsonic token authentication is `md5(password + salt)` with a fresh random salt per call. HomeOS accepts the user's password only for the active request, derives the token, and never stores or audits the password. Requests are sent to the exact installed app endpoint over the private Docker network, with redirects and proxy use disabled.

## Design

1. Add three authenticated API routes under `/api/v1/apps/navidrome/`: `portable-export`, `portable-imports`, and `portable-imports/{previewID}/commit`. All require the caller's Navidrome username and password on each request. The app's Subsonic authentication proves the account; HomeOS binds the one-use import preview to the authenticated HomeOS subject, device, username, and installed manifest digest. Credentials are never retained in preview claims.
2. Export only playlists visible to the authenticated account. Fetch playlist records and their entries through Subsonic, then create a deterministic ZIP containing one UTF-8 M3U8 per playlist plus a versioned HomeOS metadata file containing stable playlist identity and per-track title, artist, album, duration, and safe relative path. Preserve duplicate source names in export. During import preview, apply the fixed `SKIP` policy to existing destination names and later duplicate names in the bundle; report whether each conflict comes from the destination or the bundle.
3. Accept only ZIP bundles created by this adapter or a bounded set of standalone UTF-8 `.m3u`/`.m3u8` files. Validate the complete archive before retaining anything: strict entry/name/type/count/size limits, no traversal, links, duplicate normalized ZIP member names, encrypted entries, or unsupported formats. Never extract to disk.
4. For each track, use the pinned Subsonic `search3` endpoint with a bounded query. HomeOS metadata tracks require exact normalized title, artist, and album equality. External M3U tracks use available `#EXTINF` title and optional artist; a match is accepted only when the exact normalized available fields produce one result. A full candidate page that could hide another match is treated as ambiguous. Return only per-playlist counts for matched, unmatched, ambiguous, and skipped tracks. Reject a bundle with no safely matched tracks. Cap the number of playlists, tracks, search calls, request size, response size, and total work.
5. Preview existing destination playlist names through `getPlaylists`. Existing names and later duplicate bundle names use a fixed `SKIP` conflict policy; their tracks count as skipped, not unmatched. The response contains names, counts, conflict reasons, a preview digest, and a short-lived opaque ID; it omits source paths and credentials. A commit requires the same HomeOS subject/device, username, installed manifest digest, preview digest, fresh successful Subsonic authentication, and explicit confirmation.
6. Commit creates only new playlists with their pre-resolved destination song IDs. It never updates or deletes existing playlists. Each playlist is an upstream mutation that may succeed independently; the result reports per-playlist created/skipped/failed counts and an `unknown` outcome if a request times out after dispatch. HomeOS does not claim atomicity or rollback. The one-use preview is consumed before the first mutation so a retry cannot duplicate an uncertain commit.
7. Audit export, preview, and commit before upstream calls. Audit records contain operation, app ID, result class, and bounded aggregate counts only. Never log request bodies, credentials, track paths, upstream error text, or raw response bodies. Apply one global transfer slot and strict request deadlines to bound resource use.

## Limits

- Installed app: exact signed `navidrome` manifest at version `0.64.2`, digest-pinned image and expected internal web service/port.
- API credential: UTF-8 username up to 128 bytes; password up to 1024 bytes. Empty credentials and control characters are rejected.
- Archive: at most 8 MiB compressed, 32 MiB total expanded, 32 playlist files, 4 MiB per playlist, 500 total tracks, and 1 KiB per track metadata field or path.
- Matching: at most 500 Subsonic `search3` requests per preview, 25 candidate songs per response, 1 MiB per upstream JSON response, one outstanding transfer, and a five-minute preview lifetime.
- Successful commits are additive and may be partial. Name collisions are skipped. Unmatched and ambiguous songs are omitted only after owner review of the preview counts.

## Security and data handling

- All routes use the existing streaming authorization, device proof, CSRF, idempotency, audit, and no-store response requirements.
- Username and password appear only in bounded request memory and the password is immediately reduced to fresh-salt Subsonic token material. Token and salt are sent in POST form bodies, never URLs.
- The API resolves the app endpoint from the exact installed Navidrome manifest and accepted runtime state. It does not accept caller-provided hosts, ports, paths, shell commands, or container names.
- ZIP and M3U parsing is bounded and in-memory. Paths are normalized and validated but not returned in API previews or logs.
- Preview claims are owner-, device-, username-, build-, and digest-bound, one-use, short-lived, and capacity-bounded. Reauthentication is required at commit.
- External M3Us without the HomeOS metadata sidecar must have one unambiguous destination match for a track to be imported; conflicting or weak metadata is reported as ambiguous or unmatched.

## Error behavior

- Invalid credentials or malformed requests return a generic client error without echoing submitted data.
- App unavailable, wrong version/digest, changed build, unauthorized Subsonic user, malformed upstream JSON, throttling, and timeout use distinct stable error codes but generic messages.
- Invalid archive or exceeded limits are rejected before preview creation.
- A stale or reused preview is rejected before an upstream mutation.
- If a commit request may have reached Navidrome but its result is lost, return an unknown outcome and require the operator to inspect the target account before starting a new transfer.

## Verification

- Unit tests cover Subsonic token generation, strict response parsing, playlist/M3U normalization, deterministic export including duplicate source names, exact metadata matching, ambiguous/unmatched tracks, deterministic duplicate-name `SKIP`, ZIP traversal/type/duplicate-member/size limits, preview binding/expiry/one-use behavior, redaction, and partial/unknown commit outcomes.
- API tests cover auth-before-upstream, device proof, CSRF/idempotency, wrong app/build, audit-before-mutation, no-store headers, slot exhaustion, and generic errors.
- An opt-in Docker test uses the exact pinned Navidrome image and a disposable music library. It creates a disposable admin and regular account, creates a source playlist, exports it through the signed HomeOS API, seeds a same-name target playlist, and previews an import containing both the collision and a new playlist. A bad target password is rejected before playlist mutation while leaving the preview available. During the valid commit, the test drops the upstream response after forwarding the new-playlist request, verifies the conflict stayed unchanged, observes HomeOS report `unknown`, and confirms preview replay cannot dispatch a second mutation. Cleanup leaves no containers or volumes. Live installed-build-mismatch refusal remains open.

## Out of scope

No UI, arbitrary external Navidrome URLs, HomeOS account-to-Navidrome account mapping, whole-database backup/restore, editing or deleting existing playlists, smart-playlist rule transfer, cover art, music files, or atomic multi-playlist transaction claim. The user-owned UI/UX stage will use these API contracts.
