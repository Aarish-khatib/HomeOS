# Memos portable transfer adapter

**Status:** Source implementation, fake-upstream API qualification, exact-version Docker client round trip, combined HomeOS-route-to-live-container round trip, and `.167` amd64/arm64 package build/audit pass. Installed-target qualification remains open.

## Goal

Provide an authenticated HomeOS API adapter for exporting a Memos user's memos and importing them into a selected Memos account through Memos' supported transfer API. This is a content transfer feature, not an app-volume backup or account migration.

## Upstream contract

The implementation targets only the installed `memos@26.11.1` manifest and its signed image digest. In this release export is `GET /file/users/{username}/export`, an instance-administrator-only streaming download authenticated with a Memos admin session or PAT; the old `ExportMemos` API was removed in 26.10. The response uses `application/vnd.usememos.export+zip` and may omit `Content-Length`. Import remains a user-scoped API using authenticated, bounded base64 chunks followed by a `finish_write` validation-only request and a second finish request to commit. Upload IDs and staged data are held by Memos, expire after inactivity, and are not durable across service restarts. Import can report per-record failures and is not transactional. Memos' archive does not contain accounts, settings, space membership, or instance configuration.

## HomeOS contract

- Expose backend API endpoints only; UI and UX remain out of scope.
- Require an authenticated enrolled HomeOS device and app-scoped `Admin` for export and commit, and `Operate` for preview. Export additionally requires a Memos instance-administrator PAT because the upstream can select any account. Authorize against the exact app ID `memos` and enforce owner/device binding again when a preview is committed.
- Resolve the upstream only from the exact installed manifest's web service using HomeOS's authenticated loopback endpoint resolver. Require app state `running` and a healthy Compose service. Never accept an upstream URL, arbitrary Memos username path, or caller-supplied proxy target.
- Accept username and PAT only in a strictly bounded, device-signed request body. Export specifically requires a Memos instance-administrator PAT because the pinned upstream export handler is admin-only and can name another account. Never put credentials in URLs, headers that may be echoed, logs, audit fields, HomeOS persistent storage, or the response. Require the PAT again for preview and commit; never retain it in HomeOS memory between requests.
- Export accepts only the pinned vendor ZIP media type, reads at most 256 MiB into bounded memory, validates the complete ZIP before sending any response bytes, then returns `application/zip` with no cache and no HomeOS disk staging. Export and import share one capacity slot. Reject redirects, unexpected statuses, malformed archives, and over-limit responses.
- Import accepts a bounded multipart request with a strict order and exactly one ZIP file. Validate the ZIP envelope and limits before forwarding chunks. HomeOS does not retain the ZIP. Forward to the fixed Memos import endpoint using the request-supplied PAT only for the duration of that request.
- Preview performs Memos' `finish_write` with `validate_only=true`; return only bounded, schema-validated counts and warning/error summaries. Issue a short-lived opaque HomeOS preview handle bound to owner, device, app manifest digest, Memos username, upstream upload ID, and canonical preview digest. Keep these claims in a bounded in-memory manager; on process restart, handles become invalid and the user must upload again.
- Commit requires the opaque handle, the same owner/device/app digest/username, the PAT again, and an explicit `confirm=true`. Use conflict policy `SKIP` only; do not offer replacement. Revalidate preview claims and upstream result shape. Treat timeouts after commit begins as an indeterminate outcome; return a safe status requiring the user to inspect Memos before retrying. Never automatically retry the non-idempotent commit.
- Preserve partial-result semantics. Return bounded imported/skipped/failed counts and sanitized per-record error categories only if the upstream schema guarantees they contain no note text, credentials, paths, or host data. Otherwise return counts and a generic partial result. Do not label this operation atomic or fully successful when records failed.
- Record an audit event before each upstream export, preview, or commit begins. Audit fields contain action, app ID, request ID, and outcome only; never username, PAT, archive data, note content, or upstream response text.
- Apply timeouts, bounded redirects (zero), response limits, and cancellation propagation to every upstream request. No request can reach anything except the resolved Memos endpoint and the fixed `/api/users/` routes.

## Initial limits

- ZIP maximum: 256 MiB; request metadata maximum: 8 KiB; username maximum: 36 ASCII letters/digits/hyphens and must match the pinned Memos resource-name format; PAT maximum: 512 bytes. Export PATs must belong to a Memos instance administrator.
- Maximum archive entries: 100,000; individual uncompressed member: 64 MiB; total uncompressed bytes: 1 GiB; reject traversal, absolute paths, links, special files, duplicate canonical names, malformed ZIP central directories, and compression ratios above a fixed defensive ceiling.
- Maximum Memos API chunk: 1 MiB decoded data, sequentially sent; never parallelize writes for one upload ID.
- Preview handles expire after 10 minutes and the manager retains at most 32 per process. Idle handles are evicted; capacity exhaustion fails closed.
- Upstream response parsing is strict JSON with unknown fields tolerated only where upstream evolution requires it; every returned list/count/string is separately bounded and sanitized.

## Routes

- `POST /api/v1/apps/memos/portable-export`: signed JSON `{username, pat}`; requires a Memos instance-administrator PAT and returns a validated ZIP.
- `POST /api/v1/apps/memos/portable-imports`: signed multipart request with username, PAT, and ZIP; returns preview handle and bounded summary.
- `POST /api/v1/apps/memos/portable-imports/{previewID}/commit`: signed JSON `{username, pat, previewDigest, confirm:true}`; the preview ID comes only from the path; returns bounded committed/partial/indeterminate result.

All routes must use HomeOS streaming device-proof verification so the body digest and content length are covered by device signatures. The multipart decoder must enforce strict part order, duplicate rejection, and total-body bounds.

## Failure and recovery

- If export exceeds the bounded response size or fails ZIP validation, return a safe error before writing response bytes. If archive upload fails before Memos accepts its full staged upload, return a retryable upload error and do not create a HomeOS preview handle.
- If Memos creates a staged upload but preview generation fails, report that the upstream may retain temporary data until its inactivity expiry; HomeOS does not claim to clean it up unless the pinned API exposes a documented cancellation route.
- If preview storage is full or the process restarts, the user repeats upload and preview.
- If commit returns a complete validated result, report it. If commit response is invalid, the connection fails, or the request times out after commit begins, return `outcome_unknown`; do not retry or claim rollback.
- Do not change the user's content on preview, malformed request, authorization failure, audit failure, validation failure, or rejected archive.

## Verification

- Unit tests cover endpoint pinning, manifest version/digest and running-state checks; strict request bounds and duplicate/malformed multipart fields; ZIP traversal, symlink, duplicate-name, bomb and count limits; HMAC/body-signature enforcement; no credential leakage into logs, audit records, errors, persistent store, or handles; preview owner/device/digest/username binding; expiration, capacity and restart invalidation; required confirmation; fixed `SKIP` policy; timeout/cancellation; partial and indeterminate results; and upstream redirect/status/content-type/JSON limits.
- Opt-in disposable Docker integration tests run exact Memos 26.11.1 with random test credentials. The client test verifies export, preview and commit across source/target accounts. The API test sends signed HomeOS export, preview and commit requests through the real upstream client, checks HomeOS Admin gating and audit redaction, verifies source/target content, and cleans up all resources. They never access a live HomeOS Memos instance.
- Default CI tests use a fake fixed-origin upstream and never access the network.

## Exclusions

No UI/UX; no full instance restore; no account, settings, membership, or attachment external-link migration; no merge/replace policy; no cross-version guarantee; no background or automatic retry; no durable archive, PAT, upload ID, or preview handle; no arbitrary origin; no encryption claim for upstream ZIP; and no guarantee of all-or-nothing behavior.
