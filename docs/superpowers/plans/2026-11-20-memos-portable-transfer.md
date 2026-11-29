# Memos portable transfer implementation plan

**Status:** Source implementation, fake-upstream API qualification, exact-version Docker client round trip, combined HomeOS-route-to-live-container round trip, and `.167` matched package build/audit are complete. Installed-target qualification remains open.

## Contract

- Implement the backend-only Memos 26.11.1 adapter described in `docs/superpowers/specs/2026-11-20-memos-portable-transfer-design.md`.
- Keep PATs, ZIP archives, and content out of HomeOS persistence, logs, and audit records.
- Export is bounded in memory, validated before response, and not written to disk; import previews first and commits only with explicit confirmation and fixed `SKIP` conflict handling.
- Fail closed for unknown app digest, runtime, upstream address, archive metadata, owner/device binding, and uncertain commit results.

## Tasks

1. [x] Inspect current streaming proof, app access authorization, audit, endpoint resolution, and error response patterns; register routes and upstream wiring.
2. [x] Add bounded ZIP validation and strict multipart parsing with content-size, expansion, path, duplicate, and compression-ratio checks; test rejection boundaries and malformed archives.
3. [x] Add the in-memory preview-handle manager with owner/device/manifest/username binding, 10-minute expiry, capacity limit, and restart invalidation tests.
4. [x] Add the fixed Memos upstream client for chunked upload, validation-only preview, confirmed commit, and streamed export; bound responses and disable redirects.
5. [x] Register signed streaming API routes; perform body-proved authentication, app authorization, exact manifest/runtime checks, audit-before-call, and sanitized responses.
6. [x] Add fake-upstream API tests for export, preview, commit, partial results, unknown commit outcomes, credential secrecy, and authz/binding failures.
7. [x] Add opt-in disposable real-Docker Memos 26.11.1 tests for both the upstream client and the full HomeOS export/preview/commit routes. Verify disposable source/target content, HomeOS Admin gating, audit redaction, and cleanup of the container and volume. Run with `HOMEOS_TEST_MEMOS_DOCKER_HOMEOS=1` for the combined route test.
8. [x] Full serial tests, full vet, OpenAPI parsing, amd64/arm64 `.167` package build, checksums, Debian metadata, source-matching packaged OpenAPI/governance docs, and packaged systemd verification pass. [ ] Installed `.166`→`.167` qualification remains open.

## Done when

- Source, test, combined live-service, and package-build gates are complete. Installed-target qualification remains an open release gate; the UI/UX handoff notes must describe this limit accurately.
- The UI/UX handoff identifies routes, request/response shapes, permissions, retry/unknown outcome semantics, and the plain unencrypted upstream ZIP limitation.
