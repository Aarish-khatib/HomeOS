# Durable Modrinth Client Pack Import Design

## Goal

Let an owner submit a `.mrpack` file to HomeOS, inspect and review its client pack contents, and import it on an opted-in Linux desktop worker as a complete new HomeOS Minecraft profile. The operation must survive worker restarts, avoid publishing partial profiles, and never replace an existing profile.

## Flow

1. An owner-authorized streaming upload accepts one bounded archive. The proof binds the exact declared byte length, SHA-256 digest, route, request ID, timestamp, and idempotency key. HomeOS streams to an exclusive private temporary file, verifies the digest and size, flushes it, and atomically publishes it under a random opaque upload ID.
2. HomeOS inspects the archive with the existing bounded Go Modrinth parser. Owner APIs return bounded report pages for files, optional selections, game/loader requirements, overrides and hashes. Cross-owner upload IDs are indistinguishable from missing IDs.
3. The owner records an explicit optional-file selection bound to the immutable report digest and archive digest. Optional entries remain excluded unless selected by exact path.
4. The owner creates an idempotent durable `minecraft.client.import-modrinth-pack` job for a new HomeOS profile revision. The claim contains bounded identifiers, profile snapshot and digests; large report and archive bytes are fetched only through signed, live-lease-bound worker endpoints.
5. The paired Linux x86-64 desktop re-downloads and verifies the archive, re-inspects it and compares the exact reviewed report, downloads allowlisted dependencies with hash checks, applies the reviewed selection, stages the profile, writes provenance, and atomically publishes the whole new profile once.
6. Completion is small and strict. A worker restart before publication may retry after cleaning its private stage. A restart after publication verifies the exact profile provenance and artifacts before reporting success; uncertain outcomes become `needs-reconciliation`. Cooperative cancellation is acknowledged only after stage cleanup.

## Security and limits

- Keep archives outside SQLite in a private state-owned store; SQLite contains only opaque IDs, owner/worker bindings, sizes, digests, report metadata, expiry and job state. Never accept a client filename or path.
- Do not buffer a whole archive in API memory or raise the ordinary JSON request/response cap. Use a separate streaming proof contract and a separate worker streaming transport.
- Enforce the parser's 1 GiB archive, 2 GiB expansion, 20,000 entry and 10,000 file limits; cap free-space reservation, per-owner active uploads, retained uploads and report size. Reject over-limit work before publishing it.
- Accept only the client side for desktop imports. Keep download hosts fixed to the existing Modrinth CDN allowlist; reject redirects, proxies, unsafe paths, symlinks, corrupt hashes and mismatched dependencies.
- Require a dedicated `minecraft.client.pack-import.v1` worker capability. Capability labels only select compatible workers; current owner/device and signed lease authorization remains mandatory.
- Audit upload, report reads, reviewed selection, import creation, cancellation, worker completion and cleanup. Keep raw lease tokens and local paths out of status, logs and reports.

## Persisted state

- Upload metadata is immutable after publication and expires with its archive. A durable cleanup pass removes only expired, unreferenced uploads and proven orphan temporary files.
- Inspection reports and selected dependency decisions are separate bounded resources with content digests, owner/worker/archive bindings and expiry. Job input remains below 64 KiB; terminal results remain below 2 KiB.
- The import job's idempotency binding includes upload/report/selection digests and the exact new profile snapshot.

## Verification

Cover schema migration preservation, streaming interruption and digest mismatch, archive path bombs and symlinks, owner isolation, idempotency, worker proof replay, wrong/expired leases, report/selection substitution, explicit optional selection, dependency review, safe extraction, one-time publication, crash/restart reconciliation, cancellation cleanup, and a full upload-to-profile-list end-to-end run with mocked approved downloads. Native Ubuntu desktop, real Microsoft sign-in/gameplay and target laptop performance remain separate qualification gates.
