# Household DAV credential API implementation plan

## Scope

Implement the first secure, independently verifiable slice of household CalDAV/CardDAV: device-bound credential creation, listing, and revocation over the existing signed HomeOS API. No DAV request proxy, Radicale package, browser screen, or UI is included in this slice.

## Design decisions

- Credentials are scoped to the fixed `calendar` app and the authenticated enrolled device.
- Generate a random public credential ID and a 256-bit password. Persist only the SHA-256 digest of the password.
- Return the password only in the initial successful create response. A repeated idempotency key returns existing metadata without the password.
- Keep idempotency unique per owner and device. Audit create/revoke before mutating the credential table.
- Recheck the current HomeOS account, device, and `calendar` grant through the existing authorization manager for every management request.
- A user may list/revoke their own credentials. A caller with a household-wide Owner/Admin grant may list/revoke any credential.
- Support an optional expiry no more than one year from creation; expired credentials remain listed until revoked or removed by a future retention policy.
- This API does not make credentials usable against a DAV service until the separate gateway and qualified Radicale package exist.

## Files

- `homeos/internal/store/store.go`: schema version 35 and migration for the credential table.
- `homeos/internal/store/dav_credentials.go`: typed creation/list/revocation methods.
- `homeos/internal/store/dav_credentials_test.go`: secret-hash, idempotency, owner/device scope, expiry, and revocation tests.
- `homeos/internal/api/server.go`: route registration.
- `homeos/internal/api/dav_credentials.go`: bounded JSON parsing and authenticated handlers.
- `homeos/internal/api/dav_credentials_test.go`: request proof, authorization, one-time secret, idempotency, audit failure, and ownership tests.
- `homeos/api/openapi.yaml`: management endpoint contracts.
- `homeos/docs/superpowers/specs/2026-11-21-household-dav-gateway-design.md`: status and completed tranche notes.
- `CHECKLIST.md` and `PLAN.md`: evidence-based progress and remaining gateway/package/qualification gates.

## Implementation sequence

1. Add schema migration and typed repository methods; test database invariants and duplicate idempotency handling.
2. Add API routes/handlers using device proof, CSRF, current `Operate` grant, audit-before-write, and one-time secret behavior.
3. Add API/OpenAPI tests for ownership boundaries, replay, audit failure, and malformed input.
4. Run focused store/API tests, full Go tests, `go vet`, and OpenAPI parsing where the local environment supports them.
5. Update progress docs without marking the overall household calendar feature complete.

## Acceptance criteria

- Database stores only the secret hash; the returned secret is never logged or persisted.
- Creation requires an idempotency key and current authenticated device with `calendar` Operate permission.
- Duplicate idempotency requests create no extra credential and do not disclose the password again.
- List results contain no secret or digest and are restricted to the caller's device unless a household-wide Owner/Admin grant is present.
- Revocation is idempotent, indistinguishable for missing and unauthorized IDs, and audit failure leaves the record unchanged.
- Existing API, package, and security tests remain green.

## Deferred release gates

- Exact digest-pinned Radicale image/configuration and signed catalog manifest.
- Dedicated `/dav/` HTTPS proxy with strict Basic parsing, header stripping, method authorization, per-request credential/account/device/grant checks, and bounded streaming.
- Confirmed trusted TLS ingress route contract.
- No-port/no-LAN/no-public-internet deployment verification, exact volume backup/restore, native client interoperability, and native Ubuntu/target-device qualification.
