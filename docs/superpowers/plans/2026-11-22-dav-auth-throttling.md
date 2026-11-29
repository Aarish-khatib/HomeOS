# DAV Failed-Authentication Throttling Plan

**Goal:** Bound credential-guessing work at the dedicated `/dav/` authentication boundary without trusting unqualified source-IP or forwarding data.

**Design source:** Owner-approved `homeos/docs/superpowers/specs/2026-11-21-household-dav-gateway-design.md`, acceptance item 5.

## Behavior

- Five failed attempts for one credential ID in a fixed 60-second window trigger a 60-second cooldown. A successful credential check clears that ID's history.
- A process-wide fallback triggers a 60-second cooldown after 1,200 failed attempts in a 60-second window, covering rotating or malformed IDs.
- Retain at most 4,096 credential-ID records in an in-memory least-recently-used map. Store no password, source address, path, or request body.
- Return the same generic 401 for malformed, nonexistent, expired, revoked, wrong-app, and wrong-secret credentials. Return one generic 429 with fixed `Retry-After: 60` while throttled.
- Apply the check before credential-store lookup and before reading request bodies. Keep valid credential authorization and Radicale requests unchanged.

## Files

- `homeos/internal/api/dav_auth_limiter.go`: bounded, synchronized in-memory limiter.
- `homeos/internal/api/dav_auth_limiter_test.go`: per-ID/global windows, recovery, bounded state, and concurrency.
- `homeos/internal/api/dav_proxy.go` and `dav_proxy_test.go`: authentication integration, no body/upstream activity on invalid or throttled requests, valid use after cooldown.
- Approved DAV design, `CHECKLIST.md`, and `PLAN.md`: limits and qualification record.

## Acceptance

- Repeated bad credentials are throttled without reading the DAV body or contacting Radicale.
- One credential's failures do not throttle unrelated IDs before the global threshold.
- Cooldown expiry and successful-auth reset restore normal use.
- Global fallback and LRU state remain bounded under rotating IDs.
- Concurrent attempts are race-free.
- Full serial Go tests and `go vet` pass before release packaging.

## Completion record — 2026-11-22

All acceptance items are implemented and pass. `CGO_ENABLED=0 go test -p 1 -timeout=300s ./... -count=1` and `CGO_ENABLED=0 go vet -p 1 ./...` pass; focused limiter/proxy race tests pass with `CGO_ENABLED=1`. Built matched Debian packages `0.1.183` for amd64 and arm64, verified checksums and package metadata, confirmed the limiter string is in the amd64 binary and packaged OpenAPI matches source. Packages remain uninstalled. External ingress, production signing, Apple-client interoperability, and native/target-host gates remain open.
