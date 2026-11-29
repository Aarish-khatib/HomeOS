# Isolated App Web Gateway Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Provide authenticated browser access to installed HomeOS web apps on isolated per-app hostnames without exposing HomeOS's privileged session or allowing arbitrary upstream proxying.

**Architecture:** The existing HomeOS HTTP service dispatches app-domain hosts to a dedicated app gateway handler and main-origin traffic to the existing API mux. A typed manifest `web` port identifies the only loopback HTTP service eligible for forwarding. The main API issues one-use tickets; redemption creates an app-host-only cookie and opaque bounded in-memory session. Every proxied request rechecks app authorization and device state.

**Tech Stack:** Go `net/http` and `httputil.ReverseProxy`, existing HomeOS auth/authz/store/manifest packages, JSON OpenAPI 3.1, existing Go test framework.

## Global Constraints

- Each app host is `<app-id>.apps.<PublicOrigin-host>`; the exact `apps.<PublicOrigin-host>` suffix is configured explicitly and gateway remains disabled when absent.
- HomeOS app ports stay loopback-only; gateway upstreams are pinned to `127.0.0.1` plus one signed manifest-declared TCP `web` port.
- Never share the HomeOS session or CSRF cookie with an app host, and never allow app-origin responses to receive HomeOS API CORS access.
- Tickets expire after 60 seconds and redeem once; app sessions expire after eight hours, are bounded in memory, and are reauthorized on every request.
- Never log tickets, app-session cookies, query strings, upstream bodies, or credentials; disable environment-driven HTTP proxies.
- Do not implement frontend layouts or UI components. Document the ticket-exchange contract for the user's future UI.
- No app gateway or ingress is enabled by default; operators still need wildcard DNS/TLS ingress and trusted client certificates before deployment.

---

### Task 1: Mark signed browser ports

**Files:**
- Modify: `internal/manifest/schema-v1.json`
- Modify: `internal/manifest/manifest.go`
- Modify: `internal/manifest/manifest_test.go`
- Modify: `catalog/starter/manifests/actual-budget.json`
- Modify: `catalog/starter/manifests/memos.json`
- Modify: `catalog/starter/manifests/uptime-kuma.json`

**Interfaces:**
- Consumes: Existing `Port` fields (`containerPort`, `hostPort`, `protocol`, `exposure`).
- Produces: `Port.Web bool`; `Manifest.WebPort() (int, bool)` returns the one validated published TCP web host port.

- [x] Add optional JSON `web` boolean to manifest ports; reject a web port unless `protocol` is `tcp`, `exposure` is `loopback`, and `hostPort` is nonzero. Reject more than one web port per app.
- [x] Add manifest tests proving one valid web port resolves to its host port, absent web port is not proxyable, and UDP/LAN/zero-port/multiple ports are rejected.
- [x] Mark the existing Actual Budget, Memos, and Uptime Kuma ports `web: true`.
- [x] Run `go test ./internal/manifest ./internal/runtime/compose`; verify existing non-web manifests still parse in the full suite.

### Task 2: Add bounded one-use app access grants

**Files:**
- Create: `internal/appaccess/manager.go`
- Create: `internal/appaccess/manager_test.go`

**Interfaces:**
- `Manager.Issue(appID, subject, deviceID string, now time.Time) (rawTicket string, expiresAt time.Time, err error)`
- `Manager.Redeem(rawTicket string, now time.Time) (rawSession string, Session, error)`
- `Manager.Lookup(rawSession, appID string, now time.Time) (Session, error)`
- `Session` contains only `AppID`, `Subject`, `DeviceID`, and `ExpiresAt`.

- [x] Generate 32-byte random URL-safe tickets and sessions; index only SHA-256 token hashes in private maps.
- [x] Enforce a 60-second ticket lifetime, one-time consume, eight-hour session lifetime, a 4,096 ticket/session combined cap, and expired-record pruning under a mutex.
- [x] Return generic errors for absent, expired, consumed, wrong-app, malformed, and over-capacity tokens; never include raw tokens in error strings.
- [x] Add tests for one-use redemption, expiry boundaries, wrong-app rejection, tampered tokens, cap behavior, cleanup, and concurrent duplicate redemption.
- [x] Run `go test ./internal/appaccess`.

### Task 3: Configure and route the isolated app domain

**Files:**
- Modify: `internal/config/config.go`
- Modify: `internal/config/config_test.go`
- Modify: `cmd/homeosd/main.go`
- Modify: `internal/api/server.go`
- Modify: `internal/api/server_test.go`

**Interfaces:**
- Add `Config.AppDomain string` sourced from `HOMEOS_APP_DOMAIN`.
- Add `api.Config.AppDomain string` and `api.Server.AppAccess *appaccess.Manager` (default a private manager when omitted).
- Existing `Server.Handler()` dispatches exact app hosts to `serveAppGateway`; all other hosts continue through the existing API mux.

- [x] Validate the domain as a lowercase DNS suffix exactly equal to `apps.` plus the HTTPS `PublicOrigin` hostname; reject IP literals, localhost, credentials, ports, paths, wildcards, invalid labels, and the same host as HomeOS.
- [x] Add config tests for unset/disabled, valid HTTPS HomeOS hostname, sibling mismatch, IP/localhost, case/port/path/wildcard errors.
- [x] Inject validated app domain into the API server from `homeosd`; ensure unset configuration keeps gateway routes unavailable.
- [x] Add host-routing tests proving only `<valid-app-id>.<AppDomain>` reaches the gateway and attacker-supplied lookalike/suffix/port hosts do not.
- [x] Run `go test ./internal/config ./internal/api`.

### Task 4: Issue and redeem app tickets

**Files:**
- Create: `internal/api/app_gateway.go`
- Modify: `internal/api/server.go`
- Modify: `internal/api/server_test.go`
- Modify: `api/openapi.yaml`

**Interfaces:**
- `POST /api/v1/apps/{appID}/access-tickets` returns `{appId, appOrigin, ticket, expiresAt, exchangePath}`.
- `POST https://<appID>.<AppDomain>/.well-known/homeos/session` accepts `{ticket}` and sets a host-only app session cookie.

- [x] Implement ticket issuance with current `Operate` authorization (app pages can mutate app-owned data), CSRF protection, package/app verification, audit-before-release, bounded empty-body decoding, and a response origin constructed only from validated app ID/domain.
- [x] Implement exact-origin ticket redemption with JSON content type, a 1 KiB body limit, atomically consume the ticket, set `__Host-homeos_app_session` with Secure/HttpOnly/SameSite=Strict/Path=/ and eight-hour max age, and return no token in the response body.
- [x] Implement CORS preflight/headers only for the exact HomeOS `PublicOrigin`, one exchange path, POST, and `Content-Type`; never enable CORS on proxied app content or HomeOS API routes.
- [x] Audit issuance and redemption without logging ticket values; audit storage failure prevents ticket creation or cookie issuance. On audit-write failure, any in-memory grant is revoked.
- [x] Add API tests for CSRF, wrong origin, replay, cookie flags, running app/device authorization, viewer denial, cross-app write rejection, oversized issue/exchange bodies, and injected audit failures that withhold tickets and cookies.
- [x] Document the headless UI contract (issue ticket, credentialed cross-origin POST to exchange path, then navigate to returned app origin) without adding frontend code.

### Task 5: Proxy only declared app web services

**Files:**
- Modify: `internal/api/app_gateway.go`
- Create: `internal/api/app_gateway_test.go`
- Modify: `api/openapi.yaml`
- Modify: `docs/CATALOG.md`
- Modify: `deploy/PACKAGE.md`
- Modify: `docs/OPERATIONS.md`
- Modify: `docs/SECURITY.md`

**Interfaces:**
- Requests to a valid app hostname at any path are proxied to that app's declared `web` host port on `127.0.0.1`.
- `/.well-known/homeos/session` is handled only by ticket redemption, never forwarded.

- [x] Authenticate the app cookie, bind session to request host/app ID, recheck current device and app `Operate` grant on every request, require exact app origin for writes/WebSocket upgrades, and refuse stale/corrupt/non-web manifests.
- [x] Pin upstream URL to `http://127.0.0.1:<manifest.WebPort()>`; set `Proxy=nil`, bound response headers/dial time/header timeout/idle connections, and retain streaming for large uploads/downloads.
- [x] Remove the HomeOS app cookie before forwarding, strip inbound forwarding/hop-by-hop headers, set validated `X-Forwarded-Host` and `X-Forwarded-Proto`, and remove upstream attempts to set the reserved HomeOS cookie.
- [x] Preserve request root paths and query semantics; support WebSocket upgrades; redact sensitive query strings from gateway logs; use generic failures for unknown hosts, revoked grants, and unavailable apps. Established WebSockets reauthorize every 30 seconds and close after revocation.
- [x] Test local HTTP proxy routing, paths/query, cookie isolation, hostile forwarded headers, upstream cookie collision, response-header timeout, WebSocket upgrade, and device-revocation closure.
- [x] Document required wildcard DNS and trusted TLS ingress, disabled-by-default configuration, an Nginx reverse-proxy example, and the fact that direct `lan` exposure is not equivalent.

### Task 6: Rebuild, install, and review

**Files:**
- Modify: `PLAN.md`
- Modify: `CHECKLIST.md`
- Modify: `docs/superpowers/plans/2026-11-16-isolated-app-web-gateway.md`

- [x] Run focused packages and the full `go test ./...` and `go vet ./...` suites; parse OpenAPI YAML and verify packaged systemd units in Ubuntu WSL.
- [x] Build matched amd64/arm64 Debian artifacts, verify checksums, import signed catalog generation 3 into isolated state, install amd64 into clean Ubuntu 22.04 WSL, confirm `HOMEOS_APP_DOMAIN` is unset, and confirm all HomeOS services/timer remain inactive and disabled.
- [x] Record that WSL/unit tests do not prove phone DNS/TLS, ingress behavior, browser isolation, real app compatibility, or target-laptop qualification; these remain required before enabling the feature.

## Remaining test and release gates

- Qualify the gateway through a real wildcard DNS/TLS ingress and phone browser, test browser origin/storage isolation with real starter apps, and repeat install/runtime checks on the target Ubuntu laptop.
