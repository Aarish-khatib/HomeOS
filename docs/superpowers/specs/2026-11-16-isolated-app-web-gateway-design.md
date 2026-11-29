# Isolated HomeOS App Web Gateway

## Goal

Let an enrolled HomeOS user open an installed app's web interface from a browser without exposing the app's port directly to the LAN or giving untrusted app code access to HomeOS's privileged browser origin.

## Security boundary

Each web app uses a distinct hostname of the form `<app-id>.<app-domain>`, where `app-domain` is explicitly configured and differs from the exact HomeOS `PublicOrigin` host. A wildcard DNS/TLS ingress forwards both the HomeOS origin and app hostnames to the loopback-only HomeOS service. The HomeOS app port itself remains loopback-bound. No ingress, app domain, or gateway is enabled by default.

HomeOS issues short-lived, single-use app access tickets only to a device with `Operate` permission for the installed app, because app content can change app data. Ticket redemption is accepted only from the configured HomeOS origin. Successful redemption sets a separate `Secure`, `HttpOnly`, `SameSite=Strict`, host-only `__Host-homeos_app_session` cookie. That cookie and its in-memory session are bound to one app ID, user, device, and expiry. The gateway checks the current app grant and device state for each HTTP request. Process restart invalidates outstanding app tickets and app web sessions; the user can issue a new ticket from an authenticated HomeOS session.

## Upstream selection and forwarding

Signed app manifests may mark one TCP port as `web`. A web port must publish to loopback, have a fixed nonzero host port, and be unique across the app's services. The gateway verifies the stored manifest digest and only forwards to `http://127.0.0.1:<declared-host-port>`. It rejects missing, stale, stopped, or ambiguous app definitions and never reads an upstream host or port from request data.

The reverse proxy preserves the upstream root path, supports HTTP streaming and WebSocket upgrade, and uses no environment-configured proxy. It drops caller-supplied `Forwarded` and `X-Forwarded-*` values, sets validated forwarding metadata, removes hop-by-hop headers, strips the HomeOS app-session cookie before contacting the upstream, and refuses upstream attempts to set the reserved HomeOS cookie. App hosts have browser-origin, cookie, local-storage, and service-worker isolation from HomeOS and from other apps. The gateway does not rewrite HTML or host application assets under a path prefix.

## Ticket and session behavior

- `POST /api/v1/apps/{appID}/access-tickets` is authenticated, CSRF-protected, idempotency-key-free, operate-authorized, audited, and returns the app origin plus an opaque ticket with a 60-second lifetime.
- The browser exchanges the ticket with `POST https://<app-id>.<app-domain>/.well-known/homeos/session`, using JSON and an exact `Origin` match to `PublicOrigin`. Only this endpoint receives narrowly scoped CORS permission from the HomeOS origin.
- Ticket hashes and resulting app sessions are held in a bounded in-memory manager; raw ticket/cookie values are never logged or persisted. A ticket is consumed atomically once. Maximum ticket/session counts are bounded and expired records are pruned on use.
- The app session lasts at most eight hours. Every request rechecks that the device remains active and still belongs to the session subject, and that current HomeOS authorization grants `Operate` for the same app. Mutating HTTP methods and WebSocket upgrades require the exact app origin; cross-site requests and sibling-app requests are rejected. Established WebSocket connections recheck authorization every 30 seconds and close on revocation or session expiry.
- App sessions do not authenticate HomeOS API routes. HomeOS API writes still require the main-origin session, device proof, matching CSRF token, and exact main `Origin`.

## Failure behavior and operations

The gateway returns generic not-found for unknown app hosts and unavailable for stopped/unhealthy apps. Invalid or expired tickets and revoked sessions fail closed. Upstream dial, response-header, connection-pool, and idle-connection limits are bounded; one bounded HTTP transport is shared across requests. WebSocket upgrades are allowed only after app authorization and remain tied to that grant. Access-ticket issue, ticket redemption, and restore-sensitive failures are audited without recording tokens, query strings, cookies, or app content. Health/status checks must not return upstream secrets.

HomeOS does not issue public DNS records or certificates. Operators must configure a wildcard app-domain DNS record and a trusted TLS ingress that forwards `Host` unchanged to HomeOS; phone/browser trust and remote-access DNS/TLS must be qualified before enabling app links. HomeOS `Read` permission alone does not grant browser access to an app because app pages can perform app-specific changes. Direct `lan` port exposure is not a substitute.

## Acceptance evidence

Unit and integration tests must prove app-host binding, app-ID/manifest/digest/port selection, cookie separation, ticket one-use/expiry/capacity, permission and device revocation, exact-origin redemption, no HomeOS API access from app origins, hostile Host and forwarding-header rejection, upstream redirect/cookie handling, timeout and header bounds, root-relative paths, and WebSocket upgrade/close behavior. A browser-level qualification must open at least one app that uses root-relative paths and WebSockets; verify that app content cannot read HomeOS API responses or issue HomeOS writes; verify two app origins cannot read each other's cookies/local storage; and confirm phone/LAN DNS and trusted TLS through the chosen ingress.

## Deliberate limits

The first gateway release supports HTTP(S)-browser apps with one declared TCP web port. It does not provide generic raw TCP/UDP forwarding, path-prefix rewriting, public exposure, arbitrary Compose, app-specific network policy, or remote authentication of an app's own API. Media mounts, app environment settings, and secret delivery remain separate platform work.
