# Private Frigate event metadata design

## Goal

Expose a bounded, read-only list of recent Frigate detection events through the existing HomeOS private-camera module so the owner can later add a UI without giving it direct Frigate access.

## Status

Implemented in the private-camera client and HomeOS API. Focused camera/API tests, the full Go suite, focused/full vet, and OpenAPI YAML parsing pass. A configured authenticated Frigate instance and target-host qualification remain external gates.

## Contract

- Add `GET /api/v1/modules/private-cameras/events`, protected by the existing enrolled-device proof and `private-cameras` Read grant.
- Accept `limit` from 1 through 50 (default 20) and an optional exact camera name. Reject repeated or malformed query parameters. Cap upstream JSON at 1 MiB and return at most 50 events.
- Request Frigate's authenticated `GET /api/events` using fixed query fields only: camera filter if supplied, limit, thumbnails disabled, and UTC. Preserve Frigate's endpoint ordering; do not pass an undocumented sort value. Do not allow caller-provided Frigate paths, labels, source IDs, arbitrary filters, or upstream origins.
- Return a HomeOS projection containing only event ID, label, camera name, start/end timestamps, zones, and clip/snapshot availability booleans. Validate identifiers, strings, timestamps, zone count, duplicate IDs, and response limits. Do not expose thumbnail URLs, sublabels, event `data`, recognized plates, model identifiers, or upstream response fields.
- Keep the response private/no-store; do not persist event content or send it to Atlas/public evidence. Each request writes a redacted module-specific audit event before data is returned. An audit failure returns no event content.
- Preserve the existing Frigate HTTPS-or-loopback origin rule, in-memory bearer token, redirect rejection, timeout, and bounded response handling.

## Verification

Use an httptest Frigate server to prove fixed filtering, authentication, token refresh compatibility, bounded limit, strict malformed/oversized event rejection, sensitive-field omission, and no unexpected upstream requests. Use an API test with a fake camera client to prove device/read authorization, query rejection, no-store headers, audit-before-release, and withholding data when audit persistence fails. Parse OpenAPI and run focused camera/API tests plus the full Go suite/vet.

## Boundaries

This increment returns event metadata only. It does not proxy clips, snapshots, continuous live video, event search, mutations, notifications, public Atlas evidence, or per-camera authorization. The existing `private-cameras` Read grant covers the configured Frigate account's camera set; per-camera grants remain a separate design.

## Upstream contract

Frigate's current official API documents `GET /api/events` with camera, limit, sort, and timezone query parameters and an authenticated-user role requirement: https://docs.frigate.video/integrations/api/events-events-get/ .
