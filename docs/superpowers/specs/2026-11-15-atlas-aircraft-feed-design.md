# Atlas aircraft feed design

## Goal

Add an optional, cache-only Atlas aircraft layer backed by a bounded ADSB.lol area query, while limiting upstream disclosure, request volume, retention, and protected-aircraft exposure.

## Source decision

Use the documented ADSB.lol `/v2/lat/{lat}/lon/{lon}/dist/{radius}` endpoint. Its current OpenAPI document states that unauthenticated access is limited to 500 requests/day per source IP; one five-minute poll consumes at most 288/day before other clients or restarts. The endpoint is metered and returns `429` with `Retry-After`. The data license is ODbL 1.0; the API source code license is separate and is not inherited by data consumers. Every normalized observation carries ADSB.lol attribution and the ODbL terms link. OpenSky is excluded from the operational feed because its official terms require prior written approval for any live product/service or automated REST use.

This first integration is strictly opt-in. The administrator must configure the area center and radius. With no complete configuration, HomeOS performs no aircraft network requests. The configured coordinates are sent only to the fixed ADSB.lol origin and never returned in errors, logs, metrics, or API metadata.

## Behavior

- Read `HOMEOS_ATLAS_AIRCRAFT_LAT`, `HOMEOS_ATLAS_AIRCRAFT_LON`, and `HOMEOS_ATLAS_AIRCRAFT_RADIUS_NM` as an all-or-none group. Latitude/longitude must be finite WGS84 values; radius must be 1–250 nautical miles.
- Poll once every five minutes, with a persisted cross-restart minimum interval of five minutes. Never exceed the fixed provider origin or follow redirects. Bound timeout, response bytes, and aircraft records; return sanitized errors.
- Validate the complete provider envelope and each usable aircraft entry. Require a valid six-hex ICAO address, finite/range-valid coordinates, bounded position age, and coherent provider timestamps. Reject duplicate aircraft IDs and an envelope count mismatch.
- Exclude records marked in ADSB.lol's `dbFlags` as PIA or LADD. Store only the latest area snapshot, capped at 1,000 aircraft; do not store tracks, route history, registration, operator, or raw payloads.
- Use provider `rc` as the reported radius of containment only when it is finite and within the evidence contract. If absent, leave accuracy unknown and explain it in the uncertainty note. Keep direct source timestamps and mark records stale when the fix exceeds the freshness threshold.
- On failed refresh, retain the previous snapshot, mark source availability offline, and honor `Retry-After` for rate limiting. A cache read never triggers a fetch.
- Serve `GET /api/v1/modules/atlas/aircraft` only to callers with Atlas read permission. Return attribution and source freshness metadata without revealing the configured query center/radius.
- Preserve existing USGS tables and behavior; add separate SQLite tables for aircraft observations and source state.

## Interfaces

- `adsblol.Client.FetchSnapshot(context.Context, Query) (FeedSnapshot, error)` uses a fixed HTTPS origin and returns normalized evidence observations plus provider cache time.
- `aircraft.Service.Refresh(context.Context) error`, `Snapshot(context.Context) (Snapshot, error)`, and `Run(context.Context, func(error))` implement durable refresh, stale cache reads, and five-minute polling.
- `store.SaveADSBLolAircraftSnapshot`, `RecordADSBLolAircraftFailure`, and `LoadADSBLolAircraftSnapshot` validate and persist the replace-only snapshot.
- The API server receives an optional `AtlasAircraftReader`; a missing service returns a generic unavailable response.

## Verification

Tests cover disabled-by-default configuration, exact coordinate/radius validation, fixed-origin/no-redirect HTTP behavior, timeout and size limits, malformed/truncated/duplicate provider records, PIA/LADD exclusion, coordinate and `rc` validation, timestamp/freshness behavior, sanitized errors, cache-only API reads, stale-cache preservation after failures, cross-restart rate limiting, and honoring `Retry-After`. Run the HomeOS Go package tests, full supported Go command/internal suite, vet, and package builds. A live fetch, privacy review of the configured area, ODbL deployment review, and actual Ubuntu target qualification remain release checks.
