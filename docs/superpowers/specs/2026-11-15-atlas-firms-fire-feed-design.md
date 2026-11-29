# Atlas NASA FIRMS fire-detection feed design

## Goal

Add an optional, bounded NASA FIRMS hotspot layer to Atlas that retains only a recent, source-attributed snapshot. It must remain disabled until an administrator supplies a protected FIRMS MAP_KEY and an explicit bounded geographic rectangle.

## Boundaries

- Use one fixed HTTPS endpoint and a fixed dataset identifier for the first release. No caller-controlled origin, redirect, proxy, query, cookie, or arbitrary product is accepted.
- Configuration is opt-in: both `HOMEOS_ATLAS_FIRMS_MAP_KEY` and `HOMEOS_ATLAS_FIRMS_AREA` must be present. The area uses `west,south,east,north` WGS84 coordinates, cannot cross the antimeridian, and is bounded in width, height, and area. No default household location is inferred.
- The key and configured area must never appear in logs, API output, error text, database state, or metrics. The fixed-origin request is issued only by the background feed service. The API is authenticated and cache-only.
- Poll no more frequently than once every 15 minutes across service restarts. Respect upstream rate limiting and bounded `Retry-After`; do not request global data or multi-day backfill.
- Bound HTTP time, response bytes, and the number of accepted rows. Parse a single CSV snapshot all-or-error; reject malformed headers, duplicate IDs, invalid dates/times, non-finite/out-of-range coordinates, unsupported confidence values, and source-version mismatch. Keep only the newest 1,000 detections.
- Normalize a record as a source report of a satellite thermal anomaly. Preserve satellite/acquisition timestamp, sensor, confidence category, pixel scan/track dimensions and fire-radiative-power only as provider facts. Do not turn pixel dimensions into an error radius or call a hotspot a confirmed wildfire/perimeter.
- Persist the latest snapshot and source state atomically. A failed refresh changes availability and scheduling but preserves the last successful snapshot. API reads report stale/offline independently from observation time.
- Retain no raw response, MAP_KEY, household area, or location history. Use stable IDs derived from dataset, satellite, acquisition timestamp, and coordinates. Purge records older than 72 hours and cap stored entries at 1,000.
- Add a dedicated `/api/v1/modules/atlas/fires` read endpoint requiring Atlas read permission. No write/control route is included.
- Respect NASA FIRMS access policy and preserve dataset attribution. The operator must obtain the MAP_KEY and accept the applicable provider terms. Record the precise product and terms URL in every normalized observation.

## Implementation shape

- `internal/atlas/firms`: fixed-origin CSV client, area validator, rate-limit error and normalized `evidence.Observation` records.
- `internal/atlas/fires`: serialized refresh service, restart-safe 15-minute scheduling, stale-aware cache snapshot and bounded failure behavior.
- `internal/store`: schema 10 tables for fire observations and source state; strict record identity/limit validation and transactionally replaced recent snapshot.
- `internal/config` and `cmd/homeosd`: optional key/area configuration; do not instantiate or log a feed service unless both are valid.
- `internal/api`, `api/openapi.yaml`, and `docs/ATLAS-EVIDENCE.md`: authenticated cache-only endpoint, source-state schema, safe operator setup and product limitations.

## Verification

Use fake HTTP responses only. Cover correct normalization, explicit empty result, credential and area redaction, redirect/origin/content-type/status rejection, timeout and size bounds, hostile CSV/header/duplicate cases, invalid coordinates/timestamps, future timestamps, record-count limits, confidence categories, rate-limit handling, restart-safe scheduling, atomic cache replacement, stale/offline behavior, retention, API authorization, and proof that API reads never call the source. Run the Go package suite, full HomeOS Go suite, vet, OpenAPI parse, amd64/arm64 builds and package-content checks. No live key or request is used in tests. Target-host and provider-account qualification remain release gates.

## Sources reviewed

- [NASA FIRMS API usage guide](https://firms.modaps.eosdis.nasa.gov/content/academy/data_api/firms_api_use.html)
- [NASA FIRMS MAP_KEY registration and limits](https://firms.modaps.eosdis.nasa.gov/api/map_key)
- [NASA Earth science data policy](https://www.earthdata.nasa.gov/learn/use-data/data-use-policy)
- [NASA FIRMS source review](../../../../research/argos-source-feed-review.md)
