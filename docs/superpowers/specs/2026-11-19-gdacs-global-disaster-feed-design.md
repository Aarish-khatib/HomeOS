# GDACS Global Disaster Feed Design

**Date:** 2026-11-19  
**Status:** Implemented and package-qualified in Ubuntu 24.04 WSL; native-target qualification remains open
**Scope:** Add an opt-in, cache-only Argos Atlas layer for GDACS global natural-hazard notifications.

## Goal

Expose a bounded global snapshot of GDACS earthquake, tropical cyclone, flood, volcano, drought, and wildfire records. Preserve source attribution, source timing, coordinates, and the source's uncertainty. Keep this as an informational Atlas layer; it is not an emergency warning or notification channel.

## Source and privacy

- Fetch only `https://www.gdacs.org/xml/rss.xml` with a fixed identifying User-Agent.
- Send no household coordinates, API key, query string, or user-specific input.
- Request at most once every 6 minutes (the source feed's documented update cadence), with a 10-second timeout, 4 MiB response cap, and 500 item cap. Reject redirects and any cross-host links.
- Parse RSS fields into the existing `evidence.Observation` contract; never store raw XML.
- Preserve the required attribution `Global Disaster Awareness and Coordination System (GDACS)` and the official October 2025 terms link.
- State that alerts are model-derived, may be incomplete or uncertain, and must be confirmed with local/national authorities. Never use these data for automated life-safety actions.
- Keep the poller disabled unless `HOMEOS_ATLAS_GDACS_ENABLED=true` is set.

## Data contract

- Accept only event identifiers with the fixed GDACS types `EQ`, `TC`, `FL`, `VO`, `DR`, or `WF` followed by bounded digits.
- Map title, bounded description, feed GUID, `gdacs:fromdate`, `gdacs:todate`, `gdacs:iscurrent`, `dc:subject`, and `georss:point` to typed observations.
- Require a valid finite WGS84 point and valid source event times. Deduplicate by event ID and reject malformed feed snapshots rather than publishing partial rows.
- Set confidence to a conservative source-model basis and leave numeric accuracy unknown when GDACS does not provide it. Preserve the uncertainty note and attribution in each row.
- Keep a single atomically replaced snapshot and its source state in SQLite. Failed refreshes keep the prior data and mark only source availability offline.

## HomeOS integration

- Bump the SQLite schema to version 30 and add bounded observation/state tables.
- Add an optional authenticated `GET /api/v1/modules/atlas/disasters` route, scoped to `atlas:Read`. It reads local cache only and returns a generic unavailable response before the first good snapshot.
- Keep the poller opt-in in daemon configuration; disabling it performs no upstream network access.
- Document scope, provider credits, timestamps, freshness, and the non-emergency disclaimer in Atlas/API docs and OpenAPI.

## Acceptance criteria

1. Parser tests prove strict host/type/time/coordinate validation, redirect refusal, byte/item bounds, deduplication, attribution, and no raw XML retention.
2. Service/store tests prove atomic snapshot replacement, failure retention, stale status, and startup retry cadence.
3. API tests prove `atlas:Read` authorization, cache-only reads, fixed error redaction, and disabled/unavailable behavior.
4. Configuration tests prove default-off operation and strict boolean parsing.
5. Full Go tests/vet and OpenAPI parsing pass; matched amd64/arm64 `.133` packages validate; package docs match source; a disposable schema-29 database migrates to 30 with existing rows preserved; `.132`→`.133` WSL package upgrade leaves the installed DB byte-for-byte unchanged while all HomeOS units remain inactive/disabled.

## Official source references

- GDACS RSS feed: <https://www.gdacs.org/xml/rss.xml>
- GDACS API/feed reference: <https://www.gdacs.org/feed_reference.aspx>
- GDACS API quick start: <https://www.gdacs.org/Documents/2025/GDACS_API_quickstart_v2.pdf>
- GDACS Terms of Use (October 2025): <https://www.gdacs.org/Documents/2025/GDACS_Terms_of_use_Oct_25.pdf>
