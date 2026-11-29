# Atlas earthquake cache and API

## Goal

Make the existing USGS earthquake adapter useful to HomeOS clients by keeping a bounded local history and serving it through an authenticated, read-only API. The feed refresh runs as a background worker, so GET requests never cause network access.

## Approaches considered

1. Fetch from USGS on each GET. This is simple but makes API latency and availability depend on the source and lets reads trigger outbound traffic.
2. Keep only an in-memory snapshot. This is simple but discards offline access after process restart.
3. Periodically refresh into SQLite and serve the last successful snapshot. This is selected: it is restart-safe, offline-capable, and separates collection from reads.

## Design

- Add SQLite migrations through schema 8. Store normalized USGS observations by stable evidence ID and record last-check, last-success, feed-generation time, availability, and feed freshness. Upserts are one transaction; failed refreshes preserve prior observations and successful-feed metadata.
- Retain at most seven days and 10,000 observations for the USGS source. Every input record is revalidated and must be schema v2 with the fixed source ID and stable USGS event ID prefix. Database reads are bounded to 5,000 records.
- Add an `internal/atlas/earthquakes` service that refreshes immediately at startup and then once every 60 seconds. It serializes refreshes, applies a ten-second outer deadline, and marks the source offline on failure without storing upstream error text.
- Add `GET /api/v1/modules/atlas/earthquakes`. It returns only the cached observations and source-state envelope. It requires enrolled-device session proof and `atlas` read permission. It never triggers a fetch or accepts filters/URLs.
- Cached observations report `availability=offline` when the last scheduled refresh failed. Freshness combines source-feed freshness with local cache age; a stale or unknown source result cannot be made current by a recent local fetch. The API exposes last check, last successful fetch, and source feed-generation time separately. A source that has never returned a valid snapshot yields a bounded `503` error.
- The worker is canceled with HomeOS shutdown. The source is fixed and credential-free. UI, case management, map rendering and other providers remain out of scope.

## Failure behavior

An HTTP or parse failure does not overwrite records. The worker records a generic failed-check status and keeps the prior snapshot. SQLite failures are logged and the previous database state remains intact. The API never exposes raw error strings or partial feed results. A corrupted stored JSON row is skipped only if the source transaction had already validated and persisted it; on decode failure the entire response fails with `503` and a generic message.

## Verification

Tests cover migration from schema 6, atomic upsert/retention, invalid record rejection, bounded reads, first-fetch failure, successful and failed refreshes, upstream-stale preservation, offline status conversion, no GET-triggered fetch, and read authorization. OpenAPI parsing and full Go tests/vet are required. Live Docker/Ubuntu qualification remains separate.
