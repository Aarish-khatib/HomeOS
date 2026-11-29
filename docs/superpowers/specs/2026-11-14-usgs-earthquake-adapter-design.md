# USGS earthquake evidence adapter

## Goal

Add a bounded, read-only adapter that converts the USGS real-time GeoJSON earthquake summary feed into HomeOS public-event evidence records. The adapter is a source integration only: it does not persist data, expose an API, or render map/UI elements.

## Approaches considered

1. **Keep evidence schema v1 and omit coordinates when accuracy is absent.** This preserves the schema but throws away the feed's core geospatial value.
2. **Use a guessed or maximum-size accuracy radius.** This preserves coordinates but misrepresents what the source reports and makes the value misleading.
3. **Add schema v2 with optional quantitative uncertainty and preserve v1 decoding.** This accurately distinguishes missing accuracy from zero error while retaining existing v1 records. This is selected.

## Design

- Add evidence schema v2. Location accuracy, time uncertainty, and location uncertainty become optional numeric measurements. In v2, omission means unknown; if any are omitted, a bounded uncertainty note is required. Schema v1 remains accepted only when all formerly required numeric fields are present and valid.
- Add `internal/atlas/usgs` with a fixed endpoint at USGS's M2.5+ past-day GeoJSON summary feed. No caller-controlled URL, proxy, cookie, auth header, or redirect is accepted.
- Bound fetch time to eight seconds, body size to 8 MiB, and feature count to 5,000. Require HTTPS, the exact USGS hostname/path, an HTTP 200 response and a JSON media type. Reject duplicate JSON keys and malformed records rather than returning a partial snapshot.
- Map each USGS feature to a stable `usgs:earthquake:<feature-id>` observation with source-reported event time and epicenter, USGS event-page link, retrieval time, feed-generation freshness, explicit attribution, and provenance. Do not derive a numeric coordinate or event-time error radius from GeoJSON coordinates. The uncertainty note must say the summary feed does not provide those numeric error values.
- Keep source freshness separate from event time. A feed generated within three minutes is `current`; older data is `stale`; missing or future feed-generation time is `unknown`.
- Sort output by stable evidence ID so callers receive deterministic results. Reject duplicate IDs, invalid coordinates, invalid event timestamps, excessive payloads, and unsafe source URLs.

## Data flow and errors

`Client.Fetch(ctx)` requests the fixed feed using a no-redirect HTTP client, reads at most 8 MiB plus one byte, and passes the snapshot and injected current time to a pure parser. The parser validates the FeatureCollection and emits only fully valid evidence records. Any network, status, body, feed, or feature validation error returns no snapshot. The caller can choose a later retry; the adapter has no persistence side effects.

## Verification

Tests use an in-memory HTTP server or a fake HTTP transport and cover normalization, unknown accuracy, freshness boundaries, stable ordering, exact endpoint/redirect handling, HTTP failures, size and feature-count limits, duplicate keys and IDs, malformed timestamps/coordinates, and v1 compatibility. No live USGS request is part of the test suite.

## Source and attribution

The USGS documents its GeoJSON summary format as a programmatic interface and describes its real-time feed cadence as one minute. USGS says most information is public domain and asks users to credit it. The adapter will record USGS attribution and a link to the credit policy. This review applies to USGS information only; third-party material, imagery, and future feeds require separate review.
