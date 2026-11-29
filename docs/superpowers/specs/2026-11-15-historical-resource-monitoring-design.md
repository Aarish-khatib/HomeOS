# Historical resource monitoring design

## Goal

Keep a bounded local history of HomeOS host and running-app resource snapshots so authorized clients can review trends and diagnose contention without polling live Docker on every page refresh.

## Scope

- Collect the existing host resource snapshot once per minute and each running app's existing Compose stats every five minutes.
- Store samples in HomeOS SQLite. Keep the newest seven days, with a hard ceiling of 100,000 samples across all scopes.
- Continue to report Docker's existing bounded string values for app container metrics; do not infer CPU utilization from host load or invent normalized byte counters from human-readable Docker strings.
- Add read-only history endpoints for system and per-app metrics. System history is owner/admin-only; app history requires the existing app-scoped read permission.
- Do not add UI, live subscriptions, alerts, remote telemetry, resource enforcement, or external storage.

## Architecture

An `internal/monitor` sampler runs in the HomeOS control process with a cancellation context. It calls only the existing fixed host-helper operations, parses responses through the existing bounded Compose parsers, and stores one host row and one aggregate app row per successful sample. Host collection runs every minute. App collection runs every five minutes and skips apps not in the `running` state. Failures are logged without storing invented or partial samples; a later successful poll resumes collection.

SQLite schema 12 adds a `resource_samples` table containing a scope (`system` or `app`), app ID (empty for system), UTC observation timestamp, and bounded JSON payload. Observation timestamps use fixed-width nine-digit fractional UTC strings so SQLite's lexical ordering remains chronological across client timestamps with or without fractional seconds. Migration from schema 11 normalizes already-recorded variable-precision timestamps before they are queried. A unique key prevents duplicate samples for a scope and observation time. Indexes support time-window queries. Inserts and an independent hourly cleanup both prune rows older than seven days and remove oldest rows if the global 100,000-row ceiling is exceeded. The API returns at most 1,000 rows per call and uses a strict time cursor for pagination.

`GET /api/v1/system/resources/history` accepts optional RFC3339 `from`, `to`, and `before` query values plus `limit`. `from` defaults to the preceding 24 hours; `to` defaults to now; the requested window cannot exceed seven days; `limit` defaults to 500 and is capped at 1,000. Points are returned oldest-to-newest, with `nextBefore` when earlier rows remain. `GET /api/v1/apps/{appID}/resource-usage/history` follows the same contract and existing app read authorization.

## Failure and privacy behavior

- If the host helper or Compose stats call fails or returns malformed output, the sampler records no row for that source and logs a bounded error.
- Database write failures do not stop the API process or the next poll.
- Query windows outside retention, malformed timestamps, reversed ranges, invalid limits, and cross-scope access are rejected.
- Sample payloads contain the same bounded fields already exposed by live resource endpoints. They are local-only, subject to existing API authorization, and removed by retention.
- No raw command output, secrets, environment variables, or container logs are stored.

## Verification

Tests cover migration from schema 10, duplicate rejection, retention and global cap pruning, time-window ordering and pagination, sampler cadence and failure behavior, app authorization, malformed query rejection, and stable OpenAPI parsing. Full Go tests, vet, Linux amd64/arm64 builds, and Debian package inspection are required. Native Compose sampling remains a target-Ubuntu qualification gate.

## Alternatives considered

1. Poll from each client: this creates repeated Docker load, loses samples when no client is open, and has no durable history.
2. Deploy Prometheus or another time-series service: this adds a second service and persistent volume before HomeOS has a stable telemetry contract.
3. Store bounded snapshots in the existing SQLite database: selected for the first release because it reuses the existing state boundary and has explicit limits and retention.
