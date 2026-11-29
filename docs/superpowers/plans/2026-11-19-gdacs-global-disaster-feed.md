# GDACS Global Disaster Feed Implementation Plan

**Goal:** Add an opt-in, bounded, cache-only Atlas layer for global GDACS disaster observations.  
**Design:** `docs/superpowers/specs/2026-11-19-gdacs-global-disaster-feed-design.md`

## Tasks

1. [x] Implement `internal/atlas/gdacs` RSS fetch/parser. Accept only fixed event IDs, official GDACS URLs, explicit UTC timestamps and WGS84 points; bound bytes/items and return validated `evidence.Observation` records. Add fixture and hostile-input tests. A live read-only smoke check normalized all 220 feed items from Ubuntu 24.04 WSL; the check reported only aggregate count/time and retained no payload.
2. [x] Add an `internal/atlas/disasters` refresh/snapshot service following existing Atlas patterns: 6-minute persisted cadence, 10-second refresh timeout, cache-only reads, preserved cache on failure, explicit stale/offline status.
3. [x] Add SQLite snapshot/state tables, source-specific validation and a version-30 schema record. Test atomic replacement, failure preservation, invalid cache rows, cache-index/state consistency and schema-29 migration with existing app/lifecycle-job rows preserved.
4. [x] Add default-off `HOMEOS_ATLAS_GDACS_ENABLED` config; wire the service into `homeosd` without creating a poller when disabled. Exact boolean parsing and disabled-by-default behavior are covered.
5. [x] Add the global `atlas:Read` cache-only API route, OpenAPI contract and source/disclaimer docs. Test authorization, unavailable state, cache-only behavior and error redaction.
6. [x] Run focused and full Go tests/vet, parse OpenAPI, build amd64/arm64 `0.1.134`, verify checksums/metadata/docs/systemd, migrate a disposable schema-29 database and verify existing app/job rows, then upgrade only the Ubuntu 24.04 WSL test install while confirming its DB bytes and inactive/disabled unit states remain unchanged.

## Explicit limits

- No household coordinates, credentials, external event subscriptions, or real-time alert delivery.
- No raw XML or unbounded provider text is retained.
- Provider classifications are not emergency instructions, verified facts, or safety automation triggers.
- Do not mutate accepted catalog packages or introduce a new catalog signing key.
