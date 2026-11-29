# Atlas evidence contract (v1 and v2)

`internal/atlas/evidence` defines a reusable, local data contract for source-linked public time and location observations. The USGS earthquake adapter collects one fixed feed. An optional ADSB.lol adapter can collect a manually configured circular area. HomeOS persists normalized observations and serves both cached snapshots through authenticated APIs. Map rendering is not included.

## Record contents

Each observation includes a stable evidence ID, a bounded public subject category and ID, a short plain-text claim, source identity and attribution links, observation and retrieval times, optional WGS84 coordinates, confidence and uncertainty, freshness/availability, and a bounded provenance chain.

`Source.URL` and `AttributionURL` are required HTTPS URLs. `TermsURL` is optional HTTPS. These URLs cannot contain userinfo, query strings, or fragments, which prevents embedding credentials or signed tokens in provenance links. The contract records the source's license label and links to source terms, but it does not decide whether a particular use or redistribution is permitted. `ValidUntil`, when supplied, must be at or after `ObservedTo` so it cannot truncate the observation interval.

Coordinates use decimal-degree WGS84. Latitude and longitude are range-checked. A known accuracy radius must be positive and no greater than 20,000 km; v2 can omit it when the source gives no quantitative radius. Time and location uncertainty are similarly optional in v2. Whenever any numeric measurement is unknown, a bounded note must explain that. V1 remains readable only when all numeric measures required by v1 are present. Location uncertainty cannot understate a known location accuracy radius. Confidence is in `[0,1]` with an enumerated basis. A known time uncertainty is capped at one year. The claim is limited to 512 Unicode characters and rejects control characters.

The supported subject kinds are public assets/events, aircraft, vessels, natural hazards, satellites, public cameras, and infrastructure. Private people and account profiles are outside this contract. Subject IDs should be provider or application identifiers, not names, contact details, or credentials. The model intentionally omits raw upstream payloads and secrets.

## Freshness and offline behavior

Availability (`online` or `offline`) describes how the record was read. Freshness (`current`, `stale`, or `unknown`) is a separate assessment made by the importer and includes the assessment time. Offline records may be current or stale. `AssessFreshness` provides a pure helper based on the observation time, an optional validity end, and a caller-supplied maximum age; the source adapter must choose a policy appropriate to that source.

## Safe provenance

Provenance stores only a bounded list of enumerated processing operations and optional input evidence IDs. It is not a general-purpose notes field. Importers should retain the source attribution, preserve whether a location was reported or derived, and use `estimated`/`geocoded` steps when applicable. Derived positions must not be represented as measured positions. The schema does not currently encode location method as a separate typed field, so integration must add that before displaying precise measured-versus-estimated semantics.

`Decode` rejects oversized JSON, duplicate keys, unknown fields, and invalid values. Callers should validate again after constructing a value in Go, before persistence or export.

## USGS earthquake feed adapter

`internal/atlas/usgs` reads the fixed USGS M2.5+ past-day GeoJSON feed over HTTPS and returns normalized evidence values. It rejects redirects and non-USGS final URLs, limits requests to eight seconds and response bodies to 8 MiB, caps a response at 5,000 features, and rejects malformed snapshots as a whole. Results are sorted by stable event ID. The adapter reports source event time and epicenter coordinates but leaves numeric location/time error fields absent because this summary feed does not publish those numeric error radii. It marks feed freshness from the feed generation timestamp, separately from event time, and records USGS attribution on every record.

HomeOS persists validated records in SQLite, retains up to seven days and 10,000 events, and refreshes in the background once per minute. Fetch failures preserve the last successful data and mark source availability offline. Authenticated `GET /api/v1/modules/atlas/earthquakes` serves only cached results and requires read permission scoped to `atlas`; it never triggers network access. Reads return at most 5,000 observations. A first-run cache miss returns a generic `503` until a complete feed is stored.

USGS describes its GeoJSON summary format as a programmatic interface, and its feed page says the real-time summary feeds update every minute. USGS says most of its information is public domain and asks users to credit it. This adapter records the attribution link and a conservative source label; separate review is required for third-party content or other feeds. The cache stores the source's generated timestamp and freshness separately from local retrieval/check times.

### Live-source smoke check

On 2026-11-19, Ubuntu 24.04 WSL reached the fixed USGS endpoint through the production `usgs.NewClient` and normalized a complete snapshot of 43 observations. Every returned observation passed the HomeOS evidence validator; the feed was marked current, with source generation at `2026-11-18T22:40:29Z` and retrieval at `2026-11-18T22:40:41Z`. The check printed only aggregate count and timestamps and retained no response or observation data. This verifies endpoint reachability and current parser compatibility from that WSL environment only; it does not qualify the target laptop, daemon refresh, durable cache, or API deployment.

## Optional ADSB.lol aircraft feed

`internal/atlas/adsblol` calls only the fixed HTTPS ADSB.lol API after all three `HOMEOS_ATLAS_AIRCRAFT_LAT`, `HOMEOS_ATLAS_AIRCRAFT_LON`, and `HOMEOS_ATLAS_AIRCRAFT_RADIUS_NM` settings are supplied. The center and radius are sent to ADSB.lol as part of the request URL; they are never included in API responses or application logs. The radius must be 1–250 nautical miles. Polling is at most once every five minutes and honors a longer provider `Retry-After`. The adapter retains only the latest bounded snapshot (up to 1,000 records), rejects stale provider data, omits raw payloads and identity strings, and filters records flagged PIA or LADD. `GET /api/v1/modules/atlas/aircraft` requires `atlas` read permission and reads only SQLite. ADSB.lol data is labeled ODbL 1.0 with provider attribution. Deployment operators must review ODbL obligations before redistributing exported or derived data; this integration is not a live-target qualification.

## Current integration blockers

- There is no broader feed allowlist, API credential store, cross-provider rate limiter, or policy for other sources. The ADSB.lol integration uses the documented no-key quota, which is shared by public IP and can change; the five-minute cadence consumes up to 288 requests per day for one HomeOS instance.
- License and terms links are recorded but rights review remains source-specific. Operators must assess ODbL compliance for their use and redistribution. OpenSky operational use needs prior written approval; adsb.fi terms are personal/non-commercial only.
- The aircraft provider review and selection rationale are recorded in [`../../research/argos-aircraft-provider-review.md`](../../research/argos-aircraft-provider-review.md). The aircraft source remains disabled unless an operator explicitly configures an area.
- There is no geospatial index, coordinate redaction/generalization policy, offline tile/data cache, or map integration.
- There is no review or moderation workflow for location redaction, sensitive infrastructure, or user-submitted evidence. This contract should not be treated as approval to ingest or expose sensitive locations.
- The schema has no source-provided record version, location-method enum, source-specific quality fields, or explicit event-time confidence interval endpoints beyond the observation interval and uncertainty duration.

The research ledger in [`../research/argos-atlas.md`](../../research/argos-atlas.md) identifies candidate feeds and projects; none are wired into this package.

## Optional NASA FIRMS fire detections

The NASA FIRMS thermal anomaly feed is disabled by default. To enable it, securely set both `HOMEOS_ATLAS_FIRMS_MAP_KEY` and `HOMEOS_ATLAS_FIRMS_AREA=west,south,east,north` in `/etc/homeos/homeos.env`, then restart HomeOS. The MAP_KEY must be protected like a password; restrict the environment file to root and the service account. Choose an explicit WGS84 rectangle you are comfortable disclosing to FIRMS. The area and key are used only in the fixed-origin upstream request and are never returned by HomeOS or logged.

HomeOS polls at most every 15 minutes, honors provider retry windows, and stores only the latest bounded snapshot of up to 1,000 observations no older than 72 hours. The authenticated `GET /api/v1/modules/atlas/fires` endpoint requires `atlas` read permission and reads SQLite only. These records are satellite thermal anomaly detections, not confirmed fires or fire perimeters; attribution and uncertainty limits are carried with each observation. No UI or map rendering is included.

The source is NASA FIRMS' `VIIRS_NOAA20_NRT` product. Every normalized observation carries separate `productId`, `requiredCitation`, `requiredDisclaimer`, and `disclaimerUrl` fields, persisted in SQLite and returned by the API. Any later user-facing display or export must show the citation and disclaimer and link the authoritative disclaimer page; it must not reconstruct or omit those strings. NASA's map warning says not to use these detections for preserving life or property, notes limited accuracy, and explains detections may have other sources than fire. The NRT stream can have processing/coverage gaps and may later be replaced by standard science-quality data; retain its product identity and retrieval time. HomeOS must present these only as contextual detections, never as emergency alerts or a basis for safety-critical decisions. See the [FIRMS active-fire product page](https://firms.modaps.eosdis.nasa.gov/content/active_fire/), [LANCE disclaimer](https://earthdata.nasa.gov/data/near-real-time-data/about-lance/disclaimer), and [VIIRS Collection 2 user guide](https://www.earthdata.nasa.gov/s3fs-public/2025-06/VIIRS_C2_AF-375m_User_Guide_1.2.pdf).

## Optional GDACS global disaster feed

The optional GDACS adapter reads the official [GDACS RSS feed](https://www.gdacs.org/xml/rss.xml), using its explicit UTC event timestamps and GeoRSS latitude/longitude points. It accepts only the fixed earthquake (`EQ`), tropical cyclone (`TC`), flood (`FL`), volcano (`VO`), drought (`DR`), and wildfire (`WF`) identifier families. The client rejects redirects, non-GDACS event links, malformed supported events, oversized XML, and snapshots with more than 500 feed items. It stores normalized observations only; raw RSS is not retained. The poller is disabled unless `HOMEOS_ATLAS_GDACS_ENABLED=true` is configured.

Each observation carries the required citation `Global Disaster Awareness and Coordination System (GDACS)`, the official [GDACS terms of use](https://www.gdacs.org/Documents/2025/GDACS_Terms_of_use_Oct_25.pdf), and a limitation stating that these records are model-derived, uncertain or incomplete, and not official local warnings. The feed's alert levels and impact estimates must not be treated as probabilities, verified local conditions, emergency instructions, or inputs to automated life-safety actions. Confirm relevant information with competent local or national authorities. The source has a copyright field in the RSS, but HomeOS does not infer a general redistribution license from that field; check the current terms for the intended use.

Collection requests no household location or API credential, polls no more often than every six minutes, and atomically replaces the bounded cache only after a complete valid feed. A failed refresh preserves the previous snapshot and marks its availability offline. `GET /api/v1/modules/atlas/disasters` requires the `atlas` read grant and serves local cache only. See the [GDACS feed reference](https://www.gdacs.org/feed_reference.aspx) for format and update information.
