# Host disk capacity estimate design

## Goal

Expose a bounded, read-only estimate of HomeOS's root-filesystem capacity trend using host resource samples already retained by HomeOS. This closes a monitoring gap without adding a background job, new data retention, or host action.

## Interface and access

- Add `GET /api/v1/system/capacity-forecast`.
- Require the existing Admin role and device-bound authenticated request used by system resource history.
- Return `Cache-Control: private, no-store`.
- Do not accept caller-supplied time ranges, thresholds, paths, or device identifiers.
- Do not write an audit event, notification, database row, or host configuration as a side effect.

## Data and bounds

- Read only `system` resource samples from the existing seven-day retention window.
- Fetch at most 12,000 rows using pages of at most 1,000 rows. Stop at the fixed row limit even if more samples exist.
- Decode each payload through `compose.ParseHostResources`, so unknown fields, malformed timestamps, impossible free/total values, and invalid load values are excluded from a forecast. A corrupt stored sample causes a bounded server error rather than a partial estimate.
- Group samples into UTC hourly buckets and use the median used-bytes value per bucket. Use only the latest contiguous capacity epoch whose `RootTotal` equals the newest sample's total; a filesystem resize must not appear as sudden use or free-space growth.
- Require at least 12 valid samples, a history span of at least 24 hours, and at least six populated hourly buckets. Samples older than five minutes make the response stale.

## Forecast calculation

- Report the newest sample's root total, used bytes, free bytes, and used percentage regardless of whether a trend can be estimated.
- Fit a least-squares line to hourly bucket medians with hours since the first bucket as the independent variable.
- Compute `dailyGrowthBytes` from the fitted slope. Return `daysUntil90Percent` only when growth is positive and the threshold is reachable within ten years. If current use is already at least 90%, return zero days. A flat or shrinking trend, insufficient history, stale samples, or a farther projection return a typed status and `null` days.
- This is an operational trend estimate, not a guarantee or a substitute for filesystem monitoring. It does not forecast app named-volume usage, inode exhaustion, or future workload changes.

## Response

The response contains only fixed fields: `observedAt`, `historyFrom`, `historyTo`, `sampleCount`, `bucketCount`, `rootTotalBytes`, `rootUsedBytes`, `rootAvailableBytes`, `rootUsedPercent`, `dailyGrowthBytes`, `daysUntil90Percent`, `status`, and the fixed model identifier `hourly-median-linear`. `dailyGrowthBytes` and `daysUntil90Percent` are nullable when a valid estimate is unavailable. Status is one of `available`, `insufficient-history`, `stale`, `flat-or-shrinking`, `already-at-threshold`, or `beyond-horizon`.

## Failure behavior

- Authorization failure returns the standard HomeOS authentication/permission response without querying the repository.
- Repository failure returns `503 capacity_forecast_unavailable`.
- Malformed stored samples return the same bounded unavailable response and are not echoed or logged with their payload.
- An empty or short history returns HTTP 200 with current fields when available, `status: insufficient-history`, and null trend values. If there is no valid current sample, return `status: insufficient-history` with zero counts and null capacity measurements.

## Verification

- Unit tests cover positive growth, flat/shrinking use, already-reached threshold, projections beyond ten years, insufficient samples/span/buckets, stale data, capacity-epoch reset after resize, median resistance to spikes, and malformed stored payloads.
- API tests prove Admin access, denial for Viewer, no repository query on denial, response privacy headers, and typed response behavior for empty history.
- Parse the OpenAPI document and run the full Go suite and vet. Update operator documentation and the project checklist; keep native Ubuntu and target-hardware qualification open.
