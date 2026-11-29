# Minecraft Install Progress Design

## Goal

Show the HomeOS owner useful, privacy-safe progress while a paired desktop installs a Minecraft profile.

## Design

The desktop reports typed progress only for `minecraft.client.install-profile` jobs. The report contains a fixed phase (`preparing`, `downloading`, `installing`, `publishing`, or `verifying`) and optional non-negative artifact and byte counters. It never contains free-form text, paths, URLs, filenames, or credentials. Counts are checked for internal consistency and conservative hard limits at both the desktop and server boundaries.

The worker sends reports to a dedicated signed endpoint. Each request consumes the device proof nonce and is accepted only for the matching active owner, active worker, install job, current worker lease, unexpired lease token, and valid report. Progress does not renew a lease, change job lifecycle timestamps, or create one audit event per update. The store keeps the latest report and a separate timestamp. Owner status returns only the validated report projection.

Desktop updates are coalesced: phase changes are sent immediately, while count-only updates are limited to one every five seconds. A progress transport failure does not fail a healthy local installation; the normal lease-renewal and terminal completion paths remain authoritative. On cancellation or lease loss, installation follows its existing abort and cleanup behavior.

## Boundaries and limits

- Only install-profile jobs can report progress.
- The accepted phase set is finite and versioned by the API schema.
- Counts must be safe integers; completed values cannot exceed totals.
- File counts are capped at 100,000 and total bytes at 8 GiB, matching the existing installer ceilings.
- Reports and request bodies stay small; no arbitrary metadata is accepted.
- Progress is transient operational state and is not included in terminal result or retry identity.
- The UI is outside this change; this exposes a stable owner API contract for future UI work.

## Verification

Store/API tests cover valid reports, invalid fields and counts, wrong or stale leases, non-install jobs, replayed proofs, and owner-visible projection. Desktop tests cover progress forwarding, coalescing, report failure isolation, and unchanged terminal install behavior. OpenAPI documents the endpoint and owner response.
