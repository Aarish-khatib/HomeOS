# Household Data Inventory Design

**Date:** 2026-11-19  
**Status:** Approved project direction; implementation in progress  
**Scope:** First technical slice of household data governance and portability

## Goal

Give an owner or administrator a bounded inventory of data practices declared by installed HomeOS apps, while making missing declarations, invalid manifests, and unverified publisher claims explicit. This is a metadata inventory, not proof that an app stores, exports, retains, or deletes data as declared.

## Current context

HomeOS already stores each installed app's signed package provenance and strict manifest JSON in the `apps` table. Manifest v1 currently describes services, managed storage mounts, logical secret names, resources, and update/removal policies. `GET /api/v1/apps` filters app rows by per-app grants, so a household-wide data map needs a separate global Owner/Admin authorization check. The repository survey found data governance research only; backups are recovery tools and do not establish portability or deletion.

## Data declarations

Add optional `dataDeclarations` to manifest v1. Old signed packages remain valid and parse as having no declarations. A new package signature covers declarations in the same way as other manifest content.

Each declaration contains:

- a unique slug `id` within the app;
- a fixed data `class` (`account`, `configuration`, `content`, `operational`, or `derived`);
- a bounded human-readable `description` and `purpose`;
- one or more logical `locations`;
- a fixed `sensitivity` (`ordinary`, `sensitive`, or `secret`);
- declared `retention` (`unspecified`, `service-managed`, or `owner-configurable`);
- declared `export` and `deletion` (`unspecified`, `manual`, `automated`, or `unsupported`); and
- zero or more named `externalProcessors`.

An app may declare at most 32 datasets, each with at most 8 locations and 8 external processors. IDs use the existing lowercase app-name slug style. Description, purpose, and provider labels have strict byte limits and reject control characters.

Locations use a closed set of types and never contain host paths:

- `managed-volume` references a declared service and storage-mount name;
- `app-secret` references a declared service and logical secret name, never a value;
- `container-ephemeral` references a declared service; and
- `external-provider` gives a bounded provider label.

Manifest validation must confirm that each service and referenced mount/secret exists, IDs and references are unique, enums are fixed, counts and strings are bounded, and incompatible location fields are rejected. It must not accept arbitrary filesystem paths, environment values, secret material, URLs, or shell commands in data declarations. The declaration fields describe publisher intent; they do not grant new permissions or change runtime mounts, backup policy, retention behavior, or deletion behavior.

## Inventory API

Add `GET /api/v1/data-inventory` with signed-device authentication and a global Owner/Admin role. Per-app grants do not expose a household-wide inventory. Each response page contains at most 100 deterministic rows, ordered by `(appId, declarationId)`, plus an opaque continuation cursor and an inventory snapshot digest.

Each app with valid declarations contributes one row per declaration. An app with an empty or absent declaration list contributes one app-level row with `declarationStatus: not_declared`. A stored manifest that fails strict parsing contributes one row with `declarationStatus: manifest_invalid`; its raw error text is never returned. Removed app rows are omitted. Other app lifecycle states remain visible in `appState` so staged or failed apps are not mistaken for running services.

Every declared row carries `evidenceStatus: publisher_declared_unverified`. The API also returns the installed publisher, source, version, package digest, and a digest of the exact manifest bytes as provenance. It returns logical service/mount/secret references only. It never returns host paths, container paths, secret values, config contents, credentials, logs, or raw manifest JSON. No response field may imply that HomeOS verified actual runtime storage or completed a retention, export, or deletion operation.

The opaque cursor is sealed by the existing session codec and bound to the authenticated subject and device. It carries the last `(appId, declarationId)` key and snapshot digest. If app rows or manifest bytes change between pages, the API returns a conflict with a fixed `inventory_changed` error and no partial page. Unknown or repeated query parameters, invalid limits, malformed cursors, and cursors from another device fail closed.

The inventory read is recorded in the existing audit table before any response. If audit persistence fails, the API returns an error and no inventory data.

## Storage and compatibility

There is no database migration. The API derives the inventory from current installed app rows and their signed manifest bytes. Existing packages without `dataDeclarations` appear as `not_declared`. App installs and updates continue to require the accepted signed catalog; this feature does not introduce unsigned packages or a new signing key.

## Explicitly out of scope

- deleting or exporting app data;
- changing retention settings or backup retention;
- claims of observed runtime storage, off-host copies, or provider compliance;
- UI screens or UX copy;
- adding an enterprise metadata platform or third-party governance service; and
- changing any app's data declarations without accurate publisher documentation and a newly signed package.

## Acceptance criteria

1. Previously valid manifest v1 packages without `dataDeclarations` continue to validate unchanged.
2. Valid declarations round-trip and bind only to declared logical services, volumes, and secret names.
3. Invalid references, unknown fields/enums, duplicates, oversized values, host paths, and secret values are rejected.
4. Only Owner/Admin can read the inventory; per-app Viewer/Operator access alone cannot.
5. Pagination is stable for an unchanged inventory, sealed to the subject/device, and rejects an inventory that changes between pages.
6. Missing and invalid declarations are represented explicitly, and every publisher claim is marked unverified.
7. Responses contain no host paths, container paths, secret values, config contents, or raw manifest/error data.
8. A failed read-audit write prevents inventory data from being returned.
9. No database migration is added; full HomeOS Go tests, vet, OpenAPI parsing, and amd64/arm64 package checks pass.

