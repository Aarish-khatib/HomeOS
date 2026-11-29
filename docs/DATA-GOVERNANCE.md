# Household data inventory

`GET /api/v1/data-inventory` gives a global Owner or Admin a paginated view of
the data practices declared by installed HomeOS apps. A role scoped to one app
does not grant access to this household-wide inventory. The endpoint requires
the normal signed-device authentication and records `data.inventory.read`
before returning any inventory rows.

Each declaration comes from the app's signed manifest. HomeOS marks it
`publisher_declared_unverified`: the signature proves which package made the
claim, but does not prove what the running app stores or sends. The inventory
does not verify runtime storage, provider behavior, export, retention, or
deletion. Apps with no declarations appear as `not_declared`; an installed
manifest that cannot be strictly parsed appears as `manifest_invalid` without
exposing parser details.

Pages contain up to 100 items (50 by default), ordered by app and declaration
ID. The opaque continuation cursor is bound to the current account and device.
If an app's state or signed package metadata changes during pagination, HomeOS
returns `inventory_changed`; restart from the first page to get a consistent
view. Host/container filesystem paths, secret values, configuration contents,
and raw manifests are not returned. Locations use only logical service,
volume, secret-name, and provider references.

This API is informational. It does not change app behavior and does not export,
delete, or alter retention for app data.

Global Owners and Admins can request a live check for one installed app with
`GET /api/v1/apps/{appID}/data-storage`. The host helper checks only the
persistent volumes and secret names declared in the app's installed manifest. `verified` means
the exact HomeOS name, ownership labels, local-volume driver, canonical Docker
mountpoint, and data directory passed the existing backup-safety checks.
`missing` means the expected volume name was absent from Docker's volume
inventory. `unverified` means a same-named volume existed but failed a check.
A helper/runtime failure returns no partial results. The response contains
logical volume names and statuses, the manifest digest, and observation time.
For each unique declared secret name it reports only `set` or `unset`, based on
a no-follow metadata check of the backing file and its restrictive
permissions. The check does not open the file. The response never contains
secret values, host paths, labels, or volume contents. This establishes
managed-volume metadata integrity and secret-file presence; it does not prove
what an app stores in volumes or whether a running process has loaded a secret.

## HomeOS native metadata export

HomeOS `.135` adds the root-only `homeos-data-export` command. It creates a
selected, encrypted schema-1 JSON export of HomeOS-owned household, app,
activity, worker-inventory and normalized Atlas records. This covers the
explicit local projections only; it does not establish complete service or
household portability. It excludes device keys, secrets, raw app manifests,
errors, worker input/result bodies, Minecraft client profiles, and opaque app
volume contents. Read [DATA-EXPORT.md](DATA-EXPORT.md) for the command contract
and limitations.

## Portable declared app data

HomeOS `.153` also adds `homeos-app-backup --export NAME`, a separate root-only
operation for one exact `volumeExports` declaration in the installed app
manifest. It writes only that signed-declared subtree to a recipient-encrypted
tar stream. It excludes sibling volume data, secrets, and app configuration;
it does not convert service databases. The matching root-only `--import NAME`
operation accepts only the exact installed app build and requires its declared
target subtree to exist empty; it stages and atomically exchanges that one
subtree while every HomeOS/app service is already stopped. It does not merge,
overwrite existing data, or migrate across app versions. This records
what the HomeOS export tool selected, not proof that the publisher declaration
captures every copy or every kind of personal data. See [APP-BACKUP.md](APP-BACKUP.md)
for the stop requirements and command contract.

## Memos personal content transfer

The HomeOS API now has source-tree export, preview, and confirmed-commit routes
for the exact Memos 26.11.1 build. Upstream export requires a Memos instance
administrator PAT and names the account to export; HomeOS accepts the upstream
vendor ZIP type, buffers at most 256 MiB in memory, validates it, and then
sends it to the signed-in device without disk storage. Import validates one
bounded ZIP in memory, asks Memos for a non-mutating plan, and issues a
short-lived owner/device/build-bound preview handle. Export requires HomeOS
Admin access and a Memos instance-admin PAT. Commit requires the preview
digest, a fresh Memos PAT, HomeOS Admin authorization, and explicit
confirmation. Conflicts always use `SKIP`; HomeOS returns only counts, since
the upstream's per-record warnings and failures may contain memo identifiers
or text. Memos may partially apply an import and does not promise rollback.
Its staged upload is held by Memos, expires after inactivity, and is lost if
Memos restarts. HomeOS never claims the plain ZIP is encrypted.

This source-tree implementation has fake-upstream API qualification, and an
opt-in disposable Memos 26.11.1 Docker round trip passed across separate
source and target accounts. A second disposable test passed through the real
HomeOS export, preview and commit routes to Memos, including audit redaction.
The installed-target upgrade remains open before treating it as a qualified
release. The matched `.167`
amd64/arm64 packages build and pass checksum, metadata, packaged-doc, and unit
checks.
See the [OpenAPI contract](../api/openapi.yaml) and the Memos adapter design
and implementation plan under `docs/superpowers/`.

The source-grounded table map, known per-table retention behavior, and gaps
between export coverage and recovery backups are documented in
[DATA-MAP.md](DATA-MAP.md). Table-level retention caps are not a unified
household deletion policy.

## Expired HomeOS metadata retention

The authenticated global Admin API can preview and explicitly apply the
existing expiration cutoffs for three local metadata classes: notifications
older than 90 days, resource samples older than seven days, and terminal
worker jobs older than 30 days. The preview is bound to the requesting device,
expires after ten minutes, shows fixed-class counts only, and must be applied
with its exact confirmation phrase. Apply rechecks the counts and deletes
nothing if they changed. Deletion and its audit event commit together. This
does not permit early deletion, cutoff changes, or arbitrary SQL, and it does
not delete audit history, Minecraft coordination data, app-volume data,
derived copies, backups, or provider-held data. See `OPERATIONS.md` and the
OpenAPI contract for the exact routes.

## Mealie recipe portability

The signed Mealie 3.31.0 backend can export selected structured recipe JSON and preview/import it into another authenticated Mealie account. It omits recipe images, assets, comments, and source account identifiers; it does not include meal plans, shopping lists, household settings, or full application state. Import uses a one-use preview bound to the target account UUID and fixed `SKIP` behavior for existing/duplicate slugs. A write with an uncertain result is not retried. Disposable tests against the exact pinned image pass through both the adapter and signed HomeOS routes, including collision handling and an applied create with its response dropped; the route reports `unknown` and denies replay. This semantic transfer is distinct from encrypted app-volume recovery and is not a backup. Native Ubuntu and target hardware remain open.
