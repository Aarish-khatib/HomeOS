# Read-only managed-volume sharing

**Status:** Approved under the user's standing authorization for non-UI/UX HomeOS work.

## Goal

Allow a signed HomeOS app to mount a specific, publisher-declared subdirectory from a dependent app's HomeOS-managed volume as read-only. This creates a safe data path from a files/sync app into consumers such as a media library without exposing host paths or copying user files.

## Contract

- A source manifest may declare at most 16 `volumeExports`. Each export has a unique stable name, a logical volume name already declared by a service in that manifest, and a non-empty normalized relative subpath. The volume root itself cannot be exported.
- A consumer service may declare at most 16 `sharedStorage` mounts. Each mount has a unique local mount name, a container target, and an exact source app ID, source export name, source volume name and source subpath. The redundant source coordinates are checked against the dependency package before install and make runtime Compose generation independent of catalog access.
- Every source app must appear in the consumer manifest's dependency list. Catalog install-plan verification checks that the selected dependency package exports the exact named volume/subpath. Cross-app mounts are always read-only; there is no writable share flag.
- The only generated external volume name is `homeos_<sourceAppID>_<sourceVolume>`. The only mounted path within it is the source export's declared subpath. The consumer cannot specify a host path, Docker volume name, arbitrary external volume, or alternate subpath.
- Shared mounts are external Compose volumes and do not become consumer-owned storage, backups, retention, or deletion targets. Source app removal is blocked while any installed non-removed consumer uses its export. Source upgrades that remove/change an in-use export are rejected until consumers are removed or updated.
- Local app volumes retain their current ownership, backup, restore, remove, and `keep-data` behavior.

## Failure behavior

Reject unsafe or empty subpaths, root exports, undeclared volumes, duplicate names, self references, missing dependency declarations, missing dependency packages, mismatched export coordinates, update/removal that would invalidate consumers, and Compose plans whose shared source is malformed. No generated mount is writable. Compose installation fails closed if the named source volume does not exist.

## Verification

Tests cover strict manifest schema and path validation, exact source-export/dependency matching, source-volume existence, cycle and duplicate handling, Compose `external: true` rendering with read-only subpath mounts, absence from consumer backup volume lists, catalog dependency-closure verification, failed and accepted source upgrades, source-removal refusal, and existing local-volume behavior. Run focused manifest/catalog/compose/store/API/jobs tests, full Go tests and vet, OpenAPI parsing, package both architectures, and qualify the package upgrade in WSL with services disabled and the database unchanged.

## Exclusions

No writable cross-app data sharing, host bind mounts, arbitrary volume names, user-defined container commands, UI, or data migration is included. Real storage-device, target-host and production publisher-signing qualification remain separate release gates.
