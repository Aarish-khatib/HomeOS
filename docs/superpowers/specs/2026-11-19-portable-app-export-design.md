# Portable declared app-data export

**Date:** 2026-11-19  
**Status:** Implemented in HomeOS `.153`; encrypted publication failure cleanup hardened and qualified in `.163`. Native Ubuntu, destination-app imports, and service-specific converters remain open.

## Goal

Let an owner create an encrypted, portable archive of one publisher-declared user-data export from a stopped HomeOS app. The export must not include the app's unrelated volume contents, secrets, environment, or service configuration.

## Scope and data contract

The command extends `homeos-app-backup` with a separate `--export EXPORT_NAME --output ABSOLUTE_FILE APP_ID` mode. The mode requires an age recipient file and an output ending in `.tar.age`; it never supports plaintext. It resolves the exact installed signed manifest and accepts only an exact name from its `volumeExports` declarations. The declaration maps to one HomeOS-managed volume and one safe relative subpath. The app and all Compose services must already be stopped, both HomeOS services must be inactive, Docker must use its verified local Unix socket context, and no container may be attached to the volume.

The archive is an age-encrypted tar stream. Its first entry is `homeos-export.json`, containing a fixed format and schema version, app ID/version, installed manifest digest, logical export name, signed logical volume/subpath, and creation time. Remaining paths are relative to the declared export root, so the result contains no Docker mountpoint or host path. Files, directories, and symlinks use the existing no-follow archive rules; special files, escaping names, mutation during reading, and exceeded bounds fail closed. Export output is a new mode-0600 file in an existing protected directory on a separate filesystem, published atomically without overwrite. Counts and bytes are reported after writing; they are not embedded in the first tar entry because doing so would require staging or reading all user data twice.

This is a content export surface, not a restore/installer. It does not transform service-specific databases, promise semantic import into arbitrary software, include app configuration, or replace signed encrypted recovery backups. A publisher's declaration is the boundary for exportable user data; un-declared content remains excluded.

## Alternatives considered

1. Reuse whole-volume app backups: rejected because that packages configuration and potentially credentials with user files, and its restore contract is HomeOS-specific.
2. Export arbitrary caller-selected volume paths: rejected because it bypasses the signed manifest's declaration boundary.
3. Export one signed `volumeExports` declaration: selected because it reuses the existing publisher-reviewed data boundary and no-follow archive implementation while producing an encrypted archive that can be opened outside HomeOS.

## Failure behavior and verification

Any missing/invalid app record, stale manifest digest, unknown export name, absent volume, untrusted Docker context, running service/container, unsafe output, recipient failure, archive bound violation, or write/sync/publication failure aborts the operation and removes only its private staging file. It does not mutate app data or runtime state. Tests must prove that the selected subpath is archived with relative paths, sibling data is excluded, symlinks are not followed, encrypted output decrypts and has the declared manifest, and failures do not publish partial files. Existing app-backup behavior must remain unchanged.

