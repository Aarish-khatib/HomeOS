# Portable app-data import

**Status:** Approved under the user's standing authorization for non-UI/UX HomeOS work.

## Goal

Add a root-only import operation for encrypted portable exports created by `homeos-app-backup --export`, so users can move a declared app-data subtree back into the exact same installed app build.

## Contract

- The operation accepts only an absolute `.tar.age` input and one installed app ID. It requires the protected age identity file and both HomeOS services inactive.
- The target app must be installed, marked stopped, and have all declared Compose services stopped. Its current manifest digest must exactly match the export metadata's app digest.
- The decrypted archive is bounded by the existing app-backup archive, entry, file, and path limits. Its first tar member must be exactly `homeos-export.json`, regular, bounded, and strict JSON with no unknown fields or trailing data. The metadata must match format/schema, app ID, installed app version/digest, exact signed `volumeExports` name/volume/subpath, and a plausible creation time.
- The target directory is resolved beneath the verified HomeOS-managed Docker volume using descriptor-relative no-follow traversal. It must already exist as an empty directory. No host path or arbitrary destination is accepted.
- The complete archive is extracted to a unique private staging directory under Docker's root-only `volumes` directory, after confirming it shares a filesystem with the target. The existing empty target and staged data are atomically exchanged across pinned directory descriptors. A failed pre-publication operation leaves the target unchanged; after publication the app remains stopped. The encrypted source is never modified or removed.
- Import never starts/stops app services, changes manifests, alters sibling data, merges files, or imports across versions. Those workflows require app-specific migration contracts.

## Failure handling

Reject non-root execution, active HomeOS services, running or attached app containers, unknown app/export names, digest or metadata mismatch, wrong identity, oversized/corrupt ciphertext or tar, unsafe archive members and escaping symlinks, non-empty targets, symlink/path substitutions, cross-device publication, existing restore transactions, and filesystem failures. Remove only the private staging object created by the current invocation when its inode still matches. Atomic exchange is the commit point; if directory sync fails after exchange, report that import was published and leave both objects for operator inspection rather than guessing which tree to delete. A crash may leave a root-only `.homeos-import-*` staging directory; subsequent imports fail closed and require operator inspection rather than automatic cleanup or replay.

## Verification

Tests cover CLI mode conflicts and identity requirements; successful encrypted export/import round-trip; exact target content and unchanged siblings; wrong identity, malformed metadata, digest/export mismatch, corrupt ciphertext, archive traversal/special files, size/entry limits, non-empty target, symlink substitution, runtime/service/attachment checks, and exchange/sync failures. A disposable Docker qualification imports into an empty declared subtree and confirms the selected file appears while sibling config remains unchanged and the app remains stopped.

## Exclusions

No merge/overwrite, cross-version or cross-app migration, automatic service startup, UI, arbitrary path selection, plaintext imports, or integration with app-specific import APIs.
