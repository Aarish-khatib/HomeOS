# HomeOS app-volume restore design

## Goal

Restore one verified HomeOS app backup to its existing stopped local Docker volumes without exposing host paths to archive traversal or leaving a multi-volume restore half-applied after a crash.

## Scope

- Add root-only `homeos-app-backup --restore BACKUP_DIRECTORY --confirm APP_ID`.
- Verify the complete backup from an opened backup-directory descriptor before changing any volume. Keep archive FDs open while making root-only transaction snapshots; hash each copy against the manifest and extract from that private copy, then recheck the same copy after extraction. This prevents a source file being changed during extraction and restored before a second-pass hash.
- Require the stored app and exact app digest, Docker context, volume labels, mountpoints, stopped services, inactive HomeOS services, and lack of running volume attachments to match current HomeOS state. This intentionally requires reinstalling the matching app version before restoring an older app-data backup.
- Preserve numeric file and directory UID/GID in new schema-version-2 archives. Continue verifying schema-version-1 archives; refuse schema-version-1 restore because those archives intentionally discarded ownership information.
- Extract only regular files, directories, and symlinks. Create symlinks after all directories and files, never follow an archive link, reject hardlinks and special files, strip set-ID bits, and enforce existing archive bounds.
- Stage all volumes before publication. Use one durable transaction directory under the local Docker `volumes` directory, after proving every target volume parent is on the same filesystem.
- Before staging, use `fstatfs` on the target filesystem and require free space of at least total expanded regular-file bytes + 4 KiB per archive entry + total compressed archive bytes + 16 MiB fixed reserve, with checked integer arithmetic. Existing-volume snapshots are renames and require no second copy.
- Move original `_data` directories into the transaction directory, move staged data into their canonical locations, and sync each affected directory. Keep originals until a durable committed journal exists. If commit-journal sync fails, persist a `rolling-back` intent before changing volume trees; if that intent cannot be synced, preserve the transaction without rollback mutations.
- If publication fails or a pre-commit crash is recovered, remove newly restored trees and return original trees to their paths. If the committed marker exists, finish deleting old snapshots.
- A new restore refuses to proceed while an incomplete or malformed transaction exists. Provide a root-only `--recover-restore` operation that validates and rolls back an uncommitted transaction or completes cleanup for a committed transaction.

## Non-goals

- Backup encryption, remote storage, schedules, restore-to-new-app, app-image rollback, or cross-filesystem volume swaps.
- Restoring old schema-version-1 archives whose tar headers do not contain source ownership.
- Automatically starting the app after restore.

## Data format

Schema version 2 keeps the current manifest structure, but its volume tar headers contain the source numeric UID/GID; each volume record also stores the root directory's numeric UID/GID and mode. No usernames or host names are stored. Modes remain restricted to `0777`, and special bits are stripped. Schema version 1 remains verification-only for backward compatibility.

## Transaction

The transaction directory name is `.homeos-apprestore-<128-bit-random-hex>` below `<DockerRootDir>/volumes`. It is root-owned mode `0700`. It holds `journal.json`, one staged tree per declared volume, and one original tree per declared volume after the corresponding rename. Temporary root-owned archive copies are removed as each volume is staged. Journal updates use a synced temporary regular file followed by atomic rename and transaction-directory sync. Each volume parent and the transaction directory must share a filesystem; otherwise restore fails before any source volume changes.

The journal records the schema version, random transaction ID, app ID, backup digest, state (`staging`, `swapping`, `rolling-back`, `committed`), exact volume data names, and per-volume rename phase. For each volume, persist intent before renaming, rename original `_data` to the recorded old path, fsync both source and destination parents, persist `old-moved`, rename stage to canonical `_data`, fsync both parents, then persist `new-moved`. A crash between a rename and its phase update is reconciled only by inspecting the exact old, stage, and `_data` inodes through held handles. Recovery may remove a current `_data` tree only when the recorded old inode exists and the target is proven to be the transaction's stage inode. Before commit, recovery restores all old `_data` trees and removes staged/new trees. After commit, recovery retains the new `_data` trees and removes old snapshots. Any ambiguous identity, type, path, or ownership state is preserved and reported for manual repair; recovery never guesses or deletes an unrecognized path. Recursive cleanup checks Linux statx mount IDs at every child and refuses to descend through nested mount boundaries.

## Failure behavior

- Invalid confirmation, ownership, app metadata, backup structure/digest, archive paths, Docker state, volume ownership, insufficient target filesystem space, unsupported schema, or cross-filesystem targets fail before swaps.
- Extraction failure deletes only the private staged transaction tree; live volumes remain untouched. The staged volume root receives the recorded root UID/GID/mode after all child entries are created.
- Apply directory ownership and modes only after all children and symlinks have been created, deepest directory first. Apply `fchown` before `fchmod`; set symlink ownership only with `fchownat(..., AT_SYMLINK_NOFOLLOW)`.
- A swap failure triggers journal-guided rollback. If rollback cannot be proven complete, preserve the journal and all remaining data for explicit recovery.
- A stage directory created just before its identity journal update can be removed only if it is still an empty root-owned mode-0700 directory on the transaction mount. Other unjournaled stage contents are preserved.
- Do not start app services. Return the app to the stopped state and audit the result only when a HomeOS service/API integration exists; this first release is a root CLI while services are inactive.
- Existing plaintext archive behavior remains clearly documented; restore does not imply encryption or provenance.

## Verification

Use Linux unit tests with temporary Docker roots and fake Compose output. Cover archive ownership, v1 refusal/v2 acceptance, malicious tar paths and types, symlinks, extracted ownership/modes, preflight mismatch, multiple volumes, state changes, each rename/journal crash point, rollback, committed cleanup, malformed transaction preservation, and no following/replacing unrelated paths. Run `go test ./...`, `go vet ./...`, Linux amd64/arm64 builds, and package-content checks. Native Ubuntu/Docker restore drills remain a release gate.
