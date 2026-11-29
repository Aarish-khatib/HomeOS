# Portable App Import Crash Recovery Design

**Status:** implemented in HomeOS `.166`; process-exit, native Ubuntu, and power-loss qualification remain open.

## Problem

HomeOS `.165` imports an encrypted portable subtree into an existing empty app directory. It extracts into a hidden directory under Docker's volume root, exchanges that directory with the target using `renameat2(RENAME_EXCHANGE)`, syncs the two rename parents, and removes the old empty directory. If the process exits after creating the hidden directory, subsequent volume operations refuse to continue. If it exits after the exchange but before cleanup, the imported tree may be live while the old empty directory remains hidden. The current `--recover-restore` command has no journal or deterministic recovery path for this import.

## Goal

Make portable import interruption-safe. An uncommitted import always recovers to the original empty target; a durably committed import always recovers by retaining imported data and finishing cleanup. Ambiguous filesystem identities remain untouched for operator inspection.

## Transaction layout

Under the verified Docker `volumes` directory, create one protected transaction directory named `.homeos-appimport-<32 lowercase hex>` with mode `0700`. It contains:

- `journal.json`: root-owned mode `0600`, atomically replaced through `journal.next`, file sync, rename, and transaction-directory sync.
- `payload/`: the private extracted subtree; it is a sibling of the journal within the transaction directory and resides on the same filesystem as the app volume.

Use the existing `.homeos-apprestore.lock` flock so import, restore, and recovery cannot overlap. Do not accept arbitrary paths in the journal: recovery resolves the target only from the installed app's exact stored manifest digest, its declared `volumeExports` name, and the recorded managed volume identity.

## Journal

Schema 1 records a random transaction ID, app ID, exact manifest digest, export name, declared volume name, relative declared subpath, creation timestamp, state (`staging`, `ready`, `swapping`, or `committed`), and the original target and staged payload device/inode identities. It also records the original empty target's UID, GID, and permission bits. It contains no archive content, credentials, host absolute paths, or user-supplied path fragments.

## Import sequence

1. Preserve current preflight: root-only, HomeOS inactive, exact signed installed build/declaration, protected age identity and root-owned encrypted input, bounded decrypted tar, verified managed Docker volume, stopped app/Compose services, no running attachments, empty target, and shared restore lock.
2. Create and sync the transaction directory. Persist an initial `staging` journal before creating `payload`; record the payload identity and persist again before extraction. A crash before the first journal may leave only an empty private transaction directory; an unjournaled `payload` is recoverable only when it is provably empty and private. Journal writes use `journal.next`, file sync, atomic rename to `journal.json`, and transaction-directory sync.
3. Extract with the existing no-follow archive extractor. Sync the payload tree and transaction directory. Persist `ready` only after all payload contents and their names are durable.
4. Recheck app/service/attachment state, target identity and emptiness, transaction and payload identity. Persist `swapping` before `RENAME_EXCHANGE`.
5. Exchange payload with the target. Sync both rename parents, verify that the target has the recorded payload inode and the transaction's `payload` name has the original empty target inode, then persist `committed`.
6. Remove only the recorded original empty target, sync the transaction directory, and remove the transaction directory with a final parent sync. If cleanup fails after `committed`, keep the journal for idempotent recovery.

## Recovery behavior

Add root-only `--recover-import`, separate from `--recover-restore`. It requires HomeOS services inactive, resolves the local Docker volume root, and takes the common restore lock. It scans only valid `.homeos-appimport-<id>` transaction names and validates private directory ownership/modes, strict bounded journal JSON, exact app digest/declaration, Docker labels/mountpoint, stopped Compose state, no running attachment, and all recorded filesystem identities before mutation.

- `staging` or `ready`: the target must still be the recorded empty inode and payload must be the recorded private tree. Remove payload and the transaction; this rolls back an import that had not started publication.
- `swapping`, with target still the original empty inode and `payload` still the staged inode: exchange did not happen. Remove the staged payload and transaction.
- `swapping`, with target the staged inode and `payload` the original empty inode: the exchange happened before commit was durable. Exchange them back, sync both parents, verify identities, then remove the imported payload and transaction. Thus any import without a durable commit record rolls back.
- `committed`, with the target holding the staged inode and `payload` holding the original empty inode: preserve target and remove only the recorded empty directory and transaction. If cleanup already removed the empty directory, validate the remaining committed layout and finish transaction cleanup.
- Any missing, malformed, unexpected, cross-device, changed, non-empty-original, or identity-ambiguous path is preserved and reported. Recovery never starts the app and never guesses.

The old `.homeos-import-*` staging paths from `.165` have no journal. They remain blocked for manual inspection; recovery must not infer that they are safe to delete or commit.

## CLI and documentation

`homeos-app-backup --recover-import` takes no app ID, paths, identity file, backup options, export/import options, or restore options. It may recover multiple valid transactions in deterministic lexical order and stops at the first ambiguous transaction without mutating it. Operator docs must explain that uncommitted work rolls back, committed data is retained, legacy `.homeos-import-*` paths require manual review, and app services remain stopped.

## Verification requirements

Use filesystem-operation injection and child-process exits to cover journal publication, payload creation/extraction, ready journal, exchange, parent syncs, commit journal, cleanup unlink and final directory sync. For every boundary, prove recovery either restores the original empty target or preserves the committed imported tree, leaves unrelated sibling data unchanged, and is idempotent. Add an opt-in disposable Docker scenario for actual import process interruption and `--recover-import`; never touch installed household data. Keep native Ubuntu filesystem and power-loss durability as external release gates.

## Explicit limits

- No merge, overwrite, cross-version conversion, app startup, or application database understanding.
- No network endpoint or worker job; the operation stays root-local and offline.
- Recovery does not remove legacy unjournaled `.homeos-import-*` directories.
- This does not qualify native Ubuntu or power-loss behavior; WSL Docker evidence is limited to this environment.
