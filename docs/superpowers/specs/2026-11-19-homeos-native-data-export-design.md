# HomeOS Native Data Export Design

**Date:** 2026-11-19  
**Status:** First metadata-export slice implemented and qualified in Ubuntu 24.04 WSL by HomeOS `.135`; broader portability remains open
**Scope:** A local, encrypted, selectable export of HomeOS-managed metadata and public Atlas evidence.

## Goal

Provide an owner-operated, machine-readable export for HomeOS-owned records that a compatible tool can read without restoring the HomeOS SQLite database. Keep disaster-recovery bundles separate: a database backup restores HomeOS, while an export exposes selected records in a documented portable schema.

## Export contents

The first format is `homeos-native-export` schema version 1. It contains an export timestamp, selected dataset names, per-dataset row counts and SHA-256 digests, plus canonical JSON records. Dataset names are explicit command-line selections; duplicates and unknown names fail before opening the database.

Supported datasets:

- `household`: account subjects, display names, disabled state, role grants and timestamps; never device public keys, session material, recovery codes, nonces, or secret values.
- `apps`: installed app ID, publisher, source, version, package digest, lifecycle state and timestamps; never raw manifest JSON, environment values, paths, runtime errors, or credentials.
- `activity`: fixed notification metadata, app lifecycle events, lifecycle job IDs/operations/states/timestamps, and audit action/target/result/timestamp. Error text, job request bodies, worker input text, and output payloads are excluded.
- `workers`: worker IDs, labels, platform, declared capability names, state and timestamps; public keys and proof material are excluded.
- `atlas`: normalized USGS, ADSB.lol, NASA FIRMS and GDACS observations. Public coordinates and provider citations remain in records; this export does not authorize further publication or redistribution.

Minecraft client profiles and app-volume payloads are not represented as exported data in schema 1. Minecraft profiles remain local to their client device. The `.153` release adds a separate encrypted portable archive for one signed-manifest-declared app-volume subtree; it is not part of this JSON schema and does not convert service databases. Whole-volume app archives remain recovery backups, not portable exports. Unsupported datasets are reported in documentation rather than silently omitted from a requested selection.

## Security and consistency

- The Linux command is root-only and requires an absolute destination filename that does not already exist, inside an existing root-owned directory with mode `0700`.
- An age recipient file is mandatory. The command writes only an encrypted artifact at the destination; plaintext JSON exists only in bounded process memory.
- Open SQLite read-only, enable `query_only`, and read all selected datasets inside one read transaction. The transaction provides a consistent snapshot while HomeOS is running.
- Cap each dataset at 100,000 records and the complete plaintext bundle at 64 MiB. Exceeding a limit fails without publishing a partial artifact.
- Publish through a same-directory temporary file with mode `0600`, flush and sync it, and atomically install it with no-overwrite semantics. A failure removes only the temporary file created by this command.
- Do not include raw database files, schemas that contain secret values, paths, private keys, session tokens, raw app manifests, logs, or opaque volume contents.
- The command does not delete or modify source records. Deletion, retention enforcement, app-specific exports/imports, and migration execution remain separate future connector work.

## CLI contract

`homeos-data-export --database ABSOLUTE_DATABASE --output ABSOLUTE_NEW_FILE --recipient-file ABSOLUTE_FILE --datasets household,apps,activity,atlas,workers`

The command accepts only the five named datasets, in any order. It requires `--datasets` explicitly, rejects repeated flags and malformed recipient files, and prints only the destination basename, selected dataset names and encrypted byte count. It never prints rows, host database path, recipient strings, or plaintext digests to logs.

The encrypted JSON contains:

```json
{
  "format": "homeos-native-export",
  "schemaVersion": 1,
  "exportedAt": "RFC3339 UTC",
  "datasets": [
    {"name": "apps", "count": 1, "sha256": "lowercase hex", "records": []}
  ]
}
```

Dataset names are sorted lexically. Records use explicit typed fields and stable sort keys; JSON object keys are emitted by `encoding/json`. The digest covers the exact canonical JSON encoding of that dataset's `records` array, including its closing bracket.

## Failure behavior

The command fails closed on non-root invocation, non-absolute or malformed paths, symlinked destination directories/files, wrong destination ownership/mode, existing output, database integrity or read errors, missing schema state, malformed recipient entries, unknown/repeated dataset names, record/byte caps, encryption/write/fsync/rename errors, and attempted overwrite. It must not leak SQL or cryptographic errors containing paths or recipient details to the user-facing error string. A failed export leaves no published output and does not alter the database or service state.

## Explicit limitations

This first export is useful for HomeOS-managed metadata and normalized public Atlas evidence. It does not export arbitrary app databases, app volume content, Home Assistant histories, Minecraft client files, provider-side copies, environment configuration, credentials, or media. Those require documented per-service adapters and separate export-completeness evidence. A successful export proves only that the listed local datasets were serialized and encrypted; it does not prove complete household-data portability.

## Acceptance criteria

1. Each dataset has typed, allowlisted SQL projection, deterministic ordering and exact fixture coverage.
2. Unselected datasets are not queried or serialized; duplicates and unknown dataset names fail before file creation.
3. Output decrypts using the configured age identity, parses as schema 1, matches dataset counts/digests, and contains no excluded fields.
4. A concurrent SQLite writer does not create cross-dataset inconsistency within one export transaction.
5. Root, path, output-mode, overwrite, row/byte cap, encryption, partial-write, fsync and publish failures leave no partial export and no database changes.
6. The command is included in amd64/arm64 HomeOS packages; docs explain decrypt/read usage and unsupported app/Minecraft data.
7. Full HomeOS Go tests/vet, package checksums/metadata, packaged docs, and WSL package upgrade checks pass. Target-native filesystem behavior remains a release gate.

