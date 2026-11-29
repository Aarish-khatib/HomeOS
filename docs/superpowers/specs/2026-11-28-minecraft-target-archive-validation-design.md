# Minecraft Target Archive Validation Design

## Status

Implementation design for the next safe HomeOS Minecraft offload step. The current runner durably receives encrypted ciphertext, verifies the signed transfer, and acknowledges receipt. This design adds a read-only validation boundary for the Hearthside backup archive before any target import work.

## Goal

Give the paired target runner a bounded way to establish that a received, signed transfer decrypts to a structurally valid Hearthside backup whose embedded profile identity agrees with the signed transfer manifest. The validator must consume a stream, publish no files, register no profile, change no placement, and never start or stop Minecraft.

## Current constraints

- The current runner store retains encrypted transfer data under its private `transfers` directory. `LoadReady` returns the exact transfer file while its per-transfer lock is held.
- The transfer manifest binds the owner, source and destination, direction, source profile ID, job ID, placement epoch, Hearthside build, software family/version, game version, plaintext archive size and digest, age recipient, and signing key ID.
- `remote.DecryptArchive` verifies exact plaintext length and SHA-256, but any error can leave partial plaintext in its destination. A caller must not expose partial output.
- Hearthside backups are gzip-compressed tar archives. `serverkit.validate_backup_archive` is the compatibility contract: bounded size and expansion, canonical paths under `server/` plus `profile.json`, regular files/directories only, no duplicate or colliding paths, required parent directories, and a non-empty server tree.
- The embedded `profile.json` currently contains only `profile_id`, `family`, `game_version`, and `private_tunnel_tokens_excluded`. It is not a runnable target profile and does not authorize registration or start.
- The current Hearthside runner-control socket accepts only bounded stop/status JSON. The runner systemd unit cannot read Hearthside server data or call the privileged dashboard socket. A future import therefore needs a separate reviewed streaming interface.

## Selected approach

Add a standalone, streaming Hearthside archive validator in HomeOS and a local `validate-transfer` command. The command loads an already acknowledged encrypted transfer, revalidates its durable record, checks the exact signed manifest against the pairing-time transfer key and runner recipient, decrypts into a pipe, and streams plaintext to the validator. It creates no temporary files, persists no plaintext, and does not extract archive members.

The archive validator is a pre-import guard, not an import operation. Its successful result means only that the exact signed archive is structurally valid and names the expected source profile/software identity. It does not prove target software compatibility, sufficient target resources, a runnable target profile, target placement authorization, or gameplay readiness.

## Validation rules

1. The command accepts only a lowercase 32-character transfer ID and the fixed protected runner state directory. It must run as the unprivileged runner account.
2. The command loads a paired runner identity, opens the existing private transfer store, obtains the exclusive per-transfer lock, and requires an `acknowledged` record and ciphertext file that pass the store's owner/mode/link-count/length/digest checks.
3. The expected transfer manifest must pass `remote.ValidateTransferManifest`. The command verifies its signature against the pairing-time HomeOS transfer key and requires local-to-remote direction, source `local`, the exact paired runner destination, and the current pinned age recipient.
4. The command supplies the manifest's exact plaintext byte count and digest to `remote.DecryptArchive`; the validator consumes that decryption stream through a bounded pipe. It must not accept a caller-provided alternate manifest parsed from the archive.
3. The compressed archive is bounded to 16 GiB. The validator caps entries at 100,000, member size at 16 GiB, aggregate uncompressed size at 64 GiB, and expansion at the Hearthside limit of `min(64 GiB, max(64 MiB, compressed bytes * 500))`.
4. Paths use canonical POSIX separators and are limited to `profile.json`, `server`, and descendants of `server/`. Reject absolute paths, backslashes, NUL/control characters, empty/dot/dot-dot segments, unsupported roots, and non-canonical encodings. Bound each path to 128 components, each component to 255 bytes, the full name to 4,096 bytes, and the path index to 1,000,000 nodes.
5. Accept only regular files and directories. Reject symbolic links, hard links, devices, FIFOs, sparse or other unsupported entries. Directories must have zero size.
6. Reject duplicate names, file/directory collisions, children beneath a file, and omitted parent-directory entries. Require an explicit `server/` directory and at least one regular file below it.
7. Require exactly one regular `profile.json`, no larger than 4 KiB. Parse strict UTF-8 JSON with duplicate-key and unknown-field rejection. It must have exactly the current backup schema fields and match manifest `ProfileID`, `SoftwareFamily`, and `GameVersion`; the privacy marker must be the literal string `true`.
8. Consume through gzip EOF so checksum/trailer errors are detected. Reject truncation, malformed gzip/tar, extra non-archive data, and decompression limit violations. A validation error must cause the caller to discard the whole private stream/staging operation.
9. Return no archive member names, profile data, local paths, or player content in errors or structured output. Success output contains only transfer ID, state `archive-validated`, signed profile ID, archive byte count, and archive digest. Error values are fixed classes suitable for sanitized CLI reporting. A validation error must never persist plaintext.

## Explicit non-goals

- No archive extraction, durable plaintext staging, or durable validation marker. Re-running the command revalidates the complete archive.
- No change to Hearthside profile registry, active profile, server files, systemd state, runner placement gate, or HomeOS placement database.
- No `restore_backup` reuse, profile activation, service start/stop, Oracle provisioning, or automatic migration.
- No claim that a validated archive can run on a target. The current metadata and transfer manifest do not bind enough launch configuration to safely register a ready target profile.
- No automatic deletion of acknowledged ciphertext or other transfer retention changes.

## Verification

Unit tests use generated gzip/tar fixtures and synthetic manifests. They cover valid existing backup format; each invalid path/type/collision/metadata case; duplicate JSON fields; compressed, entry-count, member-size, aggregate-size and expansion limits; gzip CRC/truncation; tar truncation; trailing bytes; empty server tree; and manifest-to-metadata mismatch. Command tests cover unpaired identity, missing transfer pin, non-acknowledged transfer, recipient mismatch, signature mismatch, interrupted pipe, and sanitized output. Tests must not start Hearthside, touch a live Minecraft world, or use production keys.

The package is accepted only after its focused tests, repository Go tests, `go vet`, and Linux cross-build pass. This does not qualify target installation, runner-to-Hearthside transport, profile publication, migration, Oracle, or real gameplay.
