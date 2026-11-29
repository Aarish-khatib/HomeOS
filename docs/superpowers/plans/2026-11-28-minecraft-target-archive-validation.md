# Minecraft Target Archive Validation Plan

## Goal

Implement a streaming, read-only validator for decrypted Hearthside backup archives so a future target import cannot begin from malformed or identity-mismatched data. Keep the encrypted-transfer receipt behavior unchanged and do not claim that validation imports or starts a server.

## Architecture

- Add a standalone package under `homeos/internal/minecraft/hearthsidebackup` with a small typed API that consumes an `io.Reader`, the exact compressed byte count, and the signed `remote.TransferManifest` identity.
- Keep HomeOS signature and age decryption responsibilities in existing Minecraft remote/runner packages. The new package validates only the plaintext Hearthside backup stream and its embedded profile metadata.
- Add an unprivileged runner `validate-transfer --transfer-id <id> --state-dir <protected-dir>` command. It verifies the acknowledged durable ciphertext record and exact pinned signed manifest, then streams age-decrypted bytes through a pipe into the validator without writing plaintext files.
- Mirror the current Hearthside archive acceptance limits and path rules. Return fixed errors only; never expose archive contents or member paths.
- Do not add an import socket or profile creation in this change. Hearthside profile registration requires trusted launch metadata that is absent from the current manifest and backup metadata.

## Work items

1. Read and encode the existing Hearthside backup limits and rules from `Minecraft server/launcher/serverkit.py` into named Go constants and validation helpers.
2. Implement bounded gzip/tar streaming that consumes the complete stream, checks gzip integrity, validates canonical member paths and types, tracks parent/directory collisions with a bounded path index, and enforces count, path-depth, path-length, size, and expansion limits without extracting data.
3. Strictly parse the bounded `profile.json`, reject unknown/duplicate fields and malformed UTF-8/JSON, and match profile ID, family, game version, and privacy marker against the signed manifest.
4. Add fixture-driven tests for valid backups and every rejection class, including limits, truncation, CRC failure, path traversal, collision, metadata mismatch, and trailing data.
5. Integrate the one-shot command with the existing transfer store and `remote.DecryptArchive`. Verify `state=acknowledged`, the exact durable manifest signature, paired destination, and pinned age recipient before streaming.
6. Review pipe cancellation, resource accounting, error sanitization, and plaintext lifetime. Ensure no test writes outside its temporary directory and no code calls server-control/profile-selection APIs.
7. Run focused package and command tests, repository Go tests, `go vet`, Linux amd64/arm64 builds, package verification, and formatting checks.
8. Update `CHECKLIST.md` and the current release status only after code verification, stating that archive validation is read-only and that Hearthside import, runnable profile metadata, start/cutover, return, Oracle qualification, native installation, and gameplay remain incomplete.

## Completion criteria

- Valid archive bytes emitted by Hearthside's current `write_backup_archive` pass.
- Every unsafe, malformed, mismatched, oversized, or truncated archive fails before extraction/publication.
- Validation uses bounded memory and does not create plaintext files.
- No server service, active profile, placement state, or transfer retention state changes.
- Documentation matches what the tests and implementation actually prove.
