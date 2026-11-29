# App Backup Creator Signatures Design

## Goal

Authenticate the creator and contents of new app-volume backups, so a restore can reject altered manifests, substituted volume archives, and unknown signing identities before Docker inspection or volume mutation.

## Format

- New backups use schema version 4. The exact JSON manifest bytes are signed with Ed25519 over `HomeOS-App-Backup-Manifest-v1\n` followed by those bytes.
- The detached `backup.sig` envelope contains a full SHA-256 public-key ID and raw-base64url signature. The manifest already includes each archive SHA-256, app digest, archive names, and volume metadata; signing it binds the complete backup inventory.
- Encrypted schema-4 backups store the manifest and data archives with age as today; plaintext schema-4 backups are still creator-signed. Older schemas remain readable for verification but are explicitly marked unauthenticated.
- Restore requires a trusted signature for schema 4. Schemas 2 and 3 require explicit `--allow-unsigned-legacy`; schema 1 remains non-restorable.

## Key custody

- A root-only key-generation command writes a raw Ed25519 private key to `/etc/homeos/backup-signing.key` as root:root mode 0600 and installs its raw-base64url public key under `/etc/homeos/backup-signing-keys/<key-id>.pub` as root:homeos mode 0640.
- The root-managed trust directory accepts multiple key IDs for overlap during rotation. Remove an old public key only after the owner confirms no retained backup depends on it.
- A root compromise can access the signing key; signatures authenticate the host backup identity and detect replacement relative to a separately pinned public key, but do not protect data from an attacker with root access. Export and store the public key with off-host backups through a trusted channel.

## Verification and restore

- Verification decrypts the manifest when required, checks the detached signature against the exact trusted key ID, then validates manifest invariants and volume archive digests.
- Restore requires the configured trust directory and verifies the complete backup before checking the target app's Docker state. A missing, malformed, unknown-key, or invalid signature fails before any Docker call, staging, or volume mutation.
- Legacy verification reports `creatorAuthenticated=false`. Legacy restore requires an explicit operator flag and continues to use the existing strict manifest/archive checks.
- Creation requires the configured protected signing key. The signing key is never included in the backup or log output.

## Validation

Tests cover signed encrypted/plaintext schema-4 backups, wrong or unknown keys, modified manifest/signature/volume contents, missing signature, legacy opt-in, key rotation overlap, and failure before Docker calls. Full Go suite, vet, Linux amd64/arm64 builds, package checksum and Ubuntu 24.04 WSL unit/package checks are required. Native Ubuntu/Docker restore drills remain open.
