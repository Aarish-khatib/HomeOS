# Minecraft client backup encryption design

## Goal

Protect future Minecraft profile backups at rest without sending profile content or encryption keys to HomeOS, while preserving access to existing backups and providing an owner-controlled recovery path.

## Current boundary

The Linux x86-64 client engine stores a profile backup as a private directory containing the original tree and a plaintext `backup.json` manifest. It already checks each file, rejects unsafe paths and symlinks, verifies the exact profile snapshot, publishes atomically, and restores only into an absent profile. HomeOS stores only bounded job metadata. Microsoft refresh credentials use a separate Secret Service namespace.

## Chosen design

- New snapshots use format version 2. The backup directory contains a small public envelope, one encrypted index, and ciphertext objects with random opaque names. Neither the index nor the object filenames reveal original paths or filenames.
- Encrypt the index and each file with AES-256-GCM. Derive independent object keys from a random 256-bit installation key with HKDF-SHA-256. Use fresh 96-bit nonces and bind format version, key ID, instance ID, backup ID, and object ID as authenticated additional data. Append the 128-bit authentication tag to each ciphertext object.
- Keep the installation key in a distinct `HomeOS Minecraft Client Backups` Secret Service namespace. Store a random key ID with each key and retain old keys after rotation. The backup store receives a typed key-provider interface; tests inject deterministic/fake providers. If Secret Service is unavailable, locked, or a referenced key is missing, backup verification and restore fail closed. Never silently replace a missing key.
- Provide explicit key export/import commands. Export wraps one selected key in a versioned bundle using scrypt `N=32768,r=8,p=1,maxmem=64 MiB` and AES-256-GCM with an owner-entered passphrase (16–1024 UTF-8 bytes) read from a no-echo terminal prompt. Use a 16-byte random salt, 12-byte nonce, and 16-byte tag; cap bundles at 4 KiB. Write exports mode `0600`, with no-follow and no-overwrite semantics, and sync the file and parent directory. Import validates the full envelope and passphrase before adding the original key ID; it does not overwrite existing key material. Imported historical keys do not replace the active key when one already exists.
- Preserve v1 verification and restore for existing plaintext backups. Do not migrate, rewrite, delete, or relabel old snapshots automatically. New backups use v2. V2 restore decrypts only into the existing private, unpublished restore stage, verifies every GCM tag, file digest, path, and profile binding, then uses the existing no-overwrite publication. Any failure removes the stage and leaves the target absent.
- Keep the worker/API result shape unchanged. Never send keys, filenames, ciphertext, plaintext, or manifest data to HomeOS. Do not add backup-key values to logs, journal entries, process arguments, or audit data.

## Alternatives considered

1. Encrypt each file but retain original paths and a plaintext manifest. This is simpler, but leaks world names, mod names, and profile structure; it is rejected.
2. Put one encrypted archive beside the profile. This hides names but needs a new archive writer/extractor and weakens the descriptor-relative restore boundary; it is rejected.
3. Keep v1 backups unencrypted and rely on owner-only filesystem permissions. This preserves compatibility but does not protect a copied or stolen disk; it remains only as the legacy read path.

## Limits and recovery

Encryption protects data at rest from offline inspection when the keyring is locked or the disk is copied. It does not protect against a process running as the logged-in user while Secret Service is unlocked, root compromise, keylogger/passphrase theft, or deletion of backups. Existing plaintext v1 backups remain plaintext until an owner restores to an absent profile, creates and verifies a v2 backup, then separately removes the legacy copy using a future explicit deletion operation. The passphrase-protected key export is the supported cross-machine recovery artifact; losing both the OS keyring and every exported key bundle makes those v2 backups unrecoverable.

## Verification

Automated coverage must prove v1 compatibility; v2 creation, replay, verification and absent-target restore; wrong/missing/locked key refusal; key export/import and non-overwrite; key rotation preserving old backup readability; authenticated-header/index/object binding; tamper, truncation, deletion and duplicate-object rejection; source mutation detection; byte/file bounds; and cleanup after injected partial writes, sync failures, aborts and tag failures. HomeOS job response schemas and API tests must continue to prove that only fixed metadata crosses the worker boundary.
