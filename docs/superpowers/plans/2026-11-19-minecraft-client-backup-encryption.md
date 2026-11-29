# Minecraft Client Backup Encryption Implementation Plan

> **For agentic workers:** UI/UX is user-owned. Keep all backup bytes and keys on the desktop; HomeOS receives only the existing fixed job results.

**Goal:** Store new Minecraft profile backups in a versioned encrypted format, keep existing v1 backups readable, and provide passphrase-protected key recovery.

**Architecture:** Add a separate OS keyring provider and a v2 backup codec. Encrypt the full file-path index and each file into opaque objects using AES-256-GCM with HKDF-derived keys and authenticated context. Preserve the existing safe directory capabilities and publish only after complete verification. Add explicit no-overwrite passphrase-encrypted key export/import commands.

**Tech Stack:** TypeScript, Node.js `crypto`, `@napi-rs/keyring`, Linux x86-64 native safe-filesystem adapter, Node test runner.

## Global Constraints

- Existing format-v1 backups remain verifiable and restorable without modification.
- New snapshots fail closed when the OS Secret Service or the exact referenced key is unavailable.
- Never put original paths, filenames, profile bytes, encryption keys, passphrases, or tokens in HomeOS jobs, logs, journals, command arguments, or audit records.
- Keep the Linux x86-64 support boundary; unsupported platforms fail closed.
- V2 restore publishes only to an absent profile after complete authentication and profile verification.
- Keep current job result schemas, backup count cap, 8 GiB tree cap, 100,000 entry cap, and 16 GiB store cap.

---

### Task 1: Separate backup-key storage

**Files:**
- Create: `minecraft/client-engine/src/backup-key-store.ts`
- Test: `minecraft/client-engine/test/backup-key-store.test.ts`

**Interfaces:**
- Create `BackupKeyProvider` with `getActiveKey()`, `getKey(keyId)`, `createKey()`, `exportKey(keyId)`, and `importKey(keyId,key)`.
- Production provider stores each 32-byte key in the `HomeOS Minecraft Client Backups` Secret Service namespace; active key ID is stored separately. Keep the existing Microsoft credential namespace unchanged.

- [x] Test input key length, ID format, missing key, locked/unavailable keyring, import collision, export/import equality, and active-key preservation.
- [x] Implement the separate provider using injected keyring entries so tests do not contact a real desktop keyring.
- [x] Run focused key-store tests and TypeScript typecheck.

### Task 2: Add authenticated v2 encrypted backup codec

**Files:**
- Modify: `minecraft/client-engine/src/client-backup.ts`
- Create: `minecraft/client-engine/src/encrypted-client-backup.ts`
- Test: `minecraft/client-engine/test/encrypted-client-backup.test.ts`

**Interfaces:**
- Define envelope `{ schemaVersion: 2, instanceId, backupId, keyId, indexNonce }` with exact-key JSON parsing and authenticated context.
- Define encrypted index `{ manifest: ClientBackupManifestV1, objects: [{ objectId, path, nonce, sizeBytes, sha256 }] }`; only the encrypted index contains original paths.
- Encrypt object payloads as ciphertext followed by the 16-byte GCM tag. Derive index/object keys by HKDF-SHA-256 from the selected 32-byte key and fixed labels plus instance/backup/object IDs.

- [x] Test round-trip, authenticated context substitution, wrong-key refusal, tampered and truncated objects, object inventory deletion/addition, and opaque object names.
- [x] Implement bounded streaming encryption/decryption over descriptor-opened source files and safe stage files; memory use is bounded to one stream chunk plus the encrypted index.
- [x] Implement v2 verification that decrypts only the bounded index into memory and streams every object through GCM and SHA-256 validation without publishing plaintext.
- [x] Implement restore into the existing unpublished private profile stage, then verify profile snapshot and publish with the current no-overwrite helper.
- [x] Run the focused encryption suite and all client backup tests in Ubuntu 24.04 WSL.

### Task 3: Integrate v2 while retaining v1 compatibility

**Files:**
- Modify: `minecraft/client-engine/src/client-backup.ts`
- Modify: `minecraft/client-engine/src/desktop-agent-cli.ts`
- Modify: `minecraft/client-engine/src/desktop-client-backup-adapter.ts`
- Test: `minecraft/client-engine/test/client-backup.test.ts`
- Test: `minecraft/client-engine/test/desktop-client-backup-adapter.test.ts`

- [x] Inject the key provider at the backup-store boundary; production CLI uses the Secret Service provider and tests use fake keys.
- [x] Dispatch verification/restore by exact v1/v2 marker; preserve schema-1 reads and add a restore fixture.
- [x] Make new creation emit v2 and include envelope/index/object bytes in existing count and storage limits.
- [x] Verify job-bound recovery, repeated backup jobs, restore recovery, and `verifyRestoredProfile` against v2 without changing API result types.
- [x] Run backup, worker, key and full Minecraft client suites in Ubuntu 24.04 WSL.

### Task 4: Add passphrase-protected key recovery commands

**Files:**
- Modify: `minecraft/client-engine/src/desktop-agent-cli.ts`
- Create: `minecraft/client-engine/src/backup-key-bundle.ts`
- Test: `minecraft/client-engine/test/backup-key-bundle.test.ts`
- Test: `minecraft/client-engine/test/desktop-agent-cli.test.ts`

- [x] Add fixed local CLI forms `backup-key-export --key-id <32-hex> --file-name <name>.bundle` and `backup-key-import --file-name <name>.bundle`; recovery files stay inside the private managed directory and passphrases come only from an interactive no-echo terminal prompt.
- [x] Export/import bundle schema 1 using scrypt `N=32768,r=8,p=1,maxmem=64 MiB`, a 16-byte salt and AES-256-GCM with a 12-byte nonce/16-byte tag; authenticate schema version and key ID; cap bundles at 4 KiB and passphrases at 16–1024 UTF-8 bytes.
- [x] Publish export with no-follow/no-overwrite mode `0600`, file sync and parent-directory sync. Import opens a no-follow owner-only file and refuses malformed bundles, incorrect passphrases, key-ID tampering, and existing-key replacement.
- [x] Test wrong passphrases, tampering, truncation/size rejection, no-overwrite, and import preserving an existing active key. Export/import filesystem fault injection and an actual TTY prompt test remain unqualified.
- [x] Run focused CLI and bundle tests on Windows and Linux WSL.

### Task 5: Document and qualify

**Files:**
- Modify: `minecraft/client-engine/CLIENT-BACKUPS.md`
- Modify: `minecraft/client-engine/RELEASE-CHECKLIST.md`
- Modify: `docs/MINECRAFT.md`
- Modify: `../CHECKLIST.md`
- Modify: `../PLAN.md`

- [x] Document the v2 format, legacy v1 warning, key export/import recovery, supported platform, and key-loss limit.
- [x] Run full client typecheck, production build, and complete client suites; record platform skips accurately. The native adapter was unchanged and its existing Linux binary was used by the WSL suite; this turn did not rebuild it.
- [x] Verify worker/API schemas remain unchanged and existing strict result tests still pass without introducing keys, file paths, or bytes.
- [ ] Keep real Secret Service, native desktop, Microsoft sign-in/gameplay, and target-resource gates open until actually exercised.
