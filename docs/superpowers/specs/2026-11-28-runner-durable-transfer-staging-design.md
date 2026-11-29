# Runner Durable Minecraft Transfer Staging Design

## Status

Working design for the next non-UI Minecraft transfer slice. It is authorized by the existing HomeOS implementation request. It adds a durable encrypted-ciphertext receive point only; it does not import a Minecraft world or start a server.

## Goal and boundary

Let the paired Minecraft runner download one owner-authorized `local-to-remote` transfer into private, crash-recoverable storage, verify the complete signed identity and ciphertext, and acknowledge receipt only after the file and its recovery record are durable. HomeOS may then remove its duplicate ciphertext and release the corresponding transfer reservation. The runner keeps its verified ciphertext for the later decrypt/import stage.

This design does not decrypt age data, extract an archive, change Hearthside profiles, enqueue lifecycle jobs, authorize a server start, move placement ownership, or provision Oracle. A successful stage means only that the runner has one durable verified ciphertext object and a matching signed manifest record.

## Current contracts and constraints

- Runner identity and the trusted HomeOS transfer-signing public key already live in the protected identity file at `/var/lib/homeos-minecraft-runner/identity.json`.
- The Linux runner control process uses a dedicated `homeos-minecraft-runner` account. Its state directory is root-owned and group-readable for identity use; the systemd unit currently makes that state read-only.
- `ControlClient.DownloadMinecraftTransfer(ctx, transferID, dst)` verifies the HomeOS Ed25519 manifest signature, destination runner, pinned age recipient, every binary frame, ciphertext byte count, and whole-file SHA-256. It can leave partial data in `dst` on error.
- The runner-signed `POST /api/v1/minecraft/runner/{runnerID}/transfers/{transferID}/complete` route accepts only the exact ciphertext byte count and SHA-256. Its store transaction validates the active paired runner and exact current placement, removes the HomeOS ciphertext, and then commits terminal `downloaded` state and releases the reservation. Exact retry is supported after an uncertain response.
- Therefore the runner must not send the completion request until its own final file and recovery record are synced and validated. A temporary file, memory buffer, partial file, or success from a non-durable writer is not sufficient.
- The workspace is not a Git repository. The existing package pointer `.213` is older than the current workspace source.

## Approaches considered

1. **Stream directly to a temporary file and acknowledge on successful hash.** This has the fewest components, but a process or power failure can leave an incomplete file with no authoritative recovery record, and an incorrect `Sync` boundary could delete the last retryable source copy.
2. **Use the existing generic ciphertext artifact store as the runner receive store.** It already provides safe directories, bounded encrypted artifacts, exclusive locking, digest validation, and synced no-replace publication. Its production constructor and directory assumptions are intentionally tied to the HomeOS server's `/var/lib/homeos/minecraft/transfers` tree, so reusing it on a runner would couple two distinct trust and ownership domains.
3. **Add a small runner-owned staging store with a transfer journal and strict descriptor-relative file operations.** This keeps the runner trust boundary distinct, uses the already protected runner state directory, makes crash states explicit, and preserves verified ciphertext for import. This is the selected approach.

## Design

### State layout and permissions

Create exactly `/var/lib/homeos-minecraft-runner/transfers` as a directory owned by `homeos-minecraft-runner:homeos-minecraft-runner`, mode `0700`. The root contains one fixed `.store.lock` regular file, mode `0600`, owned by the runner account. Each transfer gets a child directory named by the canonical 32-character lowercase hexadecimal transfer ID, also mode `0700`. The only published files inside each transfer directory are:

- `ciphertext.enc`: exact HomeOS-encrypted bytes, regular file, owner-only mode `0600`, one hard link.
- `transfer.json`: bounded canonical JSON recovery record, regular file, owner-only mode `0600`, one hard link.
- `.transfer.lock`: fixed per-transfer exclusive lock file, regular file, owner-only mode `0600`, one hard link.

The store enforces a conservative local admission ceiling while holding its exclusive store lock: no more than `4 * MaxEncryptedTransferBytes` of ciphertext and no more than 64 transfer directories, with each object individually bounded by `MaxEncryptedTransferBytes`. A new operation must have room for one maximum-sized transfer before it starts; unknown entries, unsafe objects, inconsistent sizes, and quota exhaustion fail closed. This is an accounting bound, not filesystem preallocation, so a smaller or nearly full volume can still fail a write safely. Acknowledged ciphertext is never evicted automatically. There is no operator cleanup or consumption command in this slice; when the directory or byte ceiling is reached, new transfer staging remains blocked until a separately reviewed retention workflow exists.

Partial files use fixed internal prefixes and random 128-bit suffixes. They are created with `openat(O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC)` beneath a validated directory descriptor. No path received from the network or caller is used as a filename. The process holds a store-wide exclusive `flock` for a transfer operation; a second process cannot mutate or acknowledge the same transfer concurrently.

The systemd unit keeps `ProtectSystem=strict`, makes the identity file explicitly read-only, and adds write access only to the exact `transfers` subdirectory. The state-directory parent remains root-owned and group-readable/executable but not writable by the runner account; the runner account owns only the private transfer child. It does not grant access to HomeOS state, Docker, Hearthside sockets, server files, or other runner state. The package creates and validates the transfer directory without replacing or changing an existing object.

### Durable record

`transfer.json` uses a strict version-1 schema with unknown fields rejected and canonical JSON required. It contains only:

- record version and state (`ready` or `acknowledged`);
- transfer ID and signed manifest ID;
- the canonical manifest fields and HomeOS manifest signature;
- ciphertext SHA-256, exact byte count, and expected chunk count;
- a UTC creation/update timestamp.

It contains no account token, age private identity, signing private key, host path, plaintext archive, server configuration, or player data. The Ed25519 manifest signature is revalidated against the pairing-time HomeOS key pin whenever a record is loaded. The manifest destination and age recipient must equal the current paired runner identity.

### Receive and publication flow

1. Validate the transfer ID, paired identity, transfer-signing pin, HTTPS origin, store directory, and context deadline. Obtain the per-transfer lock before reading or writing its state.
2. If a valid `ready` or `acknowledged` record exists, open `ciphertext.enc` through the transfer directory descriptor with no-follow semantics, verify ownership/mode/link count/exact size, re-hash the full file, and require exact agreement with the signed record. Do not redownload or overwrite a verified artifact.
3. If no final record exists, inspect the transfer directory. Remove only recognized partial files after validating that they are regular files owned by the runner account, have one link, and match the private naming pattern. Unknown entries, links, directories, or mismatched final objects fail closed and are preserved for operator inspection.
4. Create an exclusive partial ciphertext file and call the existing signed downloader with that file as its writer. The downloader validates the manifest and all chunks before returning. On any error, sync and remove only the exact partial inode, then sync the directory; HomeOS retains the source bytes because no receipt was sent.
5. After successful download, sync the file, verify its open descriptor and exact size, hash it again from the descriptor, compare every identity and digest field with the downloader's result, and close it. Publish it as `ciphertext.enc` using no-replace rename; sync the transfer directory.
6. Serialize the strict canonical `transfer.json` record to a random exclusive temporary file, sync it, atomically rename without replacing a prior record, and sync the transfer directory. A crash after ciphertext publication but before record publication leaves an unacknowledged object; the retry may adopt it only after fetching the still-available signed manifest and revalidating its exact bytes/digest. It never treats a file without a valid record as acknowledged.
7. Re-open and revalidate both published objects by descriptor. Only when file and record agree and their directory entry is synced may the runner send the signed completion request to HomeOS.
8. The completion request uses a unique request ID and the exact transfer ID, ciphertext byte count, and ciphertext SHA-256. The response must be HTTP 200, `private, no-store`, `nosniff`, strict JSON with no unknown fields, and state exactly `downloaded` for the same transfer ID. On an ambiguous network error, leave state `ready`; a later invocation validates the same data and submits the same digest with a fresh signed request ID.
9. After a verified successful response, atomically replace `transfer.json` with state `acknowledged`, sync the new file and directory, and return only transfer ID, state, and byte count. Retain `ciphertext.enc` until a later separately designed import/retention workflow has its own durable commit.

### Crash and retry cases

| Crash point | Durable state | Retry behavior |
|---|---|---|
| During network download | partial only; no record; HomeOS source remains | Remove exact known partial and redownload from chunk zero |
| After ciphertext sync but before record publish | final ciphertext may exist without record; HomeOS source remains | Fetch signed manifest, rehash file, adopt only if exact identity and digest match; otherwise refuse overwrite |
| After `ready` record sync but before completion request | valid ready record; HomeOS source remains | Revalidate, then submit completion with a fresh request ID |
| HomeOS removes its file but HTTP response is lost | valid ready record; HomeOS transfer may already be downloaded | Submit same size/digest with a fresh request ID; HomeOS returns exact terminal replay |
| After positive HomeOS response but before local `acknowledged` update | valid ready record; HomeOS transfer is downloaded | Submit same size/digest again; HomeOS returns terminal replay, then publish acknowledged record |
| After `acknowledged` record sync | valid acknowledged record and durable ciphertext | Return verified local state; do not re-download or re-ack unless explicit repair tooling is later designed |
| Unknown, symlinked, hard-linked, or inconsistent object | ambiguous local state | Fail closed, preserve objects, and do not acknowledge or overwrite |

### Invocation boundary

Add a one-shot `homeos-minecraft-runner receive-transfer --transfer-id <id> --state-dir <protected-dir>` command. It uses the existing paired identity, pinned transfer key, TLS validation, and fixed HTTPS client. The command is run only after the owner export API has returned a transfer ID. It does not claim a HomeOS job, poll arbitrary URLs, accept recipient keys from CLI arguments, or start a Minecraft service. A caller that loses the command response can invoke the same transfer ID again safely.

The completion acknowledgement is invoked only inside this command after durable local publication. No generic writer-based downloader API is allowed to call it. The existing low-level `DownloadMinecraftTransfer` remains useful for tests and trusted internal callers, but its documentation continues to state that the caller must discard partial output on failure and that successful return alone is not a durability proof.

## Failure behavior and privacy

- Invalid IDs, unknown record fields, wrong manifest pin, wrong runner destination, changed age recipient, bad frame, truncation, size/hash mismatch, noncanonical manifest/record, unexpected directory entry, wrong file type/owner/mode/link count, lock contention, full storage, sync failure, HTTP status/header mismatch, response mismatch, and cancellation all fail closed with a bounded error code.
- The error response and command output contain no local path, private key, archive contents, player name, or server log. Logs may include only a validated transfer ID, fixed phase name, and fixed error class.
- A failed download never sends completion. A failure after a durable `ready` record preserves ciphertext for retry. A failed local acknowledgement-record update does not delete the ciphertext.
- Each transfer is bounded by the signed manifest maximum and `MaxEncryptedTransferBytes`; the client streams one chunk at a time. The store does not buffer the complete archive in memory.
- Disk reservation remains the HomeOS store's responsibility until the signed completion request is committed. This runner stage does not reduce HomeOS reservation early.

## Verification

- Linux unit tests use disposable state directories and generated signing/age identities. No live HomeOS server, live Hearthside service, Minecraft world, Oracle instance, or production key is required.
- Cover private-directory ownership/mode, symlink/hard-link/FIFO rejection, unknown files, concurrent locks, partial cleanup, no-replace publication, file and directory sync failures, corrupted ciphertext, mismatched manifest/record, and all crash states above.
- End-to-end test uses a local TLS test server implementing the signed manifest/chunk/completion contracts. It verifies that HomeOS receives no completion before file and record sync; successful receipt deletes the source artifact; lost completion response replays safely; and no server-control operation is called.
- Run focused race tests, the full Go suite, repository-wide vet, Linux package build and package verifier, OpenAPI parser, and systemd contract checks. Native runner/target and actual network transfer remain separate release gates.

## Explicit release boundary

This slice establishes only durable ciphertext receipt and source-capacity release. Decryption, archive validation on the target, Hearthside import, target profile creation, owner-approved start permit, one-writer cutover, rollback, reverse transfer, Oracle provisioning, native host qualification, real gameplay, production signing, and UI/UX remain independent work.
