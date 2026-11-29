# HomeOS Minecraft backup listing and restore design

## Status

Approved by the user on 2026-11-16 for implementation. HomeOS continues to treat Hearthside as a separately managed server; no UI/UX changes are part of this work.

## Goal

Let authorized HomeOS devices inspect Hearthside's available server backups and request restoration of one explicitly selected backup. Preserve Hearthside as the only component that reads backup archives and server files or changes the active world.

## Boundaries

- HomeOS's authenticated Minecraft module API is the only remote entry point.
- The HomeOS daemon and API process never read Hearthside archives, profile directories, or world files.
- The root host helper receives only fixed typed operations and connects to a private local Unix socket. It never accepts an archive path, filesystem path, unit name, shell command, or raw HTTP route.
- Hearthside's existing Python server process owns the socket and runs the existing backup-list and restore logic in-process. This shares its dashboard action lock; restore also uses the existing cross-process backup-operation lock used by manual and scheduled backups.
- The existing restore path stages and validates the selected archive, checks profile identity and free space, stops the server if active, creates a safety copy, swaps the world directory, waits for readiness, and restores the previous server directory if the restored world does not become ready.
- The existing dashboard and its visual flows remain unchanged.

## API contract

- `GET /api/v1/modules/minecraft/backups` requires the enrolled device's `minecraft` read grant. It returns a bounded, sanitized list: opaque backup ID, display name, storage label, size, and UTC modification time. It never returns a server path or raw storage mount path.
- `POST /api/v1/modules/minecraft/backups/{backupID}/restore` requires the `minecraft` admin grant, CSRF protection, and JSON `{ "confirmBackupId": "<same backup ID>" }`. The exact repeated ID is the explicit destructive-action confirmation. The enrolled-device proof nonce prevents replay of the same signed request; each newly signed request is a new explicit restore action.
- Both mutating audit records identify the authenticated subject/device and the opaque backup ID. The request event is durable before the host operation starts; completion/failure is recorded after it returns. If the audit store is unavailable, no restore is sent.
- A restore is synchronous with a bounded 32-minute request deadline. On success the API returns an opaque result and completion time. Detailed archive paths, server logs, and raw exception text are not exposed.

## Local protocol and access control

- HomeOS uses two new operation IDs: `minecraft-list-backups` and `minecraft-restore-backup`.
- The restore request contains only the 32-character lowercase hexadecimal backup ID and the matching confirmation. The list request contains no payload. HostRPC validation rejects manifests, unknown fields, mismatched confirmations, invalid IDs, and fields attached to other operation types.
- The Hearthside socket uses a versioned, bounded single-request JSON frame with a request ID and one of the two operation names. It rejects malformed or oversized frames, unknown fields, stale IDs, and non-root Unix peer credentials. Responses have a strict schema and bounded length.
- Create the dedicated `homeos-minecraft-control` system group with no ordinary account members. Only the `homeos-host.service` and Hearthside dashboard service receive it through their systemd unit configuration. The helper's existing `homeos` group remains separate from `homeos-backup-read`.
- The Hearthside systemd runtime directory is traversable by that group; the socket is `minecraft-kit:homeos-minecraft-control` mode `0660`. The bridge runs as `minecraft-kit`, so its file access is identical to Hearthside's existing control process. HomeOS receives socket access only, not directory access to Minecraft data.
- When Hearthside is absent or its socket is unavailable, HomeOS returns an unavailable error. It does not start, install, or reconfigure Hearthside as a side effect.

## Backup identity and restore behavior

- Hearthside derives each opaque backup ID from the storage ID and exact archive basename. The ID is stable for that listed archive and does not encode a path.
- On restore, Hearthside re-enumerates currently available backups, resolves the ID to one current entry, validates the exact archive name/storage pair using its existing backup resolver, and fails if the backup disappeared, moved, changed profile, is unsafe, or is on an unavailable drive.
- The request's confirmation ID must equal the resolved backup ID. No client-provided path is used.
- Restoration remains serialized with dashboard actions in the running Hearthside process and with manual/scheduled backup writers through the existing durable file lock. Restore failures use Hearthside's existing safety-copy and rollback behavior; incomplete readiness preserves the old and failed copies for diagnosis.
- Responses expose only success/failure categories and bounded safe text. Audit records contain the opaque ID, not an archive path or world content.

## Restore crash-recovery addendum

The restore controller records a private schema-1 journal in Hearthside state before it stops the server or changes the active directory. The record contains a random transaction ID, phase, initial service state, and validated sibling basenames for the active, staging, previous, and failed directories. It never accepts or stores an absolute filesystem path from HomeOS. Journal updates use an exclusive mode-0600 temporary file, file fsync, atomic replacement, and state-directory fsync. Both the prepared restore tree and the old active tree are fsynced before their directory entries move; the server-parent directory is fsynced after every rename.

The phases are `prepared`, `new-active`, `ready`, and `rolling-back`. Recovery uses both the durable phase and the exact presence of the validated sibling directories. Before `ready`, recovery returns the previous directory to the active name and preserves the unverified new world as a failed-restore directory when it still exists. After `ready`, recovery keeps the new active directory and completes cleanup. Corrupt journals, symlinks, special files, or contradictory path combinations fail closed and prevent Minecraft from starting.

The Minecraft systemd unit runs recovery as its first `ExecStartPre`. During a restore initiated while the server was active, a one-use mode-0600 permit bound to the journal transaction and current Linux boot ID allows the controller's readiness start while it holds the cross-process backup lock. The pre-start consumes the permit exactly once; a reboot invalidates an unconsumed permit, and an interrupted unverified swap is rolled back before Java can start. Manual and scheduled backup operations also reconcile pending transactions under the same file lock.

## Verification

- Python tests cover socket peer credentials, frame limits, strict schema, malformed and unknown requests, backup ID derivation/resolution, profile mismatch and unavailable storage, restore confirmation, serialization against dashboard actions, and sanitized responses using temporary directories and fake systemctl/service readiness.
- Go tests cover HostRPC schema allowlists, API read/admin authorization, CSRF, confirmation matching, audit-before-call and outcome, response decoding, bounded deadlines, fixed socket path, and helper failure sanitization.
- Update OpenAPI, HomeOS operations/security/recovery/Minecraft docs, Hearthside adapter docs, both systemd units, and package installation to provision the private group and socket permissions safely. Installation must not enable or activate HomeOS units or a timer.
- Build matching amd64/arm64 packages, validate checksums/metadata/payloads, and verify unit files in a disposable Ubuntu 24.04 WSL systemd environment. Run the existing Hearthside test suite and the complete HomeOS Go suite/vet. Keep real Ubuntu, actual server data restore, plugin-account isolation, power-loss, and target-device qualification as release gates.

## Failure handling and release limits

- Malformed input, unknown backup IDs, mismatched confirmation, unauthorized devices, missing audit capability, unavailable socket, inaccessible archive media, or any profile/path/integrity validation error fails closed before the active world is replaced.
- If readiness fails after the directory swap, Hearthside stops the failed world, restores the safety copy, and attempts to return the server to its prior running state. If rollback or restart fails, both data copies are preserved and the operation reports an incomplete recovery without deleting either copy.
- Hearthside now reconciles interrupted restore phases through the durable journal before Minecraft startup. Process-exit injection covers each rename and commit boundary. A real power-cut drill on the supported native Ubuntu filesystem is still required before claiming physical power-loss qualification.
- This feature does not migrate ownership of the Minecraft installation, expose console or logs, change the network/firewall, or enable public reachability.

## Self-review

- The API, HostRPC and Hearthside socket each have separate strict input validation; none accepts an arbitrary path or command.
- The dedicated group is distinct from both existing service groups and is assigned only to the two service processes that need to connect.
- Listing reveals bounded backup metadata only; archive bytes and world files remain within Hearthside.
- Confirmation is bound to the exact opaque backup ID returned by the list operation, so stale or substituted selection fails.
- Existing backup identity and readiness checks remain in Hearthside; journal recovery protects the directory swap, while physical power-loss behavior remains an explicit target qualification gate.
- A newly signed request that repeats the same backup ID is a fresh restore action and creates another safety copy. The API does not claim durable duplicate suppression across uncertain transport failures; the synchronous response and per-request audit trail make that limitation explicit.
