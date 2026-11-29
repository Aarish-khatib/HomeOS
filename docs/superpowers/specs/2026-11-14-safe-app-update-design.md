# Safe local app update design

## Goal

Update a HomeOS-managed app from a trusted offline catalog without exposing Docker-volume privileges through the network-facing host helper, and retain a recoverable path if the new version fails.

## First-release boundary

- Updates run through a root-only local command while `homeos.service` and `homeos-host.service` are inactive. There is no update API in this release.
- The command selects an exact app ID, catalog source, and target version. It reopens the accepted catalog index, checks its accepted generation and digest, verifies the indexed package digest and publisher signature, and requires a strictly newer version from the same app publisher/source.
- The target manifest must preserve the installed app ID, publisher, source, complete Compose service-name set, and exact persistent-volume names and container mount paths. Any service-set or storage-topology change is rejected before runtime mutation.
- The app must be fully stopped before update. Every volume must be a local HomeOS-managed Docker volume with the expected labels and canonical mountpoint, and no container may be attached while snapshotting or restoring.
- A complete age-encrypted schema-3 pre-update backup is required on a protected operator-selected filesystem. Preparation requires a protected recipient file and matching offline identity; apply and rollback require that identity to verify/decrypt the snapshot. Its digest, app identity, old/new manifest digests, catalog provenance, prior state, and transaction phase are recorded in a root-owned, synced journal before Compose changes.
- Compose configuration is staged separately. The new digest-pinned manifest is validated, started, and checked against every declared health check. SQLite continues to identify the old manifest until the new version is healthy and the transaction is committed.
- On a known failure, the command stops the new project, restores the verified old-volume snapshot while the database still names the old manifest, starts the old project, and verifies its health. If live state or journal evidence is ambiguous, it preserves the backup and transaction record and requires explicit root-local reconciliation; it never guesses or silently replays Compose operations.
- A committed update records the new manifest and audit event atomically. The backup is retained; cleanup is an explicit operator action after the rollback window.
- Startup and normal app lifecycle operations must detect an unresolved update claim and remain blocked for that app until reconciliation completes.

## Alternatives considered

1. Add an authenticated network API and grant the host helper volume traversal/restore capabilities. This creates a larger attack surface and gives the long-running API path access to container-owned data.
2. Reuse only the current app-backup command and replace the manifest in SQLite. This has no transaction journal, cannot block concurrent operations, and cannot safely recover after a process or host crash.
3. Use a root-only local update transaction with a verified snapshot, staged project, durable journal, and explicit recovery. This is the selected first release because it keeps host privileges local and makes every uncertain boundary inspectable.

## Transaction states and recovery

The journal records `prepared`, `snapshotted`, `applying`, `verifying`, `committing`, `committed`, `rolling-back`, `rolled-back`, or `needs-reconciliation`. A journal is written with exclusive creation, mode 0600, file sync, atomic replacement, and parent-directory sync. It binds the transaction to the app ID, old/new exact manifest bytes and digests, accepted catalog source/index generation/index digest/package digest, original app state, and backup path/digest. The backup digest covers its manifest, which records volume names, mount paths, and archive digests. Before update or restore, HomeOS inspects the complete Compose service and volume attachment set. Unknown, partial, mixed, or identity-mismatched state is preserved and held for an operator.

The first release accepts only stopped apps and unchanged storage topology. It does not promise downgrade safety after the retained backup is deleted, automatic data migrations, unattended online updates, update scheduling, or API-triggered updates.

## Verification

Tests cover signed-index and package revalidation, same-source and strictly-newer update policy, storage-layout rejection, insufficient or invalid backup, project staging without overwriting the active project, health-check success and rollback, every journal transition and crash window, per-app update claims, startup blocking, and ambiguous Compose/volume state preservation. Linux amd64 and arm64 builds are required. Real Docker and power-loss drills on disposable Ubuntu remain release gates.
