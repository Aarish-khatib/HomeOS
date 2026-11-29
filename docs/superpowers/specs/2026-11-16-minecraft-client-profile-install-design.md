# Minecraft Desktop Profile Installation Design

## Goal

Make a HomeOS Minecraft profile installable on its paired desktop so the existing `minecraft.client.launch-existing` job can launch it. Support the five loaders already handled by the client engine: Vanilla, Fabric, Quilt, Forge, and NeoForge.

## Current evidence and gap

HomeOS stores portable profile metadata on the server. The desktop launch adapter expects a matching private `profile.json` and game files under the logged-in user's XDG data directory. The engine already has bounded and integrity-checked installers in `install.ts` and `forge-install.ts`, but no owner API or worker operation invokes them. The existing two-minute worker lease is too short for a multi-gigabyte download.

## Chosen approach

Add a second fixed job type, `minecraft.client.install-profile`, to the existing durable Minecraft client job protocol. Owner creation is a separate strict endpoint, `POST /api/v1/workers/{workerID}/minecraft-installs`, whose request contains only `instanceId` and `expectedUpdatedAt`; HomeOS reads the profile and creates the typed snapshot. The owner must have current `minecraft` Admin permission, and the chosen active Linux worker must belong to that owner and declare `minecraft.client`.

The desktop creates the deterministic private profile root and canonical directories through the Linux x86-64 safe-filesystem adapter. It installs only the selected version/loader through the existing pinned XMCL/Mojang/Fabric/Quilt/Forge/NeoForge adapters and their existing allowlists, byte/file bounds, integrity checks, isolated staging, and publication. No arbitrary URLs, paths, commands, Java arguments, or credentials enter the job. Forge and NeoForge may use only a validated managed runtime or a fixed trusted system Java resolver; they fail with `runtime_unavailable` if none exists. The desktop writes the exact HomeOS profile snapshot only after successful file installation. Existing profile data is never overwritten by an install request: a matching completed install is idempotent, while unrelated or conflicting local content fails closed.

Extend the job table through schema migration 18 to permit only the two fixed job types and add `lease_started_at`. A worker may extend its one-use lease with a signed renewal request while it owns a live lease. Each renewal advances the expiry by at most the existing two-minute lease interval and cannot extend beyond four hours from initial claim, allowing the existing 8 GiB bounded artifact plan to complete on a slow connection while still expiring abandoned work. Renewal consumes a fresh proof nonce and updates worker activity; it does not expose the lease token or write a high-volume audit event. The desktop renews every 30 seconds and aborts installation if renewal fails.

Extend the strict result union with `installed`, `started`, `failed`, and `needs-reconciliation`. The install success result contains only job status, instance ID, selected game version/loader, and completion time. Interrupted `installing` journal entries become `needs-reconciliation` with `outcome_uncertain`; the agent never repeats an uncertain install under the same job ID. Failure results use a closed enum and never include raw exception text. The journal binds job ID, worker ID, operation type, input digest, and instance ID.

## Alternatives considered

1. **A second install table and separate claim protocol:** avoids a table migration, but duplicates leases, owner status, replay protection, cancellation, and worker proof code.
2. **A generic command or download job:** reuses fewer files but expands worker authority and would permit caller-controlled operations or paths.
3. **A fixed typed operation in the current job protocol (chosen):** adds a reviewed schema migration and one bounded lease-renewal route while retaining the owner/worker boundary, journal, and single typed queue.

## Security and data rules

- Profile IDs and metadata are validated server-side and again on the desktop; paths derive only from the validated profile ID and the fixed XDG root.
- The installer accepts no caller-provided URL, filesystem path, executable, environment variable, command, or arbitrary argument.
- The installer uses existing artifact count/size ceilings and cryptographic checks; loaders use their existing official catalog validation and processor sandbox.
- Any existing local profile with a different identity or unrecognized files causes a conflict; install does not delete worlds, mods, or configuration.
- Network loss or lease revocation aborts downloads. Staged artifacts remain unpublished unless engine validation succeeds.
- Offline operation means an already accepted job can execute from local caches only when the engine has all required artifacts; new uncached artifacts require network access.
- The desktop agent remains a Linux x86-64 user-session process with keyring access; HomeOS and its system worker never run Java or installer workflows.

## Acceptance evidence

Store/API tests cover v17-to-v18 migration, both exact job schemas, owner/capability authorization, idempotency, replay-resistant lease renewal, expiry/deadline behavior, cancellation, and strict result states. Client tests use injected filesystem, transport, installer, clock, and lease renewal to prove each fixed loader dispatches only the profile snapshot, path traversal/conflicting local state is rejected, interruption does not trigger a duplicate install, and no secret or raw upstream error leaves the desktop. OpenAPI describes both operations and the lease renewal route. Windows typecheck is supplemental only; native Linux x86-64 installer and systemd qualification remain release gates.

## Deliberate limits

This slice installs one HomeOS profile revision. It does not install modpacks, import third-party instances, manage accounts, provision Java, apply profile metadata edits to an existing install, stop/status a running game, back up/restore client worlds, or qualify gameplay on the target laptop. Those requirements remain in `CHECKLIST.md`.
