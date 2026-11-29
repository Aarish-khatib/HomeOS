# Minecraft Desktop Launch Job Design

**Status:** approved working direction under the user's standing authorization to complete non-UI HomeOS work. The UI and UX remain outside this design.

## Goal

Let an authorized HomeOS owner launch an already-installed Minecraft profile on a paired desktop in that desktop user's session. HomeOS owns authorization, durable job state, audit, and retry rules. The desktop owns profile files, Java processes, and account credentials.

## Current boundary

HomeOS's Go Minecraft API currently stores portable instance metadata and has no client process runner. The TypeScript client engine installs and launches Minecraft locally, uses the operating-system keyring, and has a Linux x86-64 descriptor-safe filesystem adapter. The generic `homeos-worker` is a headless Linux system service that accepts only text word-count jobs; it cannot use the desktop keyring or launch a graphical game session. The client engine must therefore run as a separate process in the signed-in user's desktop session.

## First vertical slice

Support one fixed operation, `minecraft.client.launch-existing`, on Linux x86-64. It launches an already-installed local profile. Profile installation, sign-in setup, stop/status, pack import, backup/restore, Windows/macOS/ARM support, and UI are separate follow-on slices; their requirements remain in `CHECKLIST.md` and are not dropped from the product goal.

The owner selects an enrolled desktop worker and submits the existing HomeOS instance ID, an opaque account ID already present in that desktop user's keyring, the `online` or `offline` session mode, and the instance metadata revision. The server resolves the portable profile record and constructs a strict job snapshot. The request contains no caller paths, executable names, process arguments, tokens, refresh credentials, or arbitrary command text.

HomeOS reuses the paired worker identity, heartbeat, replay protection, and revocation state, but adds a dedicated Minecraft-client job record and endpoints rather than widening the text-only worker job/result schema. The target worker must belong to the requesting owner, be active, run on Linux, and declare `minecraft.client`; the capability label is only a compatibility filter. Creating the job separately requires the caller's current `minecraft` Admin permission and is audited atomically with job creation.

Worker routes are limited to claiming and completing Minecraft-client jobs for that worker. Claims use the existing signed worker proof, bounded two-minute lease, maximum three attempts, one-use lease token, and strict JSON. A lease retry is expected to be at-least-once, so the desktop agent persists a private, fsynced journal keyed by job ID before launch. A repeated job ID with the same worker and exact input returns the recorded launch result; a conflicting replay fails. The agent never interprets the job as a shell command.

The job contains the server-approved snapshot fields required to check the selected version, loader, Java major/runtime source, memory bounds, instance ID, and expected metadata revision. The agent derives the game directory only from its fixed per-user profile root and the validated instance ID. It verifies the local directory is private and non-symlinked, verifies the requested profile/version files through the client engine, and obtains an online or cached offline session through `MinecraftAccountService`. Online refresh tokens remain in the OS keyring; offline sessions use only a profile cached after verified sign-in. The job result is one of `started`, `failed`, or `needs-reconciliation`, with a bounded error code for non-success. It excludes PID, absolute paths, usernames, access tokens, and process arguments.

The supported agent runs under a user-session systemd unit on a Linux x86-64 desktop with Secret Service available. The unit uses `KillMode=control-group`, so stopping or restarting it also terminates its Java children. It is a separate executable/package from `homeos-worker.service`; it has no root helper or Docker access. The HomeOS server never starts Java itself.

## Durable job behavior

- Job creation uses `Idempotency-Key`; repeating the same request returns the original job, while reusing the key for different worker/profile/account/mode data returns conflict.
- The job snapshot is bound to owner, worker, instance ID, and metadata revision. Changing or deleting the instance after queueing cannot silently change the requested launch.
- Claim validates active owner and worker state, ownership, capability, request signature, nonce freshness, and attempt count in one transaction.
- Completion validates the same worker, live lease, one-use token, request proof, job type, and exact result schema in one transaction. `started` becomes succeeded, `failed` becomes failed, and `needs-reconciliation` is held for operator review. Completion and audit commit together.
- Expired leases requeue only while attempts remain; after three attempts the job fails. Revocation prevents new claims/completions and cancels queued work; already-running Java remains under the user's process session and is not represented as remotely stopped.
- The agent rejects unknown JSON fields, invalid mode, unknown profile, stale metadata, missing cached account, unsafe local profile directories, unsupported platform, and duplicate launch conflicts. Failure responses use only `profile_not_installed`, `profile_metadata_changed`, `account_missing`, `offline_identity_unverified`, `unsupported_platform`, `runtime_unavailable`, `launch_failed`, `outcome_uncertain`, or `job_id_conflict`; raw exception text and secret material never leave the desktop.
- Browser disconnect does not cancel an accepted job. The owner polls the durable job resource.

## API shape

- `POST /api/v1/workers/{workerID}/minecraft-jobs`: owner `Admin`, signed enrolled-device proof, CSRF, and idempotency key; body `{instanceId, accountId, sessionMode, expectedUpdatedAt}`; returns `202` and the durable job or `200` on idempotent replay.
- `GET /api/v1/workers/{workerID}/minecraft-jobs/{jobID}`: `Read` on `minecraft`, returns bounded owner-visible state/result.
- `POST /api/v1/workers/{workerID}/minecraft-jobs/{jobID}/cancel`: owner `Admin`, signed enrolled-device proof and CSRF; only queued jobs can be cancelled.
- `POST /api/v1/worker/{workerID}/minecraft-jobs/claim`: signed worker proof; returns `204` or a typed leased job.
- `POST /api/v1/worker/{workerID}/minecraft-jobs/{jobID}/complete`: signed worker proof plus one-use lease token and strict typed result; returns `204`.
- Reconciliation result: `started` is `{status,instanceId,sessionMode,startedAt}`; `failed` and `needs-reconciliation` are `{status,instanceId,sessionMode,errorCode}`. `errorCode` is restricted to the nine values above.

Owner routes are bound to `minecraft` authorization. Worker claim/complete routes use the separate `/api/v1/worker/` prefix and Ed25519 worker proof, with fixed schemas and no owner cookies. All five routes preserve this separation.

## Security and privacy

- Worker possession is not user authorization. The owner API must authorize every create/read/cancel request and bind the worker to that same owner.
- Capability labels cannot grant access; server-side fixed operation and owner authorization do.
- The server cannot supply arbitrary paths, Java arguments, commands, environment variables, access tokens, or paths to the worker.
- The agent has no HomeOS host-helper access and no privileged service identity.
- Job input, output, audit, and logs omit refresh/access tokens, username, PID, absolute paths, and raw external errors.
- Linux x86-64 is the only supported execution target in this slice because that is the only production native safe-filesystem adapter. Other platforms return a typed unsupported-platform error and do not execute.

## Acceptance evidence

Store and API tests prove atomic idempotent job creation/audit, owner/permission enforcement, worker ownership/capability checks, request replay rejection, lease expiry/retry/final failure, worker pause/revoke behavior, strict payloads, result/audit atomicity, and no secret/path leakage. TypeScript tests use an injected local engine to prove only the selected private profile root and opaque account ID are used, online/offline session modes are passed correctly, duplicate job delivery does not launch twice, and no Java process starts for invalid or stale inputs. Linux x86-64 tests and typecheck pass. A WSL runtime smoke may validate the API/agent protocol but does not count as graphical gameplay or target-device qualification.

## Release gates retained

This slice does not qualify Microsoft registration, real sign-in, graphical gameplay, or target hardware. It does not complete the full launcher checklist: installation, account lifecycle, Java provisioning, stop/status, pack import, safe rollback, export/migration, local backup/restore, cross-platform agents, measured 8 GB coexistence, and end-to-end recovery remain required before the non-UI launcher work is ready for the user's UI/UX handoff.
