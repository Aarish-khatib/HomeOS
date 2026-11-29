# HomeOS Minecraft desktop agent

The Minecraft agent runs in the paired desktop user's Linux session. It accepts only the fixed `minecraft.client.install-profile`, `minecraft.client.provision-java`, `minecraft.client.launch-existing`, `minecraft.client.status-session`, `minecraft.client.stop-session`, `minecraft.client.import-modrinth-pack`, `minecraft.client.backup-profile`, and `minecraft.client.restore-profile` operations. It installs the server-sourced profile snapshot into a private staged profile root, provisions managed Java only for an exact local profile snapshot, launches the installed profile, reports status or stops a process started by a specific successful launch job, imports a confirmed Modrinth dependency closure into a new profile, and runs local client-profile backup/restore operations. The HomeOS server and system worker service never run Minecraft installers or launch Minecraft.

## Requirements

- Linux x86-64 and Node.js 20 or later.
- The client-engine package dependencies installed, its native safe-filesystem addon built for Linux x86-64, and a built `dist/` directory.
- A logged-in user session with an unlocked Secret Service keyring. Refresh tokens stay in that OS keyring.
- The owner can queue installation for a current HomeOS profile revision. The desktop installs only the fixed game version and loader from the server snapshot under `${XDG_DATA_HOME:-$HOME/.local/share}/homeos/minecraft/instances/{instanceId}`. A private operation journal prevents repeating interrupted installs; a conflicting local profile is preserved and rejected. Large installs renew their signed worker lease every 30 seconds, for at most four hours from claim.
- The owner can separately queue managed Java provisioning for a current HomeOS profile revision. Before touching the runtime directory, the desktop safely reads `profile.json` and requires the complete local profile to match the signed snapshot. It derives the Mojang component and exact `runtime/java-{majorVersion}` target from that snapshot, reports only bounded phase and byte progress, reuses a verified runtime, and preserves a non-empty invalid target. Provisioning jobs renew their signed lease while active and can safely re-enter after a lost completion because the installer verifies an existing runtime or atomically publishes a complete staged runtime.
- The owner may request cancellation while an install, managed-Java, or Modrinth import job is leased. The worker sees the durable request on its next signed renewal (normally within 30 seconds), aborts the engine and waits for staged-file cleanup before acknowledging `cancelled`. HomeOS keeps the job leased until that acknowledgement. If the desktop is offline or the lease expires before acknowledgement, HomeOS reports `needs-reconciliation` / `outcome_uncertain`; a request by itself does not mean local work has stopped. A completed result may win a race if it finishes before the worker observes the request. Leased launch, status, stop, backup and restore jobs cannot be cooperatively cancelled.
- A compatible local Java runtime. Managed runtimes use the profile-relative runtime; system Java is selected only from fixed trusted system locations.

This source-based setup leaves the desktop package linked to its checkout. It is not a Debian-installed agent, and this user service is not installed or enabled by the HomeOS server package.

## Build and link the client engine

From the HomeOS checkout, install the client-engine dependencies and build its production JavaScript:

```sh
cd homeos/minecraft/client-engine
pnpm install
pnpm run build
```

Link the package root at the path used by the user service. Replace the source path with the absolute location of this checkout:

```sh
mkdir -p "$HOME/.local/share/homeos/minecraft-client"
ln -s "/absolute/path/to/homeos/minecraft/client-engine" "$HOME/.local/share/homeos/minecraft-client/current"
```

The service reads the package and dependencies from that linked checkout. Keep it available while the service runs.

## Pair the desktop

First create a worker pairing from the authenticated HomeOS owner account. Use a unique 32-character lowercase hexadecimal worker ID and copy the one-time code. The code expires after ten minutes and is single-use.

Run the pairing command from the linked package (replace the worker ID, label, coordinator, and optional public Microsoft application ID):

```sh
node "$HOME/.local/share/homeos/minecraft-client/current/dist/desktop-agent-cli.js" pair \
  --coordinator https://homeos.example.net \
  --worker-id 0123456789abcdef0123456789abcdef \
  --label "Living room PC" \
  --microsoft-client-id 00000000-0000-0000-0000-000000000000
```

The Microsoft client ID is public application configuration, not a secret. Omit it if you only need offline launches; online credential refresh requires the registered ID. The agent asks for the pairing code through a hidden terminal prompt. It sends the code only in the signed redemption request and never saves or prints it. Pairing advertises only `minecraft.client`.

The agent stores `worker.key` and `worker.json` in `${XDG_STATE_HOME:-$HOME/.local/state}/homeos/minecraft-client`, with owner-only directory and file permissions. Pairing refuses to overwrite an existing enrollment. If the request may have reached HomeOS but the response was lost, run `status` and check the HomeOS worker inventory before replacing files or issuing another pairing.

`status` reports only local pairing state; it does not contact HomeOS or confirm that the worker is active:

```sh
node "$HOME/.local/share/homeos/minecraft-client/current/dist/desktop-agent-cli.js" status
```

## Run in the user session

Run interactively while the user's Secret Service session is unlocked:

```sh
node "$HOME/.local/share/homeos/minecraft-client/current/dist/desktop-agent-cli.js" run
```

To install the optional user unit, copy it into the logged-in user's systemd configuration:

```sh
mkdir -p "$HOME/.config/systemd/user"
cp /absolute/path/to/homeos/deploy/systemd/user/homeos-minecraft-client.service "$HOME/.config/systemd/user/"
systemctl --user daemon-reload
systemctl --user start homeos-minecraft-client.service
```

The unit is not enabled automatically. To start it automatically after the user session starts, enable it explicitly with `systemctl --user enable homeos-minecraft-client.service`. Stop it with `systemctl --user stop homeos-minecraft-client.service`; `KillMode=control-group` stops the agent and Java processes it started. The service uses `ProtectHome=read-only` and explicit writable exceptions for the agent state and HomeOS Minecraft profile roots. Other home directories remain read-only to the service. The supplied unit assumes the default `$HOME/.local/state` and `$HOME/.local/share` XDG roots; if your desktop uses custom XDG roots, adjust its two `Environment=` lines, `ConditionPathExists=`, and matching `ReadWritePaths=` before starting it.

The process makes outbound HTTPS requests only; plain HTTP is accepted only for literal loopback development. It does not follow redirects or use proxy environment settings. It stores a private, fsynced, operation-bound job journal so a delivered job cannot repeat an install or launch after an uncertain interruption. An install publishes its staged profile root only after the selected installer completes; an ambiguous post-publication result reports `outcome_uncertain` for reconciliation.

For each successful launch job, the agent also persists a separate mode-0600 process record beneath an owner-only mode-0700 state directory before reporting the launch as started. The record binds the launch job to the worker, profile revision, Linux boot ID, process ID/start ticks, and canonical Java executable. Status and stop jobs can target only that launch record; returned results never include process IDs, executable paths, command lines, or Java output. Stop verifies identity around `pidfd_open`, sends SIGTERM, then uses the same pidfd for a bounded SIGKILL escalation if needed. Linux pidfds and `/proc` identity checks prevent a reused PID from redirecting the signal. The registry holds at most 10,000 session records; under capacity pressure it removes only valid stopped records older than 32 days. If no safe record can be pruned, the new launch is stopped and reported as uncertain. If the platform lacks pidfd support or a record is malformed or mismatched, the operation fails closed or reports `unknown` without signalling another process.

Pausing or revoking the worker blocks new successful claims. A Minecraft game that is already running remains a local user process until it is stopped; stopping the user service terminates its process group.

## Local account commands

Run `sign-in` to add a Microsoft/Minecraft Java account on the paired desktop, or `sign-out --account-id <id>` to remove one credential from its OS keyring:

```sh
node "$HOME/.local/share/homeos/minecraft-client/current/dist/desktop-agent-cli.js" sign-in
node "$HOME/.local/share/homeos/minecraft-client/current/dist/desktop-agent-cli.js" sign-out --account-id 2533274799999999
node "$HOME/.local/share/homeos/minecraft-client/current/dist/desktop-agent-cli.js" accounts
```

If the Microsoft public client ID was not supplied during pairing, add `--microsoft-client-id <id>` to `sign-in`; the ID is then saved in the private local worker config for future token refresh. Register the application as a native/public client with redirect `http://localhost:53682/oauth/callback`. Microsoft accepts HTTP loopback redirects and ignores the port for localhost matching; the path must match. The agent binds the loopback listener before printing the authorization URL. Open that URL in a browser. The command stores only the refresh credential in the user's OS keyring and reports only the verified username and account ID. It never prints an authorization code, access/refresh token, or callback URL. If port 53682 is occupied, stop the conflicting local process and retry.

`accounts` prints a JSON array containing only verified account IDs, usernames, and profile UUIDs. Each display record lives in its own mode-0600 file under the owner-only `${XDG_STATE_HOME:-$HOME/.local/state}/homeos/minecraft-client/accounts/` directory. A short-lived metadata lock serializes account-file updates and the 128-account capacity check. Sign-in writes verified display metadata before saving the refresh credential to the OS keyring; if keyring saving fails, the next `accounts` command removes the orphan metadata. Listing also removes metadata for credentials deleted from the keyring. Refresh tokens are never written to these files. Older `accounts.json` inventories are migrated when their credentials can still be read from the OS keyring.

Account sign-in, sign-out and listing remain local desktop commands. Microsoft refresh tokens stay in the user's OS keyring; they are never sent to HomeOS. HomeOS API job requests identify the selected account only for launch jobs and pass the resulting fixed job to the paired desktop worker.

For profiles that declare managed Java, install or verify the required Mojang runtime locally:

```sh
node "$HOME/.local/share/homeos/minecraft-client/current/dist/desktop-agent-cli.js" provision-java \
  --instance-id 0123456789abcdef0123456789abcdef
```

The command accepts only the HomeOS instance ID, reads the private profile through the native safe-filesystem adapter, and writes only to its fixed `runtime/java-<major>` path. It reuses a valid runtime and preserves a non-empty invalid target for manual review. It currently requires Linux x86-64 and the installed game-version metadata; it makes no HomeOS server request.

## Limits

The fixed HomeOS job API covers profile installation, managed-Java provisioning, launch, session status/stop, Modrinth import, and client-profile backup/restore. Local account sign-in/sign-out, offline identity recovery, and backup-key recovery remain desktop commands; profile bytes, paths and encryption keys remain on the desktop. New client backups are encrypted at rest; existing schema-1 plaintext backups remain supported for restore. See `homeos/minecraft/client-engine/CLIENT-BACKUPS.md` for passphrase-protected recovery bundles and the legacy-data warning. Windows and macOS storage is not supported or qualified; the current launcher test target is Linux x86-64. Forge and NeoForge require a validated compatible local Java runtime. Pairing is separate from Microsoft sign-in. Offline mode requires a profile identity previously verified online and cached in the desktop OS keyring. The later UI/UX still needs to call the documented HomeOS APIs and show job progress, terminal errors, and reconciliation states.

The Linux native adapter, safe filesystem publication, real downloads, process status/stop and pidfd signaling have passed the Linux client suite in Ubuntu 22.04 WSL; this is not target-hardware qualification. Real Microsoft sign-in, graphical Java/game launch, Secret Service integration, the systemd user sandbox, gameplay, and 8 GB coexistence still need qualification on the target Linux x86-64 desktop. Do not treat WSL qualification as evidence of native target operation. Keep remaining launcher requirements open in HomeOS's project checklist.
