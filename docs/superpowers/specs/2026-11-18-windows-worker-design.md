# Windows per-user worker design

## Status

Approved by the user on 2026-11-18: implement the first Windows worker as a foreground process owned by the signed-in user. Implementation planning may proceed; no Windows service is included in this slice.

## Goal

Add an opt-in Windows amd64 worker that can pair with HomeOS, send signed heartbeats, and claim and run the same four bounded in-process jobs as the Linux worker. Keep workload inputs local to the chosen worker and enforce local owner-first admission before every new claim. Do not add a Windows service, installer UI, new job type, arbitrary command execution, or resource telemetry.

## Current context

The current worker protocol and job computations are implemented, but the command and all `internal/workeragent` source/tests are Linux-build-tagged. Linux state storage relies on Unix ownership, file modes, `O_NOFOLLOW`, and directory fsync. Linux admission reads `/proc` and `/sys`. The coordinator accepts `windows` as an inventory platform, but the store currently rejects non-Linux workers for every fixed job even if their capability labels match; this must be changed narrowly for Windows after the Windows implementation passes qualification. Capability labels remain untrusted compatibility checks, not permissions. The Linux package builder only creates Debian packages and a systemd unit.

## Proposed architecture

Extract the transport, signed request/response protocol, heartbeat/poll loop, bounded job dispatch, and result handling into shared Go files. Keep the job computation package unchanged. Keep OS-specific state, worker platform identity, resource sampling, default state location, and signal handling behind platform-specific files. Preserve current Linux behavior and add Windows implementations; do not duplicate the entire HTTP protocol in a Windows-only client.

The Windows command supports `pair` and `run` in a console session. Both run under the same signed-in Windows account. Pairing continues to read a one-use code from standard input. Ctrl+C exits cleanly. The worker sends only the existing signed HTTPS traffic; it uses no inbound listener, proxy, redirect, shell, subprocess, filesystem job, or arbitrary command path.

The Windows worker advertises platform `windows` and only the existing compatibility labels: `cpu.word-count`, `data.csv-summary`, `data.json-summary`, and `data.log-summary`. It runs one job at a time, preserves the existing two-minute one-use leases and attempt limits, and uses the coordinator's existing exact-result recomputation. Coordinator capability gating will accept these fixed jobs from qualified `linux` and `windows` workers only; macOS and Android remain ineligible until their agents and platform-specific qualification exist.

## Windows state and key protection

- Default state is beneath the current user's local application-data directory, in a dedicated `HomeOS\worker` directory. An explicit state-directory override remains available for tests and advanced use.
- Create the state directory and files with a protected Windows DACL granting access to the current user SID; do not inherit broader user/group access. Reject reparse points for the state directory and its key/config entries. Open and validate handles before reading or replacing state, and publish new files without overwriting existing entries.
- Store the Ed25519 private key only as a DPAPI `CurrentUser` protected blob, with UI prompts disabled and an application-specific entropy value. Never write the plaintext key to disk. The public config contains only coordinator and worker IDs and remains bounded and strictly validated.
- Pairing retry must reuse the same key and config for the same coordinator and worker ID. A mismatched state, corrupt blob, wrong-user decryption failure, or unsafe ACL/reparse state fails closed; it must not silently create a replacement identity.
- The worker is explicitly per-user. Do not run it as `LocalSystem` or another service identity, because DPAPI `CurrentUser` is bound to the user context and a different service identity cannot be assumed to decrypt the owner's key. Service installation and unattended operation are deferred.

## Local resource admission

Before each claim, gather resource readings locally and send none of them to HomeOS. Require a successful CPU and available-memory read; defer the claim when the CPU is at or above 70% busy or available physical memory is below 512 MiB. Use Windows system CPU-time counters over a bounded sample interval and `GlobalMemoryStatusEx` for available physical memory.

Use `GetSystemPowerStatus` when the OS reports a battery. If the device is discharging below 30%, defer work. Missing battery is normal for desktops; unknown or malformed status for a reported battery defers work. A failed required CPU or memory read also defers work. The first Windows release does not claim thermal protection because a dependable, generally available user-mode processor-temperature source is not provided by these selected APIs; this limitation must be explicit in the operator guide. Foreground-application awareness, user-adjustable budgets, and interruption of an already claimed job remain future work.

CPU sampling must be bounded and local, with no more than a one-second delay before an admission decision. On sampling failure or invalid counters, do not claim. The policy evaluator should be shared/testable with injected snapshots where units and thresholds have consistent meaning; Windows-specific collection remains separate. Linux's current load-average threshold and thermal checks must remain unchanged.

## Errors, recovery, and privacy

Pairing failures explain only that the code, coordinator, or local state was rejected; never include key material or pairing codes in logs. A transient network failure follows current retry behavior. A failed admission check skips the claim and waits for the normal poll interval. A worker that already holds a lease completes its bounded operation or reports failure according to the existing protocol; resource changes do not interrupt it. Local CPU, memory, battery, and state-path details never enter heartbeats, job results, or remote logs.

## Verification and release acceptance

1. Shared protocol and job tests continue to pass on Linux; Linux amd64/arm64 build, package behavior, key modes, and admission thresholds remain unchanged.
2. Windows amd64 builds the worker executable and runs Windows-specific tests on an actual Windows runtime. Cross-compilation alone is insufficient. Cover DACL exactness, reparse-point rejection, DPAPI round-trip, wrong-user/corrupt-blob failure, no-overwrite state publication, stable pairing retry identity, and protected-key-at-rest checks.
3. Windows tests cover CPU threshold boundaries and invalid samples, available-memory threshold, absent/low/unknown battery status, bounded CPU sampling, no claim while admission is denied, Ctrl+C shutdown, signed pairing/heartbeat/claim/result behavior, and no proxy/redirect behavior.
4. End-to-end protocol/store tests use the existing fake HomeOS service and prove `platform=windows`, all four compatibility labels, successful coordinator recomputation without sending resource readings, and the coordinator's fixed-job eligibility for qualified Linux/Windows workers while rejecting macOS/Android workers.
5. Produce a reproducible Windows amd64 binary/archive and SHA-256 sidecar with setup and removal instructions. Do not install or start a Windows service. Keep the packaged Linux worker opt-in and disabled by default.
6. Update `WORKER-AGENT.md`, `WORKERS.md`, `OPERATIONS.md`, OpenAPI worker platform descriptions, the master checklist, and release record to state exact Windows support and remaining limits.

## Out of scope for this slice

Windows service installation, macOS and Android workers, foreground-app detection, thermal telemetry, user-configurable resource budgets, arbitrary or file-transfer jobs, pool scheduling, GPU scheduling, and changes to the four existing job contracts.

## Source references

- Microsoft `CryptProtectData`: https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata
- Microsoft LocalSystem account: https://learn.microsoft.com/en-us/windows/win32/services/localsystem-account
- Microsoft `GetSystemTimes`: https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getsystemtimes
- Microsoft `GlobalMemoryStatusEx`: https://learn.microsoft.com/en-us/windows/win32/api/sysinfoapi/nf-sysinfoapi-globalmemorystatusex
- Microsoft battery information: https://learn.microsoft.com/en-us/windows/win32/power/battery-information
- Current project contract: `homeos/docs/WORKER-AGENT.md`, `homeos/docs/WORKERS.md`, `homeos/internal/workeragent/`, and `homeos/internal/workerjob/`.
