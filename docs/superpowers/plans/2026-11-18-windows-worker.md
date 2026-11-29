# Windows per-user worker Implementation Plan

> **For agentic workers:** Execute this plan task by task. Each task ends with focused verification; keep Linux behavior intact and do not claim Windows support until native Windows tests and the release artifact pass.

**Goal:** Add an opt-in Windows amd64 HomeOS worker that safely pairs as the signed-in user, runs the same four bounded jobs over the existing signed HTTPS protocol, and applies local resource admission before new claims.

**Architecture:** Extract worker protocol and job dispatch into shared Go code, with build-tagged OS adapters for local state, console input, and resource sampling. Windows private keys are stored only as CurrentUser DPAPI blobs in an owner-SID-only ACL directory; Windows job eligibility is enabled in the coordinator only after the adapter passes its native test suite.

**Tech Stack:** Go 1.27, `golang.org/x/sys/windows`, Windows DPAPI, Windows DACL/reparse-point APIs, existing Ed25519 HomeOS worker protocol, PowerShell for native Windows qualification, and reproducible `.exe`/ZIP/SHA-256 packaging.

## Global Constraints

- No Windows service, installer UI, new worker job, arbitrary command execution, inbound listener, resource telemetry, or profile switching to another Windows identity.
- Pair and run under the same signed-in account; a missing, corrupt, mismatched, or undecryptable identity fails closed and never silently rotates the worker key.
- Only `linux` and qualified `windows` workers can claim the four current fixed jobs; macOS and Android remain ineligible.
- Windows CPU admission denies claims at 70% busy or higher; available physical memory below 512 MiB denies claims; a discharging battery below 30% denies claims.
- CPU sampling adds no more than one second before each claim. Resource readings remain local and thermal checks are explicitly unavailable in the first Windows release.
- Linux state ownership/modes, load-average and thermal policy, Linux package behavior, and the existing signed wire format remain unchanged.
- All platform-boundary tests must run on the operating system they claim to qualify. Cross-compilation is not native Windows qualification.

---

## File map

- `homeos/internal/workeragent/client_linux.go` → `client.go`: shared pairing, HTTP policy, heartbeat loop, polling cadence, request signing, and protocol validation. Replace the hard-coded Linux platform label with `platformName()`.
- `homeos/internal/workeragent/jobs_linux.go` → `jobs.go`: shared fixed-job claim decoding, coordinator request signing, and deterministic result dispatch.
- `homeos/internal/workeragent/admission_linux.go`: retain Linux `/proc` and `/sys` collectors; move policy snapshots, thresholds, and the pure admission evaluator into new `admission.go`.
- `homeos/internal/workeragent/admission_windows.go`: add Windows CPU, memory and battery readers with injectable system calls and no network/log output.
- `homeos/internal/workeragent/state_linux.go`: retain the existing Linux storage implementation; remove its dependence on a shared constant for `DefaultStateDir`.
- `homeos/internal/workeragent/state_windows.go`: add per-user LocalAppData path, protected DACL validation, reparse-point refusal, CurrentUser DPAPI key wrapping, strict bounded config handling, exclusive publication, and fail-closed load/retry behavior.
- `homeos/internal/workeragent/terminal_linux.go` and `terminal_windows.go`: implement `disablePairingEcho(inputHandle uintptr) (restore func(), err error)`; restore the prior console mode on all exits and keep piped stdin supported.
- `homeos/internal/workeragent/platform_linux.go` and `platform_windows.go`: define `platformName() string` and `DefaultStateDir() (string, error)`. Linux returns `linux` and `/var/lib/homeos-worker`; Windows returns `windows` and `%LOCALAPPDATA%\HomeOS\worker`, failing if LocalAppData is missing or not absolute.
- `homeos/cmd/homeos-worker/main_test.go`: cover shared CLI flags and command dispatch without requiring a live coordinator.
- `homeos/internal/workeragent/client_linux_test.go`, `state_linux_test.go`, and `admission_linux_test.go`: keep the existing Linux state/protocol/collector tests tagged; move `jobs_linux_test.go` to shared `jobs_test.go` because its fixed protocol/job tests are OS-neutral.
- `homeos/internal/workeragent/state_windows_test.go`, `admission_windows_test.go`, and `client_windows_test.go`: test Windows ACL/DPAPI/resource/protocol behavior on Windows.
- `homeos/cmd/homeos-worker/main.go`: make the CLI entry point build on Linux and Windows; preserve commands and default paths, and use the platform shutdown signal helper.
- `homeos/internal/store/worker_jobs.go` and `homeos/internal/store/worker_jobs_test.go`: allow fixed job capability matching for Linux and Windows only, with explicit macOS/Android rejection tests.
- `homeos/deploy/build-worker-windows.ps1`: create the reproducible Windows amd64 binary archive and SHA-256 sidecar; do not install a service.
- `homeos/docs/WORKER-AGENT.md`, `WORKERS.md`, `OPERATIONS.md`, `api/openapi.yaml`, `CHECKLIST.md`, `PLAN.md`, and `homeos/dist/RELEASE-CURRENT.md`: describe exact platform support, limitations, commands and qualification evidence.

## Task 1: Extract the shared worker protocol without changing Linux behavior

**Files:** Move `homeos/internal/workeragent/client_linux.go` to `client.go`; move `jobs_linux.go` to `jobs.go`; modify `client_linux_test.go` and move `jobs_linux_test.go` to `jobs_test.go`; create `platform_linux.go`.

**Interfaces:** Preserve exported `Pair`, `Heartbeat`, `Run`, and `NewHTTPClient` plus existing request/job wire contracts. `platformName() string` returns the build-tagged OS label. `DefaultStateDir() (string, error)` returns a platform-native absolute state path. Change `PairOptions.InputFD int` to `InputHandle uintptr` so the exact stdin handle can be passed to either OS console API.

- [x] Remove Linux build tags from shared protocol/job code; retain Linux-only tests that depend on Linux coordinator/storage packages.
- [x] Replace the pairing request's literal platform with `platformName()`; the Linux pairing test still asserts `linux` and the original four labels.
- [x] Move terminal echo control behind OS-specific helpers and pass the stdin handle through `InputHandle`.
- [x] Run focused Linux worker-agent and CLI tests after extraction; they pass.

## Task 2: Share admission policy while preserving Linux thresholds

**Files:** Create `homeos/internal/workeragent/admission.go`; modify `admission_linux.go` and `admission_linux_test.go`; create `admission_test.go` for shared policy fixtures.

**Interfaces:** `workerResourceSnapshot` contains normalized `cpuPressureFraction` in `[0,1]`, available memory in KiB, optional battery percent plus discharging state, and optional maximum temperature in Celsius. Each OS collector returns `false` before evaluation if required readings fail or a present optional sensor is unreadable. `workerMayAcceptJob(snapshot)` applies the 0.70 CPU, 512 MiB memory, 30% discharging battery and 80°C thermal limits. The Linux collector converts one-minute load divided by logical CPU count to normalized CPU pressure and keeps existing thermal/battery fail-closed behavior.

- [x] Move the pure snapshot and evaluator to `admission.go`; Linux retains `/proc` and `/sys` readers and maps load per logical CPU to the shared fraction.
- [x] Retain the exact Linux 2.79/4 admitted and 2.8/4 denied boundary; add shared CPU, memory, battery and thermal boundary tests.
- [x] Focused Linux worker-agent tests pass; native Windows worker-agent tests pass.

## Task 3: Implement protected Windows per-user state

**Files:** Create `homeos/internal/workeragent/state_windows.go`, `platform_windows.go`, and `state_windows_test.go`; modify `state_linux.go` only to remove the shared default-path constant. Use the existing `golang.org/x/sys` dependency; add no Go dependency.

**Interfaces:** Windows equivalents of `validateStateDir`, `writePrivateKey`, `writeConfig`, `existingPrivateKey`, `existingConfigMatches`, and `loadState` keep the current package-level signatures. `worker.key` contains a DPAPI CurrentUser blob, never raw Ed25519 bytes. `worker.json` remains bounded public config. `DefaultStateDir()` derives `%LOCALAPPDATA%\HomeOS\worker` and errors if the environment value is unavailable or relative.

- [x] Add current-user SID and protected current-user-only DACL validation on every state-directory/file read.
- [x] Open state through handles with reparse-point rejection and regular-type/owner checks; publish files with create-new semantics.
- [x] Protect the exact Ed25519 private key with DPAPI CurrentUser, UI disabled and fixed entropy; wipe mutable key buffers when the agent exits or pairing completes.
- [x] Reject unknown/oversized config and refuse coordinator/worker identity changes.
- [x] Native tests pass for DPAPI round-trip/corruption, exact DACL, no-overwrite, mismatch, retry, and ciphertext-at-rest. Symlink creation was skipped because this Windows account lacks the required privilege; the opened handle path still rejects reparse points.
- [x] Windows amd64 package/test cross-compilation and native Windows worker-agent tests pass.

## Task 4: Add Windows owner-first local resource admission

**Files:** Create `homeos/internal/workeragent/admission_windows.go` and `admission_windows_test.go`; add a narrow injectable API interface for `GetSystemTimes`, `GlobalMemoryStatusEx`, and `GetSystemPowerStatus`.

**Interfaces:** `localWorkerMayAcceptJob()` returns false when CPU/memory APIs fail, counters are invalid, CPU busy fraction is at least 0.70, available physical memory is below 512 MiB, or a reported discharging battery is below 30%/unknown. The CPU sampling interval is at most one second. No reading is returned from the package or logged.

- [x] Implement two-sample CPU pressure using `GetSystemTimes`, reject failures/anomalies, and cap sample wait at 250 ms.
- [x] Read `MEMORYSTATUSEX.ullAvailPhys` and `SYSTEM_POWER_STATUS`; fail closed on unreadable required data or unknown battery state and admit definite no-battery systems.
- [x] Keep Windows thermal readings out of the product and document that limitation.
- [x] Native injected-reader tests cover CPU bounds/failure/overflow, memory failure/conversion, and absent/charging/discharging/unknown battery. Shared admission tests cover limits. Windows resource smoke test passes.
- [x] Native Windows tests and Windows worker cross-build pass.

## Task 5: Enable the Windows command and safe pairing input

**Files:** Modify `homeos/cmd/homeos-worker/main.go`; create `homeos/cmd/homeos-worker/main_test.go` and `homeos/internal/workeragent/terminal_windows.go`; modify the Linux terminal/platform helper.

**Interfaces:** `homeos-worker pair|run` retains existing flags. `pair` reads only stdin and hides echo for a real console; `run` exits on Ctrl+C. The same account must invoke pairing and running so DPAPI CurrentUser can open the key.

- [x] Build the CLI on Linux and Windows with platform-specific signal helpers (Linux interrupt/SIGTERM; Windows interrupt).
- [x] Add Windows console echo disable/restore; redirected stdin remains a normal bounded read.
- [x] Restore terminal echo with a defer on every read path.
- [x] Windows tests verify redirected stdin takes the no-console path; terminal restoration is deferred on all read outcomes. Real-console echo visibility remains a manual target-device check.
- [x] Build `homeos-worker.exe` for Windows amd64 and pass Linux worker CLI tests.

## Task 6: Allow only qualified Windows workers to claim fixed jobs

**Files:** Modify `homeos/internal/store/worker_jobs.go` and `worker_jobs_test.go`; update the related API worker integration test if required.

**Interfaces:** `workerHasCapability` accepts `linux` and `windows` only. The job-type-to-label mapping remains unchanged. Declared capability labels remain compatibility data and never grant authorization.

- [x] Allow only Linux and Windows in fixed text-job capability matching; table tests cover each of the four labels, wrong labels and unsupported platforms.
- [x] Owner, worker state, lease, attempt and audit checks are unchanged; Linux worker store/API tests pass.
- [x] Linux store/API tests are included in the full suite. The store uses Linux-only filesystem APIs, so native Windows store tests cannot compile; Windows worker-agent and job-engine tests run natively.

## Task 7: Qualify and package the Windows worker

**Files:** Create `homeos/deploy/build-worker-windows.ps1`; create Windows worker release output under `homeos/dist/`; update `homeos/dist/RELEASE-CURRENT.md`.

- [x] Stage Go 1.27.4 under `%TEMP%` and verify the Windows archive SHA-256 against the official Go release manifest; no system install.
- [x] Build the Windows amd64 CLI with trimpath and VCS metadata disabled.
- [x] Native Windows Go 1.27.4 tests pass for `internal/workeragent`, `internal/workerjob`, and `cmd/homeos-worker`. `internal/store` is Linux-only and is tested on Linux.
- [x] Full Linux `go test -p 1 -timeout=300s ./... -count=1` and `go vet -p 1 ./...` pass in Ubuntu 24.04 WSL; focused worker/store/API/auth tests and vet also pass after final edits.
- [x] Generate the Windows ZIP and SHA-256 sidecar; verify its exact two entries and checksum.
- [x] The package contains only `homeos-worker.exe` and `README.txt`; it has no service installer, autostart changes, telemetry, or private key.

## Task 8: Document support boundaries and update the master state

**Files:** Modify `homeos/docs/WORKER-AGENT.md`, `WORKERS.md`, `OPERATIONS.md`, `homeos/api/openapi.yaml`, root `CHECKLIST.md`, and `PLAN.md`.

- [x] Document Windows pair/run commands, `%LOCALAPPDATA%` state, DPAPI identity constraint, Ctrl+C shutdown, and no-service installation.
- [x] Document local CPU/memory/battery limits and missing Windows thermal/foreground-app controls.
- [x] Update API platform descriptions for Linux/Windows fixed text jobs and retain Linux-only Minecraft worker operations.
- [x] Mark Windows fixed-text worker implementation complete; macOS/Android, physical worker, Windows thermal, foreground-app and target-device gates remain open.
- [x] Record exact test/build/release evidence and current limitations in `PLAN.md`, `CHECKLIST.md`, and `homeos/dist/RELEASE-CURRENT.md` without claiming all-platform scheduling.

## Plan self-review

- Spec coverage: shared protocol and Linux parity are Tasks 1–2; DPAPI/DACL and platform state are Task 3; CPU/memory/battery and privacy are Task 4; command lifecycle and code input are Task 5; coordinator job eligibility is Task 6; native tests and release artifact are Task 7; operator/API/master status is Task 8.
- Security boundaries: only the current user SID gets state access, DPAPI uses CurrentUser, wrong identity/config fails closed, capability labels do not grant permissions, Windows resources remain local, and there is no elevated service.
- Platform truth: Linux filesystem tests remain on Linux; Windows tests execute on Windows; cross-compilation is additional evidence only. macOS, Android, Windows thermal protection and foreground-app detection stay open.
- Repository integration: this workspace has no `.git` metadata, so no commit steps are possible; source changes and review evidence remain directly inspectable in the shared workspace.
