# Windows per-user worker implementation plan

> **For agentic workers:** Execute this plan inline task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver and qualify an opt-in Windows amd64 foreground worker that pairs securely, applies local admission before claims, and runs the four existing bounded text jobs.

**Architecture:** Reuse the shared `internal/workeragent` signed HTTPS protocol and `internal/workerjob` computations. Keep Windows-only state protection, platform identity, resource sampling, and Ctrl+C behavior in Windows build-tagged files. Permit the four fixed jobs only for Linux or Windows inventory records with the corresponding compatibility label.

**Tech Stack:** Go 1.27.4; `golang.org/x/sys/windows`; Windows DPAPI CurrentUser and protected DACLs; PowerShell reproducible ZIP packaging; existing SQLite coordinator and OpenAPI schema.

## Global Constraints

- Windows worker is foreground and per-user; do not install a Windows service, configure autostart, or elevate.
- Use only existing signed HTTPS traffic and the four existing bounded in-process jobs; no inbound listener, proxy, redirects, subprocess, shell, host-file job, or arbitrary command execution.
- Store only a DPAPI CurrentUser-protected Ed25519 private-key blob; never write plaintext key material to disk.
- State directory and state files must have a protected DACL for the current user's SID; reject reparse points and publish state with create-new semantics.
- Before every new claim, require successful local CPU and available-memory reads; defer at CPU pressure >=70% or memory <512 MiB; defer on discharging battery <30%; fail closed for invalid required readings.
- CPU sampling must take no more than one second; local resource readings must not enter HomeOS requests, results, or logs.
- Preserve Linux admission behavior and existing two-minute one-use job leases and attempt limits; Minecraft worker jobs stay Linux-only.
- Windows qualification requires actual Windows-runtime tests; cross-compilation alone is insufficient.

---

### Task 1: Audit shared worker and Windows state boundaries

**Files:**
- Review: `homeos/internal/workeragent/client.go`, `jobs.go`, `state_windows.go`, `platform_windows.go`, `terminal_windows.go`
- Test: `homeos/internal/workeragent/state_windows_test.go`, `client_linux_test.go`

**Interfaces:**
- Shared protocol remains `Pair`, `Heartbeat`, `Run`, and the existing signed request helpers in `workeragent`.
- Windows-specific platform files provide `DefaultStateDir`, `platformName`, state persistence, local admission, and terminal input handling.

- [x] Confirm all protocol and job-dispatch code is shared and no Windows-only duplicate HTTP implementation exists.
- [x] Review exact DACL validation, reparse rejection, checked-handle reads, DPAPI entropy/UI flags, key wiping, and create-new publication against the approved design.
- [x] Run native Windows worker-agent and worker-job tests; fix any design gaps without changing the Linux state contract.
- [x] Record the missing thermal and physical-device qualification limits in the operator docs.

Run: `& "$env:TEMP\homeos-go1.27.4\go\bin\go.exe" test ./internal/workeragent ./internal/workerjob`
Expected: PASS on native Windows; state tests exercise protected ACLs, DPAPI, corrupt or unavailable blobs, create-new behavior, and retry identity.

### Task 2: Verify admission and coordinator eligibility

**Files:**
- Review: `homeos/internal/workeragent/admission.go`, `admission_windows.go`, `admission_windows_test.go`, `homeos/internal/store/worker_jobs.go`
- Test: `homeos/internal/store/worker_jobs_test.go`, `homeos/internal/workeragent/admission_test.go`
- Modify only if needed: the same implementation and test files

**Interfaces:**
- `localWorkerMayAcceptJob() bool` samples Windows CPU, memory, and power status locally.
- `workerMayAcceptJob(workerResourceSnapshot) bool` applies shared, unit-consistent thresholds.
- `workerSupportsJobType(worker, jobType) bool` accepts fixed text jobs only for Linux/Windows with matching labels.

- [x] Confirm CPU sampling is bounded to 250 ms and rejects failed, invalid, or decreasing counters.
- [x] Confirm missing battery is accepted, unknown reported battery status fails closed, and only a discharging battery below 30% defers work.
- [x] Confirm `processAvailableJobsWithAdmission` makes no claim request when local admission denies work.
- [x] Confirm store tests reject macOS/Android workers and accept matching Linux/Windows workers; preserve Linux-only Minecraft checks.
- [x] Run focused Windows agent tests and native Linux coordinator store tests.

Run: `& "$env:TEMP\homeos-go1.27.4\go\bin\go.exe" test ./internal/workeragent ./internal/store`
Expected: PASS with fixed-job eligibility limited to matching Linux/Windows workers.

### Task 3: Verify foreground command, packaging, and operator guidance

**Files:**
- Review: `homeos/cmd/homeos-worker/main.go`, `signals_windows.go`, `main_windows_test.go`
- Review: `homeos/deploy/build-worker-windows.ps1`
- Update if required: `homeos/docs/WORKER-AGENT.md`, `homeos/docs/WORKERS.md`, `homeos/docs/OPERATIONS.md`, `homeos/api/openapi.yaml`, `CHECKLIST.md`, `homeos/dist/RELEASE-CURRENT.md`

**Interfaces:**
- CLI commands are `homeos-worker pair` and `homeos-worker run`; state defaults to `%LOCALAPPDATA%\HomeOS\worker`, with `--state-dir` available for controlled use.
- Release is a deterministic Windows amd64 ZIP plus a SHA-256 sidecar and setup/removal instructions.

- [x] Confirm pairing reads the one-time code without terminal echo and reports no code/key material.
- [x] Confirm Ctrl+C is the sole Windows shutdown signal and no service or autostart installer is present.
- [x] Confirm package contains exactly `README.txt` and `homeos-worker.exe`, and the build script refuses to replace an existing artifact.
- [x] Align operator docs, OpenAPI platform text, checklist, and release record with tested behavior and the explicit no-thermal-protection limit.
- [x] Rebuild the Windows executable with the pinned Go version; verify archive contents, executable identity, and the sidecar hash.

Run: `& "$env:TEMP\homeos-go1.27.4\go\bin\go.exe" test ./cmd/homeos-worker`
Expected: PASS on Windows; archive includes only the executable and setup/readme file.

### Task 4: End-to-end protocol and release qualification

**Files:**
- Test: `homeos/internal/workeragent/client_linux_test.go`, `homeos/internal/store/worker_jobs_test.go`, relevant API/store worker tests
- Release record: `homeos/dist/RELEASE-CURRENT.md`

**Interfaces:**
- Pairing advertises platform `windows` and exactly `cpu.word-count`, `data.csv-summary`, `data.json-summary`, and `data.log-summary`.
- Worker requests contain no CPU, memory, battery, or state-path readings; coordinator recomputes exact job results.

- [x] Exercise the existing fake coordinator pairing, signed heartbeat, claim, and result path with a Windows platform identity and all four labels.
- [x] Verify no claim occurs while admission is denied, and no proxy/redirect behavior is enabled.
- [x] Run native Windows tests for `./internal/workeragent ./internal/workerjob ./cmd/homeos-worker`.
- [x] Run Linux amd64 full Go tests and vet; cross-compile Linux arm64 worker-related tests and executable.
- [x] Record exact archive hash, test commands/results, and remaining target-device qualification gates.

Run: `& "$env:TEMP\homeos-go1.27.4\go\bin\go.exe" test ./internal/workeragent ./internal/workerjob ./cmd/homeos-worker`
Expected: PASS on Windows runtime; Linux tests and package behavior remain unchanged.
