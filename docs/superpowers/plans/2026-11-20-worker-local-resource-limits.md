# Worker Local Resource Limits Implementation Plan

> **For agentic workers:** UI/UX is user-owned. Implement the approved local-only, stricter-than-default policy. Do not add server settings, APIs, telemetry, or policy that relaxes the existing defaults.

**Goal:** Let each paired worker owner reduce local resource budgets through an optional protected policy file.

**Architecture:** The worker reads an optional `resource-limits.json` in its already-protected state directory whenever it evaluates admission. A strict parser rejects unknown, duplicate, malformed, trailing, or out-of-range settings; absent files use current defaults, while any file error pauses claims without stopping heartbeats.

**Tech Stack:** Go, `encoding/json`, Linux no-follow state-file reader, Windows reparse/ACL-protected reader, existing worker admission tests.

## Global Constraints

- Keep default CPU pressure below `70%`, available memory at least `512 MiB`, discharging battery at least `30%`, and temperature below `80°C`.
- Permit overrides only within CPU `1..70`, memory `512..65536 MiB`, battery `30..100`, and temperature `1..80°C`.
- Keep policy file size at or below `2048` bytes and keep all policy/resource data local to the worker.
- Missing file uses defaults; any malformed, unsafe, or unreadable file denies new job claims.
- Preserve heartbeats, the existing 15-second polling cadence, and no interruption of already claimed jobs.

---

### Task 1: Add strict policy model and parser

**Files:**
- Modify: `homeos/internal/workeragent/admission.go`
- Create: `homeos/internal/workeragent/admission_policy.go`
- Create: `homeos/internal/workeragent/admission_policy_test.go`

**Interfaces:**
- `type admissionPolicy struct` stores effective CPU fraction, memory KiB, minimum battery percentage, and maximum temperature in Celsius.
- `defaultAdmissionPolicy() admissionPolicy` returns current fixed values.
- `parseAdmissionPolicy([]byte) (admissionPolicy, error)` strictly parses optional integer fields and applies defaults.
- `workerMayAcceptJob(workerResourceSnapshot, admissionPolicy) bool` applies identical threshold boundaries with supplied policy.

- [x] Test absent/empty input behavior as handled by the caller, empty object defaults, each field override, and inclusive/exclusive equality boundaries.
- [x] Test byte-size cap, every field min/max, zero/overflow/fraction/string/null values, unknown and duplicate keys, malformed JSON, multiple values and trailing bytes.
- [x] Implement the strict object-token parser with a seen-key set, exact integer decoding, and bound validation; omit fields use defaults.
- [x] Update evaluator call sites and existing policy-boundary tests to pass `defaultAdmissionPolicy()`.

### Task 2: Read protected optional policy on Linux and Windows

**Files:**
- Modify: `homeos/internal/workeragent/state_linux.go`
- Modify: `homeos/internal/workeragent/state_windows.go`
- Modify: `homeos/internal/workeragent/state_linux_test.go`
- Modify: `homeos/internal/workeragent/state_windows_test.go`
- Modify: `homeos/internal/workeragent/admission_linux.go`
- Modify: `homeos/internal/workeragent/admission_windows.go`

**Interfaces:**
- Platform-specific `readOptionalAdmissionPolicy(directory string) ([]byte, bool, error)` uses `readChecked` on `resource-limits.json`; it returns `exists=false` only for a genuine missing file.
- Common `loadAdmissionPolicy(directory string) (admissionPolicy, error)` maps missing to defaults and rejects every other read or parse error.
- `localWorkerMayAcceptJob(directory string) bool` combines the local snapshot with the loaded policy and returns false for all policy read/parse errors.

- [x] Add Linux fixtures for missing file, valid file, symlink, non-regular FIFO, wrong owner and wrong mode; the parser rejects oversized files.
- [x] Add Windows tests for missing file, valid file under protected ACL, file reparse-point refusal, and unprotected ACL refusal; the shared parser rejects oversized files.
- [x] Implement the shared loader and per-platform optional reader without weakening `readChecked`.
- [x] Change `Run`'s injected admission closure to pass the worker state directory while retaining heartbeats and normal polling after policy failure.

### Task 3: Document local owner configuration and verify

**Files:**
- Modify: `homeos/docs/WORKER-AGENT.md`
- Modify: `homeos/docs/WORKERS.md`
- Modify: `CHECKLIST.md`
- Modify: `PLAN.md`

- [x] Document the exact private-state path and JSON format, defaults, accepted stricter ranges, live reload interval, and fail-closed behavior.
- [x] Run `go test ./internal/workeragent ./cmd/homeos-worker` and `go vet ./internal/workeragent ./cmd/homeos-worker` in Ubuntu 24.04 WSL.
- [x] Cross-compile Windows agent tests; native Windows reparse/ACL runtime verification remains an external release check.
- [x] Record that the change sends no resource measurements or policy values to the coordinator.
