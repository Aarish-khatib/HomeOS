# Linux Worker Heartbeat Agent Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Implement and package an opt-in Linux worker that pairs locally and sends signed liveness heartbeats.

**Architecture:** Add a Linux worker-agent package for secure state, HTTP transport, proof generation, and a cancellable heartbeat loop; expose it through a CLI. Package the CLI and a sandboxed, disabled systemd unit with no job or host-control abilities.

**Tech Stack:** Go 1.27.4, existing Ed25519 device-proof package, net/http, `golang.org/x/sys/unix`, systemd, Debian packaging.

## Global Constraints

- UI and UX work is out of scope.
- HTTPS is required except literal loopback HTTP used for development.
- Never use proxies or follow redirects.
- Keep the worker private key local and mode 0600; never log or persist pairing codes.
- Do not add worker job execution, shell, Docker, host-helper, file-transfer, inbound-listener, or update capabilities.
- The systemd unit is installed but remains disabled after package installation.

---

### Task 1: Worker agent protocol and secure local state

**Files:**
- Create: `internal/workeragent/client_linux.go`
- Create: `internal/workeragent/state_linux.go`
- Create: `internal/workeragent/client_linux_test.go`
- Create: `internal/workeragent/state_linux_test.go`

**Interfaces:**
- `Pair(ctx, PairOptions) error` generates or reuses the key for the same coordinator/worker ID, persists protected state before redemption, and signs the request.
- `Run(ctx, stateDir, client, now) error` loads checked state and sends an immediate heartbeat followed by 60-second heartbeats until cancellation.
- HTTP client accepts only HTTPS or literal loopback HTTP, has no proxy, rejects redirects, times out, and bounds response reads.

- [x] Write tests for proof signing, URL policy, response limits, state permissions, symlink and overwrite refusal, and retry with same key.
- [x] Implement exclusive, synced private-state files and signed protocol calls.
- [x] Run `go test ./internal/workeragent -count=1` and `go vet ./internal/workeragent`.

### Task 2: Foreground CLI and service unit

**Files:**
- Create: `cmd/homeos-worker/main.go`
- Create: `deploy/systemd/homeos-worker.service`
- Modify: `deploy/build-deb.sh`
- Modify: Debian package post-install setup

**Interfaces:**
- `homeos-worker pair --coordinator URL --worker-id ID --label LABEL [--state-dir PATH]` reads the pairing code from stdin without terminal echo.
- `homeos-worker run [--state-dir PATH]` handles SIGTERM/SIGINT and runs heartbeats.
- `homeos-worker.service` runs as the dedicated unprivileged user and is not enabled by installation.

- [x] Add CLI argument validation and non-secret error reporting.
- [x] Add restricted service user/state directory and sandboxed unit.
- [x] Build both architectures and inspect package contents/unit security settings.

### Task 3: Documentation and integrated qualification

**Files:**
- Modify: `docs/WORKERS.md`
- Modify: `docs/OPERATIONS.md`
- Modify: `../PLAN.md`
- Modify: `../CHECKLIST.md`

- [x] Document pairing, endpoint requirements, service enablement, pause/revoke behavior, and limitations.
- [x] Run the full Go suite, vet, amd64/arm64 command builds, and TLS request-contract test. OpenAPI routes are unchanged by this agent slice.
- [x] Build/checksum both packages, install `.68` in WSL, verify packaged docs and systemd units, and confirm the worker service is inactive/disabled.
