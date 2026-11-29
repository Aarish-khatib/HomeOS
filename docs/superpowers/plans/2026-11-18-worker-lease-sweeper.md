# Worker lease sweeper Implementation Plan

> **For agentic workers:** Execute inline in the current HomeOS workspace. Steps use checkbox syntax for tracking.

**Goal:** Reconcile expired worker and Minecraft client job leases automatically while HomeOS is running.

**Architecture:** Add one bounded store operation that reuses existing worker and Minecraft lease transition helpers inside a single transaction. Run it immediately at daemon startup and on a cancellable 15-second ticker; leave APIs, permissions and existing operation-specific uncertainty handling unchanged.

**Tech Stack:** Go, `database/sql`, SQLite, `context`, `time`, `log/slog`.

## Global Constraints

- Never blindly replay Minecraft restore, cancelled, or outcome-uncertain jobs.
- Use the existing `workerJobsMu` to serialize with worker-job and Minecraft-job store operations.
- Process at most 256 distinct worker IDs per pass.
- A failed sweep must roll back and retry on the next tick without terminating the API process.
- The sweeper must stop promptly when the daemon context is cancelled.

---

### Task 1: Add a bounded store reconciliation operation

**Files:**
- Modify: `internal/store/worker_jobs.go`
- Modify: `internal/store/worker_jobs_test.go`

**Interfaces:**
- Add `func (s *Store) ReconcileExpiredWorkerJobs(ctx context.Context, now time.Time) error`.
- The method locks `workerJobsMu`, begins a transaction, selects distinct expired worker IDs from both `worker_jobs` and `minecraft_client_jobs`, capped at 256, and invokes `expireWorkerJobs` and `expireMinecraftClientJobs` per ID using the same UTC `now`.

- [x] Reject a zero `now` without changing either table.
- [x] Test a single expired ordinary worker lease requeues and clears the token.
- [x] Test an ordinary worker lease at `MaxWorkerJobAttempts` becomes failed and clears the token.
- [x] Add one expired Minecraft restore fixture and prove the sweeper retains `needs-reconciliation` behavior.
- [x] Run focused store tests and verify failure/retry semantics.

### Task 2: Run periodic reconciliation from `homeosd`

**Files:**
- Modify: `cmd/homeosd/main.go`
- Create: `cmd/homeosd/worker_lease_sweeper.go`
- Create: `cmd/homeosd/worker_lease_sweeper_test.go`

**Interfaces:**
- Define a small `workerLeaseReconciler` interface with the store method.
- Add `runWorkerLeaseSweeper(ctx, logger, reconciler)` that immediately reconciles, logs errors, repeats every 15 seconds, and exits on cancellation.
- Launch it with the daemon's existing shutdown context after opening the database.

- [x] Test immediate execution and a subsequent tick using a fake reconciler.
- [x] Test that an initial error is followed by another sweep attempt.
- [x] Test cancellation exits promptly and prevents later calls.
- [x] Run `go test ./cmd/homeosd ./internal/store -run 'ReconcileExpiredWorkerJobs|WorkerLeaseSweeper' -count=1`.

### Task 3: Document and verify the daemon behavior

**Files:**
- Modify: `docs/WORKERS.md`
- Modify: `docs/WORKER-AGENT.md` only if coordinator retry behavior needs clarification.
- Modify: root `CHECKLIST.md` and `PLAN.md`.

- [x] Replace the statement that lease cleanup depends only on worker polls/status reads with the 15-second background sweep behavior.
- [x] Run `go test -p 1 -timeout=180s ./... -count=1` and `go vet -p 1 ./...`.
- [x] Build both HomeOS Debian architectures, check package checksums/metadata, and install the amd64 package in both WSL Ubuntu distributions while confirming all services remain inactive.
- [x] Record that real target-worker sleep/reconnect and native Ubuntu qualification remain open.
