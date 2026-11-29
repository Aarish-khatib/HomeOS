# Minecraft Desktop Session Control Design

Date: 2026-11-16

## Goal

Add owner-authorized, durable status and stop operations for a Minecraft process previously started by the HomeOS desktop worker. The server only addresses a completed `minecraft.client.launch-existing` job and its paired worker; callers never provide a PID, executable, command, or filesystem path.

## API and job contract

Add two fixed worker job types: `minecraft.client.status-session` and `minecraft.client.stop-session`. An owner/Admin with enrolled-device proof and CSRF on writes queues either operation for the worker that created a named launch job. Requests have an empty body and require an idempotency key. Before queueing, HomeOS verifies that the launch job belongs to the same owner and worker, has type `minecraft.client.launch-existing`, and completed successfully. It copies the launch job's validated `instanceId`, `expectedUpdatedAt`, and profile snapshot into the new job input. A caller cannot retarget the operation to another profile or worker.

Successful status results contain only `targetLaunchJobId`, `instanceId`, `status` (`running`, `stopped`, or `unknown`) and `observedAt`. Successful stop results contain only those identities, `status` (`stopped`, `not-running`, or `unknown`) and `completedAt`. Standard terminal failures use the existing job-result envelope (`status: failed|needs-reconciliation`, target launch job ID, instance ID, and an allowlisted error code); they omit observation fields. PID, Java path, command line, access tokens, and process output never leave the desktop. Existing signed claims, bounded leases, owner/device audit, cancellation, and strict result parsing apply.

## Desktop process identity and safety

The Linux x86-64 desktop worker records a private session entry keyed by the successful launch job ID. It contains the validated instance ID and revision, PID, `/proc/<pid>/stat` start-time ticks, Linux boot ID, and canonical Java executable identity. The session directory is owned by the logged-in desktop user with mode 0700; records and locks use mode 0600. No untrusted caller may choose the record path or PID.

The launch adapter registers the returned `ChildProcess` immediately after spawn and persists identity before marking the launch journal `started`. If it cannot persist the identity, it attempts to terminate only that just-created child and reports a safe uncertain outcome if termination cannot be confirmed. Process exit reconciles the session as stopped; a later status call also detects a vanished PID or a new boot and reports stopped.

Status and stop first load the exact launch-job record, validate its schema, and compare boot ID, process start time, executable identity, profile ID, and instance revision with the live process. A mismatch returns `unknown` and never sends a signal. Stop obtains a Linux pidfd, rechecks the recorded identity after opening it, and sends SIGTERM through that stable process handle; after a bounded grace period it sends SIGKILL through the same handle only if the identity still matches. If pidfds are unavailable, it fails closed. It never signals a process group or falls back to a name-wide kill. This avoids PID-reuse races that remain possible with `kill(pid, signal)`.

## Runtime and data behavior

Operations are idempotent. Stopping an already exited or absent recorded session returns `not-running`; status for an absent/stale record returns `stopped`; malformed or identity-mismatched records return `unknown`. Jobs do not include credentials or refresh tokens. The local session registry is capped at 10,000 records. Only when capacity is needed may it prune a valid stopped record older than 32 days, exceeding HomeOS's 30-day terminal-job retention. Running, unknown, malformed, symlinked, or recently updated records are never pruned. If the registry remains full, the new launch is terminated and reports `outcome_uncertain`; existing session records are preserved.

## Verification and limits

Tests cover owner/worker/launch-job binding, job idempotency and leases, strict input/result schemas, PID reuse and boot-ID mismatch, wrong executable, malformed or symlinked records, non-target process survival, bounded graceful/forced stop, restart recovery, and no PID/path leakage. A Linux test uses a disposable child process owned by the test. Real Microsoft sign-in, Java gameplay, GUI behavior, native target hardware, and 8 GB coexistence remain separate release gates.
