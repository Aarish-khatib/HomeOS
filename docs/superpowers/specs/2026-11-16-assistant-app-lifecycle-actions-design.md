# Assistant App Lifecycle Actions Design

## Goal

Let the authenticated local HomeOS assistant queue a requested app start, stop, or restart through the existing lifecycle job system, while preserving device/app authorization, audit-before-disclosure, and the existing host-helper boundary.

## Contract

- Offer one fixed `request_app_action` tool only when the caller has `Operate` access to at least one installed app and the lifecycle job engine is available.
- Accept exactly `{appId, operation}`. `appId` must match the existing app ID grammar; `operation` is only `start`, `stop`, or `restart`. Removal, installation, updates, shell commands, raw Compose arguments, URLs, and host paths are out of scope.
- Recheck the caller's current enrolled-device and app-scoped `Operate` grant when the model invokes the tool. Load the app record before creating work; never use a model-supplied manifest or runtime identity.
- Record the app/action request in the audit store before queue submission. Submit through `jobs.Engine.Submit` with a fresh cryptographic idempotency key and the authenticated subject. Record whether queue submission succeeded, and return only the app ID, operation, job ID and queued state. The pre-submit request event is the fail-closed audit gate; the post-submit outcome event is supplementary because withholding a durable job ID after submission would strand a real queued operation. Carry the job summary as a typed `actions` item in the API response so the client UI never has to parse generated prose to learn its ID.
- The local model may request the tool only for a direct, unambiguous user request. Explain that it queues work and must never claim that the app operation has completed. The normal job status API remains the source of completion state.
- If authorization, request validation, audit, repository lookup, or job submission fails, do not disclose app data or success. Audit results contain no prompt, model arguments beyond the app/action target, or secrets.
- No assistant tool receives direct host-helper, Docker, filesystem, or Minecraft authority.

## Failure and recovery

The existing lifecycle engine validates operation state, serializes operations per app, journals job transitions and uses the fixed helper protocol. A queued job may execute even if the model response later fails, so the durable request audit must be written before submission. If queueing fails, record the failure and return a generic tool error. If the supplementary outcome audit fails after the durable job row exists, still return its job ID; the required pre-submit intent event already succeeded, and concealing an accepted job would make its status inaccessible to the caller.

## Verification

API tests cover tool availability only with an `Operate` grant, strict argument rejection, live grant recheck after revocation, missing app, queue success and queue failure, durable request auditing, and returned-field minimization. Assistant tests verify the dynamic system instruction distinguishes read-only calls from explicitly requested lifecycle requests and does not claim completion. Run focused Go tests, full `go test ./...`, `go vet ./...`, OpenAPI parsing, and package/documentation checks.

## Limits

This adds only app start/stop/restart requests through the existing queue. The model cannot install, remove, update, repair, or configure apps; operate Minecraft or smart-home devices; or schedule workers. Voice and conversation persistence remain out of scope.
