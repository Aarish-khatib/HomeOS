# HomeOS UI/UX handoff prompt

Copy the prompt below into the design/build assistant you choose. The current backend contract is `api/openapi.yaml`; first inspect that file and `docs/OPERATIONS.md`, `docs/ASSISTANT.md`, `docs/WORKERS.md`, `docs/MINECRAFT.md`, `docs/RECOVERY.md`, `docs/DATA-GOVERNANCE.md`, and `docs/SECURITY.md`. Treat the live API and those documents as authoritative. Do not invent routes or imply that external qualification is complete.

---

## Prompt

You are designing the UI and UX for **HomeOS**, a self-hosted, household-first server operating platform that runs on Ubuntu, including modest hardware. Your task is to design and implement only the user interface and user experience. Work against the existing HomeOS codebase and its current API contract; do not rewrite backend behavior or weaken its security boundaries.

### First, inspect the project

Before changing files, inspect the existing app structure, routing, component system, API client, authentication flow, and `api/openapi.yaml`. Read the operator documentation listed above. Produce a short implementation map from existing backend capabilities to screens and state transitions. Keep the work focused on the UI layer. If a requested interaction has no implemented API or its release status is explicitly open, label it as unavailable, experimental, or awaiting setup; do not simulate success with mock data in a real build.

### Product goals

- Make one household server understandable and manageable from desktop, tablet, and phone.
- Help a non-specialist see whether HomeOS is healthy, what needs attention, and what actions are safe.
- Make routine operations direct and reversible where the backend supports rollback.
- Explain meaningful consequences before destructive, externally visible, or data-sharing actions.
- Keep the interface useful on a weak server and on a slow or unreliable local connection.
- Present advanced details progressively; do not hide security, privacy, ownership, or recovery consequences.

### Backend boundaries to preserve

- HomeOS is local-first. Cloud AI is opt-in per turn, with explicit scopes and consent. Clearly show which prompt and categories of tool results will leave the household before sending. Never describe AI as an unrestricted agent or claim it can control every feature. Only expose actions and read scopes the current API and signed-in user's grants permit.
- Assistant catalog search is read-only and limited to current accepted signed package metadata visible through the caller's per-app Read grants. Cloud use requires the separate `catalog` scope; it returns IDs, versions, and up to four matching dependency IDs per result, with an explicit truncation flag, never package bytes or install-plan actions.
- Never display or return a stored provider key. Use the API's “key present” state, and offer replacement/removal controls without revealing the existing secret. Provider/model discovery must use the existing protected flow.
- AI tool calls, app operations, smart-home controls, Minecraft operations, and worker actions must go through their authenticated backend APIs. The browser must not call app containers, Docker, Hearthside sockets, worker nodes, or cloud providers directly.
- Notification summaries are private to the signed-in account. A cloud assistant turn needs the separate `notifications` scope and receives only counts for the fixed event types (`app-job-failed`, `worker-job-failed`, `minecraft-client-job-failed`, `minecraft-client-job-reconciliation`, `catalog-install-plan-attention`, and `other`), unread count within the sample, sample size, `hasMore`, and newest timestamp; the UI should make that disclosure boundary visible.
- Do not claim Oracle offload is available. The Minecraft remote runner is diagnostic groundwork; end-to-end transfer, remote start/stop, return, and rollback are not usable production workflows. Present local Minecraft server management as its own capability and show offload only as unavailable until the backend release record says otherwise.
- Minecraft here means the **HomeOS-integrated Minecraft server runner/launcher**, not a desktop game launcher. Surface only server profiles, service state, supported preview/apply operations, player controls, backups/restores, and other server operations that are present in the current API contract. Local start, stop, and restart act on the exact selected profile; show accepted/completed host action separately from server readiness. On timeout or a lost reply, show an uncertain outcome and direct the user to refresh status before retrying.
- Worker pools are opt-in, owner-selected, same-owner devices, and currently limited to the documented fixed text jobs. Before submitting a pool job, identify the selected candidate devices and explain that an expired attempt may send the input to another selected device. Cancellation cannot recall input already delivered. Do not show private device resource readings; workers keep admission measurements local.
- App catalog and lifecycle actions must reflect signed catalog status, current grants, explicit network grants, resource budgets, and real lifecycle job state. Never promise that a request succeeded until the corresponding job or state confirms it.
- Data export, deletion, backup, restore, device revocation, app removal, and server-profile selection need clear scope, confirmation, result, and recovery states. Do not fabricate a rollback if the backend does not provide one.
- Use opaque IDs as identifiers where required; do not expose filesystem paths, container IDs, signing keys, credentials, worker job inputs/results, internal error text, or other values omitted by the API.

### Screen and flow inventory

Map the actual OpenAPI operations into a coherent information architecture. At minimum, assess these areas and include a screen only when the relevant backend contract exists:

1. **Sign-in and device enrollment:** OIDC sign-in, owner/device trust status, one-time worker pairing only where appropriate, and clear recovery guidance. Never collect an OIDC password inside HomeOS.
2. **Home overview:** overall service health, app/service state, active or failed jobs, notifications, capacity/readiness summaries, and the next actionable issue. Distinguish stale, unknown, and failed telemetry from zero usage.
3. **Apps and catalog:** installed/available apps, signed source and version, lifecycle state, grants, resource estimates, install/update progress, logs or diagnostics only through authorized APIs, backup inventory, and safe removal. Explain LAN versus public-internet access before granting it.
4. **Jobs and notifications:** durable job history, queued/running/succeeded/failed/uncertain states, timestamps, retry/cancel behavior only when supported, and privacy-safe notification details. Do not expose sensitive error payloads.
5. **Minecraft server:** profile list and selection, service health, profile-bound local start/stop/restart, server-software preview and confirmed apply, fixed player-management operations, backup list/restore confirmation, and recovery/update status. Make the stopped-server preconditions and rollback behavior visible. For a lost control response, show “outcome unknown” and refresh the service state before offering a retry. Do not present Oracle offload, desktop-client setup, or unimplemented remote execution as server controls.
6. **Workers:** paired device inventory, OS/capabilities, pairing freshness, pause/resume/revoke, fixed text-job submission, pool candidate selection, attempt state, and explicit data-disclosure text. Do not imply that a device label grants access by itself.
7. **Assistant:** local/provider mode, model/provider status, safe key entry/removal, cloud consent per turn, scope selection, visible in-progress tool activity, a summary of data categories sent, source/freshness labels, and helpful explanations when a tool is unavailable due to grants or backend scope. Display only actions that the server confirms are authorized and supported.
8. **Smart home and Atlas:** only the currently allowlisted entity reads/controls and cached, attributed public observations that exist in the API. Show source, freshness, and unavailable/stale status. Require clear confirmation for supported physical controls.
9. **Data governance and recovery:** inventory, retention preview, export/portable transfer, backups, restore/recovery, owner/device replacement, and deletion controls only where implemented. Show exact data scope, confirmation requirements, progress, outcome, and available recovery path.
10. **System settings and diagnostics:** host status/capacity, security posture, trusted origin/configuration status, and support bundle preview/export when supported. Do not display secrets or raw internal paths.

### Interaction and state requirements

For every implemented screen, specify and build loading, empty, partial, stale, success, validation, permission-denied, network-offline, server-error, conflict, and unknown-outcome states as applicable. Preserve the difference between “not configured,” “not authorized,” “unavailable in this build,” “request accepted,” and “operation completed.” Use server-provided timestamps and state, not optimistic assumptions.

Use confirmations that name the object and consequence. For destructive or hard-to-reverse operations, require an explicit confirmation step, show any typed confirmation required by the API, disable duplicate submissions while an operation is in flight, and render a recoverable result page with an operation/job ID. Handle reloads and reconnects by re-fetching durable state rather than losing the operation's truth.

### Implementation and quality bar

- Follow the repository's existing frontend stack and conventions; do not add a second framework without a demonstrated need.
- Generate or derive typed API calls from the existing OpenAPI contract where the project already supports that workflow. Keep authentication, CSRF, device proof, idempotency keys, and error handling in a shared API layer.
- Keep secrets out of local storage, URLs, analytics, logs, crash reports, and rendered markup. Use the existing session/auth protections and avoid caching authenticated sensitive responses.
- Use accessible semantic controls, keyboard support, screen-reader labels, visible focus, sufficient contrast, responsive layouts, and reduced-motion support. Make destructive actions distinguishable without relying on color alone.
- Keep screens fast on low-powered clients: avoid unnecessary polling, bound lists, paginate or incrementally load histories, and stop refresh work when a view is inactive. Do not poll the HomeOS host aggressively.
- Add component and flow tests for the real supported API states, including unauthorized responses, expired sessions, network loss, duplicate clicks, idempotent retries, stale data, and unknown job outcomes. Use mocks only in test fixtures.
- Do not change backend routes, permissions, data contracts, security policy, product scope, or release claims to make a screen easier to build. Report every UI dependency on a missing API as a concrete backend gap rather than hiding it.

### Deliverables

1. A concise screen/flow map tied to actual OpenAPI operations.
2. The finished UI/UX implementation in the existing frontend project.
3. Reusable components for status, permission, job progress, confirmations, and empty/error states.
4. Automated UI tests for the critical user journeys and failure paths.
5. A handoff report listing screens completed, API operations used, tests run, and any interactions intentionally withheld because the backend is not ready.

Do not claim HomeOS is production-ready merely because the interface is complete. Keep native-host, physical-device, provider-account, Oracle, production-signing, household acceptance, and other external qualification gates visibly separate from UI completion.

---

## Backend status to keep explicit in the design

- The current API contract is `api/openapi.yaml`; validate every route against it before using it.
- The assistant has bounded local and consent-scoped provider support with only the tools documented in the current source and API contract.
- The Minecraft server runner is local and HomeOS-integrated. Remote Oracle workload offload is not usable end to end.
- Capability pooling is implemented for five fixed text jobs, but real multi-device enrollment and physical-worker qualification remain external.
- Native Ubuntu boot/reboot, target hardware, real Java/Bedrock gameplay, production key custody/signing, public IPv6, and user acceptance are external release gates.
