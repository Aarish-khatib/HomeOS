# HomeOS Three-Block Completion Plan

> **For agentic workers:** Execute the blocks in order. Keep UI and UX implementation with the user. Each code change must include focused regression coverage, then run the full repository checks before release packaging.

**Goal:** Deliver the most complete non-UI/UX HomeOS release possible by the fixed client deadline, including safe shared AI provider support, optional Oracle Minecraft offload, closure of existing release gates, and a full final audit.

**Architecture:** Preserve HomeOS's existing authenticated API, device proofs, scoped authorization, audit trail, typed host-helper operations, signed workers, and local-first defaults. Add remote AI and cloud compute only through narrow, explicit contracts; keep all privileged host and server actions fixed and typed. Qualification claims must distinguish automated tests, WSL evidence, and actual target/Oracle acceptance.

**Tech Stack:** Go 1.27.4, SQLite, OpenAPI 3.1, Linux systemd, Docker Compose, Debian packages for amd64/arm64, existing Windows/Linux worker agents, HomeOS's typed Unix socket, and disposable test fixtures.

## Global Constraints

- No HomeOS UI or UX implementation; prepare the user's handoff prompt after technical API contracts stabilize.
- Never store API keys in source, manifests, SQLite audit rows, process arguments, logs, or API responses.
- Preserve OIDC, device-signed requests, per-feature grants, intent audit, durable jobs, and fail-closed behavior.
- Keep HomeOS local-first; remote AI data disclosure and Oracle workload cutover must be explicit and revocable.
- Never grant models or remote agents a shell, arbitrary command, Docker socket, host path, or arbitrary job interface.
- Never run two writable Minecraft copies of the same world; migration requires a stopped source and verified backup.
- Distinguish disposable WSL/Docker results from native Ubuntu, physical power-loss, real gameplay, Oracle tenancy, and household acceptance.
- Do not create OCI resources, enable paid compute, or use provider keys pasted into chat.

---

## Block 1: AI providers, model discovery, and feature actions

**Deliverable:** Keep local Ollama working and add a secured OpenAI-compatible provider path with API-based provider configuration, model discovery, a typed assistant route, and explicit external-data boundaries. Every currently implemented HomeOS module must expose only operations its contracts and permissions can safely support; unsupported or sensitive actions remain unavailable until their contracts are added and tested.

### Task 1: Add a bounded OpenAI-compatible client and model discovery

**Files:**
- Create `homeos/internal/assistant/openai_compatible.go`.
- Create `homeos/internal/assistant/openai_compatible_test.go`.
- Modify `homeos/internal/assistant/client.go` only to share turn execution if duplication would weaken tool-call validation.

**Required behavior:** Accept configured HTTPS base URLs such as `https://logfare.ai/v1` and `https://coarena.ai/api/v1`. Reject user information, query, fragment, unsafe path segments, insecure remote HTTP, non-public IP destinations, redirects, and environment proxies. Resolve and revalidate DNS results when connecting. Keep TLS verification enabled and bind the bearer key only to the validated configured host. Bound model-list, request, and response sizes; bound model count and ID syntax; omit key material from all errors. Use non-streaming OpenAI chat completions and the same tool-count, round, one-state-change, strict-JSON, and permission guarantees as the existing local client.

**Acceptance:** Unit tests cover safe URL parsing, path construction, DNS and special-address denial, redirect/proxy refusal, key redaction, malformed/oversized/duplicate model responses, provider status codes, timeout/cancellation, unknown tools, invalid arguments, multiple tool-call rounds, and the existing Ollama regression suite.

### Task 2: Add private provider-settings storage and live provider selection

**Files:**
- Create `homeos/internal/assistant/provider_settings.go` and its test.
- Modify `homeos/internal/config/config.go` and `homeos/internal/config/config_test.go` for the settings path.
- Modify `homeos/cmd/homeosd/main.go` to initialize local and configured cloud providers.
- Modify `homeos/internal/api/server.go` to inject the settings manager and register routes.
- Create `homeos/internal/api/assistant_provider.go` and its test.
- Modify `homeos/internal/hostrpc/protocol.go`, `client.go`, and `server.go` only if settings persistence requires the root helper; prefer the private HomeOS state directory when ownership and mode checks prove sufficient.

**Required API contract:** `GET /api/v1/assistant/provider` returns provider state, selected model, and key-present status only. `POST /api/v1/assistant/provider/models` performs bounded model discovery using a supplied base URL/key and returns validated IDs only. `PUT /api/v1/assistant/provider` validates and persists the selected provider/model/key atomically without returning the key. `DELETE /api/v1/assistant/provider` disables cloud mode and securely removes its key. All provider configuration reads/mutations require global Owner/Admin authorization, signed device requests, CSRF for browser writes, and audited intent/result events. The settings file is private, atomic, symlink-safe, and excluded from API responses and normal metadata exports.

**Acceptance:** API/store tests prove Owner/Admin checks, malformed body rejection, no secret in response/audit/error, atomic replacement and delete, unsafe path/mode refusal, discovery before activation, preserved local fallback on invalid provider settings, and safe concurrent provider reconfiguration during active turns.

### Task 3: Gate external data and map feature tools to permissions

**Files:**
- Modify `homeos/internal/assistant/client.go` and `openai_compatible.go` to support per-request tool subsets.
- Modify `homeos/internal/api/assistant.go` and `assistant_test.go` to carry explicit external-data scopes and filter tools before a cloud call.
- Modify `homeos/api/openapi.yaml` and `homeos/docs/OPERATIONS.md`, `SECURITY.md`, and `ASSISTANT.md` to specify provider disclosure, consent fields, stored-secret behavior, and current module coverage.

**Required behavior:** Cloud calls receive only the prompt and tools explicitly permitted for that request. Tools declare a data class and required HomeOS permission; default cloud scope is empty. Private cameras, smart-home state/control, household identity/calendar/contact data, logs, backups, credentials, and destructive operations are denied to cloud models unless a narrowly specified request consent and confirmation contract exists. Authorization is rechecked at tool execution. Models never receive privileged host operations. Preserve direct-request checks and one state-changing operation maximum.

**Acceptance:** Tests prove default cloud requests cannot call household-sensitive tools; explicit allowed scopes expose only matching tools; revoked permissions deny during execution; untrusted tool output remains data; no prompt/results/keys enter HomeOS audit or operational logs; local Ollama retains its existing behavior.

### Task 4: Extend the assistant through existing feature contracts

**Files:**
- Modify `homeos/internal/api/assistant.go` and `assistant_test.go` for feature-specific typed tools.
- Extend the existing API/worker/Minecraft/Atlas package tests for each added tool.
- Modify OpenAPI and operator docs with each tool's scope, input/output limits, side effects, and failure result.

**Required behavior:** Add only operations backed by implemented HomeOS APIs/services. Start with read-only public Atlas cache summaries and worker inventory/status; add Minecraft server control only through existing confirmed authenticated HomeOS routes and fixed HostRPC operations. Use existing durable queues for long actions, never claim completion from an accepted/queued response, and never bypass existing app backup, catalog, retention, or data-governance workflows.

**Acceptance:** Each feature tool has a permission-denial test, bounded output test, audit test, stale/revoked authorization test, and explicit error test. Features without a safe server contract remain clearly reported as unsupported.

---

## Block 2: Optional Oracle offload and Minecraft server runner

**Deliverable:** Add an owner-operated remote compute target for an explicitly selected Minecraft Java server, with secure pairing, one-writer world migration, rollback, and a genuine target-VM qualification. Keep Bedrock unsupported on ARM Oracle shapes unless a separately qualified x86 target is selected.

### Task 1: Define and implement the remote runner protocol

**Files:**
- Create `homeos/internal/minecraft/remote/` protocol and controller packages with tests.
- Create a separate `homeos/cmd/homeos-minecraft-runner/` executable and package tests.
- Modify `homeos/internal/api/server.go`, `minecraft` route files, `store` migrations, and `homeos/api/openapi.yaml` for owner-scoped enrollment, inventory, lifecycle, and job status.
- Modify Debian package files under `homeos/deploy/` only for the unprivileged, fixed-operation node service and required systemd hardening.

**Required behavior:** One-use owner-bound pairing, per-node key stored on the node, signed HTTPS requests without redirects/proxies, fixed capability contract, lease/idempotency protection, owner pause/revoke, bounded heartbeat, and only explicit server-runner lifecycle/status/backup operations. Do not use OCI tenancy keys inside HomeOS. Do not reuse the existing text worker as a general remote executor.

### Task 2: Add stop-transfer-verify-cutover and reverse migration

**Files:**
- Modify the remote controller, node job/state store, Hearthside integration, Minecraft backup and recovery contracts, and OpenAPI.
- Add migration/fault-injection tests for source-stop, snapshot, transfer, digest verification, target readiness, owner-confirmed start, interrupted copy, rollback, reverse migration, and duplicate/replayed requests.

**Required behavior:** Require source server fully stopped; create and verify a HomeOS backup; encrypt transfer in transit; transfer to staging; verify full content digest and target path safety; prepare target without starting; require explicit owner cutover; journal every irreversible transition; guarantee only one writable world copy; preserve backup and old target for rollback. Returning home requires the remote server stopped and a reverse snapshot.

### Task 3: Package and qualify Oracle Java target

**Files:**
- Modify `homeos/docs/MINECRAFT.md`, `WORKERS.md`, `OPERATIONS.md`, `SECURITY.md`, `RECOVERY.md`, `CHECKLIST.md`, and `PLAN.md`.
- Add reproducible deployment and verification scripts under `homeos/ops/` with dry-run mode, exact supported Ubuntu architecture, resource checks, firewall guidance, and cleanup verification.

**Acceptance:** Real owner-provisioned Oracle A1 VM in its home region, actual available free capacity, hardened Ubuntu ARM64, paired remote runner, Java server world transfer, real player join, graceful stop, encrypted backup, restore drill, reverse migration, idle/resource monitoring, firewall check, and confirmation that no paid resources were created. Document Oracle's free-tier limits and potential reclamation. If the OCI account/VM or real client is unavailable, leave the feature unqualified and do not advertise it as production-ready.

---

## Block 3: Existing release gaps, packaging, and full audit

**Deliverable:** Close every locally executable unchecked item in `CHECKLIST.md`, run all available qualification suites, build matched production packages, record external gates exactly, prepare the user's UI/UX handoff prompt, then perform an independent whole-project audit.

### Task 1: Finish existing household, app, worker, network, and data contracts

**Files:** Follow the current feature-specific plans/specs under `homeos/docs/superpowers/`; primary acceptance and release records are `CHECKLIST.md`, `PLAN.md`, `homeos/docs/OPERATIONS.md`, `SECURITY.md`, `DATA-GOVERNANCE.md`, `DATA-EXPORT.md`, `MINECRAFT.md`, `WORKERS.md`, and `homeos/api/openapi.yaml`.

**Work:** Finish remaining calendar/contact coordination, household portability and deletion semantics, Kavita production catalog gates, app egress edge cases, worker pooling and supported job/platform scope, Minecraft server-runner code/backup/recovery, maps/location/asset rights and data inventory, and remaining implementation plans and modules across the 47-area catalog. Remove no feature from the checklist without a verified disposition.

### Task 2: Run release qualification and build artifacts

**Work:** Run serial Go tests, repository vet, API/OpenAPI schema validation, systemd verification, Linux amd64/arm64 builds, package metadata/checksum/ELF checks, throwaway-signed catalog and Docker tests, and every available crash/recovery/network probe. Keep disposable state isolated and confirm cleanup. Install and test on the actual supported native Ubuntu device, including reboot, network ingress, real Java/Bedrock clients, backups/restores, resource peaks, and physical power-loss drills whenever the target and clients are available.

**Release conditions:** Production release/catalog signing must use the owner's protected release key; no throwaway test key may enter production. A release-ready claim requires all mandatory external gates, user review of checklist completeness, and the user's UI/UX integration. If any external gate cannot be run, record it as open rather than marking the release complete.

### Task 3: Final whole-project audit and UI/UX handoff

**Work:** Independently review source and tests against the 47-area feature catalog, OpenAPI, package contents, release docs, key/data paths, error handling, recovery, authorization, and actual checklist. Search for placeholders, disabled routes, stale docs, false verification claims, unsupported architecture claims, test-only production behavior, and untracked files. Re-run focused tests for findings, fix each code/doc mismatch, and repeat the audit. Produce the UI/UX prompt only after backend API contracts and acceptance evidence are stable.

---

## Execution record

- Block 1 began after the baseline full Go suite passed in Ubuntu 24.04 WSL.
- Historical `.191` source-qualification packages were built and verified but are superseded by `.194`; native Ubuntu and target-hardware qualification remain open.
- **Historical Block 1 source work (superseded by `.194`):** added and verified the OpenAI-compatible provider settings/API, model discovery, explicit one-turn cloud consent and per-category scope filtering. Expanded the assistant only through existing bounded contracts, adding app resource snapshots and admin capacity estimates alongside public Atlas summaries, Minecraft instance metadata, and owner-only worker inventory. Cloud remains opt-in/local-first; active turns are allowed to finish before provider disable returns, provider key routes are always `private, no-store`, and tool permissions recheck at execution. Added production transport-policy regression assertions. Fixed two test-only races exposed by the repository race run (Mealie mock counters and Minecraft subprocess cleanup). Focused AI/API tests, full serial `go test -p 1 -timeout=600s ./...`, full `go vet -p 1 ./...`, targeted assistant/API race tests, and OpenAPI YAML parsing pass in Ubuntu 24.04 WSL. A full race run exposed two test races which were fixed, but then exceeded its four-minute timeout in a later API migration test; the changed assistant tests and the two repaired tests pass individually under `-race`. The `.194` qualification pair includes the bounded provider/assistant work; no real Logfare/Coarena provider call or UI integration was attempted.
- Independent Block 1 audit found no cloud-scope bypass. It prompted the active-turn disable barrier, cache-control-on-error policy, and production transport-policy test above.
- Block 2 implementation design is concrete: use a separate fixed-operation Minecraft runner, do not reuse the general text worker, and never store OCI tenancy keys in HomeOS. No Oracle account or VM exists in this workspace. ARM Oracle A1 can only be a Java target unless an x86 shape is separately qualified; all live Oracle/free-capacity/gameplay/cost and one-writer migration qualification remains external.
- **Block 2 source groundwork added 2026-11-26; feature remains incomplete and unqualified:** implemented owner pairing-code issue, runner inventory and metadata state routes; signed candidate Ed25519/age-binding challenge and redemption; durable runner, pairing, nonce, placement, and immutable placement-job storage; opaque persisted protocol owner IDs; signed transfer-manifest/archive primitives; two-minute workload-bound start permits; and the pure single-writer placement state machine. `POST /api/v1/modules/minecraft/server-profiles/{profileID}/placement/initialize` records selected or nonselected ready profiles as local/stopped. A profile-bound Hearthside gate is called through fixed HostRPC operations; only the selected profile provisions or syncs the gate, and typed HomeOS profile selection writes the target snapshot after stopped-service verification. Local server control, backup, restore, profile update, and selection routes fail closed unless current placement is stable and local. The signed challenge/redeem endpoints share a bounded 12-per-minute TCP-peer limiter; forwarded-address headers are ignored, so reverse-proxy deployments still need ingress rate limiting.
- **Historical Block 2 diagnostic runner record; still not offload:** the Debian build recipe adds `homeos-minecraft-runner` and a separate unprivileged service. Root enrollment stores signing and age keys under a root-owned 0750 directory with a 0640 identity file readable only by the dedicated service group. The service is profile-pinned by a root-owned environment file and can send signed heartbeats, claim status/preflight jobs, and return only bounded results from fixed read-only probes. It cannot access the root HomeOS or Docker sockets and has no Minecraft control action. It requires a configured local profile ID and packaged build version. The `.194` qualification pair is current; owner installation, profile setup, physical pairing, and native-host/Oracle qualification remain open.
- **Independent placement API gap audit 2026-11-26:** the guarded store state machine, owner API route, and signed runner request verifier exist as separate pieces, but no production route calls `AdvanceMinecraftPlacement`; runner claims are still read-only and signed heartbeat state is diagnostic. `VerifyStartPermit` has no production caller or trusted signer selection. Hearthside's `stop-selected` socket has no HomeOS runner client. Do not expose generic caller-supplied transition evidence. The next safe vertical slice is a signed remote-stop operation bound to profile/workflow/epoch, with a verified stopped result before placement advances; transfer, start authorization, rollback, return migration, and real Oracle/gameplay acceptance still remain.
- **Historical gap audit before the 2026-11-27 remote-stop reconciliation work:** end-to-end remote execution lacked a production owner route, stop proof, backup/transfer endpoint, chunk transport, offload/return orchestration, rollback, and transfer journal. The owner-confirmed remote-stop and ambiguous-result reconciliation paths have since been implemented and are documented in `docs/MINECRAFT.md`; the world-transfer, remote-start, return, and migration-recovery workflow remains absent. There is no live OCI instance, real Java player acceptance, or qualification of Oracle free capacity/cost; never advertise pairing or remote stop as Oracle world offload. Native Ubuntu, actual workload, and single-writer acceptance remain release gates.
- **Historical runner/API verification update; `.191` is superseded by `.194`:** full `go test -p 1 -timeout=600s -count=1 ./...` and `go vet -p 1 ./...` passed in Ubuntu 24.04 WSL. Focused race runs passed for the runner command, runner node collector, runner client, deployment contracts, and the start-permit store regression. All qualification builds are unsigned and were not installed on a native Ubuntu host or Oracle instance. The runner requires an operator-provided profile ID and remains diagnostic-only.
- API, HostRPC, and Hearthside gate regression coverage includes signed challenge/redemption, runner authorization/replay, selected/nonselected initialization, current/replayed/remote placement refusal, profile-bound gate failure recovery, stopped-only profile selection including a stable remote current placement, and bounded pairing-rate behavior. At that historical record revision, `go test -p 1 ./internal/api -count=1` passed in Ubuntu 24.04 WSL. Full tests/vet, OpenAPI lint, and `.194` package checks now pass; previous read-only architecture reviews preceded later code and are not evidence that remote Minecraft offload is complete.
- This workspace has no Git repository, so changes are retained in the shared workspace and cannot be committed here.
- **Historical AI feature follow-on; included in later qualification packages:** extended the bounded assistant with redacted lifecycle-job status for callers holding app Read and app-backup inventory for callers holding app Manage. The cloud `app-backups` scope is independent from general app status, and backup contents, signing-key IDs, job error text, results, request keys, and actor identity are omitted. Focused API tests, the cloud-scope allowlist test, full repository Go tests/vet, and current-source package verification passed. This makes two existing operational workflows assistant-accessible; it does not make the assistant an unrestricted agent or integrate every feature domain.
- **Placement safety audit and fix 2026-11-26; semantic follow-up 2026-11-28:** `target-staged` now requires a verified `CandidateStaged` assertion and remote-stopped evidence bound to the exact backup; it does not mean the candidate has a runnable profile. Start authorization separately requires `TargetReady` and fresh stopped-target evidence. Abort requires both copies stopped and is routed through the active runner with a one-use node nonce. The generic placement transition API now rejects `ActionTargetStaged`; only the dedicated transaction that verifies the pinned signed target receipt can commit it. Pure state-machine regression coverage rejects readiness-only stage evidence and missing stop evidence; store coverage checks generic-path rejection and rollback of placement/job/nonce when the receipt audit fails. **This does not enable or qualify offload:** target profile preparation/start, return/rollback, Oracle, native target and gameplay acceptance remain open.
- **Hearthside RC.39 qualification 2026-11-26:** added a separate local `stop-selected` Unix socket behind a dedicated empty control group, distinct from the runner's signing/age identity group. It requires a matching root-owned `stopping-target` gate snapshot, holds the shared placement lock while stopping, checks both systemd state and the fixed Java cgroup, and cannot start or transfer data. The HomeOS runner still has no client call to this socket. Full WSL Hearthside tests pass (361 passed, 1 skipped, 9 upstream tarfile deprecation warnings); RC.39 package and source archive checksums and packaged/source parity pass. Native systemd behavior, restarting an already-running runner to refresh supplementary groups, actual HomeOS integration, gameplay, and target-resource acceptance remain open.
- **Historical package documentation work (superseded by `.194`) 2026-11-26:** HomeOS now packages `docs/ASSISTANT.md`; its package verifier checks every shipped operator document against source. Fresh matched `.191` qualification packages are built and verified for amd64 and arm64 with checksum sidecars, architecture metadata/ELF checks, exact packaged-document parity, and systemd/maintainer-script checks. They are unsigned and uninstalled. Hearthside RC.39 is also an unsigned qualification candidate, not a production release; no UI/UX implementation was added.
- **Block 3 coverage map 2026-11-26:** added `research/catalog-implementation-map-2026-11-26.md`, which traces all 47 curated feature areas to current code/evidence, plans, local gaps, and external gates. The map counts 1 implemented, 31 partial, 7 research-only, and 8 with no feature-specific implementation; it does not satisfy the still-open per-area file-map plans or implementation requirements. `CHECKLIST.md` now points to the map without closing those broader rows.
- **Earlier bounded assistant follow-on status (superseded by the later verification record):** added owner-only, redacted worker-job status under the explicit `workers` cloud scope and began a Minecraft server-backup summary under the existing `minecraft` Read scope. The worker-job focused tests passed. The Minecraft summary returns at most 12 IDs/sizes/timestamps and omits backup names, locations, paths, and contents; its focused test is awaiting integrated API tests after worker-pooling changes stabilize. The OpenAPI YAML parses with the expanded tool enum. Neither feature is in the already-built `.191` packages.
- **Disposable Docker checks 2026-11-26:** three WSL tests passed: two-volume backup restore, update health rollback, and update process-crash rollback. The current-source Syncthing import-recovery test reached the host-status phase inside a private mount namespace, then failed because the required app-egress socket is inactive; the attempted restore CLI rerun was blocked by its prior test journal and was not repeated. Exact test-created journals and resources were cleaned, Docker inventory matched its baseline, and installed units/database were unchanged. Native qualification and an isolated egress-helper test path remain open.
- **Historical worker-pooling implementation status (superseded by the completed record below):** the capability-pooling spec and file-map plan are complete. Version-40 schema/migration, pool create/read/cancel store paths, eligible atomic claims, retry reassignment, and pause/revoke handling are being implemented and tested; API integration and full repository verification remain pending. Pooling stays limited to explicitly selected same-owner devices and five existing deterministic text jobs, with no Minecraft or resource telemetry.
- **Earlier Block 3 package qualification (superseded by `.194`) — 2026-11-26:** capability-based pooling is implemented and tested for the five documented fixed text jobs; see the completed implementation record in `2026-11-26-worker-capability-pooling.md`. The full serial Go test suite, full repository vet, API/deploy tests, OpenAPI lint, and `.193` package verification passed. `.193` predates the new notification summary and test-only app-backup socket seam.
- **IPv6 special-prefix regression coverage — 2026-11-26:** added IANA-backed unit assertions for IPv6 non-global destination prefixes and extended the disposable Docker packet matrix for the DNS64 well-known translation range; the Ubuntu 24.04 WSL packet test and `go test ./internal/appegress` passed. Public IPv6 routing and native IPv6 firewall/systemd qualification remain open.
- **Syncthing recovery harness follow-up — 2026-11-26:** added a test-tagged egress-socket override and isolated temporary no-op server, which can satisfy the backup CLI's typed network-assignment check without activating HomeOS services or writing production policy. Its first opt-in test attempt stopped at a temporary registry-directory permission check before starting the fake socket. During investigation, read-only Docker inspection showed the pre-existing default bridge ID had changed; WSL systemd journal entries show repeated orderly Docker stop/start cycles, but do not identify the external initiator. The current default bridge has its normal `172.17.0.0/16` subnet/gateway and no attached endpoints. Three stopped containers, two volumes, and one network with the unique test-project name and labels were verified as test-created and removed. No test journals remain; HomeOS services, production DB, egress socket/registry, and firewall rules remain unchanged. The Syncthing import-recovery check remains unqualified and was not retried while Docker stability is uncertain.
- **AI notification summary — 2026-11-26:** added `summarize_notifications`, available only with global Read and bound to the signed-in OIDC subject. It queries 21 rows to derive a maximum 20-entry aggregate, redacts all IDs/source IDs and individual read timestamps, maps unknown event types to fixed `other`, and requires its own per-turn `notifications` cloud-consent scope. API tests seed notifications for two different subjects and prove the assistant sees only its caller's count; they also check device-revocation reauthorization, scope isolation, duplicate-scope rejection, and serialized redaction. Projection and API tests pass under `-race`; the complete serial Go suite and full repository vet pass. Docs/OpenAPI describe every fixed bucket and sample semantics; Redocly validates all 131 operations.
- **Current `.194` qualification package pair — 2026-11-26:** amd64 SHA-256 `7f3e381d0758c0ae4cf394d20b7d1f1648756463282fc37b599ef635b552de8c`; arm64 SHA-256 `df61d330c4e8d88e841f243b2b86b035921bc648a3120d73932c0769c51d4d4d`. Package verification passes for checksums, Debian metadata, x86-64/AArch64 ELF, exact packaged-document parity, maintainer scripts, and systemd. The packages are unsigned and uninstalled. The test-only socket override is build-tag restricted; the production socket remains fixed. Native Ubuntu, physical workers, real Minecraft gameplay, live Oracle execution, production signing, owner acceptance, and UI integration remain external gates; remote Minecraft offload is still not an operational workflow.
