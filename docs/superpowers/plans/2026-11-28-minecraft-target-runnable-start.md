# Minecraft Target Runtime and Start Implementation Plan

> **For agentic workers:** Execute the tasks in order, keeping the single-writer invariant and owner-confirmed scope intact. Each task ends with focused verification before later tasks consume its interface.

**Goal:** Turn the signed, inactive Hearthside candidate into a target-local ready profile and support one owner-authorized Minecraft start on that target, committing remote ownership only after Hearthside proves readiness.

**Architecture:** Keep the HomeOS `profileId` as the stable workload identity and bind the target's deterministic candidate ID as a separate `targetProfileId`. Carry a strict signed runtime contract from the source Hearthside profile through transfer and staging. Existing import protocol v3 and receipt v2 prove only an installing candidate. New protocol v4 performs bounded no-select target preparation under the same exact staging gate, then returns receipt v3 with `targetProfileId`, runtime-contract digest and measured memory. HomeOS persists that ID only after verifying the complete signed receipt. Then require an owner-confirmed HomeOS transaction, a two-minute Ed25519 one-use permit, synchronized local start fencing and network cleanup, a fixed runner start operation, durable target permit consumption, and exact readiness proof before the state machine records remote ownership. Any uncertain side effect leaves local starts blocked until reconciliation.

**Tech Stack:** Go, SQLite, Ed25519, age, HTTP(S), fixed Unix sockets, Python 3, systemd, pytest.

## Global Constraints

- Treat HomeOS `profileId` as a stable workload identity and the target Hearthside candidate ID as a distinct `targetProfileId`; never silently overwrite an existing target profile.
- Never start or select a target candidate during transfer receipt verification or profile preparation.
- A start permit binds owner, workload profile, target profile, target ID, start location, job ID, epoch, issue time, expiry, and signing-key ID; its lifetime must not exceed two minutes.
- Commit remote ownership only after exact target identity, permit consumption, stopped local source, running target process, and Hearthside readiness are independently verified.
- Install and verify the local start-blocking placement gate and remove local network mappings before issuing or returning a target-start permit.
- On lost or ambiguous responses, retain the migration fence, backups, and encrypted transfer; never guess which server is authoritative.
- HomeOS must not hold OCI tenancy credentials or provision, bill, or delete OCI infrastructure. The owner-provisioned OCI VM remains an optional unqualified target until its acceptance run passes.
- Do not invoke arbitrary shell commands, arbitrary paths, caller-supplied systemd units, or unconstrained JVM arguments through the API or runner socket.

---

### Task 1: Bind source runtime metadata into the signed export

**Files:**
- Modify `homeos/internal/minecraft/remote/transfer.go` and `transfer_test.go` for the next strict manifest version and its canonical signed runtime fields.
- Modify `homeos/internal/api/minecraft_transfer_export.go` and tests to include runtime data returned by the fixed Hearthside backup operation in the signed manifest and export intent.
- Modify `Minecraft server/launcher/serverkit.py` to derive runtime metadata only from the validated selected `profiles.json` entry.
- Modify `Minecraft server/launcher/target_import.py` and `Minecraft server/homeos_adapter/target_import_socket.py` to strictly parse and bind that metadata.
- Update `homeos/api/openapi.yaml` and `homeos/docs/MINECRAFT.md` for the manifest version and compatibility boundary.

**Interfaces:**
- The signed runtime contract contains exactly `softwareFamily`, `gameVersion`, `softwareVersion`, `javaMajor`, `launchKind`, `entrypoint`, and `entrypointSha256`.
- `launchKind` is exactly `jar` or `argfile`. Hearthside derives Java arguments as `[-jar, entrypoint, nogui]` or `[@entrypoint, nogui]`; no source-provided shell or arbitrary argument list crosses the trust boundary.
- The profile ID and source backup tuple remain bound to the same owner-confirmed export. The target validates the entrypoint as a relative regular file beneath the candidate directory and rechecks its SHA-256 before readiness.
- Older manifest versions remain readable for validation and recovery but cannot prepare a runnable target profile.

- [x] Add canonical-manifest tests for valid jar and argument-file contracts, unknown fields, unsupported family/version/Java major/launch kind, unsafe relative paths, and entrypoint digest mismatch.
- [x] Extend source backup metadata to report only the exact active ready profile's validated runtime family, game/software version, Java major, launch kind, entrypoint, and entrypoint digest; test registry mismatch and symlinked/missing entrypoints.
- [x] Sign the exact runtime contract in manifest v3 and persist it in the export intent; test that changing any runtime field breaks the signature and retries recover the exact original contract.
- [x] Carry the validated runtime contract in target-import protocol v3; reject protocol/body size overflow and manifest/receipt identity disagreement.
- [x] Run focused Go transfer/export tests, focused Hearthside backup/import/socket tests, the complete Go and Hearthside suites, and parse OpenAPI YAML.

### Task 2: Prepare and attest a target-local ready profile

**Files:**
- Modify `Minecraft server/launcher/target_import.py` to prepare the candidate after safe extraction, journal readiness and exact retry, then sign a v3 ready receipt.
- Modify `Minecraft server/launcher/profile_manager.py` to add a no-select, exact-retry registration path for the deterministic target candidate and strict ready-profile metadata.
- Add a focused target-profile preparation helper to verify the installed Java major, bounded resource budget, explicit EULA/config, entrypoint, and managed heap arguments without downloading or replacing the transferred world.
- Extend `Minecraft server/homeos_adapter/placement_gate.py` and `target_import_socket.py` with protocol v4 stage-and-prepare handling under the existing placement plus exclusive mutation locks and exact `staging-target` tuple. Preserve protocol v3 installing-only recovery.
- Modify Hearthside target-attestation Python/Go schemas and tests to preserve v2 as installing-only evidence and sign v3 `targetProfileId`, ready state, runtime-contract digest, measured memory, and candidate-tree digest.
- Modify `homeos/internal/minecraft/remote/placement.go`, `homeos/internal/store/minecraft_target_stage.go`, API response, and tests to persist `targetProfileId` only when the v3 ready receipt is verified; keep v2 stage receipts unable to authorize start.

**Interfaces:**
- `targetProfileId` equals the exact deterministic `candidateId` and remains distinct from source `profileId`.
- The candidate profile directory remains `profiles/<targetProfileId>`; registration uses `status=ready` only after all checks pass. The active profile ID and symlink remain unchanged.
- The first ready slice supports only a measured installed Java 25 runtime; unsupported source majors remain installing until their runtime is actually provisioned. Target memory is bounded by the 3,600 MiB service high limit and measured available memory, preserves at least 1,024 MiB for the host, and fails if less than 1,024 MiB can safely be assigned.
- `target-staged` may record a legacy v2 inactive candidate with no `targetProfileId`, but cannot authorize start. New protocol-v4 import returns `target-staged` only after a signed v3 ready receipt; only that receipt sets `TargetReady` and the exact `targetProfileId`.

- [x] Write filesystem/registry transaction tests for exact retry, existing profile ID collision, changed candidate tree, invalid runtime contract, low memory, missing Java, EULA mismatch, failed registry write, and crash recovery.
- [x] Register the candidate with the target-local ID without changing `active_id` or `active-server`; verify the existing default profile and all sibling data remain unchanged.
- [x] Sign and verify the ready-state receipt across Python and Go using the same canonical vector and bind it to the owner pin, transfer, export intent, stopped placement, and target-local profile ID.
- [x] Update the target-stage atomic store transition and API response to persist and return the exact `targetProfileId`; add migration and idempotent-replay tests.
- [x] Run focused Hearthside target-import/attestation tests (86 passed), HomeOS target-stage store/API suites, and focused race tests for remote/runnerclient/runnernode plus selected target-stage store/API cases. A broader store race run hit its 10-minute limit in `TestResourceSampleMigrationAndQueryPagination`; no race was reported before timeout.

### Task 3: Add owner-confirmed target-start authorization and local fencing

**Files:**
- Modify `homeos/internal/minecraft/remote/permit.go`, `placement.go`, and tests to bind `targetProfileId` in start permits and transition evidence.
- Modify `homeos/internal/store/minecraft_placement.go` and `minecraft_remote_jobs.go` to atomically create the remote-start placement job, compare-and-swap the placement, consume idempotency/nonce state, and persist the signed permit.
- Add `homeos/internal/api/minecraft_placement_target_start.go` and tests for the owner-only exact-confirmation endpoint and status/retry behavior.
- Modify `homeos/internal/hostrpc/protocol.go`, client, server, and tests to expose only typed placement-gate synchronization and local network-mapping removal operations.
- Modify `homeos/internal/hosthelper` or its existing equivalent to remove only the exact HomeOS-managed local mappings for this profile and to fail closed on unknown mapping state.
- Update `homeos/internal/api/server.go` and `homeos/api/openapi.yaml` to register/document the endpoint.

**Interfaces:**
- Owner apply requires device proof, CSRF, exact target/workload confirmation, expected placement revision and epoch, and an idempotency key.
- The durable workflow first records a start-preparation job. HomeOS synchronizes a root-owned local gate that denies local starts and removes/verifies the exact local firewall/UPnP mappings. Only then may one transaction advance to `target-start-authorized`, increment epoch, persist the exact signed permit, and enqueue the runner operation.
- If fencing or mapping cleanup is uncertain, no permit is issued; the source remains stopped and the placement remains non-startable until an exact retry or owner reconciliation.

- [ ] Test wrong owner/device, stale revision/epoch, changed idempotency body, missing candidate binding, active source process, active local mappings, gate-write failure, cleanup failure, lost helper response, nonce replay, and exact retry.
- [ ] Add crash-order tests proving there is no path that issues a permit before both gate synchronization and local mapping removal are confirmed.
- [ ] Verify the generated permit signature, exact target/workload IDs, epoch increment, two-minute maximum lifetime, durable job link, and audit record in one transactional flow.
- [ ] Run focused store/API/host-RPC race tests and OpenAPI parse.

### Task 4: Consume the permit on Hearthside and prove target readiness

**Files:**
- Modify `Minecraft server/homeos_adapter/placement_gate.py` to store and atomically consume an exact one-use target-start permit while checking workload `profileId`, target-local `targetProfileId`, target ID, job, epoch, expiry, and root-owned gate state.
- Modify `Minecraft server/homeos_adapter/runner_control_socket.py` to add one strict `start-selected` operation for the bound ready target profile; keep existing stop/status operations unchanged except for both profile identities.
- Modify `Minecraft server/launcher/serverkit.py` and a focused start helper to acquire the existing placement/mutation locks, select only the exact ready candidate, start only the fixed Hearthside unit, and return typed readiness evidence after systemd, Java cgroup, RCON, and expected profile identity checks.
- Modify `Minecraft server/scripts/run_active_profile.py`, systemd units, and tests so only the consumed permit can admit this remote target start and ordinary local start remains denied.
- Modify HomeOS runner protocol/client/CLI/service to verify and execute only the signed `start-selected` operation and report exact target readiness; keep network and file access constrained to the configured HomeOS origin and Hearthside socket.

**Interfaces:**
- Hearthside validates the HomeOS signature through the fixed local root helper before presenting the permit to the placement gate; the gate persists the permit ID and epoch before systemd start.
- The same permit cannot start a second server or be replayed after process exit. The active Hearthside profile must equal `targetProfileId`; the logical workload `profileId` must match the permit and durable HomeOS gate.
- The target returns only fixed fields: target ID, logical profile ID, target profile ID, job ID, epoch, consumed permit ID, service state, Java-process state, RCON readiness boolean, and bounded result code.
- HomeOS commits `target-started` and `activeLocation=remote` only after the signed result matches all stored identities, current epoch, permit, local stopped proof, and readiness evidence.

- [ ] Test expired, replayed, wrong-key, wrong-profile, wrong-target, wrong-job, wrong-epoch, and altered-signature permits; verify no systemd start is attempted on rejection.
- [ ] Test candidate/profile ID collision, target active symlink mismatch, missing entrypoint, process starts but RCON fails, systemd timeout, process exits during readiness, and duplicate runner delivery.
- [ ] Test response loss after permit consumption and after Java start; ensure HomeOS remains fenced and reports `uncertain` until an exact status reconciliation proves stopped or ready-running state.
- [ ] Run the Hearthside full Python suite and HomeOS focused Go/race/vet suite after the protocol changes.

### Task 5: Recoverability, release record, and external qualification boundary

**Files:**
- Modify `homeos/internal/store`/API reconciliation and `Minecraft server/homeos_adapter/placement_gate.py` only for journaled exact state repair; never infer stopped state from a timeout.
- Modify `homeos/docs/MINECRAFT.md`, `homeos/docs/RECOVERY.md`, `homeos/deploy/PACKAGE.md`, `Minecraft server/docs/user/RELEASE-STATUS.md`, and `CHECKLIST.md` with the exact start/cutover boundary and operator recovery steps.
- Update both package version builders/manifests and release metadata for the matched HomeOS/Hearthside source-qualification pair.

- [ ] Add recovery tests for every durable boundary: before permit, after gate sync, after network cleanup, after permit commit, after target permit consumption, after process spawn, after RCON readiness, and after HomeOS commit.
- [ ] Keep transfer/source backups until remote readiness and explicit owner acceptance; no automatic cleanup is permitted before a later audited cleanup design.
- [ ] Run the complete serial HomeOS Go suite, repository-wide `go vet`, Hearthside full suite, focused race suites, OpenAPI parsing, matched amd64/arm64 build and package verification, Debian metadata/checksum checks, and source ZIP checksum/CRC verification.
- [ ] Record all artifact hashes and sizes, mark builds unsigned/uninstalled, and list native Ubuntu, owner-provisioned OCI capacity/free-tier, live transfer, real Java joins, return-to-local, power-loss, and production-signing checks as external release gates.

## This plan does not close

Completing this plan would enable an owner-confirmed first remote start after staging; it would not complete return-to-local byte transfer/import, rollback to an alternate writable copy, transfer-consumption cleanup, automatic Oracle VM provisioning, generic app migration, universal AI integration, native/real-world qualification, production signing, or UI/UX. Those remain separate HomeOS requirements.
