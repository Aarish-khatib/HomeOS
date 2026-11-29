# Minecraft inactive target profile preparation design

**Status:** Implemented in HomeOS `.219` and Hearthside RC.49 source-qualification artifacts. Hearthside prepares and registers the exact runtime-matched candidate as ready without selecting it or starting Minecraft; HomeOS validates and persists the signed ready receipt and exact target profile ID. The full HomeOS and Hearthside suites, package checks, OpenAPI parse, and current-source disposable-Docker app backup/restore/import-recovery check pass in Ubuntu 24.04 WSL. Artifacts remain unsigned and uninstalled. A separate owner-confirmed target-start, exact target status/stop attestation, and single-writer cutover workflow remains required.

## Scope and trust boundary

The current import verifies an encrypted backup, extracts a deterministic candidate, checks its signed entrypoint, and signs an `installing` receipt. That receipt proves only that an inactive candidate exists. This design adds a preparation step under the same exact `staging-target` gate and locks. It must not change the active profile, create an active-server link, start systemd, or claim that the target is authoritative.

The source HomeOS transfer manifest v3 remains the only source of the workload runtime contract: software family, game version, software version, Java major, launch kind, relative entrypoint, and entrypoint digest. Target profile ID equals the deterministic candidate ID and remains distinct from the logical HomeOS profile ID. The target never evaluates source-provided shell commands or arbitrary JVM argument lists.

## Target preparation

1. Reopen the exact completed candidate and import journal without following symlinks. Recheck owner, logical profile, target, job, epoch, transfer, manifest digest, backup tuple, candidate identity, complete tree digest, and signed entrypoint hash.
2. Probe only `/opt/minecraft-server-kit/java/current/bin/java` with a fixed bounded `-version` invocation and timeout. The measured Java major must match the signed runtime contract. The first implementation supports only the installed and measured Java 25 runtime; other source Java majors remain staged-only until their target runtimes are installed and qualified.
3. Compute the heap budget from the Hearthside service limit (`MemoryHigh=3600M`, `MemoryMax=4200M`), current cgroup allowance, and `/proc/meminfo`. Preserve at least 1,024 MiB for the host, cap the profile at 3,600 MiB, round down to a 256 MiB boundary, and fail if less than 1,024 MiB remains. Do not trust source-provided memory values or active JVM flags.
4. Require a bounded regular, non-symlink `eula.txt` that contains an explicit `eula=true`, and require a valid bounded `server.properties`. Preserve the transferred world and server properties. Preserve the original bounded `user_jvm_args.txt` bytes in a target-owned sidecar, then atomically write the fixed target heap arguments; do not execute flags from the source file. Fsync the file and containing directory.
5. Construct a strict profile record from the signed runtime contract, measured Java major, computed memory, deterministic candidate ID, fixed launch form, and `status=ready`. Register it with an idempotent no-select profile-registry operation. An exact retry succeeds; a conflicting existing ID fails. `active_id` and `active-server` must remain byte-for-byte/inode-identical.

## Durable publication and receipt

The per-candidate import journal moves to a new schema that records the exact prepared profile and readiness phase. Preparation is retryable after crashes before or after atomic registry publication. A ready registry row is accepted only when its exact record, candidate marker, runtime probe result, entrypoint digest, and tree digest match the durable journal. `_write_registry` fsyncs both the temporary registry and state directory. Existing schema-1/2 import journals and installing receipts remain readable, but cannot claim target readiness.

Hearthside issues target-stage receipt v3 only after all readiness checks and registration succeed. It retains the existing exact source/transfer/placement/backup tuple and adds `targetProfileId` (equal to `candidateId`), `candidateState=ready`, `runtimeContractSha256`, `memoryMiB`, candidate-tree SHA-256, and the inactive-service assertion. The runtime-contract digest uses canonical JSON over exactly the seven manifest runtime fields. Python and Go share a deterministic canonical JSON and Ed25519 vector. Receipt v2 remains valid only as staged/inactive evidence and cannot authorize a target start.

HomeOS verifies the pinned target signature, exact transfer manifest/runtime, durable import intent, current stopped placement, runner nonce, and idempotency binding in one store transaction. It persists the exact `targetProfileId` in the placement JSON. `CandidateStaged` and `RemoteStopped` remain distinct from `TargetReady`; only a verified v3 ready receipt provides `TargetReady`. The generic placement transition API cannot commit target-stage receipts. Start authorization must bind the persisted target profile ID and require fresh target-ready and stopped evidence.

## Failure and retry rules

- A missing or mismatched Java runtime, unsafe or absent EULA/config, low memory, entrypoint mismatch, active service, changed candidate tree, registry ID conflict, symlink, write/fsync failure, or unknown journal state leaves the candidate inactive and blocks its ready receipt.
- Before registry commit, retry only from the exact journaled candidate and prepared profile. After registry commit, exact retries verify the same registry row and never select it.
- If HomeOS receipt submission is lost, Hearthside returns the exact durable receipt on retry; HomeOS commits the same target profile ID and idempotent placement result. The candidate and encrypted transfer remain retained.
- No path automatically starts Java, changes `active_id`, deletes the source backup, removes transfer ciphertext, or provisions Oracle.

## Verification

Tests cover Java-version mismatch and timeout, memory boundaries and malformed cgroup/meminfo, EULA false/missing/symlink, unsafe/malformed server properties, source JVM-argument preservation and fixed-heap replacement, entrypoint/tree changes, exact registration retry, profile-ID collision, unchanged active ID/link, registry fsync failure, crashes around prepared journal/marker/registry/receipt publication, signed receipt substitution, HomeOS transfer/placement binding, exact replay, and refusal to start from an installing/v2 receipt. Run full Hearthside tests, HomeOS Go tests, focused race/vet, OpenAPI parsing, matched amd64/arm64 package and payload verification. Native Java start, player joins, Oracle capacity, and network qualification remain external release gates.
