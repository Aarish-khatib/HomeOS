# Minecraft Forge and NeoForge installation

## Goal

Extend the HomeOS client engine so official Forge and NeoForge versions can be installed, launched, and imported from client-side Modrinth packs while preserving the engine's bounded download, private staging, profile isolation, and rollback rules.

## Approaches

1. **Reuse the pinned XMCL workflows directly.** This has broad loader compatibility but its normal Node runtime executes processor Java with inherited environment and host filesystem access.
2. **Reimplement loader formats and processors.** This creates a smaller trusted core but duplicates complex and changing installer formats and patch logic.
3. **Reuse pinned XMCL parsing/workflows behind a HomeOS runtime.** Keep its MIT-licensed format handling, route processor execution through an isolated process boundary, reuse HomeOS artifact verification and publication, and reject installers the constrained runtime cannot safely handle. This is selected.

## Design

- Retain the current exact XMCL source pin and license records. Use official Forge and NeoForge sources for version metadata and installer artifacts; never use ad endpoints or mirrors for installer binaries.
- Execute all installer processor commands as the current unprivileged user inside Bubblewrap (`bwrap`) with new mount, PID, IPC, UTS, and network namespaces; a read-only system/runtime view; no inherited environment; and a bounded wall-clock deadline. The Minecraft stage is an overlay lower layer, so the processor cannot write to it directly. All writes go to a private upper directory on tmpfs and are merged back only after a successful exit, with a 1 GiB total-byte ceiling, 50,000-file ceiling, and regular-files/directories-only policy. Require a user systemd manager with unified cgroups to enforce `MemoryMax=2G`, `MemorySwapMax=0`, `TasksMax=64`, `CPUQuota=200%`, and `RuntimeMaxSec` no greater than 300 seconds. Fix the JVM common ForkJoinPool parallelism at two alongside `-XX:ActiveProcessorCount=2`, and discard installer-supplied overrides for either setting. This avoids Java 21's thread-per-task fallback in the current NeoForge jar processor when the common pool would otherwise have parallelism one. Keep the 2 GiB memory cap, zero swap, 200% CPU cap, and five-minute runtime cap. Keep the whole Java runtime read-only inside the sandbox. Never run installer processors with shell expansion, host-helper privileges, or network access. If systemd cannot confirm processor termination, retain the scratch directory for safe manual cleanup rather than remove files still in use.
- Validate sandbox prerequisites before downloading or mutating a profile. If namespaces, cgroup limits, or required mounts cannot be established, fail closed and leave the active profile untouched. There is no unsandboxed fallback.
- Resolve official game/loader metadata into an immutable bounded install plan. Bind every artifact to an approved HTTPS origin, declared size, and cryptographic digest; when upstream only provides SHA-1, require a pinned-origin bounded sidecar lookup and verify downloaded bytes before use.
- Run XMCL's modern or legacy Forge/NeoForge install workflow only against a fresh private staging root through a custom runtime adapter. Validate generated JSON, profile inheritance, selected loader coordinates, classpath references, and required outputs before atomic activation. Preserve user-owned files and existing profiles.
- Extend the existing nonvisual Modrinth client-pack import to recognize Forge and NeoForge dependencies, install their exact loader versions in the same stage, and then copy the exact inspected pack files and overrides. Keep optional-file selection, provenance, and no-replace publication behavior.
- Add loader-specific launch validation so a profile can only launch when its manifest proves the expected Minecraft and loader versions. Launch retains the existing descriptor-pinned Java/cwd path and per-instance lock.
- Initial processor execution support is Linux x86-64, matching the existing race-resistant filesystem and child-launch adapters. Other platforms must return a clear unsupported-platform result; they must not silently run processors without the sandbox.

## Failure and recovery

- Download, parse, processor, output-validation, timeout, and sandbox failures delete only the transaction's private stage and preserve the currently active instance.
- A processor cannot reach public/private networks, the account credential store, arbitrary home directories, or host services. It can write only to the per-run tmpfs overlay; only bounded regular-file changes are merged into the private game stage after success. Tmpfs availability, systemd/cgroup setup, namespace support, or output-policy failures stop the install before active-profile publication.
- Resource count, response size, archive expansion, artifact count/size, and total installation size remain bounded by the existing engine limits. Java processor execution has the systemd-enforced wall-clock, memory, swap, task, and CPU limits stated above.
- The launcher reports a sanitized failure category and transaction identifier; raw command output is bounded and must not include credentials or environment values.

## Verification

Cover command construction, environment clearing, network/filesystem isolation, tmpfs-only writes and output ceilings, timeout cleanup, unsupported-platform behavior, malformed/hostile installer metadata, official-origin and digest validation, Forge/NeoForge version binding, processor outputs, atomic publication, failure rollback, Modrinth optional-file and override integrity, and loader-specific launch validation. Qualify at least one current Forge and one current NeoForge client install/launch in a disposable Linux environment before claiming end-to-end support. A plan-only resolver is not completed installation support.
