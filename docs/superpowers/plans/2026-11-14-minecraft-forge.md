# Minecraft Forge and NeoForge Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Safely install, launch, and import current Forge and NeoForge client profiles through the HomeOS Minecraft engine.

**Architecture:** Reuse the pinned XMCL loader parsers/workflows through a HomeOS-owned runtime adapter. Execute processors inside a no-network Bubblewrap sandbox with the stage as a read-only overlay source and a tmpfs-backed writable upper layer. Merge only successful regular-file and directory output within fixed byte/file ceilings, then publish through the existing race-resistant activation path.

**Tech Stack:** TypeScript/Node 20+, pinned MIT XMCL packages, Linux x86-64 native safe-fs adapter, Bubblewrap, official Forge/NeoForge metadata, existing Modrinth inspector.

## Global Constraints

- Installer processor execution has no network access. The input stage is read-only; writes stay in private tmpfs scratch and only successful bounded regular-file/directory output is merged into the stage.
- No shell, inherited environment, host-helper privilege, or unsandboxed fallback is permitted.
- Every remote artifact has an approved HTTPS origin, bounded size, and verified digest before activation.
- Existing profile targets are never replaced; activation remains atomic and rollback removes only transaction-owned paths.
- Linux x86-64 is the only initial platform for processor execution; unsupported platforms fail closed.
- UI/UX is out of scope; implement engine APIs and operational prerequisites only.

---

### Task 1: Add processor sandbox command policy

**Files:**
- Create: `minecraft/client-engine/src/processor-sandbox.ts`
- Create: `minecraft/client-engine/test/processor-sandbox.test.ts`
- Modify: `minecraft/client-engine/package.json`

**Interfaces:**
- `SandboxJavaOptions { workRoot: string; javaExecutable: string; timeoutMs?: number; scratchRoot?: string }`.
- `runSandboxedJava(command: { executable: string; args: string[]; cwd?: string; env?: Record<string,string> }, options: SandboxJavaOptions): Promise<void>`.
- `buildSandboxCommand(command, options)` returns a fixed executable (`bwrap`) and argument vector; it rejects paths outside the work root, unsafe Java locations, malformed arguments, and configured limits outside policy.

- [x] Test sandbox argument construction, fixed mounts, namespace flags, cleared environment, path rejection, and strict timeout bounds; Linux smoke also verified a Java-created file is merged from the tmpfs overlay after success.
- [x] Implement no-shell process execution, cleared processor environment, no-network namespaces, read-only runtime/system binds, tmpfs-only overlay writes, bounded output merge, timeout handling, and confirmed systemd stop before scratch cleanup.
- [ ] Verify network/home isolation, timeout and output-limit cleanup, unsupported-platform behavior, and resource limits on a native supported Ubuntu host.

### Task 2: Add the Forge workflow runtime adapter

**Files:**
- Create: `minecraft/client-engine/src/forge-install.ts`
- Create: `minecraft/client-engine/test/forge-install.test.ts`
- Modify: `minecraft/client-engine/src/artifact-plan.ts`
- Modify: `minecraft/client-engine/src/install.ts`

**Interfaces:**
- `listForgeLoaderVersions(gameVersion, options)` returns a bounded exact-version catalog from the official Forge page and direct Maven coordinates.
- `resolveForgeInstallerArtifactPlan(gameVersion, loaderVersion, options)` emits the exact bounded Forge installer coordinate and integrity metadata.
- `installForgeProfile(gameVersion, loaderVersion, options)` runs the pinned XMCL Forge workflow with a bounded download/materialize runtime and isolated Java processors.
- `listNeoForgeLoaderVersions`, `resolveNeoForgeInstallerArtifactPlan`, and `installNeoForgeProfile` use official NeoForged metadata and the matching XMCL workflow.

- [x] Write fixture tests for official catalog parse, exact version/game binding, direct Maven URL construction, hash sidecars, and malformed metadata rejection.
- [x] Implement bounded, timeout-limited strict fetchers and Forge/NeoForge catalog lists with HTTPS, redirect refusal, exact host binding, game-version binding, and deterministic source ordering.
- [x] Resolve Forge `DOWNLOAD_MOJMAPS` to the exact Mojang metadata artifact, preserving its declared size/SHA-1 for the verified downloader rather than allowing network access inside Java.
- [x] Adapt XMCL install task graphs to the bounded verified downloader in a new private profile root; route every processor through the sandbox and reject out-of-root materialization paths.
- [x] Resolve Forge `DOWNLOAD_MOJMAPS` before processor execution and validate the generated profile ID, Minecraft inheritance and exact Forge/NeoForge coordinate before publication.
- [x] Publish the complete fresh profile atomically after workflow success; remove only the unpublished stage on failure.
- [x] Add successful full-workflow fixtures for both Forge and NeoForge using mocked official catalogs and artifact responses.
- [x] Perform real Forge and NeoForge installation qualification in Ubuntu 24.04 WSL with the root-owned, non-setuid Bubblewrap 0.13.1 runtime. On 2026-11-20, Forge 1.21.11/61.2.5 and NeoForge 1.21.11/21.11.48 installed from official sources under an unprivileged account; HomeOS validated the generated profiles, exact loader coordinates, and every required library. This does not qualify the native supported Ubuntu target.
- [ ] Qualify actual Forge and NeoForge launches and gameplay on the supported Ubuntu target; verify rollback after a forced processor failure.

### Task 3: Enable Forge and NeoForge Modrinth client packs

**Files:**
- Modify: `minecraft/client-engine/src/modrinth-import.ts`
- Modify: `minecraft/client-engine/test/modrinth-import.test.ts`
- Modify: `homeos/docs/MINECRAFT.md`

**Interfaces:**
- `ImportModrinthClientPackResult.loader.kind` adds `forge` and `neoforge`.
- `validateModrinthClientPackPlan` requires one exact compatible loader dependency and rejects conflicting loader declarations.
- Import invokes the matching verified installation function inside the same disposable profile stage before indexed mods/overrides are copied.

- [x] Test exact Forge/NeoForge loader dependency selection and conflicting loader rejection; existing importer tests cover optional files, indexed hashes, override SHA-256, and atomic publication on Linux.
- [x] Implement the Forge/NeoForge importer branch in a temporary nested install profile, then copy only regular files/directories into the outer unpublished profile stage before final no-replace publication.
- [x] Update docs to distinguish implemented APIs from verified playable support.
- [x] Add successful mocked Forge and NeoForge `.mrpack` import fixtures covering the actual pinned install workflows, final loader profiles, verified pack content/provenance, and atomic publication.
- [ ] Qualify real imported packs on native Ubuntu.

### Task 4: Add loader-specific launch validation and verify release gates

**Files:**
- Modify: `minecraft/client-engine/src/launch.ts`
- Modify: `minecraft/client-engine/test/launch.test.ts`
- Modify: `minecraft/client-engine/src/index.ts`
- Modify: `homeos/docs/MINECRAFT.md`, `research/minecraft-launcher.md`, `PLAN.md`, `CHECKLIST.md`

**Interfaces:**
- `launchForgeInstance` and `launchNeoForgeInstance` validate exact installed profile IDs, Minecraft inheritance, loader coordinates, argument files, and Java compatibility before using the pinned spawn path.

- [x] Add adversarial profile tests for mismatched Forge profile IDs/coordinates, traversal paths, missing classpath libraries, malformed modern arguments, and unsafe legacy argument strings.
- [x] Run typecheck and the complete client-engine suite on Windows and Linux; Windows passed 107 tests with 42 platform skips, Linux x86-64 passed 176 with 2 skips, and the sandbox has a separate successful Java output-merge smoke.
- [x] Perform disposable real Forge and NeoForge installs and validate their generated profiles and complete required-library sets in Ubuntu 24.04 WSL using Bubblewrap 0.13.1. Linux x86-64 client suite passes 311 tests with four WSL environment skips; Windows typecheck and production build pass.
- [ ] Perform one real Forge launch and one NeoForge launch/gameplay run on the supported Ubuntu target; verify rollback after forced processor failure. A real install/profile-validation run is not launch or gameplay qualification.
- [ ] Record host, runtime, loader/game versions, artifact verification, and exact remaining platform limits; do not claim end-to-end support from catalog or plan-only results.
