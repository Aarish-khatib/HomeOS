# Minecraft Descriptor-Pinned Launch Plan

> **For agentic workers:** implement and verify the handle-based launch path task by task; never add a pathname fallback.

**Goal:** Pin the Java executable and Minecraft working directory to opened Linux descriptors from compatibility validation through child-process creation.

**Architecture:** Extend the Linux N-API filesystem adapter with safe executable opens and directory-FD duplication. Probe and execute Java through `/proc/self/fd/3`, pass the game root as fd 4 and set cwd to `/proc/self/fd/4`, while retaining XMCL's argument generation through its injected spawn hook.

**Tech Stack:** TypeScript, Node.js child_process, Linux C++20 N-API, `openat2`, Node test runner.

## Global Constraints

- Linux x86-64 only; unsupported targets fail closed.
- Executables must be root- or effective-user-owned, executable, not group/other-writable, and not setuid/setgid.
- Relative managed-runtime executable resolution must stay beneath its held runtime root; absolute user-selected executable resolution is rooted at `/` and blocks proc magic links.
- Child execution uses no shell and no path-based fallback.
- Keep launch/install lock behavior and secret handling unchanged.
- Same-UID hostile processes and actual Ubuntu Java runtime qualification remain open.

---

## File Map

- `minecraft/client-engine/native/safe_fs.cc`: open validated executable descriptors and duplicate held directory descriptors.
- `minecraft/client-engine/src/safe-fs.ts`: typed descriptor helpers.
- `minecraft/client-engine/src/java-runtime.ts`: run the Java version probe through the opened descriptor.
- `minecraft/client-engine/src/java-provision.ts`: validate staged/existing Java using its opened descriptor.
- `minecraft/client-engine/src/launch.ts`: pin game root/executable and provide XMCL's custom spawn callback with fd-backed paths.
- `minecraft/client-engine/test/safe-fs.test.ts` and `test/launch.test.ts`: descriptor-path swap tests, spawn behavior, and platform fail-closed checks.
- `homeos/docs/superpowers/specs/2026-11-14-minecraft-descriptor-pinned-launch-design.md`, `research/minecraft-launcher.md`, `PLAN.md`, and `CHECKLIST.md`: update verified scope and release gates.

## Tasks

### Task 1: Native executable and directory descriptors

- [x] Add native tests for root/euid-owned executables, executable mode rejection, relative symlink confinement, absolute symlink handling, and directory descriptor duplication.
- [x] Implement absolute `openat2(RESOLVE_IN_ROOT|RESOLVE_NO_MAGICLINKS)` and relative `openat2(RESOLVE_BENEATH|RESOLVE_NO_MAGICLINKS)` openers; fail closed on `ENOSYS` and resolution errors.
- [x] Implement duplication of a validated root/directory handle into a closeable file descriptor.
- [x] Build the native addon and run safe-fs tests.

### Task 2: Descriptor-backed Java probe

- [x] Add a test that runs a fixture executable through child fd 3 and parses the existing Java version format.
- [x] Add `inspectJavaRuntimeDescriptor(fd, canonicalPath)` using Node `spawn`, `argv0`, bounded output, and the current five-second timeout.
- [x] Switch managed Java stage and existing-runtime checks to executable handles; close descriptors on every path.
- [x] Run Java runtime/provision tests and typecheck.

### Task 3: Pin final Minecraft launch

- [x] Add a test that opens a fixture executable and game-root directory, swaps both pathnames, and confirms the child executes the opened binary with the opened directory as cwd.
- [x] Open the game root and Java executable through native helpers after ordinary option validation; validate Java compatibility through the opened executable.
- [x] Keep XMCL's integrity/native/asset prechecks after HomeOS verifies a private game root, and inject a spawn hook that checks expected command/cwd, maps Java FD to child fd 3 and game-root FD to fd 4, uses `/proc/self/fd/3` and `/proc/self/fd/4`, sets canonical `argv0`, and preserves pipes/no-shell behavior.
- [x] Keep descriptor handles open until the child reports a successful spawn; release the launch lock on spawn failure and retain it until child exit.
- [x] Run launch, Java, and native adversarial tests.

### Task 4: Full verification and release notes

- [x] Build the Linux addon and run the complete client-engine tests/typecheck under Ubuntu 24.04 WSL.
- [x] Run the Windows suite and verify native pinned launch fails closed.
- [x] Audit launcher process creation for any pathname fallback.
- [x] Update project status; retain real-Java Ubuntu target smoke test, non-Linux adapters, and same-UID isolation as open gates.
