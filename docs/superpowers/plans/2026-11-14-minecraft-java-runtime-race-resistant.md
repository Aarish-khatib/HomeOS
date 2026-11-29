# Minecraft Java Runtime Race-Resistant Installation Plan

> **For agentic workers:** Use this plan task-by-task with a separate test cycle for each change. Keep every filesystem mutation relative to native handles.

**Goal:** Provision managed Java runtimes on Linux x86-64 without pathname race windows during download, validation, symlink creation, cleanup, or publication.

**Architecture:** Extend the existing N-API adapter with safe root creation, nested private directories, descriptor-backed executable mode changes, confined symlink creation, and access to the private stage's display name. Refactor the Java provisioner to stream verified files through native stage handles and publish the validated stage with the existing exclusive directory rename.

**Tech Stack:** TypeScript, Node.js streams, Linux C++20 N-API, `openat`/`symlinkat`/`fchmod`/`renameat2`, Node test runner.

## Global Constraints

- Linux x86-64 is the only supported managed-runtime installation platform; unsupported platforms fail closed.
- The security guarantee covers a different local UID unable to write managed directories or their parents; same-UID hostile processes are excluded.
- The existing install lock coordinates cooperating HomeOS processes but is not an integrity boundary.
- Preserve the current Mojang URL allowlist, redirects policy, size limits, cancellation, SHA-1 checks, and link-graph validation.
- Never overwrite an existing managed runtime; publish with `RENAME_NOREPLACE`.
- Java process launch race safety is out of scope.

---

## File Map

- `minecraft/client-engine/native/safe_fs.cc`: add component-wise root creation, nested private directories, stage-relative symlink creation, descriptor-backed executable mode, Java-specific temporary prefixes, and temporary-directory name retrieval.
- `minecraft/client-engine/src/safe-fs.ts`: expose typed wrappers for those native operations.
- `minecraft/client-engine/src/java-provision.ts`: stage, download, validate, inspect, publish, and clean up using native handles.
- `minecraft/client-engine/test/safe-fs.test.ts`: native symlink confinement, mode setting, and temp-directory lifecycle tests.
- `minecraft/client-engine/test/java-provision.test.ts`: success, integrity failure, cancellation, link, target-preservation, cleanup, and version-mismatch tests.
- `homeos/docs/superpowers/specs/2026-11-14-minecraft-java-runtime-race-resistant-design.md`, `research/minecraft-launcher.md`, `PLAN.md`, and `CHECKLIST.md`: record design and verified scope.

## Implementation Status (2026-11-14)

Implemented: native safe root creation, Java-specific temp-directory prefixes, nested directory creation, handle-based executable mode, confined symlinks, and atomic directory publication; the Java downloader writes and verifies through native stage handles, and stale Java stages are pruned relative to the runtime-root handle. End-to-end fixtures now cover successful installation and reuse, corrupt existing runtime preservation, target collision, cancellation/progress, Java-version mismatch cleanup, valid internal links, and failed-stage cleanup with an outside sentinel behind a symlink. The full client-engine suite passes on Linux x86-64 (176 passed, 2 skipped) and Windows (107 passed, 42 platform skips); TypeScript typecheck passes. Native target Ubuntu qualification remains open. Java process launch path safety remains out of scope.

## Tasks

### Task 1: Add native Java-stage primitives

**Interfaces:** Add `setStageFileExecutable(file: SafeWritableFile): void`, `createSafeSymlink(stage: SafeHandle, relativePath: string, relativeTarget: string): void`, and `getTempDirectoryName(stage: SafeHandle): string`.

- [x] Add native tests showing executable mode is applied to the opened file and cannot target a different pathname.
- [x] Add native tests showing symlink creation rejects traversal, absolute targets, existing leaves, and parent symlinks while allowing an already-validated internal target.
- [x] Add a native test that a temporary directory reports its generated hidden leaf and `close` removes it until successful publication.
- [x] Implement the N-API functions using held descriptors and `symlinkat`/`fchmod`; do not accept absolute paths or `..` components for the link's leaf path.
- [x] Build the Linux addon and run `test/safe-fs.test.ts`.

### Task 2: Refactor managed runtime downloads

**Consumes:** the typed native operations from Task 1 and existing `validateJavaRuntimeManifest` output.

**Produces:** downloaded files written only through a `SafeHandle` stage and `SafeWritableFile`; link entries materialized through `createSafeSymlink`.

- [x] Add tests proving downloaded bytes are checked against manifest size/SHA-1 and failed downloads remove only their stage file.
- [x] Add tests for cancellation, progress accounting, and a valid internal Java runtime symlink.
- [x] Replace `mkdir`, `createWriteStream(destination)`, path-based `chmod`, path-based `open/sync`, and path-based file removal in runtime materialization with the native stage operations.
- [x] Preserve per-file/aggregate bounds and ensure stream backpressure waits for each native write to finish.
- [x] Run `test/java-provision.test.ts` and `test/safe-fs.test.ts`.

### Task 3: Anchor stage validation and publication

**Consumes:** the refactored downloader from Task 2.

**Produces:** an existing runtime verified through a directory handle, or a fully validated runtime atomically published without replacement.

- [x] Add tests for an existing valid runtime, existing corrupt runtime preservation, target creation collision, Java major-version mismatch, and failed-stage cleanup with an outside sentinel behind a symlink.
- [x] Open or create the runtime root once with `createSafeRoot`; hold the stage capability from creation through final cleanup or publication.
- [x] Build the staged executable path only from the held root's display path and native-generated temporary directory name; keep the directory private while the version probe runs.
- [x] Publish with `publishSafeDirectory` only after successful Java version validation; report the final target executable path after publication.
- [x] Remove pathname-based stale-stage recursion. Under the install lock, enumerate only the reserved stage prefix and remove entries through `removeSafeTree`, rejecting linked parents and avoiding unrelated names.
- [x] Run Java staging/native tests and typecheck. Full installer-flow tests remain outstanding.

### Task 4: Verify and update release status

- [x] Build `native/homeos_safe_fs.linux-x64.node` on Ubuntu 24.04 x86-64.
- [x] Run the complete client-engine test suite and typecheck in Linux, not Windows Node.
- [x] Audit for remaining path-based mutations in the managed Java provisioning path.
- [x] Update the launcher research, project plan, and checklist with only demonstrated results and retain process launch/other-platform gates.

## Review Notes

The temporary path is used only to execute the staged Java version probe while its directory is mode `0700` and held through native handles. Download validation, permission changes, symlink creation, cleanup, and final publication must not trust that display path. If an existing target is present or appears during publication, leave it untouched and fail with an explicit repair/review message.
