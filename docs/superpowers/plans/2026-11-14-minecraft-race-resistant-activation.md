# Implementation plan: Minecraft race-resistant activation

## Implementation status (2026-11-14)

The Linux x86-64 adapter, downloader handoff, descriptor-backed JSON/ZIP validation, private-copy activation, exclusive publication, and no-follow cleanup are implemented. The addon built under Ubuntu 24.04 WSL; all 57 launcher client-engine tests and the TypeScript typecheck passed there. The verified adversarial cases include root-path replacement with a symlink, no-replace cache publication, no-follow cleanup with a symlinked child, group-writable root rejection, and malformed ZIP rejection. Remaining gates include target Ubuntu qualification, Java provisioning and child-process path safety, Windows/macOS/ARM adapters, same-UID threat isolation, and the additional race cases not directly covered by current tests.

## Security boundary

The Linux adapter protects against a different local UID that cannot write the managed directories or their parents. It rejects foreign-owned or group/world-writable managed paths, except root-owned sticky ancestors such as `/tmp`. Directory handles prevent later symlink/path-ancestor swaps. Same-UID hostile processes remain outside this guarantee because they share the launcher's normal file authority. Do not claim protection from a malicious same-UID process.

## File map

- `minecraft/client-engine/native/safe_fs.cc`: Linux N-API operations for anchored directories, no-follow opens, exclusive stage creation, descriptor-backed file writes, private copies, exclusive publication, and recursive handle-relative cleanup.
- `minecraft/client-engine/native/build-linux.sh`: compile the addon against the active Node N-API headers into a Linux x64 `.node` artifact.
- `minecraft/client-engine/src/safe-fs.ts`: typed wrapper that loads only a supported Linux binary and exposes opaque handles; an opened file descriptor is surfaced only to internal package code that streams or hashes the already-open file.
- `minecraft/client-engine/src/download-stage.ts`: create a private stage through the game-root capability, write each network response to an already-open native file descriptor, retry via handle-relative unlink, and return the stage capability with its display path.
- `minecraft/client-engine/src/artifact-validation.ts`: validate length/digest and bounded JSON/ZIP data from the open descriptor or a safe copy; remove path-based reads from the activation trust boundary.
- `minecraft/client-engine/src/activate.ts`: copy from opened stage files into protected destination temporaries, hash/validate those exact copies, publish cache files without replacement, prepare a fresh version directory from the exact validated files, and atomically publish it.
- `minecraft/client-engine/test/safe-fs.test.ts`: native traversal, ownership, race, publication, and cleanup tests.
- `minecraft/client-engine/test/download-stage.test.ts`, `test/activate.test.ts`, `package.json`, `pnpm-lock.yaml`, `UPSTREAM.md`, `research/minecraft-launcher.md`, `PLAN.md`, and `CHECKLIST.md`: integration tests, commands, source/build notes, and accurate release gates.

## Tasks

1. Complete the N-API addon. `openRoot(absPath)` walks from `/` with `openat(O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC)`, rejects dot/empty components and unsafe managed roots, and returns an opaque handle. Root ancestors must be root-owned and not writable by group/other, with root-owned sticky ancestors permitted. The final game/staging root must be owned by the effective user and not writable by group/other. `openDirectory` and `openFile` traverse each relative component with no-follow flags; regular files use `O_NONBLOCK` before `fstat` so a raced FIFO cannot block.
2. Add a native stage capability. `createStage(gameRootHandle)` creates the `.homeos-staging` parent and a random `homeos-minecraft-stage-*` child by descriptor-relative `mkdirat`/`openat`. It returns both an opaque directory capability and a display path that is never used for mutations. Confirm its parent/device relationship through the same root handle.
3. Add native per-file stage operations. `createStageFile(stageHandle, relativePath)` creates each file with `O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC` under component-wise no-follow directories and returns an opaque stream sink. `unlinkStageFile` retries cleanup through held parents. Add `syncAndClose` with single-close ownership so arbitrary raw FD close/reuse is impossible.
4. Refactor `download-stage.ts`: accept/open the game-root capability once, create the stage natively, stream bounded HTTPS responses to native file sinks while counting bytes and hashing, sync/close each file, validate JSON from a bounded descriptor read and ZIP using a descriptor-backed archive reader, and return `{directory, capability}`. On any failure or explicit discard, remove the exact stage through its capability and parent handle; never call path-based recursive `rm` for stage cleanup.
5. Add native destination prepare/publish. Open source files by stage handle. Copy into a random `0600` temporary file in the final destination parent using bounded buffers and `fsync`; retain its handle and protect its parent directory. JavaScript hashes and validates the copied descriptor. Publish with `linkat` no-replace, then unlink the temp name and sync the parent. Existing targets are opened and verified through the destination capability before reuse.
6. Prepare version publication safely. Create an empty private temporary directory under `versions/` through the destination handle. Copy the already-open metadata/JAR sources into it, validate their prepared descriptors, and publish those files exclusively inside it. Atomically rename the temporary directory to `versions/<id>` with `renameat2(RENAME_NOREPLACE)`; missing kernel/filesystem support is a hard error with no ordinary-rename fallback. If the final version already exists, open and verify both expected regular files through the handle.
7. Add recursive no-follow cleanup. Enumerate by `fdopendir(dup(fd))`, inspect entries with `fstatat(AT_SYMLINK_NOFOLLOW)`, open child directories using `O_NOFOLLOW`, and remove with `unlinkat`. Retain parent handle plus generated leaf for stage/temp cleanup. Never recurse through a pathname after an `lstat` check.
8. Refactor `activate.ts` and `install.ts` to pass the same stage capability from download to validation, activation, and cleanup. Keep the stage's display path only for reporting. Ensure every exit path releases native resources exactly once and a failed partial copy cannot publish a target.
9. Add adversarial tests for symlink parent swaps, foreign/group/world-writable roots, FIFO leaves, source replacement after open, target creation between prepare and publish, corrupt prepared bytes, interruption during copy, immutable cache reuse/conflict, exact version-folder contents, and external sentinel preservation during cleanup. Use controlled hooks in the native test build only where a deterministic race needs a synchronization point.
10. Build the addon in Linux, run the complete client-engine suite and typecheck, and test unsupported Windows/macOS loaders fail closed. The build and full test/typecheck evidence are recorded above. Update research and checklists to describe only verified Linux different-UID path integrity; retain same-UID isolation, Java runtime provisioning, launch-time process safety, Windows/macOS adapters, non-vanilla loaders/packs, and target-host qualification as open gates.

## Review constraints

- Preserve user-owned worlds, saves, mods, resource packs, options, and logs; all writes and cleanup must stay inside exact managed artifact targets.
- `linkat`/`renameat2` source names are safe only when their parents are protected by the stated ownership model. The API does not resist a same-UID writer.
- Never substitute an `exists` check followed by ordinary rename for exclusive publication.
- A green unit suite is insufficient without actual native path-swap tests.
- Do not call Minecraft process launch safe or mark overall launcher release gates complete from activation work.
