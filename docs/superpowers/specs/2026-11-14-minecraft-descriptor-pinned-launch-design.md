# Minecraft descriptor-pinned process launch

## Goal

Prevent a different local UID from replacing the selected Java executable or Minecraft working directory between validation and process start on Linux x86-64.

## Boundary

The guarantee applies when the executable is owned by root or the HomeOS effective user and is not group/other-writable, and when the game root passes the native adapter's owner/permission checks. Same-UID hostile processes are excluded. Windows, macOS, and non-x86-64 Linux remain fail-closed until equivalent adapters are qualified. Java's runtime libraries still resolve using its canonical `argv[0]`; the selected runtime path must remain protected by the same ownership model. This work does not provide a general sandbox for the child process.

## Design

Add native executable openers. The absolute opener first requires protected, non-symlink parent directories owned by root or the effective user (allowing a sticky root-owned shared ancestor such as `/tmp` only above a private final directory), then resolves the canonical selected Java path from `/` with Linux `openat2`, `RESOLVE_IN_ROOT`, `RESOLVE_NO_MAGICLINKS`, and `RESOLVE_NO_SYMLINKS`. This keeps Java's canonical `argv[0]` aligned with the opened binary and prevents runtime lookup from crossing an untrusted parent. The relative opener resolves a manifest path beneath a held runtime directory with `RESOLVE_BENEATH` and `RESOLVE_NO_MAGICLINKS`. Both return an opened regular executable only when its owner is root or the effective user, it is executable by the current credentials, it has no group/other write permissions, and it has no setuid/setgid bit. Missing `openat2` support is an error with no pathname fallback. Add a native operation that duplicates a held directory descriptor for child inheritance.

Use the executable descriptor for the Java version probe and final process launch. XMCL still assembles the official argument vector and runs its normal integrity checks and native extraction. Those checks run only after HomeOS has opened a private game root whose owner and path ancestors exclude writes by other UIDs; this keeps the existing version, library, native, and legacy-asset behavior while excluding same-UID interference from the threat model. HomeOS supplies XMCL's custom `spawn` hook. The hook verifies XMCL selected the expected Java path and game root, then calls Node `spawn` with `/proc/self/fd/3`, `argv0` set to the protected canonical Java path, the opened executable mapped to child fd 3, and the opened game-root directory mapped to fd 4. Set the child's working directory to `/proc/self/fd/4`; retain stdout/stderr pipes and keep `shell:false`. Node duplicates numeric `stdio` descriptors into the corresponding child descriptors ([Node child-process API](https://nodejs.org/api/child_process.html)); Linux `openat2` constrains symlink resolution and blocks magic links ([openat2(2)](https://man7.org/linux/man-pages/man2/openat2.2.html)).

The Java compatibility probe also uses the opened executable descriptor so validation and launch refer to the same file object. Hold the game-root descriptor through the spawn call, then close parent-side duplicates after Node has established the child. Keep the launch lock until child exit as today.

## Failure behavior

Reject unsupported platforms, unsafe ownership/modes, symlink escape, magic links, missing `openat2`/`/proc` support, command/root mismatch, and child spawn errors. Never fall back to launching a pathname after a handle-based check fails.

## Verification

Tests replace the executable pathname and rename/replace the game-root pathname after acquiring descriptors, then prove the child runs the original executable from the originally opened directory. Test Java version parsing through the descriptor and failure handling for invalid executable ownership/mode and missing native support. Run the launcher suite on Linux and Windows; Windows must fail closed for native pinned launch. A real Mojang Java runtime smoke launch on the Ubuntu target remains a release gate because this workspace does not contain a Java installation.
