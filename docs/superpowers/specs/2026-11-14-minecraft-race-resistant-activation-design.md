# Minecraft race-resistant activation design

## Goal

Close local path-swap races across vanilla artifact download, activation, and cleanup. Current TypeScript code validates roots and artifact paths with `lstat`/`realpath`, then later reopens them by path. A different local UID can exploit a group/world-writable path component or managed directory to swap a checked directory for a symlink before a later mutation. The design rejects unsafe ownership/permission boundaries and protects against a different UID changing paths. It does not claim isolation from a malicious process running as the same user, which has the user's ordinary authority to change the game files.

## Boundaries

The first implementation targets the Linux HomeOS launcher runtime. It must fail closed on Windows and macOS until equivalent native adapters are implemented and qualified. This phase does not claim that Java runtime provisioning or Java process launch is race-safe. Path-based lock coordination is not part of the content-integrity guarantee.

## Design

Add a small N-API filesystem adapter with opaque native handles. On Linux it opens the selected game root and staging parent by walking absolute path components from `/` with `openat`, `O_DIRECTORY`, `O_NOFOLLOW`, and `O_CLOEXEC`; unsafe writable or foreign-owned managed directories are rejected. The downloader creates a random private stage directory relative to the held game-root handle, creates each output file relative to its stage handle with exclusive/no-follow flags, and streams network bytes to that already-open file descriptor. The stage capability, not a re-resolved path, is passed from download through activation and cleanup.

Artifact source files are opened relative to the held stage handle. The adapter copies each source into a private same-filesystem temporary file created relative to the held destination parent directory. TypeScript hashes that open temporary-file descriptor and compares its length and digest to the resolved plan. The temporary file is retained in a protected parent until publication, which uses an exclusive no-replace operation. Existing destinations are opened and verified through the same directory handle before they can be reused. Version metadata and client JAR are copied from already-open stage files into a fresh private directory under the target parent, validated by descriptor, then published with an atomic directory move and native no-replace primitive.

The adapter rejects traversal, symlinks, unsupported file types, unsafe ownership/permissions, cross-device publication, missing exclusive-rename support, and any unsupported platform. Cleanup walks and unlinks from held directory handles without following links. There is no path-based compatibility fallback.

## API and failure behavior

The TypeScript layer keeps plan validation, Mojang artifact policy, and digest expectations. The native module provides only handle-relative root/stage/file operations, bounded stream destinations, private-copy, exclusive-publish, and no-follow cleanup; it does not parse provider metadata or choose paths. Relative paths are validated again at the native boundary. Hashing and JSON/ZIP validation consume open descriptors or bounded data read from those descriptors, never reopen an untrusted pathname. Any native operation error aborts the install; previously published immutable cache artifacts may remain, but the version directory is not exposed until atomic publication succeeds.

## Verification

On Ubuntu 24.04 WSL, the Linux x86-64 addon built successfully, all 57 client-engine tests passed, and TypeScript typecheck passed. The native adversarial tests directly cover a root path replaced by a symlink after handle acquisition, exclusive cache publication, cleanup around a symlinked child with an outside sentinel, group-writable root rejection, and empty/truncated/non-ZIP files. Broader planned cases such as deterministic target-creation races, interrupted private copies, and all unsupported-platform paths are not yet directly exercised. Windows/macOS/ARM adapters, Java runtime provisioning, process launch safety, same-UID isolation, and target-device qualification remain release gates.
