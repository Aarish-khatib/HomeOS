# Minecraft Java runtime race-resistant installation

## Goal

Make managed Linux x86-64 Java runtime provisioning use the same different-UID path-swap protections as vanilla artifact activation. The current provisioner creates directories, downloads files, applies executable modes, creates symlinks, cleans up, and publishes with pathname APIs after earlier path checks.

## Boundary

This design covers runtime installation and validation only. The runtime root must pass the native adapter's ownership and permission checks. It protects against a different local UID that cannot write managed directories or their parents. Same-UID hostile processes remain outside the guarantee. Java process launch still accepts executable and working-directory paths and needs a separate process-creation design. Windows, macOS, and ARM remain fail-closed for managed installation.

## Design

Reuse the Linux N-API filesystem adapter. Open the runtime root once and create a random private temporary directory relative to its held descriptor. Create nested directories and exclusive file sinks relative to that stage capability. Stream bounded official downloads directly to native open file descriptors while counting bytes and computing SHA-1; sync and set executable mode on the held descriptor. Never reopen a downloaded file by pathname for verification or cleanup.

Validate Mojang symlink entries as today, then create each link with `symlinkat` relative to the held stage directory. Links must remain inside the stage according to the already-validated link graph. Run the staged Java `-version` probe using the private stage display path while its directory and files remain inaccessible to other UIDs. After the probe matches the required Java major version, atomically publish the complete directory with `renameat2(RENAME_NOREPLACE)`. An existing runtime is opened through the root handle and validated without replacement. Failed installs remove only the exact unpublished stage through its retained directory handle; stale cleanup is descriptor-relative and must not follow links.

## Failure behavior

Any unsupported platform, unsafe root, metadata mismatch, download failure, digest mismatch, symlink error, Java probe failure, or missing no-replace support aborts installation. The existing target is never overwritten. A crash may leave a private hidden stage; cleanup can remove it later only while holding the install lock and after confirming its reserved name and safe directory type.

## Verification

Implemented stage/native tests cover verified file writes, SHA-1 rejection and cleanup, nested directory creation, executable permissions, internal-link creation, traversal and parent-symlink rejection, root-path symlink swaps, and no-replace publication. Cancellation, an end-to-end Java installer run, Java version mismatch, and target Ubuntu hardware qualification still need direct verification. Do not claim Java process launch is race-safe from this work.
