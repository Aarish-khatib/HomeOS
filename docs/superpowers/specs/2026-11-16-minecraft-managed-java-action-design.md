# Minecraft Managed Java Action Design

## Goal

Make the existing bounded Mojang Java runtime installer callable for an installed HomeOS Minecraft profile.

## Design

Add a local paired-desktop `provision-java --instance-id <id>` command. It reads the selected profile only through the native no-follow filesystem capability, validates the complete stored profile snapshot, and accepts only a managed Java profile whose `homePath` is the profile's fixed `runtime/java-<major>` path. It installs into that directory using the existing Mojang manifest/hash validation, private staging, runtime version check, and no-replace publication. Existing valid runtimes are reused; non-empty invalid data is preserved and rejected. No server request or UI code is added.

The operation inherits the profile's exact Minecraft version and major Java version. It uses the installed version metadata to select Mojang's runtime component, requires Linux x86-64, caps files and download size through the existing installer, and reports only a sanitized success/failure result. The OS process remains local to the paired desktop user session.

## Verification

Test strict command arguments, invalid/missing/symlinked profile handling, managed-vs-system profile behavior, installer target mapping, valid runtime reuse, corrupt-target preservation, and typecheck/build. Native Linux x86-64 tests exercise the safe publication path. Real download and target-laptop qualification remain release gates.
