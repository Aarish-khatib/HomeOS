# Minecraft Managed Java Action Implementation Plan

> **For agentic workers:** Implement the checked tasks in order and independently verify each task.

**Goal:** Let a paired desktop provision the selected managed Java runtime for a HomeOS Minecraft profile.

**Architecture:** Read and validate profile metadata through descriptor-relative filesystem operations, then invoke the existing bounded Mojang runtime installer at the profile's declared runtime path.

**Tech Stack:** TypeScript, Node filesystem, existing Linux native safe filesystem adapter, XMCL Java runtime metadata.

## Global Constraints

- Never accept an arbitrary filesystem path or runtime URL from command input.
- Accept only a 32-character HomeOS instance ID and its validated `managed` Java profile.
- Use the profile's fixed `runtime/java-<major>` directory and existing no-follow staging, checksum, and publication rules.
- Keep operation local; do not send account material or host paths to HomeOS.

---

### Task 1: Allow validated runtime target names

**Files:** `java-provision.ts` and `java-provision.test.ts`.

- [x] Add optional safe single-component target name.
- [x] Preserve existing default component-major naming for all callers.
- [x] Reuse only empty target directories created by HomeOS; preserve non-empty corrupt/conflicting targets.
- [x] Test custom naming, existing valid reuse, empty target reuse, and corrupt/non-empty preservation.

### Task 2: Add the local command

**Files:** `desktop-agent-cli.ts` and `desktop-agent-cli.test.ts`.

- [x] Parse only `provision-java --instance-id <32-hex-id>` plus the supported state-directory option.
- [x] Read the profile via an opened native root/file handle; enforce size, ownership, private modes, canonical profile revision and fixed runtime path.
- [x] Call the existing installer with the profile game root, Java major, runtime parent, and basename; print only a safe completion message.

### Task 3: Document and verify

**Files:** `MINECRAFT-CLIENT-AGENT.md`, root `PLAN.md`, `CHECKLIST.md`.

- [x] Document the local command and strict platform/runtime limits in `docs/MINECRAFT-CLIENT-AGENT.md`.
- [x] Run focused Java/CLI tests, typecheck/build, and the full Linux x86-64 client suite. The release checklist records the current Linux and Windows client test evidence; HomeOS `.174` includes the current server-side contracts. Full Go tests/vet were rechecked on 2026-11-21.
- [x] Keep real Mojang download and target-host qualification open; neither is claimed complete in `minecraft/client-engine/RELEASE-CHECKLIST.md`.

## Remaining qualification

The local command, installer safety, and automated tests are complete. A real Mojang runtime download through the desktop command, physical target-host testing, Microsoft entitlement/sign-in, and gameplay remain release gates; see `minecraft/client-engine/RELEASE-CHECKLIST.md`.
