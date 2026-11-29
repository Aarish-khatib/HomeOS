# Modrinth Playable Client Import Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Execute this plan inline task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Turn an already validated and staged Modrinth client pack into a complete, isolated, launchable HomeOS client profile for supported Vanilla, Fabric, or Quilt packs.

**Architecture:** Keep archive inspection, provider downloads, and ZIP extraction in the existing Go importer. Add a nonvisual TypeScript client-engine adapter that consumes the typed inspection plan and published private staging directory, installs the exact Minecraft/loader version into a fresh sibling staging root, copies the selected pack content through the native no-follow filesystem layer, writes a portable pack provenance manifest, and publishes the complete profile directory without replacing an existing target. Fail closed for Forge/NeoForge until their launch pipelines exist; do not claim dependency solving beyond exact `.mrpack` index dependencies and hashes.

**Tech Stack:** Go `internal/minecraft/mrpack`, TypeScript/Node 20 client engine, existing XMCL-backed Vanilla/Fabric/Quilt artifact planner, Linux x86-64 native descriptor-relative filesystem addon, Node test runner.

## Global Constraints

- No UI or UX work; expose a typed nonvisual engine API and document its contract.
- Never overwrite an existing profile, game root, pack-stage file, world, or shared artifact.
- Accept only a client-side validated `.mrpack` plan; server-side plans cannot enter the client import API.
- Support exact Minecraft dependencies with Vanilla, Fabric, or Quilt only; reject Forge and NeoForge with an actionable error until installers and launch validation exist.
- Preserve the Go importer’s archive limits, selected optional-path rules, approved HTTPS hosts, SHA-1/SHA-512 verification, inspected SHA-256 digests for overrides, private staging, and atomic publication.
- Use native no-follow file handles for source traversal, destination writes, cleanup, and final publication; fail on unsupported platforms.
- Never execute scripts from an archive. Imported mods are executable third-party code at game runtime and must be treated as user-selected code.
- Retain source pack name, version, dependency IDs, selected optional paths, and a content digest without recording host absolute paths or credentials.
- Test implementation changes and update `homeos/docs/MINECRAFT.md`, `PLAN.md`, and `CHECKLIST.md` to reflect actual support and remaining gates.

---

## File Map

- Create `homeos/minecraft/client-engine/src/modrinth-import.ts`: validates the importer contract, selects loader install path, safely copies pack content, writes provenance, and publishes a fresh game root using existing native filesystem capabilities.
- Modify `homeos/minecraft/client-engine/src/index.ts`: export the typed importer API.
- Create `homeos/minecraft/client-engine/test/modrinth-import.test.ts`: tests invalid plans, loader gating, optional-file provenance, safe file transfer, target collision, and cleanup after failure.
- Modify `homeos/minecraft/client-engine/package.json`: register the new test.
- Modify `homeos/docs/MINECRAFT.md`: document the API contract, requirements, supported loaders, execution trust boundary, and known dependency-resolution limits.
- Modify root `PLAN.md` and `CHECKLIST.md`: record the vertical slice without marking full launcher qualification complete.

## Task 1: Implement safe tree copy over existing native primitives

**Files:**
- Modify: `homeos/minecraft/client-engine/src/modrinth-import.ts`
- Modify: `homeos/minecraft/client-engine/test/modrinth-import.test.ts`

**Interfaces:**
- Reuse `listSafeDirectory`, `openSafeDirectory`, `openSafeFile`, `createSafeStageFile`, and `prepareSafeDirectory` from `safe-fs.ts`.
- Implement an importer-local recursive copier that tries opening a real directory before a regular file; both operations are native descriptor-relative and reject symlinks/special files.

- [x] Add focused importer tests for nested files, indexed SHA mismatch, optional selection validation and refusing existing destinations.
- [x] Enforce `maxFiles` and `maxBytes` before copying additional file bytes; use exclusive destination creation and fsync copied files.
- [x] Run focused importer tests and typecheck.

## Task 2: Implement transactional Modrinth profile import

**Files:**
- Create: `homeos/minecraft/client-engine/src/modrinth-import.ts`
- Modify: `homeos/minecraft/client-engine/src/index.ts`
- Create: `homeos/minecraft/client-engine/test/modrinth-import.test.ts`
- Modify: `homeos/minecraft/client-engine/package.json`

**Interfaces:**

```ts
export interface ModrinthClientPackPlan {
  formatVersion: 1
  game: 'minecraft'
  versionId: string
  name: string
  summary?: string
  dependencies: Record<string, string>
  files: Array<{ path: string; hashes: { sha1: string; sha512: string }; fileSize: number; optional?: boolean }>
  overrides: Array<{ path: string; layer: 'common' | 'client'; size: number; sha256: string }>
  selectedOptionalPaths: string[]
  side: 'client'
  archiveSha256: string
}

export interface ImportModrinthClientPackOptions {
  plan: ModrinthClientPackPlan
  stagedContentDirectory: string
  targetGameRoot: string
  signal?: AbortSignal
  fetch?: typeof globalThis.fetch
  onProgress?: (progress: { phase: 'installing-game' | 'installing-loader' | 'publishing-pack'; completed?: number; total?: number }) => void
}

export interface ImportModrinthClientPackResult {
  gameRoot: string
  gameVersion: string
  profileVersionId?: string
  loader: { kind: 'vanilla' | 'fabric' | 'quilt'; version?: string }
  content: { files: number; bytes: number; sha256: Record<string, string> }
  manifestPath: string
  importedAt: string
}

export async function importModrinthClientPack(options: ImportModrinthClientPackOptions): Promise<ImportModrinthClientPackResult>
```

- [x] Add tests for malformed plans, invalid optional selections, server plans, unsupported Forge dependencies, existing final targets, altered staged-content hashes, and cleanup after failure.
- [x] Validate the plan, selected optional paths, archive digest format, and loader dependency shape before profile creation.
- [x] Require an absent final target, create a random sibling staging root, install Vanilla/Fabric/Quilt exact versions using the existing `install*Version` functions, copy staged pack content using native no-follow primitives, and publish the root with no-replace semantics.
- [x] Write `.homeos/modrinth-pack.json` with portable metadata and selected content digests; do not include absolute paths, tokens, or unselected optional entries.
- [x] On failure, remove only the native temporary profile stage; preserve caller-owned staged content and any pre-existing target.
- [x] Run focused importer tests, full client-engine tests, and typecheck.

## Task 3: Document support and close stale status statements

**Files:**
- Modify: `homeos/docs/MINECRAFT.md`
- Modify: `PLAN.md`
- Modify: `CHECKLIST.md`

- [x] Describe the staged-plan API contract and that `homeos-mrpack-inspect --stage-content-to` must finish before engine import begins.
- [x] Document that mods are third-party executable code and that Forge/NeoForge packs, transitive mod dependency solving, offline qualification, and real gameplay remain unqualified.
- [x] Update the dated progress summary and checklist precisely; leave overall launcher release gates unchecked.
- [x] Re-read the implementation and docs together and correct any statement that implies unimplemented support.
