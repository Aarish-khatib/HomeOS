# Modrinth dependency resolution Implementation Plan

> **For agentic workers:** Execute this plan inline task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Resolve required compatible Modrinth mod dependencies for imported client packs into an immutable review plan, then apply only the confirmed pinned closure.

**Architecture:** Add a fixed-origin, bounded Modrinth API client and a deterministic graph resolver in the TypeScript client engine. Resolution is read-only and returns exact version/file identities plus optional/incompatible diagnostics. The existing transactional importer consumes the confirmed plan, downloads exact dependencies into its unpublished profile stage, verifies SHA-512, writes the closure to provenance, and publishes atomically.

**Tech Stack:** TypeScript, Node 20+, standard `fetch`, existing native descriptor-relative filesystem addon and Node test runner.

## Global Constraints

- No UI/UX work; expose typed nonvisual resolution and apply APIs.
- Only use `https://api.modrinth.com/v2` and `https://cdn.modrinth.com`; reject redirects.
- Resolve only client-side required dependencies automatically; never auto-select optional content.
- Maximum 512 version nodes, depth 32, 1,000 total files, 2 GiB declared file bytes, four concurrent requests, eight seconds per request.
- Never overwrite an active or existing profile. Every dependency download must match planned size and SHA-512 before activation.
- Keep API errors generic and omit URL query strings, credentials, raw payloads and filesystem paths from diagnostics.

---

### Task 1: Add bounded official API client and graph resolver

**Files:**

- Create `homeos/minecraft/client-engine/src/modrinth-dependencies.ts`.
- Create `homeos/minecraft/client-engine/test/modrinth-dependencies.test.ts`.
- Modify `homeos/minecraft/client-engine/src/index.ts` and `package.json`.

**Interfaces:**

```ts
export interface ModrinthResolutionInput {
  plan: ModrinthClientPackPlan
  stagedContentDirectory: string
  loader: ModrinthLoader
  signal?: AbortSignal
  fetch?: typeof globalThis.fetch
}
export interface ResolvedModrinthFile {
  projectId: string
  versionId: string
  projectTitle: string
  versionTitle: string
  versionNumber: string
  projectUrl: string
  license: { id: string | null; name: string | null; url: string | null }
  filename: string
  size: number
  sha512: string
  url: string
}
export interface ModrinthDependencyReport {
  archiveSha256: string
  minecraftVersion: string
  loader: ModrinthLoader
  files: ResolvedModrinthFile[]
  optional: Array<{ projectId?: string; versionId?: string; sourceVersionId: string }>
  embedded: Array<{ projectId?: string; versionId?: string; sourceVersionId: string }>
  conflicts: Array<{ sourceVersionId: string; projectId?: string; versionId?: string }>
  unresolvedRootFiles: string[]
}
export async function resolveModrinthDependencies(input: ModrinthResolutionInput): Promise<ModrinthDependencyReport>
```

- [x] Test fixed-origin requests, reject redirects, enforce the 4 MiB response bound and eight-second timeout, reject malformed JSON, retry one bounded 429, and sanitize transport failures using an injected fetch.
- [x] Test hash lookup and recursive exact dependency traversal with fixture versions and deterministic project-only version choice.
- [x] Expand adversarial coverage for duplicate-content deduplication and depth, node, file, and byte limits; fixtures also cover wrong-game and unknown-environment rejection, applicable incompatibilities, conflicting exact versions, cycles, CDN substitution, optional relationships, required graph resolution, and unresolved external root files.
- [x] Validate file and source metadata: listed release, matching game and loader, client-capable environment, primary JAR, bounded size, SHA-512, exact CDN origin, approved mod project, HTTPS project link, and declared license with unknown values preserved explicitly.
- [x] Run importer-engine tests and TypeScript typecheck.

### Task 2: Bind confirmed plan into transactional import

**Files:**

- Modify `homeos/minecraft/client-engine/src/modrinth-import.ts`.
- Modify `homeos/minecraft/client-engine/test/modrinth-import.test.ts`.
- Modify `homeos/minecraft/client-engine/src/modrinth-dependencies.ts`.

**Interfaces:**

- `ImportModrinthClientPackOptions.dependencyReport?: ModrinthDependencyReport` is accepted only when archive hash, Minecraft version, and loader match the imported pack.
- A dependency report with conflicts is rejected before staging.
- Confirmed dependency files are downloaded to `mods/<filename>` inside the unpublished profile stage through a fixed HTTPS CDN client and are verified against declared size and SHA-512.
- The returned import result and `.homeos/modrinth-pack.json` add pinned dependency project/version/file IDs and hashes.

- [x] Test that no dependency is downloaded without a matching explicit report and conflicting reports are rejected before creating a stage.
- [x] Expand importer failure coverage for redirect rejection, streamed byte limits, cancellation cleanup, filename collision preservation, and preserved staged source; tests also cover pinned closure and SHA-512 mismatch rollback.
- [x] Test successful atomic import includes the exact closure in provenance and returns only after the profile is published.
- [x] Run the full client-engine suite and typecheck on Linux and Windows; retain Linux-only filesystem skips on Windows. Latest Linux run after the launch-auth capture test: 284 passed, 3 skipped, 0 failed. Latest Windows run: 142 passed, 85 platform skips, 0 failed. Windows typecheck/build passed.

## Follow-up verification (2026-11-18)

- [x] Reject conflicting dependency reports before allocating the unpublished profile stage; verified no CDN request, no target, and no residual stage.
- [x] Add direct limit tests for 33-edge dependency depth, 513 unique root versions, 1,001 selected files, 2 GiB plus one byte, duplicate dependency content, and oversized streamed dependency bytes.
- [x] Add review/report tests for unknown license preservation, ambiguous primary JARs, unsafe filenames, and oversized dependency artifacts.
- [x] Verify missing report means no dependency download; redirects, cancellation, filename collisions, and integrity failures preserve source files and remove only unpublished outputs.
- [x] Run `pnpm test` and `pnpm typecheck` on Windows; run the complete Linux x86-64 test suite with native filesystem and keyring fixtures. All test failures: 0.

### Task 3: Document behavior and remaining gates

**Files:**

- Modify `homeos/docs/MINECRAFT.md`.
- Modify `research/minecraft-launcher.md`.
- Modify root `CHECKLIST.md` and `PLAN.md`.

- [x] Document exact selection, external/unresolved file treatment, review plan semantics, source attribution, and the third-party code execution boundary.
- [x] Update release gates without claiming real modpack gameplay, target Ubuntu or every Modrinth pack has been qualified.
- [x] Re-read the implementation and docs together; preserve the user's UI/UX handoff boundary.
