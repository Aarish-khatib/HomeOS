# Modrinth dependency resolution design

## Goal

Resolve the required Modrinth mod dependencies for an imported client `.mrpack` into an immutable, reviewable plan before any dependency download or profile publication.

## Source and selection policy

Use the official Modrinth v2 API at the fixed `https://api.modrinth.com/v2` origin. Identify indexed root JARs through their SHA-512 hashes using the official batch version-from-hashes endpoint, then use exact version metadata and pinned version IDs to walk dependency relationships. Project-only required dependencies are resolved to the newest compatible release and pinned in the plan. Batch project metadata supplies the display name, source link, and publisher-declared license so the review plan can expose where each added artifact comes from. The plan includes source version IDs, selected file names, sizes, SHA-512 hashes and fixed-host download URLs.

Only `required` dependencies are added automatically. `optional` and `embedded` dependencies are reported and left out unless already present. `incompatible` dependencies are reported as conflicts; a plan with an incompatible pair is not applicable. Files that Modrinth cannot identify by hash remain as already-indexed pack files and are reported as unresolved external files; no dependencies are guessed for them.

## Boundaries

- This is metadata resolution and artifact planning only. It does not execute, inspect, or sandbox mod bytecode.
- Added files must be compatible with the exact Minecraft version and selected loader, support the client side, have a listed/released version from an approved Modrinth mod project, a primary JAR file, a valid SHA-512 and bounded size, and a download URL on `cdn.modrinth.com`.
- Do not select optional dependencies or replace root pack files. Fail on contradictory required versions, incompatible dependencies, cycles, unsafe paths, duplicate destinations with different content, missing exact versions, or unsupported dependency project types.
- Bound the plan to 512 project versions, dependency depth 32, 1,000 total files, 2 GiB total declared content, 4 concurrent API requests, and 8 seconds per request. Respect 429 `Retry-After`; never follow redirects or reveal raw upstream errors.
- Plan identity includes the source archive SHA-256, Minecraft version, loader and exact resolved version/file IDs and hashes. Applying a plan requires that same identity and revalidates every downloaded file hash before atomic profile publication.
- The resolver is opt-in. Existing imports retain their current behavior until a caller requests dependency resolution and confirms the resulting plan.

## Integration

The TypeScript client engine receives the inspected client pack and its private staged content. It hashes indexed candidate JARs, queries Modrinth metadata, validates the returned dependency graph, and returns a typed report that distinguishes added dependencies, optional/embedded dependencies, incompatible conflicts, and unrecognized external root files. Every added dependency includes its project link and declared license, with unknown license fields preserved explicitly. The apply stage downloads only the exact files from the confirmed plan into the existing private profile stage and records the pinned closure in `.homeos/modrinth-pack.json`.

## Failure behavior

Network, malformed JSON, unsupported version metadata, ambiguity, rate-limit exhaustion, graph conflicts and hash mismatches fail the resolution/apply operation before the final profile directory is published. The prior profile and caller-owned pack stage remain untouched. API reads and planning do not modify the pack archive or active profile.

## Verification

Use deterministic API fixtures for hash identification, exact version lookup, project-only dependency selection, loader/game/client compatibility, required/optional/incompatible/embedded handling, duplicate and cyclic graphs, endpoint redirects, API quota responses, malformed/oversized metadata, hostile URLs, hash drift, and cancellation. Verify that unresolved external files remain unchanged, the pinned plan is required at apply time, and failed application never replaces a target profile. Live provider availability and real-world pack/gameplay qualification remain external release checks.
