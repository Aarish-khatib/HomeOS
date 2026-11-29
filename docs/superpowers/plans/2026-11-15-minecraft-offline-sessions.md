# Minecraft offline sessions Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Launch cached Minecraft instances offline only for accounts whose profile identity was previously verified through official Microsoft/Minecraft sign-in.

**Architecture:** Preserve the Microsoft refresh credential and a validated Minecraft profile UUID/name in the operating-system keyring. Add a local-only `restoreOffline(accountId)` path and a discriminated launch-session union; keep online refresh and live-token checks unchanged. Offline launch passes no stored token and supplies only the cached verified profile identity to XMCL.

**Tech Stack:** TypeScript, Node 20+, pinned XMCL core/user packages, `@napi-rs/keyring`, Linux x86-64 native filesystem adapter, Node test runner.

## Global Constraints

- Sign-in remains Microsoft OAuth authorization code with PKCE/state and the pinned Xbox/Minecraft exchange.
- Only a Minecraft profile returned after entitlement and profile validation can be cached for offline use.
- Refresh tokens remain in the OS credential store; no credentials enter plain settings, logs, URLs, arguments, or environment variables.
- Online launch must continue requiring an unexpired Minecraft access token and must not silently downgrade to offline mode.
- Offline restore must perform zero network requests and accept no caller-supplied username or UUID.
- Missing files, credentials, or OS keyring fail closed; offline launch does not download game artifacts.
- Preserve the existing per-instance locks, no-shell launch, memory bounds, and Linux descriptor-pinned executable/cwd behavior.

---

### Task 1: Cache the entitlement-verified profile identity compatibly

**Files:**
- Modify: `minecraft/client-engine/src/account-auth.ts`
- Modify: `minecraft/client-engine/src/credential-store.ts`
- Test: `minecraft/client-engine/test/account-auth.test.ts`

**Interfaces:**
- `StoredMicrosoftCredential.profileID?: string` is an optional, lowercase 32-hex Minecraft Java profile UUID for backward compatibility.
- Successful `completeSignIn` and online `restore` save `{ accountId, username, profileID, refreshToken }` only after entitlement/profile validation.
- `restoreOffline(accountId): Promise<OfflineMinecraftLaunchSession>` loads keyring data locally and rejects absent/malformed cached profile identity.

- [x] Add tests that a successful verified sign-in stores profileID and existing online session results still omit refreshToken.
- [x] Add tests that old credential records without profileID remain online-refreshable but cannot restore offline.
- [x] Implement profileID validation in keyring load/save without returning tokens from service APIs.
- [x] Test `restoreOffline` returns cached identity, makes no fetch calls, and rejects malformed IDs/names.

### Task 2: Add explicit online/offline launch sessions

**Files:**
- Modify: `minecraft/client-engine/src/account-auth.ts`
- Modify: `minecraft/client-engine/src/launch.ts`
- Modify: `minecraft/client-engine/test/launch.test.ts`

**Interfaces:**
- `OnlineMinecraftLaunchSession` has `mode: "online"`, account/profile identity, accessToken, and expiresAt.
- `OfflineMinecraftLaunchSession` has `mode: "offline"`, account/profile identity, and no token or expiry fields.
- `MinecraftLaunchSession` is the union used by every launcher type.

- [x] Add tests for online-session expiry and offline-session validation before filesystem/Java access.
- [x] Verify through an injected internal XMCL runner that online mode passes the live token and `msa`, while offline mode passes cached UUID/name, no accessToken property, and `legacy` user type. The test captures the actual options passed to XMCL and starts no Minecraft process.
- [x] Implement the explicit mode branch without allowing an online-token validation failure to fall back to offline.
- [x] Run full client-engine suites on Windows and Linux x86-64 and TypeScript typechecking on both.

### Task 3: Document offline limits and refresh release evidence

**Files:**
- Modify: `minecraft/client-engine/UPSTREAM.md`
- Modify: `docs/MINECRAFT.md`
- Modify: `../PLAN.md`, `../CHECKLIST.md`

- [x] Document that offline launch needs a previously verified profile and complete cached artifacts; it does not authenticate online multiplayer.
- [x] Run the full Linux-native test suite (284 passed, 3 environment/platform skips), Windows suite (142 passed, 85 Linux-only skips), and TypeScript typecheck on both.
- [x] Confirm native Linux descriptor-pinned launch tests pass and platform-unsupported launches still fail closed.
- [x] Keep real offline gameplay, Microsoft app registration, and target-device RAM measurements as external release gates.

## Follow-up verification (2026-11-18)

- [x] Added an internal `createLaunchInstanceRunner` dependency seam; it is intentionally omitted from the package's public `src/index.ts` exports.
- [x] Captured actual XMCL launch options for online and offline sessions and verified token presence/absence, normalized profile UUID, username, and `msa`/`legacy` user types without starting the game.
- [x] Re-ran the complete Linux and Windows client-engine suites and Windows typecheck after the runner refactor; Linux 284 passed / 3 skipped, Windows 142 passed / 85 platform-skipped, zero failures.
