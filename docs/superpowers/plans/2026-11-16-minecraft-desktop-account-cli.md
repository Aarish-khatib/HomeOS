# Minecraft Desktop Account CLI Implementation Plan

> **For agentic workers:** Implement the checked tasks in order and verify each task before continuing.

**Goal:** Add paired-desktop commands for Microsoft/Minecraft sign-in and sign-out.

**Architecture:** Reuse the existing PKCE authentication service and OS keyring store. Bind a local loopback listener on a documented fixed port before exposing the sign-in URL; keep all tokens on the desktop.

**Tech Stack:** TypeScript, Node HTTP, `@napi-rs/keyring`, existing XMCL authentication adapters, Node test runner.

## Global Constraints

- Redirect URI is `http://localhost:53682/oauth/callback`; the user supplies their public client ID during pairing.
- Sign-in output contains only the verified username and account ID; no credentials, access tokens, authorization codes, or callback URL.
- Refresh tokens remain in the operating-system keyring; no account credential is sent to HomeOS.
- Commands stay local to the paired desktop and outside UI/UX.

---

### Task 1: Make callback readiness observable

**Files:** `homeos/minecraft/client-engine/src/account-auth.ts`, `test/account-auth.test.ts`.

- [x] Add a one-shot listener-ready callback after the loopback server binds.
- [x] Test listener readiness before issuing a callback request, then verify PKCE state checking and callback-response secrecy.

### Task 2: Add sanitized account commands

**Files:** `desktop-agent-cli.ts`, `test/desktop-agent-cli.test.ts`.

- [x] Accept `sign-in` and `sign-out`; the strict argument parser rejects unsupported/duplicate options and malformed account IDs, and state-directory resolution rejects paths outside the fixed private location.
- [x] Sign in with the paired public client ID, display the URL only after listener readiness, store the credential through `MinecraftAccountService`, and print only the verified username/account ID.
- [x] Sign out one validated account through `MinecraftAccountService.signOut` and update its verified local inventory entry.
- [x] Add injected account-flow seams and tests for sign-in listener-ready ordering, metadata-save handoff, sanitized completion output, sign-out credential removal order, and absence of account/secret output. Tests use fake account-service and persistence adapters; no live account or operating-system keyring is required.

### Task 3: Document and verify

**Files:** `homeos/docs/MINECRAFT-CLIENT-AGENT.md`, root `PLAN.md`, `CHECKLIST.md`.

- [x] Document the exact registration redirect, local commands, keyring dependency, and sanitized failure behavior in `homeos/docs/MINECRAFT-CLIENT-AGENT.md`.
- [x] Run typecheck/build and focused account/CLI tests; the current full Linux x86-64 suite passes 313 tests with four WSL environment skips, and the Windows suite passes 159 with 93 Linux-only skips.
- [ ] Keep real Microsoft sign-in, account entitlement, and graphical gameplay listed as target-host qualification gates.
