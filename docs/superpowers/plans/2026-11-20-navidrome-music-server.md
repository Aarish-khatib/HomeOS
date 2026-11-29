# Navidrome Music Server Implementation Plan

> **For agentic workers:** UI/UX is user-owned. Keep Syncthing media read-only and the signed catalog unsigned.

**Goal:** Add a secure, optional Navidrome music-server candidate that reads HomeOS's managed Syncthing library.

**Architecture:** Navidrome consumes the exact `syncthing-files` media export read-only and stores its state in its own managed `/data` volume. A tightly constrained `data-setup` helper grants `CHOWN` only on that volume to set ownership, then the server starts as UID/GID 1000 with no capabilities. TCP 4533 is gateway-only and the app receives no outbound network grant.

**Tech Stack:** Go manifest validation, JSON Schema v1, Compose generation, HomeOS signed catalog, Docker Engine.

## Global Constraints

- Pin official image-index digest `sha256:38dc2727bfcfd5ede290f8ada114fc90368146f265ae4701ddddbcbe2a44ee52` for Navidrome `0.64.2`.
- Mount only `syncthing-files` export `media` (`data` / `Sync`) at `/music`, always read-only.
- Run the server and its health check as UID/GID `1000:1000`; grant only `CHOWN` to the exact data-setup helper.
- Disable the upstream insight collector; use only `app` networking and gateway-only TCP 4533.
- Do not expose the native Subsonic API through unauthenticated direct host ports.
- Keep the production trust key, accepted signed index and UI/UX unchanged.

---

### Task 1: Enforce fixed helper and server contracts

**Files:**
- Modify: `homeos/internal/manifest/manifest.go`
- Modify: `homeos/internal/manifest/manifest_test.go`
- Test: `homeos/internal/manifest`

- [x] Define `data-setup` with the pinned image, root identity, exact ownership command, only the writable `/data` volume, only `CHOWN`, and an exact ownership health check.
- [x] Define `navidrome` with UID/GID `1000:1000`, the writable `/data` volume, read-only `/music` signed export, gateway web port 4533, `app`-only network, disabled insight collector, helper-health dependency, and exact non-root health check.
- [x] Add mutation tests covering identity, image, command, capabilities, mount/share, port, network, collector, dependency and health boundaries.
- [x] Run `go test ./internal/manifest`.

### Task 2: Add the signed-catalog candidate

**Files:**
- Create: `homeos/catalog/starter/manifests/navidrome.json`
- Modify: `homeos/catalog/starter/manifests_test.go`
- Modify: `homeos/deploy/build-starter-catalog.sh`

- [x] Declare app ID `navidrome`, version `0.64.2`, license `GPL-3.0`, amd64/arm64, dependency `syncthing-files`, digest-pinned image, own `/data`, exact read-only `Sync` export, web port 4533, no internet/LAN, bounded resources and manual/keep-data policy.
- [x] Assert exact manifest fields and dependency closure; build Compose and assert no host `ports`, `read_only: true`, `cap_drop: [ALL]`, exact helper `cap_add: [CHOWN]`, root only for the helper, server UID 1000, and a read-only external `Sync` subpath mount.
- [x] Add the package and index entries in deterministic order in the starter bundle builder.
- [x] Run focused starter and Compose tests.

### Task 3: Qualify the HomeOS install and gateway behavior

**Files:**
- Modify: `homeos/internal/api/syncthing_quantum_docker_test.go`

- [x] Implement an opt-in disposable signed-catalog install through the authenticated HomeOS install-plan API, including cleanup on failure.
- [x] Verify the running server process is UID/GID 1000 with zero effective/permitted capabilities; verify `/data` is writable and `/music` is readable but rejects writes; confirm port 4533 is not published on the host.
- [x] Fetch `/ping` through an exchanged HomeOS gateway ticket, revoke the enrolled device, and confirm the next gateway request is denied.
- [x] Stop containers and remove all disposable containers, volumes, networks, package bundle and temporary signing key even when assertions fail.

### Task 4: Document, validate bundle and record status

**Files:**
- Modify: `homeos/catalog/starter/README.md`
- Modify: `homeos/docs/CATALOG.md`
- Modify: `CHECKLIST.md`
- Modify: `PLAN.md`

- [x] Document source, license, digest, read-only media behavior, disabled insight collector, gateway-only browser access, native Subsonic auth limitation, unsigned state and remaining host/library/target gates.
- [x] Build and verify the complete candidate bundle with a disposable signer; remove signer and bundle without importing or changing accepted trust. Ten packages verified; no production trust was changed.
- [x] Run full `go test -p 1 -timeout=300s ./... -count=1`, `go vet -p 1 ./...`, OpenAPI parse, and the opt-in real-Docker test; record exact evidence and any remaining gates.

## Remaining release gates

Native Ubuntu, real music-library scan and playback, production signing/import, browser ingress, authenticated native Subsonic API access, and target-hardware resource qualification remain open.
