# Smart Home Allowlisted Controls Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add directly requested, audited Home Assistant light/switch controls under a separate write token and allowlist.

**Architecture:** The Home Assistant client retains its current read-only configuration and gains a separately configured controller capability. API and assistant calls both enter that bounded client only after `smart-home` `Operate` authorization and an intent audit; typed results expose no raw Home Assistant data.

**Tech Stack:** Go, Home Assistant REST API, HomeOS device-proof/CSRF API, Ollama tools, YAML OpenAPI, Debian packaging.

## Global Constraints

- Separate Home Assistant read and control bearer tokens and entity lists.
- Only configured `light.*` / `switch.*` entities and `turn_on` / `turn_off` are supported.
- No arbitrary domain, service, payload, URL, host, script, scene, lock, alarm or climate action.
- Require current device-scoped `smart-home` `Operate`, CSRF on HTTP mutation, and audit-before-call.
- Never return Home Assistant response bodies or bearer tokens.

---

### Task 1: Implement the Home Assistant control capability

**Files:**
- Modify: `homeos/internal/homeassistant/client.go`
- Modify: `homeos/internal/homeassistant/client_test.go`

**Interfaces:**
- Consumes the existing validated private origin, no-proxy transport and bounded entity helpers.
- Produces `NewClientWithControl(...)`, `AllowedControlEntityIDs()`, and `ControlEntity(ctx, entityID, service)`.

- [x] Keep `NewClient` read-only and backward compatible; add a constructor requiring a separate valid control token and nonempty unique allowlist when controls are enabled.
- [x] Require entity domain `light` or `switch` and service `turn_on` or `turn_off`; construct the URL from the configured origin and validated ID, and send only `{"entity_id":"..."}`.
- [x] Require HTTP 200, no redirects, no proxy, bounded timeout, and drain at most 32 KiB response content without decoding/returning raw state.
- [x] Test exact request method/path/body/auth token, separate-token validation, configured entity rejection, unsupported service/domain rejection, redirects, response errors and body bounds.

### Task 2: Add separate control configuration

**Files:**
- Modify: `homeos/internal/config/config.go`
- Modify: `homeos/internal/config/config_test.go`
- Modify: `homeos/cmd/homeosd/main.go`

**Interfaces:**
- Consumes the existing Home Assistant environment variables and `homeassistant.NewClient`.
- Produces opt-in control token/entity config passed to the Home Assistant client.

- [x] Read `HOMEOS_HOME_ASSISTANT_CONTROL_TOKEN` and `HOMEOS_HOME_ASSISTANT_CONTROL_ENTITY_IDS` with the same 32-entity bounds; require both together and require the existing private Home Assistant origin.
- [x] Reject a control token equal to the read token and reject any control allowlist entry outside light/switch domains.
- [x] Instantiate read and control features independently so the existing read-only integration remains usable when control is unset.

### Task 3: Add the authenticated API and assistant path

**Files:**
- Modify: `homeos/internal/api/smart_home.go`
- Modify: `homeos/internal/api/assistant.go`
- Modify: `homeos/internal/assistant/client.go`
- Modify: `homeos/internal/api/assistant_test.go`
- Modify: `homeos/internal/assistant/client_test.go`

**Interfaces:**
- Consumes current `smart-home` read routing, authorization manager, API audit, and typed assistant `Action` result.
- Produces `POST /api/v1/modules/smart-home/entities/{entityID}/actions` and the `control_smart_home` assistant tool.

- [x] Register a CSRF/device-proof route that accepts exactly `{service}`, requires current `smart-home` `Operate`, verifies control allowlist membership, audits intent before the upstream call, audits outcome, and returns only entity ID/service/accepted state.
- [x] Offer the assistant control tool only for current `Operate` grants and a nonempty control allowlist; recheck permission at execution time and allow at most one direct action per turn.
- [x] Extend typed assistant action validation to support exactly one `smart_home_control` item with entity ID, service, and accepted state; never include upstream response content.
- [x] Test read-only users are denied, revoked devices fail at execution, off-allowlist IDs never reach Home Assistant, failed intent audit prevents control, and the assistant does not serialize generated prose as action proof.

### Task 4: Document and verify

**Files:**
- Modify: `homeos/api/openapi.yaml`
- Modify: `homeos/docs/OPERATIONS.md`
- Modify: `homeos/docs/SECURITY.md`
- Modify: `CHECKLIST.md`
- Modify: `PLAN.md`

**Interfaces:**
- Consumes the implemented control route/client and assistant result contract.
- Produces exact root-only configuration guidance, usage limits, tests and release gates.

- [x] Document dedicated HA token setup and separate exact entity allowlist; explain that each token retains its Home Assistant user's permissions.
- [x] Describe route security, fixed services, audit behavior, uncertain physical outcome and unsupported device classes.
- [x] Run focused tests, all Go `internal` and `cmd` package tests, vet, OpenAPI 3.1 parse, matched `.86` package checksum/docs/unit verification, and install/refresh in Ubuntu 22.04 WSL with all HomeOS units disabled/inactive.
- [x] Record that live Home Assistant, native Ubuntu and target-device qualification remain open.
