# Public Manifest Environment Settings Implementation Plan

> **For agentic workers:** Implement inline in this workspace, completing each task and verification before moving to the next.

**Goal:** Allow signed HomeOS app manifests to declare bounded, public per-service environment settings and pass them literally to the container through generated Compose configuration.

**Architecture:** Add an optional typed environment-entry array to manifest schema v1 and validate names, duplicates, count, UTF-8, length, and control characters in the manifest layer. The Compose adapter converts entries to a mapping and escapes dollar signs before Compose sees them; file-backed HomeOS secrets remain independent.

**Tech Stack:** Go, embedded JSON Schema, Docker Compose JSON project files.

## Global Constraints

- No raw Compose fragment or host-controlled environment expansion.
- Values are public signed-manifest data; secrets stay in the existing root-managed file-backed secret store.
- No Docker socket, host-path, network, port, capability, or privilege changes.
- Invalid manifests fail before runtime or Docker calls.

---

### Task 1: Define and validate manifest environment entries

**Files:**
- Modify: `homeos/internal/manifest/manifest.go`
- Modify: `homeos/internal/manifest/schema-v1.json`
- Modify: `homeos/internal/manifest/manifest_test.go`

**Interfaces:**
- Add `EnvironmentVariable{Name string, Value string}` and `Service.Environment []EnvironmentVariable`.
- Add `const MaxEnvironmentVariables = 64` and `const MaxEnvironmentValueBytes = 4096`.
- Validate key syntax, uniqueness, UTF-8, byte length, and absence of Unicode control characters.
- Add helper `ComposeEnvironmentValue(value string) string` that replaces each `$` with `$$`.

- [x] Add tests for a valid ordinary value and values containing `$HOME` and `${HOST_VALUE}`.
- [x] Add tests rejecting invalid keys, duplicate names, 65 entries, 4097-byte values, invalid UTF-8 in a directly constructed manifest, and NUL/CR/LF/control characters.
- [x] Add the optional array to the service schema with `maxItems: 64`, exact `name`/`value` properties, and `additionalProperties: false`.
- [x] Implement equivalent Go validation and the Compose escaping helper.
- [x] Run `go test ./internal/manifest -count=1` from `homeos`; all new tests and existing manifest tests must pass.

### Task 2: Render the validated values into Compose

**Files:**
- Modify: `homeos/internal/runtime/compose/project.go`
- Modify: `homeos/internal/runtime/compose/project_test.go`

**Interfaces:**
- Add `Environment map[string]string` to the generated `serviceFile` JSON model.
- During `Build`, populate a new mapping from the validated entries, preserving each value through Compose interpolation escaping.

- [x] Add a test that parses generated Compose JSON and checks the exact key/value mapping, including values with `$HOME` and `${HOST_VALUE}` represented as `$$HOME` and `$${HOST_VALUE}` in the Compose file.
- [x] Add a test confirming an app with no entries still omits the `environment` field.
- [x] Implement the mapping in `Build` without modifying networks, ports, mounts, capabilities, secrets, or resource limits.
- [x] Run `go test ./internal/runtime/compose -count=1` from `homeos`; all project generation tests must pass.

### Task 3: Document the public-value boundary

**Files:**
- Modify: `homeos/docs/CATALOG.md`
- Modify: `homeos/docs/SECURITY.md`
- Modify: `homeos/docs/OPERATIONS.md`

- [x] Document the exact field shape and bounds in the catalog publisher guidance.
- [x] State that values are public signed-manifest content and credentials must use declared file-backed secrets.
- [x] State that Compose interpolation is escaped and no host environment value is read.
- [x] Check all three docs for consistent field names, limits, and secret handling.

### Task 4: Verify the full integration

**Files:**
- No source changes unless verification finds a defect.

- [x] From `homeos`, run `go test -p 1 -timeout=240s ./... -count=1` (pass).
- [x] From `homeos`, run `go vet -p 1 ./...` (pass).
- [x] Run a disposable Compose configuration and container check in Ubuntu 24.04 WSL. A generated HomeOS Compose project ran a disposable BusyBox container with host `HOME` and `HOST_VALUE` set to different strings; inside the container the values were literally `$HOME` and `${HOST_VALUE}`.
- [x] Extend catalog signing tests to prove public environment entries survive package verification and tampering with a signed setting invalidates the package; `go test ./internal/catalog -count=1` passes.
- [x] Confirm no production signing key or current signed catalog snapshot was used or changed.
- [x] Record final suite, vet and package results in root `PLAN.md`, `CHECKLIST.md`, and `dist/RELEASE-CURRENT.md`; leave native target-host qualification open.
