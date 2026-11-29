# App log secret redaction implementation plan

> **For agentic workers:** Use this plan task by task. Each task is a self-contained code/doc change with its own verification.

**Goal:** Redact common credential material from bounded app logs before the authenticated HomeOS API returns them.

**Architecture:** Add a stateless redaction package and call it in `getAppLogs` only after the existing host response and raw-size checks and before the audited response is released. Preserve admin authorization, audit-before-release, fixed host-helper behavior, and the 1 MiB raw payload ceiling.

**Tech Stack:** Go standard library, existing API/OpenAPI/documentation.

**Status:** Complete. Full Go tests and vet pass; OpenAPI parses; amd64/arm64 `.52` package checksums and metadata validate; packaged OpenAPI/operations/security documents match source; `.52` is installed in WSL with services inactive.

## Global constraints

- Do not change the host-helper RPC protocol or its privileges.
- Keep app-scoped admin authorization and fail-closed audit-before-release.
- Never persist raw or redacted logs.
- Treat redaction as best-effort; logs may still contain personal data or novel secret encodings.
- Keep processing bounded by the existing 1 MiB raw response limit.

---

### Task 1: Implement and exercise a stateless redactor

**Files:**
- Create: `homeos/internal/logredact/redact.go`
- Create: `homeos/internal/logredact/redact_test.go`

**Interface:**
- `Redact(input []byte) []byte` returns a new byte slice with common credential-bearing values replaced by `[REDACTED]`.
- Redact credential-key assignments, Basic/Bearer credentials, JWT-shaped strings, and complete PEM private-key blocks.
- Preserve line endings; an ambiguous unquoted credential assignment masks through the line ending.

**Steps:**

1. [x] Add table-driven tests for password/secret/token/API-key/authorization/cookie/session assignments in JSON-like, key-value, quoted, and unquoted forms.
2. [x] Add cases for Basic/Bearer credentials, JWTs, and multiline private-key PEM blocks.
3. [x] Add cases for ordinary text, empty input, CRLF preservation, multiple lines, and byte input containing invalid UTF-8.
4. [x] Implement compiled package-level regular expressions and deterministic replacement without logging input or mutating caller-owned memory.
5. [x] Run `go test ./internal/logredact` and inspect the exact output for every case.

### Task 2: Redact API output without weakening existing controls

**Files:**
- Modify: `homeos/internal/api/server.go`
- Modify: `homeos/internal/api/server_test.go`

**Steps:**

1. [x] Pass successful app-log output through `logredact.Redact` after the existing 1 MiB raw-size check.
2. [x] Preserve audit write ordering before setting status or writing a response body.
3. [x] Test redaction of Authorization credentials and JSON password values while preserving ordinary diagnostic text.
4. [x] Test that oversized raw data returns an error without exposing a partial body and that audit failure prevents response release.
5. [x] Run `go test ./internal/api ./internal/logredact`.

### Task 3: Publish accurate API and operator guidance

**Files:**
- Modify: `homeos/api/openapi.yaml`
- Modify: `homeos/docs/OPERATIONS.md`
- Modify: `homeos/docs/SECURITY.md`
- Modify: `CHECKLIST.md`
- Modify: `PLAN.md`

**Steps:**

1. [x] Describe the endpoint as returning best-effort redacted text, not guaranteed sanitized output.
2. [x] Retain the warning that logs can still contain personal information or unsupported secret formats and grant admin access carefully.
3. [x] State that HomeOS does not retain logs and that audit failure prevents release of the body.
4. [x] Record verification results without implying redaction is complete data-loss prevention.
5. [x] Parse OpenAPI YAML and run the full HomeOS Go suite and `go vet`.
6. [x] Build amd64 and arm64 Debian packages, verify checksums/metadata and the packaged OpenAPI/security/operations documentation, then install amd64 in WSL while leaving services disabled.
