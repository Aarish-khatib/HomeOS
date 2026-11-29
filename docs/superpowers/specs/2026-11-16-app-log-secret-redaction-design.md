# App log secret redaction design

## Status

Implemented on 2026-11-16. The redactor and API tests pass, and the full HomeOS Go suite, `go vet`, and OpenAPI YAML parsing pass. Matching amd64/arm64 `.52` packages pass checksum and metadata checks; embedded OpenAPI/operations/security files match source, and `.52` is installed in WSL with HomeOS services inactive.

## Goal

Reduce accidental credential disclosure from the authenticated, audited app-log API while retaining useful operational context.

## Current behavior

`GET /api/v1/apps/{appID}/logs` requests bounded recent Docker Compose logs through the fixed host-helper operation. It requires app-scoped admin authorization, checks the returned payload is at most 1 MiB, writes an audit record, and then returns the text unchanged. Application logs may contain passwords, access tokens, authorization headers, cookies, JWTs, or private-key material.

## Design

Apply a pure, deterministic redaction function in the control service immediately before the response is released. It masks:

- values assigned to credential-oriented keys such as password, secret, token, API key, access key, private key, authorization, cookie, session ID, or client secret, using `:` or `=` separators;
- Basic and Bearer authorization credentials;
- JWT-shaped three-segment values;
- complete PEM private-key blocks.

Credential assignments preserve the key, separator, and any surrounding value quotes and replace the value with `[REDACTED]`. For unquoted values, redact through the end of that line to avoid leaking the rest of an ambiguously delimited credential. The implementation retains line endings and does not persist logs. It runs only after the existing raw-size limit and before the response body is written. Authorization and audit ordering remain unchanged: the client receives no response body if audit persistence fails.

Redaction is best-effort and not a data-loss-prevention guarantee. It does not remove arbitrary personal information, and novel or encoded credential formats may not match. The endpoint remains admin-only and audited, and documentation continues to advise treating logs as sensitive.

## Alternatives considered

1. Return raw logs with a stronger warning: preserves diagnostic fidelity but leaves a known credential-disclosure path.
2. Disable log access: avoids that API disclosure but removes an already implemented operational feature.
3. Always redact common credential patterns at the API boundary (selected): reduces accidental exposure without changing the host-helper protocol or retaining logs.

## Verification

Unit tests cover each pattern, mixed and multiline output, line-ending preservation, unchanged ordinary text, and over-redaction of unquoted assignments. API tests prove an authorized admin receives redacted output, a viewer remains denied, audit is still required before release, and the existing payload size ceiling remains in force. OpenAPI and operator/security docs describe the output as redacted best-effort text.

## Self-review

- Scope is limited to the existing app-log API; no UI, persistent log store, host-helper privilege, or Docker access change is introduced.
- The filter is deterministic, stateless, bounded by the pre-existing 1 MiB response limit, and does not log its input.
- Redaction happens before release but cannot protect logs against a compromised control service or detect arbitrary personal data. The endpoint's authorization and audit requirements remain necessary.
- The selected rule intentionally prefers masking excess line content over exposing an ambiguous unquoted credential value.
