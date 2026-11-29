# Bounded log-summary worker job design

## Goal

Add one local-only fixed worker operation that summarizes the severity distribution of a small log-text sample without returning its contents, paths, hostnames, or other source strings. It extends the existing owner-selected, paired-Linux-worker protocol and does not add filesystem or host-log access.

## Approaches considered

1. **Extend the existing fixed worker-job pipeline (recommended).** Add one pure parser and one typed result, then reuse the existing signed claim, lease, capability check, coordinator recomputation, audit, and retention paths. This keeps the worker's authority narrow and avoids a new protocol.
2. **Add a separate log-analysis service.** This would duplicate authentication, job state, worker selection, and result validation for a small deterministic operation.
3. **Accept configurable patterns or regexes.** This could recognize more log formats, but creates a broader and harder-to-bound input language and makes results less predictable. It is outside this feature.

## Contract

- New fixed job type: `text.log-summary`; required Linux-worker compatibility label: `data.log-summary`.
- Reuse the existing owner-only `{type,text}` request. The caller supplies the complete UTF-8 text explicitly. HomeOS stores it under the existing job lifecycle and sends it only to the selected active worker after claim.
- Input is limited to 32 KiB and 4,096 logical lines. Empty input is valid and has zero lines. Invalid UTF-8 is rejected.
- LF (`\n`) separates lines. A single CR immediately before LF is part of the CRLF terminator and is excluded from the line. A bare CR remains line content. A final LF terminates the preceding line and does not create an extra phantom line; a final non-empty unterminated line is counted.
- A line containing only ASCII spaces and tabs is blank. Leading ASCII spaces and tabs are ignored only when checking the severity prefix.
- Recognize only these exact, case-sensitive tokens at the start of the remaining line: `[TRACE]`, `[DEBUG]`, `[INFO]`, `[WARN]`, `[ERROR]`, and `[FATAL]`. A token must be followed by end-of-line, an ASCII space, or a tab. Each nonblank line counts in exactly one category: one severity counter or `unclassifiedLines`.
- The result for this type is exactly a `logSummary` object with `lines`, `blankLines`, `unclassifiedLines`, `trace`, `debug`, `info`, `warn`, `error`, and `fatal`. The counts under `logSummary` sum to `lines`. Unlike older worker result types, it does not include the common `words`, `runes`, or `bytes` counters. No source text, severity suffix, path, hostname, key, or arbitrary metadata is returned. Prefixes are informational and are not security evidence.
- The coordinator recomputes and compares the exact result before consuming the one-use lease completion. Capability labels remain scheduling compatibility hints, not permissions.
- The current lifecycle remains unchanged: owner audit, signed requests, lease and retry rules, worker pause/revocation behavior, cancellation, and retention continue to apply. Cancellation cannot recall text already delivered to a worker.
- SQLite schema 27 expands the fixed job-type constraint to exactly `text.word-count`, `text.csv-summary`, `text.json-summary`, and `text.log-summary`. Both worker-job indexes and every existing row must survive migration to schema 28.

## Safety and components

1. `internal/workerjob` validates UTF-8/byte/line bounds and computes the deterministic, source-free summary using only the Go standard library.
2. `internal/store` adds the fixed type, exact result validation, `data.log-summary` compatibility gating, and a preserving schema migration.
3. `internal/workeragent` advertises the compatibility label, validates the fixed claim, computes the result, and returns it through the existing signed completion route.
4. `internal/api` retains the same owner-only create/claim/complete flow and documents the exact request and result fields in OpenAPI. The typed result decoder and coordinator comparison must distinguish the new `logSummary`-only result from existing result envelopes without changing their wire shapes.
5. Worker and operations documentation explain that the caller explicitly submits text, results are only simple counts, no host logs are read, and severity labels do not establish trust.

The operation must not read local log files, inspect host identity, make network calls, run commands, interpret paths, accept caller-supplied patterns, or return any source-derived strings. Input and result stay within existing 32 KiB and 8 KiB limits.

## Acceptance

- Deterministic tests cover empty text, LF and CRLF, trailing LF, an unterminated final line, blank/whitespace-only lines, indentation, every exact severity token, case mismatch, invalid token boundaries, unknown prefixes, Unicode text, exactly 4,096 lines, and rejection of 4,097 lines and over-limit/invalid UTF-8 input.
- Verify that every valid line is counted once and the category totals equal `lines`; serialized results contain exactly the permitted `logSummary` fields and no common text counters or input marker strings.
- API/store tests cover owner creation, selection of only a compatible active Linux worker, claim/completion, coordinator recomputation, wrong-result rejection without consuming the lease, and preservation of existing job rows and indexes during schema 27 to 28 migration.
- Worker tests prove the new label is advertised and the agent computes and submits the exact fixed result while rejecting malformed or unsupported claims.
- Parse OpenAPI, run focused tests, the full Go command/internal suite and vet, ARM64 test-package compilation, and matched amd64/arm64 package validation before updating release evidence.

## External gates

This feature does not read or search a machine's logs, prove that severity prefixes are truthful, or qualify physical workers, native Ubuntu, resource usage, cross-platform agents, or target-hardware behavior.

## Self-review

- No visual surface is specified; UI and UX remain outside this feature.
- All parsing limits, line splitting, CRLF handling, blank-line behavior, prefix casing/boundaries, result fields, and category accounting are explicit.
- The summary is a count of user-supplied text, not a secure event attestation or a new host permission.
- Existing job result formats stay unchanged; the new result is a separate exact typed shape containing only the approved line categories.
