# Bounded JSON Structure Worker Job Design

## Goal

Add a third useful fixed operation to the opted-in Linux worker pool: summarize the structure of a small JSON document without returning object keys or scalar values. Keep the worker unable to accept arbitrary code, shell commands, paths, URLs, files, or network tasks.

## Contract

- New job type: `text.json-summary`; required Linux-worker compatibility label: `data.json-summary`.
- The existing owner-only `{type,text}` API accepts the complete JSON document as UTF-8 text, bounded by the existing 32 KiB input cap.
- A document contains exactly one valid JSON value. Root scalars, arrays and objects are supported; trailing JSON values and malformed syntax are rejected.
- Traverse at most 8,192 JSON values and a maximum nesting depth of 32. Root depth is 1. These bounds are in addition to the byte cap.
- Reject duplicate object member names after JSON escape decoding. This avoids ambiguous summaries. Keys are counted but never returned.
- Return existing `words`, `runes`, and `bytes` counters plus `jsonSummary`: `objects`, `arrays`, `strings`, `numbers`, `booleans`, `nulls`, `objectKeys`, and `maxDepth`. Scalar counts include values, not member names. `objectKeys` counts member names. Empty objects/arrays count as values. `maxDepth` is 0 only for no value; empty input is invalid.
- Never return keys, strings, number lexemes, or other source content in the result. Result JSON stays within the existing 8 KiB cap.
- The coordinator recomputes and compares the exact result before consuming the lease completion. Capability labels remain compatibility hints and never grant authority.
- Existing owner audit, signed requests, one-use two-minute leases, three attempts, cancellation, retention and privacy behavior remain unchanged.
- SQLite schema 27 expands the fixed job-type check to exactly `text.word-count`, `text.csv-summary`, and `text.json-summary`; both indexes and every existing row must survive migration.

## Safety and implementation

Use Go's standard-library `encoding/json.Decoder` with `UseNumber` and token-level traversal in the pure `internal/workerjob` package. The worker makes no filesystem, shell, process, network, database, or helper calls while computing a result. The input remains stored by HomeOS under the existing job-retention policy and is delivered only to its selected worker. The strict decoder rejects unknown claim/result fields.

## Acceptance

- Deterministic results for nested and empty-container JSON values, escaped keys, Unicode strings, numbers, booleans, and null.
- Reject invalid UTF-8/JSON, empty documents, trailing values, duplicate decoded keys, depth 33, and more than 8,192 values; accept exact byte/depth/node limits.
- Result omits all source keys and scalar values; JSON and CSV job result shapes remain unchanged.
- API tests cover create, claim, completion, exact coordinator recomputation, wrong results, malformed input, and type-specific capability gating.
- Schema 26 to 27 migration preserves JSON-typed CSV history and all row state, result, timestamps, and indexes. Arbitrary job types remain rejected.
- Worker pairing advertises the new compatibility label; the agent validates, computes and signs completion for the new type and rejects unsupported or malformed claims.
- Run focused tests, the full Go command/internal suite, `go vet`, OpenAPI parsing, ARM64 test-package compilation and matched amd64/arm64 Debian package checks.

## External gates

This operation does not qualify physical workers, cross-platform agents, native Ubuntu deployment, resource impact, or the trustworthiness of a paired worker. A compatibility label does not attest that a worker will keep input private.
