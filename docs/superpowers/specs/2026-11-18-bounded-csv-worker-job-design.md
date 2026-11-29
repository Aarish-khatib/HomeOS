# Bounded CSV worker job design

## Goal

Add one useful fixed worker operation alongside `text.word-count`: summarize a small CSV document on an explicitly selected, paired Linux worker. Keep the worker system incapable of accepting arbitrary code, files, paths, URLs, or shell commands.

## Contract

- New job type: `text.csv-summary`; required worker compatibility label: `data.csv-summary`.
- The existing owner-only worker-job API continues to accept `{type,text}`. For `text.csv-summary`, `text` is the complete UTF-8 CSV document and remains limited to 32 KiB. The bytes are retained by HomeOS only for the job's existing lease/retry/result retention lifecycle.
- CSV must have a header and at least one column. Header names must be non-empty, trimmed, valid UTF-8, free of control characters, unique by exact string, and at most 256 bytes/128 Unicode code points. A maximum of 64 columns and 1,000 data records are accepted. Each decoded field is limited to 4,096 bytes. Ragged records and malformed quoting are rejected; blank lines follow Go `encoding/csv` behavior and are ignored.
- Summary output has `rows` and a stable ordered `columns` array. Each column contains its zero-based `index` and count of non-empty data values; values containing only Unicode whitespace count as empty. Headers and cell contents are never echoed in the result. The existing word/rune/byte counters remain present and are calculated for both fixed operations.
- The coordinator recomputes and compares the exact typed result before consuming the lease completion. A wrong or malformed summary is rejected without changing job state.
- A job can be created only for a selected active Linux worker advertising the corresponding compatibility label. Declared capabilities remain scheduling hints, never permissions. Claim selection skips jobs the worker cannot execute.
- Cancellation, signed claim/completion, one-use lease tokens, attempt bounds, owner audit and existing retention rules are unchanged.
- SQLite schema 26 expands only the fixed `worker_jobs.job_type` constraint while preserving every existing row, state, result, timestamp and both indexes.

## Safety and resource bounds

The operation uses the Go standard-library CSV parser in memory. It makes no file, shell, network, database, or host-helper calls on the worker. Input is capped at 32 KiB, rows at 1,000, columns at 64, field bytes at 4,096, and serialized result at 8 KiB. It rejects invalid UTF-8, invalid headers, malformed quoting and inconsistent row widths. No resource reading or CSV content is sent anywhere beyond the existing signed job protocol.

## Implementation units

1. `internal/workerjob`: pure fixed-operation validation and deterministic result computation shared by the worker and coordinator.
2. `internal/store`: schema-26 migration, fixed-type/capability checks, typed result validation and migration preservation tests.
3. `internal/api`: strict create-body validation, compatible worker checks, typed claim/completion contract and OpenAPI.
4. `internal/workeragent`: advertise the CSV capability, validate the typed claim, compute and submit the summary.
5. Worker/operations/security docs, checklist and release evidence.

## Acceptance

- Valid CSV produces a deterministic summary with exact counters; the source column order is preserved by numeric indexes, while header names are validated but omitted from the result.
- Boundary and malformed cases reject before job creation or lease completion.
- The worker handles both job types and continues to reject unknown job types and fields.
- An incompatible worker cannot be assigned the job; a compatible worker receives it through the existing signed, one-use lease path.
- Schema 25 to 26 migration preserves word-count job history exactly and keeps both indexes.
- Focused tests, the full Go suite, `go vet`, OpenAPI parsing, amd64/arm64 package verification, and disabled-service WSL package upgrades pass before release evidence is updated.

## External gates

This change does not qualify physical worker hardware, cross-platform clients, target-device resource impact, foreground-aware throttling, or native Ubuntu deployment.
