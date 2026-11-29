# Bounded Markdown heading-summary worker operation

**Status:** Approved under the user's standing authorization to add and implement non-UI HomeOS features.

## Goal

Add one deterministic worker operation that reports the heading-level distribution of owner-supplied Markdown without returning any document text.

## Approaches considered

1. **Fixed heading counts (recommended):** recognize top-level ATX headings outside fenced code and return six level counts. This is small, portable, deterministic, and keeps heading text private.
2. Return heading strings and order: more useful as an outline, but copies personal document text into durable worker results and owner status.
3. Render Markdown or load extensions: broad format support requires an HTML/parser dependency and expands the worker's execution and output surface.

Use approach 1. This extends the established fixed-operation model without granting the worker file, process, network, or extension access.

## Contract

- Operation: `text.markdown-heading-summary`; compatibility label: `data.markdown-heading-summary`.
- Input is UTF-8 text capped at 32 KiB and 4,096 logical lines. The owner provides it explicitly; workers never discover or read Markdown files.
- Line semantics match the current text operations: LF separates lines, one CR immediately before LF is removed, a trailing LF adds no phantom line, and a final unterminated line counts. Empty input has zero lines.
- Recognize only ATX headings outside fenced code: zero to three leading ASCII spaces, one to six `#` bytes, then end-of-line or ASCII space/tab. Count empty ATX headings. Heading contents never enter the result.
- Fenced blocks open with zero to three leading spaces followed by at least three identical backticks or tildes. A closing fence uses the same marker with at least the opening run length and only optional trailing spaces/tabs. Backtick opener info cannot contain a backtick. Ignore heading-like lines inside fences, including an unclosed fence through end-of-input.
- Deliberately ignore Setext headings, blockquote/list-contained headings, indented code beyond the fence handling above, and extensions; the operation is a documented structural subset, not a complete CommonMark parser.
- Result is exactly `{ "markdownSummary": { "lines": n, "headings": n, "level1": n, ..., "level6": n } }`. Counts are nonnegative and sum consistently. No source text, heading names, path, or document hash is returned.
- The coordinator recomputes the exact result before accepting it. The Linux and Windows agents process the fixed job in memory, with no shell, file, network, model, or database access.

## Integration and migration

Add the operation to the shared deterministic `workerjob` package, the worker-job result contract and coordinator validation, the capability allowlist and claim query, and Linux/Windows worker compatibility labels. Schema 34 rebuilds only `worker_jobs` to add the new fixed job type, preserving existing rows, states, indexes, and limits. OpenAPI and worker/operator docs list the exact bounds and Markdown subset. Existing four operations and result wire shapes remain unchanged.

## Failure behavior

Reject invalid UTF-8, byte overflow, line overflow, unknown operation types, malformed fenced-block logic only where it violates input parsing limits, unknown/missing/extra result fields, inconsistent counts, and wrong coordinator-recomputed results. Rejection creates no successful completion. The job uses existing lease retry and cancellation rules. Input remains local to HomeOS and is sent only to the selected worker after claim; already delivered text cannot be recalled.

## Verification

Tests cover empty and unterminated input, LF/CRLF boundaries, all heading levels, invalid hash boundaries, indentation, nested-looking text, backtick and tilde fences, longer closing runs, unclosed fences, literal heading text redaction, 4,096/4,097 line boundary, 32 KiB limit, exact JSON field sets, count invariants, Linux and Windows claim/complete, coordinator recomputation, schema-33 row/index preservation, and OpenAPI/documentation consistency. Run focused worker/store/API/agent tests, full Go tests and vet, OpenAPI 3.1 parsing, build amd64/arm64 packages, and qualify package installation with services disabled.

## Exclusions

No file picker, filesystem discovery, content-returning outline, full Markdown AST, HTML rendering, plugin/extensions, model inference, arbitrary code, or UI/UX change is included.
