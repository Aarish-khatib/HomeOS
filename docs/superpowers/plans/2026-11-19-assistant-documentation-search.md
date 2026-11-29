# Assistant Documentation Search Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let authorized users search fixed HomeOS operational documentation through the local assistant without exposing other filesystem content.

**Architecture:** Load a small fixed Markdown allowlist from `/usr/share/doc/homeos` into an in-memory lexical index at daemon startup. Add a read-authorized assistant tool that rechecks access, returns bounded source-labelled excerpts, and uses the existing audit wrapper.

**Tech Stack:** Go 1.27.4, `io/fs`, standard-library Markdown line handling, HomeOS assistant broker/API, Go tests.

## Global Constraints

- Search only the allowlisted packaged Markdown files; never read logs, configs, user files, or app data.
- Require global HomeOS Read both when exposing and executing the tool.
- Keep queries/results bounded, return no absolute host paths, persist no query/index/history, and make no network calls in the index.
- Treat returned excerpts as untrusted model input; ordinary tool auditing must complete before the model receives them.

---

### Task 1: Build the bounded documentation index

**Files:**
- Create: `homeos/internal/assistant/knowledge.go`
- Create: `homeos/internal/assistant/knowledge_test.go`

**Interfaces:**
- Produces `NewDocumentationSearcher()`, `KnowledgeSearcher`, `KnowledgeHit`, and `Search(ctx, query)`.
- The package-private loader accepts an `fs.FS` for deterministic tests; production validates the fixed system documentation directory before reading it.

- [x] Test fixed source allowlist, unsafe/missing files, aggregate and per-file size caps, invalid/cancelled queries, deterministic term ranking, absolute-path redaction, and excerpt/result bounds.
- [x] Implement production root safety checks and the in-memory paragraph index; add no third-party dependency.
- [x] Run `go test ./internal/assistant`.

### Task 2: Wire the permission-scoped assistant tool

**Files:**
- Modify: `homeos/internal/api/server.go`
- Modify: `homeos/internal/api/assistant.go`
- Modify: `homeos/internal/api/assistant_test.go`
- Modify: `homeos/internal/assistant/client.go`
- Modify: `homeos/internal/assistant/client_test.go`
- Modify: `homeos/cmd/homeosd/main.go`

**Interfaces:**
- `api.Config.DocumentationSearch` carries `assistant.KnowledgeSearcher`.
- `search_homeos_docs` accepts exactly `{ "query": string }` and returns only `{ "results": KnowledgeHit[] }`.

- [x] Add the tool only for a configured searcher and a current global Read grant; recheck authorization at execution.
- [x] Keep the tool result under the current result cap and tell Ollama to treat excerpts as untrusted references.
- [x] Test authorized search, absent permission/tool, permission revocation before execution, and source/path privacy.
- [x] Initialize the searcher from `/usr/share/doc/homeos`; if its root is unsafe or unavailable, keep the assistant available without the search tool.
- [x] Run focused assistant and API tests.

### Task 3: Document and verify

**Files:**
- Modify: `homeos/docs/OPERATIONS.md`
- Modify: `homeos/docs/SECURITY.md`
- Modify: `homeos/api/openapi.yaml`
- Modify: `CHECKLIST.md`

- [x] Document searchable source scope, permission, limits, no-retention behavior, and excluded private sources.
- [x] Run the full Go test suite and `go vet`; build amd64 and arm64 Debian packages, verify their checksums/metadata, and confirm the packaged searchable docs match source.
