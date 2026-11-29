# AI Notification Summary Implementation Plan

> **For agentic workers:** Execute this plan task-by-task in the shared workspace. Each task ends with a focused verification cycle. The repository has no Git metadata, so do not claim or attempt a commit.

**Goal:** Add a bounded assistant tool that summarizes the signed-in user's recent HomeOS notifications and requires separate per-turn consent before cloud disclosure.

**Architecture:** Reuse the existing owner-subject-scoped notification store query and global HomeOS Read authorization. A pure projection function returns at most 20 records' aggregate counts and the newest timestamp; a dedicated `notifications` scope is required by the fail-closed cloud tool filter.

**Tech Stack:** Go, existing `internal/api`, `internal/store`, SQLite, OpenAPI 3.1 YAML, Redocly CLI.

## Global Constraints

- The only tool is a read-only summary; it cannot mark notifications read or follow source IDs.
- Query no more than 21 records and summarize no more than 20.
- Return only sample size, `hasMore`, unread count in that sample, counts for the fixed event types (plus `other`), and newest creation timestamp.
- Never return notification IDs, source IDs, user subject, individual read timestamps, raw content, or unknown event type strings.
- Offer the tool only with global HomeOS Read authorization and recheck authorization when the tool runs.
- Cloud use requires the exact new per-turn `notifications` scope; unrelated scopes do not grant it.
- Do not persist the scope, prompt, or tool results.
- Preserve the project's current Go version, dependency set, error envelope, audit behavior, and authenticated assistant route.

---

### Task 1: Implement and test the private summary projection

**Files:**

- Create `homeos/internal/api/assistant_notification_summary.go` for the bounded output type and projection function.
- Create `homeos/internal/api/assistant_notification_summary_test.go` for pure projection tests.

**Interfaces:**

- `summarizeNotificationItems(items []store.Notification) assistantNotificationSummary` accepts up to 21 newest records, truncates to 20, and derives `hasMore` from the extra sentinel row.
- `assistantNotificationSummary` serializes `sampled`, `hasMore`, `unread`, `eventTypeCounts`, and optional `latestCreatedAt`.

- [x] Write tests for zero items, mixed read/unread items, newest timestamp, all fixed event-type counts, and an unexpected type counted only under `other`.
- [x] Add a more-than-20 fixture and verify the caller truncates to 20 and reports `hasMore`.
- [x] Marshal the result and assert the serialized JSON contains no notification ID, source ID, user subject, individual read timestamp, or unknown event type string.
- [x] Run `go test ./internal/api -run TestAssistantNotificationSummary -count=1` in Ubuntu 24.04 WSL; the new projection tests initially failed to compile because the projection was not yet implemented.
- [x] Implement the fixed projection using explicit event-type cases and RFC3339Nano UTC formatting for only the newest event time.
- [x] Run `go test ./internal/api -run TestAssistantNotification -count=1`; all focused summary, tool authorization, cloud scope, and duplicate-scope tests pass.

### Task 2: Register the tool and enforce per-turn cloud scope

**Files:**

- Modify `homeos/internal/api/assistant.go` to accept the `notifications` scope, classify `summarize_notifications`, and register the tool only under global Read access with execution-time authorization recheck.
- Modify `homeos/internal/api/assistant_test.go` to verify tool availability, execution, cloud filtering, scope validation, and redaction.

**Interfaces:**

- Tool name: `summarize_notifications`.
- Tool arguments: the existing empty JSON object schema; no user-selectable subject, cursor, or limit.
- Tool result: `assistantNotificationSummary`.
- Store call: `s.repo.ListNotifications(ctx, session.Subject, "", 21)`; truncate to the newest 20 before projection.

- [x] Add tests that an authorized user receives the tool and a caller without global Read does not.
- [x] Exercise the tool with notifications for two OIDC subjects; verify the signed-in caller receives only their own one-event aggregate, the implementation queries exactly 21 rows for the session subject, and private job diagnostics remain absent.
- [x] Add a cloud-filter test proving `notifications` enables only this classification and `app-data` alone does not.
- [x] Add a signed API request test proving duplicate notification scopes are rejected before the assistant provider is called.
- [x] Implement the handler with current-subject store access, maximum 21 query rows, explicit 20-row projection, and authorization recheck.
- [x] Run `go test ./internal/api -run TestAssistantNotification -count=1`; all focused API tests pass.
- [x] Run `go test -race ./internal/api -run TestAssistantNotification -count=1`; the tool and store interactions pass under the race detector.

### Task 3: Update API/docs and qualify the complete source

**Files:**

- Modify `homeos/docs/ASSISTANT.md` with the new scope's exact disclosure and limits.
- Modify `homeos/api/openapi.yaml` to add `notifications` to `AssistantTurn.externalDataScopes.items.enum` and describe the bounded notification summary in the assistant operation.
- Modify root `CHECKLIST.md` and `PLAN.md`, plus `homeos/dist/RELEASE-CURRENT.md`, only after tests and package verification pass.

- [x] Document that `notifications` discloses only up to 20 recent-item counts, unread sample count, `hasMore`, and the newest timestamp; it reveals no IDs or source payloads.
- [x] Add the scope to the OpenAPI enum and state that cloud scope remains one-turn and explicit.
- [x] Run Redocly OpenAPI lint; it validates all 131 operations with no errors when the owner-license and intentionally always-200 `/health` 4xx policy rules are skipped.
- [x] Run the complete serial Go test suite in Ubuntu 24.04 WSL; all packages pass. The strengthened two-subject notification integration test also passes as a focused latest-source run.
- [x] Run `go vet -p 1 ./...` in Ubuntu 24.04 WSL; it exits cleanly with no diagnostics.
- [x] Build matched `.194` amd64 and arm64 Debian packages and run `deploy/verify-runner-packages.sh 0.1.194`; checksum, metadata, ELF, document, maintainer-script, and systemd checks pass.
- [x] Update release records with exact hashes and mark only the implemented notification-summary assistant slice complete; keep native-provider, UI, and product-wide AI gaps open.
