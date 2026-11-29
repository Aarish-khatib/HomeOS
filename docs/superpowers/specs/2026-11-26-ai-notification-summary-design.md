# AI notification summary design

## Goal

Let a signed-in HomeOS user ask the bounded assistant for a short summary of recent notifications, while allowing cloud use only when the user explicitly grants the new `notifications` scope for that turn.

## Context and constraints

HomeOS already has an account-private notification inbox. `Store.ListNotifications` returns fixed event metadata (`ID`, fixed `eventType`, opaque source ID, creation time, and optional read time) scoped by the authenticated OIDC subject. The inbox contains no source error text or job inputs, is capped at 500 records per user, and is pruned after 90 days. The assistant cloud policy is fail-closed: every tool must have an explicit scope classification, and scopes are supplied and audited per turn. The tool must reuse the current authenticated subject and global HomeOS Read authorization.

## Design

Add one read-only tool named `summarize_notifications`. It queries at most 21 most recent records for the current session subject, summarizes at most the first 20, and reports only the sample size, whether an additional record exists, the unread count in the returned sample, fixed event-type counts, and the newest creation timestamp. It omits notification IDs, source IDs, user identity, read timestamps, and any source payload. Event types are aggregated against the existing fixed event-type allowlist; an unexpected stored event type is counted as `other` without being returned verbatim.

The tool is offered only to callers with current global HomeOS Read access. It rechecks that authorization immediately before the store read. Local assistant turns may use it under the same existing Read permission. Cloud turns receive it only when the request includes the new `notifications` external-data scope; generic `app-data`, `workers`, or other scopes do not imply notification access. The scope is one-turn only, never persisted, and participates in the existing audit scope string. The summary always contains the fixed keys `app-job-failed`, `worker-job-failed`, `minecraft-client-job-failed`, `minecraft-client-job-reconciliation`, `catalog-install-plan-attention`, and `other` with zero counts when absent; unknown stored values are folded into `other` without being returned. The `unread` count applies only to the returned sample.

The operation cannot mark notifications read, open a source object, mutate a job, or follow a notification's source ID. The assistant may explain aggregate counts and timestamps but must direct the user to the authenticated HomeOS inbox for per-item investigation.

## Alternatives considered

1. Return the full recent notification records. Rejected because source identifiers and individual read timestamps add disclosure without enabling a supported action.
2. Add no assistant support. Safest but leaves an existing household status feature outside the user's requested AI-assisted workflows.
3. Return a small aggregate with a dedicated cloud scope. Selected because it enables useful summaries with the least data and a clear, auditable consent boundary.

## Failure behavior

Invalid scope names and duplicates continue to receive the existing generic assistant-request error. If the notification store fails, the tool returns an error through the assistant's normal bounded tool-error path; no partial or fabricated counts are returned. If more than 20 records exist, `hasMore` is true and the counts are explicitly described as sample counts. An empty inbox returns zero sample/unread counts and every fixed event-type count set to zero.

## Verification

Test the summary projection with empty, mixed read/unread, more-than-limit, and unknown-event fixtures. Assert that IDs, source IDs, user subject, and read timestamps never appear in output. Test that the tool is offered only to authorized users, that current authorization is rechecked at execution, that cloud filtering requires exactly `notifications`, and that invalid/duplicate scopes are rejected. Update assistant documentation and OpenAPI, lint the contract, run focused API tests, the complete Go test suite, and Go vet. Rebuild and verify matched amd64/arm64 HomeOS packages from the resulting source.

## Privacy boundary

Cloud disclosure is limited to sample-level counts by fixed event type, the number unread in the sample, sample size, and the newest event timestamp. No IDs, source IDs, account identity, event-specific content, job inputs/results, logs, secrets, or filesystem information are sent by this tool. Existing model-provider logging/retention terms still apply to the user's prompt and disclosed summary.
