# HomeOS notification inbox design

## Goal

Give each signed-in household account a durable, private inbox for actionable HomeOS failures, so a future user-owned interface can show them without scraping logs or polling every subsystem.

## First-release behavior

- Create a notification when an app lifecycle job reaches `failed`, a fixed worker job exhausts its lease attempts, or a Minecraft desktop job reaches `failed` or `needs-reconciliation`.
- Keep notifications scoped to the account that requested the job. Other household accounts and devices cannot list or mutate them.
- Expose authenticated list and mark-read operations. The API never accepts arbitrary notification content or caller-selected recipients.
- Return only a generated ID, a fixed event type, the source record ID, creation time, and optional read time. Do not copy error text, prompts, job input, app logs, or device resource readings into notifications.
- Keep at most 500 notifications per account and remove records older than 90 days when creating new notifications. A uniqueness constraint on `(user_subject, event_type, source_id)` makes retries idempotent.
- Record mark-read through the same database update that verifies account ownership. Repeating the action is successful and has no additional effect.

## Architecture

Add a `notifications` SQLite table and a store type with owner-filtered listing and idempotent read updates. Insert failure notifications inside the existing transaction that changes the source job to a terminal failed state, so the inbox cannot claim a failure that was not committed. Add `GET /api/v1/notifications` and `POST /api/v1/notifications/{notificationID}/read`, both requiring an authenticated enrolled device and CSRF/device proof for mutation. The user subject from the session is the only authorization scope.

Notification creation is an internal store operation, not a public API. Source types and titles are a closed set. The first release does not provide push delivery, user-generated announcements, preferences, arbitrary text, or a browser interface.

## Failure behavior and privacy

If notification insertion or pruning fails, the surrounding source-job transaction fails too; the system must not report the job's terminal failure while silently losing its corresponding notification. Listing is bounded to 100 records per request and uses a stable descending cursor. Unknown IDs and IDs belonging to another account return the same not-found response. No notification contents are written to audit logs.

## Verification

- Store tests cover schema migration with existing rows, account isolation, idempotent creation, 90-day pruning, the 500-record cap, mark-read idempotence, and transaction rollback when notification insertion fails.
- API tests cover signed authentication, CSRF/device-proof, bounded pagination, private record projection, same-account device access, cross-account denial, and unknown-ID behavior.
- Lifecycle and worker store tests prove notification creation happens only when the source row commits terminal failure and is deduplicated on retries.
- OpenAPI documents exact fields, bounds, authentication, and error responses.

## Scope boundary

This is a backend inbox foundation for the user-owned UI/UX stage. It does not send email, SMS, push notifications, or expose host data. Additional producers may add bounded fixed event types after their own design and privacy review.
