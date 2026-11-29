# Minecraft Transfer Capacity Reservations Implementation Plan

> **For agentic workers:** Execute the tasks in order. Keep every transfer route disabled until authenticated byte transport and the matching Hearthside integration are separately qualified.

**Goal:** Reserve bounded disk capacity for each durable Minecraft transfer, retain the reservation until its private ciphertext artifacts are safely removed, and fail closed when aggregate reservations exceed the configured cap.

**Architecture:** Schema v46 stores a reservation equal to twice the encrypted artifact size, covering received chunks and whole-artifact assembly. A global cap equal to two maximum encrypted transfer sizes admits one maximum transfer or an equivalent set of smaller transfers. Aborting a transfer leaves its reservation in place; a cleanup coordinator removes only the artifact-store-owned files and then atomically records cleanup completion and releases the reservation. Completed artifacts remain reserved because no qualified consumer/disposal flow exists yet.

**Tech Stack:** Go 1.27.4, SQLite schema migrations, existing `internal/minecraft/remote.TransferArtifactStore`, serial Go tests in Ubuntu 24.04 WSL.

## Global Constraints

- The encrypted transfer cap remains `minecraftremote.MaxEncryptedTransferBytes`; the per-transfer disk reservation is exactly twice `CiphertextBytes`.
- The aggregate reservation cap is exactly twice `minecraftremote.MaxEncryptedTransferBytes`; sum and multiplication overflow must fail closed.
- SQLite stores reservation metadata only; ciphertext bytes remain in the private filesystem artifact store.
- Creating a transfer and reserving its bytes must commit in the same SQLite transaction.
- An idempotent create replay must not add a second reservation or bypass validation of the original immutable request.
- An aborted transfer retains its reservation until artifact removal succeeds and the database cleanup acknowledgment commits.
- Cleanup retries must be safe after crashes before removal, after removal, and after the database acknowledgment.
- A `receipts-complete` transfer keeps its reservation until a later, separately qualified artifact-consumer/disposal operation exists.
- No API route, runner job, Minecraft service, or Oracle VM is started or exposed by this change.

---

## File map

- Modify `homeos/internal/store/store.go`: advance the schema to v46; add the cleanup timestamp column, the reservation table with a restrictive foreign key, and a migration backfill that reserves all existing transfer rows without rejecting an existing database solely because its historical sum exceeds the new admission cap.
- Modify `homeos/internal/store/minecraft_transfers.go`: add checked reservation arithmetic, reserve within `CreateMinecraftTransfer`, expose the cleanup-required state from the durable timestamp, and atomically acknowledge cleanup/release only aborted reservations.
- Modify `homeos/internal/store/minecraft_transfers_test.go`: cover migration/backfill, aggregate-cap admission, idempotent replay, aborted reservation retention, cleanup release, and re-admission after cleanup.
- Create `homeos/internal/minecraft/transfercleanup/cleanup.go`: coordinate journal lookup, aborted-state verification, artifact removal, and the final database acknowledgment in that order.
- Create `homeos/internal/minecraft/transfercleanup/cleanup_test.go`: prove removal must succeed before capacity is released and that retries after each crash boundary converge safely.
- Modify `homeos/docs/MINECRAFT.md`, root `PLAN.md`, root `CHECKLIST.md`, and `homeos/dist/RELEASE-CURRENT.md`: record the exact bounded reservation behavior, current integration boundary, test evidence, and remaining release gates.

## Interfaces

```go
const MaxMinecraftTransferReservationBytes =
    2 * uint64(minecraftremote.MaxEncryptedTransferBytes)

func (s *Store) CompleteAbortedMinecraftTransferCleanup(
    ctx context.Context,
    ownerSubject string,
    profileID string,
    transferID string,
    now time.Time,
) error

type TransferJournal interface {
    GetMinecraftTransfer(context.Context, string, string, string) (store.MinecraftTransfer, error)
    CompleteAbortedMinecraftTransferCleanup(context.Context, string, string, string, time.Time) error
}

type ArtifactRemover interface {
    Remove(string) error
}

func CleanupAbortedTransfer(
    ctx context.Context,
    journal TransferJournal,
    artifacts ArtifactRemover,
    ownerSubject string,
    profileID string,
    transferID string,
    now time.Time,
) error
```

`CleanupAbortedTransfer` returns an error without releasing capacity if journal lookup fails, the transfer is not aborted, artifact removal fails, or the final journal acknowledgment fails. If removal succeeded but acknowledgment failed, retry calls the idempotent artifact-store `Remove` and then retries the acknowledgment.

## Task 1: Add durable bounded reservations

**Files:** Modify `homeos/internal/store/store.go`, `homeos/internal/store/minecraft_transfers.go`, and `homeos/internal/store/minecraft_transfers_test.go`.

- [x] Advance `schemaVersion` from 45 to 46.
- [x] In migration v46, add `cleanup_completed_at TEXT NOT NULL DEFAULT ''` to `minecraft_transfers`, create `minecraft_transfer_reservations(transfer_id PRIMARY KEY REFERENCES minecraft_transfers(transfer_id) ON DELETE RESTRICT, reserved_bytes INTEGER NOT NULL CHECK(reserved_bytes BETWEEN 1 AND 34368258048), created_at TEXT NOT NULL)`, and backfill each existing transfer with `2*ciphertext_bytes` using `INSERT OR IGNORE`.
- [x] Let migration backfill older rows even if their aggregate reservation exceeds the new admission cap; only new transfer admission is capped, so an upgrade cannot silently discard or strand existing transfer data.
- [x] Add a `MaxMinecraftTransferReservationBytes` constant equal to `2*uint64(minecraftremote.MaxEncryptedTransferBytes)` and reject multiplication/addition overflow.
- [x] In `CreateMinecraftTransfer`, keep the existing idempotency check first; for a new request, insert the transfer, sum current reservations in the same write transaction, reject if `sum + 2*CiphertextBytes` exceeds the cap, then insert exactly one reservation row before writing the audit event and committing.
- [x] If the capacity check or reservation insert fails, roll back the transfer row and audit event. Return a stable `ErrMinecraftTransferCapacityExceeded` for ordinary cap refusal and a storage error for database failures.
- [x] Keep the transfer-row foreign key restrictive so deleting an owner or transfer cannot silently drop the reservation while ciphertext artifacts may remain.
- [x] On an idempotent replay, verify that non-aborted transfers still have their reservation, and that an aborted transfer's reservation presence agrees with its cleanup timestamp. Do not reserve again.
- [x] Derive `CleanupRequired` from `State == aborted && cleanup_completed_at == ''`; parse and validate the cleanup timestamp when non-empty.
- [x] Add tests for exact cap admission, the smallest valid reservation above cap, max-size reservation arithmetic, same-request replay without duplicate rows, different request conflict, existing v45 backfill, and rollback on failed reservation.
- [x] Run focused store migration/admission/cleanup tests in Ubuntu 24.04 WSL.

## Task 2: Release aborted capacity only after artifact cleanup

**Files:** Modify `homeos/internal/store/minecraft_transfers.go`; create `homeos/internal/minecraft/transfercleanup/cleanup.go`; extend store and coordinator tests.

- [x] Implement `CompleteAbortedMinecraftTransferCleanup` as one SQLite transaction: find the owner/profile-scoped row, return not-found for mismatches, require `state='aborted'`, and treat an already completed cleanup as idempotent only when no reservation row remains.
- [x] For a first acknowledgment, require exactly one reservation row, set `cleanup_completed_at` and `updated_at`, delete the reservation row, and commit. Any row-count mismatch or SQL error rolls back.
- [x] Implement `CleanupAbortedTransfer` to read the owner-scoped journal row, require the aborted state, call `ArtifactRemover.Remove(transferID)`, and only then call `CompleteAbortedMinecraftTransferCleanup`.
- [x] Preserve the reservation and `CleanupRequired=true` if artifact removal fails. Preserve the reservation if database acknowledgment fails after removal; a retry safely removes the now-absent artifact directory and acknowledges again.
- [x] Test that active and receipts-complete transfers cannot be acknowledged as aborted cleanup; owner/profile mismatches cannot release capacity; missing reservation fails closed; and duplicate completed acknowledgments succeed only with no stale reservation.
- [x] Test coordinator ordering with a fake remover: on removal failure, acknowledgment is never called; on successful removal followed by acknowledgment failure, retry repeats idempotent removal and then succeeds; successful cleanup releases exactly one reservation.
- [x] Run focused store and cleanup coordinator tests in Ubuntu 24.04 WSL.

## Task 3: Update release evidence and qualify source

**Files:** Modify `homeos/docs/MINECRAFT.md`, root `PLAN.md`, root `CHECKLIST.md`, `homeos/docs/superpowers/plans/2026-11-27-minecraft-transfer-artifact-store.md`, and `homeos/dist/RELEASE-CURRENT.md`.

- [x] Record schema v46 and the exact per-transfer/global reservation limits.
- [x] State that aborted-transfer cleanup is durable but no API transport route invokes it; completed artifacts remain reserved because no consumer/disposal flow exists.
- [x] Update the existing artifact-store plan: logical aggregate byte reservations and abort cleanup are implemented; route-level authorization, session/rate/concurrency quotas, retention/disposal, and end-to-end integration remain open.
- [x] Record focused tests, the full serial suite, repository vet, focused race checks, and package verification after they passed.
- [x] Build and verify matched amd64/arm64 `.206` source-qualification packages after packaged documentation was final; keep them unsigned/uninstalled and leave services stopped.
- [x] Keep signed transport, Hearthside export/import, decryption/staging, acceptance, placement cutover/rollback, return-to-local, Oracle provisioning, production signing, native target qualification, and UI/UX explicitly open.

## Acceptance boundary

This block is complete only when reservations are durable, bounded, idempotent, backfilled, and released only after successfully removing aborted transfer artifacts; focused tests, the full serial Go suite, repository vet, and package verification pass. It does not make Minecraft transfer operational or make HomeOS deploy-ready. The transfer APIs remain uncalled, receipts-complete artifacts remain reserved, and the end-to-end migration workflow remains incomplete.
