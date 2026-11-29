package store

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	minecraftremote "homeos/internal/minecraft/remote"
)

func TestMinecraftTransferJournalMigratesAndReopens(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "homeos.db")
	db := openWorkerTestStoreAt(t, path)
	var version int
	if err := db.db.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil || version != schemaVersion {
		t.Fatalf("schema version=%d err=%v, want %d", version, err, schemaVersion)
	}
	for _, table := range []string{"minecraft_transfers", "minecraft_transfer_chunks", "minecraft_transfer_export_intents"} {
		var count int
		if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&count); err != nil || count != 1 {
			t.Fatalf("table %q count=%d err=%v", table, count, err)
		}
	}
	if _, err := db.db.ExecContext(ctx, `DROP TABLE minecraft_transfer_chunks; DROP TABLE minecraft_transfer_reservations; DROP TABLE minecraft_transfers;
		DELETE FROM schema_migrations WHERE version>43;
		INSERT OR IGNORE INTO schema_migrations(version,applied_at) VALUES(43,'2026-11-27T00:00:00.000000000Z')`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("reopen schema-v43 database: %v", err)
	}
	defer reopened.Close()
	if err := reopened.db.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil || version != schemaVersion {
		t.Fatalf("reopened schema version=%d err=%v, want %d", version, err, schemaVersion)
	}
	for _, table := range []string{"minecraft_transfer_chunks", "minecraft_transfer_reservations", "minecraft_transfer_export_intents"} {
		var count int
		if err := reopened.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&count); err != nil || count != 1 {
			t.Fatalf("recreated transfer table %q count=%d err=%v", table, count, err)
		}
	}
}

func TestMinecraftTransferDownloadedMigrationPreservesForeignKeys(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "homeos.db")
	db := openWorkerTestStoreAt(t, path)
	now := time.Now().UTC().Truncate(time.Second)
	transferID, data := setupMinecraftTransferFromRunner(t, db, now)
	frame := transferFrame(t, transferID, data, transferHash(data))
	writer := &testMinecraftTransferArtifactWriter{frames: make(map[uint32][]byte)}
	_, replay, err := db.PersistMinecraftTransferChunk(ctx, writer, MinecraftTransferChunkRequest{
		Proof: runnerProof("runner-east", strings.Repeat("a", 32), now.Add(time.Second)), ID: transferID, Frame: frame,
	}, now.Add(time.Second))
	if err != nil || replay {
		t.Fatalf("prepare transfer receipt replay=%v err=%v", replay, err)
	}
	if _, err := db.db.ExecContext(ctx, `DELETE FROM schema_migrations WHERE version>48;
		INSERT OR IGNORE INTO schema_migrations(version,applied_at) VALUES(48,'2026-11-28T00:00:00.000000000Z')`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	migrated, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("migrate schema 48 transfer state: %v", err)
	}
	defer migrated.Close()
	transfer, err := migrated.GetMinecraftTransfer(ctx, "owner-one", "survival-world", transferID)
	if err != nil || transfer.ReceivedChunkCount != 1 || transfer.State != MinecraftTransferReceiptsComplete {
		t.Fatalf("migrated transfer=%#v err=%v", transfer, err)
	}
	var chunks, reservations int
	if err := migrated.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM minecraft_transfer_chunks WHERE transfer_id=?`, transferID).Scan(&chunks); err != nil || chunks != 1 {
		t.Fatalf("preserved receipt count=%d err=%v", chunks, err)
	}
	if err := migrated.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM minecraft_transfer_reservations WHERE transfer_id=?`, transferID).Scan(&reservations); err != nil || reservations != 1 {
		t.Fatalf("preserved reservation count=%d err=%v", reservations, err)
	}
	var indexCount int
	if err := migrated.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name IN
		('minecraft_transfers_owner_created_idx','minecraft_transfers_active_workflow_idx')`).Scan(&indexCount); err != nil || indexCount != 2 {
		t.Fatalf("transfer index count=%d err=%v", indexCount, err)
	}
	rows, err := migrated.db.QueryContext(ctx, `PRAGMA foreign_key_check`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	if rows.Next() {
		var table, rowID, parent, foreignKey any
		if err := rows.Scan(&table, &rowID, &parent, &foreignKey); err != nil {
			t.Fatal(err)
		}
		t.Fatalf("foreign-key violation after transfer-table rebuild: table=%v row=%v parent=%v fk=%v", table, rowID, parent, foreignKey)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
}

func TestMinecraftTransferCapacityMigrationBackfillsReservations(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "homeos.db")
	db := openWorkerTestStoreAt(t, path)
	now := time.Now().UTC().Truncate(time.Second)
	request, _ := setupMinecraftTransferToRunner(t, db, now)
	if _, _, err := createTestMinecraftTransfer(t, db, &request, now.Add(4*time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := db.CompleteAbortedMinecraftTransferCleanup(ctx, request.OwnerSubject, request.ProfileID, request.TransferID, now.Add(4*time.Second)); !errors.Is(err, ErrMinecraftTransferConflict) {
		t.Fatalf("active transfer cleanup acknowledgment=%v, want conflict", err)
	}
	if _, err := db.db.ExecContext(ctx, `DROP TABLE minecraft_transfer_reservations;
		DELETE FROM schema_migrations WHERE version>45;
		INSERT OR IGNORE INTO schema_migrations(version,applied_at) VALUES(45,'2026-11-27T00:00:00.000000000Z')`); err != nil {
		t.Fatalf("prepare v45 database: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("migrate v45 database: %v", err)
	}
	defer reopened.Close()
	var reserved int64
	if err := reopened.db.QueryRowContext(ctx, `SELECT reserved_bytes FROM minecraft_transfer_reservations WHERE transfer_id=?`, request.TransferID).Scan(&reserved); err != nil {
		t.Fatal(err)
	}
	if reserved != int64(request.CiphertextBytes*2) {
		t.Fatalf("backfilled reservation=%d, want %d", reserved, request.CiphertextBytes*2)
	}
}

func TestMinecraftTransferJournalCreateChunkReplayAbortAndOwnerIsolation(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	request, data := setupMinecraftTransferToRunner(t, db, now)

	created, replay, err := createTestMinecraftTransfer(t, db, &request, now.Add(4*time.Second))
	if err != nil || replay || created.State != MinecraftTransferActive || created.ExpectedChunkCount != 1 || created.ReceivedChunkCount != 0 {
		t.Fatalf("create replay=%v transfer=%#v err=%v", replay, created, err)
	}
	var reserved int64
	if err := db.db.QueryRowContext(ctx, `SELECT reserved_bytes FROM minecraft_transfer_reservations WHERE transfer_id=?`, created.ID).Scan(&reserved); err != nil || reserved != int64(request.CiphertextBytes*2) {
		t.Fatalf("created reservation=%d err=%v, want %d", reserved, err, request.CiphertextBytes*2)
	}
	retry := request
	retry.RequestID = "transfer-create-retry-000000001"
	retry.Audit.RequestID = retry.RequestID
	replayed, replay, err := db.CreateMinecraftTransfer(ctx, retry, now.Add(5*time.Second))
	if err != nil || !replay || replayed.ID != created.ID || replayed.State != created.State {
		t.Fatalf("create retry replay=%v transfer=%#v err=%v", replay, replayed, err)
	}
	var reservations int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM minecraft_transfer_reservations WHERE transfer_id=?`, created.ID).Scan(&reservations); err != nil || reservations != 1 {
		t.Fatalf("reservation count after replay=%d err=%v, want 1", reservations, err)
	}
	changedMetadata := retry
	changedMetadata.CiphertextSHA256 = transferHash([]byte("change"))
	if _, _, err := db.CreateMinecraftTransfer(ctx, changedMetadata, now.Add(5*time.Second)); !errors.Is(err, ErrMinecraftTransferConflict) {
		t.Fatalf("changed transfer metadata retry error=%v, want conflict", err)
	}
	if _, err := db.GetMinecraftTransfer(ctx, "owner-two", request.ProfileID, request.TransferID); !errors.Is(err, ErrMinecraftTransferNotFound) {
		t.Fatalf("cross-owner transfer lookup error=%v, want not found", err)
	}

	frame := transferFrame(t, request.TransferID, data, transferHash(data))
	first, replay, err := db.recordMinecraftTransferChunkReceipt(ctx, MinecraftTransferChunkRequest{
		Proof: runnerProof(request.RunnerID, strings.Repeat("a", 32), now.Add(6*time.Second)), ID: request.TransferID, Frame: frame,
	}, now.Add(6*time.Second))
	if err != nil || replay || first.State != MinecraftTransferReceiptsComplete || first.ReceivedBytes != uint64(len(data)) || first.FinishedAt == nil {
		t.Fatalf("record final chunk replay=%v transfer=%#v err=%v", replay, first, err)
	}
	if err := db.CompleteAbortedMinecraftTransferCleanup(ctx, request.OwnerSubject, request.ProfileID, request.TransferID, now.Add(6*time.Second)); !errors.Is(err, ErrMinecraftTransferConflict) {
		t.Fatalf("receipts-complete transfer cleanup acknowledgment=%v, want conflict", err)
	}
	duplicate, replay, err := db.recordMinecraftTransferChunkReceipt(ctx, MinecraftTransferChunkRequest{
		Proof: runnerProof(request.RunnerID, strings.Repeat("b", 32), now.Add(7*time.Second)), ID: request.TransferID, Frame: frame,
	}, now.Add(7*time.Second))
	if err != nil || !replay || duplicate.ReceivedChunkCount != 1 || duplicate.ReceivedBytes != uint64(len(data)) {
		t.Fatalf("same chunk retry replay=%v transfer=%#v err=%v", replay, duplicate, err)
	}
	changedFrame := transferFrame(t, request.TransferID, []byte("ciphxr"), transferHash(data))
	if _, _, err := db.recordMinecraftTransferChunkReceipt(ctx, MinecraftTransferChunkRequest{
		Proof: runnerProof(request.RunnerID, strings.Repeat("c", 32), now.Add(8*time.Second)), ID: request.TransferID, Frame: changedFrame,
	}, now.Add(8*time.Second)); !errors.Is(err, ErrMinecraftTransferConflict) {
		t.Fatalf("changed bytes at an existing index error=%v, want conflict", err)
	}
	if _, err := db.GetMinecraftTransfer(ctx, "owner-one", "other-profile", request.TransferID); !errors.Is(err, ErrMinecraftTransferNotFound) {
		t.Fatalf("cross-profile transfer lookup error=%v, want not found", err)
	}
	duplicateWorkflow := request
	duplicateWorkflow.TransferID = strings.Repeat("f", 32)
	duplicateWorkflow.ManifestID = strings.Repeat("e", 32)
	duplicateWorkflow.RequestID = "transfer-create-second-00000001"
	duplicateWorkflow.RequestKey = "transfer-second-key-same-workflow-01"
	duplicateWorkflow.RequestDigest = placementRequestDigest("different-transfer-same-workflow")
	duplicateWorkflow.Audit.RequestID = duplicateWorkflow.RequestID
	duplicateWorkflow.Audit.Target = duplicateWorkflow.TransferID
	if _, _, err := db.CreateMinecraftTransfer(ctx, duplicateWorkflow, now.Add(5*time.Second)); !errors.Is(err, ErrMinecraftTransferConflict) {
		t.Fatalf("second active transfer for workflow error=%v, want conflict", err)
	}
	var contentColumns int
	rows, err := db.db.QueryContext(ctx, `PRAGMA table_info(minecraft_transfer_chunks)`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, dataType string
		var defaultValue any
		if err := rows.Scan(&cid, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		if strings.Contains(strings.ToLower(name), "data") || strings.Contains(strings.ToLower(name), "payload") || strings.Contains(strings.ToLower(name), "content") {
			contentColumns++
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		t.Fatal(err)
	}
	if err := rows.Close(); err != nil {
		t.Fatal(err)
	}
	if contentColumns != 0 {
		t.Fatalf("transfer receipt table has %d archive-content columns", contentColumns)
	}

	abort := MinecraftTransferAbortRequest{OwnerSubject: request.OwnerSubject, DeviceID: request.DeviceID, ProfileID: request.ProfileID,
		TransferID: request.TransferID, RequestID: "transfer-abort-request-00000001", RequestKey: "transfer-abort-idempotency-0001",
		RequestDigest: placementRequestDigest("abort-transfer-v1")}
	abort.Audit = AuditEvent{RequestID: abort.RequestID, ActorSubject: abort.OwnerSubject, DeviceID: abort.DeviceID,
		Action: "minecraft.transfer.abort", Target: abort.TransferID, Result: "success"}
	stopped, replay, err := db.AbortMinecraftTransfer(ctx, abort, now.Add(9*time.Second))
	if err != nil || replay || stopped.State != MinecraftTransferAborted || !stopped.CleanupRequired ||
		stopped.ReceivedChunkCount != 1 || stopped.ReceivedBytes != uint64(len(data)) {
		t.Fatalf("abort replay=%v transfer=%#v err=%v", replay, stopped, err)
	}
	var receipts int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM minecraft_transfer_chunks WHERE transfer_id=?`, abort.TransferID).Scan(&receipts); err != nil || receipts != 0 {
		t.Fatalf("aborted transfer receipt count=%d err=%v, want deleted receipts", receipts, err)
	}
	abortRetry := abort
	abortRetry.RequestID = "transfer-abort-retry-0000000001"
	abortRetry.Audit.RequestID = abortRetry.RequestID
	retried, replay, err := db.AbortMinecraftTransfer(ctx, abortRetry, now.Add(10*time.Second))
	if err != nil || !replay || retried.State != MinecraftTransferAborted || !retried.CleanupRequired {
		t.Fatalf("abort retry replay=%v transfer=%#v err=%v", replay, retried, err)
	}
	changedAbort := abortRetry
	changedAbort.RequestDigest = placementRequestDigest("changed-abort")
	if _, _, err := db.AbortMinecraftTransfer(ctx, changedAbort, now.Add(10*time.Second)); !errors.Is(err, ErrMinecraftTransferConflict) {
		t.Fatalf("changed abort retry error=%v, want conflict", err)
	}
	var abortAudits int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events WHERE action='minecraft.transfer.abort' AND target=?`, abort.TransferID).Scan(&abortAudits); err != nil || abortAudits != 1 {
		t.Fatalf("abort audit count=%d err=%v, want exactly one", abortAudits, err)
	}
}

func TestMinecraftTransferExportIntentIdempotencyPreparationAndPublication(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	request, _ := setupMinecraftTransferToRunner(t, db, now)
	intentRequest, err := buildTestMinecraftTransferExportIntentRequest(t, db, &request, now.Add(3*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	created, replay, err := db.CreateOrReplayMinecraftTransferExportIntent(ctx, intentRequest, now.Add(3*time.Second))
	if err != nil || replay || created.State != MinecraftTransferExportIntentRequested ||
		created.ManifestID != request.ManifestID || created.ReservedBytes != MaxMinecraftTransferReservationBytes {
		t.Fatalf("create intent replay=%v intent=%#v err=%v", replay, created, err)
	}
	var transferRows int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM minecraft_transfers WHERE transfer_id=?`, created.TransferID).Scan(&transferRows); err != nil || transferRows != 0 {
		t.Fatalf("transfer visible before prepared ciphertext: rows=%d err=%v", transferRows, err)
	}
	if _, _, err := db.CreateMinecraftTransfer(ctx, request, now.Add(4*time.Second)); !errors.Is(err, ErrMinecraftTransferConflict) {
		t.Fatalf("create transfer before ciphertext preparation=%v, want conflict", err)
	}

	// Simulate concurrent first requests whose random transfer and manifest IDs
	// differ even though their authenticated owner request is identical.
	concurrentRequest := request
	concurrentRequest.TransferID = strings.Repeat("9", 32)
	concurrentRequest.ManifestID = strings.Repeat("8", 32)
	concurrentRequest.RequestID = "transfer-intent-race-request-0001"
	concurrentRequest.Audit.RequestID = concurrentRequest.RequestID
	concurrentRequest.Audit.Target = concurrentRequest.TransferID
	derivedRetry, err := buildTestMinecraftTransferExportIntentRequest(t, db, &concurrentRequest, now.Add(4*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	replayedIntent, replay, err := db.CreateOrReplayMinecraftTransferExportIntent(ctx, derivedRetry, now.Add(4*time.Second))
	if err != nil || !replay || replayedIntent.TransferID != created.TransferID || replayedIntent.ManifestID != created.ManifestID {
		t.Fatalf("derived-ID replay=%v intent=%#v err=%v", replay, replayedIntent, err)
	}
	wrongTarget := derivedRetry
	wrongTarget.RunnerID = "runner-west"
	if _, _, err := db.CreateOrReplayMinecraftTransferExportIntent(ctx, wrongTarget, now.Add(4*time.Second)); !errors.Is(err, ErrMinecraftTransferConflict) {
		t.Fatalf("changed target retry error=%v, want conflict", err)
	}
	if _, err := db.LookupMinecraftTransferExportIntent(ctx, request.OwnerSubject, "another-device", request.ProfileID,
		request.RequestKey, request.RequestDigest); !errors.Is(err, ErrMinecraftTransferUnavailable) {
		t.Fatalf("wrong enrolled device lookup=%v, want unavailable", err)
	}
	if _, err := db.LookupMinecraftTransferExportIntent(ctx, request.OwnerSubject, request.DeviceID, request.ProfileID,
		request.RequestKey, placementRequestDigest("changed-body")); !errors.Is(err, ErrMinecraftTransferConflict) {
		t.Fatalf("changed request digest lookup=%v, want conflict", err)
	}

	preparedRequest := MinecraftTransferExportIntentPreparedRequest{OwnerSubject: request.OwnerSubject, ProfileID: request.ProfileID,
		DeviceID: request.DeviceID, TransferID: created.TransferID, RequestDigest: request.RequestDigest, CiphertextSHA256: request.CiphertextSHA256,
		CiphertextBytes: request.CiphertextBytes}
	wrongDevice := preparedRequest
	wrongDevice.DeviceID = "other-device"
	if _, _, err := db.MarkMinecraftTransferExportCiphertextPrepared(ctx, wrongDevice, now.Add(5*time.Second)); !errors.Is(err, ErrMinecraftTransferUnavailable) {
		t.Fatalf("wrong-device preparation=%v, want unavailable", err)
	}
	prepared, replay, err := db.MarkMinecraftTransferExportCiphertextPrepared(ctx, preparedRequest, now.Add(5*time.Second))
	if err != nil || replay || prepared.State != MinecraftTransferExportIntentCiphertextPrepared || prepared.CiphertextBytes != request.CiphertextBytes {
		t.Fatalf("prepare replay=%v intent=%#v err=%v", replay, prepared, err)
	}
	prepared, replay, err = db.MarkMinecraftTransferExportCiphertextPrepared(ctx, preparedRequest, now.Add(6*time.Second))
	if err != nil || !replay || prepared.State != MinecraftTransferExportIntentCiphertextPrepared {
		t.Fatalf("prepared replay=%v intent=%#v err=%v", replay, prepared, err)
	}
	changedCiphertext := preparedRequest
	changedCiphertext.CiphertextSHA256 = strings.Repeat("d", 64)
	if _, _, err := db.MarkMinecraftTransferExportCiphertextPrepared(ctx, changedCiphertext, now.Add(6*time.Second)); !errors.Is(err, ErrMinecraftTransferConflict) {
		t.Fatalf("changed prepared ciphertext=%v, want conflict", err)
	}

	request.ManifestSHA256 = created.ManifestSHA256
	transfer, replay, err := db.CreateMinecraftTransfer(ctx, request, now.Add(7*time.Second))
	if err != nil || replay || transfer.State != MinecraftTransferActive {
		t.Fatalf("publish transfer replay=%v transfer=%#v err=%v", replay, transfer, err)
	}
	published, err := db.LookupMinecraftTransferExportIntent(ctx, request.OwnerSubject, request.DeviceID, request.ProfileID,
		request.RequestKey, request.RequestDigest)
	if err != nil || published.State != MinecraftTransferExportIntentPublished || published.ReservedBytes != 0 ||
		published.CiphertextSHA256 != request.CiphertextSHA256 || published.CiphertextBytes != request.CiphertextBytes {
		t.Fatalf("published intent=%#v err=%v", published, err)
	}
	placement, err := db.GetMinecraftPlacement(ctx, request.OwnerSubject, request.ProfileID)
	if err != nil {
		t.Fatal(err)
	}
	uncertain := placementTransitionRequest(placement, minecraftremote.ActionMarkUncertain,
		"transfer-export-intent-uncertain", "transfer-export-intent-uncertain", "intent-uncertain")
	if _, _, err := db.AdvanceMinecraftPlacement(ctx, uncertain, now.Add(8*time.Second)); err != nil {
		t.Fatalf("advance placement after publish: %v", err)
	}
	recovered, err := db.LookupMinecraftTransferExportIntent(ctx, request.OwnerSubject, request.DeviceID, request.ProfileID,
		request.RequestKey, request.RequestDigest)
	if err != nil || recovered.TransferID != request.TransferID || recovered.State != MinecraftTransferExportIntentPublished {
		t.Fatalf("exact post-placement retry intent=%#v err=%v", recovered, err)
	}
	manifestBytes, signature, err := db.GetMinecraftTransferExportManifest(ctx, request.OwnerSubject, request.ProfileID, request.TransferID)
	if err != nil || len(manifestBytes) == 0 || !validMinecraftTransferManifestSignature(signature) || transferHash(manifestBytes) != created.ManifestSHA256 {
		t.Fatalf("published manifest bytes=%d signatureValid=%v err=%v", len(manifestBytes), validMinecraftTransferManifestSignature(signature), err)
	}
}

func TestMinecraftTransferMaxCiphertextChunkBoundary(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	request, _ := setupMinecraftTransferToRunner(t, db, now)
	request.CiphertextBytes = uint64(minecraftremote.MaxEncryptedTransferBytes)
	request.CiphertextSHA256 = strings.Repeat("d", 64)
	request.RequestID = "transfer-max-create-request-000001"
	request.RequestKey = "transfer-max-create-idempotency-0001"
	request.RequestDigest = placementRequestDigest("max-encrypted-transfer")
	request.Audit.RequestID = request.RequestID
	transfer, replay, err := createTestMinecraftTransfer(t, db, &request, now.Add(4*time.Second))
	if err != nil || replay || transfer.ExpectedChunkCount != 16389 {
		t.Fatalf("maximum encrypted transfer replay=%v count=%d err=%v; want 16389", replay, transfer.ExpectedChunkCount, err)
	}
	lastIndex := uint32(16388)
	lastOffset := uint64(lastIndex) * minecraftremote.TransferChunkSize
	lastBytes := uint64(minecraftremote.MaxEncryptedTransferBytes) - lastOffset
	if lastBytes != 65536 {
		t.Fatalf("protocol max final chunk bytes=%d, want 65536", lastBytes)
	}
	data := make([]byte, int(lastBytes))
	frame, err := minecraftremote.EncodeTransferChunk(minecraftremote.TransferChunkFrame{
		TransferID: transfer.ID, Index: lastIndex, Offset: lastOffset,
		TotalBytes: uint64(minecraftremote.MaxEncryptedTransferBytes), TotalSHA256: request.CiphertextSHA256,
		ChunkSHA256: transferHash(data), Data: data,
	})
	if err != nil {
		t.Fatalf("encode max-index chunk: %v", err)
	}
	updated, replay, err := db.recordMinecraftTransferChunkReceipt(ctx, MinecraftTransferChunkRequest{
		Proof: runnerProof(request.RunnerID, strings.Repeat("d", 32), now.Add(5*time.Second)), ID: request.TransferID, Frame: frame,
	}, now.Add(5*time.Second))
	if err != nil || replay || updated.ReceivedChunkCount != 1 || updated.ReceivedBytes != lastBytes || updated.State != MinecraftTransferActive {
		t.Fatalf("record max-index chunk replay=%v transfer=%#v err=%v", replay, updated, err)
	}
}

func TestMinecraftTransferReservationRetainedUntilAbortedArtifactCleanup(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	request, _ := setupMinecraftTransferToRunner(t, db, now)
	request.CiphertextBytes = uint64(minecraftremote.MaxEncryptedTransferBytes)
	request.CiphertextSHA256 = strings.Repeat("d", 64)
	request.RequestID = "transfer-capacity-max-request-0001"
	request.RequestKey = "transfer-capacity-max-idempotency-01"
	request.RequestDigest = placementRequestDigest("capacity-max-transfer")
	request.Audit.RequestID = request.RequestID
	request.Audit.Target = request.TransferID
	if _, _, err := createTestMinecraftTransfer(t, db, &request, now.Add(4*time.Second)); err != nil {
		t.Fatalf("create maximum transfer: %v", err)
	}
	var totalReserved int64
	if err := db.db.QueryRowContext(ctx, `SELECT SUM(reserved_bytes) FROM minecraft_transfer_reservations`).Scan(&totalReserved); err != nil || uint64(totalReserved) != MaxMinecraftTransferReservationBytes {
		t.Fatalf("maximum reservation total=%d err=%v, want %d", totalReserved, err, MaxMinecraftTransferReservationBytes)
	}
	if _, err := db.db.ExecContext(ctx, `DELETE FROM minecraft_transfers WHERE transfer_id=?`, request.TransferID); err == nil {
		t.Fatal("transfer with a live reservation was deleted; artifact cleanup could be bypassed")
	}

	abort := MinecraftTransferAbortRequest{OwnerSubject: request.OwnerSubject, DeviceID: request.DeviceID, ProfileID: request.ProfileID,
		TransferID: request.TransferID, RequestID: "transfer-capacity-abort-request-001", RequestKey: "transfer-capacity-abort-key-0001",
		RequestDigest: placementRequestDigest("abort-capacity-transfer")}
	abort.Audit = AuditEvent{RequestID: abort.RequestID, ActorSubject: abort.OwnerSubject, DeviceID: abort.DeviceID,
		Action: "minecraft.transfer.abort", Target: abort.TransferID, Result: "success"}
	aborted, replay, err := db.AbortMinecraftTransfer(ctx, abort, now.Add(5*time.Second))
	if err != nil || replay || aborted.State != MinecraftTransferAborted || !aborted.CleanupRequired {
		t.Fatalf("abort replay=%v transfer=%#v err=%v", replay, aborted, err)
	}
	if err := db.CompleteAbortedMinecraftTransferCleanup(ctx, "owner-two", request.ProfileID, request.TransferID, now.Add(5*time.Second)); !errors.Is(err, ErrMinecraftTransferNotFound) {
		t.Fatalf("cross-owner cleanup acknowledgment=%v, want not found", err)
	}
	if err := db.CompleteAbortedMinecraftTransferCleanup(ctx, request.OwnerSubject, "other-profile", request.TransferID, now.Add(5*time.Second)); !errors.Is(err, ErrMinecraftTransferNotFound) {
		t.Fatalf("cross-profile cleanup acknowledgment=%v, want not found", err)
	}

	second := request
	second.TransferID = strings.Repeat("f", 32)
	second.ManifestID = strings.Repeat("e", 32)
	second.CiphertextBytes = 1
	second.CiphertextSHA256 = strings.Repeat("c", 64)
	second.RequestID = "transfer-capacity-small-request-01"
	second.RequestKey = "transfer-capacity-small-idempotency-1"
	second.RequestDigest = placementRequestDigest("capacity-small-transfer")
	second.Audit.RequestID = second.RequestID
	second.Audit.Target = second.TransferID
	if _, _, err := createTestMinecraftTransfer(t, db, &second, now.Add(6*time.Second)); !errors.Is(err, ErrMinecraftTransferCapacityExceeded) {
		t.Fatalf("create while maximum aborted artifact awaits cleanup error=%v, want capacity exceeded", err)
	}
	var rows int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM minecraft_transfers WHERE transfer_id=?`, second.TransferID).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("rejected transfer rows=%d err=%v, want rollback", rows, err)
	}
	if err := db.CompleteAbortedMinecraftTransferCleanup(ctx, request.OwnerSubject, request.ProfileID, request.TransferID, now.Add(7*time.Second)); err != nil {
		t.Fatalf("record successful artifact cleanup: %v", err)
	}
	retried, err := db.GetMinecraftTransfer(ctx, request.OwnerSubject, request.ProfileID, request.TransferID)
	if err != nil || retried.CleanupRequired || retried.cleanupCompletedAt == nil {
		t.Fatalf("cleaned transfer=%#v err=%v, want cleanup complete", retried, err)
	}
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM minecraft_transfer_reservations WHERE transfer_id=?`, request.TransferID).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("released reservation count=%d err=%v, want 0", rows, err)
	}
	if _, _, err := createTestMinecraftTransfer(t, db, &second, now.Add(8*time.Second)); err != nil {
		t.Fatalf("admit transfer after cleanup released capacity: %v", err)
	}
	if err := db.CompleteAbortedMinecraftTransferCleanup(ctx, request.OwnerSubject, request.ProfileID, request.TransferID, now.Add(9*time.Second)); err != nil {
		t.Fatalf("idempotent cleanup acknowledgment: %v", err)
	}
	if _, err := db.db.ExecContext(ctx, `INSERT INTO minecraft_transfer_reservations(transfer_id,reserved_bytes,created_at) VALUES(?,?,?)`,
		request.TransferID, int64(request.CiphertextBytes*2), timestamp(now.Add(10*time.Second))); err != nil {
		t.Fatal(err)
	}
	if err := db.CompleteAbortedMinecraftTransferCleanup(ctx, request.OwnerSubject, request.ProfileID, request.TransferID, now.Add(11*time.Second)); err == nil {
		t.Fatal("cleanup acknowledgment accepted a stale reservation after cleanup was already recorded")
	}
}

func TestMinecraftTransferCleanupFailsClosedWhenReservationIsMissing(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	request, _ := setupMinecraftTransferToRunner(t, db, now)
	if _, _, err := createTestMinecraftTransfer(t, db, &request, now.Add(4*time.Second)); err != nil {
		t.Fatal(err)
	}
	abort := MinecraftTransferAbortRequest{OwnerSubject: request.OwnerSubject, DeviceID: request.DeviceID, ProfileID: request.ProfileID,
		TransferID: request.TransferID, RequestID: "transfer-missing-reservation-abort", RequestKey: "transfer-missing-reservation-key",
		RequestDigest: placementRequestDigest("abort-missing-reservation")}
	abort.Audit = AuditEvent{RequestID: abort.RequestID, ActorSubject: abort.OwnerSubject, DeviceID: abort.DeviceID,
		Action: "minecraft.transfer.abort", Target: abort.TransferID, Result: "success"}
	if _, _, err := db.AbortMinecraftTransfer(ctx, abort, now.Add(5*time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.ExecContext(ctx, `DELETE FROM minecraft_transfer_reservations WHERE transfer_id=?`, request.TransferID); err != nil {
		t.Fatal(err)
	}
	if err := db.CompleteAbortedMinecraftTransferCleanup(ctx, request.OwnerSubject, request.ProfileID, request.TransferID, now.Add(6*time.Second)); err == nil {
		t.Fatal("cleanup acknowledgment released a missing reservation")
	}
}

func TestMinecraftTransferDownloadCompletionDeletesBeforeReleaseAndRetries(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	request, _ := setupMinecraftTransferToRunner(t, db, now)
	created, _, err := createTestMinecraftTransfer(t, db, &request, now.Add(4*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	proof := runnerProof(request.RunnerID, strings.Repeat("a", 32), now.Add(5*time.Second))
	complete := MinecraftTransferDownloadCompleteRequest{Proof: proof, ID: created.ID,
		CiphertextBytes: created.CiphertextBytes, CiphertextSHA256: created.CiphertextSHA256}
	remover := &testMinecraftTransferArtifactRemover{expectedID: created.ID}
	downloading, replay, err := db.CompleteMinecraftTransferDownload(ctx, remover, complete, now.Add(5*time.Second))
	if err != nil || replay || downloading.State != MinecraftTransferDownloaded || downloading.CleanupRequired ||
		downloading.FinishedAt == nil || downloading.cleanupCompletedAt == nil || !remover.wasRemoved() {
		t.Fatalf("downloaded transfer=%#v replay=%v removed=%v err=%v", downloading, replay, remover.wasRemoved(), err)
	}
	if _, err := db.GetMinecraftTransfer(ctx, request.OwnerSubject, request.ProfileID, created.ID); err != nil {
		t.Fatalf("read downloaded transfer without a capacity reservation: %v", err)
	}
	var reservations int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM minecraft_transfer_reservations WHERE transfer_id=?`, created.ID).Scan(&reservations); err != nil || reservations != 0 {
		t.Fatalf("downloaded reservation count=%d err=%v, want zero", reservations, err)
	}
	retried, replay, err := db.CompleteMinecraftTransferDownload(ctx, remover, complete, now.Add(6*time.Second))
	if err != nil || !replay || retried.State != MinecraftTransferDownloaded || remover.callCount() != 1 {
		t.Fatalf("exact completion retry=%#v replay=%v removal calls=%d err=%v", retried, replay, remover.callCount(), err)
	}
	newProof := runnerProof(request.RunnerID, strings.Repeat("b", 32), now.Add(7*time.Second))
	complete.Proof = newProof
	retried, replay, err = db.CompleteMinecraftTransferDownload(ctx, remover, complete, now.Add(7*time.Second))
	if err != nil || !replay || retried.downloadRequestID != newProof.RequestID {
		t.Fatalf("fresh signed completion retry=%#v replay=%v err=%v", retried, replay, err)
	}
	// If the terminal response was lost, the same fresh proof remains an exact,
	// idempotent replay and does not delete or mutate the artifact again.
	retried, replay, err = db.CompleteMinecraftTransferDownload(ctx, remover, complete, now.Add(8*time.Second))
	if err != nil || !replay || retried.State != MinecraftTransferDownloaded || remover.callCount() != 1 {
		t.Fatalf("lost-response retry=%#v replay=%v removal calls=%d err=%v", retried, replay, remover.callCount(), err)
	}
	changed := complete
	changed.CiphertextSHA256 = strings.Repeat("f", 64)
	changed.Proof = runnerProof(request.RunnerID, strings.Repeat("c", 32), now.Add(9*time.Second))
	if _, _, err := db.CompleteMinecraftTransferDownload(ctx, remover, changed, now.Add(9*time.Second)); !errors.Is(err, ErrMinecraftTransferConflict) {
		t.Fatalf("changed digest terminal replay=%v, want conflict", err)
	}
}

func TestMinecraftTransferDownloadCompletionFailuresKeepReservationAndRetryAfterPartialDelete(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	request, _ := setupMinecraftTransferToRunner(t, db, now)
	created, _, err := createTestMinecraftTransfer(t, db, &request, now.Add(4*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	proof := runnerProof(request.RunnerID, strings.Repeat("d", 32), now.Add(5*time.Second))
	complete := MinecraftTransferDownloadCompleteRequest{Proof: proof, ID: created.ID,
		CiphertextBytes: created.CiphertextBytes, CiphertextSHA256: created.CiphertextSHA256}
	remover := &testMinecraftTransferArtifactRemover{expectedID: created.ID, fail: errors.New("injected directory sync failure"), failAfterRemove: true}
	if _, _, err := db.CompleteMinecraftTransferDownload(ctx, remover, complete, now.Add(5*time.Second)); !errors.Is(err, ErrMinecraftTransferUnavailable) {
		t.Fatalf("partial deletion completion error=%v, want unavailable", err)
	}
	state, err := db.GetMinecraftTransfer(ctx, request.OwnerSubject, request.ProfileID, created.ID)
	if err != nil || state.State != MinecraftTransferActive || state.CleanupRequired || !remover.wasRemoved() {
		t.Fatalf("partial delete state=%#v removed=%v err=%v", state, remover.wasRemoved(), err)
	}
	var nonceCount, reservationCount int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM minecraft_runner_nonces WHERE runner_id=? AND request_id=?`,
		request.RunnerID, proof.RequestID).Scan(&nonceCount); err != nil || nonceCount != 0 {
		t.Fatalf("rolled-back nonce count=%d err=%v", nonceCount, err)
	}
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM minecraft_transfer_reservations WHERE transfer_id=?`, created.ID).Scan(&reservationCount); err != nil || reservationCount != 1 {
		t.Fatalf("retained reservation count=%d err=%v", reservationCount, err)
	}
	completed, replay, err := db.CompleteMinecraftTransferDownload(ctx, remover, complete, now.Add(6*time.Second))
	if err != nil || replay || completed.State != MinecraftTransferDownloaded || !remover.wasRemoved() || remover.callCount() != 2 {
		t.Fatalf("partial-delete retry=%#v replay=%v calls=%d err=%v", completed, replay, remover.callCount(), err)
	}
}

func TestMinecraftTransferDownloadCompletionRollbackAfterArtifactRemovalIsRecoverable(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	request, _ := setupMinecraftTransferToRunner(t, db, now)
	created, _, err := createTestMinecraftTransfer(t, db, &request, now.Add(4*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.ExecContext(ctx, `CREATE TRIGGER reject_downloaded_transfer BEFORE UPDATE OF state ON minecraft_transfers
		WHEN NEW.transfer_id='`+created.ID+`' AND NEW.state='downloaded' BEGIN SELECT RAISE(ABORT,'injected commit preparation failure'); END;`); err != nil {
		t.Fatal(err)
	}
	proof := runnerProof(request.RunnerID, strings.Repeat("e", 32), now.Add(5*time.Second))
	complete := MinecraftTransferDownloadCompleteRequest{Proof: proof, ID: created.ID,
		CiphertextBytes: created.CiphertextBytes, CiphertextSHA256: created.CiphertextSHA256}
	remover := &testMinecraftTransferArtifactRemover{expectedID: created.ID}
	if _, _, err := db.CompleteMinecraftTransferDownload(ctx, remover, complete, now.Add(5*time.Second)); err == nil {
		t.Fatal("injected downloaded-state failure unexpectedly succeeded")
	}
	state, err := db.GetMinecraftTransfer(ctx, request.OwnerSubject, request.ProfileID, created.ID)
	if err != nil || state.State != MinecraftTransferActive || !remover.wasRemoved() {
		t.Fatalf("rollback state=%#v removed=%v err=%v", state, remover.wasRemoved(), err)
	}
	var nonceCount int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM minecraft_runner_nonces WHERE runner_id=? AND request_id=?`,
		request.RunnerID, proof.RequestID).Scan(&nonceCount); err != nil || nonceCount != 0 {
		t.Fatalf("rollback nonce count=%d err=%v", nonceCount, err)
	}
	if _, err := db.db.ExecContext(ctx, `DROP TRIGGER reject_downloaded_transfer`); err != nil {
		t.Fatal(err)
	}
	recovered, replay, err := db.CompleteMinecraftTransferDownload(ctx, remover, complete, now.Add(6*time.Second))
	if err != nil || replay || recovered.State != MinecraftTransferDownloaded || remover.callCount() != 2 {
		t.Fatalf("recovered completion=%#v replay=%v removal calls=%d err=%v", recovered, replay, remover.callCount(), err)
	}
}

func TestMinecraftTransferDownloadCompletionRejectsInvalidProofBindingAndPlacement(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	request, _ := setupMinecraftTransferToRunner(t, db, now)
	created, _, err := createTestMinecraftTransfer(t, db, &request, now.Add(4*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	remover := &testMinecraftTransferArtifactRemover{expectedID: created.ID}
	base := MinecraftTransferDownloadCompleteRequest{Proof: runnerProof(request.RunnerID, strings.Repeat("1", 32), now.Add(5*time.Second)),
		ID: created.ID, CiphertextBytes: created.CiphertextBytes, CiphertextSHA256: created.CiphertextSHA256}
	wrongSize := base
	wrongSize.CiphertextBytes++
	if _, _, err := db.CompleteMinecraftTransferDownload(ctx, remover, wrongSize, now.Add(5*time.Second)); !errors.Is(err, ErrMinecraftTransferConflict) {
		t.Fatalf("wrong ciphertext size error=%v", err)
	}
	wrongRunner := base
	wrongRunner.Proof = runnerProof("runner-west", strings.Repeat("2", 32), now.Add(5*time.Second))
	if _, _, err := db.CompleteMinecraftTransferDownload(ctx, remover, wrongRunner, now.Add(5*time.Second)); !errors.Is(err, ErrMinecraftTransferNotFound) {
		t.Fatalf("wrong runner error=%v", err)
	}
	if remover.callCount() != 0 {
		t.Fatalf("invalid proofs called artifact remover %d times", remover.callCount())
	}
	if _, err := db.db.ExecContext(ctx, `CREATE TRIGGER stale_placement_on_download_nonce BEFORE INSERT ON minecraft_runner_nonces
		WHEN NEW.runner_id='runner-east' AND NEW.request_id='11111111111111111111111111111111'
		BEGIN UPDATE homeos_minecraft_placements SET placement_json='{}',phase='uncertain'
		WHERE owner_subject='owner-one' AND profile_id='survival-world'; END;`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.CompleteMinecraftTransferDownload(ctx, remover, base, now.Add(5*time.Second)); !errors.Is(err, ErrMinecraftTransferConflict) {
		t.Fatalf("stale placement race error=%v, want conflict", err)
	}
	if remover.callCount() != 0 {
		t.Fatalf("stale placement race called artifact remover %d times", remover.callCount())
	}
	if _, err := db.db.ExecContext(ctx, `DROP TRIGGER stale_placement_on_download_nonce`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.CompleteMinecraftTransferDownload(ctx, remover, base, now.Add(6*time.Second)); err != nil {
		t.Fatalf("valid proof after rolled-back stale-placement race: %v", err)
	}
}

func TestMinecraftTransferDownloadCompletionSerializesConcurrentExactProofs(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	request, _ := setupMinecraftTransferToRunner(t, db, now)
	created, _, err := createTestMinecraftTransfer(t, db, &request, now.Add(4*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	complete := MinecraftTransferDownloadCompleteRequest{Proof: runnerProof(request.RunnerID, strings.Repeat("3", 32), now.Add(5*time.Second)),
		ID: created.ID, CiphertextBytes: created.CiphertextBytes, CiphertextSHA256: created.CiphertextSHA256}
	remover := &testMinecraftTransferArtifactRemover{expectedID: created.ID, entered: make(chan struct{}), release: make(chan struct{})}
	results := make(chan struct {
		transfer MinecraftTransfer
		replay   bool
		err      error
	}, 2)
	go func() {
		transfer, replay, err := db.CompleteMinecraftTransferDownload(ctx, remover, complete, now.Add(5*time.Second))
		results <- struct {
			transfer MinecraftTransfer
			replay   bool
			err      error
		}{transfer, replay, err}
	}()
	select {
	case <-remover.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("first completion did not reach artifact removal")
	}
	secondStarted := make(chan struct{})
	go func() {
		close(secondStarted)
		transfer, replay, err := db.CompleteMinecraftTransferDownload(ctx, remover, complete, now.Add(5*time.Second))
		results <- struct {
			transfer MinecraftTransfer
			replay   bool
			err      error
		}{transfer, replay, err}
	}()
	<-secondStarted
	close(remover.release)
	first, second := <-results, <-results
	for _, result := range []struct {
		transfer MinecraftTransfer
		replay   bool
		err      error
	}{first, second} {
		if result.err != nil || result.transfer.State != MinecraftTransferDownloaded {
			t.Fatalf("concurrent completion=%#v replay=%v err=%v", result.transfer, result.replay, result.err)
		}
	}
	if first.replay == second.replay || remover.callCount() != 1 {
		t.Fatalf("concurrent replay flags=(%v,%v), removal calls=%d; want one fresh result, one replay, one delete",
			first.replay, second.replay, remover.callCount())
	}
}

func TestMinecraftTransferChunkPersistencePrecedesReceiptAndRetriesSafely(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	transferID, data := setupMinecraftTransferFromRunner(t, db, now)
	totalDigest := transferHash(data)
	frame := transferFrame(t, transferID, data, totalDigest)
	writer := &testMinecraftTransferArtifactWriter{frames: make(map[uint32][]byte)}
	writer.beforeWrite = func(_ minecraftremote.TransferArtifactMetadata, _ []byte) error {
		if len(writer.frames) != 0 {
			return nil
		}
		var count int
		if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM minecraft_transfer_chunks WHERE transfer_id=?`, transferID).Scan(&count); err != nil {
			return err
		}
		if count != 0 {
			return errors.New("receipt existed before artifact write")
		}
		return nil
	}
	request := MinecraftTransferChunkRequest{ID: transferID, Frame: frame,
		Proof: runnerProof("runner-east", strings.Repeat("a", 32), now.Add(time.Second))}
	wrongRunner := request
	wrongRunner.Proof = runnerProof("runner-west", strings.Repeat("9", 32), now.Add(time.Second))
	if _, _, err := db.PersistMinecraftTransferChunk(ctx, writer, wrongRunner, now.Add(time.Second)); !errors.Is(err, ErrMinecraftTransferNotFound) {
		t.Fatalf("wrong-runner transfer lookup=%v, want not found", err)
	}
	if writer.calls != 0 {
		t.Fatalf("artifact writer called %d times for wrong runner, want 0", writer.calls)
	}
	writer.fail = errors.New("injected durable write failure")
	if _, _, err := db.PersistMinecraftTransferChunk(ctx, writer, request, now.Add(time.Second)); !errors.Is(err, ErrMinecraftTransferUnavailable) {
		t.Fatalf("write failure result=%v, want unavailable", err)
	}
	var count int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM minecraft_transfer_chunks WHERE transfer_id=?`, transferID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("receipt count after failed artifact write=%d err=%v, want 0", count, err)
	}
	writer.fail = nil
	first, replay, err := db.PersistMinecraftTransferChunk(ctx, writer, request, now.Add(time.Second))
	if err != nil || replay || first.State != MinecraftTransferReceiptsComplete || first.ReceivedBytes != uint64(len(data)) {
		t.Fatalf("persist replay=%v transfer=%#v err=%v", replay, first, err)
	}
	request.Proof = runnerProof("runner-east", strings.Repeat("b", 32), now.Add(2*time.Second))
	retry, replay, err := db.PersistMinecraftTransferChunk(ctx, writer, request, now.Add(2*time.Second))
	if err != nil || !replay || retry.State != MinecraftTransferReceiptsComplete || retry.ReceivedChunkCount != 1 {
		t.Fatalf("exact chunk retry replay=%v transfer=%#v err=%v", replay, retry, err)
	}
	changed := transferFrame(t, transferID, []byte("ciphxr"), totalDigest)
	request.Frame = changed
	request.Proof = runnerProof("runner-east", strings.Repeat("c", 32), now.Add(3*time.Second))
	if _, _, err := db.PersistMinecraftTransferChunk(ctx, writer, request, now.Add(3*time.Second)); !errors.Is(err, ErrMinecraftTransferConflict) {
		t.Fatalf("changed chunk retry=%v, want conflict", err)
	}
	if writer.calls != 4 {
		t.Fatalf("artifact writer calls=%d, want 4 attempts including failed write and conflicting retry", writer.calls)
	}
}

func TestMinecraftTransferPersistRejectsOffloadDirectionBeforeWriting(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	request, data := setupMinecraftTransferToRunner(t, db, now)
	if _, _, err := createTestMinecraftTransfer(t, db, &request, now.Add(4*time.Second)); err != nil {
		t.Fatal(err)
	}
	writer := &testMinecraftTransferArtifactWriter{frames: make(map[uint32][]byte)}
	if _, _, err := db.PersistMinecraftTransferChunk(ctx, writer, MinecraftTransferChunkRequest{
		ID: request.TransferID, Frame: transferFrame(t, request.TransferID, data, request.CiphertextSHA256),
		Proof: runnerProof(request.RunnerID, strings.Repeat("a", 32), now.Add(5*time.Second)),
	}, now.Add(5*time.Second)); !errors.Is(err, ErrMinecraftTransferConflict) {
		t.Fatalf("offload target upload error=%v, want conflict", err)
	}
	if writer.calls != 0 {
		t.Fatalf("artifact writer called %d times for to-runner transfer, want 0", writer.calls)
	}
}

func TestMinecraftTransferRefusesChunkAfterPlacementBecomesUncertain(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	request, data := setupMinecraftTransferToRunner(t, db, now)
	if _, _, err := createTestMinecraftTransfer(t, db, &request, now.Add(4*time.Second)); err != nil {
		t.Fatal(err)
	}
	placement, err := db.GetMinecraftPlacement(ctx, request.OwnerSubject, request.ProfileID)
	if err != nil {
		t.Fatal(err)
	}
	markUncertain := placementTransitionRequest(placement, minecraftremote.ActionMarkUncertain,
		"transfer-mark-uncertain-key-0001", "transfer-mark-uncertain-req-01", "transfer-mark-uncertain")
	uncertain, _, err := db.AdvanceMinecraftPlacement(ctx, markUncertain, now.Add(5*time.Second))
	if err != nil || uncertain.ResultPlacement.Phase != minecraftremote.PhaseUncertain {
		t.Fatalf("mark uncertain placement=%#v err=%v", uncertain.ResultPlacement, err)
	}
	frame := transferFrame(t, request.TransferID, data, transferHash(data))
	if _, _, err := db.recordMinecraftTransferChunkReceipt(ctx, MinecraftTransferChunkRequest{
		Proof: runnerProof(request.RunnerID, strings.Repeat("e", 32), now.Add(6*time.Second)), ID: request.TransferID, Frame: frame,
	}, now.Add(6*time.Second)); !errors.Is(err, ErrMinecraftTransferConflict) {
		t.Fatalf("chunk accepted after placement became uncertain: %v", err)
	}
	var count, nonceCount int
	if err := db.db.QueryRowContext(ctx, `SELECT received_chunk_count FROM minecraft_transfers WHERE transfer_id=?`, request.TransferID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("uncertain workflow chunk count=%d err=%v", count, err)
	}
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM minecraft_runner_nonces WHERE runner_id=? AND request_id=?`,
		request.RunnerID, strings.Repeat("e", 32)).Scan(&nonceCount); err != nil || nonceCount != 0 {
		t.Fatalf("uncertain workflow nonce count=%d err=%v, want no consumed nonce", nonceCount, err)
	}
}

func TestMinecraftTransferChunkTamperNonceAndAuditRollback(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	request, data := setupMinecraftTransferToRunner(t, db, now)
	if _, _, err := createTestMinecraftTransfer(t, db, &request, now.Add(4*time.Second)); err != nil {
		t.Fatal(err)
	}
	frame := transferFrame(t, request.TransferID, data, transferHash(data))
	tampered := append([]byte(nil), frame...)
	tampered[len(tampered)-1] ^= 0xff
	if _, _, err := db.recordMinecraftTransferChunkReceipt(ctx, MinecraftTransferChunkRequest{
		Proof: runnerProof(request.RunnerID, strings.Repeat("a", 32), now.Add(5*time.Second)), ID: request.TransferID, Frame: tampered,
	}, now.Add(5*time.Second)); !errors.Is(err, ErrMinecraftTransferUnavailable) {
		t.Fatalf("tampered frame error=%v, want unavailable", err)
	}
	if _, _, err := db.recordMinecraftTransferChunkReceipt(ctx, MinecraftTransferChunkRequest{
		Proof: runnerProof(request.RunnerID, strings.Repeat("a", 32), now.Add(5*time.Second)), ID: request.TransferID, Frame: frame,
	}, now.Add(5*time.Second)); err != nil {
		t.Fatalf("malformed attempt consumed valid nonce: %v", err)
	}
}

func TestMinecraftTransferPublicationAuditFailureKeepsPreparedIntent(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	request, _ := setupMinecraftTransferToRunner(t, db, now)
	if _, err := db.db.ExecContext(ctx, `CREATE TRIGGER fail_transfer_create_audit BEFORE INSERT ON audit_events
		WHEN NEW.action='minecraft.transfer.create' BEGIN SELECT RAISE(ABORT,'blocked'); END`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := createTestMinecraftTransfer(t, db, &request, now.Add(4*time.Second)); err == nil {
		t.Fatal("transfer creation committed despite audit failure")
	}
	if _, err := db.db.ExecContext(ctx, `DROP TRIGGER fail_transfer_create_audit`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.GetMinecraftTransfer(ctx, request.OwnerSubject, request.ProfileID, request.TransferID); !errors.Is(err, ErrMinecraftTransferNotFound) {
		t.Fatalf("transfer creation survived audit rollback: %v", err)
	}
	intent, err := db.LookupMinecraftTransferExportIntent(ctx, request.OwnerSubject, request.DeviceID, request.ProfileID,
		request.RequestKey, request.RequestDigest)
	if err != nil || intent.State != MinecraftTransferExportIntentCiphertextPrepared || intent.ReservedBytes != MaxMinecraftTransferReservationBytes {
		t.Fatalf("failed publish changed export intent=%#v err=%v", intent, err)
	}
}

func setupMinecraftTransferToRunner(t *testing.T, db *Store, now time.Time) (MinecraftTransferCreateRequest, []byte) {
	t.Helper()
	ctx := context.Background()
	enrollPlacementOwnerDevice(t, db, "owner-one", "owner-device")
	createTestMinecraftRunner(t, db, "owner-one", "runner-east", now)
	if _, err := createInitialPlacementForTest(t, db, now, false); err != nil {
		t.Fatal(err)
	}
	current, err := db.GetMinecraftPlacement(ctx, "owner-one", "survival-world")
	if err != nil {
		t.Fatal(err)
	}
	begin, _, err := db.AdvanceMinecraftPlacement(ctx, placementTransitionRequest(current, minecraftremote.ActionBeginOffload,
		"transfer-offload-begin-key-0001", "transfer-offload-begin-req-001", "transfer-offload-begin"), now)
	if err != nil {
		t.Fatal(err)
	}
	stop := placementTransitionRequest(begin.ResultPlacement, minecraftremote.ActionSourceStopped,
		"transfer-source-stop-key-00001", "transfer-source-stop-req-0001", "transfer-source-stop")
	stop.Evidence.SourceStopped = true
	stop.Evidence.LocalStopped = true
	stopped, _, err := db.AdvanceMinecraftPlacement(ctx, stop, now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	backup := placementTransitionRequest(stopped.ResultPlacement, minecraftremote.ActionBackupVerified,
		"transfer-backup-verified-key-01", "transfer-backup-verified-req01", "transfer-backup-verified")
	backup.Evidence.BackupVerified = true
	backup.Evidence.BackupID = strings.Repeat("b", 32)
	backup.Evidence.BackupSHA256 = strings.Repeat("c", 64)
	backup.Evidence.BackupBytes = 4096
	verified, _, err := db.AdvanceMinecraftPlacement(ctx, backup, now.Add(2*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("cipher")
	current = verified.ResultPlacement
	request := MinecraftTransferCreateRequest{
		OwnerSubject: "owner-one", DeviceID: "owner-device", RunnerID: "runner-east", ProfileID: "survival-world",
		PlacementJobID: current.JobID, PlacementJobKind: string(current.JobKind), ExpectedRevision: current.Revision, WorkloadEpoch: current.Epoch,
		Direction: MinecraftTransferToRunner, TransferID: strings.Repeat("1", 32), ManifestID: strings.Repeat("2", 32),
		ManifestSHA256: placementRequestDigest("manifest"), BackupID: current.BackupID, BackupSHA256: current.BackupSHA256, BackupBytes: current.BackupBytes,
		CiphertextSHA256: transferHash(data), CiphertextBytes: uint64(len(data)),
		RequestID: "transfer-create-request-0000001", RequestKey: "transfer-create-idempotency-key-01",
		RequestDigest: placementRequestDigest("create-transfer-v1"),
	}
	request.Audit = AuditEvent{RequestID: request.RequestID, ActorSubject: request.OwnerSubject, DeviceID: request.DeviceID,
		Action: "minecraft.transfer.create", Target: request.TransferID, Result: "success"}
	return request, data
}

func createTestMinecraftTransfer(t *testing.T, db *Store, request *MinecraftTransferCreateRequest, now time.Time) (MinecraftTransfer, bool, error) {
	t.Helper()
	if request.Direction == MinecraftTransferToRunner {
		if err := prepareTestMinecraftTransferExportIntent(t, db, request, now); err != nil {
			return MinecraftTransfer{}, false, err
		}
	}
	return db.CreateMinecraftTransfer(context.Background(), *request, now)
}

func prepareTestMinecraftTransferExportIntent(t *testing.T, db *Store, request *MinecraftTransferCreateRequest, now time.Time) error {
	t.Helper()
	ctx := context.Background()
	prior, err := db.LookupMinecraftTransferExportIntent(ctx, request.OwnerSubject, request.DeviceID, request.ProfileID,
		request.RequestKey, request.RequestDigest)
	if err == nil {
		if prior.TransferID != request.TransferID || prior.ManifestID != request.ManifestID || prior.CiphertextBytes != 0 &&
			(prior.CiphertextBytes != request.CiphertextBytes || prior.CiphertextSHA256 != request.CiphertextSHA256) {
			return ErrMinecraftTransferConflict
		}
		request.ManifestSHA256 = prior.ManifestSHA256
	} else if !errors.Is(err, ErrMinecraftTransferNotFound) {
		return err
	} else {
		intentRequest, err := buildTestMinecraftTransferExportIntentRequest(t, db, request, now)
		if err != nil {
			return err
		}
		if _, _, err := db.CreateOrReplayMinecraftTransferExportIntent(ctx, intentRequest, now); err != nil {
			return err
		}
	}
	_, _, err = db.MarkMinecraftTransferExportCiphertextPrepared(ctx, MinecraftTransferExportIntentPreparedRequest{
		OwnerSubject: request.OwnerSubject, DeviceID: request.DeviceID, ProfileID: request.ProfileID, TransferID: request.TransferID, RequestDigest: request.RequestDigest,
		CiphertextSHA256: request.CiphertextSHA256, CiphertextBytes: request.CiphertextBytes,
	}, now)
	return err
}

func buildTestMinecraftTransferExportIntentRequest(t *testing.T, db *Store, request *MinecraftTransferCreateRequest, now time.Time) (MinecraftTransferExportIntentRequest, error) {
	t.Helper()
	ctx := context.Background()
	placement, err := db.GetMinecraftPlacement(ctx, request.OwnerSubject, request.ProfileID)
	if err != nil {
		return MinecraftTransferExportIntentRequest{}, err
	}
	runner, err := db.GetMinecraftRunner(ctx, request.OwnerSubject, request.RunnerID)
	if err != nil {
		return MinecraftTransferExportIntentRequest{}, err
	}
	seed := sha256.Sum256([]byte("HomeOS Minecraft transfer manifest test key"))
	transferPrivateKey := ed25519.NewKeyFromSeed(seed[:])
	manifest := minecraftremote.TransferManifest{
		Version: minecraftremote.TransferManifestVersion, ManifestID: request.ManifestID, OwnerID: placement.OwnerID,
		ProfileID: request.ProfileID, SourceID: "local", DestinationID: request.RunnerID, Direction: "local-to-remote",
		Epoch: request.WorkloadEpoch, HearthsideBuild: "hearthside-1.0.0", SoftwareFamily: "paper", GameVersion: "1.21.1",
		SoftwareVersion: "1.21.1", JavaMajor: 25, LaunchKind: "jar", Entrypoint: "server.jar", EntrypointSHA256: strings.Repeat("e", 64),
		JobID: request.PlacementJobID, BackupID: request.BackupID, ArchiveBytes: request.BackupBytes,
		ArchiveSHA256: request.BackupSHA256, RecipientKeyID: runner.AgeBinding.RecipientKeyID, Recipient: runner.AgeBinding.Recipient,
		TransferSigningKeyID: minecraftremote.Ed25519KeyID(transferPrivateKey.Public().(ed25519.PublicKey)), CreatedAtUnix: now.UTC().Unix(),
	}
	if manifest.CreatedAtUnix <= 0 {
		manifest.CreatedAtUnix = 1
	}
	manifestSignature, err := minecraftremote.SignTransferManifest(manifest, transferPrivateKey)
	if err != nil {
		return MinecraftTransferExportIntentRequest{}, err
	}
	manifestJSON, err := json.Marshal(manifest)
	if err != nil {
		return MinecraftTransferExportIntentRequest{}, err
	}
	request.ManifestSHA256 = transferHash(manifestJSON)
	return MinecraftTransferExportIntentRequest{
		OwnerSubject: request.OwnerSubject, DeviceID: request.DeviceID, RunnerID: request.RunnerID, ProfileID: request.ProfileID,
		PlacementJobID: request.PlacementJobID, ExpectedRevision: request.ExpectedRevision, WorkloadEpoch: request.WorkloadEpoch,
		TransferID: request.TransferID, ManifestID: request.ManifestID, ManifestSHA256: request.ManifestSHA256,
		ManifestJSON: manifestJSON, ManifestSignature: manifestSignature, BackupID: request.BackupID, BackupSHA256: request.BackupSHA256,
		BackupBytes: request.BackupBytes, RequestID: request.RequestID, RequestKey: request.RequestKey, RequestDigest: request.RequestDigest,
		Audit: request.Audit,
	}, nil
}

func setupMinecraftTransferFromRunner(t *testing.T, db *Store, now time.Time) (string, []byte) {
	t.Helper()
	ctx := context.Background()
	enrollPlacementOwnerDevice(t, db, "owner-one", "owner-device")
	createTestMinecraftRunner(t, db, "owner-one", "runner-east", now)
	initial, err := createInitialPlacementForTest(t, db, now, false)
	if err != nil {
		t.Fatal(err)
	}
	placement := initial.ResultPlacement
	placement.TargetID = "runner-east"
	placement.ActiveLocation = minecraftremote.LocationRemote
	placement.RuntimeState = minecraftremote.RuntimeStopped
	placement.Phase = minecraftremote.PhaseStagingReturn
	placement.Epoch = 2
	placement.Revision = 2
	placement.JobID = strings.Repeat("b", 32)
	placement.JobKind = minecraftremote.JobReturn
	placement.BackupID = strings.Repeat("c", 32)
	placement.BackupSHA256 = strings.Repeat("d", 64)
	placement.BackupBytes = 4096
	if err := minecraftremote.ValidatePlacement(placement); err != nil {
		t.Fatalf("return placement fixture is invalid: %v", err)
	}
	encodedPlacement, err := json.Marshal(placement)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.ExecContext(ctx, `UPDATE homeos_minecraft_placements SET placement_json=?,revision=?,epoch=?,phase=?,active_location=?,target_id=?,placement_job_id=?,placement_job_kind=?
		WHERE owner_subject=? AND profile_id=?`, string(encodedPlacement), placement.Revision, placement.Epoch, placement.Phase,
		placement.ActiveLocation, placement.TargetID, placement.JobID, placement.JobKind, "owner-one", placement.ProfileID); err != nil {
		t.Fatal(err)
	}
	transferID := strings.Repeat("a", 32)
	data := []byte("return")
	if _, err := db.db.ExecContext(ctx, `INSERT INTO minecraft_transfers(
		transfer_id,owner_subject,runner_id,profile_id,placement_job_id,placement_job_kind,export_job_id,workload_epoch,direction,manifest_id,manifest_sha256,
		backup_id,backup_sha256,backup_bytes,ciphertext_sha256,ciphertext_bytes,expected_chunk_count,state,request_id,request_key,request_digest,created_at,updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, transferID, "owner-one", "runner-east", placement.ProfileID, placement.JobID,
		string(placement.JobKind), strings.Repeat("e", 32), placement.Epoch, MinecraftTransferFromRunner, strings.Repeat("f", 32), strings.Repeat("1", 64),
		placement.BackupID, placement.BackupSHA256, placement.BackupBytes, transferHash(data), len(data), 1, MinecraftTransferActive,
		"transfer-return-request-000001", "transfer-return-idempotency-key-01", placementRequestDigest("return-transfer-create"),
		timestamp(now), timestamp(now)); err != nil {
		t.Fatalf("insert return transfer: %v", err)
	}
	if _, err := db.db.ExecContext(ctx, `INSERT INTO minecraft_transfer_reservations(transfer_id,reserved_bytes,created_at) VALUES(?,?,?)`,
		transferID, len(data)*2, timestamp(now)); err != nil {
		t.Fatalf("insert return transfer capacity reservation: %v", err)
	}
	return transferID, data
}

type testMinecraftTransferArtifactWriter struct {
	calls       int
	fail        error
	frames      map[uint32][]byte
	beforeWrite func(minecraftremote.TransferArtifactMetadata, []byte) error
}

func (w *testMinecraftTransferArtifactWriter) PutChunk(metadata minecraftremote.TransferArtifactMetadata, frame []byte) (bool, error) {
	w.calls++
	if w.beforeWrite != nil {
		if err := w.beforeWrite(metadata, frame); err != nil {
			return false, err
		}
	}
	if w.fail != nil {
		return false, w.fail
	}
	decoded, err := minecraftremote.DecodeTransferChunk(frame, metadata.TransferID, metadata.TotalBytes, metadata.SHA256,
		minecraftremote.MaxEncryptedTransferBytes)
	if err != nil {
		return false, err
	}
	if prior, ok := w.frames[decoded.Index]; ok {
		if !bytes.Equal(prior, decoded.Data) {
			return false, minecraftremote.ErrTransferArtifactStoreConflict
		}
		return true, nil
	}
	w.frames[decoded.Index] = append([]byte(nil), decoded.Data...)
	return false, nil
}

type testMinecraftTransferArtifactRemover struct {
	mu              sync.Mutex
	calls           int
	expectedID      string
	removed         bool
	fail            error
	failAfterRemove bool
	entered         chan struct{}
	release         chan struct{}
}

func (r *testMinecraftTransferArtifactRemover) Remove(transferID string) error {
	r.mu.Lock()
	r.calls++
	call := r.calls
	if transferID != r.expectedID {
		r.mu.Unlock()
		return errors.New("unexpected transfer artifact removal ID")
	}
	if call == 1 && r.entered != nil {
		close(r.entered)
	}
	entered, release := r.entered, r.release
	block := call == 1 && entered != nil && release != nil
	r.mu.Unlock()
	if block {
		<-release
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fail != nil {
		err := r.fail
		r.fail = nil
		if r.failAfterRemove {
			r.removed = true
		}
		return err
	}
	r.removed = true
	return nil
}

func (r *testMinecraftTransferArtifactRemover) callCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls
}

func (r *testMinecraftTransferArtifactRemover) wasRemoved() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.removed
}

func transferFrame(t *testing.T, transferID string, data []byte, totalDigest string) []byte {
	t.Helper()
	frame, err := minecraftremote.EncodeTransferChunk(minecraftremote.TransferChunkFrame{
		TransferID: transferID, TotalBytes: uint64(len(data)), TotalSHA256: totalDigest,
		ChunkSHA256: transferHash(data), Data: append([]byte(nil), data...),
	})
	if err != nil {
		t.Fatal(err)
	}
	return frame
}

func transferHash(data []byte) string {
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}
