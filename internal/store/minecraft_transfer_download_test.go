package store

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	minecraftremote "homeos/internal/minecraft/remote"
)

type minecraftTransferArtifactReaderStub struct {
	calls    int
	metadata minecraftremote.TransferArtifactMetadata
	index    uint32
	chunk    []byte
	err      error
}

func (r *minecraftTransferArtifactReaderStub) ReadArtifactChunk(metadata minecraftremote.TransferArtifactMetadata, index uint32) ([]byte, error) {
	r.calls++
	r.metadata = metadata
	r.index = index
	if r.err != nil {
		return nil, r.err
	}
	return append([]byte(nil), r.chunk...), nil
}

func TestReadMinecraftTransferChunkRequiresCurrentLocalOffloadAndActiveTransfer(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	createRequest, data := setupMinecraftTransferToRunner(t, db, now)
	created, replay, err := createTestMinecraftTransfer(t, db, &createRequest, now.Add(4*time.Second))
	if err != nil || replay {
		t.Fatalf("create transfer replay=%v err=%v", replay, err)
	}
	reader := &minecraftTransferArtifactReaderStub{chunk: data}
	request := MinecraftTransferReadChunkRequest{ID: created.ID, Index: 0,
		Proof: runnerProof(created.RunnerID, strings.Repeat("a", 32), now.Add(5*time.Second))}
	transfer, chunk, err := db.ReadMinecraftTransferChunk(ctx, reader, request, now.Add(5*time.Second))
	if err != nil || transfer.ID != created.ID || transfer.Direction != MinecraftTransferToRunner ||
		transfer.State != MinecraftTransferActive || string(chunk) != string(data) || reader.calls != 1 || reader.index != 0 ||
		reader.metadata.TransferID != created.ID || reader.metadata.TotalBytes != created.CiphertextBytes ||
		reader.metadata.SHA256 != created.CiphertextSHA256 || reader.metadata.ExpectedChunkCount != 1 {
		t.Fatalf("read transfer=%#v chunk=%q calls=%d metadata=%#v err=%v", transfer, chunk, reader.calls, reader.metadata, err)
	}
	clear(chunk)

	if _, replayChunk, err := db.ReadMinecraftTransferChunk(ctx, reader, request, now.Add(6*time.Second)); !errors.Is(err, ErrMinecraftRunnerNonceReplay) || replayChunk != nil {
		t.Fatalf("replayed request returned chunk=%q err=%v, want nonce replay", replayChunk, err)
	}
	fresh := request
	fresh.Proof = runnerProof(created.RunnerID, strings.Repeat("b", 32), now.Add(6*time.Second))
	_, retryChunk, err := db.ReadMinecraftTransferChunk(ctx, reader, fresh, now.Add(6*time.Second))
	if err != nil || string(retryChunk) != string(data) {
		t.Fatalf("fresh signed retry chunk=%q err=%v", retryChunk, err)
	}
	clear(retryChunk)
}

func TestReadMinecraftTransferExportManifestIsRunnerBoundAndReplayProtected(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	createRequest, _ := setupMinecraftTransferToRunner(t, db, now)
	created, replay, err := createTestMinecraftTransfer(t, db, &createRequest, now.Add(4*time.Second))
	if err != nil || replay {
		t.Fatalf("create transfer replay=%v err=%v", replay, err)
	}
	read := MinecraftTransferManifestReadRequest{ID: created.ID,
		Proof: runnerProof(created.RunnerID, strings.Repeat("a", 32), now.Add(5*time.Second))}
	manifestBytes, signature, err := db.ReadMinecraftTransferExportManifest(ctx, read, now.Add(5*time.Second))
	if err != nil {
		t.Fatalf("read signed export manifest: %v", err)
	}
	manifest, err := decodeCanonicalMinecraftTransferManifest(manifestBytes)
	if err != nil || manifest.ManifestID != created.ManifestID || manifest.DestinationID != created.RunnerID ||
		manifest.BackupID != created.BackupID || transferHash(manifestBytes) != created.ManifestSHA256 {
		t.Fatalf("read manifest=%#v err=%v", manifest, err)
	}
	seed := sha256.Sum256([]byte("HomeOS Minecraft transfer manifest test key"))
	transferPrivateKey := ed25519.NewKeyFromSeed(seed[:])
	if err := minecraftremote.VerifyTransferManifest(manifest, signature, transferPrivateKey.Public().(ed25519.PublicKey), manifest); err != nil {
		t.Fatalf("stored manifest signature failed verification: %v", err)
	}
	if _, _, err := db.ReadMinecraftTransferExportManifest(ctx, read, now.Add(6*time.Second)); !errors.Is(err, ErrMinecraftRunnerNonceReplay) {
		t.Fatalf("replayed manifest request=%v, want nonce replay", err)
	}
	wrongRunner := read
	wrongRunner.Proof = runnerProof("runner-west", strings.Repeat("b", 32), now.Add(6*time.Second))
	if _, _, err := db.ReadMinecraftTransferExportManifest(ctx, wrongRunner, now.Add(6*time.Second)); !errors.Is(err, ErrMinecraftTransferNotFound) {
		t.Fatalf("wrong runner manifest read=%v, want not found", err)
	}
	var nonceCount int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM minecraft_runner_nonces WHERE runner_id=? AND request_id=?`,
		created.RunnerID, strings.Repeat("a", 32)).Scan(&nonceCount); err != nil || nonceCount != 1 {
		t.Fatalf("manifest request nonce count=%d err=%v, want exactly 1", nonceCount, err)
	}
}

func TestReadMinecraftTransferChunkRejectsWrongRunnerDirectionStateAndIndex(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	t.Run("wrong runner", func(t *testing.T) {
		db := openWorkerTestStore(t)
		defer db.Close()
		createRequest, data := setupMinecraftTransferToRunner(t, db, now)
		if _, _, err := createTestMinecraftTransfer(t, db, &createRequest, now.Add(4*time.Second)); err != nil {
			t.Fatal(err)
		}
		createTestMinecraftRunner(t, db, createRequest.OwnerSubject, "runner-west", now)
		reader := &minecraftTransferArtifactReaderStub{chunk: data}
		request := MinecraftTransferReadChunkRequest{ID: createRequest.TransferID, Index: 0,
			Proof: runnerProof("runner-west", strings.Repeat("c", 32), now.Add(5*time.Second))}
		if _, _, err := db.ReadMinecraftTransferChunk(ctx, reader, request, now.Add(5*time.Second)); !errors.Is(err, ErrMinecraftTransferNotFound) || reader.calls != 0 {
			t.Fatalf("wrong runner read calls=%d err=%v", reader.calls, err)
		}
	})
	t.Run("wrong direction", func(t *testing.T) {
		db := openWorkerTestStore(t)
		defer db.Close()
		transferID, data := setupMinecraftTransferFromRunner(t, db, now)
		reader := &minecraftTransferArtifactReaderStub{chunk: data}
		request := MinecraftTransferReadChunkRequest{ID: transferID, Index: 0,
			Proof: runnerProof("runner-east", strings.Repeat("d", 32), now.Add(5*time.Second))}
		if _, _, err := db.ReadMinecraftTransferChunk(ctx, reader, request, now.Add(5*time.Second)); !errors.Is(err, ErrMinecraftTransferConflict) || reader.calls != 0 {
			t.Fatalf("from-runner download calls=%d err=%v", reader.calls, err)
		}
	})
	t.Run("aborted state", func(t *testing.T) {
		db := openWorkerTestStore(t)
		defer db.Close()
		createRequest, data := setupMinecraftTransferToRunner(t, db, now)
		if _, _, err := createTestMinecraftTransfer(t, db, &createRequest, now.Add(4*time.Second)); err != nil {
			t.Fatal(err)
		}
		abort := MinecraftTransferAbortRequest{OwnerSubject: createRequest.OwnerSubject, DeviceID: createRequest.DeviceID,
			ProfileID: createRequest.ProfileID, TransferID: createRequest.TransferID,
			RequestID: "transfer-read-abort-0000000001", RequestKey: "transfer-read-abort-idempotency-01",
			RequestDigest: placementRequestDigest("transfer-read-abort")}
		abort.Audit = AuditEvent{RequestID: abort.RequestID, ActorSubject: abort.OwnerSubject, DeviceID: abort.DeviceID,
			Action: "minecraft.transfer.abort", Target: abort.TransferID, Result: "success"}
		if _, _, err := db.AbortMinecraftTransfer(ctx, abort, now.Add(4*time.Second)); err != nil {
			t.Fatal(err)
		}
		reader := &minecraftTransferArtifactReaderStub{chunk: data}
		request := MinecraftTransferReadChunkRequest{ID: createRequest.TransferID, Index: 0,
			Proof: runnerProof(createRequest.RunnerID, strings.Repeat("e", 32), now.Add(5*time.Second))}
		if _, _, err := db.ReadMinecraftTransferChunk(ctx, reader, request, now.Add(5*time.Second)); !errors.Is(err, ErrMinecraftTransferConflict) || reader.calls != 0 {
			t.Fatalf("aborted transfer read calls=%d err=%v", reader.calls, err)
		}
	})
	t.Run("out of range index", func(t *testing.T) {
		db := openWorkerTestStore(t)
		defer db.Close()
		createRequest, data := setupMinecraftTransferToRunner(t, db, now)
		if _, _, err := createTestMinecraftTransfer(t, db, &createRequest, now.Add(4*time.Second)); err != nil {
			t.Fatal(err)
		}
		reader := &minecraftTransferArtifactReaderStub{chunk: data}
		request := MinecraftTransferReadChunkRequest{ID: createRequest.TransferID, Index: 1,
			Proof: runnerProof(createRequest.RunnerID, strings.Repeat("f", 32), now.Add(5*time.Second))}
		if _, _, err := db.ReadMinecraftTransferChunk(ctx, reader, request, now.Add(5*time.Second)); !errors.Is(err, ErrMinecraftTransferConflict) || reader.calls != 0 {
			t.Fatalf("out-of-range transfer read calls=%d err=%v", reader.calls, err)
		}
	})
}

func TestReadMinecraftTransferChunkRequiresExactBackupAndCurrentPlacement(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	createRequest, data := setupMinecraftTransferToRunner(t, db, now)
	created, _, err := createTestMinecraftTransfer(t, db, &createRequest, now.Add(4*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	placement, err := db.GetMinecraftPlacement(ctx, createRequest.OwnerSubject, createRequest.ProfileID)
	if err != nil {
		t.Fatal(err)
	}
	placement.BackupID = strings.Repeat("e", 32)
	placement.BackupSHA256 = strings.Repeat("f", 64)
	encoded, err := json.Marshal(placement)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.ExecContext(ctx, `UPDATE homeos_minecraft_placements SET placement_json=? WHERE owner_subject=? AND profile_id=?`,
		string(encoded),
		createRequest.OwnerSubject, createRequest.ProfileID); err != nil {
		t.Fatal(err)
	}
	reader := &minecraftTransferArtifactReaderStub{chunk: data}
	request := MinecraftTransferReadChunkRequest{ID: created.ID, Index: 0,
		Proof: runnerProof(created.RunnerID, strings.Repeat("1", 32), now.Add(5*time.Second))}
	if _, _, err := db.ReadMinecraftTransferChunk(ctx, reader, request, now.Add(5*time.Second)); !errors.Is(err, ErrMinecraftTransferConflict) || reader.calls != 0 {
		t.Fatalf("changed backup binding read calls=%d err=%v", reader.calls, err)
	}
}
