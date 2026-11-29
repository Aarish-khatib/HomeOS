package store

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestWorkerPairingRedeemsOnceAndStoresOnlyHash(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	code := strings.Repeat("one-time-worker-code-", 3)
	hash := workerCodeHash(code)
	if err := db.CreateWorkerPairing(ctx, "owner-one", "media-node", hash, time.Now().Add(WorkerPairingLifetime), workerAudit("pair-1", "owner-one", "media-node", "worker.pairing.issue")); err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicKey := base64.RawURLEncoding.EncodeToString(public)
	registration := Worker{
		ID: "media-node", PublicKey: publicKey, Label: "Media Node", Platform: "linux",
		Capabilities: []string{"job.transcode", "cpu.generic", "job.ocr"},
	}
	if !validWorker(registration) || !validWorkerCodeHash(hash) {
		decoded, keyErr := base64.RawURLEncoding.DecodeString(registration.PublicKey)
		t.Fatalf("test registration unexpectedly invalid: id=%v label=%v platform=%q keylen=%d keyerr=%v canonical=%v caps=%v hash-valid=%v worker=%#v", validRecoveryDeviceID(registration.ID), validWorkerText(registration.Label, 128), registration.Platform, len(decoded), keyErr, base64.RawURLEncoding.EncodeToString(decoded) == registration.PublicKey, normalizeStoredWorkerCapabilities(registration.Capabilities), validWorkerCodeHash(hash), registration)
	}
	worker, err := db.RedeemWorkerPairing(ctx, hash, registration, workerAudit("pair-2", "attacker-selected-actor", "media-node", "worker.pairing.redeem"))
	if err != nil {
		t.Fatalf("redeem worker pairing: %v", err)
	}
	if worker.OwnerSubject != "owner-one" || worker.State != "active" || worker.PairedAt.IsZero() || worker.LastSeenAt != nil ||
		strings.Join(worker.Capabilities, ",") != "cpu.generic,job.ocr,job.transcode" {
		t.Fatalf("redeemed worker is not canonical: %#v", worker)
	}
	if len(private) != ed25519.PrivateKeySize {
		t.Fatal("test setup did not generate an Ed25519 private key")
	}
	var storedHash string
	var storedKey string
	if err := db.db.QueryRowContext(ctx, `SELECT code_hash FROM worker_pairing_codes WHERE worker_id='media-node'`).Scan(&storedHash); err != nil || storedHash != hash {
		t.Fatalf("pairing hash storage = %q, %v", storedHash, err)
	}
	if err := db.db.QueryRowContext(ctx, `SELECT public_key FROM homeos_workers WHERE worker_id='media-node'`).Scan(&storedKey); err != nil || storedKey != publicKey {
		t.Fatalf("worker public key storage = %q, %v", storedKey, err)
	}
	if strings.Contains(storedHash, code) || storedHash == code || storedKey == base64.RawURLEncoding.EncodeToString(private) {
		t.Fatal("plain pairing code or private key was stored")
	}
	if _, err := db.RedeemWorkerPairing(ctx, hash, Worker{
		ID: "media-node", PublicKey: publicKey, Label: "Media Node", Platform: "linux", Capabilities: []string{"cpu.generic"},
	}, workerAudit("pair-replay", "", "media-node", "worker.pairing.redeem")); !errors.Is(err, ErrWorkerPairingUnavailable) {
		t.Fatalf("replayed pairing error = %v", err)
	}
	events, err := db.ListAudit(ctx, 10)
	if err != nil || len(events) != 2 || events[0].Action != "worker.pairing.redeem" || events[0].ActorSubject != "owner-one" || events[1].Action != "worker.pairing.issue" {
		t.Fatalf("worker pairing audit = %#v, %v", events, err)
	}
}

func TestWorkerPairingRejectsWrongExpiredAndOwnerMismatchedRedemption(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	validHash := workerCodeHash("valid-code")
	if err := db.CreateWorkerPairing(ctx, "owner-one", "worker-one", validHash, time.Now().Add(WorkerPairingLifetime), workerAudit("issue-one", "owner-one", "worker-one", "worker.pairing.issue")); err != nil {
		t.Fatal(err)
	}
	for name, hash := range map[string]string{"wrong hash": workerCodeHash("wrong-code"), "malformed hash": strings.Repeat("A", 64)} {
		t.Run(name, func(t *testing.T) {
			_, err := db.RedeemWorkerPairing(ctx, hash, testWorker("worker-one", 1), workerAudit("bad-"+name, "", "worker-one", "worker.pairing.redeem"))
			if !errors.Is(err, ErrWorkerPairingUnavailable) {
				t.Fatalf("invalid hash redemption error = %v", err)
			}
		})
	}
	if _, err := db.RedeemWorkerPairing(ctx, validHash, testWorker("different-worker", 2), workerAudit("wrong-worker", "", "different-worker", "worker.pairing.redeem")); !errors.Is(err, ErrWorkerPairingUnavailable) {
		t.Fatalf("wrong-worker redemption error = %v", err)
	}
	wrongOwner := testWorker("worker-one", 2)
	wrongOwner.OwnerSubject = "someone-else"
	if _, err := db.RedeemWorkerPairing(ctx, validHash, wrongOwner, workerAudit("owner-mismatch", "", "worker-one", "worker.pairing.redeem")); !errors.Is(err, ErrWorkerPairingUnavailable) {
		t.Fatalf("request-selected owner redemption error = %v", err)
	}
	if _, err := db.db.ExecContext(ctx, `UPDATE worker_pairing_codes SET expires_at=? WHERE worker_id='worker-one'`, timestamp(time.Now().Add(-time.Second))); err != nil {
		t.Fatal(err)
	}
	if _, err := db.RedeemWorkerPairing(ctx, validHash, testWorker("worker-one", 3), workerAudit("expired", "", "worker-one", "worker.pairing.redeem")); !errors.Is(err, ErrWorkerPairingUnavailable) {
		t.Fatalf("expired pairing error = %v", err)
	}
	var consumed string
	if err := db.db.QueryRowContext(ctx, `SELECT consumed_at FROM worker_pairing_codes WHERE worker_id='worker-one'`).Scan(&consumed); err != nil || consumed != "" {
		t.Fatalf("failed redemption consumed code: %q %v", consumed, err)
	}
}

func TestWorkerPairingAndControlsRequireAnActiveOwner(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	hash := workerCodeHash("owner-disabled-code")
	if err := db.CreateWorkerPairing(ctx, "owner-one", "worker-disabled-owner", hash, time.Now().Add(WorkerPairingLifetime),
		workerAudit("issue-disabled-owner", "owner-one", "worker-disabled-owner", "worker.pairing.issue")); err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.ExecContext(ctx, `UPDATE household_users SET disabled=1 WHERE subject='owner-one'`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.RedeemWorkerPairing(ctx, hash, testWorker("worker-disabled-owner", 19),
		workerAudit("redeem-disabled-owner", "", "worker-disabled-owner", "worker.pairing.redeem")); !errors.Is(err, ErrWorkerPairingUnavailable) {
		t.Fatalf("disabled owner pairing redemption error = %v", err)
	}
	if _, err := db.ListWorkers(ctx, "owner-one"); err == nil {
		t.Fatal("disabled owner listed worker inventory")
	}
	if _, err := db.SetWorkerState(ctx, "owner-one", "worker-disabled-owner", "paused",
		workerAudit("pause-disabled-owner", "owner-one", "worker-disabled-owner", "worker.pause")); !errors.Is(err, ErrWorkerPairingUnavailable) {
		t.Fatalf("disabled owner state change error = %v", err)
	}
	var consumed string
	if err := db.db.QueryRowContext(ctx, `SELECT consumed_at FROM worker_pairing_codes WHERE worker_id='worker-disabled-owner'`).Scan(&consumed); err != nil || consumed != "" {
		t.Fatalf("disabled owner request consumed pairing: %q %v", consumed, err)
	}
}

func TestWorkerPairingAllowsOnlyOneConcurrentRedeemer(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	hash := workerCodeHash("concurrent-code")
	if err := db.CreateWorkerPairing(ctx, "owner-one", "worker-race", hash, time.Now().Add(WorkerPairingLifetime), workerAudit("issue-race", "owner-one", "worker-race", "worker.pairing.issue")); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for index := 0; index < 2; index++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			results <- func() error {
				_, err := db.RedeemWorkerPairing(ctx, hash, testWorker("worker-race", byte(index+4)), workerAudit("race-"+string(rune('a'+index)), "", "worker-race", "worker.pairing.redeem"))
				return err
			}()
		}(index)
	}
	wg.Wait()
	close(results)
	successes := 0
	for err := range results {
		if err == nil {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("concurrent worker pairing successes = %d, want exactly one", successes)
	}
	workers, err := db.ListWorkers(ctx, "owner-one")
	if err != nil || len(workers) != 1 {
		t.Fatalf("concurrent pairing left workers = %#v, %v", workers, err)
	}
}

func TestWorkerPairingReplacementInvalidatesPriorHash(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	oldHash := workerCodeHash("old-pairing-code")
	newHash := workerCodeHash("new-pairing-code")
	if err := db.CreateWorkerPairing(ctx, "owner-one", "worker-replace", oldHash, time.Now().Add(WorkerPairingLifetime), workerAudit("issue-old", "owner-one", "worker-replace", "worker.pairing.issue")); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateWorkerPairing(ctx, "owner-one", "worker-replace", newHash, time.Now().Add(WorkerPairingLifetime), workerAudit("issue-new", "owner-one", "worker-replace", "worker.pairing.issue")); err != nil {
		t.Fatal(err)
	}
	if _, err := db.RedeemWorkerPairing(ctx, oldHash, testWorker("worker-replace", 1), workerAudit("old-redeem", "", "worker-replace", "worker.pairing.redeem")); !errors.Is(err, ErrWorkerPairingUnavailable) {
		t.Fatalf("replaced code error = %v", err)
	}
	if _, err := db.RedeemWorkerPairing(ctx, newHash, testWorker("worker-replace", 2), workerAudit("new-redeem", "", "worker-replace", "worker.pairing.redeem")); err != nil {
		t.Fatalf("replacement code did not redeem: %v", err)
	}
}

func TestWorkerInventoryIsOwnerScopedAndStateTransitionsAreTerminalAfterRevoke(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	first := createTestWorker(t, db, "owner-one", "worker-first", "key-one", 11)
	second := createTestWorker(t, db, "owner-two", "worker-second", "key-two", 12)
	if first.OwnerSubject != "owner-one" || second.OwnerSubject != "owner-two" {
		t.Fatal("worker owner was not sourced from its pairing")
	}
	workers, err := db.ListWorkers(ctx, "owner-one")
	if err != nil || len(workers) != 1 || workers[0].ID != "worker-first" {
		t.Fatalf("owner-one inventory = %#v, %v", workers, err)
	}
	if _, err := db.SetWorkerState(ctx, "owner-two", "worker-first", "paused", workerAudit("wrong-owner", "owner-two", "worker-first", "worker.pause")); !errors.Is(err, ErrWorkerPairingUnavailable) {
		t.Fatalf("cross-owner pause error = %v", err)
	}
	paused, err := db.SetWorkerState(ctx, "owner-one", "worker-first", "paused", workerAudit("pause-one", "owner-one", "worker-first", "worker.pause"))
	if err != nil || paused.State != "paused" {
		t.Fatalf("pause worker = %#v, %v", paused, err)
	}
	active, err := db.SetWorkerState(ctx, "owner-one", "worker-first", "active", workerAudit("resume-one", "owner-one", "worker-first", "worker.resume"))
	if err != nil || active.State != "active" {
		t.Fatalf("resume worker = %#v, %v", active, err)
	}
	revoked, err := db.SetWorkerState(ctx, "owner-one", "worker-first", "revoked", workerAudit("revoke-one", "owner-one", "worker-first", "worker.revoke"))
	if err != nil || revoked.State != "revoked" {
		t.Fatalf("revoke worker = %#v, %v", revoked, err)
	}
	for _, next := range []string{"active", "paused", "unknown"} {
		if _, err := db.SetWorkerState(ctx, "owner-one", "worker-first", next, workerAudit("after-revoke-"+next, "owner-one", "worker-first", "worker.state")); !errors.Is(err, ErrWorkerStateConflict) {
			t.Errorf("revoked -> %s error = %v", next, err)
		}
	}
	if _, err := db.SetWorkerState(ctx, "owner-one", "worker-second", "paused", workerAudit("wrong-owner-other", "owner-one", "worker-second", "worker.pause")); !errors.Is(err, ErrWorkerPairingUnavailable) {
		t.Fatalf("owner isolation error = %v", err)
	}
}

func TestWorkerInventoryLimitAndListBound(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	tx, err := db.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := timestamp(time.Now())
	for index := 0; index < MaxWorkersPerOwner; index++ {
		if _, err := tx.ExecContext(ctx, `INSERT INTO homeos_workers(worker_id,owner_subject,public_key,label,platform,capabilities_json,state,paired_at,last_seen_at)
			VALUES(?,?,?,?,?,'["cpu.generic"]','active',?,'')`, fmt.Sprintf("worker-%03d", index), "owner-one",
			fmt.Sprintf("synthetic-key-%03d", index), "Synthetic worker", "linux", now); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	workers, err := db.ListWorkers(ctx, "owner-one")
	if err != nil || len(workers) != MaxWorkersPerOwner {
		t.Fatalf("bounded inventory returned %d workers, %v", len(workers), err)
	}
	if err := db.CreateWorkerPairing(ctx, "owner-one", "overflow-worker", workerCodeHash("overflow-code"), time.Now().Add(WorkerPairingLifetime),
		workerAudit("issue-overflow", "owner-one", "overflow-worker", "worker.pairing.issue")); !errors.Is(err, ErrWorkerLimitReached) {
		t.Fatalf("worker count above the owner limit error = %v", err)
	}
	if _, err := db.db.ExecContext(ctx, `INSERT INTO homeos_workers(worker_id,owner_subject,public_key,label,platform,capabilities_json,state,paired_at,last_seen_at)
		VALUES('worker-corrupt-overflow','owner-one','synthetic-overflow-key','Synthetic worker','linux','["cpu.generic"]','active',?,'')`, now); err != nil {
		t.Fatal(err)
	}
	if workers, err := db.ListWorkers(ctx, "owner-one"); err == nil || workers != nil {
		t.Fatalf("over-limit inventory was silently returned: count=%d err=%v", len(workers), err)
	}
}

func TestWorkerMutationsRollBackWhenAuditInsertFails(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	if _, err := db.db.ExecContext(ctx, `CREATE TRIGGER reject_worker_audit BEFORE INSERT ON audit_events WHEN NEW.action LIKE 'worker.%' BEGIN SELECT RAISE(ABORT,'injected audit failure'); END`); err != nil {
		t.Fatal(err)
	}
	hash := workerCodeHash("audit-failure-code")
	if err := db.CreateWorkerPairing(ctx, "owner-one", "worker-audit", hash, time.Now().Add(WorkerPairingLifetime), workerAudit("issue-audit-failure", "owner-one", "worker-audit", "worker.pairing.issue")); err == nil {
		t.Fatal("pairing creation succeeded without its audit event")
	}
	var pairings int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM worker_pairing_codes`).Scan(&pairings); err != nil || pairings != 0 {
		t.Fatalf("pairing persisted without its audit event: count=%d err=%v", pairings, err)
	}
	if _, err := db.db.ExecContext(ctx, `DROP TRIGGER reject_worker_audit`); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateWorkerPairing(ctx, "owner-one", "worker-audit", hash, time.Now().Add(WorkerPairingLifetime), workerAudit("issue-audit-ok", "owner-one", "worker-audit", "worker.pairing.issue")); err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.ExecContext(ctx, `CREATE TRIGGER reject_worker_audit BEFORE INSERT ON audit_events WHEN NEW.action LIKE 'worker.%' BEGIN SELECT RAISE(ABORT,'injected audit failure'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.RedeemWorkerPairing(ctx, hash, testWorker("worker-audit", 4), workerAudit("redeem-audit-failure", "", "worker-audit", "worker.pairing.redeem")); err == nil {
		t.Fatal("worker redemption succeeded without its audit event")
	}
	var state, consumed string
	if err := db.db.QueryRowContext(ctx, `SELECT state FROM homeos_workers WHERE worker_id='worker-audit'`).Scan(&state); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("worker persisted without its audit event: state=%q err=%v", state, err)
	}
	if err := db.db.QueryRowContext(ctx, `SELECT consumed_at FROM worker_pairing_codes WHERE worker_id='worker-audit'`).Scan(&consumed); err != nil || consumed != "" {
		t.Fatalf("code was consumed without worker/audit commit: consumed=%q err=%v", consumed, err)
	}
	if _, err := db.db.ExecContext(ctx, `DROP TRIGGER reject_worker_audit`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.RedeemWorkerPairing(ctx, hash, testWorker("worker-audit", 5), workerAudit("redeem-audit-ok", "", "worker-audit", "worker.pairing.redeem")); err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.ExecContext(ctx, `CREATE TRIGGER reject_worker_audit BEFORE INSERT ON audit_events WHEN NEW.action LIKE 'worker.%' BEGIN SELECT RAISE(ABORT,'injected audit failure'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SetWorkerState(ctx, "owner-one", "worker-audit", "paused", workerAudit("pause-audit-failure", "owner-one", "worker-audit", "worker.pause")); err == nil {
		t.Fatal("worker state changed without its audit event")
	}
	if err := db.db.QueryRowContext(ctx, `SELECT state FROM homeos_workers WHERE worker_id='worker-audit'`).Scan(&state); err != nil || state != "active" {
		t.Fatalf("worker state persisted without its audit event: state=%q err=%v", state, err)
	}
}

func TestWorkerHeartbeatReplayRetentionAndPerWorkerCap(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	worker := createTestWorker(t, db, "owner-one", "heartbeat-worker", "heartbeat-pairing-code", 31)
	now := time.Now().UTC().Truncate(time.Second)
	requestID := "heartbeat-request-replay-0001"
	if err := db.RecordWorkerHeartbeat(ctx, worker.ID, requestID, now); err != nil {
		t.Fatalf("record heartbeat: %v", err)
	}
	if err := db.RecordWorkerHeartbeat(ctx, worker.ID, requestID, now.Add(time.Second)); !errors.Is(err, ErrWorkerProofReplay) {
		t.Fatalf("replayed heartbeat error = %v", err)
	}
	workers, err := db.ListWorkers(ctx, "owner-one")
	if err != nil || len(workers) != 1 || workers[0].LastSeenAt == nil || !workers[0].LastSeenAt.Equal(now) {
		t.Fatalf("heartbeat last-seen = %#v, %v", workers, err)
	}
	if err := db.RecordWorkerHeartbeat(ctx, worker.ID, requestID, now.Add(WorkerProofReplayRetention+time.Second)); err != nil {
		t.Fatalf("request ID did not expire: %v", err)
	}
	var retained int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM worker_proof_nonces WHERE worker_id=?`, worker.ID).Scan(&retained); err != nil || retained != 1 {
		t.Fatalf("expired replay rows retained=%d err=%v", retained, err)
	}
	for index := 0; index < MaxWorkerProofsPerWindow; index++ {
		id := fmt.Sprintf("heartbeat-rate-window-%03d", index)
		if err := db.RecordWorkerHeartbeat(ctx, worker.ID, id, now.Add(5*time.Minute)); err != nil {
			t.Fatalf("heartbeat %d of limit: %v", index+1, err)
		}
	}
	if err := db.RecordWorkerHeartbeat(ctx, worker.ID, "heartbeat-rate-window-overflow", now.Add(5*time.Minute)); !errors.Is(err, ErrWorkerProofLimit) {
		t.Fatalf("over-limit heartbeat error = %v", err)
	}
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM worker_proof_nonces WHERE worker_id=?`, worker.ID).Scan(&retained); err != nil || retained != MaxWorkerProofsPerWindow {
		t.Fatalf("replay rows exceed cap: %d err=%v", retained, err)
	}
}

func TestWorkerHeartbeatUpdateFailureRollsBackNonce(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	worker := createTestWorker(t, db, "owner-one", "heartbeat-atomic", "heartbeat-atomic-code", 32)
	if _, err := db.db.ExecContext(ctx, `CREATE TRIGGER fail_worker_heartbeat BEFORE UPDATE OF last_seen_at ON homeos_workers
		BEGIN SELECT RAISE(ABORT,'injected heartbeat update failure'); END`); err != nil {
		t.Fatal(err)
	}
	requestID := "heartbeat-atomic-request-0001"
	if err := db.RecordWorkerHeartbeat(ctx, worker.ID, requestID, time.Now().UTC()); err == nil {
		t.Fatal("heartbeat update failure was ignored")
	}
	var nonceCount int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM worker_proof_nonces WHERE worker_id=? AND request_id=?`, worker.ID, requestID).Scan(&nonceCount); err != nil || nonceCount != 0 {
		t.Fatalf("failed heartbeat left replay state count=%d err=%v", nonceCount, err)
	}
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM homeos_workers WHERE worker_id=? AND last_seen_at<>''`, worker.ID).Scan(&nonceCount); err != nil || nonceCount != 0 {
		t.Fatalf("failed heartbeat changed last-seen count=%d err=%v", nonceCount, err)
	}
	if _, err := db.db.ExecContext(ctx, `DROP TRIGGER fail_worker_heartbeat`); err != nil {
		t.Fatal(err)
	}
	if err := db.RecordWorkerHeartbeat(ctx, worker.ID, requestID, time.Now().UTC()); err != nil {
		t.Fatalf("rolled-back request ID could not be retried: %v", err)
	}
}

func TestWorkerHeartbeatRequiresActiveOwnerAndWorker(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	paused := createTestWorker(t, db, "owner-one", "heartbeat-paused", "heartbeat-paused-code", 33)
	if _, err := db.SetWorkerState(ctx, "owner-one", paused.ID, "paused", workerAudit("pause-heartbeat-worker", "owner-one", paused.ID, "worker.pause")); err != nil {
		t.Fatal(err)
	}
	if err := db.RecordWorkerHeartbeat(ctx, paused.ID, "heartbeat-paused-request-0001", time.Now().UTC()); !errors.Is(err, ErrWorkerAuthenticationUnavailable) {
		t.Fatalf("paused worker heartbeat error = %v", err)
	}
	revoked := createTestWorker(t, db, "owner-one", "heartbeat-revoked", "heartbeat-revoked-code", 34)
	if _, err := db.SetWorkerState(ctx, "owner-one", revoked.ID, "revoked", workerAudit("revoke-heartbeat-worker", "owner-one", revoked.ID, "worker.revoke")); err != nil {
		t.Fatal(err)
	}
	if err := db.RecordWorkerHeartbeat(ctx, revoked.ID, "heartbeat-revoked-request-0001", time.Now().UTC()); !errors.Is(err, ErrWorkerAuthenticationUnavailable) {
		t.Fatalf("revoked worker heartbeat error = %v", err)
	}
	active := createTestWorker(t, db, "owner-one", "heartbeat-owner-disabled", "heartbeat-owner-disabled-code", 35)
	if err := db.PutUser(ctx, User{Subject: "owner-one", DisplayName: "Disabled", Disabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := db.RecordWorkerHeartbeat(ctx, active.ID, "heartbeat-owner-disabled-request-01", time.Now().UTC()); !errors.Is(err, ErrWorkerAuthenticationUnavailable) {
		t.Fatalf("disabled owner heartbeat error = %v", err)
	}
}

func TestWorkerValidationAndSchemaMigration(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "schema-thirteen.db")
	db := openWorkerTestStoreAt(t, path)
	if _, err := db.db.ExecContext(ctx, `UPDATE schema_migrations SET version=13; DROP TABLE worker_proof_nonces; DROP TABLE worker_pairing_codes; DROP TABLE homeos_workers;`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("open v13 database for migration: %v", err)
	}
	defer db.Close()
	var version int
	if err := db.db.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil || version != schemaVersion {
		t.Fatalf("worker schema migration version = %d, %v", version, err)
	}
	for _, table := range []string{"homeos_workers", "worker_pairing_codes", "worker_proof_nonces", "worker_jobs"} {
		var count int
		if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&count); err != nil || count != 1 {
			t.Fatalf("migrated table %s count=%d err=%v", table, count, err)
		}
	}
	invalidWorkers := []Worker{
		{ID: "bad/id", PublicKey: testWorker("w", 1).PublicKey, Label: "x", Platform: "linux", Capabilities: []string{"cpu"}},
		{ID: "worker", PublicKey: "not-base64", Label: "x", Platform: "linux", Capabilities: []string{"cpu"}},
		{ID: "worker", PublicKey: testWorker("w", 1).PublicKey, Label: "bad\nlabel", Platform: "linux", Capabilities: []string{"cpu"}},
		{ID: "worker", PublicKey: testWorker("w", 1).PublicKey, Label: "x", Platform: "linux", Capabilities: []string{"Upper"}},
		{ID: "worker", PublicKey: testWorker("w", 1).PublicKey, Label: "x", Platform: "linux", Capabilities: []string{"cpu", "cpu"}},
		{ID: "worker", PublicKey: testWorker("w", 1).PublicKey, Label: "x", Platform: "unknown", Capabilities: []string{"cpu"}},
	}
	for _, worker := range invalidWorkers {
		if validWorker(worker) {
			t.Errorf("invalid worker accepted: %#v", worker)
		}
	}
}

func openWorkerTestStore(t *testing.T) *Store {
	t.Helper()
	return openWorkerTestStoreAt(t, filepath.Join(t.TempDir(), "homeos.db"))
}

func openWorkerTestStoreAt(t *testing.T, path string) *Store {
	t.Helper()
	ctx := context.Background()
	db, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	for _, subject := range []string{"owner-one", "owner-two"} {
		if err := db.PutUser(ctx, User{Subject: subject, DisplayName: subject}); err != nil {
			db.Close()
			t.Fatal(err)
		}
		if err := db.AddRoleGrant(ctx, RoleGrant{UserSubject: subject, Role: "owner"}); err != nil {
			db.Close()
			t.Fatal(err)
		}
	}
	return db
}

func createTestWorker(t *testing.T, db *Store, owner, workerID, code string, seed int) Worker {
	t.Helper()
	hash := workerCodeHash(code)
	if err := db.CreateWorkerPairing(context.Background(), owner, workerID, hash, time.Now().Add(WorkerPairingLifetime), workerAudit("issue-"+workerID, owner, workerID, "worker.pairing.issue")); err != nil {
		t.Fatal(err)
	}
	worker, err := db.RedeemWorkerPairing(context.Background(), hash, testWorker(workerID, byte(seed)), workerAudit("redeem-"+workerID, "", workerID, "worker.pairing.redeem"))
	if err != nil {
		t.Fatal(err)
	}
	return worker
}

func testWorker(workerID string, seed byte) Worker {
	public := make([]byte, ed25519.PublicKeySize)
	for index := range public {
		public[index] = seed
	}
	return Worker{ID: workerID, PublicKey: base64.RawURLEncoding.EncodeToString(public), Label: "Test Worker", Platform: "linux", Capabilities: []string{"cpu.generic", "job.ocr"}}
}

func workerCodeHash(code string) string {
	digest := sha256.Sum256([]byte(code))
	return hex.EncodeToString(digest[:])
}

func workerAudit(requestID, actor, target, action string) AuditEvent {
	return AuditEvent{RequestID: requestID, ActorSubject: actor, Action: action, Target: target, Result: "success"}
}
