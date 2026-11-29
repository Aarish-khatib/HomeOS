package store

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	minecraftremote "homeos/internal/minecraft/remote"
)

func TestMinecraftRunnerSchemaV39CreatesPairingIdentityNonceAndRemoteJobTables(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	var version int
	if err := db.db.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil || version != schemaVersion {
		t.Fatalf("schema version = %d, %v; want %d", version, err, schemaVersion)
	}
	for _, name := range []string{"homeos_minecraft_runners", "minecraft_runner_pairings", "minecraft_runner_nonces", "minecraft_remote_jobs"} {
		var count int
		if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, name).Scan(&count); err != nil || count != 1 {
			t.Fatalf("schema table %q count=%d err=%v", name, count, err)
		}
	}
	for _, forbidden := range []string{"minecraft_runner_placements", "minecraft_runner_jobs", "minecraft_runner_transfers"} {
		var count int
		if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, forbidden).Scan(&count); err != nil || count != 0 {
			t.Fatalf("future-scope table %q exists (count=%d err=%v)", forbidden, count, err)
		}
	}
	var ageIdentityColumns int
	rows, err := db.db.QueryContext(ctx, `PRAGMA table_info(homeos_minecraft_runners)`)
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
		if strings.Contains(strings.ToLower(name), "private") || strings.Contains(strings.ToLower(name), "identity") || strings.Contains(strings.ToLower(name), "secret") {
			ageIdentityColumns++
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		t.Fatal(err)
	}
	if err := rows.Close(); err != nil {
		t.Fatal(err)
	}
	if ageIdentityColumns != 0 {
		t.Fatalf("runner table contains %d private identity/secret columns", ageIdentityColumns)
	}
	rows, err = db.db.QueryContext(ctx, `PRAGMA table_info(minecraft_runner_pairings)`)
	if err != nil {
		t.Fatal(err)
	}
	pairingColumns := map[string]bool{}
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, dataType string
		var defaultValue any
		if err := rows.Scan(&cid, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		pairingColumns[name] = true
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		t.Fatal(err)
	}
	if err := rows.Close(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"challenge_id", "challenge_sha256", "challenge_expires_at", "challenge_signing_key_id", "challenge_recipient_key_id", "challenge_binding_signature"} {
		if !pairingColumns[name] {
			t.Errorf("pairing table lacks pinned challenge field %q", name)
		}
	}
	if pairingColumns["ciphertext"] || pairingColumns["challenge_ciphertext"] || pairingColumns["age_identity"] {
		t.Fatal("pairing table stores challenge ciphertext or age identity")
	}
}

func TestMinecraftRunnerSchemaMigratesFromVersion36ThroughV45(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "homeos.db")
	db := openWorkerTestStoreAt(t, path)
	if _, err := db.db.ExecContext(ctx, `DROP TABLE minecraft_transfer_chunks;
		DROP TABLE minecraft_transfers;
		DROP TABLE minecraft_remote_jobs;
		ALTER TABLE homeos_minecraft_runners DROP COLUMN last_reported_epoch;
		ALTER TABLE homeos_minecraft_runners DROP COLUMN last_reported_health_state;
		ALTER TABLE homeos_minecraft_runners DROP COLUMN last_reported_runtime_state;
		ALTER TABLE homeos_minecraft_runners DROP COLUMN last_reported_profile_id;
		ALTER TABLE homeos_minecraft_runners DROP COLUMN capabilities_json;
		ALTER TABLE homeos_minecraft_runners DROP COLUMN hearthside_version;
		ALTER TABLE homeos_minecraft_runners DROP COLUMN platform;
		ALTER TABLE homeos_minecraft_runners DROP COLUMN runner_version;
		ALTER TABLE homeos_minecraft_runners DROP COLUMN last_observed_at;
		ALTER TABLE homeos_minecraft_runners DROP COLUMN last_heartbeat_at;
		DROP TABLE minecraft_placement_jobs;
		DROP TABLE homeos_minecraft_placements;
		DROP TABLE minecraft_runner_nonces;
		DROP TABLE minecraft_runner_pairings;
		DROP TABLE homeos_minecraft_runners;
		DROP INDEX household_users_minecraft_owner_id_idx;
		ALTER TABLE household_users DROP COLUMN minecraft_owner_id;
		DELETE FROM schema_migrations WHERE version>36;
		INSERT OR IGNORE INTO schema_migrations(version,applied_at) VALUES(36,'2026-11-27T00:00:00.000000000Z');`); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	migrated, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("open version-36 database: %v", err)
	}
	defer migrated.Close()
	var version int
	if err := migrated.db.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil || version != schemaVersion {
		t.Fatalf("migrated schema version = %d, %v; want %d", version, err, schemaVersion)
	}
	var nonceTable int
	if err := migrated.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='minecraft_runner_nonces'`).Scan(&nonceTable); err != nil || nonceTable != 1 {
		t.Fatalf("nonce table after v36 migration = %d, %v", nonceTable, err)
	}
}

func TestMinecraftSchemaV39MigrationToleratesPartialHeartbeatColumns(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "homeos.db")
	db := openWorkerTestStoreAt(t, path)
	if _, err := db.db.ExecContext(ctx, `DROP TABLE minecraft_remote_jobs;
		ALTER TABLE homeos_minecraft_runners DROP COLUMN last_reported_epoch;
		ALTER TABLE homeos_minecraft_runners DROP COLUMN last_reported_health_state;
		ALTER TABLE homeos_minecraft_runners DROP COLUMN last_reported_runtime_state;
		ALTER TABLE homeos_minecraft_runners DROP COLUMN last_reported_profile_id;
		ALTER TABLE homeos_minecraft_runners DROP COLUMN capabilities_json;
		ALTER TABLE homeos_minecraft_runners DROP COLUMN hearthside_version;
		ALTER TABLE homeos_minecraft_runners DROP COLUMN platform;
		ALTER TABLE homeos_minecraft_runners DROP COLUMN runner_version;
		ALTER TABLE homeos_minecraft_runners DROP COLUMN last_observed_at;
		DELETE FROM schema_migrations WHERE version>38;
		INSERT OR IGNORE INTO schema_migrations(version,applied_at) VALUES(38,'2026-11-27T00:00:00.000000000Z');`); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	migrated, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("open partially migrated v38 database: %v", err)
	}
	defer migrated.Close()
	var version int
	if err := migrated.db.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil || version != schemaVersion {
		t.Fatalf("migrated schema version=%d err=%v; want %d", version, err, schemaVersion)
	}
	for _, name := range []string{"last_heartbeat_at", "last_observed_at", "runner_version", "platform", "hearthside_version", "capabilities_json",
		"last_reported_profile_id", "last_reported_runtime_state", "last_reported_health_state", "last_reported_epoch"} {
		var count int
		if err := migrated.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info('homeos_minecraft_runners') WHERE name=?`, name).Scan(&count); err != nil || count != 1 {
			t.Fatalf("runner column %q count=%d err=%v", name, count, err)
		}
	}
}

func TestMinecraftRunnerPairingRedeemsOnceWithSignedAgeBinding(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Date(2026, 11, 26, 10, 0, 0, 0, time.UTC)
	code := "opaque-runner-pairing-code-0123456789"
	codeHash := minecraftRunnerCodeHash(code)
	if _, err := db.IssueMinecraftRunnerPairing(ctx, "owner-one", "runner-east", codeHash, now.Add(MinecraftRunnerPairingLifetime), now,
		minecraftRunnerAudit("runner-pair-issue-001", "owner-one", "owner-device", "runner-east", "minecraft.runner.pairing.issue")); err != nil {
		t.Fatal(err)
	}
	registration, signingPrivateKey, agePair := newMinecraftRunnerIdentity(t, "runner-east")
	challenge := newMinecraftRunnerChallenge(t, registration, now)
	if err := db.BindMinecraftRunnerPairingChallenge(ctx, codeHash, registration, challenge, now,
		minecraftRunnerAudit("runner-pair-challenge-001", "", "runner-east", "runner-east", "minecraft.runner.pairing.challenge")); err != nil {
		t.Fatalf("bind challenge: %v", err)
	}
	var challengeID, challengeHash, challengeSigningKeyID, challengeRecipientKeyID, challengeBindingSignature string
	var challengeCreatedAt, challengeExpiresAt int64
	if err := db.db.QueryRowContext(ctx, `SELECT challenge_id,challenge_sha256,challenge_created_at,challenge_expires_at,
		challenge_signing_key_id,challenge_recipient_key_id,challenge_binding_signature
		FROM minecraft_runner_pairings WHERE runner_id='runner-east'`).Scan(&challengeID, &challengeHash, &challengeCreatedAt, &challengeExpiresAt,
		&challengeSigningKeyID, &challengeRecipientKeyID, &challengeBindingSignature); err != nil ||
		challengeID != challenge.ChallengeID || challengeHash != challenge.ChallengeSHA256 ||
		challengeCreatedAt != challenge.CreatedAtUnix || challengeExpiresAt != challenge.ExpiresAtUnix ||
		challengeSigningKeyID != registration.AgeBinding.SigningKeyID || challengeRecipientKeyID != registration.AgeBinding.RecipientKeyID ||
		challengeBindingSignature != registration.AgeBindingSignature {
		t.Fatalf("persisted challenge metadata = %q/%q/%d/%d/%q/%q/%q, err=%v", challengeID, challengeHash, challengeCreatedAt,
			challengeExpiresAt, challengeSigningKeyID, challengeRecipientKeyID, challengeBindingSignature, err)
	}
	proof := newMinecraftRunnerProof(t, challenge, registration, signingPrivateKey, agePair, now.Add(time.Second))
	invalidProof := proof
	invalidProof.Challenge = strings.Repeat("A", 43)
	if _, err := db.RedeemMinecraftRunnerPairing(ctx, codeHash, registration, invalidProof, now.Add(time.Second),
		minecraftRunnerAudit("runner-pair-bad-proof-001", "", "runner-east", "runner-east", "minecraft.runner.pairing.redeem")); !errors.Is(err, ErrMinecraftRunnerUnavailable) {
		t.Fatalf("invalid age possession proof error = %v", err)
	}
	otherAgePair, err := minecraftremote.GenerateAgeKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	swappedBinding, err := minecraftremote.NewAgeRecipientBinding(registration.ID, registration.AgeBinding.RecipientKeyID,
		otherAgePair.Recipient(), registration.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	swappedSignature, err := minecraftremote.SignAgeRecipientBinding(swappedBinding, signingPrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	swappedRegistration := registration
	swappedRegistration.AgeBinding = swappedBinding
	swappedRegistration.AgeBindingSignature = swappedSignature
	if _, err := db.RedeemMinecraftRunnerPairing(ctx, codeHash, swappedRegistration, proof, now.Add(time.Second),
		minecraftRunnerAudit("runner-pair-swapped-binding-001", "", "runner-east", "runner-east", "minecraft.runner.pairing.redeem")); !errors.Is(err, ErrMinecraftRunnerUnavailable) {
		t.Fatalf("age recipient swap redemption error = %v", err)
	}
	registered, err := db.RedeemMinecraftRunnerPairing(ctx, codeHash, registration, proof, now.Add(time.Second),
		minecraftRunnerAudit("runner-pair-redeem-001", "untrusted-client-subject", "runner-east", "runner-east", "minecraft.runner.pairing.redeem"))
	if err != nil {
		t.Fatalf("redeem pairing: %v", err)
	}
	if registered.OwnerSubject != "owner-one" || registered.ID != registration.ID || registered.State != "active" ||
		registered.SigningKeyID != minecraftremote.Ed25519KeyID(registration.PublicKey) ||
		registered.AgeBinding != registration.AgeBinding || registered.AgeBindingSignature != registration.AgeBindingSignature ||
		string(registered.PublicKey) != string(registration.PublicKey) || !registered.PairedAt.Equal(now.Add(time.Second)) {
		t.Fatalf("redeemed runner did not preserve the validated identity binding: %#v", registered)
	}
	read, err := db.GetMinecraftRunner(ctx, "owner-one", "runner-east")
	if err != nil || read.SigningKeyID != registered.SigningKeyID || read.AgeBinding != registered.AgeBinding {
		t.Fatalf("owner-scoped read = %#v, %v", read, err)
	}
	if _, err := db.GetMinecraftRunner(ctx, "owner-two", "runner-east"); !errors.Is(err, ErrMinecraftRunnerUnavailable) {
		t.Fatalf("foreign owner read error = %v", err)
	}
	var storedHash, consumedAt, challengeConsumedAt string
	if err := db.db.QueryRowContext(ctx, `SELECT code_hash,consumed_at,challenge_consumed_at FROM minecraft_runner_pairings WHERE runner_id='runner-east'`).Scan(&storedHash, &consumedAt, &challengeConsumedAt); err != nil {
		t.Fatal(err)
	}
	if storedHash != codeHash || storedHash == code || consumedAt == "" || challengeConsumedAt != consumedAt {
		t.Fatalf("stored pairing hash/code+challenge consumption = %q/%q/%q", storedHash, consumedAt, challengeConsumedAt)
	}
	if _, err := db.RedeemMinecraftRunnerPairing(ctx, codeHash, registration, proof, now.Add(2*time.Second),
		minecraftRunnerAudit("runner-pair-replay-001", "", "runner-east", "runner-east", "minecraft.runner.pairing.redeem")); !errors.Is(err, ErrMinecraftRunnerUnavailable) {
		t.Fatalf("pairing replay error = %v", err)
	}
	events, err := db.ListAudit(ctx, 10)
	if err != nil || len(events) != 3 || events[0].Action != "minecraft.runner.pairing.redeem" || events[0].ActorSubject != "owner-one" ||
		events[1].Action != "minecraft.runner.pairing.challenge" || events[2].Action != "minecraft.runner.pairing.issue" {
		t.Fatalf("runner pairing audit = %#v, %v", events, err)
	}
}

func TestMinecraftRunnerPairingRejectsWrongExpiredAndTamperedRegistration(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Date(2026, 11, 26, 10, 0, 0, 0, time.UTC)
	codeHash := minecraftRunnerCodeHash("wrong-expired-tampered-code")
	if _, err := db.IssueMinecraftRunnerPairing(ctx, "owner-one", "runner-verify", codeHash, now.Add(time.Minute), now,
		minecraftRunnerAudit("runner-verify-issue", "owner-one", "owner-device", "runner-verify", "minecraft.runner.pairing.issue")); err != nil {
		t.Fatal(err)
	}
	registration, signingPrivateKey, agePair := newMinecraftRunnerIdentity(t, "runner-verify")
	challenge := newMinecraftRunnerChallenge(t, registration, now)
	if err := db.BindMinecraftRunnerPairingChallenge(ctx, codeHash, registration, challenge, now,
		minecraftRunnerAudit("runner-verify-challenge", "", "runner-verify", "runner-verify", "minecraft.runner.pairing.challenge")); err != nil {
		t.Fatal(err)
	}
	proof := newMinecraftRunnerProof(t, challenge, registration, signingPrivateKey, agePair, now.Add(time.Second))
	wrongID := registration
	wrongID.ID = "runner-other"
	wrongID.AgeBinding = registration.AgeBinding
	if _, err := db.RedeemMinecraftRunnerPairing(ctx, codeHash, wrongID, proof, now.Add(time.Second),
		minecraftRunnerAudit("runner-verify-wrong-id", "", "runner-other", "runner-other", "minecraft.runner.pairing.redeem")); !errors.Is(err, ErrMinecraftRunnerUnavailable) {
		t.Fatalf("wrong target redemption error = %v", err)
	}
	tampered := registration
	tampered.AgeBinding.Recipient = "age1invalid"
	if _, err := db.RedeemMinecraftRunnerPairing(ctx, codeHash, tampered, proof, now.Add(time.Second),
		minecraftRunnerAudit("runner-verify-tamper", "", "runner-verify", "runner-verify", "minecraft.runner.pairing.redeem")); !errors.Is(err, ErrMinecraftRunnerUnavailable) {
		t.Fatalf("tampered age binding redemption error = %v", err)
	}
	if _, err := db.RedeemMinecraftRunnerPairing(ctx, minecraftRunnerCodeHash("other-code"), registration, proof, now.Add(time.Second),
		minecraftRunnerAudit("runner-verify-wrong-code", "", "runner-verify", "runner-verify", "minecraft.runner.pairing.redeem")); !errors.Is(err, ErrMinecraftRunnerUnavailable) {
		t.Fatalf("wrong code redemption error = %v", err)
	}
	if _, err := db.RedeemMinecraftRunnerPairing(ctx, codeHash, registration, proof, now.Add(2*time.Minute),
		minecraftRunnerAudit("runner-verify-expired", "", "runner-verify", "runner-verify", "minecraft.runner.pairing.redeem")); !errors.Is(err, ErrMinecraftRunnerUnavailable) {
		t.Fatalf("expired pairing error = %v", err)
	}
	var consumedAt string
	if err := db.db.QueryRowContext(ctx, `SELECT consumed_at FROM minecraft_runner_pairings WHERE runner_id='runner-verify'`).Scan(&consumedAt); err != nil || consumedAt != "" {
		t.Fatalf("rejected redemption consumed pairing: %q, %v", consumedAt, err)
	}
	var runnerCount int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM homeos_minecraft_runners WHERE runner_id='runner-verify'`).Scan(&runnerCount); err != nil || runnerCount != 0 {
		t.Fatalf("rejected redemption registered runner: %d, %v", runnerCount, err)
	}
}

func TestMinecraftRunnerPairingRequiresOwnerAndEnforcesExpiryAndPendingCap(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Date(2026, 11, 26, 10, 0, 0, 0, time.UTC)
	if _, err := db.IssueMinecraftRunnerPairing(ctx, "missing-owner", "runner-missing", minecraftRunnerCodeHash("missing-owner-code"), now.Add(time.Minute), now,
		minecraftRunnerAudit("runner-missing-owner", "missing-owner", "owner-device", "runner-missing", "minecraft.runner.pairing.issue")); !errors.Is(err, ErrMinecraftRunnerUnavailable) {
		t.Fatalf("missing owner issue error = %v", err)
	}
	if _, err := db.IssueMinecraftRunnerPairing(ctx, "owner-one", "runner-expiry", minecraftRunnerCodeHash("expiry-code"), now, now,
		minecraftRunnerAudit("runner-expiry-now", "owner-one", "owner-device", "runner-expiry", "minecraft.runner.pairing.issue")); !errors.Is(err, ErrMinecraftRunnerUnavailable) {
		t.Fatalf("already expired issue error = %v", err)
	}
	if _, err := db.IssueMinecraftRunnerPairing(ctx, "owner-one", "runner-too-long", minecraftRunnerCodeHash("too-long-code"), now.Add(MinecraftRunnerPairingLifetime+time.Nanosecond), now,
		minecraftRunnerAudit("runner-expiry-too-long", "owner-one", "owner-device", "runner-too-long", "minecraft.runner.pairing.issue")); !errors.Is(err, ErrMinecraftRunnerUnavailable) {
		t.Fatalf("overlong expiry issue error = %v", err)
	}
	for index := 0; index < MaxMinecraftRunnerPairingsPerOwner; index++ {
		runnerID := fmt.Sprintf("runner-pending-%02d", index)
		if _, err := db.IssueMinecraftRunnerPairing(ctx, "owner-one", runnerID, minecraftRunnerCodeHash(runnerID), now.Add(MinecraftRunnerPairingLifetime), now,
			minecraftRunnerAudit(fmt.Sprintf("runner-pending-issue-%02d", index), "owner-one", "owner-device", runnerID, "minecraft.runner.pairing.issue")); err != nil {
			t.Fatalf("issue pending runner %d: %v", index, err)
		}
	}
	if _, err := db.IssueMinecraftRunnerPairing(ctx, "owner-one", "runner-pending-overflow", minecraftRunnerCodeHash("runner-pending-overflow"), now.Add(time.Minute), now,
		minecraftRunnerAudit("runner-pending-overflow-issue", "owner-one", "owner-device", "runner-pending-overflow", "minecraft.runner.pairing.issue")); !errors.Is(err, ErrMinecraftRunnerLimit) {
		t.Fatalf("pending pairing cap error = %v", err)
	}
}

func TestMinecraftRunnerPairingReplacementInvalidatesOldCode(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	oldHash := minecraftRunnerCodeHash("runner-replacement-old-code")
	newHash := minecraftRunnerCodeHash("runner-replacement-new-code")
	if _, err := db.IssueMinecraftRunnerPairing(ctx, "owner-one", "runner-replace", oldHash, now.Add(2*time.Minute), now,
		minecraftRunnerAudit("runner-replace-old", "owner-one", "owner-device", "runner-replace", "minecraft.runner.pairing.issue")); err != nil {
		t.Fatal(err)
	}
	registration, signingPrivateKey, agePair := newMinecraftRunnerIdentity(t, "runner-replace")
	oldChallenge := newMinecraftRunnerChallenge(t, registration, now)
	if err := db.BindMinecraftRunnerPairingChallenge(ctx, oldHash, registration, oldChallenge, now,
		minecraftRunnerAudit("runner-replace-old-challenge", "", "runner-replace", "runner-replace", "minecraft.runner.pairing.challenge")); err != nil {
		t.Fatal(err)
	}
	if _, err := db.IssueMinecraftRunnerPairing(ctx, "owner-one", "runner-replace", newHash, now.Add(2*time.Minute), now.Add(time.Second),
		minecraftRunnerAudit("runner-replace-new", "owner-one", "owner-device", "runner-replace", "minecraft.runner.pairing.issue")); err != nil {
		t.Fatal(err)
	}
	challenge := newMinecraftRunnerChallenge(t, registration, now.Add(time.Second))
	if err := db.BindMinecraftRunnerPairingChallenge(ctx, newHash, registration, challenge, now.Add(time.Second),
		minecraftRunnerAudit("runner-replace-challenge", "", "runner-replace", "runner-replace", "minecraft.runner.pairing.challenge")); err != nil {
		t.Fatal(err)
	}
	proof := newMinecraftRunnerProof(t, challenge, registration, signingPrivateKey, agePair, now.Add(2*time.Second))
	if _, err := db.RedeemMinecraftRunnerPairing(ctx, oldHash, registration, proof, now.Add(2*time.Second),
		minecraftRunnerAudit("runner-replace-old-redeem", "", "runner-replace", "runner-replace", "minecraft.runner.pairing.redeem")); !errors.Is(err, ErrMinecraftRunnerUnavailable) {
		t.Fatalf("replaced code redemption error = %v", err)
	}
	if _, err := db.RedeemMinecraftRunnerPairing(ctx, newHash, registration, proof, now.Add(2*time.Second),
		minecraftRunnerAudit("runner-replace-new-redeem", "", "runner-replace", "runner-replace", "minecraft.runner.pairing.redeem")); err != nil {
		t.Fatalf("replacement code redemption: %v", err)
	}
}

func TestMinecraftRunnerInventoryCap(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	tx, err := db.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	statement, err := tx.PrepareContext(ctx, `INSERT INTO homeos_minecraft_runners(
		runner_id,owner_subject,public_key,signing_key_id,recipient_key_id,age_recipient,age_binding_signature,state,paired_at,updated_at)
		VALUES(?,?,?,?,?,?,?,'active',?,?)`)
	if err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	for index := 0; index < MaxMinecraftRunnersPerOwner; index++ {
		publicKey := make([]byte, ed25519.PublicKeySize)
		publicKey[0] = byte(index + 1)
		runnerID := fmt.Sprintf("runner-cap-%02d", index)
		recipient := "age1" + strings.Repeat("a", 34) + fmt.Sprintf("%02x", index)
		if _, err := statement.ExecContext(ctx, runnerID, "owner-one", publicKey, fmt.Sprintf("%064x", index+1),
			fmt.Sprintf("%032x", index+1), recipient, strings.Repeat("A", 86), timestamp(now), timestamp(now)); err != nil {
			statement.Close()
			tx.Rollback()
			t.Fatalf("seed runner %d: %v", index, err)
		}
	}
	if err := statement.Close(); err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, err := db.IssueMinecraftRunnerPairing(ctx, "owner-one", "runner-cap-overflow", minecraftRunnerCodeHash("runner-cap-overflow"),
		now.Add(time.Minute), now, minecraftRunnerAudit("runner-cap-overflow-issue", "owner-one", "owner-device", "runner-cap-overflow", "minecraft.runner.pairing.issue")); !errors.Is(err, ErrMinecraftRunnerLimit) {
		t.Fatalf("runner inventory cap error = %v", err)
	}
}

func TestMinecraftRunnerStateControlsAreOwnerBoundAndRevokeIsTerminal(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	runner := createTestMinecraftRunner(t, db, "owner-one", "runner-state", now)
	if _, err := db.db.ExecContext(ctx, `CREATE TRIGGER fail_minecraft_runner_state_audit BEFORE INSERT ON audit_events
		WHEN NEW.action='minecraft.runner.pause' BEGIN SELECT RAISE(FAIL,'injected runner audit failure'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SetMinecraftRunnerState(ctx, "owner-one", runner.ID, "paused", now.Add(time.Second),
		minecraftRunnerAudit("runner-state-pause-fail", "owner-one", "owner-device", runner.ID, "minecraft.runner.pause")); err == nil {
		t.Fatal("runner pause succeeded without its audit row")
	}
	unchanged, err := db.GetMinecraftRunner(ctx, "owner-one", runner.ID)
	if err != nil || unchanged.State != "active" {
		t.Fatalf("failed state audit left runner changed: %#v %v", unchanged, err)
	}
	if _, err := db.db.ExecContext(ctx, `DROP TRIGGER fail_minecraft_runner_state_audit`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SetMinecraftRunnerState(ctx, "owner-two", runner.ID, "paused", now.Add(time.Second),
		minecraftRunnerAudit("runner-state-foreign", "owner-two", "owner-device", runner.ID, "minecraft.runner.pause")); !errors.Is(err, ErrMinecraftRunnerUnavailable) {
		t.Fatalf("foreign owner state error = %v", err)
	}
	paused, err := db.SetMinecraftRunnerState(ctx, "owner-one", runner.ID, "paused", now.Add(time.Second),
		minecraftRunnerAudit("runner-state-pause", "owner-one", "owner-device", runner.ID, "minecraft.runner.pause"))
	if err != nil || paused.State != "paused" {
		t.Fatalf("pause = %#v, %v", paused, err)
	}
	active, err := db.SetMinecraftRunnerState(ctx, "owner-one", runner.ID, "active", now.Add(2*time.Second),
		minecraftRunnerAudit("runner-state-resume", "owner-one", "owner-device", runner.ID, "minecraft.runner.resume"))
	if err != nil || active.State != "active" {
		t.Fatalf("resume = %#v, %v", active, err)
	}
	revoked, err := db.SetMinecraftRunnerState(ctx, "owner-one", runner.ID, "revoked", now.Add(3*time.Second),
		minecraftRunnerAudit("runner-state-revoke", "owner-one", "owner-device", runner.ID, "minecraft.runner.revoke"))
	if err != nil || revoked.State != "revoked" {
		t.Fatalf("revoke = %#v, %v", revoked, err)
	}
	if _, err := db.SetMinecraftRunnerState(ctx, "owner-one", runner.ID, "active", now.Add(4*time.Second),
		minecraftRunnerAudit("runner-state-resume-revoked", "owner-one", "owner-device", runner.ID, "minecraft.runner.resume")); !errors.Is(err, ErrMinecraftRunnerConflict) {
		t.Fatalf("revoked runner resume error = %v", err)
	}
}

func TestListMinecraftRunnersIsOwnerScopedBoundedAndSafe(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	second := createTestMinecraftRunner(t, db, "owner-one", "runner-zulu", now)
	first := createTestMinecraftRunner(t, db, "owner-one", "runner-alpha", now)
	createTestMinecraftRunner(t, db, "owner-two", "runner-other", now)
	if _, err := db.SetMinecraftRunnerState(ctx, "owner-one", second.ID, "paused", now.Add(2*time.Second),
		minecraftRunnerAudit("runner-list-pause", "owner-one", "owner-device", second.ID, "minecraft.runner.pause")); err != nil {
		t.Fatal(err)
	}
	items, err := db.ListMinecraftRunners(ctx, "owner-one")
	if err != nil || len(items) != 2 || items[0].RunnerID != "runner-alpha" || items[1].RunnerID != "runner-zulu" ||
		items[0].State != "active" || items[1].State != "paused" || items[0].AgeBinding != first.AgeBinding ||
		items[1].SigningKeyID != second.SigningKeyID {
		t.Fatalf("owner-one runner list = %#v, %v", items, err)
	}
	other, err := db.ListMinecraftRunners(ctx, "owner-two")
	if err != nil || len(other) != 1 || other[0].RunnerID != "runner-other" {
		t.Fatalf("owner-two runner list = %#v, %v", other, err)
	}
	serialized, err := json.Marshal(items)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"ownerSubject", "publicKey", "ageIdentity", "age_binding_signature"} {
		if strings.Contains(string(serialized), forbidden) {
			t.Fatalf("runner list JSON exposes %q: %s", forbidden, serialized)
		}
	}
	if _, err := db.ListMinecraftRunners(ctx, "unknown-owner"); !errors.Is(err, ErrMinecraftRunnerUnavailable) {
		t.Fatalf("unknown owner list error = %v", err)
	}
	if _, err := db.ListMinecraftRunners(ctx, "owner-one "); !errors.Is(err, ErrMinecraftRunnerUnavailable) {
		t.Fatalf("invalid owner list error = %v", err)
	}
	if err := db.PutUser(ctx, User{Subject: "owner-one", DisplayName: "owner-one", Disabled: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ListMinecraftRunners(ctx, "owner-one"); !errors.Is(err, ErrMinecraftRunnerUnavailable) {
		t.Fatalf("disabled owner list error = %v", err)
	}
}

func TestListMinecraftRunnersRejectsOverLimitStoredInventory(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	tx, err := db.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	statement, err := tx.PrepareContext(ctx, `INSERT INTO homeos_minecraft_runners(
		runner_id,owner_subject,public_key,signing_key_id,recipient_key_id,age_recipient,age_binding_signature,state,paired_at,updated_at)
		VALUES(?,?,?,?,?,?,?,'active',?,?)`)
	if err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	for index := 0; index < MaxMinecraftRunnersPerOwner+1; index++ {
		runnerID := fmt.Sprintf("runner-list-limit-%02d", index)
		registration, _, _ := newMinecraftRunnerIdentity(t, runnerID)
		if _, err := statement.ExecContext(ctx, registration.ID, "owner-one", []byte(registration.PublicKey),
			registration.AgeBinding.SigningKeyID, registration.AgeBinding.RecipientKeyID, registration.AgeBinding.Recipient,
			registration.AgeBindingSignature, timestamp(now), timestamp(now)); err != nil {
			statement.Close()
			tx.Rollback()
			t.Fatalf("seed runner %d: %v", index, err)
		}
	}
	if err := statement.Close(); err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if items, err := db.ListMinecraftRunners(ctx, "owner-one"); !errors.Is(err, ErrMinecraftRunnerLimit) || items != nil {
		t.Fatalf("over-limit runner list = %#v, %v", items, err)
	}
}

func TestMinecraftRunnerAuthenticationLookupReturnsOnlyActiveScopedMaterial(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	runner := createTestMinecraftRunner(t, db, "owner-one", "runner-auth", now)
	authRecord, err := db.GetMinecraftRunnerForAuthentication(ctx, runner.ID)
	if err != nil || authRecord.RunnerID != runner.ID || authRecord.OwnerSubject != "owner-one" || authRecord.State != "active" ||
		authRecord.SigningKeyID != runner.SigningKeyID || authRecord.AgeBinding != runner.AgeBinding ||
		string(authRecord.PublicKey) != string(runner.PublicKey) {
		t.Fatalf("authentication lookup = %#v, %v", authRecord, err)
	}
	serialized, err := json.Marshal(authRecord)
	if err != nil || string(serialized) != "{}" {
		t.Fatalf("internal authentication record serialization = %s, %v", serialized, err)
	}
	for _, invalidID := range []string{"", "local", "../runner", "runner space"} {
		if _, err := db.GetMinecraftRunnerForAuthentication(ctx, invalidID); !errors.Is(err, ErrMinecraftRunnerUnavailable) {
			t.Errorf("invalid runner ID %q error = %v", invalidID, err)
		}
	}
	if _, err := db.GetMinecraftRunnerForAuthentication(ctx, "missing-runner"); !errors.Is(err, ErrMinecraftRunnerUnavailable) {
		t.Fatalf("missing runner lookup error = %v", err)
	}
	if _, err := db.SetMinecraftRunnerState(ctx, "owner-one", runner.ID, "paused", now.Add(2*time.Second),
		minecraftRunnerAudit("runner-auth-pause", "owner-one", "owner-device", runner.ID, "minecraft.runner.pause")); err != nil {
		t.Fatal(err)
	}
	if _, err := db.GetMinecraftRunnerForAuthentication(ctx, runner.ID); !errors.Is(err, ErrMinecraftRunnerUnavailable) {
		t.Fatalf("paused runner authentication lookup error = %v", err)
	}
	if err := db.PutUser(ctx, User{Subject: "owner-one", DisplayName: "owner-one", Disabled: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.GetMinecraftRunnerForAuthentication(ctx, runner.ID); !errors.Is(err, ErrMinecraftRunnerUnavailable) {
		t.Fatalf("disabled owner authentication lookup error = %v", err)
	}
}

func TestMinecraftRunnerNonceIsAtomicCaseInsensitiveAndBoundToActiveRunner(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	runner := createTestMinecraftRunner(t, db, "owner-one", "runner-nonce", now)
	requestID := "0123456789abcdef0123456789abcdef"
	if err := db.AcceptMinecraftRunnerNonce(ctx, runner.ID, requestID, now, now); err != nil {
		t.Fatalf("first nonce: %v", err)
	}
	if err := db.AcceptMinecraftRunnerNonce(ctx, runner.ID, strings.ToUpper(requestID), now, now); !errors.Is(err, ErrMinecraftRunnerNonceReplay) {
		t.Fatalf("case-variant replay error = %v", err)
	}
	if err := db.AcceptMinecraftRunnerNonce(ctx, runner.ID, "fedcba9876543210fedcba9876543210", now.Add(121*time.Second), now); !errors.Is(err, ErrMinecraftRunnerUnavailable) {
		t.Fatalf("future timestamp outside request window error = %v", err)
	}
	if err := db.AcceptMinecraftRunnerNonce(ctx, runner.ID, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", now.Add(time.Nanosecond), now); !errors.Is(err, ErrMinecraftRunnerUnavailable) {
		t.Fatalf("fractional signed timestamp error = %v", err)
	}
	boundaryID := "11111111111111111111111111111111"
	boundaryTime := now.Add(-minecraftremote.RequestTimeWindow)
	if err := db.AcceptMinecraftRunnerNonce(ctx, runner.ID, boundaryID, boundaryTime, now); err != nil {
		t.Fatalf("inclusive timestamp boundary: %v", err)
	}
	if err := db.AcceptMinecraftRunnerNonce(ctx, runner.ID, boundaryID, boundaryTime, now); !errors.Is(err, ErrMinecraftRunnerNonceReplay) {
		t.Fatalf("inclusive boundary replay error = %v", err)
	}
	if _, err := db.SetMinecraftRunnerState(ctx, "owner-one", runner.ID, "paused", now,
		minecraftRunnerAudit("runner-nonce-pause", "owner-one", "owner-device", runner.ID, "minecraft.runner.pause")); err != nil {
		t.Fatal(err)
	}
	if err := db.AcceptMinecraftRunnerNonce(ctx, runner.ID, "22222222222222222222222222222222", now, now); !errors.Is(err, ErrMinecraftRunnerUnavailable) {
		t.Fatalf("paused runner nonce error = %v", err)
	}
	if _, err := db.SetMinecraftRunnerState(ctx, "owner-one", runner.ID, "active", now.Add(time.Second),
		minecraftRunnerAudit("runner-nonce-resume", "owner-one", "owner-device", runner.ID, "minecraft.runner.resume")); err != nil {
		t.Fatal(err)
	}
	if err := db.PutUser(ctx, User{Subject: "owner-one", DisplayName: "owner-one", Disabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := db.AcceptMinecraftRunnerNonce(ctx, runner.ID, "33333333333333333333333333333333", now, now); !errors.Is(err, ErrMinecraftRunnerUnavailable) {
		t.Fatalf("disabled owner nonce error = %v", err)
	}
}

func TestMinecraftRunnerNonceRejectsConcurrentReplay(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	runner := createTestMinecraftRunner(t, db, "owner-one", "runner-nonce-race", now)
	const callers = 8
	var wait sync.WaitGroup
	var mu sync.Mutex
	successes, replays, unexpected := 0, 0, []error{}
	for range callers {
		wait.Add(1)
		go func() {
			defer wait.Done()
			err := db.AcceptMinecraftRunnerNonce(ctx, runner.ID, "abcdefabcdefabcdefabcdefabcdefab", now, now)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				successes++
			case errors.Is(err, ErrMinecraftRunnerNonceReplay):
				replays++
			default:
				unexpected = append(unexpected, err)
			}
		}()
	}
	wait.Wait()
	if successes != 1 || replays != callers-1 || len(unexpected) != 0 {
		t.Fatalf("concurrent nonce outcomes: successes=%d replays=%d unexpected=%v", successes, replays, unexpected)
	}
}

func TestMinecraftRunnerNonceCap(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	runner := createTestMinecraftRunner(t, db, "owner-one", "runner-nonce-cap", now)
	tx, err := db.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	statement, err := tx.PrepareContext(ctx, `INSERT INTO minecraft_runner_nonces(runner_id,request_id,expires_at) VALUES(?,?,?)`)
	if err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	for index := 0; index < MaxMinecraftRunnerNoncesPerTarget; index++ {
		if _, err := statement.ExecContext(ctx, runner.ID, fmt.Sprintf("%032x", index), timestamp(now.Add(time.Minute))); err != nil {
			statement.Close()
			tx.Rollback()
			t.Fatalf("seed nonce %d: %v", index, err)
		}
	}
	if err := statement.Close(); err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := db.AcceptMinecraftRunnerNonce(ctx, runner.ID, "ffffffffffffffffffffffffffffffff", now, now); !errors.Is(err, ErrMinecraftRunnerNonceLimit) {
		t.Fatalf("nonce cap error = %v", err)
	}
}

func TestMinecraftRunnerPairingAndRedeemRollbackOnAuditFailure(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	if _, err := db.db.ExecContext(ctx, `CREATE TRIGGER fail_minecraft_runner_pairing_audit BEFORE INSERT ON audit_events
		WHEN NEW.action='minecraft.runner.pairing.issue' BEGIN SELECT RAISE(FAIL,'injected runner audit failure'); END`); err != nil {
		t.Fatal(err)
	}
	codeHash := minecraftRunnerCodeHash("runner-audit-issue-code")
	if _, err := db.IssueMinecraftRunnerPairing(ctx, "owner-one", "runner-audit", codeHash, now.Add(time.Minute), now,
		minecraftRunnerAudit("runner-audit-issue", "owner-one", "owner-device", "runner-audit", "minecraft.runner.pairing.issue")); err == nil {
		t.Fatal("pairing was issued without its audit event")
	}
	var pairingCount int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM minecraft_runner_pairings WHERE runner_id='runner-audit'`).Scan(&pairingCount); err != nil || pairingCount != 0 {
		t.Fatalf("pairing survived failed issue audit: count=%d err=%v", pairingCount, err)
	}
	if _, err := db.db.ExecContext(ctx, `DROP TRIGGER fail_minecraft_runner_pairing_audit`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.IssueMinecraftRunnerPairing(ctx, "owner-one", "runner-audit", codeHash, now.Add(time.Minute), now,
		minecraftRunnerAudit("runner-audit-issue-ok", "owner-one", "owner-device", "runner-audit", "minecraft.runner.pairing.issue")); err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.ExecContext(ctx, `CREATE TRIGGER fail_minecraft_runner_redeem_audit BEFORE INSERT ON audit_events
		WHEN NEW.action='minecraft.runner.pairing.redeem' BEGIN SELECT RAISE(FAIL,'injected runner audit failure'); END`); err != nil {
		t.Fatal(err)
	}
	registration, signingPrivateKey, agePair := newMinecraftRunnerIdentity(t, "runner-audit")
	challenge := newMinecraftRunnerChallenge(t, registration, now)
	if _, err := db.db.ExecContext(ctx, `CREATE TRIGGER fail_minecraft_runner_challenge_audit BEFORE INSERT ON audit_events
		WHEN NEW.action='minecraft.runner.pairing.challenge' BEGIN SELECT RAISE(FAIL,'injected challenge audit failure'); END`); err != nil {
		t.Fatal(err)
	}
	if err := db.BindMinecraftRunnerPairingChallenge(ctx, codeHash, registration, challenge, now,
		minecraftRunnerAudit("runner-audit-challenge-fail", "", "runner-audit", "runner-audit", "minecraft.runner.pairing.challenge")); err == nil {
		t.Fatal("challenge was bound without its audit event")
	}
	var challengeID string
	if err := db.db.QueryRowContext(ctx, `SELECT challenge_id FROM minecraft_runner_pairings WHERE runner_id='runner-audit'`).Scan(&challengeID); err != nil || challengeID != "" {
		t.Fatalf("challenge survived failed audit: %q %v", challengeID, err)
	}
	if _, err := db.db.ExecContext(ctx, `DROP TRIGGER fail_minecraft_runner_challenge_audit`); err != nil {
		t.Fatal(err)
	}
	if err := db.BindMinecraftRunnerPairingChallenge(ctx, codeHash, registration, challenge, now,
		minecraftRunnerAudit("runner-audit-challenge-ok", "", "runner-audit", "runner-audit", "minecraft.runner.pairing.challenge")); err != nil {
		t.Fatal(err)
	}
	proof := newMinecraftRunnerProof(t, challenge, registration, signingPrivateKey, agePair, now.Add(time.Second))
	if _, err := db.RedeemMinecraftRunnerPairing(ctx, codeHash, registration, proof, now.Add(time.Second),
		minecraftRunnerAudit("runner-audit-redeem-fail", "", "runner-audit", "runner-audit", "minecraft.runner.pairing.redeem")); err == nil {
		t.Fatal("runner was redeemed without its audit event")
	}
	var consumedAt, challengeConsumedAt string
	if err := db.db.QueryRowContext(ctx, `SELECT consumed_at,challenge_consumed_at FROM minecraft_runner_pairings WHERE runner_id='runner-audit'`).Scan(&consumedAt, &challengeConsumedAt); err != nil || consumedAt != "" || challengeConsumedAt != "" {
		t.Fatalf("failed redemption audit consumed pairing/challenge: %q/%q %v", consumedAt, challengeConsumedAt, err)
	}
	var runnerCount int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM homeos_minecraft_runners WHERE runner_id='runner-audit'`).Scan(&runnerCount); err != nil || runnerCount != 0 {
		t.Fatalf("runner survived failed redemption audit: count=%d err=%v", runnerCount, err)
	}
}

func createTestMinecraftRunner(t *testing.T, db *Store, ownerSubject, runnerID string, now time.Time) MinecraftRunner {
	t.Helper()
	ctx := context.Background()
	code := "pairing-code-for-" + runnerID
	codeHash := minecraftRunnerCodeHash(code)
	if _, err := db.IssueMinecraftRunnerPairing(ctx, ownerSubject, runnerID, codeHash, now.Add(MinecraftRunnerPairingLifetime), now,
		minecraftRunnerAudit("issue-"+runnerID, ownerSubject, "owner-device", runnerID, "minecraft.runner.pairing.issue")); err != nil {
		t.Fatal(err)
	}
	registration, signingPrivateKey, agePair := newMinecraftRunnerIdentity(t, runnerID)
	challenge := newMinecraftRunnerChallenge(t, registration, now)
	if err := db.BindMinecraftRunnerPairingChallenge(ctx, codeHash, registration, challenge, now,
		minecraftRunnerAudit("challenge-"+runnerID, "", runnerID, runnerID, "minecraft.runner.pairing.challenge")); err != nil {
		t.Fatal(err)
	}
	proof := newMinecraftRunnerProof(t, challenge, registration, signingPrivateKey, agePair, now.Add(time.Second))
	runner, err := db.RedeemMinecraftRunnerPairing(ctx, codeHash, registration, proof, now.Add(time.Second),
		minecraftRunnerAudit("redeem-"+runnerID, "", runnerID, runnerID, "minecraft.runner.pairing.redeem"))
	if err != nil {
		t.Fatal(err)
	}
	return runner
}

func newMinecraftRunnerIdentity(t *testing.T, runnerID string) (MinecraftRunnerRegistration, ed25519.PrivateKey, minecraftremote.AgeKeyPair) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	agePair, err := minecraftremote.GenerateAgeKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	keyDigest := sha256.Sum256([]byte(runnerID))
	recipientKeyID := hex.EncodeToString(keyDigest[:16])
	binding, err := minecraftremote.NewAgeRecipientBinding(runnerID, recipientKeyID, agePair.Recipient(), publicKey)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := minecraftremote.SignAgeRecipientBinding(binding, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	return MinecraftRunnerRegistration{ID: runnerID, PublicKey: publicKey, AgeBinding: binding, AgeBindingSignature: signature}, privateKey, agePair
}

func newMinecraftRunnerChallenge(t *testing.T, registration MinecraftRunnerRegistration, now time.Time) minecraftremote.AgeRecipientChallenge {
	t.Helper()
	challenge, err := minecraftremote.NewAgeRecipientChallenge(registration.AgeBinding, now, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	return challenge
}

func newMinecraftRunnerProof(t *testing.T, challenge minecraftremote.AgeRecipientChallenge, registration MinecraftRunnerRegistration,
	signingPrivateKey ed25519.PrivateKey, agePair minecraftremote.AgeKeyPair, now time.Time) minecraftremote.AgeRecipientProof {
	t.Helper()
	proof, err := minecraftremote.RespondToAgeRecipientChallenge(challenge, registration.AgeBinding, agePair.SecretIdentity(), signingPrivateKey, now)
	if err != nil {
		t.Fatal(err)
	}
	return proof
}

func minecraftRunnerCodeHash(code string) string {
	digest := sha256.Sum256([]byte(code))
	return hex.EncodeToString(digest[:])
}

func minecraftRunnerAudit(requestID, actorSubject, deviceID, runnerID, action string) AuditEvent {
	return AuditEvent{RequestID: requestID, ActorSubject: actorSubject, DeviceID: deviceID,
		Action: action, Target: runnerID, Result: "success"}
}
