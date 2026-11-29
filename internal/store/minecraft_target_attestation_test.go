package store

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMinecraftTargetAttestationPinReplayRotationAndOwnerBinding(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	enrollPlacementOwnerDevice(t, db, "owner-one", "owner-device")
	createTestMinecraftRunner(t, db, "owner-one", "runner-east", now)
	firstPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	first := targetAttestationTestRequest("owner-one", "owner-device", "runner-east", firstPublic, "attestation-pin-idempotency-0001", "pin-body-1", now)
	first.Audit = targetAttestationTestAudit(first, "minecraft.target_attestation_key.pin")
	pinned, replayed, err := db.PinMinecraftTargetAttestationKey(ctx, first)
	if err != nil || replayed || pinned.KeyID != MinecraftTargetAttestationKeyID(firstPublic) || pinned.Fingerprint != MinecraftTargetAttestationFingerprint(firstPublic) {
		t.Fatalf("pin = %#v replayed=%v err=%v", pinned, replayed, err)
	}
	retried, replayed, err := db.PinMinecraftTargetAttestationKey(ctx, first)
	if err != nil || !replayed || retried.KeyID != pinned.KeyID || !retried.CreatedAt.Equal(pinned.CreatedAt) {
		t.Fatalf("pin replay = %#v replayed=%v err=%v", retried, replayed, err)
	}
	sameKey := targetAttestationTestRequest("owner-one", "owner-device", "runner-east", firstPublic, "attestation-pin-idempotency-0002", "pin-body-2", now.Add(time.Second))
	sameKey.Audit = targetAttestationTestAudit(sameKey, "minecraft.target_attestation_key.pin")
	sameKeyResult, sameKeyReplay, err := db.PinMinecraftTargetAttestationKey(ctx, sameKey)
	if err != nil || sameKeyReplay || sameKeyResult.KeyID != pinned.KeyID || !sameKeyResult.CreatedAt.Equal(pinned.CreatedAt) {
		t.Fatalf("same-key pin = %#v replayed=%v err=%v", sameKeyResult, sameKeyReplay, err)
	}
	conflict := first
	conflict.RequestDigest = targetAttestationTestDigest("different body")
	if _, _, err := db.PinMinecraftTargetAttestationKey(ctx, conflict); !errors.Is(err, ErrMinecraftTargetAttestationConflict) {
		t.Fatalf("changed body under same idempotency key err=%v", err)
	}
	if _, err := db.GetMinecraftTargetAttestationKey(ctx, "owner-two", "runner-east"); !errors.Is(err, ErrMinecraftTargetAttestationUnavailable) {
		t.Fatalf("foreign owner key lookup err=%v", err)
	}

	secondPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rotation := targetAttestationTestRequest("owner-one", "owner-device", "runner-east", secondPublic, "attestation-rotate-idempotency-001", "rotate-body", now.Add(2*time.Second))
	rotation.ExpectedKeyID = strings.Repeat("0", 64)
	rotation.ExpectedFingerprint = "SHA256:" + rotation.ExpectedKeyID
	rotation.Confirmation = "ROTATE runner-east " + rotation.ExpectedFingerprint + " TO " + rotation.Fingerprint
	rotation.Audit = targetAttestationTestAudit(rotation, "minecraft.target_attestation_key.rotate")
	if _, _, err := db.RotateMinecraftTargetAttestationKey(ctx, rotation); !errors.Is(err, ErrMinecraftTargetAttestationConflict) {
		t.Fatalf("rotation with stale expected key err=%v", err)
	}
	if _, err := db.GetMinecraftTargetAttestationKey(ctx, "owner-one", "runner-east"); err != nil {
		t.Fatalf("initial key missing after failed rotation: %v", err)
	}
}

func TestMinecraftTargetAttestationRotationBlockedByPlacementThenAllowed(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Date(2026, 11, 28, 13, 0, 0, 0, time.UTC)
	enrollPlacementOwnerDevice(t, db, "owner-one", "owner-device")
	createTestMinecraftRunner(t, db, "owner-one", "runner-east", now)
	oldPublic, _, _ := ed25519.GenerateKey(rand.Reader)
	newPublic, _, _ := ed25519.GenerateKey(rand.Reader)
	pin := targetAttestationTestRequest("owner-one", "owner-device", "runner-east", oldPublic, "attestation-pin-active-00000001", "pin-active", now)
	pin.Audit = targetAttestationTestAudit(pin, "minecraft.target_attestation_key.pin")
	current, _, err := db.PinMinecraftTargetAttestationKey(ctx, pin)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.ExecContext(ctx, `INSERT INTO homeos_minecraft_placements(owner_subject,profile_id,placement_json,revision,epoch,phase,active_location,target_id,placement_job_id,placement_job_kind,updated_at)
		VALUES('owner-one','survival-world','{"profileId":"survival-world","targetId":"runner-east"}',1,1,'staging-target','local','runner-east','11111111111111111111111111111111','offload',?)`, timestamp(now)); err != nil {
		t.Fatal(err)
	}
	rotation := targetAttestationTestRequest("owner-one", "owner-device", "runner-east", newPublic, "attestation-rotate-active-0001", "rotate-active", now.Add(time.Second))
	rotation.ExpectedKeyID, rotation.ExpectedFingerprint = current.KeyID, current.Fingerprint
	rotation.Confirmation = "ROTATE runner-east " + current.Fingerprint + " TO " + rotation.Fingerprint
	rotation.Audit = targetAttestationTestAudit(rotation, "minecraft.target_attestation_key.rotate")
	if _, _, err := db.RotateMinecraftTargetAttestationKey(ctx, rotation); !errors.Is(err, ErrMinecraftTargetAttestationActive) {
		t.Fatalf("rotation during placement err=%v", err)
	}
	if _, err := db.db.ExecContext(ctx, `DELETE FROM homeos_minecraft_placements WHERE owner_subject='owner-one' AND profile_id='survival-world'`); err != nil {
		t.Fatal(err)
	}
	rotation.RequestKey = "attestation-rotate-idempotency-0001"
	rotation.RequestDigest = targetAttestationTestDigest("rotate after workflow")
	rotation.Audit = targetAttestationTestAudit(rotation, "minecraft.target_attestation_key.rotate")
	rotated, replayed, err := db.RotateMinecraftTargetAttestationKey(ctx, rotation)
	if err != nil || replayed || rotated.KeyID != MinecraftTargetAttestationKeyID(newPublic) {
		t.Fatalf("rotation after workflow = %#v replayed=%v err=%v", rotated, replayed, err)
	}
	retried, replayed, err := db.RotateMinecraftTargetAttestationKey(ctx, rotation)
	if err != nil || !replayed || retried.KeyID != rotated.KeyID {
		t.Fatalf("rotation replay = %#v replayed=%v err=%v", retried, replayed, err)
	}
}

func TestMinecraftTargetAttestationSchema51PreservesV49Rows(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "homeos.db")
	db := openWorkerTestStoreAt(t, path)
	now := time.Date(2026, 11, 28, 14, 0, 0, 0, time.UTC)
	createTestMinecraftRunner(t, db, "owner-one", "runner-east", now)
	if _, err := db.db.ExecContext(ctx, `DROP TABLE minecraft_target_attestation_key_requests;
		DROP TABLE minecraft_target_attestation_keys;
		DELETE FROM schema_migrations WHERE version>=51;
		INSERT INTO schema_migrations(version,applied_at) VALUES(49,'2026-11-27T00:00:00.000000000Z')`); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	migrated, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("migrate from v49: %v", err)
	}
	defer migrated.Close()
	if _, err := migrated.GetMinecraftRunner(ctx, "owner-one", "runner-east"); err != nil {
		t.Fatalf("v49 runner record was not preserved: %v", err)
	}
	var version int
	if err := migrated.db.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil || version != 51 {
		t.Fatalf("schema version=%d err=%v", version, err)
	}
}

func targetAttestationTestRequest(owner, device, runner string, public ed25519.PublicKey, requestKey, digestLabel string, now time.Time) MinecraftTargetAttestationKeyRequest {
	fingerprint := MinecraftTargetAttestationFingerprint(public)
	return MinecraftTargetAttestationKeyRequest{OwnerSubject: owner, DeviceID: device, RunnerID: runner,
		PublicKey: public, Fingerprint: fingerprint, Confirmation: "PIN " + runner + " " + fingerprint,
		RequestKey: requestKey, RequestDigest: targetAttestationTestDigest(digestLabel), Now: now}
}

func targetAttestationTestDigest(label string) string {
	digest := sha256.Sum256([]byte(label))
	return hex.EncodeToString(digest[:])
}

func targetAttestationTestAudit(request MinecraftTargetAttestationKeyRequest, action string) AuditEvent {
	return AuditEvent{RequestID: "attestation-request-" + request.RequestKey, ActorSubject: request.OwnerSubject,
		DeviceID: request.DeviceID, Action: action, Target: request.RunnerID, Result: "success"}
}
