package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"homeos/internal/manifest"
)

func TestOwnerRecoveryGrantIsOIDCBoundOneUseAndAtomic(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.PutUser(ctx, User{Subject: "oidc-owner", DisplayName: "Owner"}); err != nil {
		t.Fatal(err)
	}
	if err := db.AddRoleGrant(ctx, RoleGrant{UserSubject: "oidc-owner", Role: "owner"}); err != nil {
		t.Fatal(err)
	}
	if err := db.EnrollDevice(ctx, Device{ID: "lost-device", UserSubject: "oidc-owner", PublicKey: base64.RawURLEncoding.EncodeToString(make([]byte, 32)), Label: "Lost"}); err != nil {
		t.Fatal(err)
	}
	code := "recovery test code"
	digest := sha256.Sum256([]byte(code))
	hash := hex.EncodeToString(digest[:])
	if err := db.CreateOwnerRecoveryGrant(ctx, hash, "oidc-owner", []string{"lost-device"}, time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	newKey := make([]byte, 32)
	newKey[0] = 1
	replacement := Device{ID: "replacement", UserSubject: "oidc-owner", PublicKey: base64.RawURLEncoding.EncodeToString(newKey), Label: "New device"}
	wrongIdentityDevice := replacement
	wrongIdentityDevice.UserSubject = "someone-else"
	if ok, err := db.RedeemOwnerRecoveryGrant(ctx, hash, "wrong-subject", User{Subject: "someone-else", DisplayName: "Other"}, wrongIdentityDevice); err != nil || ok {
		t.Fatalf("wrong subject redemption = %v, %v", ok, err)
	}
	if device, err := db.GetDevice(ctx, "lost-device"); err != nil || device.RevokedAt != nil {
		t.Fatalf("wrong subject changed old device: %#v, %v", device, err)
	}
	for _, collision := range []Device{
		{ID: "lost-device", UserSubject: "oidc-owner", PublicKey: base64.RawURLEncoding.EncodeToString(bytesOf(3, 32)), Label: "Duplicate ID"},
		{ID: "another-replacement", UserSubject: "oidc-owner", PublicKey: base64.RawURLEncoding.EncodeToString(bytesOf(0, 32)), Label: "Duplicate key"},
	} {
		if ok, err := db.RedeemOwnerRecoveryGrant(ctx, hash, "collision", User{Subject: "oidc-owner", DisplayName: "Owner"}, collision); err != nil || ok {
			t.Fatalf("device collision redemption = %v, %v", ok, err)
		}
		if device, err := db.GetDevice(ctx, "lost-device"); err != nil || device.RevokedAt != nil {
			t.Fatalf("rejected collision changed old device: %#v, %v", device, err)
		}
	}
	if ok, err := db.RedeemOwnerRecoveryGrant(ctx, hash, "request-1", User{Subject: "oidc-owner", DisplayName: "Owner"}, replacement); err != nil || !ok {
		t.Fatalf("valid redemption = %v, %v", ok, err)
	}
	old, err := db.GetDevice(ctx, "lost-device")
	if err != nil || old.RevokedAt == nil {
		t.Fatalf("selected device not revoked: %#v, %v", old, err)
	}
	if got, err := db.GetDevice(ctx, "replacement"); err != nil || got.UserSubject != "oidc-owner" {
		t.Fatalf("replacement device = %#v, %v", got, err)
	}
	if ok, err := db.RedeemOwnerRecoveryGrant(ctx, hash, "request-2", User{Subject: "oidc-owner", DisplayName: "Owner"}, Device{ID: "replacement-2", UserSubject: "oidc-owner", PublicKey: base64.RawURLEncoding.EncodeToString([]byte("01234567890123456789012345678901")), Label: "Retry"}); err != nil || ok {
		t.Fatalf("replay redemption = %v, %v", ok, err)
	}
	events, err := db.ListAudit(ctx, 10)
	if err != nil || len(events) != 2 || events[0].Action != "owner_device.recovery" || events[1].Action != "owner_device.recovery.issue" {
		t.Fatalf("recovery audit = %#v, %v", events, err)
	}
}

func TestAppSecretPresenceStoresOnlyDeclaredNameMetadata(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.SetAppSecretPresence(ctx, "demo", "token", true); err != nil {
		t.Fatal(err)
	}
	items, err := db.ListAppSecretPresence(ctx, "demo", []string{"token", "other"})
	if err != nil || len(items) != 2 || !items[0].Set || items[1].Set {
		t.Fatalf("presence listing = %#v, %v", items, err)
	}
	var provider, externalKey string
	if err := db.db.QueryRowContext(ctx, `SELECT provider,external_key FROM secret_references WHERE app_id='demo'`).Scan(&provider, &externalKey); err != nil {
		t.Fatal(err)
	}
	if provider != "local-file" || externalKey != "token" {
		t.Fatalf("stored metadata = %q/%q", provider, externalKey)
	}
	rows, err := db.db.QueryContext(ctx, `PRAGMA table_info(secret_references)`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var cid, notNull, pk int
		var name, kind string
		var defaultValue any
		if err := rows.Scan(&cid, &name, &kind, &notNull, &defaultValue, &pk); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(strings.ToLower(name), "value") || strings.Contains(strings.ToLower(name), "payload") {
			t.Fatalf("secret value column exists: %s", name)
		}
	}
	if err := db.SetAppSecretPresence(ctx, "demo", "token", false); err != nil {
		t.Fatal(err)
	}
	items, err = db.ListAppSecretPresence(ctx, "demo", []string{"token"})
	if err != nil || len(items) != 1 || items[0].Set {
		t.Fatalf("presence after delete = %#v, %v", items, err)
	}
}

func TestAppBackupJobCompletionIsAtomicIdempotentAndListBounded(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	app, err := db.Install(ctx, testManifest(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetAppState(ctx, app.ID, "stopped", "test setup"); err != nil {
		t.Fatal(err)
	}
	job := Job{ID: strings.Repeat("a", 32), AppID: app.ID, RequestKey: "backup-request-1", Operation: "backup", State: "queued", RequestedBy: "owner"}
	requestAudit := AuditEvent{RequestID: "request-audit-1", ActorSubject: "owner", DeviceID: "device-1", Action: "app.backup.request", Target: app.ID, Result: "success"}
	created, inserted, err := db.CreateAppBackupJob(ctx, job, requestAudit)
	if err != nil || !inserted || created.ID != job.ID {
		t.Fatalf("create backup job = %#v, %v, %v", created, inserted, err)
	}
	if _, inserted, err := db.CreateAppBackupJob(ctx, job, requestAudit); err != nil || inserted {
		t.Fatalf("idempotent create = inserted %v, err %v", inserted, err)
	}
	if events, err := db.ListAudit(ctx, 10); err != nil || len(events) != 1 {
		t.Fatalf("request audit count = %d, %v", len(events), err)
	}
	if err := db.TransitionJob(ctx, job.ID, "queued", "running", ""); err != nil {
		t.Fatal(err)
	}
	backup := AppBackup{ID: strings.Repeat("b", 32), JobID: job.ID, AppID: app.ID, AppDigest: app.Digest, SigningKeyID: strings.Repeat("d", 64)}
	completionAudit := AuditEvent{RequestID: "request-audit-2", ActorSubject: "owner", DeviceID: "device-1", Action: "app.backup.create", Target: backup.ID, Result: "success"}
	result := json.RawMessage(`{"backupId":"` + backup.ID + `","signingKeyId":"` + backup.SigningKeyID + `"}`)
	if err := db.CompleteAppBackupJob(ctx, job.ID, backup, result, completionAudit); err != nil {
		t.Fatal(err)
	}
	stored, err := db.GetJob(ctx, job.ID)
	if err != nil || stored.State != "succeeded" || string(stored.Result) != string(result) {
		t.Fatalf("completed job = %#v, %v", stored, err)
	}
	if err := db.CompleteAppBackupJob(ctx, job.ID, backup, result, completionAudit); err == nil {
		t.Fatal("duplicate completion was accepted")
	}
	backups, err := db.ListAppBackups(ctx, app.ID, 10)
	if err != nil || len(backups) != 1 || backups[0].ID != backup.ID {
		t.Fatalf("backup inventory = %#v, %v", backups, err)
	}
	if events, err := db.ListAudit(ctx, 10); err != nil || len(events) != 2 {
		t.Fatalf("audit count after completion = %d, %v", len(events), err)
	}
}

func TestAppBackupRequestAndCompletionRollbackOnInvalidAudit(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	app, err := db.Install(ctx, testManifest(t))
	if err != nil {
		t.Fatal(err)
	}
	job := Job{ID: strings.Repeat("e", 32), AppID: app.ID, RequestKey: "backup-request-invalid", Operation: "backup", State: "queued", RequestedBy: "owner"}
	badRequest := AuditEvent{RequestID: "request-audit-invalid", ActorSubject: "owner", Action: "app.backup.request", Target: app.ID, Result: "mystery"}
	if _, inserted, err := db.CreateAppBackupJob(ctx, job, badRequest); err == nil || inserted {
		t.Fatalf("invalid request audit accepted: inserted %v, err %v", inserted, err)
	}
	if _, err := db.GetJob(ctx, job.ID); err == nil {
		t.Fatal("job survived failed atomic request audit")
	}
	goodRequest := AuditEvent{RequestID: "request-audit-good", ActorSubject: "owner", Action: "app.backup.request", Target: app.ID, Result: "success"}
	if _, _, err := db.CreateAppBackupJob(ctx, job, goodRequest); err != nil {
		t.Fatal(err)
	}
	if err := db.TransitionJob(ctx, job.ID, "queued", "running", ""); err != nil {
		t.Fatal(err)
	}
	backup := AppBackup{ID: strings.Repeat("f", 32), JobID: job.ID, AppID: app.ID, AppDigest: app.Digest, SigningKeyID: strings.Repeat("2", 64)}
	badCompletion := AuditEvent{RequestID: "completion-audit-invalid", ActorSubject: "owner", Action: "app.backup.create", Target: backup.ID, Result: "bogus"}
	if err := db.CompleteAppBackupJob(ctx, job.ID, backup, json.RawMessage(`{"backupId":"x"}`), badCompletion); err == nil {
		t.Fatal("invalid completion audit accepted")
	}
	stored, err := db.GetJob(ctx, job.ID)
	if err != nil || stored.State != "running" {
		t.Fatalf("job changed after failed completion: %#v, %v", stored, err)
	}
	if backups, err := db.ListAppBackups(ctx, app.ID, 10); err != nil || len(backups) != 0 {
		t.Fatalf("backup row survived failed atomic completion: %#v, %v", backups, err)
	}
}

func TestAppUpdateTransactionClaimsAndAtomicCommit(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	oldManifest := testManifest(t)
	if _, err := db.Install(ctx, oldManifest); err != nil {
		t.Fatal(err)
	}
	if err := db.SetAppState(ctx, oldManifest.AppID, "stopped", "test setup"); err != nil {
		t.Fatal(err)
	}
	oldJSON, _ := json.Marshal(oldManifest)
	newManifest := oldManifest
	newManifest.Version = "1.3.0"
	newManifest.Services = append([]manifest.Service(nil), oldManifest.Services...)
	newManifest.Services[0].Image = "ghcr.io/example/demo@sha256:" + strings.Repeat("b", 64)
	newJSON, _ := json.Marshal(newManifest)
	oldDigest, _ := oldManifest.Digest()
	newDigest, _ := newManifest.Digest()
	transaction := AppUpdateTransaction{
		ID: "update-1", AppID: oldManifest.AppID, OldVersion: oldManifest.Version, OldDigest: oldDigest, OldManifest: oldJSON,
		NewVersion: newManifest.Version, NewDigest: newDigest, NewManifest: newJSON,
		SourceID: "homeos-default", IndexGeneration: 7, IndexDigest: "sha256:" + strings.Repeat("c", 64),
		PackageDigest: "sha256:" + strings.Repeat("d", 64), BackupPath: "/secure-backups/update-1", BackupDigest: "sha256:" + strings.Repeat("e", 64), Phase: "prepared",
	}
	acceptAppUpdateCatalog(t, ctx, db, transaction)
	if err := db.CreateAppUpdateTransaction(ctx, transaction); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateAppUpdateTransaction(ctx, transaction); err == nil {
		t.Fatal("duplicate active update claim was accepted")
	}
	active, err := db.GetActiveAppUpdate(ctx, transaction.AppID)
	if err != nil || active.ID != transaction.ID {
		t.Fatalf("active update = %#v, %v", active, err)
	}
	if _, _, err := db.CreateJob(ctx, Job{ID: "blocked-job", AppID: transaction.AppID, RequestKey: "blocked-request", Operation: "start", State: "queued", RequestedBy: "owner"}); err == nil {
		t.Fatal("lifecycle job was accepted while the update claim was active")
	}
	planInput := CreateInstallPlanInput{ID: "blocked-plan", RequestKey: "blocked-plan-request", RequestedBy: "owner",
		SourceID: transaction.SourceID, IndexDigest: transaction.IndexDigest, IndexGeneration: transaction.IndexGeneration,
		Budget: manifest.Resources{MaxMemoryMiB: 2048, MaxDiskMiB: 4096, CPUCores: 8},
		Steps:  []InstallPlanStepInput{{PackageDigest: "sha256:" + strings.Repeat("a", 64), Manifest: newManifest}}}
	if _, _, err := db.CreateInstallPlan(ctx, planInput); err == nil || !strings.Contains(err.Error(), "reserved by update transaction") {
		t.Fatalf("install plan ignored active update claim: %v", err)
	}
	for _, phase := range []string{"snapshotted", "applying", "verifying", "committing"} {
		if err := db.SetAppUpdatePhase(ctx, transaction.ID, phase, ""); err != nil {
			t.Fatalf("set phase %s: %v", phase, err)
		}
	}
	audit := AuditEvent{RequestID: "update-request", ActorSubject: "local-root", Action: "app.update", Target: "demo:1.2.3->1.3.0", Result: "success"}
	if err := db.CommitAppUpdate(ctx, transaction.ID, newManifest, audit); err != nil {
		t.Fatal(err)
	}
	updated, err := db.GetApp(ctx, transaction.AppID)
	if err != nil || updated.Digest != newDigest || updated.Version != "1.3.0" || updated.State != "stopped" {
		t.Fatalf("committed app = %#v, %v", updated, err)
	}
	if _, err := db.GetActiveAppUpdate(ctx, transaction.AppID); err == nil {
		t.Fatal("committed transaction still holds an active update claim")
	}
	if _, created, err := db.CreateJob(ctx, Job{ID: "released-update-job", AppID: transaction.AppID, RequestKey: "released-update-request",
		Operation: "start", State: "queued", RequestedBy: "owner"}); err != nil || !created {
		t.Fatalf("lifecycle admission remained blocked after update commit: created=%v err=%v", created, err)
	}
	planInput.ID, planInput.RequestKey = "released-update-plan", "released-update-plan-request"
	if _, _, err := db.CreateInstallPlan(ctx, planInput); err == nil || !strings.Contains(err.Error(), "already installed or staged") {
		t.Fatalf("catalog install did not proceed past the released update claim to duplicate-app policy: %v", err)
	}
	events, err := db.ListAudit(ctx, 10)
	if err != nil || len(events) != 1 || events[0].Action != "app.update" {
		t.Fatalf("update audit = %#v, %v", events, err)
	}
}

func TestAppUpdateCannotInvalidateInstalledSharedVolumeConsumer(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	oldManifest := testManifest(t)
	oldManifest.Services[0].Storage = []manifest.StorageMount{{Name: "library", ContainerPath: "/data"}}
	oldManifest.VolumeExports = []manifest.VolumeExport{{Name: "movies", Volume: "library", Subpath: "Movies"}}
	installed, err := db.Install(ctx, oldManifest)
	if err != nil {
		t.Fatal(err)
	}
	consumer := testManifest(t)
	consumer.AppID = "media-server"
	consumer.Dependencies = []string{oldManifest.AppID}
	consumer.Services[0].SharedStorage = []manifest.SharedStorageMount{{Name: "movies", ContainerPath: "/data/movies", SourceApp: oldManifest.AppID,
		SourceExport: "movies", SourceVolume: "library", SourceSubpath: "Movies"}}
	if _, err := db.Install(ctx, consumer); err != nil {
		t.Fatal(err)
	}
	if err := db.SetAppState(ctx, oldManifest.AppID, "stopped", "test setup"); err != nil {
		t.Fatal(err)
	}

	newManifest := oldManifest
	newManifest.Version = "1.3.0"
	newManifest.VolumeExports = nil
	oldJSON, _ := json.Marshal(oldManifest)
	newJSON, _ := json.Marshal(newManifest)
	oldDigest, _ := oldManifest.Digest()
	newDigest, _ := newManifest.Digest()
	transaction := AppUpdateTransaction{ID: "shared-volume-update", AppID: oldManifest.AppID,
		OldVersion: oldManifest.Version, OldDigest: oldDigest, OldManifest: oldJSON,
		NewVersion: newManifest.Version, NewDigest: newDigest, NewManifest: newJSON,
		SourceID: "homeos-default", IndexGeneration: 21, IndexDigest: "sha256:" + strings.Repeat("c", 64),
		PackageDigest: "sha256:" + strings.Repeat("d", 64), BackupPath: "/secure-backups/shared-volume-update",
		BackupDigest: "sha256:" + strings.Repeat("e", 64), Phase: "prepared"}
	acceptAppUpdateCatalog(t, ctx, db, transaction)
	if err := db.CreateAppUpdateTransaction(ctx, transaction); err == nil || !strings.Contains(err.Error(), "invalidate managed storage") {
		t.Fatalf("CreateAppUpdateTransaction() error = %v, want consumer-preservation rejection", err)
	}
	current, err := db.GetApp(ctx, oldManifest.AppID)
	if err != nil || current.Digest != installed.Digest || current.Version != oldManifest.Version {
		t.Fatalf("rejected update changed installed source app: %#v, %v", current, err)
	}
	if _, err := db.GetAppUpdateTransaction(ctx, transaction.ID); err == nil {
		t.Fatal("rejected update left a transaction claim")
	}
}

func TestConcurrentAppUpdateClaimsAllowOnlyOneTransaction(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	oldManifest := testManifest(t)
	installed, err := db.Install(ctx, oldManifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetAppState(ctx, oldManifest.AppID, "stopped", "test setup"); err != nil {
		t.Fatal(err)
	}
	oldJSON, _ := json.Marshal(oldManifest)
	newManifest := oldManifest
	newManifest.Version = "1.3.0"
	newJSON, _ := json.Marshal(newManifest)
	newDigest, _ := newManifest.Digest()
	transaction := AppUpdateTransaction{AppID: oldManifest.AppID, OldVersion: oldManifest.Version,
		OldDigest: installed.Digest, OldManifest: oldJSON, NewVersion: newManifest.Version,
		NewDigest: newDigest, NewManifest: newJSON, SourceID: "homeos-default", IndexGeneration: 12,
		IndexDigest: "sha256:" + strings.Repeat("a", 64), PackageDigest: "sha256:" + strings.Repeat("b", 64),
		BackupPath: "/secure-backups/concurrent-update", BackupDigest: "sha256:" + strings.Repeat("c", 64), Phase: "prepared"}
	acceptAppUpdateCatalog(t, ctx, db, transaction)
	first, second := transaction, transaction
	first.ID, second.ID = "concurrent-update-a", "concurrent-update-b"
	start := make(chan struct{})
	results := make(chan error, 2)
	var ready sync.WaitGroup
	ready.Add(2)
	for _, candidate := range []AppUpdateTransaction{first, second} {
		go func(candidate AppUpdateTransaction) {
			ready.Done()
			<-start
			results <- db.CreateAppUpdateTransaction(ctx, candidate)
		}(candidate)
	}
	ready.Wait()
	close(start)
	accepted := 0
	rejected := 0
	for range 2 {
		if err := <-results; err == nil {
			accepted++
		} else {
			rejected++
		}
	}
	if accepted != 1 || rejected != 1 {
		t.Fatalf("concurrent update claims: accepted=%d rejected=%d", accepted, rejected)
	}
	active, err := db.GetActiveAppUpdate(ctx, oldManifest.AppID)
	if err != nil || (active.ID != first.ID && active.ID != second.ID) {
		t.Fatalf("active update after concurrent claim = %#v, %v", active, err)
	}
}

func TestAppUpdateRejectsIllegalPhaseAndDoesNotCommitAfterDigestDrift(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	oldManifest := testManifest(t)
	if _, err := db.Install(ctx, oldManifest); err != nil {
		t.Fatal(err)
	}
	if err := db.SetAppState(ctx, oldManifest.AppID, "stopped", "test setup"); err != nil {
		t.Fatal(err)
	}
	oldJSON, _ := json.Marshal(oldManifest)
	newManifest := oldManifest
	newManifest.Version = "1.3.0"
	newJSON, _ := json.Marshal(newManifest)
	oldDigest, _ := oldManifest.Digest()
	newDigest, _ := newManifest.Digest()
	transaction := AppUpdateTransaction{ID: "update-2", AppID: oldManifest.AppID, OldVersion: oldManifest.Version,
		OldDigest: oldDigest, OldManifest: oldJSON, NewVersion: newManifest.Version, NewDigest: newDigest, NewManifest: newJSON,
		SourceID: "homeos-default", IndexGeneration: 8, IndexDigest: "sha256:" + strings.Repeat("1", 64),
		PackageDigest: "sha256:" + strings.Repeat("2", 64), BackupPath: "/secure-backups/update-2", BackupDigest: "sha256:" + strings.Repeat("3", 64), Phase: "prepared"}
	acceptAppUpdateCatalog(t, ctx, db, transaction)
	if err := db.CreateAppUpdateTransaction(ctx, transaction); err != nil {
		t.Fatal(err)
	}
	if err := db.SetAppUpdatePhase(ctx, transaction.ID, "committed", ""); err == nil {
		t.Fatal("illegal prepared-to-committed phase jump was accepted")
	}
	if _, err := db.Install(ctx, oldManifest); err == nil {
		t.Fatal("app install was accepted while the update claim was active")
	}
	if err := db.SetAppUpdatePhase(ctx, transaction.ID, "snapshotted", ""); err != nil {
		t.Fatal(err)
	}
	if err := db.SetAppUpdatePhase(ctx, transaction.ID, "applying", ""); err != nil {
		t.Fatal(err)
	}
	if err := db.SetAppUpdatePhase(ctx, transaction.ID, "verifying", ""); err != nil {
		t.Fatal(err)
	}
	if err := db.SetAppUpdatePhase(ctx, transaction.ID, "committing", ""); err != nil {
		t.Fatal(err)
	}
	if err := db.SetAppState(ctx, oldManifest.AppID, "running", "simulate unexpected mutation"); err != nil {
		t.Fatal(err)
	}
	if err := db.CommitAppUpdate(ctx, transaction.ID, newManifest,
		AuditEvent{RequestID: "drift", ActorSubject: "local-root", Action: "app.update", Target: "demo", Result: "success"}); err == nil {
		t.Fatal("commit accepted an app whose prior digest/state changed")
	}
	stillOld, err := db.GetApp(ctx, oldManifest.AppID)
	if err != nil || stillOld.Digest != oldDigest || stillOld.Version != oldManifest.Version {
		t.Fatalf("failed commit changed the installed app: %#v, %v", stillOld, err)
	}
}

func TestAppUpdateCommitAndRollbackAuditFailuresAreAtomic(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	oldManifest := testManifest(t)
	installed, err := db.Install(ctx, oldManifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetAppState(ctx, oldManifest.AppID, "stopped", "test setup"); err != nil {
		t.Fatal(err)
	}
	newManifest := oldManifest
	newManifest.Version = "1.3.0"
	oldJSON, _ := json.Marshal(oldManifest)
	newJSON, _ := json.Marshal(newManifest)
	newDigest, _ := newManifest.Digest()
	transaction := AppUpdateTransaction{ID: "update-audit-failure", AppID: oldManifest.AppID,
		OldVersion: oldManifest.Version, OldDigest: installed.Digest, OldManifest: oldJSON,
		NewVersion: newManifest.Version, NewDigest: newDigest, NewManifest: newJSON,
		SourceID: "homeos-default", IndexGeneration: 11, IndexDigest: "sha256:" + strings.Repeat("a", 64),
		PackageDigest: "sha256:" + strings.Repeat("b", 64), BackupPath: "/secure-backups/audit-failure",
		BackupDigest: "sha256:" + strings.Repeat("c", 64), Phase: "prepared"}
	acceptAppUpdateCatalog(t, ctx, db, transaction)
	if err := db.CreateAppUpdateTransaction(ctx, transaction); err != nil {
		t.Fatal(err)
	}
	for _, phase := range []string{"snapshotted", "applying", "verifying", "committing"} {
		if err := db.SetAppUpdatePhase(ctx, transaction.ID, phase, ""); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.db.Exec(`CREATE TRIGGER reject_app_update_audit BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT,'injected audit failure'); END`); err != nil {
		t.Fatal(err)
	}
	commitEvent := AuditEvent{RequestID: "update-audit-failure-commit", ActorSubject: "local-root", Action: "app.update", Target: "demo", Result: "success"}
	if err := db.CommitAppUpdate(ctx, transaction.ID, newManifest, commitEvent); err == nil {
		t.Fatal("commit succeeded despite injected audit failure")
	}
	app, err := db.GetApp(ctx, transaction.AppID)
	if err != nil || app.Digest != transaction.OldDigest || app.Version != transaction.OldVersion || app.State != "stopped" {
		t.Fatalf("failed commit changed installed app: %#v, %v", app, err)
	}
	active, err := db.GetAppUpdateTransaction(ctx, transaction.ID)
	if err != nil || active.Phase != "committing" {
		t.Fatalf("failed commit advanced transaction: %#v, %v", active, err)
	}
	if err := db.SetAppUpdatePhase(ctx, transaction.ID, "needs-reconciliation", "commit metadata failed"); err != nil {
		t.Fatal(err)
	}
	if err := db.SetAppUpdatePhase(ctx, transaction.ID, "rolling-back", "test rollback"); err != nil {
		t.Fatal(err)
	}
	rollbackEvent := AuditEvent{RequestID: "update-audit-failure-rollback", ActorSubject: "local-root", Action: "app.update", Target: "demo", Result: "failure"}
	if err := db.RollbackAppUpdate(ctx, transaction.ID, "simulated rollback", rollbackEvent); err == nil {
		t.Fatal("rollback finalization succeeded despite injected audit failure")
	}
	active, err = db.GetAppUpdateTransaction(ctx, transaction.ID)
	if err != nil || active.Phase != "rolling-back" {
		t.Fatalf("failed rollback audit closed transaction: %#v, %v", active, err)
	}
	events, err := db.ListAudit(ctx, 10)
	if err != nil || len(events) != 0 {
		t.Fatalf("failed metadata transactions left audit records: %#v, %v", events, err)
	}
}

func TestCreateAppUpdateTransactionRejectsQueuedLifecycleWork(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	oldManifest := testManifest(t)
	if _, err := db.Install(ctx, oldManifest); err != nil {
		t.Fatal(err)
	}
	if err := db.SetAppState(ctx, oldManifest.AppID, "stopped", "test setup"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.CreateJob(ctx, Job{ID: "queued-before-update", AppID: oldManifest.AppID, RequestKey: "queued-before-update-key",
		Operation: "start", State: "queued", RequestedBy: "owner"}); err != nil {
		t.Fatal(err)
	}
	oldJSON, _ := json.Marshal(oldManifest)
	newManifest := oldManifest
	newManifest.Version = "1.3.0"
	newJSON, _ := json.Marshal(newManifest)
	oldDigest, _ := oldManifest.Digest()
	newDigest, _ := newManifest.Digest()
	transaction := AppUpdateTransaction{ID: "update-with-queued-work", AppID: oldManifest.AppID,
		OldVersion: oldManifest.Version, OldDigest: oldDigest, OldManifest: oldJSON,
		NewVersion: newManifest.Version, NewDigest: newDigest, NewManifest: newJSON,
		SourceID: "homeos-default", IndexGeneration: 9, IndexDigest: "sha256:" + strings.Repeat("4", 64),
		PackageDigest: "sha256:" + strings.Repeat("5", 64), BackupPath: "/secure-backups/update-queued", BackupDigest: "sha256:" + strings.Repeat("6", 64), Phase: "prepared"}
	acceptAppUpdateCatalog(t, ctx, db, transaction)
	if err := db.CreateAppUpdateTransaction(ctx, transaction); err == nil {
		t.Fatal("update claim was created while an app lifecycle job was queued")
	}
}

func TestMarkInterruptedAppUpdatesHoldsClaimForExplicitRecovery(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	oldManifest := testManifest(t)
	if _, err := db.Install(ctx, oldManifest); err != nil {
		t.Fatal(err)
	}
	if err := db.SetAppState(ctx, oldManifest.AppID, "stopped", "test setup"); err != nil {
		t.Fatal(err)
	}
	oldJSON, _ := json.Marshal(oldManifest)
	newManifest := oldManifest
	newManifest.Version = "1.3.0"
	newJSON, _ := json.Marshal(newManifest)
	oldDigest, _ := oldManifest.Digest()
	newDigest, _ := newManifest.Digest()
	transaction := AppUpdateTransaction{ID: "interrupted-update", AppID: oldManifest.AppID,
		OldVersion: oldManifest.Version, OldDigest: oldDigest, OldManifest: oldJSON,
		NewVersion: newManifest.Version, NewDigest: newDigest, NewManifest: newJSON,
		SourceID: "homeos-default", IndexGeneration: 10, IndexDigest: "sha256:" + strings.Repeat("7", 64),
		PackageDigest: "sha256:" + strings.Repeat("8", 64), BackupPath: "/secure-backups/interrupted", BackupDigest: "sha256:" + strings.Repeat("9", 64), Phase: "prepared"}
	acceptAppUpdateCatalog(t, ctx, db, transaction)
	if err := db.CreateAppUpdateTransaction(ctx, transaction); err != nil {
		t.Fatal(err)
	}
	for _, phase := range []string{"snapshotted", "applying", "verifying"} {
		if err := db.SetAppUpdatePhase(ctx, transaction.ID, phase, ""); err != nil {
			t.Fatal(err)
		}
	}
	changed, err := db.MarkInterruptedAppUpdatesForReconciliation(ctx, 100)
	if err != nil || changed != 1 {
		t.Fatalf("mark interrupted updates = %d, %v", changed, err)
	}
	active, err := db.GetActiveAppUpdate(ctx, transaction.AppID)
	if err != nil || active.Phase != "needs-reconciliation" || active.LastError == "" {
		t.Fatalf("interrupted update claim = %#v, %v", active, err)
	}
	if _, _, err := db.CreateJob(ctx, Job{ID: "held-job", AppID: transaction.AppID, RequestKey: "held-request", Operation: "start", State: "queued", RequestedBy: "owner"}); err == nil {
		t.Fatal("lifecycle job bypassed an interrupted update claim")
	}
	if err := db.SetAppUpdatePhase(ctx, transaction.ID, "rolling-back", "operator selected rollback"); err != nil {
		t.Fatal(err)
	}
	if err := db.SetAppUpdatePhase(ctx, transaction.ID, "rolled-back", "old state verified"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.GetActiveAppUpdate(ctx, transaction.AppID); err == nil {
		t.Fatal("rolled-back update still holds its claim")
	}
	if _, created, err := db.CreateJob(ctx, Job{ID: "reconciled-update-job", AppID: transaction.AppID, RequestKey: "reconciled-update-request",
		Operation: "start", State: "queued", RequestedBy: "owner"}); err != nil || !created {
		t.Fatalf("lifecycle admission remained blocked after rollback reconciliation: created=%v err=%v", created, err)
	}
	planInput := CreateInstallPlanInput{ID: "reconciled-update-plan", RequestKey: "reconciled-update-plan-request", RequestedBy: "owner",
		SourceID: transaction.SourceID, IndexDigest: transaction.IndexDigest, IndexGeneration: transaction.IndexGeneration,
		Budget: manifest.Resources{MaxMemoryMiB: 2048, MaxDiskMiB: 4096, CPUCores: 8},
		Steps:  []InstallPlanStepInput{{PackageDigest: "sha256:" + strings.Repeat("a", 64), Manifest: newManifest}}}
	if _, _, err := db.CreateInstallPlan(ctx, planInput); err == nil || !strings.Contains(err.Error(), "already installed or staged") {
		t.Fatalf("catalog install did not proceed past the reconciled update claim to duplicate-app policy: %v", err)
	}
}

func acceptAppUpdateCatalog(t *testing.T, ctx context.Context, db *Store, transaction AppUpdateTransaction) {
	t.Helper()
	if err := db.AcceptCatalogGeneration(ctx, transaction.SourceID, transaction.IndexGeneration, transaction.IndexDigest); err != nil {
		t.Fatal(err)
	}
}

func bytesOf(value byte, count int) []byte {
	result := make([]byte, count)
	for i := range result {
		result[i] = value
	}
	return result
}

func TestOwnerRecoveryGrantRejectsNonOwnerAndForeignDevice(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, subject := range []string{"owner", "other"} {
		if err := db.PutUser(ctx, User{Subject: subject, DisplayName: subject}); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.AddRoleGrant(ctx, RoleGrant{UserSubject: "owner", Role: "owner"}); err != nil {
		t.Fatal(err)
	}
	key := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	if err := db.EnrollDevice(ctx, Device{ID: "foreign", UserSubject: "other", PublicKey: key, Label: "Other"}); err != nil {
		t.Fatal(err)
	}
	for i, tc := range []struct{ subject, device string }{{"other", "foreign"}, {"owner", "foreign"}} {
		digest := sha256.Sum256([]byte(fmt.Sprintf("invalid-%d", i)))
		if err := db.CreateOwnerRecoveryGrant(ctx, hex.EncodeToString(digest[:]), tc.subject, []string{tc.device}, time.Now().Add(time.Minute)); err == nil {
			t.Fatalf("grant unexpectedly accepted for subject=%q device=%q", tc.subject, tc.device)
		}
	}
}

func TestOwnerRecoveryRejectsExpiredOrDisabledOwnerWithoutMutation(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.PutUser(ctx, User{Subject: "owner", DisplayName: "Owner"}); err != nil {
		t.Fatal(err)
	}
	if err := db.AddRoleGrant(ctx, RoleGrant{UserSubject: "owner", Role: "owner"}); err != nil {
		t.Fatal(err)
	}
	key := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	if err := db.EnrollDevice(ctx, Device{ID: "old-device", UserSubject: "owner", PublicKey: key, Label: "Old"}); err != nil {
		t.Fatal(err)
	}
	code := "expired-code"
	digest := sha256.Sum256([]byte(code))
	hash := hex.EncodeToString(digest[:])
	if err := db.CreateOwnerRecoveryGrant(ctx, hash, "owner", []string{"old-device"}, time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.ExecContext(ctx, "UPDATE owner_recovery_grants SET expires_at=? WHERE token_hash=?", timestamp(time.Now().Add(-time.Second)), hash); err != nil {
		t.Fatal(err)
	}
	replacement := Device{ID: "replacement", UserSubject: "owner", PublicKey: base64.RawURLEncoding.EncodeToString([]byte("12345678901234567890123456789012")), Label: "New"}
	if ok, err := db.RedeemOwnerRecoveryGrant(ctx, hash, "expired", User{Subject: "owner", DisplayName: "Owner"}, replacement); err != nil || ok {
		t.Fatalf("expired grant redemption = %v, %v", ok, err)
	}
	if _, err := db.db.ExecContext(ctx, "UPDATE owner_recovery_grants SET expires_at=? WHERE token_hash=?", timestamp(time.Now().Add(time.Minute)), hash); err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.ExecContext(ctx, "UPDATE household_users SET disabled=1 WHERE subject='owner'"); err != nil {
		t.Fatal(err)
	}
	if ok, err := db.RedeemOwnerRecoveryGrant(ctx, hash, "disabled", User{Subject: "owner", DisplayName: "Owner"}, replacement); err != nil || ok {
		t.Fatalf("disabled owner redemption = %v, %v", ok, err)
	}
	old, err := db.GetDevice(ctx, "old-device")
	if err != nil || old.RevokedAt != nil {
		t.Fatalf("failed recovery mutated lost device: %#v, %v", old, err)
	}
}

func TestSchemaV3MigrationAddsPriorAppStateColumn(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "homeos.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);
		INSERT INTO schema_migrations(version,applied_at) VALUES(3,'2026-11-13T00:00:00Z');
		CREATE TABLE lifecycle_jobs(job_id TEXT PRIMARY KEY,app_id TEXT NOT NULL,request_key TEXT NOT NULL UNIQUE,
		operation TEXT NOT NULL,state TEXT NOT NULL,requested_by TEXT NOT NULL,error TEXT NOT NULL DEFAULT '',
		created_at TEXT NOT NULL,updated_at TEXT NOT NULL);`)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	opened, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("Open() on schema v3 database: %v", err)
	}
	defer opened.Close()
	var columnCount int
	if err := opened.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info('lifecycle_jobs') WHERE name='prior_app_state'`).Scan(&columnCount); err != nil || columnCount != 1 {
		t.Fatalf("prior_app_state column count = %d, err=%v", columnCount, err)
	}
}

func TestPriorAppStateIsCapturedAtExecutionNotSubmission(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	app, err := db.Install(ctx, testManifest(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetAppState(ctx, app.ID, "running", "running before queued stop"); err != nil {
		t.Fatal(err)
	}
	stopJob, _, err := db.CreateJob(ctx, Job{ID: "queued-stop", AppID: app.ID, RequestKey: "queued-stop-key", Operation: "stop", State: "queued", RequestedBy: "owner-1"})
	if err != nil {
		t.Fatal(err)
	}
	startJob, _, err := db.CreateJob(ctx, Job{ID: "queued-start", AppID: app.ID, RequestKey: "queued-start-key", Operation: "start", State: "queued", RequestedBy: "owner-1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.TransitionJob(ctx, stopJob.ID, "queued", "validating", ""); err != nil {
		t.Fatal(err)
	}
	preparedStop, err := db.PrepareLifecycleJob(ctx, stopJob.ID, app.ID)
	if err != nil || preparedStop.PriorAppState != "running" {
		t.Fatalf("prepared stop job = %#v, err=%v", preparedStop, err)
	}
	if err := db.SetAppState(ctx, app.ID, "stopped", "stop completed"); err != nil {
		t.Fatal(err)
	}
	if err := db.TransitionJob(ctx, stopJob.ID, "preparing", "succeeded", ""); err != nil {
		t.Fatal(err)
	}
	if err := db.TransitionJob(ctx, startJob.ID, "queued", "validating", ""); err != nil {
		t.Fatal(err)
	}
	preparedStart, err := db.PrepareLifecycleJob(ctx, startJob.ID, app.ID)
	if err != nil || preparedStart.PriorAppState != "stopped" {
		t.Fatalf("queued start did not capture execution-time stopped state: %#v, err=%v", preparedStart, err)
	}
}

func TestLifecycleReconciliationAuditUsesDistinctRequestIDAfterSuccessAudit(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	app, err := db.Install(ctx, testManifest(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetAppState(ctx, app.ID, "running", "running"); err != nil {
		t.Fatal(err)
	}
	job, _, err := db.CreateJob(ctx, Job{ID: "restart-audit-failure", AppID: app.ID, RequestKey: "restart-audit-failure-key", Operation: "restart", State: "queued", RequestedBy: "owner-1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.TransitionJob(ctx, job.ID, "queued", "validating", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := db.PrepareLifecycleJob(ctx, job.ID, app.ID); err != nil {
		t.Fatal(err)
	}
	if err := db.TransitionJob(ctx, job.ID, "preparing", "running", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := db.RecordAudit(ctx, AuditEvent{RequestID: job.ID, ActorSubject: "owner-1", Action: "app.restart", Target: app.ID, Result: "success"}); err != nil {
		t.Fatal(err)
	}
	if err := db.TransitionJob(ctx, job.ID, "running", "health-checking", ""); err != nil {
		t.Fatal(err)
	}
	if err := db.RequireLifecycleReconciliation(ctx, job.ID, app.ID, "completion persistence failed"); err != nil {
		t.Fatal(err)
	}
	events, err := db.ListAudit(ctx, 10)
	if err != nil || len(events) != 2 {
		t.Fatalf("audit events = %#v, err=%v", events, err)
	}
	requestIDs := map[string]bool{events[0].RequestID: true, events[1].RequestID: true}
	if !requestIDs[job.ID] || !requestIDs[job.ID+"-reconcile-required"] {
		t.Fatalf("audit request IDs = %#v, want distinct success and reconciliation IDs", requestIDs)
	}
	updated, err := db.GetJob(ctx, job.ID)
	if err != nil || updated.State != "needs-reconciliation" {
		t.Fatalf("held lifecycle job = %#v, err=%v", updated, err)
	}
}

func TestOpenStagesAppAndPersistsAcrossReopen(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "state", "homeos.db")
	appManifest := testManifest(t)

	first, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	staged, err := first.Install(ctx, appManifest)
	if err != nil {
		t.Fatalf("Install() error = %v", err)
	}
	if staged.ID != appManifest.AppID || staged.State != "staged" || staged.Digest == "" {
		t.Fatalf("staged app = %#v", staged)
	}
	if err := first.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat() error = %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("database permissions = %o, want 600", info.Mode().Perm())
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if sidecar, statErr := os.Stat(path + suffix); statErr == nil && sidecar.Mode().Perm() != 0o600 {
			t.Errorf("SQLite sidecar %s permissions = %o, want 600", suffix, sidecar.Mode().Perm())
		} else if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
			t.Errorf("stat SQLite sidecar %s: %v", suffix, statErr)
		}
	}

	second, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("reopen database: %v", err)
	}
	defer second.Close()
	apps, err := second.ListApps(ctx)
	if err != nil {
		t.Fatalf("ListApps() error = %v", err)
	}
	if len(apps) != 1 || apps[0].ID != staged.ID || string(apps[0].Manifest) == "" {
		t.Fatalf("persisted apps = %#v", apps)
	}
}

func TestOpenHomeOSGrantsOnlyDatabaseGroupReadMode(t *testing.T) {
	ctx := context.Background()
	stateDirectory := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(stateDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(stateDirectory, 0o700|os.ModeSetgid); err != nil {
		t.Fatal(err)
	}
	databasePath := filepath.Join(stateDirectory, "homeos.db")
	database, err := OpenHomeOS(ctx, databasePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.Install(ctx, testManifest(t)); err != nil {
		t.Fatal(err)
	}
	checkMode := func(path string) {
		t.Helper()
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat %s: %v", path, err)
		}
		if info.Mode().Perm() != 0o640 {
			t.Errorf("%s permissions = %o, want 640", path, info.Mode().Perm())
		}
	}
	checkMode(databasePath)
	for _, suffix := range []string{"-wal", "-shm"} {
		checkMode(databasePath + suffix)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestCatalogGenerationIsMonotonicAndDurable(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "state", "homeos.db")
	db, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	digest1 := "sha256:" + strings.Repeat("a", 64)
	digest2 := "sha256:" + strings.Repeat("b", 64)
	if err := db.AcceptCatalogGeneration(ctx, "homeos-default", 1, digest1); err != nil {
		t.Fatalf("accept generation 1: %v", err)
	}
	if err := db.AcceptCatalogGeneration(ctx, "homeos-default", 1, digest1); err != nil {
		t.Fatalf("idempotent generation import: %v", err)
	}
	if err := db.AcceptCatalogGeneration(ctx, "homeos-default", 1, digest2); err == nil {
		t.Fatal("accepted a substituted index at the same generation")
	}
	if err := db.AcceptCatalogGeneration(ctx, "homeos-default", 2, digest2); err != nil {
		t.Fatalf("accept generation 2: %v", err)
	}
	if err := db.AcceptCatalogGeneration(ctx, "homeos-default", 1, digest1); err == nil || !strings.Contains(err.Error(), "rollback rejected") {
		t.Fatalf("rollback error = %v, want rollback rejection", err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	generation, digest, exists, err := reopened.GetCatalogGeneration(ctx, "homeos-default")
	if err != nil || !exists || generation != 2 || digest != digest2 {
		t.Fatalf("persisted catalog state = (%d, %q, %v, %v)", generation, digest, exists, err)
	}
	if err := reopened.AcceptCatalogGeneration(ctx, "../invalid", 3, digest1); err == nil {
		t.Fatal("accepted path-like catalog source ID")
	}
}

func TestCreateInstallPlanPersistsOrderedStepsClaimsAndIdempotency(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "homeos.db")
	db, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	indexDigest := "sha256:" + strings.Repeat("c", 64)
	if err := db.AcceptCatalogGeneration(ctx, "homeos-default", 4, indexDigest); err != nil {
		t.Fatal(err)
	}
	dependency := testManifest(t)
	dependency.AppID = "database"
	root := testManifest(t)
	root.AppID = "photos"
	input := CreateInstallPlanInput{ID: "plan-one", RequestKey: "request-one", RequestedBy: "owner-1", SourceID: "homeos-default",
		IndexDigest: indexDigest, IndexGeneration: 4, Budget: manifest.Resources{MaxMemoryMiB: 2048, MaxDiskMiB: 4096, CPUCores: 8},
		Steps: []InstallPlanStepInput{{PackageDigest: "sha256:" + strings.Repeat("a", 64), Manifest: dependency},
			{PackageDigest: "sha256:" + strings.Repeat("b", 64), Manifest: root}}}
	plan, created, err := db.CreateInstallPlan(ctx, input)
	if err != nil || !created || plan.State != "queued" || plan.PlanDigest == "" {
		t.Fatalf("CreateInstallPlan() = %#v, created=%v, err=%v", plan, created, err)
	}
	steps, err := db.ListInstallPlanSteps(ctx, plan.ID)
	if err != nil || len(steps) != 2 || steps[0].AppID != "database" || steps[1].AppID != "photos" || steps[0].State != "queued" {
		t.Fatalf("plan steps = %#v, err=%v", steps, err)
	}
	claim, exists, err := db.GetInstallPlanClaim(ctx, "database")
	if err != nil || !exists || claim != plan.ID {
		t.Fatalf("database claim = (%q,%v,%v)", claim, exists, err)
	}
	if _, _, err := db.CreateJob(ctx, Job{ID: "blocked-job", AppID: "database", RequestKey: "blocked-request", Operation: "start", State: "queued", RequestedBy: "owner-1"}); err == nil || !strings.Contains(err.Error(), "reserved by catalog install plan") {
		t.Fatalf("lifecycle job ignored install-plan claim: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	replay := input
	replay.ID = "different-random-plan-id"
	replayed, wasCreated, err := reopened.CreateInstallPlan(ctx, replay)
	if err != nil || wasCreated || replayed.ID != plan.ID || replayed.PlanDigest != plan.PlanDigest {
		t.Fatalf("idempotent replay = %#v, created=%v, err=%v", replayed, wasCreated, err)
	}
	replay.Steps[1].Manifest.Version = "2.0.0"
	if _, _, err := reopened.CreateInstallPlan(ctx, replay); err == nil || !strings.Contains(err.Error(), "bound to a different") {
		t.Fatalf("changed request replay error = %v, want idempotency conflict", err)
	}
	if err := reopened.TransitionInstallPlan(ctx, plan.ID, "queued", "validating", ""); err != nil {
		t.Fatal(err)
	}
	if err := reopened.TransitionInstallPlan(ctx, plan.ID, "validating", "staging", ""); err != nil {
		t.Fatal(err)
	}
	for ordinal := range input.Steps {
		if err := reopened.TransitionInstallPlanStep(ctx, plan.ID, ordinal, "queued", "staging", ""); err != nil {
			t.Fatal(err)
		}
		if err := reopened.TransitionInstallPlanStep(ctx, plan.ID, ordinal, "staging", "staged", ""); err != nil {
			t.Fatal(err)
		}
	}
	if err := reopened.TransitionInstallPlan(ctx, plan.ID, "staging", "starting", ""); err != nil {
		t.Fatal(err)
	}
	for ordinal := range input.Steps {
		if err := reopened.TransitionInstallPlanStep(ctx, plan.ID, ordinal, "staged", "starting", ""); err != nil {
			t.Fatal(err)
		}
		if err := reopened.TransitionInstallPlanStep(ctx, plan.ID, ordinal, "starting", "running", ""); err != nil {
			t.Fatal(err)
		}
	}
	if err := reopened.TransitionInstallPlan(ctx, plan.ID, "starting", "health-checking", ""); err != nil {
		t.Fatal(err)
	}
	if err := reopened.TransitionInstallPlan(ctx, plan.ID, "health-checking", "succeeded", ""); err != nil {
		t.Fatal(err)
	}
	if _, exists, err := reopened.GetInstallPlanClaim(ctx, "database"); err != nil || exists {
		t.Fatalf("terminal success retained claim: exists=%v err=%v", exists, err)
	}
	if _, created, err := reopened.CreateJob(ctx, Job{ID: "released-job", AppID: "database", RequestKey: "released-request", Operation: "start", State: "queued", RequestedBy: "owner-1"}); err != nil || !created {
		t.Fatalf("lifecycle job remained blocked after plan completion: created=%v err=%v", created, err)
	}
}

func TestCancelQueuedInstallPlanReleasesClaimsAndAuditsAtomically(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	indexDigest := "sha256:" + strings.Repeat("9", 64)
	if err := db.AcceptCatalogGeneration(ctx, "homeos-default", 1, indexDigest); err != nil {
		t.Fatal(err)
	}
	app := testManifest(t)
	app.AppID = "cancelled-app"
	removedApp := testManifest(t)
	removedApp.AppID = "removed-app"
	if _, err := db.Install(ctx, removedApp); err != nil {
		t.Fatal(err)
	}
	if err := db.SetAppState(ctx, removedApp.AppID, "removed", "preserve this prior state"); err != nil {
		t.Fatal(err)
	}
	priorBefore, err := db.GetApp(ctx, removedApp.AppID)
	if err != nil {
		t.Fatal(err)
	}
	newRemovedManifest := removedApp
	newRemovedManifest.Version = "2.0.0"
	plan, _, err := db.CreateInstallPlan(ctx, CreateInstallPlanInput{ID: "cancelled-plan", RequestKey: "cancelled-key", RequestedBy: "owner-1",
		SourceID: "homeos-default", IndexDigest: indexDigest, IndexGeneration: 1,
		Steps: []InstallPlanStepInput{{PackageDigest: "sha256:" + strings.Repeat("a", 64), Manifest: app},
			{PackageDigest: "sha256:" + strings.Repeat("b", 64), Manifest: newRemovedManifest}},
		Budget: manifest.Resources{MaxMemoryMiB: 2048, MaxDiskMiB: 4096, CPUCores: 8}})
	if err != nil {
		t.Fatal(err)
	}
	if _, exists, err := db.GetInstallPlanClaim(ctx, app.AppID); err != nil || !exists {
		t.Fatalf("queued plan claim = exists %v, err %v", exists, err)
	}
	cancelled, err := db.CancelQueuedInstallPlan(ctx, plan.ID, AuditEvent{RequestID: plan.ID, ActorSubject: "owner-2", DeviceID: "device-1",
		Action: "catalog.install-plan.cancel", Target: plan.ID, Result: "success"})
	if err != nil || cancelled.State != "cancelled" {
		t.Fatalf("cancel queued plan = %#v, err=%v", cancelled, err)
	}
	steps, err := db.ListInstallPlanSteps(ctx, plan.ID)
	if err != nil || len(steps) != 2 || steps[0].State != "cancelled" || steps[1].State != "cancelled" {
		t.Fatalf("cancelled steps = %#v, err=%v", steps, err)
	}
	if _, exists, err := db.GetInstallPlanClaim(ctx, app.AppID); err != nil || exists {
		t.Fatalf("cancelled plan retained claim: exists=%v err=%v", exists, err)
	}
	if _, err := db.GetApp(ctx, app.AppID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("newly staged app was not removed on cancellation: err=%v", err)
	}
	prior, err := db.GetApp(ctx, removedApp.AppID)
	if err != nil || prior.State != priorBefore.State || prior.Version != priorBefore.Version || prior.Digest != priorBefore.Digest ||
		prior.Publisher != priorBefore.Publisher || prior.Source != priorBefore.Source || string(prior.Manifest) != string(priorBefore.Manifest) ||
		prior.LastError != priorBefore.LastError || !prior.CreatedAt.Equal(priorBefore.CreatedAt) || !prior.UpdatedAt.Equal(priorBefore.UpdatedAt) {
		t.Fatalf("removed app prior state was not restored: %#v prior=%#v err=%v", prior, priorBefore, err)
	}
	audit, err := db.ListAudit(ctx, 10)
	if err != nil || len(audit) != 2 || audit[0].Action != "catalog.install-plan.cancel" || audit[0].ActorSubject != "owner-2" || audit[0].DeviceID != "device-1" {
		t.Fatalf("cancellation audit = %#v, err=%v", audit, err)
	}
	// Retry is idempotent and must not duplicate the audit record.
	if _, err := db.CancelQueuedInstallPlan(ctx, plan.ID, AuditEvent{RequestID: plan.ID, ActorSubject: "owner-2", DeviceID: "device-1",
		Action: "catalog.install-plan.cancel", Target: plan.ID, Result: "success"}); err != nil {
		t.Fatalf("cancel replay: %v", err)
	}
	audit, err = db.ListAudit(ctx, 10)
	if err != nil || len(audit) != 2 {
		t.Fatalf("cancel replay duplicated audit: %#v, err=%v", audit, err)
	}
	if err := db.TransitionInstallPlan(ctx, plan.ID, "cancelled", "validating", ""); err == nil {
		t.Fatal("cancelled plan re-entered execution")
	}
}

func TestCatalogPlanV24MigrationPreservesQueuedRowsAndBackfillsOrigins(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "homeos.db")
	db, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	indexDigest := "sha256:" + strings.Repeat("8", 64)
	if err := db.AcceptCatalogGeneration(ctx, "homeos-default", 1, indexDigest); err != nil {
		t.Fatal(err)
	}
	app := testManifest(t)
	app.AppID = "migration-plan-app"
	plan, _, err := db.CreateInstallPlan(ctx, CreateInstallPlanInput{ID: "migration-plan", RequestKey: "migration-plan-request", RequestedBy: "owner-1",
		SourceID: "homeos-default", IndexDigest: indexDigest, IndexGeneration: 1,
		Steps:  []InstallPlanStepInput{{PackageDigest: "sha256:" + strings.Repeat("7", 64), Manifest: app}},
		Budget: manifest.Resources{MaxMemoryMiB: 2048, MaxDiskMiB: 4096, CPUCores: 8}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.ExecContext(ctx, `DELETE FROM schema_migrations; INSERT INTO schema_migrations(version,applied_at) VALUES(23,'2026-11-17T00:00:00.000000000Z')`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	migrated, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer migrated.Close()
	gotPlan, err := migrated.GetInstallPlan(ctx, plan.ID)
	if err != nil || gotPlan.State != "queued" {
		t.Fatalf("v24 migration plan = %#v err=%v", gotPlan, err)
	}
	steps, err := migrated.ListInstallPlanSteps(ctx, plan.ID)
	if err != nil || len(steps) != 1 || steps[0].AppID != app.AppID || steps[0].State != "queued" {
		t.Fatalf("v24 migration steps = %#v err=%v", steps, err)
	}
	if claim, exists, err := migrated.GetInstallPlanClaim(ctx, app.AppID); err != nil || !exists || claim != plan.ID {
		t.Fatalf("v24 migration claim = %q exists=%v err=%v", claim, exists, err)
	}
	if _, err := migrated.CancelQueuedInstallPlan(ctx, plan.ID, AuditEvent{RequestID: plan.ID, ActorSubject: "owner-2", DeviceID: "device-1",
		Action: "catalog.install-plan.cancel", Target: plan.ID, Result: "success"}); err != nil {
		t.Fatalf("cancel migrated queued plan: %v", err)
	}
	if _, err := migrated.GetApp(ctx, app.AppID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("migration cancellation retained a new staged app: err=%v", err)
	}
	newPlan, created, err := migrated.CreateInstallPlan(ctx, CreateInstallPlanInput{ID: "migration-plan-retry", RequestKey: "migration-plan-retry-request", RequestedBy: "owner-1",
		SourceID: "homeos-default", IndexDigest: indexDigest, IndexGeneration: 1,
		Steps:  []InstallPlanStepInput{{PackageDigest: "sha256:" + strings.Repeat("7", 64), Manifest: app}},
		Budget: manifest.Resources{MaxMemoryMiB: 2048, MaxDiskMiB: 4096, CPUCores: 8}})
	if err != nil || !created || newPlan.State != "queued" {
		t.Fatalf("new install plan after migration cancellation = %#v created=%v err=%v", newPlan, created, err)
	}
}

func TestCreateInstallPlanRejectsStaleIndexAndAggregateOversubscription(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	indexDigest := "sha256:" + strings.Repeat("d", 64)
	if err := db.AcceptCatalogGeneration(ctx, "homeos-default", 2, indexDigest); err != nil {
		t.Fatal(err)
	}
	first := testManifest(t)
	first.AppID = "first"
	second := testManifest(t)
	second.AppID = "second"
	base := CreateInstallPlanInput{ID: "plan-budget", RequestKey: "budget-request", RequestedBy: "owner-1", SourceID: "homeos-default",
		IndexDigest: indexDigest, IndexGeneration: 2, Steps: []InstallPlanStepInput{
			{PackageDigest: "sha256:" + strings.Repeat("1", 64), Manifest: first},
			{PackageDigest: "sha256:" + strings.Repeat("2", 64), Manifest: second},
		}}
	base.Budget = manifest.Resources{MaxMemoryMiB: 800, MaxDiskMiB: 4096, CPUCores: 8}
	if _, _, err := db.CreateInstallPlan(ctx, base); err == nil || !strings.Contains(err.Error(), "exceeds host budget") {
		t.Fatalf("oversubscribed plan error = %v", err)
	}
	apps, err := db.ListApps(ctx)
	if err != nil || len(apps) != 0 {
		t.Fatalf("oversubscribed plan staged apps: %#v, err=%v", apps, err)
	}
	if _, _, err := db.GetInstallPlanClaim(ctx, "first"); err != nil {
		t.Fatal(err)
	} else if claim, exists, _ := db.GetInstallPlanClaim(ctx, "first"); exists {
		t.Fatalf("failed plan retained claim %q", claim)
	}
	base.ID = "stale-plan"
	base.RequestKey = "stale-request"
	base.Budget.MaxMemoryMiB = 4096
	base.IndexGeneration = 1
	if _, _, err := db.CreateInstallPlan(ctx, base); err == nil || !strings.Contains(err.Error(), "currently accepted") {
		t.Fatalf("stale index error = %v", err)
	}
}

func TestInterruptedInstallPlanRequiresReconciliationAndKeepsClaims(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "homeos.db")
	db, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.PutUser(ctx, User{Subject: "owner-1", DisplayName: "Owner"}); err != nil {
		t.Fatal(err)
	}
	indexDigest := "sha256:" + strings.Repeat("e", 64)
	if err := db.AcceptCatalogGeneration(ctx, "homeos-default", 7, indexDigest); err != nil {
		t.Fatal(err)
	}
	app := testManifest(t)
	app.AppID = "interrupted-app"
	planID := strings.Repeat("a", 32)
	plan, _, err := db.CreateInstallPlan(ctx, CreateInstallPlanInput{ID: planID, RequestKey: "interrupted-key", RequestedBy: "owner-1",
		SourceID: "homeos-default", IndexDigest: indexDigest, IndexGeneration: 7,
		Steps:  []InstallPlanStepInput{{PackageDigest: "sha256:" + strings.Repeat("f", 64), Manifest: app}},
		Budget: manifest.Resources{MaxMemoryMiB: 1024, MaxDiskMiB: 2048, CPUCores: 4}})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.TransitionInstallPlan(ctx, plan.ID, "queued", "validating", ""); err != nil {
		t.Fatal(err)
	}
	if err := db.TransitionInstallPlan(ctx, plan.ID, "validating", "staging", ""); err != nil {
		t.Fatal(err)
	}
	if err := db.TransitionInstallPlanStep(ctx, plan.ID, 0, "queued", "staging", ""); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	count, err := reopened.MarkInterruptedInstallPlansForReconciliation(ctx, 100)
	if err != nil || count != 1 {
		t.Fatalf("recovered plans = %d, err=%v", count, err)
	}
	notifications, err := reopened.ListNotifications(ctx, "owner-1", "", 100)
	if err != nil || len(notifications) != 1 || notifications[0].Type != "catalog-install-plan-attention" || notifications[0].SourceID != plan.ID {
		t.Fatalf("interrupted plan notification = %#v, err=%v", notifications, err)
	}
	recovered, err := reopened.GetInstallPlan(ctx, plan.ID)
	if err != nil || recovered.State != "needs-reconciliation" {
		t.Fatalf("recovered plan = %#v, err=%v", recovered, err)
	}
	steps, err := reopened.ListInstallPlanSteps(ctx, plan.ID)
	if err != nil || len(steps) != 1 || steps[0].State != "needs-reconciliation" {
		t.Fatalf("recovered plan steps = %#v, err=%v", steps, err)
	}
	if claim, exists, err := reopened.GetInstallPlanClaim(ctx, app.AppID); err != nil || !exists || claim != plan.ID {
		t.Fatalf("reconciliation released app claim: (%q,%v,%v)", claim, exists, err)
	}
	if _, _, err := reopened.CreateJob(ctx, Job{ID: "unsafe-start", AppID: app.AppID, RequestKey: "unsafe-start-key", Operation: "start", State: "queued", RequestedBy: "owner-1"}); err == nil {
		t.Fatal("ordinary lifecycle job entered while plan requires reconciliation")
	}
	if err := reopened.BeginInstallPlanReconciliation(ctx, plan.ID, "owner-2"); err != nil {
		t.Fatalf("begin operator reconciliation: %v", err)
	}
	rollingBack, err := reopened.GetInstallPlan(ctx, plan.ID)
	if err != nil || rollingBack.State != "rolling-back" {
		t.Fatalf("reconciliation plan state = %#v, err=%v", rollingBack, err)
	}
	reconciliationQueue, err := reopened.ListReconciliationInstallPlans(ctx, 10)
	if err != nil || len(reconciliationQueue) != 1 || reconciliationQueue[0].ID != plan.ID {
		t.Fatalf("reconciliation plans = %#v, err=%v", reconciliationQueue, err)
	}
}

func TestInstallPlanAttentionNotificationIsAtomicAndDeduplicated(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.PutUser(ctx, User{Subject: "owner-1", DisplayName: "Owner"}); err != nil {
		t.Fatal(err)
	}
	indexDigest := "sha256:" + strings.Repeat("b", 64)
	if err := db.AcceptCatalogGeneration(ctx, "homeos-default", 1, indexDigest); err != nil {
		t.Fatal(err)
	}
	app := testManifest(t)
	app.AppID = "notification-plan-app"
	planID := strings.Repeat("c", 32)
	plan, _, err := db.CreateInstallPlan(ctx, CreateInstallPlanInput{ID: planID, RequestKey: "notification-plan-request", RequestedBy: "owner-1",
		SourceID: "homeos-default", IndexDigest: indexDigest, IndexGeneration: 1,
		Steps:  []InstallPlanStepInput{{PackageDigest: "sha256:" + strings.Repeat("d", 64), Manifest: app}},
		Budget: manifest.Resources{MaxMemoryMiB: 1024, MaxDiskMiB: 2048, CPUCores: 4}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.ExecContext(ctx, `CREATE TRIGGER reject_catalog_plan_notice BEFORE INSERT ON notifications
		WHEN NEW.event_type='catalog-install-plan-attention' BEGIN SELECT RAISE(ABORT,'injected notification failure'); END`); err != nil {
		t.Fatal(err)
	}
	if err := db.TransitionInstallPlan(ctx, plan.ID, "queued", "failed", "private failure details"); err == nil {
		t.Fatal("failed transition succeeded when notice insertion was rejected")
	}
	stored, err := db.GetInstallPlan(ctx, plan.ID)
	if err != nil || stored.State != "queued" {
		t.Fatalf("failed transition was not rolled back: state=%q err=%v", stored.State, err)
	}
	if claim, exists, err := db.GetInstallPlanClaim(ctx, app.AppID); err != nil || !exists || claim != plan.ID {
		t.Fatalf("failed transition lost app claim: claim=%q exists=%v err=%v", claim, exists, err)
	}
	if _, err := db.db.ExecContext(ctx, "DROP TRIGGER reject_catalog_plan_notice"); err != nil {
		t.Fatal(err)
	}
	if err := db.TransitionInstallPlan(ctx, plan.ID, "queued", "failed", "private failure details"); err != nil {
		t.Fatal(err)
	}
	if err := db.TransitionInstallPlan(ctx, plan.ID, "failed", "needs-reconciliation", "another private detail"); err != nil {
		t.Fatal(err)
	}
	notifications, err := db.ListNotifications(ctx, "owner-1", "", 100)
	if err != nil || len(notifications) != 1 || notifications[0].Type != "catalog-install-plan-attention" || notifications[0].SourceID != plan.ID {
		t.Fatalf("attention notices after repeated terminal states = %#v, err=%v", notifications, err)
	}
	if claim, exists, err := db.GetInstallPlanClaim(ctx, app.AppID); err != nil || !exists || claim != plan.ID {
		t.Fatalf("reconciliation did not retain app claim: claim=%q exists=%v err=%v", claim, exists, err)
	}
}

func TestRolledBackInstallPlanCreatesAttentionNotification(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.PutUser(ctx, User{Subject: "owner-1", DisplayName: "Owner"}); err != nil {
		t.Fatal(err)
	}
	indexDigest := "sha256:" + strings.Repeat("e", 64)
	if err := db.AcceptCatalogGeneration(ctx, "homeos-default", 1, indexDigest); err != nil {
		t.Fatal(err)
	}
	app := testManifest(t)
	app.AppID = "rolled-back-notification-app"
	planID := strings.Repeat("f", 32)
	plan, _, err := db.CreateInstallPlan(ctx, CreateInstallPlanInput{ID: planID, RequestKey: "rolled-back-notification-request", RequestedBy: "owner-1",
		SourceID: "homeos-default", IndexDigest: indexDigest, IndexGeneration: 1,
		Steps:  []InstallPlanStepInput{{PackageDigest: "sha256:" + strings.Repeat("1", 64), Manifest: app}},
		Budget: manifest.Resources{MaxMemoryMiB: 1024, MaxDiskMiB: 2048, CPUCores: 4}})
	if err != nil {
		t.Fatal(err)
	}
	for _, transition := range [][2]string{{"queued", "validating"}, {"validating", "staging"}} {
		if err := db.TransitionInstallPlan(ctx, plan.ID, transition[0], transition[1], ""); err != nil {
			t.Fatal(err)
		}
	}
	for _, transition := range [][2]string{{"queued", "staging"}, {"staging", "staged"}} {
		if err := db.TransitionInstallPlanStep(ctx, plan.ID, 0, transition[0], transition[1], ""); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.TransitionInstallPlan(ctx, plan.ID, "staging", "starting", ""); err != nil {
		t.Fatal(err)
	}
	for _, transition := range [][2]string{{"staged", "starting"}, {"starting", "running"}} {
		if err := db.TransitionInstallPlanStep(ctx, plan.ID, 0, transition[0], transition[1], ""); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.TransitionInstallPlan(ctx, plan.ID, "starting", "rolling-back", ""); err != nil {
		t.Fatal(err)
	}
	if err := db.TransitionInstallPlanStep(ctx, plan.ID, 0, "running", "compensating", ""); err != nil {
		t.Fatal(err)
	}
	if err := db.TransitionInstallPlanStep(ctx, plan.ID, 0, "compensating", "rolled-back", ""); err != nil {
		t.Fatal(err)
	}
	if err := db.TransitionInstallPlan(ctx, plan.ID, "rolling-back", "rolled-back", ""); err != nil {
		t.Fatal(err)
	}
	notifications, err := db.ListNotifications(ctx, "owner-1", "", 100)
	if err != nil || len(notifications) != 1 || notifications[0].Type != "catalog-install-plan-attention" || notifications[0].SourceID != plan.ID {
		t.Fatalf("rollback notification = %#v, err=%v", notifications, err)
	}
	if _, exists, err := db.GetInstallPlanClaim(ctx, app.AppID); err != nil || exists {
		t.Fatalf("confirmed rollback retained app claim: exists=%v err=%v", exists, err)
	}
}

func TestInterruptedLifecycleJobCanOnlyBeConfirmedAtomically(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	appManifest := testManifest(t)
	app, err := db.Install(ctx, appManifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetAppState(ctx, app.ID, "stopped", "staged for start test"); err != nil {
		t.Fatal(err)
	}
	job, _, err := db.CreateJob(ctx, Job{ID: "interrupted-start", AppID: app.ID, RequestKey: "interrupted-start-key", Operation: "start", State: "queued", RequestedBy: "owner-1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.TransitionJob(ctx, job.ID, "queued", "validating", ""); err != nil {
		t.Fatal(err)
	}
	job, err = db.PrepareLifecycleJob(ctx, job.ID, app.ID)
	if err != nil || job.PriorAppState != "stopped" || job.State != "preparing" {
		t.Fatalf("prepared lifecycle job = %#v, err=%v", job, err)
	}
	queuedBehind, _, err := db.CreateJob(ctx, Job{ID: "queued-restart", AppID: app.ID, RequestKey: "queued-restart-key", Operation: "restart", State: "queued", RequestedBy: "owner-1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.TransitionJob(ctx, job.ID, "preparing", "needs-reconciliation", "interrupted"); err != nil {
		t.Fatal(err)
	}
	queued, err := db.ListJobsNeedingReconciliation(ctx, 100)
	if err != nil || len(queued) != 1 || queued[0].ID != job.ID {
		t.Fatalf("reconciliation queue = %#v, err=%v", queued, err)
	}
	if _, _, err := db.CreateJob(ctx, Job{ID: "unsafe-second-start", AppID: app.ID, RequestKey: "unsafe-second-start-key", Operation: "restart", State: "queued", RequestedBy: "owner-1"}); err == nil {
		t.Fatal("new lifecycle job was accepted while app reconciliation is pending")
	}
	queuedJobs, err := db.ListQueuedJobs(ctx, 100)
	if err != nil || len(queuedJobs) != 0 {
		t.Fatalf("queued operations were released while app reconciliation was pending: %#v, err=%v", queuedJobs, err)
	}
	if err := db.ConfirmLifecycleJob(ctx, job.ID, app.ID, "running", "failed", "wrong target",
		AuditEvent{RequestID: "confirm-wrong-target", ActorSubject: "owner-1", DeviceID: "device-1", Action: "lifecycle-job.reconcile.confirm", Target: job.ID, Result: "success"}); err == nil {
		t.Fatal("lifecycle job accepted a target state inconsistent with its operation")
	}
	if err := db.ConfirmLifecycleJob(ctx, job.ID, app.ID, "running", "succeeded", "verified live state",
		AuditEvent{RequestID: "confirm-request-1", ActorSubject: "owner-1", DeviceID: "device-1", Action: "lifecycle-job.reconcile.confirm", Target: job.ID, Result: "success"}); err != nil {
		t.Fatalf("ConfirmLifecycleJob() error = %v", err)
	}
	updatedJob, err := db.GetJob(ctx, job.ID)
	if err != nil || updatedJob.State != "succeeded" {
		t.Fatalf("updated lifecycle job = %#v, err=%v", updatedJob, err)
	}
	updatedApp, err := db.GetApp(ctx, app.ID)
	if err != nil || updatedApp.State != "running" {
		t.Fatalf("updated app = %#v, err=%v", updatedApp, err)
	}
	queued, err = db.ListJobsNeedingReconciliation(ctx, 100)
	if err != nil || len(queued) != 0 {
		t.Fatalf("reconciliation queue after confirmation = %#v, err=%v", queued, err)
	}
	queuedJobs, err = db.ListQueuedJobs(ctx, 100)
	if err != nil || len(queuedJobs) != 1 || queuedJobs[0].ID != queuedBehind.ID {
		t.Fatalf("queued operations were not released after reconciliation: %#v, err=%v", queuedJobs, err)
	}
	events, err := db.ListAudit(ctx, 10)
	if err != nil || len(events) != 1 || events[0].Action != "lifecycle-job.reconcile.confirm" || events[0].Target != job.ID {
		t.Fatalf("reconciliation audit = %#v, err=%v", events, err)
	}
}

func TestConfirmedPriorStateMarksInterruptedOperationFailed(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	app, err := db.Install(ctx, testManifest(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetAppState(ctx, app.ID, "stopped", ""); err != nil {
		t.Fatal(err)
	}
	job, _, err := db.CreateJob(ctx, Job{ID: "failed-start", AppID: app.ID, RequestKey: "failed-start-key", Operation: "start", State: "queued", RequestedBy: "owner-1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.TransitionJob(ctx, job.ID, "queued", "validating", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := db.PrepareLifecycleJob(ctx, job.ID, app.ID); err != nil {
		t.Fatal(err)
	}
	if err := db.TransitionJob(ctx, job.ID, "preparing", "needs-reconciliation", "runtime call interrupted"); err != nil {
		t.Fatal(err)
	}
	if err := db.ConfirmLifecycleJob(ctx, job.ID, app.ID, "stopped", "failed", "prior state confirmed",
		AuditEvent{RequestID: "confirm-failed-start", ActorSubject: "owner-1", DeviceID: "device-1", Action: "lifecycle-job.reconcile.confirm", Target: job.ID, Result: "success"}); err != nil {
		t.Fatal(err)
	}
	updatedJob, err := db.GetJob(ctx, job.ID)
	updatedApp, appErr := db.GetApp(ctx, app.ID)
	if err != nil || appErr != nil || updatedJob.State != "failed" || updatedApp.State != "stopped" || updatedApp.LastError == "" {
		t.Fatalf("confirmed failed outcome job=%#v app=%#v err=%v/%v", updatedJob, updatedApp, err, appErr)
	}
}

func TestInstallDoesNotReplaceDifferentOrRunningApp(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	original := testManifest(t)
	if _, err := db.Install(ctx, original); err != nil {
		t.Fatal(err)
	}
	if err := db.SetAppState(ctx, original.AppID, "running", ""); err != nil {
		t.Fatal(err)
	}
	updated := original
	updated.Version = "1.2.4"
	if _, err := db.Install(ctx, updated); err == nil || !strings.Contains(err.Error(), "different manifest") {
		t.Fatalf("Install(updated) error = %v, want explicit update requirement", err)
	}
	persisted, err := db.GetApp(ctx, original.AppID)
	if err != nil {
		t.Fatal(err)
	}
	if persisted.Version != original.Version || persisted.State != "running" {
		t.Fatalf("existing app was changed: %#v", persisted)
	}
}

func TestInstallWithinBudgetReservesAggregateResources(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	budget := manifest.Resources{MaxMemoryMiB: 768, MaxDiskMiB: 4096, CPUCores: 4}
	first := testManifest(t)
	if _, err := db.InstallWithinBudget(ctx, first, budget); err != nil {
		t.Fatalf("install first app: %v", err)
	}
	if _, err := db.InstallWithinBudget(ctx, first, budget); err != nil {
		t.Fatalf("repeat same app manifest: %v", err)
	}
	second := testManifest(t)
	second.AppID = "other"
	if _, err := db.InstallWithinBudget(ctx, second, budget); err == nil || !strings.Contains(err.Error(), "resource reservation exceeds host budget") {
		t.Fatalf("second app admission error = %v, want aggregate budget rejection", err)
	}
	if _, err := db.GetApp(ctx, "other"); err == nil {
		t.Fatal("over-budget app was staged")
	}
}

func TestAddBoundedMiBRejectsOverflowAndLimitExceeded(t *testing.T) {
	maxInt := int64(^uint64(0) >> 1)
	if _, err := addBoundedMiB(maxInt, 1, maxInt); err == nil {
		t.Fatal("addBoundedMiB() accepted integer overflow")
	}
	if _, err := addBoundedMiB(20, 11, 30); err == nil {
		t.Fatal("addBoundedMiB() accepted a sum above the configured limit")
	}
	if got, err := addBoundedMiB(10, 20, 30); err != nil || got != 30 {
		t.Fatalf("addBoundedMiB(10, 20, 30) = (%d, %v), want (30, nil)", got, err)
	}
}
func TestSetAppStateRejectsUnknownState(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.SetAppState(ctx, "missing", "root", ""); err == nil {
		t.Fatal("SetAppState() accepted an unknown state")
	}
}

func TestAuditIsAppendOnlyAndOmitsPayloadFields(t *testing.T) {
	db, err := Open(context.Background(), filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	event, err := db.RecordAudit(context.Background(), AuditEvent{
		RequestID: "req-123", ActorSubject: "user-1", DeviceID: "device-1",
		Action: "app.start", Target: "demo", Result: "success",
	})
	if err != nil {
		t.Fatalf("RecordAudit() error = %v", err)
	}
	encoded, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "secret") || strings.Contains(string(encoded), "password") {
		t.Fatalf("audit record includes a payload field: %s", encoded)
	}
	listed, err := db.ListAudit(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != 1 || listed[0].ID != event.ID || listed[0].Action != "app.start" {
		t.Fatalf("ListAudit() = %#v", listed)
	}
	if _, err := db.RecordAudit(context.Background(), AuditEvent{RequestID: "req-2", ActorSubject: "user-1", Action: "x", Target: "y", Result: "secret-value"}); err == nil {
		t.Fatal("RecordAudit() accepted unsupported result value")
	}
}

func TestDeviceProofNonceCannotBeReused(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.PutUser(ctx, User{Subject: "nonce-user", DisplayName: "User"}); err != nil {
		t.Fatal(err)
	}
	if err := db.EnrollDevice(ctx, Device{ID: "nonce-device", UserSubject: "nonce-user", PublicKey: "key", Label: "Device"}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	expires := now.Add(90 * time.Second)
	consumed, err := db.ConsumeDeviceNonce(ctx, "nonce-device", "nonce-value", expires, now)
	if err != nil || !consumed {
		t.Fatalf("first nonce consumption = %v, %v", consumed, err)
	}
	consumed, err = db.ConsumeDeviceNonce(ctx, "nonce-device", "nonce-value", expires, now)
	if err != nil || consumed {
		t.Fatalf("replayed nonce consumption = %v, %v; want replay rejection", consumed, err)
	}
}

func TestOpenRequiresNormalizedAbsolutePath(t *testing.T) {
	if _, err := Open(context.Background(), "relative.db"); err == nil {
		t.Fatal("Open() accepted a relative database path")
	}
}

func testManifest(t *testing.T) manifest.Manifest {
	t.Helper()
	raw := `{
		"schemaVersion":1,
		"appId":"demo",
		"publisher":"HomeOS test fixture",
		"source":"https://github.com/example/demo",
		"version":"1.2.3",
		"license":"MIT",
		"architectures":["amd64"],
		"services":[{"name":"web","image":"ghcr.io/example/demo@sha256:` + strings.Repeat("a", 64) + `","resources":{"idleMemoryMiB":64,"expectedMemoryMiB":128,"maxMemoryMiB":512,"expectedDiskMiB":64,"maxDiskMiB":1024,"cpuCores":1}}],
		"resources":{"idleMemoryMiB":64,"expectedMemoryMiB":128,"maxMemoryMiB":512,"expectedDiskMiB":64,"maxDiskMiB":1024,"cpuCores":1},
		"updatePolicy":"manual",
		"removalPolicy":"keep-data"
	}`
	parsed, err := manifest.Parse([]byte(raw))
	if err != nil {
		t.Fatalf("parse test manifest: %v", err)
	}
	return parsed
}
