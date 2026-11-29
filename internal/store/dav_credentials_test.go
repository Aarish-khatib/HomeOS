package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

func TestDAVCredentialLifecycleStoresOnlyHashAndScopesIdempotency(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, t.TempDir()+"/homeos.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, subject := range []string{"owner-a", "owner-b"} {
		if err := db.PutUser(ctx, User{Subject: subject, DisplayName: subject}); err != nil {
			t.Fatal(err)
		}
		device := "device-" + strings.TrimPrefix(subject, "owner-")
		if err := db.EnrollDevice(ctx, Device{ID: device, UserSubject: subject, PublicKey: "test-key-" + subject, Label: "Phone"}); err != nil {
			t.Fatal(err)
		}
	}
	password := "only-returned-once"
	secretDigest := sha256.Sum256([]byte(password))
	requestDigest := sha256.Sum256([]byte("create calendar credential"))
	item := DAVCredential{ID: strings.Repeat("a", 32), Owner: "owner-a", DeviceID: "device-a", AppID: "calendar",
		SecretHash: hex.EncodeToString(secretDigest[:]), CreatedAt: time.Now().UTC().Truncate(time.Second)}
	created, inserted, err := db.CreateDAVCredential(ctx, item, strings.Repeat("i", 24), hex.EncodeToString(requestDigest[:]))
	if err != nil || !inserted || created.ID != item.ID {
		t.Fatalf("first create = %#v, inserted=%v, err=%v", created, inserted, err)
	}
	var persistedHash string
	if err := db.db.QueryRowContext(ctx, `SELECT secret_hash FROM dav_credentials WHERE credential_id=?`, item.ID).Scan(&persistedHash); err != nil {
		t.Fatal(err)
	}
	if persistedHash == password || persistedHash != item.SecretHash {
		t.Fatalf("stored value is not the expected one-way hash")
	}
	loaded, err := db.GetDAVCredential(ctx, item.ID)
	if err != nil || loaded.ID != item.ID || loaded.SecretHash != item.SecretHash || loaded.Owner != item.Owner || loaded.DeviceID != item.DeviceID {
		t.Fatalf("authentication lookup = %#v, err=%v", loaded, err)
	}
	if !loaded.LastUsedAt.IsZero() {
		t.Fatalf("new credential unexpectedly has last-used time: %v", loaded.LastUsedAt)
	}
	usedAt := time.Now().UTC().Truncate(time.Second)
	if err := db.MarkDAVCredentialUsed(ctx, item.ID, usedAt); err != nil {
		t.Fatal(err)
	}
	if err := db.MarkDAVCredentialUsed(ctx, item.ID, usedAt.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	loaded, err = db.GetDAVCredential(ctx, item.ID)
	if err != nil || !loaded.LastUsedAt.Equal(usedAt) {
		t.Fatalf("monotonic last-used timestamp = %v, err=%v; want %v", loaded.LastUsedAt, err, usedAt)
	}
	replayed, inserted, err := db.CreateDAVCredential(ctx, DAVCredential{ID: strings.Repeat("b", 32), Owner: item.Owner,
		DeviceID: item.DeviceID, AppID: item.AppID, SecretHash: strings.Repeat("c", 64), CreatedAt: item.CreatedAt},
		strings.Repeat("i", 24), hex.EncodeToString(requestDigest[:]))
	if err != nil || inserted || replayed.ID != item.ID {
		t.Fatalf("idempotent retry = %#v, inserted=%v, err=%v", replayed, inserted, err)
	}
	if !replayed.LastUsedAt.Equal(usedAt) {
		t.Fatalf("idempotent replay lost last-used time: %v", replayed.LastUsedAt)
	}
	if _, _, err := db.CreateDAVCredential(ctx, item, strings.Repeat("i", 24), strings.Repeat("d", 64)); err != ErrDAVCredentialIdempotencyConflict {
		t.Fatalf("changed idempotent request error = %v", err)
	}
	if _, _, err := db.CreateDAVCredential(ctx, DAVCredential{ID: strings.Repeat("b", 32), Owner: "owner-b", DeviceID: "device-b",
		AppID: "calendar", SecretHash: strings.Repeat("c", 64), CreatedAt: item.CreatedAt}, strings.Repeat("i", 24), hex.EncodeToString(requestDigest[:])); err != nil {
		t.Fatalf("other device may reuse its independent key: %v", err)
	}
	own, err := db.ListDAVCredentials(ctx, "owner-a")
	if err != nil || len(own) != 1 || own[0].SecretHash != "" || own[0].DeviceLabel != "Phone" {
		t.Fatalf("owner list = %#v, err=%v", own, err)
	}
	if !own[0].LastUsedAt.Equal(usedAt) {
		t.Fatalf("owner list lost last-used time: %v", own[0].LastUsedAt)
	}
	household, err := db.ListDAVCredentials(ctx, "")
	if err != nil || len(household) != 2 {
		t.Fatalf("household list = %#v, err=%v", household, err)
	}
	if found, err := db.RevokeDAVCredential(ctx, item.ID, "owner-b", false, time.Now().UTC()); err != nil || found {
		t.Fatalf("other owner revoke = %v, %v", found, err)
	}
	revokedAt := time.Now().UTC()
	if found, err := db.RevokeDAVCredential(ctx, item.ID, "owner-a", false, revokedAt); err != nil || !found {
		t.Fatalf("owner revoke = %v, %v", found, err)
	}
	loaded, err = db.GetDAVCredential(ctx, item.ID)
	if err != nil || loaded.RevokedAt.IsZero() {
		t.Fatalf("revoked credential lookup = %#v, err=%v", loaded, err)
	}
	if found, err := db.RevokeDAVCredential(ctx, item.ID, "owner-a", false, time.Now().UTC()); err != nil || !found {
		t.Fatalf("idempotent revoke = %v, %v", found, err)
	}
}
