package bootstrap

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"homeos/internal/store"
)

func TestEnsureOwnerTokenIsPrivateStableAndConsumedAfterClaim(t *testing.T) {
	ctx := context.Background()
	directory := t.TempDir()
	repository, err := store.Open(ctx, filepath.Join(directory, "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	path, created, err := EnsureOwnerToken(ctx, repository, directory)
	if err != nil || !created {
		t.Fatalf("EnsureOwnerToken() = %q, created=%v, err=%v", path, created, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("token file permissions = %o, want 600", info.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	token := string(data[:len(data)-1])
	if _, err := base64.RawURLEncoding.DecodeString(token); err != nil {
		t.Fatalf("token is not a URL-safe opaque value: %v", err)
	}
	path2, created, err := EnsureOwnerToken(ctx, repository, directory)
	if err != nil || created || path2 != path {
		t.Fatalf("second EnsureOwnerToken() = %q, created=%v, err=%v", path2, created, err)
	}
	digest := sha256.Sum256([]byte(token))
	otherDigest := sha256.Sum256([]byte("different bootstrap token"))
	if _, err := repository.RegisterBootstrapToken(ctx, hex.EncodeToString(otherDigest[:]), time.Now().Add(time.Hour)); err == nil {
		t.Fatal("RegisterBootstrapToken() replaced a different active token")
	}
	publicKey := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	claimed, err := repository.ClaimFirstOwner(ctx, hex.EncodeToString(digest[:]), "claim-request",
		store.User{Subject: "owner-sub", DisplayName: "Owner"},
		store.Device{ID: "owner-device", UserSubject: "owner-sub", PublicKey: publicKey, Label: "Owner phone"})
	if err != nil || !claimed {
		t.Fatalf("ClaimFirstOwner() = %v, %v", claimed, err)
	}
	path3, created, err := EnsureOwnerToken(ctx, repository, directory)
	if err != nil || created || path3 != path {
		t.Fatalf("post-claim EnsureOwnerToken() = %q, created=%v, err=%v", path3, created, err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("consumed token file still exists: %v", err)
	}
	events, err := repository.ListAudit(ctx, 10)
	if err != nil || len(events) != 1 || events[0].Action != "bootstrap.claim" {
		t.Fatalf("bootstrap audit = %#v, err=%v", events, err)
	}
	inserted, err := repository.RegisterBootstrapToken(ctx, hex.EncodeToString(digest[:]), time.Now().Add(time.Hour))
	if err != nil || inserted {
		t.Fatalf("RegisterBootstrapToken() after account setup = inserted %v, err %v; want no insertion", inserted, err)
	}
}

func TestEnsureOwnerTokenRejectsUnsafePath(t *testing.T) {
	if _, _, err := EnsureOwnerToken(context.Background(), nil, "relative"); err == nil {
		t.Fatal("EnsureOwnerToken() accepted invalid inputs")
	}
}
