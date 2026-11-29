package memostransfer

import (
	"errors"
	"testing"
	"time"
)

func validClaims() PreviewClaims {
	return PreviewClaims{OwnerSubject: "owner", DeviceID: "device", ManifestDigest: "digest",
		Username: "users/alice", UploadID: "upstream-upload", PreviewDigest: "preview-digest", ArchiveSize: 1024}
}

func TestPreviewBindingAndOneUseCommit(t *testing.T) {
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	manager := NewPreviewManager()
	manager.now = func() time.Time { return now }
	token, err := manager.Issue(validClaims())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Lookup(token, "other", "device", "digest", "users/alice"); !errors.Is(err, ErrPreviewUnavailable) {
		t.Fatalf("wrong owner lookup = %v", err)
	}
	claims, err := manager.Lookup(token, "owner", "device", "digest", "users/alice")
	if err != nil || claims.UploadID != "upstream-upload" || !claims.ExpiresAt.Equal(now.Add(PreviewLifetime)) {
		t.Fatalf("preview lookup = %#v, %v", claims, err)
	}
	if _, err := manager.BeginCommit(token, "owner", "device", "digest", "users/alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.BeginCommit(token, "owner", "device", "digest", "users/alice"); !errors.Is(err, ErrPreviewUnavailable) {
		t.Fatalf("replayed commit = %v", err)
	}
}

func TestPreviewExpiryCapacityAndRestart(t *testing.T) {
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	manager := NewPreviewManager()
	manager.now = func() time.Time { return now }
	token, err := manager.Issue(validClaims())
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(PreviewLifetime)
	if _, err := manager.Lookup(token, "owner", "device", "digest", "users/alice"); !errors.Is(err, ErrPreviewUnavailable) {
		t.Fatalf("expired preview lookup = %v", err)
	}
	manager = NewPreviewManager() // A process restart starts with an empty manager.
	manager.now = func() time.Time { return now }
	for i := 0; i < MaxPreviews; i++ {
		if _, err := manager.Issue(validClaims()); err != nil {
			t.Fatalf("issue preview %d: %v", i, err)
		}
	}
	if _, err := manager.Issue(validClaims()); !errors.Is(err, ErrPreviewCapacity) {
		t.Fatalf("preview capacity error = %v", err)
	}
}
