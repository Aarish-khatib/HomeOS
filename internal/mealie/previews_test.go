package mealie

import (
	"sync"
	"testing"
	"time"
)

func TestPreviewManagerBindsIdentityAndConsumesOnce(t *testing.T) {
	manager := NewPreviewManager()
	claims := validClaims()
	token, err := manager.Issue(claims)
	if err != nil {
		t.Fatal(err)
	}
	accountID := "00000000-0000-0000-0000-000000000001"
	if _, err := manager.Lookup(token, "other", "device-a", "manifest-a", accountID); err == nil {
		t.Fatal("owner mismatch accepted")
	}
	if _, err := manager.Lookup(token, "owner-a", "other", "manifest-a", accountID); err == nil {
		t.Fatal("device mismatch accepted")
	}
	if _, err := manager.Lookup(token, "owner-a", "device-a", "manifest-b", accountID); err == nil {
		t.Fatal("build mismatch accepted")
	}
	if _, err := manager.Lookup(token, "owner-a", "device-a", "manifest-a", "00000000-0000-0000-0000-000000000002"); err == nil {
		t.Fatal("account mismatch accepted")
	}
	got, err := manager.BeginCommit(token, "owner-a", "device-a", "manifest-a", accountID)
	if err != nil || got.ArchiveDigest != claims.ArchiveDigest {
		t.Fatalf("BeginCommit claims=%+v err=%v", got, err)
	}
	if _, err := manager.BeginCommit(token, "owner-a", "device-a", "manifest-a", accountID); err == nil {
		t.Fatal("preview replay accepted")
	}
}

func TestPreviewManagerConcurrentBeginCommitIsOneUse(t *testing.T) {
	manager := NewPreviewManager()
	token, err := manager.Issue(validClaims())
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	successes := 0
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := manager.BeginCommit(token, "owner-a", "device-a", "manifest-a", "00000000-0000-0000-0000-000000000001"); err == nil {
				mu.Lock()
				successes++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if successes != 1 {
		t.Fatalf("successful commits=%d, want 1", successes)
	}
}

func TestPreviewManagerExpiresAndBoundsCapacity(t *testing.T) {
	manager := NewPreviewManager()
	now := time.Now().UTC()
	manager.now = func() time.Time { return now }
	for i := 0; i < MaxPreviews; i++ {
		if _, err := manager.Issue(validClaims()); err != nil {
			t.Fatalf("issue %d: %v", i, err)
		}
	}
	if _, err := manager.Issue(validClaims()); err != ErrPreviewCapacity {
		t.Fatalf("capacity error=%v", err)
	}
	now = now.Add(PreviewLifetime)
	if _, err := manager.Issue(validClaims()); err != nil {
		t.Fatalf("expired previews were not pruned: %v", err)
	}
}

func TestNewPreviewCreatesAggregateOnlyCounts(t *testing.T) {
	preview, digest, err := NewPreview([]PreviewRecipe{{File: "recipes/00001.json", Name: "Pie", Slug: "pie"}, {File: "recipes/00002.json", Name: "Soup", Slug: "soup", Skip: true, Reason: "exists"}})
	if err != nil {
		t.Fatal(err)
	}
	if preview.ImportCount != 1 || preview.SkippedCount != 1 || preview.ConflictPolicy != "SKIP" || len(digest) != 64 {
		t.Fatalf("preview=%+v digest=%q", preview, digest)
	}
	duplicate, _, err := NewPreview([]PreviewRecipe{{File: "recipes/00001.json", Name: "A", Slug: "same"}, {File: "recipes/00002.json", Name: "B", Slug: "same"}})
	if err != nil || !duplicate.Recipes[1].Skip || duplicate.Recipes[1].Reason != "duplicate_bundle" {
		t.Fatalf("duplicate slug was not safely skipped: %+v err=%v", duplicate, err)
	}
}

func validClaims() PreviewClaims {
	return PreviewClaims{OwnerSubject: "owner-a", DeviceID: "device-a", ManifestDigest: "manifest-a", AccountID: "00000000-0000-0000-0000-000000000001", ArchiveDigest: string(make([]byte, 64)), PreviewDigest: string(make([]byte, 64)), Recipes: []PreviewRecipe{{File: "recipes/00001.json", Name: "Pie", Slug: "pie"}}}
}
