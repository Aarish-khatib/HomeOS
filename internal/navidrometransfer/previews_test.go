package navidrometransfer

import (
	"strings"
	"sync"
	"testing"
	"time"
)

func TestPreviewClaimsBindOwnerDeviceUsernameBuildAndDigest(t *testing.T) {
	manager := NewPreviewManager()
	claims := validPreviewClaims()
	id, err := manager.Issue(claims)
	if err != nil || len(id) != 43 {
		t.Fatalf("Issue() = %q, %v", id, err)
	}
	for _, identity := range [][5]string{
		{"other-owner", "device-1", "alice", claims.ManifestDigest, claims.PreviewDigest},
		{"owner-1", "other-device", "alice", claims.ManifestDigest, claims.PreviewDigest},
		{"owner-1", "device-1", "bob", claims.ManifestDigest, claims.PreviewDigest},
		{"owner-1", "device-1", "alice", "sha256:" + strings.Repeat("c", 64), claims.PreviewDigest},
		{"owner-1", "device-1", "alice", claims.ManifestDigest, strings.Repeat("d", 64)},
	} {
		if _, err := manager.Lookup(id, identity[0], identity[1], identity[2], identity[3], identity[4]); err == nil {
			t.Fatalf("Lookup accepted mismatched identity %#v", identity)
		}
	}
	loaded, err := manager.Lookup(id, "owner-1", "device-1", "alice", claims.ManifestDigest, claims.PreviewDigest)
	if err != nil || loaded.Preview.Matched != claims.Preview.Matched || len(loaded.Resolved.Playlists[0].SongIDs) != 1 {
		t.Fatalf("Lookup() = %#v, %v", loaded, err)
	}
	loaded.Resolved.Playlists[0].SongIDs[0] = "mutated"
	again, err := manager.Lookup(id, "owner-1", "device-1", "alice", claims.ManifestDigest, claims.PreviewDigest)
	if err != nil || again.Resolved.Playlists[0].SongIDs[0] != "song-1" {
		t.Fatalf("Lookup exposed mutable preview state: %#v, %v", again, err)
	}
}

func TestPreviewCommitIsAtomicOneUseAndExpires(t *testing.T) {
	manager := NewPreviewManager()
	claims := validPreviewClaims()
	id, err := manager.Issue(claims)
	if err != nil {
		t.Fatal(err)
	}
	const callers = 12
	var wait sync.WaitGroup
	wait.Add(callers)
	var mu sync.Mutex
	successes := 0
	for range callers {
		go func() {
			defer wait.Done()
			if _, err := manager.BeginCommit(id, claims.OwnerSubject, claims.DeviceID, claims.Username, claims.ManifestDigest, claims.PreviewDigest); err == nil {
				mu.Lock()
				successes++
				mu.Unlock()
			}
		}()
	}
	wait.Wait()
	if successes != 1 {
		t.Fatalf("successful BeginCommit calls = %d, want exactly one", successes)
	}
	if _, err := manager.Lookup(id, claims.OwnerSubject, claims.DeviceID, claims.Username, claims.ManifestDigest, claims.PreviewDigest); err == nil {
		t.Fatal("committed preview remains reusable")
	}

	manager = NewPreviewManager()
	now := time.Now().UTC()
	manager.now = func() time.Time { return now }
	id, err = manager.Issue(claims)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(PreviewLifetime + time.Second)
	if _, err := manager.BeginCommit(id, claims.OwnerSubject, claims.DeviceID, claims.Username, claims.ManifestDigest, claims.PreviewDigest); err == nil {
		t.Fatal("expired preview was accepted")
	}
}

func TestPreviewCapacityIsBoundedAndExpiredItemsAreEvicted(t *testing.T) {
	manager := NewPreviewManager()
	claims := validPreviewClaims()
	for index := 0; index < maxActivePreviews; index++ {
		if _, err := manager.Issue(claims); err != nil {
			t.Fatalf("Issue(%d): %v", index, err)
		}
	}
	if _, err := manager.Issue(claims); err == nil {
		t.Fatal("preview capacity was exceeded")
	}
	manager.now = func() time.Time { return time.Now().UTC().Add(PreviewLifetime + time.Minute) }
	if _, err := manager.Issue(claims); err != nil {
		t.Fatalf("expired previews were not evicted: %v", err)
	}
}

func validPreviewClaims() PreviewClaims {
	preview := Preview{PlaylistCount: 1, TrackCount: 1, Matched: 1, Conflict: "SKIP", Playlists: []PlaylistPreview{{Name: "Mix", Tracks: 1, Matched: 1, Conflict: "SKIP"}}}
	return PreviewClaims{OwnerSubject: "owner-1", DeviceID: "device-1", Username: "alice", ManifestDigest: "sha256:" + strings.Repeat("a", 64),
		PreviewDigest: PreviewDigest(preview, "alice", "sha256:"+strings.Repeat("a", 64)), Preview: preview,
		Resolved: ResolvedPlan{Playlists: []ResolvedPlaylist{{Name: "Mix", SongIDs: []string{"song-1"}}}}}
}
