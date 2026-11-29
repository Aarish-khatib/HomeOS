//go:build linux

package packstore

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testStore(t *testing.T, maximum int64) (*Store, string) {
	t.Helper()
	directory := filepath.Join(t.TempDir(), "spool")
	store, err := openStore(directory, maximum)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store, directory
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestPutExactAndOverCap(t *testing.T) {
	store, directory := testStore(t, 16)
	data := []byte("0123456789abcdef")
	id := strings.Repeat("a", 32)
	if err := store.Put(id, bytes.NewReader(data), int64(len(data)), digest(data)); err != nil {
		t.Fatalf("exact-cap upload failed: %v", err)
	}
	if err := store.Put(strings.Repeat("b", 32), bytes.NewReader([]byte("0123456789abcdef!")), 16, digest(data)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("over-cap stream error = %v, want ErrTooLarge", err)
	}
	entries, err := os.ReadDir(directory)
	if err != nil || len(entries) != 1 || entries[0].Name() != id+".mrpack" {
		t.Fatalf("spool entries after cap checks = %#v, %v", entries, err)
	}
}

func TestPutRejectsDeclaredSizeAndDigestMismatch(t *testing.T) {
	store, directory := testStore(t, 64)
	data := []byte("valid archive")
	if err := store.Put(strings.Repeat("a", 32), bytes.NewReader(data), int64(len(data)+1), digest(data)); !errors.Is(err, ErrSizeMismatch) {
		t.Fatalf("size mismatch error = %v", err)
	}
	if err := store.Put(strings.Repeat("b", 32), bytes.NewReader(data), int64(len(data)), strings.Repeat("0", 64)); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("digest mismatch error = %v", err)
	}
	entries, err := os.ReadDir(directory)
	if err != nil || len(entries) != 0 {
		t.Fatalf("mismatch left staging files: %#v, %v", entries, err)
	}
}

type interruptedReader struct{ sent bool }

func (r *interruptedReader) Read(buffer []byte) (int, error) {
	if !r.sent {
		r.sent = true
		return copy(buffer, []byte("partial upload")), nil
	}
	return 0, errors.New("connection interrupted")
}

func TestPutInterruptionRemovesUnpublishedTemp(t *testing.T) {
	store, directory := testStore(t, 64)
	if err := store.Put(strings.Repeat("c", 32), &interruptedReader{}, 32, strings.Repeat("0", 64)); err == nil {
		t.Fatal("interrupted upload unexpectedly succeeded")
	}
	entries, err := os.ReadDir(directory)
	if err != nil || len(entries) != 0 {
		t.Fatalf("interrupted upload left files: %#v, %v", entries, err)
	}
}

func TestPutSameIDAndDigestReplayIsIdempotent(t *testing.T) {
	store, _ := testStore(t, 64)
	id := strings.Repeat("d", 32)
	data := []byte("same archive bytes")
	for i := 0; i < 2; i++ {
		if err := store.Put(id, bytes.NewReader(data), int64(len(data)), digest(data)); err != nil {
			t.Fatalf("replay %d failed: %v", i, err)
		}
	}
	if err := store.Put(id, bytes.NewReader([]byte("different")), int64(len("different")), digest([]byte("different"))); !errors.Is(err, ErrConflict) {
		t.Fatalf("different content reused ID: %v", err)
	}
}

func TestOpenAndPutRejectSymlinkWithoutFollowingIt(t *testing.T) {
	store, directory := testStore(t, 64)
	id := strings.Repeat("e", 32)
	sentinel := filepath.Join(t.TempDir(), "sentinel")
	if err := os.WriteFile(sentinel, []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(sentinel, filepath.Join(directory, id+".mrpack")); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Open(id); err == nil {
		t.Fatal("Open followed a symlink")
	}
	if err := store.Put(id, bytes.NewReader([]byte("new")), 3, digest([]byte("new"))); err == nil {
		t.Fatal("Put accepted a symlink at the target name")
	}
	if err := store.Delete(id); err == nil {
		t.Fatal("Delete accepted a symlink at the archive name")
	}
	if got, err := os.ReadFile(sentinel); err != nil || string(got) != "outside" {
		t.Fatalf("symlink target changed: %q, %v", got, err)
	}
}

func TestPrivatePermissionsOpenAndDelete(t *testing.T) {
	store, directory := testStore(t, 64)
	info, err := os.Stat(directory)
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("spool mode = %v, %v", info, err)
	}
	id := strings.Repeat("f", 32)
	data := []byte("private data")
	if err := store.Put(id, bytes.NewReader(data), int64(len(data)), digest(data)); err != nil {
		t.Fatal(err)
	}
	info, err = os.Stat(filepath.Join(directory, id+".mrpack"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("archive mode = %v, %v", info, err)
	}
	opened, err := store.Open(id)
	if err != nil {
		t.Fatal(err)
	}
	contents, err := io.ReadAll(opened)
	_ = opened.Close()
	if err != nil || !bytes.Equal(contents, data) {
		t.Fatalf("opened archive = %q, %v", contents, err)
	}
	if err := store.Delete(id); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Open(id); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("open after delete error = %v", err)
	}
	if err := store.Delete(id); err != nil {
		t.Fatalf("idempotent delete failed: %v", err)
	}
}

func TestCleanupStaleTempsOnlyRemovesOldPrivateRegularFiles(t *testing.T) {
	store, directory := testStore(t, 64)
	oldName := tempPrefix + strings.Repeat("a", 32) + ".tmp"
	freshName := tempPrefix + strings.Repeat("b", 32) + ".tmp"
	linkName := tempPrefix + strings.Repeat("c", 32) + ".tmp"
	for _, name := range []string{oldName, freshName} {
		if err := os.WriteFile(filepath.Join(directory, name), []byte("temp"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(filepath.Join(directory, oldName), old, old); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(t.TempDir(), "sentinel")
	if err := os.WriteFile(sentinel, []byte("preserve"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(sentinel, filepath.Join(directory, linkName)); err != nil {
		t.Fatal(err)
	}
	removed, err := store.CleanupStaleTemps(time.Hour)
	if err != nil || removed != 1 {
		t.Fatalf("cleanup removed=%d err=%v", removed, err)
	}
	removed, err = store.CleanupStaleTemps(time.Hour)
	if err != nil || removed != 0 {
		t.Fatalf("repeat cleanup removed=%d err=%v", removed, err)
	}
	for _, name := range []string{oldName, freshName, linkName} {
		_, err := os.Lstat(filepath.Join(directory, name))
		if name == oldName && !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("stale temp remains: %v", err)
		}
		if name != oldName && err != nil {
			t.Fatalf("cleanup removed non-stale entry %q: %v", name, err)
		}
	}
	if got, err := os.ReadFile(sentinel); err != nil || string(got) != "preserve" {
		t.Fatalf("cleanup changed symlink target: %q, %v", got, err)
	}
}

func TestCleanupUnreferencedRemovesOnlyOldCanonicalPrivateOrphans(t *testing.T) {
	store, directory := testStore(t, 64)
	retainedID := strings.Repeat("a", 32)
	orphanID := strings.Repeat("b", 32)
	symlinkID := strings.Repeat("c", 32)
	retainedPath := filepath.Join(directory, retainedID+".mrpack")
	orphanPath := filepath.Join(directory, orphanID+".mrpack")
	for _, path := range []string{retainedPath, orphanPath} {
		if err := os.WriteFile(path, []byte("archive"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().Add(-48 * time.Hour)
	for _, path := range []string{retainedPath, orphanPath} {
		if err := os.Chtimes(path, old, old); err != nil {
			t.Fatal(err)
		}
	}
	sentinel := filepath.Join(t.TempDir(), "sentinel")
	if err := os.WriteFile(sentinel, []byte("external"), 0o600); err != nil {
		t.Fatal(err)
	}
	symlinkPath := filepath.Join(directory, symlinkID+".mrpack")
	if err := os.Symlink(sentinel, symlinkPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(symlinkPath, old, old); err != nil {
		t.Fatal(err)
	}
	noncanonicalPath := filepath.Join(directory, strings.Repeat("A", 32)+".mrpack")
	if err := os.WriteFile(noncanonicalPath, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(noncanonicalPath, old, old); err != nil {
		t.Fatal(err)
	}
	removed, err := store.CleanupUnreferenced([]string{retainedID}, 24*time.Hour)
	if err != nil || removed != 1 {
		t.Fatalf("cleanup removed=%d err=%v", removed, err)
	}
	if _, err := os.Lstat(orphanPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale orphan remains: %v", err)
	}
	for _, path := range []string{retainedPath, symlinkPath, noncanonicalPath} {
		if _, err := os.Lstat(path); err != nil {
			t.Fatalf("cleanup removed retained or ignored entry %q: %v", path, err)
		}
	}
	if got, err := os.ReadFile(sentinel); err != nil || string(got) != "external" {
		t.Fatalf("cleanup followed symlink target: %q err=%v", got, err)
	}
}

func TestOpenRejectsSymlinkDirectory(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(link); err == nil {
		t.Fatal("Open accepted a symlink spool directory")
	}
}
