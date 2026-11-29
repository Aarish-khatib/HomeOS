package appsecrets

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStoreAtomicReplacementAndIdempotentDelete(t *testing.T) {
	root := filepath.Join(t.TempDir(), "private")
	store := Store{Root: root}
	for _, value := range [][]byte{[]byte("first-value"), []byte("second-value")} {
		if err := store.Set("demo", "credential", value); err != nil {
			t.Fatal("Set() failed")
		}
		got, err := os.ReadFile(filepath.Join(root, "demo", "credential"))
		if err != nil || string(got) != string(value) {
			t.Fatalf("stored value mismatch, err=%v", err)
		}
	}
	path := filepath.Join(root, "demo", "credential")
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0444 {
		t.Fatalf("file permissions=%v, err=%v", info, err)
	}
	if set, err := store.IsSet("demo", "credential"); err != nil || !set {
		t.Fatalf("IsSet() = %v, %v", set, err)
	}
	if err := store.Delete("demo", "credential"); err != nil {
		t.Fatal("Delete() failed")
	}
	if err := store.Delete("demo", "credential"); err != nil {
		t.Fatal("idempotent Delete() failed")
	}
	if set, err := store.IsSet("demo", "credential"); err != nil || set {
		t.Fatalf("IsSet() after Delete() = %v, %v", set, err)
	}
}

func TestStoreRejectsMalformedValuesAndUnsafeNames(t *testing.T) {
	store := Store{Root: filepath.Join(t.TempDir(), "private")}
	for _, value := range [][]byte{nil, {}, []byte{0xff}, []byte("a\x00b"), []byte(strings.Repeat("x", MaxValueBytes+1))} {
		if err := store.Set("demo", "token", value); err == nil {
			t.Fatal("Set() accepted malformed or oversized value")
		}
	}
	for _, pair := range [][2]string{{"../escape", "token"}, {"demo", "../escape"}, {"Demo", "token"}} {
		if err := store.Set(pair[0], pair[1], []byte("secret")); err == nil {
			t.Fatal("Set() accepted unsafe logical path")
		}
	}
}

func TestStoreRejectsSymlinkedAppDirectory(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "private")
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(outside, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(root, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "demo")); err != nil {
		t.Skip("symlink creation unavailable")
	}
	if err := (Store{Root: root}).Set("demo", "token", []byte("secret")); err == nil {
		t.Fatal("Set() followed a symlinked app directory")
	}
}

func TestPresenceDoesNotCreateMissingStoreOrAppDirectory(t *testing.T) {
	root := filepath.Join(t.TempDir(), "missing-private")
	store := Store{Root: root}
	set, err := store.Presence("demo", "credential")
	if err != nil || set {
		t.Fatalf("Presence() on a missing store = %v, %v", set, err)
	}
	if _, err := os.Lstat(root); !os.IsNotExist(err) {
		t.Fatalf("Presence() created the store root: %v", err)
	}
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	set, err = store.Presence("demo", "credential")
	if err != nil || set {
		t.Fatalf("Presence() on a missing app directory = %v, %v", set, err)
	}
	if _, err := os.Lstat(filepath.Join(root, "demo")); !os.IsNotExist(err) {
		t.Fatalf("Presence() created the app directory: %v", err)
	}
}

func TestPresenceReportsOnlySafeSecretFileMetadata(t *testing.T) {
	root := filepath.Join(t.TempDir(), "private")
	store := Store{Root: root}
	if err := store.Set("demo", "credential", []byte("must-not-be-read")); err != nil {
		t.Fatal(err)
	}
	set, err := store.Presence("demo", "credential")
	if err != nil || !set {
		t.Fatalf("Presence() for a safe secret = %v, %v", set, err)
	}
	if err := os.Chmod(filepath.Join(root, "demo", "credential"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Presence("demo", "credential"); err == nil {
		t.Fatal("Presence() accepted a secret file with unsafe permissions")
	}
}

func TestPresenceRejectsSymlinkedAppDirectoryAndSecret(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "private")
	outside := filepath.Join(base, "outside")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(outside, 0700); err != nil {
		t.Fatal(err)
	}
	store := Store{Root: root}
	if err := os.Symlink(outside, filepath.Join(root, "demo")); err != nil {
		t.Skip("symlink creation unavailable")
	}
	if _, err := store.Presence("demo", "credential"); err == nil {
		t.Fatal("Presence() followed a symlinked app directory")
	}
	if err := os.Remove(filepath.Join(root, "demo")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "demo"), 0700); err != nil {
		t.Fatal(err)
	}
	secretTarget := filepath.Join(outside, "target")
	if err := os.WriteFile(secretTarget, []byte("value"), 0444); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secretTarget, filepath.Join(root, "demo", "credential")); err != nil {
		t.Skip("symlink creation unavailable")
	}
	if _, err := store.Presence("demo", "credential"); err == nil {
		t.Fatal("Presence() followed a symlinked secret file")
	}
}
