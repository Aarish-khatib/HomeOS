//go:build linux

package workeragent

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
)

func TestPrivateStateIsExclusiveAndMode0600(t *testing.T) {
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := writePrivateKey(directory, key); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(filepath.Join(directory, "worker.key"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("private key mode = %o, want 600", info.Mode().Perm())
	}
	if err := writePrivateKey(directory, key); err == nil {
		t.Fatal("overwrote an existing private key")
	}
}

func TestLoadStateRejectsSymlinkedKey(t *testing.T) {
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeConfig(directory, config{Coordinator: "https://home.example", WorkerID: "node-a"}); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "target")
	if err := os.WriteFile(target, make([]byte, ed25519.PrivateKeySize), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(directory, "worker.key")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadState(directory); err == nil {
		t.Fatal("loaded a symlinked private key")
	}
}

func TestValidateStateDirectoryRequiresPrivateOwnerDirectory(t *testing.T) {
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := validateStateDir(directory); err == nil {
		t.Fatal("accepted a public state directory")
	}
}
