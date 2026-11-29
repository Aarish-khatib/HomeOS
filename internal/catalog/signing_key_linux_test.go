//go:build linux

package catalog

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadSigningKeyRequiresPrivateRegularStableValidKey(t *testing.T) {
	directory := t.TempDir()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(directory, "release.key")
	encoded := []byte(base64.RawURLEncoding.EncodeToString(private) + "\n")
	if err := os.WriteFile(keyPath, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(keyPath, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadSigningKey(keyPath)
	if err != nil || loaded.Public().(ed25519.PublicKey)[0] != public[0] {
		t.Fatalf("load valid key: key=%v err=%v", loaded, err)
	}

	if err := os.Chmod(keyPath, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSigningKey(keyPath); err == nil {
		t.Fatal("accepted a signing key with group-readable permissions")
	}
	if err := os.Chmod(keyPath, 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(directory, "release-link.key")
	if err := os.Symlink(keyPath, linkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSigningKey(linkPath); err == nil {
		t.Fatal("accepted a signing-key symlink")
	}
	malformedPath := filepath.Join(directory, "malformed.key")
	if err := os.WriteFile(malformedPath, []byte(base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.PrivateKeySize))+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSigningKey(malformedPath); err == nil {
		t.Fatal("accepted inconsistent Ed25519 private-key bytes")
	}
}
