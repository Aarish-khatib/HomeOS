//go:build linux

package appbackup

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestSigningKeyPairFilesAndRotationOverlap(t *testing.T) {
	privateDir, err := os.MkdirTemp("/root", "homeos-backup-signing-private-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(privateDir) })
	trustDir, err := os.MkdirTemp("/root", "homeos-backup-signing-trust-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(trustDir) })
	if err := os.Chmod(privateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(trustDir, 0o700); err != nil {
		t.Fatal(err)
	}
	_, firstPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	firstID, err := WriteSigningKeyPair(filepath.Join(privateDir, "backup-signing.key"), trustDir, firstPrivate, 0)
	if err != nil {
		t.Fatalf("WriteSigningKeyPair(first) error = %v", err)
	}
	privateInfo, err := os.Stat(filepath.Join(privateDir, "backup-signing.key"))
	if err != nil || privateInfo.Mode().Perm() != 0o600 {
		t.Fatalf("private key info = %v, err=%v", privateInfo, err)
	}
	loaded, err := LoadSigningPrivateKey(filepath.Join(privateDir, "backup-signing.key"))
	if err != nil || SigningKeyID(loaded.Public().(ed25519.PublicKey)) != firstID {
		t.Fatalf("LoadSigningPrivateKey() ID = %q, error = %v", SigningKeyID(loaded.Public().(ed25519.PublicKey)), err)
	}
	_, secondPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	secondPrivatePath := filepath.Join(privateDir, "backup-signing-next.key")
	secondID, err := WriteSigningKeyPair(secondPrivatePath, trustDir, secondPrivate, 0)
	if err != nil {
		t.Fatalf("WriteSigningKeyPair(second) error = %v", err)
	}
	trusted, err := LoadTrustedSigningKeys(trustDir)
	if err != nil || len(trusted) != 2 || trusted[firstID] == nil || trusted[secondID] == nil {
		t.Fatalf("LoadTrustedSigningKeys() = %d keys, error = %v", len(trusted), err)
	}
	if _, err := WriteSigningKeyPair(filepath.Join(privateDir, "backup-signing.key"), trustDir, firstPrivate, 0); err == nil {
		t.Fatal("overwrote an existing private signing key")
	}
}

func TestSigningKeyPairPublicationFailureRemovesOnlyNewPrivateKey(t *testing.T) {
	privateDir, err := os.MkdirTemp("/root", "homeos-backup-signing-private-failure-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(privateDir) })
	trustDir, err := os.MkdirTemp("/root", "homeos-backup-signing-trust-failure-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(trustDir) })
	if err := os.Chmod(privateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(trustDir, 0o700); err != nil {
		t.Fatal(err)
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyID := SigningKeyID(publicKey)
	publicPath := filepath.Join(trustDir, keyID+".pub")
	preexisting := []byte("pre-existing trust entry\n")
	if err := os.WriteFile(publicPath, preexisting, 0o640); err != nil {
		t.Fatal(err)
	}
	privatePath := filepath.Join(privateDir, "backup-signing.key")
	if _, err := WriteSigningKeyPair(privatePath, trustDir, privateKey, 0); err == nil {
		t.Fatal("WriteSigningKeyPair() succeeded despite an existing public-key destination")
	}
	if _, err := os.Lstat(privatePath); !os.IsNotExist(err) {
		t.Fatalf("failed publication left a private key behind: stat err=%v", err)
	}
	got, err := os.ReadFile(publicPath)
	if err != nil || string(got) != string(preexisting) {
		t.Fatalf("failed publication changed pre-existing public-key entry: got=%q err=%v", got, err)
	}
}

func TestVerifyBackupSignatureRejectsUnknownAndChangedManifest(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	manifest := []byte(`{"schemaVersion":4}`)
	envelope, err := encodeBackupSignature(manifest, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "backup.sig"), envelope, 0o600); err != nil {
		t.Fatal(err)
	}
	directoryFD, err := OpenDirectory(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(directoryFD)
	trusted := map[string]ed25519.PublicKey{SigningKeyID(publicKey): publicKey}
	keyID, err := verifyBackupSignature(directoryFD, manifest, trusted)
	if err != nil || keyID != SigningKeyID(publicKey) {
		t.Fatalf("verifyBackupSignature() = %q, %v", keyID, err)
	}
	if _, err := verifyBackupSignature(directoryFD, append(manifest, ' '), trusted); err == nil {
		t.Fatal("accepted a modified manifest")
	}
	if _, err := verifyBackupSignature(directoryFD, manifest, map[string]ed25519.PublicKey{}); err == nil {
		t.Fatal("accepted a signature without trusted keys")
	}
}

func TestSigningRejectsInconsistentPrivateKeyEncoding(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key[ed25519.SeedSize] ^= 0xff
	if validSigningPrivateKey(key) {
		t.Fatal("accepted a private key whose public half does not match its seed")
	}
	if _, err := encodeBackupSignature([]byte("manifest"), key); err == nil {
		t.Fatal("signed a manifest with inconsistent private-key encoding")
	}
}
