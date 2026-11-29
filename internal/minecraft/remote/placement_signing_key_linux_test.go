//go:build linux

package remote

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestMinecraftPlacementSigningKeyPairCreateLoadAndProtect(t *testing.T) {
	requireRootForPlacementKeyTest(t)
	directory := newPlacementKeyTestDirectory(t)
	privatePath := filepath.Join(directory, "placement.key")
	publicPath := filepath.Join(directory, "placement.pub")
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(privateKey)
	const signingGID = 65534
	keyID, err := CreateMinecraftPlacementSigningKeyPair(privatePath, publicPath, signingGID, privateKey)
	if err != nil {
		t.Fatalf("CreateMinecraftPlacementSigningKeyPair() error = %v", err)
	}
	if keyID != MinecraftPlacementSigningKeyID(privateKey.Public().(ed25519.PublicKey)) || keyID == "" {
		t.Fatalf("key ID = %q, want ID derived from public key", keyID)
	}
	loaded, err := LoadMinecraftPlacementSigningKey(privatePath, signingGID)
	if err != nil || !ed25519.PrivateKey(loaded).Equal(privateKey) {
		t.Fatalf("LoadMinecraftPlacementSigningKey() error = %v; key match = %v", err, ed25519.PrivateKey(loaded).Equal(privateKey))
	}
	defer clear(loaded)
	publicKey, err := LoadMinecraftPlacementSigningPublicKey(publicPath)
	if err != nil || !publicKey.Equal(privateKey.Public().(ed25519.PublicKey)) {
		t.Fatalf("LoadMinecraftPlacementSigningPublicKey() error = %v", err)
	}
	pairedPrivate, pairedPublic, err := LoadMinecraftPlacementSigningKeyPair(privatePath, publicPath, signingGID)
	if err != nil || !pairedPrivate.Equal(privateKey) || !pairedPublic.Equal(privateKey.Public().(ed25519.PublicKey)) {
		t.Fatalf("LoadMinecraftPlacementSigningKeyPair() error = %v", err)
	}
	clear(pairedPrivate)
	clear(pairedPublic)
	privateInfo, err := os.Stat(privatePath)
	if err != nil || privateInfo.Mode().Perm() != 0o640 {
		t.Fatalf("private key mode = %v, error = %v; want 0640", privateInfo, err)
	}
	privateStat := privateInfo.Sys().(*syscall.Stat_t)
	if privateStat.Uid != 0 || privateStat.Gid != signingGID {
		t.Fatalf("private key owner/group = %d:%d; want 0:%d", privateStat.Uid, privateStat.Gid, signingGID)
	}
	publicInfo, err := os.Stat(publicPath)
	if err != nil || publicInfo.Mode().Perm() != 0o644 {
		t.Fatalf("public key mode = %v, error = %v; want 0644", publicInfo, err)
	}
	publicStat := publicInfo.Sys().(*syscall.Stat_t)
	if publicStat.Uid != 0 || publicStat.Gid != 0 {
		t.Fatalf("public key owner/group = %d:%d; want 0:0", publicStat.Uid, publicStat.Gid)
	}
}

func TestMinecraftPlacementSigningKeyLoaderRejectsUnsafeFiles(t *testing.T) {
	requireRootForPlacementKeyTest(t)
	directory := newPlacementKeyTestDirectory(t)
	privatePath := filepath.Join(directory, "placement.key")
	publicPath := filepath.Join(directory, "placement.pub")
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	const signingGID = 65534
	if _, err := CreateMinecraftPlacementSigningKeyPair(privatePath, publicPath, signingGID, key); err != nil {
		t.Fatal(err)
	}

	if _, err := LoadMinecraftPlacementSigningKey(privatePath, signingGID+1); err == nil {
		t.Fatal("key with an unexpected group was accepted")
	}
	if err := os.Chmod(privatePath, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadMinecraftPlacementSigningKey(privatePath, signingGID); err == nil {
		t.Fatal("key with mode 0600 was accepted")
	}
	if err := os.Chmod(privatePath, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(privatePath, 65534, signingGID); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadMinecraftPlacementSigningKey(privatePath, signingGID); err == nil {
		t.Fatal("key not owned by root was accepted")
	}
	if err := os.Chown(privatePath, 0, signingGID); err != nil {
		t.Fatal(err)
	}
	aliasPath := filepath.Join(directory, "placement.alias")
	if err := os.Link(privatePath, aliasPath); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadMinecraftPlacementSigningKey(privatePath, signingGID); err == nil {
		t.Fatal("key with an unexpected hard link was accepted")
	}
	if err := os.Remove(aliasPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(privatePath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(publicPath, privatePath); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadMinecraftPlacementSigningKey(privatePath, signingGID); err == nil {
		t.Fatal("symlinked private key was accepted")
	}
	if _, err := LoadMinecraftPlacementSigningPublicKey(privatePath); err == nil {
		t.Fatal("symlinked public key was accepted")
	}
}

func TestMinecraftPlacementSigningKeyLoaderRejectsMalformedPrivateAndPublicContents(t *testing.T) {
	requireRootForPlacementKeyTest(t)
	directory := newPlacementKeyTestDirectory(t)
	privatePath := filepath.Join(directory, "placement.key")
	publicPath := filepath.Join(directory, "placement.pub")
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	const signingGID = 65534
	if _, err := CreateMinecraftPlacementSigningKeyPair(privatePath, publicPath, signingGID, key); err != nil {
		t.Fatal(err)
	}
	corrupt := append([]byte(nil), key...)
	corrupt[len(corrupt)-1] ^= 0xff
	if err := os.WriteFile(privatePath, corrupt, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(privatePath, 0, signingGID); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(privatePath, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadMinecraftPlacementSigningKey(privatePath, signingGID); err == nil {
		t.Fatal("inconsistent Ed25519 private key was accepted")
	}
	if err := os.WriteFile(publicPath, []byte(base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(publicPath, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(publicPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadMinecraftPlacementSigningPublicKey(publicPath); err == nil {
		t.Fatal("public key without its canonical final newline was accepted")
	}
}

func TestMinecraftPlacementSigningKeyPairLoaderRejectsDifferentPublicKey(t *testing.T) {
	requireRootForPlacementKeyTest(t)
	directory := newPlacementKeyTestDirectory(t)
	privatePath := filepath.Join(directory, "placement.key")
	publicPath := filepath.Join(directory, "placement.pub")
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(privateKey)
	_, otherPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(otherPrivateKey)
	const signingGID = 65534
	if _, err := CreateMinecraftPlacementSigningKeyPair(privatePath, publicPath, signingGID, privateKey); err != nil {
		t.Fatal(err)
	}
	otherPublicText := base64.RawURLEncoding.EncodeToString(otherPrivateKey.Public().(ed25519.PublicKey)) + "\n"
	if err := os.WriteFile(publicPath, []byte(otherPublicText), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(publicPath, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(publicPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadMinecraftPlacementSigningKeyPair(privatePath, publicPath, signingGID); err == nil {
		t.Fatal("mismatched private/public key pair was accepted")
	}
}

func TestCreateMinecraftPlacementSigningKeyPairNeverOverwritesExistingPublicFile(t *testing.T) {
	requireRootForPlacementKeyTest(t)
	directory := newPlacementKeyTestDirectory(t)
	privatePath := filepath.Join(directory, "placement.key")
	publicPath := filepath.Join(directory, "placement.pub")
	originalPublic := []byte("existing public file\n")
	if err := os.WriteFile(publicPath, originalPublic, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(publicPath, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(publicPath, 0o644); err != nil {
		t.Fatal(err)
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	if _, err := CreateMinecraftPlacementSigningKeyPair(privatePath, publicPath, 65534, key); err == nil {
		t.Fatal("key pair creation overwrote an existing public file")
	}
	if _, err := os.Lstat(privatePath); !os.IsNotExist(err) {
		t.Fatalf("partial private key remains after pair creation failed: %v", err)
	}
	actualPublic, err := os.ReadFile(publicPath)
	if err != nil || string(actualPublic) != string(originalPublic) {
		t.Fatalf("existing public file changed: %q, error = %v", actualPublic, err)
	}
}

func TestMinecraftPlacementSigningKeyRejectsSymlinkedParent(t *testing.T) {
	requireRootForPlacementKeyTest(t)
	directory := newPlacementKeyTestDirectory(t)
	link := filepath.Join(directory, "link")
	if err := os.Symlink(directory, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadMinecraftPlacementSigningKey(filepath.Join(link, "placement.key"), 65534); err == nil {
		t.Fatal("key beneath a symlinked directory was accepted")
	}
}

func TestMinecraftPlacementSigningKeyRejectsWritableParent(t *testing.T) {
	requireRootForPlacementKeyTest(t)
	directory := newPlacementKeyTestDirectory(t)
	if err := os.Chmod(directory, 0o770); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadMinecraftPlacementSigningKey(filepath.Join(directory, "placement.key"), 65534); err == nil {
		t.Fatal("key beneath a group-writable directory was accepted")
	}
}

func requireRootForPlacementKeyTest(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("protected key fixture requires root ownership operations")
	}
}

func newPlacementKeyTestDirectory(t *testing.T) string {
	t.Helper()
	directory, err := os.MkdirTemp("/etc", "homeos-placement-key-test-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.RemoveAll(directory)
	})
	return directory
}
