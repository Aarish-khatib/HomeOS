//go:build linux

package remote

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestCreateAndLoadMinecraftTransferSigningKeyPair(t *testing.T) {
	requireRootSigningKeyTest(t)
	directory := newTransferSigningKeyTestDirectory(t)
	privatePath := filepath.Join(directory, "transfer.key")
	publicPath := filepath.Join(directory, "transfer.pub")
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(privateKey)
	wantKeyID := Ed25519KeyID(publicKey)
	keyID, err := CreateMinecraftTransferSigningKeyPair(privatePath, publicPath, privateKey)
	if err != nil || keyID != wantKeyID {
		t.Fatalf("create key ID=%q err=%v want %q", keyID, err, wantKeyID)
	}
	for _, path := range []string{privatePath, publicPath} {
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Sys().(*syscall.Stat_t).Uid != 0 {
			t.Fatalf("key file %s metadata=%#v err=%v", path, info, err)
		}
		wantMode := os.FileMode(0o644)
		if path == privatePath {
			wantMode = 0o600
		}
		if info.Mode().Perm() != wantMode || info.Sys().(*syscall.Stat_t).Gid != 0 || info.Sys().(*syscall.Stat_t).Nlink != 1 {
			t.Fatalf("key file %s mode=%#o gid=%d links=%d", path, info.Mode().Perm(), info.Sys().(*syscall.Stat_t).Gid, info.Sys().(*syscall.Stat_t).Nlink)
		}
	}
	loadedPrivate, loadedPublic, err := LoadMinecraftTransferSigningKeyPair(privatePath, publicPath)
	if err != nil || !loadedPrivate.Equal(privateKey) || !loadedPublic.Equal(publicKey) {
		t.Fatalf("load key pair privateMatch=%v publicMatch=%v err=%v", loadedPrivate.Equal(privateKey), loadedPublic.Equal(publicKey), err)
	}
	clear(loadedPrivate)
	clear(loadedPublic)
	privateBefore, err := os.ReadFile(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	publicBefore, err := os.ReadFile(publicPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CreateMinecraftTransferSigningKeyPair(privatePath, publicPath, privateKey); err == nil {
		t.Fatal("second key generation replaced an existing pair")
	}
	privateAfter, err := os.ReadFile(privatePath)
	if err != nil || string(privateBefore) != string(privateAfter) {
		t.Fatalf("private key changed after duplicate generation: %v", err)
	}
	publicAfter, err := os.ReadFile(publicPath)
	if err != nil || string(publicBefore) != string(publicAfter) {
		t.Fatalf("public key changed after duplicate generation: %v", err)
	}
}

func TestLoadMinecraftTransferSigningKeyPairRejectsUnprotectedFiles(t *testing.T) {
	requireRootSigningKeyTest(t)
	t.Run("private mode", func(t *testing.T) {
		directory := newTransferSigningKeyTestDirectory(t)
		privatePath, publicPath, privateKey := createTransferSigningKeyFixture(t, directory)
		defer clear(privateKey)
		if err := os.Chmod(privatePath, 0o640); err != nil {
			t.Fatal(err)
		}
		if loadedPrivate, loadedPublic, err := LoadMinecraftTransferSigningKeyPair(privatePath, publicPath); err == nil {
			clear(loadedPrivate)
			clear(loadedPublic)
			t.Fatal("group-readable transfer signing private key was accepted")
		}
	})
	t.Run("private hard link", func(t *testing.T) {
		directory := newTransferSigningKeyTestDirectory(t)
		privatePath, publicPath, privateKey := createTransferSigningKeyFixture(t, directory)
		defer clear(privateKey)
		if err := os.Link(privatePath, filepath.Join(directory, "extra-link")); err != nil {
			t.Fatal(err)
		}
		if loadedPrivate, loadedPublic, err := LoadMinecraftTransferSigningKeyPair(privatePath, publicPath); err == nil {
			clear(loadedPrivate)
			clear(loadedPublic)
			t.Fatal("hard-linked transfer signing private key was accepted")
		}
	})
	t.Run("private symlink", func(t *testing.T) {
		directory := newTransferSigningKeyTestDirectory(t)
		_, _, privateKey := createTransferSigningKeyFixture(t, directory)
		defer clear(privateKey)
		privatePath := filepath.Join(directory, "symlink.key")
		if err := os.Symlink(filepath.Join(directory, "transfer.key"), privatePath); err != nil {
			t.Fatal(err)
		}
		if loadedPrivate, loadedPublic, err := LoadMinecraftTransferSigningKeyPair(privatePath, filepath.Join(directory, "transfer.pub")); err == nil {
			clear(loadedPrivate)
			clear(loadedPublic)
			t.Fatal("symlinked transfer signing private key was accepted")
		}
	})
}

func TestLoadMinecraftTransferSigningKeyPairRejectsMismatchedPublicKey(t *testing.T) {
	requireRootSigningKeyTest(t)
	directory := newTransferSigningKeyTestDirectory(t)
	privatePublic, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(privateKey)
	otherPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(otherPublic)
	privatePath := filepath.Join(directory, "transfer.key")
	publicPath := filepath.Join(directory, "transfer.pub")
	if err := os.WriteFile(privatePath, privateKey, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(publicPath, []byte(base64.RawURLEncoding.EncodeToString(otherPublic)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if loadedPrivate, loadedPublic, err := LoadMinecraftTransferSigningKeyPair(privatePath, publicPath); err == nil {
		clear(loadedPrivate)
		clear(loadedPublic)
		t.Fatal("mismatched transfer signing key pair was accepted")
	}
	if len(privatePublic) != ed25519.PublicKeySize {
		t.Fatal("generated public key length changed unexpectedly")
	}
}

func TestMinecraftTransferSigningKeyPairRejectsMissingMalformedAndUnsafeParent(t *testing.T) {
	requireRootSigningKeyTest(t)
	t.Run("missing pair", func(t *testing.T) {
		directory := newTransferSigningKeyTestDirectory(t)
		if privateKey, publicKey, err := LoadMinecraftTransferSigningKeyPair(filepath.Join(directory, "missing.key"), filepath.Join(directory, "missing.pub")); err == nil {
			clear(privateKey)
			clear(publicKey)
			t.Fatal("missing key pair was accepted")
		}
	})
	for _, size := range []int{ed25519.PrivateKeySize - 1, ed25519.PrivateKeySize + 1} {
		t.Run(fmt.Sprintf("private length %d", size), func(t *testing.T) {
			directory := newTransferSigningKeyTestDirectory(t)
			privatePath, publicPath, privateKey := createTransferSigningKeyFixture(t, directory)
			defer clear(privateKey)
			if err := os.WriteFile(privatePath, make([]byte, size), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(privatePath, 0o600); err != nil {
				t.Fatal(err)
			}
			if loadedPrivate, loadedPublic, err := LoadMinecraftTransferSigningKeyPair(privatePath, publicPath); err == nil {
				clear(loadedPrivate)
				clear(loadedPublic)
				t.Fatal("malformed private key length was accepted")
			}
		})
	}
	t.Run("writable parent", func(t *testing.T) {
		directory := newTransferSigningKeyTestDirectory(t)
		if err := os.Chmod(directory, 0o777); err != nil {
			t.Fatal(err)
		}
		_, privateKey, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(privateKey)
		if _, err := CreateMinecraftTransferSigningKeyPair(filepath.Join(directory, "unsafe.key"), filepath.Join(directory, "unsafe.pub"), privateKey); err == nil {
			t.Fatal("writable parent directory was accepted")
		}
	})
	t.Run("partial public collision", func(t *testing.T) {
		directory := newTransferSigningKeyTestDirectory(t)
		_, publicPath, privateKey := createTransferSigningKeyFixture(t, directory)
		defer clear(privateKey)
		publicBefore, err := os.ReadFile(publicPath)
		if err != nil {
			t.Fatal(err)
		}
		partialPrivate := filepath.Join(directory, "partial.key")
		if _, err := CreateMinecraftTransferSigningKeyPair(partialPrivate, publicPath, privateKey); err == nil {
			t.Fatal("existing public key was overwritten")
		}
		if _, err := os.Lstat(partialPrivate); !os.IsNotExist(err) {
			t.Fatalf("partial private key was not removed: %v", err)
		}
		publicAfter, err := os.ReadFile(publicPath)
		if err != nil || string(publicBefore) != string(publicAfter) {
			t.Fatalf("existing public key changed: %v", err)
		}
	})
}

func createTransferSigningKeyFixture(t *testing.T, directory string) (string, string, ed25519.PrivateKey) {
	t.Helper()
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privatePath, publicPath := filepath.Join(directory, "transfer.key"), filepath.Join(directory, "transfer.pub")
	if _, err := CreateMinecraftTransferSigningKeyPair(privatePath, publicPath, privateKey); err != nil {
		clear(privateKey)
		t.Fatal(err)
	}
	return privatePath, publicPath, privateKey
}

func requireRootSigningKeyTest(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("transfer signing key fixture requires root ownership operations")
	}
}

func newTransferSigningKeyTestDirectory(t *testing.T) string {
	t.Helper()
	directory, err := os.MkdirTemp("/etc", "homeos-transfer-signing-key-test-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	return directory
}
