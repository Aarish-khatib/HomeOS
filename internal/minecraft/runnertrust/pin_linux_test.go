//go:build linux

package runnertrust

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"

	minecraftremote "homeos/internal/minecraft/remote"
)

func TestInstallPinIsFirstWriteIdempotentAndTargetBound(t *testing.T) {
	if unix.Geteuid() != 0 {
		t.Skip("root-owned trust pin requires root")
	}
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherPublicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), FileName)
	keyID := minecraftremote.Ed25519KeyID(publicKey)
	if err := Install(path, "runner-east", keyID, publicKey); err != nil {
		t.Fatalf("Install(): %v", err)
	}
	if err := Install(path, "runner-east", keyID, publicKey); err != nil {
		t.Fatalf("idempotent Install(): %v", err)
	}
	pin, loadedKey, err := Load(path, "runner-east")
	if err != nil || pin.TargetID != "runner-east" || pin.KeyID != keyID || !ed25519.PublicKey(loadedKey).Equal(publicKey) {
		t.Fatalf("Load() pin=%#v key=%x err=%v", pin, loadedKey, err)
	}
	clear(loadedKey)
	if err := Install(path, "runner-east", minecraftremote.Ed25519KeyID(otherPublicKey), otherPublicKey); !errors.Is(err, ErrPinUnavailable) {
		t.Fatalf("replacement key error=%v; expected fail-closed pin conflict", err)
	}
	if _, _, err := Load(path, "other-runner"); !errors.Is(err, ErrPinUnavailable) {
		t.Fatalf("wrong target load error=%v", err)
	}
	var stat unix.Stat_t
	if err := unix.Lstat(path, &stat); err != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Mode&07777 != 0644 || stat.Uid != 0 || stat.Gid != 0 {
		t.Fatalf("pin file is not root-owned regular 0644: stat=%#v err=%v", stat, err)
	}
}

func TestLoadRejectsSymlinkedPin(t *testing.T) {
	if unix.Geteuid() != 0 {
		t.Skip("root-owned trust pin requires root")
	}
	directory := t.TempDir()
	actual := filepath.Join(directory, "actual.json")
	if err := os.WriteFile(actual, []byte(`{"version":1,"targetId":"runner-east","keyId":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","publicKey":"ZmFrZQ"}`), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(actual, filepath.Join(directory, FileName)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Load(filepath.Join(directory, FileName), "runner-east"); !errors.Is(err, ErrPinUnavailable) {
		t.Fatalf("Load() followed a symlink: %v", err)
	}
}
