//go:build linux

package main

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"homeos/internal/minecraft/remote"
)

func TestRunRequiresRootAndRejectsPositionalArguments(t *testing.T) {
	if err := run(nil, false); err == nil || !strings.Contains(err.Error(), "root") {
		t.Fatalf("non-root run error = %v, want root requirement", err)
	}
	if err := run([]string{"unexpected"}, true); err == nil {
		t.Fatal("positional argument was accepted")
	}
}

func TestRunCreatesOnceAndRefusesReplacement(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("key-pair command test requires root ownership operations")
	}
	directory, err := os.MkdirTemp("/etc", "homeos-transfer-keygen-test-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	privatePath, publicPath := filepath.Join(directory, "transfer.key"), filepath.Join(directory, "transfer.pub")
	args := []string{"--private-key", privatePath, "--public-key", publicPath}
	if err := run(args, true); err != nil {
		t.Fatal(err)
	}
	privateBefore, err := os.ReadFile(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(privateBefore)
	publicBefore, err := os.ReadFile(publicPath)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(publicBefore)
	privateKey, publicKey, err := remote.LoadMinecraftTransferSigningKeyPair(privatePath, publicPath)
	if err != nil || len(privateKey) != ed25519.PrivateKeySize || len(publicKey) != ed25519.PublicKeySize {
		t.Fatalf("generated pair failed to reload: private=%d public=%d err=%v", len(privateKey), len(publicKey), err)
	}
	clear(privateKey)
	clear(publicKey)
	if err := run(args, true); err == nil {
		t.Fatal("existing key pair was replaced")
	}
	privateAfter, err := os.ReadFile(privatePath)
	if err != nil || string(privateBefore) != string(privateAfter) {
		clear(privateAfter)
		t.Fatalf("private key changed after duplicate generation: %v", err)
	}
	clear(privateAfter)
	publicAfter, err := os.ReadFile(publicPath)
	if err != nil || string(publicBefore) != string(publicAfter) {
		clear(publicAfter)
		t.Fatalf("public key changed after duplicate generation: %v", err)
	}
	clear(publicAfter)
}
