//go:build linux

package main

import (
	"os"
	"path/filepath"
	"testing"

	"homeos/internal/minecraft/remote"
)

func TestRunCreatesPairOnceWithDedicatedGroup(t *testing.T) {
	requireRootKeygenTest(t)
	directory := newKeygenTestDirectory(t)
	privatePath := filepath.Join(directory, "placement.key")
	publicPath := filepath.Join(directory, "placement.pub")
	lookup := func() (int, error) { return 65534, nil }
	args := []string{"--private-key", privatePath, "--public-key", publicPath}
	if err := run(args, lookup); err != nil {
		t.Fatalf("first run: %v", err)
	}
	privateBefore, err := os.ReadFile(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	publicBefore, err := os.ReadFile(publicPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := run(args, lookup); err == nil {
		t.Fatal("second run unexpectedly replaced the existing key pair")
	}
	privateAfter, err := os.ReadFile(privatePath)
	if err != nil || string(privateBefore) != string(privateAfter) {
		t.Fatalf("private key changed after duplicate run: %v", err)
	}
	publicAfter, err := os.ReadFile(publicPath)
	if err != nil || string(publicBefore) != string(publicAfter) {
		t.Fatalf("public key changed after duplicate run: %v", err)
	}
	loaded, err := remote.LoadMinecraftPlacementSigningKey(privatePath, 65534)
	if err != nil {
		t.Fatal(err)
	}
	clear(loaded)
}

func TestRunRejectsInvalidGroupAndArguments(t *testing.T) {
	requireRootKeygenTest(t)
	directory := newKeygenTestDirectory(t)
	args := []string{"--private-key", filepath.Join(directory, "private"), "--public-key", filepath.Join(directory, "public")}
	if err := run(args, func() (int, error) { return 0, nil }); err == nil {
		t.Fatal("zero signing group ID was accepted")
	}
	if err := run(append(args, "extra"), func() (int, error) { return 65534, nil }); err == nil {
		t.Fatal("positional argument was accepted")
	}
	if err := run(args, nil); err == nil {
		t.Fatal("missing group lookup was accepted")
	}
}

func requireRootKeygenTest(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("keygen fixture requires root ownership operations")
	}
}

func newKeygenTestDirectory(t *testing.T) string {
	t.Helper()
	directory, err := os.MkdirTemp("/etc", "homeos-placement-keygen-test-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	return directory
}
