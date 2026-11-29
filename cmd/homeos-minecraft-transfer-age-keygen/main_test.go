//go:build linux

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"homeos/internal/minecraft/remote"
)

func TestAgeKeygenRequiresRootAndRejectsPositionalArguments(t *testing.T) {
	if err := run(nil, false, &strings.Builder{}); err == nil {
		t.Fatal("non-root age-key generation was accepted")
	}
	if err := run([]string{"unexpected"}, true, &strings.Builder{}); err == nil {
		t.Fatal("positional age-keygen argument was accepted")
	}
}

func TestAgeKeygenWritesOnlyPublicConfirmation(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("age keygen test requires root ownership operations")
	}
	directory, err := os.MkdirTemp("/etc", "homeos-transfer-age-keygen-test-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	path := filepath.Join(directory, "age.key")
	var output strings.Builder
	if err := run([]string{"--identity", path}, true, &output); err != nil {
		t.Fatalf("age keygen failed: %v", err)
	}
	public, err := remote.LoadMinecraftTransferAgeRecipient(path)
	if err != nil || !strings.Contains(output.String(), public.KeyID) || !strings.Contains(output.String(), public.Recipient) ||
		strings.Contains(output.String(), "AGE-SECRET-KEY-") {
		t.Fatalf("keygen output leaked private material or omitted public pin: %q err=%v public=%#v", output.String(), err, public)
	}
}
