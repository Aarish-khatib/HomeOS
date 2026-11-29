//go:build linux

package remote

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestCreateAndLoadMinecraftTransferAgeIdentity(t *testing.T) {
	requireRootAgeKeyTest(t)
	directory := newTransferAgeKeyTestDirectory(t)
	path := filepath.Join(directory, "transfer-age.key")
	pair, err := GenerateAgeKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	defer pair.Clear()
	if err := CreateMinecraftTransferAgeIdentity(path, pair.KeyID(), pair.SecretIdentity()); err != nil {
		t.Fatalf("create age identity: %v", err)
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || info.Sys().(*syscall.Stat_t).Uid != 0 ||
		info.Sys().(*syscall.Stat_t).Gid != 0 || info.Sys().(*syscall.Stat_t).Nlink != 1 {
		t.Fatalf("age identity metadata=%#v err=%v", info, err)
	}
	public, err := LoadMinecraftTransferAgeRecipient(path)
	if err != nil || public.KeyID != pair.KeyID() || public.Recipient != pair.Recipient() {
		t.Fatalf("loaded public age recipient=%#v err=%v", public, err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := CreateMinecraftTransferAgeIdentity(path, pair.KeyID(), pair.SecretIdentity()); err == nil {
		t.Fatal("duplicate key generation replaced an existing age identity")
	}
	after, err := os.ReadFile(path)
	if err != nil || string(before) != string(after) {
		t.Fatalf("age identity changed after duplicate creation: %v", err)
	}
}

func TestLoadMinecraftTransferAgeIdentityRejectsUnsafeFiles(t *testing.T) {
	requireRootAgeKeyTest(t)
	tests := []struct {
		name   string
		mutate func(*testing.T, string)
	}{
		{name: "group readable", mutate: func(t *testing.T, path string) {
			if err := os.Chmod(path, 0o640); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "hard link", mutate: func(t *testing.T, path string) {
			if err := os.Link(path, filepath.Join(filepath.Dir(path), "extra-link")); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "symlink", mutate: func(t *testing.T, path string) {
			target := path + ".target"
			if err := os.Rename(path, target); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, path); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "malformed format", mutate: func(t *testing.T, path string) {
			if err := os.Chmod(path, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte("invalid\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			directory := newTransferAgeKeyTestDirectory(t)
			path := createTransferAgeKeyFixture(t, filepath.Join(directory, "transfer-age.key"))
			test.mutate(t, path)
			if _, err := LoadMinecraftTransferAgeRecipient(path); err == nil {
				t.Fatal("unsafe or malformed age identity was accepted")
			}
		})
	}
}

func TestMinecraftTransferAgeIdentityRejectsMissingMalformedAndUnsafeParent(t *testing.T) {
	requireRootAgeKeyTest(t)
	directory := newTransferAgeKeyTestDirectory(t)
	if _, err := LoadMinecraftTransferAgeRecipient(filepath.Join(directory, "missing.key")); err == nil {
		t.Fatal("missing age identity was accepted")
	}
	pair, err := GenerateAgeKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	defer pair.Clear()
	if err := CreateMinecraftTransferAgeIdentity(filepath.Join(directory, "bad.key"), "not-a-key-id", pair.SecretIdentity()); err == nil {
		t.Fatal("invalid age identity key ID was accepted")
	}
	unsafeParent := filepath.Join(directory, "writable")
	if err := os.Mkdir(unsafeParent, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(unsafeParent, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := CreateMinecraftTransferAgeIdentity(filepath.Join(unsafeParent, "bad.key"), pair.KeyID(), pair.SecretIdentity()); err == nil {
		t.Fatal("writable parent directory was accepted")
	}
}

func createTransferAgeKeyFixture(t *testing.T, path string) string {
	t.Helper()
	pair, err := GenerateAgeKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	defer pair.Clear()
	if err := CreateMinecraftTransferAgeIdentity(path, pair.KeyID(), pair.SecretIdentity()); err != nil {
		t.Fatal(err)
	}
	return path
}

func requireRootAgeKeyTest(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("age-key fixtures require root ownership operations")
	}
}

func newTransferAgeKeyTestDirectory(t *testing.T) string {
	t.Helper()
	directory, err := os.MkdirTemp("/etc", "homeos-transfer-age-test-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	return directory
}
