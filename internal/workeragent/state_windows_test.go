//go:build windows

package workeragent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func createPrivateTestDirectory(t *testing.T) string {
	t.Helper()
	directory := filepath.Join(t.TempDir(), "worker")
	attrs, err := privateSecurityAttributes()
	if err != nil {
		t.Fatal(err)
	}
	name, err := windows.UTF16PtrFromString(directory)
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.CreateDirectory(name, attrs); err != nil {
		t.Fatal(err)
	}
	return directory
}

func TestWindowsDPAPIProtectsAndRejectsCorruptWorkerKey(t *testing.T) {
	key := bytes.Repeat([]byte{0x5a}, ed25519.PrivateKeySize)
	ciphertext, err := protectWorkerKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(ciphertext, key) {
		t.Fatal("DPAPI output contains the raw private key")
	}
	decrypted, err := unprotectWorkerKey(ciphertext)
	if err != nil || !bytes.Equal(decrypted, key) {
		t.Fatalf("DPAPI round-trip failed: %v", err)
	}
	wipeBytes(decrypted)
	ciphertext[len(ciphertext)/2] ^= 0xff
	if _, err := unprotectWorkerKey(ciphertext); err == nil {
		t.Fatal("corrupt DPAPI blob was accepted")
	}
}

func TestWindowsStateRequiresPrivateOwnerDACLAndRejectsReparsePoint(t *testing.T) {
	directory := createPrivateTestDirectory(t)
	if err := validateStateDir(directory); err != nil {
		t.Fatalf("exact current-user DACL rejected: %v", err)
	}
	if err := validateStateDir("relative-worker-state"); err == nil {
		t.Fatal("relative worker state path was accepted")
	}
	if err := validateStateDir(t.TempDir()); err == nil {
		t.Fatal("inherited broad temporary directory ACL was accepted")
	}
	linkPath := filepath.Join(t.TempDir(), "worker-link")
	if err := os.Symlink(directory, linkPath); err != nil {
		if junctionErr := createTestDirectoryJunction(linkPath, directory); junctionErr != nil {
			t.Skipf("could not create a test reparse point: symlink: %v; junction: %v", err, junctionErr)
		}
	}
	if err := validateStateDir(linkPath); err == nil {
		t.Fatal("directory reparse point was accepted")
	}
}

func TestWindowsAdmissionPolicyReaderRequiresCurrentUserOnlyFile(t *testing.T) {
	directory := createPrivateTestDirectory(t)
	if content, exists, err := readOptionalAdmissionPolicy(directory); err != nil || exists || content != nil {
		t.Fatalf("missing policy = %q, %v, %v", content, exists, err)
	}
	policyPath := filepath.Join(directory, "resource-limits.json")
	if err := writeExclusive(policyPath, []byte(`{"minAvailableMemoryMiB":2048}`)); err != nil {
		t.Fatal(err)
	}
	policy, err := loadAdmissionPolicy(directory)
	if err != nil || policy.minimumAvailableMemoryKiB != 2048*1024 {
		t.Fatalf("protected Windows policy = %#v, %v", policy, err)
	}
	unsafeDirectory := filepath.Join(t.TempDir(), "unsafe-worker-state")
	if err := os.Mkdir(unsafeDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	unsafePolicy := filepath.Join(unsafeDirectory, "resource-limits.json")
	if err := os.WriteFile(unsafePolicy, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readOptionalAdmissionPolicy(unsafeDirectory); err == nil {
		t.Fatal("accepted resource limits with inherited or broad access")
	}

	linkDirectory := createPrivateTestDirectory(t)
	targetDirectory := createPrivateTestDirectory(t)
	if err := writeExclusive(filepath.Join(targetDirectory, "target.json"), []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(linkDirectory, "resource-limits.json")
	if err := os.Symlink(filepath.Join(targetDirectory, "target.json"), linkPath); err != nil {
		if junctionErr := createTestDirectoryJunction(linkPath, targetDirectory); junctionErr != nil {
			t.Skipf("could not create a file symlink or directory junction: symlink: %v; junction: %v", err, junctionErr)
		}
	}
	if _, _, err := readOptionalAdmissionPolicy(linkDirectory); err == nil {
		t.Fatal("accepted a Windows file reparse point")
	}
}

func createTestDirectoryJunction(linkPath, targetPath string) error {
	command := exec.Command("cmd.exe", "/d", "/c", "mklink", "/J", linkPath, targetPath)
	if output, err := command.CombinedOutput(); err != nil {
		return errors.New(strings.TrimSpace(string(output)))
	}
	return nil
}

func TestWindowsWorkerKeyAtRestIsDPAPIAndCreateNew(t *testing.T) {
	directory := createPrivateTestDirectory(t)
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := writePrivateKey(directory, key); err != nil {
		t.Fatal(err)
	}
	stored, err := os.ReadFile(filepath.Join(directory, "worker.key"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(stored, key) || bytes.Contains(stored, key) {
		t.Fatal("worker.key contains raw private-key bytes")
	}
	loaded, exists, err := existingPrivateKey(directory)
	if err != nil || !exists || !bytes.Equal(loaded, key) {
		t.Fatalf("existingPrivateKey() = exists %v, error %v", exists, err)
	}
	wipeBytes(loaded)
	if err := writePrivateKey(directory, key); err == nil {
		t.Fatal("CREATE_NEW worker key replaced an existing identity")
	}
}

func TestWindowsPairRetryPreservesIdentityAndRejectsConfigMismatch(t *testing.T) {
	directory := createPrivateTestDirectory(t)
	var attempts int
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		if attempts == 1 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusCreated)
	}))
	defer server.Close()
	options := PairOptions{Coordinator: server.URL, WorkerID: "windows-node", Label: "Windows worker", StateDir: directory,
		PairingCode: base64.RawURLEncoding.EncodeToString(make([]byte, 32)), HTTPClient: server.Client()}
	if err := Pair(context.Background(), options); err == nil {
		t.Fatal("first rejected pairing unexpectedly succeeded")
	}
	before, err := os.ReadFile(filepath.Join(directory, "worker.key"))
	if err != nil {
		t.Fatal(err)
	}
	if err := Pair(context.Background(), options); err != nil {
		t.Fatalf("same-identity retry failed: %v", err)
	}
	after, err := os.ReadFile(filepath.Join(directory, "worker.key"))
	if err != nil || !bytes.Equal(before, after) || attempts != 2 {
		t.Fatal("retry did not preserve the protected worker identity")
	}
	if _, err := existingConfigMatches(directory, config{Coordinator: "https://different.example", WorkerID: "windows-node"}); err == nil {
		t.Fatal("different coordinator was allowed to reuse worker state")
	}
	invalidDirectory := createPrivateTestDirectory(t)
	if err := writeExclusive(filepath.Join(invalidDirectory, "worker.json"), []byte(`{"coordinator":"`+server.URL+`","workerId":"windows-node","unknown":true}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := existingConfigMatches(invalidDirectory, config{Coordinator: server.URL, WorkerID: "windows-node"}); err == nil {
		t.Fatal("unknown configuration field was accepted")
	}
}

func TestWindowsStateRejectsDPAPIBlobFromUnavailableUser(t *testing.T) {
	directory := createPrivateTestDirectory(t)
	if err := os.WriteFile(filepath.Join(directory, "worker.json"), []byte(`{"coordinator":"https://home.example","workerId":"node"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeExclusive(filepath.Join(directory, "worker.key"), []byte("not-a-dpapi-blob")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadState(directory); err == nil {
		t.Fatal("unreadable current-user DPAPI key was accepted")
	}
}

func TestWindowsDefaultStateDirectoryMustBeAbsolute(t *testing.T) {
	prior := os.Getenv("LOCALAPPDATA")
	t.Cleanup(func() { _ = os.Setenv("LOCALAPPDATA", prior) })
	if err := os.Setenv("LOCALAPPDATA", t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if path, err := DefaultStateDir(); err != nil || !filepath.IsAbs(path) || filepath.Base(path) != "worker" {
		t.Fatalf("DefaultStateDir() = %q, error %v", path, err)
	}
	for _, value := range []string{"", "relative\\path"} {
		if err := os.Setenv("LOCALAPPDATA", value); err != nil {
			t.Fatal(err)
		}
		if _, err := DefaultStateDir(); err == nil {
			t.Errorf("DefaultStateDir accepted LOCALAPPDATA=%q", value)
		}
	}
}

func TestWindowsStateFileMissingIsNotTreatedAsUnreadable(t *testing.T) {
	directory := createPrivateTestDirectory(t)
	if _, exists, err := existingPrivateKey(directory); err != nil || exists {
		t.Fatalf("missing key state = exists %v, error %v", exists, err)
	}
	if _, err := os.Stat(filepath.Join(directory, "worker.key")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("worker key unexpectedly exists: %v", err)
	}
}
