//go:build linux

package appbackup

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
	"golang.org/x/sys/unix"
)

func TestAPIJournalDurableStateTransitionsAndStrictDecode(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("journal ownership policy requires root")
	}
	directory, err := os.MkdirTemp("/root", "homeos-api-journal-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(directory)
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	fd, err := openJournalDirectory(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	jobID := strings.Repeat("a", 32)
	entry := apiBackupJournal{Version: 1, JobID: jobID, AppID: "paper", AppDigest: "sha256:test", State: "reserved"}
	if err := writeAPIJournal(fd, entry, true); err != nil {
		t.Fatal(err)
	}
	loaded, err := readAPIJournal(fd, jobID)
	if err != nil || loaded.State != "reserved" {
		t.Fatalf("read reserved journal = %#v, %v", loaded, err)
	}
	entry.State, entry.BackupID, entry.SigningKeyID = "complete", jobID, strings.Repeat("b", 64)
	if err := writeAPIJournal(fd, entry, false); err != nil {
		t.Fatal(err)
	}
	loaded, err = readAPIJournal(fd, jobID)
	if err != nil || loaded.State != "complete" || loaded.BackupID != jobID {
		t.Fatalf("read complete journal = %#v, %v", loaded, err)
	}
	path := filepath.Join(directory, jobID+".json")
	if err := os.WriteFile(path, []byte(`{"version":1,"jobId":"`+jobID+`","appId":"paper","appDigest":"sha256:test","state":"complete","backupId":"`+jobID+`","signingKeyId":"`+strings.Repeat("b", 64)+`","unexpected":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readAPIJournal(fd, jobID); err == nil {
		t.Fatal("journal decoder accepted an unknown field")
	}
}

func TestAPICreatesAndVerifiesEncryptedSignedBackupIdempotently(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("backup ownership policy requires root")
	}
	requested, stored := backupApp(t, "stopped")
	dockerRoot := makeVolumeTree(t)
	dataPath := filepath.Join(dockerRoot, "volumes", "homeos_demo_config", "_data", "settings.txt")
	if err := os.WriteFile(dataPath, []byte("api-backup-fixture-data"), 0o600); err != nil {
		t.Fatal(err)
	}
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	privateRoot, err := os.MkdirTemp("/root", "homeos-api-backup-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(privateRoot) })
	if err := os.Chmod(privateRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	identityPath := filepath.Join(privateRoot, "backup-identity.txt")
	if err := os.WriteFile(identityPath, []byte(identity.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(identityPath, 0o600); err != nil {
		t.Fatal(err)
	}
	publicKey, signingKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	trustedKeys := map[string]ed25519.PublicKey{SigningKeyID(publicKey): publicKey}
	executor := &fakeExecutor{dockerRoot: dockerRoot}
	manager := testManager(t, stored, executor, &fakeOutputFilesystem{available: 2 << 30})
	manager.Plaintext = false
	manager.Recipients = []string{identity.Recipient().String()}
	manager.IdentityFile = identityPath
	manager.SigningKey = signingKey
	manager.TrustedKeys = trustedKeys
	manager.RequireSignedBackups = true
	backupRoot := filepath.Join(privateRoot, "backups")
	journalDir := filepath.Join(privateRoot, "journals")
	for _, directory := range []string{backupRoot, journalDir} {
		if err := os.Mkdir(directory, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	jobID := strings.Repeat("a", 32)
	api := AppBackupAPI{Manager: manager, BackupRoot: backupRoot, JournalDir: journalDir}

	result, err := api.CreateAppBackup(context.Background(), requested, jobID)
	if err != nil {
		t.Fatalf("CreateAppBackup() error = %v", err)
	}
	if result.BackupID != jobID || result.SigningKeyID != SigningKeyID(publicKey) {
		t.Fatalf("CreateAppBackup() = %#v", result)
	}
	backupPath := filepath.Join(backupRoot, "homeos-api-"+jobID)
	if _, err := os.Stat(filepath.Join(backupPath, "backup.json")); !os.IsNotExist(err) {
		t.Fatalf("encrypted backup exposed a plaintext manifest: %v", err)
	}
	verification, err := VerifyWithIdentityAndTrustedKeys(backupPath, identityPath, trustedKeys)
	if err != nil || !verification.CreatorAuthenticated || verification.SigningKeyID != result.SigningKeyID || verification.Volumes != 1 || verification.Entries == 0 {
		t.Fatalf("encrypted API backup verification = %#v, %v", verification, err)
	}
	journal, err := api.ReadAppBackupJournal(context.Background(), requested, jobID)
	if err != nil || journal.State != "complete" || journal.Result == nil || journal.Result.BackupID != jobID {
		t.Fatalf("ReadAppBackupJournal() = %#v, %v", journal, err)
	}
	priorCalls := executor.calls
	retried, err := api.CreateAppBackup(context.Background(), requested, jobID)
	if err != nil || retried != result || executor.calls != priorCalls {
		t.Fatalf("idempotent CreateAppBackup() = %#v, %v; docker calls %d -> %d", retried, err, priorCalls, executor.calls)
	}
}
