//go:build linux

package update

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"homeos/internal/manifest"
	"homeos/internal/store"
)

func TestJournalPublishesAtomicallyAndReadsDurablePhases(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("update journals are required to be root-owned")
	}
	root, err := os.MkdirTemp("/root", "homeos-update-journal-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(root)
	transaction := storeTestTransaction()
	if err := CreateJournal(root, transaction, "snapshotted"); err != nil {
		t.Fatal(err)
	}
	journal, err := ReadJournal(root, transaction.ID)
	if err != nil || journal.Phase != "snapshotted" || journal.Transaction.NewDigest != transaction.NewDigest {
		t.Fatalf("read snapshot journal = %#v, %v", journal, err)
	}
	if err := UpdateJournalPhase(root, transaction, "applying"); err != nil {
		t.Fatal(err)
	}
	journal, err = ReadJournal(root, transaction.ID)
	if err != nil || journal.Phase != "applying" || journal.Transaction.Phase != "applying" {
		t.Fatalf("read applying journal = %#v, %v", journal, err)
	}
	if err := CreateJournal(root, transaction, "prepared"); err == nil {
		t.Fatal("journal transaction directory was overwritten")
	}
}

func TestReadJournalRejectsSymlinkUnknownPhaseAndDigestMismatch(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("update journals are required to be root-owned")
	}
	root, err := os.MkdirTemp("/root", "homeos-update-journal-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(root)
	transaction := storeTestTransaction()
	if err := CreateJournal(root, transaction, "prepared"); err != nil {
		t.Fatal(err)
	}
	transactionDir := filepath.Join(root, transaction.ID)
	journalPath := filepath.Join(transactionDir, "journal.json")
	backupPath := filepath.Join(transactionDir, "saved-journal")
	validBytes, err := os.ReadFile(journalPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(journalPath, backupPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(backupPath, journalPath); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadJournal(root, transaction.ID); err == nil || !strings.Contains(err.Error(), "open update journal") {
		t.Fatalf("read accepted a symlink journal: %v", err)
	}
	if err := os.Remove(journalPath); err != nil {
		t.Fatal(err)
	}
	var journal UpdateJournal
	if err := json.Unmarshal(validBytes, &journal); err != nil {
		t.Fatal(err)
	}
	journal.Phase = "unknown-phase"
	journal.Transaction.Phase = "unknown-phase"
	unknownPhase, err := json.Marshal(journal)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(journalPath, unknownPhase, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadJournal(root, transaction.ID); err == nil {
		t.Fatal("read accepted an unknown journal phase")
	}
	if err := json.Unmarshal(validBytes, &journal); err != nil {
		t.Fatal(err)
	}
	journal.Transaction.NewDigest = "sha256:" + strings.Repeat("f", 64)
	wrongDigest, err := json.Marshal(journal)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(journalPath, wrongDigest, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadJournal(root, transaction.ID); err == nil {
		t.Fatal("read accepted a journal whose manifest digest binding was changed")
	}
}

func TestUpdateJournalSurvivesSubprocessExitAfterAtomicPublication(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("update journals are required to be root-owned")
	}
	for _, test := range []struct {
		name          string
		existingPhase string
		operation     string
		phase         string
	}{
		{name: "created journal", operation: "create", phase: "snapshotted"},
		{name: "advanced phase", existingPhase: "prepared", operation: "advance", phase: "applying"},
	} {
		t.Run(test.name, func(t *testing.T) {
			root, err := os.MkdirTemp("/root", "homeos-update-journal-crash-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(root) })
			transaction := storeTestTransaction()
			if test.existingPhase != "" {
				if err := CreateJournal(root, transaction, test.existingPhase); err != nil {
					t.Fatal(err)
				}
			}
			command := exec.Command(os.Args[0], "-test.run=^TestUpdateJournalCrashChildProcess$")
			command.Env = append(os.Environ(), "HOMEOS_UPDATE_JOURNAL_CRASH_ROOT="+root,
				"HOMEOS_UPDATE_JOURNAL_CRASH_OPERATION="+test.operation, "HOMEOS_UPDATE_JOURNAL_CRASH_PHASE="+test.phase)
			output, err := command.CombinedOutput()
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitCode() != 73 {
				t.Fatalf("journal crash child exit = %v, output=%s", err, output)
			}
			journal, err := ReadJournal(root, transaction.ID)
			if err != nil || journal.Phase != test.phase || journal.Transaction.Phase != test.phase {
				t.Fatalf("journal after child exit = %#v, %v", journal, err)
			}
			entries, err := os.ReadDir(filepath.Join(root, transaction.ID))
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 1 || entries[0].Name() != "journal.json" {
				t.Fatalf("journal publication left temporary files after child exit: %v", entries)
			}
		})
	}
}

func TestUpdateJournalCrashChildProcess(t *testing.T) {
	root := os.Getenv("HOMEOS_UPDATE_JOURNAL_CRASH_ROOT")
	if root == "" {
		return
	}
	transaction := storeTestTransaction()
	phase := os.Getenv("HOMEOS_UPDATE_JOURNAL_CRASH_PHASE")
	var err error
	switch os.Getenv("HOMEOS_UPDATE_JOURNAL_CRASH_OPERATION") {
	case "create":
		err = CreateJournal(root, transaction, phase)
	case "advance":
		err = UpdateJournalPhase(root, transaction, phase)
	default:
		t.Fatal("unknown journal crash operation")
	}
	if err != nil {
		t.Fatalf("journal operation before simulated process exit: %v", err)
	}
	os.Exit(73)
}

func storeTestTransaction() store.AppUpdateTransaction {
	oldManifest, _ := manifest.Parse(updateManifest("1.2.3"))
	newManifest, _ := manifest.Parse(updateManifest("1.3.0"))
	oldDigest, _ := oldManifest.Digest()
	newDigest, _ := newManifest.Digest()
	return store.AppUpdateTransaction{
		ID: "0123456789abcdef0123456789abcdef", AppID: "demo", OldVersion: oldManifest.Version, OldDigest: oldDigest,
		OldManifest: updateManifest("1.2.3"), NewVersion: newManifest.Version, NewDigest: newDigest, NewManifest: updateManifest("1.3.0"),
		SourceID: "homeos-default", IndexGeneration: 1,
		IndexDigest: "sha256:" + strings.Repeat("c", 64), PackageDigest: "sha256:" + strings.Repeat("d", 64),
		BackupPath: "/root/backup", BackupDigest: "sha256:" + strings.Repeat("e", 64),
	}
}
