//go:build linux

package appbackup

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"homeos/internal/manifest"
	"homeos/internal/store"
)

func TestPortableImportJournalValidationAndStrictRead(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	txFD, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(txFD)
	journal := samplePortableImportJournal()
	if err := validatePortableImportJournal(journal, portableImportTransactionPrefix+journal.ID); err != nil {
		t.Fatalf("valid journal rejected: %v", err)
	}
	if err := writePortableImportJournal(txFD, journal); err != nil {
		t.Fatal(err)
	}
	got, err := readPortableImportJournal(txFD, portableImportTransactionPrefix+journal.ID)
	if err != nil || got != journal {
		t.Fatalf("read journal = %#v, error = %v", got, err)
	}
	for name, mutate := range map[string]func(*portableImportJournal){
		"uppercase id":           func(j *portableImportJournal) { j.ID = strings.Repeat("A", 32) },
		"absolute subpath":       func(j *portableImportJournal) { j.Subpath = "/etc" },
		"parent traversal":       func(j *portableImportJournal) { j.Subpath = "UserFiles/../etc" },
		"unknown state":          func(j *portableImportJournal) { j.State = "done" },
		"missing target inode":   func(j *portableImportJournal) { j.TargetInode = 0 },
		"payload without device": func(j *portableImportJournal) { j.PayloadInode = 22 },
		"wrong transaction name": func(j *portableImportJournal) { j.ID = strings.Repeat("b", 32) },
	} {
		t.Run(name, func(t *testing.T) {
			bad := journal
			mutate(&bad)
			if err := validatePortableImportJournal(bad, portableImportTransactionPrefix+journal.ID); err == nil {
				t.Fatal("invalid journal was accepted")
			}
		})
	}
	journalJSON, err := json.Marshal(journal)
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string][]byte{
		"unknown field": append(append([]byte(nil), journalJSON[:len(journalJSON)-1]...), []byte(`,"unexpected":true}`)...),
		"trailing JSON": append(append([]byte(nil), journalJSON...), []byte(` {}`)...),
	} {
		t.Run(name, func(t *testing.T) {
			if err := os.WriteFile(filepath.Join(root, "journal.json"), content, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := readPortableImportJournal(txFD, portableImportTransactionPrefix+journal.ID); err == nil {
				t.Fatalf("%s was accepted", name)
			}
		})
	}
	if err := writePortableImportJournal(txFD, journal); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(root, "journal.json"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := validatePortableImportTransactionEntries(txFD, portableImportTransactionPrefix+journal.ID, journal); err == nil {
		t.Fatal("transaction with unsafe journal mode was accepted")
	}
	if err := os.Chmod(filepath.Join(root, "journal.json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(root, "journal.json")); err != nil {
		t.Fatal(err)
	}
	if err := unix.Symlinkat("outside", txFD, "journal.json"); err != nil {
		t.Fatal(err)
	}
	if _, err := readPortableImportJournal(txFD, portableImportTransactionPrefix+journal.ID); err == nil {
		t.Fatal("reparseable journal path was accepted")
	}
}

func TestPortableImportJournalPublicationFailureBoundaries(t *testing.T) {
	failures := map[string]func(*portableImportJournalWriteOperations){
		"create temporary": func(operations *portableImportJournalWriteOperations) {
			operations.openTemp = func(int) (*os.File, error) { return nil, unix.EIO }
		},
		"partial write": func(operations *portableImportJournalWriteOperations) {
			operations.writeFile = func(file *os.File, data []byte) (int, error) {
				written, err := file.Write(data[:len(data)/2])
				return written, errors.Join(err, unix.EIO)
			}
		},
		"file sync": func(operations *portableImportJournalWriteOperations) {
			operations.syncFile = func(*os.File) error { return unix.EIO }
		},
		"file close": func(operations *portableImportJournalWriteOperations) {
			operations.closeFile = func(file *os.File) error { return errors.Join(file.Close(), unix.EIO) }
		},
		"atomic rename": func(operations *portableImportJournalWriteOperations) {
			operations.rename = func(int, string, int, string) error { return unix.EIO }
		},
		"directory sync": func(operations *portableImportJournalWriteOperations) {
			operations.syncDirectory = func(int) error { return unix.EIO }
		},
	}

	for name, inject := range failures {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.Chmod(root, 0o700); err != nil {
				t.Fatal(err)
			}
			transactionFD, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(transactionFD)
			original := samplePortableImportJournal()
			if err := writePortableImportJournal(transactionFD, original); err != nil {
				t.Fatal(err)
			}
			candidate := original
			candidate.State = "ready"
			candidate.PayloadDevice = original.TargetDevice
			candidate.PayloadInode = original.TargetInode + 1
			operations := portableImportJournalWriteOperations{}
			inject(&operations)
			err = writePortableImportJournalWithOperations(transactionFD, candidate, operations)
			if err == nil {
				t.Fatal("injected journal publication failure was ignored")
			}

			got, readErr := readPortableImportJournal(transactionFD, portableImportTransactionPrefix+original.ID)
			newVisible := name == "directory sync"
			want := original
			if newVisible {
				want = candidate
			}
			if readErr != nil || got != want {
				t.Fatalf("visible journal = %#v, error = %v; want %#v", got, readErr, want)
			}

			var next unix.Stat_t
			nextErr := unix.Fstatat(transactionFD, "journal.next", &next, unix.AT_SYMLINK_NOFOLLOW)
			wantNext := name == "atomic rename"
			if wantNext && nextErr != nil {
				t.Fatalf("failed rename should preserve the complete temporary journal for recovery: %v", nextErr)
			}
			if !wantNext && !errors.Is(nextErr, unix.ENOENT) {
				t.Fatalf("unexpected temporary journal after failure: stat error=%v", nextErr)
			}
		})
	}
}

func TestRecoverPortableImportRollsBackUncommittedLayouts(t *testing.T) {
	for _, layout := range []string{"staging", "ready", "swapping-before-exchange", "swapping-after-exchange"} {
		t.Run(layout, func(t *testing.T) {
			manager, app, target, transaction, journal := portableImportRecoveryFixture(t, layout)
			if err := manager.RecoverImports(context.Background()); err != nil {
				t.Fatalf("RecoverImports() error: %v", err)
			}
			entries, err := os.ReadDir(target)
			if err != nil || len(entries) != 0 {
				t.Fatalf("rollback target entries=%v error=%v", entries, err)
			}
			if _, err := os.Lstat(transaction); !os.IsNotExist(err) {
				t.Fatalf("rollback transaction remains: %v", err)
			}
			if app.State != "stopped" {
				t.Fatalf("recovery changed app state: %q", app.State)
			}
			if sibling, err := os.ReadFile(filepath.Join(filepath.Dir(filepath.Dir(target)), "sibling.txt")); err != nil || string(sibling) != "keep sibling" {
				t.Fatalf("recovery changed sibling data=%q error=%v", sibling, err)
			}
			if journal.State == "swapping-after-exchange" {
				if _, err := os.Stat(filepath.Join(target, "imported.txt")); !os.IsNotExist(err) {
					t.Fatalf("uncommitted payload remains at target: %v", err)
				}
			}
		})
	}
}

func TestRecoverPortableImportFinalizesCommittedLayoutsIdempotently(t *testing.T) {
	for _, layout := range []string{"committed", "committed-cleanup-started"} {
		t.Run(layout, func(t *testing.T) {
			manager, _, target, transaction, _ := portableImportRecoveryFixture(t, layout)
			for attempt := 0; attempt < 2; attempt++ {
				if err := manager.RecoverImports(context.Background()); err != nil {
					t.Fatalf("RecoverImports() attempt %d: %v", attempt+1, err)
				}
			}
			data, err := os.ReadFile(filepath.Join(target, "imported.txt"))
			if err != nil || string(data) != "portable payload" {
				t.Fatalf("committed target data=%q error=%v", data, err)
			}
			if _, err := os.Lstat(transaction); !os.IsNotExist(err) {
				t.Fatalf("committed transaction remains: %v", err)
			}
			if sibling, err := os.ReadFile(filepath.Join(filepath.Dir(filepath.Dir(target)), "sibling.txt")); err != nil || string(sibling) != "keep sibling" {
				t.Fatalf("recovery changed sibling data=%q error=%v", sibling, err)
			}
		})
	}
}

func TestRecoverPortableImportPreservesAmbiguousTarget(t *testing.T) {
	manager, _, target, transaction, _ := portableImportRecoveryFixture(t, "swapping-after-exchange")
	if err := os.Rename(target, target+"-foreign"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "foreign.txt"), []byte("preserve"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := manager.RecoverImports(context.Background()); err == nil {
		t.Fatal("recovery accepted an ambiguous target identity")
	}
	data, err := os.ReadFile(filepath.Join(target, "foreign.txt"))
	if err != nil || string(data) != "preserve" {
		t.Fatalf("foreign target data=%q error=%v", data, err)
	}
	if _, err := os.Stat(transaction); err != nil {
		t.Fatalf("ambiguous transaction was not preserved: %v", err)
	}
}

func TestRecoverPortableImportRejectsAndPreservesUnsafeInputs(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*testing.T, *Manager, string, string)
	}{
		{
			name: "changed app digest",
			mutate: func(t *testing.T, manager *Manager, _, _ string) {
				app := manager.Apps.(appReader).app
				app.Digest = "sha256:" + strings.Repeat("f", 64)
				manager.Apps = appReader{app: app}
			},
		},
		{
			name: "running volume attachment",
			mutate: func(t *testing.T, manager *Manager, _, _ string) {
				manager.Executor.(*fakeExecutor).attached = true
			},
		},
		{
			name: "foreign volume labels",
			mutate: func(t *testing.T, manager *Manager, _, _ string) {
				manager.Executor.(*fakeExecutor).wrongLabels = true
			},
		},
		{
			name: "malformed journal",
			mutate: func(t *testing.T, _ *Manager, _, transaction string) {
				if err := os.WriteFile(filepath.Join(transaction, "journal.json"), []byte(`{"schemaVersion":1,`), 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "unexpected transaction child",
			mutate: func(t *testing.T, _ *Manager, _, transaction string) {
				if err := os.WriteFile(filepath.Join(transaction, "foreign.txt"), []byte("preserve"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "non-empty original target",
			mutate: func(t *testing.T, _ *Manager, target, _ string) {
				if err := os.WriteFile(filepath.Join(target, "foreign.txt"), []byte("preserve"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			manager, _, target, transaction, _ := portableImportRecoveryFixture(t, "ready")
			test.mutate(t, &manager, target, transaction)
			if err := manager.RecoverImports(context.Background()); err == nil {
				t.Fatal("unsafe recovery input was accepted")
			}
			if _, err := os.Lstat(transaction); err != nil {
				t.Fatalf("transaction was not preserved: %v", err)
			}
			if test.name == "unexpected transaction child" {
				data, err := os.ReadFile(filepath.Join(transaction, "foreign.txt"))
				if err != nil || string(data) != "preserve" {
					t.Fatalf("unexpected transaction child data=%q error=%v", data, err)
				}
			}
			if test.name == "non-empty original target" {
				data, err := os.ReadFile(filepath.Join(target, "foreign.txt"))
				if err != nil || string(data) != "preserve" {
					t.Fatalf("foreign target data=%q error=%v", data, err)
				}
			}
		})
	}
}

func TestRecoverPortableImportPreservesLegacyUnjournaledStage(t *testing.T) {
	manager, _, _, _, _ := portableImportRecoveryFixture(t, "ready")
	dockerRoot := manager.Executor.(*fakeExecutor).dockerRoot
	legacy := filepath.Join(dockerRoot, "volumes", ".homeos-import-legacy")
	if err := os.Mkdir(legacy, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacy, "payload"), []byte("manual review"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := manager.RecoverImports(context.Background()); err == nil {
		t.Fatal("legacy unjournaled stage was not rejected")
	}
	data, err := os.ReadFile(filepath.Join(legacy, "payload"))
	if err != nil || string(data) != "manual review" {
		t.Fatalf("legacy stage data=%q error=%v", data, err)
	}
}

func TestRecoverPortableImportEnforcesRootServiceAndLockGates(t *testing.T) {
	for _, test := range []struct {
		name   string
		before func(*testing.T, *Manager)
	}{
		{
			name: "root required",
			before: func(_ *testing.T, manager *Manager) {
				manager.EffectiveUID = func() int { return 1000 }
			},
		},
		{
			name: "services inactive",
			before: func(_ *testing.T, manager *Manager) {
				manager.Executor.(*fakeExecutor).activeService = true
			},
		},
		{
			name: "shared restore lock",
			before: func(t *testing.T, manager *Manager) {
				dockerRoot := manager.Executor.(*fakeExecutor).dockerRoot
				lockPath := filepath.Join(dockerRoot, "volumes", ".homeos-apprestore.lock")
				fd, err := unix.Open(lockPath, unix.O_RDWR|unix.O_CREAT|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
				if err != nil {
					t.Fatal(err)
				}
				if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
					unix.Close(fd)
					t.Fatal(err)
				}
				t.Cleanup(func() {
					_ = unix.Flock(fd, unix.LOCK_UN)
					_ = unix.Close(fd)
				})
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			manager, _, _, transaction, _ := portableImportRecoveryFixture(t, "ready")
			test.before(t, &manager)
			if err := manager.RecoverImports(context.Background()); err == nil {
				t.Fatal("recovery bypassed its access or serialization gate")
			}
			if _, err := os.Lstat(transaction); err != nil {
				t.Fatalf("gated recovery changed transaction: %v", err)
			}
		})
	}
}

func TestPortableImportRecoveryProcessExitAfterPayloadRemoval(t *testing.T) {
	if os.Getenv("HOMEOS_PORTABLE_IMPORT_EXIT_CHILD") == "1" {
		manager, _, _, _, _ := portableImportRecoveryFixture(t, "ready")
		markerPath := os.Getenv("HOMEOS_PORTABLE_IMPORT_EXIT_MARKER")
		if markerPath == "" {
			t.Fatal("child marker path is missing")
		}
		executor := manager.Executor.(*fakeExecutor)
		if err := os.WriteFile(markerPath, []byte(executor.dockerRoot), 0o600); err != nil {
			t.Fatal(err)
		}
		manager.importOps.removeTree = func(parentFD int, name string, device, inode uint64) error {
			if err := removeTreeAtExpected(parentFD, name, device, inode); err != nil {
				return err
			}
			if name == "payload" {
				os.Exit(73)
			}
			return nil
		}
		if err := manager.RecoverImports(context.Background()); err != nil {
			t.Fatalf("child recovery returned before injected process exit: %v", err)
		}
		t.Fatal("child recovery did not reach injected process exit")
	}
	if os.Geteuid() != 0 {
		t.Skip("portable import process-exit fixture requires root-owned Docker-style paths")
	}
	markerDir, err := os.MkdirTemp("/run", "homeos-import-exit-marker-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(markerDir)
	markerPath := filepath.Join(markerDir, "docker-root")
	command := exec.Command(os.Args[0], "-test.run=^TestPortableImportRecoveryProcessExitAfterPayloadRemoval$")
	command.Env = append(os.Environ(), "HOMEOS_PORTABLE_IMPORT_EXIT_CHILD=1", "HOMEOS_PORTABLE_IMPORT_EXIT_MARKER="+markerPath)
	output, err := command.CombinedOutput()
	var exitError *exec.ExitError
	if !errors.As(err, &exitError) || exitError.ExitCode() != 73 {
		t.Fatalf("child exit = %v, expected injected code 73; output=%s", err, output)
	}
	dockerRootBytes, err := os.ReadFile(markerPath)
	if err != nil {
		t.Fatalf("child did not publish fixture root: %v; output=%s", err, output)
	}
	dockerRoot := string(dockerRootBytes)
	defer os.RemoveAll(dockerRoot)
	_, stored := backupAppWithExport(t, "stopped")
	manager := testManager(t, stored, &fakeExecutor{dockerRoot: dockerRoot}, &fakeOutputFilesystem{available: 2 << 30})
	if err := manager.RecoverImports(context.Background()); err != nil {
		t.Fatalf("second recovery after process exit: %v", err)
	}
	target := filepath.Join(dockerRoot, "volumes", "homeos_demo_config", "_data", "UserFiles", "Sync")
	entries, err := os.ReadDir(target)
	if err != nil || len(entries) != 0 {
		t.Fatalf("recovered target entries=%v error=%v", entries, err)
	}
	if sibling, err := os.ReadFile(filepath.Join(filepath.Dir(filepath.Dir(target)), "sibling.txt")); err != nil || string(sibling) != "keep sibling" {
		t.Fatalf("process-exit recovery changed sibling=%q error=%v", sibling, err)
	}
	if _, err := os.Stat(filepath.Join(dockerRoot, "volumes", portableImportTransactionPrefix+strings.Repeat("c", 32))); !os.IsNotExist(err) {
		t.Fatalf("transaction remains after second recovery: %v", err)
	}
}

func portableImportRecoveryFixture(t *testing.T, layout string) (Manager, store.App, string, string, portableImportJournal) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("portable import recovery fixtures require root-owned Docker-style paths")
	}
	dockerRoot, err := os.MkdirTemp("/run", "homeos-portable-import-recovery-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dockerRoot) })
	volumesRoot := filepath.Join(dockerRoot, "volumes")
	volumeName := "homeos_demo_config"
	volumeParent := filepath.Join(volumesRoot, volumeName)
	volumeRoot := filepath.Join(volumeParent, "_data")
	target := filepath.Join(volumeRoot, "UserFiles", "Sync")
	for _, directory := range []string{volumesRoot, volumeParent, volumeRoot, filepath.Dir(target), target} {
		if err := os.Mkdir(directory, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(volumeRoot, "sibling.txt"), []byte("keep sibling"), 0o600); err != nil {
		t.Fatal(err)
	}
	var targetStat unix.Stat_t
	if err := unix.Lstat(target, &targetStat); err != nil {
		t.Fatal(err)
	}
	token := strings.Repeat("c", 32)
	transactionName := portableImportTransactionPrefix + token
	transaction := filepath.Join(volumesRoot, transactionName)
	if err := os.Mkdir(transaction, 0o700); err != nil {
		t.Fatal(err)
	}
	payload := filepath.Join(transaction, "payload")
	if err := os.Mkdir(payload, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(payload, "imported.txt"), []byte("portable payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(payload, 0o700); err != nil {
		t.Fatal(err)
	}
	var payloadStat unix.Stat_t
	if err := unix.Lstat(payload, &payloadStat); err != nil {
		t.Fatal(err)
	}
	state := "swapping"
	switch layout {
	case "staging", "ready":
		state = layout
	case "swapping-before-exchange":
		state = "swapping"
	case "swapping-after-exchange", "committed", "committed-cleanup-started":
		if err := unix.Renameat2(unix.AT_FDCWD, payload, unix.AT_FDCWD, target, unix.RENAME_EXCHANGE); err != nil {
			t.Fatal(err)
		}
		state = "swapping"
		if layout == "committed" || layout == "committed-cleanup-started" {
			state = "committed"
		}
		if layout == "committed-cleanup-started" {
			if err := os.Remove(payload); err != nil {
				t.Fatal(err)
			}
		}
	default:
		t.Fatalf("unknown fixture layout %q", layout)
	}
	journal := portableImportJournal{
		SchemaVersion: 1, ID: token, AppID: "demo", AppDigest: "sha256:" + strings.Repeat("a", 64), ExportName: "sync",
		VolumeName: volumeName, DataName: "config", Subpath: "UserFiles/Sync", State: state,
		CreatedAt: time.Now().UTC(), TargetDevice: uint64(targetStat.Dev), TargetInode: targetStat.Ino,
		TargetUID: int(targetStat.Uid), TargetGID: int(targetStat.Gid), TargetMode: targetStat.Mode & 0o777,
		PayloadDevice: uint64(payloadStat.Dev), PayloadInode: payloadStat.Ino,
	}
	txFD, err := unix.Open(transaction, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := writePortableImportJournal(txFD, journal); err != nil {
		unix.Close(txFD)
		t.Fatal(err)
	}
	if err := unix.Close(txFD); err != nil {
		t.Fatal(err)
	}
	_, stored := backupAppWithExport(t, "stopped")
	manifestDigest, err := manifest.Parse(stored.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := manifestDigest.Digest()
	if err != nil {
		t.Fatal(err)
	}
	journal.AppDigest = digest
	stored.Digest = digest
	txFD, err = unix.Open(transaction, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := writePortableImportJournal(txFD, journal); err != nil {
		unix.Close(txFD)
		t.Fatal(err)
	}
	unix.Close(txFD)
	executor := &fakeExecutor{dockerRoot: dockerRoot}
	manager := testManager(t, stored, executor, &fakeOutputFilesystem{available: 2 << 30})
	return manager, stored, target, transaction, journal
}

func samplePortableImportJournal() portableImportJournal {
	return portableImportJournal{
		SchemaVersion: 1, ID: strings.Repeat("a", 32), AppID: "demo", AppDigest: "sha256:" + strings.Repeat("b", 64), ExportName: "sync",
		VolumeName: "homeos_demo_config", DataName: "config", Subpath: "UserFiles/Sync", State: "staging",
		CreatedAt: time.Now().UTC(), TargetDevice: 1, TargetInode: 2,
	}
}
