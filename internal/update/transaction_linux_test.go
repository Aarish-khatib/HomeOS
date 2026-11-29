//go:build linux

package update

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"homeos/internal/appbackup"
	"homeos/internal/catalog"
	"homeos/internal/manifest"
	"homeos/internal/store"
)

func TestPrepareCreatesVerifiedSnapshotClaimAndJournalBeforeApply(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("transaction journal integration requires root-owned paths")
	}
	ctx, manager, database, backups, installed := newPrepareHarness(t)
	defer database.Close()
	projectExecutor := &countingUpdateComposeExecutor{}
	manager.Compose.Executor = projectExecutor
	backupDigest := "sha256:" + strings.Repeat("f", 64)
	transaction, err := manager.Prepare(ctx, CandidateInput{SourceID: "homeos-default", AppID: "demo", Version: "1.3.0"})
	if err != nil {
		t.Fatal(err)
	}
	if transaction.Phase != "snapshotted" || transaction.OldDigest != installed.Digest || transaction.NewVersion != "1.3.0" || transaction.BackupDigest != backupDigest {
		t.Fatalf("prepared transaction = %#v", transaction)
	}
	journal, err := ReadJournal(manager.JournalRoot, transaction.ID)
	if err != nil || journal.Phase != "snapshotted" || journal.Transaction.IndexGeneration != 4 {
		t.Fatalf("prepared journal = %#v, %v", journal, err)
	}
	if _, err := database.GetActiveAppUpdate(ctx, "demo"); err != nil {
		t.Fatalf("prepared update claim is missing: %v", err)
	}
	if backups.createCalls != 1 || backups.verifyCalls != 1 || backups.restoreCalls != 0 {
		t.Fatalf("backup calls = %#v", backups)
	}
	if projectExecutor.calls != 0 {
		t.Fatalf("preparation invoked the app Compose project executor %d times", projectExecutor.calls)
	}
}

func TestPrepareRejectsUnverifiedSnapshotsWithoutClaimingApp(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("transaction journal integration requires root-owned paths")
	}
	for _, test := range []struct {
		name         string
		createErr    error
		verifyErr    error
		verification func(store.App) appbackup.Verification
	}{
		{name: "snapshot creation fails", createErr: errors.New("snapshot creation failed")},
		{name: "snapshot signature fails", verifyErr: errors.New("creator signature is invalid")},
		{name: "wrong app binding", verification: func(app store.App) appbackup.Verification {
			return validUpdateVerification(app, func(v *appbackup.Verification) { v.AppID = "other-app" })
		}},
		{name: "wrong installed digest", verification: func(app store.App) appbackup.Verification {
			return validUpdateVerification(app, func(v *appbackup.Verification) { v.AppDigest = "sha256:" + strings.Repeat("a", 64) })
		}},
		{name: "no persistent volumes", verification: func(app store.App) appbackup.Verification {
			return validUpdateVerification(app, func(v *appbackup.Verification) { v.Volumes = 0 })
		}},
		{name: "malformed backup digest", verification: func(app store.App) appbackup.Verification {
			return validUpdateVerification(app, func(v *appbackup.Verification) { v.BackupDigest = "not-a-digest" })
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, manager, database, backups, installed := newPrepareHarness(t)
			defer database.Close()
			projectExecutor := &countingUpdateComposeExecutor{}
			manager.Compose.Executor = projectExecutor
			backups.createErr = test.createErr
			if test.verification != nil {
				backups.verification = test.verification(installed)
			}
			if test.verifyErr != nil {
				backups.verifyErr = test.verifyErr
			}
			if _, err := manager.Prepare(ctx, CandidateInput{SourceID: "homeos-default", AppID: "demo", Version: "1.3.0"}); err == nil {
				t.Fatal("Prepare accepted a failed or unbound snapshot")
			}
			current, err := database.GetApp(ctx, installed.ID)
			if err != nil || current.Digest != installed.Digest || current.State != "stopped" {
				t.Fatalf("failed prepare changed installed app: %#v, %v", current, err)
			}
			if _, err := database.GetActiveAppUpdate(ctx, installed.ID); err == nil {
				t.Fatal("failed snapshot preparation reserved the app")
			}
			entries, err := os.ReadDir(manager.JournalRoot)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 1 || entries[0].Name() != "update.lock" {
				t.Fatalf("failed prepare left transaction journal state: %v", entries)
			}
			wantVerifyCalls := 1
			if test.createErr != nil {
				wantVerifyCalls = 0
			}
			if backups.createCalls != 1 || backups.verifyCalls != wantVerifyCalls || backups.restoreCalls != 0 {
				t.Fatalf("backup activity = %#v", backups)
			}
			if projectExecutor.calls != 0 {
				t.Fatalf("failed preparation invoked the app Compose project executor %d times", projectExecutor.calls)
			}
		})
	}
}

func TestPrepareProcessExitAfterSnapshotPublicationLeavesNoClaim(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("transaction journal integration requires root-owned paths")
	}
	root := t.TempDir()
	ctx, manager, database, _, installed := newPrepareHarnessInRoot(t, root)
	defer database.Close()
	backupDirectory := filepath.Join(root, "backups")
	if err := os.Mkdir(backupDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	manager.BackupDirectory = backupDirectory
	publicKey := base64.RawStdEncoding.EncodeToString(manager.TrustedKeys[0].Public)
	command := exec.Command(os.Args[0], "-test.run=^TestPrepareCrashChildProcess$")
	command.Env = append(os.Environ(),
		"HOMEOS_PREPARE_CRASH_DATABASE="+filepath.Join(root, "homeos.db"),
		"HOMEOS_PREPARE_CRASH_CACHE="+manager.CatalogCacheDir,
		"HOMEOS_PREPARE_CRASH_BACKUPS="+backupDirectory,
		"HOMEOS_PREPARE_CRASH_JOURNAL="+manager.JournalRoot,
		"HOMEOS_PREPARE_CRASH_PUBLIC_KEY="+publicKey)
	output, childErr := command.CombinedOutput()
	var exitErr *exec.ExitError
	if !errors.As(childErr, &exitErr) || exitErr.ExitCode() != 72 {
		t.Fatalf("snapshot publication crash child exit = %v, output=%s", childErr, output)
	}
	if _, err := os.Stat(filepath.Join(backupDirectory, "demo-before-update", "snapshot.complete")); err != nil {
		t.Fatalf("published snapshot marker after process exit: %v", err)
	}
	current, err := database.GetApp(ctx, installed.ID)
	if err != nil || current.Digest != installed.Digest || current.State != "stopped" {
		t.Fatalf("snapshot crash changed installed app: %#v, %v", current, err)
	}
	if _, err := database.GetActiveAppUpdate(ctx, installed.ID); err == nil {
		t.Fatal("snapshot-only crash left an app update claim")
	}
	entries, err := os.ReadDir(manager.JournalRoot)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "update.lock" {
		t.Fatalf("snapshot-only crash left transaction journal state: %v", entries)
	}
}

func TestPrepareCrashChildProcess(t *testing.T) {
	databasePath := os.Getenv("HOMEOS_PREPARE_CRASH_DATABASE")
	if databasePath == "" {
		return
	}
	ctx := context.Background()
	database, err := store.Open(ctx, databasePath)
	if err != nil {
		t.Fatalf("open child prepare database: %v", err)
	}
	defer database.Close()
	publicKey, err := base64.RawStdEncoding.DecodeString(os.Getenv("HOMEOS_PREPARE_CRASH_PUBLIC_KEY"))
	if err != nil || len(publicKey) != ed25519.PublicKeySize {
		t.Fatalf("decode child public key: %v", err)
	}
	manager := Manager{
		Repository: database, Backups: exitAfterSnapshotPublicationBackups{},
		TrustedKeys:     []catalog.TrustedKey{{SourceID: "homeos-default", Public: ed25519.PublicKey(publicKey)}},
		CatalogCacheDir: os.Getenv("HOMEOS_PREPARE_CRASH_CACHE"), BackupDirectory: os.Getenv("HOMEOS_PREPARE_CRASH_BACKUPS"),
		JournalRoot: os.Getenv("HOMEOS_PREPARE_CRASH_JOURNAL"), RequireInactive: func(context.Context) error { return nil },
		EffectiveUID: func() int { return 0 }, Now: func() time.Time { return time.Now().UTC() },
	}
	if _, err := manager.Prepare(ctx, CandidateInput{SourceID: "homeos-default", AppID: "demo", Version: "1.3.0"}); err != nil {
		t.Fatalf("child prepare before simulated snapshot crash: %v", err)
	}
	t.Fatal("child prepare returned instead of terminating after snapshot publication")
}

type exitAfterSnapshotPublicationBackups struct{}

func (b exitAfterSnapshotPublicationBackups) Create(_ context.Context, appID, outputDir string) (string, error) {
	directory := filepath.Join(outputDir, appID+"-before-update")
	if err := os.Mkdir(directory, 0o700); err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(directory, "snapshot.complete"), []byte("published"), 0o600); err != nil {
		return "", err
	}
	os.Exit(72)
	return directory, nil
}

func (exitAfterSnapshotPublicationBackups) Verify(string) (appbackup.Verification, error) {
	return appbackup.Verification{}, errors.New("verification must not run after simulated process exit")
}

func (exitAfterSnapshotPublicationBackups) Restore(context.Context, string, string) error {
	return errors.New("restore must not run during preparation")
}

type countingUpdateComposeExecutor struct{ calls int }

func (e *countingUpdateComposeExecutor) Run(context.Context, string, string, ...string) ([]byte, error) {
	e.calls++
	return nil, nil
}

func newPrepareHarness(t *testing.T) (context.Context, Manager, *store.Store, *fakeUpdateBackups, store.App) {
	t.Helper()
	return newPrepareHarnessInRoot(t, t.TempDir())
}

func newPrepareHarnessInRoot(t *testing.T, root string) (context.Context, Manager, *store.Store, *fakeUpdateBackups, store.App) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	packageBytes, err := catalog.SignPackage(updateManifest("1.3.0"), "homeos-default", privateKey, now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	entry := catalog.IndexEntry{AppID: "demo", Version: "1.3.0", PackageDigest: updateDigest(packageBytes)}
	indexBytes, err := catalog.SignIndex([]catalog.IndexEntry{entry}, "homeos-default", 4, privateKey, now, now.Add(30*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	bundle := writeUpdateBundle(t, entry, packageBytes, indexBytes)
	database, err := store.Open(ctx, filepath.Join(root, "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	oldManifest, err := manifest.Parse(updateManifest("1.2.3"))
	if err != nil {
		database.Close()
		t.Fatal(err)
	}
	installed, err := database.Install(ctx, oldManifest)
	if err != nil {
		database.Close()
		t.Fatal(err)
	}
	if err := database.SetAppState(ctx, oldManifest.AppID, "stopped", "test setup"); err != nil {
		database.Close()
		t.Fatal(err)
	}
	cache := filepath.Join(root, "cache")
	verifier, err := catalog.NewVerifier([]catalog.TrustedKey{{SourceID: "homeos-default", Public: publicKey}})
	if err != nil {
		database.Close()
		t.Fatal(err)
	}
	if _, err := catalog.ImportBundle(ctx, bundle, cache, verifier, database, now); err != nil {
		database.Close()
		t.Fatal(err)
	}
	journalRoot, err := os.MkdirTemp("/root", "homeos-update-journal-")
	if err != nil {
		database.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(journalRoot) })
	backups := &fakeUpdateBackups{path: "/root/protected-backups/demo-before-update", verification: validUpdateVerification(installed, nil)}
	manager := Manager{Repository: database, Backups: backups, TrustedKeys: []catalog.TrustedKey{{SourceID: "homeos-default", Public: publicKey}},
		CatalogCacheDir: cache, BackupDirectory: "/root/protected-backups", JournalRoot: journalRoot,
		RequireInactive: func(context.Context) error { return nil }, EffectiveUID: func() int { return 0 }, Now: func() time.Time { return now.Add(time.Minute) }}
	return ctx, manager, database, backups, installed
}

func validUpdateVerification(app store.App, mutate func(*appbackup.Verification)) appbackup.Verification {
	verification := appbackup.Verification{AppID: app.ID, AppDigest: app.Digest, BackupDigest: "sha256:" + strings.Repeat("f", 64), Volumes: 1}
	if mutate != nil {
		mutate(&verification)
	}
	return verification
}

type fakeUpdateBackups struct {
	path         string
	verification appbackup.Verification
	createErr    error
	verifyErr    error
	createCalls  int
	verifyCalls  int
	checkCalls   int
	restoreCalls int
}

func (b *fakeUpdateBackups) CheckStopped(context.Context, string) error {
	b.checkCalls++
	return nil
}

func (b *fakeUpdateBackups) Create(_ context.Context, _, _ string) (string, error) {
	b.createCalls++
	return b.path, b.createErr
}

func (b *fakeUpdateBackups) Verify(string) (appbackup.Verification, error) {
	b.verifyCalls++
	return b.verification, b.verifyErr
}

func (b *fakeUpdateBackups) Restore(context.Context, string, string) error {
	b.restoreCalls++
	return nil
}
