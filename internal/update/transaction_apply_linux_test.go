//go:build linux

package update

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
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
	"homeos/internal/runtime/compose"
	"homeos/internal/store"
)

func TestApplyCommitsOnlyAfterReadyAndStopped(t *testing.T) {
	ctx := context.Background()
	manager, database, backups, executor, transaction := newApplyHarness(t, false)
	defer database.Close()

	if err := manager.Apply(ctx, transaction.ID, store.AuditEvent{ActorSubject: "local-root", Action: "app.update"}); err != nil {
		t.Fatal(err)
	}
	app, err := database.GetApp(ctx, transaction.AppID)
	if err != nil {
		t.Fatal(err)
	}
	if app.Version != transaction.NewVersion || app.Digest != transaction.NewDigest || app.State != "stopped" {
		t.Fatalf("committed app = %#v", app)
	}
	updated, err := database.GetAppUpdateTransaction(ctx, transaction.ID)
	if err != nil || updated.Phase != "committed" {
		t.Fatalf("committed transaction = %#v, %v", updated, err)
	}
	if backups.checkCalls != 1 || backups.restoreCalls != 0 || executor.upCalls != 1 || executor.stopCalls != 1 {
		t.Fatalf("apply work counts: backups=%#v executor=%#v", backups, executor)
	}
	journ, err := ReadJournal(manager.JournalRoot, transaction.ID)
	if err != nil || journ.Phase != "committed" {
		t.Fatalf("final journal = %#v, %v", journ, err)
	}
}

func TestApplyHealthFailureRestoresSnapshotAndOldManifest(t *testing.T) {
	ctx := context.Background()
	manager, database, backups, executor, transaction := newApplyHarness(t, true)
	defer database.Close()

	err := manager.Apply(ctx, transaction.ID, store.AuditEvent{ActorSubject: "local-root", Action: "app.update"})
	if err == nil || !strings.Contains(err.Error(), "previous app and data were restored") {
		t.Fatalf("Apply() error = %v", err)
	}
	app, err := database.GetApp(ctx, transaction.AppID)
	if err != nil {
		t.Fatal(err)
	}
	if app.Version != transaction.OldVersion || app.Digest != transaction.OldDigest || app.State != "stopped" {
		t.Fatalf("rolled-back app = %#v", app)
	}
	updated, err := database.GetAppUpdateTransaction(ctx, transaction.ID)
	if err != nil || updated.Phase != "rolled-back" {
		t.Fatalf("rolled-back transaction = %#v, %v", updated, err)
	}
	if backups.checkCalls != 1 || backups.restoreCalls != 1 || executor.upCalls != 2 || executor.stopCalls != 2 {
		t.Fatalf("rollback work counts: backups=%#v executor=%#v", backups, executor)
	}
	journ, err := ReadJournal(manager.JournalRoot, transaction.ID)
	if err != nil || journ.Phase != "rolled-back" {
		t.Fatalf("final journal = %#v, %v", journ, err)
	}
}

func TestApplyCommitFailureLeavesStoppedRuntimeHeldForReconciliation(t *testing.T) {
	ctx := context.Background()
	manager, database, _, executor, transaction := newApplyHarness(t, false)
	defer database.Close()
	manager.Repository = commitFailUpdateRepository{Store: database}

	err := manager.Apply(ctx, transaction.ID, store.AuditEvent{ActorSubject: "local-root", Action: "app.update"})
	if err == nil || !strings.Contains(err.Error(), "root-local reconciliation") {
		t.Fatalf("Apply() commit failure = %v", err)
	}
	app, err := database.GetApp(ctx, transaction.AppID)
	if err != nil || app.Version != transaction.OldVersion || app.Digest != transaction.OldDigest || app.State != "stopped" {
		t.Fatalf("commit failure changed installed app metadata: %#v, %v", app, err)
	}
	held, err := database.GetAppUpdateTransaction(ctx, transaction.ID)
	if err != nil || held.Phase != "needs-reconciliation" {
		t.Fatalf("commit failure was not durably held: %#v, %v", held, err)
	}
	journal, err := ReadJournal(manager.JournalRoot, transaction.ID)
	if err != nil || journal.Phase != "needs-reconciliation" {
		t.Fatalf("commit failure journal is not held: %#v, %v", journal, err)
	}
	if executor.state != "exited" || executor.upCalls != 1 || executor.stopCalls != 1 {
		t.Fatalf("commit failure should leave the staged target stopped: executor=%#v", executor)
	}
}

func TestReconcileRollbackRestoresAndHealthChecksOldVersion(t *testing.T) {
	ctx := context.Background()
	manager, database, backups, executor, transaction := newApplyHarness(t, false)
	defer database.Close()

	// Model a process exit after the target was started but before the durable
	// transaction reached its commit point. Recovery must be an explicit choice.
	executor.state = "running"
	if err := database.SetAppUpdatePhase(ctx, transaction.ID, "needs-reconciliation", "simulated interrupted apply"); err != nil {
		t.Fatal(err)
	}
	transaction.Phase = "needs-reconciliation"
	if err := UpdateJournalPhase(manager.JournalRoot, transaction, transaction.Phase); err != nil {
		t.Fatal(err)
	}

	err := manager.ReconcileRollback(ctx, transaction.ID, store.AuditEvent{ActorSubject: "local-root", Action: "app.update"})
	if err != nil {
		t.Fatalf("ReconcileRollback() error = %v", err)
	}
	app, err := database.GetApp(ctx, transaction.AppID)
	if err != nil {
		t.Fatal(err)
	}
	if app.Version != transaction.OldVersion || app.Digest != transaction.OldDigest || app.State != "stopped" {
		t.Fatalf("reconciled app = %#v", app)
	}
	updated, err := database.GetAppUpdateTransaction(ctx, transaction.ID)
	if err != nil || updated.Phase != "rolled-back" {
		t.Fatalf("reconciled transaction = %#v, %v", updated, err)
	}
	if backups.restoreCalls != 1 || executor.upCalls != 1 || executor.stopCalls != 2 {
		t.Fatalf("reconciliation work counts: backups=%#v executor=%#v", backups, executor)
	}
	journ, err := ReadJournal(manager.JournalRoot, transaction.ID)
	if err != nil || journ.Phase != "rolled-back" {
		t.Fatalf("reconciled journal = %#v, %v", journ, err)
	}
}

func TestReconcileRollbackVerifiesSnapshotBeforeComposeMutation(t *testing.T) {
	ctx := context.Background()
	manager, database, backups, executor, transaction := newApplyHarness(t, false)
	defer database.Close()

	executor.state = "running"
	if err := database.SetAppUpdatePhase(ctx, transaction.ID, "needs-reconciliation", "simulated interrupted apply"); err != nil {
		t.Fatal(err)
	}
	transaction.Phase = "needs-reconciliation"
	if err := UpdateJournalPhase(manager.JournalRoot, transaction, transaction.Phase); err != nil {
		t.Fatal(err)
	}
	backups.verifyErr = errors.New("invalid creator signature")

	err := manager.ReconcileRollback(ctx, transaction.ID, store.AuditEvent{ActorSubject: "local-root", Action: "app.update"})
	if err == nil || !strings.Contains(err.Error(), "snapshot failed verification") {
		t.Fatalf("ReconcileRollback() error = %v", err)
	}
	if executor.upCalls != 0 || executor.stopCalls != 0 || backups.restoreCalls != 0 {
		t.Fatalf("invalid snapshot caused rollback mutations: executor=%#v backups=%#v", executor, backups)
	}
}

func TestApplyProcessExitAfterComposeUpRequiresAndCompletesExplicitRollback(t *testing.T) {
	root, err := os.MkdirTemp("/root", "homeos-update-process-crash-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	manager, database, backups, executor, transaction := newApplyHarnessInRoot(t, false, root)
	defer database.Close()
	publicKey := base64.RawStdEncoding.EncodeToString(manager.TrustedKeys[0].Public)
	command := exec.Command(os.Args[0], "-test.run=^TestApplyCrashChildProcess$")
	command.Env = append(os.Environ(),
		"HOMEOS_UPDATE_CRASH_DATABASE="+filepath.Join(root, "homeos.db"),
		"HOMEOS_UPDATE_CRASH_CACHE="+manager.CatalogCacheDir,
		"HOMEOS_UPDATE_CRASH_JOURNAL="+manager.JournalRoot,
		"HOMEOS_UPDATE_CRASH_PROJECT="+manager.Compose.ProjectRoot,
		"HOMEOS_UPDATE_CRASH_PUBLIC_KEY="+publicKey,
		"HOMEOS_UPDATE_CRASH_TRANSACTION="+transaction.ID)
	output, childErr := command.CombinedOutput()
	var exitErr *exec.ExitError
	if !errors.As(childErr, &exitErr) || exitErr.ExitCode() != 73 {
		t.Fatalf("apply crash child exit = %v, output=%s", childErr, output)
	}
	interrupted, err := database.GetAppUpdateTransaction(context.Background(), transaction.ID)
	if err != nil || interrupted.Phase != "applying" {
		t.Fatalf("interrupted transaction = %#v, %v", interrupted, err)
	}
	journal, err := ReadJournal(manager.JournalRoot, transaction.ID)
	if err != nil || journal.Phase != "applying" {
		t.Fatalf("interrupted journal = %#v, %v", journal, err)
	}
	stageRoot := filepath.Join(manager.JournalRoot, transaction.ID, "target-project")
	if info, err := os.Stat(stageRoot); err != nil || !info.IsDir() {
		t.Fatalf("staged project after process exit: info=%v err=%v", info, err)
	}
	changed, err := database.MarkInterruptedAppUpdatesForReconciliation(context.Background(), 100)
	if err != nil || changed != 1 {
		t.Fatalf("startup recovery changed=%d err=%v", changed, err)
	}
	interrupted, err = database.GetAppUpdateTransaction(context.Background(), transaction.ID)
	if err != nil || interrupted.Phase != "needs-reconciliation" {
		t.Fatalf("startup-held transaction = %#v, %v", interrupted, err)
	}
	executor.state = "running" // Model Compose state that outlives the crashed process.
	if err := manager.ReconcileRollback(context.Background(), transaction.ID, store.AuditEvent{ActorSubject: "local-root", Action: "app.update"}); err != nil {
		t.Fatalf("ReconcileRollback() after subprocess exit: %v", err)
	}
	app, err := database.GetApp(context.Background(), transaction.AppID)
	if err != nil || app.Version != transaction.OldVersion || app.Digest != transaction.OldDigest || app.State != "stopped" {
		t.Fatalf("recovered installed app = %#v, %v", app, err)
	}
	completed, err := database.GetAppUpdateTransaction(context.Background(), transaction.ID)
	if err != nil || completed.Phase != "rolled-back" {
		t.Fatalf("reconciled update = %#v, %v", completed, err)
	}
	journal, err = ReadJournal(manager.JournalRoot, transaction.ID)
	if err != nil || journal.Phase != "rolled-back" || backups.restoreCalls != 1 || executor.upCalls != 1 || executor.stopCalls != 2 {
		t.Fatalf("recovery state: journal=%#v err=%v backups=%#v executor=%#v", journal, err, backups, executor)
	}
}

func TestApplyProcessExitAfterStagedProjectPublicationRequiresExplicitRollback(t *testing.T) {
	root, err := os.MkdirTemp("/root", "homeos-update-stage-crash-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	manager, database, backups, executor, transaction := newApplyHarnessInRoot(t, false, root)
	defer database.Close()
	publicKey := base64.RawStdEncoding.EncodeToString(manager.TrustedKeys[0].Public)
	command := exec.Command(os.Args[0], "-test.run=^TestApplyCrashChildProcess$")
	command.Env = append(os.Environ(),
		"HOMEOS_UPDATE_CRASH_DATABASE="+filepath.Join(root, "homeos.db"),
		"HOMEOS_UPDATE_CRASH_CACHE="+manager.CatalogCacheDir,
		"HOMEOS_UPDATE_CRASH_JOURNAL="+manager.JournalRoot,
		"HOMEOS_UPDATE_CRASH_PROJECT="+manager.Compose.ProjectRoot,
		"HOMEOS_UPDATE_CRASH_PUBLIC_KEY="+publicKey,
		"HOMEOS_UPDATE_CRASH_TRANSACTION="+transaction.ID,
		"HOMEOS_UPDATE_CRASH_AFTER_PROJECT_PUBLICATION=1")
	output, childErr := command.CombinedOutput()
	var exitErr *exec.ExitError
	if !errors.As(childErr, &exitErr) || exitErr.ExitCode() != 74 {
		t.Fatalf("project publication crash child exit = %v, output=%s", childErr, output)
	}
	interrupted, err := database.GetAppUpdateTransaction(context.Background(), transaction.ID)
	if err != nil || interrupted.Phase != "applying" {
		t.Fatalf("interrupted transaction = %#v, %v", interrupted, err)
	}
	stageRoot := filepath.Join(manager.JournalRoot, transaction.ID, "target-project", transaction.AppID)
	if info, err := os.Stat(filepath.Join(stageRoot, "compose.json")); err != nil || !info.Mode().IsRegular() {
		t.Fatalf("published staged Compose file after process exit: info=%v err=%v", info, err)
	}
	changed, err := database.MarkInterruptedAppUpdatesForReconciliation(context.Background(), 100)
	if err != nil || changed != 1 {
		t.Fatalf("startup recovery changed=%d err=%v", changed, err)
	}
	interrupted, err = database.GetAppUpdateTransaction(context.Background(), transaction.ID)
	if err != nil || interrupted.Phase != "needs-reconciliation" {
		t.Fatalf("startup-held transaction = %#v, %v", interrupted, err)
	}
	if err := manager.ReconcileRollback(context.Background(), transaction.ID, store.AuditEvent{ActorSubject: "local-root", Action: "app.update"}); err != nil {
		t.Fatalf("ReconcileRollback() after staged-project process exit: %v", err)
	}
	app, err := database.GetApp(context.Background(), transaction.AppID)
	if err != nil || app.Version != transaction.OldVersion || app.Digest != transaction.OldDigest || app.State != "stopped" {
		t.Fatalf("recovered installed app = %#v, %v", app, err)
	}
	completed, err := database.GetAppUpdateTransaction(context.Background(), transaction.ID)
	if err != nil || completed.Phase != "rolled-back" || backups.restoreCalls != 1 || executor.upCalls != 1 {
		t.Fatalf("reconciled update = %#v, err=%v backups=%#v executor=%#v", completed, err, backups, executor)
	}
}

func TestApplyProcessExitAfterDatabaseCommitFinalizesJournalOnNextCommand(t *testing.T) {
	root, err := os.MkdirTemp("/root", "homeos-update-commit-crash-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	manager, database, _, _, transaction := newApplyHarnessInRoot(t, false, root)
	defer database.Close()
	publicKey := base64.RawStdEncoding.EncodeToString(manager.TrustedKeys[0].Public)
	command := exec.Command(os.Args[0], "-test.run=^TestApplyCrashChildProcess$")
	command.Env = append(os.Environ(),
		"HOMEOS_UPDATE_CRASH_DATABASE="+filepath.Join(root, "homeos.db"),
		"HOMEOS_UPDATE_CRASH_CACHE="+manager.CatalogCacheDir,
		"HOMEOS_UPDATE_CRASH_JOURNAL="+manager.JournalRoot,
		"HOMEOS_UPDATE_CRASH_PROJECT="+manager.Compose.ProjectRoot,
		"HOMEOS_UPDATE_CRASH_PUBLIC_KEY="+publicKey,
		"HOMEOS_UPDATE_CRASH_TRANSACTION="+transaction.ID,
		"HOMEOS_UPDATE_CRASH_AFTER_COMMIT=1")
	output, childErr := command.CombinedOutput()
	var exitErr *exec.ExitError
	if !errors.As(childErr, &exitErr) || exitErr.ExitCode() != 74 {
		t.Fatalf("commit crash child exit = %v, output=%s", childErr, output)
	}
	committed, err := database.GetAppUpdateTransaction(context.Background(), transaction.ID)
	if err != nil || committed.Phase != "committed" {
		t.Fatalf("durable DB transaction after child exit = %#v, %v", committed, err)
	}
	app, err := database.GetApp(context.Background(), transaction.AppID)
	if err != nil || app.Version != transaction.NewVersion || app.Digest != transaction.NewDigest || app.State != "stopped" {
		t.Fatalf("installed app after child exit = %#v, %v", app, err)
	}
	journal, err := ReadJournal(manager.JournalRoot, transaction.ID)
	if err != nil || journal.Phase != "committing" {
		t.Fatalf("journal after database commit crash = %#v, %v", journal, err)
	}
	finalized, err := FinalizeCommittedJournals(context.Background(), database, manager.JournalRoot, 100)
	if err != nil || finalized != 1 {
		t.Fatalf("root-command recovery finalized=%d err=%v", finalized, err)
	}
	journal, err = ReadJournal(manager.JournalRoot, transaction.ID)
	if err != nil || journal.Phase != "committed" {
		t.Fatalf("journal after recovery = %#v, %v", journal, err)
	}
}

func TestApplyProcessExitAfterHealthyTargetStopRequiresExplicitRollback(t *testing.T) {
	root, err := os.MkdirTemp("/root", "homeos-update-healthy-stop-crash-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	manager, database, backups, executor, transaction := newApplyHarnessInRoot(t, false, root)
	defer database.Close()
	publicKey := base64.RawStdEncoding.EncodeToString(manager.TrustedKeys[0].Public)
	command := exec.Command(os.Args[0], "-test.run=^TestApplyCrashChildProcess$")
	command.Env = append(os.Environ(),
		"HOMEOS_UPDATE_CRASH_DATABASE="+filepath.Join(root, "homeos.db"),
		"HOMEOS_UPDATE_CRASH_CACHE="+manager.CatalogCacheDir,
		"HOMEOS_UPDATE_CRASH_JOURNAL="+manager.JournalRoot,
		"HOMEOS_UPDATE_CRASH_PROJECT="+manager.Compose.ProjectRoot,
		"HOMEOS_UPDATE_CRASH_PUBLIC_KEY="+publicKey,
		"HOMEOS_UPDATE_CRASH_TRANSACTION="+transaction.ID,
		"HOMEOS_UPDATE_CRASH_AFTER_STOP=1")
	output, childErr := command.CombinedOutput()
	var exitErr *exec.ExitError
	if !errors.As(childErr, &exitErr) || exitErr.ExitCode() != 75 {
		t.Fatalf("healthy-stop crash child exit = %v, output=%s", childErr, output)
	}
	interrupted, err := database.GetAppUpdateTransaction(context.Background(), transaction.ID)
	if err != nil || interrupted.Phase != "verifying" {
		t.Fatalf("transaction after healthy-stop child exit = %#v, %v", interrupted, err)
	}
	journal, err := ReadJournal(manager.JournalRoot, transaction.ID)
	if err != nil || journal.Phase != "verifying" {
		t.Fatalf("journal after healthy-stop child exit = %#v, %v", journal, err)
	}
	if changed, err := database.MarkInterruptedAppUpdatesForReconciliation(context.Background(), 100); err != nil || changed != 1 {
		t.Fatalf("startup recovery changed=%d err=%v", changed, err)
	}
	// The target is already stopped at this boundary. Explicit rollback still
	// verifies and restores the snapshot before bringing the old version up.
	executor.state = "exited"
	if err := manager.ReconcileRollback(context.Background(), transaction.ID, store.AuditEvent{
		ActorSubject: "local-root", Action: "app.update",
	}); err != nil {
		t.Fatalf("ReconcileRollback() after healthy-stop process exit: %v", err)
	}
	app, err := database.GetApp(context.Background(), transaction.AppID)
	if err != nil || app.Version != transaction.OldVersion || app.Digest != transaction.OldDigest || app.State != "stopped" {
		t.Fatalf("old app after healthy-stop recovery = %#v, %v", app, err)
	}
	completed, err := database.GetAppUpdateTransaction(context.Background(), transaction.ID)
	if err != nil || completed.Phase != "rolled-back" || backups.restoreCalls != 1 {
		t.Fatalf("healthy-stop recovery transaction=%#v backups=%#v err=%v", completed, backups, err)
	}
	journal, err = ReadJournal(manager.JournalRoot, transaction.ID)
	if err != nil || journal.Phase != "rolled-back" {
		t.Fatalf("journal after healthy-stop recovery = %#v, %v", journal, err)
	}
}

func TestRollbackProcessExitDuringSnapshotRestoreCanBeReconciled(t *testing.T) {
	root, err := os.MkdirTemp("/root", "homeos-update-rollback-crash-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	manager, database, backups, executor, transaction := newApplyHarnessInRoot(t, false, root)
	defer database.Close()
	if err := database.SetAppUpdatePhase(context.Background(), transaction.ID, "needs-reconciliation", "simulated interrupted update"); err != nil {
		t.Fatal(err)
	}
	transaction.Phase = "needs-reconciliation"
	if err := UpdateJournalPhase(manager.JournalRoot, transaction, transaction.Phase); err != nil {
		t.Fatal(err)
	}
	publicKey := base64.RawStdEncoding.EncodeToString(manager.TrustedKeys[0].Public)
	command := exec.Command(os.Args[0], "-test.run=^TestApplyCrashChildProcess$")
	command.Env = append(os.Environ(),
		"HOMEOS_UPDATE_CRASH_DATABASE="+filepath.Join(root, "homeos.db"),
		"HOMEOS_UPDATE_CRASH_CACHE="+manager.CatalogCacheDir,
		"HOMEOS_UPDATE_CRASH_JOURNAL="+manager.JournalRoot,
		"HOMEOS_UPDATE_CRASH_PROJECT="+manager.Compose.ProjectRoot,
		"HOMEOS_UPDATE_CRASH_PUBLIC_KEY="+publicKey,
		"HOMEOS_UPDATE_CRASH_TRANSACTION="+transaction.ID,
		"HOMEOS_UPDATE_CRASH_DURING_RESTORE=1")
	output, childErr := command.CombinedOutput()
	var exitErr *exec.ExitError
	if !errors.As(childErr, &exitErr) || exitErr.ExitCode() != 76 {
		t.Fatalf("rollback crash child exit = %v, output=%s", childErr, output)
	}
	interrupted, err := database.GetAppUpdateTransaction(context.Background(), transaction.ID)
	if err != nil || interrupted.Phase != "rolling-back" {
		t.Fatalf("transaction after rollback child exit = %#v, %v", interrupted, err)
	}
	journal, err := ReadJournal(manager.JournalRoot, transaction.ID)
	if err != nil || journal.Phase != "rolling-back" {
		t.Fatalf("journal after rollback child exit = %#v, %v", journal, err)
	}
	if changed, err := database.MarkInterruptedAppUpdatesForReconciliation(context.Background(), 100); err != nil || changed != 1 {
		t.Fatalf("startup recovery changed=%d err=%v", changed, err)
	}
	if err := manager.ReconcileRollback(context.Background(), transaction.ID, store.AuditEvent{
		ActorSubject: "local-root", Action: "app.update",
	}); err != nil {
		t.Fatalf("ReconcileRollback() after restore interruption: %v", err)
	}
	app, err := database.GetApp(context.Background(), transaction.AppID)
	if err != nil || app.Version != transaction.OldVersion || app.Digest != transaction.OldDigest || app.State != "stopped" {
		t.Fatalf("old app after rollback recovery = %#v, %v", app, err)
	}
	completed, err := database.GetAppUpdateTransaction(context.Background(), transaction.ID)
	if err != nil || completed.Phase != "rolled-back" || backups.restoreCalls != 1 {
		t.Fatalf("rollback recovery transaction=%#v backups=%#v err=%v", completed, backups, err)
	}
	journal, err = ReadJournal(manager.JournalRoot, transaction.ID)
	if err != nil || journal.Phase != "rolled-back" {
		t.Fatalf("journal after rollback recovery = %#v, %v", journal, err)
	}
	if executor.state != "exited" {
		t.Fatalf("old runtime final state = %q; want exited/stopped", executor.state)
	}
}

func TestFinalizeCommittedJournalRepairsOnlyDatabaseCommitCrashWindow(t *testing.T) {
	ctx := context.Background()
	manager, database, _, _, transaction := newApplyHarness(t, false)
	defer database.Close()
	for _, phase := range []string{"applying", "verifying", "committing"} {
		if err := database.SetAppUpdatePhase(ctx, transaction.ID, phase, "simulated commit boundary"); err != nil {
			t.Fatal(err)
		}
		transaction.Phase = phase
		if err := UpdateJournalPhase(manager.JournalRoot, transaction, phase); err != nil {
			t.Fatal(err)
		}
	}
	target, err := manifest.Parse(transaction.NewManifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CommitAppUpdate(ctx, transaction.ID, target, store.AuditEvent{
		RequestID: transaction.ID, ActorSubject: "local-root", Action: "app.update", Target: transaction.AppID, Result: "success",
	}); err != nil {
		t.Fatal(err)
	}
	committed, err := database.GetAppUpdateTransaction(ctx, transaction.ID)
	if err != nil || committed.Phase != "committed" {
		t.Fatalf("database commit state = %#v, %v", committed, err)
	}
	finalized, err := FinalizeCommittedJournals(ctx, database, manager.JournalRoot, 100)
	if err != nil || finalized != 1 {
		t.Fatalf("journal recovery finalized=%d err=%v", finalized, err)
	}
	journal, err := ReadJournal(manager.JournalRoot, transaction.ID)
	if err != nil || journal.Phase != "committed" || !sameUpdateIdentity(journal.Transaction, committed) {
		t.Fatalf("recovered journal = %#v, %v", journal, err)
	}
	finalized, err = FinalizeCommittedJournals(ctx, database, manager.JournalRoot, 100)
	if err != nil || finalized != 0 {
		t.Fatalf("idempotent journal recovery finalized=%d err=%v", finalized, err)
	}
}

func TestFinalizeCommittedJournalLeavesUnexpectedPhaseUntouched(t *testing.T) {
	ctx := context.Background()
	manager, database, _, _, transaction := newApplyHarness(t, false)
	defer database.Close()
	for _, phase := range []string{"applying", "verifying", "committing"} {
		if err := database.SetAppUpdatePhase(ctx, transaction.ID, phase, "simulated commit boundary"); err != nil {
			t.Fatal(err)
		}
		transaction.Phase = phase
		if err := UpdateJournalPhase(manager.JournalRoot, transaction, phase); err != nil {
			t.Fatal(err)
		}
	}
	target, err := manifest.Parse(transaction.NewManifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CommitAppUpdate(ctx, transaction.ID, target, store.AuditEvent{
		RequestID: transaction.ID, ActorSubject: "local-root", Action: "app.update", Target: transaction.AppID, Result: "success",
	}); err != nil {
		t.Fatal(err)
	}
	// A committed database record paired with a journal in an earlier phase
	// is outside the one known crash window and must not be silently rewritten.
	if err := UpdateJournalPhase(manager.JournalRoot, transaction, "verifying"); err != nil {
		t.Fatal(err)
	}
	finalized, err := FinalizeCommittedJournals(ctx, database, manager.JournalRoot, 100)
	if err == nil || finalized != 0 {
		t.Fatalf("unexpected journal phase recovery finalized=%d err=%v", finalized, err)
	}
	journal, readErr := ReadJournal(manager.JournalRoot, transaction.ID)
	if readErr != nil || journal.Phase != "verifying" {
		t.Fatalf("unexpected journal was changed: %#v, %v", journal, readErr)
	}
}

func TestApplyCrashChildProcess(t *testing.T) {
	databasePath := os.Getenv("HOMEOS_UPDATE_CRASH_DATABASE")
	if databasePath == "" {
		return
	}
	ctx := context.Background()
	database, err := store.Open(ctx, databasePath)
	if err != nil {
		t.Fatalf("open child update database: %v", err)
	}
	defer database.Close()
	tx, err := database.GetAppUpdateTransaction(ctx, os.Getenv("HOMEOS_UPDATE_CRASH_TRANSACTION"))
	if err != nil {
		t.Fatalf("read child transaction: %v", err)
	}
	publicKey, err := base64.RawStdEncoding.DecodeString(os.Getenv("HOMEOS_UPDATE_CRASH_PUBLIC_KEY"))
	if err != nil || len(publicKey) != ed25519.PublicKeySize {
		t.Fatalf("decode child public key: %v", err)
	}
	verification := appbackup.Verification{AppID: tx.AppID, AppDigest: tx.OldDigest, BackupDigest: tx.BackupDigest, Volumes: 1}
	var repository UpdateRepository = database
	var executor compose.Executor = exitOnComposeUpExecutor{}
	backups := BackupManager(&fakeUpdateBackups{path: tx.BackupPath, verification: verification})
	if os.Getenv("HOMEOS_UPDATE_CRASH_AFTER_COMMIT") == "1" {
		repository = exitAfterCommitRepository{Store: database}
		executor = &fakeApplyExecutor{}
	} else if os.Getenv("HOMEOS_UPDATE_CRASH_AFTER_STOP") == "1" {
		executor = exitOnComposeStopExecutor{}
	} else if os.Getenv("HOMEOS_UPDATE_CRASH_AFTER_PROJECT_PUBLICATION") == "1" {
		executor = exitAfterComposeConfigExecutor{}
	} else if os.Getenv("HOMEOS_UPDATE_CRASH_DURING_RESTORE") == "1" {
		executor = &fakeApplyExecutor{}
		backups = exitDuringRestoreBackupManager{fakeUpdateBackups: &fakeUpdateBackups{path: tx.BackupPath, verification: verification}}
	}
	manager := Manager{
		Repository: repository, Backups: backups,
		TrustedKeys:     []catalog.TrustedKey{{SourceID: tx.SourceID, Public: ed25519.PublicKey(publicKey)}},
		CatalogCacheDir: os.Getenv("HOMEOS_UPDATE_CRASH_CACHE"), JournalRoot: os.Getenv("HOMEOS_UPDATE_CRASH_JOURNAL"),
		RequireInactive: func(context.Context) error { return nil }, EffectiveUID: func() int { return 0 },
		Now:     func() time.Time { return time.Now().UTC() },
		Compose: compose.Runner{Binary: "/usr/bin/docker", ProjectRoot: os.Getenv("HOMEOS_UPDATE_CRASH_PROJECT"), Executor: executor},
	}
	if os.Getenv("HOMEOS_UPDATE_CRASH_DURING_RESTORE") == "1" {
		_ = manager.ReconcileRollback(ctx, tx.ID, store.AuditEvent{ActorSubject: "local-root", Action: "app.update"})
	} else {
		_ = manager.Apply(ctx, tx.ID, store.AuditEvent{ActorSubject: "local-root", Action: "app.update"})
	}
	t.Fatal("child apply returned instead of terminating at Compose up")
}

type exitOnComposeUpExecutor struct{}

type exitAfterComposeConfigExecutor struct{}

func (exitAfterComposeConfigExecutor) Run(_ context.Context, _, _ string, args ...string) ([]byte, error) {
	for _, arg := range args {
		if arg == "config" {
			os.Exit(74)
		}
	}
	return nil, errors.New("unexpected Compose command before staged project publication crash")
}

type exitOnComposeStopExecutor struct{}

func (exitOnComposeStopExecutor) Run(_ context.Context, _, _ string, args ...string) ([]byte, error) {
	for _, arg := range args {
		switch arg {
		case "config":
			return nil, nil
		case "up":
			return nil, nil
		case "ps":
			return json.Marshal([]compose.ServiceStatus{{Service: "web", State: "running", Health: "healthy"}})
		case "stop":
			os.Exit(75)
		}
	}
	return nil, errors.New("unexpected Compose command in healthy-stop crash child")
}

func (exitOnComposeUpExecutor) Run(_ context.Context, _, _ string, args ...string) ([]byte, error) {
	for _, arg := range args {
		if arg == "up" {
			os.Exit(73)
		}
		if arg == "config" {
			return nil, nil
		}
	}
	return nil, errors.New("unexpected Compose command in crash child")
}

func newApplyHarness(t *testing.T, failTargetHealth bool) (Manager, *store.Store, *fakeUpdateBackups, *fakeApplyExecutor, store.AppUpdateTransaction) {
	t.Helper()
	if os.Geteuid() != 0 {
			t.Skip("app update transaction integration requires root-owned journal paths")
	}
	root, err := os.MkdirTemp("/root", "homeos-update-apply-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	return newApplyHarnessInRoot(t, failTargetHealth, root)
}

func newApplyHarnessInRoot(t *testing.T, failTargetHealth bool, root string) (Manager, *store.Store, *fakeUpdateBackups, *fakeApplyExecutor, store.AppUpdateTransaction) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("app update transaction integration requires root-owned journal paths")
	}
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
	indexBytes, err := catalog.SignIndex([]catalog.IndexEntry{entry}, "homeos-default", 5, privateKey, now, now.Add(30*time.Minute))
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
	if err := os.Mkdir(cache, 0o700); err != nil {
		database.Close()
		t.Fatal(err)
	}
	verifier, err := catalog.NewVerifier([]catalog.TrustedKey{{SourceID: "homeos-default", Public: publicKey}})
	if err != nil {
		database.Close()
		t.Fatal(err)
	}
	if _, err := catalog.ImportBundle(ctx, bundle, cache, verifier, database, now); err != nil {
		database.Close()
		t.Fatal(err)
	}
	journalRoot := filepath.Join(root, "journal")
	if err := os.Mkdir(journalRoot, 0o700); err != nil {
		database.Close()
		t.Fatal(err)
	}
	backupDigest := "sha256:" + strings.Repeat("e", 64)
	backups := &fakeUpdateBackups{path: "/root/protected-backups/demo-apply-test", verification: appbackup.Verification{
		AppID: installed.ID, AppDigest: installed.Digest, BackupDigest: backupDigest, Volumes: 1,
	}}
	executor := &fakeApplyExecutor{failTargetHealth: failTargetHealth}
	projectRoot := filepath.Join(root, "projects")
	manager := Manager{
		Repository: database, Backups: backups,
		TrustedKeys:     []catalog.TrustedKey{{SourceID: "homeos-default", Public: publicKey}},
		CatalogCacheDir: cache, BackupDirectory: "/root/protected-backups", JournalRoot: journalRoot,
		RequireInactive: func(context.Context) error { return nil }, EffectiveUID: func() int { return 0 },
		Now:          func() time.Time { return now.Add(time.Minute) },
		ReadyTimeout: time.Second, PollInterval: time.Millisecond,
		Compose: compose.Runner{Binary: "/usr/bin/docker", ProjectRoot: projectRoot, Executor: executor},
	}
	transaction, err := manager.Prepare(ctx, CandidateInput{SourceID: "homeos-default", AppID: "demo", Version: "1.3.0"})
	if err != nil {
		database.Close()
		t.Fatal(err)
	}
	return manager, database, backups, executor, transaction
}

type fakeApplyExecutor struct {
	state            string
	upCalls          int
	stopCalls        int
	failTargetHealth bool
	failNextHealth   bool
}

type commitFailUpdateRepository struct{ *store.Store }

type exitAfterCommitRepository struct{ *store.Store }

type exitDuringRestoreBackupManager struct{ *fakeUpdateBackups }

func (b exitDuringRestoreBackupManager) Restore(context.Context, string, string) error {
	os.Exit(76)
	return nil
}

func (r exitAfterCommitRepository) CommitAppUpdate(ctx context.Context, transactionID string, app manifest.Manifest, event store.AuditEvent) error {
	if err := r.Store.CommitAppUpdate(ctx, transactionID, app, event); err != nil {
		return err
	}
	os.Exit(74)
	return nil
}

func (commitFailUpdateRepository) CommitAppUpdate(context.Context, string, manifest.Manifest, store.AuditEvent) error {
	return errors.New("injected commit and audit failure")
}

func (e *fakeApplyExecutor) Run(_ context.Context, _, _ string, args ...string) ([]byte, error) {
	operation := ""
	for _, arg := range args {
		switch arg {
		case "config", "up", "stop", "down", "ps":
			operation = arg
		}
	}
	switch operation {
	case "config":
		return nil, nil
	case "up":
		e.upCalls++
		e.state = "running"
		if e.failTargetHealth && e.upCalls == 1 {
			e.failNextHealth = true
		}
		return nil, nil
	case "stop":
		e.stopCalls++
		e.state = "exited"
		return nil, nil
	case "down":
		e.state = ""
		return nil, nil
	case "ps":
		if e.state == "" {
			return nil, nil
		}
		health := "healthy"
		if e.failNextHealth {
			health = "unhealthy"
			e.failNextHealth = false
		}
		var raw []byte
		var err error
		if e.state == "exited" {
			raw, err = json.Marshal([]compose.ServiceStatus{{Service: "web", State: "exited"}})
		} else {
			raw, err = json.Marshal([]compose.ServiceStatus{{Service: "web", State: "running", Health: health}})
		}
		return raw, err
	default:
		return nil, errors.New("unexpected Compose operation in update test")
	}
}
