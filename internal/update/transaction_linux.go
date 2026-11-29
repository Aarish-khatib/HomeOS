//go:build linux

package update

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"homeos/internal/appbackup"
	"homeos/internal/catalog"
	"homeos/internal/manifest"
	compose "homeos/internal/runtime/compose"
	"homeos/internal/store"
)

type UpdateRepository interface {
	GetApp(context.Context, string) (store.App, error)
	GetCatalogGeneration(context.Context, string) (uint64, string, bool, error)
	AcceptCatalogGeneration(context.Context, string, uint64, string) error
	CreateAppUpdateTransaction(context.Context, store.AppUpdateTransaction) error
	GetAppUpdateTransaction(context.Context, string) (store.AppUpdateTransaction, error)
	SetAppUpdatePhase(context.Context, string, string, string) error
	CommitAppUpdate(context.Context, string, manifest.Manifest, store.AuditEvent) error
	RollbackAppUpdate(context.Context, string, string, store.AuditEvent) error
}

type BackupManager interface {
	Create(context.Context, string, string) (string, error)
	Verify(string) (appbackup.Verification, error)
	Restore(context.Context, string, string) error
}

type LocalBackupManager struct {
	Manager             appbackup.Manager
	AllowUnsignedLegacy bool
}

func (b LocalBackupManager) Create(ctx context.Context, appID, outputDir string) (string, error) {
	if len(b.Manager.SigningKey) == 0 {
		return "", errors.New("app update snapshots require a configured backup signing key")
	}
	return b.Manager.Create(ctx, appID, outputDir)
}

func (b LocalBackupManager) Verify(directory string) (appbackup.Verification, error) {
	var verification appbackup.Verification
	var err error
	if b.Manager.IdentityFile != "" {
		verification, err = appbackup.VerifyWithIdentityAndTrustedKeys(directory, b.Manager.IdentityFile, b.Manager.TrustedKeys)
	} else {
		verification, err = appbackup.VerifyWithTrustedKeys(directory, b.Manager.TrustedKeys)
	}
	if err != nil {
		return appbackup.Verification{}, err
	}
	if !verification.CreatorAuthenticated && (!b.AllowUnsignedLegacy || (verification.SchemaVersion != 2 && verification.SchemaVersion != 3)) {
		return appbackup.Verification{}, errors.New("app update snapshot creator signature is required; only schema-version-2 or schema-version-3 backups can use the explicit legacy override")
	}
	return verification, nil
}

func (b LocalBackupManager) Restore(ctx context.Context, directory, appID string) error {
	b.Manager.RequireSignedBackups = true
	b.Manager.AllowUnsignedLegacy = b.AllowUnsignedLegacy
	return b.Manager.Restore(ctx, directory, appID)
}

func (b LocalBackupManager) CheckStopped(ctx context.Context, appID string) error {
	return b.Manager.CheckStopped(ctx, appID)
}

type Manager struct {
	Repository      UpdateRepository
	Backups         BackupManager
	TrustedKeys     []catalog.TrustedKey
	CatalogCacheDir string
	BackupDirectory string
	JournalRoot     string
	RequireInactive func(context.Context) error
	Compose         compose.Runner
	ReadyTimeout    time.Duration
	PollInterval    time.Duration
	EffectiveUID    func() int
	Now             func() time.Time
}

// Prepare validates a signed target, snapshots stopped volumes, then reserves and journals the app update.
func (m Manager) Prepare(ctx context.Context, input CandidateInput) (store.AppUpdateTransaction, error) {
	if m.Repository == nil || m.Backups == nil || m.RequireInactive == nil || m.CatalogCacheDir == "" || m.BackupDirectory == "" || m.JournalRoot == "" {
		return store.AppUpdateTransaction{}, errors.New("app update manager dependencies are incomplete")
	}
	effectiveUID := m.EffectiveUID
	if effectiveUID == nil {
		effectiveUID = unix.Geteuid
	}
	if effectiveUID() != 0 {
		return store.AppUpdateTransaction{}, errors.New("app update must run as root")
	}
	if err := m.RequireInactive(ctx); err != nil {
		return store.AppUpdateTransaction{}, err
	}
	unlock, err := m.lock()
	if err != nil {
		return store.AppUpdateTransaction{}, err
	}
	defer unlock()
	if err := ctx.Err(); err != nil {
		return store.AppUpdateTransaction{}, err
	}
	now := time.Now()
	if m.Now != nil {
		now = m.Now()
	}
	candidate, err := LoadCandidate(ctx, m.CatalogCacheDir, m.TrustedKeys, m.Repository, input, now)
	if err != nil {
		return store.AppUpdateTransaction{}, err
	}
	current, err := m.Repository.GetApp(ctx, input.AppID)
	if err != nil {
		return store.AppUpdateTransaction{}, fmt.Errorf("read installed app before update: %w", err)
	}
	if err := ValidateUpdate(current, candidate.Package.Manifest, candidate.Package.Digest); err != nil {
		return store.AppUpdateTransaction{}, err
	}
	backupPath, err := m.Backups.Create(ctx, input.AppID, m.BackupDirectory)
	if err != nil {
		return store.AppUpdateTransaction{}, fmt.Errorf("create verified pre-update snapshot: %w", err)
	}
	verification, err := m.Backups.Verify(backupPath)
	if err != nil {
		return store.AppUpdateTransaction{}, fmt.Errorf("verify pre-update snapshot: %w", err)
	}
	if verification.AppID != current.ID || verification.AppDigest != current.Digest || verification.Volumes < 1 || !journalDigest(verification.BackupDigest) {
		return store.AppUpdateTransaction{}, errors.New("pre-update snapshot does not bind to the installed app and its persistent volumes")
	}
	transactionID, err := NewTransactionID()
	if err != nil {
		return store.AppUpdateTransaction{}, err
	}
	newManifestBytes, err := json.Marshal(candidate.Package.Manifest)
	if err != nil {
		return store.AppUpdateTransaction{}, fmt.Errorf("encode verified update manifest: %w", err)
	}
	transaction := store.AppUpdateTransaction{
		ID: transactionID, AppID: current.ID, OldVersion: current.Version, OldDigest: current.Digest, OldManifest: append([]byte(nil), current.Manifest...),
		NewVersion: candidate.Package.Manifest.Version, NewDigest: candidate.Package.Digest, NewManifest: newManifestBytes,
		SourceID: candidate.Index.SourceID, IndexGeneration: candidate.Index.Generation, IndexDigest: candidate.Index.Digest,
		PackageDigest: candidate.PackageDigest, BackupPath: backupPath, BackupDigest: verification.BackupDigest, Phase: "prepared",
	}
	if err := m.Repository.CreateAppUpdateTransaction(ctx, transaction); err != nil {
		return store.AppUpdateTransaction{}, fmt.Errorf("reserve app for update: %w", err)
	}
	if err := CreateJournal(m.JournalRoot, transaction, "prepared"); err != nil {
		_ = m.Repository.SetAppUpdatePhase(context.WithoutCancel(ctx), transaction.ID, "needs-reconciliation", "update transaction journal could not be durably created")
		return store.AppUpdateTransaction{}, fmt.Errorf("create durable update journal: %w", err)
	}
	if err := m.Repository.SetAppUpdatePhase(ctx, transaction.ID, "snapshotted", "verified pre-update data snapshot is ready"); err != nil {
		_ = m.Repository.SetAppUpdatePhase(context.WithoutCancel(ctx), transaction.ID, "needs-reconciliation", "update state could not be durably advanced after snapshot")
		return store.AppUpdateTransaction{}, fmt.Errorf("record verified update snapshot: %w", err)
	}
	transaction.Phase = "snapshotted"
	if err := UpdateJournalPhase(m.JournalRoot, transaction, "snapshotted"); err != nil {
		_ = m.Repository.SetAppUpdatePhase(context.WithoutCancel(ctx), transaction.ID, "needs-reconciliation", "update journal phase could not be durably advanced after snapshot")
		return store.AppUpdateTransaction{}, fmt.Errorf("advance update journal after snapshot: %w", err)
	}
	return m.Repository.GetAppUpdateTransaction(ctx, transaction.ID)
}

// Apply revalidates an explicitly prepared transaction, stages the new Compose
// definition, waits for health, and either commits metadata or restores the
// verified snapshot while the app is stopped.
func (m Manager) Apply(ctx context.Context, transactionID string, audit store.AuditEvent) error {
	if m.Repository == nil || m.Backups == nil || m.RequireInactive == nil || m.CatalogCacheDir == "" || m.JournalRoot == "" || m.Compose.Binary == "" || m.Compose.ProjectRoot == "" {
		return errors.New("app update manager dependencies are incomplete")
	}
	if strings.TrimSpace(transactionID) == "" {
		return errors.New("update transaction ID is required")
	}
	effectiveUID := m.EffectiveUID
	if effectiveUID == nil {
		effectiveUID = unix.Geteuid
	}
	if effectiveUID() != 0 {
		return errors.New("app update must run as root")
	}
	if err := m.RequireInactive(ctx); err != nil {
		return err
	}
	unlock, err := m.lock()
	if err != nil {
		return err
	}
	defer unlock()
	tx, err := m.Repository.GetAppUpdateTransaction(ctx, transactionID)
	if err != nil {
		return fmt.Errorf("load prepared app update: %w", err)
	}
	if tx.Phase != "snapshotted" {
		return fmt.Errorf("update is in phase %q; only a prepared snapshot can be applied automatically", tx.Phase)
	}
	journal, err := ReadJournal(m.JournalRoot, tx.ID)
	if err != nil || journal.Phase != tx.Phase || !sameUpdateIdentity(journal.Transaction, tx) {
		return errors.New("update journal and database do not agree; local reconciliation is required")
	}
	now := time.Now()
	if m.Now != nil {
		now = m.Now()
	}
	candidate, err := LoadCandidate(ctx, m.CatalogCacheDir, m.TrustedKeys, m.Repository, CandidateInput{SourceID: tx.SourceID, AppID: tx.AppID, Version: tx.NewVersion}, now)
	if err != nil || candidate.Package.Digest != tx.NewDigest || candidate.PackageDigest != tx.PackageDigest || candidate.Index.Generation != tx.IndexGeneration || candidate.Index.Digest != tx.IndexDigest {
		return errors.New("the prepared update is no longer backed by the exact accepted signed catalog artifacts")
	}
	current, err := m.Repository.GetApp(ctx, tx.AppID)
	if err != nil || current.Digest != tx.OldDigest || current.State != "stopped" {
		return errors.New("installed app no longer matches the stopped old version in the transaction")
	}
	if err := ValidateUpdate(current, candidate.Package.Manifest, tx.NewDigest); err != nil {
		return err
	}
	checker, ok := m.Backups.(interface {
		CheckStopped(context.Context, string) error
	})
	if !ok {
		return errors.New("app update backup manager cannot recheck live stopped service and volume state")
	}
	if err := checker.CheckStopped(ctx, tx.AppID); err != nil {
		return fmt.Errorf("recheck stopped app and detached managed volumes: %w", err)
	}
	backup, err := m.Backups.Verify(tx.BackupPath)
	if err != nil || backup.AppID != tx.AppID || backup.AppDigest != tx.OldDigest || backup.BackupDigest != tx.BackupDigest || backup.Volumes < 1 {
		return errors.New("the prepared data snapshot failed its transaction binding check")
	}
	oldManifest, err := manifest.Parse(tx.OldManifest)
	if err != nil {
		return errors.New("the transaction's old manifest is invalid")
	}
	if audit.RequestID == "" {
		audit.RequestID = tx.ID
	}
	if audit.ActorSubject == "" {
		audit.ActorSubject = "local-root"
	}
	if audit.Action == "" {
		audit.Action = "app.update"
	}
	if audit.Target == "" {
		audit.Target = tx.AppID
	}
	audit.Result = "success"
	if err := m.advance(ctx, tx, "applying", "applying staged update"); err != nil {
		return err
	}
	stageRoot := filepath.Join(m.JournalRoot, tx.ID, "target-project")
	if err := os.Mkdir(stageRoot, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return m.rollback(ctx, tx, oldManifest, candidate.Package.Manifest, audit, fmt.Errorf("create isolated target project: %w", err), false)
	}
	targetRunner := m.Compose
	targetRunner.ProjectRoot = stageRoot
	if err := targetRunner.Validate(ctx, candidate.Package.Manifest); err != nil {
		return m.rollback(ctx, tx, oldManifest, candidate.Package.Manifest, audit, fmt.Errorf("validate staged Compose project: %w", err), false)
	}
	if _, err := targetRunner.Up(ctx, candidate.Package.Manifest); err != nil {
		return m.rollback(ctx, tx, oldManifest, candidate.Package.Manifest, audit, fmt.Errorf("start updated app: %w", err), false)
	}
	if err := m.advance(ctx, tx, "verifying", "waiting for updated app health checks"); err != nil {
		return m.rollback(ctx, tx, oldManifest, candidate.Package.Manifest, audit, err, false)
	}
	if err := m.waitReady(ctx, targetRunner, candidate.Package.Manifest); err != nil {
		return m.rollback(ctx, tx, oldManifest, candidate.Package.Manifest, audit, err, false)
	}
	if _, err := targetRunner.Stop(ctx, candidate.Package.Manifest); err != nil {
		return m.rollback(ctx, tx, oldManifest, candidate.Package.Manifest, audit, fmt.Errorf("stop verified updated app before commit: %w", err), false)
	}
	status, err := targetRunner.Status(ctx, candidate.Package.Manifest)
	if err != nil || compose.ConfirmTargetState(status, candidate.Package.Manifest, "stopped") != nil {
		return m.hold(ctx, tx, "updated app could not be confirmed fully stopped before metadata commit")
	}
	if err := m.advance(ctx, tx, "committing", "updated app passed health checks and is stopped"); err != nil {
		return err
	}
	if err := m.Repository.CommitAppUpdate(ctx, tx.ID, candidate.Package.Manifest, audit); err != nil {
		return m.hold(ctx, tx, "updated runtime is stopped but database commit failed")
	}
	tx.Phase = "committed"
	if err := UpdateJournalPhase(m.JournalRoot, tx, "committed"); err != nil {
		return fmt.Errorf("update committed but journal finalization failed; inspect transaction %s locally: %w", tx.ID, err)
	}
	return nil
}

// ReconcileRollback is an explicit root-local recovery choice for an update
// held after interruption or an ambiguous runtime/database boundary.
func (m Manager) ReconcileRollback(ctx context.Context, transactionID string, audit store.AuditEvent) error {
	if m.Repository == nil || m.Backups == nil || m.RequireInactive == nil || m.JournalRoot == "" || m.Compose.Binary == "" || m.Compose.ProjectRoot == "" {
		return errors.New("app update manager dependencies are incomplete")
	}
	if m.EffectiveUID != nil && m.EffectiveUID() != 0 || m.EffectiveUID == nil && unix.Geteuid() != 0 {
		return errors.New("app update reconciliation must run as root")
	}
	if err := m.RequireInactive(ctx); err != nil {
		return err
	}
	unlock, err := m.lock()
	if err != nil {
		return err
	}
	defer unlock()
	tx, err := m.Repository.GetAppUpdateTransaction(ctx, transactionID)
	if err != nil {
		return fmt.Errorf("load update for reconciliation: %w", err)
	}
	if tx.Phase != "needs-reconciliation" {
		return fmt.Errorf("update is in phase %q, not needs-reconciliation", tx.Phase)
	}
	journal, err := ReadJournal(m.JournalRoot, tx.ID)
	if err != nil || !sameUpdateIdentity(journal.Transaction, tx) {
		return errors.New("update journal and database do not agree; inspect both before recovery")
	}
	oldManifest, err := manifest.Parse(tx.OldManifest)
	if err != nil {
		return errors.New("stored old app manifest is invalid")
	}
	targetManifest, err := manifest.Parse(tx.NewManifest)
	if err != nil {
		return errors.New("stored target app manifest is invalid")
	}
	if err := ValidateUpdate(store.App{ID: tx.AppID, Publisher: oldManifest.Publisher, Source: oldManifest.Source, Version: tx.OldVersion,
		Digest: tx.OldDigest, State: "stopped", Manifest: tx.OldManifest}, targetManifest, tx.NewDigest); err != nil {
		return fmt.Errorf("stored update transaction failed policy revalidation: %w", err)
	}
	if err := m.RequireInactive(ctx); err != nil {
		return err
	}
	return m.rollback(ctx, tx, oldManifest, targetManifest, audit, errors.New("operator selected rollback during local reconciliation"), true)
}

func (m Manager) rollback(ctx context.Context, tx store.AppUpdateTransaction, oldManifest, target manifest.Manifest, audit store.AuditEvent, cause error, operatorSelected bool) error {
	verification, err := m.Backups.Verify(tx.BackupPath)
	if err != nil || verification.AppID != tx.AppID || verification.AppDigest != tx.OldDigest || verification.BackupDigest != tx.BackupDigest {
		return m.hold(ctx, tx, "pre-update snapshot failed verification during rollback")
	}
	if err := m.Repository.SetAppUpdatePhase(context.WithoutCancel(ctx), tx.ID, "rolling-back", "update failed; restoring verified pre-update snapshot"); err != nil {
		return m.hold(ctx, tx, "failed update could not enter the rollback phase")
	}
	tx.Phase = "rolling-back"
	if err := UpdateJournalPhase(m.JournalRoot, tx, tx.Phase); err != nil {
		return m.hold(ctx, tx, "rollback phase could not be durably journaled")
	}
	if err := m.RequireInactive(context.WithoutCancel(ctx)); err != nil {
		return m.hold(ctx, tx, "HomeOS services became active during update rollback")
	}
	stage := m.Compose
	stage.ProjectRoot = filepath.Join(m.JournalRoot, tx.ID, "target-project")
	_, _ = stage.Stop(context.WithoutCancel(ctx), target)
	status, err := stage.Status(context.WithoutCancel(ctx), target)
	if err != nil || compose.ConfirmTargetState(status, target, "stopped") != nil {
		// Removing only the transaction's Compose containers is safe here: the
		// generated `down` command retains named volumes, which are verified and
		// checked for attachments again by the backup restore path.
		if _, downErr := stage.Remove(context.WithoutCancel(ctx), target); downErr != nil {
			return m.hold(ctx, tx, "updated app services could not be stopped or removed for rollback")
		}
		status, err = stage.Status(context.WithoutCancel(ctx), target)
		if err != nil || compose.ConfirmStoppedOrEmpty(status, target) != nil {
			return m.hold(ctx, tx, "updated app service set is not fully stopped or absent; snapshot was preserved")
		}
	}
	if err := m.Backups.Restore(context.WithoutCancel(ctx), tx.BackupPath, tx.AppID); err != nil {
		return m.hold(ctx, tx, "pre-update snapshot restore failed; manual reconciliation is required")
	}
	oldRunner := m.Compose
	if _, err := oldRunner.Up(context.WithoutCancel(ctx), oldManifest); err != nil {
		return m.hold(ctx, tx, "old app could not be started after restoring its snapshot")
	}
	if err := m.waitReady(context.WithoutCancel(ctx), oldRunner, oldManifest); err != nil {
		return m.hold(ctx, tx, "restored old app did not pass health checks")
	}
	if _, err := oldRunner.Stop(context.WithoutCancel(ctx), oldManifest); err != nil {
		return m.hold(ctx, tx, "restored old app could not be stopped after health verification")
	}
	status, err = oldRunner.Status(context.WithoutCancel(ctx), oldManifest)
	if err != nil || compose.ConfirmTargetState(status, oldManifest, "stopped") != nil {
		return m.hold(ctx, tx, "restored old app is not confirmed fully stopped")
	}
	audit.Result = "failure"
	if audit.RequestID == "" {
		audit.RequestID = tx.ID
	}
	if audit.ActorSubject == "" {
		audit.ActorSubject = "local-root"
	}
	if audit.Action == "" {
		audit.Action = "app.update"
	}
	if audit.Target == "" {
		audit.Target = tx.AppID
	}
	message := cause.Error()
	if err := m.Repository.RollbackAppUpdate(context.WithoutCancel(ctx), tx.ID, message, audit); err != nil {
		return m.hold(ctx, tx, "runtime rollback succeeded but database finalization failed")
	}
	tx.Phase = "rolled-back"
	if err := UpdateJournalPhase(m.JournalRoot, tx, tx.Phase); err != nil {
		return fmt.Errorf("update rolled back but journal finalization failed; inspect transaction %s locally: %w", tx.ID, err)
	}
	if operatorSelected {
		return nil
	}
	return fmt.Errorf("update failed and the previous app and data were restored: %w", cause)
}

func (m Manager) waitReady(ctx context.Context, runner compose.Runner, app manifest.Manifest) error {
	timeout := m.ReadyTimeout
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	interval := m.PollInterval
	if interval <= 0 {
		interval = 2 * time.Second
	}
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	healthRequired := make(map[string]bool, len(app.Services))
	for _, service := range app.Services {
		healthRequired[service.Name] = service.HealthCheck != nil
	}
	for {
		output, err := runner.Status(ctx, app)
		if err == nil {
			ready, checkErr := compose.AllServicesReady(output, manifest.SortedServiceNames(app), healthRequired)
			if checkErr != nil {
				return fmt.Errorf("updated app failed readiness: %w", checkErr)
			}
			if ready {
				return nil
			}
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-deadline.C:
			timer.Stop()
			return errors.New("updated app did not become healthy before the readiness deadline")
		case <-timer.C:
		}
	}
}

func (m Manager) advance(ctx context.Context, tx store.AppUpdateTransaction, phase, message string) error {
	if err := m.Repository.SetAppUpdatePhase(ctx, tx.ID, phase, message); err != nil {
		return fmt.Errorf("advance app update to %s: %w", phase, err)
	}
	tx.Phase = phase
	if err := UpdateJournalPhase(m.JournalRoot, tx, phase); err != nil {
		return m.hold(ctx, tx, "database and journal phases diverged during update")
	}
	return nil
}

func (m Manager) hold(ctx context.Context, tx store.AppUpdateTransaction, message string) error {
	_ = m.Repository.SetAppUpdatePhase(context.WithoutCancel(ctx), tx.ID, "needs-reconciliation", message)
	if fresh, err := m.Repository.GetAppUpdateTransaction(context.WithoutCancel(ctx), tx.ID); err == nil {
		_ = UpdateJournalPhase(m.JournalRoot, fresh, "needs-reconciliation")
	}
	return errors.New(message + "; transaction and snapshot are preserved for root-local reconciliation")
}

func (m Manager) lock() (func(), error) {
	fd, err := appbackup.OpenProtectedDirectory(m.JournalRoot)
	if err != nil {
		return nil, fmt.Errorf("open protected update journal root: %w", err)
	}
	lockFD, err := unix.Openat(fd, "update.lock", unix.O_RDWR|unix.O_CREAT|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	_ = unix.Close(fd)
	if err != nil {
		return nil, fmt.Errorf("open app update lock: %w", err)
	}
	var stat unix.Stat_t
	if err := unix.Fstat(lockFD, &stat); err != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Uid != 0 || stat.Mode&0o077 != 0 {
		_ = unix.Close(lockFD)
		return nil, errors.New("app update lock must be a root-owned private regular file")
	}
	if err := unix.Flock(lockFD, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = unix.Close(lockFD)
		return nil, errors.New("another local app update operation is already running")
	}
	return func() { _ = unix.Flock(lockFD, unix.LOCK_UN); _ = unix.Close(lockFD) }, nil
}

func sameUpdateIdentity(a, b store.AppUpdateTransaction) bool {
	return a.ID == b.ID && a.AppID == b.AppID && a.OldDigest == b.OldDigest && a.NewDigest == b.NewDigest &&
		a.SourceID == b.SourceID && a.IndexGeneration == b.IndexGeneration && a.IndexDigest == b.IndexDigest &&
		a.PackageDigest == b.PackageDigest && a.BackupPath == b.BackupPath && a.BackupDigest == b.BackupDigest
}
