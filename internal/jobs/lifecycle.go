package jobs

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"time"

	"homeos/internal/hostrpc"
	"homeos/internal/manifest"
	"homeos/internal/runtime/compose"
	"homeos/internal/store"
)

var ErrNeedsReconciliation = errors.New("runtime outcome requires reconciliation")

var backupResultIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)
var backupSigningKeyIDPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

type LifecycleStore interface {
	GetApp(context.Context, string) (store.App, error)
	SetAppState(context.Context, string, string, string) error
	PrepareLifecycleJob(context.Context, string, string) (store.Job, error)
	RequireLifecycleReconciliation(context.Context, string, string, string) error
	RecordAudit(context.Context, store.AuditEvent) (store.AuditEvent, error)
}

type lifecycleAppLister interface {
	ListApps(context.Context) ([]store.App, error)
}

type AppBackupLifecycleStore interface {
	CompleteAppBackupJob(context.Context, string, store.AppBackup, json.RawMessage, store.AuditEvent) error
	RequireAppBackupReconciliation(context.Context, string, string, store.AuditEvent) error
}

type HostCaller interface {
	Call(context.Context, hostrpc.Operation, *manifest.Manifest, string) (hostrpc.Response, error)
}

type LifecycleExecutor struct {
	Manager            *Manager
	Store              LifecycleStore
	Host               HostCaller
	HealthPollInterval time.Duration
}

func (e LifecycleExecutor) Execute(ctx context.Context, job store.Job) error {
	if e.Manager == nil || e.Store == nil || e.Host == nil {
		return errors.New("lifecycle executor dependencies are incomplete")
	}
	app, err := e.Store.GetApp(ctx, job.AppID)
	if err != nil {
		return fmt.Errorf("load app for lifecycle job: %w", err)
	}
	appManifest, err := manifest.Parse(app.Manifest)
	if err != nil {
		return fmt.Errorf("stored app manifest is invalid: %w", err)
	}
	if appManifest.AppID != job.AppID {
		return errors.New("stored app ID does not match lifecycle job")
	}
	digest, err := appManifest.Digest()
	if err != nil || digest != app.Digest {
		return errors.New("stored app manifest digest does not match its record")
	}
	op, targetState, err := operationFor(job.Operation)
	if err != nil {
		return err
	}
	if err := validateCurrentAppState(job.Operation, app.State); err != nil {
		return err
	}
	if job.Operation == "remove" {
		lister, ok := e.Store.(lifecycleAppLister)
		if !ok {
			return errors.New("cannot verify shared-volume consumers before removing app")
		}
		apps, err := lister.ListApps(ctx)
		if err != nil {
			return fmt.Errorf("list installed apps before removal: %w", err)
		}
		for _, candidate := range apps {
			if candidate.ID == job.AppID || candidate.State == "removed" {
				continue
			}
			consumer, err := manifest.Parse(candidate.Manifest)
			if err != nil || consumer.AppID != candidate.ID {
				return errors.New("cannot verify installed app manifests before removing app")
			}
			for _, service := range consumer.Services {
				for _, mount := range service.SharedStorage {
					if mount.SourceApp == job.AppID {
						return fmt.Errorf("cannot remove app %q while installed app %q uses its managed storage", job.AppID, candidate.ID)
					}
				}
			}
		}
	}
	job, err = e.Store.PrepareLifecycleJob(ctx, job.ID, job.AppID)
	if err != nil {
		return fmt.Errorf("prepare lifecycle operation: %w", err)
	}
	job, err = e.Manager.Transition(ctx, job.ID, Running, "")
	if err != nil {
		return e.requireReconciliation(ctx, job, "lifecycle job could not enter runtime execution after preparation")
	}
	operationTimeout := 15 * time.Minute
	if job.Operation == "backup" {
		operationTimeout = 32 * time.Minute
	}
	operationContext, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	response, callErr := e.Host.Call(operationContext, op, &appManifest, job.ID)
	if callErr != nil {
		if job.Operation == "backup" {
			return e.requireBackupReconciliation(ctx, job, "backup helper outcome is uncertain")
		}
		if job.Operation == "install" {
			if cleanupErr := e.cleanupFailedInstall(job, appManifest); cleanupErr == nil {
				if auditErr := e.recordAudit(context.WithoutCancel(ctx), job, "failure"); auditErr != nil {
					return e.requireReconciliation(ctx, job, "install cleanup completed but its audit record could not be saved")
				}
				return fmt.Errorf("host runtime rejected install and cleanup completed: %w", err)
			}
		}
		return e.requireReconciliation(ctx, job, "runtime operation failed and may have partially changed the app")
	}
	if job.Operation == "backup" {
		return e.completeAppBackup(ctx, job, app, appManifest, digest, response.Output)
	}
	if job.Operation == "install" || job.Operation == "start" || job.Operation == "restart" {
		if err := e.waitForReadiness(operationContext, job, appManifest); err != nil {
			if job.Operation == "install" {
				if cleanupErr := e.cleanupFailedInstall(job, appManifest); cleanupErr == nil {
					if auditErr := e.recordAudit(context.WithoutCancel(ctx), job, "failure"); auditErr != nil {
						return e.requireReconciliation(ctx, job, "install cleanup completed but its audit record could not be saved")
					}
					return fmt.Errorf("install readiness check failed and cleanup completed: %w", err)
				}
			}
			return e.requireReconciliation(ctx, job, "runtime readiness check failed and may have left partial app state")
		}
	}
	if err := e.Store.SetAppState(ctx, job.AppID, targetState, ""); err != nil {
		return e.requireReconciliation(ctx, job, "runtime changed but app state could not be saved")
	}
	if _, err := e.Manager.Transition(ctx, job.ID, HealthChecking, ""); err != nil {
		return e.requireReconciliation(ctx, job, "runtime and app state changed but the lifecycle job could not advance")
	}
	if err := e.recordAudit(ctx, job, "success"); err != nil {
		return e.requireReconciliation(ctx, job, "runtime changed but its completion audit could not be saved")
	}
	_, err = e.Manager.Transition(ctx, job.ID, Succeeded, "")
	if err != nil {
		return e.requireReconciliation(ctx, job, "runtime and audit record succeeded but lifecycle completion could not be saved")
	}
	return err
}

func (e LifecycleExecutor) completeAppBackup(ctx context.Context, job store.Job, app store.App, appManifest manifest.Manifest, digest string, output []byte) error {
	backupStore, ok := e.Store.(AppBackupLifecycleStore)
	if !ok {
		return e.requireBackupReconciliation(ctx, job, "backup result storage is unavailable")
	}
	if len(output) == 0 || len(output) > 512 || manifest.ValidateJSON(output) != nil {
		return e.requireBackupReconciliation(ctx, job, "backup helper returned malformed metadata")
	}
	var result hostrpc.AppBackupResult
	decoder := json.NewDecoder(bytes.NewReader(output))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&result); err != nil || decoder.Decode(new(any)) != io.EOF ||
		!backupResultIDPattern.MatchString(result.BackupID) || !backupSigningKeyIDPattern.MatchString(result.SigningKeyID) {
		return e.requireBackupReconciliation(ctx, job, "backup helper returned malformed metadata")
	}
	if appManifest.AppID != job.AppID || app.ID != job.AppID || app.Digest != digest {
		return e.requireBackupReconciliation(ctx, job, "app identity changed while the backup job was running")
	}
	backup := store.AppBackup{ID: result.BackupID, JobID: job.ID, AppID: job.AppID, AppDigest: digest,
		SigningKeyID: result.SigningKeyID, CreatedAt: time.Now().UTC()}
	resultBytes, err := json.Marshal(result)
	if err != nil {
		return e.requireBackupReconciliation(ctx, job, "backup result could not be encoded")
	}
	event := store.AuditEvent{RequestID: job.ID, ActorSubject: job.RequestedBy, Action: "app.backup.create", Target: backup.ID, Result: "success"}
	if err := backupStore.CompleteAppBackupJob(ctx, job.ID, backup, resultBytes, event); err != nil {
		return e.requireBackupReconciliation(ctx, job, "backup was published but its inventory transaction did not complete")
	}
	return nil
}

func (e LifecycleExecutor) requireBackupReconciliation(ctx context.Context, job store.Job, message string) error {
	backupStore, ok := e.Store.(AppBackupLifecycleStore)
	if !ok {
		return fmt.Errorf("%s: backup reconciliation storage is unavailable: %w", message, ErrNeedsReconciliation)
	}
	event := store.AuditEvent{RequestID: job.ID, ActorSubject: job.RequestedBy, Action: "app.backup.reconcile", Target: job.AppID, Result: "failure"}
	if err := backupStore.RequireAppBackupReconciliation(context.WithoutCancel(ctx), job.ID, message, event); err != nil {
		return fmt.Errorf("%s: mark backup for reconciliation: %w: %w", message, err, ErrNeedsReconciliation)
	}
	return fmt.Errorf("%s: %w", message, ErrNeedsReconciliation)
}

func (e LifecycleExecutor) requireReconciliation(ctx context.Context, job store.Job, message string) error {
	if err := e.Store.RequireLifecycleReconciliation(context.WithoutCancel(ctx), job.ID, job.AppID, message); err != nil {
		return fmt.Errorf("%s: hold failed runtime outcome for reconciliation: %w: %w", message, err, ErrNeedsReconciliation)
	}
	return fmt.Errorf("%s: %w", message, ErrNeedsReconciliation)
}

func (e LifecycleExecutor) waitForReadiness(ctx context.Context, job store.Job, appManifest manifest.Manifest) error {
	healthRequired := make(map[string]bool, len(appManifest.Services))
	for _, service := range appManifest.Services {
		healthRequired[service.Name] = service.HealthCheck != nil
	}
	interval := e.HealthPollInterval
	if interval <= 0 {
		interval = 2 * time.Second
	}
	for attempt := 0; ; attempt++ {
		requestID := job.ID + "-status-" + strconv.Itoa(attempt)
		status, err := e.Host.Call(ctx, hostrpc.ReadAppStatus, &appManifest, requestID)
		if err != nil {
			return fmt.Errorf("read app status: %w", err)
		}
		ready, err := compose.AllServicesReady(status.Output, manifest.SortedServiceNames(appManifest), healthRequired)
		if err != nil {
			return err
		}
		if ready {
			return nil
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return fmt.Errorf("health check readiness timed out: %w", ctx.Err())
		case <-timer.C:
		}
	}
}

func (e LifecycleExecutor) cleanupFailedInstall(job store.Job, appManifest manifest.Manifest) error {
	if job.PriorAppState != "staged" && job.PriorAppState != "stopped" {
		return errors.New("install prior app state is unavailable for safe cleanup")
	}
	cleanupContext, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, cleanupErr := e.Host.Call(cleanupContext, hostrpc.CleanupApp, &appManifest, job.ID+"-cleanup")
	if cleanupErr != nil {
		return cleanupErr
	}
	return e.Store.SetAppState(cleanupContext, job.AppID, job.PriorAppState, "failed install cleanup completed; app data volumes were retained and retry is available")
}

func (e LifecycleExecutor) recordAudit(ctx context.Context, job store.Job, result string) error {
	_, err := e.Store.RecordAudit(ctx, store.AuditEvent{
		RequestID: job.ID, ActorSubject: job.RequestedBy, Action: "app." + job.Operation,
		Target: job.AppID, Result: result,
	})
	return err
}

func operationFor(operation string) (hostrpc.Operation, string, error) {
	switch operation {
	case "install":
		return hostrpc.InstallApp, "running", nil
	case "start":
		return hostrpc.StartApp, "running", nil
	case "stop":
		return hostrpc.StopApp, "stopped", nil
	case "restart":
		return hostrpc.RestartApp, "running", nil
	case "remove":
		return hostrpc.RemoveApp, "removed", nil
	case "backup":
		return hostrpc.CreateAppBackup, "stopped", nil
	default:
		return "", "", fmt.Errorf("lifecycle operation %q is not available in the first runtime", operation)
	}
}

func validateCurrentAppState(operation, state string) error {
	allowed := map[string]map[string]bool{
		"install": {"staged": true, "stopped": true},
		"start":   {"stopped": true},
		"stop":    {"running": true},
		"restart": {"running": true},
		"remove":  {"staged": true, "running": true, "stopped": true, "failed": true, "removed": true},
		"backup":  {"stopped": true},
	}
	if !allowed[operation][state] {
		return fmt.Errorf("cannot %s app while it is %s", operation, state)
	}
	return nil
}
