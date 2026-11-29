package jobs

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"homeos/internal/catalog"
	"homeos/internal/hostrpc"
	"homeos/internal/manifest"
	"homeos/internal/runtime/compose"
	"homeos/internal/store"
)

type InstallPlanRepository interface {
	GetInstallPlan(context.Context, string) (store.InstallPlan, error)
	ListInstallPlanSteps(context.Context, string) ([]store.InstallPlanStep, error)
	GetCatalogGeneration(context.Context, string) (uint64, string, bool, error)
	TransitionInstallPlan(context.Context, string, string, string, string) error
	TransitionInstallPlanStep(context.Context, string, int, string, string, string) error
	SetAppState(context.Context, string, string, string) error
	RecordAudit(context.Context, store.AuditEvent) (store.AuditEvent, error)
}

type InstallPlanExecutor struct {
	Store              InstallPlanRepository
	Host               HostCaller
	CacheDirectory     string
	TrustedCatalogKeys []catalog.TrustedKey
	HealthPollInterval time.Duration
}

type planDigestPayload struct {
	SourceID        string           `json:"sourceId"`
	IndexDigest     string           `json:"indexDigest"`
	IndexGeneration uint64           `json:"indexGeneration"`
	Steps           []planDigestStep `json:"steps"`
}

type planDigestStep struct {
	Ordinal        int             `json:"ordinal"`
	AppID          string          `json:"appId"`
	Version        string          `json:"version"`
	PackageDigest  string          `json:"packageDigest"`
	ManifestDigest string          `json:"manifestDigest"`
	Manifest       json.RawMessage `json:"manifest"`
}

// Execute runs a catalog install plan as a durable saga. Catalog bytes are
// reverified before every host operation. On uncertain runtime outcomes, app
// claims are retained and the plan is left for reconciliation.
func (e InstallPlanExecutor) Execute(ctx context.Context, planID string) error {
	if e.Store == nil || e.Host == nil || e.CacheDirectory == "" {
		return errors.New("install plan executor dependencies are incomplete")
	}
	plan, err := e.Store.GetInstallPlan(ctx, planID)
	if err != nil {
		return fmt.Errorf("load catalog install plan: %w", err)
	}
	if plan.State != "queued" {
		return fmt.Errorf("catalog install plan %q is %s, not queued", planID, plan.State)
	}
	steps, err := e.Store.ListInstallPlanSteps(ctx, planID)
	if err != nil {
		return fmt.Errorf("load catalog install plan steps: %w", err)
	}
	if len(steps) == 0 {
		return errors.New("catalog install plan has no steps")
	}
	if err := e.Store.TransitionInstallPlan(ctx, plan.ID, "queued", "validating", ""); err != nil {
		return err
	}
	index, verifier, manifests, err := e.verifyPlan(ctx, plan, steps)
	if err != nil {
		return e.rollback(ctx, plan, steps, "validating", fmt.Errorf("catalog install plan validation failed: %w", err))
	}
	if !index.ValidAt(time.Now()) {
		return e.rollback(ctx, plan, steps, "validating", errors.New("catalog index expired before install"))
	}
	if err := e.Store.TransitionInstallPlan(ctx, plan.ID, "validating", "staging", ""); err != nil {
		return err
	}
	for ordinal, step := range steps {
		if err := e.Store.TransitionInstallPlanStep(ctx, plan.ID, ordinal, step.State, "staging", ""); err != nil {
			return e.rollback(ctx, plan, steps, "staging", err)
		}
		if err := e.verifyStep(ctx, plan, step, manifests[ordinal], index, verifier); err != nil {
			return e.rollback(ctx, plan, steps, "staging", err)
		}
		if err := e.Store.TransitionInstallPlanStep(ctx, plan.ID, ordinal, "staging", "staged", ""); err != nil {
			return e.rollback(ctx, plan, steps, "staging", err)
		}
	}
	if err := e.Store.TransitionInstallPlan(ctx, plan.ID, "staging", "starting", ""); err != nil {
		return err
	}
	for ordinal, step := range steps {
		if err := e.Store.TransitionInstallPlanStep(ctx, plan.ID, ordinal, "staged", "starting", ""); err != nil {
			return e.rollback(ctx, plan, steps, "starting", err)
		}
		if err := e.verifyStep(ctx, plan, step, manifests[ordinal], index, verifier); err != nil {
			_ = e.Store.TransitionInstallPlanStep(context.WithoutCancel(ctx), plan.ID, ordinal, "starting", "failed", "package verification failed before runtime operation")
			return e.rollback(ctx, plan, steps, "starting", err)
		}
		runtimeContext, cancel := context.WithTimeout(ctx, 15*time.Minute)
		_, callErr := e.Host.Call(runtimeContext, hostrpc.InstallApp, &manifests[ordinal], plan.ID+"-install-"+strconv.Itoa(ordinal))
		if callErr == nil {
			callErr = e.waitForReadiness(runtimeContext, plan.ID, ordinal, manifests[ordinal])
		}
		cancel()
		if callErr != nil {
			_ = e.Store.TransitionInstallPlanStep(context.WithoutCancel(ctx), plan.ID, ordinal, "starting", "failed", "runtime install or readiness check failed")
			return e.rollback(ctx, plan, steps, "starting", fmt.Errorf("install %s: %w", step.AppID, callErr))
		}
		if err := e.Store.SetAppState(ctx, step.AppID, "running", ""); err != nil {
			return e.needsReconciliation(ctx, plan, fmt.Errorf("runtime started for %s but state could not be saved: %w", step.AppID, err))
		}
		if err := e.Store.TransitionInstallPlanStep(ctx, plan.ID, ordinal, "starting", "running", ""); err != nil {
			return e.needsReconciliation(ctx, plan, fmt.Errorf("runtime started for %s but step could not be saved: %w", step.AppID, err))
		}
	}
	if err := e.Store.TransitionInstallPlan(ctx, plan.ID, "starting", "health-checking", ""); err != nil {
		return e.needsReconciliation(ctx, plan, fmt.Errorf("all runtime operations finished but plan state could not be saved: %w", err))
	}
	if _, err := e.Store.RecordAudit(ctx, store.AuditEvent{RequestID: plan.ID, ActorSubject: plan.RequestedBy,
		Action: "catalog.install-plan", Target: plan.SourceID, Result: "success"}); err != nil {
		return e.needsReconciliation(ctx, plan, fmt.Errorf("installed apps are running but audit record could not be saved: %w", err))
	}
	return e.Store.TransitionInstallPlan(ctx, plan.ID, "health-checking", "succeeded", "")
}

func (e InstallPlanExecutor) verifyPlan(ctx context.Context, plan store.InstallPlan, steps []store.InstallPlanStep) (catalog.VerifiedIndex, *catalog.Verifier, []manifest.Manifest, error) {
	manifests, err := validateStoredPlan(plan, steps)
	if err != nil {
		return catalog.VerifiedIndex{}, nil, nil, err
	}
	generation, acceptedDigest, exists, err := e.Store.GetCatalogGeneration(ctx, plan.SourceID)
	if err != nil || !exists || generation != plan.IndexGeneration || acceptedDigest != plan.IndexDigest {
		return catalog.VerifiedIndex{}, nil, nil, errors.New("install plan does not reference the currently accepted catalog snapshot")
	}
	verifier, err := catalog.NewVerifier(e.TrustedCatalogKeys)
	if err != nil {
		return catalog.VerifiedIndex{}, nil, nil, err
	}
	indexBytes, err := catalog.ReadCachedIndex(e.CacheDirectory, plan.SourceID, plan.IndexDigest)
	if err != nil {
		return catalog.VerifiedIndex{}, nil, nil, err
	}
	index, err := verifier.VerifyIndex(indexBytes, time.Now())
	if err != nil || index.Digest != plan.IndexDigest || index.Generation != plan.IndexGeneration || index.SourceID != plan.SourceID {
		return catalog.VerifiedIndex{}, nil, nil, errors.New("install plan catalog index is invalid, expired, or no longer accepted")
	}
	if err := validatePlanOrder(index, steps); err != nil {
		return catalog.VerifiedIndex{}, nil, nil, err
	}
	for ordinal, step := range steps {
		if err := e.verifyStep(ctx, plan, step, manifests[ordinal], index, verifier); err != nil {
			return catalog.VerifiedIndex{}, nil, nil, err
		}
	}
	return index, verifier, manifests, nil
}

func validateStoredPlan(plan store.InstallPlan, steps []store.InstallPlanStep) ([]manifest.Manifest, error) {
	digest := sha256.Sum256(plan.PlanJSON)
	if plan.PlanDigest != "sha256:"+hex.EncodeToString(digest[:]) {
		return nil, errors.New("stored install plan digest does not match its contents")
	}
	var payload planDigestPayload
	if err := manifest.ValidateJSON(plan.PlanJSON); err != nil {
		return nil, fmt.Errorf("stored install plan JSON is malformed: %w", err)
	}
	if err := json.Unmarshal(plan.PlanJSON, &payload); err != nil {
		return nil, err
	}
	if payload.SourceID != plan.SourceID || payload.IndexDigest != plan.IndexDigest || payload.IndexGeneration != plan.IndexGeneration || len(payload.Steps) != len(steps) {
		return nil, errors.New("stored install plan metadata or step count is inconsistent")
	}
	manifests := make([]manifest.Manifest, len(steps))
	for ordinal, step := range steps {
		if payload.Steps[ordinal].Ordinal != ordinal || payload.Steps[ordinal].AppID != step.AppID || payload.Steps[ordinal].Version != step.Version ||
			payload.Steps[ordinal].PackageDigest != step.PackageDigest || payload.Steps[ordinal].ManifestDigest != step.ManifestDigest ||
			!jsonEqual(payload.Steps[ordinal].Manifest, step.Manifest) {
			return nil, fmt.Errorf("stored install plan step %d does not match its immutable plan", ordinal)
		}
		parsed, err := manifest.Parse(step.Manifest)
		if err != nil {
			return nil, fmt.Errorf("parse install plan manifest %d: %w", ordinal, err)
		}
		if parsed.AppID != step.AppID || parsed.Version != step.Version {
			return nil, fmt.Errorf("install plan manifest %d identity does not match its step", ordinal)
		}
		manifestDigest, err := parsed.Digest()
		if err != nil || manifestDigest != step.ManifestDigest {
			return nil, fmt.Errorf("install plan manifest %d digest does not match its step", ordinal)
		}
		manifests[ordinal] = parsed
	}
	if err := manifest.ValidateVolumeShareClosure(manifests); err != nil {
		return nil, fmt.Errorf("stored install plan shared-volume closure is invalid: %w", err)
	}
	return manifests, nil
}

func (e InstallPlanExecutor) verifyStep(ctx context.Context, plan store.InstallPlan, step store.InstallPlanStep, app manifest.Manifest, index catalog.VerifiedIndex, verifier *catalog.Verifier) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	generation, acceptedDigest, exists, err := e.Store.GetCatalogGeneration(ctx, plan.SourceID)
	if err != nil || !exists || generation != plan.IndexGeneration || acceptedDigest != plan.IndexDigest {
		return errors.New("accepted catalog snapshot changed while install plan was executing")
	}
	for _, entry := range index.Packages {
		if entry.AppID != step.AppID || entry.Version != step.Version {
			continue
		}
		if entry.PackageDigest != step.PackageDigest {
			return fmt.Errorf("package digest for %s@%s changed from the signed index", step.AppID, step.Version)
		}
		packageBytes, err := catalog.ReadCachedPackage(e.CacheDirectory, plan.SourceID, step.PackageDigest)
		if err != nil {
			return fmt.Errorf("read cached package for %s: %w", step.AppID, err)
		}
		verified, err := verifier.VerifyIndexedPackage(index, entry, packageBytes, time.Now())
		if err != nil {
			return fmt.Errorf("verify cached package for %s: %w", step.AppID, err)
		}
		digest, err := verified.Manifest.Digest()
		if err != nil || digest != step.ManifestDigest || digest != mustManifestDigest(app) {
			return fmt.Errorf("cached package manifest does not match planned app %s", step.AppID)
		}
		return nil
	}
	return fmt.Errorf("planned app %s@%s is absent from the signed index", step.AppID, step.Version)
}

func validatePlanOrder(index catalog.VerifiedIndex, steps []store.InstallPlanStep) error {
	positions := make(map[string]int, len(steps))
	for ordinal, step := range steps {
		positions[step.AppID+"@"+step.Version] = ordinal
	}
	for ordinal, step := range steps {
		var entry *catalog.IndexEntry
		for i := range index.Packages {
			if index.Packages[i].AppID == step.AppID && index.Packages[i].Version == step.Version {
				entry = &index.Packages[i]
				break
			}
		}
		if entry == nil {
			return fmt.Errorf("plan step %s@%s is missing from its catalog index", step.AppID, step.Version)
		}
		for _, dependency := range entry.Dependencies {
			depOrdinal, exists := positions[dependency.AppID+"@"+dependency.Version]
			if !exists || depOrdinal >= ordinal {
				return fmt.Errorf("plan does not place dependency %s@%s before %s@%s", dependency.AppID, dependency.Version, step.AppID, step.Version)
			}
		}
	}
	return nil
}

func (e InstallPlanExecutor) rollback(ctx context.Context, plan store.InstallPlan, steps []store.InstallPlanStep, parentState string, cause error) error {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
	defer cancel()
	if err := e.Store.TransitionInstallPlan(cleanupCtx, plan.ID, parentState, "failed", cause.Error()); err != nil {
		return e.needsReconciliation(cleanupCtx, plan, fmt.Errorf("plan failed and failure state could not be recorded: %w", err))
	}
	if err := e.Store.TransitionInstallPlan(cleanupCtx, plan.ID, "failed", "rolling-back", ""); err != nil {
		return e.needsReconciliation(cleanupCtx, plan, fmt.Errorf("plan failed and rollback could not start: %w", err))
	}
	for ordinal := len(steps) - 1; ordinal >= 0; ordinal-- {
		step := steps[ordinal]
		current, err := e.stepState(cleanupCtx, plan.ID, ordinal)
		if err != nil {
			return e.needsReconciliation(cleanupCtx, plan, err)
		}
		switch current {
		case "queued", "staging", "staged":
			if current == "queued" || current == "staging" {
				if err := e.Store.TransitionInstallPlanStep(cleanupCtx, plan.ID, ordinal, current, "rolled-back", ""); err != nil {
					return e.needsReconciliation(cleanupCtx, plan, err)
				}
			} else if err := e.Store.TransitionInstallPlanStep(cleanupCtx, plan.ID, ordinal, "staged", "rolled-back", ""); err != nil {
				return e.needsReconciliation(cleanupCtx, plan, err)
			}
			_ = e.Store.SetAppState(cleanupCtx, step.AppID, "staged", "install plan rolled back before runtime start")
		case "starting", "running", "failed":
			if err := e.Store.TransitionInstallPlanStep(cleanupCtx, plan.ID, ordinal, current, "compensating", ""); err != nil {
				return e.needsReconciliation(cleanupCtx, plan, err)
			}
			app, parseErr := manifest.Parse(step.Manifest)
			if parseErr != nil {
				return e.needsReconciliation(cleanupCtx, plan, parseErr)
			}
			_, removeErr := e.Host.Call(cleanupCtx, hostrpc.CleanupApp, &app, plan.ID+"-rollback-"+strconv.Itoa(ordinal))
			if removeErr != nil {
				_ = e.Store.TransitionInstallPlanStep(cleanupCtx, plan.ID, ordinal, "compensating", "needs-reconciliation", "runtime cleanup failed")
				return e.needsReconciliation(cleanupCtx, plan, fmt.Errorf("remove partially installed app %s: %w", step.AppID, removeErr))
			}
			if err := e.Store.TransitionInstallPlanStep(cleanupCtx, plan.ID, ordinal, "compensating", "rolled-back", ""); err != nil {
				return e.needsReconciliation(cleanupCtx, plan, err)
			}
			if err := e.Store.SetAppState(cleanupCtx, step.AppID, "staged", "failed install removed; app data volumes retained"); err != nil {
				return e.needsReconciliation(cleanupCtx, plan, err)
			}
		default:
			return e.needsReconciliation(cleanupCtx, plan, fmt.Errorf("unknown install plan step state %q", current))
		}
	}
	if _, err := e.Store.RecordAudit(cleanupCtx, store.AuditEvent{RequestID: plan.ID, ActorSubject: plan.RequestedBy,
		Action: "catalog.install-plan", Target: plan.SourceID, Result: "failure"}); err != nil {
		return e.needsReconciliation(cleanupCtx, plan, fmt.Errorf("runtime rollback finished but failure audit could not be saved: %w", err))
	}
	if err := e.Store.TransitionInstallPlan(cleanupCtx, plan.ID, "rolling-back", "rolled-back", ""); err != nil {
		return e.needsReconciliation(cleanupCtx, plan, fmt.Errorf("rollback finished but terminal state could not be saved: %w", err))
	}
	return cause
}

// ReconcileRollback completes an operator-requested cleanup of an interrupted
// plan. Removal preserves named volumes; claims are released only after every
// uncertain runtime artifact has been removed and the completion audit saved.
func (e InstallPlanExecutor) ReconcileRollback(ctx context.Context, planID string) error {
	if e.Store == nil || e.Host == nil {
		return errors.New("install plan executor dependencies are incomplete")
	}
	plan, err := e.Store.GetInstallPlan(ctx, planID)
	if err != nil {
		return err
	}
	if plan.State != "rolling-back" {
		return fmt.Errorf("install plan %q is not in reconciliation rollback", planID)
	}
	steps, err := e.Store.ListInstallPlanSteps(ctx, planID)
	if err != nil {
		return err
	}
	manifests, err := validateStoredPlan(plan, steps)
	if err != nil {
		return e.needsReconciliation(ctx, plan, err)
	}
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
	defer cancel()
	for ordinal := len(steps) - 1; ordinal >= 0; ordinal-- {
		step := steps[ordinal]
		current, err := e.stepState(cleanupCtx, plan.ID, ordinal)
		if err != nil {
			return e.needsReconciliation(cleanupCtx, plan, err)
		}
		if current == "rolled-back" {
			if err := e.Store.SetAppState(cleanupCtx, step.AppID, "staged", "install plan rollback was reconciled; data volumes retained"); err != nil {
				return e.needsReconciliation(cleanupCtx, plan, err)
			}
			continue
		}
		if current == "queued" || current == "staging" || current == "staged" {
			if err := e.Store.TransitionInstallPlanStep(cleanupCtx, plan.ID, ordinal, current, "rolled-back", ""); err != nil {
				return e.needsReconciliation(cleanupCtx, plan, err)
			}
			if err := e.Store.SetAppState(cleanupCtx, step.AppID, "staged", "install plan rollback was reconciled before runtime start"); err != nil {
				return e.needsReconciliation(cleanupCtx, plan, err)
			}
			continue
		}
		if current != "compensating" {
			if err := e.Store.TransitionInstallPlanStep(cleanupCtx, plan.ID, ordinal, current, "compensating", "operator requested removal of uncertain runtime state"); err != nil {
				return e.needsReconciliation(cleanupCtx, plan, err)
			}
		}
		_, removeErr := e.Host.Call(cleanupCtx, hostrpc.CleanupApp, &manifests[ordinal], plan.ID+"-reconcile-"+strconv.Itoa(ordinal))
		if removeErr != nil {
			_ = e.Store.TransitionInstallPlanStep(cleanupCtx, plan.ID, ordinal, "compensating", "needs-reconciliation", "runtime cleanup still failed")
			return e.needsReconciliation(cleanupCtx, plan, fmt.Errorf("reconcile removal for %s: %w", step.AppID, removeErr))
		}
		if err := e.Store.TransitionInstallPlanStep(cleanupCtx, plan.ID, ordinal, "compensating", "rolled-back", ""); err != nil {
			return e.needsReconciliation(cleanupCtx, plan, err)
		}
		if err := e.Store.SetAppState(cleanupCtx, step.AppID, "staged", "install plan rollback was reconciled; data volumes retained"); err != nil {
			return e.needsReconciliation(cleanupCtx, plan, err)
		}
	}
	if _, err := e.Store.RecordAudit(cleanupCtx, store.AuditEvent{RequestID: plan.ID, ActorSubject: "homeos-system",
		Action: "catalog.install-plan.reconcile.complete", Target: plan.SourceID, Result: "success"}); err != nil {
		return e.needsReconciliation(cleanupCtx, plan, fmt.Errorf("reconciliation finished but completion audit failed: %w", err))
	}
	return e.Store.TransitionInstallPlan(cleanupCtx, plan.ID, "rolling-back", "rolled-back", "operator reconciliation completed")
}

func (e InstallPlanExecutor) stepState(ctx context.Context, planID string, ordinal int) (string, error) {
	steps, err := e.Store.ListInstallPlanSteps(ctx, planID)
	if err != nil {
		return "", err
	}
	if ordinal < 0 || ordinal >= len(steps) || steps[ordinal].Ordinal != ordinal {
		return "", errors.New("install plan step order changed during execution")
	}
	return steps[ordinal].State, nil
}

func (e InstallPlanExecutor) waitForReadiness(ctx context.Context, planID string, ordinal int, app manifest.Manifest) error {
	healthRequired := make(map[string]bool, len(app.Services))
	for _, service := range app.Services {
		healthRequired[service.Name] = service.HealthCheck != nil
	}
	interval := e.HealthPollInterval
	if interval <= 0 {
		interval = 2 * time.Second
	}
	for attempt := 0; ; attempt++ {
		requestID := planID + "-status-" + strconv.Itoa(ordinal) + "-" + strconv.Itoa(attempt)
		status, err := e.Host.Call(ctx, hostrpc.ReadAppStatus, &app, requestID)
		if err != nil {
			return fmt.Errorf("read app status: %w", err)
		}
		ready, err := compose.AllServicesReady(status.Output, manifest.SortedServiceNames(app), healthRequired)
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
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func (e InstallPlanExecutor) needsReconciliation(ctx context.Context, plan store.InstallPlan, cause error) error {
	current, err := e.Store.GetInstallPlan(ctx, plan.ID)
	if err == nil && current.State != "needs-reconciliation" {
		_ = e.Store.TransitionInstallPlan(context.WithoutCancel(ctx), plan.ID, current.State, "needs-reconciliation", cause.Error())
	}
	return cause
}

func jsonEqual(left, right []byte) bool {
	var a, b any
	if json.Unmarshal(left, &a) != nil || json.Unmarshal(right, &b) != nil {
		return false
	}
	encodedA, errA := json.Marshal(a)
	encodedB, errB := json.Marshal(b)
	return errA == nil && errB == nil && string(encodedA) == string(encodedB)
}

func mustManifestDigest(app manifest.Manifest) string {
	digest, _ := app.Digest()
	return digest
}
