package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"homeos/internal/manifest"
)

const (
	MaxInstallPlanSteps = 64
	MaxInstallPlanBytes = 8 << 20
)

var ErrInstallPlanNotQueued = errors.New("install plan is no longer queued")

type InstallPlan struct {
	ID              string          `json:"planId"`
	RequestKey      string          `json:"-"`
	RequestedBy     string          `json:"requestedBy"`
	SourceID        string          `json:"sourceId"`
	IndexDigest     string          `json:"indexDigest"`
	IndexGeneration uint64          `json:"indexGeneration"`
	PlanDigest      string          `json:"planDigest"`
	PlanJSON        json.RawMessage `json:"-"`
	State           string          `json:"state"`
	Error           string          `json:"error,omitempty"`
	CreatedAt       time.Time       `json:"createdAt"`
	UpdatedAt       time.Time       `json:"updatedAt"`
}

type InstallPlanStep struct {
	PlanID         string          `json:"planId"`
	Ordinal        int             `json:"ordinal"`
	AppID          string          `json:"appId"`
	Version        string          `json:"version"`
	PackageDigest  string          `json:"packageDigest"`
	ManifestDigest string          `json:"manifestDigest"`
	Manifest       json.RawMessage `json:"-"`
	State          string          `json:"state"`
	Error          string          `json:"error,omitempty"`
}

type InstallPlanStepInput struct {
	PackageDigest string
	Manifest      manifest.Manifest
}

type CreateInstallPlanInput struct {
	ID              string
	RequestKey      string
	RequestedBy     string
	SourceID        string
	IndexDigest     string
	IndexGeneration uint64
	Steps           []InstallPlanStepInput // already dependency-first
	Budget          manifest.Resources
}

type installPlanCanonical struct {
	SourceID        string                     `json:"sourceId"`
	IndexDigest     string                     `json:"indexDigest"`
	IndexGeneration uint64                     `json:"indexGeneration"`
	Steps           []installPlanCanonicalStep `json:"steps"`
}

type installPlanCanonicalStep struct {
	Ordinal        int             `json:"ordinal"`
	AppID          string          `json:"appId"`
	Version        string          `json:"version"`
	PackageDigest  string          `json:"packageDigest"`
	ManifestDigest string          `json:"manifestDigest"`
	Manifest       json.RawMessage `json:"manifest"`
}

// CreateInstallPlan persists the complete, digest-bound dependency-first plan,
// app manifests, aggregate reservation, and app claims in one SQLite transaction.
// Runtime execution is a separate durable saga and is intentionally not implied.
func (s *Store) CreateInstallPlan(ctx context.Context, input CreateInstallPlanInput) (InstallPlan, bool, error) {
	if strings.TrimSpace(input.ID) == "" || strings.TrimSpace(input.RequestKey) == "" || strings.TrimSpace(input.RequestedBy) == "" ||
		!validCatalogSourceID(input.SourceID) || !validSHA256Digest(input.IndexDigest) || input.IndexGeneration == 0 || len(input.Steps) == 0 || len(input.Steps) > MaxInstallPlanSteps {
		return InstallPlan{}, false, fmt.Errorf("install plan identity, accepted index, and 1 to %d steps are required", MaxInstallPlanSteps)
	}
	if input.Budget.MaxMemoryMiB < 1 || input.Budget.MaxDiskMiB < 1 || input.Budget.CPUCores <= 0 || math.IsInf(input.Budget.CPUCores, 0) || math.IsNaN(input.Budget.CPUCores) {
		return InstallPlan{}, false, errors.New("host resource budget is invalid")
	}
	canonical := installPlanCanonical{SourceID: input.SourceID, IndexDigest: input.IndexDigest, IndexGeneration: input.IndexGeneration,
		Steps: make([]installPlanCanonicalStep, 0, len(input.Steps))}
	encodedManifests := make([][]byte, 0, len(input.Steps))
	manifestDigests := make([]string, 0, len(input.Steps))
	seenApps := make(map[string]bool, len(input.Steps))
	for ordinal, step := range input.Steps {
		if !validSHA256Digest(step.PackageDigest) {
			return InstallPlan{}, false, fmt.Errorf("install plan step %d has an invalid package digest", ordinal)
		}
		if err := step.Manifest.Validate(); err != nil {
			return InstallPlan{}, false, fmt.Errorf("install plan step %d has an invalid manifest: %w", ordinal, err)
		}
		if seenApps[step.Manifest.AppID] {
			return InstallPlan{}, false, fmt.Errorf("install plan contains app %q more than once", step.Manifest.AppID)
		}
		seenApps[step.Manifest.AppID] = true
		manifestBytes, err := json.Marshal(step.Manifest)
		if err != nil {
			return InstallPlan{}, false, fmt.Errorf("encode manifest for plan step %d: %w", ordinal, err)
		}
		digest, err := step.Manifest.Digest()
		if err != nil {
			return InstallPlan{}, false, fmt.Errorf("digest manifest for plan step %d: %w", ordinal, err)
		}
		encodedManifests = append(encodedManifests, manifestBytes)
		manifestDigests = append(manifestDigests, digest)
		canonical.Steps = append(canonical.Steps, installPlanCanonicalStep{Ordinal: ordinal, AppID: step.Manifest.AppID,
			Version: step.Manifest.Version, PackageDigest: step.PackageDigest, ManifestDigest: digest, Manifest: manifestBytes})
	}
	planBytes, err := json.Marshal(canonical)
	if err != nil {
		return InstallPlan{}, false, fmt.Errorf("encode immutable install plan: %w", err)
	}
	if len(planBytes) > MaxInstallPlanBytes {
		return InstallPlan{}, false, errors.New("install plan exceeds the 8 MiB storage limit")
	}
	digestBytes := sha256.Sum256(planBytes)
	planDigest := "sha256:" + hex.EncodeToString(digestBytes[:])
	now := timestamp(time.Now())
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return InstallPlan{}, false, fmt.Errorf("begin install plan transaction: %w", err)
	}
	defer tx.Rollback()
	var acceptedGeneration uint64
	var acceptedDigest string
	if err := tx.QueryRowContext(ctx, "SELECT generation,index_digest FROM catalog_source_state WHERE source_id=?", input.SourceID).Scan(&acceptedGeneration, &acceptedDigest); err != nil {
		return InstallPlan{}, false, fmt.Errorf("read accepted catalog index: %w", err)
	}
	if acceptedGeneration != input.IndexGeneration || acceptedDigest != input.IndexDigest {
		return InstallPlan{}, false, errors.New("install plan index is not the currently accepted catalog snapshot")
	}
	var existingID, existingActor, existingDigest string
	err = tx.QueryRowContext(ctx, `SELECT plan_id,requested_by,plan_digest FROM catalog_install_plans WHERE request_key=?`, input.RequestKey).
		Scan(&existingID, &existingActor, &existingDigest)
	if err == nil {
		if existingActor != input.RequestedBy || existingDigest != planDigest {
			return InstallPlan{}, false, errors.New("request key is already bound to a different install plan")
		}
		plan, getErr := scanInstallPlan(tx.QueryRowContext(ctx, `SELECT plan_id,request_key,requested_by,source_id,index_digest,index_generation,plan_digest,plan_json,state,error,created_at,updated_at FROM catalog_install_plans WHERE plan_id=?`, existingID))
		if getErr != nil {
			return InstallPlan{}, false, getErr
		}
		return plan, false, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return InstallPlan{}, false, fmt.Errorf("check install plan idempotency: %w", err)
	}
	for _, step := range input.Steps {
		if err := ensureNoActiveAppUpdate(ctx, tx, step.Manifest.AppID); err != nil {
			return InstallPlan{}, false, err
		}
		for _, dependencyID := range step.Manifest.Dependencies {
			if err := ensureNoActiveAppUpdate(ctx, tx, dependencyID); err != nil {
				return InstallPlan{}, false, err
			}
			var removalJobID string
			err := tx.QueryRowContext(ctx, `SELECT job_id FROM lifecycle_jobs WHERE app_id=? AND operation='remove'
				AND state NOT IN ('succeeded','failed','rolled-back','cancelled') LIMIT 1`, dependencyID).Scan(&removalJobID)
			if err == nil {
				return InstallPlan{}, false, fmt.Errorf("dependency app %q is reserved by removal job %q", dependencyID, removalJobID)
			}
			if !errors.Is(err, sql.ErrNoRows) {
				return InstallPlan{}, false, fmt.Errorf("check dependency removal claim for %q: %w", dependencyID, err)
			}
		}
	}
	if err := checkInstallPlanBudget(ctx, tx, input.Steps, encodedManifests, input.Budget); err != nil {
		return InstallPlan{}, false, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO catalog_install_plans(plan_id,request_key,requested_by,source_id,index_digest,index_generation,plan_digest,plan_json,state,error,created_at,updated_at)
		VALUES(?,?,?,?,?,?,?,?,'queued','',?,?)`, input.ID, input.RequestKey, input.RequestedBy, input.SourceID, input.IndexDigest,
		input.IndexGeneration, planDigest, string(planBytes), now, now); err != nil {
		return InstallPlan{}, false, fmt.Errorf("save install plan: %w", err)
	}
	for ordinal, step := range input.Steps {
		app := step.Manifest
		manifestJSON := string(encodedManifests[ordinal])
		var prior App
		prior.ID = app.AppID
		var priorCreated, priorUpdated string
		var priorManifest []byte
		priorErr := tx.QueryRowContext(ctx, `SELECT publisher,source,version,digest,state,manifest_json,last_error,created_at,updated_at FROM apps WHERE app_id=?`, app.AppID).
			Scan(&prior.Publisher, &prior.Source, &prior.Version, &prior.Digest, &prior.State, &priorManifest, &prior.LastError, &priorCreated, &priorUpdated)
		if priorErr != nil && !errors.Is(priorErr, sql.ErrNoRows) {
			return InstallPlan{}, false, fmt.Errorf("read prior app state for %q: %w", app.AppID, priorErr)
		}
		if priorErr == nil && prior.State != "removed" {
			return InstallPlan{}, false, fmt.Errorf("app %q became active while the plan was being created", app.AppID)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO catalog_install_app_claims(app_id,plan_id,claimed_at) VALUES(?,?,?)`, app.AppID, input.ID, now); err != nil {
			return InstallPlan{}, false, fmt.Errorf("claim app %q for install plan: %w", app.AppID, err)
		}
		if priorErr == nil {
			prior.Manifest = json.RawMessage(priorManifest)
			if _, err := tx.ExecContext(ctx, `INSERT INTO catalog_install_plan_app_origins(plan_id,app_id,prior_state,publisher,source,version,digest,manifest_json,last_error,created_at,updated_at)
				VALUES(?,?,?,?,?,?,?,?,?,?,?)`, input.ID, app.AppID, prior.State, prior.Publisher, prior.Source, prior.Version, prior.Digest, prior.Manifest, prior.LastError, priorCreated, priorUpdated); err != nil {
				return InstallPlan{}, false, fmt.Errorf("save prior app state for %q: %w", app.AppID, err)
			}
		} else if _, err := tx.ExecContext(ctx, `INSERT INTO catalog_install_plan_app_origins(plan_id,app_id,prior_state) VALUES(?,?,'')`, input.ID, app.AppID); err != nil {
			return InstallPlan{}, false, fmt.Errorf("save new app origin for %q: %w", app.AppID, err)
		}
		result, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO apps(app_id,publisher,source,version,digest,state,manifest_json,last_error,created_at,updated_at)
			VALUES(?,?,?,?,?,'staged',?,'',?,?)`, app.AppID, app.Publisher, app.Source, app.Version, manifestDigests[ordinal], manifestJSON, now, now)
		if err != nil {
			return InstallPlan{}, false, fmt.Errorf("stage app %q for install plan: %w", app.AppID, err)
		}
		inserted, err := result.RowsAffected()
		if err != nil {
			return InstallPlan{}, false, err
		}
		if inserted == 0 {
			if _, err := tx.ExecContext(ctx, `UPDATE apps SET publisher=?,source=?,version=?,digest=?,state='staged',manifest_json=?,last_error='',updated_at=? WHERE app_id=? AND state='removed'`,
				app.Publisher, app.Source, app.Version, manifestDigests[ordinal], manifestJSON, now, app.AppID); err != nil {
				return InstallPlan{}, false, fmt.Errorf("restage removed app %q for install plan: %w", app.AppID, err)
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO app_events(app_id,event_type,message,created_at) VALUES(?,?,?,?)`, app.AppID, "staged", "Manifest staged by catalog install plan", now); err != nil {
			return InstallPlan{}, false, fmt.Errorf("record plan staging event for %q: %w", app.AppID, err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO catalog_install_plan_steps(plan_id,ordinal,app_id,version,package_digest,manifest_digest,manifest_json,state,error)
			VALUES(?,?,?,?,?,?,?,'queued','')`, input.ID, ordinal, app.AppID, app.Version, step.PackageDigest, manifestDigests[ordinal], manifestJSON); err != nil {
			return InstallPlan{}, false, fmt.Errorf("save install plan step %d: %w", ordinal, err)
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit_events(request_id,actor_subject,device_id,action,target,result,created_at)
		VALUES(?,?, '', 'catalog.install-plan.create', ?, 'success', ?)`, input.ID, input.RequestedBy, input.SourceID, now); err != nil {
		return InstallPlan{}, false, fmt.Errorf("audit install plan creation: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return InstallPlan{}, false, fmt.Errorf("commit install plan: %w", err)
	}
	plan, err := s.GetInstallPlan(ctx, input.ID)
	return plan, true, err
}

func checkInstallPlanBudget(ctx context.Context, tx *sql.Tx, steps []InstallPlanStepInput, encodedManifests [][]byte, budget manifest.Resources) error {
	rows, err := tx.QueryContext(ctx, "SELECT app_id,manifest_json FROM apps WHERE state<>'removed'")
	if err != nil {
		return fmt.Errorf("read app reservations for install plan: %w", err)
	}
	var memory, disk int64
	var cpu float64
	for rows.Next() {
		var appID, raw string
		if err := rows.Scan(&appID, &raw); err != nil {
			rows.Close()
			return err
		}
		stored, err := manifest.Parse([]byte(raw))
		if err != nil {
			rows.Close()
			return fmt.Errorf("stored app %q has invalid resource metadata", appID)
		}
		memory, err = addBoundedMiB(memory, stored.Resources.MaxMemoryMiB, budget.MaxMemoryMiB)
		if err != nil {
			rows.Close()
			return fmt.Errorf("stored app %q resource reservation exceeds host budget", appID)
		}
		disk, err = addBoundedMiB(disk, stored.Resources.MaxDiskMiB, budget.MaxDiskMiB)
		if err != nil {
			rows.Close()
			return fmt.Errorf("stored app %q resource reservation exceeds host budget", appID)
		}
		cpu += stored.Resources.CPUCores
		if math.IsInf(cpu, 0) || math.IsNaN(cpu) || cpu > budget.CPUCores {
			rows.Close()
			return fmt.Errorf("stored app %q CPU reservation exceeds host budget", appID)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for i, step := range steps {
		var count int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM apps WHERE app_id=? AND state<>'removed'", step.Manifest.AppID).Scan(&count); err != nil {
			return err
		}
		if count != 0 {
			return fmt.Errorf("app %q is already installed or staged; install plans only claim new apps", step.Manifest.AppID)
		}
		incoming, err := manifest.Parse(encodedManifests[i])
		if err != nil {
			return err
		}
		memory, err = addBoundedMiB(memory, incoming.Resources.MaxMemoryMiB, budget.MaxMemoryMiB)
		if err != nil {
			return fmt.Errorf("install plan resource reservation exceeds host budget")
		}
		disk, err = addBoundedMiB(disk, incoming.Resources.MaxDiskMiB, budget.MaxDiskMiB)
		if err != nil {
			return fmt.Errorf("install plan resource reservation exceeds host budget")
		}
		cpu += incoming.Resources.CPUCores
		if math.IsInf(cpu, 0) || math.IsNaN(cpu) || cpu > budget.CPUCores {
			return fmt.Errorf("install plan resource reservation exceeds host budget")
		}
	}
	if memory > budget.MaxMemoryMiB || disk > budget.MaxDiskMiB || cpu > budget.CPUCores {
		return fmt.Errorf("install plan resource reservation exceeds host budget (memory %d/%d MiB, disk %d/%d MiB, CPU %.2f/%.2f cores)", memory, budget.MaxMemoryMiB, disk, budget.MaxDiskMiB, cpu, budget.CPUCores)
	}
	return nil
}

func (s *Store) GetInstallPlan(ctx context.Context, planID string) (InstallPlan, error) {
	return scanInstallPlan(s.db.QueryRowContext(ctx, `SELECT plan_id,request_key,requested_by,source_id,index_digest,index_generation,plan_digest,plan_json,state,error,created_at,updated_at FROM catalog_install_plans WHERE plan_id=?`, planID))
}

// CancelQueuedInstallPlan atomically cancels a plan only while it is still
// queued, marks every queued step cancelled, releases its app claims, and
// records the operator action. A concurrent executor transition wins or loses
// as one SQLite transaction, so cancellation cannot race into runtime work.
func (s *Store) CancelQueuedInstallPlan(ctx context.Context, planID string, event AuditEvent) (InstallPlan, error) {
	if strings.TrimSpace(planID) == "" || event.RequestID != planID || strings.TrimSpace(event.ActorSubject) == "" ||
		event.Action != "catalog.install-plan.cancel" || event.Target != planID || event.Result != "success" {
		return InstallPlan{}, errors.New("install plan cancellation audit event is invalid")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return InstallPlan{}, fmt.Errorf("begin install plan cancellation: %w", err)
	}
	defer tx.Rollback()
	plan, err := scanInstallPlan(tx.QueryRowContext(ctx, `SELECT plan_id,request_key,requested_by,source_id,index_digest,index_generation,plan_digest,plan_json,state,error,created_at,updated_at FROM catalog_install_plans WHERE plan_id=?`, planID))
	if err != nil {
		return InstallPlan{}, err
	}
	if plan.State == "cancelled" {
		return plan, nil
	}
	if plan.State != "queued" {
		return InstallPlan{}, fmt.Errorf("%w: current state is %s", ErrInstallPlanNotQueued, plan.State)
	}
	now := timestamp(time.Now())
	updated, err := tx.ExecContext(ctx, `UPDATE catalog_install_plans SET state='cancelled',error='',updated_at=? WHERE plan_id=? AND state='queued'`, now, planID)
	if err != nil {
		return InstallPlan{}, fmt.Errorf("cancel queued install plan: %w", err)
	}
	changed, err := updated.RowsAffected()
	if err != nil {
		return InstallPlan{}, err
	}
	if changed != 1 {
		return InstallPlan{}, ErrInstallPlanNotQueued
	}
	if _, err := tx.ExecContext(ctx, `UPDATE catalog_install_plan_steps SET state='cancelled',error='' WHERE plan_id=? AND state='queued'`, planID); err != nil {
		return InstallPlan{}, fmt.Errorf("cancel queued install plan steps: %w", err)
	}
	origins, err := tx.QueryContext(ctx, `SELECT app_id,prior_state,publisher,source,version,digest,manifest_json,last_error,created_at,updated_at
		FROM catalog_install_plan_app_origins WHERE plan_id=? ORDER BY app_id`, planID)
	if err != nil {
		return InstallPlan{}, fmt.Errorf("load app origins for cancelled install plan: %w", err)
	}
	type appOrigin struct {
		appID, state, publisher, source, version, digest, manifest, lastError, createdAt, updatedAt string
	}
	var priorApps []appOrigin
	for origins.Next() {
		var origin appOrigin
		if err := origins.Scan(&origin.appID, &origin.state, &origin.publisher, &origin.source, &origin.version, &origin.digest,
			&origin.manifest, &origin.lastError, &origin.createdAt, &origin.updatedAt); err != nil {
			origins.Close()
			return InstallPlan{}, fmt.Errorf("read app origin for cancelled install plan: %w", err)
		}
		priorApps = append(priorApps, origin)
	}
	if err := origins.Err(); err != nil {
		origins.Close()
		return InstallPlan{}, fmt.Errorf("iterate app origins for cancelled install plan: %w", err)
	}
	if err := origins.Close(); err != nil {
		return InstallPlan{}, fmt.Errorf("close app origins for cancelled install plan: %w", err)
	}
	if len(priorApps) == 0 {
		return InstallPlan{}, errors.New("queued install plan has no app-origin snapshots")
	}
	for _, origin := range priorApps {
		if origin.state == "" {
			deleted, err := tx.ExecContext(ctx, `DELETE FROM apps WHERE app_id=? AND state='staged'`, origin.appID)
			if err != nil {
				return InstallPlan{}, fmt.Errorf("remove newly staged app %q during cancellation: %w", origin.appID, err)
			}
			count, err := deleted.RowsAffected()
			if err != nil || count != 1 {
				return InstallPlan{}, fmt.Errorf("new app %q changed before queued plan cancellation", origin.appID)
			}
		} else {
			updated, err := tx.ExecContext(ctx, `UPDATE apps SET publisher=?,source=?,version=?,digest=?,state=?,manifest_json=?,last_error=?,created_at=?,updated_at=?
				WHERE app_id=? AND state='staged'`, origin.publisher, origin.source, origin.version, origin.digest, origin.state,
				origin.manifest, origin.lastError, origin.createdAt, origin.updatedAt, origin.appID)
			if err != nil {
				return InstallPlan{}, fmt.Errorf("restore prior app %q state during cancellation: %w", origin.appID, err)
			}
			count, err := updated.RowsAffected()
			if err != nil || count != 1 {
				return InstallPlan{}, fmt.Errorf("app %q changed before queued plan cancellation", origin.appID)
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO app_events(app_id,event_type,message,created_at) VALUES(?,'install-plan-cancelled','Queued catalog install plan was cancelled',?)`, origin.appID, now); err != nil {
			return InstallPlan{}, fmt.Errorf("record app cancellation event for %q: %w", origin.appID, err)
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM catalog_install_app_claims WHERE plan_id=?`, planID); err != nil {
		return InstallPlan{}, fmt.Errorf("release cancelled install plan claims: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit_events(request_id,actor_subject,device_id,action,target,result,created_at)
		VALUES(?,?,?,?,?,?,?)`, event.RequestID, event.ActorSubject, event.DeviceID, event.Action, event.Target, event.Result, now); err != nil {
		return InstallPlan{}, fmt.Errorf("audit install plan cancellation: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return InstallPlan{}, fmt.Errorf("commit install plan cancellation: %w", err)
	}
	plan.State, plan.UpdatedAt = "cancelled", time.Now().UTC()
	return plan, nil
}

func (s *Store) ListQueuedInstallPlans(ctx context.Context, limit int) ([]InstallPlan, error) {
	if limit < 1 || limit > 1000 {
		return nil, errors.New("queued install plan limit must be between 1 and 1000")
	}
	rows, err := s.db.QueryContext(ctx, `SELECT plan_id,request_key,requested_by,source_id,index_digest,index_generation,plan_digest,plan_json,state,error,created_at,updated_at
		FROM catalog_install_plans WHERE state='queued' ORDER BY created_at,plan_id LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	plans := make([]InstallPlan, 0)
	for rows.Next() {
		plan, err := scanInstallPlan(rows)
		if err != nil {
			return nil, err
		}
		plans = append(plans, plan)
	}
	return plans, rows.Err()
}

func (s *Store) ListReconciliationInstallPlans(ctx context.Context, limit int) ([]InstallPlan, error) {
	if limit < 1 || limit > 1000 {
		return nil, errors.New("reconciliation install plan limit must be between 1 and 1000")
	}
	rows, err := s.db.QueryContext(ctx, `SELECT plan_id,request_key,requested_by,source_id,index_digest,index_generation,plan_digest,plan_json,state,error,created_at,updated_at
		FROM catalog_install_plans WHERE state='rolling-back' ORDER BY updated_at,plan_id LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	plans := make([]InstallPlan, 0)
	for rows.Next() {
		plan, err := scanInstallPlan(rows)
		if err != nil {
			return nil, err
		}
		plans = append(plans, plan)
	}
	return plans, rows.Err()
}

func (s *Store) BeginInstallPlanReconciliation(ctx context.Context, planID, actor string) error {
	if strings.TrimSpace(planID) == "" || strings.TrimSpace(actor) == "" {
		return errors.New("install plan ID and actor are required")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `UPDATE catalog_install_plans SET state='rolling-back',error='',updated_at=?
		WHERE plan_id=? AND state='needs-reconciliation'`, timestamp(time.Now()), planID)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed == 0 {
		return errors.New("install plan is not awaiting reconciliation")
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit_events(request_id,actor_subject,device_id,action,target,result,created_at)
		VALUES(?,?, '', 'catalog.install-plan.reconcile', ?, 'success', ?)`, planID, actor, planID, timestamp(time.Now())); err != nil {
		return fmt.Errorf("audit install plan reconciliation request: %w", err)
	}
	return tx.Commit()
}

type sqlScanner interface{ Scan(...any) error }

func scanInstallPlan(row sqlScanner) (InstallPlan, error) {
	var plan InstallPlan
	var generation uint64
	var planJSON, createdAt, updatedAt string
	if err := row.Scan(&plan.ID, &plan.RequestKey, &plan.RequestedBy, &plan.SourceID, &plan.IndexDigest, &generation, &plan.PlanDigest,
		&planJSON, &plan.State, &plan.Error, &createdAt, &updatedAt); err != nil {
		return InstallPlan{}, err
	}
	plan.IndexGeneration = generation
	plan.PlanJSON = json.RawMessage(planJSON)
	var err error
	if plan.CreatedAt, err = parseTimestamp(createdAt); err != nil {
		return InstallPlan{}, err
	}
	if plan.UpdatedAt, err = parseTimestamp(updatedAt); err != nil {
		return InstallPlan{}, err
	}
	return plan, nil
}

func (s *Store) ListInstallPlanSteps(ctx context.Context, planID string) ([]InstallPlanStep, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT plan_id,ordinal,app_id,version,package_digest,manifest_digest,manifest_json,state,error
		FROM catalog_install_plan_steps WHERE plan_id=? ORDER BY ordinal`, planID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	steps := make([]InstallPlanStep, 0)
	for rows.Next() {
		var step InstallPlanStep
		var raw string
		if err := rows.Scan(&step.PlanID, &step.Ordinal, &step.AppID, &step.Version, &step.PackageDigest, &step.ManifestDigest, &raw, &step.State, &step.Error); err != nil {
			return nil, err
		}
		step.Manifest = json.RawMessage(raw)
		steps = append(steps, step)
	}
	return steps, rows.Err()
}

func (s *Store) GetInstallPlanClaim(ctx context.Context, appID string) (string, bool, error) {
	var planID string
	err := s.db.QueryRowContext(ctx, "SELECT plan_id FROM catalog_install_app_claims WHERE app_id=?", appID).Scan(&planID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return planID, true, nil
}

func (s *Store) TransitionInstallPlanStep(ctx context.Context, planID string, ordinal int, expected, next, message string) error {
	allowed := map[string]map[string]bool{
		"queued":               {"staging": true, "failed": true, "rolled-back": true, "needs-reconciliation": true},
		"staging":              {"staged": true, "failed": true, "rolled-back": true, "needs-reconciliation": true},
		"staged":               {"starting": true, "rolled-back": true, "needs-reconciliation": true},
		"starting":             {"running": true, "failed": true, "compensating": true, "needs-reconciliation": true},
		"running":              {"compensating": true, "needs-reconciliation": true},
		"compensating":         {"rolled-back": true, "needs-reconciliation": true},
		"failed":               {"compensating": true, "needs-reconciliation": true},
		"needs-reconciliation": {"compensating": true},
	}
	if ordinal < 0 || !allowed[expected][next] {
		return fmt.Errorf("install plan step transition %s -> %s is not allowed", expected, next)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var planState string
	if err := tx.QueryRowContext(ctx, "SELECT state FROM catalog_install_plans WHERE plan_id=?", planID).Scan(&planState); err != nil {
		return err
	}
	if planState == "needs-reconciliation" || planState == "succeeded" || planState == "rolled-back" {
		return fmt.Errorf("install plan step cannot change while parent plan is %s", planState)
	}
	allowedParentStates := map[string]map[string]bool{
		"staging":              {"staging": true},
		"staged":               {"staging": true},
		"starting":             {"starting": true},
		"running":              {"starting": true},
		"failed":               {"validating": true, "staging": true, "starting": true, "health-checking": true},
		"compensating":         {"rolling-back": true},
		"rolled-back":          {"rolling-back": true},
		"needs-reconciliation": {"validating": true, "staging": true, "starting": true, "health-checking": true, "rolling-back": true},
	}
	if !allowedParentStates[next][planState] {
		return fmt.Errorf("install plan step cannot enter %s while parent plan is %s", next, planState)
	}
	result, err := tx.ExecContext(ctx, `UPDATE catalog_install_plan_steps SET state=?,error=? WHERE plan_id=? AND ordinal=? AND state=?`,
		next, jobErrorForState(next, message), planID, ordinal, expected)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed == 0 {
		return errors.New("install plan step state changed or step does not exist")
	}
	return tx.Commit()
}

// MarkInterruptedInstallPlansForReconciliation never replays host side effects
// after a crash. It preserves app claims so other operations cannot race an
// uncertain container state.
func (s *Store) MarkInterruptedInstallPlansForReconciliation(ctx context.Context, limit int) (int, error) {
	if limit < 1 || limit > 1000 {
		return 0, errors.New("interrupted install plan limit must be between 1 and 1000")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT plan_id,requested_by FROM catalog_install_plans WHERE state IN ('validating','staging','starting','health-checking','rolling-back') ORDER BY updated_at,plan_id LIMIT ?`, limit)
	if err != nil {
		return 0, err
	}
	type interruptedPlan struct{ id, owner string }
	var plans []interruptedPlan
	for rows.Next() {
		var plan interruptedPlan
		if err := rows.Scan(&plan.id, &plan.owner); err != nil {
			rows.Close()
			return 0, err
		}
		plans = append(plans, plan)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	now := time.Now().UTC()
	for _, plan := range plans {
		updated, err := tx.ExecContext(ctx, `UPDATE catalog_install_plans SET state='needs-reconciliation',error='service restarted while runtime operations were in progress',updated_at=? WHERE plan_id=?`, timestamp(now), plan.id)
		if err != nil {
			return 0, err
		}
		changed, err := updated.RowsAffected()
		if err != nil || changed != 1 {
			return 0, errors.New("interrupted install plan changed during recovery")
		}
		if err := insertFailureNotificationTx(ctx, tx, plan.owner, "catalog-install-plan-attention", plan.id, now); err != nil {
			return 0, errors.New("interrupted install plan notification could not be stored")
		}
		if _, err := tx.ExecContext(ctx, `UPDATE catalog_install_plan_steps SET state='needs-reconciliation',error='service restarted while runtime operations were in progress'
			WHERE plan_id=? AND state IN ('staging','starting','running','compensating')`, plan.id); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return len(plans), nil
}

// TransitionInstallPlan uses compare-and-update semantics and releases app
// claims only after success or confirmed rollback, never on reconciliation.
func (s *Store) TransitionInstallPlan(ctx context.Context, planID, expected, next, message string) error {
	allowed := map[string]map[string]bool{
		"queued":               {"validating": true, "failed": true},
		"validating":           {"staging": true, "failed": true, "needs-reconciliation": true},
		"staging":              {"starting": true, "failed": true, "rolling-back": true, "needs-reconciliation": true},
		"starting":             {"health-checking": true, "failed": true, "rolling-back": true, "needs-reconciliation": true},
		"health-checking":      {"succeeded": true, "failed": true, "rolling-back": true, "needs-reconciliation": true},
		"rolling-back":         {"rolled-back": true, "needs-reconciliation": true},
		"failed":               {"rolling-back": true, "needs-reconciliation": true},
		"needs-reconciliation": {"rolling-back": true},
	}
	if !allowed[expected][next] {
		return fmt.Errorf("install plan transition %s -> %s is not allowed", expected, next)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	requiredStepState := map[string]string{"starting": "staged", "health-checking": "running", "succeeded": "running", "rolled-back": "rolled-back"}[next]
	if requiredStepState != "" {
		var incomplete int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM catalog_install_plan_steps WHERE plan_id=? AND state<>?", planID, requiredStepState).Scan(&incomplete); err != nil {
			return err
		}
		if incomplete != 0 {
			return fmt.Errorf("cannot transition install plan to %s while %d steps are not %s", next, incomplete, requiredStepState)
		}
	}
	now := time.Now().UTC()
	result, err := tx.ExecContext(ctx, "UPDATE catalog_install_plans SET state=?,error=?,updated_at=? WHERE plan_id=? AND state=?", next, jobErrorForState(next, message), timestamp(now), planID, expected)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed == 0 {
		return errors.New("install plan state changed or plan does not exist")
	}
	if next == "failed" || next == "rolled-back" || next == "needs-reconciliation" {
		var owner string
		if err := tx.QueryRowContext(ctx, "SELECT requested_by FROM catalog_install_plans WHERE plan_id=?", planID).Scan(&owner); err != nil {
			return errors.New("install plan owner could not be read for notification")
		}
		if err := insertFailureNotificationTx(ctx, tx, owner, "catalog-install-plan-attention", planID, now); err != nil {
			return errors.New("catalog install plan notification could not be stored")
		}
	}
	if next == "succeeded" || next == "rolled-back" {
		if _, err := tx.ExecContext(ctx, "DELETE FROM catalog_install_app_claims WHERE plan_id=?", planID); err != nil {
			return err
		}
	}
	return tx.Commit()
}
