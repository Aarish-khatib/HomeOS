package store

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"time"

	minecraftremote "homeos/internal/minecraft/remote"
)

const MaxMinecraftPlacementJobPageSize = 100

var (
	ErrMinecraftPlacementUnavailable       = errors.New("Minecraft placement is unavailable")
	ErrMinecraftPlacementConflict          = errors.New("Minecraft placement transition conflicts with current state")
	ErrMinecraftPlacementNotFound          = errors.New("Minecraft placement was not found")
	ErrMinecraftTargetStageReceiptRequired = errors.New("Minecraft target staging requires a verified target receipt")
	minecraftPlacementProfilePattern       = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{2,31}$`)
	minecraftPlacementJobIDPattern         = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// MinecraftPlacementCreateRequest binds a locally observed profile to one
// HomeOS owner, device, and idempotent request. OwnerID is an optional assertion
// against the store-owned opaque ID; OwnerSubject remains the authenticated
// OIDC subject used for access control in HomeOS.
type MinecraftPlacementCreateRequest struct {
	OwnerSubject  string
	OwnerID       string
	DeviceID      string
	ProfileID     string
	RequestID     string
	RequestKey    string
	RequestDigest string
	Running       bool
}

// MinecraftPlacementNodeProof contains metadata for a runner request whose
// Ed25519 signature was already verified by the API. The store still consumes
// its nonce atomically with the placement transition.
type MinecraftPlacementNodeProof struct {
	RunnerID  string
	RequestID string
	SignedAt  time.Time
}

// MinecraftPlacementTransitionRequest describes an authorized state-machine
// action. Evidence must be derived by the API from authenticated owner,
// Hearthside, and verified runner observations; this repository rechecks the
// state machine and persists the result atomically.
type MinecraftPlacementTransitionRequest struct {
	OwnerSubject     string
	DeviceID         string
	ProfileID        string
	RequestID        string
	RequestKey       string
	RequestDigest    string
	ExpectedRevision uint64
	ExpectedEpoch    uint64
	ExpectedJobID    string
	ExpectedJobKind  minecraftremote.PlacementJobKind
	Action           minecraftremote.PlacementAction
	Evidence         minecraftremote.PlacementEvidence
	NodeProof        *MinecraftPlacementNodeProof
}

// MinecraftPlacementJob is an immutable transition result. ResultPlacement
// is the exact placement snapshot produced by this request, so a retry returns
// the original result even after later transitions have advanced the profile.
type MinecraftPlacementJob struct {
	ID                 string                           `json:"jobId"`
	ProfileID          string                           `json:"profileId"`
	RequestID          string                           `json:"requestId"`
	Action             string                           `json:"action"`
	State              string                           `json:"state"`
	WorkflowID         string                           `json:"workflowId,omitempty"`
	WorkflowKind       minecraftremote.PlacementJobKind `json:"workflowKind,omitempty"`
	PlacementJobID     string                           `json:"placementJobId,omitempty"`
	PlacementJobKind   minecraftremote.PlacementJobKind `json:"placementJobKind,omitempty"`
	PriorWorkloadEpoch uint64                           `json:"priorWorkloadEpoch"`
	WorkloadEpoch      uint64                           `json:"workloadEpoch"`
	ResultingRevision  uint64                           `json:"resultingRevision"`
	ResultPlacement    minecraftremote.Placement        `json:"placement"`
	ReceiptDigest      string                           `json:"receiptDigest,omitempty"`
	CreatedAt          time.Time                        `json:"createdAt"`
	UpdatedAt          time.Time                        `json:"updatedAt"`
	ownerSubject       string
	deviceID           string
	requestKey         string
	requestDigest      string
	expectedRevision   uint64
	expectedEpoch      uint64
	expectedJobID      string
	expectedJobKind    minecraftremote.PlacementJobKind
}

// GetOrCreateMinecraftOwnerID returns the store-owned opaque protocol identity
// for an active owner. The random identifier is persisted on the household
// user row and remains stable across profile placements and restarts.
func (s *Store) GetOrCreateMinecraftOwnerID(ctx context.Context, ownerSubject string, now time.Time) (string, error) {
	if !validWorkerOwner(ownerSubject) || now.IsZero() {
		return "", ErrMinecraftPlacementUnavailable
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", errors.New("Minecraft owner identity transaction could not start")
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE household_users SET updated_at=updated_at WHERE subject=?`, ownerSubject); err != nil {
		return "", ErrMinecraftPlacementUnavailable
	}
	ownerID, err := getOrCreateMinecraftOwnerIDTx(ctx, tx, ownerSubject, now.UTC())
	if err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", errors.New("Minecraft owner identity transaction could not commit")
	}
	return ownerID, nil
}

// CreateInitialMinecraftPlacement creates the sole initial local placement
// row. It accepts only an initial record shape and returns the stored snapshot
// for a safe idempotent replay.
func (s *Store) CreateInitialMinecraftPlacement(ctx context.Context, request MinecraftPlacementCreateRequest, now time.Time) (MinecraftPlacementJob, bool, error) {
	if !validMinecraftPlacementCreateRequest(request) || now.IsZero() {
		return MinecraftPlacementJob{}, false, ErrMinecraftPlacementUnavailable
	}
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return MinecraftPlacementJob{}, false, errors.New("Minecraft placement creation transaction could not start")
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM minecraft_runner_nonces WHERE expires_at<=?`, timestamp(now)); err != nil {
		return MinecraftPlacementJob{}, false, errors.New("Minecraft runner nonces could not be pruned")
	}
	if err := requireMinecraftPlacementActor(ctx, tx, request.OwnerSubject, request.DeviceID, now); err != nil {
		return MinecraftPlacementJob{}, false, err
	}
	ownerID, err := getOrCreateMinecraftOwnerIDTx(ctx, tx, request.OwnerSubject, now)
	if err != nil {
		return MinecraftPlacementJob{}, false, err
	}
	if request.OwnerID != "" && request.OwnerID != ownerID {
		return MinecraftPlacementJob{}, false, ErrMinecraftPlacementUnavailable
	}
	if existing, replay, err := findMinecraftPlacementIdempotency(ctx, tx, request.OwnerSubject, request.ProfileID, request.RequestKey,
		request.RequestDigest, request.DeviceID, "create-initial", 0, 0, "", ""); err != nil || replay {
		if err != nil {
			return MinecraftPlacementJob{}, false, err
		}
		if err := tx.Commit(); err != nil {
			return MinecraftPlacementJob{}, false, errors.New("Minecraft placement replay transaction could not commit")
		}
		return existing, true, nil
	}
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM homeos_minecraft_placements WHERE owner_subject=? AND profile_id=?`,
		request.OwnerSubject, request.ProfileID).Scan(&count); err != nil {
		return MinecraftPlacementJob{}, false, errors.New("existing Minecraft placement could not be checked")
	}
	if count != 0 {
		return MinecraftPlacementJob{}, false, ErrMinecraftPlacementConflict
	}
	placement, err := minecraftremote.NewLocalPlacement(ownerID, request.ProfileID, request.Running)
	if err != nil {
		return MinecraftPlacementJob{}, false, ErrMinecraftPlacementUnavailable
	}
	placementJSON, err := json.Marshal(placement)
	if err != nil {
		return MinecraftPlacementJob{}, false, errors.New("initial Minecraft placement could not be encoded")
	}
	jobID, err := newMinecraftPlacementJobID()
	if err != nil {
		return MinecraftPlacementJob{}, false, errors.New("Minecraft placement job ID could not be generated")
	}
	createdAt := timestamp(now)
	if _, err := tx.ExecContext(ctx, `INSERT INTO homeos_minecraft_placements(owner_subject,profile_id,placement_json,revision,epoch,phase,active_location,target_id,placement_job_id,placement_job_kind,updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?)`, request.OwnerSubject, request.ProfileID, string(placementJSON), placement.Revision,
		placement.Epoch, placement.Phase, placement.ActiveLocation, placement.TargetID, placement.JobID, placement.JobKind, createdAt); err != nil {
		return MinecraftPlacementJob{}, false, ErrMinecraftPlacementConflict
	}
	job := MinecraftPlacementJob{
		ID: jobID, ProfileID: request.ProfileID, RequestID: request.RequestID, Action: "create-initial", State: "succeeded",
		PriorWorkloadEpoch: 0, WorkloadEpoch: placement.Epoch, ResultingRevision: placement.Revision,
		ResultPlacement: placement, CreatedAt: now, UpdatedAt: now,
		ownerSubject: request.OwnerSubject, deviceID: request.DeviceID, requestKey: request.RequestKey, requestDigest: request.RequestDigest,
	}
	if err := insertMinecraftPlacementJob(ctx, tx, job, 0, 0, "", "", request.RequestDigest, request.RequestKey); err != nil {
		return MinecraftPlacementJob{}, false, err
	}
	if err := insertAuditTx(ctx, tx, AuditEvent{
		RequestID: request.RequestID, ActorSubject: request.OwnerSubject, DeviceID: request.DeviceID,
		Action: "minecraft.placement.create", Target: request.ProfileID, Result: "success",
	}); err != nil {
		return MinecraftPlacementJob{}, false, errors.New("Minecraft placement creation audit could not be recorded")
	}
	if err := tx.Commit(); err != nil {
		return MinecraftPlacementJob{}, false, errors.New("Minecraft placement creation transaction could not commit")
	}
	return job, false, nil
}

// GetMinecraftPlacement returns a strict, owner-scoped durable placement.
func (s *Store) GetMinecraftPlacement(ctx context.Context, ownerSubject, profileID string) (minecraftremote.Placement, error) {
	if !validWorkerOwner(ownerSubject) || !minecraftPlacementProfilePattern.MatchString(profileID) {
		return minecraftremote.Placement{}, ErrMinecraftPlacementUnavailable
	}
	placement, err := scanMinecraftPlacement(s.db.QueryRowContext(ctx, `SELECT placement_json,revision,epoch,phase,active_location,target_id,placement_job_id,placement_job_kind,
		(SELECT minecraft_owner_id FROM household_users WHERE subject=homeos_minecraft_placements.owner_subject)
		FROM homeos_minecraft_placements WHERE owner_subject=? AND profile_id=?`, ownerSubject, profileID), ownerSubject, profileID)
	if errors.Is(err, sql.ErrNoRows) {
		return minecraftremote.Placement{}, ErrMinecraftPlacementNotFound
	}
	return placement, err
}

// AdvanceMinecraftPlacement applies the remote state machine against a fresh
// placement row and atomically writes its snapshot, durable job, runner nonce,
// and audit event. It never accepts a caller-supplied resulting placement.
func (s *Store) AdvanceMinecraftPlacement(ctx context.Context, request MinecraftPlacementTransitionRequest, now time.Time) (MinecraftPlacementJob, bool, error) {
	if request.Action == minecraftremote.ActionTargetStaged {
		return MinecraftPlacementJob{}, false, ErrMinecraftTargetStageReceiptRequired
	}
	if !validMinecraftPlacementTransitionRequest(request) || now.IsZero() {
		return MinecraftPlacementJob{}, false, ErrMinecraftPlacementUnavailable
	}
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return MinecraftPlacementJob{}, false, errors.New("Minecraft placement transition transaction could not start")
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM minecraft_runner_nonces WHERE expires_at<=?`, timestamp(now)); err != nil {
		return MinecraftPlacementJob{}, false, errors.New("Minecraft runner nonces could not be pruned")
	}
	if err := requireMinecraftPlacementActor(ctx, tx, request.OwnerSubject, request.DeviceID, now); err != nil {
		return MinecraftPlacementJob{}, false, err
	}
	if existing, replay, err := findMinecraftPlacementIdempotency(ctx, tx, request.OwnerSubject, request.ProfileID, request.RequestKey,
		request.RequestDigest, request.DeviceID, string(request.Action), request.ExpectedRevision, request.ExpectedEpoch,
		request.ExpectedJobID, string(request.ExpectedJobKind)); err != nil || replay {
		if err != nil {
			return MinecraftPlacementJob{}, false, err
		}
		if err := tx.Commit(); err != nil {
			return MinecraftPlacementJob{}, false, errors.New("Minecraft placement replay transaction could not commit")
		}
		return existing, true, nil
	}
	current, err := scanMinecraftPlacement(tx.QueryRowContext(ctx, `SELECT placement_json,revision,epoch,phase,active_location,target_id,placement_job_id,placement_job_kind,
		(SELECT minecraft_owner_id FROM household_users WHERE subject=homeos_minecraft_placements.owner_subject)
		FROM homeos_minecraft_placements WHERE owner_subject=? AND profile_id=?`, request.OwnerSubject, request.ProfileID), request.OwnerSubject, request.ProfileID)
	if errors.Is(err, sql.ErrNoRows) {
		return MinecraftPlacementJob{}, false, ErrMinecraftPlacementNotFound
	}
	if err != nil {
		return MinecraftPlacementJob{}, false, errors.New("stored Minecraft placement is invalid")
	}
	if current.Revision != request.ExpectedRevision || current.Epoch != request.ExpectedEpoch || current.JobID != request.ExpectedJobID || current.JobKind != request.ExpectedJobKind {
		return MinecraftPlacementJob{}, false, ErrMinecraftPlacementConflict
	}
	evidence := request.Evidence
	if evidence.OwnerID != current.OwnerID || evidence.ProfileID != current.ProfileID || evidence.Epoch != current.Epoch {
		return MinecraftPlacementJob{}, false, ErrMinecraftPlacementConflict
	}
	if targetID := minecraftPlacementDispatchTarget(request.Action, current, evidence); targetID != "" {
		if err := requireMinecraftPlacementTarget(ctx, tx, request.OwnerSubject, targetID); err != nil {
			return MinecraftPlacementJob{}, false, err
		}
	}
	evidence.Now = now
	next, err := minecraftremote.AdvancePlacement(current, request.Action, evidence)
	if err != nil {
		return MinecraftPlacementJob{}, false, fmt.Errorf("Minecraft placement transition rejected: %w", err)
	}
	if err := minecraftremote.ValidatePlacement(next); err != nil {
		return MinecraftPlacementJob{}, false, errors.New("Minecraft placement transition produced invalid state")
	}
	requiresNodeProof := minecraftPlacementActionRequiresNodeProof(request.Action)
	if requiresNodeProof != (request.NodeProof != nil) {
		return MinecraftPlacementJob{}, false, ErrMinecraftPlacementUnavailable
	}
	if requiresNodeProof {
		proof := request.NodeProof
		if proof.RunnerID != current.TargetID {
			return MinecraftPlacementJob{}, false, ErrMinecraftRunnerUnavailable
		}
		if err := acceptMinecraftRunnerNonceTx(ctx, tx, request.OwnerSubject, proof.RunnerID, proof.RequestID, proof.SignedAt, now); err != nil {
			return MinecraftPlacementJob{}, false, err
		}
	}
	placementJSON, err := json.Marshal(next)
	if err != nil {
		return MinecraftPlacementJob{}, false, errors.New("next Minecraft placement could not be encoded")
	}
	updated, err := tx.ExecContext(ctx, `UPDATE homeos_minecraft_placements SET placement_json=?,revision=?,epoch=?,phase=?,active_location=?,target_id=?,placement_job_id=?,placement_job_kind=?,updated_at=?
		WHERE owner_subject=? AND profile_id=? AND revision=? AND epoch=? AND phase=? AND active_location=? AND target_id=? AND placement_job_id=? AND placement_job_kind=?`,
		string(placementJSON), next.Revision, next.Epoch, next.Phase, next.ActiveLocation, next.TargetID, next.JobID, next.JobKind, timestamp(now),
		request.OwnerSubject, request.ProfileID, current.Revision, current.Epoch, current.Phase, current.ActiveLocation, current.TargetID, current.JobID, current.JobKind)
	if err != nil {
		return MinecraftPlacementJob{}, false, errors.New("Minecraft placement compare-and-swap failed")
	}
	changed, err := updated.RowsAffected()
	if err != nil || changed != 1 {
		return MinecraftPlacementJob{}, false, ErrMinecraftPlacementConflict
	}
	workflowID, workflowKind, err := minecraftPlacementWorkflow(ctx, tx, request, current, next)
	if err != nil {
		return MinecraftPlacementJob{}, false, err
	}
	state := minecraftPlacementJobState(request.Action, next)
	jobID, err := newMinecraftPlacementJobID()
	if err != nil {
		return MinecraftPlacementJob{}, false, errors.New("Minecraft placement job ID could not be generated")
	}
	job := MinecraftPlacementJob{
		ID: jobID, ProfileID: request.ProfileID, RequestID: request.RequestID, Action: string(request.Action), State: state,
		WorkflowID: workflowID, WorkflowKind: workflowKind, PlacementJobID: next.JobID, PlacementJobKind: next.JobKind,
		PriorWorkloadEpoch: current.Epoch, WorkloadEpoch: next.Epoch, ResultingRevision: next.Revision,
		ResultPlacement: next, CreatedAt: now, UpdatedAt: now,
		ownerSubject: request.OwnerSubject, deviceID: request.DeviceID, requestKey: request.RequestKey, requestDigest: request.RequestDigest,
		expectedRevision: request.ExpectedRevision, expectedEpoch: request.ExpectedEpoch,
		expectedJobID: request.ExpectedJobID, expectedJobKind: request.ExpectedJobKind,
	}
	if err := insertMinecraftPlacementJob(ctx, tx, job, request.ExpectedRevision, request.ExpectedEpoch,
		request.ExpectedJobID, string(request.ExpectedJobKind), request.RequestDigest, request.RequestKey); err != nil {
		return MinecraftPlacementJob{}, false, err
	}
	if err := insertAuditTx(ctx, tx, AuditEvent{
		RequestID: request.RequestID, ActorSubject: request.OwnerSubject, DeviceID: request.DeviceID,
		Action: "minecraft.placement.transition", Target: request.ProfileID, Result: "success",
	}); err != nil {
		return MinecraftPlacementJob{}, false, errors.New("Minecraft placement transition audit could not be recorded")
	}
	if err := tx.Commit(); err != nil {
		return MinecraftPlacementJob{}, false, errors.New("Minecraft placement transition transaction could not commit")
	}
	return job, false, nil
}

// LookupMinecraftPlacementTransition returns the current owner-scoped
// placement together with an exact idempotency replay, if one exists. The
// owner and enrolled device are revalidated in the same read transaction as
// the placement/job snapshots. This lets callers avoid repeating an external
// side effect (such as creating a backup) after a completed transition.
func (s *Store) LookupMinecraftPlacementTransition(ctx context.Context, request MinecraftPlacementTransitionRequest, now time.Time) (minecraftremote.Placement, MinecraftPlacementJob, bool, error) {
	if !validMinecraftPlacementTransitionRequest(request) || now.IsZero() {
		return minecraftremote.Placement{}, MinecraftPlacementJob{}, false, ErrMinecraftPlacementUnavailable
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return minecraftremote.Placement{}, MinecraftPlacementJob{}, false, errors.New("Minecraft placement replay lookup transaction could not start")
	}
	defer tx.Rollback()
	if err := requireMinecraftPlacementActor(ctx, tx, request.OwnerSubject, request.DeviceID, now.UTC()); err != nil {
		return minecraftremote.Placement{}, MinecraftPlacementJob{}, false, err
	}
	placement, err := scanMinecraftPlacement(tx.QueryRowContext(ctx, `SELECT placement_json,revision,epoch,phase,active_location,target_id,placement_job_id,placement_job_kind,
		(SELECT minecraft_owner_id FROM household_users WHERE subject=homeos_minecraft_placements.owner_subject)
		FROM homeos_minecraft_placements WHERE owner_subject=? AND profile_id=?`, request.OwnerSubject, request.ProfileID), request.OwnerSubject, request.ProfileID)
	if errors.Is(err, sql.ErrNoRows) {
		return minecraftremote.Placement{}, MinecraftPlacementJob{}, false, ErrMinecraftPlacementNotFound
	}
	if err != nil {
		return minecraftremote.Placement{}, MinecraftPlacementJob{}, false, errors.New("stored Minecraft placement is invalid")
	}
	job, replay, err := findMinecraftPlacementIdempotency(ctx, tx, request.OwnerSubject, request.ProfileID, request.RequestKey,
		request.RequestDigest, request.DeviceID, string(request.Action), request.ExpectedRevision, request.ExpectedEpoch,
		request.ExpectedJobID, string(request.ExpectedJobKind))
	if err != nil {
		return minecraftremote.Placement{}, MinecraftPlacementJob{}, false, err
	}
	if err := tx.Commit(); err != nil {
		return minecraftremote.Placement{}, MinecraftPlacementJob{}, false, errors.New("Minecraft placement replay lookup transaction could not commit")
	}
	return placement, job, replay, nil
}

// GetMinecraftPlacementJob retrieves a transition record by owner, profile,
// and opaque record ID. Its immutable placement snapshot is validated on read.
func (s *Store) GetMinecraftPlacementJob(ctx context.Context, ownerSubject, profileID, jobRecordID string) (MinecraftPlacementJob, error) {
	if !validWorkerOwner(ownerSubject) || !minecraftPlacementProfilePattern.MatchString(profileID) || !minecraftPlacementJobIDPattern.MatchString(jobRecordID) {
		return MinecraftPlacementJob{}, ErrMinecraftPlacementUnavailable
	}
	job, err := scanMinecraftPlacementJob(s.db.QueryRowContext(ctx, minecraftPlacementJobSelect+` WHERE owner_subject=? AND profile_id=? AND job_record_id=?`,
		ownerSubject, profileID, jobRecordID))
	if errors.Is(err, sql.ErrNoRows) {
		return MinecraftPlacementJob{}, ErrMinecraftPlacementNotFound
	}
	return job, err
}

// ListMinecraftPlacementJobs returns bounded, newest-first transition history.
func (s *Store) ListMinecraftPlacementJobs(ctx context.Context, ownerSubject, profileID string, limit int) ([]MinecraftPlacementJob, error) {
	if !validWorkerOwner(ownerSubject) || !minecraftPlacementProfilePattern.MatchString(profileID) || limit < 1 || limit > MaxMinecraftPlacementJobPageSize {
		return nil, ErrMinecraftPlacementUnavailable
	}
	rows, err := s.db.QueryContext(ctx, minecraftPlacementJobSelect+` WHERE owner_subject=? AND profile_id=? ORDER BY created_at DESC,job_record_id DESC LIMIT ?`,
		ownerSubject, profileID, limit)
	if err != nil {
		return nil, errors.New("Minecraft placement history could not be read")
	}
	defer rows.Close()
	jobs := make([]MinecraftPlacementJob, 0, limit)
	for rows.Next() {
		job, scanErr := scanMinecraftPlacementJob(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		jobs = append(jobs, job)
	}
	if err := rows.Err(); err != nil {
		return nil, errors.New("Minecraft placement history could not be read")
	}
	return jobs, nil
}

const minecraftPlacementJobSelect = `SELECT job_record_id,owner_subject,device_id,profile_id,request_id,request_key,request_digest,action,
	expected_revision,expected_epoch,expected_job_id,expected_job_kind,workflow_id,workflow_kind,placement_job_id,placement_job_kind,state,
	prior_workload_epoch,workload_epoch,resulting_revision,result_placement_json,created_at,updated_at,
	(SELECT minecraft_owner_id FROM household_users WHERE subject=minecraft_placement_jobs.owner_subject) FROM minecraft_placement_jobs`

func insertMinecraftPlacementJob(ctx context.Context, tx *sql.Tx, job MinecraftPlacementJob, expectedRevision, expectedEpoch uint64,
	expectedJobID, expectedJobKind, requestDigest, requestKey string) error {
	resultJSON, err := json.Marshal(job.ResultPlacement)
	if err != nil {
		return errors.New("Minecraft placement job result could not be encoded")
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO minecraft_placement_jobs(job_record_id,owner_subject,device_id,profile_id,request_id,request_key,request_digest,action,
		expected_revision,expected_epoch,expected_job_id,expected_job_kind,workflow_id,workflow_kind,placement_job_id,placement_job_kind,state,
		prior_workload_epoch,workload_epoch,resulting_revision,result_placement_json,created_at,updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, job.ID, job.ownerSubject, job.deviceID, job.ProfileID, job.RequestID,
		requestKey, requestDigest, job.Action, expectedRevision, expectedEpoch, expectedJobID, expectedJobKind, job.WorkflowID, job.WorkflowKind,
		job.PlacementJobID, job.PlacementJobKind, job.State, job.PriorWorkloadEpoch, job.WorkloadEpoch, job.ResultingRevision,
		string(resultJSON), timestamp(job.CreatedAt), timestamp(job.UpdatedAt))
	if err != nil {
		return ErrMinecraftPlacementConflict
	}
	return nil
}

func findMinecraftPlacementIdempotency(ctx context.Context, tx *sql.Tx, ownerSubject, profileID, requestKey, requestDigest,
	deviceID, action string, expectedRevision, expectedEpoch uint64, expectedJobID, expectedJobKind string) (MinecraftPlacementJob, bool, error) {
	job, err := scanMinecraftPlacementJob(tx.QueryRowContext(ctx, minecraftPlacementJobSelect+` WHERE owner_subject=? AND profile_id=? AND request_key=?`,
		ownerSubject, profileID, requestKey))
	if errors.Is(err, sql.ErrNoRows) {
		return MinecraftPlacementJob{}, false, nil
	}
	if err != nil {
		return MinecraftPlacementJob{}, false, errors.New("Minecraft placement idempotency record is invalid")
	}
	if job.requestDigest != requestDigest || job.deviceID != deviceID || job.Action != action ||
		job.expectedRevision != expectedRevision || job.expectedEpoch != expectedEpoch || job.expectedJobID != expectedJobID ||
		string(job.expectedJobKind) != expectedJobKind {
		return MinecraftPlacementJob{}, false, ErrMinecraftPlacementConflict
	}
	return job, true, nil
}

func scanMinecraftPlacement(row interface{ Scan(...any) error }, ownerSubject, profileID string) (minecraftremote.Placement, error) {
	var encoded, phase, activeLocation, targetID, placementJobID, placementJobKind string
	var storedOwnerID string
	var revision, epoch uint64
	if err := row.Scan(&encoded, &revision, &epoch, &phase, &activeLocation, &targetID, &placementJobID, &placementJobKind, &storedOwnerID); err != nil {
		return minecraftremote.Placement{}, err
	}
	var placement minecraftremote.Placement
	if err := decodeStrictPlacement([]byte(encoded), &placement); err != nil || minecraftremote.ValidatePlacement(placement) != nil ||
		!minecraftPlacementJobIDPattern.MatchString(storedOwnerID) || placement.OwnerID != storedOwnerID ||
		placement.ProfileID != profileID || placement.Revision != revision || placement.Epoch != epoch ||
		string(placement.Phase) != phase || string(placement.ActiveLocation) != activeLocation || placement.TargetID != targetID ||
		placement.JobID != placementJobID || string(placement.JobKind) != placementJobKind || ownerSubject == "" {
		return minecraftremote.Placement{}, errors.New("stored Minecraft placement failed strict validation")
	}
	return placement, nil
}

func scanMinecraftPlacementJob(row interface{ Scan(...any) error }) (MinecraftPlacementJob, error) {
	var job MinecraftPlacementJob
	var createdAt, updatedAt, resultJSON, storedOwnerID string
	var expectedRevision, expectedEpoch, priorEpoch, workloadEpoch, resultingRevision uint64
	if err := row.Scan(&job.ID, &job.ownerSubject, &job.deviceID, &job.ProfileID, &job.RequestID, &job.requestKey,
		&job.requestDigest, &job.Action, &expectedRevision, &expectedEpoch, &job.expectedJobID, &job.expectedJobKind,
		&job.WorkflowID, &job.WorkflowKind, &job.PlacementJobID, &job.PlacementJobKind, &job.State, &priorEpoch,
		&workloadEpoch, &resultingRevision, &resultJSON, &createdAt, &updatedAt, &storedOwnerID); err != nil {
		return MinecraftPlacementJob{}, err
	}
	if !minecraftPlacementJobIDPattern.MatchString(job.ID) || !validWorkerOwner(job.ownerSubject) || !validRecoveryDeviceID(job.deviceID) ||
		!minecraftPlacementProfilePattern.MatchString(job.ProfileID) || !validWorkerText(job.RequestID, 128) ||
		!validDataRetentionRequestKey(job.requestKey) || !validWorkerCodeHash(job.requestDigest) || job.Action == "" ||
		!validMinecraftPlacementJobState(job.State) || (job.WorkflowID != "" && !minecraftPlacementJobIDPattern.MatchString(job.WorkflowID)) ||
		!validMinecraftPlacementJobKind(job.WorkflowKind) || !validMinecraftPlacementJobKind(job.PlacementJobKind) ||
		(job.expectedJobID != "" && !minecraftPlacementJobIDPattern.MatchString(job.expectedJobID)) ||
		!validMinecraftPlacementJobKind(job.expectedJobKind) || resultingRevision == 0 || workloadEpoch == 0 ||
		priorEpoch >= workloadEpoch && priorEpoch != workloadEpoch || !minecraftPlacementJobIDPattern.MatchString(storedOwnerID) {
		return MinecraftPlacementJob{}, errors.New("stored Minecraft placement job metadata is invalid")
	}
	if err := decodeStrictPlacement([]byte(resultJSON), &job.ResultPlacement); err != nil || minecraftremote.ValidatePlacement(job.ResultPlacement) != nil ||
		job.ResultPlacement.ProfileID != job.ProfileID || job.ResultPlacement.Revision != resultingRevision || job.ResultPlacement.Epoch != workloadEpoch ||
		job.ResultPlacement.JobID != job.PlacementJobID || job.ResultPlacement.JobKind != job.PlacementJobKind || job.ResultPlacement.OwnerID != storedOwnerID {
		return MinecraftPlacementJob{}, errors.New("stored Minecraft placement job snapshot is invalid")
	}
	var err error
	if job.CreatedAt, err = parseTimestamp(createdAt); err != nil || job.CreatedAt.IsZero() {
		return MinecraftPlacementJob{}, errors.New("stored Minecraft placement job creation time is invalid")
	}
	if job.UpdatedAt, err = parseTimestamp(updatedAt); err != nil || job.UpdatedAt.Before(job.CreatedAt) {
		return MinecraftPlacementJob{}, errors.New("stored Minecraft placement job update time is invalid")
	}
	job.PriorWorkloadEpoch = priorEpoch
	job.WorkloadEpoch = workloadEpoch
	job.ResultingRevision = resultingRevision
	if job.Action == string(minecraftremote.ActionTargetStaged) {
		job.ReceiptDigest = job.requestDigest
	}
	job.expectedRevision = expectedRevision
	job.expectedEpoch = expectedEpoch
	return job, nil
}

func decodeStrictPlacement(encoded []byte, destination *minecraftremote.Placement) error {
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return errors.New("placement JSON contains trailing data")
	}
	return nil
}

func requireMinecraftPlacementActor(ctx context.Context, tx *sql.Tx, ownerSubject, deviceID string, now time.Time) error {
	if !validWorkerOwner(ownerSubject) || !validRecoveryDeviceID(deviceID) {
		return ErrMinecraftPlacementUnavailable
	}
	if active, err := hasActiveWorkerOwner(ctx, tx, ownerSubject, now); err != nil || !active {
		return ErrMinecraftPlacementUnavailable
	}
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM enrolled_devices WHERE device_id=? AND user_subject=? AND revoked_at=''`, deviceID, ownerSubject).Scan(&count); err != nil || count != 1 {
		return ErrMinecraftPlacementUnavailable
	}
	return nil
}

func requireMinecraftPlacementTarget(ctx context.Context, tx *sql.Tx, ownerSubject, runnerID string) error {
	if !validMinecraftRunnerID(runnerID) {
		return ErrMinecraftRunnerUnavailable
	}
	var storedOwner, state string
	err := tx.QueryRowContext(ctx, `SELECT owner_subject,state FROM homeos_minecraft_runners WHERE runner_id=?`, runnerID).Scan(&storedOwner, &state)
	if err != nil || storedOwner != ownerSubject || state != "active" {
		return ErrMinecraftRunnerUnavailable
	}
	return nil
}

func minecraftPlacementDispatchTarget(action minecraftremote.PlacementAction, current minecraftremote.Placement, evidence minecraftremote.PlacementEvidence) string {
	switch action {
	case minecraftremote.ActionBeginOffload:
		return evidence.TargetID
	case minecraftremote.ActionBeginReturn, minecraftremote.ActionBeginRemoteStop, minecraftremote.ActionBeginRemoteStart,
		minecraftremote.ActionAuthorizeTargetStart, minecraftremote.ActionTargetStartDispatched,
		minecraftremote.ActionAbortBeforeStart:
		return current.TargetID
	default:
		return ""
	}
}

func validMinecraftPlacementCreateRequest(request MinecraftPlacementCreateRequest) bool {
	if !validWorkerOwner(request.OwnerSubject) || !validRecoveryDeviceID(request.DeviceID) || !validWorkerText(request.RequestID, 128) ||
		!validDataRetentionRequestKey(request.RequestKey) || !validWorkerCodeHash(request.RequestDigest) ||
		!minecraftPlacementProfilePattern.MatchString(request.ProfileID) {
		return false
	}
	if request.OwnerID == "" {
		return true
	}
	_, err := minecraftremote.NewLocalPlacement(request.OwnerID, request.ProfileID, request.Running)
	return err == nil
}

func getOrCreateMinecraftOwnerIDTx(ctx context.Context, tx *sql.Tx, ownerSubject string, now time.Time) (string, error) {
	if tx == nil || !validWorkerOwner(ownerSubject) || now.IsZero() {
		return "", ErrMinecraftPlacementUnavailable
	}
	if active, err := hasActiveWorkerOwner(ctx, tx, ownerSubject, now); err != nil || !active {
		return "", ErrMinecraftPlacementUnavailable
	}
	var ownerID string
	var disabled int
	if err := tx.QueryRowContext(ctx, `SELECT minecraft_owner_id,disabled FROM household_users WHERE subject=?`, ownerSubject).Scan(&ownerID, &disabled); err != nil || disabled != 0 {
		return "", ErrMinecraftPlacementUnavailable
	}
	if ownerID != "" {
		if !minecraftPlacementJobIDPattern.MatchString(ownerID) {
			return "", errors.New("stored Minecraft owner identity is invalid")
		}
		return ownerID, nil
	}
	for attempt := 0; attempt < 3; attempt++ {
		generated, err := newMinecraftPlacementJobID()
		if err != nil {
			return "", errors.New("Minecraft owner identity could not be generated")
		}
		updated, err := tx.ExecContext(ctx, `UPDATE household_users SET minecraft_owner_id=? WHERE subject=? AND disabled=0 AND minecraft_owner_id=''`, generated, ownerSubject)
		if err != nil {
			continue
		}
		changed, err := updated.RowsAffected()
		if err != nil {
			return "", errors.New("Minecraft owner identity update could not be checked")
		}
		if changed == 1 {
			return generated, nil
		}
		if err := tx.QueryRowContext(ctx, `SELECT minecraft_owner_id FROM household_users WHERE subject=?`, ownerSubject).Scan(&ownerID); err != nil {
			return "", ErrMinecraftPlacementUnavailable
		}
		if minecraftPlacementJobIDPattern.MatchString(ownerID) {
			return ownerID, nil
		}
	}
	return "", errors.New("Minecraft owner identity could not be persisted")
}

func validMinecraftPlacementTransitionRequest(request MinecraftPlacementTransitionRequest) bool {
	if !validWorkerOwner(request.OwnerSubject) || !validRecoveryDeviceID(request.DeviceID) || !minecraftPlacementProfilePattern.MatchString(request.ProfileID) ||
		!validWorkerText(request.RequestID, 128) || !validDataRetentionRequestKey(request.RequestKey) || !validWorkerCodeHash(request.RequestDigest) ||
		request.ExpectedRevision == 0 || request.ExpectedEpoch == 0 || request.Action == "" ||
		(request.ExpectedJobID != "" && !minecraftPlacementJobIDPattern.MatchString(request.ExpectedJobID)) || !validMinecraftPlacementJobKind(request.ExpectedJobKind) {
		return false
	}
	return true
}

func validMinecraftPlacementJobState(state string) bool {
	switch state {
	case "active", "uncertain", "succeeded", "aborted", "reconciled":
		return true
	default:
		return false
	}
}

func validMinecraftPlacementJobKind(kind minecraftremote.PlacementJobKind) bool {
	switch kind {
	case "", minecraftremote.JobOffload, minecraftremote.JobReturn, minecraftremote.JobRemoteStop, minecraftremote.JobRemoteStart:
		return true
	default:
		return false
	}
}

func minecraftPlacementActionRequiresNodeProof(action minecraftremote.PlacementAction) bool {
	switch action {
	case minecraftremote.ActionTargetStaged, minecraftremote.ActionTargetStarted, minecraftremote.ActionRemoteStopped,
		minecraftremote.ActionTargetStopped, minecraftremote.ActionReconcileTargetStopped, minecraftremote.ActionReconcileTargetRunning,
		minecraftremote.ActionReconcileLocalStopped, minecraftremote.ActionReconcileLocalRunning,
		minecraftremote.ActionAbortBeforeStart:
		return true
	default:
		return false
	}
}

func minecraftPlacementJobState(action minecraftremote.PlacementAction, placement minecraftremote.Placement) string {
	if placement.Phase == minecraftremote.PhaseUncertain {
		return "uncertain"
	}
	if placement.Phase != minecraftremote.PhaseIdle {
		return "active"
	}
	switch action {
	case minecraftremote.ActionAbortBeforeStart:
		return "aborted"
	case minecraftremote.ActionReconcileTargetStopped, minecraftremote.ActionReconcileTargetRunning,
		minecraftremote.ActionReconcileLocalStopped, minecraftremote.ActionReconcileLocalRunning:
		return "reconciled"
	default:
		return "succeeded"
	}
}

func minecraftPlacementWorkflow(ctx context.Context, tx *sql.Tx, request MinecraftPlacementTransitionRequest, current, next minecraftremote.Placement) (string, minecraftremote.PlacementJobKind, error) {
	if current.JobID == "" {
		if next.JobID == "" {
			return "", "", nil
		}
		return next.JobID, next.JobKind, nil
	}
	var workflowID, workflowKind, placementJobID, placementJobKind, state string
	err := tx.QueryRowContext(ctx, `SELECT workflow_id,workflow_kind,placement_job_id,placement_job_kind,state FROM minecraft_placement_jobs
		WHERE owner_subject=? AND profile_id=? AND state IN ('active','uncertain') ORDER BY resulting_revision DESC,created_at DESC LIMIT 1`,
		request.OwnerSubject, request.ProfileID).Scan(&workflowID, &workflowKind, &placementJobID, &placementJobKind, &state)
	if err != nil || workflowID == "" || state == "" || placementJobID != current.JobID || placementJobKind != string(current.JobKind) {
		return "", "", ErrMinecraftPlacementConflict
	}
	return workflowID, minecraftremote.PlacementJobKind(workflowKind), nil
}

func newMinecraftPlacementJobID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}
