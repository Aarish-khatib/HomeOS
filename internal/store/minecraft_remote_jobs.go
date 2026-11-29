package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"strings"
	"time"

	minecraftremote "homeos/internal/minecraft/remote"
)

const (
	MaxMinecraftRemoteJobPageSize     = 100
	MinecraftRemoteJobLeaseLifetime   = 90 * time.Second
	MaxMinecraftRemoteJobAttempts     = 10
	MinecraftRunnerStopCapability     = "stop"
	MinecraftRunnerHeartbeatFreshness = 90 * time.Second
)

type MinecraftRemoteJobKind string

const (
	MinecraftRemoteJobStatus        MinecraftRemoteJobKind = "status"
	MinecraftRemoteJobPreflight     MinecraftRemoteJobKind = "preflight"
	MinecraftRemoteJobStop          MinecraftRemoteJobKind = "stop"
	MinecraftRemoteJobStartSelected MinecraftRemoteJobKind = "start-selected"
	MinecraftRemoteJobBackupExport  MinecraftRemoteJobKind = "backup-export"
	MinecraftRemoteJobBackupStage   MinecraftRemoteJobKind = "backup-stage"
	MinecraftRemoteJobPrepare       MinecraftRemoteJobKind = "prepare"
	MinecraftRemoteJobBackupImport  MinecraftRemoteJobKind = "backup-import"
)

type MinecraftRemoteJobState string

const (
	MinecraftRemoteJobQueued    MinecraftRemoteJobState = "queued"
	MinecraftRemoteJobLeased    MinecraftRemoteJobState = "leased"
	MinecraftRemoteJobRunning   MinecraftRemoteJobState = "running"
	MinecraftRemoteJobSucceeded MinecraftRemoteJobState = "succeeded"
	MinecraftRemoteJobFailed    MinecraftRemoteJobState = "failed"
	MinecraftRemoteJobUncertain MinecraftRemoteJobState = "uncertain"
	MinecraftRemoteJobCancelled MinecraftRemoteJobState = "cancelled"
)

type MinecraftRemoteJobPhase string

const (
	MinecraftRemoteJobPhaseQueued    MinecraftRemoteJobPhase = "queued"
	MinecraftRemoteJobPhaseClaimed   MinecraftRemoteJobPhase = "claimed"
	MinecraftRemoteJobPhaseChecking  MinecraftRemoteJobPhase = "checking"
	MinecraftRemoteJobPhaseStopping  MinecraftRemoteJobPhase = "stopping"
	MinecraftRemoteJobPhaseStarting  MinecraftRemoteJobPhase = "starting"
	MinecraftRemoteJobPhaseExporting MinecraftRemoteJobPhase = "exporting"
	MinecraftRemoteJobPhaseStaging   MinecraftRemoteJobPhase = "staging"
	MinecraftRemoteJobPhaseVerifying MinecraftRemoteJobPhase = "verifying"
	MinecraftRemoteJobPhasePreparing MinecraftRemoteJobPhase = "preparing"
	MinecraftRemoteJobPhaseImporting MinecraftRemoteJobPhase = "importing"
	MinecraftRemoteJobPhaseCompleted MinecraftRemoteJobPhase = "completed"
	MinecraftRemoteJobPhaseFailed    MinecraftRemoteJobPhase = "failed"
	MinecraftRemoteJobPhaseUncertain MinecraftRemoteJobPhase = "uncertain"
	MinecraftRemoteJobPhaseCancelled MinecraftRemoteJobPhase = "cancelled"
)

var (
	ErrMinecraftRemoteJobUnavailable      = errors.New("Minecraft remote job is unavailable")
	ErrMinecraftRemoteJobConflict         = errors.New("Minecraft remote job conflicts with current state")
	ErrMinecraftRemoteJobNotFound         = errors.New("Minecraft remote job was not found")
	ErrMinecraftRemoteJobNoLease          = errors.New("Minecraft remote job lease is unavailable")
	minecraftRemoteJobVersionPattern      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+()-]{0,63}$`)
	minecraftRemoteTargetProfileIDPattern = regexp.MustCompile(`^target-[0-9a-f]{24}$`)
)

// MinecraftRemoteJobResult contains only bounded, typed Hearthside facts.
// It deliberately has no path, command, hostname, log text, or free-form data.
type MinecraftRemoteJobResult struct {
	Code               string    `json:"code"`
	RuntimeState       string    `json:"runtimeState,omitempty"`
	HealthState        string    `json:"healthState,omitempty"`
	BackupID           string    `json:"backupId,omitempty"`
	BackupSHA256       string    `json:"backupSha256,omitempty"`
	BackupBytes        uint64    `json:"backupBytes,omitempty"`
	WorkloadEpoch      uint64    `json:"workloadEpoch,omitempty"`
	ProfileID          string    `json:"profileId,omitempty"`
	ObservedAt         time.Time `json:"observedAt,omitempty"`
	Platform           string    `json:"platform,omitempty"`
	SupportedJavaMajor int       `json:"supportedJavaMajor,omitempty"`
	AvailableMemoryMiB uint64    `json:"availableMemoryMiB,omitempty"`
	AvailableDiskBytes uint64    `json:"availableDiskBytes,omitempty"`
	HearthsideVersion  string    `json:"hearthsideVersion,omitempty"`
}

// MinecraftRemoteJobEnqueueRequest binds an owner request to an enrolled
// target and, for mutating jobs, to one exact durable placement snapshot.
type MinecraftRemoteJobEnqueueRequest struct {
	OwnerSubject        string
	DeviceID            string
	RunnerID            string
	ProfileID           string
	Kind                MinecraftRemoteJobKind
	RequestID           string
	RequestKey          string
	RequestDigest       string
	PlacementRevision   uint64
	WorkloadEpoch       uint64
	PlacementJobID      string
	PlacementJobKind    minecraftremote.PlacementJobKind
	PlacementPhase      minecraftremote.PlacementPhase
	BackupID            string
	BackupSHA256        string
	BackupBytes         uint64
	Permit              minecraftremote.StartPermit
	PermitSignature     string
	VerifiedPermit      *minecraftremote.VerifiedStartPermit
	StopPermit          minecraftremote.RemoteStopPermit
	StopPermitSignature string
	VerifiedStopPermit  *minecraftremote.VerifiedRemoteStopPermit
	Audit               AuditEvent
}

// MinecraftRunnerNodeProof is accepted only after the API verified the exact
// signed request with the stored Ed25519 key. Its nonce is consumed in the
// same transaction as the job or heartbeat mutation.
type MinecraftRunnerNodeProof struct {
	RunnerID  string
	RequestID string
	SignedAt  time.Time
}

// MinecraftRemoteJobUpdateRequest contains a fixed state update from one
// enrolled runner. LeaseID identifies one lease generation; it is not a secret.
type MinecraftRemoteJobUpdateRequest struct {
	Proof    MinecraftRunnerNodeProof
	JobID    string
	LeaseID  string
	State    MinecraftRemoteJobState
	Phase    MinecraftRemoteJobPhase
	Progress int
	Result   MinecraftRemoteJobResult
}

// MinecraftRunnerHeartbeatUpdate is a bounded node report. ObservedAt is
// diagnostic only; the store assigns LastHeartbeatAt from its own clock.
type MinecraftRunnerHeartbeatUpdate struct {
	RunnerVersion     string
	Platform          string
	HearthsideVersion string
	Capabilities      []string
	ProfileID         string
	RuntimeState      string
	HealthState       string
	WorkloadEpoch     uint64
	ObservedAt        time.Time
}

type MinecraftRunnerHeartbeatStatus struct {
	RunnerID                  string     `json:"runnerId"`
	RunnerVersion             string     `json:"runnerVersion"`
	Platform                  string     `json:"platform"`
	HearthsideVersion         string     `json:"hearthsideVersion"`
	Capabilities              []string   `json:"capabilities"`
	LastHeartbeatAt           *time.Time `json:"lastHeartbeatAt,omitempty"`
	LastObservedAt            *time.Time `json:"lastObservedAt,omitempty"`
	LastReportedProfileID     string     `json:"lastReportedProfileId,omitempty"`
	LastReportedRuntimeState  string     `json:"lastReportedRuntimeState,omitempty"`
	LastReportedHealthState   string     `json:"lastReportedHealthState,omitempty"`
	LastReportedWorkloadEpoch uint64     `json:"lastReportedWorkloadEpoch,omitempty"`
}

// MinecraftRemoteJob is an owner-safe view of a fixed remote operation. The
// OIDC subject, idempotency digest, and nonce details are intentionally absent.
type MinecraftRemoteJob struct {
	JobID               string                            `json:"jobId"`
	RunnerID            string                            `json:"runnerId"`
	ProfileID           string                            `json:"profileId"`
	Kind                MinecraftRemoteJobKind            `json:"kind"`
	State               MinecraftRemoteJobState           `json:"state"`
	Phase               MinecraftRemoteJobPhase           `json:"phase"`
	Progress            int                               `json:"progress"`
	AttemptCount        int                               `json:"attemptCount"`
	LeaseID             string                            `json:"leaseId,omitempty"`
	LeaseExpiresAt      time.Time                         `json:"leaseExpiresAt,omitempty"`
	PlacementRevision   uint64                            `json:"placementRevision,omitempty"`
	WorkloadEpoch       uint64                            `json:"workloadEpoch,omitempty"`
	PlacementJobID      string                            `json:"placementJobId,omitempty"`
	PlacementJobKind    minecraftremote.PlacementJobKind  `json:"placementJobKind,omitempty"`
	PlacementPhase      minecraftremote.PlacementPhase    `json:"placementPhase,omitempty"`
	BackupID            string                            `json:"backupId,omitempty"`
	BackupSHA256        string                            `json:"backupSha256,omitempty"`
	BackupBytes         uint64                            `json:"backupBytes,omitempty"`
	Permit              *minecraftremote.StartPermit      `json:"permit,omitempty"`
	PermitSignature     string                            `json:"permitSignature,omitempty"`
	StopPermit          *minecraftremote.RemoteStopPermit `json:"stopPermit,omitempty"`
	StopPermitSignature string                            `json:"stopPermitSignature,omitempty"`
	Result              MinecraftRemoteJobResult          `json:"result"`
	CreatedAt           time.Time                         `json:"createdAt"`
	UpdatedAt           time.Time                         `json:"updatedAt"`
	FinishedAt          *time.Time                        `json:"finishedAt,omitempty"`
	ownerSubject        string
	deviceID            string
	requestID           string
	requestKey          string
	requestDigest       string
	leaseExpiresAtText  string
}

func (kind MinecraftRemoteJobKind) IsMutating() bool {
	return kind != MinecraftRemoteJobStatus && kind != MinecraftRemoteJobPreflight
}

// EnqueueMinecraftRemoteJob writes an idempotent fixed-operation request and
// its audit event atomically. Mutating work is accepted only when its typed
// action matches the exact current placement phase; this method never advances
// placement itself.
func (s *Store) EnqueueMinecraftRemoteJob(ctx context.Context, request MinecraftRemoteJobEnqueueRequest, now time.Time) (MinecraftRemoteJob, bool, error) {
	if now.IsZero() || !validMinecraftRemoteJobEnqueueRequest(request) {
		return MinecraftRemoteJob{}, false, ErrMinecraftRemoteJobUnavailable
	}
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return MinecraftRemoteJob{}, false, errors.New("Minecraft remote job transaction could not start")
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE household_users SET updated_at=updated_at WHERE subject=?`, request.OwnerSubject); err != nil {
		return MinecraftRemoteJob{}, false, ErrMinecraftRemoteJobUnavailable
	}
	if err := requireMinecraftPlacementActor(ctx, tx, request.OwnerSubject, request.DeviceID, now); err != nil {
		return MinecraftRemoteJob{}, false, ErrMinecraftRemoteJobUnavailable
	}
	var runnerOwner, runnerState string
	if err := tx.QueryRowContext(ctx, `SELECT owner_subject,state FROM homeos_minecraft_runners WHERE runner_id=?`, request.RunnerID).Scan(&runnerOwner, &runnerState); err != nil || runnerOwner != request.OwnerSubject {
		return MinecraftRemoteJob{}, false, ErrMinecraftRunnerUnavailable
	}
	if existing, replay, err := findMinecraftRemoteJobIdempotency(ctx, tx, request.OwnerSubject, request.ProfileID, request.RequestKey, request.RequestDigest, request); err != nil || replay {
		if err != nil {
			return MinecraftRemoteJob{}, false, err
		}
		if err := tx.Commit(); err != nil {
			return MinecraftRemoteJob{}, false, errors.New("Minecraft remote job replay transaction could not commit")
		}
		return existing, true, nil
	}
	if runnerState != "active" {
		return MinecraftRemoteJob{}, false, ErrMinecraftRunnerUnavailable
	}
	if err := validateMinecraftRemoteJobPlacement(ctx, tx, request, now, true); err != nil {
		return MinecraftRemoteJob{}, false, err
	}
	jobID, err := newMinecraftRemoteJobID()
	if err != nil {
		return MinecraftRemoteJob{}, false, errors.New("Minecraft remote job ID could not be generated")
	}
	job := MinecraftRemoteJob{
		JobID: jobID, RunnerID: request.RunnerID, ProfileID: request.ProfileID, Kind: request.Kind,
		State: MinecraftRemoteJobQueued, Phase: MinecraftRemoteJobPhaseQueued, Progress: 0, AttemptCount: 0,
		PlacementRevision: request.PlacementRevision, WorkloadEpoch: request.WorkloadEpoch,
		PlacementJobID: request.PlacementJobID, PlacementJobKind: request.PlacementJobKind, PlacementPhase: request.PlacementPhase,
		BackupID: request.BackupID, BackupSHA256: request.BackupSHA256, BackupBytes: request.BackupBytes,
		Result: MinecraftRemoteJobResult{}, CreatedAt: now, UpdatedAt: now,
		ownerSubject: request.OwnerSubject, deviceID: request.DeviceID, requestID: request.RequestID,
		requestKey: request.RequestKey, requestDigest: request.RequestDigest,
	}
	if request.Kind == MinecraftRemoteJobStartSelected {
		permit := request.Permit
		job.Permit = &permit
		job.PermitSignature = request.PermitSignature
	}
	if request.Kind == MinecraftRemoteJobStop && request.PlacementJobKind == minecraftremote.JobRemoteStop {
		permit := request.StopPermit
		job.StopPermit = &permit
		job.StopPermitSignature = request.StopPermitSignature
	}
	if err := insertMinecraftRemoteJob(ctx, tx, job); err != nil {
		if errors.Is(err, ErrMinecraftRemoteJobConflict) {
			return MinecraftRemoteJob{}, false, err
		}
		return MinecraftRemoteJob{}, false, err
	}
	if err := insertAuditTx(ctx, tx, request.Audit); err != nil {
		return MinecraftRemoteJob{}, false, errors.New("Minecraft remote job audit could not be recorded")
	}
	if err := tx.Commit(); err != nil {
		return MinecraftRemoteJob{}, false, errors.New("Minecraft remote job transaction could not commit")
	}
	return job, false, nil
}

func validMinecraftRemoteJobEnqueueRequest(request MinecraftRemoteJobEnqueueRequest) bool {
	if !validWorkerOwner(request.OwnerSubject) || !validRecoveryDeviceID(request.DeviceID) || !validMinecraftRunnerID(request.RunnerID) ||
		!minecraftPlacementProfilePattern.MatchString(request.ProfileID) || !validMinecraftRemoteJobKind(request.Kind) ||
		!validWorkerText(request.RequestID, 128) || !validDataRetentionRequestKey(request.RequestKey) || !validWorkerCodeHash(request.RequestDigest) ||
		request.Audit.ActorSubject != request.OwnerSubject || request.Audit.DeviceID != request.DeviceID ||
		request.Audit.RequestID != request.RequestID || request.Audit.Action != "minecraft.runner.job.enqueue" ||
		request.Audit.Target != request.RunnerID || request.Audit.Result != "success" {
		return false
	}
	if request.Kind == MinecraftRemoteJobStatus && request.PlacementRevision > 0 &&
		request.PlacementPhase == minecraftremote.PhaseUncertain && request.PlacementJobKind == minecraftremote.JobRemoteStop {
		return false
	}
	if err := validateMinecraftRemoteJobInput(request); err != nil {
		return false
	}
	return true
}

func validateMinecraftRemoteJobInput(request MinecraftRemoteJobEnqueueRequest) error {
	if request.Kind == MinecraftRemoteJobStop && (request.PlacementJobKind == minecraftremote.JobRemoteStop || request.PlacementJobKind == minecraftremote.JobReturn) {
		if !validMinecraftRemoteStopPermit(request.StopPermit, request.StopPermitSignature, request) || request.VerifiedStopPermit == nil ||
			!request.VerifiedStopPermit.SignatureMatches(request.StopPermitSignature) || request.VerifiedStopPermit.Permit() != request.StopPermit ||
			request.VerifiedStopPermit.PermitID() != request.StopPermit.PermitID || request.VerifiedStopPermit.JobID() != request.StopPermit.JobID ||
			request.VerifiedStopPermit.Epoch() != request.StopPermit.Epoch {
			return ErrMinecraftRemoteJobUnavailable
		}
	} else if request.StopPermit != (minecraftremote.RemoteStopPermit{}) || request.StopPermitSignature != "" || request.VerifiedStopPermit != nil {
		return ErrMinecraftRemoteJobUnavailable
	}
	if request.Kind == MinecraftRemoteJobStatus || request.Kind == MinecraftRemoteJobPreflight {
		if request.PlacementRevision == 0 {
			if request.WorkloadEpoch != 0 || request.PlacementJobID != "" || request.PlacementJobKind != "" || request.PlacementPhase != "" ||
				request.BackupID != "" || request.BackupSHA256 != "" || request.BackupBytes != 0 || request.PermitSignature != "" ||
				request.Permit != (minecraftremote.StartPermit{}) || request.VerifiedPermit != nil {
				return ErrMinecraftRemoteJobUnavailable
			}
			return nil
		}
		if request.Kind == MinecraftRemoteJobStatus && request.PlacementPhase == minecraftremote.PhaseUncertain &&
			request.PlacementJobKind == minecraftremote.JobRemoteStop {
			if request.WorkloadEpoch == 0 || !minecraftPlacementJobIDPattern.MatchString(request.PlacementJobID) || request.BackupID != "" ||
				request.BackupSHA256 != "" || request.BackupBytes != 0 || request.PermitSignature != "" ||
				request.Permit != (minecraftremote.StartPermit{}) || request.VerifiedPermit != nil {
				return ErrMinecraftRemoteJobUnavailable
			}
			return nil
		}
		if request.WorkloadEpoch == 0 || request.PlacementPhase != minecraftremote.PhaseIdle || request.PlacementJobID != "" || request.PlacementJobKind != "" || request.BackupID != "" ||
			request.BackupSHA256 != "" || request.BackupBytes != 0 || request.PermitSignature != "" ||
			request.Permit != (minecraftremote.StartPermit{}) || request.VerifiedPermit != nil {
			return ErrMinecraftRemoteJobUnavailable
		}
		return nil
	}
	if request.Kind == MinecraftRemoteJobBackupImport {
		return ErrMinecraftRemoteJobUnavailable
	}
	if request.PlacementRevision == 0 || request.WorkloadEpoch == 0 || !validMinecraftRemoteJobPlacementIdentity(request) {
		return ErrMinecraftRemoteJobUnavailable
	}
	if request.Kind == MinecraftRemoteJobBackupStage || request.Kind == MinecraftRemoteJobPrepare {
		if !validMinecraftPlacementBackup(request.BackupID, request.BackupSHA256, request.BackupBytes) ||
			request.PermitSignature != "" || request.Permit != (minecraftremote.StartPermit{}) || request.VerifiedPermit != nil {
			return ErrMinecraftRemoteJobUnavailable
		}
		return nil
	}
	if request.BackupID != "" || request.BackupSHA256 != "" || request.BackupBytes != 0 {
		return ErrMinecraftRemoteJobUnavailable
	}
	if request.Kind == MinecraftRemoteJobStartSelected {
		if !validMinecraftRemotePermit(request.Permit, request.PermitSignature, request) || request.VerifiedPermit == nil ||
			!request.VerifiedPermit.SignatureMatches(request.PermitSignature) ||
			!request.VerifiedPermit.Matches(request.Permit.OwnerID, request.ProfileID, request.RunnerID,
				minecraftremote.LocationRemote, request.PlacementJobID, request.WorkloadEpoch, request.Permit.TargetProfileID) ||
			request.VerifiedPermit.PermitID() != request.Permit.PermitID || request.VerifiedPermit.JobID() != request.Permit.JobID ||
			request.VerifiedPermit.Epoch() != request.Permit.Epoch {
			return ErrMinecraftRemoteJobUnavailable
		}
	} else if request.PermitSignature != "" || request.Permit != (minecraftremote.StartPermit{}) || request.VerifiedPermit != nil {
		return ErrMinecraftRemoteJobUnavailable
	}
	return nil
}

func validMinecraftRemoteJobPlacementIdentity(request MinecraftRemoteJobEnqueueRequest) bool {
	return request.PlacementRevision > 0 && request.WorkloadEpoch > 0 && minecraftPlacementJobIDPattern.MatchString(request.PlacementJobID) &&
		validMinecraftPlacementJobKind(request.PlacementJobKind) && request.PlacementJobKind != "" && validMinecraftPlacementPhase(request.PlacementPhase)
}

// validateMinecraftRemoteJobPlacement requires a fresh cryptographic proof
// only when accepting a new start job. Stored-job checks validate the durable
// permit binding; the receiving runner/gate still enforces permit expiry at
// the point where a start side effect is authorized.
func validateMinecraftRemoteJobPlacement(ctx context.Context, tx *sql.Tx, request MinecraftRemoteJobEnqueueRequest, now time.Time, requireVerifiedPermit bool) error {
	if request.Kind == MinecraftRemoteJobStatus || request.Kind == MinecraftRemoteJobPreflight {
		if request.PlacementRevision == 0 {
			return nil
		}
	}
	placement, err := scanMinecraftPlacement(tx.QueryRowContext(ctx, `SELECT placement_json,revision,epoch,phase,active_location,target_id,placement_job_id,placement_job_kind,
		(SELECT minecraft_owner_id FROM household_users WHERE subject=homeos_minecraft_placements.owner_subject)
		FROM homeos_minecraft_placements WHERE owner_subject=? AND profile_id=?`, request.OwnerSubject, request.ProfileID), request.OwnerSubject, request.ProfileID)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrMinecraftPlacementNotFound
	}
	if err != nil {
		return ErrMinecraftRemoteJobUnavailable
	}
	if placement.Revision != request.PlacementRevision || placement.Epoch != request.WorkloadEpoch ||
		placement.JobID != request.PlacementJobID || placement.JobKind != request.PlacementJobKind || placement.Phase != request.PlacementPhase {
		return ErrMinecraftRemoteJobConflict
	}
	if request.Kind == MinecraftRemoteJobStatus || request.Kind == MinecraftRemoteJobPreflight {
		if request.Kind == MinecraftRemoteJobStatus && request.PlacementPhase == minecraftremote.PhaseUncertain &&
			request.PlacementJobKind == minecraftremote.JobRemoteStop {
			if placement.TargetID != request.RunnerID || placement.Phase != minecraftremote.PhaseUncertain || placement.ActiveLocation != minecraftremote.LocationRemote ||
				placement.PendingLocation != "" || placement.RuntimeState != minecraftremote.RuntimeUnknown || placement.JobKind != minecraftremote.JobRemoteStop ||
				placement.JobID != request.PlacementJobID || placement.PermitID == "" || placement.PermitExpiresAt == 0 {
				return ErrMinecraftRemoteJobConflict
			}
			return nil
		}
		return nil
	}
	if placement.TargetID != request.RunnerID {
		return ErrMinecraftRunnerUnavailable
	}
	switch request.Kind {
	case MinecraftRemoteJobStop:
		if placement.Phase != minecraftremote.PhaseStoppingTarget ||
			(placement.JobKind != minecraftremote.JobReturn && placement.JobKind != minecraftremote.JobRemoteStop) {
			return ErrMinecraftRemoteJobConflict
		}
		verified, permit := request.VerifiedStopPermit, request.StopPermit
		if permit.OwnerID != placement.OwnerID || permit.TargetID != placement.TargetID || permit.ProfileID != placement.ProfileID ||
			permit.JobID != placement.JobID || permit.Epoch != placement.Epoch ||
			permit.PermitID != placement.PermitID || permit.ExpiresAtUnix != placement.PermitExpiresAt {
			return ErrMinecraftRemoteJobConflict
		}
		if requireVerifiedPermit && (verified == nil || !verified.ValidAt(now) ||
			!verified.Matches(placement.OwnerID, placement.TargetID, placement.ProfileID, placement.JobID, placement.Epoch) ||
			!verified.SignatureMatches(request.StopPermitSignature) || verified.Permit() != permit) {
			return ErrMinecraftRemoteJobConflict
		}
	case MinecraftRemoteJobBackupStage, MinecraftRemoteJobPrepare:
		if placement.JobKind != minecraftremote.JobOffload || placement.Phase != minecraftremote.PhaseStagingTarget ||
			placement.BackupID != request.BackupID || placement.BackupSHA256 != request.BackupSHA256 || placement.BackupBytes != request.BackupBytes {
			return ErrMinecraftRemoteJobConflict
		}
	case MinecraftRemoteJobStartSelected:
		if (placement.JobKind != minecraftremote.JobOffload && placement.JobKind != minecraftremote.JobRemoteStart) ||
			placement.Phase != minecraftremote.PhaseTargetStartAuthorized || placement.PermitID != request.Permit.PermitID ||
			placement.PermitExpiresAt != request.Permit.ExpiresAtUnix || placement.JobID != request.Permit.JobID || request.Permit.OwnerID != placement.OwnerID ||
			request.Permit.TargetProfileID != placement.TargetProfileID || !minecraftRemoteTargetProfileIDPattern.MatchString(placement.TargetProfileID) ||
			!validMinecraftRemotePermit(request.Permit, request.PermitSignature, request) {
			return ErrMinecraftRemoteJobConflict
		}
		if requireVerifiedPermit && (request.VerifiedPermit == nil || !request.VerifiedPermit.ValidAt(now) ||
			!request.VerifiedPermit.Matches(placement.OwnerID, request.ProfileID, request.RunnerID,
				minecraftremote.LocationRemote, placement.JobID, placement.Epoch, placement.TargetProfileID) ||
			!request.VerifiedPermit.SignatureMatches(request.PermitSignature)) {
			return ErrMinecraftRemoteJobConflict
		}
	case MinecraftRemoteJobBackupExport:
		if placement.JobKind != minecraftremote.JobReturn || placement.Phase != minecraftremote.PhaseStagingReturn ||
			placement.RuntimeState != minecraftremote.RuntimeStopped {
			return ErrMinecraftRemoteJobConflict
		}
	default:
		return ErrMinecraftRemoteJobUnavailable
	}
	return nil
}

func validMinecraftRemotePermit(permit minecraftremote.StartPermit, signature string, request MinecraftRemoteJobEnqueueRequest) bool {
	if permit.Version != minecraftremote.StartPermitVersion || permit.PermitID == "" || permit.OwnerID == "" ||
		permit.ProfileID != request.ProfileID || permit.TargetID != request.RunnerID || permit.StartLocation != string(minecraftremote.LocationRemote) ||
		!minecraftRemoteTargetProfileIDPattern.MatchString(permit.TargetProfileID) ||
		permit.JobID != request.PlacementJobID || permit.Epoch != request.WorkloadEpoch || permit.IssuedAtUnix <= 0 ||
		permit.ExpiresAtUnix <= permit.IssuedAtUnix || permit.ExpiresAtUnix-permit.IssuedAtUnix > int64(minecraftremote.MaxStartPermitLifetime/time.Second) ||
		permit.SigningKeyID == "" || !validEncodedMinecraftSignature(signature) {
		return false
	}
	return true
}

func validMinecraftRemoteStopPermit(permit minecraftremote.RemoteStopPermit, signature string, request MinecraftRemoteJobEnqueueRequest) bool {
	return minecraftremote.ValidateRemoteStopPermit(permit) == nil && permit.TargetID == request.RunnerID && permit.ProfileID == request.ProfileID &&
		permit.JobID == request.PlacementJobID && permit.Epoch == request.WorkloadEpoch && validEncodedMinecraftSignature(signature)
}

func validEncodedMinecraftSignature(value string) bool {
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
	return err == nil && len(decoded) == 64 && base64.RawURLEncoding.EncodeToString(decoded) == value
}

func decodeMinecraftRemoteStopPermit(encoded []byte, destination *minecraftremote.RemoteStopPermit) error {
	if len(encoded) == 0 || len(encoded) > 2048 || destination == nil {
		return ErrMinecraftRemoteJobUnavailable
	}
	decoder := json.NewDecoder(strings.NewReader(string(encoded)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return errors.New("remote-stop permit JSON contains trailing data")
	}
	return nil
}

func validMinecraftPlacementBackup(backupID, digest string, bytes uint64) bool {
	return minecraftPlacementJobIDPattern.MatchString(backupID) && validWorkerCodeHash(digest) && bytes > 0 && bytes <= uint64(minecraftremote.MaxTransferArchiveBytes)
}

func validMinecraftRemoteJobKind(kind MinecraftRemoteJobKind) bool {
	switch kind {
	case MinecraftRemoteJobStatus, MinecraftRemoteJobPreflight, MinecraftRemoteJobStop, MinecraftRemoteJobStartSelected,
		MinecraftRemoteJobBackupExport, MinecraftRemoteJobBackupStage, MinecraftRemoteJobPrepare, MinecraftRemoteJobBackupImport:
		return true
	default:
		return false
	}
}

func validMinecraftPlacementPhase(phase minecraftremote.PlacementPhase) bool {
	switch phase {
	case minecraftremote.PhaseIdle, minecraftremote.PhaseStoppingSource, minecraftremote.PhaseSnapshotting, minecraftremote.PhaseStagingTarget,
		minecraftremote.PhaseTargetStaged, minecraftremote.PhaseTargetStartAuthorized, minecraftremote.PhaseStartingTarget,
		minecraftremote.PhaseStoppingTarget, minecraftremote.PhaseStagingReturn, minecraftremote.PhaseLocalStaged,
		minecraftremote.PhaseLocalStartAuthorized, minecraftremote.PhaseStartingLocal, minecraftremote.PhaseUncertain:
		return true
	default:
		return false
	}
}

func findMinecraftRemoteJobIdempotency(ctx context.Context, tx *sql.Tx, ownerSubject, profileID, requestKey, requestDigest string,
	request MinecraftRemoteJobEnqueueRequest) (MinecraftRemoteJob, bool, error) {
	job, err := scanMinecraftRemoteJob(tx.QueryRowContext(ctx, minecraftRemoteJobSelect+` WHERE owner_subject=? AND profile_id=? AND request_key=?`,
		ownerSubject, profileID, requestKey))
	if errors.Is(err, sql.ErrNoRows) {
		return MinecraftRemoteJob{}, false, nil
	}
	if err != nil {
		return MinecraftRemoteJob{}, false, errors.New("stored Minecraft remote job idempotency record is invalid")
	}
	if job.requestDigest != requestDigest || job.RunnerID != request.RunnerID || job.Kind != request.Kind ||
		job.PlacementRevision != request.PlacementRevision || job.WorkloadEpoch != request.WorkloadEpoch || job.PlacementJobID != request.PlacementJobID ||
		job.PlacementJobKind != request.PlacementJobKind || job.PlacementPhase != request.PlacementPhase || job.BackupID != request.BackupID ||
		job.BackupSHA256 != request.BackupSHA256 || job.BackupBytes != request.BackupBytes || !sameMinecraftPermit(job, request) {
		return MinecraftRemoteJob{}, false, ErrMinecraftRemoteJobConflict
	}
	return job, true, nil
}

func sameMinecraftPermit(job MinecraftRemoteJob, request MinecraftRemoteJobEnqueueRequest) bool {
	if request.Kind != MinecraftRemoteJobStartSelected {
		if job.Permit != nil || request.PermitSignature != "" {
			return false
		}
	} else if job.Permit == nil || *job.Permit != request.Permit || job.PermitSignature != request.PermitSignature {
		return false
	}
	if request.Kind != MinecraftRemoteJobStop || (request.PlacementJobKind != minecraftremote.JobRemoteStop && request.PlacementJobKind != minecraftremote.JobReturn) {
		return job.StopPermit == nil && request.StopPermitSignature == ""
	}
	return job.StopPermit != nil && *job.StopPermit == request.StopPermit && job.StopPermitSignature == request.StopPermitSignature
}

func insertMinecraftRemoteJob(ctx context.Context, tx *sql.Tx, job MinecraftRemoteJob) error {
	var permit minecraftremote.StartPermit
	var permitSignature string
	if job.Permit != nil {
		permit = *job.Permit
		permitSignature = job.PermitSignature
	}
	var stopPermitJSON, stopPermitSignature string
	if job.StopPermit != nil {
		if minecraftremote.ValidateRemoteStopPermit(*job.StopPermit) != nil || !validEncodedMinecraftSignature(job.StopPermitSignature) ||
			job.Kind != MinecraftRemoteJobStop ||
			(job.PlacementJobKind != minecraftremote.JobRemoteStop && job.PlacementJobKind != minecraftremote.JobReturn) ||
			job.StopPermit.TargetID != job.RunnerID || job.StopPermit.ProfileID != job.ProfileID ||
			job.StopPermit.JobID != job.PlacementJobID || job.StopPermit.Epoch != job.WorkloadEpoch {
			return ErrMinecraftRemoteJobUnavailable
		}
		encoded, err := json.Marshal(job.StopPermit)
		if err != nil || len(encoded) > 2048 {
			return ErrMinecraftRemoteJobUnavailable
		}
		stopPermitJSON, stopPermitSignature = string(encoded), job.StopPermitSignature
	} else if job.Kind == MinecraftRemoteJobStop &&
		(job.PlacementJobKind == minecraftremote.JobRemoteStop || job.PlacementJobKind == minecraftremote.JobReturn) {
		return ErrMinecraftRemoteJobUnavailable
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO minecraft_remote_jobs(
		job_id,owner_subject,runner_id,profile_id,device_id,kind,placement_revision,workload_epoch,placement_job_id,placement_job_kind,placement_phase,
		backup_id,backup_sha256,backup_bytes,permit_id,permit_owner_id,permit_start_location,permit_job_id,permit_epoch,permit_issued_at,permit_expires_at,
		permit_signing_key_id,permit_signature,request_id,request_key,request_digest,state,phase,progress,attempt_count,lease_id,lease_expires_at,
		result_code,result_runtime_state,result_health_state,result_backup_id,result_backup_sha256,result_backup_bytes,result_epoch,result_profile_id,result_observed_at,
		result_platform,result_supported_java_major,result_available_memory_mib,result_available_disk_bytes,result_hearthside_version,created_at,updated_at,finished_at,
		remote_stop_permit_json,remote_stop_permit_signature,permit_target_profile_id)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		job.JobID, job.ownerSubject, job.RunnerID, job.ProfileID, job.deviceID, string(job.Kind), job.PlacementRevision, job.WorkloadEpoch,
		job.PlacementJobID, string(job.PlacementJobKind), string(job.PlacementPhase), job.BackupID, job.BackupSHA256, job.BackupBytes,
		permit.PermitID, permit.OwnerID, permit.StartLocation, permit.JobID, permit.Epoch, permit.IssuedAtUnix, permit.ExpiresAtUnix,
		permit.SigningKeyID, permitSignature, job.requestID, job.requestKey, job.requestDigest, string(job.State), string(job.Phase),
		job.Progress, job.AttemptCount, job.LeaseID, "", job.Result.Code, job.Result.RuntimeState, job.Result.HealthState,
		job.Result.BackupID, job.Result.BackupSHA256, job.Result.BackupBytes, job.Result.WorkloadEpoch, job.Result.ProfileID, timestampOrEmpty(job.Result.ObservedAt),
		job.Result.Platform, job.Result.SupportedJavaMajor, job.Result.AvailableMemoryMiB, job.Result.AvailableDiskBytes, job.Result.HearthsideVersion,
		timestamp(job.CreatedAt), timestamp(job.UpdatedAt), "", stopPermitJSON, stopPermitSignature, permit.TargetProfileID)
	if err != nil {
		return ErrMinecraftRemoteJobConflict
	}
	return nil
}

const minecraftRemoteJobSelect = `SELECT job_id,owner_subject,runner_id,profile_id,device_id,kind,placement_revision,workload_epoch,placement_job_id,placement_job_kind,placement_phase,
	backup_id,backup_sha256,backup_bytes,permit_id,permit_owner_id,permit_start_location,permit_job_id,permit_epoch,permit_issued_at,permit_expires_at,
	permit_signing_key_id,permit_signature,request_id,request_key,request_digest,state,phase,progress,attempt_count,lease_id,lease_expires_at,
	result_code,result_runtime_state,result_health_state,result_backup_id,result_backup_sha256,result_backup_bytes,result_epoch,result_profile_id,result_observed_at,
	result_platform,result_supported_java_major,result_available_memory_mib,result_available_disk_bytes,result_hearthside_version,created_at,updated_at,finished_at,
	remote_stop_permit_json,remote_stop_permit_signature,permit_target_profile_id FROM minecraft_remote_jobs`

type minecraftRemoteJobScanner interface{ Scan(...any) error }

func scanMinecraftRemoteJob(row minecraftRemoteJobScanner) (MinecraftRemoteJob, error) {
	var job MinecraftRemoteJob
	var err error
	var kind, state, phase, placementJobKind, placementPhase string
	var backupID, backupDigest, permitID, permitOwnerID, permitStartLocation, permitJobID, permitKeyID, permitSignature, permitTargetProfileID string
	var stopPermitJSON, stopPermitSignature string
	var resultCode, resultRuntime, resultHealth, resultBackupID, resultBackupDigest, resultProfileID, resultObservedAt string
	var resultPlatform, resultHearthsideVersion string
	var requestDigest, leaseExpiresAt, createdAt, updatedAt, finishedAt string
	var permitEpoch, permitIssuedAt, permitExpiresAt, resultBackupBytes, resultEpoch uint64
	var resultSupportedJava int
	var resultAvailableMemory, resultAvailableDisk uint64
	var finished bool
	if err := row.Scan(&job.JobID, &job.ownerSubject, &job.RunnerID, &job.ProfileID, &job.deviceID, &kind, &job.PlacementRevision, &job.WorkloadEpoch,
		&job.PlacementJobID, &placementJobKind, &placementPhase, &backupID, &backupDigest, &job.BackupBytes, &permitID, &permitOwnerID,
		&permitStartLocation, &permitJobID, &permitEpoch, &permitIssuedAt, &permitExpiresAt, &permitKeyID, &permitSignature,
		&job.requestID, &job.requestKey, &requestDigest, &state, &phase, &job.Progress, &job.AttemptCount, &job.LeaseID, &leaseExpiresAt,
		&resultCode, &resultRuntime, &resultHealth, &resultBackupID, &resultBackupDigest, &resultBackupBytes, &resultEpoch,
		&resultProfileID, &resultObservedAt, &resultPlatform, &resultSupportedJava, &resultAvailableMemory, &resultAvailableDisk, &resultHearthsideVersion,
		&createdAt, &updatedAt, &finishedAt, &stopPermitJSON, &stopPermitSignature, &permitTargetProfileID); err != nil {
		return MinecraftRemoteJob{}, err
	}
	job.Kind = MinecraftRemoteJobKind(kind)
	job.State = MinecraftRemoteJobState(state)
	job.Phase = MinecraftRemoteJobPhase(phase)
	job.PlacementJobKind = minecraftremote.PlacementJobKind(placementJobKind)
	job.PlacementPhase = minecraftremote.PlacementPhase(placementPhase)
	job.BackupID, job.BackupSHA256 = backupID, backupDigest
	job.PermitSignature = permitSignature
	job.Result = MinecraftRemoteJobResult{Code: resultCode, RuntimeState: resultRuntime, HealthState: resultHealth,
		BackupID: resultBackupID, BackupSHA256: resultBackupDigest, BackupBytes: resultBackupBytes, WorkloadEpoch: resultEpoch,
		ProfileID: resultProfileID, Platform: resultPlatform, SupportedJavaMajor: resultSupportedJava,
		AvailableMemoryMiB: resultAvailableMemory, AvailableDiskBytes: resultAvailableDisk, HearthsideVersion: resultHearthsideVersion}
	if resultObservedAt != "" {
		job.Result.ObservedAt, err = parseTimestamp(resultObservedAt)
		if err != nil || job.Result.ObservedAt.IsZero() {
			return MinecraftRemoteJob{}, errors.New("stored Minecraft remote job observation time is invalid")
		}
	}
	job.requestDigest = requestDigest
	job.leaseExpiresAtText = leaseExpiresAt
	if !validMinecraftRemoteJobID(job.JobID) || !validWorkerOwner(job.ownerSubject) || !validRecoveryDeviceID(job.deviceID) || !validMinecraftRunnerID(job.RunnerID) ||
		!minecraftPlacementProfilePattern.MatchString(job.ProfileID) || !validMinecraftRemoteJobKind(job.Kind) ||
		!validMinecraftRemoteJobState(job.State) || !validMinecraftRemoteJobPhase(job.Phase) || !validWorkerText(job.requestID, 128) ||
		!validDataRetentionRequestKey(job.requestKey) || !validWorkerCodeHash(job.requestDigest) || job.Progress < 0 || job.Progress > 100 ||
		job.AttemptCount < 0 || job.AttemptCount > MaxMinecraftRemoteJobAttempts ||
		(job.PlacementRevision == 0) != (job.WorkloadEpoch == 0) ||
		(job.PlacementRevision == 0 && (job.PlacementJobID != "" || placementJobKind != "" || placementPhase != "")) ||
		(job.PlacementRevision != 0 && (!validMinecraftPlacementJobKind(job.PlacementJobKind) || !validMinecraftPlacementPhase(job.PlacementPhase) ||
			(job.PlacementPhase == minecraftremote.PhaseIdle && (job.PlacementJobID != "" || job.PlacementJobKind != "")) ||
			(job.PlacementPhase != minecraftremote.PhaseIdle && !minecraftPlacementJobIDPattern.MatchString(job.PlacementJobID)))) ||
		!validMinecraftRemoteJobResult(job.Kind, job.ProfileID, job.State, job.Result) || !validMinecraftRemoteJobPhaseState(job.Kind, job.State, job.Phase, job.Progress) {
		return MinecraftRemoteJob{}, errors.New("stored Minecraft remote job fields are invalid")
	}
	if job.Kind == MinecraftRemoteJobStatus && job.PlacementRevision > 0 {
		if job.PlacementPhase == minecraftremote.PhaseUncertain {
			if !isMinecraftRemoteReconciliationJob(job) || job.BackupID != "" || job.BackupSHA256 != "" || job.BackupBytes != 0 {
				return MinecraftRemoteJob{}, errors.New("stored Minecraft reconciliation status job is invalid")
			}
		} else if job.PlacementPhase != minecraftremote.PhaseIdle {
			return MinecraftRemoteJob{}, errors.New("placement-bound Minecraft status job has an invalid phase")
		}
	}
	if validMinecraftRemotePermitColumns(permitID, permitOwnerID, permitStartLocation, permitJobID, permitEpoch, permitIssuedAt,
		permitExpiresAt, permitKeyID, permitSignature, permitTargetProfileID) {
		job.Permit = &minecraftremote.StartPermit{Version: minecraftremote.StartPermitVersion, PermitID: permitID, OwnerID: permitOwnerID,
			ProfileID: job.ProfileID, TargetID: job.RunnerID, StartLocation: permitStartLocation, JobID: permitJobID, Epoch: permitEpoch,
			IssuedAtUnix: int64(permitIssuedAt), ExpiresAtUnix: int64(permitExpiresAt), SigningKeyID: permitKeyID, TargetProfileID: permitTargetProfileID}
		if job.Kind != MinecraftRemoteJobStartSelected || !validEncodedMinecraftSignature(permitSignature) ||
			permitOwnerID == "" || permitStartLocation != string(minecraftremote.LocationRemote) || permitJobID != job.PlacementJobID || permitEpoch != job.WorkloadEpoch ||
			!minecraftRemoteTargetProfileIDPattern.MatchString(permitTargetProfileID) {
			return MinecraftRemoteJob{}, errors.New("stored Minecraft remote job permit is invalid")
		}
	} else if permitID != "" || permitOwnerID != "" || permitStartLocation != "" || permitJobID != "" || permitEpoch != 0 ||
		permitIssuedAt != 0 || permitExpiresAt != 0 || permitKeyID != "" || permitSignature != "" || permitTargetProfileID != "" || job.Kind == MinecraftRemoteJobStartSelected {
		return MinecraftRemoteJob{}, errors.New("stored Minecraft remote job has an incomplete permit")
	}
	if stopPermitJSON != "" || stopPermitSignature != "" {
		var stopPermit minecraftremote.RemoteStopPermit
		if len(stopPermitJSON) == 0 || len(stopPermitJSON) > 2048 || !validEncodedMinecraftSignature(stopPermitSignature) ||
			decodeMinecraftRemoteStopPermit([]byte(stopPermitJSON), &stopPermit) != nil || minecraftremote.ValidateRemoteStopPermit(stopPermit) != nil ||
			job.Kind != MinecraftRemoteJobStop ||
			(job.PlacementJobKind != minecraftremote.JobRemoteStop && job.PlacementJobKind != minecraftremote.JobReturn) ||
			stopPermit.TargetID != job.RunnerID || stopPermit.ProfileID != job.ProfileID || stopPermit.JobID != job.PlacementJobID || stopPermit.Epoch != job.WorkloadEpoch {
			return MinecraftRemoteJob{}, errors.New("stored Minecraft remote-stop permit is invalid")
		}
		job.StopPermit = &stopPermit
		job.StopPermitSignature = stopPermitSignature
	} else if job.Kind == MinecraftRemoteJobStop &&
		(job.PlacementJobKind == minecraftremote.JobRemoteStop || job.PlacementJobKind == minecraftremote.JobReturn) {
		return MinecraftRemoteJob{}, errors.New("stored remote-stop job is missing its permit")
	}
	if job.CreatedAt, err = parseTimestamp(createdAt); err != nil || job.CreatedAt.IsZero() {
		return MinecraftRemoteJob{}, errors.New("stored Minecraft remote job creation time is invalid")
	}
	if job.UpdatedAt, err = parseTimestamp(updatedAt); err != nil || job.UpdatedAt.Before(job.CreatedAt) {
		return MinecraftRemoteJob{}, errors.New("stored Minecraft remote job update time is invalid")
	}
	if finishedAt != "" {
		parsed, parseErr := parseTimestamp(finishedAt)
		if parseErr != nil || parsed.Before(job.CreatedAt) || parsed.Before(job.UpdatedAt) {
			return MinecraftRemoteJob{}, errors.New("stored Minecraft remote job finish time is invalid")
		}
		job.FinishedAt = &parsed
		finished = true
	}
	if (job.State == MinecraftRemoteJobSucceeded || job.State == MinecraftRemoteJobFailed || job.State == MinecraftRemoteJobUncertain || job.State == MinecraftRemoteJobCancelled) != finished {
		return MinecraftRemoteJob{}, errors.New("stored Minecraft remote job terminal time is inconsistent")
	}
	if job.LeaseID != "" {
		if !validMinecraftRemoteJobID(job.LeaseID) || leaseExpiresAt == "" {
			return MinecraftRemoteJob{}, errors.New("stored Minecraft remote job lease is invalid")
		}
		job.LeaseExpiresAt, err = parseTimestamp(leaseExpiresAt)
		if err != nil || job.LeaseExpiresAt.IsZero() {
			return MinecraftRemoteJob{}, errors.New("stored Minecraft remote job lease expiry is invalid")
		}
	} else if leaseExpiresAt != "" {
		return MinecraftRemoteJob{}, errors.New("stored Minecraft remote job has an orphaned lease expiry")
	}
	return job, nil
}

func validMinecraftRemoteJobID(value string) bool {
	return minecraftPlacementJobIDPattern.MatchString(value)
}

func validMinecraftRemoteJobState(state MinecraftRemoteJobState) bool {
	switch state {
	case MinecraftRemoteJobQueued, MinecraftRemoteJobLeased, MinecraftRemoteJobRunning, MinecraftRemoteJobSucceeded,
		MinecraftRemoteJobFailed, MinecraftRemoteJobUncertain, MinecraftRemoteJobCancelled:
		return true
	default:
		return false
	}
}

func validMinecraftRemoteJobPhase(phase MinecraftRemoteJobPhase) bool {
	switch phase {
	case MinecraftRemoteJobPhaseQueued, MinecraftRemoteJobPhaseClaimed, MinecraftRemoteJobPhaseChecking, MinecraftRemoteJobPhaseStopping,
		MinecraftRemoteJobPhaseStarting, MinecraftRemoteJobPhaseExporting, MinecraftRemoteJobPhaseStaging, MinecraftRemoteJobPhaseVerifying,
		MinecraftRemoteJobPhasePreparing, MinecraftRemoteJobPhaseImporting, MinecraftRemoteJobPhaseCompleted, MinecraftRemoteJobPhaseFailed,
		MinecraftRemoteJobPhaseUncertain, MinecraftRemoteJobPhaseCancelled:
		return true
	default:
		return false
	}
}

func validMinecraftRemoteJobPhaseState(kind MinecraftRemoteJobKind, state MinecraftRemoteJobState, phase MinecraftRemoteJobPhase, progress int) bool {
	switch state {
	case MinecraftRemoteJobQueued:
		return phase == MinecraftRemoteJobPhaseQueued && progress == 0
	case MinecraftRemoteJobLeased:
		return phase == MinecraftRemoteJobPhaseClaimed && progress == 0
	case MinecraftRemoteJobRunning:
		if progress >= 100 {
			return false
		}
		switch kind {
		case MinecraftRemoteJobStatus, MinecraftRemoteJobPreflight:
			return phase == MinecraftRemoteJobPhaseChecking
		case MinecraftRemoteJobStop:
			return phase == MinecraftRemoteJobPhaseStopping
		case MinecraftRemoteJobStartSelected:
			return phase == MinecraftRemoteJobPhaseStarting
		case MinecraftRemoteJobBackupExport:
			return phase == MinecraftRemoteJobPhaseExporting || phase == MinecraftRemoteJobPhaseVerifying
		case MinecraftRemoteJobBackupStage:
			return phase == MinecraftRemoteJobPhaseStaging || phase == MinecraftRemoteJobPhaseVerifying
		case MinecraftRemoteJobPrepare:
			return phase == MinecraftRemoteJobPhasePreparing || phase == MinecraftRemoteJobPhaseVerifying
		case MinecraftRemoteJobBackupImport:
			return phase == MinecraftRemoteJobPhaseImporting || phase == MinecraftRemoteJobPhaseVerifying
		}
	case MinecraftRemoteJobSucceeded:
		return phase == MinecraftRemoteJobPhaseCompleted && progress == 100
	case MinecraftRemoteJobFailed:
		return phase == MinecraftRemoteJobPhaseFailed
	case MinecraftRemoteJobUncertain:
		return phase == MinecraftRemoteJobPhaseUncertain
	case MinecraftRemoteJobCancelled:
		return phase == MinecraftRemoteJobPhaseCancelled
	}
	return false
}

func validMinecraftRemoteJobResult(kind MinecraftRemoteJobKind, profileID string, state MinecraftRemoteJobState, result MinecraftRemoteJobResult) bool {
	switch result.Code {
	case "", "ok", "unavailable", "preflight_failed", "stopped", "already_stopped", "start_failed", "readiness_failed",
		"backup_failed", "backup_invalid", "incompatible", "insufficient_resources", "transfer_failed", "cancelled", "lease_expired", "uncertain":
	default:
		return false
	}
	if result.RuntimeState != "" && result.RuntimeState != "running" && result.RuntimeState != "stopped" && result.RuntimeState != "unknown" {
		return false
	}
	if result.HealthState != "" && result.HealthState != "ready" && result.HealthState != "unready" && result.HealthState != "unknown" {
		return false
	}
	if result.ProfileID != "" && result.ProfileID != profileID || result.Platform != "" && result.Platform != "linux-amd64" && result.Platform != "linux-arm64" ||
		result.SupportedJavaMajor != 0 && result.SupportedJavaMajor != 8 && result.SupportedJavaMajor != 11 && result.SupportedJavaMajor != 16 &&
			result.SupportedJavaMajor != 17 && result.SupportedJavaMajor != 21 && result.SupportedJavaMajor != 25 && result.SupportedJavaMajor != 26 ||
		result.AvailableMemoryMiB > 1_048_576 || result.AvailableDiskBytes > 1_099_511_627_776 ||
		result.HearthsideVersion != "" && !validNoWhitespaceVersion(result.HearthsideVersion) ||
		result.WorkloadEpoch > math.MaxInt64 || (!result.ObservedAt.IsZero() && (result.ObservedAt.Nanosecond() < 0 || result.ObservedAt.Year() < 2020 || result.ObservedAt.Year() > 2200)) {
		return false
	}
	if (result.BackupID == "" && result.BackupSHA256 == "" && result.BackupBytes == 0) || validMinecraftPlacementBackup(result.BackupID, result.BackupSHA256, result.BackupBytes) {
		// Empty backup data is valid; a present backup must have all fields.
	} else {
		return false
	}
	if state == MinecraftRemoteJobQueued || state == MinecraftRemoteJobLeased || state == MinecraftRemoteJobRunning {
		return result == (MinecraftRemoteJobResult{})
	}
	if state == MinecraftRemoteJobSucceeded {
		if result.Code != "ok" && !(kind == MinecraftRemoteJobStop && result.Code == "stopped") {
			return false
		}
		switch kind {
		case MinecraftRemoteJobStatus:
			return result.ProfileID == profileID && !result.ObservedAt.IsZero() && result.RuntimeState != "" && result.HealthState != "" &&
				result.WorkloadEpoch > 0 && result.BackupID == "" && result.BackupSHA256 == "" && result.BackupBytes == 0 &&
				result.Platform == "" && result.SupportedJavaMajor == 0 && result.AvailableMemoryMiB == 0 && result.AvailableDiskBytes == 0 && result.HearthsideVersion == ""
		case MinecraftRemoteJobPreflight:
			return result.ProfileID == profileID && !result.ObservedAt.IsZero() && result.Platform != "" && result.SupportedJavaMajor != 0 && result.AvailableMemoryMiB > 0 &&
				result.AvailableDiskBytes > 0 && result.HearthsideVersion != "" && result.RuntimeState == "" && result.HealthState == "" && result.WorkloadEpoch == 0 &&
				result.BackupID == "" && result.BackupSHA256 == "" && result.BackupBytes == 0
		case MinecraftRemoteJobStop:
			if result.RuntimeState != "stopped" || !result.ObservedAt.IsZero() || result.HealthState != "" || result.BackupID != "" ||
				result.BackupSHA256 != "" || result.BackupBytes != 0 || result.Platform != "" || result.SupportedJavaMajor != 0 ||
				result.AvailableMemoryMiB != 0 || result.AvailableDiskBytes != 0 || result.HearthsideVersion != "" {
				return false
			}
			if result.Code == "stopped" {
				return result.ProfileID == profileID && result.WorkloadEpoch > 0
			}
			return result.ProfileID == "" && result.WorkloadEpoch == 0
		case MinecraftRemoteJobStartSelected:
			return result.RuntimeState == "running" && result.HealthState == "ready" && result.WorkloadEpoch > 0 &&
				(result.ProfileID == "" || result.ProfileID == profileID) && result.ObservedAt.IsZero() && result.BackupID == "" && result.BackupSHA256 == "" &&
				result.BackupBytes == 0 && result.Platform == "" && result.SupportedJavaMajor == 0 && result.AvailableMemoryMiB == 0 && result.AvailableDiskBytes == 0 && result.HearthsideVersion == ""
		case MinecraftRemoteJobBackupExport:
			return validMinecraftPlacementBackup(result.BackupID, result.BackupSHA256, result.BackupBytes) && result.RuntimeState == "" && result.HealthState == "" &&
				result.WorkloadEpoch == 0 && result.ProfileID == "" && result.ObservedAt.IsZero() && result.Platform == "" && result.SupportedJavaMajor == 0 &&
				result.AvailableMemoryMiB == 0 && result.AvailableDiskBytes == 0 && result.HearthsideVersion == ""
		default:
			return result.RuntimeState == "" && result.HealthState == "" && result.BackupID == "" && result.BackupSHA256 == "" && result.BackupBytes == 0 &&
				result.WorkloadEpoch == 0 && result.ProfileID == "" && result.ObservedAt.IsZero() && result.Platform == "" && result.SupportedJavaMajor == 0 &&
				result.AvailableMemoryMiB == 0 && result.AvailableDiskBytes == 0 && result.HearthsideVersion == ""
		}
	}
	if state == MinecraftRemoteJobUncertain {
		return (result.Code == "uncertain" || result.Code == "lease_expired") && result.RuntimeState == "unknown" && result.HealthState == "" &&
			result.BackupID == "" && result.BackupSHA256 == "" && result.BackupBytes == 0 && result.ProfileID == "" && result.ObservedAt.IsZero() &&
			result.Platform == "" && result.SupportedJavaMajor == 0 && result.AvailableMemoryMiB == 0 && result.AvailableDiskBytes == 0 && result.HearthsideVersion == ""
	}
	if state == MinecraftRemoteJobCancelled {
		return result.Code == "cancelled" && result.RuntimeState == "" && result.HealthState == "" && result.BackupID == "" && result.BackupSHA256 == "" &&
			result.BackupBytes == 0 && result.ProfileID == "" && result.ObservedAt.IsZero() && result.Platform == "" && result.SupportedJavaMajor == 0 &&
			result.AvailableMemoryMiB == 0 && result.AvailableDiskBytes == 0 && result.HearthsideVersion == ""
	}
	if state == MinecraftRemoteJobFailed && kind == MinecraftRemoteJobStatus &&
		(result.ProfileID != "" || result.WorkloadEpoch != 0 || !result.ObservedAt.IsZero() || result.RuntimeState != "" || result.HealthState != "") {
		return (result.Code == "unavailable" || result.Code == "preflight_failed") && result.ProfileID == profileID && result.WorkloadEpoch > 0 &&
			(result.RuntimeState == "" || result.RuntimeState == "unknown") && (result.HealthState == "" || result.HealthState == "unknown") &&
			result.BackupID == "" && result.BackupSHA256 == "" && result.BackupBytes == 0 && result.Platform == "" &&
			result.SupportedJavaMajor == 0 && result.AvailableMemoryMiB == 0 && result.AvailableDiskBytes == 0 && result.HearthsideVersion == ""
	}
	return result.Code != "" && result.Code != "ok" && result.Code != "uncertain" && result.Code != "cancelled" && result.Code != "lease_expired" &&
		result.RuntimeState == "" && result.HealthState == "" && result.BackupID == "" && result.BackupSHA256 == "" && result.BackupBytes == 0 &&
		result.ProfileID == "" && result.ObservedAt.IsZero() && result.Platform == "" && result.SupportedJavaMajor == 0 && result.AvailableMemoryMiB == 0 &&
		result.AvailableDiskBytes == 0 && result.HearthsideVersion == ""
}

func validMinecraftRemotePermitColumns(id, owner, startLocation, jobID string, epoch, issued, expires uint64, keyID, signature, targetProfileID string) bool {
	return id != "" || owner != "" || startLocation != "" || jobID != "" || epoch != 0 || issued != 0 || expires != 0 || keyID != "" || signature != "" || targetProfileID != ""
}

func newMinecraftRemoteJobID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

func remoteJobResultFromColumns(code, runtimeState, healthState, backupID, backupDigest string, backupBytes, epoch uint64) MinecraftRemoteJobResult {
	return MinecraftRemoteJobResult{Code: code, RuntimeState: runtimeState, HealthState: healthState,
		BackupID: backupID, BackupSHA256: backupDigest, BackupBytes: backupBytes, WorkloadEpoch: epoch}
}

func validTimestampOrEmpty(value string) bool {
	if value == "" {
		return true
	}
	parsed, err := parseTimestamp(value)
	return err == nil && !parsed.IsZero()
}

func timestampOrEmpty(value time.Time) string {
	if value.IsZero() {
		return ""
	}
	return timestamp(value)
}

func validNoWhitespaceVersion(value string) bool {
	return minecraftRemoteJobVersionPattern.MatchString(strings.TrimSpace(value)) && strings.TrimSpace(value) == value
}

func safeUint64ToInt(value uint64) (int64, bool) {
	if value > math.MaxInt64 {
		return 0, false
	}
	return int64(value), true
}

func digestMinecraftRemoteJobMaterial(value string) string {
	digest := sha256.Sum256([]byte(value))
	return hex.EncodeToString(digest[:])
}

func encodeMinecraftCapabilities(values []string) string {
	if len(values) == 0 {
		return "[]"
	}
	return `["` + strings.Join(values, `","`) + `"]`
}

func decodeMinecraftCapabilities(encoded string) ([]string, error) {
	if encoded == "[]" {
		return nil, nil
	}
	switch encoded {
	case `["preflight","status"]`:
		return []string{"preflight", "status"}, nil
	case `["preflight","status","stop"]`:
		return []string{"preflight", "status", MinecraftRunnerStopCapability}, nil
	default:
		return nil, ErrMinecraftRemoteJobUnavailable
	}
}

func maxInt64Counter(value uint64) bool { return value > math.MaxInt64 }

func auditMinecraftRunnerEvent(requestID, owner, deviceID, action, target string) AuditEvent {
	return AuditEvent{RequestID: requestID, ActorSubject: owner, DeviceID: deviceID, Action: action, Target: target, Result: "success"}
}

func remoteJobIdempotencyDigest(request MinecraftRemoteJobEnqueueRequest) string {
	return digestMinecraftRemoteJobMaterial(fmt.Sprintf("%s\x00%s\x00%s\x00%s\x00%d\x00%d\x00%s\x00%s\x00%s\x00%s\x00%d",
		request.RunnerID, request.ProfileID, request.Kind, request.PlacementJobID, request.PlacementRevision, request.WorkloadEpoch,
		request.BackupID, request.BackupSHA256, request.PlacementJobKind, request.PlacementPhase, request.BackupBytes))
}

// LeaseMinecraftRemoteJob returns the runner's current live lease when a
// claim response was lost, or leases the oldest eligible queued job. Expired
// running work becomes uncertain and is never automatically re-executed.
func (s *Store) LeaseMinecraftRemoteJob(ctx context.Context, proof MinecraftRunnerNodeProof, now time.Time) (MinecraftRemoteJob, bool, error) {
	if now.IsZero() || !validMinecraftRunnerNodeProof(proof) {
		return MinecraftRemoteJob{}, false, ErrMinecraftRemoteJobUnavailable
	}
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return MinecraftRemoteJob{}, false, errors.New("Minecraft remote job lease transaction could not start")
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE homeos_minecraft_runners SET updated_at=updated_at WHERE runner_id=?`, proof.RunnerID); err != nil {
		return MinecraftRemoteJob{}, false, ErrMinecraftRunnerUnavailable
	}
	if err := acceptMinecraftRunnerNonceTxAllowPaused(ctx, tx, "", proof.RunnerID, proof.RequestID, proof.SignedAt, now, true); err != nil {
		return MinecraftRemoteJob{}, false, err
	}
	var ownerSubject, runnerState string
	if err := tx.QueryRowContext(ctx, `SELECT owner_subject,state FROM homeos_minecraft_runners WHERE runner_id=?`, proof.RunnerID).Scan(&ownerSubject, &runnerState); err != nil {
		return MinecraftRemoteJob{}, false, ErrMinecraftRunnerUnavailable
	}
	if err := expireRunningMinecraftRemoteJobsTx(ctx, tx, proof.RunnerID, ownerSubject, proof.RequestID, now); err != nil {
		return MinecraftRemoteJob{}, false, err
	}
	if runnerState != "active" && runnerState != "paused" {
		return MinecraftRemoteJob{}, false, ErrMinecraftRunnerUnavailable
	}
	current, err := scanMinecraftRemoteJob(tx.QueryRowContext(ctx, minecraftRemoteJobSelect+` WHERE runner_id=? AND state IN ('leased','running') AND lease_expires_at>? ORDER BY created_at,job_id LIMIT 1`,
		proof.RunnerID, timestamp(now)))
	if err == nil {
		if current.State == MinecraftRemoteJobRunning || runnerState == "paused" {
			// A running lease may represent a side effect already in progress.
			// Polling never re-delivers it. Pausing also blocks a new execution
			// instruction while an existing lease remains available for updates.
			if err := tx.Commit(); err != nil {
				return MinecraftRemoteJob{}, false, errors.New("Minecraft active lease poll could not commit")
			}
			return MinecraftRemoteJob{}, false, nil
		}
		if current.Kind == MinecraftRemoteJobStop &&
			(current.PlacementJobKind == minecraftremote.JobRemoteStop || current.PlacementJobKind == minecraftremote.JobReturn) && current.StopPermit != nil &&
			current.StopPermit.ExpiresAtUnix <= now.Unix() {
			if err := markMinecraftRemoteJobUncertainTx(ctx, tx, current, now, "lease_expired", proof.RequestID, ownerSubject); err != nil {
				return MinecraftRemoteJob{}, false, err
			}
		} else if current.Kind == MinecraftRemoteJobStop && current.PlacementJobKind == minecraftremote.JobRemoteStop &&
			!minecraftRemoteStopHeartbeatEligibleTx(ctx, tx, ownerSubject, current, now) {
			if err := tx.Commit(); err != nil {
				return MinecraftRemoteJob{}, false, errors.New("Minecraft remote-stop heartbeat gate could not commit")
			}
			return MinecraftRemoteJob{}, false, nil
		} else if err := validateStoredMinecraftRemoteJobPlacement(ctx, tx, current); err != nil {
			if current.State == MinecraftRemoteJobRunning {
				if err := markMinecraftRemoteJobUncertainTx(ctx, tx, current, now, "uncertain", proof.RequestID, ownerSubject); err != nil {
					return MinecraftRemoteJob{}, false, err
				}
			} else if err := cancelMinecraftRemoteJobTx(ctx, tx, current, now); err != nil {
				return MinecraftRemoteJob{}, false, err
			}
		} else {
			if err := tx.Commit(); err != nil {
				return MinecraftRemoteJob{}, false, errors.New("Minecraft remote job lease retry could not commit")
			}
			return current, true, nil
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return MinecraftRemoteJob{}, false, errors.New("current Minecraft remote job lease is invalid")
	}
	if runnerState == "paused" {
		if err := tx.Commit(); err != nil {
			return MinecraftRemoteJob{}, false, errors.New("paused Minecraft runner poll could not commit")
		}
		return MinecraftRemoteJob{}, false, nil
	}
	for attempts := 0; attempts < MaxMinecraftRemoteJobPageSize; attempts++ {
		candidate, scanErr := scanMinecraftRemoteJob(tx.QueryRowContext(ctx, minecraftRemoteJobSelect+` WHERE runner_id=? AND kind IN ('status','preflight') AND
			(state='queued' OR (state='leased' AND lease_expires_at<=?)) ORDER BY created_at,job_id LIMIT 1`, proof.RunnerID, timestamp(now)))
		if errors.Is(scanErr, sql.ErrNoRows) {
			break
		}
		if scanErr != nil {
			return MinecraftRemoteJob{}, false, errors.New("queued Minecraft remote job is invalid")
		}
		if err := validateStoredMinecraftRemoteJobPlacement(ctx, tx, candidate); err != nil {
			if err := cancelMinecraftRemoteJobTx(ctx, tx, candidate, now); err != nil {
				return MinecraftRemoteJob{}, false, err
			}
			continue
		}
		if candidate.AttemptCount >= MaxMinecraftRemoteJobAttempts {
			candidate.State = MinecraftRemoteJobFailed
			candidate.Phase = MinecraftRemoteJobPhaseFailed
			candidate.Result = MinecraftRemoteJobResult{Code: "unavailable", WorkloadEpoch: candidate.WorkloadEpoch}
			candidate.UpdatedAt, candidate.FinishedAt = now, &now
			if err := persistMinecraftRemoteJobTx(ctx, tx, candidate, "queued-or-expired-lease", ""); err != nil {
				return MinecraftRemoteJob{}, false, err
			}
			continue
		}
		leaseID, idErr := newMinecraftRemoteJobID()
		if idErr != nil {
			return MinecraftRemoteJob{}, false, errors.New("Minecraft remote job lease ID could not be generated")
		}
		candidate.State = MinecraftRemoteJobLeased
		candidate.Phase = MinecraftRemoteJobPhaseClaimed
		candidate.Progress = 0
		candidate.AttemptCount++
		candidate.LeaseID = leaseID
		candidate.LeaseExpiresAt = now.Add(MinecraftRemoteJobLeaseLifetime)
		candidate.leaseExpiresAtText = timestamp(candidate.LeaseExpiresAt)
		candidate.UpdatedAt = now
		candidate.FinishedAt = nil
		if err := persistMinecraftRemoteJobTx(ctx, tx, candidate, "queued-or-expired-lease", ""); err != nil {
			return MinecraftRemoteJob{}, false, err
		}
		if err := tx.Commit(); err != nil {
			return MinecraftRemoteJob{}, false, errors.New("Minecraft remote job lease transaction could not commit")
		}
		return candidate, true, nil
	}
	stopCandidate, stopErr := scanMinecraftRemoteJob(tx.QueryRowContext(ctx, minecraftRemoteJobSelect+` WHERE runner_id=? AND kind='stop' AND placement_job_kind IN ('remote-stop','return') AND
		(state='queued' OR (state='leased' AND lease_expires_at<=?)) ORDER BY created_at,job_id LIMIT 1`, proof.RunnerID, timestamp(now)))
	if stopErr != nil && !errors.Is(stopErr, sql.ErrNoRows) {
		return MinecraftRemoteJob{}, false, errors.New("queued Minecraft remote-stop job is invalid")
	}
	if stopErr == nil {
		if stopCandidate.StopPermit == nil {
			return MinecraftRemoteJob{}, false, errors.New("queued Minecraft remote-stop permit is missing")
		}
		if stopCandidate.StopPermit.ExpiresAtUnix <= now.Unix() {
			if err := markMinecraftRemoteJobUncertainTx(ctx, tx, stopCandidate, now, "lease_expired", proof.RequestID, ownerSubject); err != nil {
				return MinecraftRemoteJob{}, false, err
			}
			if err := tx.Commit(); err != nil {
				return MinecraftRemoteJob{}, false, errors.New("expired Minecraft remote-stop transaction could not commit")
			}
			return MinecraftRemoteJob{}, false, nil
		}
		if stopCandidate.PlacementJobKind == minecraftremote.JobRemoteStop &&
			!minecraftRemoteStopHeartbeatEligibleTx(ctx, tx, ownerSubject, stopCandidate, now) {
			if err := tx.Commit(); err != nil {
				return MinecraftRemoteJob{}, false, errors.New("Minecraft remote-stop heartbeat gate could not commit")
			}
			return MinecraftRemoteJob{}, false, nil
		}
		if err := validateStoredMinecraftRemoteJobPlacement(ctx, tx, stopCandidate); err != nil {
			if err := markMinecraftRemoteJobUncertainTx(ctx, tx, stopCandidate, now, "uncertain", proof.RequestID, ownerSubject); err != nil {
				return MinecraftRemoteJob{}, false, err
			}
			if err := tx.Commit(); err != nil {
				return MinecraftRemoteJob{}, false, errors.New("stale Minecraft remote-stop fence could not commit")
			}
			return MinecraftRemoteJob{}, false, nil
		}
		if stopCandidate.AttemptCount >= MaxMinecraftRemoteJobAttempts {
			if err := markMinecraftRemoteJobUncertainTx(ctx, tx, stopCandidate, now, "uncertain", proof.RequestID, ownerSubject); err != nil {
				return MinecraftRemoteJob{}, false, err
			}
			if err := tx.Commit(); err != nil {
				return MinecraftRemoteJob{}, false, errors.New("exhausted Minecraft remote-stop transaction could not commit")
			}
			return MinecraftRemoteJob{}, false, nil
		}
		leaseID, idErr := newMinecraftRemoteJobID()
		if idErr != nil {
			return MinecraftRemoteJob{}, false, errors.New("Minecraft remote-stop lease ID could not be generated")
		}
		stopCandidate.State = MinecraftRemoteJobLeased
		stopCandidate.Phase = MinecraftRemoteJobPhaseClaimed
		stopCandidate.Progress = 0
		stopCandidate.AttemptCount++
		stopCandidate.LeaseID = leaseID
		stopCandidate.LeaseExpiresAt = now.Add(MinecraftRemoteJobLeaseLifetime)
		stopCandidate.leaseExpiresAtText = timestamp(stopCandidate.LeaseExpiresAt)
		stopCandidate.UpdatedAt = now
		stopCandidate.FinishedAt = nil
		if err := persistMinecraftRemoteJobTx(ctx, tx, stopCandidate, "queued-or-expired-lease", ""); err != nil {
			return MinecraftRemoteJob{}, false, err
		}
		if err := tx.Commit(); err != nil {
			return MinecraftRemoteJob{}, false, errors.New("Minecraft remote-stop lease transaction could not commit")
		}
		return stopCandidate, true, nil
	}
	// The bounded batch may contain only stale or exhausted jobs. Commit their
	// terminal updates so the next poll resumes after this batch instead of
	// selecting the same rows forever. No execution instruction was issued.
	if err := tx.Commit(); err != nil {
		return MinecraftRemoteJob{}, false, errors.New("stale Minecraft remote job batch could not commit")
	}
	return MinecraftRemoteJob{}, false, nil
}

// UpdateMinecraftRemoteJob records a runner progress or terminal result.
// Paused runners may finish their already issued lease; revoked runners cannot
// submit. Terminal results are immutable and a stale lease cannot acknowledge.
func (s *Store) UpdateMinecraftRemoteJob(ctx context.Context, request MinecraftRemoteJobUpdateRequest, now time.Time) (MinecraftRemoteJob, error) {
	if now.IsZero() || !validMinecraftRemoteJobUpdateRequest(request) {
		return MinecraftRemoteJob{}, ErrMinecraftRemoteJobUnavailable
	}
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return MinecraftRemoteJob{}, errors.New("Minecraft remote job update transaction could not start")
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE homeos_minecraft_runners SET updated_at=updated_at WHERE runner_id=?`, request.Proof.RunnerID); err != nil {
		return MinecraftRemoteJob{}, ErrMinecraftRunnerUnavailable
	}
	if err := acceptMinecraftRunnerNonceTxAllowPaused(ctx, tx, "", request.Proof.RunnerID, request.Proof.RequestID, request.Proof.SignedAt, now, true); err != nil {
		return MinecraftRemoteJob{}, err
	}
	var runnerState string
	if err := tx.QueryRowContext(ctx, `SELECT state FROM homeos_minecraft_runners WHERE runner_id=?`, request.Proof.RunnerID).Scan(&runnerState); err != nil || runnerState != "active" && runnerState != "paused" {
		return MinecraftRemoteJob{}, ErrMinecraftRunnerUnavailable
	}
	job, err := scanMinecraftRemoteJob(tx.QueryRowContext(ctx, minecraftRemoteJobSelect+` WHERE job_id=? AND runner_id=?`, request.JobID, request.Proof.RunnerID))
	if errors.Is(err, sql.ErrNoRows) {
		return MinecraftRemoteJob{}, ErrMinecraftRemoteJobNotFound
	}
	if err != nil {
		return MinecraftRemoteJob{}, errors.New("Minecraft remote job record is invalid")
	}
	if isMinecraftRemoteReconciliationJob(job) && request.State != MinecraftRemoteJobRunning {
		return MinecraftRemoteJob{}, ErrMinecraftRemoteJobConflict
	}
	if job.State != MinecraftRemoteJobLeased && job.State != MinecraftRemoteJobRunning || job.LeaseID != request.LeaseID || !job.LeaseExpiresAt.After(now) {
		return MinecraftRemoteJob{}, ErrMinecraftRemoteJobNoLease
	}
	if job.Kind == MinecraftRemoteJobStop &&
		(job.PlacementJobKind == minecraftremote.JobRemoteStop || job.PlacementJobKind == minecraftremote.JobReturn) &&
		request.State != MinecraftRemoteJobRunning {
		return MinecraftRemoteJob{}, ErrMinecraftRemoteJobConflict
	}
	if err := validateStoredMinecraftRemoteJobPlacement(ctx, tx, job); err != nil {
		return MinecraftRemoteJob{}, ErrMinecraftRemoteJobConflict
	}
	if !validRemoteJobUpdateTransition(job, request, now) {
		return MinecraftRemoteJob{}, ErrMinecraftRemoteJobConflict
	}
	expectedState, expectedLease := job.State, job.LeaseID
	job.State, job.Phase, job.Progress, job.Result = request.State, request.Phase, request.Progress, request.Result
	job.UpdatedAt = now
	if request.State == MinecraftRemoteJobRunning {
		job.LeaseExpiresAt = now.Add(MinecraftRemoteJobLeaseLifetime)
		job.leaseExpiresAtText = timestamp(job.LeaseExpiresAt)
	} else {
		job.LeaseID, job.LeaseExpiresAt = "", time.Time{}
		job.leaseExpiresAtText = ""
		job.FinishedAt = &now
	}
	if err := persistMinecraftRemoteJobTx(ctx, tx, job, string(expectedState), expectedLease); err != nil {
		return MinecraftRemoteJob{}, err
	}
	if err := tx.Commit(); err != nil {
		return MinecraftRemoteJob{}, errors.New("Minecraft remote job update transaction could not commit")
	}
	return job, nil
}

func validMinecraftRemoteJobUpdateRequest(request MinecraftRemoteJobUpdateRequest) bool {
	return validMinecraftRunnerNodeProof(request.Proof) && validMinecraftRemoteJobID(request.JobID) && validMinecraftRemoteJobID(request.LeaseID) &&
		request.State != MinecraftRemoteJobQueued && request.State != MinecraftRemoteJobLeased &&
		request.State != MinecraftRemoteJobUncertain && request.State != MinecraftRemoteJobCancelled &&
		validMinecraftRemoteJobState(request.State) && validMinecraftRemoteJobPhase(request.Phase) && request.Progress >= 0 && request.Progress <= 100
}

func validRemoteJobUpdateTransition(current MinecraftRemoteJob, request MinecraftRemoteJobUpdateRequest, now time.Time) bool {
	if !validMinecraftRemoteJobPhaseState(current.Kind, request.State, request.Phase, request.Progress) || request.Progress < current.Progress {
		return false
	}
	if current.State == MinecraftRemoteJobLeased && request.State == MinecraftRemoteJobSucceeded {
		return false
	}
	if current.State == MinecraftRemoteJobLeased && request.State == MinecraftRemoteJobRunning && request.Progress != 0 {
		return false
	}
	if current.State == MinecraftRemoteJobRunning && request.State == MinecraftRemoteJobRunning {
		return remoteJobPhaseRank(current.Kind, request.Phase) >= remoteJobPhaseRank(current.Kind, current.Phase)
	}
	if current.State == MinecraftRemoteJobRunning && request.State != MinecraftRemoteJobRunning && request.Progress < current.Progress {
		return false
	}
	if request.State == MinecraftRemoteJobSucceeded && request.Result.Code != "ok" &&
		!(current.Kind == MinecraftRemoteJobStop && current.PlacementJobKind == minecraftremote.JobRemoteStop && request.Result.Code == "stopped") {
		return false
	}
	if request.State == MinecraftRemoteJobFailed && request.Result.Code == "" {
		return false
	}
	if !validMinecraftRemoteJobResult(current.Kind, current.ProfileID, request.State, request.Result) {
		return false
	}
	if request.State == MinecraftRemoteJobSucceeded && (current.Kind == MinecraftRemoteJobStatus || current.Kind == MinecraftRemoteJobPreflight) {
		if request.Result.ProfileID != current.ProfileID || request.Result.ObservedAt.IsZero() ||
			request.Result.ObservedAt.After(now.Add(5*time.Second)) || request.Result.ObservedAt.Before(now.Add(-30*time.Minute)) {
			return false
		}
	}
	if request.Result.WorkloadEpoch != 0 && current.WorkloadEpoch != 0 && request.Result.WorkloadEpoch != current.WorkloadEpoch {
		return false
	}
	if current.Kind == MinecraftRemoteJobStatus && request.State == MinecraftRemoteJobSucceeded && request.Result.RuntimeState == "" {
		return false
	}
	return true
}

func remoteJobPhaseRank(kind MinecraftRemoteJobKind, phase MinecraftRemoteJobPhase) int {
	order := map[MinecraftRemoteJobPhase]int{
		MinecraftRemoteJobPhaseChecking: 1, MinecraftRemoteJobPhaseStopping: 1, MinecraftRemoteJobPhaseStarting: 1,
		MinecraftRemoteJobPhaseExporting: 1, MinecraftRemoteJobPhaseStaging: 1, MinecraftRemoteJobPhasePreparing: 1,
		MinecraftRemoteJobPhaseImporting: 1, MinecraftRemoteJobPhaseVerifying: 2,
	}
	return order[phase]
}

func persistMinecraftRemoteJobTx(ctx context.Context, tx *sql.Tx, job MinecraftRemoteJob, expectedState, expectedLease string) error {
	finishedAt := ""
	if job.FinishedAt != nil {
		finishedAt = timestamp(*job.FinishedAt)
	}
	result := job.Result
	resultEpoch, ok := safeUint64ToInt(result.WorkloadEpoch)
	if !ok {
		return ErrMinecraftRemoteJobUnavailable
	}
	var expectedLeaseClause string
	if expectedState == "queued-or-expired-lease" {
		expectedLeaseClause = `AND (state='queued' OR (state='leased' AND lease_expires_at<=?))`
	} else if expectedState == "live-leased" {
		expectedLeaseClause = `AND state='leased' AND lease_id=? AND lease_expires_at>?`
	} else if expectedState == "expired-running" {
		expectedLeaseClause = `AND state='running' AND lease_expires_at<=?`
	} else if expectedState == "expired-leased" {
		expectedLeaseClause = `AND state='leased' AND lease_id=? AND lease_expires_at<=?`
	} else if expectedState == "revoke-active" {
		expectedLeaseClause = `AND state IN ('leased','running') AND lease_id=?`
	} else if expectedState == "queued" {
		expectedLeaseClause = `AND state='queued'`
	} else {
		expectedLeaseClause = `AND state=? AND lease_id=? AND lease_expires_at>?`
	}
	query := `UPDATE minecraft_remote_jobs SET state=?,phase=?,progress=?,attempt_count=?,lease_id=?,lease_expires_at=?,result_code=?,result_runtime_state=?,result_health_state=?,
		result_backup_id=?,result_backup_sha256=?,result_backup_bytes=?,result_epoch=?,result_profile_id=?,result_observed_at=?,result_platform=?,result_supported_java_major=?,
		result_available_memory_mib=?,result_available_disk_bytes=?,result_hearthside_version=?,updated_at=?,finished_at=? WHERE job_id=? ` + expectedLeaseClause
	args := []any{string(job.State), string(job.Phase), job.Progress, job.AttemptCount, job.LeaseID, job.leaseExpiresAtText,
		result.Code, result.RuntimeState, result.HealthState, result.BackupID, result.BackupSHA256, result.BackupBytes, resultEpoch,
		result.ProfileID, timestampOrEmpty(result.ObservedAt), result.Platform, result.SupportedJavaMajor, result.AvailableMemoryMiB,
		result.AvailableDiskBytes, result.HearthsideVersion, timestamp(job.UpdatedAt), finishedAt, job.JobID}
	switch expectedState {
	case "queued-or-expired-lease":
		args = append(args, timestamp(job.UpdatedAt))
	case "live-leased":
		args = append(args, expectedLease, timestamp(job.UpdatedAt))
	case "expired-running":
		args = append(args, timestamp(job.UpdatedAt))
	case "expired-leased":
		args = append(args, expectedLease, timestamp(job.UpdatedAt))
	case "revoke-active":
		args = append(args, expectedLease)
	case "queued":
	case string(MinecraftRemoteJobLeased), string(MinecraftRemoteJobRunning):
		args = append(args, expectedState, expectedLease, timestamp(job.UpdatedAt))
	default:
		return ErrMinecraftRemoteJobConflict
	}
	updated, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("Minecraft remote job state could not be updated: %w", err)
	}
	changed, err := updated.RowsAffected()
	if err != nil || changed != 1 {
		return ErrMinecraftRemoteJobConflict
	}
	return nil
}

func validateStoredMinecraftRemoteJobPlacement(ctx context.Context, tx *sql.Tx, job MinecraftRemoteJob) error {
	request := MinecraftRemoteJobEnqueueRequest{OwnerSubject: job.ownerSubject, RunnerID: job.RunnerID, ProfileID: job.ProfileID,
		Kind: job.Kind, PlacementRevision: job.PlacementRevision, WorkloadEpoch: job.WorkloadEpoch,
		PlacementJobID: job.PlacementJobID, PlacementJobKind: job.PlacementJobKind, PlacementPhase: job.PlacementPhase,
		BackupID: job.BackupID, BackupSHA256: job.BackupSHA256, BackupBytes: job.BackupBytes, PermitSignature: job.PermitSignature}
	if job.Permit != nil {
		request.Permit = *job.Permit
	}
	if job.StopPermit != nil {
		request.StopPermit = *job.StopPermit
		request.StopPermitSignature = job.StopPermitSignature
	}
	return validateMinecraftRemoteJobPlacement(ctx, tx, request, time.Time{}, false)
}

func expireRunningMinecraftRemoteJobsTx(ctx context.Context, tx *sql.Tx, runnerID, ownerSubject, requestID string, now time.Time) error {
	rows, err := tx.QueryContext(ctx, minecraftRemoteJobSelect+` WHERE runner_id=? AND state='running' AND lease_expires_at<=?`, runnerID, timestamp(now))
	if err != nil {
		return errors.New("expired Minecraft remote job leases could not be inspected")
	}
	var jobs []MinecraftRemoteJob
	for rows.Next() {
		job, scanErr := scanMinecraftRemoteJob(rows)
		if scanErr != nil {
			rows.Close()
			return errors.New("expired Minecraft remote job lease is invalid")
		}
		jobs = append(jobs, job)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return errors.New("expired Minecraft remote job lease scan failed")
	}
	if err := rows.Close(); err != nil {
		return errors.New("expired Minecraft remote job lease scan could not close")
	}
	for _, job := range jobs {
		if err := markMinecraftRemoteJobUncertainTx(ctx, tx, job, now, "lease_expired", requestID, ownerSubject); err != nil {
			return err
		}
	}
	if len(jobs) > 0 {
		if err := insertAuditTx(ctx, tx, auditMinecraftRunnerEvent(requestID, ownerSubject, runnerID,
			"minecraft.runner.job.lease-expired", runnerID)); err != nil {
			return errors.New("expired Minecraft remote job audit could not be recorded")
		}
	}
	return nil
}

func markMinecraftRemoteJobUncertainTx(ctx context.Context, tx *sql.Tx, job MinecraftRemoteJob, now time.Time, resultCode, requestID, ownerSubject string) error {
	expectedState, expectedLease := string(job.State), job.LeaseID
	if job.State == MinecraftRemoteJobRunning && !job.LeaseExpiresAt.After(now) {
		expectedState = "expired-running"
	}
	if job.State == MinecraftRemoteJobLeased && !job.LeaseExpiresAt.After(now) {
		expectedState = "expired-leased"
	}
	if job.Kind == MinecraftRemoteJobStop &&
		(job.PlacementJobKind == minecraftremote.JobRemoteStop || job.PlacementJobKind == minecraftremote.JobReturn) {
		if err := markMinecraftRemoteStopPlacementUncertainTx(ctx, tx, job, now, requestID, ownerSubject); err != nil {
			return err
		}
	}
	job.State, job.Phase = MinecraftRemoteJobUncertain, MinecraftRemoteJobPhaseUncertain
	job.Result = MinecraftRemoteJobResult{Code: resultCode, RuntimeState: "unknown", WorkloadEpoch: job.WorkloadEpoch}
	job.LeaseID, job.LeaseExpiresAt = "", time.Time{}
	job.leaseExpiresAtText = ""
	job.UpdatedAt, job.FinishedAt = now, &now
	return persistMinecraftRemoteJobTx(ctx, tx, job, expectedState, expectedLease)
}

func minecraftRemoteStopHeartbeatEligibleTx(ctx context.Context, tx *sql.Tx, ownerSubject string, job MinecraftRemoteJob, now time.Time) bool {
	if tx == nil || job.StopPermit == nil || job.WorkloadEpoch <= 1 || now.IsZero() {
		return false
	}
	heartbeat, err := readMinecraftRunnerHeartbeat(ctx, tx, ownerSubject, job.RunnerID, true)
	if err != nil || heartbeat.LastHeartbeatAt == nil || heartbeat.LastObservedAt == nil ||
		heartbeat.LastReportedProfileID != job.ProfileID || heartbeat.LastReportedRuntimeState != string(minecraftremote.RuntimeRunning) ||
		heartbeat.LastReportedWorkloadEpoch != job.WorkloadEpoch-1 || !hasMinecraftRunnerCapability(heartbeat.Capabilities, MinecraftRunnerStopCapability) {
		return false
	}
	receiptAge := now.Sub(*heartbeat.LastHeartbeatAt)
	observedAge := now.Sub(*heartbeat.LastObservedAt)
	return receiptAge >= 0 && receiptAge <= MinecraftRunnerHeartbeatFreshness &&
		observedAge >= -5*time.Second && observedAge <= MinecraftRunnerHeartbeatFreshness
}

func markMinecraftRemoteStopPlacementUncertainTx(ctx context.Context, tx *sql.Tx, remoteJob MinecraftRemoteJob, now time.Time, requestID, ownerSubject string) error {
	if tx == nil || remoteJob.StopPermit == nil || !validWorkerOwner(ownerSubject) ||
		!validWorkerText(requestID, 128) || !validMinecraftRemoteJobID(remoteJob.JobID) {
		return ErrMinecraftPlacementConflict
	}
	current, err := scanMinecraftPlacement(tx.QueryRowContext(ctx, `SELECT placement_json,revision,epoch,phase,active_location,target_id,placement_job_id,placement_job_kind,
		(SELECT minecraft_owner_id FROM household_users WHERE subject=homeos_minecraft_placements.owner_subject)
		FROM homeos_minecraft_placements WHERE owner_subject=? AND profile_id=?`, ownerSubject, remoteJob.ProfileID), ownerSubject, remoteJob.ProfileID)
	if err != nil || current.TargetID != remoteJob.RunnerID || current.JobID != remoteJob.PlacementJobID ||
		current.JobKind != remoteJob.PlacementJobKind ||
		(current.JobKind != minecraftremote.JobRemoteStop && current.JobKind != minecraftremote.JobReturn) || current.Revision != remoteJob.PlacementRevision ||
		current.Epoch != remoteJob.WorkloadEpoch || current.Phase != minecraftremote.PhaseStoppingTarget ||
		current.ActiveLocation != minecraftremote.LocationRemote || current.RuntimeState != minecraftremote.RuntimeUnknown ||
		current.PermitID != remoteJob.StopPermit.PermitID || current.PermitExpiresAt != remoteJob.StopPermit.ExpiresAtUnix {
		return ErrMinecraftPlacementConflict
	}
	evidence := minecraftremote.PlacementEvidence{OwnerID: current.OwnerID, ProfileID: current.ProfileID,
		TargetID: current.TargetID, JobID: current.JobID, Epoch: current.Epoch, Now: now}
	next, err := minecraftremote.AdvancePlacement(current, minecraftremote.ActionMarkUncertain, evidence)
	if err != nil || minecraftremote.ValidatePlacement(next) != nil || next.Phase != minecraftremote.PhaseUncertain ||
		next.ActiveLocation != minecraftremote.LocationRemote || next.PendingLocation != "" ||
		next.RuntimeState != minecraftremote.RuntimeUnknown || next.PermitID != remoteJob.StopPermit.PermitID ||
		next.PermitExpiresAt != remoteJob.StopPermit.ExpiresAtUnix || next.JobID != remoteJob.PlacementJobID ||
		next.JobKind != current.JobKind {
		return ErrMinecraftPlacementConflict
	}
	placementJSON, err := json.Marshal(next)
	if err != nil {
		return ErrMinecraftPlacementUnavailable
	}
	updated, err := tx.ExecContext(ctx, `UPDATE homeos_minecraft_placements SET placement_json=?,revision=?,epoch=?,phase=?,active_location=?,target_id=?,placement_job_id=?,placement_job_kind=?,updated_at=?
		WHERE owner_subject=? AND profile_id=? AND revision=? AND epoch=? AND phase=? AND active_location=? AND target_id=? AND placement_job_id=? AND placement_job_kind=?`,
		string(placementJSON), next.Revision, next.Epoch, next.Phase, next.ActiveLocation, next.TargetID, next.JobID, next.JobKind, timestamp(now),
		ownerSubject, remoteJob.ProfileID, current.Revision, current.Epoch, current.Phase, current.ActiveLocation, current.TargetID, current.JobID, current.JobKind)
	if err != nil {
		return ErrMinecraftPlacementConflict
	}
	changed, err := updated.RowsAffected()
	if err != nil || changed != 1 {
		return ErrMinecraftPlacementConflict
	}
	workflowID, workflowKind, err := minecraftPlacementWorkflow(ctx, tx, MinecraftPlacementTransitionRequest{
		OwnerSubject: ownerSubject, ProfileID: remoteJob.ProfileID,
	}, current, next)
	if err != nil || workflowID != remoteJob.PlacementJobID || workflowKind != remoteJob.PlacementJobKind {
		return ErrMinecraftPlacementConflict
	}
	jobID, err := newMinecraftPlacementJobID()
	if err != nil {
		return errors.New("Minecraft remote-stop uncertainty record ID could not be generated")
	}
	requestKey := string(remoteJob.PlacementJobKind) + "-stop-uncertain-" + remoteJob.JobID
	digest := digestMinecraftRemoteJobMaterial(string(remoteJob.PlacementJobKind) + "-stop-uncertain:v1\x00" + remoteJob.JobID + "\x00" + current.ProfileID + "\x00" + current.TargetID)
	placementJob := MinecraftPlacementJob{
		ID: jobID, ProfileID: remoteJob.ProfileID, RequestID: requestID, Action: string(minecraftremote.ActionMarkUncertain),
		State: "uncertain", WorkflowID: workflowID, WorkflowKind: workflowKind, PlacementJobID: next.JobID,
		PlacementJobKind: next.JobKind, PriorWorkloadEpoch: current.Epoch, WorkloadEpoch: next.Epoch,
		ResultingRevision: next.Revision, ResultPlacement: next, CreatedAt: now, UpdatedAt: now,
		ownerSubject: ownerSubject, deviceID: remoteJob.deviceID, requestKey: requestKey, requestDigest: digest,
		expectedRevision: current.Revision, expectedEpoch: current.Epoch, expectedJobID: current.JobID,
		expectedJobKind: current.JobKind,
	}
	if err := insertMinecraftPlacementJob(ctx, tx, placementJob, current.Revision, current.Epoch,
		current.JobID, string(current.JobKind), digest, requestKey); err != nil {
		return err
	}
	action := "minecraft.placement.remote-stop.uncertain"
	if remoteJob.PlacementJobKind == minecraftremote.JobReturn {
		action = "minecraft.placement.return.stop-uncertain"
	}
	if err := insertAuditTx(ctx, tx, AuditEvent{RequestID: requestID, ActorSubject: ownerSubject, DeviceID: remoteJob.deviceID,
		Action: action, Target: remoteJob.ProfileID, Result: "unresolved"}); err != nil {
		return errors.New("Minecraft stop uncertainty audit could not be recorded")
	}
	return nil
}

func cancelMinecraftRemoteJobTx(ctx context.Context, tx *sql.Tx, job MinecraftRemoteJob, now time.Time) error {
	expectedState, expectedLease := "queued", ""
	if job.State == MinecraftRemoteJobLeased {
		expectedState, expectedLease = "queued-or-expired-lease", job.LeaseID
		if job.LeaseExpiresAt.After(now) {
			expectedState = "live-leased"
		}
	}
	job.State, job.Phase, job.Result = MinecraftRemoteJobCancelled, MinecraftRemoteJobPhaseCancelled,
		MinecraftRemoteJobResult{Code: "cancelled", WorkloadEpoch: job.WorkloadEpoch}
	job.LeaseID, job.LeaseExpiresAt, job.leaseExpiresAtText = "", time.Time{}, ""
	job.UpdatedAt, job.FinishedAt = now, &now
	if err := persistMinecraftRemoteJobTx(ctx, tx, job, expectedState, expectedLease); err != nil {
		return err
	}
	return nil
}

func validMinecraftRunnerNodeProof(proof MinecraftRunnerNodeProof) bool {
	return validMinecraftRunnerID(proof.RunnerID) && validMinecraftRunnerRequestID(proof.RequestID) && !proof.SignedAt.IsZero() && proof.SignedAt.Nanosecond() == 0
}

// RecordMinecraftRunnerHeartbeat stores an authenticated receipt timestamp and
// bounded capability/status claims. Node observation time is diagnostic only.
func (s *Store) RecordMinecraftRunnerHeartbeat(ctx context.Context, proof MinecraftRunnerNodeProof, heartbeat MinecraftRunnerHeartbeatUpdate, now time.Time) error {
	if now.IsZero() || !validMinecraftRunnerNodeProof(proof) || !validMinecraftRunnerHeartbeat(heartbeat, now) {
		return ErrMinecraftRemoteJobUnavailable
	}
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return errors.New("Minecraft runner heartbeat transaction could not start")
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE homeos_minecraft_runners SET updated_at=updated_at WHERE runner_id=?`, proof.RunnerID); err != nil {
		return ErrMinecraftRunnerUnavailable
	}
	if err := acceptMinecraftRunnerNonceTxAllowPaused(ctx, tx, "", proof.RunnerID, proof.RequestID, proof.SignedAt, now, true); err != nil {
		return err
	}
	observedAt := ""
	if !heartbeat.ObservedAt.IsZero() {
		observedAt = timestamp(heartbeat.ObservedAt)
	}
	profileID := heartbeat.ProfileID
	result, err := tx.ExecContext(ctx, `UPDATE homeos_minecraft_runners SET runner_version=?,platform=?,hearthside_version=?,capabilities_json=?,
		last_heartbeat_at=?,last_observed_at=?,last_reported_profile_id=?,last_reported_runtime_state=?,last_reported_health_state=?,last_reported_epoch=?
		WHERE runner_id=? AND state IN ('active','paused')`, heartbeat.RunnerVersion, heartbeat.Platform, heartbeat.HearthsideVersion,
		encodeMinecraftCapabilities(heartbeat.Capabilities), timestamp(now), observedAt, profileID, heartbeat.RuntimeState,
		heartbeat.HealthState, heartbeat.WorkloadEpoch, proof.RunnerID)
	if err != nil {
		return errors.New("Minecraft runner heartbeat could not be stored")
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		return ErrMinecraftRunnerUnavailable
	}
	if err := tx.Commit(); err != nil {
		return errors.New("Minecraft runner heartbeat transaction could not commit")
	}
	return nil
}

func validMinecraftRunnerHeartbeat(heartbeat MinecraftRunnerHeartbeatUpdate, now time.Time) bool {
	if !validNoWhitespaceVersion(heartbeat.RunnerVersion) || !validNoWhitespaceVersion(heartbeat.HearthsideVersion) ||
		(heartbeat.Platform != "linux-amd64" && heartbeat.Platform != "linux-arm64") ||
		(len(heartbeat.Capabilities) != 2 && len(heartbeat.Capabilities) != 3) || heartbeat.Capabilities[0] != "preflight" || heartbeat.Capabilities[1] != "status" ||
		(len(heartbeat.Capabilities) == 3 && heartbeat.Capabilities[2] != MinecraftRunnerStopCapability) ||
		(heartbeat.ProfileID != "" && !minecraftPlacementProfilePattern.MatchString(heartbeat.ProfileID)) || heartbeat.WorkloadEpoch > math.MaxInt64 {
		return false
	}
	if heartbeat.RuntimeState != "" && heartbeat.RuntimeState != "running" && heartbeat.RuntimeState != "stopped" && heartbeat.RuntimeState != "unknown" {
		return false
	}
	if len(heartbeat.Capabilities) == 3 && (heartbeat.ProfileID == "" || heartbeat.RuntimeState != "running" || heartbeat.WorkloadEpoch == 0) {
		return false
	}
	if heartbeat.HealthState != "" && heartbeat.HealthState != "ready" && heartbeat.HealthState != "unready" && heartbeat.HealthState != "unknown" {
		return false
	}
	if heartbeat.ObservedAt.IsZero() {
		return true
	}
	observed := heartbeat.ObservedAt.UTC()
	return !observed.After(now.UTC().Add(5*time.Minute)) && !observed.Before(now.UTC().Add(-30*24*time.Hour))
}

func readMinecraftRunnerHeartbeat(ctx context.Context, queryer interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, ownerSubject, runnerID string, checkOwner bool) (MinecraftRunnerHeartbeatStatus, error) {
	if !validMinecraftRunnerID(runnerID) || checkOwner && !validWorkerOwner(ownerSubject) {
		return MinecraftRunnerHeartbeatStatus{}, ErrMinecraftRunnerUnavailable
	}
	var storedOwner, runnerVersion, platform, hearthsideVersion, capabilities, lastHeartbeat, lastObserved string
	var profileID, runtimeState, healthState string
	var epoch uint64
	query := `SELECT owner_subject,runner_version,platform,hearthside_version,capabilities_json,last_heartbeat_at,last_observed_at,
		last_reported_profile_id,last_reported_runtime_state,last_reported_health_state,last_reported_epoch FROM homeos_minecraft_runners WHERE runner_id=?`
	if err := queryer.QueryRowContext(ctx, query, runnerID).Scan(&storedOwner, &runnerVersion, &platform, &hearthsideVersion, &capabilities,
		&lastHeartbeat, &lastObserved, &profileID, &runtimeState, &healthState, &epoch); err != nil || checkOwner && storedOwner != ownerSubject {
		return MinecraftRunnerHeartbeatStatus{}, ErrMinecraftRunnerUnavailable
	}
	status := MinecraftRunnerHeartbeatStatus{RunnerID: runnerID, RunnerVersion: runnerVersion, Platform: platform,
		HearthsideVersion: hearthsideVersion, LastReportedProfileID: profileID, LastReportedRuntimeState: runtimeState,
		LastReportedHealthState: healthState, LastReportedWorkloadEpoch: epoch}
	var err error
	status.Capabilities, err = decodeMinecraftCapabilities(capabilities)
	if err != nil {
		return MinecraftRunnerHeartbeatStatus{}, errors.New("stored Minecraft runner capabilities are invalid")
	}
	if lastHeartbeat != "" {
		parsed, parseErr := parseTimestamp(lastHeartbeat)
		if parseErr != nil || parsed.IsZero() {
			return MinecraftRunnerHeartbeatStatus{}, errors.New("stored Minecraft runner receipt time is invalid")
		}
		status.LastHeartbeatAt = &parsed
	}
	if lastObserved != "" {
		parsed, parseErr := parseTimestamp(lastObserved)
		if parseErr != nil || parsed.IsZero() {
			return MinecraftRunnerHeartbeatStatus{}, errors.New("stored Minecraft runner observation time is invalid")
		}
		status.LastObservedAt = &parsed
	}
	if lastHeartbeat == "" {
		if runnerVersion != "" || platform != "" || hearthsideVersion != "" || capabilities != "[]" || lastObserved != "" || profileID != "" || runtimeState != "" || healthState != "" || epoch != 0 {
			return MinecraftRunnerHeartbeatStatus{}, errors.New("stored Minecraft runner heartbeat is incomplete")
		}
	} else if !validNoWhitespaceVersion(runnerVersion) || !validNoWhitespaceVersion(hearthsideVersion) ||
		(platform != "linux-amd64" && platform != "linux-arm64") || epoch > math.MaxInt64 ||
		(profileID != "" && !minecraftPlacementProfilePattern.MatchString(profileID)) ||
		(runtimeState != "" && runtimeState != "running" && runtimeState != "stopped" && runtimeState != "unknown") ||
		(healthState != "" && healthState != "ready" && healthState != "unready" && healthState != "unknown") {
		return MinecraftRunnerHeartbeatStatus{}, errors.New("stored Minecraft runner heartbeat fields are invalid")
	}
	return status, nil
}

// GetMinecraftRunnerHeartbeat returns the last authenticated, owner-scoped
// heartbeat. Its reported runtime values remain diagnostic rather than proof.
func (s *Store) GetMinecraftRunnerHeartbeat(ctx context.Context, ownerSubject, runnerID string) (MinecraftRunnerHeartbeatStatus, error) {
	if !validWorkerOwner(ownerSubject) {
		return MinecraftRunnerHeartbeatStatus{}, ErrMinecraftRunnerUnavailable
	}
	if active, err := hasActiveWorkerOwner(ctx, s.db, ownerSubject, time.Now().UTC()); err != nil || !active {
		return MinecraftRunnerHeartbeatStatus{}, ErrMinecraftRunnerUnavailable
	}
	return readMinecraftRunnerHeartbeat(ctx, s.db, ownerSubject, runnerID, true)
}

// GetMinecraftRemoteJob retrieves one bounded owner/profile-scoped record.
func (s *Store) GetMinecraftRemoteJob(ctx context.Context, ownerSubject, profileID, jobID string) (MinecraftRemoteJob, error) {
	if !validWorkerOwner(ownerSubject) || !minecraftPlacementProfilePattern.MatchString(profileID) || !validMinecraftRemoteJobID(jobID) {
		return MinecraftRemoteJob{}, ErrMinecraftRemoteJobUnavailable
	}
	if active, err := hasActiveWorkerOwner(ctx, s.db, ownerSubject, time.Now().UTC()); err != nil || !active {
		return MinecraftRemoteJob{}, ErrMinecraftRemoteJobUnavailable
	}
	job, err := scanMinecraftRemoteJob(s.db.QueryRowContext(ctx, minecraftRemoteJobSelect+` WHERE owner_subject=? AND profile_id=? AND job_id=?`, ownerSubject, profileID, jobID))
	if errors.Is(err, sql.ErrNoRows) {
		return MinecraftRemoteJob{}, ErrMinecraftRemoteJobNotFound
	}
	return job, err
}

// ListMinecraftRemoteJobs returns bounded, newest-first owner history.
func (s *Store) ListMinecraftRemoteJobs(ctx context.Context, ownerSubject, profileID string, limit int) ([]MinecraftRemoteJob, error) {
	if !validWorkerOwner(ownerSubject) || !minecraftPlacementProfilePattern.MatchString(profileID) || limit < 1 || limit > MaxMinecraftRemoteJobPageSize {
		return nil, ErrMinecraftRemoteJobUnavailable
	}
	if active, err := hasActiveWorkerOwner(ctx, s.db, ownerSubject, time.Now().UTC()); err != nil || !active {
		return nil, ErrMinecraftRemoteJobUnavailable
	}
	rows, err := s.db.QueryContext(ctx, minecraftRemoteJobSelect+` WHERE owner_subject=? AND profile_id=? ORDER BY created_at DESC,job_id DESC LIMIT ?`, ownerSubject, profileID, limit)
	if err != nil {
		return nil, errors.New("Minecraft remote job history could not be read")
	}
	defer rows.Close()
	jobs := make([]MinecraftRemoteJob, 0, limit)
	for rows.Next() {
		job, scanErr := scanMinecraftRemoteJob(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		jobs = append(jobs, job)
	}
	if err := rows.Err(); err != nil {
		return nil, errors.New("Minecraft remote job history could not be read")
	}
	return jobs, nil
}

func expireQueuedMinecraftRemoteJobTx(ctx context.Context, tx *sql.Tx, job MinecraftRemoteJob, now time.Time) error {
	job.State, job.Phase, job.Result = MinecraftRemoteJobFailed, MinecraftRemoteJobPhaseFailed,
		MinecraftRemoteJobResult{Code: "unavailable", WorkloadEpoch: job.WorkloadEpoch}
	job.UpdatedAt, job.FinishedAt = now, &now
	return persistMinecraftRemoteJobTx(ctx, tx, job, "queued-or-expired-lease", "")
}

func resetExpiredLease(job MinecraftRemoteJob) MinecraftRemoteJob {
	job.LeaseID = ""
	job.LeaseExpiresAt = time.Time{}
	job.leaseExpiresAtText = ""
	return job
}

func revokeMinecraftRemoteJobsTx(ctx context.Context, tx *sql.Tx, ownerSubject, runnerID string, now time.Time) error {
	rows, err := tx.QueryContext(ctx, minecraftRemoteJobSelect+` WHERE owner_subject=? AND runner_id=? AND state IN ('queued','leased','running')`, ownerSubject, runnerID)
	if err != nil {
		return errors.New("Minecraft runner jobs could not be inspected during revocation")
	}
	var jobs []MinecraftRemoteJob
	for rows.Next() {
		job, scanErr := scanMinecraftRemoteJob(rows)
		if scanErr != nil {
			rows.Close()
			return errors.New("Minecraft runner job is invalid during revocation")
		}
		jobs = append(jobs, job)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return errors.New("Minecraft runner job scan failed during revocation")
	}
	if err := rows.Close(); err != nil {
		return errors.New("Minecraft runner job scan could not close during revocation")
	}
	for _, job := range jobs {
		if job.State == MinecraftRemoteJobQueued {
			if err := cancelMinecraftRemoteJobTx(ctx, tx, job, now); err != nil {
				return err
			}
			continue
		}
		if err := markMinecraftRemoteJobUncertainTxWithExpected(ctx, tx, job, now, "uncertain", "revoke-active"); err != nil {
			return err
		}
	}
	return nil
}

func markMinecraftRemoteJobUncertainTxWithExpected(ctx context.Context, tx *sql.Tx, job MinecraftRemoteJob, now time.Time, code, expected string) error {
	leaseID := job.LeaseID
	job.State, job.Phase = MinecraftRemoteJobUncertain, MinecraftRemoteJobPhaseUncertain
	job.Result = MinecraftRemoteJobResult{Code: code, RuntimeState: "unknown", WorkloadEpoch: job.WorkloadEpoch}
	job.LeaseID, job.LeaseExpiresAt, job.leaseExpiresAtText = "", time.Time{}, ""
	job.UpdatedAt, job.FinishedAt = now, &now
	return persistMinecraftRemoteJobTx(ctx, tx, job, expected, leaseID)
}

func fenceMinecraftRunnerPlacementsTx(ctx context.Context, tx *sql.Tx, ownerSubject, runnerID, deviceID, requestID string, now time.Time) error {
	rows, err := tx.QueryContext(ctx, `SELECT profile_id FROM homeos_minecraft_placements WHERE owner_subject=? AND target_id=? ORDER BY profile_id`, ownerSubject, runnerID)
	if err != nil {
		return errors.New("affected Minecraft placement IDs could not be listed during runner revocation")
	}
	var profileIDs []string
	for rows.Next() {
		var profileID string
		if err := rows.Scan(&profileID); err != nil {
			rows.Close()
			return errors.New("affected Minecraft profile ID is invalid during runner revocation")
		}
		profileIDs = append(profileIDs, profileID)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return errors.New("affected Minecraft placement scan failed during runner revocation")
	}
	if err := rows.Close(); err != nil {
		return errors.New("affected Minecraft placement scan could not close during runner revocation")
	}
	for _, profileID := range profileIDs {
		current, scanErr := scanMinecraftPlacement(tx.QueryRowContext(ctx, `SELECT placement_json,revision,epoch,phase,active_location,target_id,placement_job_id,placement_job_kind,
			(SELECT minecraft_owner_id FROM household_users WHERE subject=homeos_minecraft_placements.owner_subject)
			FROM homeos_minecraft_placements WHERE owner_subject=? AND profile_id=?`, ownerSubject, profileID), ownerSubject, profileID)
		if scanErr != nil || current.TargetID != runnerID || current.Revision >= math.MaxInt64 || current.Epoch >= math.MaxInt64 {
			return ErrMinecraftPlacementConflict
		}
		fenceID, idErr := newMinecraftPlacementJobID()
		if idErr != nil {
			return errors.New("Minecraft runner revocation fence ID could not be generated")
		}
		next := current
		next.ActiveLocation = minecraftremote.LocationUnknown
		next.PendingLocation = minecraftremote.LocationRemote
		next.RuntimeState = minecraftremote.RuntimeUnknown
		next.Phase = minecraftremote.PhaseUncertain
		next.Epoch++
		next.Revision++
		// Revocation creates only a permit-free uncertainty fence. Mark it with
		// the existing remote-workflow kind so it remains structurally valid;
		// this is not a remote-stop authorization or a queued stop command.
		next.JobID = fenceID
		next.JobKind = minecraftremote.JobOffload
		next.PermitID = ""
		next.PermitExpiresAt = 0
		if err := minecraftremote.ValidatePlacement(next); err != nil {
			return errors.New("Minecraft runner revocation produced an invalid placement fence")
		}
		encoded, err := json.Marshal(next)
		if err != nil {
			return errors.New("Minecraft runner revocation fence could not be encoded")
		}
		updated, err := tx.ExecContext(ctx, `UPDATE homeos_minecraft_placements SET placement_json=?,revision=?,epoch=?,phase=?,active_location=?,target_id=?,placement_job_id=?,placement_job_kind=?,updated_at=?
			WHERE owner_subject=? AND profile_id=? AND revision=? AND epoch=? AND target_id=?`, string(encoded), next.Revision, next.Epoch,
			next.Phase, next.ActiveLocation, runnerID, next.JobID, next.JobKind, timestamp(now), ownerSubject, profileID,
			current.Revision, current.Epoch, runnerID)
		if err != nil {
			return errors.New("Minecraft runner revocation placement fence could not be stored")
		}
		changed, err := updated.RowsAffected()
		if err != nil || changed != 1 {
			return ErrMinecraftPlacementConflict
		}
		requestKey := "runner-revoke-" + fenceID
		digest := digestMinecraftRemoteJobMaterial("runner-revoked-placement-fence:v1\x00" + runnerID + "\x00" + profileID + "\x00" + fenceID)
		job := MinecraftPlacementJob{ID: fenceID, ProfileID: profileID, RequestID: requestID, Action: "runner-revoked-fence", State: "uncertain",
			WorkflowID: fenceID, WorkflowKind: minecraftremote.JobOffload, PlacementJobID: fenceID, PlacementJobKind: minecraftremote.JobOffload,
			PriorWorkloadEpoch: current.Epoch, WorkloadEpoch: next.Epoch, ResultingRevision: next.Revision, ResultPlacement: next,
			CreatedAt: now, UpdatedAt: now, ownerSubject: ownerSubject, deviceID: deviceID, requestKey: requestKey, requestDigest: digest,
			expectedRevision: current.Revision, expectedEpoch: current.Epoch, expectedJobID: current.JobID, expectedJobKind: current.JobKind}
		if err := insertMinecraftPlacementJob(ctx, tx, job, current.Revision, current.Epoch, current.JobID, string(current.JobKind), digest, requestKey); err != nil {
			return err
		}
		if err := insertAuditTx(ctx, tx, AuditEvent{RequestID: requestID, ActorSubject: ownerSubject, DeviceID: deviceID,
			Action: "minecraft.placement.runner-revoked-fence", Target: profileID, Result: "success"}); err != nil {
			return errors.New("Minecraft runner revocation fence audit could not be recorded")
		}
	}
	return nil
}
