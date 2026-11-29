package remote

import (
	"errors"
	"regexp"
	"time"
)

// PlacementLocation identifies which Hearthside installation owns the only
// writable copy of a server profile. Unknown is deliberately non-startable.
type PlacementLocation string

const (
	LocationLocal   PlacementLocation = "local"
	LocationRemote  PlacementLocation = "remote"
	LocationUnknown PlacementLocation = "unknown"
)

// RuntimeState records the last verified process state independently from
// which installation owns the profile data.
type RuntimeState string

const (
	RuntimeRunning RuntimeState = "running"
	RuntimeStopped RuntimeState = "stopped"
	RuntimeUnknown RuntimeState = "unknown"
)

// PlacementPhase is a durable migration phase. Only Idle permits ordinary
// lifecycle operations; start-authorized phases permit only the one matching
// epoch-bound Hearthside permit.
type PlacementPhase string

const (
	PhaseIdle                  PlacementPhase = "idle"
	PhaseStoppingSource        PlacementPhase = "stopping-source"
	PhaseSnapshotting          PlacementPhase = "snapshotting"
	PhaseStagingTarget         PlacementPhase = "staging-target"
	PhaseTargetStaged          PlacementPhase = "target-staged"
	PhaseTargetStartAuthorized PlacementPhase = "target-start-authorized"
	PhaseStartingTarget        PlacementPhase = "starting-target"
	PhaseStoppingTarget        PlacementPhase = "stopping-target"
	PhaseStagingReturn         PlacementPhase = "staging-return"
	PhaseLocalStaged           PlacementPhase = "local-staged"
	PhaseLocalStartAuthorized  PlacementPhase = "local-start-authorized"
	PhaseStartingLocal         PlacementPhase = "starting-local"
	PhaseUncertain             PlacementPhase = "uncertain"
)

// PlacementJobKind identifies the one durable operation currently holding
// the profile lock. It prevents a remote stop acknowledgment from being
// mistaken for a migration-to-local step (or vice versa).
type PlacementJobKind string

const (
	JobOffload     PlacementJobKind = "offload"
	JobReturn      PlacementJobKind = "return"
	JobRemoteStop  PlacementJobKind = "remote-stop"
	JobRemoteStart PlacementJobKind = "remote-start"
)

// Placement is the durable single-writer record for one Hearthside server
// profile. Store it with compare-and-swap revision semantics; this type itself
// performs no persistence, authentication, or remote-proof verification.
type Placement struct {
	OwnerID         string            `json:"ownerId"`
	ProfileID       string            `json:"profileId"`
	ActiveLocation  PlacementLocation `json:"activeLocation"`
	PendingLocation PlacementLocation `json:"pendingLocation,omitempty"`
	TargetID        string            `json:"targetId,omitempty"`
	TargetProfileID string            `json:"targetProfileId,omitempty"`
	RuntimeState    RuntimeState      `json:"runtimeState"`
	Phase           PlacementPhase    `json:"phase"`
	Epoch           uint64            `json:"epoch"`
	Revision        uint64            `json:"revision"`
	BackupID        string            `json:"backupId,omitempty"`
	BackupSHA256    string            `json:"backupSha256,omitempty"`
	BackupBytes     uint64            `json:"backupBytes,omitempty"`
	JobKind         PlacementJobKind  `json:"jobKind,omitempty"`
	PermitID        string            `json:"permitId,omitempty"`
	PermitExpiresAt int64             `json:"permitExpiresAtUnix,omitempty"`
	JobID           string            `json:"jobId,omitempty"`
}

// PlacementAction is a fixed typed state transition. Callers must authorize
// the actor and derive every Evidence field from verified HomeOS or Hearthside
// state before calling AdvancePlacement.
type PlacementAction string

const (
	ActionBeginOffload           PlacementAction = "begin-offload"
	ActionSourceStopped          PlacementAction = "source-stopped"
	ActionBackupVerified         PlacementAction = "backup-verified"
	ActionTargetStaged           PlacementAction = "target-staged"
	ActionAuthorizeTargetStart   PlacementAction = "authorize-target-start"
	ActionTargetStartDispatched  PlacementAction = "target-start-dispatched"
	ActionTargetStarted          PlacementAction = "target-started"
	ActionBeginReturn            PlacementAction = "begin-return"
	ActionBeginRemoteStop        PlacementAction = "begin-remote-stop"
	ActionRemoteStopped          PlacementAction = "remote-stopped"
	ActionBeginRemoteStart       PlacementAction = "begin-remote-start"
	ActionTargetStopped          PlacementAction = "target-stopped"
	ActionLocalStaged            PlacementAction = "local-staged"
	ActionAuthorizeLocalStart    PlacementAction = "authorize-local-start"
	ActionLocalStartDispatched   PlacementAction = "local-start-dispatched"
	ActionLocalStarted           PlacementAction = "local-started"
	ActionAbortBeforeStart       PlacementAction = "abort-before-start"
	ActionMarkUncertain          PlacementAction = "mark-uncertain"
	ActionReconcileTargetStopped PlacementAction = "reconcile-target-stopped"
	ActionReconcileTargetRunning PlacementAction = "reconcile-target-running"
	ActionReconcileLocalStopped  PlacementAction = "reconcile-local-stopped"
	ActionReconcileLocalRunning  PlacementAction = "reconcile-local-running"
)

// PlacementEvidence contains facts that a caller has independently verified.
// Booleans here are transition guards, never proofs by themselves. For
// example, RemoteStopped must come from a valid signed node response for the
// exact target and epoch; LocalStopped must come from the typed Hearthside
// controller.
type PlacementEvidence struct {
	OwnerID         string
	ProfileID       string
	TargetID        string
	TargetProfileID string
	JobID           string
	OwnerConfirmed  bool
	SourceStopped   bool
	LocalStopped    bool
	RemoteStopped   bool
	RemoteRunning   bool
	// CandidateStaged means a signed receipt proves an inactive candidate exists;
	// it does not imply that the candidate has a runnable profile.
	CandidateStaged bool
	// TargetReady means the exact target profile has passed runtime preparation
	// and is ready to start; target-stage receipts cannot provide this evidence.
	TargetReady    bool
	LocalReady     bool
	BackupVerified bool
	BackupID       string
	BackupSHA256   string
	BackupBytes    uint64
	Permit         *VerifiedStartPermit
	StopPermit     *VerifiedRemoteStopPermit
	Now            time.Time
	Epoch          uint64
}

var (
	profileIDPattern       = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{2,31}$`)
	targetIDPattern        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
	backupIDPattern        = regexp.MustCompile(`^[0-9a-f]{32}$`)
	digestPattern          = regexp.MustCompile(`^[0-9a-f]{64}$`)
	permitIDPattern        = regexp.MustCompile(`^[0-9a-f]{32}$`)
	targetProfileIDPattern = regexp.MustCompile(`^target-[0-9a-f]{24}$`)

	ErrInvalidPlacement  = errors.New("Minecraft server placement is invalid")
	ErrInvalidTransition = errors.New("Minecraft server placement transition is not allowed")
	ErrMissingEvidence   = errors.New("Minecraft server placement evidence is incomplete")
)

// NewLocalPlacement creates the initial local record from a separately
// authenticated and observed Hearthside profile. The caller must not use this
// to reset an existing placement record.
func NewLocalPlacement(ownerID, profileID string, running bool) (Placement, error) {
	if !ownerIDPattern.MatchString(ownerID) || !profileIDPattern.MatchString(profileID) {
		return Placement{}, ErrInvalidPlacement
	}
	runtime := RuntimeStopped
	if running {
		runtime = RuntimeRunning
	}
	return Placement{
		OwnerID: ownerID, ProfileID: profileID, ActiveLocation: LocationLocal,
		RuntimeState: runtime, Phase: PhaseIdle, Epoch: 1, Revision: 1,
	}, nil
}

// AdvancePlacement applies one guarded transition and increments Revision.
// The caller must commit the returned value with a compare-and-swap against
// the old revision inside the same transaction that stores its audit/job row.
func AdvancePlacement(current Placement, action PlacementAction, evidence PlacementEvidence) (Placement, error) {
	if err := validatePlacement(current); err != nil {
		return Placement{}, err
	}
	if evidence.OwnerID != current.OwnerID || evidence.ProfileID != current.ProfileID || evidence.Epoch == 0 || evidence.Epoch != current.Epoch {
		return Placement{}, ErrInvalidTransition
	}
	if current.JobID != "" && evidence.JobID != current.JobID {
		return Placement{}, ErrInvalidTransition
	}
	if current.JobID == "" && evidence.JobID != "" && action != ActionBeginOffload && action != ActionBeginReturn &&
		action != ActionBeginRemoteStop && action != ActionBeginRemoteStart {
		return Placement{}, ErrInvalidTransition
	}
	nextEpoch, hasNextEpoch := followingEpoch(current.Epoch)
	next := current
	changed := false

	switch action {
	case ActionBeginOffload:
		if current.Phase != PhaseIdle || current.ActiveLocation != LocationLocal || !evidence.OwnerConfirmed || !validTargetID(evidence.TargetID) || !manifestIDPattern.MatchString(evidence.JobID) {
			return Placement{}, ErrInvalidTransition
		}
		next.TargetID = evidence.TargetID
		next.JobID = evidence.JobID
		next.JobKind = JobOffload
		next.Phase = PhaseStoppingSource
		next.RuntimeState = RuntimeUnknown
		changed = true
	case ActionSourceStopped:
		if current.Phase != PhaseStoppingSource || !evidence.SourceStopped || !evidence.LocalStopped || !evidenceMatchesTarget(current, evidence) {
			return Placement{}, ErrMissingEvidence
		}
		next.RuntimeState = RuntimeStopped
		next.Phase = PhaseSnapshotting
		changed = true
	case ActionBackupVerified:
		if current.Phase != PhaseSnapshotting || !evidence.BackupVerified || !validBackupEvidence(evidence) || !evidenceMatchesTarget(current, evidence) {
			return Placement{}, ErrMissingEvidence
		}
		next.BackupID = evidence.BackupID
		next.BackupSHA256 = evidence.BackupSHA256
		next.BackupBytes = evidence.BackupBytes
		next.Phase = PhaseStagingTarget
		changed = true
	case ActionTargetStaged:
		if current.Phase != PhaseStagingTarget || !evidence.CandidateStaged || !evidence.RemoteStopped || !evidenceMatchesTarget(current, evidence) ||
			evidence.BackupID != current.BackupID || evidence.BackupSHA256 != current.BackupSHA256 || evidence.BackupBytes != current.BackupBytes {
			return Placement{}, ErrMissingEvidence
		}
		if evidence.TargetReady {
			if !targetProfileIDPattern.MatchString(evidence.TargetProfileID) {
				return Placement{}, ErrMissingEvidence
			}
			next.TargetProfileID = evidence.TargetProfileID
		} else if evidence.TargetProfileID != "" {
			return Placement{}, ErrMissingEvidence
		}
		next.Phase = PhaseTargetStaged
		changed = true
	case ActionAuthorizeTargetStart:
		if current.Phase != PhaseTargetStaged || current.ActiveLocation != LocationLocal || current.RuntimeState != RuntimeStopped ||
			!hasNextEpoch || !evidence.OwnerConfirmed || !evidence.LocalStopped || !evidence.TargetReady || !evidence.RemoteStopped ||
			!targetProfileIDPattern.MatchString(current.TargetProfileID) || !evidenceMatchesTarget(current, evidence) ||
			!evidenceMatchesTargetProfile(current, evidence) || !verifiedPermitMatches(current, evidence, LocationRemote, nextEpoch, true) ||
			evidence.BackupID != current.BackupID || evidence.BackupSHA256 != current.BackupSHA256 || evidence.BackupBytes != current.BackupBytes {
			return Placement{}, ErrInvalidTransition
		}
		next.Epoch = nextEpoch
		next.Phase = PhaseTargetStartAuthorized
		next.ActiveLocation = LocationRemote
		next.PendingLocation = LocationRemote
		next.RuntimeState = RuntimeStopped
		next.PermitID = evidence.Permit.PermitID()
		next.PermitExpiresAt = evidence.Permit.permit.ExpiresAtUnix
		next.JobID = evidence.Permit.JobID()
		changed = true
	case ActionTargetStartDispatched:
		if current.Phase != PhaseTargetStartAuthorized || !evidence.LocalStopped || !evidenceMatchesTarget(current, evidence) ||
			!evidenceMatchesTargetProfile(current, evidence) || !verifiedPermitMatches(current, evidence, LocationRemote, current.Epoch, true) {
			return Placement{}, ErrInvalidTransition
		}
		next.Phase = PhaseStartingTarget
		changed = true
	case ActionTargetStarted:
		if current.Phase != PhaseStartingTarget || (current.JobKind != JobOffload && current.JobKind != JobRemoteStart) {
			return Placement{}, ErrInvalidTransition
		}
		if !evidence.TargetReady || !evidence.RemoteRunning || !evidence.LocalStopped || !evidenceMatchesTarget(current, evidence) ||
			!evidenceMatchesTargetProfile(current, evidence) || !verifiedPermitMatches(current, evidence, LocationRemote, current.Epoch, false) {
			return Placement{}, ErrMissingEvidence
		}
		next.ActiveLocation = LocationRemote
		next.PendingLocation = ""
		next.RuntimeState = RuntimeRunning
		next.Phase = PhaseIdle
		clearActiveJob(&next)
		changed = true
	case ActionBeginReturn:
		if current.Phase != PhaseIdle || current.ActiveLocation != LocationRemote || !hasNextEpoch || !evidence.LocalStopped ||
			!evidenceMatchesTarget(current, evidence) || !evidence.OwnerConfirmed || !manifestIDPattern.MatchString(evidence.JobID) ||
			evidence.StopPermit == nil || !evidence.StopPermit.Matches(current.OwnerID, current.TargetID, current.ProfileID, evidence.JobID, nextEpoch) ||
			!evidence.StopPermit.ValidAt(evidence.Now) {
			return Placement{}, ErrInvalidTransition
		}
		// Fence all previously issued permits before requesting a remote stop.
		// The stop acknowledgement and later return stages must use this epoch.
		next.Epoch = nextEpoch
		next.Phase = PhaseStoppingTarget
		next.JobID = evidence.JobID
		next.JobKind = JobReturn
		next.PermitID = evidence.StopPermit.PermitID()
		next.PermitExpiresAt = evidence.StopPermit.Permit().ExpiresAtUnix
		next.RuntimeState = RuntimeUnknown
		// The offload backup belongs to the prior source snapshot. A return
		// must create and verify a fresh remote backup before staging locally.
		next.BackupID = ""
		next.BackupSHA256 = ""
		next.BackupBytes = 0
		changed = true
	case ActionBeginRemoteStop:
		if current.Phase != PhaseIdle || current.ActiveLocation != LocationRemote || current.RuntimeState != RuntimeRunning ||
			!hasNextEpoch || !evidence.OwnerConfirmed || !evidence.LocalStopped || !evidenceMatchesTarget(current, evidence) ||
			!manifestIDPattern.MatchString(evidence.JobID) || evidence.StopPermit == nil ||
			!evidence.StopPermit.Matches(current.OwnerID, current.TargetID, current.ProfileID, evidence.JobID, nextEpoch) ||
			!evidence.StopPermit.ValidAt(evidence.Now) {
			return Placement{}, ErrInvalidTransition
		}
		next.Epoch = nextEpoch
		next.Phase = PhaseStoppingTarget
		next.JobID = evidence.JobID
		next.JobKind = JobRemoteStop
		next.PermitID = evidence.StopPermit.PermitID()
		next.PermitExpiresAt = evidence.StopPermit.Permit().ExpiresAtUnix
		next.RuntimeState = RuntimeUnknown
		changed = true
	case ActionRemoteStopped:
		if current.Phase != PhaseStoppingTarget || current.JobKind != JobRemoteStop {
			return Placement{}, ErrInvalidTransition
		}
		if !evidence.RemoteStopped || !evidence.LocalStopped || !evidenceMatchesTarget(current, evidence) {
			return Placement{}, ErrMissingEvidence
		}
		next.RuntimeState = RuntimeStopped
		next.Phase = PhaseIdle
		clearActiveJob(&next)
		changed = true
	case ActionBeginRemoteStart:
		if current.Phase != PhaseIdle || current.ActiveLocation != LocationRemote || current.RuntimeState != RuntimeStopped ||
			!hasNextEpoch || !evidence.OwnerConfirmed || !evidence.LocalStopped || !evidenceMatchesTarget(current, evidence) ||
			!targetProfileIDPattern.MatchString(current.TargetProfileID) || !evidenceMatchesTargetProfile(current, evidence) ||
			!verifiedNewPermitMatches(current, evidence, LocationRemote, nextEpoch) {
			return Placement{}, ErrInvalidTransition
		}
		next.Epoch = nextEpoch
		next.Phase = PhaseTargetStartAuthorized
		next.PendingLocation = LocationRemote
		next.RuntimeState = RuntimeStopped
		next.PermitID = evidence.Permit.PermitID()
		next.PermitExpiresAt = evidence.Permit.permit.ExpiresAtUnix
		next.JobID = evidence.JobID
		next.JobKind = JobRemoteStart
		changed = true
	case ActionTargetStopped:
		if current.Phase != PhaseStoppingTarget || current.JobKind != JobReturn {
			return Placement{}, ErrInvalidTransition
		}
		if !evidence.RemoteStopped || !evidence.LocalStopped || !evidenceMatchesTarget(current, evidence) ||
			!validPermitID(current.PermitID) || current.PermitExpiresAt <= 0 {
			return Placement{}, ErrMissingEvidence
		}
		next.RuntimeState = RuntimeStopped
		next.Phase = PhaseStagingReturn
		next.PermitID = ""
		next.PermitExpiresAt = 0
		changed = true
	case ActionLocalStaged:
		if current.Phase != PhaseStagingReturn || current.JobKind != JobReturn || !evidence.BackupVerified || !evidence.LocalReady || !validBackupEvidence(evidence) ||
			!evidenceMatchesTarget(current, evidence) {
			return Placement{}, ErrMissingEvidence
		}
		next.BackupID = evidence.BackupID
		next.BackupSHA256 = evidence.BackupSHA256
		next.BackupBytes = evidence.BackupBytes
		next.Phase = PhaseLocalStaged
		changed = true
	case ActionAuthorizeLocalStart:
		if current.Phase != PhaseLocalStaged || current.ActiveLocation != LocationRemote || current.RuntimeState != RuntimeStopped ||
			!hasNextEpoch || !evidence.OwnerConfirmed || !evidence.RemoteStopped || !evidenceMatchesTarget(current, evidence) ||
			!verifiedPermitMatches(current, evidence, LocationLocal, nextEpoch, true) ||
			evidence.BackupID != current.BackupID || evidence.BackupSHA256 != current.BackupSHA256 || evidence.BackupBytes != current.BackupBytes {
			return Placement{}, ErrInvalidTransition
		}
		next.Epoch = nextEpoch
		next.Phase = PhaseLocalStartAuthorized
		next.ActiveLocation = LocationLocal
		next.PendingLocation = LocationLocal
		next.RuntimeState = RuntimeStopped
		next.PermitID = evidence.Permit.PermitID()
		next.PermitExpiresAt = evidence.Permit.permit.ExpiresAtUnix
		next.JobID = evidence.Permit.JobID()
		changed = true
	case ActionLocalStartDispatched:
		if current.Phase != PhaseLocalStartAuthorized || !evidence.RemoteStopped || !evidenceMatchesTarget(current, evidence) ||
			!verifiedPermitMatches(current, evidence, LocationLocal, current.Epoch, true) {
			return Placement{}, ErrInvalidTransition
		}
		next.Phase = PhaseStartingLocal
		changed = true
	case ActionLocalStarted:
		if current.Phase != PhaseStartingLocal {
			return Placement{}, ErrInvalidTransition
		}
		if !evidence.LocalReady || !evidence.RemoteStopped || !evidenceMatchesTarget(current, evidence) ||
			!verifiedPermitMatches(current, evidence, LocationLocal, current.Epoch, false) {
			return Placement{}, ErrMissingEvidence
		}
		next.ActiveLocation = LocationLocal
		next.PendingLocation = ""
		next.RuntimeState = RuntimeRunning
		next.Phase = PhaseIdle
		next.TargetProfileID = ""
		clearActiveJob(&next)
		changed = true
	case ActionAbortBeforeStart:
		if current.JobKind != JobOffload || current.Phase != PhaseStoppingSource && current.Phase != PhaseSnapshotting && current.Phase != PhaseStagingTarget && current.Phase != PhaseTargetStaged {
			return Placement{}, ErrInvalidTransition
		}
		if !evidence.LocalStopped || !evidence.RemoteStopped || !evidenceMatchesTarget(current, evidence) {
			return Placement{}, ErrMissingEvidence
		}
		next.ActiveLocation = LocationLocal
		next.PendingLocation = ""
		next.RuntimeState = RuntimeStopped
		next.Phase = PhaseIdle
		next.TargetProfileID = ""
		clearActiveJob(&next)
		changed = true
	case ActionMarkUncertain:
		if !canMarkUncertain(current.Phase) || !evidenceMatchesTarget(current, evidence) {
			return Placement{}, ErrInvalidTransition
		}
		if current.Phase == PhaseTargetStartAuthorized || current.Phase == PhaseStartingTarget ||
			current.Phase == PhaseLocalStartAuthorized || current.Phase == PhaseStartingLocal {
			next.ActiveLocation = LocationUnknown
		}
		next.RuntimeState = RuntimeUnknown
		next.Phase = PhaseUncertain
		changed = true
	case ActionReconcileTargetStopped:
		if current.Phase != PhaseUncertain || current.ActiveLocation == LocationLocal || current.PendingLocation == LocationLocal ||
			!evidence.RemoteStopped || !evidence.LocalStopped || !evidenceMatchesTarget(current, evidence) || !evidenceMatchesTargetProfile(current, evidence) {
			return Placement{}, ErrMissingEvidence
		}
		next.ActiveLocation = LocationRemote
		next.PendingLocation = ""
		next.RuntimeState = RuntimeStopped
		next.Phase = PhaseIdle
		clearActiveJob(&next)
		changed = true
	case ActionReconcileTargetRunning:
		if current.Phase != PhaseUncertain || current.ActiveLocation == LocationLocal || current.PendingLocation == LocationLocal ||
			!evidence.TargetReady || !evidence.RemoteRunning || !evidence.LocalStopped || !evidenceMatchesTarget(current, evidence) ||
			!targetProfileIDPattern.MatchString(current.TargetProfileID) || !evidenceMatchesTargetProfile(current, evidence) {
			return Placement{}, ErrMissingEvidence
		}
		next.ActiveLocation = LocationRemote
		next.PendingLocation = ""
		next.RuntimeState = RuntimeRunning
		next.Phase = PhaseIdle
		clearActiveJob(&next)
		changed = true
	case ActionReconcileLocalStopped:
		if current.Phase != PhaseUncertain || current.ActiveLocation == LocationRemote || current.PendingLocation == LocationRemote || !evidence.LocalStopped || !evidence.RemoteStopped || !evidenceMatchesTarget(current, evidence) {
			return Placement{}, ErrMissingEvidence
		}
		next.ActiveLocation = LocationLocal
		next.PendingLocation = ""
		next.RuntimeState = RuntimeStopped
		next.Phase = PhaseIdle
		next.TargetProfileID = ""
		clearActiveJob(&next)
		changed = true
	case ActionReconcileLocalRunning:
		if current.Phase != PhaseUncertain || current.ActiveLocation == LocationRemote || current.PendingLocation == LocationRemote || !evidence.LocalReady || !evidence.RemoteStopped || !evidenceMatchesTarget(current, evidence) {
			return Placement{}, ErrMissingEvidence
		}
		next.ActiveLocation = LocationLocal
		next.PendingLocation = ""
		next.RuntimeState = RuntimeRunning
		next.Phase = PhaseIdle
		next.TargetProfileID = ""
		clearActiveJob(&next)
		changed = true
	default:
		return Placement{}, ErrInvalidTransition
	}

	if !changed {
		return Placement{}, ErrInvalidTransition
	}
	next.Revision++
	if err := validatePlacement(next); err != nil {
		return Placement{}, err
	}
	return next, nil
}

func validatePlacement(placement Placement) error {
	if !ownerIDPattern.MatchString(placement.OwnerID) || !profileIDPattern.MatchString(placement.ProfileID) || placement.Epoch == 0 || placement.Revision == 0 {
		return ErrInvalidPlacement
	}
	if !validLocation(placement.ActiveLocation) || !validRuntime(placement.RuntimeState) || !validPhase(placement.Phase) {
		return ErrInvalidPlacement
	}
	switch placement.ActiveLocation {
	case LocationLocal:
		if placement.TargetID != "" && !validTargetID(placement.TargetID) {
			return ErrInvalidPlacement
		}
	case LocationRemote:
		if !validTargetID(placement.TargetID) {
			return ErrInvalidPlacement
		}
	case LocationUnknown:
		if placement.RuntimeState != RuntimeUnknown || placement.Phase != PhaseUncertain {
			return ErrInvalidPlacement
		}
	default:
		return ErrInvalidPlacement
	}
	if placement.PendingLocation != "" && placement.PendingLocation != LocationLocal && placement.PendingLocation != LocationRemote {
		return ErrInvalidPlacement
	}
	if placement.PendingLocation != "" && !validTargetID(placement.TargetID) {
		return ErrInvalidPlacement
	}
	if placement.TargetProfileID != "" && (!targetProfileIDPattern.MatchString(placement.TargetProfileID) ||
		(placement.ActiveLocation == LocationLocal && placement.Phase == PhaseIdle)) {
		return ErrInvalidPlacement
	}
	if !validPlacementCombination(placement) {
		return ErrInvalidPlacement
	}
	if phaseRequiresBackup(placement.Phase) && !validStoredBackup(placement) {
		return ErrInvalidPlacement
	}
	hasPermitID := placement.PermitID != ""
	hasPermitExpiry := placement.PermitExpiresAt != 0
	hasJobID := placement.JobID != ""
	if hasPermitID != hasPermitExpiry {
		return ErrInvalidPlacement
	}
	if hasJobID && !manifestIDPattern.MatchString(placement.JobID) {
		return ErrInvalidPlacement
	}
	if hasJobID && !validJobKind(placement.JobKind) || !hasJobID && placement.JobKind != "" {
		return ErrInvalidPlacement
	}
	if hasPermitID && (!validPermitID(placement.PermitID) || placement.PermitExpiresAt <= 0 || !hasJobID) {
		return ErrInvalidPlacement
	}
	if placement.Phase == PhaseIdle && hasJobID || placement.Phase != PhaseIdle && !hasJobID {
		return ErrInvalidPlacement
	}
	if isStartPhase(placement.Phase) && (!hasPermitID || !hasJobID) {
		return ErrInvalidPlacement
	}
	permitAllowed := isStartPhase(placement.Phase) ||
		(placement.Phase == PhaseUncertain &&
			((placement.ActiveLocation == LocationUnknown && placement.JobKind != JobRemoteStop) ||
				(placement.ActiveLocation == LocationRemote && placement.PendingLocation == "" &&
					(placement.JobKind == JobRemoteStop || placement.JobKind == JobReturn)))) ||
		(placement.Phase == PhaseStoppingTarget && (placement.JobKind == JobRemoteStop || placement.JobKind == JobReturn))
	if hasPermitID && !permitAllowed {
		return ErrInvalidPlacement
	}
	if placement.BackupID != "" && !backupIDPattern.MatchString(placement.BackupID) {
		return ErrInvalidPlacement
	}
	if placement.BackupSHA256 != "" && !digestPattern.MatchString(placement.BackupSHA256) {
		return ErrInvalidPlacement
	}
	if (placement.BackupID == "") != (placement.BackupSHA256 == "") || (placement.BackupSHA256 == "") != (placement.BackupBytes == 0) {
		return ErrInvalidPlacement
	}
	return nil
}

// ValidatePlacement checks a durable placement record before it is used as
// transition evidence or serialized to an owner-facing response. It does not
// authenticate the owner or verify any external process/node observation.
func ValidatePlacement(placement Placement) error {
	return validatePlacement(placement)
}

func validBackupEvidence(evidence PlacementEvidence) bool {
	return backupIDPattern.MatchString(evidence.BackupID) && digestPattern.MatchString(evidence.BackupSHA256) && evidence.BackupBytes > 0
}

func validStoredBackup(placement Placement) bool {
	return backupIDPattern.MatchString(placement.BackupID) && digestPattern.MatchString(placement.BackupSHA256) && placement.BackupBytes > 0
}

func phaseRequiresBackup(phase PlacementPhase) bool {
	switch phase {
	case PhaseStagingTarget, PhaseTargetStaged, PhaseTargetStartAuthorized, PhaseStartingTarget,
		PhaseLocalStaged, PhaseLocalStartAuthorized, PhaseStartingLocal:
		return true
	default:
		return false
	}
}

func validPermitID(value string) bool {
	return permitIDPattern.MatchString(value)
}

func validTargetID(value string) bool {
	return targetIDPattern.MatchString(value) && value != "local"
}

func evidenceMatchesTarget(current Placement, evidence PlacementEvidence) bool {
	if current.TargetID == "" {
		return evidence.TargetID == ""
	}
	return evidence.TargetID == current.TargetID
}

func evidenceMatchesTargetProfile(current Placement, evidence PlacementEvidence) bool {
	if current.TargetProfileID == "" {
		return evidence.TargetProfileID == ""
	}
	return evidence.TargetProfileID == current.TargetProfileID
}

func verifiedPermitMatches(current Placement, evidence PlacementEvidence, location PlacementLocation, epoch uint64, requireCurrentValidity bool) bool {
	if evidence.Permit == nil || (current.PermitID != "" && evidence.Permit.PermitID() != current.PermitID) {
		return false
	}
	if !evidence.Permit.Matches(current.OwnerID, current.ProfileID, current.TargetID, location, current.JobID, epoch,
		permitTargetProfileID(current, location)) || evidence.JobID != current.JobID {
		return false
	}
	if location != LocationLocal && location != LocationRemote {
		return false
	}
	if requireCurrentValidity && !evidence.Permit.ValidAt(evidence.Now) {
		return false
	}
	if current.PermitExpiresAt != 0 && current.PermitExpiresAt != evidence.Permit.permit.ExpiresAtUnix {
		return false
	}
	return true
}

func verifiedNewPermitMatches(current Placement, evidence PlacementEvidence, location PlacementLocation, epoch uint64) bool {
	return evidence.Permit != nil && current.PermitID == "" && manifestIDPattern.MatchString(evidence.JobID) &&
		evidence.Permit.Matches(current.OwnerID, current.ProfileID, current.TargetID, location, evidence.JobID, epoch,
			permitTargetProfileID(current, location)) &&
		evidence.Permit.ValidAt(evidence.Now)
}

func permitTargetProfileID(current Placement, location PlacementLocation) string {
	if location == LocationRemote {
		return current.TargetProfileID
	}
	return ""
}

func followingEpoch(epoch uint64) (uint64, bool) {
	if epoch == ^uint64(0) {
		return 0, false
	}
	return epoch + 1, true
}

func clearActiveJob(placement *Placement) {
	placement.PermitID = ""
	placement.PermitExpiresAt = 0
	placement.JobID = ""
	placement.JobKind = ""
}

func validJobKind(kind PlacementJobKind) bool {
	switch kind {
	case JobOffload, JobReturn, JobRemoteStop, JobRemoteStart:
		return true
	default:
		return false
	}
}

func canMarkUncertain(phase PlacementPhase) bool {
	switch phase {
	case PhaseStoppingSource, PhaseSnapshotting, PhaseStagingTarget, PhaseTargetStaged,
		PhaseTargetStartAuthorized, PhaseStartingTarget, PhaseStoppingTarget,
		PhaseStagingReturn, PhaseLocalStaged, PhaseLocalStartAuthorized, PhaseStartingLocal:
		return true
	default:
		return false
	}
}

func isStartPhase(phase PlacementPhase) bool {
	return phase == PhaseTargetStartAuthorized || phase == PhaseStartingTarget ||
		phase == PhaseLocalStartAuthorized || phase == PhaseStartingLocal
}

func validPlacementCombination(placement Placement) bool {
	switch placement.Phase {
	case PhaseIdle:
		return placement.ActiveLocation != LocationUnknown && placement.PendingLocation == "" && placement.RuntimeState != RuntimeUnknown && placement.JobKind == ""
	case PhaseStoppingSource:
		return placement.ActiveLocation == LocationLocal && placement.PendingLocation == "" && placement.RuntimeState == RuntimeUnknown && placement.JobKind == JobOffload
	case PhaseSnapshotting, PhaseStagingTarget, PhaseTargetStaged:
		return placement.ActiveLocation == LocationLocal && placement.PendingLocation == "" && placement.RuntimeState == RuntimeStopped && placement.JobKind == JobOffload
	case PhaseTargetStartAuthorized, PhaseStartingTarget:
		return placement.ActiveLocation == LocationRemote && placement.PendingLocation == LocationRemote && placement.RuntimeState == RuntimeStopped &&
			(placement.JobKind == JobOffload || placement.JobKind == JobRemoteStart)
	case PhaseStoppingTarget:
		return placement.ActiveLocation == LocationRemote && placement.PendingLocation == "" && placement.RuntimeState == RuntimeUnknown &&
			((placement.JobKind == JobReturn && validPermitID(placement.PermitID) && placement.PermitExpiresAt > 0) ||
				(placement.JobKind == JobRemoteStop && validPermitID(placement.PermitID) && placement.PermitExpiresAt > 0))
	case PhaseStagingReturn, PhaseLocalStaged:
		return placement.ActiveLocation == LocationRemote && placement.PendingLocation == "" && placement.RuntimeState == RuntimeStopped && placement.JobKind == JobReturn
	case PhaseLocalStartAuthorized, PhaseStartingLocal:
		return placement.ActiveLocation == LocationLocal && placement.PendingLocation == LocationLocal && placement.RuntimeState == RuntimeStopped && placement.JobKind == JobReturn
	case PhaseUncertain:
		if placement.RuntimeState != RuntimeUnknown || !validJobKind(placement.JobKind) {
			return false
		}
		if placement.JobKind == JobRemoteStop {
			return placement.ActiveLocation == LocationRemote && placement.PendingLocation == "" &&
				validPermitID(placement.PermitID) && placement.PermitExpiresAt > 0
		}
		if placement.JobKind == JobReturn {
			return placement.ActiveLocation == LocationRemote && placement.PendingLocation == "" &&
				validPermitID(placement.PermitID) && placement.PermitExpiresAt > 0
		}
		if placement.ActiveLocation == LocationUnknown {
			return placement.PendingLocation == LocationLocal || placement.PendingLocation == LocationRemote
		}
		return placement.PendingLocation == ""
	default:
		return false
	}
}

func validLocation(location PlacementLocation) bool {
	return location == LocationLocal || location == LocationRemote || location == LocationUnknown
}

func validRuntime(state RuntimeState) bool {
	return state == RuntimeRunning || state == RuntimeStopped || state == RuntimeUnknown
}

func validPhase(phase PlacementPhase) bool {
	switch phase {
	case PhaseIdle, PhaseStoppingSource, PhaseSnapshotting, PhaseStagingTarget, PhaseTargetStaged,
		PhaseTargetStartAuthorized, PhaseStartingTarget, PhaseStoppingTarget, PhaseStagingReturn,
		PhaseLocalStaged, PhaseLocalStartAuthorized, PhaseStartingLocal, PhaseUncertain:
		return true
	default:
		return false
	}
}
