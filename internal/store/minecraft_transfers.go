package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	minecraftremote "homeos/internal/minecraft/remote"
)

type MinecraftTransferDirection string

const (
	MinecraftTransferToRunner   MinecraftTransferDirection = "to-runner"
	MinecraftTransferFromRunner MinecraftTransferDirection = "from-runner"
)

type MinecraftTransferState string

const (
	MinecraftTransferActive           MinecraftTransferState = "active"
	MinecraftTransferReceiptsComplete MinecraftTransferState = "receipts-complete"
	MinecraftTransferAborted          MinecraftTransferState = "aborted"
	MinecraftTransferDownloaded       MinecraftTransferState = "downloaded"
)

type MinecraftTransferExportIntentState string

const (
	MinecraftTransferExportIntentRequested          MinecraftTransferExportIntentState = "requested"
	MinecraftTransferExportIntentCiphertextPrepared MinecraftTransferExportIntentState = "ciphertext-prepared"
	MinecraftTransferExportIntentPublished          MinecraftTransferExportIntentState = "published"
)

var (
	ErrMinecraftTransferUnavailable      = errors.New("Minecraft transfer is unavailable")
	ErrMinecraftTransferConflict         = errors.New("Minecraft transfer conflicts with current state")
	ErrMinecraftTransferNotFound         = errors.New("Minecraft transfer was not found")
	ErrMinecraftTransferCapacityExceeded = errors.New("Minecraft transfer capacity is unavailable")
	minecraftTransferIDPattern           = regexp.MustCompile(`^[0-9a-f]{32}$`)
	minecraftTransferDigestPattern       = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

const MaxMinecraftTransferReservationBytes uint64 = 2 * uint64(minecraftremote.MaxEncryptedTransferBytes)

// MinecraftTransfer contains only transfer metadata and receipt counts. The
// encrypted archive bytes and Hearthside staging paths are never stored here.
// receipts-complete means every expected chunk receipt is durable; the store
// does not assemble bytes or verify the whole ciphertext digest. A later
// staging operation must independently assemble and verify the artifact.
// CleanupRequired means the abort tombstone exists but external private
// staging bytes still require cleanup by the process that owns those files.
type MinecraftTransfer struct {
	ID                    string                     `json:"transferId"`
	OwnerSubject          string                     `json:"-"`
	RunnerID              string                     `json:"runnerId"`
	ProfileID             string                     `json:"profileId"`
	PlacementJobID        string                     `json:"placementJobId"`
	PlacementJobKind      string                     `json:"placementJobKind"`
	ExportJobID           string                     `json:"exportJobId,omitempty"`
	WorkloadEpoch         uint64                     `json:"workloadEpoch"`
	Direction             MinecraftTransferDirection `json:"direction"`
	ManifestID            string                     `json:"manifestId"`
	ManifestSHA256        string                     `json:"manifestSha256"`
	BackupID              string                     `json:"backupId"`
	BackupSHA256          string                     `json:"backupSha256"`
	BackupBytes           uint64                     `json:"backupBytes"`
	CiphertextSHA256      string                     `json:"ciphertextSha256"`
	CiphertextBytes       uint64                     `json:"ciphertextBytes"`
	ExpectedChunkCount    uint64                     `json:"expectedChunkCount"`
	ReceivedChunkCount    uint64                     `json:"receivedChunkCount"`
	ReceivedBytes         uint64                     `json:"receivedBytes"`
	State                 MinecraftTransferState     `json:"state"`
	CleanupRequired       bool                       `json:"cleanupRequired"`
	CreatedAt             time.Time                  `json:"createdAt"`
	UpdatedAt             time.Time                  `json:"updatedAt"`
	FinishedAt            *time.Time                 `json:"finishedAt,omitempty"`
	cleanupCompletedAt    *time.Time
	downloadRequestID     string
	downloadRequestDigest string
	requestKey            string
	requestDigest         string
}

// MinecraftTransferCreateRequest binds an immutable transfer identity to a
// current owner-confirmed placement workflow. ManifestSHA256 is the digest of
// the canonical signed manifest verified by the API before this call.
type MinecraftTransferCreateRequest struct {
	OwnerSubject     string
	DeviceID         string
	RunnerID         string
	ProfileID        string
	PlacementJobID   string
	PlacementJobKind string
	ExpectedRevision uint64
	WorkloadEpoch    uint64
	Direction        MinecraftTransferDirection
	TransferID       string
	ManifestID       string
	ManifestSHA256   string
	BackupID         string
	BackupSHA256     string
	BackupBytes      uint64
	CiphertextSHA256 string
	CiphertextBytes  uint64
	ExportJobID      string
	RequestID        string
	RequestKey       string
	RequestDigest    string
	Audit            AuditEvent
}

// MinecraftTransferExportIntent is the durable, source-side export journal.
// It contains only a signed public manifest and digests of encrypted archive
// bytes; plaintext archive content and filesystem paths are never persisted.
type MinecraftTransferExportIntent struct {
	TransferID        string                             `json:"-"`
	OwnerSubject      string                             `json:"-"`
	DeviceID          string                             `json:"-"`
	RunnerID          string                             `json:"-"`
	ProfileID         string                             `json:"-"`
	PlacementJobID    string                             `json:"-"`
	ExpectedRevision  uint64                             `json:"-"`
	WorkloadEpoch     uint64                             `json:"-"`
	ManifestID        string                             `json:"-"`
	ManifestSHA256    string                             `json:"-"`
	ManifestJSON      json.RawMessage                    `json:"-"`
	ManifestSignature string                             `json:"-"`
	BackupID          string                             `json:"-"`
	BackupSHA256      string                             `json:"-"`
	BackupBytes       uint64                             `json:"-"`
	HearthsideBuild   string                             `json:"-"`
	SoftwareFamily    string                             `json:"-"`
	GameVersion       string                             `json:"-"`
	SoftwareVersion   string                             `json:"-"`
	CiphertextSHA256  string                             `json:"-"`
	CiphertextBytes   uint64                             `json:"-"`
	ReservedBytes     uint64                             `json:"-"`
	RequestID         string                             `json:"-"`
	RequestKey        string                             `json:"-"`
	RequestDigest     string                             `json:"-"`
	State             MinecraftTransferExportIntentState `json:"-"`
	CreatedAt         time.Time                          `json:"-"`
	UpdatedAt         time.Time                          `json:"-"`
}

// MinecraftTransferExportIntentRequest binds a new or replayed intent to one
// exact owner-confirmed local placement snapshot and signed runner manifest.
type MinecraftTransferExportIntentRequest struct {
	OwnerSubject      string
	DeviceID          string
	RunnerID          string
	ProfileID         string
	PlacementJobID    string
	ExpectedRevision  uint64
	WorkloadEpoch     uint64
	TransferID        string
	ManifestID        string
	ManifestSHA256    string
	ManifestJSON      []byte
	ManifestSignature string
	BackupID          string
	BackupSHA256      string
	BackupBytes       uint64
	RequestID         string
	RequestKey        string
	RequestDigest     string
	Audit             AuditEvent
}

// MinecraftTransferExportIntentPreparedRequest advances the exact durable
// request from requested to a verified pending ciphertext digest and size.
type MinecraftTransferExportIntentPreparedRequest struct {
	OwnerSubject     string
	DeviceID         string
	ProfileID        string
	TransferID       string
	RequestDigest    string
	CiphertextSHA256 string
	CiphertextBytes  uint64
}

// MinecraftTransferChunkRequest carries an authenticated signed runner request
// and one already bounded binary chunk frame. Frame bytes are decoded and
// checked in this transaction, but only its digest and byte count are stored.
type MinecraftTransferChunkRequest struct {
	Proof MinecraftRunnerNodeProof
	ID    string
	Frame []byte
}

// MinecraftTransferArtifactWriter persists ciphertext before SQLite records its
// signed chunk receipt. Implementations must return only after file and
// containing-directory syncs have completed.
type MinecraftTransferArtifactWriter interface {
	PutChunk(minecraftremote.TransferArtifactMetadata, []byte) (bool, error)
}

// MinecraftTransferArtifactReader reads one bounded ciphertext chunk from the
// private artifact store. It must validate the complete artifact against the
// supplied journal metadata before returning any bytes.
type MinecraftTransferArtifactReader interface {
	ReadArtifactChunk(minecraftremote.TransferArtifactMetadata, uint32) ([]byte, error)
}

// MinecraftTransferReadChunkRequest binds one authenticated runner read to an
// exact transfer and chunk index.
type MinecraftTransferReadChunkRequest struct {
	Proof MinecraftRunnerNodeProof
	ID    string
	Index uint32
}

// MinecraftTransferArtifactRemover deletes only the private ciphertext
// artifact named by transfer ID. Remove must be idempotent when that transfer
// directory is already absent and must return only after parent-directory
// metadata has been synced.
type MinecraftTransferArtifactRemover interface {
	Remove(string) error
}

// MinecraftTransferDownloadCompleteRequest is the paired runner's signed
// assertion that it durably received and verified the exact ciphertext.
type MinecraftTransferDownloadCompleteRequest struct {
	Proof            MinecraftRunnerNodeProof
	ID               string
	CiphertextBytes  uint64
	CiphertextSHA256 string
}

// MinecraftTransferManifestReadRequest binds one signed runner request to an
// exact published local-to-runner transfer.
type MinecraftTransferManifestReadRequest struct {
	Proof MinecraftRunnerNodeProof
	ID    string
}

type MinecraftTransferAbortRequest struct {
	OwnerSubject  string
	DeviceID      string
	ProfileID     string
	TransferID    string
	RequestID     string
	RequestKey    string
	RequestDigest string
	Audit         AuditEvent
}

// CreateOrReplayMinecraftTransferExportIntent durably reserves transfer
// capacity before ciphertext streaming. A retry with the same owner, profile,
// and idempotency key returns the original immutable intent only when every
// request binding and byte digest is identical.
func (s *Store) CreateOrReplayMinecraftTransferExportIntent(ctx context.Context, request MinecraftTransferExportIntentRequest, now time.Time) (MinecraftTransferExportIntent, bool, error) {
	if now.IsZero() || !validMinecraftTransferExportIntentRequest(request) {
		return MinecraftTransferExportIntent{}, false, ErrMinecraftTransferUnavailable
	}
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return MinecraftTransferExportIntent{}, false, errors.New("Minecraft transfer export intent transaction could not start")
	}
	defer tx.Rollback()
	if err := requireMinecraftPlacementActor(ctx, tx, request.OwnerSubject, request.DeviceID, now); err != nil {
		return MinecraftTransferExportIntent{}, false, ErrMinecraftTransferUnavailable
	}
	prior, scanErr := scanMinecraftTransferExportIntent(tx.QueryRowContext(ctx, minecraftTransferExportIntentSelect+
		` WHERE owner_subject=? AND profile_id=? AND request_key=?`, request.OwnerSubject, request.ProfileID, request.RequestKey))
	if scanErr == nil {
		if !minecraftTransferExportIntentMatchesRequest(prior, request) {
			return MinecraftTransferExportIntent{}, false, ErrMinecraftTransferConflict
		}
		if err := tx.Commit(); err != nil {
			return MinecraftTransferExportIntent{}, false, errors.New("Minecraft transfer export intent replay could not commit")
		}
		return prior, true, nil
	}
	if !errors.Is(scanErr, sql.ErrNoRows) {
		return MinecraftTransferExportIntent{}, false, errors.New("stored Minecraft transfer export intent is invalid")
	}
	manifest, err := decodeCanonicalMinecraftTransferManifest(request.ManifestJSON)
	if err != nil || !minecraftTransferExportManifestMatchesRequest(manifest, request) {
		return MinecraftTransferExportIntent{}, false, ErrMinecraftTransferUnavailable
	}
	if err := requireMinecraftPlacementTarget(ctx, tx, request.OwnerSubject, request.RunnerID); err != nil {
		return MinecraftTransferExportIntent{}, false, ErrMinecraftTransferUnavailable
	}
	placement, err := scanMinecraftPlacementForOwnerTx(ctx, tx, request.OwnerSubject, request.ProfileID)
	if err != nil || !minecraftTransferExportPlacementMatchesRequest(placement, request) || !minecraftTransferExportManifestMatchesPlacement(manifest, placement) {
		return MinecraftTransferExportIntent{}, false, ErrMinecraftTransferConflict
	}
	runner, err := scanMinecraftRunner(tx.QueryRowContext(ctx, `SELECT runner_id,owner_subject,public_key,signing_key_id,
		recipient_key_id,age_recipient,age_binding_signature,state,paired_at,updated_at
		FROM homeos_minecraft_runners WHERE owner_subject=? AND runner_id=?`, request.OwnerSubject, request.RunnerID))
	if err != nil || runner.State != "active" || !minecraftTransferExportManifestMatchesRunner(manifest, runner) {
		return MinecraftTransferExportIntent{}, false, ErrMinecraftTransferConflict
	}
	reservedCapacity, err := minecraftTransferReservedCapacity(ctx, tx, "")
	if err != nil {
		return MinecraftTransferExportIntent{}, false, err
	}
	if reservedCapacity > MaxMinecraftTransferReservationBytes || MaxMinecraftTransferReservationBytes > MaxMinecraftTransferReservationBytes-reservedCapacity {
		return MinecraftTransferExportIntent{}, false, ErrMinecraftTransferCapacityExceeded
	}
	intent := minecraftTransferExportIntentFromRequest(request, manifest, now)
	_, err = tx.ExecContext(ctx, `INSERT INTO minecraft_transfer_export_intents(
		transfer_id,owner_subject,device_id,runner_id,profile_id,placement_job_id,expected_revision,workload_epoch,manifest_id,manifest_sha256,
		manifest_json,manifest_signature,backup_id,backup_sha256,backup_bytes,hearthside_build,software_family,game_version,software_version,
		ciphertext_sha256,ciphertext_bytes,reserved_bytes,request_id,request_key,request_digest,state,created_at,updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		intent.TransferID, intent.OwnerSubject, intent.DeviceID, intent.RunnerID, intent.ProfileID, intent.PlacementJobID,
		intent.ExpectedRevision, intent.WorkloadEpoch, intent.ManifestID, intent.ManifestSHA256, string(intent.ManifestJSON), intent.ManifestSignature,
		intent.BackupID, intent.BackupSHA256, intent.BackupBytes, intent.HearthsideBuild, intent.SoftwareFamily, intent.GameVersion,
		intent.SoftwareVersion, "", 0, MaxMinecraftTransferReservationBytes, intent.RequestID, intent.RequestKey, intent.RequestDigest,
		intent.State, timestamp(now), timestamp(now))
	if err != nil {
		return MinecraftTransferExportIntent{}, false, ErrMinecraftTransferConflict
	}
	if err := tx.Commit(); err != nil {
		return MinecraftTransferExportIntent{}, false, errors.New("Minecraft transfer export intent transaction could not commit")
	}
	intent.ReservedBytes = MaxMinecraftTransferReservationBytes
	return intent, false, nil
}

// LookupMinecraftTransferExportIntent supports a signed exact retry before a
// caller contacts Hearthside. It intentionally does not require the placement
// to remain in staging-target, so published transfers can be recovered after
// later placement transitions without reopening the local archive.
func (s *Store) LookupMinecraftTransferExportIntent(ctx context.Context, ownerSubject, deviceID, profileID, requestKey, requestDigest string) (MinecraftTransferExportIntent, error) {
	if !validWorkerOwner(ownerSubject) || !validRecoveryDeviceID(deviceID) || !minecraftPlacementProfilePattern.MatchString(profileID) ||
		!validDataRetentionRequestKey(requestKey) || !validWorkerCodeHash(requestDigest) {
		return MinecraftTransferExportIntent{}, ErrMinecraftTransferUnavailable
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return MinecraftTransferExportIntent{}, errors.New("Minecraft transfer export intent lookup transaction could not start")
	}
	defer tx.Rollback()
	if err := requireMinecraftPlacementActor(ctx, tx, ownerSubject, deviceID, time.Now().UTC()); err != nil {
		return MinecraftTransferExportIntent{}, ErrMinecraftTransferUnavailable
	}
	intent, err := scanMinecraftTransferExportIntent(tx.QueryRowContext(ctx, minecraftTransferExportIntentSelect+
		` WHERE owner_subject=? AND profile_id=? AND request_key=?`, ownerSubject, profileID, requestKey))
	if errors.Is(err, sql.ErrNoRows) {
		return MinecraftTransferExportIntent{}, ErrMinecraftTransferNotFound
	}
	if err != nil {
		return MinecraftTransferExportIntent{}, errors.New("stored Minecraft transfer export intent is invalid")
	}
	if intent.DeviceID != deviceID || intent.RequestDigest != requestDigest {
		return MinecraftTransferExportIntent{}, ErrMinecraftTransferConflict
	}
	if intent.State == MinecraftTransferExportIntentPublished {
		transfer, err := scanMinecraftTransfer(tx.QueryRowContext(ctx, minecraftTransferSelect+
			` WHERE transfer_id=? AND owner_subject=? AND profile_id=?`, intent.TransferID, ownerSubject, profileID))
		if err != nil || !minecraftTransferExportIntentMatchesTransfer(intent, transfer) {
			return MinecraftTransferExportIntent{}, errors.New("published Minecraft transfer export intent has no matching transfer")
		}
	}
	if err := tx.Commit(); err != nil {
		return MinecraftTransferExportIntent{}, errors.New("Minecraft transfer export intent lookup could not commit")
	}
	return intent, nil
}

// MarkMinecraftTransferExportCiphertextPrepared is a compare-and-swap from
// requested to ciphertext-prepared. Replays are accepted only for the exact
// same digest and byte count, including when publication has already won.
func (s *Store) MarkMinecraftTransferExportCiphertextPrepared(ctx context.Context, request MinecraftTransferExportIntentPreparedRequest, now time.Time) (MinecraftTransferExportIntent, bool, error) {
	if now.IsZero() || !validWorkerOwner(request.OwnerSubject) || !validRecoveryDeviceID(request.DeviceID) || !minecraftPlacementProfilePattern.MatchString(request.ProfileID) ||
		!minecraftTransferIDPattern.MatchString(request.TransferID) || !validWorkerCodeHash(request.RequestDigest) ||
		!minecraftTransferDigestPattern.MatchString(request.CiphertextSHA256) || request.CiphertextBytes == 0 ||
		request.CiphertextBytes > uint64(minecraftremote.MaxEncryptedTransferBytes) {
		return MinecraftTransferExportIntent{}, false, ErrMinecraftTransferUnavailable
	}
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return MinecraftTransferExportIntent{}, false, errors.New("Minecraft transfer ciphertext preparation transaction could not start")
	}
	defer tx.Rollback()
	if err := requireMinecraftPlacementActor(ctx, tx, request.OwnerSubject, request.DeviceID, now); err != nil {
		return MinecraftTransferExportIntent{}, false, ErrMinecraftTransferUnavailable
	}
	intent, err := scanMinecraftTransferExportIntent(tx.QueryRowContext(ctx, minecraftTransferExportIntentSelect+
		` WHERE owner_subject=? AND profile_id=? AND transfer_id=?`, request.OwnerSubject, request.ProfileID, request.TransferID))
	if errors.Is(err, sql.ErrNoRows) {
		return MinecraftTransferExportIntent{}, false, ErrMinecraftTransferNotFound
	}
	if err != nil {
		return MinecraftTransferExportIntent{}, false, errors.New("stored Minecraft transfer export intent is invalid")
	}
	if intent.DeviceID != request.DeviceID || intent.RequestDigest != request.RequestDigest {
		return MinecraftTransferExportIntent{}, false, ErrMinecraftTransferConflict
	}
	if intent.State == MinecraftTransferExportIntentCiphertextPrepared || intent.State == MinecraftTransferExportIntentPublished {
		if intent.CiphertextSHA256 != request.CiphertextSHA256 || intent.CiphertextBytes != request.CiphertextBytes {
			return MinecraftTransferExportIntent{}, false, ErrMinecraftTransferConflict
		}
		if err := tx.Commit(); err != nil {
			return MinecraftTransferExportIntent{}, false, errors.New("Minecraft transfer ciphertext preparation replay could not commit")
		}
		return intent, true, nil
	}
	if intent.State != MinecraftTransferExportIntentRequested {
		return MinecraftTransferExportIntent{}, false, ErrMinecraftTransferConflict
	}
	result, err := tx.ExecContext(ctx, `UPDATE minecraft_transfer_export_intents SET state='ciphertext-prepared',ciphertext_sha256=?,ciphertext_bytes=?,updated_at=?
		WHERE transfer_id=? AND owner_subject=? AND profile_id=? AND state='requested' AND request_digest=?`,
		request.CiphertextSHA256, request.CiphertextBytes, timestamp(now), request.TransferID, request.OwnerSubject, request.ProfileID, request.RequestDigest)
	if err != nil {
		return MinecraftTransferExportIntent{}, false, errors.New("Minecraft transfer ciphertext preparation could not be stored")
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		return MinecraftTransferExportIntent{}, false, ErrMinecraftTransferConflict
	}
	intent, err = scanMinecraftTransferExportIntent(tx.QueryRowContext(ctx, minecraftTransferExportIntentSelect+` WHERE transfer_id=?`, request.TransferID))
	if err != nil {
		return MinecraftTransferExportIntent{}, false, errors.New("prepared Minecraft transfer export intent could not be read")
	}
	if err := tx.Commit(); err != nil {
		return MinecraftTransferExportIntent{}, false, errors.New("Minecraft transfer ciphertext preparation transaction could not commit")
	}
	return intent, false, nil
}

// GetMinecraftTransferExportManifest returns the signed canonical manifest
// only after its ciphertext-prepared intent has been atomically published as
// an active transfer.
func (s *Store) GetMinecraftTransferExportManifest(ctx context.Context, ownerSubject, profileID, transferID string) (json.RawMessage, string, error) {
	if !validWorkerOwner(ownerSubject) || !minecraftPlacementProfilePattern.MatchString(profileID) || !minecraftTransferIDPattern.MatchString(transferID) {
		return nil, "", ErrMinecraftTransferNotFound
	}
	var manifestBytes, signature, manifestID, manifestSHA256, state string
	if err := s.db.QueryRowContext(ctx, `SELECT i.manifest_json,i.manifest_signature,i.manifest_id,i.manifest_sha256,i.state
		FROM minecraft_transfer_export_intents i JOIN minecraft_transfers t ON t.transfer_id=i.transfer_id
		WHERE i.owner_subject=? AND i.profile_id=? AND i.transfer_id=? AND t.direction='to-runner' AND t.state IN ('active','receipts-complete')`,
		ownerSubject, profileID, transferID).Scan(&manifestBytes, &signature, &manifestID, &manifestSHA256, &state); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, "", ErrMinecraftTransferNotFound
		}
		return nil, "", errors.New("Minecraft transfer export manifest could not be read")
	}
	if state != string(MinecraftTransferExportIntentPublished) || !validMinecraftTransferManifestRecord([]byte(manifestBytes), manifestID, manifestSHA256, signature) {
		return nil, "", errors.New("stored Minecraft transfer export manifest is invalid")
	}
	return json.RawMessage(append([]byte(nil), manifestBytes...)), signature, nil
}

// ReadMinecraftTransferExportManifest returns a published signed manifest to
// its paired runner. The current placement, backup, recipient binding, active
// transfer and runner nonce are all checked in one transaction.
func (s *Store) ReadMinecraftTransferExportManifest(ctx context.Context, request MinecraftTransferManifestReadRequest, now time.Time) (json.RawMessage, string, error) {
	if now.IsZero() || !minecraftTransferIDPattern.MatchString(request.ID) || !validMinecraftRunnerNodeProof(request.Proof) {
		return nil, "", ErrMinecraftTransferUnavailable
	}
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, "", errors.New("Minecraft transfer manifest read transaction could not start")
	}
	defer tx.Rollback()
	transfer, err := scanMinecraftTransfer(tx.QueryRowContext(ctx, minecraftTransferSelect+
		` WHERE transfer_id=? AND runner_id=?`, request.ID, request.Proof.RunnerID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", ErrMinecraftTransferNotFound
	}
	if err != nil {
		return nil, "", ErrMinecraftTransferUnavailable
	}
	if err := validateMinecraftTransferReservation(ctx, tx, transfer); err != nil {
		return nil, "", err
	}
	if transfer.Direction != MinecraftTransferToRunner || transfer.State != MinecraftTransferActive {
		return nil, "", ErrMinecraftTransferConflict
	}
	placement, err := scanMinecraftPlacementForOwnerTx(ctx, tx, transfer.OwnerSubject, transfer.ProfileID)
	if err != nil || !minecraftTransferPlacementIsCurrent(transfer, placement) ||
		placement.BackupID != transfer.BackupID || placement.BackupSHA256 != transfer.BackupSHA256 || placement.BackupBytes != transfer.BackupBytes {
		return nil, "", ErrMinecraftTransferConflict
	}
	intent, err := scanMinecraftTransferExportIntent(tx.QueryRowContext(ctx, minecraftTransferExportIntentSelect+
		` WHERE transfer_id=? AND owner_subject=? AND profile_id=?`, transfer.ID, transfer.OwnerSubject, transfer.ProfileID))
	if err != nil || intent.State != MinecraftTransferExportIntentPublished || intent.ExpectedRevision != placement.Revision ||
		!minecraftTransferExportIntentMatchesTransfer(intent, transfer) {
		return nil, "", ErrMinecraftTransferConflict
	}
	runner, err := scanMinecraftRunner(tx.QueryRowContext(ctx, `SELECT runner_id,owner_subject,public_key,signing_key_id,
		recipient_key_id,age_recipient,age_binding_signature,state,paired_at,updated_at
		FROM homeos_minecraft_runners WHERE runner_id=? AND owner_subject=?`, request.Proof.RunnerID, transfer.OwnerSubject))
	if err != nil || runner.State != "active" {
		return nil, "", ErrMinecraftTransferConflict
	}
	manifest, err := decodeCanonicalMinecraftTransferManifest(intent.ManifestJSON)
	if err != nil || !minecraftTransferExportManifestMatchesPlacement(manifest, placement) ||
		!minecraftTransferExportManifestMatchesRunner(manifest, runner) || !validMinecraftTransferManifestRecord(intent.ManifestJSON,
		intent.ManifestID, intent.ManifestSHA256, intent.ManifestSignature) {
		return nil, "", ErrMinecraftTransferConflict
	}
	if err := acceptMinecraftRunnerNonceTx(ctx, tx, transfer.OwnerSubject, request.Proof.RunnerID,
		request.Proof.RequestID, request.Proof.SignedAt, now); err != nil {
		return nil, "", err
	}
	if err := tx.Commit(); err != nil {
		return nil, "", errors.New("Minecraft transfer manifest read authorization could not commit")
	}
	return json.RawMessage(append([]byte(nil), intent.ManifestJSON...)), intent.ManifestSignature, nil
}

func minecraftTransferExportIntentMatchesTransfer(intent MinecraftTransferExportIntent, transfer MinecraftTransfer) bool {
	manifest, err := decodeCanonicalMinecraftTransferManifest(intent.ManifestJSON)
	if err != nil {
		return false
	}
	return intent.TransferID == transfer.ID && intent.OwnerSubject == transfer.OwnerSubject && intent.RunnerID == transfer.RunnerID &&
		intent.ProfileID == transfer.ProfileID && intent.PlacementJobID == transfer.PlacementJobID && intent.WorkloadEpoch == transfer.WorkloadEpoch &&
		intent.ManifestID == transfer.ManifestID && intent.ManifestSHA256 == transfer.ManifestSHA256 && intent.BackupID == transfer.BackupID &&
		intent.BackupSHA256 == transfer.BackupSHA256 && intent.BackupBytes == transfer.BackupBytes &&
		intent.CiphertextSHA256 == transfer.CiphertextSHA256 && intent.CiphertextBytes == transfer.CiphertextBytes &&
		manifest.ManifestID == transfer.ManifestID && manifest.ProfileID == transfer.ProfileID && manifest.DestinationID == transfer.RunnerID &&
		manifest.Epoch == transfer.WorkloadEpoch && manifest.JobID == transfer.PlacementJobID && manifest.BackupID == transfer.BackupID &&
		manifest.ArchiveSHA256 == transfer.BackupSHA256 && manifest.ArchiveBytes == transfer.BackupBytes &&
		manifest.SourceID == "local" && manifest.Direction == "local-to-remote"
}

func validMinecraftTransferExportIntentRequest(request MinecraftTransferExportIntentRequest) bool {
	if !validWorkerOwner(request.OwnerSubject) || !validRecoveryDeviceID(request.DeviceID) || !validMinecraftRunnerID(request.RunnerID) ||
		!minecraftPlacementProfilePattern.MatchString(request.ProfileID) || !minecraftTransferIDPattern.MatchString(request.PlacementJobID) ||
		request.ExpectedRevision == 0 || request.WorkloadEpoch == 0 || !minecraftTransferIDPattern.MatchString(request.TransferID) ||
		request.ExpectedRevision > math.MaxInt64 || request.WorkloadEpoch > math.MaxInt64 ||
		!minecraftTransferIDPattern.MatchString(request.ManifestID) || !minecraftTransferDigestPattern.MatchString(request.ManifestSHA256) ||
		len(request.ManifestJSON) < 2 || len(request.ManifestJSON) > 4096 || !validMinecraftTransferManifestSignature(request.ManifestSignature) ||
		!minecraftTransferIDPattern.MatchString(request.BackupID) || !minecraftTransferDigestPattern.MatchString(request.BackupSHA256) ||
		request.BackupBytes == 0 || request.BackupBytes > uint64(minecraftremote.MaxTransferArchiveBytes) ||
		!validWorkerText(request.RequestID, 128) || !validDataRetentionRequestKey(request.RequestKey) || !validWorkerCodeHash(request.RequestDigest) ||
		request.Audit.ActorSubject != request.OwnerSubject || request.Audit.DeviceID != request.DeviceID || request.Audit.RequestID != request.RequestID ||
		request.Audit.Action != "minecraft.transfer.create" || request.Audit.Target != request.TransferID || request.Audit.Result != "success" {
		return false
	}
	digest := sha256.Sum256(request.ManifestJSON)
	return hex.EncodeToString(digest[:]) == request.ManifestSHA256
}

func validMinecraftTransferManifestSignature(signature string) bool {
	if len(signature) != 86 {
		return false
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(signature)
	return err == nil && len(decoded) == 64 && base64.RawURLEncoding.EncodeToString(decoded) == signature
}

func decodeCanonicalMinecraftTransferManifest(raw []byte) (minecraftremote.TransferManifest, error) {
	var manifest minecraftremote.TransferManifest
	if len(raw) < 2 || len(raw) > 4096 || json.Unmarshal(raw, &manifest) != nil || minecraftremote.ValidateTransferManifest(manifest) != nil {
		return minecraftremote.TransferManifest{}, ErrMinecraftTransferUnavailable
	}
	canonical, err := json.Marshal(manifest)
	if err != nil || string(canonical) != string(raw) {
		return minecraftremote.TransferManifest{}, ErrMinecraftTransferUnavailable
	}
	return manifest, nil
}

func minecraftTransferExportManifestMatchesRequest(manifest minecraftremote.TransferManifest, request MinecraftTransferExportIntentRequest) bool {
	return manifest.ManifestID == request.ManifestID && manifest.ProfileID == request.ProfileID && manifest.DestinationID == request.RunnerID &&
		manifest.Epoch == request.WorkloadEpoch && manifest.JobID == request.PlacementJobID && manifest.BackupID == request.BackupID &&
		manifest.ArchiveSHA256 == request.BackupSHA256 && manifest.ArchiveBytes == request.BackupBytes &&
		manifest.SourceID == "local" && manifest.Direction == "local-to-remote"
}

func minecraftTransferExportPlacementMatchesRequest(placement minecraftremote.Placement, request MinecraftTransferExportIntentRequest) bool {
	return placement.OwnerID != "" && placement.ProfileID == request.ProfileID && placement.Revision == request.ExpectedRevision &&
		placement.Epoch == request.WorkloadEpoch && placement.JobID == request.PlacementJobID && placement.JobKind == minecraftremote.JobOffload &&
		placement.TargetID == request.RunnerID && placement.ActiveLocation == minecraftremote.LocationLocal && placement.PendingLocation == "" &&
		placement.RuntimeState == minecraftremote.RuntimeStopped && placement.Phase == minecraftremote.PhaseStagingTarget &&
		placement.BackupID == request.BackupID && placement.BackupSHA256 == request.BackupSHA256 && placement.BackupBytes == request.BackupBytes
}

func minecraftTransferExportManifestMatchesRunner(manifest minecraftremote.TransferManifest, runner MinecraftRunner) bool {
	return manifest.DestinationID == runner.ID && manifest.RecipientKeyID == runner.AgeBinding.RecipientKeyID && manifest.Recipient == runner.AgeBinding.Recipient
}

func minecraftTransferExportIntentFromRequest(request MinecraftTransferExportIntentRequest, manifest minecraftremote.TransferManifest, now time.Time) MinecraftTransferExportIntent {
	return MinecraftTransferExportIntent{
		TransferID: request.TransferID, OwnerSubject: request.OwnerSubject, DeviceID: request.DeviceID, RunnerID: request.RunnerID,
		ProfileID: request.ProfileID, PlacementJobID: request.PlacementJobID, ExpectedRevision: request.ExpectedRevision, WorkloadEpoch: request.WorkloadEpoch,
		ManifestID: request.ManifestID, ManifestSHA256: request.ManifestSHA256, ManifestJSON: append(json.RawMessage(nil), request.ManifestJSON...),
		ManifestSignature: request.ManifestSignature, BackupID: request.BackupID, BackupSHA256: request.BackupSHA256, BackupBytes: request.BackupBytes,
		HearthsideBuild: manifest.HearthsideBuild, SoftwareFamily: manifest.SoftwareFamily, GameVersion: manifest.GameVersion, SoftwareVersion: manifest.SoftwareVersion,
		ReservedBytes: MaxMinecraftTransferReservationBytes, RequestID: request.RequestID, RequestKey: request.RequestKey,
		RequestDigest: request.RequestDigest, State: MinecraftTransferExportIntentRequested, CreatedAt: now, UpdatedAt: now,
	}
}

func minecraftTransferExportIntentMatchesRequest(intent MinecraftTransferExportIntent, request MinecraftTransferExportIntentRequest) bool {
	return intent.OwnerSubject == request.OwnerSubject && intent.DeviceID == request.DeviceID && intent.RunnerID == request.RunnerID &&
		intent.ProfileID == request.ProfileID && intent.PlacementJobID == request.PlacementJobID && intent.ExpectedRevision == request.ExpectedRevision &&
		intent.WorkloadEpoch == request.WorkloadEpoch && intent.RequestKey == request.RequestKey && intent.RequestDigest == request.RequestDigest
}

func minecraftTransferExportIntentMatchesCreateRequest(intent MinecraftTransferExportIntent, request MinecraftTransferCreateRequest,
	expectedState MinecraftTransferExportIntentState) bool {
	if intent.State != expectedState || intent.OwnerSubject != request.OwnerSubject || intent.DeviceID != request.DeviceID ||
		intent.RunnerID != request.RunnerID || intent.ProfileID != request.ProfileID || intent.PlacementJobID != request.PlacementJobID ||
		intent.ExpectedRevision != request.ExpectedRevision || intent.WorkloadEpoch != request.WorkloadEpoch || intent.TransferID != request.TransferID ||
		intent.ManifestID != request.ManifestID || intent.ManifestSHA256 != request.ManifestSHA256 || intent.BackupID != request.BackupID ||
		intent.BackupSHA256 != request.BackupSHA256 || intent.BackupBytes != request.BackupBytes || intent.CiphertextSHA256 != request.CiphertextSHA256 ||
		intent.CiphertextBytes != request.CiphertextBytes || intent.RequestKey != request.RequestKey || intent.RequestDigest != request.RequestDigest {
		return false
	}
	manifest, err := decodeCanonicalMinecraftTransferManifest(intent.ManifestJSON)
	if err != nil {
		return false
	}
	return manifest.ManifestID == request.ManifestID && manifest.ProfileID == request.ProfileID && manifest.DestinationID == request.RunnerID &&
		manifest.Epoch == request.WorkloadEpoch && manifest.JobID == request.PlacementJobID && manifest.BackupID == request.BackupID &&
		manifest.ArchiveSHA256 == request.BackupSHA256 && manifest.ArchiveBytes == request.BackupBytes &&
		manifest.SourceID == "local" && manifest.Direction == "local-to-remote"
}

func minecraftTransferExportManifestMatchesPlacement(manifest minecraftremote.TransferManifest, placement minecraftremote.Placement) bool {
	return manifest.OwnerID == placement.OwnerID && manifest.ProfileID == placement.ProfileID && manifest.SourceID == "local" &&
		manifest.DestinationID == placement.TargetID && manifest.Direction == "local-to-remote" && manifest.Epoch == placement.Epoch &&
		manifest.JobID == placement.JobID && manifest.BackupID == placement.BackupID && manifest.ArchiveSHA256 == placement.BackupSHA256 &&
		manifest.ArchiveBytes == placement.BackupBytes
}

func minecraftTransferReservedCapacity(ctx context.Context, queryer interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, excludeIntentTransferID string) (uint64, error) {
	var transferReserved, intentReserved int64
	if err := queryer.QueryRowContext(ctx, `SELECT COALESCE(SUM(reserved_bytes),0) FROM minecraft_transfer_reservations`).Scan(&transferReserved); err != nil || transferReserved < 0 {
		return 0, errors.New("Minecraft transfer reservations could not be read")
	}
	query := `SELECT COALESCE(SUM(reserved_bytes),0) FROM minecraft_transfer_export_intents WHERE state IN ('requested','ciphertext-prepared')`
	args := []any{}
	if excludeIntentTransferID != "" {
		query += ` AND transfer_id<>?`
		args = append(args, excludeIntentTransferID)
	}
	if err := queryer.QueryRowContext(ctx, query, args...).Scan(&intentReserved); err != nil || intentReserved < 0 {
		return 0, errors.New("Minecraft transfer export reservations could not be read")
	}
	if uint64(transferReserved) > math.MaxUint64-uint64(intentReserved) {
		return 0, ErrMinecraftTransferCapacityExceeded
	}
	return uint64(transferReserved) + uint64(intentReserved), nil
}

func validMinecraftTransferManifestRecord(raw []byte, manifestID, manifestSHA256, signature string) bool {
	if !minecraftTransferIDPattern.MatchString(manifestID) || !minecraftTransferDigestPattern.MatchString(manifestSHA256) || !validMinecraftTransferManifestSignature(signature) {
		return false
	}
	manifest, err := decodeCanonicalMinecraftTransferManifest(raw)
	if err != nil || manifest.ManifestID != manifestID {
		return false
	}
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:]) == manifestSHA256
}

const minecraftTransferExportIntentSelect = `SELECT transfer_id,owner_subject,device_id,runner_id,profile_id,placement_job_id,expected_revision,workload_epoch,
	manifest_id,manifest_sha256,manifest_json,manifest_signature,backup_id,backup_sha256,backup_bytes,hearthside_build,software_family,game_version,
	software_version,ciphertext_sha256,ciphertext_bytes,reserved_bytes,request_id,request_key,request_digest,state,created_at,updated_at
	FROM minecraft_transfer_export_intents`

func scanMinecraftTransferExportIntent(row minecraftTransferScanner) (MinecraftTransferExportIntent, error) {
	var intent MinecraftTransferExportIntent
	var manifestJSON, state, createdAt, updatedAt string
	if err := row.Scan(&intent.TransferID, &intent.OwnerSubject, &intent.DeviceID, &intent.RunnerID, &intent.ProfileID, &intent.PlacementJobID,
		&intent.ExpectedRevision, &intent.WorkloadEpoch, &intent.ManifestID, &intent.ManifestSHA256, &manifestJSON, &intent.ManifestSignature,
		&intent.BackupID, &intent.BackupSHA256, &intent.BackupBytes, &intent.HearthsideBuild, &intent.SoftwareFamily, &intent.GameVersion,
		&intent.SoftwareVersion, &intent.CiphertextSHA256, &intent.CiphertextBytes, &intent.ReservedBytes, &intent.RequestID, &intent.RequestKey,
		&intent.RequestDigest, &state, &createdAt, &updatedAt); err != nil {
		return MinecraftTransferExportIntent{}, err
	}
	intent.ManifestJSON = json.RawMessage(manifestJSON)
	intent.State = MinecraftTransferExportIntentState(state)
	var err error
	intent.CreatedAt, err = parseTimestamp(createdAt)
	if err != nil {
		return MinecraftTransferExportIntent{}, errors.New("stored Minecraft transfer export intent creation timestamp is invalid")
	}
	intent.UpdatedAt, err = parseTimestamp(updatedAt)
	if err != nil {
		return MinecraftTransferExportIntent{}, errors.New("stored Minecraft transfer export intent update timestamp is invalid")
	}
	manifest, err := decodeCanonicalMinecraftTransferManifest(intent.ManifestJSON)
	if err != nil || !validWorkerOwner(intent.OwnerSubject) || !validRecoveryDeviceID(intent.DeviceID) || !validMinecraftRunnerID(intent.RunnerID) ||
		!minecraftPlacementProfilePattern.MatchString(intent.ProfileID) || !minecraftTransferIDPattern.MatchString(intent.TransferID) ||
		!minecraftTransferIDPattern.MatchString(intent.PlacementJobID) || intent.ExpectedRevision == 0 || intent.WorkloadEpoch == 0 ||
		!minecraftTransferIDPattern.MatchString(intent.ManifestID) || !minecraftTransferDigestPattern.MatchString(intent.ManifestSHA256) ||
		manifest.ManifestID != intent.ManifestID || !validMinecraftTransferManifestRecord(intent.ManifestJSON, intent.ManifestID, intent.ManifestSHA256, intent.ManifestSignature) ||
		!minecraftTransferIDPattern.MatchString(intent.BackupID) || !minecraftTransferDigestPattern.MatchString(intent.BackupSHA256) ||
		intent.BackupBytes == 0 || intent.BackupBytes > uint64(minecraftremote.MaxTransferArchiveBytes) ||
		manifest.HearthsideBuild != intent.HearthsideBuild || manifest.SoftwareFamily != intent.SoftwareFamily || manifest.GameVersion != intent.GameVersion ||
		manifest.SoftwareVersion != intent.SoftwareVersion || !validWorkerText(intent.RequestID, 128) || !validDataRetentionRequestKey(intent.RequestKey) ||
		!validWorkerCodeHash(intent.RequestDigest) || intent.State != MinecraftTransferExportIntentRequested &&
		intent.State != MinecraftTransferExportIntentCiphertextPrepared && intent.State != MinecraftTransferExportIntentPublished {
		return MinecraftTransferExportIntent{}, errors.New("stored Minecraft transfer export intent metadata is invalid")
	}
	if intent.State == MinecraftTransferExportIntentRequested {
		if intent.CiphertextSHA256 != "" || intent.CiphertextBytes != 0 || intent.ReservedBytes != MaxMinecraftTransferReservationBytes {
			return MinecraftTransferExportIntent{}, errors.New("stored requested Minecraft transfer export intent is inconsistent")
		}
	} else if !minecraftTransferDigestPattern.MatchString(intent.CiphertextSHA256) || intent.CiphertextBytes == 0 ||
		intent.CiphertextBytes > uint64(minecraftremote.MaxEncryptedTransferBytes) {
		return MinecraftTransferExportIntent{}, errors.New("stored prepared Minecraft transfer export intent is inconsistent")
	} else if intent.State == MinecraftTransferExportIntentCiphertextPrepared && intent.ReservedBytes != MaxMinecraftTransferReservationBytes ||
		intent.State == MinecraftTransferExportIntentPublished && intent.ReservedBytes != 0 {
		return MinecraftTransferExportIntent{}, errors.New("stored Minecraft transfer export reservation is inconsistent")
	}
	if intent.OwnerSubject == "" || strings.TrimSpace(intent.RequestID) != intent.RequestID {
		return MinecraftTransferExportIntent{}, errors.New("stored Minecraft transfer export intent identity is invalid")
	}
	return intent, nil
}

func (s *Store) CreateMinecraftTransfer(ctx context.Context, request MinecraftTransferCreateRequest, now time.Time) (MinecraftTransfer, bool, error) {
	if now.IsZero() || !validMinecraftTransferCreateRequest(request) {
		return MinecraftTransfer{}, false, ErrMinecraftTransferUnavailable
	}
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return MinecraftTransfer{}, false, errors.New("Minecraft transfer transaction could not start")
	}
	defer tx.Rollback()
	if err := requireMinecraftPlacementActor(ctx, tx, request.OwnerSubject, request.DeviceID, now); err != nil {
		return MinecraftTransfer{}, false, ErrMinecraftTransferUnavailable
	}

	// The idempotency row is checked before the live placement snapshot. A safe
	// retry remains readable after the workflow advances, but cannot alter it.
	existing, scanErr := scanMinecraftTransfer(tx.QueryRowContext(ctx, minecraftTransferSelect+
		` WHERE owner_subject=? AND profile_id=? AND request_key=?`, request.OwnerSubject, request.ProfileID, request.RequestKey))
	if scanErr == nil {
		if !minecraftTransferMatchesCreateRequest(existing, request) {
			return MinecraftTransfer{}, false, ErrMinecraftTransferConflict
		}
		if request.Direction == MinecraftTransferToRunner {
			intent, err := scanMinecraftTransferExportIntent(tx.QueryRowContext(ctx, minecraftTransferExportIntentSelect+
				` WHERE owner_subject=? AND profile_id=? AND transfer_id=?`, request.OwnerSubject, request.ProfileID, request.TransferID))
			if err != nil || !minecraftTransferExportIntentMatchesCreateRequest(intent, request, MinecraftTransferExportIntentPublished) {
				return MinecraftTransfer{}, false, ErrMinecraftTransferConflict
			}
		}
		if err := validateMinecraftTransferReservation(ctx, tx, existing); err != nil {
			return MinecraftTransfer{}, false, err
		}
		if err := tx.Commit(); err != nil {
			return MinecraftTransfer{}, false, errors.New("Minecraft transfer replay could not commit")
		}
		return existing, true, nil
	}
	if !errors.Is(scanErr, sql.ErrNoRows) {
		return MinecraftTransfer{}, false, errors.New("stored Minecraft transfer idempotency record is invalid")
	}
	if err := requireMinecraftPlacementTarget(ctx, tx, request.OwnerSubject, request.RunnerID); err != nil {
		return MinecraftTransfer{}, false, ErrMinecraftTransferUnavailable
	}
	placement, err := scanMinecraftPlacementForOwnerTx(ctx, tx, request.OwnerSubject, request.ProfileID)
	if err != nil {
		return MinecraftTransfer{}, false, ErrMinecraftTransferUnavailable
	}
	if placement.Revision != request.ExpectedRevision || placement.Epoch != request.WorkloadEpoch || placement.JobID != request.PlacementJobID ||
		placement.JobKind != minecraftremote.PlacementJobKind(request.PlacementJobKind) || placement.TargetID != request.RunnerID || placement.RuntimeState != minecraftremote.RuntimeStopped {
		return MinecraftTransfer{}, false, ErrMinecraftTransferConflict
	}
	if request.Direction == MinecraftTransferToRunner {
		if request.PlacementJobKind != string(minecraftremote.JobOffload) || placement.Phase != minecraftremote.PhaseStagingTarget ||
			placement.ActiveLocation != minecraftremote.LocationLocal || placement.PendingLocation != "" ||
			placement.BackupID != request.BackupID || placement.BackupSHA256 != request.BackupSHA256 || placement.BackupBytes != request.BackupBytes || request.ExportJobID != "" {
			return MinecraftTransfer{}, false, ErrMinecraftTransferConflict
		}
		intent, err := scanMinecraftTransferExportIntent(tx.QueryRowContext(ctx, minecraftTransferExportIntentSelect+
			` WHERE owner_subject=? AND profile_id=? AND transfer_id=?`, request.OwnerSubject, request.ProfileID, request.TransferID))
		if err != nil || !minecraftTransferExportIntentMatchesCreateRequest(intent, request, MinecraftTransferExportIntentCiphertextPrepared) ||
			intent.ExpectedRevision != request.ExpectedRevision {
			return MinecraftTransfer{}, false, ErrMinecraftTransferConflict
		}
		manifest, err := decodeCanonicalMinecraftTransferManifest(intent.ManifestJSON)
		runner, runnerErr := scanMinecraftRunner(tx.QueryRowContext(ctx, `SELECT runner_id,owner_subject,public_key,signing_key_id,
			recipient_key_id,age_recipient,age_binding_signature,state,paired_at,updated_at
			FROM homeos_minecraft_runners WHERE owner_subject=? AND runner_id=?`, request.OwnerSubject, request.RunnerID))
		if err != nil || runnerErr != nil || runner.State != "active" ||
			!minecraftTransferExportManifestMatchesRunner(manifest, runner) || !minecraftTransferExportManifestMatchesPlacement(manifest, placement) {
			return MinecraftTransfer{}, false, ErrMinecraftTransferConflict
		}
	} else {
		if request.PlacementJobKind != string(minecraftremote.JobReturn) || placement.Phase != minecraftremote.PhaseStagingReturn ||
			placement.ActiveLocation != minecraftremote.LocationRemote || placement.PendingLocation != "" ||
			!minecraftTransferReturnBackupMatches(ctx, tx, request) {
			return MinecraftTransfer{}, false, ErrMinecraftTransferConflict
		}
	}
	chunkCount := (request.CiphertextBytes + uint64(minecraftremote.TransferChunkSize) - 1) / uint64(minecraftremote.TransferChunkSize)
	if chunkCount == 0 || chunkCount > 16389 || request.CiphertextBytes > math.MaxInt64 || request.BackupBytes > math.MaxInt64 {
		return MinecraftTransfer{}, false, ErrMinecraftTransferUnavailable
	}
	state := MinecraftTransferActive
	transfer := MinecraftTransfer{
		ID: request.TransferID, OwnerSubject: request.OwnerSubject, RunnerID: request.RunnerID, ProfileID: request.ProfileID,
		PlacementJobID: request.PlacementJobID, PlacementJobKind: request.PlacementJobKind, WorkloadEpoch: request.WorkloadEpoch,
		ExportJobID: request.ExportJobID,
		Direction:   request.Direction, ManifestID: request.ManifestID, ManifestSHA256: request.ManifestSHA256,
		BackupID: request.BackupID, BackupSHA256: request.BackupSHA256, BackupBytes: request.BackupBytes,
		CiphertextSHA256: request.CiphertextSHA256, CiphertextBytes: request.CiphertextBytes,
		ExpectedChunkCount: chunkCount, State: state, CreatedAt: now, UpdatedAt: now,
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO minecraft_transfers(
		transfer_id,owner_subject,runner_id,profile_id,placement_job_id,placement_job_kind,export_job_id,workload_epoch,direction,manifest_id,manifest_sha256,
		backup_id,backup_sha256,backup_bytes,ciphertext_sha256,ciphertext_bytes,expected_chunk_count,state,request_id,request_key,request_digest,created_at,updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		transfer.ID, transfer.OwnerSubject, transfer.RunnerID, transfer.ProfileID, transfer.PlacementJobID, transfer.PlacementJobKind,
		transfer.ExportJobID, transfer.WorkloadEpoch, transfer.Direction, transfer.ManifestID, transfer.ManifestSHA256, transfer.BackupID, transfer.BackupSHA256,
		transfer.BackupBytes, transfer.CiphertextSHA256, transfer.CiphertextBytes, transfer.ExpectedChunkCount, transfer.State,
		request.RequestID, request.RequestKey, request.RequestDigest, timestamp(now), timestamp(now))
	if err != nil {
		return MinecraftTransfer{}, false, ErrMinecraftTransferConflict
	}
	reservationBytes, ok := minecraftTransferReservationBytes(transfer.CiphertextBytes)
	if !ok {
		return MinecraftTransfer{}, false, ErrMinecraftTransferUnavailable
	}
	reserved, err := minecraftTransferReservedCapacity(ctx, tx, request.TransferID)
	if err != nil {
		return MinecraftTransfer{}, false, err
	}
	if reserved > MaxMinecraftTransferReservationBytes || uint64(reservationBytes) > MaxMinecraftTransferReservationBytes-reserved {
		return MinecraftTransfer{}, false, ErrMinecraftTransferCapacityExceeded
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO minecraft_transfer_reservations(transfer_id,reserved_bytes,created_at) VALUES(?,?,?)`,
		transfer.ID, reservationBytes, timestamp(now)); err != nil {
		return MinecraftTransfer{}, false, errors.New("Minecraft transfer capacity reservation could not be stored")
	}
	if err := insertAuditTx(ctx, tx, request.Audit); err != nil {
		return MinecraftTransfer{}, false, errors.New("Minecraft transfer audit could not be recorded")
	}
	if request.Direction == MinecraftTransferToRunner {
		result, err := tx.ExecContext(ctx, `UPDATE minecraft_transfer_export_intents SET state='published',reserved_bytes=0,updated_at=?
			WHERE transfer_id=? AND owner_subject=? AND profile_id=? AND state='ciphertext-prepared' AND request_key=? AND request_digest=?
			AND ciphertext_sha256=? AND ciphertext_bytes=?`, timestamp(now), request.TransferID, request.OwnerSubject, request.ProfileID,
			request.RequestKey, request.RequestDigest, request.CiphertextSHA256, request.CiphertextBytes)
		if err != nil {
			return MinecraftTransfer{}, false, errors.New("Minecraft transfer export intent could not be published")
		}
		changed, err := result.RowsAffected()
		if err != nil || changed != 1 {
			return MinecraftTransfer{}, false, ErrMinecraftTransferConflict
		}
	}
	transfer.requestKey = request.RequestKey
	transfer.requestDigest = request.RequestDigest
	if err := tx.Commit(); err != nil {
		return MinecraftTransfer{}, false, errors.New("Minecraft transfer transaction could not commit")
	}
	return transfer, false, nil
}

func (s *Store) PersistMinecraftTransferChunk(ctx context.Context, artifacts MinecraftTransferArtifactWriter, request MinecraftTransferChunkRequest, now time.Time) (MinecraftTransfer, bool, error) {
	if artifacts == nil || now.IsZero() || !minecraftTransferIDPattern.MatchString(request.ID) || !validMinecraftRunnerNodeProof(request.Proof) ||
		len(request.Frame) == 0 || len(request.Frame) > minecraftremote.MaxTransferChunkFrameBytes {
		return MinecraftTransfer{}, false, ErrMinecraftTransferUnavailable
	}
	transfer, err := scanMinecraftTransfer(s.db.QueryRowContext(ctx, minecraftTransferSelect+
		` WHERE transfer_id=? AND runner_id=?`, request.ID, request.Proof.RunnerID))
	if errors.Is(err, sql.ErrNoRows) {
		return MinecraftTransfer{}, false, ErrMinecraftTransferNotFound
	}
	if err != nil {
		return MinecraftTransfer{}, false, ErrMinecraftTransferUnavailable
	}
	if err := validateMinecraftTransferReservation(ctx, s.db, transfer); err != nil {
		return MinecraftTransfer{}, false, err
	}
	if transfer.Direction != MinecraftTransferFromRunner || transfer.State != MinecraftTransferActive &&
		transfer.State != MinecraftTransferReceiptsComplete {
		return MinecraftTransfer{}, false, ErrMinecraftTransferConflict
	}
	metadata := minecraftremote.TransferArtifactMetadata{
		TransferID: transfer.ID, State: string(transfer.State), TotalBytes: transfer.CiphertextBytes,
		SHA256: transfer.CiphertextSHA256, ExpectedChunkCount: transfer.ExpectedChunkCount,
		ReceivedChunkCount: transfer.ReceivedChunkCount, ReceivedBytes: transfer.ReceivedBytes,
	}
	if _, err := artifacts.PutChunk(metadata, request.Frame); err != nil {
		if errors.Is(err, minecraftremote.ErrTransferArtifactStoreConflict) {
			return MinecraftTransfer{}, false, ErrMinecraftTransferConflict
		}
		return MinecraftTransfer{}, false, ErrMinecraftTransferUnavailable
	}
	return s.recordMinecraftTransferChunkReceipt(ctx, request, now)
}

// ReadMinecraftTransferChunk authorizes one signed runner download while the
// transfer, placement, and active runner are checked in the same transaction
// that consumes the runner's request nonce. Only active local-to-runner
// transfers in the exact current staging-target placement can be read.
func (s *Store) ReadMinecraftTransferChunk(ctx context.Context, artifacts MinecraftTransferArtifactReader,
	request MinecraftTransferReadChunkRequest, now time.Time) (MinecraftTransfer, []byte, error) {
	if artifacts == nil || now.IsZero() || !minecraftTransferIDPattern.MatchString(request.ID) ||
		!validMinecraftRunnerNodeProof(request.Proof) {
		return MinecraftTransfer{}, nil, ErrMinecraftTransferUnavailable
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return MinecraftTransfer{}, nil, errors.New("Minecraft transfer read transaction could not start")
	}
	defer tx.Rollback()

	transfer, err := scanMinecraftTransfer(tx.QueryRowContext(ctx, minecraftTransferSelect+
		` WHERE transfer_id=? AND runner_id=?`, request.ID, request.Proof.RunnerID))
	if errors.Is(err, sql.ErrNoRows) {
		return MinecraftTransfer{}, nil, ErrMinecraftTransferNotFound
	}
	if err != nil {
		return MinecraftTransfer{}, nil, ErrMinecraftTransferUnavailable
	}
	if err := validateMinecraftTransferReservation(ctx, tx, transfer); err != nil {
		return MinecraftTransfer{}, nil, err
	}
	if transfer.Direction != MinecraftTransferToRunner || transfer.State != MinecraftTransferActive ||
		uint64(request.Index) >= transfer.ExpectedChunkCount {
		return MinecraftTransfer{}, nil, ErrMinecraftTransferConflict
	}
	placement, err := scanMinecraftPlacementForOwnerTx(ctx, tx, transfer.OwnerSubject, transfer.ProfileID)
	if err != nil || !minecraftTransferPlacementIsCurrent(transfer, placement) ||
		placement.BackupID != transfer.BackupID || placement.BackupSHA256 != transfer.BackupSHA256 || placement.BackupBytes != transfer.BackupBytes {
		return MinecraftTransfer{}, nil, ErrMinecraftTransferConflict
	}
	metadata := minecraftremote.TransferArtifactMetadata{
		TransferID: transfer.ID, State: string(transfer.State), TotalBytes: transfer.CiphertextBytes,
		SHA256: transfer.CiphertextSHA256, ExpectedChunkCount: transfer.ExpectedChunkCount,
		ReceivedChunkCount: transfer.ReceivedChunkCount, ReceivedBytes: transfer.ReceivedBytes,
	}
	chunk, err := artifacts.ReadArtifactChunk(metadata, request.Index)
	if err != nil {
		if errors.Is(err, minecraftremote.ErrTransferArtifactStoreConflict) {
			return MinecraftTransfer{}, nil, ErrMinecraftTransferConflict
		}
		return MinecraftTransfer{}, nil, ErrMinecraftTransferUnavailable
	}
	if !validMinecraftTransferReadChunkLength(transfer, request.Index, chunk) {
		clear(chunk)
		return MinecraftTransfer{}, nil, ErrMinecraftTransferUnavailable
	}
	if err := acceptMinecraftRunnerNonceTx(ctx, tx, transfer.OwnerSubject, request.Proof.RunnerID,
		request.Proof.RequestID, request.Proof.SignedAt, now); err != nil {
		clear(chunk)
		return MinecraftTransfer{}, nil, err
	}
	if err := tx.Commit(); err != nil {
		clear(chunk)
		return MinecraftTransfer{}, nil, errors.New("Minecraft transfer read authorization could not commit")
	}
	return transfer, chunk, nil
}

// CompleteMinecraftTransferDownload records a paired runner's signed
// verification of a complete source-to-runner ciphertext. The private source
// artifact is deleted while the SQLite transaction holds its write lock; the
// terminal state and reservation release commit only after durable removal.
// A retry after deletion but before commit repeats the idempotent removal. A
// retry after commit must report the same immutable transfer bytes.
func (s *Store) CompleteMinecraftTransferDownload(ctx context.Context, artifacts MinecraftTransferArtifactRemover,
	request MinecraftTransferDownloadCompleteRequest, now time.Time) (MinecraftTransfer, bool, error) {
	if artifacts == nil || now.IsZero() || !minecraftTransferIDPattern.MatchString(request.ID) ||
		!validMinecraftRunnerNodeProof(request.Proof) || request.CiphertextBytes == 0 ||
		!minecraftTransferDigestPattern.MatchString(request.CiphertextSHA256) {
		return MinecraftTransfer{}, false, ErrMinecraftTransferUnavailable
	}
	// There is one local HomeOS writer. Serialize completions in-process so a
	// second exact response waits for the terminal row instead of racing a
	// deferred SQLite transaction into SQLITE_BUSY_SNAPSHOT.
	s.minecraftTransferDownloadMu.Lock()
	defer s.minecraftTransferDownloadMu.Unlock()
	now = now.UTC()
	requestDigest := minecraftTransferDownloadRequestDigest(request)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return MinecraftTransfer{}, false, errors.New("Minecraft transfer download completion transaction could not start")
	}
	defer tx.Rollback()
	transfer, err := scanMinecraftTransfer(tx.QueryRowContext(ctx, minecraftTransferSelect+
		` WHERE transfer_id=? AND runner_id=?`, request.ID, request.Proof.RunnerID))
	if errors.Is(err, sql.ErrNoRows) {
		return MinecraftTransfer{}, false, ErrMinecraftTransferNotFound
	}
	if err != nil {
		return MinecraftTransfer{}, false, ErrMinecraftTransferUnavailable
	}
	if transfer.Direction != MinecraftTransferToRunner || transfer.CiphertextBytes != request.CiphertextBytes ||
		transfer.CiphertextSHA256 != request.CiphertextSHA256 {
		return MinecraftTransfer{}, false, ErrMinecraftTransferConflict
	}
	if err := validateMinecraftTransferReservation(ctx, tx, transfer); err != nil {
		return MinecraftTransfer{}, false, err
	}
	runner, err := scanMinecraftRunner(tx.QueryRowContext(ctx, `SELECT runner_id,owner_subject,public_key,signing_key_id,
		recipient_key_id,age_recipient,age_binding_signature,state,paired_at,updated_at
		FROM homeos_minecraft_runners WHERE runner_id=? AND owner_subject=?`, request.Proof.RunnerID, transfer.OwnerSubject))
	if err != nil || runner.ID != request.Proof.RunnerID || runner.OwnerSubject != transfer.OwnerSubject || runner.State != "active" {
		return MinecraftTransfer{}, false, ErrMinecraftTransferConflict
	}
	if transfer.State == MinecraftTransferDownloaded {
		if transfer.downloadRequestID == request.Proof.RequestID && transfer.downloadRequestDigest != requestDigest {
			return MinecraftTransfer{}, false, ErrMinecraftTransferConflict
		}
		if transfer.downloadRequestDigest != requestDigest || transfer.cleanupCompletedAt == nil {
			return MinecraftTransfer{}, false, ErrMinecraftTransferConflict
		}
		if transfer.downloadRequestID != request.Proof.RequestID {
			if err := acceptMinecraftRunnerNonceTx(ctx, tx, transfer.OwnerSubject, request.Proof.RunnerID,
				request.Proof.RequestID, request.Proof.SignedAt, now); err != nil {
				return MinecraftTransfer{}, false, err
			}
			result, err := tx.ExecContext(ctx, `UPDATE minecraft_transfers SET download_request_id=?,download_request_digest=?,updated_at=?
				WHERE transfer_id=? AND state='downloaded' AND download_request_id=?`, request.Proof.RequestID, requestDigest,
				timestamp(now), transfer.ID, transfer.downloadRequestID)
			if err != nil {
				return MinecraftTransfer{}, false, errors.New("Minecraft downloaded transfer retry could not be stored")
			}
			changed, err := result.RowsAffected()
			if err != nil || changed != 1 {
				return MinecraftTransfer{}, false, ErrMinecraftTransferConflict
			}
			transfer, err = scanMinecraftTransfer(tx.QueryRowContext(ctx, minecraftTransferSelect+` WHERE transfer_id=?`, request.ID))
			if err != nil {
				return MinecraftTransfer{}, false, errors.New("Minecraft downloaded transfer retry could not be read")
			}
		}
		if err := tx.Commit(); err != nil {
			return MinecraftTransfer{}, false, errors.New("Minecraft downloaded transfer replay could not commit")
		}
		return transfer, true, nil
	}
	if transfer.State != MinecraftTransferActive {
		return MinecraftTransfer{}, false, ErrMinecraftTransferConflict
	}
	placement, err := scanMinecraftPlacementForOwnerTx(ctx, tx, transfer.OwnerSubject, transfer.ProfileID)
	if err != nil || !minecraftTransferPlacementIsCurrent(transfer, placement) ||
		placement.BackupID != transfer.BackupID || placement.BackupSHA256 != transfer.BackupSHA256 || placement.BackupBytes != transfer.BackupBytes {
		return MinecraftTransfer{}, false, ErrMinecraftTransferConflict
	}
	intent, err := scanMinecraftTransferExportIntent(tx.QueryRowContext(ctx, minecraftTransferExportIntentSelect+
		` WHERE transfer_id=? AND owner_subject=? AND profile_id=?`, transfer.ID, transfer.OwnerSubject, transfer.ProfileID))
	if err != nil || intent.State != MinecraftTransferExportIntentPublished || intent.ExpectedRevision != placement.Revision ||
		!minecraftTransferExportIntentMatchesTransfer(intent, transfer) {
		return MinecraftTransfer{}, false, ErrMinecraftTransferConflict
	}
	manifest, err := decodeCanonicalMinecraftTransferManifest(intent.ManifestJSON)
	if err != nil || !minecraftTransferExportManifestMatchesPlacement(manifest, placement) ||
		!minecraftTransferExportManifestMatchesRunner(manifest, runner) {
		return MinecraftTransfer{}, false, ErrMinecraftTransferConflict
	}
	// This nonce insert acquires SQLite's write lock before external deletion,
	// preventing placement or transfer state from changing during the cleanup.
	if err := acceptMinecraftRunnerNonceTx(ctx, tx, transfer.OwnerSubject, request.Proof.RunnerID,
		request.Proof.RequestID, request.Proof.SignedAt, now); err != nil {
		return MinecraftTransfer{}, false, err
	}
	lockedPlacement, err := scanMinecraftPlacementForOwnerTx(ctx, tx, transfer.OwnerSubject, transfer.ProfileID)
	if err != nil || lockedPlacement.Revision != intent.ExpectedRevision || !minecraftTransferPlacementIsCurrent(transfer, lockedPlacement) ||
		lockedPlacement.BackupID != transfer.BackupID || lockedPlacement.BackupSHA256 != transfer.BackupSHA256 || lockedPlacement.BackupBytes != transfer.BackupBytes ||
		!minecraftTransferExportManifestMatchesPlacement(manifest, lockedPlacement) {
		return MinecraftTransfer{}, false, ErrMinecraftTransferConflict
	}
	if err := artifacts.Remove(transfer.ID); err != nil {
		return MinecraftTransfer{}, false, ErrMinecraftTransferUnavailable
	}
	result, err := tx.ExecContext(ctx, `UPDATE minecraft_transfers SET state='downloaded',updated_at=?,finished_at=?,cleanup_completed_at=?,
		download_request_id=?,download_request_digest=? WHERE transfer_id=? AND owner_subject=? AND runner_id=? AND state='active'
		AND direction='to-runner' AND ciphertext_bytes=? AND ciphertext_sha256=?`, timestamp(now), timestamp(now), timestamp(now),
		request.Proof.RequestID, requestDigest, transfer.ID, transfer.OwnerSubject, transfer.RunnerID, request.CiphertextBytes, request.CiphertextSHA256)
	if err != nil {
		return MinecraftTransfer{}, false, errors.New("Minecraft downloaded transfer state could not be stored")
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		return MinecraftTransfer{}, false, ErrMinecraftTransferConflict
	}
	result, err = tx.ExecContext(ctx, `DELETE FROM minecraft_transfer_reservations WHERE transfer_id=?`, transfer.ID)
	if err != nil {
		return MinecraftTransfer{}, false, errors.New("Minecraft downloaded transfer reservation could not be released")
	}
	changed, err = result.RowsAffected()
	if err != nil || changed != 1 {
		return MinecraftTransfer{}, false, errors.New("Minecraft downloaded transfer reservation is missing")
	}
	transfer, err = scanMinecraftTransfer(tx.QueryRowContext(ctx, minecraftTransferSelect+` WHERE transfer_id=?`, request.ID))
	if err != nil {
		return MinecraftTransfer{}, false, errors.New("Minecraft downloaded transfer could not be read")
	}
	if err := tx.Commit(); err != nil {
		return MinecraftTransfer{}, false, errors.New("Minecraft transfer download completion transaction could not commit")
	}
	return transfer, false, nil
}

func minecraftTransferDownloadRequestDigest(request MinecraftTransferDownloadCompleteRequest) string {
	digest := sha256.Sum256([]byte("homeos:minecraft-transfer.download-complete:v1\x00" + request.ID + "\x00" +
		strconv.FormatUint(request.CiphertextBytes, 10) + "\x00" + request.CiphertextSHA256))
	return hex.EncodeToString(digest[:])
}

func validMinecraftTransferReadChunkLength(transfer MinecraftTransfer, index uint32, chunk []byte) bool {
	if len(chunk) == 0 || uint64(len(chunk)) > minecraftremote.TransferChunkSize || uint64(index) >= transfer.ExpectedChunkCount {
		return false
	}
	offset := uint64(index) * minecraftremote.TransferChunkSize
	if offset >= transfer.CiphertextBytes {
		return false
	}
	expectedBytes := minecraftremote.TransferChunkSize
	if remaining := transfer.CiphertextBytes - offset; remaining < expectedBytes {
		expectedBytes = remaining
	}
	return uint64(len(chunk)) == expectedBytes
}

func (s *Store) recordMinecraftTransferChunkReceipt(ctx context.Context, request MinecraftTransferChunkRequest, now time.Time) (MinecraftTransfer, bool, error) {
	if now.IsZero() || !minecraftTransferIDPattern.MatchString(request.ID) || !validMinecraftRunnerNodeProof(request.Proof) || len(request.Frame) == 0 {
		return MinecraftTransfer{}, false, ErrMinecraftTransferUnavailable
	}
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return MinecraftTransfer{}, false, errors.New("Minecraft transfer chunk transaction could not start")
	}
	defer tx.Rollback()
	transfer, err := scanMinecraftTransfer(tx.QueryRowContext(ctx, minecraftTransferSelect+` WHERE transfer_id=?`, request.ID))
	if errors.Is(err, sql.ErrNoRows) {
		return MinecraftTransfer{}, false, ErrMinecraftTransferNotFound
	}
	if err != nil {
		return MinecraftTransfer{}, false, ErrMinecraftTransferUnavailable
	}
	if transfer.RunnerID != request.Proof.RunnerID || transfer.State == MinecraftTransferAborted {
		return MinecraftTransfer{}, false, ErrMinecraftTransferConflict
	}
	placement, err := scanMinecraftPlacementForOwnerTx(ctx, tx, transfer.OwnerSubject, transfer.ProfileID)
	if err != nil || !minecraftTransferPlacementIsCurrent(transfer, placement) {
		return MinecraftTransfer{}, false, ErrMinecraftTransferConflict
	}
	frame, err := minecraftremote.DecodeTransferChunk(request.Frame, transfer.ID, transfer.CiphertextBytes,
		transfer.CiphertextSHA256, minecraftremote.MaxEncryptedTransferBytes)
	if err != nil {
		return MinecraftTransfer{}, false, ErrMinecraftTransferUnavailable
	}
	if err := acceptMinecraftRunnerNonceTxAllowPaused(ctx, tx, transfer.OwnerSubject, request.Proof.RunnerID,
		request.Proof.RequestID, request.Proof.SignedAt, now, true); err != nil {
		return MinecraftTransfer{}, false, ErrMinecraftTransferUnavailable
	}
	var priorDigest string
	var priorBytes uint64
	err = tx.QueryRowContext(ctx, `SELECT chunk_sha256,chunk_bytes FROM minecraft_transfer_chunks WHERE transfer_id=? AND chunk_index=?`,
		transfer.ID, int64(frame.Index)).Scan(&priorDigest, &priorBytes)
	if err == nil {
		if priorDigest != frame.ChunkSHA256 || priorBytes != uint64(len(frame.Data)) {
			return MinecraftTransfer{}, false, ErrMinecraftTransferConflict
		}
		if err := tx.Commit(); err != nil {
			return MinecraftTransfer{}, false, errors.New("Minecraft transfer chunk replay could not commit")
		}
		return transfer, true, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return MinecraftTransfer{}, false, errors.New("stored Minecraft transfer chunk receipt is invalid")
	}
	if transfer.State != MinecraftTransferActive {
		return MinecraftTransfer{}, false, ErrMinecraftTransferConflict
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO minecraft_transfer_chunks(transfer_id,chunk_index,chunk_sha256,chunk_bytes,received_at)
		VALUES(?,?,?,?,?)`, transfer.ID, int64(frame.Index), frame.ChunkSHA256, len(frame.Data), timestamp(now)); err != nil {
		return MinecraftTransfer{}, false, ErrMinecraftTransferConflict
	}
	result, err := tx.ExecContext(ctx, `UPDATE minecraft_transfers SET received_chunk_count=received_chunk_count+1,received_bytes=received_bytes+?,
		state=CASE WHEN received_chunk_count+1=expected_chunk_count THEN 'receipts-complete' ELSE 'active' END,
		updated_at=?,finished_at=CASE WHEN received_chunk_count+1=expected_chunk_count THEN ? ELSE '' END
		WHERE transfer_id=? AND state='active'`, len(frame.Data), timestamp(now), timestamp(now), transfer.ID)
	if err != nil {
		return MinecraftTransfer{}, false, errors.New("Minecraft transfer journal could not advance")
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		return MinecraftTransfer{}, false, ErrMinecraftTransferConflict
	}
	transfer, err = scanMinecraftTransfer(tx.QueryRowContext(ctx, minecraftTransferSelect+` WHERE transfer_id=?`, request.ID))
	if err != nil {
		return MinecraftTransfer{}, false, errors.New("updated Minecraft transfer journal could not be read")
	}
	if err := tx.Commit(); err != nil {
		return MinecraftTransfer{}, false, errors.New("Minecraft transfer chunk transaction could not commit")
	}
	return transfer, false, nil
}

func (s *Store) GetMinecraftTransfer(ctx context.Context, ownerSubject, profileID, transferID string) (MinecraftTransfer, error) {
	if !validWorkerOwner(ownerSubject) || !minecraftPlacementProfilePattern.MatchString(profileID) || !minecraftTransferIDPattern.MatchString(transferID) {
		return MinecraftTransfer{}, ErrMinecraftTransferNotFound
	}
	transfer, err := scanMinecraftTransfer(s.db.QueryRowContext(ctx, minecraftTransferSelect+
		` WHERE owner_subject=? AND profile_id=? AND transfer_id=?`, ownerSubject, profileID, transferID))
	if errors.Is(err, sql.ErrNoRows) {
		return MinecraftTransfer{}, ErrMinecraftTransferNotFound
	}
	if err != nil {
		return MinecraftTransfer{}, errors.New("stored Minecraft transfer journal is invalid")
	}
	if err := validateMinecraftTransferReservation(ctx, s.db, transfer); err != nil {
		return MinecraftTransfer{}, err
	}
	return transfer, nil
}

// CompleteAbortedMinecraftTransferCleanup records that the private artifact
// store has already removed an aborted transfer and releases its durable
// capacity reservation atomically. Callers must remove the artifact first.
func (s *Store) CompleteAbortedMinecraftTransferCleanup(ctx context.Context, ownerSubject, profileID, transferID string, now time.Time) error {
	if now.IsZero() || !validWorkerOwner(ownerSubject) || !minecraftPlacementProfilePattern.MatchString(profileID) ||
		!minecraftTransferIDPattern.MatchString(transferID) {
		return ErrMinecraftTransferUnavailable
	}
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return errors.New("Minecraft transfer cleanup transaction could not start")
	}
	defer tx.Rollback()
	transfer, err := scanMinecraftTransfer(tx.QueryRowContext(ctx, minecraftTransferSelect+
		` WHERE owner_subject=? AND profile_id=? AND transfer_id=?`, ownerSubject, profileID, transferID))
	if errors.Is(err, sql.ErrNoRows) {
		return ErrMinecraftTransferNotFound
	}
	if err != nil {
		return errors.New("stored Minecraft transfer cleanup state is invalid")
	}
	if transfer.State != MinecraftTransferAborted {
		return ErrMinecraftTransferConflict
	}
	if transfer.cleanupCompletedAt != nil {
		if err := requireMinecraftTransferReservation(ctx, tx, transfer, false); err != nil {
			return err
		}
		if err := tx.Commit(); err != nil {
			return errors.New("Minecraft transfer cleanup replay could not commit")
		}
		return nil
	}
	if err := requireMinecraftTransferReservation(ctx, tx, transfer, true); err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, `UPDATE minecraft_transfers SET cleanup_completed_at=?,updated_at=?
		WHERE transfer_id=? AND owner_subject=? AND profile_id=? AND state='aborted' AND cleanup_completed_at=''`,
		timestamp(now), timestamp(now), transferID, ownerSubject, profileID)
	if err != nil {
		return errors.New("Minecraft transfer cleanup completion could not be stored")
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		return ErrMinecraftTransferConflict
	}
	result, err = tx.ExecContext(ctx, `DELETE FROM minecraft_transfer_reservations WHERE transfer_id=?`, transferID)
	if err != nil {
		return errors.New("Minecraft transfer capacity reservation could not be released")
	}
	changed, err = result.RowsAffected()
	if err != nil || changed != 1 {
		return ErrMinecraftTransferConflict
	}
	if err := tx.Commit(); err != nil {
		return errors.New("Minecraft transfer cleanup transaction could not commit")
	}
	return nil
}

func (s *Store) AbortMinecraftTransfer(ctx context.Context, request MinecraftTransferAbortRequest, now time.Time) (MinecraftTransfer, bool, error) {
	if now.IsZero() || !validMinecraftTransferAbortRequest(request) {
		return MinecraftTransfer{}, false, ErrMinecraftTransferUnavailable
	}
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return MinecraftTransfer{}, false, errors.New("Minecraft transfer abort transaction could not start")
	}
	defer tx.Rollback()
	if err := requireMinecraftPlacementActor(ctx, tx, request.OwnerSubject, request.DeviceID, now); err != nil {
		return MinecraftTransfer{}, false, ErrMinecraftTransferUnavailable
	}
	transfer, err := scanMinecraftTransfer(tx.QueryRowContext(ctx, minecraftTransferSelect+
		` WHERE owner_subject=? AND profile_id=? AND transfer_id=?`, request.OwnerSubject, request.ProfileID, request.TransferID))
	if errors.Is(err, sql.ErrNoRows) {
		return MinecraftTransfer{}, false, ErrMinecraftTransferNotFound
	}
	if err != nil {
		return MinecraftTransfer{}, false, ErrMinecraftTransferUnavailable
	}
	if transfer.State == MinecraftTransferAborted {
		var requestKey, digest string
		if err := tx.QueryRowContext(ctx, `SELECT abort_request_key,abort_request_digest FROM minecraft_transfers WHERE transfer_id=?`, transfer.ID).Scan(&requestKey, &digest); err != nil {
			return MinecraftTransfer{}, false, ErrMinecraftTransferUnavailable
		}
		if requestKey != request.RequestKey || digest != request.RequestDigest {
			return MinecraftTransfer{}, false, ErrMinecraftTransferConflict
		}
		if err := tx.Commit(); err != nil {
			return MinecraftTransfer{}, false, errors.New("Minecraft transfer abort replay could not commit")
		}
		return transfer, true, nil
	}
	placement, err := scanMinecraftPlacementForOwnerTx(ctx, tx, request.OwnerSubject, request.ProfileID)
	if err != nil || !minecraftTransferPlacementIsCurrent(transfer, placement) {
		return MinecraftTransfer{}, false, ErrMinecraftTransferConflict
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM minecraft_transfer_chunks WHERE transfer_id=?`, transfer.ID); err != nil {
		return MinecraftTransfer{}, false, errors.New("Minecraft transfer receipt cleanup could not complete")
	}
	result, err := tx.ExecContext(ctx, `UPDATE minecraft_transfers SET state='aborted',abort_request_id=?,abort_request_key=?,abort_request_digest=?,updated_at=?,finished_at=?
		WHERE transfer_id=? AND owner_subject=? AND state IN ('active','receipts-complete')`, request.RequestID, request.RequestKey,
		request.RequestDigest, timestamp(now), timestamp(now), transfer.ID, request.OwnerSubject)
	if err != nil {
		return MinecraftTransfer{}, false, errors.New("Minecraft transfer abort journal could not advance")
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		return MinecraftTransfer{}, false, ErrMinecraftTransferConflict
	}
	if err := insertAuditTx(ctx, tx, request.Audit); err != nil {
		return MinecraftTransfer{}, false, errors.New("Minecraft transfer abort audit could not be recorded")
	}
	transfer, err = scanMinecraftTransfer(tx.QueryRowContext(ctx, minecraftTransferSelect+` WHERE transfer_id=?`, request.TransferID))
	if err != nil {
		return MinecraftTransfer{}, false, errors.New("aborted Minecraft transfer could not be read")
	}
	if err := tx.Commit(); err != nil {
		return MinecraftTransfer{}, false, errors.New("Minecraft transfer abort transaction could not commit")
	}
	return transfer, false, nil
}

func validMinecraftTransferCreateRequest(request MinecraftTransferCreateRequest) bool {
	if !validWorkerOwner(request.OwnerSubject) || !validRecoveryDeviceID(request.DeviceID) || !validMinecraftRunnerID(request.RunnerID) ||
		!minecraftPlacementProfilePattern.MatchString(request.ProfileID) || !minecraftTransferIDPattern.MatchString(request.TransferID) ||
		!minecraftTransferIDPattern.MatchString(request.ManifestID) || !minecraftTransferDigestPattern.MatchString(request.ManifestSHA256) ||
		!minecraftTransferIDPattern.MatchString(request.PlacementJobID) || !validMinecraftPlacementJobKind(minecraftremote.PlacementJobKind(request.PlacementJobKind)) ||
		!minecraftTransferIDPattern.MatchString(request.BackupID) || !minecraftTransferDigestPattern.MatchString(request.BackupSHA256) ||
		request.BackupBytes == 0 || request.BackupBytes > uint64(minecraftremote.MaxTransferArchiveBytes) ||
		!minecraftTransferDigestPattern.MatchString(request.CiphertextSHA256) || request.CiphertextBytes == 0 ||
		request.CiphertextBytes > uint64(minecraftremote.MaxEncryptedTransferBytes) || request.ExpectedRevision == 0 || request.WorkloadEpoch == 0 ||
		!validWorkerText(request.RequestID, 128) || !validDataRetentionRequestKey(request.RequestKey) || !validWorkerCodeHash(request.RequestDigest) ||
		request.Audit.ActorSubject != request.OwnerSubject || request.Audit.DeviceID != request.DeviceID || request.Audit.RequestID != request.RequestID ||
		request.Audit.Action != "minecraft.transfer.create" || request.Audit.Target != request.TransferID || request.Audit.Result != "success" {
		return false
	}
	if request.Direction == MinecraftTransferToRunner {
		return request.PlacementJobKind == string(minecraftremote.JobOffload) && request.ExportJobID == ""
	}
	return request.Direction == MinecraftTransferFromRunner && request.PlacementJobKind == string(minecraftremote.JobReturn) &&
		minecraftTransferIDPattern.MatchString(request.ExportJobID)
}

func validMinecraftTransferAbortRequest(request MinecraftTransferAbortRequest) bool {
	return validWorkerOwner(request.OwnerSubject) && validRecoveryDeviceID(request.DeviceID) &&
		minecraftPlacementProfilePattern.MatchString(request.ProfileID) && minecraftTransferIDPattern.MatchString(request.TransferID) &&
		validWorkerText(request.RequestID, 128) && validDataRetentionRequestKey(request.RequestKey) && validWorkerCodeHash(request.RequestDigest) &&
		request.Audit.ActorSubject == request.OwnerSubject && request.Audit.DeviceID == request.DeviceID && request.Audit.RequestID == request.RequestID &&
		request.Audit.Action == "minecraft.transfer.abort" && request.Audit.Target == request.TransferID && request.Audit.Result == "success"
}

func minecraftTransferMatchesCreateRequest(transfer MinecraftTransfer, request MinecraftTransferCreateRequest) bool {
	return transfer.requestKey == request.RequestKey && transfer.requestDigest == request.RequestDigest &&
		transfer.ID == request.TransferID && transfer.OwnerSubject == request.OwnerSubject && transfer.RunnerID == request.RunnerID &&
		transfer.ProfileID == request.ProfileID && transfer.PlacementJobID == request.PlacementJobID && transfer.PlacementJobKind == request.PlacementJobKind &&
		transfer.ExportJobID == request.ExportJobID &&
		transfer.WorkloadEpoch == request.WorkloadEpoch && transfer.Direction == request.Direction && transfer.ManifestID == request.ManifestID &&
		transfer.ManifestSHA256 == request.ManifestSHA256 && transfer.BackupID == request.BackupID && transfer.BackupSHA256 == request.BackupSHA256 &&
		transfer.BackupBytes == request.BackupBytes && transfer.CiphertextSHA256 == request.CiphertextSHA256 &&
		transfer.CiphertextBytes == request.CiphertextBytes
}

func minecraftTransferReturnBackupMatches(ctx context.Context, tx *sql.Tx, request MinecraftTransferCreateRequest) bool {
	job, err := scanMinecraftRemoteJob(tx.QueryRowContext(ctx, minecraftRemoteJobSelect+` WHERE job_id=?`, request.ExportJobID))
	if err != nil || job.ownerSubject != request.OwnerSubject || job.RunnerID != request.RunnerID || job.ProfileID != request.ProfileID ||
		job.Kind != MinecraftRemoteJobBackupExport || job.State != MinecraftRemoteJobSucceeded || job.Result.Code != "ok" ||
		job.PlacementJobID != request.PlacementJobID || job.PlacementJobKind != minecraftremote.JobReturn ||
		job.PlacementPhase != minecraftremote.PhaseStagingReturn || job.PlacementRevision != request.ExpectedRevision ||
		job.WorkloadEpoch != request.WorkloadEpoch || job.Result.BackupID != request.BackupID ||
		job.Result.BackupSHA256 != request.BackupSHA256 || job.Result.BackupBytes != request.BackupBytes {
		return false
	}
	return true
}

func minecraftTransferPlacementIsCurrent(transfer MinecraftTransfer, placement minecraftremote.Placement) bool {
	if placement.ProfileID != transfer.ProfileID || placement.JobID != transfer.PlacementJobID || placement.TargetID != transfer.RunnerID ||
		string(placement.JobKind) != transfer.PlacementJobKind || placement.Epoch != transfer.WorkloadEpoch ||
		placement.RuntimeState != minecraftremote.RuntimeStopped || placement.PendingLocation != "" {
		return false
	}
	switch transfer.Direction {
	case MinecraftTransferToRunner:
		return placement.JobKind == minecraftremote.JobOffload && placement.Phase == minecraftremote.PhaseStagingTarget &&
			placement.ActiveLocation == minecraftremote.LocationLocal
	case MinecraftTransferFromRunner:
		return placement.JobKind == minecraftremote.JobReturn && placement.Phase == minecraftremote.PhaseStagingReturn &&
			placement.ActiveLocation == minecraftremote.LocationRemote
	default:
		return false
	}
}

const minecraftTransferSelect = `SELECT transfer_id,owner_subject,runner_id,profile_id,placement_job_id,placement_job_kind,export_job_id,workload_epoch,direction,
	manifest_id,manifest_sha256,backup_id,backup_sha256,backup_bytes,ciphertext_sha256,ciphertext_bytes,expected_chunk_count,
	received_chunk_count,received_bytes,state,request_key,request_digest,created_at,updated_at,finished_at,cleanup_completed_at,
	download_request_id,download_request_digest FROM minecraft_transfers`

type minecraftTransferScanner interface{ Scan(...any) error }

func scanMinecraftTransfer(row minecraftTransferScanner) (MinecraftTransfer, error) {
	var transfer MinecraftTransfer
	var direction, state, createdAt, updatedAt, finishedAt, cleanupCompletedAt string
	if err := row.Scan(&transfer.ID, &transfer.OwnerSubject, &transfer.RunnerID, &transfer.ProfileID, &transfer.PlacementJobID,
		&transfer.PlacementJobKind, &transfer.ExportJobID, &transfer.WorkloadEpoch, &direction, &transfer.ManifestID, &transfer.ManifestSHA256,
		&transfer.BackupID, &transfer.BackupSHA256, &transfer.BackupBytes, &transfer.CiphertextSHA256, &transfer.CiphertextBytes,
		&transfer.ExpectedChunkCount, &transfer.ReceivedChunkCount, &transfer.ReceivedBytes, &state, &transfer.requestKey, &transfer.requestDigest,
		&createdAt, &updatedAt, &finishedAt, &cleanupCompletedAt, &transfer.downloadRequestID, &transfer.downloadRequestDigest); err != nil {
		return MinecraftTransfer{}, err
	}
	transfer.Direction = MinecraftTransferDirection(direction)
	transfer.State = MinecraftTransferState(state)
	transfer.CleanupRequired = transfer.State == MinecraftTransferAborted && cleanupCompletedAt == ""
	var err error
	transfer.CreatedAt, err = parseTimestamp(createdAt)
	if err != nil {
		return MinecraftTransfer{}, errors.New("stored Minecraft transfer creation timestamp is invalid")
	}
	transfer.UpdatedAt, err = parseTimestamp(updatedAt)
	if err != nil {
		return MinecraftTransfer{}, errors.New("stored Minecraft transfer update timestamp is invalid")
	}
	if finishedAt != "" {
		parsed, err := parseTimestamp(finishedAt)
		if err != nil {
			return MinecraftTransfer{}, errors.New("stored Minecraft transfer finish timestamp is invalid")
		}
		transfer.FinishedAt = &parsed
	}
	if cleanupCompletedAt != "" {
		parsed, err := parseTimestamp(cleanupCompletedAt)
		if err != nil {
			return MinecraftTransfer{}, errors.New("stored Minecraft transfer cleanup timestamp is invalid")
		}
		transfer.cleanupCompletedAt = &parsed
	}
	if !minecraftTransferIDPattern.MatchString(transfer.ID) || !validWorkerOwner(transfer.OwnerSubject) || !validMinecraftRunnerID(transfer.RunnerID) ||
		!minecraftPlacementProfilePattern.MatchString(transfer.ProfileID) || !minecraftTransferIDPattern.MatchString(transfer.PlacementJobID) ||
		transfer.PlacementJobKind != string(minecraftremote.JobOffload) && transfer.PlacementJobKind != string(minecraftremote.JobReturn) ||
		transfer.WorkloadEpoch == 0 || transfer.Direction != MinecraftTransferToRunner && transfer.Direction != MinecraftTransferFromRunner ||
		!validDataRetentionRequestKey(transfer.requestKey) || !validWorkerCodeHash(transfer.requestDigest) ||
		transfer.Direction == MinecraftTransferToRunner && transfer.ExportJobID != "" ||
		transfer.Direction == MinecraftTransferFromRunner && !minecraftTransferIDPattern.MatchString(transfer.ExportJobID) ||
		!minecraftTransferIDPattern.MatchString(transfer.ManifestID) || !minecraftTransferDigestPattern.MatchString(transfer.ManifestSHA256) ||
		!minecraftTransferIDPattern.MatchString(transfer.BackupID) || !minecraftTransferDigestPattern.MatchString(transfer.BackupSHA256) ||
		transfer.BackupBytes == 0 || transfer.BackupBytes > uint64(minecraftremote.MaxTransferArchiveBytes) ||
		!minecraftTransferDigestPattern.MatchString(transfer.CiphertextSHA256) || transfer.CiphertextBytes == 0 ||
		transfer.CiphertextBytes > uint64(minecraftremote.MaxEncryptedTransferBytes) || transfer.ExpectedChunkCount == 0 ||
		transfer.ExpectedChunkCount != (transfer.CiphertextBytes+uint64(minecraftremote.TransferChunkSize)-1)/uint64(minecraftremote.TransferChunkSize) ||
		transfer.ReceivedChunkCount > transfer.ExpectedChunkCount || transfer.ReceivedBytes > transfer.CiphertextBytes ||
		transfer.State != MinecraftTransferActive && transfer.State != MinecraftTransferReceiptsComplete &&
			transfer.State != MinecraftTransferAborted && transfer.State != MinecraftTransferDownloaded ||
		transfer.State != MinecraftTransferAborted && transfer.State != MinecraftTransferDownloaded && transfer.cleanupCompletedAt != nil {
		return MinecraftTransfer{}, errors.New("stored Minecraft transfer metadata is invalid")
	}
	if (transfer.State == MinecraftTransferActive && (transfer.FinishedAt != nil || transfer.ReceivedChunkCount >= transfer.ExpectedChunkCount || transfer.ReceivedBytes >= transfer.CiphertextBytes ||
		transfer.downloadRequestID != "" || transfer.downloadRequestDigest != "")) ||
		(transfer.State == MinecraftTransferReceiptsComplete && (transfer.FinishedAt == nil || transfer.ReceivedChunkCount != transfer.ExpectedChunkCount ||
			transfer.ReceivedBytes != transfer.CiphertextBytes || transfer.downloadRequestID != "" || transfer.downloadRequestDigest != "")) ||
		(transfer.State == MinecraftTransferAborted && (transfer.FinishedAt == nil || transfer.downloadRequestID != "" || transfer.downloadRequestDigest != "")) ||
		(transfer.State == MinecraftTransferDownloaded && (transfer.Direction != MinecraftTransferToRunner || transfer.ReceivedChunkCount != 0 || transfer.ReceivedBytes != 0 || transfer.FinishedAt == nil ||
			transfer.cleanupCompletedAt == nil || !validWorkerText(transfer.downloadRequestID, 128) || !validWorkerCodeHash(transfer.downloadRequestDigest) ||
			transfer.downloadRequestDigest != minecraftTransferDownloadRequestDigest(MinecraftTransferDownloadCompleteRequest{
				ID: transfer.ID, CiphertextBytes: transfer.CiphertextBytes, CiphertextSHA256: transfer.CiphertextSHA256}))) {
		return MinecraftTransfer{}, errors.New("stored Minecraft transfer state is inconsistent")
	}
	return transfer, nil
}

func minecraftTransferReservationBytes(ciphertextBytes uint64) (int64, bool) {
	if ciphertextBytes == 0 || ciphertextBytes > uint64(math.MaxInt64)/2 {
		return 0, false
	}
	reserved := ciphertextBytes * 2
	if reserved > MaxMinecraftTransferReservationBytes {
		return 0, false
	}
	return int64(reserved), true
}

func validateMinecraftTransferReservation(ctx context.Context, queryer interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, transfer MinecraftTransfer) error {
	required := transfer.State == MinecraftTransferActive || transfer.State == MinecraftTransferReceiptsComplete ||
		transfer.State == MinecraftTransferAborted && transfer.CleanupRequired
	return requireMinecraftTransferReservation(ctx, queryer, transfer, required)
}

func requireMinecraftTransferReservation(ctx context.Context, queryer interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, transfer MinecraftTransfer, required bool) error {
	var reserved int64
	err := queryer.QueryRowContext(ctx, `SELECT reserved_bytes FROM minecraft_transfer_reservations WHERE transfer_id=?`, transfer.ID).Scan(&reserved)
	if errors.Is(err, sql.ErrNoRows) {
		if required {
			return errors.New("Minecraft transfer capacity reservation is missing")
		}
		return nil
	}
	if err != nil {
		return errors.New("Minecraft transfer capacity reservation is invalid")
	}
	expected, ok := minecraftTransferReservationBytes(transfer.CiphertextBytes)
	if !required || !ok || reserved != expected {
		return errors.New("Minecraft transfer capacity reservation is inconsistent")
	}
	return nil
}

func scanMinecraftPlacementForTransfer(ctx context.Context, tx *sql.Tx, request MinecraftTransferCreateRequest) (minecraftremote.Placement, error) {
	return scanMinecraftPlacementForOwnerTx(ctx, tx, request.OwnerSubject, request.ProfileID)
}
