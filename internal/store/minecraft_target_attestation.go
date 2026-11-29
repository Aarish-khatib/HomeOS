package store

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"regexp"
	"time"
)

var (
	ErrMinecraftTargetAttestationUnavailable = errors.New("Minecraft target attestation key is unavailable")
	ErrMinecraftTargetAttestationConflict    = errors.New("Minecraft target attestation key request conflicts")
	ErrMinecraftTargetAttestationActive      = errors.New("Minecraft target attestation key cannot rotate during active work")
	minecraftTargetAttestationDigestPattern  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type MinecraftTargetAttestationKey struct {
	OwnerSubject string
	RunnerID     string
	PublicKey    ed25519.PublicKey
	KeyID        string
	Fingerprint  string
	DeviceID     string
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

type MinecraftTargetAttestationKeyRequest struct {
	OwnerSubject        string
	DeviceID            string
	RunnerID            string
	PublicKey           ed25519.PublicKey
	Fingerprint         string
	Confirmation        string
	ExpectedKeyID       string
	ExpectedFingerprint string
	RequestKey          string
	RequestDigest       string
	Now                 time.Time
	Audit               AuditEvent
}

func MinecraftTargetAttestationKeyID(publicKey ed25519.PublicKey) string {
	digest := sha256.Sum256(publicKey)
	return hex.EncodeToString(digest[:])
}

func MinecraftTargetAttestationFingerprint(publicKey ed25519.PublicKey) string {
	return "SHA256:" + MinecraftTargetAttestationKeyID(publicKey)
}

// PinMinecraftTargetAttestationKey installs an initial trust pin for one active,
// owner-bound runner. A request key is durable and can only replay the same
// digest and result. Replacing a pin is handled by RotateMinecraftTargetAttestationKey.
func (s *Store) PinMinecraftTargetAttestationKey(ctx context.Context, request MinecraftTargetAttestationKeyRequest) (MinecraftTargetAttestationKey, bool, error) {
	if !validMinecraftTargetAttestationRequest(request, "pin") ||
		request.Fingerprint != MinecraftTargetAttestationFingerprint(request.PublicKey) ||
		request.Confirmation != "PIN "+request.RunnerID+" "+request.Fingerprint {
		return MinecraftTargetAttestationKey{}, false, ErrMinecraftTargetAttestationUnavailable
	}
	return s.mutateMinecraftTargetAttestationKey(ctx, request, "pin")
}

// RotateMinecraftTargetAttestationKey replaces a pinned target public key only
// when the caller names the exact old fingerprint and separately confirms the
// exact old-to-new transition. Active placement workflows and transfers fence it.
func (s *Store) RotateMinecraftTargetAttestationKey(ctx context.Context, request MinecraftTargetAttestationKeyRequest) (MinecraftTargetAttestationKey, bool, error) {
	if !validMinecraftTargetAttestationRequest(request, "rotate") ||
		request.Fingerprint != MinecraftTargetAttestationFingerprint(request.PublicKey) ||
		!minecraftTargetAttestationDigestPattern.MatchString(request.ExpectedKeyID) ||
		request.ExpectedKeyID == MinecraftTargetAttestationKeyID(request.PublicKey) ||
		request.ExpectedFingerprint != "SHA256:"+request.ExpectedKeyID ||
		request.Confirmation != "ROTATE "+request.RunnerID+" "+request.ExpectedFingerprint+" TO "+request.Fingerprint {
		return MinecraftTargetAttestationKey{}, false, ErrMinecraftTargetAttestationUnavailable
	}
	return s.mutateMinecraftTargetAttestationKey(ctx, request, "rotate")
}

func (s *Store) GetMinecraftTargetAttestationKey(ctx context.Context, ownerSubject, runnerID string) (MinecraftTargetAttestationKey, error) {
	if !validWorkerOwner(ownerSubject) || !validMinecraftRunnerID(runnerID) {
		return MinecraftTargetAttestationKey{}, ErrMinecraftTargetAttestationUnavailable
	}
	var result MinecraftTargetAttestationKey
	var created, updated string
	err := s.db.QueryRowContext(ctx, `SELECT owner_subject,runner_id,public_key,key_id,fingerprint,pinned_by_device,created_at,updated_at
		FROM minecraft_target_attestation_keys WHERE owner_subject=? AND runner_id=?`, ownerSubject, runnerID).
		Scan(&result.OwnerSubject, &result.RunnerID, &result.PublicKey, &result.KeyID, &result.Fingerprint, &result.DeviceID, &created, &updated)
	if err != nil {
		return MinecraftTargetAttestationKey{}, ErrMinecraftTargetAttestationUnavailable
	}
	result.CreatedAt, err = time.Parse(time.RFC3339Nano, created)
	if err != nil {
		return MinecraftTargetAttestationKey{}, ErrMinecraftTargetAttestationUnavailable
	}
	result.UpdatedAt, err = time.Parse(time.RFC3339Nano, updated)
	if err != nil || len(result.PublicKey) != ed25519.PublicKeySize || MinecraftTargetAttestationKeyID(result.PublicKey) != result.KeyID {
		return MinecraftTargetAttestationKey{}, ErrMinecraftTargetAttestationUnavailable
	}
	return result, nil
}

func validMinecraftTargetAttestationRequest(request MinecraftTargetAttestationKeyRequest, operation string) bool {
	return validWorkerOwner(request.OwnerSubject) && validRecoveryDeviceID(request.DeviceID) && validMinecraftRunnerID(request.RunnerID) &&
		len(request.PublicKey) == ed25519.PublicKeySize && request.Fingerprint == MinecraftTargetAttestationFingerprint(request.PublicKey) &&
		validDataRetentionRequestKey(request.RequestKey) && minecraftTargetAttestationDigestPattern.MatchString(request.RequestDigest) &&
		!request.Now.IsZero() && request.Audit.RequestID != "" && request.Audit.ActorSubject == request.OwnerSubject &&
		request.Audit.DeviceID == request.DeviceID && request.Audit.Target == request.RunnerID && request.Audit.Result == "success" &&
		request.Audit.Action == "minecraft.target_attestation_key."+operation
}

func (s *Store) mutateMinecraftTargetAttestationKey(ctx context.Context, request MinecraftTargetAttestationKeyRequest, operation string) (MinecraftTargetAttestationKey, bool, error) {
	now := request.Now.UTC()
	keyID := MinecraftTargetAttestationKeyID(request.PublicKey)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return MinecraftTargetAttestationKey{}, false, ErrMinecraftTargetAttestationUnavailable
	}
	defer tx.Rollback()
	if err := requireMinecraftPlacementActor(ctx, tx, request.OwnerSubject, request.DeviceID, now); err != nil {
		return MinecraftTargetAttestationKey{}, false, ErrMinecraftTargetAttestationUnavailable
	}
	if err := requireMinecraftPlacementTarget(ctx, tx, request.OwnerSubject, request.RunnerID); err != nil {
		return MinecraftTargetAttestationKey{}, false, err
	}
	var oldDigest, oldOperation, oldKeyID, oldFingerprint, oldPinned, oldUpdated string
	err = tx.QueryRowContext(ctx, `SELECT request_digest,operation,key_id,fingerprint,pinned_at,updated_at
		FROM minecraft_target_attestation_key_requests WHERE owner_subject=? AND runner_id=? AND request_key=?`,
		request.OwnerSubject, request.RunnerID, request.RequestKey).Scan(&oldDigest, &oldOperation, &oldKeyID, &oldFingerprint, &oldPinned, &oldUpdated)
	if err == nil {
		if oldDigest != request.RequestDigest || oldOperation != operation || oldKeyID != keyID || oldFingerprint != request.Fingerprint {
			return MinecraftTargetAttestationKey{}, false, ErrMinecraftTargetAttestationConflict
		}
		created, parseErr := time.Parse(time.RFC3339Nano, oldPinned)
		updated, updateErr := time.Parse(time.RFC3339Nano, oldUpdated)
		if parseErr != nil || updateErr != nil {
			return MinecraftTargetAttestationKey{}, false, ErrMinecraftTargetAttestationUnavailable
		}
		result := MinecraftTargetAttestationKey{OwnerSubject: request.OwnerSubject, RunnerID: request.RunnerID,
			KeyID: oldKeyID, Fingerprint: oldFingerprint, DeviceID: request.DeviceID, CreatedAt: created, UpdatedAt: updated}
		if err := tx.Commit(); err != nil {
			return MinecraftTargetAttestationKey{}, false, ErrMinecraftTargetAttestationUnavailable
		}
		return result, true, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return MinecraftTargetAttestationKey{}, false, ErrMinecraftTargetAttestationUnavailable
	}
	var currentKeyID, currentFingerprint string
	var currentExists bool
	err = tx.QueryRowContext(ctx, `SELECT key_id,fingerprint FROM minecraft_target_attestation_keys WHERE owner_subject=? AND runner_id=?`,
		request.OwnerSubject, request.RunnerID).Scan(&currentKeyID, &currentFingerprint)
	if errors.Is(err, sql.ErrNoRows) {
		currentExists = false
	} else if err != nil {
		return MinecraftTargetAttestationKey{}, false, ErrMinecraftTargetAttestationUnavailable
	} else {
		currentExists = true
	}
	if operation == "pin" && currentExists && currentKeyID != keyID || operation == "rotate" && (!currentExists || currentKeyID != request.ExpectedKeyID || currentFingerprint != request.ExpectedFingerprint) {
		return MinecraftTargetAttestationKey{}, false, ErrMinecraftTargetAttestationConflict
	}
	var pinnedAt, updatedAt time.Time
	if operation == "rotate" {
		var activePlacement, activeTransfer int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM homeos_minecraft_placements
			WHERE owner_subject=? AND target_id=? AND phase<>'idle'`, request.OwnerSubject, request.RunnerID).Scan(&activePlacement); err != nil {
			return MinecraftTargetAttestationKey{}, false, ErrMinecraftTargetAttestationUnavailable
		}
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM minecraft_transfers
			WHERE owner_subject=? AND runner_id=? AND state IN ('active','receipts-complete','downloaded')`,
			request.OwnerSubject, request.RunnerID).Scan(&activeTransfer); err != nil {
			return MinecraftTargetAttestationKey{}, false, ErrMinecraftTargetAttestationUnavailable
		}
		if activePlacement != 0 || activeTransfer != 0 {
			return MinecraftTargetAttestationKey{}, false, ErrMinecraftTargetAttestationActive
		}
		pinnedAt = now
		updatedAt = now
	} else if currentExists {
		var created, updated string
		if err := tx.QueryRowContext(ctx, `SELECT created_at,updated_at FROM minecraft_target_attestation_keys WHERE owner_subject=? AND runner_id=?`,
			request.OwnerSubject, request.RunnerID).Scan(&created, &updated); err != nil {
			return MinecraftTargetAttestationKey{}, false, ErrMinecraftTargetAttestationUnavailable
		}
		pinnedAt, err = time.Parse(time.RFC3339Nano, created)
		if err != nil {
			return MinecraftTargetAttestationKey{}, false, ErrMinecraftTargetAttestationUnavailable
		}
		updatedAt, err = time.Parse(time.RFC3339Nano, updated)
		if err != nil {
			return MinecraftTargetAttestationKey{}, false, ErrMinecraftTargetAttestationUnavailable
		}
	} else {
		pinnedAt = now
		updatedAt = now
	}
	stamp := timestamp(now)
	if operation == "pin" && !currentExists {
		_, err = tx.ExecContext(ctx, `INSERT INTO minecraft_target_attestation_keys(owner_subject,runner_id,public_key,key_id,fingerprint,pinned_by_device,created_at,updated_at)
			VALUES(?,?,?,?,?,?,?,?)`, request.OwnerSubject, request.RunnerID, []byte(request.PublicKey), keyID, request.Fingerprint, request.DeviceID, stamp, stamp)
	} else if operation == "rotate" {
		_, err = tx.ExecContext(ctx, `UPDATE minecraft_target_attestation_keys SET public_key=?,key_id=?,fingerprint=?,pinned_by_device=?,updated_at=?
			WHERE owner_subject=? AND runner_id=? AND key_id=?`, []byte(request.PublicKey), keyID, request.Fingerprint, request.DeviceID,
			stamp, request.OwnerSubject, request.RunnerID, request.ExpectedKeyID)
	}
	if err != nil {
		return MinecraftTargetAttestationKey{}, false, ErrMinecraftTargetAttestationConflict
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO minecraft_target_attestation_key_requests(owner_subject,runner_id,request_key,request_digest,operation,key_id,fingerprint,pinned_at,updated_at,created_at)
		VALUES(?,?,?,?,?,?,?,?,?,?)`, request.OwnerSubject, request.RunnerID, request.RequestKey, request.RequestDigest, operation, keyID,
		request.Fingerprint, timestamp(pinnedAt), timestamp(updatedAt), stamp); err != nil {
		return MinecraftTargetAttestationKey{}, false, ErrMinecraftTargetAttestationConflict
	}
	if err := insertAuditTx(ctx, tx, request.Audit); err != nil {
		return MinecraftTargetAttestationKey{}, false, ErrMinecraftTargetAttestationUnavailable
	}
	if err := tx.Commit(); err != nil {
		return MinecraftTargetAttestationKey{}, false, ErrMinecraftTargetAttestationUnavailable
	}
	return MinecraftTargetAttestationKey{OwnerSubject: request.OwnerSubject, RunnerID: request.RunnerID,
		PublicKey: append(ed25519.PublicKey(nil), request.PublicKey...), KeyID: keyID, Fingerprint: request.Fingerprint,
		DeviceID: request.DeviceID, CreatedAt: pinnedAt, UpdatedAt: updatedAt}, false, nil
}
