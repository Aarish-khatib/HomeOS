package store

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"
	"time"

	minecraftremote "homeos/internal/minecraft/remote"
)

var (
	ErrMinecraftRunnerUnavailable = errors.New("Minecraft runner is unavailable")
	ErrMinecraftRunnerExists      = errors.New("Minecraft runner already exists")
	ErrMinecraftRunnerConflict    = errors.New("Minecraft runner state transition is not allowed")
	ErrMinecraftRunnerLimit       = errors.New("Minecraft runner limit is reached")
	ErrMinecraftRunnerNonceReplay = errors.New("Minecraft runner request nonce was already accepted")
	ErrMinecraftRunnerNonceLimit  = errors.New("Minecraft runner request nonce limit is reached")
)

const (
	MinecraftRunnerPairingLifetime        = 10 * time.Minute
	MaxMinecraftRunnersPerOwner           = 32
	MaxMinecraftRunnerPairingsPerOwner    = 8
	MaxMinecraftRunnerNoncesPerTarget     = 4096
	minecraftRunnerNonceBoundaryRetention = time.Second
)

var (
	minecraftRunnerIDPattern            = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
	minecraftRunnerChallengeIDPattern   = regexp.MustCompile(`^[0-9a-f]{32}$`)
	minecraftRunnerChallengeHashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// MinecraftRunner is a registered remote Minecraft runner. PublicKey and
// AgeBinding contain public material only. The age private identity and the
// plaintext pairing code are never stored or returned by the repository.
type MinecraftRunner struct {
	ID                  string                              `json:"runnerId"`
	OwnerSubject        string                              `json:"-"`
	PublicKey           ed25519.PublicKey                   `json:"-"`
	SigningKeyID        string                              `json:"signingKeyId"`
	AgeBinding          minecraftremote.AgeRecipientBinding `json:"ageBinding"`
	AgeBindingSignature string                              `json:"-"`
	State               string                              `json:"state"`
	PairedAt            time.Time                           `json:"pairedAt"`
	UpdatedAt           time.Time                           `json:"updatedAt"`
}

// MinecraftRunnerListItem is the bounded owner-facing inventory projection.
// It contains only public runner metadata and deliberately omits owner
// subjects, request-signing material, and all age identities.
type MinecraftRunnerListItem struct {
	RunnerID                  string                              `json:"runnerId"`
	State                     string                              `json:"state"`
	SigningKeyID              string                              `json:"signingKeyId"`
	AgeBinding                minecraftremote.AgeRecipientBinding `json:"ageBinding"`
	PairedAt                  time.Time                           `json:"pairedAt"`
	UpdatedAt                 time.Time                           `json:"updatedAt"`
	RunnerVersion             string                              `json:"runnerVersion,omitempty"`
	Platform                  string                              `json:"platform,omitempty"`
	HearthsideVersion         string                              `json:"hearthsideVersion,omitempty"`
	Capabilities              []string                            `json:"capabilities,omitempty"`
	LastHeartbeatAt           *time.Time                          `json:"lastHeartbeatAt,omitempty"`
	LastObservedAt            *time.Time                          `json:"lastObservedAt,omitempty"`
	LastReportedProfileID     string                              `json:"lastReportedProfileId,omitempty"`
	LastReportedRuntimeState  string                              `json:"lastReportedRuntimeState,omitempty"`
	LastReportedHealthState   string                              `json:"lastReportedHealthState,omitempty"`
	LastReportedWorkloadEpoch uint64                              `json:"lastReportedWorkloadEpoch,omitempty"`
}

// MinecraftRunnerAuthentication is an internal authentication lookup result.
// Its fields cannot be serialized accidentally; it contains only public key
// material and the active runner's owner/state binding, never an age identity.
type MinecraftRunnerAuthentication struct {
	RunnerID     string                              `json:"-"`
	OwnerSubject string                              `json:"-"`
	PublicKey    ed25519.PublicKey                   `json:"-"`
	SigningKeyID string                              `json:"-"`
	AgeBinding   minecraftremote.AgeRecipientBinding `json:"-"`
	State        string                              `json:"-"`
}

// MinecraftRunnerRegistration contains the public signing key and its
// signature over the runner's age recipient binding. OwnerSubject is omitted:
// redemption derives ownership only from the stored pairing record.
type MinecraftRunnerRegistration struct {
	ID                  string
	PublicKey           ed25519.PublicKey
	AgeBinding          minecraftremote.AgeRecipientBinding
	AgeBindingSignature string
}

// MinecraftRunnerPairing is safe pairing metadata. CodeHash is deliberately
// absent; callers receive the plaintext code only from the API that generated
// it, and the repository persists only its SHA-256 digest.
type MinecraftRunnerPairing struct {
	RunnerID     string     `json:"runnerId"`
	OwnerSubject string     `json:"-"`
	CreatedAt    time.Time  `json:"createdAt"`
	ExpiresAt    time.Time  `json:"expiresAt"`
	ConsumedAt   *time.Time `json:"consumedAt,omitempty"`
}

// IssueMinecraftRunnerPairing creates or replaces one live code for a runner
// ID. codeHash must be the lowercase SHA-256 hex digest of the random opaque
// code. The transaction checks the active OIDC owner, inventory limits, and
// audit record before committing.
func (s *Store) IssueMinecraftRunnerPairing(ctx context.Context, ownerSubject, runnerID, codeHash string, expiresAt, now time.Time, event AuditEvent) (MinecraftRunnerPairing, error) {
	if !validWorkerOwner(ownerSubject) || !validMinecraftRunnerID(runnerID) || !validWorkerCodeHash(codeHash) || now.IsZero() ||
		!validWorkerAudit(event, ownerSubject, runnerID) || event.Action != "minecraft.runner.pairing.issue" {
		return MinecraftRunnerPairing{}, ErrMinecraftRunnerUnavailable
	}
	now = now.UTC()
	expiresAt = expiresAt.UTC()
	if !expiresAt.After(now) || expiresAt.After(now.Add(MinecraftRunnerPairingLifetime)) {
		return MinecraftRunnerPairing{}, ErrMinecraftRunnerUnavailable
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return MinecraftRunnerPairing{}, errors.New("Minecraft runner pairing transaction could not start")
	}
	defer tx.Rollback()
	// Take SQLite's write reservation before reading the owner and cap state so
	// concurrent issuance cannot oversubscribe the household limits.
	if _, err := tx.ExecContext(ctx, `DELETE FROM minecraft_runner_pairings WHERE consumed_at='' AND expires_at<=?`, timestamp(now)); err != nil {
		return MinecraftRunnerPairing{}, errors.New("expired Minecraft runner pairings could not be pruned")
	}
	if active, ownerErr := hasActiveWorkerOwner(ctx, tx, ownerSubject, now); ownerErr != nil || !active {
		return MinecraftRunnerPairing{}, ErrMinecraftRunnerUnavailable
	}
	var registered int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM homeos_minecraft_runners WHERE owner_subject=?`, ownerSubject).Scan(&registered); err != nil {
		return MinecraftRunnerPairing{}, errors.New("Minecraft runner inventory limit could not be checked")
	}
	var registeredID int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM homeos_minecraft_runners WHERE runner_id=?`, runnerID).Scan(&registeredID); err != nil {
		return MinecraftRunnerPairing{}, errors.New("Minecraft runner ID could not be checked")
	}
	if registeredID != 0 {
		return MinecraftRunnerPairing{}, ErrMinecraftRunnerExists
	}
	var previousOwner string
	previousErr := tx.QueryRowContext(ctx, `SELECT owner_subject FROM minecraft_runner_pairings WHERE runner_id=?`, runnerID).Scan(&previousOwner)
	if previousErr != nil && !errors.Is(previousErr, sql.ErrNoRows) {
		return MinecraftRunnerPairing{}, errors.New("previous Minecraft runner pairing could not be checked")
	}
	if previousErr == nil && previousOwner != ownerSubject {
		return MinecraftRunnerPairing{}, ErrMinecraftRunnerUnavailable
	}
	var pending int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM minecraft_runner_pairings
		WHERE owner_subject=? AND runner_id<>? AND consumed_at='' AND expires_at>?`, ownerSubject, runnerID, timestamp(now)).Scan(&pending); err != nil {
		return MinecraftRunnerPairing{}, errors.New("Minecraft runner pairing limit could not be checked")
	}
	if registered+pending >= MaxMinecraftRunnersPerOwner || pending >= MaxMinecraftRunnerPairingsPerOwner {
		return MinecraftRunnerPairing{}, ErrMinecraftRunnerLimit
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO minecraft_runner_pairings(runner_id,owner_subject,code_hash,expires_at,consumed_at,created_at)
		VALUES(?,?,?,?,'',?) ON CONFLICT(runner_id) DO UPDATE SET owner_subject=excluded.owner_subject,
		code_hash=excluded.code_hash,expires_at=excluded.expires_at,consumed_at='',created_at=excluded.created_at,
		challenge_id='',challenge_sha256='',challenge_created_at=0,challenge_expires_at=0,challenge_signing_key_id='',
		challenge_recipient_key_id='',challenge_binding_signature='',challenge_consumed_at=''
		WHERE minecraft_runner_pairings.owner_subject=excluded.owner_subject`,
		runnerID, ownerSubject, codeHash, timestamp(expiresAt), timestamp(now)); err != nil {
		return MinecraftRunnerPairing{}, ErrMinecraftRunnerUnavailable
	}
	if err := insertWorkerAudit(ctx, tx, event); err != nil {
		return MinecraftRunnerPairing{}, errors.New("Minecraft runner pairing audit could not be recorded")
	}
	if err := tx.Commit(); err != nil {
		return MinecraftRunnerPairing{}, errors.New("Minecraft runner pairing transaction could not commit")
	}
	return MinecraftRunnerPairing{RunnerID: runnerID, OwnerSubject: ownerSubject, CreatedAt: now, ExpiresAt: expiresAt}, nil
}

// BindMinecraftRunnerPairingChallenge stores only the challenge ID, digest,
// and lifetime against an unconsumed pairing. The caller sends the encrypted
// challenge to the runner; ciphertext and age identities are not persisted.
// The supplied Ed25519 key must verify the signed age-recipient binding.
func (s *Store) BindMinecraftRunnerPairingChallenge(ctx context.Context, codeHash string, registration MinecraftRunnerRegistration,
	challenge minecraftremote.AgeRecipientChallenge, now time.Time, event AuditEvent) error {
	if !validWorkerCodeHash(codeHash) || !validMinecraftRunnerRegistration(registration) || now.IsZero() ||
		!validMinecraftRunnerChallenge(challenge, registration.AgeBinding, now) ||
		!validMinecraftRunnerChallengeAudit(event, registration.ID) {
		return ErrMinecraftRunnerUnavailable
	}
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return errors.New("Minecraft runner challenge transaction could not start")
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM minecraft_runner_pairings WHERE consumed_at='' AND expires_at<=?`, timestamp(now)); err != nil {
		return errors.New("expired Minecraft runner pairings could not be pruned")
	}
	var ownerSubject, createdText, expiresText, currentChallengeID string
	err = tx.QueryRowContext(ctx, `SELECT owner_subject,created_at,expires_at,challenge_id FROM minecraft_runner_pairings
		WHERE runner_id=? AND code_hash=? AND consumed_at=''`, registration.ID, codeHash).
		Scan(&ownerSubject, &createdText, &expiresText, &currentChallengeID)
	if err != nil || currentChallengeID != "" || !validWorkerOwner(ownerSubject) {
		return ErrMinecraftRunnerUnavailable
	}
	createdAt, createdErr := parseTimestamp(createdText)
	expiresAt, expiresErr := parseTimestamp(expiresText)
	if createdErr != nil || expiresErr != nil || !expiresAt.After(now) ||
		challenge.CreatedAtUnix < createdAt.Unix() || time.Unix(challenge.ExpiresAtUnix, 0).After(expiresAt) {
		return ErrMinecraftRunnerUnavailable
	}
	if active, ownerErr := hasActiveWorkerOwner(ctx, tx, ownerSubject, now); ownerErr != nil || !active {
		return ErrMinecraftRunnerUnavailable
	}
	updated, err := tx.ExecContext(ctx, `UPDATE minecraft_runner_pairings SET challenge_id=?,challenge_sha256=?,
		challenge_created_at=?,challenge_expires_at=?,challenge_signing_key_id=?,challenge_recipient_key_id=?,challenge_binding_signature=?
		WHERE runner_id=? AND owner_subject=? AND code_hash=?
		AND consumed_at='' AND challenge_consumed_at='' AND challenge_id='' AND expires_at>?`,
		challenge.ChallengeID, challenge.ChallengeSHA256, challenge.CreatedAtUnix, challenge.ExpiresAtUnix,
		registration.AgeBinding.SigningKeyID, registration.AgeBinding.RecipientKeyID, registration.AgeBindingSignature,
		registration.ID, ownerSubject, codeHash, timestamp(now))
	if err != nil {
		return errors.New("Minecraft runner challenge could not be bound to its pairing")
	}
	changed, err := updated.RowsAffected()
	if err != nil || changed != 1 {
		return ErrMinecraftRunnerUnavailable
	}
	event.ActorSubject = ownerSubject
	if err := insertWorkerAudit(ctx, tx, event); err != nil {
		return errors.New("Minecraft runner challenge audit could not be recorded")
	}
	if err := tx.Commit(); err != nil {
		return errors.New("Minecraft runner challenge transaction could not commit")
	}
	return nil
}

// RedeemMinecraftRunnerPairing verifies age identity possession using the
// digest-only challenge record read from SQLite, then atomically consumes the
// pairing code and challenge while storing the runner. The client never echoes
// encrypted challenge ciphertext on redemption. Ownership comes from pairing.
func (s *Store) RedeemMinecraftRunnerPairing(ctx context.Context, codeHash string, registration MinecraftRunnerRegistration,
	proof minecraftremote.AgeRecipientProof, now time.Time, event AuditEvent) (MinecraftRunner, error) {
	if !validWorkerCodeHash(codeHash) || !validMinecraftRunnerRegistration(registration) || now.IsZero() ||
		!validMinecraftRunnerRedeemAudit(event, registration.ID) {
		return MinecraftRunner{}, ErrMinecraftRunnerUnavailable
	}
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return MinecraftRunner{}, errors.New("Minecraft runner redemption transaction could not start")
	}
	defer tx.Rollback()
	// Deleting expired rows first obtains SQLite's write reservation and keeps
	// concurrent attempts from both observing an unconsumed code.
	if _, err := tx.ExecContext(ctx, `DELETE FROM minecraft_runner_pairings WHERE consumed_at='' AND expires_at<=?`, timestamp(now)); err != nil {
		return MinecraftRunner{}, errors.New("expired Minecraft runner pairings could not be pruned")
	}
	var ownerSubject, expiresText, challengeID, challengeHash, challengeSigningKeyID, challengeRecipientKeyID, challengeBindingSignature string
	var challengeCreatedAt, challengeExpiresAt int64
	err = tx.QueryRowContext(ctx, `SELECT owner_subject,expires_at,challenge_id,challenge_sha256,challenge_created_at,challenge_expires_at,
		challenge_signing_key_id,challenge_recipient_key_id,challenge_binding_signature
		FROM minecraft_runner_pairings WHERE runner_id=? AND code_hash=? AND consumed_at='' AND challenge_consumed_at=''`,
		registration.ID, codeHash).Scan(&ownerSubject, &expiresText, &challengeID, &challengeHash, &challengeCreatedAt, &challengeExpiresAt,
		&challengeSigningKeyID, &challengeRecipientKeyID, &challengeBindingSignature)
	if err != nil {
		return MinecraftRunner{}, ErrMinecraftRunnerUnavailable
	}
	expiresAt, err := parseTimestamp(expiresText)
	if err != nil || !expiresAt.After(now) || !validWorkerOwner(ownerSubject) || challengeID == "" || challengeHash == "" ||
		challengeCreatedAt <= 0 || challengeExpiresAt <= challengeCreatedAt ||
		challengeSigningKeyID != registration.AgeBinding.SigningKeyID || challengeRecipientKeyID != registration.AgeBinding.RecipientKeyID ||
		challengeBindingSignature != registration.AgeBindingSignature {
		return MinecraftRunner{}, ErrMinecraftRunnerUnavailable
	}
	pendingChallenge := minecraftremote.PendingAgeRecipientChallenge{
		ChallengeID: challengeID, EntityID: registration.ID, RecipientKeyID: challengeRecipientKeyID,
		SigningKeyID: challengeSigningKeyID, ChallengeSHA256: challengeHash,
		CreatedAtUnix: challengeCreatedAt, ExpiresAtUnix: challengeExpiresAt,
	}
	if minecraftremote.VerifyAgeRecipientProofForRecord(pendingChallenge, registration.AgeBinding, proof, registration.PublicKey, now) != nil {
		return MinecraftRunner{}, ErrMinecraftRunnerUnavailable
	}
	if active, ownerErr := hasActiveWorkerOwner(ctx, tx, ownerSubject, now); ownerErr != nil || !active {
		return MinecraftRunner{}, ErrMinecraftRunnerUnavailable
	}
	consumedAt := timestamp(now)
	consumed, err := tx.ExecContext(ctx, `UPDATE minecraft_runner_pairings SET consumed_at=?,challenge_consumed_at=?
		WHERE runner_id=? AND owner_subject=? AND code_hash=? AND consumed_at='' AND challenge_consumed_at=''
		AND challenge_id=? AND challenge_sha256=? AND challenge_created_at=? AND challenge_expires_at=?
		AND challenge_signing_key_id=? AND challenge_recipient_key_id=? AND challenge_binding_signature=? AND expires_at>?`,
		consumedAt, consumedAt, registration.ID, ownerSubject, codeHash, challengeID, challengeHash,
		challengeCreatedAt, challengeExpiresAt, challengeSigningKeyID, challengeRecipientKeyID, challengeBindingSignature, timestamp(now))
	if err != nil {
		return MinecraftRunner{}, ErrMinecraftRunnerUnavailable
	}
	changed, err := consumed.RowsAffected()
	if err != nil || changed != 1 {
		return MinecraftRunner{}, ErrMinecraftRunnerUnavailable
	}
	keyID := minecraftremote.Ed25519KeyID(registration.PublicKey)
	binding := registration.AgeBinding
	if _, err := tx.ExecContext(ctx, `INSERT INTO homeos_minecraft_runners(
		runner_id,owner_subject,public_key,signing_key_id,recipient_key_id,age_recipient,age_binding_signature,state,paired_at,updated_at)
		VALUES(?,?,?,?,?,?,?,'active',?,?)`, registration.ID, ownerSubject, []byte(registration.PublicKey), keyID,
		binding.RecipientKeyID, binding.Recipient, registration.AgeBindingSignature, timestamp(now), timestamp(now)); err != nil {
		return MinecraftRunner{}, ErrMinecraftRunnerExists
	}
	event.ActorSubject = ownerSubject
	if err := insertWorkerAudit(ctx, tx, event); err != nil {
		return MinecraftRunner{}, errors.New("Minecraft runner redemption audit could not be recorded")
	}
	if err := tx.Commit(); err != nil {
		return MinecraftRunner{}, errors.New("Minecraft runner redemption transaction could not commit")
	}
	return MinecraftRunner{
		ID: registration.ID, OwnerSubject: ownerSubject, PublicKey: append(ed25519.PublicKey(nil), registration.PublicKey...),
		SigningKeyID: keyID, AgeBinding: binding, AgeBindingSignature: registration.AgeBindingSignature,
		State: "active", PairedAt: now, UpdatedAt: now,
	}, nil
}

// GetMinecraftRunner returns one runner only to its active OIDC owner.
func (s *Store) GetMinecraftRunner(ctx context.Context, ownerSubject, runnerID string) (MinecraftRunner, error) {
	if !validWorkerOwner(ownerSubject) || !validMinecraftRunnerID(runnerID) {
		return MinecraftRunner{}, ErrMinecraftRunnerUnavailable
	}
	if active, err := hasActiveWorkerOwner(ctx, s.db, ownerSubject, time.Now().UTC()); err != nil || !active {
		return MinecraftRunner{}, ErrMinecraftRunnerUnavailable
	}
	runner, err := scanMinecraftRunner(s.db.QueryRowContext(ctx, `SELECT runner_id,owner_subject,public_key,signing_key_id,
		recipient_key_id,age_recipient,age_binding_signature,state,paired_at,updated_at
		FROM homeos_minecraft_runners WHERE owner_subject=? AND runner_id=?`, ownerSubject, runnerID))
	if err != nil {
		return MinecraftRunner{}, ErrMinecraftRunnerUnavailable
	}
	return runner, nil
}

// ListMinecraftRunners returns a stable, owner-scoped inventory with a hard
// limit of MaxMinecraftRunnersPerOwner. Inconsistent over-limit stored state
// is reported as an error rather than silently truncated.
func (s *Store) ListMinecraftRunners(ctx context.Context, ownerSubject string) ([]MinecraftRunnerListItem, error) {
	if !validWorkerOwner(ownerSubject) {
		return nil, ErrMinecraftRunnerUnavailable
	}
	if active, err := hasActiveWorkerOwner(ctx, s.db, ownerSubject, time.Now().UTC()); err != nil || !active {
		return nil, ErrMinecraftRunnerUnavailable
	}
	rows, err := s.db.QueryContext(ctx, `SELECT runner_id,owner_subject,public_key,signing_key_id,
		recipient_key_id,age_recipient,age_binding_signature,state,paired_at,updated_at
		FROM homeos_minecraft_runners WHERE owner_subject=? ORDER BY runner_id LIMIT ?`, ownerSubject, MaxMinecraftRunnersPerOwner+1)
	if err != nil {
		return nil, errors.New("Minecraft runner inventory is unavailable")
	}
	defer rows.Close()
	items := make([]MinecraftRunnerListItem, 0, MaxMinecraftRunnersPerOwner)
	for rows.Next() {
		runner, err := scanMinecraftRunner(rows)
		if err != nil {
			return nil, errors.New("stored Minecraft runner inventory is invalid")
		}
		items = append(items, MinecraftRunnerListItem{
			RunnerID: runner.ID, State: runner.State, SigningKeyID: runner.SigningKeyID,
			AgeBinding: runner.AgeBinding, PairedAt: runner.PairedAt, UpdatedAt: runner.UpdatedAt,
		})
		if len(items) > MaxMinecraftRunnersPerOwner {
			return nil, ErrMinecraftRunnerLimit
		}
	}
	if err := rows.Err(); err != nil {
		return nil, errors.New("Minecraft runner inventory could not be read")
	}
	if err := rows.Close(); err != nil {
		return nil, errors.New("Minecraft runner inventory could not be closed")
	}
	for index := range items {
		heartbeat, heartbeatErr := readMinecraftRunnerHeartbeat(ctx, s.db, ownerSubject, items[index].RunnerID, false)
		if heartbeatErr != nil {
			return nil, errors.New("stored Minecraft runner heartbeat is invalid")
		}
		items[index].RunnerVersion = heartbeat.RunnerVersion
		items[index].Platform = heartbeat.Platform
		items[index].HearthsideVersion = heartbeat.HearthsideVersion
		items[index].Capabilities = append([]string(nil), heartbeat.Capabilities...)
		items[index].LastHeartbeatAt = heartbeat.LastHeartbeatAt
		items[index].LastObservedAt = heartbeat.LastObservedAt
		items[index].LastReportedProfileID = heartbeat.LastReportedProfileID
		items[index].LastReportedRuntimeState = heartbeat.LastReportedRuntimeState
		items[index].LastReportedHealthState = heartbeat.LastReportedHealthState
		items[index].LastReportedWorkloadEpoch = heartbeat.LastReportedWorkloadEpoch
	}
	return items, nil
}

// GetMinecraftRunnerForAuthentication looks up a runner by ID for request
// signature verification. Only active runners with an active OIDC owner are
// returned; callers must still atomically accept the nonce after signature
// verification to close races with pause, revocation, or replay.
func (s *Store) GetMinecraftRunnerForAuthentication(ctx context.Context, runnerID string) (MinecraftRunnerAuthentication, error) {
	if !validMinecraftRunnerID(runnerID) {
		return MinecraftRunnerAuthentication{}, ErrMinecraftRunnerUnavailable
	}
	runner, err := scanMinecraftRunner(s.db.QueryRowContext(ctx, `SELECT runner_id,owner_subject,public_key,signing_key_id,
		recipient_key_id,age_recipient,age_binding_signature,state,paired_at,updated_at
		FROM homeos_minecraft_runners WHERE runner_id=?`, runnerID))
	if err != nil || runner.State != "active" {
		return MinecraftRunnerAuthentication{}, ErrMinecraftRunnerUnavailable
	}
	if active, ownerErr := hasActiveWorkerOwner(ctx, s.db, runner.OwnerSubject, time.Now().UTC()); ownerErr != nil || !active {
		return MinecraftRunnerAuthentication{}, ErrMinecraftRunnerUnavailable
	}
	return MinecraftRunnerAuthentication{
		RunnerID: runner.ID, OwnerSubject: runner.OwnerSubject, PublicKey: append(ed25519.PublicKey(nil), runner.PublicKey...),
		SigningKeyID: runner.SigningKeyID, AgeBinding: runner.AgeBinding, State: runner.State,
	}, nil
}

// GetMinecraftRunnerForNodeRequest returns an enrolled node identity for
// authentication while active or paused. A paused node may send heartbeats
// and finish an already leased job, but the transaction that claims new work
// still requires the active state. Revoked nodes are never returned.
func (s *Store) GetMinecraftRunnerForNodeRequest(ctx context.Context, runnerID string) (MinecraftRunnerAuthentication, error) {
	if !validMinecraftRunnerID(runnerID) {
		return MinecraftRunnerAuthentication{}, ErrMinecraftRunnerUnavailable
	}
	runner, err := scanMinecraftRunner(s.db.QueryRowContext(ctx, `SELECT runner_id,owner_subject,public_key,signing_key_id,
		recipient_key_id,age_recipient,age_binding_signature,state,paired_at,updated_at
		FROM homeos_minecraft_runners WHERE runner_id=?`, runnerID))
	if err != nil || runner.State != "active" && runner.State != "paused" {
		return MinecraftRunnerAuthentication{}, ErrMinecraftRunnerUnavailable
	}
	if active, ownerErr := hasActiveWorkerOwner(ctx, s.db, runner.OwnerSubject, time.Now().UTC()); ownerErr != nil || !active {
		return MinecraftRunnerAuthentication{}, ErrMinecraftRunnerUnavailable
	}
	return MinecraftRunnerAuthentication{RunnerID: runner.ID, OwnerSubject: runner.OwnerSubject,
		PublicKey: append(ed25519.PublicKey(nil), runner.PublicKey...), SigningKeyID: runner.SigningKeyID,
		AgeBinding: runner.AgeBinding, State: runner.State}, nil
}

// SetMinecraftRunnerState pauses, resumes, or revokes an owner-owned runner.
// Revocation is terminal. The write transaction first takes SQLite's write
// reservation, then applies a compare-and-swap against the observed state.
func (s *Store) SetMinecraftRunnerState(ctx context.Context, ownerSubject, runnerID, state string, now time.Time, event AuditEvent) (MinecraftRunner, error) {
	action := minecraftRunnerStateAction(state)
	if !validWorkerOwner(ownerSubject) || !validMinecraftRunnerID(runnerID) || action == "" || now.IsZero() ||
		!validWorkerAudit(event, ownerSubject, runnerID) || event.Action != action {
		return MinecraftRunner{}, ErrMinecraftRunnerConflict
	}
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return MinecraftRunner{}, errors.New("Minecraft runner state transaction could not start")
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM minecraft_runner_nonces WHERE expires_at<=?`, timestamp(now)); err != nil {
		return MinecraftRunner{}, errors.New("expired Minecraft runner nonces could not be pruned")
	}
	if active, ownerErr := hasActiveWorkerOwner(ctx, tx, ownerSubject, now); ownerErr != nil || !active {
		return MinecraftRunner{}, ErrMinecraftRunnerUnavailable
	}
	runner, err := scanMinecraftRunner(tx.QueryRowContext(ctx, `SELECT runner_id,owner_subject,public_key,signing_key_id,
		recipient_key_id,age_recipient,age_binding_signature,state,paired_at,updated_at
		FROM homeos_minecraft_runners WHERE owner_subject=? AND runner_id=?`, ownerSubject, runnerID))
	if err != nil {
		return MinecraftRunner{}, ErrMinecraftRunnerUnavailable
	}
	if !validMinecraftRunnerTransition(runner.State, state) {
		return MinecraftRunner{}, ErrMinecraftRunnerConflict
	}
	updated, err := tx.ExecContext(ctx, `UPDATE homeos_minecraft_runners SET state=?,updated_at=?
		WHERE runner_id=? AND owner_subject=? AND state=?`, state, timestamp(now), runnerID, ownerSubject, runner.State)
	if err != nil {
		return MinecraftRunner{}, errors.New("Minecraft runner state could not be updated")
	}
	changed, err := updated.RowsAffected()
	if err != nil || changed != 1 {
		return MinecraftRunner{}, ErrMinecraftRunnerConflict
	}
	if state == "revoked" {
		if err := revokeMinecraftRemoteJobsTx(ctx, tx, ownerSubject, runnerID, now); err != nil {
			return MinecraftRunner{}, err
		}
		if err := fenceMinecraftRunnerPlacementsTx(ctx, tx, ownerSubject, runnerID, event.DeviceID, event.RequestID, now); err != nil {
			return MinecraftRunner{}, err
		}
	}
	if err := insertWorkerAudit(ctx, tx, event); err != nil {
		return MinecraftRunner{}, errors.New("Minecraft runner state audit could not be recorded")
	}
	if err := tx.Commit(); err != nil {
		return MinecraftRunner{}, errors.New("Minecraft runner state transaction could not commit")
	}
	runner.State = state
	runner.UpdatedAt = now
	return runner, nil
}

// AcceptMinecraftRunnerNonce records a signed request ID once for an active
// target and active owner. Call only after VerifyRequest succeeds. The request
// timestamp must still be within the signature protocol's inclusive window;
// the nonce is retained through the end of that window, including its exact
// boundary.
func (s *Store) AcceptMinecraftRunnerNonce(ctx context.Context, runnerID, requestID string, signedAt, now time.Time) error {
	if !validMinecraftRunnerID(runnerID) || !validMinecraftRunnerRequestID(requestID) || signedAt.IsZero() ||
		signedAt.Nanosecond() != 0 || now.IsZero() {
		return ErrMinecraftRunnerUnavailable
	}
	signedAt = signedAt.UTC()
	now = now.UTC()
	delta := signedAt.Sub(now)
	if delta < -minecraftremote.RequestTimeWindow || delta > minecraftremote.RequestTimeWindow {
		return ErrMinecraftRunnerUnavailable
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return errors.New("Minecraft runner nonce transaction could not start")
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM minecraft_runner_nonces WHERE expires_at<=?`, timestamp(now)); err != nil {
		return errors.New("expired Minecraft runner nonces could not be pruned")
	}
	if err := acceptMinecraftRunnerNonceTx(ctx, tx, "", runnerID, requestID, signedAt, now); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return errors.New("Minecraft runner nonce transaction could not commit")
	}
	return nil
}

// acceptMinecraftRunnerNonceTx commits a verified runner nonce using a caller's
// transaction. expectedOwner, when non-empty, additionally binds the runner to
// the owner whose placement transition is being committed.
func acceptMinecraftRunnerNonceTx(ctx context.Context, tx *sql.Tx, expectedOwner, runnerID, requestID string, signedAt, now time.Time) error {
	return acceptMinecraftRunnerNonceTxAllowPaused(ctx, tx, expectedOwner, runnerID, requestID, signedAt, now, false)
}

func acceptMinecraftRunnerNonceTxAllowPaused(ctx context.Context, tx *sql.Tx, expectedOwner, runnerID, requestID string, signedAt, now time.Time, allowPaused bool) error {
	if tx == nil || !validMinecraftRunnerID(runnerID) || !validMinecraftRunnerRequestID(requestID) ||
		signedAt.IsZero() || signedAt.Nanosecond() != 0 || now.IsZero() ||
		(expectedOwner != "" && !validWorkerOwner(expectedOwner)) {
		return ErrMinecraftRunnerUnavailable
	}
	signedAt = signedAt.UTC()
	now = now.UTC()
	delta := signedAt.Sub(now)
	if delta < -minecraftremote.RequestTimeWindow || delta > minecraftremote.RequestTimeWindow {
		return ErrMinecraftRunnerUnavailable
	}
	var ownerSubject, state string
	err := tx.QueryRowContext(ctx, `SELECT owner_subject,state FROM homeos_minecraft_runners WHERE runner_id=?`, runnerID).Scan(&ownerSubject, &state)
	if err != nil || state != "active" && !(allowPaused && state == "paused") || expectedOwner != "" && ownerSubject != expectedOwner {
		return ErrMinecraftRunnerUnavailable
	}
	if active, ownerErr := hasActiveWorkerOwner(ctx, tx, ownerSubject, now); ownerErr != nil || !active {
		return ErrMinecraftRunnerUnavailable
	}
	var live int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM minecraft_runner_nonces WHERE runner_id=? AND expires_at>?`, runnerID, timestamp(now)).Scan(&live); err != nil {
		return errors.New("Minecraft runner nonce limit could not be checked")
	}
	if live >= MaxMinecraftRunnerNoncesPerTarget {
		return ErrMinecraftRunnerNonceLimit
	}
	expiresAt := signedAt.Add(minecraftremote.RequestTimeWindow + minecraftRunnerNonceBoundaryRetention)
	inserted, err := tx.ExecContext(ctx, `INSERT INTO minecraft_runner_nonces(runner_id,request_id,expires_at)
		VALUES(?,?,?) ON CONFLICT(runner_id,request_id) DO NOTHING`, runnerID, strings.ToLower(requestID), timestamp(expiresAt))
	if err != nil {
		return errors.New("Minecraft runner nonce could not be stored")
	}
	changed, err := inserted.RowsAffected()
	if err != nil {
		return errors.New("Minecraft runner nonce insertion could not be checked")
	}
	if changed != 1 {
		return ErrMinecraftRunnerNonceReplay
	}
	return nil
}

type minecraftRunnerScanner interface {
	Scan(dest ...any) error
}

func scanMinecraftRunner(row minecraftRunnerScanner) (MinecraftRunner, error) {
	var runner MinecraftRunner
	var publicKey []byte
	var recipientKeyID, recipient, state, pairedAt, updatedAt string
	if err := row.Scan(&runner.ID, &runner.OwnerSubject, &publicKey, &runner.SigningKeyID, &recipientKeyID,
		&recipient, &runner.AgeBindingSignature, &state, &pairedAt, &updatedAt); err != nil {
		return MinecraftRunner{}, err
	}
	if !validWorkerOwner(runner.OwnerSubject) || !validMinecraftRunnerID(runner.ID) || len(publicKey) != ed25519.PublicKeySize ||
		runner.SigningKeyID != minecraftremote.Ed25519KeyID(publicKey) {
		return MinecraftRunner{}, errors.New("stored Minecraft runner identity is invalid")
	}
	runner.PublicKey = append(ed25519.PublicKey(nil), publicKey...)
	runner.AgeBinding = minecraftremote.AgeRecipientBinding{
		EntityID: runner.ID, SigningKeyID: runner.SigningKeyID, RecipientKeyID: recipientKeyID,
		Recipient: recipient, ProtocolVersion: minecraftremote.ProtocolVersion,
	}
	if minecraftremote.VerifyAgeRecipientBinding(runner.AgeBinding, runner.AgeBindingSignature, runner.PublicKey) != nil {
		return MinecraftRunner{}, errors.New("stored Minecraft runner age binding is invalid")
	}
	if state != "active" && state != "paused" && state != "revoked" {
		return MinecraftRunner{}, errors.New("stored Minecraft runner state is invalid")
	}
	runner.State = state
	var err error
	if runner.PairedAt, err = parseTimestamp(pairedAt); err != nil || runner.PairedAt.IsZero() {
		return MinecraftRunner{}, errors.New("stored Minecraft runner pairing time is invalid")
	}
	if runner.UpdatedAt, err = parseTimestamp(updatedAt); err != nil || runner.UpdatedAt.IsZero() {
		return MinecraftRunner{}, errors.New("stored Minecraft runner update time is invalid")
	}
	return runner, nil
}

func validMinecraftRunnerRegistration(registration MinecraftRunnerRegistration) bool {
	if !validMinecraftRunnerID(registration.ID) || len(registration.PublicKey) != ed25519.PublicKeySize ||
		registration.AgeBinding.EntityID != registration.ID ||
		registration.AgeBinding.SigningKeyID != minecraftremote.Ed25519KeyID(registration.PublicKey) {
		return false
	}
	return minecraftremote.VerifyAgeRecipientBinding(registration.AgeBinding, registration.AgeBindingSignature, registration.PublicKey) == nil
}

func validMinecraftRunnerChallenge(challenge minecraftremote.AgeRecipientChallenge, binding minecraftremote.AgeRecipientBinding, now time.Time) bool {
	const maxInt64 = int64(^uint64(0) >> 1)
	maxLifetimeSeconds := int64(minecraftremote.MaxRecipientChallengeLifetime / time.Second)
	if now.IsZero() || !minecraftRunnerChallengeIDPattern.MatchString(challenge.ChallengeID) ||
		!minecraftRunnerChallengeHashPattern.MatchString(challenge.ChallengeSHA256) || challenge.EntityID != binding.EntityID ||
		challenge.RecipientKeyID != binding.RecipientKeyID || challenge.SigningKeyID != binding.SigningKeyID ||
		challenge.CreatedAtUnix <= 0 || challenge.CreatedAtUnix > now.UTC().Add(minecraftremote.MaxRecipientChallengeFutureSkew).Unix() ||
		challenge.ExpiresAtUnix <= now.UTC().Unix() || challenge.CreatedAtUnix > maxInt64-maxLifetimeSeconds ||
		challenge.ExpiresAtUnix <= challenge.CreatedAtUnix || challenge.ExpiresAtUnix > challenge.CreatedAtUnix+maxLifetimeSeconds ||
		len(challenge.Ciphertext) == 0 || len(challenge.Ciphertext) > minecraftremote.MaxRecipientChallengeBytes*2 {
		return false
	}
	ciphertext, err := base64.RawURLEncoding.Strict().DecodeString(challenge.Ciphertext)
	return err == nil && len(ciphertext) > 0 && len(ciphertext) <= minecraftremote.MaxRecipientChallengeBytes &&
		base64.RawURLEncoding.EncodeToString(ciphertext) == challenge.Ciphertext
}

func validMinecraftRunnerID(value string) bool {
	return minecraftRunnerIDPattern.MatchString(value) && value != "local"
}

func validMinecraftRunnerRequestID(value string) bool {
	if len(value) != 32 {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == 16
}

func validMinecraftRunnerRedeemAudit(event AuditEvent, runnerID string) bool {
	return strings.TrimSpace(event.RequestID) != "" && event.DeviceID == runnerID && event.Action == "minecraft.runner.pairing.redeem" &&
		event.Target == runnerID && event.Result == "success"
}

func validMinecraftRunnerChallengeAudit(event AuditEvent, runnerID string) bool {
	return strings.TrimSpace(event.RequestID) != "" && event.DeviceID == runnerID && event.Action == "minecraft.runner.pairing.challenge" &&
		event.Target == runnerID && event.Result == "success"
}

func minecraftRunnerStateAction(state string) string {
	switch state {
	case "paused":
		return "minecraft.runner.pause"
	case "active":
		return "minecraft.runner.resume"
	case "revoked":
		return "minecraft.runner.revoke"
	default:
		return ""
	}
}

func validMinecraftRunnerTransition(current, target string) bool {
	if current == target {
		return true
	}
	switch current {
	case "active":
		return target == "paused" || target == "revoked"
	case "paused":
		return target == "active" || target == "revoked"
	default:
		return false
	}
}
