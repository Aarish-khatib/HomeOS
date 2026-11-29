package remote

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"time"
)

const (
	RemoteStopPermitVersion       uint32 = 1
	RemoteStopPermitPurpose              = "remote-stop"
	MaxRemoteStopPermitLifetime          = 2 * time.Minute
	MaxRemoteStopPermitFutureSkew        = 15 * time.Second
)

var (
	ErrInvalidRemoteStopPermit = errors.New("Minecraft remote stop permit is invalid")
	ErrExpiredRemoteStopPermit = errors.New("Minecraft remote stop permit is expired or not yet valid")
)

// RemoteStopPermit authorizes one exact remote server stop for one target,
// profile, workload epoch, and durable placement job. Its signature is
// purpose-bound and does not authorize starting or transferring a server.
// The receiving gate must also persist PermitID atomically before acting so
// that a valid signature cannot be replayed.
type RemoteStopPermit struct {
	Version       uint32 `json:"version"`
	Purpose       string `json:"purpose"`
	PermitID      string `json:"permitId"`
	OwnerID       string `json:"ownerId"`
	TargetID      string `json:"targetId"`
	ProfileID     string `json:"profileId"`
	JobID         string `json:"jobId"`
	Epoch         uint64 `json:"epoch"`
	IssuedAtUnix  int64  `json:"issuedAtUnix"`
	ExpiresAtUnix int64  `json:"expiresAtUnix"`
	SigningKeyID  string `json:"signingKeyId"`
}

// RemoteStopPermitExpectation contains the durable placement values against
// which a received stop permit must be checked before it can be used.
type RemoteStopPermitExpectation struct {
	OwnerID   string
	TargetID  string
	ProfileID string
	JobID     string
	Epoch     uint64
}

// VerifiedRemoteStopPermit can only be produced by VerifyRemoteStopPermit.
// Its private fields prevent other packages from manufacturing verified
// evidence without checking the signature and exact durable-job bindings.
type VerifiedRemoteStopPermit struct {
	permit    RemoteStopPermit
	signature string
}

func NewRemoteStopPermitID() (string, error) { return randomHexID() }

func NewRemoteStopPermit(ownerID, targetID, profileID, jobID string, epoch uint64, issuedAt, expiresAt time.Time, permitID string, publicKey ed25519.PublicKey) (RemoteStopPermit, error) {
	permit := RemoteStopPermit{
		Version: RemoteStopPermitVersion, Purpose: RemoteStopPermitPurpose,
		PermitID: permitID, OwnerID: ownerID, TargetID: targetID, ProfileID: profileID, JobID: jobID, Epoch: epoch,
		IssuedAtUnix: issuedAt.UTC().Unix(), ExpiresAtUnix: expiresAt.UTC().Unix(), SigningKeyID: Ed25519KeyID(publicKey),
	}
	if err := validateRemoteStopPermit(permit); err != nil {
		return RemoteStopPermit{}, err
	}
	return permit, nil
}

func SignRemoteStopPermit(permit RemoteStopPermit, privateKey ed25519.PrivateKey) (string, error) {
	if err := validateRemoteStopPermit(permit); err != nil || !validPrivateKey(privateKey) ||
		permit.SigningKeyID != Ed25519KeyID(privateKey.Public().(ed25519.PublicKey)) {
		return "", ErrInvalidRemoteStopPermit
	}
	payload := remoteStopPermitPayload(permit)
	return base64.RawURLEncoding.EncodeToString(ed25519.Sign(privateKey, payload)), nil
}

func VerifyRemoteStopPermit(permit RemoteStopPermit, signature string, publicKey ed25519.PublicKey, expected RemoteStopPermitExpectation, now time.Time) (VerifiedRemoteStopPermit, error) {
	if err := validateRemoteStopPermit(permit); err != nil || len(publicKey) != ed25519.PublicKeySize ||
		permit.SigningKeyID != Ed25519KeyID(publicKey) || len(signature) == 0 || len(signature) > MaxEncodedSignatureBytes ||
		!remoteStopPermitMatchesExpectation(permit, expected) || now.IsZero() {
		return VerifiedRemoteStopPermit{}, ErrInvalidRemoteStopPermit
	}
	current := now.UTC().Unix()
	if current < permit.IssuedAtUnix-int64(MaxRemoteStopPermitFutureSkew/time.Second) || current >= permit.ExpiresAtUnix {
		return VerifiedRemoteStopPermit{}, ErrExpiredRemoteStopPermit
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(signature)
	if err != nil || len(decoded) != ed25519.SignatureSize || base64.RawURLEncoding.EncodeToString(decoded) != signature ||
		!ed25519.Verify(publicKey, remoteStopPermitPayload(permit), decoded) {
		return VerifiedRemoteStopPermit{}, ErrInvalidRemoteStopPermit
	}
	return VerifiedRemoteStopPermit{permit: permit, signature: signature}, nil
}

func (verified VerifiedRemoteStopPermit) PermitID() string { return verified.permit.PermitID }

// Permit returns a copy of the exact signed permit that was verified.
func (verified VerifiedRemoteStopPermit) Permit() RemoteStopPermit { return verified.permit }

// Signature returns the exact signature that was verified.
func (verified VerifiedRemoteStopPermit) Signature() string { return verified.signature }

func (verified VerifiedRemoteStopPermit) JobID() string { return verified.permit.JobID }

func (verified VerifiedRemoteStopPermit) Epoch() uint64 { return verified.permit.Epoch }

// SignatureMatches checks that a downstream gate received the exact
// signature that was validated into this value.
func (verified VerifiedRemoteStopPermit) SignatureMatches(signature string) bool {
	return signature != "" && verified.signature == signature
}

func (verified VerifiedRemoteStopPermit) Matches(ownerID, targetID, profileID, jobID string, epoch uint64) bool {
	return remoteStopPermitMatchesExpectation(verified.permit, RemoteStopPermitExpectation{
		OwnerID: ownerID, TargetID: targetID, ProfileID: profileID, JobID: jobID, Epoch: epoch,
	})
}

func (verified VerifiedRemoteStopPermit) ValidAt(now time.Time) bool {
	if now.IsZero() || validateRemoteStopPermit(verified.permit) != nil {
		return false
	}
	current := now.UTC().Unix()
	return current >= verified.permit.IssuedAtUnix-int64(MaxRemoteStopPermitFutureSkew/time.Second) && current < verified.permit.ExpiresAtUnix
}

// ValidateRemoteStopPermit checks the structural and lifetime invariants
// without claiming that the signature is trusted or currently valid.
func ValidateRemoteStopPermit(permit RemoteStopPermit) error {
	return validateRemoteStopPermit(permit)
}

func validateRemoteStopPermit(permit RemoteStopPermit) error {
	if permit.Version != RemoteStopPermitVersion || permit.Purpose != RemoteStopPermitPurpose ||
		!manifestIDPattern.MatchString(permit.PermitID) || !ownerIDPattern.MatchString(permit.OwnerID) ||
		!validTargetID(permit.TargetID) || !profileIDPattern.MatchString(permit.ProfileID) || !manifestIDPattern.MatchString(permit.JobID) ||
		permit.Epoch == 0 || permit.IssuedAtUnix <= 0 || permit.ExpiresAtUnix <= permit.IssuedAtUnix ||
		permit.ExpiresAtUnix-permit.IssuedAtUnix > int64(MaxRemoteStopPermitLifetime/time.Second) ||
		!digestHexPattern.MatchString(permit.SigningKeyID) {
		return ErrInvalidRemoteStopPermit
	}
	return nil
}

func remoteStopPermitMatchesExpectation(permit RemoteStopPermit, expected RemoteStopPermitExpectation) bool {
	return permit.OwnerID == expected.OwnerID && permit.TargetID == expected.TargetID && permit.ProfileID == expected.ProfileID &&
		permit.JobID == expected.JobID && permit.Epoch == expected.Epoch
}

// remoteStopPermitPayload uses a fixed domain, fixed field order, big-endian
// integer encodings, and a four-byte length prefix for every value. Purpose
// appears as both a fixed literal and a signed field so signatures cannot be
// reused across protocols or mutated to authorize another operation.
func remoteStopPermitPayload(permit RemoteStopPermit) []byte {
	fields := [][]byte{
		[]byte("HomeOS-Minecraft-Remote-Stop-Permit"), uint32Bytes(permit.Version), []byte(permit.Purpose),
		[]byte(permit.PermitID), []byte(permit.OwnerID), []byte(permit.TargetID), []byte(permit.ProfileID), []byte(permit.JobID),
		uint64Bytes(permit.Epoch), uint64Bytes(uint64(permit.IssuedAtUnix)), uint64Bytes(uint64(permit.ExpiresAtUnix)), []byte(permit.SigningKeyID),
	}
	return lengthPrefixed(fields...)
}
