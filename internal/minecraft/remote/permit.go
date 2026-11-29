package remote

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"time"
)

const (
	StartPermitLegacyVersion uint32 = 1
	StartPermitVersion       uint32 = 2
	MaxStartPermitLifetime          = 2 * time.Minute
	MaxStartPermitFutureSkew        = 15 * time.Second
)

var (
	ErrInvalidStartPermit = errors.New("Minecraft start permit is invalid")
	ErrExpiredStartPermit = errors.New("Minecraft start permit is expired or not yet valid")
)

// StartPermit authorizes one exact profile start on one target at one epoch
// for one durable HomeOS job. A permit is consumed once by the receiving
// Hearthside gate; signature verification alone does not provide replay
// protection, so the receiver must atomically persist the permit ID.
type StartPermit struct {
	Version         uint32 `json:"version"`
	PermitID        string `json:"permitId"`
	OwnerID         string `json:"ownerId"`
	ProfileID       string `json:"profileId"`
	TargetID        string `json:"targetId"`
	StartLocation   string `json:"startLocation"`
	JobID           string `json:"jobId"`
	Epoch           uint64 `json:"epoch"`
	IssuedAtUnix    int64  `json:"issuedAtUnix"`
	ExpiresAtUnix   int64  `json:"expiresAtUnix"`
	SigningKeyID    string `json:"signingKeyId"`
	TargetProfileID string `json:"targetProfileId,omitempty"`
}

type StartPermitExpectation struct {
	OwnerID         string
	ProfileID       string
	TargetID        string
	StartLocation   string
	JobID           string
	Epoch           uint64
	TargetProfileID string
}

// VerifiedStartPermit can only be created by VerifyStartPermit. Its fields
// remain private so another package cannot forge placement evidence by
// setting exported booleans or copying a permit ID without verifying its
// signature and exact job bindings.
type VerifiedStartPermit struct {
	permit    StartPermit
	signature string
}

func NewStartPermitID() (string, error) { return randomHexID() }

func NewStartPermit(ownerID, profileID, targetID string, startLocation PlacementLocation, jobID string, epoch uint64, issuedAt time.Time, expiresAt time.Time, permitID string, publicKey ed25519.PublicKey, targetProfileID ...string) (StartPermit, error) {
	if len(targetProfileID) > 1 {
		return StartPermit{}, ErrInvalidStartPermit
	}
	boundProfileID := ""
	if len(targetProfileID) == 1 {
		boundProfileID = targetProfileID[0]
	}
	version := StartPermitLegacyVersion
	if startLocation == LocationRemote {
		if !targetProfileIDPattern.MatchString(boundProfileID) {
			return StartPermit{}, ErrInvalidStartPermit
		}
		version = StartPermitVersion
	} else if startLocation != LocationLocal || boundProfileID != "" {
		return StartPermit{}, ErrInvalidStartPermit
	}
	permit := StartPermit{
		Version: version, PermitID: permitID, OwnerID: ownerID, ProfileID: profileID,
		TargetID: targetID, StartLocation: string(startLocation), JobID: jobID, Epoch: epoch, IssuedAtUnix: issuedAt.UTC().Unix(),
		ExpiresAtUnix: expiresAt.UTC().Unix(), SigningKeyID: Ed25519KeyID(publicKey), TargetProfileID: boundProfileID,
	}
	if err := validateStartPermit(permit); err != nil {
		return StartPermit{}, err
	}
	return permit, nil
}

func SignStartPermit(permit StartPermit, privateKey ed25519.PrivateKey) (string, error) {
	if err := validateStartPermit(permit); err != nil || !validPrivateKey(privateKey) ||
		permit.SigningKeyID != Ed25519KeyID(privateKey.Public().(ed25519.PublicKey)) {
		return "", ErrInvalidStartPermit
	}
	payload := startPermitPayload(permit)
	return base64.RawURLEncoding.EncodeToString(ed25519.Sign(privateKey, payload)), nil
}

func VerifyStartPermit(permit StartPermit, signature string, publicKey ed25519.PublicKey, expected StartPermitExpectation, now time.Time) (VerifiedStartPermit, error) {
	if err := validateStartPermit(permit); err != nil || len(publicKey) != ed25519.PublicKeySize || permit.SigningKeyID != Ed25519KeyID(publicKey) ||
		len(signature) == 0 || len(signature) > MaxEncodedSignatureBytes || !permitMatchesExpectation(permit, expected) || now.IsZero() {
		return VerifiedStartPermit{}, ErrInvalidStartPermit
	}
	current := now.UTC().Unix()
	if current < permit.IssuedAtUnix-int64(MaxStartPermitFutureSkew/time.Second) || current >= permit.ExpiresAtUnix {
		return VerifiedStartPermit{}, ErrExpiredStartPermit
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(signature)
	if err != nil || len(decoded) != ed25519.SignatureSize || base64.RawURLEncoding.EncodeToString(decoded) != signature ||
		!ed25519.Verify(publicKey, startPermitPayload(permit), decoded) {
		return VerifiedStartPermit{}, ErrInvalidStartPermit
	}
	return VerifiedStartPermit{permit: permit, signature: signature}, nil
}

func (verified VerifiedStartPermit) PermitID() string { return verified.permit.PermitID }

// Permit returns a value copy of the permit whose signature was verified.
// Callers can inspect or persist the signed fields but cannot change the
// private permit held by VerifiedStartPermit.
func (verified VerifiedStartPermit) Permit() StartPermit { return verified.permit }

func (verified VerifiedStartPermit) JobID() string { return verified.permit.JobID }

func (verified VerifiedStartPermit) Epoch() uint64 { return verified.permit.Epoch }

// SignatureMatches reports whether a caller retained the exact signature
// whose verification produced this value.
func (verified VerifiedStartPermit) SignatureMatches(signature string) bool {
	return signature != "" && verified.signature == signature
}

func (verified VerifiedStartPermit) Matches(ownerID, profileID, targetID string, startLocation PlacementLocation, jobID string, epoch uint64, targetProfileID ...string) bool {
	if len(targetProfileID) > 1 {
		return false
	}
	boundProfileID := ""
	if len(targetProfileID) == 1 {
		boundProfileID = targetProfileID[0]
	}
	return permitMatchesExpectation(verified.permit, StartPermitExpectation{
		OwnerID: ownerID, ProfileID: profileID, TargetID: targetID, StartLocation: string(startLocation), JobID: jobID, Epoch: epoch,
		TargetProfileID: boundProfileID,
	})
}

func (verified VerifiedStartPermit) ValidAt(now time.Time) bool {
	if now.IsZero() || validateStartPermit(verified.permit) != nil {
		return false
	}
	current := now.UTC().Unix()
	return current >= verified.permit.IssuedAtUnix-int64(MaxStartPermitFutureSkew/time.Second) && current < verified.permit.ExpiresAtUnix
}

func validateStartPermit(permit StartPermit) error {
	if (permit.Version != StartPermitLegacyVersion && permit.Version != StartPermitVersion) || !keyIDPattern.MatchString(permit.PermitID) || !ownerIDPattern.MatchString(permit.OwnerID) ||
		!profileIDPattern.MatchString(permit.ProfileID) || !validTargetID(permit.TargetID) ||
		(permit.StartLocation != string(LocationLocal) && permit.StartLocation != string(LocationRemote)) || !manifestIDPattern.MatchString(permit.JobID) ||
		permit.Epoch == 0 || permit.IssuedAtUnix <= 0 || permit.ExpiresAtUnix <= permit.IssuedAtUnix ||
		permit.ExpiresAtUnix-permit.IssuedAtUnix > int64(MaxStartPermitLifetime/time.Second) ||
		!digestHexPattern.MatchString(permit.SigningKeyID) {
		return ErrInvalidStartPermit
	}
	if permit.Version == StartPermitLegacyVersion && (permit.StartLocation != string(LocationLocal) || permit.TargetProfileID != "") ||
		permit.Version == StartPermitVersion && (permit.StartLocation != string(LocationRemote) || !targetProfileIDPattern.MatchString(permit.TargetProfileID)) {
		return ErrInvalidStartPermit
	}
	return nil
}

func permitMatchesExpectation(permit StartPermit, expected StartPermitExpectation) bool {
	return permit.OwnerID == expected.OwnerID && permit.ProfileID == expected.ProfileID && permit.TargetID == expected.TargetID && permit.StartLocation == expected.StartLocation &&
		permit.JobID == expected.JobID && permit.Epoch == expected.Epoch && permit.TargetProfileID == expected.TargetProfileID
}

func startPermitPayload(permit StartPermit) []byte {
	fields := [][]byte{
		[]byte("HomeOS-Minecraft-Start-Permit"), uint32Bytes(permit.Version), []byte(permit.PermitID), []byte(permit.OwnerID),
		[]byte(permit.ProfileID), []byte(permit.TargetID), []byte(permit.StartLocation), []byte(permit.JobID), uint64Bytes(permit.Epoch),
		uint64Bytes(uint64(permit.IssuedAtUnix)), uint64Bytes(uint64(permit.ExpiresAtUnix)), []byte(permit.SigningKeyID),
	}
	if permit.Version == StartPermitVersion {
		fields = append(fields, []byte(permit.TargetProfileID))
	}
	return lengthPrefixed(fields...)
}
