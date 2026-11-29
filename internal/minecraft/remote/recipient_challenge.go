package remote

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"time"

	"filippo.io/age"
)

const (
	MaxRecipientChallengeLifetime   = 10 * time.Minute
	MaxRecipientChallengeFutureSkew = 15 * time.Second
	MaxRecipientChallengeBytes      = 4096
)

var ErrInvalidRecipientProof = errors.New("Minecraft age recipient possession proof is invalid")

// AgeRecipientChallenge is an encrypted one-use random challenge. HomeOS
// stores only ChallengeSHA256 and the binding metadata while pairing is
// pending; the plaintext exists only in process memory and in the peer's
// signed, short-lived proof response.
type AgeRecipientChallenge struct {
	ChallengeID    string `json:"challengeId"`
	EntityID       string `json:"entityId"`
	RecipientKeyID string `json:"recipientKeyId"`
	SigningKeyID   string `json:"signingKeyId"`
	// PlacementSigningKeyID and PlacementSigningPublicKey pin the HomeOS
	// remote-stop authority during authenticated pairing. Both are omitted
	// when the owner has not configured remote-stop signing.
	PlacementSigningKeyID     string `json:"placementSigningKeyId,omitempty"`
	PlacementSigningPublicKey string `json:"placementSigningPublicKey,omitempty"`
	// TransferSigningKeyID and TransferSigningPublicKey pin the independent
	// HomeOS manifest-signing authority during authenticated runner pairing.
	TransferSigningKeyID     string `json:"transferSigningKeyId,omitempty"`
	TransferSigningPublicKey string `json:"transferSigningPublicKey,omitempty"`
	// HomeOSTransferRecipientBinding pins the local HomeOS age recipient for
	// return-to-HomeOS transfers. The transfer authority signs this public
	// binding; the age identity itself never leaves the host.
	HomeOSTransferRecipientBinding          *AgeRecipientBinding `json:"homeosTransferRecipientBinding,omitempty"`
	HomeOSTransferRecipientBindingSignature string               `json:"homeosTransferRecipientBindingSignature,omitempty"`
	ChallengeSHA256                         string               `json:"challengeSha256"`
	Ciphertext                              string               `json:"ciphertext,omitempty"`
	CreatedAtUnix                           int64                `json:"createdAtUnix"`
	ExpiresAtUnix                           int64                `json:"expiresAtUnix"`
}

// PendingAgeRecipientChallenge is the minimal durable record needed to verify
// a proof after the encrypted challenge has been sent. The encrypted payload
// is intentionally omitted from persistent storage.
type PendingAgeRecipientChallenge struct {
	ChallengeID     string `json:"challengeId"`
	EntityID        string `json:"entityId"`
	RecipientKeyID  string `json:"recipientKeyId"`
	SigningKeyID    string `json:"signingKeyId"`
	ChallengeSHA256 string `json:"challengeSha256"`
	CreatedAtUnix   int64  `json:"createdAtUnix"`
	ExpiresAtUnix   int64  `json:"expiresAtUnix"`
}

func (challenge AgeRecipientChallenge) PendingRecord() (PendingAgeRecipientChallenge, error) {
	if validateAgeRecipientChallenge(challenge) != nil {
		return PendingAgeRecipientChallenge{}, ErrInvalidRecipientProof
	}
	return PendingAgeRecipientChallenge{
		ChallengeID: challenge.ChallengeID, EntityID: challenge.EntityID,
		RecipientKeyID: challenge.RecipientKeyID, SigningKeyID: challenge.SigningKeyID,
		ChallengeSHA256: challenge.ChallengeSHA256, CreatedAtUnix: challenge.CreatedAtUnix,
		ExpiresAtUnix: challenge.ExpiresAtUnix,
	}, nil
}

type AgeRecipientProof struct {
	ChallengeID    string `json:"challengeId"`
	EntityID       string `json:"entityId"`
	RecipientKeyID string `json:"recipientKeyId"`
	SigningKeyID   string `json:"signingKeyId"`
	Challenge      string `json:"challenge"`
	Signature      string `json:"signature"`
}

func NewAgeRecipientChallenge(binding AgeRecipientBinding, now time.Time, lifetime time.Duration) (AgeRecipientChallenge, error) {
	if err := validateRecipientBinding(binding); err != nil || now.IsZero() || lifetime < time.Second || lifetime > MaxRecipientChallengeLifetime {
		return AgeRecipientChallenge{}, ErrInvalidRecipientProof
	}
	challengeID, err := randomHexID()
	if err != nil {
		return AgeRecipientChallenge{}, err
	}
	var secret [32]byte
	if _, err := io.ReadFull(rand.Reader, secret[:]); err != nil {
		return AgeRecipientChallenge{}, err
	}
	defer clear(secret[:])
	recipient, err := age.ParseX25519Recipient(binding.Recipient)
	if err != nil {
		return AgeRecipientChallenge{}, ErrInvalidRecipientProof
	}
	var encrypted bytes.Buffer
	writer, err := age.Encrypt(&encrypted, recipient)
	if err != nil {
		return AgeRecipientChallenge{}, ErrInvalidRecipientProof
	}
	if _, err := writer.Write(secret[:]); err != nil {
		return AgeRecipientChallenge{}, ErrInvalidRecipientProof
	}
	if err := writer.Close(); err != nil || encrypted.Len() == 0 || encrypted.Len() > MaxRecipientChallengeBytes {
		return AgeRecipientChallenge{}, ErrInvalidRecipientProof
	}
	digest := sha256.Sum256(secret[:])
	challenge := AgeRecipientChallenge{
		ChallengeID: challengeID, EntityID: binding.EntityID, RecipientKeyID: binding.RecipientKeyID,
		SigningKeyID: binding.SigningKeyID, ChallengeSHA256: hex.EncodeToString(digest[:]),
		Ciphertext: base64.RawURLEncoding.EncodeToString(encrypted.Bytes()), CreatedAtUnix: now.UTC().Unix(),
		ExpiresAtUnix: now.UTC().Add(lifetime).Unix(),
	}
	if challenge.ExpiresAtUnix <= challenge.CreatedAtUnix {
		return AgeRecipientChallenge{}, ErrInvalidRecipientProof
	}
	if err := validateAgeRecipientChallenge(challenge); err != nil {
		return AgeRecipientChallenge{}, err
	}
	return challenge, nil
}

// RespondToAgeRecipientChallenge requires both possession of the age
// identity (to decrypt the random challenge) and the matching Ed25519 key (to
// sign the returned plaintext challenge). It never returns either private key.
func RespondToAgeRecipientChallenge(challenge AgeRecipientChallenge, binding AgeRecipientBinding, identityText string, privateKey ed25519.PrivateKey, now time.Time) (AgeRecipientProof, error) {
	if validateAgeRecipientChallenge(challenge) != nil || validateRecipientBinding(binding) != nil || now.IsZero() ||
		challenge.EntityID != binding.EntityID || challenge.RecipientKeyID != binding.RecipientKeyID || challenge.SigningKeyID != binding.SigningKeyID ||
		now.UTC().Unix() < challenge.CreatedAtUnix-int64(MaxRecipientChallengeFutureSkew/time.Second) ||
		now.UTC().Unix() >= challenge.ExpiresAtUnix || !validPrivateKey(privateKey) || binding.SigningKeyID != Ed25519KeyID(privateKey.Public().(ed25519.PublicKey)) {
		return AgeRecipientProof{}, ErrInvalidRecipientProof
	}
	identity, err := age.ParseX25519Identity(identityText)
	if err != nil || identity.String() != identityText || identity.Recipient().String() != binding.Recipient {
		return AgeRecipientProof{}, ErrInvalidRecipientProof
	}
	ciphertext, err := base64.RawURLEncoding.Strict().DecodeString(challenge.Ciphertext)
	if err != nil || base64.RawURLEncoding.EncodeToString(ciphertext) != challenge.Ciphertext {
		return AgeRecipientProof{}, ErrInvalidRecipientProof
	}
	reader, err := age.Decrypt(bytes.NewReader(ciphertext), identity)
	if err != nil {
		return AgeRecipientProof{}, ErrInvalidRecipientProof
	}
	secret, err := io.ReadAll(io.LimitReader(reader, 33))
	if err != nil || len(secret) != 32 {
		clear(secret)
		return AgeRecipientProof{}, ErrInvalidRecipientProof
	}
	defer clear(secret)
	digest := sha256.Sum256(secret)
	if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(digest[:])), []byte(challenge.ChallengeSHA256)) != 1 {
		return AgeRecipientProof{}, ErrInvalidRecipientProof
	}
	proof := AgeRecipientProof{
		ChallengeID: challenge.ChallengeID, EntityID: challenge.EntityID, RecipientKeyID: challenge.RecipientKeyID,
		SigningKeyID: challenge.SigningKeyID, Challenge: base64.RawURLEncoding.EncodeToString(secret),
	}
	proof.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(privateKey, ageRecipientProofPayload(proof)))
	return proof, nil
}

// VerifyAgeRecipientProof verifies the response against the exact pending
// challenge and signing key. The caller must atomically consume ChallengeID
// with pairing or key rotation; this pure verifier does not provide replay
// protection by itself.
func VerifyAgeRecipientProof(challenge AgeRecipientChallenge, binding AgeRecipientBinding, proof AgeRecipientProof, publicKey ed25519.PublicKey, now time.Time) error {
	record, err := challenge.PendingRecord()
	if err != nil {
		return ErrInvalidRecipientProof
	}
	return VerifyAgeRecipientProofForRecord(record, binding, proof, publicKey, now)
}

// VerifyAgeRecipientProofForRecord checks only the persisted challenge digest
// and binding metadata. It does not need the encrypted challenge ciphertext.
// The caller must atomically consume ChallengeID with pairing or rotation.
func VerifyAgeRecipientProofForRecord(challenge PendingAgeRecipientChallenge, binding AgeRecipientBinding, proof AgeRecipientProof, publicKey ed25519.PublicKey, now time.Time) error {
	if validatePendingAgeRecipientChallenge(challenge) != nil || validateRecipientBinding(binding) != nil || now.IsZero() ||
		now.UTC().Unix() < challenge.CreatedAtUnix-int64(MaxRecipientChallengeFutureSkew/time.Second) ||
		now.UTC().Unix() >= challenge.ExpiresAtUnix || len(publicKey) != ed25519.PublicKeySize ||
		binding.SigningKeyID != Ed25519KeyID(publicKey) || challenge.EntityID != binding.EntityID ||
		challenge.RecipientKeyID != binding.RecipientKeyID || challenge.SigningKeyID != binding.SigningKeyID ||
		len(proof.Challenge) > 128 || len(proof.Signature) > 128 || proof.ChallengeID != challenge.ChallengeID || proof.EntityID != challenge.EntityID ||
		proof.RecipientKeyID != challenge.RecipientKeyID || proof.SigningKeyID != challenge.SigningKeyID {
		return ErrInvalidRecipientProof
	}
	secret, err := base64.RawURLEncoding.Strict().DecodeString(proof.Challenge)
	if err != nil || len(secret) != 32 || base64.RawURLEncoding.EncodeToString(secret) != proof.Challenge {
		clear(secret)
		return ErrInvalidRecipientProof
	}
	defer clear(secret)
	digest := sha256.Sum256(secret)
	if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(digest[:])), []byte(challenge.ChallengeSHA256)) != 1 {
		return ErrInvalidRecipientProof
	}
	signature, err := base64.RawURLEncoding.Strict().DecodeString(proof.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize || base64.RawURLEncoding.EncodeToString(signature) != proof.Signature ||
		!ed25519.Verify(publicKey, ageRecipientProofPayload(proof), signature) {
		return ErrInvalidRecipientProof
	}
	return nil
}

func validateAgeRecipientChallenge(challenge AgeRecipientChallenge) error {
	if validatePendingAgeRecipientChallenge(PendingAgeRecipientChallenge{
		ChallengeID: challenge.ChallengeID, EntityID: challenge.EntityID,
		RecipientKeyID: challenge.RecipientKeyID, SigningKeyID: challenge.SigningKeyID,
		ChallengeSHA256: challenge.ChallengeSHA256, CreatedAtUnix: challenge.CreatedAtUnix,
		ExpiresAtUnix: challenge.ExpiresAtUnix,
	}) != nil || len(challenge.Ciphertext) == 0 || len(challenge.Ciphertext) > MaxRecipientChallengeBytes*2 {
		return ErrInvalidRecipientProof
	}
	if (challenge.PlacementSigningKeyID == "") != (challenge.PlacementSigningPublicKey == "") {
		return ErrInvalidRecipientProof
	}
	if challenge.PlacementSigningKeyID != "" {
		publicKey, err := base64.RawURLEncoding.Strict().DecodeString(challenge.PlacementSigningPublicKey)
		if err != nil || len(publicKey) != ed25519.PublicKeySize ||
			base64.RawURLEncoding.EncodeToString(publicKey) != challenge.PlacementSigningPublicKey ||
			challenge.PlacementSigningKeyID != Ed25519KeyID(ed25519.PublicKey(publicKey)) {
			clear(publicKey)
			return ErrInvalidRecipientProof
		}
		clear(publicKey)
	}
	if (challenge.TransferSigningKeyID == "") != (challenge.TransferSigningPublicKey == "") {
		return ErrInvalidRecipientProof
	}
	if challenge.TransferSigningKeyID != "" {
		publicKey, err := base64.RawURLEncoding.Strict().DecodeString(challenge.TransferSigningPublicKey)
		if err != nil || len(publicKey) != ed25519.PublicKeySize ||
			base64.RawURLEncoding.EncodeToString(publicKey) != challenge.TransferSigningPublicKey ||
			challenge.TransferSigningKeyID != Ed25519KeyID(ed25519.PublicKey(publicKey)) {
			clear(publicKey)
			return ErrInvalidRecipientProof
		}
		clear(publicKey)
	}
	if challenge.HomeOSTransferRecipientBinding != nil || challenge.HomeOSTransferRecipientBindingSignature != "" {
		transferPublicKey, decodeErr := base64.RawURLEncoding.Strict().DecodeString(challenge.TransferSigningPublicKey)
		if challenge.HomeOSTransferRecipientBinding == nil || challenge.HomeOSTransferRecipientBindingSignature == "" ||
			challenge.HomeOSTransferRecipientBinding.EntityID != "homeos" ||
			challenge.TransferSigningKeyID == "" || challenge.HomeOSTransferRecipientBinding.SigningKeyID != challenge.TransferSigningKeyID ||
			decodeErr != nil || len(transferPublicKey) != ed25519.PublicKeySize ||
			VerifyAgeRecipientBinding(*challenge.HomeOSTransferRecipientBinding, challenge.HomeOSTransferRecipientBindingSignature, ed25519.PublicKey(transferPublicKey)) != nil {
			clear(transferPublicKey)
			return ErrInvalidRecipientProof
		}
		clear(transferPublicKey)
	}
	ciphertext, err := base64.RawURLEncoding.Strict().DecodeString(challenge.Ciphertext)
	if err != nil || len(ciphertext) == 0 || len(ciphertext) > MaxRecipientChallengeBytes || base64.RawURLEncoding.EncodeToString(ciphertext) != challenge.Ciphertext {
		return ErrInvalidRecipientProof
	}
	return nil
}

func validatePendingAgeRecipientChallenge(challenge PendingAgeRecipientChallenge) error {
	if !manifestIDPattern.MatchString(challenge.ChallengeID) || !validEntityID(challenge.EntityID) ||
		!keyIDPattern.MatchString(challenge.RecipientKeyID) || !digestHexPattern.MatchString(challenge.SigningKeyID) ||
		!digestHexPattern.MatchString(challenge.ChallengeSHA256) || challenge.CreatedAtUnix <= 0 || challenge.ExpiresAtUnix <= challenge.CreatedAtUnix ||
		challenge.ExpiresAtUnix-challenge.CreatedAtUnix > int64(MaxRecipientChallengeLifetime/time.Second) {
		return ErrInvalidRecipientProof
	}
	return nil
}

func ageRecipientProofPayload(proof AgeRecipientProof) []byte {
	return lengthPrefixed([]byte("HomeOS-Minecraft-Age-Recipient-Proof"), []byte(proof.ChallengeID),
		[]byte(proof.EntityID), []byte(proof.RecipientKeyID), []byte(proof.SigningKeyID), []byte(proof.Challenge))
}
