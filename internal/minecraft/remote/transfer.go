package remote

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"regexp"
	"strings"

	"filippo.io/age"
)

const (
	TransferManifestLegacyVersion uint32 = 2
	TransferManifestVersion       uint32 = 3
)

// MaxTransferArchiveBytes bounds plaintext transfer and its streaming helpers.
// Callers must also reserve space for ciphertext, extraction, and rollback.
const MaxTransferArchiveBytes int64 = 16 << 30

var (
	manifestIDPattern   = regexp.MustCompile(`^[0-9a-f]{32}$`)
	ownerIDPattern      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
	keyIDPattern        = regexp.MustCompile(`^[0-9a-f]{32}$`)
	digestHexPattern    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	softwareNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`)
	gameVersionPattern  = regexp.MustCompile(`^[0-9]{1,3}\.[0-9]{1,3}(?:\.[0-9]{1,3})?(?:-[a-zA-Z0-9.-]+)?$`)

	ErrInvalidTransferManifest  = errors.New("Minecraft transfer manifest is invalid")
	ErrInvalidRecipientBinding  = errors.New("Minecraft age recipient binding is invalid")
	ErrInvalidTransferSignature = errors.New("Minecraft transfer manifest signature is invalid")
	ErrInvalidTransferArchive   = errors.New("Minecraft encrypted archive is invalid")
	ErrTransferTooLarge         = errors.New("Minecraft transfer archive exceeds its configured limit")
)

// AgeKeyPair keeps its identity private to the type. SecretIdentity is an
// explicit operation intended only for private state-file persistence or a
// decrypt call; callers must never log, serialize, or return that value.
type AgeKeyPair struct {
	keyID     string
	identity  string
	recipient string
}

func GenerateAgeKeyPair() (AgeKeyPair, error) {
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		return AgeKeyPair{}, err
	}
	keyID, err := randomHexID()
	if err != nil {
		return AgeKeyPair{}, err
	}
	return AgeKeyPair{keyID: keyID, identity: identity.String(), recipient: identity.Recipient().String()}, nil
}

func ParseAgeKeyPair(keyID, secretIdentity string) (AgeKeyPair, error) {
	if !keyIDPattern.MatchString(keyID) {
		return AgeKeyPair{}, ErrInvalidRecipientBinding
	}
	identity, err := age.ParseX25519Identity(secretIdentity)
	if err != nil || identity.String() != secretIdentity {
		return AgeKeyPair{}, ErrInvalidRecipientBinding
	}
	return AgeKeyPair{keyID: keyID, identity: identity.String(), recipient: identity.Recipient().String()}, nil
}

func (pair AgeKeyPair) KeyID() string { return pair.keyID }

func (pair AgeKeyPair) Recipient() string { return pair.recipient }

func (pair AgeKeyPair) SecretIdentity() string { return pair.identity }

// Clear drops this value's reference to the secret age identity. Go strings
// cannot be reliably zeroed, so callers should keep the lifetime short.
func (pair *AgeKeyPair) Clear() {
	if pair != nil {
		pair.identity = ""
	}
}

// AgeRecipientBinding associates a public age recipient with one Ed25519
// identity. Its signature prevents an enrollment message from swapping the
// encrypted-backup destination independently of the request-signing key, but
// does not prove possession of the age private identity; pairing must also
// verify an AgeRecipientProof for a fresh encrypted challenge.
type AgeRecipientBinding struct {
	EntityID        string `json:"entityId"`
	SigningKeyID    string `json:"signingKeyId"`
	RecipientKeyID  string `json:"recipientKeyId"`
	Recipient       string `json:"recipient"`
	ProtocolVersion uint32 `json:"protocolVersion"`
}

func NewAgeRecipientBinding(entityID, recipientKeyID, recipient string, signingPublicKey ed25519.PublicKey) (AgeRecipientBinding, error) {
	binding := AgeRecipientBinding{
		EntityID: entityID, SigningKeyID: Ed25519KeyID(signingPublicKey),
		RecipientKeyID: recipientKeyID, Recipient: recipient, ProtocolVersion: ProtocolVersion,
	}
	if err := validateRecipientBinding(binding); err != nil {
		return AgeRecipientBinding{}, err
	}
	return binding, nil
}

func SignAgeRecipientBinding(binding AgeRecipientBinding, privateKey ed25519.PrivateKey) (string, error) {
	if err := validateRecipientBinding(binding); err != nil || !validPrivateKey(privateKey) {
		return "", ErrInvalidRecipientBinding
	}
	if binding.SigningKeyID != Ed25519KeyID(privateKey.Public().(ed25519.PublicKey)) {
		return "", ErrInvalidRecipientBinding
	}
	payload, err := recipientBindingPayload(binding)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(ed25519.Sign(privateKey, payload)), nil
}

func VerifyAgeRecipientBinding(binding AgeRecipientBinding, signature string, publicKey ed25519.PublicKey) error {
	if err := validateRecipientBinding(binding); err != nil || len(publicKey) != ed25519.PublicKeySize || len(signature) == 0 || len(signature) > MaxEncodedSignatureBytes || binding.SigningKeyID != Ed25519KeyID(publicKey) {
		return ErrInvalidRecipientBinding
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(signature)
	if err != nil || len(decoded) != ed25519.SignatureSize || base64.RawURLEncoding.EncodeToString(decoded) != signature {
		return ErrInvalidRecipientBinding
	}
	payload, err := recipientBindingPayload(binding)
	if err != nil || !ed25519.Verify(publicKey, payload, decoded) {
		return ErrInvalidRecipientBinding
	}
	return nil
}

// Ed25519KeyID is the full SHA-256 digest of the public key. It is a stable
// non-secret identifier suitable for signed key-rotation and manifest records.
func Ed25519KeyID(publicKey ed25519.PublicKey) string {
	if len(publicKey) != ed25519.PublicKeySize {
		return ""
	}
	digest := sha256.Sum256(publicKey)
	return hex.EncodeToString(digest[:])
}

// TransferManifest is the exact signed identity of one encrypted backup
// transfer. Recipient is public encryption metadata; the age private identity
// is never part of a manifest or HomeOS API response.
type TransferManifest struct {
	Version              uint32 `json:"version"`
	ManifestID           string `json:"manifestId"`
	OwnerID              string `json:"ownerId"`
	ProfileID            string `json:"profileId"`
	SourceID             string `json:"sourceId"`
	DestinationID        string `json:"destinationId"`
	Direction            string `json:"direction"`
	Epoch                uint64 `json:"epoch"`
	HearthsideBuild      string `json:"hearthsideBuild"`
	SoftwareFamily       string `json:"softwareFamily"`
	GameVersion          string `json:"gameVersion"`
	SoftwareVersion      string `json:"softwareVersion"`
	JavaMajor            uint16 `json:"javaMajor,omitempty"`
	LaunchKind           string `json:"launchKind,omitempty"`
	Entrypoint           string `json:"entrypoint,omitempty"`
	EntrypointSHA256     string `json:"entrypointSha256,omitempty"`
	JobID                string `json:"jobId"`
	BackupID             string `json:"backupId"`
	ArchiveBytes         uint64 `json:"archiveBytes"`
	ArchiveSHA256        string `json:"archiveSha256"`
	RecipientKeyID       string `json:"recipientKeyId"`
	Recipient            string `json:"recipient"`
	TransferSigningKeyID string `json:"transferSigningKeyId"`
	CreatedAtUnix        int64  `json:"createdAtUnix"`
}

func NewTransferManifestID() (string, error) { return randomHexID() }

func SignTransferManifest(manifest TransferManifest, privateKey ed25519.PrivateKey) (string, error) {
	if manifest.Version != TransferManifestVersion || validateTransferManifest(manifest) != nil || !validPrivateKey(privateKey) {
		return "", ErrInvalidTransferManifest
	}
	publicKey := privateKey.Public().(ed25519.PublicKey)
	if manifest.TransferSigningKeyID != Ed25519KeyID(publicKey) {
		return "", ErrInvalidTransferManifest
	}
	payload, err := transferManifestPayload(manifest)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(ed25519.Sign(privateKey, payload)), nil
}

// ValidateTransferManifest validates all fields that define a transfer identity
// without requiring the private signing key. Callers must still verify the
// signature against their independently trusted public key.
func ValidateTransferManifest(manifest TransferManifest) error {
	return validateTransferManifest(manifest)
}

// ValidateMinecraftTransferRuntimeContract checks the portable runtime identity
// that HomeOS signs for a target. It accepts only an exact Java launcher form;
// callers must not pass arbitrary source JVM arguments through this contract.
func ValidateMinecraftTransferRuntimeContract(javaMajor uint16, launchKind, entrypoint, entrypointSHA256 string) error {
	if !validTransferRuntimeContract(javaMajor, launchKind, entrypoint, entrypointSHA256) {
		return ErrInvalidTransferManifest
	}
	return nil
}

// VerifyTransferManifest checks the signature and requires exact equality with
// the manifest assembled from the active durable transfer job. Passing a
// manifest copied from the incoming bytes as expected defeats replay binding.
func VerifyTransferManifest(manifest TransferManifest, signature string, publicKey ed25519.PublicKey, expected TransferManifest) error {
	if err := validateTransferManifest(manifest); err != nil || validateTransferManifest(expected) != nil || manifest != expected ||
		len(publicKey) != ed25519.PublicKeySize || manifest.TransferSigningKeyID != Ed25519KeyID(publicKey) {
		return ErrInvalidTransferManifest
	}
	if len(signature) == 0 || len(signature) > MaxEncodedSignatureBytes {
		return ErrInvalidTransferSignature
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(signature)
	if err != nil || len(decoded) != ed25519.SignatureSize || base64.RawURLEncoding.EncodeToString(decoded) != signature {
		return ErrInvalidTransferSignature
	}
	payload, err := transferManifestPayload(manifest)
	if err != nil || !ed25519.Verify(publicKey, payload, decoded) {
		return ErrInvalidTransferSignature
	}
	return nil
}

// EncryptArchive streams plaintext into age encryption while calculating the
// exact signed archive length and digest. On error, the caller must discard the
// incomplete ciphertext staging object instead of publishing it.
func EncryptArchive(dst io.Writer, src io.Reader, recipientText string, maxPlainBytes int64) (uint64, string, error) {
	if dst == nil || src == nil || maxPlainBytes <= 0 || maxPlainBytes > MaxTransferArchiveBytes {
		return 0, "", ErrInvalidTransferArchive
	}
	recipient, err := age.ParseX25519Recipient(recipientText)
	if err != nil || recipient.String() != recipientText {
		return 0, "", ErrInvalidRecipientBinding
	}
	encrypted, err := age.Encrypt(dst, recipient)
	if err != nil {
		return 0, "", err
	}
	hasher := sha256.New()
	limited := io.LimitReader(src, maxPlainBytes+1)
	count, copyErr := io.Copy(encrypted, io.TeeReader(limited, hasher))
	closeErr := encrypted.Close()
	if copyErr != nil {
		return 0, "", copyErr
	}
	if closeErr != nil {
		return 0, "", closeErr
	}
	if count == 0 {
		return 0, "", ErrInvalidTransferArchive
	}
	if count > maxPlainBytes {
		return 0, "", ErrTransferTooLarge
	}
	return uint64(count), hex.EncodeToString(hasher.Sum(nil)), nil
}

// DecryptArchive writes to a private, unpublished staging writer and checks
// both exact length and SHA-256 before returning success. Any error may leave
// plaintext bytes in dst, so the caller must delete that entire staging object.
func DecryptArchive(dst io.Writer, src io.Reader, identityText string, expectedBytes uint64, expectedSHA256 string, maxPlainBytes int64) error {
	if dst == nil || src == nil || maxPlainBytes <= 0 || maxPlainBytes > MaxTransferArchiveBytes || expectedBytes == 0 || expectedBytes > uint64(maxPlainBytes) ||
		!digestHexPattern.MatchString(expectedSHA256) {
		return ErrInvalidTransferArchive
	}
	identity, err := age.ParseX25519Identity(identityText)
	if err != nil || identity.String() != identityText {
		return ErrInvalidRecipientBinding
	}
	decrypted, err := age.Decrypt(src, identity)
	if err != nil {
		return ErrInvalidTransferArchive
	}
	hasher := sha256.New()
	limited := io.LimitReader(decrypted, int64(expectedBytes)+1)
	count, err := io.Copy(io.MultiWriter(dst, hasher), limited)
	if err != nil {
		return ErrInvalidTransferArchive
	}
	if uint64(count) != expectedBytes || subtle.ConstantTimeCompare([]byte(hex.EncodeToString(hasher.Sum(nil))), []byte(expectedSHA256)) != 1 {
		return ErrInvalidTransferArchive
	}
	return nil
}

func validateRecipientBinding(binding AgeRecipientBinding) error {
	if !validEntityID(binding.EntityID) || !keyIDPattern.MatchString(binding.RecipientKeyID) ||
		!digestHexPattern.MatchString(binding.SigningKeyID) || binding.ProtocolVersion != ProtocolVersion {
		return ErrInvalidRecipientBinding
	}
	recipient, err := age.ParseX25519Recipient(binding.Recipient)
	if err != nil || recipient.String() != binding.Recipient {
		return ErrInvalidRecipientBinding
	}
	return nil
}

func recipientBindingPayload(binding AgeRecipientBinding) ([]byte, error) {
	if err := validateRecipientBinding(binding); err != nil {
		return nil, err
	}
	return lengthPrefixed([]byte("HomeOS-Minecraft-Age-Recipient-Binding"), uint32Bytes(binding.ProtocolVersion),
		[]byte(binding.EntityID), []byte(binding.SigningKeyID), []byte(binding.RecipientKeyID), []byte(binding.Recipient)), nil
}

func validateTransferManifest(manifest TransferManifest) error {
	if (manifest.Version != TransferManifestLegacyVersion && manifest.Version != TransferManifestVersion) ||
		!manifestIDPattern.MatchString(manifest.ManifestID) ||
		!ownerIDPattern.MatchString(manifest.OwnerID) || !profileIDPattern.MatchString(manifest.ProfileID) ||
		!manifestEndpointID(manifest.SourceID) || !manifestEndpointID(manifest.DestinationID) || manifest.SourceID == manifest.DestinationID ||
		manifest.Epoch == 0 || !softwareNamePattern.MatchString(manifest.HearthsideBuild) ||
		!softwareNamePattern.MatchString(manifest.SoftwareFamily) || !gameVersionPattern.MatchString(manifest.GameVersion) ||
		!softwareNamePattern.MatchString(manifest.SoftwareVersion) ||
		!manifestIDPattern.MatchString(manifest.JobID) || !backupIDPattern.MatchString(manifest.BackupID) || manifest.ArchiveBytes == 0 || manifest.ArchiveBytes > uint64(MaxTransferArchiveBytes) || !digestHexPattern.MatchString(manifest.ArchiveSHA256) ||
		!keyIDPattern.MatchString(manifest.RecipientKeyID) || !digestHexPattern.MatchString(manifest.TransferSigningKeyID) || manifest.CreatedAtUnix <= 0 {
		return ErrInvalidTransferManifest
	}
	if manifest.Version == TransferManifestLegacyVersion {
		if manifest.JavaMajor != 0 || manifest.LaunchKind != "" || manifest.Entrypoint != "" || manifest.EntrypointSHA256 != "" {
			return ErrInvalidTransferManifest
		}
	} else if !validTransferRuntimeContract(manifest.JavaMajor, manifest.LaunchKind, manifest.Entrypoint, manifest.EntrypointSHA256) {
		return ErrInvalidTransferManifest
	}
	if manifest.SourceID == "local" {
		if manifest.Direction != "local-to-remote" || manifest.DestinationID == "local" {
			return ErrInvalidTransferManifest
		}
	} else if manifest.DestinationID == "local" {
		if manifest.Direction != "remote-to-local" {
			return ErrInvalidTransferManifest
		}
	} else {
		return ErrInvalidTransferManifest
	}
	recipient, err := age.ParseX25519Recipient(manifest.Recipient)
	if err != nil || recipient.String() != manifest.Recipient {
		return ErrInvalidTransferManifest
	}
	return nil
}

func transferManifestPayload(manifest TransferManifest) ([]byte, error) {
	if err := validateTransferManifest(manifest); err != nil {
		return nil, err
	}
	fields := [][]byte{
		[]byte("HomeOS-Minecraft-Transfer-Manifest"), uint32Bytes(manifest.Version), []byte(manifest.ManifestID),
		[]byte(manifest.OwnerID), []byte(manifest.ProfileID), []byte(manifest.SourceID), []byte(manifest.DestinationID),
		[]byte(manifest.Direction), uint64Bytes(manifest.Epoch), []byte(manifest.HearthsideBuild),
		[]byte(manifest.SoftwareFamily), []byte(manifest.GameVersion), []byte(manifest.SoftwareVersion), []byte(manifest.JobID), []byte(manifest.BackupID),
		uint64Bytes(manifest.ArchiveBytes), []byte(manifest.ArchiveSHA256), []byte(manifest.RecipientKeyID),
		[]byte(manifest.Recipient), []byte(manifest.TransferSigningKeyID), uint64Bytes(uint64(manifest.CreatedAtUnix)),
	}
	if manifest.Version == TransferManifestVersion {
		fields = append(fields, uint32Bytes(uint32(manifest.JavaMajor)), []byte(manifest.LaunchKind),
			[]byte(manifest.Entrypoint), []byte(manifest.EntrypointSHA256))
	}
	return lengthPrefixed(fields...), nil
}

func validTransferRuntimeContract(javaMajor uint16, launchKind, entrypoint, entrypointSHA256 string) bool {
	if javaMajor != 8 && javaMajor != 11 && javaMajor != 16 && javaMajor != 17 && javaMajor != 21 && javaMajor != 25 && javaMajor != 26 {
		return false
	}
	if launchKind != "jar" && launchKind != "argfile" {
		return false
	}
	if entrypoint == "" || len(entrypoint) > 256 || entrypoint[0] == '/' || strings.ContainsAny(entrypoint, "\\:\x00") ||
		!digestHexPattern.MatchString(entrypointSHA256) {
		return false
	}
	for _, part := range strings.Split(entrypoint, "/") {
		if part == "" || part == "." || part == ".." || strings.ContainsAny(part, "\r\n") {
			return false
		}
		for _, character := range part {
			if character < 0x20 || character == 0x7f {
				return false
			}
		}
	}
	return true
}

func manifestEndpointID(value string) bool {
	return value == "local" || validTargetID(value)
}

func validEntityID(value string) bool {
	return ownerIDPattern.MatchString(value) || value == "homeos"
}

func randomHexID() (string, error) {
	var value [16]byte
	if _, err := io.ReadFull(rand.Reader, value[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(value[:]), nil
}

func uint32Bytes(value uint32) []byte {
	var encoded [4]byte
	binary.BigEndian.PutUint32(encoded[:], value)
	return encoded[:]
}

func uint64Bytes(value uint64) []byte {
	var encoded [8]byte
	binary.BigEndian.PutUint64(encoded[:], value)
	return encoded[:]
}

func lengthPrefixed(fields ...[]byte) []byte {
	var payload []byte
	for _, field := range fields {
		var length [4]byte
		binary.BigEndian.PutUint32(length[:], uint32(len(field)))
		payload = append(payload, length[:]...)
		payload = append(payload, field...)
	}
	return payload
}
