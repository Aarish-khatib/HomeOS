package remote

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
)

const (
	MinecraftTargetStageReceiptLegacyVersion  = 1
	MinecraftTargetStageReceiptRuntimeVersion = 2
	MinecraftTargetStageReceiptVersion        = 3
	MinecraftTargetStagePurpose               = "homeos-target-stage"
	maxTargetStageReceiptBytes                = 4096
)

var (
	ErrInvalidTargetStageReceipt = errors.New("Minecraft target-stage receipt is invalid")
	targetCandidateIDPattern     = regexp.MustCompile(`^target-[0-9a-f]{24}$`)
)

// MinecraftTargetStageReceipt is the exact public Hearthside statement that
// one verified backup was staged as a stopped, inactive candidate.
type MinecraftTargetStageReceipt struct {
	Version                int    `json:"version"`
	Purpose                string `json:"purpose"`
	KeyID                  string `json:"keyId"`
	OwnerID                string `json:"ownerId"`
	ProfileID              string `json:"profileId"`
	TargetID               string `json:"targetId"`
	PlacementJobID         string `json:"placementJobId"`
	PlacementEpoch         uint64 `json:"placementEpoch"`
	TransferID             string `json:"transferId"`
	ManifestID             string `json:"manifestId"`
	ManifestDigest         string `json:"manifestDigest"`
	SourceBackupID         string `json:"sourceBackupId"`
	SourceBackupSHA256     string `json:"sourceBackupSha256"`
	SourceBackupBytes      uint64 `json:"sourceBackupBytes"`
	SoftwareFamily         string `json:"softwareFamily,omitempty"`
	GameVersion            string `json:"gameVersion,omitempty"`
	SoftwareVersion        string `json:"softwareVersion,omitempty"`
	JavaMajor              uint16 `json:"javaMajor,omitempty"`
	LaunchKind             string `json:"launchKind,omitempty"`
	Entrypoint             string `json:"entrypoint,omitempty"`
	EntrypointSHA256       string `json:"entrypointSha256,omitempty"`
	TargetProfileID        string `json:"targetProfileId,omitempty"`
	RuntimeContractSHA256  string `json:"runtimeContractSha256,omitempty"`
	MemoryMiB              uint16 `json:"memoryMiB,omitempty"`
	CandidateID            string `json:"candidateId"`
	CandidateTreeSHA256    string `json:"candidateTreeSha256"`
	CandidateState         string `json:"candidateState"`
	MinecraftServiceActive bool   `json:"minecraftServiceActive"`
	IssuedAtUnix           int64  `json:"issuedAtUnix"`
}

// MinecraftTargetStageReceiptEnvelope is the exact detached-signature envelope
// returned by Hearthside's local target-import socket.
type MinecraftTargetStageReceiptEnvelope struct {
	Receipt   MinecraftTargetStageReceipt `json:"receipt"`
	Signature string                      `json:"signature"`
}

var minecraftTargetStageReceiptFields = map[string]struct{}{
	"candidateId": {}, "candidateState": {}, "candidateTreeSha256": {}, "issuedAtUnix": {},
	"entrypoint": {}, "entrypointSha256": {}, "gameVersion": {}, "javaMajor": {}, "launchKind": {},
	"keyId": {}, "manifestDigest": {}, "manifestId": {}, "minecraftServiceActive": {},
	"ownerId": {}, "placementEpoch": {}, "placementJobId": {}, "profileId": {}, "purpose": {},
	"softwareFamily": {}, "softwareVersion": {},
	"sourceBackupBytes": {}, "sourceBackupId": {}, "sourceBackupSha256": {}, "targetId": {},
	"transferId": {}, "version": {},
}

var minecraftTargetStageReceiptV2Fields = map[string]struct{}{
	"candidateId": {}, "candidateState": {}, "candidateTreeSha256": {}, "issuedAtUnix": {},
	"entrypoint": {}, "entrypointSha256": {}, "gameVersion": {}, "javaMajor": {}, "launchKind": {},
	"keyId": {}, "manifestDigest": {}, "manifestId": {}, "minecraftServiceActive": {},
	"ownerId": {}, "placementEpoch": {}, "placementJobId": {}, "profileId": {}, "purpose": {},
	"softwareFamily": {}, "softwareVersion": {},
	"sourceBackupBytes": {}, "sourceBackupId": {}, "sourceBackupSha256": {}, "targetId": {},
	"transferId": {}, "version": {},
}

var minecraftTargetStageReceiptV3Fields = func() map[string]struct{} {
	fields := make(map[string]struct{}, len(minecraftTargetStageReceiptFields)+3)
	for name := range minecraftTargetStageReceiptFields {
		fields[name] = struct{}{}
	}
	fields["targetProfileId"] = struct{}{}
	fields["runtimeContractSha256"] = struct{}{}
	fields["memoryMiB"] = struct{}{}
	return fields
}()

var minecraftTargetStageReceiptLegacyFields = map[string]struct{}{
	"candidateId": {}, "candidateState": {}, "candidateTreeSha256": {}, "issuedAtUnix": {},
	"keyId": {}, "manifestDigest": {}, "manifestId": {}, "minecraftServiceActive": {},
	"ownerId": {}, "placementEpoch": {}, "placementJobId": {}, "profileId": {}, "purpose": {},
	"sourceBackupBytes": {}, "sourceBackupId": {}, "sourceBackupSha256": {}, "targetId": {},
	"transferId": {}, "version": {},
}

// ParseMinecraftTargetStageReceiptEnvelope rejects duplicate, missing, and
// unknown JSON fields before validating the fixed receipt contract.
func ParseMinecraftTargetStageReceiptEnvelope(raw []byte) (MinecraftTargetStageReceiptEnvelope, error) {
	var envelope MinecraftTargetStageReceiptEnvelope
	if len(raw) == 0 || len(raw) > maxTargetStageReceiptBytes || rejectDuplicateJSONKeys(raw) != nil {
		return envelope, ErrInvalidTargetStageReceipt
	}
	var top map[string]json.RawMessage
	if err := decodeStrictJSON(raw, &top); err != nil || len(top) != 2 || top["receipt"] == nil || top["signature"] == nil {
		return envelope, ErrInvalidTargetStageReceipt
	}
	var receiptFields map[string]json.RawMessage
	if err := decodeStrictJSON(top["receipt"], &receiptFields); err != nil {
		return envelope, ErrInvalidTargetStageReceipt
	}
	var version int
	if err := json.Unmarshal(receiptFields["version"], &version); err != nil {
		return envelope, ErrInvalidTargetStageReceipt
	}
	expectedFields := minecraftTargetStageReceiptV3Fields
	switch version {
	case MinecraftTargetStageReceiptLegacyVersion:
		expectedFields = minecraftTargetStageReceiptLegacyFields
	case MinecraftTargetStageReceiptRuntimeVersion:
		expectedFields = minecraftTargetStageReceiptV2Fields
	case MinecraftTargetStageReceiptVersion:
	default:
		return envelope, ErrInvalidTargetStageReceipt
	}
	if len(receiptFields) != len(expectedFields) {
		return envelope, ErrInvalidTargetStageReceipt
	}
	for name := range receiptFields {
		if _, ok := expectedFields[name]; !ok {
			return envelope, ErrInvalidTargetStageReceipt
		}
	}
	if err := decodeStrictJSON(raw, &envelope); err != nil || validateMinecraftTargetStageReceipt(envelope.Receipt) != nil {
		return MinecraftTargetStageReceiptEnvelope{}, ErrInvalidTargetStageReceipt
	}
	return envelope, nil
}

// CanonicalMinecraftTargetStageReceipt returns the Python-compatible signing
// payload: lexicographically sorted keys, compact JSON, and ASCII field values.
func CanonicalMinecraftTargetStageReceipt(receipt MinecraftTargetStageReceipt) ([]byte, error) {
	if err := validateMinecraftTargetStageReceipt(receipt); err != nil {
		return nil, ErrInvalidTargetStageReceipt
	}
	value := map[string]any{
		"candidateId": receipt.CandidateID, "candidateState": receipt.CandidateState,
		"candidateTreeSha256": receipt.CandidateTreeSHA256, "issuedAtUnix": receipt.IssuedAtUnix,
		"keyId": receipt.KeyID, "manifestDigest": receipt.ManifestDigest, "manifestId": receipt.ManifestID,
		"minecraftServiceActive": receipt.MinecraftServiceActive, "ownerId": receipt.OwnerID,
		"placementEpoch": receipt.PlacementEpoch, "placementJobId": receipt.PlacementJobID,
		"profileId": receipt.ProfileID, "purpose": receipt.Purpose,
		"sourceBackupBytes": receipt.SourceBackupBytes, "sourceBackupId": receipt.SourceBackupID,
		"sourceBackupSha256": receipt.SourceBackupSHA256, "targetId": receipt.TargetID,
		"transferId": receipt.TransferID, "version": receipt.Version,
	}
	if receipt.Version >= MinecraftTargetStageReceiptRuntimeVersion {
		value["softwareFamily"] = receipt.SoftwareFamily
		value["gameVersion"] = receipt.GameVersion
		value["softwareVersion"] = receipt.SoftwareVersion
		value["javaMajor"] = receipt.JavaMajor
		value["launchKind"] = receipt.LaunchKind
		value["entrypoint"] = receipt.Entrypoint
		value["entrypointSha256"] = receipt.EntrypointSHA256
	}
	if receipt.Version == MinecraftTargetStageReceiptVersion {
		value["targetProfileId"] = receipt.TargetProfileID
		value["runtimeContractSha256"] = receipt.RuntimeContractSHA256
		value["memoryMiB"] = receipt.MemoryMiB
	}
	canonical, err := json.Marshal(value)
	if err != nil || len(canonical) == 0 || len(canonical) > maxTargetStageReceiptBytes || !isASCII(canonical) {
		return nil, ErrInvalidTargetStageReceipt
	}
	return canonical, nil
}

// VerifyMinecraftTargetStageReceipt verifies the exact receipt under a
// separately pinned Hearthside Ed25519 public key.
func VerifyMinecraftTargetStageReceipt(envelope MinecraftTargetStageReceiptEnvelope, publicKey ed25519.PublicKey) error {
	if len(publicKey) != ed25519.PublicKeySize || envelope.Receipt.KeyID != Ed25519KeyID(publicKey) ||
		len(envelope.Signature) == 0 || len(envelope.Signature) > MaxEncodedSignatureBytes {
		return ErrInvalidTargetStageReceipt
	}
	signature, err := base64.RawURLEncoding.Strict().DecodeString(envelope.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize || base64.RawURLEncoding.EncodeToString(signature) != envelope.Signature {
		return ErrInvalidTargetStageReceipt
	}
	canonical, err := CanonicalMinecraftTargetStageReceipt(envelope.Receipt)
	if err != nil || !ed25519.Verify(publicKey, canonical, signature) {
		return ErrInvalidTargetStageReceipt
	}
	return nil
}

// DecodeAndVerifyMinecraftTargetStageReceipt validates the wire envelope,
// verifies its target signature, and returns the typed receipt and its
// canonical signed bytes for digesting/auditing.
func DecodeAndVerifyMinecraftTargetStageReceipt(raw []byte, publicKey ed25519.PublicKey) (MinecraftTargetStageReceipt, []byte, error) {
	envelope, err := ParseMinecraftTargetStageReceiptEnvelope(raw)
	if err != nil || VerifyMinecraftTargetStageReceipt(envelope, publicKey) != nil {
		return MinecraftTargetStageReceipt{}, nil, ErrInvalidTargetStageReceipt
	}
	canonical, err := CanonicalMinecraftTargetStageReceipt(envelope.Receipt)
	if err != nil {
		return MinecraftTargetStageReceipt{}, nil, ErrInvalidTargetStageReceipt
	}
	return envelope.Receipt, canonical, nil
}

// MinecraftTargetAttestationFingerprint returns the human-checkable target
// fingerprint used during the owner-controlled key pin ceremony.
func MinecraftTargetAttestationFingerprint(publicKey ed25519.PublicKey) string {
	keyID := Ed25519KeyID(publicKey)
	if keyID == "" {
		return ""
	}
	return "SHA256:" + strings.ToUpper(keyID)
}

func validateMinecraftTargetStageReceipt(receipt MinecraftTargetStageReceipt) error {
	if (receipt.Version != MinecraftTargetStageReceiptLegacyVersion && receipt.Version != MinecraftTargetStageReceiptRuntimeVersion &&
		receipt.Version != MinecraftTargetStageReceiptVersion) || receipt.Purpose != MinecraftTargetStagePurpose ||
		!digestHexPattern.MatchString(receipt.KeyID) || !ownerIDPattern.MatchString(receipt.OwnerID) ||
		!profileIDPattern.MatchString(receipt.ProfileID) || !validTargetID(receipt.TargetID) || receipt.TargetID == "local" ||
		!manifestIDPattern.MatchString(receipt.PlacementJobID) || receipt.PlacementEpoch == 0 ||
		!manifestIDPattern.MatchString(receipt.TransferID) || receipt.ManifestID != receipt.TransferID ||
		!manifestIDPattern.MatchString(receipt.ManifestID) || !digestHexPattern.MatchString(receipt.ManifestDigest) ||
		!backupIDPattern.MatchString(receipt.SourceBackupID) || !digestHexPattern.MatchString(receipt.SourceBackupSHA256) ||
		receipt.SourceBackupBytes == 0 || receipt.SourceBackupBytes > uint64(MaxTransferArchiveBytes) ||
		!targetCandidateIDPattern.MatchString(receipt.CandidateID) || !digestHexPattern.MatchString(receipt.CandidateTreeSHA256) ||
		receipt.MinecraftServiceActive || receipt.IssuedAtUnix <= 0 {
		return ErrInvalidTargetStageReceipt
	}
	if receipt.Version == MinecraftTargetStageReceiptLegacyVersion {
		if receipt.SoftwareFamily != "" || receipt.GameVersion != "" || receipt.SoftwareVersion != "" || receipt.JavaMajor != 0 ||
			receipt.LaunchKind != "" || receipt.Entrypoint != "" || receipt.EntrypointSHA256 != "" ||
			receipt.TargetProfileID != "" || receipt.RuntimeContractSHA256 != "" || receipt.MemoryMiB != 0 || receipt.CandidateState != "installing" {
			return ErrInvalidTargetStageReceipt
		}
	} else if !validMinecraftTransferFamily(receipt.SoftwareFamily) ||
		!gameVersionPattern.MatchString(receipt.GameVersion) || !softwareNamePattern.MatchString(receipt.SoftwareVersion) ||
		!validTransferRuntimeContract(receipt.JavaMajor, receipt.LaunchKind, receipt.Entrypoint, receipt.EntrypointSHA256) {
		return ErrInvalidTargetStageReceipt
	} else if receipt.Version == MinecraftTargetStageReceiptRuntimeVersion {
		if receipt.TargetProfileID != "" || receipt.RuntimeContractSHA256 != "" || receipt.MemoryMiB != 0 || receipt.CandidateState != "installing" {
			return ErrInvalidTargetStageReceipt
		}
	} else {
		runtimeDigest, err := MinecraftRuntimeContractSHA256(receipt.SoftwareFamily, receipt.GameVersion,
			receipt.SoftwareVersion, receipt.JavaMajor, receipt.LaunchKind, receipt.Entrypoint, receipt.EntrypointSHA256)
		if err != nil || receipt.TargetProfileID != receipt.CandidateID || !digestHexPattern.MatchString(receipt.RuntimeContractSHA256) ||
			receipt.RuntimeContractSHA256 != runtimeDigest || receipt.MemoryMiB < 1024 || receipt.MemoryMiB > 3600 || receipt.CandidateState != "ready" {
			return ErrInvalidTargetStageReceipt
		}
	}
	return nil
}

// MinecraftRuntimeContractSHA256 hashes the exact seven-field manifest runtime
// identity as compact, lexicographically sorted ASCII JSON. This is also the
// cross-language canonical form used by Hearthside target-ready receipts.
func MinecraftRuntimeContractSHA256(softwareFamily, gameVersion, softwareVersion string, javaMajor uint16,
	launchKind, entrypoint, entrypointSHA256 string) (string, error) {
	if !validMinecraftTransferFamily(softwareFamily) || !gameVersionPattern.MatchString(gameVersion) ||
		!softwareNamePattern.MatchString(softwareVersion) || !validTransferRuntimeContract(javaMajor, launchKind, entrypoint, entrypointSHA256) {
		return "", ErrInvalidTargetStageReceipt
	}
	canonical, err := json.Marshal(map[string]any{
		"softwareFamily":   softwareFamily,
		"gameVersion":      gameVersion,
		"softwareVersion":  softwareVersion,
		"javaMajor":        javaMajor,
		"launchKind":       launchKind,
		"entrypoint":       entrypoint,
		"entrypointSha256": entrypointSHA256,
	})
	if err != nil || !isASCII(canonical) {
		return "", ErrInvalidTargetStageReceipt
	}
	digest := sha256.Sum256(canonical)
	return hex.EncodeToString(digest[:]), nil
}

func validMinecraftTransferFamily(value string) bool {
	switch value {
	case "vanilla", "fabric", "quilt", "forge", "neoforge", "paper", "purpur":
		return true
	default:
		return false
	}
}

func decodeStrictJSON(raw []byte, destination any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return fmt.Errorf("trailing JSON data")
	}
	return nil
}

func rejectDuplicateJSONKeys(raw []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := consumeJSONValue(decoder); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return ErrInvalidTargetStageReceipt
	}
	return nil
}

func consumeJSONValue(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, isDelimiter := token.(json.Delim)
	if !isDelimiter {
		return nil
	}
	switch delimiter {
	case '{':
		seen := make(map[string]struct{})
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return ErrInvalidTargetStageReceipt
			}
			if _, exists := seen[key]; exists {
				return ErrInvalidTargetStageReceipt
			}
			seen[key] = struct{}{}
			if err := consumeJSONValue(decoder); err != nil {
				return err
			}
		}
		_, err = decoder.Token()
		return err
	case '[':
		for decoder.More() {
			if err := consumeJSONValue(decoder); err != nil {
				return err
			}
		}
		_, err = decoder.Token()
		return err
	default:
		return ErrInvalidTargetStageReceipt
	}
}

func isASCII(value []byte) bool {
	for _, character := range value {
		if character > 0x7f {
			return false
		}
	}
	return true
}

// MinecraftTargetStageReceiptDigest hashes the canonical receipt statement.
func MinecraftTargetStageReceiptDigest(receipt MinecraftTargetStageReceipt) ([sha256.Size]byte, error) {
	canonical, err := CanonicalMinecraftTargetStageReceipt(receipt)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(canonical), nil
}

// MinecraftTargetStageReceiptDigestHex returns the hexadecimal receipt digest.
func MinecraftTargetStageReceiptDigestHex(receipt MinecraftTargetStageReceipt) (string, error) {
	digest, err := MinecraftTargetStageReceiptDigest(receipt)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(digest[:]), nil
}
