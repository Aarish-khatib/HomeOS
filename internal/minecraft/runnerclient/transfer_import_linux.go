//go:build linux

package runnerclient

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"homeos/internal/manifest"
	"homeos/internal/minecraft/hearthsidebackup"
	minecraftremote "homeos/internal/minecraft/remote"
)

const (
	defaultTargetImportSocket    = "/run/minecraft-server-kit-runner-control/target-import.sock"
	targetImportRecoveryVersion  = 3
	targetImportReadyVersion     = 4
	targetImportMaxHeaderBytes   = 4096
	targetImportMaxResponseBytes = 4096
	targetImportIdleTimeout      = 45 * time.Second
	targetImportTotalTimeout     = 6 * time.Hour
)

var targetCandidateIDPattern = regexp.MustCompile(`^target-[0-9a-f]{24}$`)

var (
	targetImportRecoveryEndFramePrefix = []byte("HSTIMP3\x00")
	targetImportReadyEndFramePrefix    = []byte("HSTIMP4\x00")
)

// MinecraftTargetCandidateStageResult reports candidate staging and HomeOS
// receipt acceptance. PlacementAdvanced is true only after HomeOS confirms the
// exact pinned Hearthside receipt and target-staged placement transition.
type MinecraftTargetCandidateStageResult struct {
	TransferID           string          `json:"transferId"`
	CandidateID          string          `json:"candidateId"`
	State                string          `json:"state"`
	PlacementAdvanced    bool            `json:"placementAdvanced"`
	TargetReceiptTrusted bool            `json:"targetReceiptTrusted"`
	TargetAttestation    json.RawMessage `json:"targetAttestation"`
}

type targetImportBinding struct {
	OwnerID            string `json:"ownerId"`
	ProfileID          string `json:"profileId"`
	TargetID           string `json:"targetId"`
	PlacementJobID     string `json:"placementJobId"`
	PlacementEpoch     uint64 `json:"placementEpoch"`
	TransferID         string `json:"transferId"`
	ManifestDigest     string `json:"manifestDigest"`
	SourceBackupID     string `json:"sourceBackupId"`
	SourceBackupSHA256 string `json:"sourceBackupSha256"`
	SourceBackupBytes  uint64 `json:"sourceBackupBytes"`
	SoftwareFamily     string `json:"softwareFamily,omitempty"`
	GameVersion        string `json:"gameVersion,omitempty"`
	SoftwareVersion    string `json:"softwareVersion,omitempty"`
	JavaMajor          uint16 `json:"javaMajor,omitempty"`
	LaunchKind         string `json:"launchKind,omitempty"`
	Entrypoint         string `json:"entrypoint,omitempty"`
	EntrypointSHA256   string `json:"entrypointSha256,omitempty"`
}

type targetImportHeader struct {
	Version   int                 `json:"version"`
	RequestID string              `json:"requestId"`
	Operation string              `json:"operation"`
	Binding   targetImportBinding `json:"binding"`
}

type targetImportReceipt struct {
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

type targetImportSignedReceipt struct {
	Receipt   targetImportReceipt `json:"receipt"`
	Signature string              `json:"signature"`
}

type targetImportResponse struct {
	Version   int             `json:"version"`
	RequestID string          `json:"requestId"`
	OK        bool            `json:"ok"`
	Receipt   json.RawMessage `json:"receipt"`
}

// StageMinecraftTransferCandidate is the legacy protocol-v3 recovery operation.
// It validates an acknowledged encrypted transfer, streams a second decryption
// pass to Hearthside, and accepts only an installing receipt. It never writes
// plaintext to disk or advances HomeOS placement.
func StageMinecraftTransferCandidate(ctx context.Context, stateDir, transferID string) (MinecraftTargetCandidateStageResult, error) {
	return stageMinecraftTransferCandidate(ctx, stateDir, transferID, defaultTargetImportSocket)
}

// StageAndConfirmMinecraftTransferCandidate uses protocol v4 to prepare and
// register a stopped target profile, then submits its signed ready receipt over
// the paired runner's authenticated HomeOS channel. The encrypted transfer is
// retained if HomeOS confirmation fails, allowing the same receipt to retry.
func StageAndConfirmMinecraftTransferCandidate(ctx context.Context, stateDir, transferID string) (MinecraftTargetCandidateStageResult, error) {
	result, err := stageMinecraftTransferCandidateWithProtocol(ctx, stateDir, transferID, defaultTargetImportSocket, targetImportReadyVersion)
	if err != nil {
		return MinecraftTargetCandidateStageResult{}, err
	}
	identity, err := Load(stateDir)
	if err != nil || identity.Status != "paired" || identity.RunnerID == "" {
		identity.Clear()
		return MinecraftTargetCandidateStageResult{}, ErrStateUnavailable
	}
	defer identity.Clear()
	envelope, err := minecraftremote.ParseMinecraftTargetStageReceiptEnvelope(result.TargetAttestation)
	if err != nil || envelope.Receipt.Version != minecraftremote.MinecraftTargetStageReceiptVersion ||
		envelope.Receipt.TransferID != transferID || envelope.Receipt.TargetID != identity.RunnerID ||
		envelope.Receipt.CandidateID != result.CandidateID || envelope.Receipt.TargetProfileID != result.CandidateID {
		return MinecraftTargetCandidateStageResult{}, ErrControlUnavailable
	}
	client, err := NewControlClient(identity, ControlOptions{Timeout: defaultControlTimeout})
	if err != nil {
		return MinecraftTargetCandidateStageResult{}, ErrControlUnavailable
	}
	defer client.Close()
	if err := client.completeMinecraftTargetStageReceipt(ctx, transferID, result.TargetAttestation, envelope); err != nil {
		return MinecraftTargetCandidateStageResult{}, ErrControlUnavailable
	}
	result.State = string(minecraftremote.PhaseTargetStaged)
	result.PlacementAdvanced = true
	result.TargetReceiptTrusted = true
	return result, nil
}

func stageMinecraftTransferCandidate(ctx context.Context, stateDir, transferID, socketPath string) (MinecraftTargetCandidateStageResult, error) {
	return stageMinecraftTransferCandidateWithProtocol(ctx, stateDir, transferID, socketPath, targetImportRecoveryVersion)
}

func stageMinecraftTransferCandidateWithProtocol(ctx context.Context, stateDir, transferID, socketPath string,
	protocolVersion int) (MinecraftTargetCandidateStageResult, error) {
	if ctx == nil || ctx.Err() != nil || !controlTransferIDPattern.MatchString(transferID) ||
		!filepath.IsAbs(stateDir) || filepath.Clean(stateDir) != stateDir || stateDir == string(filepath.Separator) ||
		!filepath.IsAbs(socketPath) || filepath.Clean(socketPath) != socketPath || socketPath == string(filepath.Separator) ||
		(protocolVersion != targetImportRecoveryVersion && protocolVersion != targetImportReadyVersion) {
		return MinecraftTargetCandidateStageResult{}, ErrInvalidEnrollment
	}
	identity, err := Load(stateDir)
	if err != nil || identity.Status != "paired" || identity.RunnerID == "" {
		identity.Clear()
		return MinecraftTargetCandidateStageResult{}, ErrStateUnavailable
	}
	defer identity.Clear()

	transferKey := identity.TransferSigningPublicKey()
	if len(transferKey) != 32 || identity.TransferSigningKeyID() != minecraftremote.Ed25519KeyID(transferKey) {
		clear(transferKey)
		return MinecraftTargetCandidateStageResult{}, ErrControlUnavailable
	}
	defer clear(transferKey)
	runnerKey := identity.SigningPublicKey()
	if len(runnerKey) != 32 || identity.AgeBinding.EntityID != identity.RunnerID ||
		identity.AgeBinding.SigningKeyID != minecraftremote.Ed25519KeyID(runnerKey) ||
		minecraftremote.VerifyAgeRecipientBinding(identity.AgeBinding, identity.AgeBindingSignature, runnerKey) != nil {
		clear(runnerKey)
		return MinecraftTargetCandidateStageResult{}, ErrControlUnavailable
	}
	clear(runnerKey)

	store, err := OpenMinecraftTransferStageStore(stateDir)
	if err != nil {
		return MinecraftTargetCandidateStageResult{}, ErrStateUnavailable
	}
	defer store.Close()
	stageCtx, cancel := context.WithTimeout(ctx, targetImportTotalTimeout)
	defer cancel()
	stage, err := store.Begin(stageCtx, transferID)
	if err != nil {
		return MinecraftTargetCandidateStageResult{}, ErrControlUnavailable
	}
	defer stage.Close()
	record, ciphertext, err := stage.LoadReady(transferID)
	if err != nil {
		if ciphertext != nil {
			_ = ciphertext.Close()
		}
		return MinecraftTargetCandidateStageResult{}, ErrControlUnavailable
	}
	defer ciphertext.Close()
	if record.State != "acknowledged" || record.TransferID != transferID || record.Manifest.ManifestID != transferID ||
		record.Manifest.SourceID != "local" || record.Manifest.DestinationID != identity.RunnerID ||
		record.Manifest.Direction != "local-to-remote" || record.Manifest.RecipientKeyID != identity.AgeBinding.RecipientKeyID ||
		record.Manifest.Recipient != identity.AgeBinding.Recipient || record.Manifest.TransferSigningKeyID != identity.TransferSigningKeyID() ||
		(record.Manifest.Version != minecraftremote.TransferManifestLegacyVersion && record.Manifest.Version != minecraftremote.TransferManifestVersion) ||
		(protocolVersion == targetImportReadyVersion && record.Manifest.Version != minecraftremote.TransferManifestVersion) ||
		minecraftremote.VerifyTransferManifest(record.Manifest, record.Signature, transferKey, record.Manifest) != nil {
		return MinecraftTargetCandidateStageResult{}, ErrControlUnavailable
	}
	manifestBytes, err := json.Marshal(record.Manifest)
	if err != nil || len(manifestBytes) == 0 || len(manifestBytes) > 4096 {
		return MinecraftTargetCandidateStageResult{}, ErrControlUnavailable
	}
	manifestDigestBytes := sha256.Sum256(manifestBytes)
	binding := targetImportBinding{
		OwnerID: record.Manifest.OwnerID, ProfileID: record.Manifest.ProfileID, TargetID: record.Manifest.DestinationID,
		PlacementJobID: record.Manifest.JobID, PlacementEpoch: record.Manifest.Epoch, TransferID: record.TransferID,
		ManifestDigest: hex.EncodeToString(manifestDigestBytes[:]), SourceBackupID: record.Manifest.BackupID,
		SourceBackupSHA256: record.Manifest.ArchiveSHA256, SourceBackupBytes: record.Manifest.ArchiveBytes,
	}
	if record.Manifest.Version == minecraftremote.TransferManifestVersion {
		binding.SoftwareFamily, binding.GameVersion, binding.SoftwareVersion = record.Manifest.SoftwareFamily, record.Manifest.GameVersion, record.Manifest.SoftwareVersion
		binding.JavaMajor, binding.LaunchKind, binding.Entrypoint = record.Manifest.JavaMajor, record.Manifest.LaunchKind, record.Manifest.Entrypoint
		binding.EntrypointSHA256 = record.Manifest.EntrypointSHA256
	}
	clear(manifestBytes)
	candidateID, err := targetCandidateID(binding)
	if err != nil {
		return MinecraftTargetCandidateStageResult{}, ErrControlUnavailable
	}

	if err := validateTransferArchiveTo(io.Discard, ciphertext, identity.AgePrivateIdentity(), record); err != nil {
		return MinecraftTargetCandidateStageResult{}, ErrControlUnavailable
	}
	if _, err := ciphertext.Seek(0, io.SeekStart); err != nil {
		return MinecraftTargetCandidateStageResult{}, ErrControlUnavailable
	}
	if err := validateTargetImportSocket(socketPath); err != nil {
		return MinecraftTargetCandidateStageResult{}, ErrControlUnavailable
	}
	connection, err := (&net.Dialer{}).DialContext(stageCtx, "unix", socketPath)
	if err != nil {
		return MinecraftTargetCandidateStageResult{}, ErrControlUnavailable
	}
	defer connection.Close()
	unixConnection, ok := connection.(*net.UnixConn)
	if !ok {
		return MinecraftTargetCandidateStageResult{}, ErrControlUnavailable
	}
	stopInterrupt := interruptConnectionOnCancel(stageCtx, connection)
	defer stopInterrupt()
	if deadline, ok := stageCtx.Deadline(); ok {
		_ = connection.SetDeadline(deadline)
	}
	requestID, err := newTargetImportRequestID()
	if err != nil {
		return MinecraftTargetCandidateStageResult{}, ErrControlUnavailable
	}
	header := targetImportHeader{Version: protocolVersion, RequestID: requestID,
		Operation: "stage-candidate", Binding: binding}
	headerBytes, err := json.Marshal(header)
	if err != nil || len(headerBytes) == 0 || len(headerBytes) > targetImportMaxHeaderBytes {
		return MinecraftTargetCandidateStageResult{}, ErrControlUnavailable
	}
	var headerLength [4]byte
	headerLength[0] = byte(uint32(len(headerBytes)) >> 24)
	headerLength[1] = byte(uint32(len(headerBytes)) >> 16)
	headerLength[2] = byte(uint32(len(headerBytes)) >> 8)
	headerLength[3] = byte(uint32(len(headerBytes)))
	if writeTargetImportBytes(connection, headerLength[:]) != nil || writeTargetImportBytes(connection, headerBytes) != nil {
		return MinecraftTargetCandidateStageResult{}, ErrControlUnavailable
	}
	if err := minecraftremote.DecryptArchive(&targetImportIdleWriter{connection: connection}, ciphertext,
		identity.AgePrivateIdentity(), record.Manifest.ArchiveBytes, record.Manifest.ArchiveSHA256,
		minecraftremote.MaxTransferArchiveBytes); err != nil {
		return MinecraftTargetCandidateStageResult{}, ErrControlUnavailable
	}
	archiveDigest, err := hex.DecodeString(binding.SourceBackupSHA256)
	if err != nil || len(archiveDigest) != sha256.Size {
		return MinecraftTargetCandidateStageResult{}, ErrControlUnavailable
	}
	endFramePrefix := targetImportRecoveryEndFramePrefix
	if protocolVersion == targetImportReadyVersion {
		endFramePrefix = targetImportReadyEndFramePrefix
	}
	endFrame := append(append([]byte(nil), endFramePrefix...), archiveDigest...)
	if writeTargetImportBytes(connection, endFrame) != nil || unixConnection.CloseWrite() != nil {
		return MinecraftTargetCandidateStageResult{}, ErrControlUnavailable
	}
	attestation, err := readTargetImportReceipt(connection, requestID, binding, candidateID, protocolVersion)
	if err != nil {
		return MinecraftTargetCandidateStageResult{}, ErrControlUnavailable
	}
	attestationJSON, err := json.Marshal(attestation)
	if err != nil || len(attestationJSON) == 0 || len(attestationJSON) > targetImportMaxResponseBytes {
		return MinecraftTargetCandidateStageResult{}, ErrControlUnavailable
	}
	state := "installing"
	if protocolVersion == targetImportReadyVersion {
		state = "ready"
	}
	return MinecraftTargetCandidateStageResult{
		TransferID: transferID, CandidateID: candidateID, State: state,
		PlacementAdvanced: false, TargetReceiptTrusted: false, TargetAttestation: attestationJSON,
	}, nil
}

func validateTransferArchiveTo(dst io.Writer, ciphertext *os.File, ageIdentity string, record transferStageRecord) error {
	if dst == nil || ciphertext == nil || record.Manifest.ArchiveBytes == 0 {
		return ErrControlUnavailable
	}
	if _, err := ciphertext.Seek(0, io.SeekStart); err != nil {
		return ErrControlUnavailable
	}
	archiveReader, archiveWriter := io.Pipe()
	validationDone := make(chan error, 1)
	go func() {
		validationErr := hearthsidebackup.ValidateArchive(archiveReader, record.Manifest.ArchiveBytes, record.Manifest)
		if validationErr != nil {
			_ = archiveReader.CloseWithError(ErrControlUnavailable)
		} else {
			_ = archiveReader.Close()
		}
		validationDone <- validationErr
	}()
	decryptErr := minecraftremote.DecryptArchive(io.MultiWriter(dst, archiveWriter), ciphertext, ageIdentity,
		record.Manifest.ArchiveBytes, record.Manifest.ArchiveSHA256, minecraftremote.MaxTransferArchiveBytes)
	if decryptErr != nil {
		_ = archiveWriter.CloseWithError(ErrControlUnavailable)
	} else {
		_ = archiveWriter.Close()
	}
	validationErr := <-validationDone
	if decryptErr != nil || validationErr != nil {
		return ErrControlUnavailable
	}
	return nil
}

func targetCandidateID(binding targetImportBinding) (string, error) {
	identity := map[string]any{
		"ownerId": binding.OwnerID, "profileId": binding.ProfileID, "targetId": binding.TargetID,
		"placementJobId": binding.PlacementJobID, "placementEpoch": binding.PlacementEpoch,
		"transferId": binding.TransferID, "manifestDigest": binding.ManifestDigest,
		"sourceBackupId": binding.SourceBackupID, "sourceBackupSha256": binding.SourceBackupSHA256,
		"sourceBackupBytes": binding.SourceBackupBytes,
	}
	domain := "HomeOS-Hearthside-target-candidate-v1\x00"
	if binding.JavaMajor != 0 {
		identity["softwareFamily"] = binding.SoftwareFamily
		identity["gameVersion"] = binding.GameVersion
		identity["softwareVersion"] = binding.SoftwareVersion
		identity["javaMajor"] = binding.JavaMajor
		identity["launchKind"] = binding.LaunchKind
		identity["entrypoint"] = binding.Entrypoint
		identity["entrypointSha256"] = binding.EntrypointSHA256
		domain = "HomeOS-Hearthside-target-candidate-v2\x00"
	}
	canonical, err := json.Marshal(identity)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(append([]byte(domain), canonical...))
	return "target-" + hex.EncodeToString(digest[:12]), nil
}

func validateTargetImportSocket(path string) error {
	parent := filepath.Dir(path)
	parentInfo, err := os.Lstat(parent)
	if err != nil || !parentInfo.IsDir() || parentInfo.Mode()&os.ModeSymlink != 0 || parentInfo.Mode().Perm() != 0750 {
		return ErrControlUnavailable
	}
	socketInfo, err := os.Lstat(path)
	if err != nil || socketInfo.Mode()&os.ModeSocket == 0 || socketInfo.Mode()&os.ModeSymlink != 0 || socketInfo.Mode().Perm() != 0660 {
		return ErrControlUnavailable
	}
	return nil
}

func newTargetImportRequestID() (string, error) {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(value[:]), nil
}

type targetImportIdleWriter struct {
	connection net.Conn
}

func (writer *targetImportIdleWriter) Write(data []byte) (int, error) {
	if writer == nil || writer.connection == nil || len(data) == 0 {
		if len(data) == 0 {
			return 0, nil
		}
		return 0, ErrControlUnavailable
	}
	written := 0
	for written < len(data) {
		if err := writer.connection.SetWriteDeadline(time.Now().Add(targetImportIdleTimeout)); err != nil {
			return written, ErrControlUnavailable
		}
		count, err := writer.connection.Write(data[written:])
		written += count
		if err != nil {
			return written, ErrControlUnavailable
		}
		if count == 0 {
			return written, io.ErrShortWrite
		}
	}
	return written, nil
}

func writeTargetImportBytes(connection net.Conn, data []byte) error {
	if connection == nil {
		return ErrControlUnavailable
	}
	writer := targetImportIdleWriter{connection: connection}
	_, err := writer.Write(data)
	return err
}

func readTargetImportReceipt(connection net.Conn, requestID string, binding targetImportBinding, candidateID string,
	protocolVersion int) (minecraftremote.MinecraftTargetStageReceiptEnvelope, error) {
	if connection == nil || requestID == "" ||
		(protocolVersion != targetImportRecoveryVersion && protocolVersion != targetImportReadyVersion) {
		return minecraftremote.MinecraftTargetStageReceiptEnvelope{}, ErrControlUnavailable
	}
	if err := connection.SetReadDeadline(time.Now().Add(targetImportIdleTimeout)); err != nil {
		return minecraftremote.MinecraftTargetStageReceiptEnvelope{}, ErrControlUnavailable
	}
	var lengthBytes [4]byte
	if _, err := io.ReadFull(connection, lengthBytes[:]); err != nil {
		return minecraftremote.MinecraftTargetStageReceiptEnvelope{}, ErrControlUnavailable
	}
	length := uint32(lengthBytes[0])<<24 | uint32(lengthBytes[1])<<16 | uint32(lengthBytes[2])<<8 | uint32(lengthBytes[3])
	if length == 0 || length > targetImportMaxResponseBytes {
		return minecraftremote.MinecraftTargetStageReceiptEnvelope{}, ErrControlUnavailable
	}
	responseBytes := make([]byte, int(length))
	if _, err := io.ReadFull(connection, responseBytes); err != nil || manifest.ValidateJSON(responseBytes) != nil {
		clear(responseBytes)
		return minecraftremote.MinecraftTargetStageReceiptEnvelope{}, ErrControlUnavailable
	}
	defer clear(responseBytes)
	decoder := json.NewDecoder(bytes.NewReader(responseBytes))
	decoder.DisallowUnknownFields()
	var response targetImportResponse
	if decoder.Decode(&response) != nil || decoder.Decode(new(any)) != io.EOF || response.Version != protocolVersion ||
		response.RequestID != requestID || !response.OK || len(response.Receipt) == 0 {
		return minecraftremote.MinecraftTargetStageReceiptEnvelope{}, ErrControlUnavailable
	}
	envelope, err := minecraftremote.ParseMinecraftTargetStageReceiptEnvelope(response.Receipt)
	if err != nil {
		return minecraftremote.MinecraftTargetStageReceiptEnvelope{}, ErrControlUnavailable
	}
	proof := envelope.Receipt
	expectedVersion, expectedState := minecraftremote.MinecraftTargetStageReceiptRuntimeVersion, "installing"
	if binding.JavaMajor == 0 {
		expectedVersion = minecraftremote.MinecraftTargetStageReceiptLegacyVersion
	}
	if protocolVersion == targetImportReadyVersion {
		expectedVersion, expectedState = minecraftremote.MinecraftTargetStageReceiptVersion, "ready"
	}
	decodedSignature, signatureErr := base64.RawURLEncoding.Strict().DecodeString(envelope.Signature)
	validSignatureEncoding := signatureErr == nil && len(decodedSignature) == 64 &&
		base64.RawURLEncoding.EncodeToString(decodedSignature) == envelope.Signature
	clear(decodedSignature)
	if !validSignatureEncoding || proof.Version != expectedVersion || proof.CandidateState != expectedState ||
		!targetCandidateIDPattern.MatchString(proof.CandidateID) || proof.CandidateID != candidateID ||
		proof.Purpose != minecraftremote.MinecraftTargetStagePurpose || !hex64Pattern.MatchString(proof.KeyID) ||
		proof.OwnerID != binding.OwnerID || proof.ProfileID != binding.ProfileID || proof.TargetID != binding.TargetID ||
		proof.PlacementJobID != binding.PlacementJobID || proof.PlacementEpoch != binding.PlacementEpoch ||
		proof.TransferID != binding.TransferID || proof.ManifestID != binding.TransferID ||
		proof.ManifestDigest != binding.ManifestDigest || proof.SourceBackupID != binding.SourceBackupID ||
		proof.SourceBackupSHA256 != binding.SourceBackupSHA256 || proof.SourceBackupBytes != binding.SourceBackupBytes ||
		proof.SoftwareFamily != binding.SoftwareFamily || proof.GameVersion != binding.GameVersion ||
		proof.SoftwareVersion != binding.SoftwareVersion || proof.JavaMajor != binding.JavaMajor ||
		proof.LaunchKind != binding.LaunchKind || proof.Entrypoint != binding.Entrypoint ||
		proof.EntrypointSHA256 != binding.EntrypointSHA256 ||
		!hex64Pattern.MatchString(proof.CandidateTreeSHA256) || proof.MinecraftServiceActive || proof.IssuedAtUnix <= 0 {
		return minecraftremote.MinecraftTargetStageReceiptEnvelope{}, ErrControlUnavailable
	}
	if protocolVersion == targetImportReadyVersion {
		expectedRuntimeDigest, digestErr := minecraftremote.MinecraftRuntimeContractSHA256(binding.SoftwareFamily,
			binding.GameVersion, binding.SoftwareVersion, binding.JavaMajor, binding.LaunchKind, binding.Entrypoint,
			binding.EntrypointSHA256)
		if digestErr != nil || proof.TargetProfileID != candidateID || proof.RuntimeContractSHA256 != expectedRuntimeDigest ||
			proof.MemoryMiB < 1024 || proof.MemoryMiB > 3600 {
			return minecraftremote.MinecraftTargetStageReceiptEnvelope{}, ErrControlUnavailable
		}
	}
	if err := connection.SetReadDeadline(time.Now().Add(targetImportIdleTimeout)); err != nil {
		return minecraftremote.MinecraftTargetStageReceiptEnvelope{}, ErrControlUnavailable
	}
	var trailing [1]byte
	if count, err := connection.Read(trailing[:]); count != 0 || err != io.EOF {
		return minecraftremote.MinecraftTargetStageReceiptEnvelope{}, ErrControlUnavailable
	}
	return envelope, nil
}

var hex64Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

func interruptConnectionOnCancel(ctx context.Context, connection net.Conn) func() {
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = connection.Close()
		case <-done:
		}
	}()
	return func() { close(done) }
}
