package hostrpc

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"time"

	"homeos/internal/manifest"
	minecraftremote "homeos/internal/minecraft/remote"
)

type Client struct {
	SocketPath string
	Timeout    time.Duration
}

// MinecraftTransferTrustPin contains the public HomeOS transfer authority and,
// when provisioned, its signed local age-recipient binding.
type MinecraftTransferTrustPin struct {
	SigningKeyID        string
	SigningPublicKey    ed25519.PublicKey
	AgeRecipientBinding *minecraftremote.AgeRecipientBinding
	AgeBindingSignature string
}

func (c Client) Call(ctx context.Context, operation Operation, app *manifest.Manifest, requestID string) (Response, error) {
	return c.call(ctx, operation, app, requestID, "", "", "", nil, false, false)
}

func (c Client) CallMinecraft(ctx context.Context, operation Operation, targetID, confirmationID, requestID string) (Response, error) {
	if operation != ListMinecraftBackups && operation != ListMinecraftProfiles && operation != SelectMinecraftProfile && operation != RestoreMinecraftBackup {
		return Response{}, errors.New("unsupported Minecraft module operation")
	}
	return c.call(ctx, operation, nil, requestID, targetID, confirmationID, "", nil, false, false)
}

// CallMinecraftProfileControl sends the selected profile binding and one
// fixed lifecycle action to the privileged helper. The helper repeats the
// binding check while holding Hearthside's shared profile-selection lock.
func (c Client) CallMinecraftProfileControl(ctx context.Context, profileID, action, requestID string) (Response, error) {
	if requestID == "" {
		var err error
		requestID, err = newRequestID()
		if err != nil {
			return Response{}, err
		}
	}
	request := Request{Version: ProtocolVersion, RequestID: requestID, IssuedAt: time.Now().UTC(),
		Operation: ControlMinecraftProfile, MinecraftProfileID: profileID, MinecraftProfileControlAction: action}
	if err := request.Validate(time.Now()); err != nil {
		return Response{}, err
	}
	return c.send(ctx, request, 415*time.Second)
}

// CallMinecraftPlacementBackup requests a profile-bound backup for one
// durable placement job and returns only validated integrity metadata.
func (c Client) CallMinecraftPlacementBackup(ctx context.Context, profileID, confirmation, placementJobID string, placementEpoch uint64, requestID string) (MinecraftPlacementBackupResult, error) {
	if requestID == "" {
		var err error
		requestID, err = newRequestID()
		if err != nil {
			return MinecraftPlacementBackupResult{}, err
		}
	}
	request := Request{Version: ProtocolVersion, RequestID: requestID, IssuedAt: time.Now().UTC(),
		Operation: CreateMinecraftPlacementBackup, MinecraftProfileID: profileID, MinecraftProfileConfirmation: confirmation,
		MinecraftPlacementJobID: placementJobID, MinecraftPlacementEpoch: placementEpoch}
	if err := request.Validate(time.Now()); err != nil {
		return MinecraftPlacementBackupResult{}, err
	}
	response, err := c.send(ctx, request, 32*time.Minute)
	if err != nil {
		return MinecraftPlacementBackupResult{}, err
	}
	if !response.OK || response.ErrorCode != "" || response.Message != "" || len(response.Output) != 0 ||
		response.MinecraftTransferManifestSignature != "" || response.MinecraftTransferSigningKeyID != "" ||
		response.MinecraftTransferSigningPublicKey != "" || response.MinecraftTransferAgeBinding != nil ||
		response.MinecraftTransferAgeBindingSignature != "" || response.MinecraftPlacementBackup == nil {
		return MinecraftPlacementBackupResult{}, errors.New("host-helper returned an invalid Minecraft placement backup response")
	}
	encoded, err := json.Marshal(response.MinecraftPlacementBackup)
	if err != nil {
		return MinecraftPlacementBackupResult{}, errors.New("host-helper Minecraft placement backup result could not be encoded")
	}
	result, err := DecodeMinecraftPlacementBackupResult(encoded, profileID)
	if err != nil {
		return MinecraftPlacementBackupResult{}, err
	}
	return result, nil
}

// CallMinecraftPlacementBackupMetadata verifies a fixed backup identity at
// Hearthside and returns only its sanitized metadata; the read-only descriptor
// is closed inside the root helper before this response is sent.
func (c Client) CallMinecraftPlacementBackupMetadata(ctx context.Context, open MinecraftPlacementBackupOpen, requestID string) (MinecraftPlacementBackupResult, error) {
	if requestID == "" {
		var err error
		requestID, err = newRequestID()
		if err != nil {
			return MinecraftPlacementBackupResult{}, err
		}
	}
	request := Request{Version: ProtocolVersion, RequestID: requestID, IssuedAt: time.Now().UTC(),
		Operation: ReadMinecraftPlacementBackupMetadata, MinecraftPlacementBackupOpen: &open}
	if err := request.Validate(time.Now()); err != nil {
		return MinecraftPlacementBackupResult{}, err
	}
	response, err := c.send(ctx, request, 2*time.Hour)
	if err != nil {
		return MinecraftPlacementBackupResult{}, err
	}
	if !response.OK || response.ErrorCode != "" || response.Message != "" || len(response.Output) != 0 ||
		response.MinecraftTransferManifestSignature != "" || response.MinecraftTransferManifest != nil ||
		response.MinecraftTransferSigningKeyID != "" || response.MinecraftTransferSigningPublicKey != "" ||
		response.MinecraftTransferAgeBinding != nil || response.MinecraftTransferAgeBindingSignature != "" ||
		response.MinecraftOffloadSourceStop != nil || response.MinecraftPlacementBackup == nil {
		return MinecraftPlacementBackupResult{}, errors.New("host-helper returned an invalid Minecraft placement backup metadata response")
	}
	encoded, err := json.Marshal(response.MinecraftPlacementBackup)
	if err != nil {
		return MinecraftPlacementBackupResult{}, errors.New("host-helper Minecraft placement backup metadata could not be encoded")
	}
	backup, err := DecodeMinecraftPlacementBackupResult(encoded, open.ProfileID)
	if err != nil || ValidateMinecraftPlacementBackupRuntimeResult(backup) != nil || backup.BackupID != open.BackupID || backup.SHA256 != open.SHA256 || backup.SizeBytes != open.SizeBytes {
		return MinecraftPlacementBackupResult{}, errors.New("host-helper Minecraft placement backup metadata does not match the request")
	}
	return backup, nil
}

// StreamMinecraftPlacementBackup asks the root helper to validate the signed
// export binding, then returns ciphertext only. The reader reports EOF only
// after it verifies the plaintext metadata footer and the peer closes cleanly.
func (c Client) StreamMinecraftPlacementBackup(ctx context.Context, transfer minecraftremote.TransferManifest,
	manifestSignature string, binding minecraftremote.AgeRecipientBinding, bindingSignature string,
	manifestPublicKey, recipientPublicKey ed25519.PublicKey, requestID string) (MinecraftPlacementBackupResult, io.ReadCloser, error) {
	if len(manifestPublicKey) != ed25519.PublicKeySize || len(recipientPublicKey) != ed25519.PublicKeySize ||
		minecraftremote.ValidateTransferManifest(transfer) != nil ||
		transfer.SourceID != "local" || transfer.Direction != "local-to-remote" || transfer.DestinationID == "local" ||
		minecraftremote.VerifyTransferManifest(transfer, manifestSignature, manifestPublicKey, transfer) != nil ||
		minecraftremote.VerifyAgeRecipientBinding(binding, bindingSignature, recipientPublicKey) != nil ||
		binding.EntityID != transfer.DestinationID || binding.SigningKeyID != minecraftremote.Ed25519KeyID(recipientPublicKey) ||
		binding.Recipient != transfer.Recipient || binding.RecipientKeyID != transfer.RecipientKeyID {
		return MinecraftPlacementBackupResult{}, nil, errors.New("Minecraft placement backup export binding is invalid")
	}
	if !filepath.IsAbs(c.SocketPath) || filepath.Clean(c.SocketPath) != c.SocketPath {
		return MinecraftPlacementBackupResult{}, nil, errors.New("host-helper socket path must be absolute and normalized")
	}
	if requestID == "" {
		var err error
		requestID, err = newRequestID()
		if err != nil {
			return MinecraftPlacementBackupResult{}, nil, err
		}
	}
	export := MinecraftPlacementBackupExport{Manifest: transfer, ManifestSignature: manifestSignature,
		RecipientBinding: binding, RecipientBindingSignature: bindingSignature,
		RecipientSigningPublicKey: base64.RawURLEncoding.EncodeToString(recipientPublicKey)}
	request := Request{Version: ProtocolVersion, RequestID: requestID, IssuedAt: time.Now().UTC(),
		Operation: StreamMinecraftPlacementBackup, MinecraftPlacementBackupExport: &export}
	if err := request.Validate(time.Now()); err != nil {
		return MinecraftPlacementBackupResult{}, nil, err
	}
	encoded, err := json.Marshal(request)
	if err != nil || len(encoded) > MaxRequestBytes {
		return MinecraftPlacementBackupResult{}, nil, errors.New("Minecraft placement backup export request is invalid")
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Hour
	}
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	connection, err := (&net.Dialer{}).DialContext(callCtx, "unix", c.SocketPath)
	if err != nil {
		cancel()
		return MinecraftPlacementBackupResult{}, nil, fmt.Errorf("connect to HomeOS host helper: %w", err)
	}
	failed := true
	defer func() {
		if failed {
			cancel()
			_ = connection.Close()
		}
	}()
	if deadline, ok := callCtx.Deadline(); ok {
		if err := connection.SetDeadline(deadline); err != nil {
			return MinecraftPlacementBackupResult{}, nil, err
		}
	}
	if err := writeMinecraftTransferStreamFull(connection, encoded); err != nil {
		return MinecraftPlacementBackupResult{}, nil, fmt.Errorf("send Minecraft placement backup export request: %w", err)
	}
	unixConnection, ok := connection.(*net.UnixConn)
	if !ok {
		return MinecraftPlacementBackupResult{}, nil, errors.New("host-helper connection is not a Unix socket")
	}
	if err := unixConnection.CloseWrite(); err != nil {
		return MinecraftPlacementBackupResult{}, nil, fmt.Errorf("finish Minecraft placement backup export request: %w", err)
	}
	response, err := readMinecraftTransferStreamHeader(connection, requestID)
	if err != nil {
		return MinecraftPlacementBackupResult{}, nil, err
	}
	if !response.OK {
		if response.ErrorCode == "" || response.Message == "" || response.MinecraftTransferManifest != nil ||
			response.MinecraftTransferManifestSignature != "" || response.MinecraftPlacementBackup != nil || len(response.Output) != 0 ||
			response.MinecraftTransferSigningKeyID != "" || response.MinecraftTransferSigningPublicKey != "" ||
			response.MinecraftTransferAgeBinding != nil || response.MinecraftTransferAgeBindingSignature != "" ||
			response.MinecraftOffloadSourceStop != nil {
			return MinecraftPlacementBackupResult{}, nil, errors.New("host-helper returned an invalid Minecraft export error")
		}
		return MinecraftPlacementBackupResult{}, nil, fmt.Errorf("host-helper %s: %s", response.ErrorCode, response.Message)
	}
	if response.ErrorCode != "" || response.Message != "" || len(response.Output) != 0 ||
		response.MinecraftTransferManifest == nil || *response.MinecraftTransferManifest != transfer ||
		response.MinecraftTransferManifestSignature != manifestSignature || response.MinecraftPlacementBackup == nil ||
		response.MinecraftTransferSigningKeyID != "" || response.MinecraftTransferSigningPublicKey != "" ||
		response.MinecraftTransferAgeBinding != nil || response.MinecraftTransferAgeBindingSignature != "" ||
		response.MinecraftOffloadSourceStop != nil {
		return MinecraftPlacementBackupResult{}, nil, errors.New("host-helper returned an invalid Minecraft placement backup stream header")
	}
	backupBytes, err := json.Marshal(response.MinecraftPlacementBackup)
	if err != nil {
		return MinecraftPlacementBackupResult{}, nil, errors.New("host-helper Minecraft placement backup metadata is invalid")
	}
	backup, err := DecodeMinecraftPlacementBackupResult(backupBytes, transfer.ProfileID)
	if err != nil || backup.BackupID != transfer.BackupID || backup.SHA256 != transfer.ArchiveSHA256 ||
		backup.SizeBytes != transfer.ArchiveBytes || backup.HearthsideBuild != transfer.HearthsideBuild ||
		backup.Family != transfer.SoftwareFamily || backup.GameVersion != transfer.GameVersion ||
		backup.SoftwareVersion != transfer.SoftwareVersion ||
		minecraftTransferRuntimeMetadataMismatch(backup, transfer) {
		return MinecraftPlacementBackupResult{}, nil, errors.New("host-helper Minecraft placement backup does not match its signed manifest")
	}
	reader := newMinecraftTransferFrameReader(connection, transfer, backup)
	reader.cancel = cancel
	reader.watchDone = make(chan struct{})
	go func() {
		select {
		case <-callCtx.Done():
			_ = connection.Close()
		case <-reader.watchDone:
		}
	}()
	failed = false
	return backup, reader, nil
}

func minecraftTransferRuntimeMetadataMismatch(backup MinecraftPlacementBackupResult, transfer minecraftremote.TransferManifest) bool {
	if transfer.Version == minecraftremote.TransferManifestLegacyVersion {
		return false
	}
	return ValidateMinecraftPlacementBackupRuntimeResult(backup) != nil || backup.JavaMajor != transfer.JavaMajor ||
		backup.LaunchKind != transfer.LaunchKind || backup.Entrypoint != transfer.Entrypoint ||
		backup.EntrypointSHA256 != transfer.EntrypointSHA256
}

// CallMinecraftTransferManifestSignature asks the root helper to sign exactly
// one typed transfer manifest, then verifies the returned signature against
// the caller's independently trusted public key before exposing it.
func (c Client) CallMinecraftTransferManifestSignature(ctx context.Context, transfer minecraftremote.TransferManifest, publicKey ed25519.PublicKey, requestID string) (string, error) {
	if len(publicKey) != ed25519.PublicKeySize || transfer.Version != minecraftremote.TransferManifestVersion ||
		minecraftremote.ValidateTransferManifest(transfer) != nil {
		return "", errors.New("Minecraft transfer-manifest signing request is invalid")
	}
	if requestID == "" {
		var err error
		requestID, err = newRequestID()
		if err != nil {
			return "", err
		}
	}
	encodedManifest, err := json.Marshal(transfer)
	if err != nil {
		return "", errors.New("Minecraft transfer manifest could not be encoded")
	}
	request := Request{Version: ProtocolVersion, RequestID: requestID, IssuedAt: time.Now().UTC(),
		Operation: SignMinecraftTransferManifest, MinecraftTransferManifest: encodedManifest}
	if err := request.Validate(time.Now()); err != nil {
		return "", err
	}
	response, err := c.send(ctx, request, 15*time.Second)
	if err != nil {
		return "", err
	}
	if len(response.Output) != 0 || response.ErrorCode != "" || response.Message != "" || response.MinecraftTransferManifestSignature == "" ||
		minecraftremote.VerifyTransferManifest(transfer, response.MinecraftTransferManifestSignature, publicKey, transfer) != nil {
		return "", errors.New("host-helper returned an invalid Minecraft transfer-manifest signature")
	}
	return response.MinecraftTransferManifestSignature, nil
}

// CallMinecraftTransferSigningPin reads only the root helper's public transfer
// signing pin. It returns no key material unless the helper loaded a complete,
// matching root-owned key pair at startup.
func (c Client) CallMinecraftTransferSigningPin(ctx context.Context, requestID string) (string, ed25519.PublicKey, error) {
	trust, err := c.CallMinecraftTransferTrustPin(ctx, requestID)
	if err != nil {
		return "", nil, err
	}
	return trust.SigningKeyID, trust.SigningPublicKey, nil
}

// CallMinecraftTransferTrustPin reads the public transfer signing key and the
// optional HomeOS age-recipient binding. The client independently verifies
// that binding against the returned Ed25519 key before exposing it.
func (c Client) CallMinecraftTransferTrustPin(ctx context.Context, requestID string) (MinecraftTransferTrustPin, error) {
	if requestID == "" {
		var err error
		requestID, err = newRequestID()
		if err != nil {
			return MinecraftTransferTrustPin{}, err
		}
	}
	request := Request{Version: ProtocolVersion, RequestID: requestID, IssuedAt: time.Now().UTC(), Operation: ReadMinecraftTransferSigningPin}
	if err := request.Validate(time.Now()); err != nil {
		return MinecraftTransferTrustPin{}, err
	}
	response, err := c.send(ctx, request, 15*time.Second)
	if err != nil {
		return MinecraftTransferTrustPin{}, err
	}
	publicKeyBytes, decodeErr := base64.RawURLEncoding.Strict().DecodeString(response.MinecraftTransferSigningPublicKey)
	if decodeErr != nil || len(publicKeyBytes) != ed25519.PublicKeySize ||
		base64.RawURLEncoding.EncodeToString(publicKeyBytes) != response.MinecraftTransferSigningPublicKey ||
		response.MinecraftTransferSigningKeyID != minecraftremote.Ed25519KeyID(ed25519.PublicKey(publicKeyBytes)) ||
		len(response.Output) != 0 || response.MinecraftTransferManifestSignature != "" || response.ErrorCode != "" || response.Message != "" {
		clear(publicKeyBytes)
		return MinecraftTransferTrustPin{}, errors.New("host-helper returned an invalid Minecraft transfer-signing pin")
	}
	publicKey := ed25519.PublicKey(publicKeyBytes)
	if response.MinecraftTransferAgeBinding == nil && response.MinecraftTransferAgeBindingSignature != "" ||
		response.MinecraftTransferAgeBinding != nil && (response.MinecraftTransferAgeBindingSignature == "" ||
			response.MinecraftTransferAgeBinding.EntityID != "homeos" ||
			response.MinecraftTransferAgeBinding.SigningKeyID != response.MinecraftTransferSigningKeyID ||
			minecraftremote.VerifyAgeRecipientBinding(*response.MinecraftTransferAgeBinding, response.MinecraftTransferAgeBindingSignature, publicKey) != nil) {
		clear(publicKey)
		return MinecraftTransferTrustPin{}, errors.New("host-helper returned an invalid HomeOS transfer recipient binding")
	}
	return MinecraftTransferTrustPin{SigningKeyID: response.MinecraftTransferSigningKeyID, SigningPublicKey: publicKey,
		AgeRecipientBinding: response.MinecraftTransferAgeBinding, AgeBindingSignature: response.MinecraftTransferAgeBindingSignature}, nil
}

// CallMinecraftProfileUpdate invokes the fixed metadata preview or successor
// creation operation. Apply receives only fixed identity/version/checksum data.
func (c Client) CallMinecraftProfileUpdate(ctx context.Context, operation Operation, profileID, sourceDigest, targetVersion, checksumAlgorithm, checksum, confirmation, requestID string) (Response, error) {
	if operation != PreviewMinecraftProfileUpdate && operation != ApplyMinecraftProfileUpdate {
		return Response{}, errors.New("unsupported Minecraft profile update operation")
	}
	if requestID == "" {
		var err error
		requestID, err = newRequestID()
		if err != nil {
			return Response{}, err
		}
	}
	request := Request{Version: ProtocolVersion, RequestID: requestID, IssuedAt: time.Now().UTC(), Operation: operation,
		MinecraftProfileID: profileID}
	if operation == ApplyMinecraftProfileUpdate {
		request.MinecraftUpdateSourceManifestDigest = sourceDigest
		request.MinecraftUpdateTargetSoftwareVersion = targetVersion
		request.MinecraftUpdateChecksumAlgorithm = checksumAlgorithm
		request.MinecraftUpdateChecksum = checksum
		request.MinecraftUpdateConfirmation = confirmation
	} else if sourceDigest != "" || targetVersion != "" || checksumAlgorithm != "" || checksum != "" || confirmation != "" {
		return Response{}, errors.New("preview does not accept update confirmation fields")
	}
	if err := request.Validate(time.Now()); err != nil {
		return Response{}, err
	}
	timeout := c.Timeout
	if operation == ApplyMinecraftProfileUpdate {
		timeout = 32 * time.Minute
	}
	if operation == PreviewMinecraftProfileUpdate && (timeout <= 0 || timeout > 20*time.Second) {
		timeout = 20 * time.Second
	}
	return c.send(ctx, request, timeout)
}

// CallMinecraftPlacementGate provisions or advances the root-owned Hearthside
// placement gate using only the bounded local placement projection.
func (c Client) CallMinecraftPlacementGate(ctx context.Context, operation Operation, state MinecraftPlacementGateState, requestID string) (Response, error) {
	if operation != ProvisionMinecraftPlacementGate && operation != WriteMinecraftPlacementGate {
		return Response{}, errors.New("unsupported Minecraft placement gate operation")
	}
	if requestID == "" {
		var err error
		requestID, err = newRequestID()
		if err != nil {
			return Response{}, err
		}
	}
	encodedState, err := json.Marshal(state)
	if err != nil {
		return Response{}, errors.New("Minecraft placement gate state could not be encoded")
	}
	request := Request{Version: ProtocolVersion, RequestID: requestID, IssuedAt: time.Now().UTC(), Operation: operation,
		MinecraftPlacementGateState: encodedState}
	if err := request.Validate(time.Now()); err != nil {
		return Response{}, err
	}
	return c.send(ctx, request, 20*time.Second)
}

// CallMinecraftSourceStopGate installs only the exact local/running to
// stopping-source transition with a root-owned compare-and-swap.
func (c Client) CallMinecraftSourceStopGate(ctx context.Context, transition MinecraftSourceStopGateTransition, requestID string) error {
	if err := ValidateMinecraftSourceStopGateTransition(transition); err != nil {
		return err
	}
	if requestID == "" {
		var err error
		requestID, err = newRequestID()
		if err != nil {
			return err
		}
	}
	request := Request{Version: ProtocolVersion, RequestID: requestID, IssuedAt: time.Now().UTC(),
		Operation: InstallMinecraftSourceStopGate, MinecraftSourceStopGateTransition: &transition}
	if err := request.Validate(time.Now()); err != nil {
		return err
	}
	response, err := c.send(ctx, request, 45*time.Second)
	if err != nil {
		return err
	}
	if !response.OK || response.ErrorCode != "" || response.Message != "" || len(response.Output) != 0 ||
		response.MinecraftTransferManifestSignature != "" || response.MinecraftTransferSigningKeyID != "" ||
		response.MinecraftTransferSigningPublicKey != "" || response.MinecraftTransferAgeBinding != nil ||
		response.MinecraftTransferAgeBindingSignature != "" || response.MinecraftPlacementBackup != nil ||
		response.MinecraftOffloadSourceStop != nil {
		return errors.New("host-helper returned an invalid Minecraft source-stop gate response")
	}
	return nil
}

// CallMinecraftOffloadSourceStop asks the root helper to stop exactly one
// durable source workflow and accepts only its typed affirmative result.
func (c Client) CallMinecraftOffloadSourceStop(ctx context.Context, source MinecraftOffloadSourceRequest, requestID string) (MinecraftOffloadSourceStopResult, error) {
	if err := ValidateMinecraftOffloadSourceRequest(source); err != nil {
		return MinecraftOffloadSourceStopResult{}, err
	}
	if requestID == "" {
		var err error
		requestID, err = newRequestID()
		if err != nil {
			return MinecraftOffloadSourceStopResult{}, err
		}
	}
	request := Request{Version: ProtocolVersion, RequestID: requestID, IssuedAt: time.Now().UTC(),
		Operation: StopMinecraftOffloadSource, MinecraftOffloadSource: &source}
	if err := request.Validate(time.Now()); err != nil {
		return MinecraftOffloadSourceStopResult{}, err
	}
	response, err := c.send(ctx, request, 280*time.Second)
	if err != nil {
		return MinecraftOffloadSourceStopResult{}, err
	}
	if !response.OK || response.ErrorCode != "" || response.Message != "" || len(response.Output) != 0 ||
		response.MinecraftTransferManifestSignature != "" || response.MinecraftTransferSigningKeyID != "" ||
		response.MinecraftTransferSigningPublicKey != "" || response.MinecraftTransferAgeBinding != nil ||
		response.MinecraftTransferAgeBindingSignature != "" || response.MinecraftPlacementBackup != nil ||
		response.MinecraftOffloadSourceStop == nil {
		return MinecraftOffloadSourceStopResult{}, errors.New("host-helper returned an invalid Minecraft source-stop response")
	}
	encoded, err := json.Marshal(response.MinecraftOffloadSourceStop)
	if err != nil {
		return MinecraftOffloadSourceStopResult{}, errors.New("host-helper Minecraft source-stop result could not be encoded")
	}
	return DecodeMinecraftOffloadSourceStopResult(encoded)
}

// CallMinecraftPortCleanup invokes the argument-free Hearthside operation
// that removes and verifies the absence of local router/firewall mappings.
func (c Client) CallMinecraftPortCleanup(ctx context.Context, requestID string) (Response, error) {
	if requestID == "" {
		var err error
		requestID, err = newRequestID()
		if err != nil {
			return Response{}, err
		}
	}
	request := Request{Version: ProtocolVersion, RequestID: requestID, IssuedAt: time.Now().UTC(), Operation: UnpublishMinecraftPorts}
	if err := request.Validate(time.Now()); err != nil {
		return Response{}, err
	}
	return c.send(ctx, request, 35*time.Second)
}

// CallMinecraftPlacementPortCleanup requests exact profile-bound local
// mapping removal and accepts only a fully matching Hearthside observation.
func (c Client) CallMinecraftPlacementPortCleanup(ctx context.Context, requestID string, cleanup MinecraftPlacementPortCleanupRequest) (MinecraftPlacementPortCleanupResult, error) {
	if requestID == "" {
		var err error
		requestID, err = newRequestID()
		if err != nil {
			return MinecraftPlacementPortCleanupResult{}, err
		}
	}
	request := Request{Version: ProtocolVersion, RequestID: requestID, IssuedAt: time.Now().UTC(),
		Operation: UnpublishMinecraftPlacementPorts, MinecraftPlacementPortCleanup: &cleanup}
	if err := request.Validate(time.Now()); err != nil {
		return MinecraftPlacementPortCleanupResult{}, err
	}
	response, err := c.send(ctx, request, 40*time.Second)
	if err != nil {
		return MinecraftPlacementPortCleanupResult{}, err
	}
	if !response.OK || response.ErrorCode != "" || response.Message != "" || len(response.Output) != 0 ||
		response.MinecraftTransferManifestSignature != "" || response.MinecraftTransferManifest != nil ||
		response.MinecraftTransferSigningKeyID != "" || response.MinecraftTransferSigningPublicKey != "" ||
		response.MinecraftTransferAgeBinding != nil || response.MinecraftTransferAgeBindingSignature != "" ||
		response.MinecraftPlacementBackup != nil || response.MinecraftOffloadSourceStop != nil ||
		response.MinecraftPlacementPortCleanup == nil {
		return MinecraftPlacementPortCleanupResult{}, errors.New("host-helper returned an invalid Minecraft placement cleanup response")
	}
	if err := ValidateMinecraftPlacementPortCleanupResult(cleanup, *response.MinecraftPlacementPortCleanup); err != nil {
		return MinecraftPlacementPortCleanupResult{}, err
	}
	return *response.MinecraftPlacementPortCleanup, nil
}

// CallAppBackup invokes only the typed backup create/journal operations. The
// lifecycle job ID is also the host protocol request ID and durable journal key.
func (c Client) CallAppBackup(ctx context.Context, operation Operation, app *manifest.Manifest, jobID string) (Response, error) {
	if operation != CreateAppBackup && operation != ReadAppBackupJournal {
		return Response{}, errors.New("unsupported app backup operation")
	}
	if !appBackupJobIDPattern.MatchString(jobID) {
		return Response{}, errors.New("app backup job ID is invalid")
	}
	return c.call(ctx, operation, app, jobID, "", "", "", nil, false, false)
}

// CallAppStorage requests a read-only, path-redacted managed-volume observation.
func (c Client) CallAppStorage(ctx context.Context, app *manifest.Manifest, requestID string) (Response, error) {
	if app == nil || requestID == "" {
		return Response{}, errors.New("app storage request is invalid")
	}
	return c.call(ctx, ReadAppStorage, app, requestID, "", "", "", nil, false, false)
}

// CallAppSecret sends the sole typed secret mutation request. The value stays
// in the bounded local RPC frame and is never logged or passed to a process.
func (c Client) CallAppSecret(ctx context.Context, app *manifest.Manifest, name string, value []byte, remove, restart bool) (Response, error) {
	if app == nil || !secretNamePattern.MatchString(name) {
		return Response{}, errors.New("app secret request is invalid")
	}
	requestID, err := newRequestID()
	if err != nil {
		return Response{}, err
	}
	return c.call(ctx, WriteAppSecret, app, requestID, "", "", name, value, remove, restart)
}

func (c Client) call(ctx context.Context, operation Operation, app *manifest.Manifest, requestID, backupID, confirmationID, secretName string, secretValue []byte, secretDelete, secretRestart bool) (Response, error) {
	if !filepath.IsAbs(c.SocketPath) || filepath.Clean(c.SocketPath) != c.SocketPath {
		return Response{}, errors.New("host-helper socket path must be absolute and normalized")
	}
	if requestID == "" {
		var err error
		requestID, err = newRequestID()
		if err != nil {
			return Response{}, err
		}
	}
	request := Request{Version: ProtocolVersion, RequestID: requestID, IssuedAt: time.Now().UTC(), Operation: operation,
		SecretName:  secretName,
		SecretValue: secretValue, SecretDelete: secretDelete, SecretRestart: secretRestart}
	if operation == SelectMinecraftProfile {
		request.MinecraftProfileID = backupID
		request.MinecraftProfileConfirmation = confirmationID
	} else {
		request.MinecraftBackupID = backupID
		request.MinecraftRestoreConfirmation = confirmationID
	}
	if app != nil {
		if err := app.Validate(); err != nil {
			return Response{}, fmt.Errorf("invalid app manifest: %w", err)
		}
		encoded, err := json.Marshal(app)
		if err != nil {
			return Response{}, fmt.Errorf("encode app manifest: %w", err)
		}
		request.Manifest = encoded
		request.ManifestDigest, err = app.Digest()
		if err != nil {
			return Response{}, err
		}
	}
	if err := request.Validate(time.Now()); err != nil {
		return Response{}, err
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	return c.send(ctx, request, timeout)
}

func (c Client) send(ctx context.Context, request Request, timeout time.Duration) (Response, error) {
	if !filepath.IsAbs(c.SocketPath) || filepath.Clean(c.SocketPath) != c.SocketPath {
		return Response{}, errors.New("host-helper socket path must be absolute and normalized")
	}
	encoded, err := json.Marshal(request)
	if err != nil {
		return Response{}, fmt.Errorf("encode host-helper request: %w", err)
	}
	if len(encoded) > MaxRequestBytes {
		return Response{}, errors.New("host-helper request exceeds size limit")
	}
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	connection, err := (&net.Dialer{}).DialContext(callCtx, "unix", c.SocketPath)
	if err != nil {
		return Response{}, fmt.Errorf("connect to HomeOS host helper: %w", err)
	}
	defer connection.Close()
	if deadline, ok := callCtx.Deadline(); ok {
		_ = connection.SetDeadline(deadline)
	}
	if _, err := connection.Write(encoded); err != nil {
		return Response{}, fmt.Errorf("send host-helper request: %w", err)
	}
	if unixConnection, ok := connection.(*net.UnixConn); ok {
		if err := unixConnection.CloseWrite(); err != nil {
			return Response{}, fmt.Errorf("finish host-helper request: %w", err)
		}
	}
	responseBytes, err := io.ReadAll(io.LimitReader(connection, MaxResponseBytes+1))
	if err != nil {
		return Response{}, fmt.Errorf("read host-helper response: %w", err)
	}
	if len(responseBytes) > MaxResponseBytes {
		return Response{}, errors.New("host-helper response exceeded size limit")
	}
	if manifest.ValidateJSON(responseBytes) != nil {
		return Response{}, errors.New("host-helper response JSON is invalid")
	}
	responseDecoder := json.NewDecoder(bytes.NewReader(responseBytes))
	responseDecoder.DisallowUnknownFields()
	var response Response
	if err := responseDecoder.Decode(&response); err != nil {
		return Response{}, fmt.Errorf("decode host-helper response: %w", err)
	}
	if err := responseDecoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return Response{}, errors.New("host-helper response contains trailing data")
	}
	if response.Version != ProtocolVersion || response.RequestID != request.RequestID {
		return Response{}, errors.New("host-helper response does not match the request")
	}
	if !response.OK {
		return response, fmt.Errorf("host-helper %s: %s", response.ErrorCode, response.Message)
	}
	return response, nil
}

func newRequestID() (string, error) {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", fmt.Errorf("generate host-helper request ID: %w", err)
	}
	return hex.EncodeToString(value[:]), nil
}
