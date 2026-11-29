package hostrpc

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"homeos/internal/appbackup"
	"homeos/internal/manifest"
	minecraftremote "homeos/internal/minecraft/remote"
)

type Runtime interface {
	ValidateRuntime(context.Context) error
	Install(context.Context, manifest.Manifest) ([]byte, error)
	Start(context.Context, manifest.Manifest) ([]byte, error)
	Stop(context.Context, manifest.Manifest) ([]byte, error)
	Restart(context.Context, manifest.Manifest) ([]byte, error)
	Status(context.Context, manifest.Manifest) ([]byte, error)
	Stats(context.Context, manifest.Manifest) ([]byte, error)
	Logs(context.Context, manifest.Manifest) ([]byte, error)
	HostResources(context.Context) ([]byte, error)
	Remove(context.Context, manifest.Manifest) ([]byte, error)
}

type MinecraftController interface {
	ControlMinecraft(context.Context, Operation) error
	ListMinecraftBackups(context.Context) ([]byte, error)
	ListMinecraftProfiles(context.Context) ([]byte, error)
	SelectMinecraftProfile(context.Context, string, string) ([]byte, error)
	RestoreMinecraftBackup(context.Context, string, string) ([]byte, error)
	PreviewMinecraftProfileUpdate(context.Context, string) ([]byte, error)
	ApplyMinecraftProfileUpdate(context.Context, string, string, string, string, string, string) ([]byte, error)
}

// MinecraftProfileControlController exposes only profile-bound fixed
// lifecycle actions. Implementations verify the expected profile under the
// same lock used to change Hearthside's selected profile.
type MinecraftProfileControlController interface {
	ControlMinecraftProfile(context.Context, string, string) error
}

// MinecraftPlacementGateController is separated from the ordinary Minecraft
// controller so implementations can roll out the placement fence without
// widening unrelated controller fakes or capabilities.
type MinecraftPlacementGateController interface {
	ProvisionMinecraftPlacementGate(context.Context, []byte) ([]byte, error)
	WriteMinecraftPlacementGate(context.Context, []byte) ([]byte, error)
}

// MinecraftPlacementBackupController exposes only the narrow, workflow-bound
// operation that creates a transfer-eligible backup for the selected profile.
type MinecraftPlacementBackupController interface {
	CreateMinecraftPlacementBackup(context.Context, string, string, string, uint64) (MinecraftPlacementBackupResult, error)
}

// MinecraftPlacementBackupExportController exposes one verified, read-only
// backup descriptor for streaming encryption. Implementations bind it to the
// exact placement gate and recipient confirmation before returning the FD.
type MinecraftPlacementBackupExportController interface {
	OpenMinecraftPlacementBackupFD(context.Context, string, string, string, uint64, string, string, uint64) (MinecraftPlacementBackupResult, *os.File, error)
}

// MinecraftSourceOffloadController exposes only the two fixed privileged
// steps needed to fence and stop one local offload source.
type MinecraftSourceOffloadController interface {
	InstallMinecraftSourceStopGate(context.Context, MinecraftSourceStopGateTransition) (MinecraftPlacementGateState, error)
	StopMinecraftOffloadSource(context.Context, MinecraftOffloadSourceRequest) error
}

// MinecraftTransferManifestSigner exposes only the fixed operation that signs
// a validated transfer manifest using a key held by the root helper process.
type MinecraftTransferManifestSigner interface {
	SignMinecraftTransferManifest(context.Context, minecraftremote.TransferManifest) (string, error)
}

// MinecraftPortCleanupController exposes only the fixed operation that removes
// Hearthside's currently published router and firewall mappings.
type MinecraftPortCleanupController interface {
	UnpublishMinecraftPorts(context.Context) error
}

// MinecraftPlacementPortCleanupController removes Hearthside-owned local
// mappings only after binding the request to the exact selected stopped
// placement and ready target profile.
type MinecraftPlacementPortCleanupController interface {
	UnpublishMinecraftPlacementPorts(context.Context, MinecraftPlacementPortCleanupRequest) (MinecraftPlacementPortCleanupResult, error)
}

func minecraftPlacementGateStateMatches(requested, actual []byte) bool {
	expectedState, expectedErr := decodeMinecraftPlacementGateState(requested)
	actualState, actualErr := decodeMinecraftPlacementGateState(actual)
	return expectedErr == nil && actualErr == nil && expectedState == actualState
}

type AppBackupController interface {
	CreateAppBackup(context.Context, manifest.Manifest, string) (AppBackupResult, error)
	ReadAppBackupJournal(context.Context, manifest.Manifest, string) (AppBackupJournalResult, error)
	ReadAppStorage(context.Context, manifest.Manifest) (AppStorageInventory, error)
	ResolveAppWebEndpoint(context.Context, manifest.Manifest) (AppWebEndpoint, error)
}

type AppSecretController interface {
	WriteAppSecret(context.Context, manifest.Manifest, string, []byte, bool, bool) (AppSecretMutationResult, error)
}

type Server struct {
	SocketPath                           string
	AllowedUID                           uint32
	Runtime                              Runtime
	Minecraft                            MinecraftController
	MinecraftTransferSigner              MinecraftTransferManifestSigner
	MinecraftTransferSigningPublicKey    ed25519.PublicKey
	MinecraftTransferAgeBinding          *minecraftremote.AgeRecipientBinding
	MinecraftTransferAgeBindingSignature string
	AppBackup                            AppBackupController
	AppSecrets                           AppSecretController
	MaintenanceLockPath                  string
	frameTimeout                         time.Duration
}

func (s Server) Serve(ctx context.Context) error {
	if s.Runtime == nil {
		return errors.New("host-helper runtime is required")
	}
	if s.AllowedUID == 0 || s.AllowedUID == uint32(os.Geteuid()) {
		return errors.New("host-helper caller UID must be a non-root service account")
	}
	if !filepath.IsAbs(s.SocketPath) || filepath.Clean(s.SocketPath) != s.SocketPath {
		return errors.New("host-helper socket path must be absolute and normalized")
	}
	if err := os.MkdirAll(filepath.Dir(s.SocketPath), 0o750); err != nil {
		return fmt.Errorf("create host-helper socket directory: %w", err)
	}
	if err := removeStaleSocket(s.SocketPath); err != nil {
		return err
	}
	listener, err := net.Listen("unix", s.SocketPath)
	if err != nil {
		return fmt.Errorf("listen on host-helper socket: %w", err)
	}
	defer func() {
		listener.Close()
		os.Remove(s.SocketPath)
	}()
	if err := os.Chmod(s.SocketPath, 0o660); err != nil {
		return fmt.Errorf("restrict host-helper socket permissions: %w", err)
	}
	go func() {
		<-ctx.Done()
		_ = listener.Close()
	}()

	semaphore := make(chan struct{}, 32)
	for {
		connection, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("accept host-helper connection: %w", err)
		}
		select {
		case semaphore <- struct{}{}:
			go func(conn net.Conn) {
				defer func() { <-semaphore; conn.Close() }()
				s.handle(ctx, conn)
			}(connection)
		default:
			connection.Close()
		}
	}
}

func (s Server) handle(ctx context.Context, connection net.Conn) {
	frameTimeout := s.frameTimeout
	if frameTimeout <= 0 {
		frameTimeout = 15 * time.Second
	}
	if err := connection.SetReadDeadline(time.Now().Add(frameTimeout)); err != nil {
		return
	}
	unixConnection, ok := connection.(*net.UnixConn)
	if !ok {
		return
	}
	uid, err := peerUID(unixConnection)
	if err != nil || uid != s.AllowedUID {
		return
	}
	data, err := io.ReadAll(io.LimitReader(connection, MaxRequestBytes+1))
	if err != nil {
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			s.writeResponse(connection, Response{Version: ProtocolVersion, ErrorCode: "request_timeout", Message: "request frame did not finish before the deadline"})
			return
		}
		s.writeResponse(connection, Response{Version: ProtocolVersion, ErrorCode: "request_read_failed", Message: "request could not be read"})
		return
	}
	if len(data) > MaxRequestBytes {
		s.writeResponse(connection, Response{Version: ProtocolVersion, ErrorCode: "request_too_large", Message: "request is too large"})
		return
	}
	request, err := DecodeRequest(data)
	if err != nil {
		s.writeResponse(connection, Response{Version: ProtocolVersion, ErrorCode: "invalid_request", Message: "request is invalid"})
		return
	}
	response := Response{Version: ProtocolVersion, RequestID: request.RequestID}
	if err := request.Validate(time.Now()); err != nil {
		response.ErrorCode = "invalid_request"
		response.Message = err.Error()
		s.writeResponse(connection, response)
		return
	}
	if err := connection.SetDeadline(time.Now().Add(32 * time.Minute)); err != nil {
		return
	}
	if request.Operation == CreateAppBackup || request.Operation == ReadAppBackupJournal || request.Operation == ReadAppStorage || request.Operation == ResolveAppWebEndpoint {
		s.handleAppBackup(ctx, connection, response, request)
		return
	}
	if request.Operation == ValidateRuntime {
		if err := s.Runtime.ValidateRuntime(ctx); err != nil {
			response.ErrorCode = "runtime_unavailable"
			response.Message = "container runtime is unavailable"
		} else {
			response.OK = true
		}
		s.writeResponse(connection, response)
		return
	}
	if request.Operation == ReadHostResources {
		output, err := s.Runtime.HostResources(ctx)
		if err != nil {
			response.ErrorCode = "host_resources_unavailable"
			response.Message = "host resources are unavailable"
		} else {
			response.OK = true
			response.Output = output
		}
		s.writeResponse(connection, response)
		return
	}
	if request.Operation == SignMinecraftTransferManifest {
		s.writeResponse(connection, s.signMinecraftTransferManifest(ctx, response, request))
		return
	}
	if request.Operation == ReadMinecraftPlacementBackupMetadata {
		s.writeResponse(connection, s.readMinecraftPlacementBackupMetadata(ctx, response, *request.MinecraftPlacementBackupOpen))
		return
	}
	if request.Operation == StreamMinecraftPlacementBackup {
		if err := connection.SetDeadline(time.Now().Add(2 * time.Hour)); err != nil {
			return
		}
		s.streamMinecraftPlacementBackup(ctx, connection, response, *request.MinecraftPlacementBackupExport)
		return
	}
	if request.Operation == ReadMinecraftTransferSigningPin {
		s.writeResponse(connection, s.readMinecraftTransferSigningPin(response))
		return
	}
	if request.Operation == ProvisionMinecraftPlacementGate || request.Operation == WriteMinecraftPlacementGate {
		gate, ok := s.Minecraft.(MinecraftPlacementGateController)
		if !ok || gate == nil {
			response.ErrorCode = "minecraft_placement_gate_unavailable"
			response.Message = "Minecraft server placement gate is unavailable"
		} else if request.Operation == ProvisionMinecraftPlacementGate {
			actual, err := gate.ProvisionMinecraftPlacementGate(ctx, []byte(request.MinecraftPlacementGateState))
			if err != nil {
				response.ErrorCode = "minecraft_placement_gate_failed"
				response.Message = "Minecraft server placement gate could not be provisioned"
			} else if !minecraftPlacementGateStateMatches(request.MinecraftPlacementGateState, actual) {
				response.ErrorCode = "minecraft_placement_gate_mismatch"
				response.Message = "Minecraft server placement gate state does not match HomeOS placement"
			} else {
				response.OK = true
			}
		} else {
			actual, err := gate.WriteMinecraftPlacementGate(ctx, []byte(request.MinecraftPlacementGateState))
			if err != nil {
				response.ErrorCode = "minecraft_placement_gate_failed"
				response.Message = "Minecraft server placement gate could not be synchronized"
			} else if !minecraftPlacementGateStateMatches(request.MinecraftPlacementGateState, actual) {
				response.ErrorCode = "minecraft_placement_gate_mismatch"
				response.Message = "Minecraft server placement gate state does not match HomeOS placement"
			} else {
				response.OK = true
			}
		}
		s.writeResponse(connection, response)
		return
	}
	if request.Operation == InstallMinecraftSourceStopGate {
		controller, ok := s.Minecraft.(MinecraftSourceOffloadController)
		if !ok || controller == nil {
			response.ErrorCode = "minecraft_source_stop_unavailable"
			response.Message = "Minecraft source-stop gate is unavailable"
		} else {
			actual, err := controller.InstallMinecraftSourceStopGate(ctx, *request.MinecraftSourceStopGateTransition)
			if err != nil {
				response.ErrorCode = "minecraft_source_stop_gate_failed"
				response.Message = "Minecraft source-stop gate could not be installed"
			} else if actual != request.MinecraftSourceStopGateTransition.NextState {
				response.ErrorCode = "minecraft_source_stop_gate_mismatch"
				response.Message = "Minecraft source-stop gate does not match the requested transition"
			} else {
				response.OK = true
			}
		}
		s.writeResponse(connection, response)
		return
	}
	if request.Operation == StopMinecraftOffloadSource {
		s.writeResponse(connection, s.stopMinecraftOffloadSource(ctx, response, *request.MinecraftOffloadSource))
		return
	}
	if request.Operation == UnpublishMinecraftPorts {
		cleanup, ok := s.Minecraft.(MinecraftPortCleanupController)
		if !ok || cleanup == nil {
			response.ErrorCode = "minecraft_port_cleanup_unavailable"
			response.Message = "Minecraft port cleanup is unavailable"
		} else if err := cleanup.UnpublishMinecraftPorts(ctx); err != nil {
			response.ErrorCode = "minecraft_port_cleanup_failed"
			response.Message = "Minecraft published ports could not be verified as removed"
		} else {
			response.OK = true
		}
		s.writeResponse(connection, response)
		return
	}
	if request.Operation == UnpublishMinecraftPlacementPorts {
		cleanup, ok := s.Minecraft.(MinecraftPlacementPortCleanupController)
		if !ok || cleanup == nil {
			response.ErrorCode = "minecraft_placement_port_cleanup_unavailable"
			response.Message = "Profile-bound Minecraft port cleanup is unavailable"
		} else {
			result, err := cleanup.UnpublishMinecraftPlacementPorts(ctx, *request.MinecraftPlacementPortCleanup)
			if err != nil || ValidateMinecraftPlacementPortCleanupResult(*request.MinecraftPlacementPortCleanup, result) != nil {
				response.ErrorCode = "minecraft_placement_port_cleanup_failed"
				response.Message = "Profile-bound Minecraft ports could not be verified as removed"
			} else {
				response.OK = true
				response.MinecraftPlacementPortCleanup = &result
			}
		}
		s.writeResponse(connection, response)
		return
	}
	if request.Operation == CreateMinecraftPlacementBackup {
		s.writeResponse(connection, s.createMinecraftPlacementBackup(ctx, response, request))
		return
	}
	if request.Operation == ControlMinecraftProfile {
		controller, ok := s.Minecraft.(MinecraftProfileControlController)
		if !ok || controller == nil {
			response.ErrorCode = "minecraft_control_unavailable"
			response.Message = "Profile-bound Minecraft server control is unavailable"
		} else if err := controller.ControlMinecraftProfile(ctx, request.MinecraftProfileID, request.MinecraftProfileControlAction); err != nil {
			response.ErrorCode = "minecraft_control_failed"
			response.Message = "Profile-bound Minecraft server control operation failed"
		} else {
			response.OK = true
		}
		s.writeResponse(connection, response)
		return
	}
	if request.Operation == BackupMinecraft {
		if s.Minecraft == nil {
			response.ErrorCode = "minecraft_control_unavailable"
			response.Message = "Minecraft server control is unavailable"
		} else if err := s.Minecraft.ControlMinecraft(ctx, request.Operation); err != nil {
			response.ErrorCode = "minecraft_control_failed"
			response.Message = "Minecraft server control operation failed"
		} else {
			response.OK = true
		}
		s.writeResponse(connection, response)
		return
	}
	if request.Operation == ListMinecraftProfiles {
		if s.Minecraft == nil {
			response.ErrorCode = "minecraft_profiles_unavailable"
			response.Message = "Minecraft server profiles are unavailable"
		} else if output, err := s.Minecraft.ListMinecraftProfiles(ctx); err != nil {
			response.ErrorCode = "minecraft_profiles_failed"
			response.Message = "Minecraft server profiles could not be listed"
		} else {
			response.OK = true
			response.Output = output
		}
		s.writeResponse(connection, response)
		return
	}
	if request.Operation == ListMinecraftBackups {
		if s.Minecraft == nil {
			response.ErrorCode = "minecraft_backup_unavailable"
			response.Message = "Minecraft backup controls are unavailable"
		} else if output, err := s.Minecraft.ListMinecraftBackups(ctx); err != nil {
			response.ErrorCode = "minecraft_backup_unavailable"
			response.Message = "Minecraft backups could not be listed"
		} else {
			response.Output = output
			response.OK = true
		}
		s.writeResponse(connection, response)
		return
	}
	if request.Operation == RestoreMinecraftBackup {
		if s.Minecraft == nil {
			response.ErrorCode = "minecraft_restore_unavailable"
			response.Message = "Minecraft backup restore is unavailable"
		} else if output, err := s.Minecraft.RestoreMinecraftBackup(ctx, request.MinecraftBackupID, request.MinecraftRestoreConfirmation); err != nil {
			response.ErrorCode = "minecraft_restore_failed"
			response.Message = "Minecraft backup restore failed"
		} else {
			response.Output = output
			response.OK = true
		}
		s.writeResponse(connection, response)
		return
	}
	if request.Operation == SelectMinecraftProfile {
		if s.Minecraft == nil {
			response.ErrorCode = "minecraft_profiles_unavailable"
			response.Message = "Minecraft server profile selection is unavailable"
		} else if output, err := s.Minecraft.SelectMinecraftProfile(ctx, request.MinecraftProfileID, request.MinecraftProfileConfirmation); err != nil {
			response.ErrorCode = "minecraft_profiles_failed"
			response.Message = "Minecraft server profile selection failed"
		} else {
			response.Output = output
			response.OK = true
		}
		s.writeResponse(connection, response)
		return
	}
	if request.Operation == PreviewMinecraftProfileUpdate {
		if s.Minecraft == nil {
			response.ErrorCode = "minecraft_profile_update_unavailable"
			response.Message = "Minecraft profile update preview is unavailable"
		} else if output, err := s.Minecraft.PreviewMinecraftProfileUpdate(ctx, request.MinecraftProfileID); err != nil {
			response.ErrorCode = "minecraft_profile_update_failed"
			response.Message = "Minecraft profile update preview failed"
		} else {
			response.Output = output
			response.OK = true
		}
		s.writeResponse(connection, response)
		return
	}
	if request.Operation == ApplyMinecraftProfileUpdate {
		if s.Minecraft == nil {
			response.ErrorCode = "minecraft_profile_update_unavailable"
			response.Message = "Minecraft profile update is unavailable"
		} else if output, err := s.Minecraft.ApplyMinecraftProfileUpdate(ctx, request.MinecraftProfileID,
			request.MinecraftUpdateSourceManifestDigest, request.MinecraftUpdateTargetSoftwareVersion,
			request.MinecraftUpdateChecksumAlgorithm, request.MinecraftUpdateChecksum, request.MinecraftUpdateConfirmation); err != nil {
			response.ErrorCode = "minecraft_profile_update_failed"
			response.Message = "Minecraft profile update failed"
		} else {
			response.Output = output
			response.OK = true
		}
		s.writeResponse(connection, response)
		return
	}
	app, err := manifest.Parse(request.Manifest)
	if err != nil {
		response.ErrorCode = "invalid_manifest"
		response.Message = "app manifest is invalid"
		s.writeResponse(connection, response)
		return
	}
	digest, err := app.Digest()
	if err != nil || digest != request.ManifestDigest {
		response.ErrorCode = "manifest_digest_mismatch"
		response.Message = "app manifest digest does not match"
		s.writeResponse(connection, response)
		return
	}
	var output []byte
	mutating := request.Operation == InstallApp || request.Operation == StartApp || request.Operation == StopApp || request.Operation == RestartApp || request.Operation == RemoveApp || request.Operation == CleanupApp || request.Operation == WriteAppSecret
	if mutating && s.MaintenanceLockPath != "" {
		unlock, lockErr := appbackup.AcquireMaintenanceLock(s.MaintenanceLockPath)
		if lockErr != nil {
			response.ErrorCode = "maintenance_busy"
			response.Message = "a backup or app maintenance operation is active"
			s.writeResponse(connection, response)
			return
		}
		defer unlock()
	}
	if request.Operation == WriteAppSecret {
		if s.AppSecrets == nil {
			response.ErrorCode = "app_secret_unavailable"
			response.Message = "app secret storage is unavailable"
		} else if result, secretErr := s.AppSecrets.WriteAppSecret(ctx, app, request.SecretName, request.SecretValue, request.SecretDelete, request.SecretRestart); secretErr != nil {
			response.ErrorCode = "app_secret_operation_failed"
			response.Message = "app secret update could not be completed"
		} else if response.Output, err = json.Marshal(result); err != nil {
			response.ErrorCode = "app_secret_result_invalid"
			response.Message = "app secret update result is invalid"
		} else if _, err = DecodeAppSecretMutationResult(response.Output); err != nil {
			response.Output = nil
			response.ErrorCode = "app_secret_result_invalid"
			response.Message = "app secret update result is invalid"
		} else {
			response.OK = true
		}
		s.writeResponse(connection, response)
		return
	}
	switch request.Operation {
	case InstallApp:
		output, err = s.Runtime.Install(ctx, app)
	case StartApp:
		output, err = s.Runtime.Start(ctx, app)
	case StopApp:
		output, err = s.Runtime.Stop(ctx, app)
	case RestartApp:
		output, err = s.Runtime.Restart(ctx, app)
	case ReadAppStatus:
		output, err = s.Runtime.Status(ctx, app)
	case ReadAppStats:
		output, err = s.Runtime.Stats(ctx, app)
	case ReadAppLogs:
		output, err = s.Runtime.Logs(ctx, app)
	case RemoveApp:
		if runtime, ok := s.Runtime.(interface {
			RemoveAndRelease(context.Context, manifest.Manifest) ([]byte, error)
		}); ok {
			output, err = runtime.RemoveAndRelease(ctx, app)
		} else {
			err = errors.New("runtime does not support verified egress release")
		}
	case CleanupApp:
		output, err = s.Runtime.Remove(ctx, app)
	default:
		err = fmt.Errorf("unsupported operation %q", request.Operation)
	}
	if err != nil {
		response.ErrorCode = "runtime_operation_failed"
		response.Message = "container runtime operation failed"
		s.writeResponse(connection, response)
		return
	}
	if request.Operation == ReadAppStatus || request.Operation == ReadAppStats || request.Operation == ReadAppLogs {
		response.Output = output
	}
	response.OK = true
	s.writeResponse(connection, response)
}

func (s Server) stopMinecraftOffloadSource(ctx context.Context, response Response, source MinecraftOffloadSourceRequest) Response {
	controller, ok := s.Minecraft.(MinecraftSourceOffloadController)
	if !ok || controller == nil {
		response.ErrorCode = "minecraft_source_stop_unavailable"
		response.Message = "Minecraft source stop is unavailable"
	} else if err := controller.StopMinecraftOffloadSource(ctx, source); err != nil {
		response.ErrorCode = "minecraft_source_stop_failed"
		response.Message = "Minecraft source stop could not be verified"
	} else {
		response.OK = true
		response.MinecraftOffloadSourceStop = &MinecraftOffloadSourceStopResult{Stopped: true}
	}
	return response
}

func (s Server) createMinecraftPlacementBackup(ctx context.Context, response Response, request Request) Response {
	controller, ok := s.Minecraft.(MinecraftPlacementBackupController)
	if !ok || isNilInterface(controller) {
		response.ErrorCode = "minecraft_placement_backup_unavailable"
		response.Message = "Minecraft placement backup is unavailable"
		return response
	}
	result, err := controller.CreateMinecraftPlacementBackup(ctx, request.MinecraftProfileID,
		request.MinecraftProfileConfirmation, request.MinecraftPlacementJobID, request.MinecraftPlacementEpoch)
	if err != nil {
		response.ErrorCode = "minecraft_placement_backup_failed"
		response.Message = "Minecraft placement backup could not be created"
		return response
	}
	if err := ValidateMinecraftPlacementBackupResult(result, request.MinecraftProfileID); err != nil {
		response.ErrorCode = "minecraft_placement_backup_result_invalid"
		response.Message = "Minecraft placement backup returned invalid metadata"
		return response
	}
	response.OK = true
	response.MinecraftPlacementBackup = &result
	return response
}

func (s Server) readMinecraftPlacementBackupMetadata(ctx context.Context, response Response, open MinecraftPlacementBackupOpen) Response {
	response.ErrorCode = "minecraft_placement_backup_metadata_unavailable"
	response.Message = "Minecraft placement backup metadata is unavailable"
	controller, ok := s.Minecraft.(MinecraftPlacementBackupExportController)
	if !ok || isNilInterface(controller) {
		return response
	}
	backup, archive, err := controller.OpenMinecraftPlacementBackupFD(ctx, open.ProfileID, open.TargetID,
		open.PlacementJobID, open.PlacementEpoch, open.BackupID, open.SHA256, open.SizeBytes)
	if err != nil || archive == nil {
		if archive != nil {
			_ = archive.Close()
		}
		return response
	}
	info, statErr := archive.Stat()
	if statErr != nil || !info.Mode().IsRegular() || info.Size() < 1 || uint64(info.Size()) != open.SizeBytes ||
		ValidateMinecraftPlacementBackupResult(backup, open.ProfileID) != nil || ValidateMinecraftPlacementBackupRuntimeResult(backup) != nil ||
		backup.BackupID != open.BackupID ||
		backup.SHA256 != open.SHA256 || backup.SizeBytes != open.SizeBytes {
		_ = archive.Close()
		response.ErrorCode = "minecraft_placement_backup_metadata_invalid"
		response.Message = "Minecraft placement backup metadata is invalid"
		return response
	}
	if err := archive.Close(); err != nil {
		response.ErrorCode = "minecraft_placement_backup_metadata_unavailable"
		response.Message = "Minecraft placement backup metadata is unavailable"
		return response
	}
	response.OK = true
	response.ErrorCode = ""
	response.Message = ""
	response.MinecraftPlacementBackup = &backup
	return response
}

func (s Server) streamMinecraftPlacementBackup(ctx context.Context, connection net.Conn, response Response, export MinecraftPlacementBackupExport) {
	transfer := export.Manifest
	response.ErrorCode = "minecraft_placement_export_failed"
	response.Message = "Minecraft placement backup could not be exported"
	recipientPublicKeyBytes, keyErr := base64.RawURLEncoding.Strict().DecodeString(export.RecipientSigningPublicKey)
	validRecipientKey := keyErr == nil && len(recipientPublicKeyBytes) == ed25519.PublicKeySize &&
		base64.RawURLEncoding.EncodeToString(recipientPublicKeyBytes) == export.RecipientSigningPublicKey &&
		minecraftremote.Ed25519KeyID(ed25519.PublicKey(recipientPublicKeyBytes)) == export.RecipientBinding.SigningKeyID
	if !validRecipientKey {
		clear(recipientPublicKeyBytes)
		response.ErrorCode = "minecraft_placement_export_invalid"
		response.Message = "Minecraft placement backup export binding is invalid"
		_ = writeMinecraftTransferStreamHeader(connection, response)
		return
	}
	recipientPublicKey := ed25519.PublicKey(recipientPublicKeyBytes)
	defer clear(recipientPublicKeyBytes)
	if s.Minecraft == nil || len(s.MinecraftTransferSigningPublicKey) != ed25519.PublicKeySize ||
		minecraftremote.VerifyTransferManifest(transfer, export.ManifestSignature, s.MinecraftTransferSigningPublicKey, transfer) != nil ||
		minecraftremote.VerifyAgeRecipientBinding(export.RecipientBinding, export.RecipientBindingSignature, recipientPublicKey) != nil ||
		export.RecipientBinding.EntityID != transfer.DestinationID || export.RecipientBinding.Recipient != transfer.Recipient ||
		export.RecipientBinding.RecipientKeyID != transfer.RecipientKeyID {
		response.ErrorCode = "minecraft_placement_export_invalid"
		response.Message = "Minecraft placement backup export binding is invalid"
		_ = writeMinecraftTransferStreamHeader(connection, response)
		return
	}
	controller, ok := s.Minecraft.(MinecraftPlacementBackupExportController)
	if !ok || isNilInterface(controller) {
		response.ErrorCode = "minecraft_placement_export_unavailable"
		response.Message = "Minecraft placement backup export is unavailable"
		_ = writeMinecraftTransferStreamHeader(connection, response)
		return
	}
	backup, archive, err := controller.OpenMinecraftPlacementBackupFD(ctx, transfer.ProfileID, transfer.DestinationID,
		transfer.JobID, transfer.Epoch, transfer.BackupID, transfer.ArchiveSHA256, transfer.ArchiveBytes)
	if err != nil || archive == nil {
		if archive != nil {
			_ = archive.Close()
		}
		_ = writeMinecraftTransferStreamHeader(connection, response)
		return
	}
	defer archive.Close()
	if err := ValidateMinecraftPlacementBackupResult(backup, transfer.ProfileID); err != nil ||
		backup.BackupID != transfer.BackupID || backup.SHA256 != transfer.ArchiveSHA256 || backup.SizeBytes != transfer.ArchiveBytes ||
		backup.HearthsideBuild != transfer.HearthsideBuild || backup.Family != transfer.SoftwareFamily ||
		backup.GameVersion != transfer.GameVersion || backup.SoftwareVersion != transfer.SoftwareVersion ||
		minecraftTransferRuntimeMetadataMismatch(backup, transfer) {
		response.ErrorCode = "minecraft_placement_export_mismatch"
		response.Message = "Minecraft placement backup does not match its signed manifest"
		_ = writeMinecraftTransferStreamHeader(connection, response)
		return
	}
	info, err := archive.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || uint64(info.Size()) != backup.SizeBytes {
		response.ErrorCode = "minecraft_placement_export_invalid"
		response.Message = "Minecraft placement backup descriptor is invalid"
		_ = writeMinecraftTransferStreamHeader(connection, response)
		return
	}
	if _, err := archive.Seek(0, io.SeekStart); err != nil {
		response.ErrorCode = "minecraft_placement_export_invalid"
		response.Message = "Minecraft placement backup descriptor could not be read"
		_ = writeMinecraftTransferStreamHeader(connection, response)
		return
	}
	manifestCopy := transfer
	backupCopy := backup
	response.OK = true
	response.ErrorCode = ""
	response.Message = ""
	response.MinecraftTransferManifest = &manifestCopy
	response.MinecraftTransferManifestSignature = export.ManifestSignature
	response.MinecraftPlacementBackup = &backupCopy
	if err := writeMinecraftTransferStreamHeader(connection, response); err != nil {
		return
	}
	framed := newMinecraftTransferFrameWriter(connection)
	archiveBytes, archiveDigest, err := minecraftremote.EncryptArchive(framed, archive, export.RecipientBinding.Recipient, minecraftremote.MaxTransferArchiveBytes)
	if err != nil {
		return
	}
	_, _, _ = framed.finish(archiveBytes, archiveDigest, transfer.ArchiveBytes, transfer.ArchiveSHA256)
}

func isNilInterface(value any) bool {
	if value == nil {
		return true
	}
	reflected := reflect.ValueOf(value)
	switch reflected.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return reflected.IsNil()
	default:
		return false
	}
}

func (s Server) readMinecraftTransferSigningPin(response Response) Response {
	if s.MinecraftTransferSigner == nil || len(s.MinecraftTransferSigningPublicKey) != ed25519.PublicKeySize {
		response.ErrorCode = "minecraft_transfer_signing_unavailable"
		response.Message = "Minecraft transfer-manifest signing is unavailable"
		return response
	}
	response.OK = true
	response.MinecraftTransferSigningKeyID = minecraftremote.Ed25519KeyID(s.MinecraftTransferSigningPublicKey)
	response.MinecraftTransferSigningPublicKey = base64.RawURLEncoding.EncodeToString(s.MinecraftTransferSigningPublicKey)
	if s.MinecraftTransferAgeBinding != nil || s.MinecraftTransferAgeBindingSignature != "" {
		if s.MinecraftTransferAgeBinding == nil || s.MinecraftTransferAgeBindingSignature == "" ||
			s.MinecraftTransferAgeBinding.EntityID != "homeos" ||
			s.MinecraftTransferAgeBinding.SigningKeyID != response.MinecraftTransferSigningKeyID ||
			minecraftremote.VerifyAgeRecipientBinding(*s.MinecraftTransferAgeBinding, s.MinecraftTransferAgeBindingSignature, s.MinecraftTransferSigningPublicKey) != nil {
			response.OK = false
			response.ErrorCode = "minecraft_transfer_signing_unavailable"
			response.Message = "Minecraft transfer-manifest signing is unavailable"
			response.MinecraftTransferSigningKeyID = ""
			response.MinecraftTransferSigningPublicKey = ""
			return response
		}
		binding := *s.MinecraftTransferAgeBinding
		response.MinecraftTransferAgeBinding = &binding
		response.MinecraftTransferAgeBindingSignature = s.MinecraftTransferAgeBindingSignature
	}
	return response
}

func (s Server) signMinecraftTransferManifest(ctx context.Context, response Response, request Request) Response {
	response.ErrorCode = "minecraft_transfer_signing_unavailable"
	response.Message = "Minecraft transfer-manifest signing is unavailable"
	if s.MinecraftTransferSigner == nil || len(s.MinecraftTransferSigningPublicKey) != ed25519.PublicKeySize {
		return response
	}
	transfer, err := decodeMinecraftTransferManifest(request.MinecraftTransferManifest)
	if err != nil || transfer.Version != minecraftremote.TransferManifestVersion {
		response.ErrorCode = "invalid_request"
		response.Message = "Minecraft transfer manifest is invalid"
		return response
	}
	signature, err := s.MinecraftTransferSigner.SignMinecraftTransferManifest(ctx, transfer)
	if err != nil || minecraftremote.VerifyTransferManifest(transfer, signature, s.MinecraftTransferSigningPublicKey, transfer) != nil {
		response.ErrorCode = "minecraft_transfer_signing_failed"
		response.Message = "Minecraft transfer manifest could not be signed"
		return response
	}
	response.OK = true
	response.ErrorCode = ""
	response.Message = ""
	response.MinecraftTransferManifestSignature = signature
	return response
}

func (s Server) handleAppBackup(ctx context.Context, connection net.Conn, response Response, request Request) {
	app, err := manifest.Parse(request.Manifest)
	if err != nil {
		response.ErrorCode = "invalid_manifest"
		response.Message = "app manifest is invalid"
		s.writeResponse(connection, response)
		return
	}
	digest, err := app.Digest()
	if err != nil || digest != request.ManifestDigest {
		response.ErrorCode = "manifest_digest_mismatch"
		response.Message = "app manifest digest does not match"
		s.writeResponse(connection, response)
		return
	}
	if s.AppBackup == nil {
		response.ErrorCode = "app_backup_unavailable"
		response.Message = "app backup control is unavailable"
		s.writeResponse(connection, response)
		return
	}
	if request.Operation == CreateAppBackup && s.MaintenanceLockPath != "" {
		unlock, lockErr := appbackup.AcquireMaintenanceLock(s.MaintenanceLockPath)
		if lockErr != nil {
			response.ErrorCode = "maintenance_busy"
			response.Message = "a backup or app maintenance operation is active"
			s.writeResponse(connection, response)
			return
		}
		defer unlock()
	}
	if request.Operation == ResolveAppWebEndpoint {
		result, resolveErr := s.AppBackup.ResolveAppWebEndpoint(ctx, app)
		if resolveErr != nil {
			response.ErrorCode = "app_web_endpoint_unavailable"
			response.Message = "app web endpoint could not be resolved"
			s.writeResponse(connection, response)
			return
		}
		response.Output, err = json.Marshal(result)
		if err == nil {
			_, err = DecodeAppWebEndpoint(response.Output)
		}
	} else if request.Operation == ReadAppStorage {
		result, readErr := s.AppBackup.ReadAppStorage(ctx, app)
		if readErr != nil {
			response.ErrorCode = "app_storage_unavailable"
			response.Message = "app storage inventory could not be read"
			s.writeResponse(connection, response)
			return
		}
		response.Output, err = json.Marshal(result)
		if err == nil {
			_, err = DecodeAppStorageInventory(response.Output)
		}
	} else if request.Operation == CreateAppBackup {
		result, createErr := s.AppBackup.CreateAppBackup(ctx, app, request.RequestID)
		if createErr != nil {
			response.ErrorCode = "app_backup_failed"
			response.Message = "app backup could not be completed"
			s.writeResponse(connection, response)
			return
		}
		response.Output, err = json.Marshal(result)
		if err == nil {
			_, err = DecodeAppBackupResult(response.Output)
		}
	} else {
		result, readErr := s.AppBackup.ReadAppBackupJournal(ctx, app, request.RequestID)
		if readErr != nil {
			response.ErrorCode = "app_backup_journal_unavailable"
			response.Message = "app backup status could not be read"
			s.writeResponse(connection, response)
			return
		}
		response.Output, err = json.Marshal(result)
		if err == nil {
			_, err = DecodeAppBackupJournalResult(response.Output)
		}
	}
	outputLimit := MaxAppBackupOutputBytes
	if request.Operation == ReadAppStorage {
		outputLimit = MaxAppStorageOutputBytes
	} else if request.Operation == ResolveAppWebEndpoint {
		outputLimit = 1024
	}
	if err != nil || len(response.Output) > outputLimit {
		response.Output = nil
		response.ErrorCode = "app_backup_result_invalid"
		response.Message = "app backup returned an invalid result"
		if request.Operation == ReadAppStorage {
			response.ErrorCode = "app_storage_result_invalid"
			response.Message = "app storage inventory returned an invalid result"
		} else if request.Operation == ResolveAppWebEndpoint {
			response.ErrorCode = "app_web_endpoint_result_invalid"
			response.Message = "app web endpoint returned an invalid result"
		}
		s.writeResponse(connection, response)
		return
	}
	response.OK = true
	s.writeResponse(connection, response)
}

func (s Server) writeResponse(connection net.Conn, response Response) {
	encoded, err := json.Marshal(response)
	if err != nil || len(encoded) > MaxResponseBytes {
		encoded = []byte(`{"version":1,"ok":false,"errorCode":"response_error","message":"response could not be encoded"}`)
	}
	_, _ = connection.Write(encoded)
}

func peerUID(connection *net.UnixConn) (uint32, error) {
	raw, err := connection.SyscallConn()
	if err != nil {
		return 0, err
	}
	var credential *unix.Ucred
	var socketErr error
	if err := raw.Control(func(fd uintptr) {
		credential, socketErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if socketErr != nil {
		return 0, socketErr
	}
	return credential.Uid, nil
}

func removeStaleSocket(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect host-helper socket: %w", err)
	}
	if info.Mode()&os.ModeSocket == 0 {
		return errors.New("refusing to replace non-socket host-helper path")
	}
	connection, dialErr := net.DialTimeout("unix", path, 250*time.Millisecond)
	if dialErr == nil {
		connection.Close()
		return errors.New("host-helper socket is already active")
	}
	if strings.Contains(strings.ToLower(dialErr.Error()), "permission denied") {
		return errors.New("host-helper socket may be active but cannot be checked")
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("remove stale host-helper socket: %w", err)
	}
	return nil
}

var _ syscall.Conn = (*net.UnixConn)(nil)
