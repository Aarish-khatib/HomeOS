package hostrpc

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"homeos/internal/manifest"
	minecraftremote "homeos/internal/minecraft/remote"
)

const (
	ProtocolVersion          = 1
	MaxRequestBytes          = 2 << 20
	MaxResponseBytes         = 2 << 20
	MaxAppBackupOutputBytes  = 4096
	MaxAppStorageOutputBytes = 32 << 10
)

var requestIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
var appBackupJobIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)
var appBackupIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)
var signingKeyIDPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
var minecraftBackupIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)
var minecraftServerProfileIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{2,31}$`)
var minecraftPlacementJobIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)
var minecraftRunnerTargetIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
var minecraftPlacementOwnerIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
var minecraftTargetProfileIDPattern = regexp.MustCompile(`^target-[0-9a-f]{24}$`)
var minecraftDigestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
var minecraftGameVersionPattern = regexp.MustCompile(`^[0-9]{1,3}\.[0-9]{1,3}(?:\.[0-9]{1,3})?(?:-[a-zA-Z0-9.-]+)?$`)
var minecraftChecksumPattern = regexp.MustCompile(`^[0-9a-fA-F]+$`)
var minecraftSoftwareVersionPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._ +()-]{0,127}$`)
var secretNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
var appStorageVolumePattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}$`)
var appStorageAppIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)

type Operation string

const (
	ValidateRuntime                      Operation = "validate-runtime"
	InstallApp                           Operation = "install"
	StartApp                             Operation = "start"
	StopApp                              Operation = "stop"
	RestartApp                           Operation = "restart"
	ReadAppStatus                        Operation = "read-status"
	ReadAppStats                         Operation = "read-stats"
	ReadAppLogs                          Operation = "read-logs"
	ReadHostResources                    Operation = "read-host-resources"
	StartMinecraft                       Operation = "minecraft-start"
	StopMinecraft                        Operation = "minecraft-stop"
	RestartMinecraft                     Operation = "minecraft-restart"
	ControlMinecraftProfile              Operation = "minecraft-control-profile"
	BackupMinecraft                      Operation = "minecraft-backup"
	ListMinecraftBackups                 Operation = "minecraft-list-backups"
	ListMinecraftProfiles                Operation = "minecraft-list-profiles"
	SelectMinecraftProfile               Operation = "minecraft-select-profile"
	RestoreMinecraftBackup               Operation = "minecraft-restore-backup"
	PreviewMinecraftProfileUpdate        Operation = "minecraft-preview-profile-update"
	ApplyMinecraftProfileUpdate          Operation = "minecraft-apply-profile-update"
	SignMinecraftTransferManifest        Operation = "minecraft-sign-transfer-manifest"
	ReadMinecraftPlacementBackupMetadata Operation = "minecraft-read-placement-backup-metadata"
	StreamMinecraftPlacementBackup       Operation = "minecraft-stream-placement-backup"
	ReadMinecraftTransferSigningPin      Operation = "minecraft-read-transfer-signing-pin"
	ProvisionMinecraftPlacementGate      Operation = "minecraft-provision-placement-gate"
	WriteMinecraftPlacementGate          Operation = "minecraft-write-placement-gate"
	CreateMinecraftPlacementBackup       Operation = "minecraft-create-placement-backup"
	InstallMinecraftSourceStopGate       Operation = "minecraft-install-source-stop-gate"
	StopMinecraftOffloadSource           Operation = "minecraft-stop-offload-source"
	UnpublishMinecraftPorts              Operation = "minecraft-unpublish-ports"
	UnpublishMinecraftPlacementPorts     Operation = "minecraft-unpublish-placement-ports"
	CreateAppBackup                      Operation = "create-app-backup"
	ReadAppBackupJournal                 Operation = "read-app-backup-journal"
	ReadAppStorage                       Operation = "read-app-storage"
	ResolveAppWebEndpoint                Operation = "resolve-app-web-endpoint"
	RemoveApp                            Operation = "remove"
	CleanupApp                           Operation = "remove-cleanup"
	WriteAppSecret                       Operation = "write-secret"
)

type Request struct {
	Version                              int                                   `json:"version"`
	RequestID                            string                                `json:"requestId"`
	IssuedAt                             time.Time                             `json:"issuedAt"`
	Operation                            Operation                             `json:"operation"`
	Manifest                             json.RawMessage                       `json:"manifest,omitempty"`
	ManifestDigest                       string                                `json:"manifestDigest,omitempty"`
	MinecraftBackupID                    string                                `json:"minecraftBackupId,omitempty"`
	MinecraftRestoreConfirmation         string                                `json:"minecraftRestoreConfirmation,omitempty"`
	MinecraftProfileID                   string                                `json:"minecraftProfileId,omitempty"`
	MinecraftProfileConfirmation         string                                `json:"minecraftProfileConfirmation,omitempty"`
	MinecraftProfileControlAction        string                                `json:"minecraftProfileControlAction,omitempty"`
	MinecraftUpdateSourceManifestDigest  string                                `json:"minecraftUpdateSourceManifestDigest,omitempty"`
	MinecraftUpdateTargetSoftwareVersion string                                `json:"minecraftUpdateTargetSoftwareVersion,omitempty"`
	MinecraftUpdateChecksumAlgorithm     string                                `json:"minecraftUpdateChecksumAlgorithm,omitempty"`
	MinecraftUpdateChecksum              string                                `json:"minecraftUpdateChecksum,omitempty"`
	MinecraftUpdateConfirmation          string                                `json:"minecraftUpdateConfirmation,omitempty"`
	MinecraftTransferManifest            json.RawMessage                       `json:"minecraftTransferManifest,omitempty"`
	MinecraftPlacementBackupExport       *MinecraftPlacementBackupExport       `json:"minecraftPlacementBackupExport,omitempty"`
	MinecraftPlacementBackupOpen         *MinecraftPlacementBackupOpen         `json:"minecraftPlacementBackupOpen,omitempty"`
	MinecraftPlacementGateState          json.RawMessage                       `json:"minecraftPlacementGateState,omitempty"`
	MinecraftSourceStopGateTransition    *MinecraftSourceStopGateTransition    `json:"minecraftSourceStopGateTransition,omitempty"`
	MinecraftOffloadSource               *MinecraftOffloadSourceRequest        `json:"minecraftOffloadSource,omitempty"`
	MinecraftPlacementPortCleanup        *MinecraftPlacementPortCleanupRequest `json:"minecraftPlacementPortCleanup,omitempty"`
	MinecraftPlacementJobID              string                                `json:"minecraftPlacementJobId,omitempty"`
	MinecraftPlacementEpoch              uint64                                `json:"minecraftPlacementEpoch,omitempty"`
	SecretName                           string                                `json:"secretName,omitempty"`
	SecretValue                          []byte                                `json:"secretValue,omitempty"`
	SecretDelete                         bool                                  `json:"secretDelete,omitempty"`
	SecretRestart                        bool                                  `json:"secretRestart,omitempty"`
}

// MinecraftPlacementBackupExport binds one encrypted stream to the exact
// signed manifest and the runner's separately signed pairing-time recipient.
type MinecraftPlacementBackupExport struct {
	Manifest                  minecraftremote.TransferManifest    `json:"manifest"`
	ManifestSignature         string                              `json:"manifestSignature"`
	RecipientBinding          minecraftremote.AgeRecipientBinding `json:"recipientBinding"`
	RecipientBindingSignature string                              `json:"recipientBindingSignature"`
	RecipientSigningPublicKey string                              `json:"recipientSigningPublicKey"`
}

// MinecraftPlacementBackupOpen binds a metadata read to the exact immutable
// placement snapshot that will later be encrypted and exported.
type MinecraftPlacementBackupOpen struct {
	ProfileID      string `json:"profileId"`
	TargetID       string `json:"targetId"`
	PlacementJobID string `json:"placementJobId"`
	PlacementEpoch uint64 `json:"placementEpoch"`
	BackupID       string `json:"backupId"`
	SHA256         string `json:"sha256"`
	SizeBytes      uint64 `json:"sizeBytes"`
}

// MinecraftPlacementGateState is the exact public projection written to
// Hearthside's root-owned local start gate. OwnerID is a stable opaque account
// identifier used to bind offline target-import requests; credentials and
// OIDC subject values are never written to this gate.
type MinecraftPlacementGateState struct {
	Schema              int                               `json:"schema"`
	OwnerID             string                            `json:"ownerId,omitempty"`
	ProfileID           string                            `json:"profileId"`
	ActiveLocation      minecraftremote.PlacementLocation `json:"activeLocation"`
	RuntimeState        minecraftremote.RuntimeState      `json:"runtimeState"`
	Phase               minecraftremote.PlacementPhase    `json:"phase"`
	Epoch               uint64                            `json:"epoch"`
	Revision            uint64                            `json:"revision"`
	PendingLocation     minecraftremote.PlacementLocation `json:"pendingLocation"`
	TargetID            string                            `json:"targetId"`
	TargetProfileID     string                            `json:"targetProfileId,omitempty"`
	BackupID            string                            `json:"backupId"`
	BackupSHA256        string                            `json:"backupSha256"`
	BackupBytes         uint64                            `json:"backupBytes"`
	JobKind             minecraftremote.PlacementJobKind  `json:"jobKind"`
	JobID               string                            `json:"jobId"`
	PermitID            string                            `json:"permitId"`
	PermitExpiresAtUnix int64                             `json:"permitExpiresAtUnix"`
}

// MinecraftSourceStopGateTransition contains the exact pre-fence and next
// projections for the one permitted local/running -> stopping-source CAS.
type MinecraftSourceStopGateTransition struct {
	ExpectedState MinecraftPlacementGateState `json:"expectedState"`
	NextState     MinecraftPlacementGateState `json:"nextState"`
}

// MinecraftOffloadSourceRequest identifies one already-fenced local source.
// It intentionally contains no unit, path, command, or user-controlled text.
type MinecraftOffloadSourceRequest struct {
	ProfileID string `json:"profileId"`
	TargetID  string `json:"targetId"`
	JobID     string `json:"jobId"`
	Epoch     uint64 `json:"epoch"`
}

// MinecraftPlacementPortCleanupRequest binds local network cleanup to the
// exact stopped source placement and ready target candidate.
type MinecraftPlacementPortCleanupRequest struct {
	OwnerID         string `json:"ownerId"`
	ProfileID       string `json:"profileId"`
	TargetID        string `json:"targetId"`
	TargetProfileID string `json:"targetProfileId"`
	PlacementJobID  string `json:"placementJobId"`
	PlacementEpoch  uint64 `json:"placementEpoch"`
}

// MinecraftPlacementPortCleanupResult is accepted only when Hearthside
// echoes every requested identity and proves both mapping layers empty.
type MinecraftPlacementPortCleanupResult struct {
	OwnerID               string `json:"ownerId"`
	ProfileID             string `json:"profileId"`
	TargetID              string `json:"targetId"`
	TargetProfileID       string `json:"targetProfileId"`
	PlacementJobID        string `json:"placementJobId"`
	PlacementEpoch        uint64 `json:"placementEpoch"`
	SelectedProfileID     string `json:"selectedProfileId"`
	RemovedMappingCount   int    `json:"removedMappingCount"`
	RemainingMappingCount int    `json:"remainingMappingCount"`
	RouterVerified        bool   `json:"routerVerified"`
	UFWVerified           bool   `json:"ufwVerified"`
}

func ValidateMinecraftPlacementPortCleanupResult(request MinecraftPlacementPortCleanupRequest, result MinecraftPlacementPortCleanupResult) error {
	if ValidateMinecraftPlacementPortCleanupRequest(request) != nil ||
		result.OwnerID != request.OwnerID || result.ProfileID != request.ProfileID ||
		result.TargetID != request.TargetID || result.TargetProfileID != request.TargetProfileID ||
		result.PlacementJobID != request.PlacementJobID || result.PlacementEpoch != request.PlacementEpoch ||
		result.SelectedProfileID != request.ProfileID || result.RemovedMappingCount < 0 || result.RemovedMappingCount > 3 ||
		result.RemainingMappingCount != 0 || !result.RouterVerified || !result.UFWVerified {
		return errors.New("Minecraft placement port cleanup result is invalid or does not match its request")
	}
	return nil
}

func ValidateMinecraftPlacementPortCleanupRequest(request MinecraftPlacementPortCleanupRequest) error {
	if !minecraftPlacementOwnerIDPattern.MatchString(request.OwnerID) ||
		!minecraftServerProfileIDPattern.MatchString(request.ProfileID) ||
		!minecraftRunnerTargetIDPattern.MatchString(request.TargetID) || request.TargetID == "local" ||
		!minecraftTargetProfileIDPattern.MatchString(request.TargetProfileID) ||
		!minecraftPlacementJobIDPattern.MatchString(request.PlacementJobID) || request.PlacementEpoch == 0 {
		return errors.New("Minecraft placement port cleanup request is invalid")
	}
	return nil
}

// MinecraftOffloadSourceStopResult confirms only that the fixed source unit
// has stopped and its process cgroup is empty.
type MinecraftOffloadSourceStopResult struct {
	Stopped bool `json:"stopped"`
}

// MinecraftRunnerStatusObservation is Hearthside's fixed read-only evidence
// for a signed remote-stop reconciliation job.
type MinecraftRunnerStatusObservation struct {
	ProfileID    string
	TargetID     string
	WorkflowID   string
	Epoch        uint64
	ObservedAt   time.Time
	RuntimeState string
	HealthState  string
}

func MinecraftPlacementGateProjection(placement minecraftremote.Placement) MinecraftPlacementGateState {
	return MinecraftPlacementGateState{
		Schema: 1, OwnerID: placement.OwnerID, ProfileID: placement.ProfileID, ActiveLocation: placement.ActiveLocation, RuntimeState: placement.RuntimeState,
		Phase: placement.Phase, Epoch: placement.Epoch, Revision: placement.Revision,
		PendingLocation: placement.PendingLocation, TargetID: placement.TargetID,
		TargetProfileID: placement.TargetProfileID,
		BackupID:        placement.BackupID, BackupSHA256: placement.BackupSHA256, BackupBytes: placement.BackupBytes,
		JobKind: placement.JobKind, JobID: placement.JobID, PermitID: placement.PermitID,
		PermitExpiresAtUnix: placement.PermitExpiresAt,
	}
}

type Response struct {
	Version                              int                                  `json:"version"`
	RequestID                            string                               `json:"requestId"`
	OK                                   bool                                 `json:"ok"`
	ErrorCode                            string                               `json:"errorCode,omitempty"`
	Message                              string                               `json:"message,omitempty"`
	Output                               []byte                               `json:"output,omitempty"`
	MinecraftTransferManifestSignature   string                               `json:"minecraftTransferManifestSignature,omitempty"`
	MinecraftTransferManifest            *minecraftremote.TransferManifest    `json:"minecraftTransferManifest,omitempty"`
	MinecraftTransferSigningKeyID        string                               `json:"minecraftTransferSigningKeyId,omitempty"`
	MinecraftTransferSigningPublicKey    string                               `json:"minecraftTransferSigningPublicKey,omitempty"`
	MinecraftTransferAgeBinding          *minecraftremote.AgeRecipientBinding `json:"minecraftTransferAgeBinding,omitempty"`
	MinecraftTransferAgeBindingSignature string                               `json:"minecraftTransferAgeBindingSignature,omitempty"`
	MinecraftPlacementBackup             *MinecraftPlacementBackupResult      `json:"minecraftPlacementBackup,omitempty"`
	MinecraftOffloadSourceStop           *MinecraftOffloadSourceStopResult    `json:"minecraftOffloadSourceStop,omitempty"`
	MinecraftPlacementPortCleanup        *MinecraftPlacementPortCleanupResult `json:"minecraftPlacementPortCleanup,omitempty"`
}

// MinecraftPlacementBackupResult is the path-free, bounded identity and
// integrity summary for one backup created for a placement workflow.
type MinecraftPlacementBackupResult struct {
	BackupID         string `json:"backupId"`
	SHA256           string `json:"sha256"`
	SizeBytes        uint64 `json:"sizeBytes"`
	ProfileID        string `json:"profileId"`
	HearthsideBuild  string `json:"hearthsideBuild"`
	Family           string `json:"family"`
	GameVersion      string `json:"gameVersion"`
	SoftwareVersion  string `json:"softwareVersion"`
	JavaMajor        uint16 `json:"javaMajor,omitempty"`
	LaunchKind       string `json:"launchKind,omitempty"`
	Entrypoint       string `json:"entrypoint,omitempty"`
	EntrypointSHA256 string `json:"entrypointSha256,omitempty"`
}

// ValidateMinecraftPlacementBackupResult rejects path-bearing, malformed, or
// mismatched backup metadata before it crosses either local socket boundary.
func ValidateMinecraftPlacementBackupResult(result MinecraftPlacementBackupResult, expectedProfileID string) error {
	if !minecraftBackupIDPattern.MatchString(result.BackupID) || !minecraftDigestPattern.MatchString(result.SHA256) ||
		result.SizeBytes == 0 || result.SizeBytes > uint64(minecraftremote.MaxTransferArchiveBytes) ||
		!minecraftServerProfileIDPattern.MatchString(result.ProfileID) || result.ProfileID != expectedProfileID ||
		!minecraftSoftwareVersionPattern.MatchString(result.HearthsideBuild) || !validMinecraftFamily(result.Family) || !minecraftGameVersionPattern.MatchString(result.GameVersion) ||
		!minecraftSoftwareVersionPattern.MatchString(result.SoftwareVersion) {
		return errors.New("Minecraft placement backup result is invalid")
	}
	if result.JavaMajor != 0 || result.LaunchKind != "" || result.Entrypoint != "" || result.EntrypointSHA256 != "" {
		if ValidateMinecraftPlacementBackupRuntimeResult(result) != nil {
			return errors.New("Minecraft placement backup result is invalid")
		}
	}
	return nil
}

// ValidateMinecraftPlacementBackupRuntimeResult requires the complete strict
// runtime identity used only by signed local-to-target export metadata.
func ValidateMinecraftPlacementBackupRuntimeResult(result MinecraftPlacementBackupResult) error {
	if !validMinecraftFamily(result.Family) || !minecraftGameVersionPattern.MatchString(result.GameVersion) ||
		!minecraftSoftwareVersionPattern.MatchString(result.SoftwareVersion) ||
		minecraftremote.ValidateMinecraftTransferRuntimeContract(result.JavaMajor, result.LaunchKind,
			result.Entrypoint, result.EntrypointSHA256) != nil {
		return errors.New("Minecraft placement backup runtime contract is invalid")
	}
	return nil
}

// ValidateMinecraftSourceStopGateTransition accepts only the precise
// local/running/idle -> local/stopping-source/offload state change.
func ValidateMinecraftSourceStopGateTransition(transition MinecraftSourceStopGateTransition) error {
	if transition.ExpectedState.Schema != 1 || transition.NextState.Schema != 1 {
		return errors.New("Minecraft source-stop gate schema is invalid")
	}
	expected, err := json.Marshal(transition.ExpectedState)
	if err != nil {
		return errors.New("Minecraft source-stop expected gate could not be encoded")
	}
	if _, err := decodeMinecraftPlacementGateState(expected); err != nil {
		return errors.New("Minecraft source-stop expected gate is invalid")
	}
	next, err := json.Marshal(transition.NextState)
	if err != nil {
		return errors.New("Minecraft source-stop next gate could not be encoded")
	}
	if _, err := decodeMinecraftPlacementGateState(next); err != nil {
		return errors.New("Minecraft source-stop next gate is invalid")
	}
	old, nextState := transition.ExpectedState, transition.NextState
	if old.ActiveLocation != minecraftremote.LocationLocal || old.PendingLocation != "" ||
		old.RuntimeState != minecraftremote.RuntimeRunning || old.Phase != minecraftremote.PhaseIdle ||
		old.TargetID != "" || old.JobKind != "" || old.JobID != "" || old.PermitID != "" || old.PermitExpiresAtUnix != 0 ||
		old.BackupID != "" || old.BackupSHA256 != "" || old.BackupBytes != 0 ||
		nextState.ProfileID != old.ProfileID || nextState.ActiveLocation != minecraftremote.LocationLocal ||
		nextState.PendingLocation != "" || nextState.RuntimeState != minecraftremote.RuntimeUnknown ||
		nextState.Phase != minecraftremote.PhaseStoppingSource || nextState.JobKind != minecraftremote.JobOffload ||
		!minecraftPlacementJobIDPattern.MatchString(nextState.JobID) || nextState.TargetID == "" ||
		!minecraftRunnerTargetIDPattern.MatchString(nextState.TargetID) || nextState.TargetID == "local" ||
		nextState.Epoch != old.Epoch || nextState.Revision <= old.Revision || nextState.Revision-old.Revision != 1 ||
		nextState.PermitID != "" || nextState.PermitExpiresAtUnix != 0 || nextState.BackupID != "" ||
		nextState.BackupSHA256 != "" || nextState.BackupBytes != 0 {
		return errors.New("Minecraft source-stop gate transition is invalid")
	}
	want := old
	want.TargetID = nextState.TargetID
	want.RuntimeState = minecraftremote.RuntimeUnknown
	want.Phase = minecraftremote.PhaseStoppingSource
	want.Revision++
	want.JobKind = minecraftremote.JobOffload
	want.JobID = nextState.JobID
	if want != nextState {
		return errors.New("Minecraft source-stop gate transition changes unrelated state")
	}
	return nil
}

// ValidateMinecraftOffloadSourceRequest validates the exact source workflow
// binding accepted by the fixed Hearthside stop operation.
func ValidateMinecraftOffloadSourceRequest(request MinecraftOffloadSourceRequest) error {
	if !minecraftServerProfileIDPattern.MatchString(request.ProfileID) ||
		!minecraftRunnerTargetIDPattern.MatchString(request.TargetID) || request.TargetID == "local" ||
		!minecraftPlacementJobIDPattern.MatchString(request.JobID) || request.Epoch == 0 {
		return errors.New("Minecraft offload source binding is invalid")
	}
	return nil
}

// DecodeMinecraftOffloadSourceStopResult accepts only the fixed affirmative
// stopped result. No command output or host evidence can cross HostRPC.
func DecodeMinecraftOffloadSourceStopResult(data []byte) (MinecraftOffloadSourceStopResult, error) {
	if len(data) == 0 || len(data) > 128 || manifest.ValidateJSON(data) != nil {
		return MinecraftOffloadSourceStopResult{}, errors.New("Minecraft offload source-stop result size is invalid")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var result MinecraftOffloadSourceStopResult
	if err := decoder.Decode(&result); err != nil || decoder.Decode(new(any)) != io.EOF || !result.Stopped {
		return MinecraftOffloadSourceStopResult{}, errors.New("Minecraft offload source-stop result is invalid")
	}
	return result, nil
}

func validMinecraftFamily(value string) bool {
	switch value {
	case "vanilla", "fabric", "quilt", "forge", "neoforge", "paper", "purpur":
		return true
	default:
		return false
	}
}

// AppBackupResult is the only successful output allowed from create-app-backup.
// It intentionally contains no filesystem path or archive metadata.
type AppBackupResult struct {
	BackupID     string `json:"backupId"`
	SigningKeyID string `json:"signingKeyId"`
}

type AppBackupJournalResult struct {
	State  string           `json:"state"`
	Result *AppBackupResult `json:"result,omitempty"`
}

type AppStorageObservation struct {
	Volume string `json:"volume"`
	Status string `json:"status"`
}

type AppSecretObservation struct {
	Secret string `json:"secret"`
	Status string `json:"status"`
}

type AppStorageInventory struct {
	AppID          string                  `json:"appId"`
	ManifestDigest string                  `json:"manifestDigest"`
	ObservedAt     time.Time               `json:"observedAt"`
	Volumes        []AppStorageObservation `json:"volumes"`
	Secrets        []AppSecretObservation  `json:"secrets"`
}

type AppWebEndpoint struct {
	AppID          string `json:"appId"`
	ManifestDigest string `json:"manifestDigest"`
	Address        string `json:"address"`
	Port           int    `json:"port"`
}

func DecodeAppWebEndpoint(data []byte) (AppWebEndpoint, error) {
	if len(data) == 0 || len(data) > 1024 {
		return AppWebEndpoint{}, errors.New("app web endpoint size is invalid")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var endpoint AppWebEndpoint
	if err := decoder.Decode(&endpoint); err != nil || decoder.Decode(new(any)) != io.EOF ||
		!appStorageAppIDPattern.MatchString(endpoint.AppID) || !strings.HasPrefix(endpoint.ManifestDigest, "sha256:") ||
		!minecraftDigestPattern.MatchString(strings.TrimPrefix(endpoint.ManifestDigest, "sha256:")) || endpoint.Port < 1 || endpoint.Port > 65535 {
		return AppWebEndpoint{}, errors.New("app web endpoint is invalid")
	}
	address := net.ParseIP(endpoint.Address)
	if address == nil || address.To4() == nil || !address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() || address.IsUnspecified() {
		return AppWebEndpoint{}, errors.New("app web endpoint address is invalid")
	}
	return endpoint, nil
}

type AppSecretMutationResult struct {
	Set     bool   `json:"set"`
	Runtime string `json:"runtime"`
}

func DecodeAppSecretMutationResult(data []byte) (AppSecretMutationResult, error) {
	if len(data) == 0 || len(data) > 1024 {
		return AppSecretMutationResult{}, errors.New("app secret result size is invalid")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var result AppSecretMutationResult
	if err := decoder.Decode(&result); err != nil || decoder.Decode(new(any)) != io.EOF {
		return AppSecretMutationResult{}, errors.New("app secret result is invalid")
	}
	switch result.Runtime {
	case "unchanged", "services-restarted", "services-stopped", "restart-required":
	default:
		return AppSecretMutationResult{}, errors.New("app secret runtime result is invalid")
	}
	return result, nil
}

func DecodeAppBackupResult(data []byte) (AppBackupResult, error) {
	if len(data) == 0 || len(data) > MaxAppBackupOutputBytes {
		return AppBackupResult{}, errors.New("app backup result size is invalid")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var result AppBackupResult
	if err := decoder.Decode(&result); err != nil || decoder.Decode(new(any)) != io.EOF ||
		!appBackupIDPattern.MatchString(result.BackupID) || !signingKeyIDPattern.MatchString(result.SigningKeyID) {
		return AppBackupResult{}, errors.New("app backup result is invalid")
	}
	return result, nil
}

// DecodeMinecraftPlacementBackupResult requires one complete, path-free
// result whose identity matches the placement request.
func DecodeMinecraftPlacementBackupResult(data []byte, expectedProfileID string) (MinecraftPlacementBackupResult, error) {
	if len(data) == 0 || len(data) > 4096 || manifest.ValidateJSON(data) != nil ||
		!minecraftServerProfileIDPattern.MatchString(expectedProfileID) {
		return MinecraftPlacementBackupResult{}, errors.New("Minecraft placement backup result size or identity is invalid")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var result MinecraftPlacementBackupResult
	if err := decoder.Decode(&result); err != nil || decoder.Decode(new(any)) != io.EOF ||
		ValidateMinecraftPlacementBackupResult(result, expectedProfileID) != nil {
		return MinecraftPlacementBackupResult{}, errors.New("Minecraft placement backup result is invalid")
	}
	return result, nil
}

func DecodeAppBackupJournalResult(data []byte) (AppBackupJournalResult, error) {
	if len(data) == 0 || len(data) > MaxAppBackupOutputBytes {
		return AppBackupJournalResult{}, errors.New("app backup journal result size is invalid")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var result AppBackupJournalResult
	if err := decoder.Decode(&result); err != nil || decoder.Decode(new(any)) != io.EOF {
		return AppBackupJournalResult{}, errors.New("app backup journal result is invalid")
	}
	switch result.State {
	case "reserved", "needs-reconciliation":
		if result.Result != nil {
			return AppBackupJournalResult{}, errors.New("incomplete app backup journal contains a result")
		}
	case "complete":
		if result.Result == nil || !appBackupIDPattern.MatchString(result.Result.BackupID) || !signingKeyIDPattern.MatchString(result.Result.SigningKeyID) {
			return AppBackupJournalResult{}, errors.New("completed app backup journal has an invalid result")
		}
	default:
		return AppBackupJournalResult{}, errors.New("app backup journal state is invalid")
	}
	return result, nil
}

func DecodeAppStorageInventory(data []byte) (AppStorageInventory, error) {
	if len(data) == 0 || len(data) > MaxAppStorageOutputBytes {
		return AppStorageInventory{}, errors.New("app storage inventory size is invalid")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var inventory AppStorageInventory
	if err := decoder.Decode(&inventory); err != nil || decoder.Decode(new(any)) != io.EOF ||
		!appStorageAppIDPattern.MatchString(inventory.AppID) || !strings.HasPrefix(inventory.ManifestDigest, "sha256:") ||
		!minecraftDigestPattern.MatchString(strings.TrimPrefix(inventory.ManifestDigest, "sha256:")) || inventory.ObservedAt.IsZero() ||
		inventory.ObservedAt.After(time.Now().Add(10*time.Second)) || inventory.Volumes == nil || len(inventory.Volumes) > 128 || inventory.Secrets == nil || len(inventory.Secrets) > 128 {
		return AppStorageInventory{}, errors.New("app storage inventory is invalid")
	}
	seen := make(map[string]struct{}, len(inventory.Volumes))
	for _, volume := range inventory.Volumes {
		if !appStorageVolumePattern.MatchString(volume.Volume) {
			return AppStorageInventory{}, errors.New("app storage inventory contains an invalid volume")
		}
		if _, duplicate := seen[volume.Volume]; duplicate {
			return AppStorageInventory{}, errors.New("app storage inventory contains duplicate volumes")
		}
		seen[volume.Volume] = struct{}{}
		switch volume.Status {
		case "verified", "missing", "unverified":
		default:
			return AppStorageInventory{}, errors.New("app storage inventory contains an invalid status")
		}
	}
	for index := 1; index < len(inventory.Volumes); index++ {
		if inventory.Volumes[index-1].Volume >= inventory.Volumes[index].Volume {
			return AppStorageInventory{}, errors.New("app storage inventory is not canonically ordered")
		}
	}
	seenSecrets := make(map[string]struct{}, len(inventory.Secrets))
	for _, secret := range inventory.Secrets {
		if !secretNamePattern.MatchString(secret.Secret) {
			return AppStorageInventory{}, errors.New("app storage inventory contains an invalid secret")
		}
		if _, duplicate := seenSecrets[secret.Secret]; duplicate {
			return AppStorageInventory{}, errors.New("app storage inventory contains duplicate secrets")
		}
		seenSecrets[secret.Secret] = struct{}{}
		switch secret.Status {
		case "set", "unset":
		default:
			return AppStorageInventory{}, errors.New("app storage inventory contains an invalid secret status")
		}
	}
	for index := 1; index < len(inventory.Secrets); index++ {
		if inventory.Secrets[index-1].Secret >= inventory.Secrets[index].Secret {
			return AppStorageInventory{}, errors.New("app storage inventory secrets are not canonically ordered")
		}
	}
	return inventory, nil
}

func (r Request) Validate(now time.Time) error {
	if r.Version != ProtocolVersion {
		return fmt.Errorf("unsupported host-helper protocol version %d", r.Version)
	}
	if !requestIDPattern.MatchString(r.RequestID) {
		return errors.New("invalid request ID")
	}
	if r.IssuedAt.IsZero() || r.IssuedAt.Before(now.Add(-2*time.Minute)) || r.IssuedAt.After(now.Add(10*time.Second)) {
		return errors.New("request timestamp is outside the allowed window")
	}
	if r.Operation != InstallMinecraftSourceStopGate && r.MinecraftSourceStopGateTransition != nil {
		return errors.New("Minecraft source-stop gate transition is not allowed for this operation")
	}
	if r.Operation != StopMinecraftOffloadSource && r.MinecraftOffloadSource != nil {
		return errors.New("Minecraft offload source binding is not allowed for this operation")
	}
	if r.Operation != StreamMinecraftPlacementBackup && r.MinecraftPlacementBackupExport != nil {
		return errors.New("Minecraft placement backup export is not allowed for this operation")
	}
	if r.Operation != ReadMinecraftPlacementBackupMetadata && r.MinecraftPlacementBackupOpen != nil {
		return errors.New("Minecraft placement backup metadata binding is not allowed for this operation")
	}
	if r.Operation != UnpublishMinecraftPlacementPorts && r.MinecraftPlacementPortCleanup != nil {
		return errors.New("Minecraft placement port cleanup binding is not allowed for this operation")
	}
	if r.Operation == ReadMinecraftPlacementBackupMetadata {
		open := r.MinecraftPlacementBackupOpen
		if open == nil || len(r.Manifest) != 0 || r.ManifestDigest != "" || r.MinecraftBackupID != "" ||
			r.MinecraftRestoreConfirmation != "" || r.MinecraftProfileID != "" || r.MinecraftProfileConfirmation != "" ||
			r.MinecraftProfileControlAction != "" || r.MinecraftUpdateSourceManifestDigest != "" ||
			r.MinecraftUpdateTargetSoftwareVersion != "" || r.MinecraftUpdateChecksumAlgorithm != "" ||
			r.MinecraftUpdateChecksum != "" || r.MinecraftUpdateConfirmation != "" || len(r.MinecraftTransferManifest) != 0 ||
			r.MinecraftPlacementBackupExport != nil || len(r.MinecraftPlacementGateState) != 0 ||
			r.MinecraftSourceStopGateTransition != nil || r.MinecraftOffloadSource != nil ||
			r.MinecraftPlacementJobID != "" || r.MinecraftPlacementEpoch != 0 || r.SecretName != "" ||
			len(r.SecretValue) != 0 || r.SecretDelete || r.SecretRestart {
			return errors.New("unrelated fields are not allowed for Minecraft placement backup metadata")
		}
		if !minecraftServerProfileIDPattern.MatchString(open.ProfileID) || !minecraftRunnerTargetIDPattern.MatchString(open.TargetID) ||
			open.TargetID == "local" || !minecraftPlacementJobIDPattern.MatchString(open.PlacementJobID) || open.PlacementEpoch == 0 ||
			!minecraftBackupIDPattern.MatchString(open.BackupID) || !minecraftDigestPattern.MatchString(open.SHA256) ||
			open.SizeBytes == 0 || open.SizeBytes > uint64(minecraftremote.MaxTransferArchiveBytes) {
			return errors.New("Minecraft placement backup metadata binding is invalid")
		}
		return nil
	}
	if r.Operation == StreamMinecraftPlacementBackup {
		if r.MinecraftPlacementBackupExport == nil || len(r.Manifest) != 0 || r.ManifestDigest != "" ||
			r.MinecraftBackupID != "" || r.MinecraftRestoreConfirmation != "" || r.MinecraftProfileID != "" ||
			r.MinecraftProfileConfirmation != "" || r.MinecraftProfileControlAction != "" ||
			r.MinecraftUpdateSourceManifestDigest != "" || r.MinecraftUpdateTargetSoftwareVersion != "" ||
			r.MinecraftUpdateChecksumAlgorithm != "" || r.MinecraftUpdateChecksum != "" || r.MinecraftUpdateConfirmation != "" ||
			len(r.MinecraftTransferManifest) != 0 || len(r.MinecraftPlacementGateState) != 0 ||
			r.MinecraftSourceStopGateTransition != nil || r.MinecraftOffloadSource != nil ||
			r.MinecraftPlacementJobID != "" || r.MinecraftPlacementEpoch != 0 || r.SecretName != "" ||
			len(r.SecretValue) != 0 || r.SecretDelete || r.SecretRestart {
			return errors.New("unrelated fields are not allowed for Minecraft placement backup export")
		}
		export := r.MinecraftPlacementBackupExport
		transfer := export.Manifest
		recipientPublicKey, keyDecodeErr := base64.RawURLEncoding.Strict().DecodeString(export.RecipientSigningPublicKey)
		if keyDecodeErr != nil || len(recipientPublicKey) != ed25519.PublicKeySize ||
			base64.RawURLEncoding.EncodeToString(recipientPublicKey) != export.RecipientSigningPublicKey ||
			minecraftremote.Ed25519KeyID(ed25519.PublicKey(recipientPublicKey)) != export.RecipientBinding.SigningKeyID {
			clear(recipientPublicKey)
			return errors.New("Minecraft placement backup recipient signing key is invalid")
		}
		clear(recipientPublicKey)
		if minecraftremote.ValidateTransferManifest(transfer) != nil || transfer.SourceID != "local" ||
			transfer.Direction != "local-to-remote" || transfer.DestinationID == "local" ||
			export.RecipientBinding.EntityID != transfer.DestinationID || export.RecipientBinding.Recipient != transfer.Recipient ||
			export.RecipientBinding.RecipientKeyID != transfer.RecipientKeyID ||
			len(export.ManifestSignature) == 0 || len(export.ManifestSignature) > 256 ||
			len(export.RecipientBindingSignature) == 0 || len(export.RecipientBindingSignature) > 256 {
			return errors.New("Minecraft placement backup export binding is invalid")
		}
		return nil
	}
	if r.Operation == InstallMinecraftSourceStopGate {
		if r.MinecraftSourceStopGateTransition == nil || len(r.Manifest) != 0 || r.ManifestDigest != "" ||
			r.MinecraftBackupID != "" || r.MinecraftRestoreConfirmation != "" || r.MinecraftProfileID != "" ||
			r.MinecraftProfileConfirmation != "" || r.MinecraftProfileControlAction != "" ||
			r.MinecraftUpdateSourceManifestDigest != "" || r.MinecraftUpdateTargetSoftwareVersion != "" ||
			r.MinecraftUpdateChecksumAlgorithm != "" || r.MinecraftUpdateChecksum != "" || r.MinecraftUpdateConfirmation != "" ||
			len(r.MinecraftTransferManifest) != 0 || len(r.MinecraftPlacementGateState) != 0 ||
			r.MinecraftPlacementJobID != "" || r.MinecraftPlacementEpoch != 0 || r.MinecraftOffloadSource != nil ||
			r.SecretName != "" || len(r.SecretValue) != 0 || r.SecretDelete || r.SecretRestart {
			return errors.New("unrelated fields are not allowed for Minecraft source-stop gate installation")
		}
		if err := ValidateMinecraftSourceStopGateTransition(*r.MinecraftSourceStopGateTransition); err != nil {
			return err
		}
		return nil
	}
	if r.Operation == StopMinecraftOffloadSource {
		if r.MinecraftOffloadSource == nil || len(r.Manifest) != 0 || r.ManifestDigest != "" ||
			r.MinecraftBackupID != "" || r.MinecraftRestoreConfirmation != "" || r.MinecraftProfileID != "" ||
			r.MinecraftProfileConfirmation != "" || r.MinecraftProfileControlAction != "" ||
			r.MinecraftUpdateSourceManifestDigest != "" || r.MinecraftUpdateTargetSoftwareVersion != "" ||
			r.MinecraftUpdateChecksumAlgorithm != "" || r.MinecraftUpdateChecksum != "" || r.MinecraftUpdateConfirmation != "" ||
			len(r.MinecraftTransferManifest) != 0 || len(r.MinecraftPlacementGateState) != 0 ||
			r.MinecraftSourceStopGateTransition != nil || r.MinecraftPlacementJobID != "" || r.MinecraftPlacementEpoch != 0 ||
			r.SecretName != "" || len(r.SecretValue) != 0 || r.SecretDelete || r.SecretRestart {
			return errors.New("unrelated fields are not allowed for Minecraft offload source stop")
		}
		if err := ValidateMinecraftOffloadSourceRequest(*r.MinecraftOffloadSource); err != nil {
			return err
		}
		return nil
	}
	if r.Operation == UnpublishMinecraftPlacementPorts {
		cleanup := r.MinecraftPlacementPortCleanup
		if cleanup == nil || len(r.Manifest) != 0 || r.ManifestDigest != "" ||
			r.MinecraftBackupID != "" || r.MinecraftRestoreConfirmation != "" ||
			r.MinecraftProfileID != "" || r.MinecraftProfileConfirmation != "" || r.MinecraftProfileControlAction != "" ||
			r.MinecraftUpdateSourceManifestDigest != "" || r.MinecraftUpdateTargetSoftwareVersion != "" ||
			r.MinecraftUpdateChecksumAlgorithm != "" || r.MinecraftUpdateChecksum != "" || r.MinecraftUpdateConfirmation != "" ||
			len(r.MinecraftTransferManifest) != 0 || r.MinecraftPlacementBackupExport != nil ||
			r.MinecraftPlacementBackupOpen != nil || len(r.MinecraftPlacementGateState) != 0 ||
			r.MinecraftSourceStopGateTransition != nil || r.MinecraftOffloadSource != nil ||
			r.MinecraftPlacementJobID != "" || r.MinecraftPlacementEpoch != 0 ||
			r.SecretName != "" || len(r.SecretValue) != 0 || r.SecretDelete || r.SecretRestart {
			return errors.New("unrelated fields are not allowed for Minecraft placement port cleanup")
		}
		return ValidateMinecraftPlacementPortCleanupRequest(*cleanup)
	}
	if r.Operation != CreateMinecraftPlacementBackup && (r.MinecraftPlacementJobID != "" || r.MinecraftPlacementEpoch != 0) {
		return errors.New("Minecraft placement job fields are not allowed for this operation")
	}
	if r.Operation == CreateMinecraftPlacementBackup {
		if !minecraftServerProfileIDPattern.MatchString(r.MinecraftProfileID) ||
			r.MinecraftProfileConfirmation != "CREATE BACKUP FOR "+r.MinecraftProfileID ||
			!minecraftPlacementJobIDPattern.MatchString(r.MinecraftPlacementJobID) || r.MinecraftPlacementEpoch == 0 {
			return errors.New("Minecraft placement backup binding or confirmation is invalid")
		}
		if len(r.Manifest) != 0 || r.ManifestDigest != "" || r.MinecraftBackupID != "" || r.MinecraftRestoreConfirmation != "" ||
			r.MinecraftProfileControlAction != "" || r.MinecraftUpdateSourceManifestDigest != "" || r.MinecraftUpdateTargetSoftwareVersion != "" ||
			r.MinecraftUpdateChecksumAlgorithm != "" || r.MinecraftUpdateChecksum != "" || r.MinecraftUpdateConfirmation != "" ||
			len(r.MinecraftTransferManifest) != 0 || len(r.MinecraftPlacementGateState) != 0 || r.SecretName != "" ||
			len(r.SecretValue) != 0 || r.SecretDelete || r.SecretRestart {
			return errors.New("unrelated fields are not allowed for Minecraft placement backup creation")
		}
		return nil
	}
	if r.Operation == SignMinecraftTransferManifest {
		if len(r.Manifest) != 0 || r.ManifestDigest != "" || r.MinecraftBackupID != "" || r.MinecraftRestoreConfirmation != "" ||
			r.MinecraftProfileID != "" || r.MinecraftProfileConfirmation != "" || r.MinecraftProfileControlAction != "" ||
			r.MinecraftUpdateSourceManifestDigest != "" || r.MinecraftUpdateTargetSoftwareVersion != "" || r.MinecraftUpdateChecksumAlgorithm != "" ||
			r.MinecraftUpdateChecksum != "" || r.MinecraftUpdateConfirmation != "" || len(r.MinecraftPlacementGateState) != 0 ||
			r.SecretName != "" || len(r.SecretValue) != 0 || r.SecretDelete || r.SecretRestart {
			return errors.New("unrelated fields are not allowed for Minecraft transfer-manifest signing")
		}
		transfer, err := decodeMinecraftTransferManifest(r.MinecraftTransferManifest)
		if err != nil || transfer.Version != minecraftremote.TransferManifestVersion {
			return errors.New("Minecraft transfer manifest is invalid")
		}
		return nil
	}
	if r.Operation == ReadMinecraftTransferSigningPin {
		if len(r.Manifest) != 0 || r.ManifestDigest != "" || r.MinecraftBackupID != "" || r.MinecraftRestoreConfirmation != "" ||
			r.MinecraftProfileID != "" || r.MinecraftProfileConfirmation != "" || r.MinecraftProfileControlAction != "" ||
			r.MinecraftUpdateSourceManifestDigest != "" || r.MinecraftUpdateTargetSoftwareVersion != "" || r.MinecraftUpdateChecksumAlgorithm != "" ||
			r.MinecraftUpdateChecksum != "" || r.MinecraftUpdateConfirmation != "" || len(r.MinecraftTransferManifest) != 0 ||
			len(r.MinecraftPlacementGateState) != 0 || r.SecretName != "" || len(r.SecretValue) != 0 || r.SecretDelete || r.SecretRestart {
			return errors.New("unrelated fields are not allowed for Minecraft transfer-signing pin reads")
		}
		return nil
	}
	if len(r.MinecraftTransferManifest) != 0 {
		return errors.New("Minecraft transfer manifest is not allowed for this operation")
	}
	if r.Operation == ControlMinecraftProfile {
		if !minecraftServerProfileIDPattern.MatchString(r.MinecraftProfileID) ||
			(r.MinecraftProfileControlAction != "start" && r.MinecraftProfileControlAction != "stop" && r.MinecraftProfileControlAction != "restart") {
			return errors.New("Minecraft profile control requires an expected profile and fixed action")
		}
		if len(r.Manifest) != 0 || r.ManifestDigest != "" || r.MinecraftBackupID != "" || r.MinecraftRestoreConfirmation != "" ||
			r.MinecraftProfileConfirmation != "" || r.MinecraftUpdateSourceManifestDigest != "" ||
			r.MinecraftUpdateTargetSoftwareVersion != "" || r.MinecraftUpdateChecksumAlgorithm != "" ||
			r.MinecraftUpdateChecksum != "" || r.MinecraftUpdateConfirmation != "" ||
			len(r.MinecraftPlacementGateState) != 0 || r.SecretName != "" || len(r.SecretValue) != 0 || r.SecretDelete || r.SecretRestart {
			return errors.New("unrelated fields are not allowed for Minecraft profile control")
		}
		return nil
	}
	if r.Operation == StartMinecraft || r.Operation == StopMinecraft || r.Operation == RestartMinecraft {
		return errors.New("profile-bound Minecraft control is required")
	}
	if r.Operation == ProvisionMinecraftPlacementGate || r.Operation == WriteMinecraftPlacementGate {
		if len(r.Manifest) != 0 || r.ManifestDigest != "" || r.MinecraftBackupID != "" || r.MinecraftRestoreConfirmation != "" ||
			r.MinecraftProfileID != "" || r.MinecraftProfileConfirmation != "" || r.MinecraftProfileControlAction != "" || r.MinecraftUpdateSourceManifestDigest != "" ||
			r.MinecraftUpdateTargetSoftwareVersion != "" || r.MinecraftUpdateChecksumAlgorithm != "" || r.MinecraftUpdateChecksum != "" ||
			r.MinecraftUpdateConfirmation != "" || r.SecretName != "" || len(r.SecretValue) != 0 || r.SecretDelete || r.SecretRestart {
			return errors.New("unrelated fields are not allowed for Minecraft placement gate operations")
		}
		state, err := decodeMinecraftPlacementGateState(r.MinecraftPlacementGateState)
		if err != nil {
			return err
		}
		if r.Operation == ProvisionMinecraftPlacementGate && !initialMinecraftPlacementGateState(state) {
			return errors.New("Minecraft placement gate provisioning requires a revision-one local placement")
		}
		return nil
	}
	switch r.Operation {
	case ValidateRuntime, ReadHostResources, BackupMinecraft, UnpublishMinecraftPorts,
		ListMinecraftBackups, ListMinecraftProfiles, SelectMinecraftProfile, RestoreMinecraftBackup,
		PreviewMinecraftProfileUpdate, ApplyMinecraftProfileUpdate:
		if r.MinecraftProfileControlAction != "" {
			return errors.New("Minecraft profile control action is not allowed for this operation")
		}
		if r.Operation != PreviewMinecraftProfileUpdate && r.Operation != ApplyMinecraftProfileUpdate &&
			(r.MinecraftUpdateSourceManifestDigest != "" || r.MinecraftUpdateTargetSoftwareVersion != "" || r.MinecraftUpdateChecksumAlgorithm != "" || r.MinecraftUpdateChecksum != "" || r.MinecraftUpdateConfirmation != "") {
			return errors.New("Minecraft profile update fields are not allowed for this operation")
		}
		if len(r.Manifest) != 0 || r.ManifestDigest != "" || len(r.MinecraftPlacementGateState) != 0 {
			return errors.New("runtime validation request must not include an app manifest")
		}
		if r.SecretName != "" || len(r.SecretValue) != 0 || r.SecretDelete || r.SecretRestart {
			return errors.New("app secret fields are not allowed for runtime operations")
		}
		if r.Operation == RestoreMinecraftBackup {
			if !minecraftBackupIDPattern.MatchString(r.MinecraftBackupID) || r.MinecraftRestoreConfirmation != r.MinecraftBackupID {
				return errors.New("Minecraft restore requires a valid backup ID and matching confirmation")
			}
		} else if r.Operation == SelectMinecraftProfile {
			if !minecraftServerProfileIDPattern.MatchString(r.MinecraftProfileID) || r.MinecraftProfileConfirmation != r.MinecraftProfileID {
				return errors.New("Minecraft profile selection requires a valid profile ID and matching confirmation")
			}
			if r.MinecraftBackupID != "" || r.MinecraftRestoreConfirmation != "" {
				return errors.New("Minecraft backup fields are not allowed for profile selection")
			}
		} else if r.Operation == PreviewMinecraftProfileUpdate {
			if !minecraftServerProfileIDPattern.MatchString(r.MinecraftProfileID) || r.MinecraftProfileConfirmation != "" ||
				r.MinecraftUpdateSourceManifestDigest != "" || r.MinecraftUpdateTargetSoftwareVersion != "" || r.MinecraftUpdateChecksumAlgorithm != "" ||
				r.MinecraftUpdateChecksum != "" || r.MinecraftUpdateConfirmation != "" || r.MinecraftBackupID != "" || r.MinecraftRestoreConfirmation != "" {
				return errors.New("Minecraft profile update preview request is invalid")
			}
		} else if r.Operation == ApplyMinecraftProfileUpdate {
			if !minecraftServerProfileIDPattern.MatchString(r.MinecraftProfileID) || !minecraftDigestPattern.MatchString(r.MinecraftUpdateSourceManifestDigest) ||
				!minecraftSoftwareVersionPattern.MatchString(r.MinecraftUpdateTargetSoftwareVersion) || r.MinecraftUpdateConfirmation != "UPDATE "+r.MinecraftProfileID+" TO "+r.MinecraftUpdateTargetSoftwareVersion {
				return errors.New("Minecraft profile update confirmation is invalid")
			}
			digestLength := map[string]int{"md5": 32, "sha1": 40, "sha256": 64}[r.MinecraftUpdateChecksumAlgorithm]
			if digestLength == 0 || len(r.MinecraftUpdateChecksum) != digestLength || !minecraftChecksumPattern.MatchString(r.MinecraftUpdateChecksum) {
				return errors.New("Minecraft profile update checksum is invalid")
			}
			if r.MinecraftProfileConfirmation != "" || r.MinecraftBackupID != "" || r.MinecraftRestoreConfirmation != "" {
				return errors.New("unrelated Minecraft action fields are not allowed for profile update")
			}
		} else if r.MinecraftBackupID != "" || r.MinecraftRestoreConfirmation != "" || r.MinecraftProfileID != "" || r.MinecraftProfileConfirmation != "" || r.MinecraftProfileControlAction != "" {
			return errors.New("Minecraft action fields are not allowed for this operation")
		}
	case InstallApp, StartApp, StopApp, RestartApp, ReadAppStatus, ReadAppStats, ReadAppLogs, RemoveApp, CleanupApp,
		CreateAppBackup, ReadAppBackupJournal, ReadAppStorage, ResolveAppWebEndpoint, WriteAppSecret:
		if len(r.Manifest) == 0 || len(r.Manifest) > 1<<20 || r.ManifestDigest == "" {
			return errors.New("app operation requires a bounded manifest and digest")
		}
		if r.MinecraftBackupID != "" || r.MinecraftRestoreConfirmation != "" || r.MinecraftProfileID != "" || r.MinecraftProfileConfirmation != "" ||
			r.MinecraftProfileControlAction != "" || r.MinecraftUpdateSourceManifestDigest != "" || r.MinecraftUpdateTargetSoftwareVersion != "" || r.MinecraftUpdateChecksumAlgorithm != "" || r.MinecraftUpdateChecksum != "" || r.MinecraftUpdateConfirmation != "" {
			return errors.New("Minecraft action fields are not allowed for app operations")
		}
		if r.Operation == WriteAppSecret {
			if !secretNamePattern.MatchString(r.SecretName) || r.SecretDelete && len(r.SecretValue) != 0 || !r.SecretDelete && validateSecretBytes(r.SecretValue) != nil {
				return errors.New("app secret request is invalid")
			}
			app, err := manifestFromRaw(r.Manifest)
			if err != nil || !manifestDeclaresSecret(app, r.SecretName) {
				return errors.New("app secret name is not declared")
			}
		} else if r.SecretName != "" || len(r.SecretValue) != 0 || r.SecretDelete || r.SecretRestart {
			return errors.New("secret fields are not allowed for this operation")
		}
		if (r.Operation == CreateAppBackup || r.Operation == ReadAppBackupJournal) && !appBackupJobIDPattern.MatchString(r.RequestID) {
			return errors.New("app backup operation requires a 32-character lifecycle job ID")
		}
	default:
		return fmt.Errorf("unsupported host-helper operation %q", r.Operation)
	}
	return nil
}

func decodeMinecraftTransferManifest(raw json.RawMessage) (minecraftremote.TransferManifest, error) {
	if len(raw) == 0 || len(raw) > 4096 || manifest.ValidateJSON(raw) != nil {
		return minecraftremote.TransferManifest{}, errors.New("Minecraft transfer manifest size or JSON is invalid")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var transfer minecraftremote.TransferManifest
	if err := decoder.Decode(&transfer); err != nil || decoder.Decode(new(any)) != io.EOF || minecraftremote.ValidateTransferManifest(transfer) != nil {
		return minecraftremote.TransferManifest{}, errors.New("Minecraft transfer manifest fields are invalid")
	}
	return transfer, nil
}

func decodeMinecraftPlacementGateState(raw json.RawMessage) (MinecraftPlacementGateState, error) {
	if len(raw) == 0 || len(raw) > 4096 || manifest.ValidateJSON(raw) != nil {
		return MinecraftPlacementGateState{}, errors.New("Minecraft placement gate state is invalid")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var state MinecraftPlacementGateState
	if err := decoder.Decode(&state); err != nil || decoder.Decode(new(any)) != io.EOF || state.Schema != 1 {
		return MinecraftPlacementGateState{}, errors.New("Minecraft placement gate state is invalid")
	}
	ownerID := state.OwnerID
	if ownerID == "" {
		ownerID = "00000000000000000000000000000000"
	}
	placement := minecraftremote.Placement{
		OwnerID: ownerID, ProfileID: state.ProfileID,
		ActiveLocation: state.ActiveLocation, PendingLocation: state.PendingLocation, TargetID: state.TargetID,
		TargetProfileID: state.TargetProfileID,
		RuntimeState:    state.RuntimeState, Phase: state.Phase, Epoch: state.Epoch, Revision: state.Revision,
		BackupID: state.BackupID, BackupSHA256: state.BackupSHA256, BackupBytes: state.BackupBytes,
		JobKind: state.JobKind, PermitID: state.PermitID, PermitExpiresAt: state.PermitExpiresAtUnix, JobID: state.JobID,
	}
	if minecraftremote.ValidatePlacement(placement) != nil {
		return MinecraftPlacementGateState{}, errors.New("Minecraft placement gate state is invalid")
	}
	if state.TargetProfileID != "" && !minecraftTargetProfileIDPattern.MatchString(state.TargetProfileID) {
		return MinecraftPlacementGateState{}, errors.New("Minecraft placement gate target profile is invalid")
	}
	if (state.Phase == minecraftremote.PhaseTargetStartAuthorized || state.Phase == minecraftremote.PhaseStartingTarget) &&
		state.TargetProfileID == "" {
		return MinecraftPlacementGateState{}, errors.New("Minecraft target start gate is missing the exact target profile")
	}
	return state, nil
}

// ValidateMinecraftPlacementGateProjection validates the helper's normalized
// state response before HostRPC compares it with the requested snapshot.
func ValidateMinecraftPlacementGateProjection(encoded []byte) error {
	_, err := decodeMinecraftPlacementGateState(encoded)
	return err
}

func initialMinecraftPlacementGateState(state MinecraftPlacementGateState) bool {
	return state.ActiveLocation == minecraftremote.LocationLocal && state.PendingLocation == "" &&
		(state.RuntimeState == minecraftremote.RuntimeRunning || state.RuntimeState == minecraftremote.RuntimeStopped) &&
		state.Phase == minecraftremote.PhaseIdle && state.Epoch == 1 && state.Revision == 1 &&
		state.TargetID == "" && state.BackupID == "" && state.BackupSHA256 == "" && state.BackupBytes == 0 &&
		state.TargetProfileID == "" &&
		state.JobKind == "" && state.JobID == "" && state.PermitID == "" && state.PermitExpiresAtUnix == 0
}

func validateSecretBytes(value []byte) error {
	if len(value) == 0 || len(value) > 16<<10 || !utf8.Valid(value) || strings.IndexByte(string(value), 0) >= 0 {
		return errors.New("invalid secret bytes")
	}
	return nil
}

func manifestFromRaw(raw []byte) (manifest.Manifest, error) { return manifest.Parse(raw) }

func manifestDeclaresSecret(app manifest.Manifest, name string) bool {
	for _, service := range app.Services {
		for _, declared := range service.Secrets {
			if declared == name {
				return true
			}
		}
	}
	return false
}

func DecodeRequest(data []byte) (Request, error) {
	if len(data) == 0 || len(data) > MaxRequestBytes {
		return Request{}, errors.New("host-helper request size is invalid")
	}
	if manifest.ValidateJSON(data) != nil {
		return Request{}, errors.New("host-helper request JSON is invalid")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var request Request
	if err := decoder.Decode(&request); err != nil {
		return Request{}, fmt.Errorf("decode host-helper request: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); err == nil {
		return Request{}, errors.New("host-helper request contains multiple JSON values")
	} else if !errors.Is(err, io.EOF) {
		return Request{}, fmt.Errorf("decode trailing host-helper data: %w", err)
	}
	return request, nil
}
