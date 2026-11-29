package hearthside

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"homeos/internal/hostrpc"
)

const (
	controlSocketPath      = "/run/minecraft-server-kit-control/control.sock"
	maxControlRequest      = 4096
	maxControlResponse     = 64 << 10
	maxMinecraftBackups    = 128
	maxMinecraftProfiles   = 32
	listBackupTimeout      = 15 * time.Second
	restoreBackupTimeout   = 31 * time.Minute
	selectProfileTimeout   = 31 * time.Minute
	portCleanupTimeout     = 35 * time.Second
	previewUpdateTimeout   = 20 * time.Second
	applyUpdateTimeout     = 31 * time.Minute
	placementBackupTimeout = 31 * time.Minute
)

var (
	backupIDPattern              = regexp.MustCompile(`^[0-9a-f]{32}$`)
	backupNamePattern            = regexp.MustCompile(`^server-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}\.tar\.gz$`)
	storageIDPattern             = regexp.MustCompile(`^(?:local|external:[0-9a-f]{24})$`)
	serverProfileIDPattern       = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{2,31}$`)
	serverGameVersionPattern     = regexp.MustCompile(`^[0-9]{1,3}\.[0-9]{1,3}(?:\.[0-9]{1,3})?(?:-[a-zA-Z0-9.-]+)?$`)
	serverSoftwareVersionPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._ +()-]{0,127}$`)
	serverDigestPattern          = regexp.MustCompile(`^[0-9a-f]{64}$`)
	serverProviderPattern        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$`)
	serverHexPattern             = regexp.MustCompile(`^[0-9a-fA-F]+$`)
)

type MinecraftBackup struct {
	BackupID string    `json:"backupId"`
	Name     string    `json:"name"`
	Location string    `json:"location"`
	Size     int64     `json:"sizeBytes"`
	Modified time.Time `json:"modified"`
}

// MinecraftServerProfile deliberately omits profile directories, entrypoints,
// Java arguments, file names, and other server-local implementation details.
type MinecraftServerProfile struct {
	ProfileID        string `json:"profileId"`
	Name             string `json:"name"`
	Family           string `json:"family"`
	MinecraftVersion string `json:"minecraftVersion"`
	SoftwareVersion  string `json:"softwareVersion"`
	JavaMajorVersion int    `json:"javaMajorVersion"`
	MemoryMiB        int    `json:"memoryMiB"`
	InstallState     string `json:"installState"`
	Active           bool   `json:"active"`
	Available        bool   `json:"available"`
}

type controlRequest struct {
	Version                   int    `json:"version"`
	RequestID                 string `json:"requestId"`
	Operation                 string `json:"operation"`
	BackupID                  string `json:"backupId,omitempty"`
	ConfirmBackupID           string `json:"confirmBackupId,omitempty"`
	ProfileID                 string `json:"profileId,omitempty"`
	ConfirmProfileID          string `json:"confirmProfileId,omitempty"`
	ConfirmPlacement          string `json:"confirmPlacement,omitempty"`
	TargetID                  string `json:"targetId,omitempty"`
	PlacementJobID            string `json:"placementJobId,omitempty"`
	PlacementEpoch            uint64 `json:"placementEpoch,omitempty"`
	SHA256                    string `json:"sha256,omitempty"`
	SizeBytes                 uint64 `json:"sizeBytes,omitempty"`
	SourceManifestDigest      string `json:"sourceManifestDigest,omitempty"`
	TargetSoftwareVersion     string `json:"targetSoftwareVersion,omitempty"`
	ArtifactChecksumAlgorithm string `json:"artifactChecksumAlgorithm,omitempty"`
	ArtifactChecksum          string `json:"artifactChecksum,omitempty"`
	ConfirmTarget             string `json:"confirmTarget,omitempty"`
	OwnerID                   string `json:"ownerId,omitempty"`
	TargetProfileID           string `json:"targetProfileId,omitempty"`
}

type controlEnvelope struct {
	Version                     int             `json:"version"`
	RequestID                   string          `json:"requestId"`
	OK                          bool            `json:"ok"`
	ErrorCode                   string          `json:"errorCode,omitempty"`
	Unpublished                 *bool           `json:"unpublished,omitempty"`
	Backups                     json.RawMessage `json:"backups,omitempty"`
	Profiles                    json.RawMessage `json:"profiles,omitempty"`
	PrivateTunnelTokensExcluded *bool           `json:"privateTunnelTokensExcluded,omitempty"`
	Preview                     json.RawMessage `json:"preview,omitempty"`
	Candidate                   json.RawMessage `json:"candidate,omitempty"`
	Backup                      json.RawMessage `json:"backup,omitempty"`
	PlacementPortCleanup        json.RawMessage `json:"placementPortCleanup,omitempty"`
}

type MinecraftProfileUpdatePreview struct {
	ProfileID                 string `json:"profileId"`
	SourceManifestDigest      string `json:"sourceManifestDigest"`
	Family                    string `json:"family"`
	GameVersion               string `json:"gameVersion"`
	CurrentSoftwareVersion    string `json:"currentSoftwareVersion"`
	TargetSoftwareVersion     string `json:"targetSoftwareVersion"`
	Provider                  string `json:"provider"`
	ArtifactChecksumAlgorithm string `json:"artifactChecksumAlgorithm"`
	ArtifactChecksum          string `json:"artifactChecksum"`
	RequiredBytes             int64  `json:"requiredBytes"`
	WorldMayMigrate           bool   `json:"worldMayMigrate"`
}

type MinecraftProfileUpdateCandidate struct {
	ProfileID       string `json:"profileId"`
	Name            string `json:"name"`
	Family          string `json:"family"`
	GameVersion     string `json:"gameVersion"`
	SoftwareVersion string `json:"softwareVersion"`
	SourceProfileID string `json:"sourceProfileId"`
	BackupID        string `json:"backupId"`
	ArtifactSHA256  string `json:"artifactSha256"`
	Selected        bool   `json:"selected"`
}

type minecraftBackupListEnvelope struct {
	Version int               `json:"version"`
	Backups []MinecraftBackup `json:"backups"`
}

type minecraftServerProfileListEnvelope struct {
	Version  int                      `json:"version"`
	Profiles []MinecraftServerProfile `json:"profiles"`
}

type socketDialer func(context.Context, string) (net.Conn, error)

func (c *SystemdController) ListMinecraftBackups(ctx context.Context) ([]byte, error) {
	requestID, err := newControlRequestID()
	if err != nil {
		return nil, err
	}
	request := controlRequest{Version: 1, RequestID: requestID, Operation: "list-backups"}
	response, err := c.callControlSocket(ctx, listBackupTimeout, request)
	if err != nil {
		return nil, err
	}
	if !response.OK {
		return nil, fmt.Errorf("Hearthside backup list failed: %s", response.ErrorCode)
	}
	if response.PrivateTunnelTokensExcluded != nil || response.Unpublished != nil || len(response.Profiles) != 0 ||
		len(response.Preview) != 0 || len(response.Candidate) != 0 || len(response.Backup) != 0 {
		return nil, errors.New("Hearthside backup list response contains restore-only data")
	}
	var rows []MinecraftBackup
	if err := decodeStrictJSON(response.Backups, &rows); err != nil || validateMinecraftBackups(rows) != nil {
		return nil, errors.New("Hearthside backup list response is invalid")
	}
	return json.Marshal(minecraftBackupListEnvelope{Version: 1, Backups: rows})
}

func (c *SystemdController) ListMinecraftProfiles(ctx context.Context) ([]byte, error) {
	requestID, err := newControlRequestID()
	if err != nil {
		return nil, err
	}
	request := controlRequest{Version: 1, RequestID: requestID, Operation: "list-profiles"}
	response, err := c.callControlSocket(ctx, listBackupTimeout, request)
	if err != nil {
		return nil, err
	}
	if !response.OK {
		return nil, fmt.Errorf("Hearthside profile list failed: %s", response.ErrorCode)
	}
	if len(response.Backups) != 0 || response.PrivateTunnelTokensExcluded != nil || response.Unpublished != nil ||
		len(response.Preview) != 0 || len(response.Candidate) != 0 || len(response.Backup) != 0 {
		return nil, errors.New("Hearthside profile list response contains unrelated data")
	}
	var rows []MinecraftServerProfile
	if err := decodeStrictJSON(response.Profiles, &rows); err != nil || validateMinecraftServerProfiles(rows) != nil {
		return nil, errors.New("Hearthside profile list response is invalid")
	}
	return json.Marshal(minecraftServerProfileListEnvelope{Version: 1, Profiles: rows})
}

// UnpublishMinecraftPorts asks Hearthside to remove its current router and
// firewall mappings. It succeeds only when Hearthside confirms that both are
// absent, so HomeOS can keep remote placement fenced if cleanup is uncertain.
func (c *SystemdController) UnpublishMinecraftPorts(ctx context.Context) error {
	requestID, err := newControlRequestID()
	if err != nil {
		return errors.New("Hearthside port cleanup request could not be generated")
	}
	response, err := c.callControlSocket(ctx, portCleanupTimeout,
		controlRequest{Version: 1, RequestID: requestID, Operation: "unpublish-ports"})
	if err != nil {
		return errors.New("Hearthside port cleanup could not be verified")
	}
	if !response.OK || response.Unpublished == nil || !*response.Unpublished || response.ErrorCode != "" ||
		len(response.Backups) != 0 || len(response.Profiles) != 0 || response.PrivateTunnelTokensExcluded != nil ||
		len(response.Preview) != 0 || len(response.Candidate) != 0 || len(response.Backup) != 0 {
		return errors.New("Hearthside port cleanup could not be verified")
	}
	return nil
}

// UnpublishMinecraftPlacementPorts requests cleanup for one exact stopped
// HomeOS placement and validates Hearthside's identity-bound router/UFW proof.
func (c *SystemdController) UnpublishMinecraftPlacementPorts(ctx context.Context, cleanup hostrpc.MinecraftPlacementPortCleanupRequest) (hostrpc.MinecraftPlacementPortCleanupResult, error) {
	if err := hostrpc.ValidateMinecraftPlacementPortCleanupRequest(cleanup); err != nil {
		return hostrpc.MinecraftPlacementPortCleanupResult{}, err
	}
	requestID, err := newControlRequestID()
	if err != nil {
		return hostrpc.MinecraftPlacementPortCleanupResult{}, errors.New("Hearthside port cleanup request could not be generated")
	}
	request := controlRequest{Version: 1, RequestID: requestID, Operation: "unpublish-placement-ports",
		OwnerID: cleanup.OwnerID, ProfileID: cleanup.ProfileID, TargetID: cleanup.TargetID,
		TargetProfileID: cleanup.TargetProfileID, PlacementJobID: cleanup.PlacementJobID,
		PlacementEpoch: cleanup.PlacementEpoch}
	response, err := c.callControlSocket(ctx, portCleanupTimeout, request)
	if err != nil {
		return hostrpc.MinecraftPlacementPortCleanupResult{}, errors.New("Hearthside profile-bound port cleanup could not be verified")
	}
	if !response.OK || response.ErrorCode != "" || response.Unpublished != nil ||
		len(response.Backups) != 0 || len(response.Profiles) != 0 || response.PrivateTunnelTokensExcluded != nil ||
		len(response.Preview) != 0 || len(response.Candidate) != 0 || len(response.Backup) != 0 || len(response.PlacementPortCleanup) == 0 {
		return hostrpc.MinecraftPlacementPortCleanupResult{}, errors.New("Hearthside profile-bound port cleanup response is invalid")
	}
	var result hostrpc.MinecraftPlacementPortCleanupResult
	if err := decodeStrictJSON(response.PlacementPortCleanup, &result); err != nil ||
		hostrpc.ValidateMinecraftPlacementPortCleanupResult(cleanup, result) != nil {
		return hostrpc.MinecraftPlacementPortCleanupResult{}, errors.New("Hearthside profile-bound port cleanup proof is invalid")
	}
	return result, nil
}

func (c *SystemdController) SelectMinecraftProfile(ctx context.Context, profileID, confirmationID string) ([]byte, error) {
	if !serverProfileIDPattern.MatchString(profileID) || confirmationID != profileID {
		return nil, errors.New("Minecraft profile selection confirmation is invalid")
	}
	requestID, err := newControlRequestID()
	if err != nil {
		return nil, err
	}
	request := controlRequest{Version: 1, RequestID: requestID, Operation: "select-profile",
		ProfileID: profileID, ConfirmProfileID: confirmationID}
	response, err := c.callControlSocket(ctx, selectProfileTimeout, request)
	if err != nil {
		return nil, err
	}
	if !response.OK {
		return nil, fmt.Errorf("Hearthside profile selection failed: %s", response.ErrorCode)
	}
	if len(response.Backups) != 0 || response.PrivateTunnelTokensExcluded != nil || response.Unpublished != nil ||
		len(response.Preview) != 0 || len(response.Candidate) != 0 || len(response.Backup) != 0 {
		return nil, errors.New("Hearthside profile selection response contains unrelated data")
	}
	var rows []MinecraftServerProfile
	if err := decodeStrictJSON(response.Profiles, &rows); err != nil || validateMinecraftServerProfiles(rows) != nil {
		return nil, errors.New("Hearthside selected profile response is invalid")
	}
	var active *MinecraftServerProfile
	for i := range rows {
		if !rows[i].Active {
			continue
		}
		if active != nil {
			return nil, errors.New("Hearthside selected profile response has multiple active profiles")
		}
		active = &rows[i]
	}
	if active == nil || active.ProfileID != profileID {
		return nil, errors.New("Hearthside did not select the requested profile")
	}
	return json.Marshal(*active)
}

func (c *SystemdController) PreviewMinecraftProfileUpdate(ctx context.Context, profileID string) ([]byte, error) {
	if !serverProfileIDPattern.MatchString(profileID) {
		return nil, errors.New("Minecraft profile update preview profile ID is invalid")
	}
	requestID, err := newControlRequestID()
	if err != nil {
		return nil, err
	}
	response, err := c.callControlSocket(ctx, previewUpdateTimeout, controlRequest{Version: 1, RequestID: requestID, Operation: "preview-profile-update", ProfileID: profileID})
	if err != nil {
		return nil, err
	}
	if !response.OK {
		return nil, fmt.Errorf("Hearthside profile update preview failed: %s", response.ErrorCode)
	}
	if response.ErrorCode != "" || len(response.Backups) != 0 || len(response.Profiles) != 0 || response.PrivateTunnelTokensExcluded != nil ||
		response.Unpublished != nil || len(response.Candidate) != 0 || len(response.Backup) != 0 {
		return nil, errors.New("Hearthside profile update preview contains unrelated data")
	}
	preview, err := DecodeMinecraftProfileUpdatePreview(response.Preview, profileID)
	if err != nil {
		return nil, err
	}
	return json.Marshal(preview)
}

func (c *SystemdController) ApplyMinecraftProfileUpdate(ctx context.Context, profileID, sourceDigest, targetVersion, checksumAlgorithm, checksum, confirmation string) ([]byte, error) {
	if ValidateMinecraftProfileUpdateInput(profileID, sourceDigest, targetVersion, checksumAlgorithm, checksum, confirmation) != nil {
		return nil, errors.New("Minecraft profile update confirmation is invalid")
	}
	requestID, err := newControlRequestID()
	if err != nil {
		return nil, err
	}
	request := controlRequest{Version: 1, RequestID: requestID, Operation: "apply-profile-update", ProfileID: profileID,
		SourceManifestDigest: sourceDigest, TargetSoftwareVersion: targetVersion, ArtifactChecksumAlgorithm: checksumAlgorithm,
		ArtifactChecksum: checksum, ConfirmTarget: confirmation}
	response, err := c.callControlSocket(ctx, applyUpdateTimeout, request)
	if err != nil {
		return nil, err
	}
	if !response.OK {
		return nil, fmt.Errorf("Hearthside profile update failed: %s", response.ErrorCode)
	}
	if response.ErrorCode != "" || len(response.Backups) != 0 || len(response.Profiles) != 0 || response.PrivateTunnelTokensExcluded != nil ||
		response.Unpublished != nil || len(response.Preview) != 0 || len(response.Backup) != 0 {
		return nil, errors.New("Hearthside profile update response contains unrelated data")
	}
	candidate, err := DecodeMinecraftProfileUpdateCandidate(response.Candidate, profileID, targetVersion)
	if err != nil {
		return nil, err
	}
	return json.Marshal(candidate)
}

// CreateMinecraftPlacementBackup creates one backup bound to the exact
// profile, placement job, and epoch. The response contains integrity metadata
// only; filesystem paths never cross the control socket.
func (c *SystemdController) CreateMinecraftPlacementBackup(ctx context.Context, profileID, confirmation, placementJobID string, placementEpoch uint64) (hostrpc.MinecraftPlacementBackupResult, error) {
	if !serverProfileIDPattern.MatchString(profileID) || confirmation != "CREATE BACKUP FOR "+profileID ||
		!backupIDPattern.MatchString(placementJobID) || placementEpoch == 0 {
		return hostrpc.MinecraftPlacementBackupResult{}, errors.New("Minecraft placement backup binding or confirmation is invalid")
	}
	requestID, err := newControlRequestID()
	if err != nil {
		return hostrpc.MinecraftPlacementBackupResult{}, err
	}
	request := controlRequest{Version: 1, RequestID: requestID, Operation: "create-placement-backup", ProfileID: profileID,
		ConfirmPlacement: confirmation, PlacementJobID: placementJobID, PlacementEpoch: placementEpoch}
	response, err := c.callControlSocket(ctx, placementBackupTimeout, request)
	if err != nil {
		return hostrpc.MinecraftPlacementBackupResult{}, err
	}
	if !response.OK {
		if len(response.Backup) != 0 || response.Unpublished != nil || len(response.Backups) != 0 || len(response.Profiles) != 0 ||
			response.PrivateTunnelTokensExcluded != nil || len(response.Preview) != 0 || len(response.Candidate) != 0 {
			return hostrpc.MinecraftPlacementBackupResult{}, errors.New("Hearthside placement backup error response contains unrelated data")
		}
		return hostrpc.MinecraftPlacementBackupResult{}, fmt.Errorf("Hearthside placement backup failed: %s", response.ErrorCode)
	}
	if response.ErrorCode != "" || response.Unpublished != nil || len(response.Backups) != 0 || len(response.Profiles) != 0 ||
		response.PrivateTunnelTokensExcluded != nil || len(response.Preview) != 0 || len(response.Candidate) != 0 || len(response.Backup) == 0 {
		return hostrpc.MinecraftPlacementBackupResult{}, errors.New("Hearthside placement backup response contains missing or unrelated data")
	}
	return hostrpc.DecodeMinecraftPlacementBackupResult(response.Backup, profileID)
}

func ValidateMinecraftProfileUpdateInput(profileID, sourceDigest, targetVersion, checksumAlgorithm, checksum, confirmation string) error {
	if !serverProfileIDPattern.MatchString(profileID) || !serverDigestPattern.MatchString(sourceDigest) ||
		!serverSoftwareVersionPattern.MatchString(targetVersion) || confirmation != "UPDATE "+profileID+" TO "+targetVersion || !validProviderChecksum(checksumAlgorithm, checksum) {
		return errors.New("Minecraft profile update confirmation is invalid")
	}
	return nil
}

func DecodeMinecraftProfileUpdatePreview(data []byte, profileID string) (MinecraftProfileUpdatePreview, error) {
	var value MinecraftProfileUpdatePreview
	if len(data) == 0 || len(data) > 4096 || !hasJSONFields(data, "profileId", "sourceManifestDigest", "family", "gameVersion", "currentSoftwareVersion", "targetSoftwareVersion", "provider", "artifactChecksumAlgorithm", "artifactChecksum", "requiredBytes", "worldMayMigrate") ||
		decodeStrictJSON(data, &value) != nil || validateProfileUpdatePreview(value, profileID) != nil {
		return MinecraftProfileUpdatePreview{}, errors.New("Minecraft profile update preview is invalid")
	}
	return value, nil
}

func DecodeMinecraftProfileUpdateCandidate(data []byte, sourceProfileID, targetVersion string) (MinecraftProfileUpdateCandidate, error) {
	var value MinecraftProfileUpdateCandidate
	if len(data) == 0 || len(data) > 4096 || !hasJSONFields(data, "profileId", "name", "family", "gameVersion", "softwareVersion", "sourceProfileId", "backupId", "artifactSha256", "selected") || decodeStrictJSON(data, &value) != nil ||
		!serverProfileIDPattern.MatchString(value.ProfileID) || value.ProfileID == sourceProfileID ||
		!serverProfileIDPattern.MatchString(value.SourceProfileID) || value.SourceProfileID != sourceProfileID ||
		len(strings.TrimSpace(value.Name)) < 1 || len(value.Name) > 48 || !safeBackupLabel(value.Name) ||
		!validMinecraftFamily(value.Family) || !serverGameVersionPattern.MatchString(value.GameVersion) ||
		!serverSoftwareVersionPattern.MatchString(value.SoftwareVersion) || value.SoftwareVersion != targetVersion ||
		!backupIDPattern.MatchString(value.BackupID) || !serverDigestPattern.MatchString(value.ArtifactSHA256) || value.Selected {
		return MinecraftProfileUpdateCandidate{}, errors.New("Minecraft profile update candidate is invalid")
	}
	return value, nil
}

func hasJSONFields(data []byte, required ...string) bool {
	decoder := json.NewDecoder(bytes.NewReader(data))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return false
	}
	fields := make(map[string]struct{})
	for decoder.More() {
		token, err = decoder.Token()
		name, ok := token.(string)
		if err != nil || !ok {
			return false
		}
		if _, exists := fields[name]; exists {
			return false
		}
		fields[name] = struct{}{}
		var value json.RawMessage
		if decoder.Decode(&value) != nil {
			return false
		}
	}
	if _, err := decoder.Token(); err != nil || decoder.Decode(new(any)) != io.EOF {
		return false
	}
	for _, field := range required {
		if _, ok := fields[field]; !ok {
			return false
		}
	}
	return true
}

func validateProfileUpdatePreview(v MinecraftProfileUpdatePreview, profileID string) error {
	if v.ProfileID != profileID || !serverDigestPattern.MatchString(v.SourceManifestDigest) || !validMinecraftFamily(v.Family) ||
		!serverGameVersionPattern.MatchString(v.GameVersion) || !serverSoftwareVersionPattern.MatchString(v.CurrentSoftwareVersion) ||
		!serverSoftwareVersionPattern.MatchString(v.TargetSoftwareVersion) || v.TargetSoftwareVersion == v.CurrentSoftwareVersion ||
		!serverProviderPattern.MatchString(v.Provider) || !validProviderChecksum(v.ArtifactChecksumAlgorithm, v.ArtifactChecksum) ||
		v.RequiredBytes < 0 || v.RequiredBytes > 1_000_000_000_000_000 {
		return errors.New("profile update preview fields are invalid")
	}
	return nil
}

func validMinecraftFamily(value string) bool {
	switch value {
	case "vanilla", "fabric", "quilt", "forge", "neoforge", "paper", "purpur":
		return true
	}
	return false
}

func validProviderChecksum(algorithm, checksum string) bool {
	length := map[string]int{"md5": 32, "sha1": 40, "sha256": 64}[algorithm]
	return length != 0 && len(checksum) == length && serverHexPattern.MatchString(checksum)
}

func ValidateMinecraftServerProfileID(profileID string) bool {
	return serverProfileIDPattern.MatchString(profileID)
}

func DecodeMinecraftProfileSelection(data []byte, profileID string) (MinecraftServerProfile, error) {
	if len(data) == 0 || len(data) > maxControlResponse || !serverProfileIDPattern.MatchString(profileID) {
		return MinecraftServerProfile{}, errors.New("Minecraft profile selection response size or identity is invalid")
	}
	var selected MinecraftServerProfile
	if err := decodeStrictJSON(data, &selected); err != nil || validateMinecraftServerProfiles([]MinecraftServerProfile{selected}) != nil ||
		selected.ProfileID != profileID || !selected.Active {
		return MinecraftServerProfile{}, errors.New("Minecraft profile selection response is invalid")
	}
	return selected, nil
}

func (c *SystemdController) RestoreMinecraftBackup(ctx context.Context, backupID, confirmationID string) ([]byte, error) {
	if !backupIDPattern.MatchString(backupID) || confirmationID != backupID {
		return nil, errors.New("Minecraft backup restore confirmation is invalid")
	}
	requestID, err := newControlRequestID()
	if err != nil {
		return nil, err
	}
	request := controlRequest{Version: 1, RequestID: requestID, Operation: "restore-backup", BackupID: backupID, ConfirmBackupID: confirmationID}
	response, err := c.callControlSocket(ctx, restoreBackupTimeout, request)
	if err != nil {
		return nil, err
	}
	if !response.OK {
		return nil, fmt.Errorf("Hearthside backup restore failed: %s", response.ErrorCode)
	}
	if response.PrivateTunnelTokensExcluded == nil || response.Unpublished != nil || response.Backups != nil || len(response.Profiles) != 0 ||
		len(response.Preview) != 0 || len(response.Candidate) != 0 || len(response.Backup) != 0 {
		return nil, errors.New("Hearthside restore response is incomplete")
	}
	return json.Marshal(struct {
		Version                     int  `json:"version"`
		PrivateTunnelTokensExcluded bool `json:"privateTunnelTokensExcluded"`
	}{Version: 1, PrivateTunnelTokensExcluded: *response.PrivateTunnelTokensExcluded})
}

func validateMinecraftServerProfiles(rows []MinecraftServerProfile) error {
	if len(rows) > maxMinecraftProfiles {
		return errors.New("too many Minecraft server profiles")
	}
	seen := make(map[string]struct{}, len(rows))
	for _, row := range rows {
		if !serverProfileIDPattern.MatchString(row.ProfileID) || len(row.Name) < 1 || len(row.Name) > 48 || !safeBackupLabel(row.Name) ||
			(row.Family != "vanilla" && row.Family != "fabric" && row.Family != "quilt" && row.Family != "forge" && row.Family != "neoforge" && row.Family != "paper" && row.Family != "purpur") ||
			!serverGameVersionPattern.MatchString(row.MinecraftVersion) || len(row.SoftwareVersion) < 1 || len(row.SoftwareVersion) > 128 || !safeBackupLabel(row.SoftwareVersion) ||
			(row.JavaMajorVersion != 8 && row.JavaMajorVersion != 11 && row.JavaMajorVersion != 16 && row.JavaMajorVersion != 17 && row.JavaMajorVersion != 21 && row.JavaMajorVersion != 25 && row.JavaMajorVersion != 26) ||
			row.MemoryMiB < 1024 || row.MemoryMiB > 3800 ||
			(row.InstallState != "installing" && row.InstallState != "ready" && row.InstallState != "failed") {
			return errors.New("Minecraft server profile metadata is invalid")
		}
		if _, exists := seen[row.ProfileID]; exists {
			return errors.New("Minecraft server profile list has duplicate IDs")
		}
		seen[row.ProfileID] = struct{}{}
	}
	return nil
}

func DecodeMinecraftServerProfiles(data []byte) ([]MinecraftServerProfile, error) {
	if len(data) == 0 || len(data) > maxControlResponse {
		return nil, errors.New("Minecraft server profile response size is invalid")
	}
	var envelope minecraftServerProfileListEnvelope
	if err := decodeStrictJSON(data, &envelope); err != nil || envelope.Version != 1 || validateMinecraftServerProfiles(envelope.Profiles) != nil {
		return nil, errors.New("Minecraft server profile response is invalid")
	}
	return envelope.Profiles, nil
}

func (c *SystemdController) callControlSocket(ctx context.Context, timeout time.Duration, request controlRequest) (controlEnvelope, error) {
	if c == nil {
		return controlEnvelope{}, errors.New("Hearthside control socket is unavailable")
	}
	path := c.socketPath
	if path == "" {
		path = controlSocketPath
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return controlEnvelope{}, errors.New("Hearthside control socket path is invalid")
	}
	dial := c.dialSocket
	if dial == nil {
		dial = func(callCtx context.Context, socketPath string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(callCtx, "unix", socketPath)
		}
	}
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	connection, err := dial(callCtx, path)
	if err != nil {
		return controlEnvelope{}, errors.New("Hearthside control socket could not be reached")
	}
	defer connection.Close()
	if deadline, ok := callCtx.Deadline(); ok {
		if err := connection.SetDeadline(deadline); err != nil {
			return controlEnvelope{}, err
		}
	}
	encoded, err := json.Marshal(request)
	if err != nil || len(encoded) > maxControlRequest {
		return controlEnvelope{}, errors.New("Hearthside control request is invalid")
	}
	if _, err := connection.Write(encoded); err != nil {
		return controlEnvelope{}, errors.New("Hearthside control request could not be sent")
	}
	unixConnection, ok := connection.(*net.UnixConn)
	if !ok {
		return controlEnvelope{}, errors.New("Hearthside control transport is not a Unix socket")
	}
	if err := unixConnection.CloseWrite(); err != nil {
		return controlEnvelope{}, errors.New("Hearthside control request could not be completed")
	}
	data, err := io.ReadAll(io.LimitReader(connection, maxControlResponse+1))
	if err != nil || len(data) == 0 || len(data) > maxControlResponse {
		return controlEnvelope{}, errors.New("Hearthside control response size is invalid")
	}
	var response controlEnvelope
	if err := decodeStrictJSON(data, &response); err != nil || response.Version != 1 || response.RequestID != request.RequestID {
		return controlEnvelope{}, errors.New("Hearthside control response does not match the request")
	}
	if response.OK && response.ErrorCode != "" {
		return controlEnvelope{}, errors.New("Hearthside control success response contains an error")
	}
	if !response.OK && response.ErrorCode != "backup_unavailable" && response.ErrorCode != "invalid_request" &&
		response.ErrorCode != "peer_rejected" && response.ErrorCode != "operation_failed" && response.ErrorCode != "response_too_large" {
		return controlEnvelope{}, errors.New("Hearthside control response contains an unknown error")
	}
	return response, nil
}

func decodeStrictJSON(data []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); err == nil {
		return errors.New("multiple JSON values")
	} else if !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

func validateMinecraftBackups(rows []MinecraftBackup) error {
	if len(rows) > maxMinecraftBackups {
		return errors.New("too many Minecraft backups")
	}
	seen := make(map[string]struct{}, len(rows))
	for _, row := range rows {
		if !backupIDPattern.MatchString(row.BackupID) || !backupNamePattern.MatchString(row.Name) ||
			len(row.Location) < 1 || len(row.Location) > 96 || !safeBackupLabel(row.Location) || row.Size < 1 || row.Modified.IsZero() {
			return errors.New("Minecraft backup metadata is invalid")
		}
		if _, ok := seen[row.BackupID]; ok {
			return errors.New("Minecraft backup list has duplicate identities")
		}
		seen[row.BackupID] = struct{}{}
	}
	return nil
}

func ValidateMinecraftBackupID(value string) bool {
	return backupIDPattern.MatchString(value)
}

func DecodeMinecraftBackupList(data []byte) ([]MinecraftBackup, error) {
	if len(data) == 0 || len(data) > maxControlResponse {
		return nil, errors.New("Minecraft backup list response size is invalid")
	}
	var envelope minecraftBackupListEnvelope
	if err := decodeStrictJSON(data, &envelope); err != nil || envelope.Version != 1 || validateMinecraftBackups(envelope.Backups) != nil {
		return nil, errors.New("Minecraft backup list response is invalid")
	}
	return envelope.Backups, nil
}

type MinecraftRestoreResult struct {
	PrivateTunnelTokensExcluded bool `json:"privateTunnelTokensExcluded"`
}

func DecodeMinecraftRestoreResult(data []byte) (MinecraftRestoreResult, error) {
	if len(data) == 0 || len(data) > 1024 {
		return MinecraftRestoreResult{}, errors.New("Minecraft restore response size is invalid")
	}
	var value struct {
		Version                     int   `json:"version"`
		PrivateTunnelTokensExcluded *bool `json:"privateTunnelTokensExcluded"`
	}
	if err := decodeStrictJSON(data, &value); err != nil || value.Version != 1 || value.PrivateTunnelTokensExcluded == nil {
		return MinecraftRestoreResult{}, errors.New("Minecraft restore response is invalid")
	}
	return MinecraftRestoreResult{PrivateTunnelTokensExcluded: *value.PrivateTunnelTokensExcluded}, nil
}

func safeBackupLabel(value string) bool {
	for _, char := range value {
		if char < 0x20 || char == 0x7f {
			return false
		}
	}
	return true
}

func newControlRequestID() (string, error) {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", fmt.Errorf("generate Hearthside control request ID: %w", err)
	}
	return hex.EncodeToString(value[:]), nil
}
