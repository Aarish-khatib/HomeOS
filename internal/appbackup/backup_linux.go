//go:build linux

// Package appbackup manages stopped-app backups and declared-subtree data
// exports/imports using verified local Docker volumes. It never starts or stops
// app services.
package appbackup

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"filippo.io/age"
	"golang.org/x/sys/unix"

	"homeos/internal/manifest"
	compose "homeos/internal/runtime/compose"
	"homeos/internal/store"
	"homeos/internal/volumearchive"
)

const (
	DefaultMaxArchiveBytes = int64(8 << 30)
	DefaultMaxEntries      = 100_000
	DefaultMaxPathBytes    = 4096
	MaxManifestBytes       = 1 << 20
)

type AppReader interface {
	GetApp(context.Context, string) (store.App, error)
}

type OutputFilesystem interface {
	ValidateDirectory(fd int) (availableBytes uint64, err error)
}

type Limits struct {
	MaxArchiveBytes int64
	MaxEntries      int
	MaxPathBytes    int
	MaxVolumes      int
}

type Manager struct {
	Apps                 AppReader
	Executor             compose.Executor
	ComposeBin           string
	ProjectRoot          string
	ComposePolicy        compose.Policy
	Egress               compose.EgressController
	OutputFS             OutputFilesystem
	Limits               Limits
	Recipients           []string
	Plaintext            bool
	IdentityFile         string
	SigningKey           ed25519.PrivateKey
	TrustedKeys          map[string]ed25519.PublicKey
	RequireSignedBackups bool
	AllowUnsignedLegacy  bool
	AllowHomeOSActive    bool
	RequestBackupID      string
	Now                  func() time.Time
	EffectiveUID         func() int
	restoreOps           restoreFilesystemOperations
	exportOps            portableExportFilesystemOperations
	importOps            portableImportFilesystemOperations
}

// StorageObservation contains only the logical HomeOS volume name and its
// verification state. It never returns Docker mountpoints or file contents.
type StorageObservation struct {
	Volume string `json:"volume"`
	Status string `json:"status"`
}

// ObserveStorage verifies the expected managed volumes for one installed app
// without stopping services or reading volume contents.
func (m Manager) ObserveStorage(ctx context.Context, app manifest.Manifest) ([]StorageObservation, error) {
	if m.Apps == nil || m.Executor == nil || m.ComposeBin == "" || m.ProjectRoot == "" {
		return nil, errors.New("app storage observation dependencies are incomplete")
	}
	stored, err := m.Apps.GetApp(ctx, app.AppID)
	if err != nil || stored.ID != app.AppID || stored.State == "removed" {
		return nil, errors.New("app is not installed")
	}
	storedManifest, err := manifest.Parse(stored.Manifest)
	if err != nil {
		return nil, errors.New("stored app manifest is invalid")
	}
	storedDigest, err := storedManifest.Digest()
	requestedDigest, requestErr := app.Digest()
	if err != nil || requestErr != nil || storedDigest != stored.Digest || storedDigest != requestedDigest {
		return nil, errors.New("requested app manifest does not match the installed app")
	}
	hasStorage := false
	for _, service := range storedManifest.Services {
		if len(service.Storage) > 0 {
			hasStorage = true
			break
		}
	}
	if !hasStorage {
		return []StorageObservation{}, nil
	}
	volumes, err := volumeSpecs(storedManifest, 128)
	if err != nil {
		return nil, errors.New("installed app volume declarations are invalid")
	}
	dockerRoot, err := m.dockerRoot(ctx)
	if err != nil {
		return nil, errors.New("container runtime volume inventory is unavailable")
	}
	output, err := m.Executor.Run(ctx, m.ComposeBin, "/", "volume", "ls", "--format", "{{.Name}}")
	if err != nil || len(output) > compose.MaxCommandOutputBytes {
		return nil, errors.New("container runtime volume inventory is unavailable")
	}
	volumeNames := make(map[string]struct{})
	if len(output) > 0 {
		lines := strings.Split(strings.TrimSuffix(string(output), "\n"), "\n")
		for _, name := range lines {
			if name == "" || len(name) > 255 || strings.TrimSpace(name) != name {
				return nil, errors.New("container runtime returned an invalid volume inventory")
			}
			if _, duplicate := volumeNames[name]; duplicate {
				return nil, errors.New("container runtime returned a duplicate volume name")
			}
			volumeNames[name] = struct{}{}
		}
	}
	observations := make([]StorageObservation, 0, len(volumes))
	for _, volume := range volumes {
		observation := StorageObservation{Volume: volume.dataName, Status: "missing"}
		if _, exists := volumeNames[volume.name]; exists {
			observation.Status = "unverified"
			inspected, inspectErr := m.inspectVolume(ctx, volume.name)
			if inspectErr == nil {
				if _, verifyErr := verifyVolume(dockerRoot, storedManifest.AppID, volume, inspected); verifyErr == nil {
					observation.Status = "verified"
				}
			}
		}
		observations = append(observations, observation)
	}
	return observations, nil
}

// ResolveWebEndpoint returns the current private Docker-network address for
// an installed app's single web service. It never accepts a caller-selected
// container, network, hostname, or port.
func (m Manager) ResolveWebEndpoint(ctx context.Context, app manifest.Manifest) (string, error) {
	if m.Apps == nil || m.Executor == nil || !filepath.IsAbs(m.ComposeBin) || filepath.Clean(m.ComposeBin) != m.ComposeBin ||
		!filepath.IsAbs(m.ProjectRoot) || filepath.Clean(m.ProjectRoot) != m.ProjectRoot {
		return "", errors.New("app web endpoint dependencies are incomplete")
	}
	stored, err := m.Apps.GetApp(ctx, app.AppID)
	if err != nil || stored.ID != app.AppID || stored.State != "running" {
		return "", errors.New("app is not running")
	}
	storedManifest, err := manifest.Parse(stored.Manifest)
	if err != nil {
		return "", errors.New("stored app manifest is invalid")
	}
	storedDigest, err := storedManifest.Digest()
	requestedDigest, requestErr := app.Digest()
	if err != nil || requestErr != nil || storedDigest != stored.Digest || storedDigest != requestedDigest {
		return "", errors.New("requested app manifest does not match the installed app")
	}
	service, ok := storedManifest.WebService()
	if !ok {
		return "", errors.New("installed app web service is invalid")
	}
	containerName := storedManifest.AppID + "-" + service.Name + "-1"
	networkName := "homeos_" + storedManifest.AppID + "_app"
	format := fmt.Sprintf("{{printf \"%%t|%%s|%%s|%%s\" .State.Running (index .Config.Labels \"io.homeos.app-id\") (index .Config.Labels \"io.homeos.service-name\") (index .NetworkSettings.Networks %q).IPAddress}}", networkName)
	output, err := m.Executor.Run(ctx, m.ComposeBin, "/", "inspect", "--type", "container", "--format", format, containerName)
	if err != nil || len(output) > 4096 {
		return "", errors.New("app container endpoint is unavailable")
	}
	fields := strings.Split(strings.TrimSpace(string(output)), "|")
	if len(fields) != 4 || fields[0] != "true" || fields[1] != storedManifest.AppID || fields[2] != service.Name {
		return "", errors.New("app container identity is unavailable")
	}
	address := net.ParseIP(fields[3])
	if address == nil || address.To4() == nil || !address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() || address.IsUnspecified() {
		return "", errors.New("app container private endpoint is invalid")
	}
	return address.String(), nil
}

// CheckStopped validates the live app project and every managed persistent
// volume immediately before an update changes the Compose project.
func (m Manager) CheckStopped(ctx context.Context, appID string) error {
	if m.Apps == nil || m.Executor == nil || m.ComposeBin == "" || m.ProjectRoot == "" {
		return errors.New("app backup dependencies are incomplete")
	}
	if err := m.requireInactiveServices(ctx); err != nil {
		return err
	}
	app, err := m.Apps.GetApp(ctx, appID)
	if err != nil {
		return fmt.Errorf("load app metadata: %w", err)
	}
	if app.ID != appID || app.State != "stopped" {
		return errors.New("app must be installed and marked stopped")
	}
	appManifest, err := manifest.Parse(app.Manifest)
	if err != nil || appManifest.AppID != appID {
		return errors.New("stored app manifest is invalid")
	}
	digest, err := appManifest.Digest()
	if err != nil || digest != app.Digest {
		return errors.New("stored app digest does not match its manifest")
	}
	if err := m.requireComposeStopped(ctx, appManifest); err != nil {
		return err
	}
	dockerRoot, err := m.dockerRoot(ctx)
	if err != nil {
		return err
	}
	volumes, err := volumeSpecs(appManifest, 128)
	if err != nil {
		return err
	}
	for _, volume := range volumes {
		inspected, err := m.inspectVolume(ctx, volume.name)
		if err != nil {
			return err
		}
		if _, err := verifyVolume(dockerRoot, appID, volume, inspected); err != nil {
			return fmt.Errorf("verify managed volume %s: %w", volume.name, err)
		}
		if err := m.requireNoRunningAttachment(ctx, volume.name); err != nil {
			return err
		}
	}
	return nil
}

type volumeSpec struct {
	name       string
	paths      []string
	dataName   string
	mountpoint string
}

type inspectedVolume struct {
	Name       string            `json:"Name"`
	Driver     string            `json:"Driver"`
	Mountpoint string            `json:"Mountpoint"`
	Labels     map[string]string `json:"Labels"`
	Options    map[string]string `json:"Options"`
}

type backupManifest struct {
	SchemaVersion int            `json:"schemaVersion"`
	Encrypted     bool           `json:"encrypted,omitempty"`
	CreatedAt     time.Time      `json:"createdAt"`
	AppID         string         `json:"appId"`
	AppVersion    string         `json:"appVersion"`
	AppDigest     string         `json:"appDigest"`
	Volumes       []volumeRecord `json:"volumes"`
}

type volumeRecord struct {
	Name            string   `json:"name"`
	DataName        string   `json:"dataName"`
	ContainerPath   []string `json:"containerPaths"`
	RootUID         int      `json:"rootUid,omitempty"`
	RootGID         int      `json:"rootGid,omitempty"`
	RootMode        uint32   `json:"rootMode,omitempty"`
	Archive         string   `json:"archive"`
	Entries         int      `json:"entries"`
	DataBytes       int64    `json:"dataBytes"`
	ArchiveBytes    int64    `json:"archiveBytes"`
	CiphertextBytes int64    `json:"ciphertextBytes,omitempty"`
	SHA256          string   `json:"sha256"`
}

func (m Manager) Create(ctx context.Context, appID, outputDir string) (string, error) {
	if m.Apps == nil || m.Executor == nil || m.ComposeBin == "" || m.ProjectRoot == "" {
		return "", errors.New("app backup dependencies are incomplete")
	}
	getUID := m.EffectiveUID
	if getUID == nil {
		getUID = unix.Geteuid
	}
	if getUID() != 0 {
		return "", errors.New("app volume backup must run as root")
	}
	if appID == "" || strings.ContainsAny(appID, `/\\`) || appID == "." || appID == ".." {
		return "", errors.New("invalid app ID")
	}
	if m.Plaintext && len(m.Recipients) > 0 {
		return "", errors.New("plaintext mode cannot be combined with encryption recipients")
	}
	if len(m.SigningKey) != 0 && len(m.SigningKey) != ed25519.PrivateKeySize {
		return "", errors.New("backup signing key has an invalid size")
	}
	var recipients []age.Recipient
	if !m.Plaintext {
		var err error
		recipients, err = parseRecipients(m.Recipients)
		if err != nil {
			return "", fmt.Errorf("encrypted backups require valid age recipients: %w", err)
		}
	}
	if err := validateAbsolutePath(outputDir); err != nil {
		return "", fmt.Errorf("invalid output directory: %w", err)
	}
	limits := m.Limits
	if limits.MaxArchiveBytes == 0 {
		limits.MaxArchiveBytes = DefaultMaxArchiveBytes
	}
	if limits.MaxEntries == 0 {
		limits.MaxEntries = DefaultMaxEntries
	}
	if limits.MaxPathBytes == 0 {
		limits.MaxPathBytes = DefaultMaxPathBytes
	}
	if limits.MaxVolumes == 0 {
		limits.MaxVolumes = 128
	}
	if limits.MaxArchiveBytes < 1<<20 || limits.MaxEntries < 1 || limits.MaxPathBytes < 128 || limits.MaxVolumes < 1 || limits.MaxVolumes > 128 {
		return "", errors.New("app backup limits are invalid")
	}
	outputFD, err := openAbsoluteDirectory(outputDir)
	if err != nil {
		return "", fmt.Errorf("open output directory without following symlinks: %w", err)
	}
	defer unix.Close(outputFD)
	outputFS := m.OutputFS
	if outputFS == nil {
		outputFS = systemOutputFilesystem{}
	}
	availableBytes, err := outputFS.ValidateDirectory(outputFD)
	if err != nil {
		return "", err
	}
	if !m.AllowHomeOSActive {
		if err := m.requireInactiveServices(ctx); err != nil {
			return "", err
		}
	}
	if m.RequestBackupID != "" {
		decoded, decodeErr := hex.DecodeString(m.RequestBackupID)
		if decodeErr != nil || len(decoded) != 16 || hex.EncodeToString(decoded) != m.RequestBackupID {
			return "", errors.New("requested backup ID is invalid")
		}
	}
	app, err := m.Apps.GetApp(ctx, appID)
	if err != nil {
		return "", fmt.Errorf("load app metadata: %w", err)
	}
	if app.ID != appID || app.State != "stopped" {
		return "", errors.New("app must exist in the HomeOS database and be marked stopped")
	}
	appManifest, err := manifest.Parse(app.Manifest)
	if err != nil || appManifest.AppID != appID {
		return "", errors.New("stored app manifest is invalid")
	}
	digest, err := appManifest.Digest()
	if err != nil || digest != app.Digest {
		return "", errors.New("stored app digest does not match its manifest")
	}
	volumes, err := volumeSpecs(appManifest, limits.MaxVolumes)
	if err != nil {
		return "", err
	}
	if err := m.requireComposeStopped(ctx, appManifest); err != nil {
		return "", err
	}
	dockerRoot, err := m.dockerRoot(ctx)
	if err != nil {
		return "", err
	}
	for index := range volumes {
		inspected, err := m.inspectVolume(ctx, volumes[index].name)
		if err != nil {
			return "", err
		}
		mountpoint, err := verifyVolume(dockerRoot, appID, volumes[index], inspected)
		if err != nil {
			return "", fmt.Errorf("verify volume %s: %w", volumes[index].name, err)
		}
		volumes[index].mountpoint = mountpoint
		if err := m.requireNoRunningAttachment(ctx, volumes[index].name); err != nil {
			return "", err
		}
	}
	appDiskBytes, err := mibToBytes(appManifest.Resources.MaxDiskMiB)
	if err != nil || appDiskBytes <= 0 {
		return "", errors.New("app manifest has an invalid maximum disk declaration")
	}
	reserve := int64(MaxManifestBytes + limits.MaxVolumes*4096 + (64 << 10))
	availableCap := uint64(0)
	if availableBytes > uint64(reserve) {
		availableCap = availableBytes - uint64(reserve)
	}
	archiveLimit := uint64(0)
	if limits.MaxArchiveBytes > reserve {
		archiveLimit = uint64(limits.MaxArchiveBytes - reserve)
	}
	appDiskLimit := uint64(0)
	if appDiskBytes > reserve {
		appDiskLimit = uint64(appDiskBytes - reserve)
	}
	archiveCap := minUint64(archiveLimit, availableCap, appDiskLimit)
	if archiveCap == 0 {
		return "", errors.New("backup target has insufficient free space for this app backup")
	}
	createdAt := time.Now().UTC()
	if m.Now != nil {
		createdAt = m.Now().UTC()
	}
	backupID := m.RequestBackupID
	if backupID == "" {
		backupID, err = randomToken(8)
		if err != nil {
			return "", err
		}
	}
	backupName := appID + "-" + createdAt.Format("20060102T150405Z") + "-" + backupID
	if !m.Plaintext {
		if m.RequestBackupID != "" {
			backupName = "homeos-api-" + backupID
		} else {
			backupName = "homeos-" + createdAt.Format("20060102T150405Z") + "-" + backupID
		}
	}
	tempName := ".homeos-appbackup-" + backupID + ".tmp"
	if err := unix.Mkdirat(outputFD, tempName, 0o700); err != nil {
		return "", fmt.Errorf("create private temporary backup directory: %w", err)
	}
	tempFD, err := unix.Openat(outputFD, tempName, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		_ = unix.Unlinkat(outputFD, tempName, unix.AT_REMOVEDIR)
		return "", fmt.Errorf("open temporary backup directory: %w", err)
	}
	published := false
	defer func() {
		unix.Close(tempFD)
		if !published {
			_ = removePrivateBackupDir(outputFD, tempName)
		}
	}()

	schemaVersion := 2
	if len(m.SigningKey) != 0 {
		schemaVersion = 4
	} else if !m.Plaintext {
		schemaVersion = 3
	}
	encrypted := !m.Plaintext
	manifestFile := backupManifest{SchemaVersion: schemaVersion, Encrypted: schemaVersion == 4 && encrypted,
		CreatedAt: createdAt, AppID: appID, AppVersion: app.Version, AppDigest: digest,
		Volumes: make([]volumeRecord, 0, len(volumes))}
	remainingArchive := int64(archiveCap)
	remainingData := int64(archiveCap)
	remainingEntries := limits.MaxEntries
	for index, volume := range volumes {
		fileName := "volume-" + volume.dataName + ".tar"
		if encrypted {
			fileName = fmt.Sprintf("volume-%03d.tar.age", index)
		}
		maxFileBytes := remainingData
		if maxFileBytes > remainingArchive {
			maxFileBytes = remainingArchive
		}
		var report volumearchive.Report
		var archiveBytes, cipherBytes int64
		var digestValue string
		if encrypted {
			cipherBytes, digestValue, err = encryptFileAt(tempFD, fileName, recipients, remainingArchive, func(writer io.Writer) error {
				var archiveErr error
				report, archiveErr = volumearchive.Archive(volume.mountpoint, writer, volumearchive.Limits{
					MaxEntries: remainingEntries, MaxFileBytes: maxFileBytes, MaxTotalBytes: remainingData,
					MaxArchiveBytes: remainingArchive, MaxPathBytes: limits.MaxPathBytes,
				})
				return archiveErr
			})
			archiveBytes = report.ArchiveBytes
		} else {
			fd, openErr := unix.Openat(tempFD, fileName, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
			if openErr != nil {
				return "", fmt.Errorf("create volume archive %s: %w", volume.name, openErr)
			}
			file := os.NewFile(uintptr(fd), fileName)
			hasher := sha256.New()
			report, err = volumearchive.Archive(volume.mountpoint, io.MultiWriter(file, hasher), volumearchive.Limits{
				MaxEntries: remainingEntries, MaxFileBytes: maxFileBytes, MaxTotalBytes: remainingData,
				MaxArchiveBytes: remainingArchive, MaxPathBytes: limits.MaxPathBytes,
			})
			syncErr := file.Sync()
			closeErr := file.Close()
			if err != nil || syncErr != nil || closeErr != nil {
				return "", fmt.Errorf("archive volume %s: archive=%v sync=%v close=%v", volume.name, err, syncErr, closeErr)
			}
			archiveBytes = report.ArchiveBytes
			digestValue = hex.EncodeToString(hasher.Sum(nil))
		}
		if err != nil {
			return "", fmt.Errorf("create volume archive %s: %w", volume.name, err)
		}
		if report.DataBytes > remainingData || report.ArchiveBytes > remainingArchive || report.Entries > remainingEntries {
			return "", errors.New("volume archive exceeded cumulative backup limits")
		}
		remainingData -= report.DataBytes
		remainingArchive -= report.ArchiveBytes
		remainingEntries -= report.Entries
		manifestFile.Volumes = append(manifestFile.Volumes, volumeRecord{
			Name: volume.name, DataName: volume.dataName, ContainerPath: volume.paths,
			RootUID: report.RootUID, RootGID: report.RootGID, RootMode: report.RootMode,
			Archive: fileName, Entries: report.Entries, DataBytes: report.DataBytes,
			ArchiveBytes: archiveBytes, CiphertextBytes: cipherBytes, SHA256: digestValue,
		})
	}
	// Recheck the observed runtime boundary before making the archives visible.
	// A separate Docker administrator can still race these checks, so operations
	// outside HomeOS must remain quiescent for the full backup interval.
	if err := m.requireComposeStopped(ctx, appManifest); err != nil {
		return "", fmt.Errorf("Compose state changed during backup: %w", err)
	}
	for _, volume := range volumes {
		if err := m.requireNoRunningAttachment(ctx, volume.name); err != nil {
			return "", fmt.Errorf("volume attachment state changed during backup: %w", err)
		}
	}
	manifestBytes, err := json.MarshalIndent(manifestFile, "", "  ")
	if err != nil || len(manifestBytes) > MaxManifestBytes {
		return "", errors.New("backup manifest is invalid or exceeds its size limit")
	}
	if encrypted {
		if _, _, err := encryptBytesAt(tempFD, "backup.json.age", recipients, manifestBytes, MaxManifestBytes+(1<<20)); err != nil {
			return "", fmt.Errorf("encrypt backup manifest: %w", err)
		}
	} else if err := writeDurableFileAt(tempFD, "backup.json", manifestBytes, 0o600); err != nil {
		return "", fmt.Errorf("write backup manifest: %w", err)
	}
	if schemaVersion == 4 {
		signatureBytes, err := encodeBackupSignature(manifestBytes, m.SigningKey)
		if err != nil {
			return "", err
		}
		if err := writeDurableFileAt(tempFD, "backup.sig", signatureBytes, 0o600); err != nil {
			return "", fmt.Errorf("write backup creator signature: %w", err)
		}
	}
	if err := unix.Fsync(tempFD); err != nil {
		return "", fmt.Errorf("sync backup directory: %w", err)
	}
	if err := unix.Renameat2(outputFD, tempName, outputFD, backupName, unix.RENAME_NOREPLACE); err != nil {
		return "", fmt.Errorf("publish backup without overwriting existing data: %w", err)
	}
	published = true
	if err := unix.Fsync(outputFD); err != nil {
		return filepath.Join(outputDir, backupName), fmt.Errorf("backup was published at %s but output directory sync failed: %w", filepath.Join(outputDir, backupName), err)
	}
	return filepath.Join(outputDir, backupName), nil
}

func (m Manager) requireInactiveServices(ctx context.Context) error {
	for _, service := range []string{"homeos.service", "homeos-host.service"} {
		output, err := m.Executor.Run(ctx, "/usr/bin/systemctl", "/", "show", "--property=ActiveState", "--value", service)
		if err != nil {
			return fmt.Errorf("check that %s is inactive: %w", service, err)
		}
		if strings.TrimSpace(string(output)) != "inactive" {
			return fmt.Errorf("%s must be inactive before taking an app backup", service)
		}
	}
	return nil
}

func (m Manager) requireComposeStopped(ctx context.Context, app manifest.Manifest) error {
	runner := compose.Runner{Binary: m.ComposeBin, ProjectRoot: m.ProjectRoot, Policy: m.ComposePolicy, Executor: m.Executor, Egress: m.Egress}
	output, err := runner.Status(ctx, app)
	if err != nil {
		return fmt.Errorf("read Compose service status: %w", err)
	}
	if err := compose.ConfirmTargetState(output, app, "stopped"); err != nil {
		return fmt.Errorf("all declared app services must be completely stopped: %w", err)
	}
	return nil
}

func (m Manager) requireComposeStoppedOrEmpty(ctx context.Context, app manifest.Manifest) error {
	runner := compose.Runner{Binary: m.ComposeBin, ProjectRoot: m.ProjectRoot, Policy: m.ComposePolicy, Executor: m.Executor, Egress: m.Egress}
	output, err := runner.Status(ctx, app)
	if err != nil {
		return fmt.Errorf("read Compose service status: %w", err)
	}
	if err := compose.ConfirmStoppedOrEmpty(output, app); err != nil {
		return fmt.Errorf("all declared app services must be stopped or absent: %w", err)
	}
	return nil
}

func (m Manager) dockerRoot(ctx context.Context) (string, error) {
	if strings.TrimSpace(os.Getenv("DOCKER_HOST")) != "" {
		return "", errors.New("DOCKER_HOST override is not allowed; backup requires a verified local Docker context")
	}
	contextOutput, err := m.Executor.Run(ctx, m.ComposeBin, "/", "context", "show")
	if err != nil {
		return "", fmt.Errorf("read active Docker context: %w", err)
	}
	contextName := strings.TrimSpace(string(contextOutput))
	if contextName == "" || strings.ContainsAny(contextName, "\r\n\x00") {
		return "", errors.New("Docker returned an invalid context name")
	}
	endpointOutput, err := m.Executor.Run(ctx, m.ComposeBin, "/", "context", "inspect", "--format", "{{json .Endpoints.docker}}", contextName)
	if err != nil {
		return "", fmt.Errorf("inspect active Docker context endpoint: %w", err)
	}
	var endpoint struct {
		Host string `json:"Host"`
	}
	if err := json.Unmarshal(endpointOutput, &endpoint); err != nil {
		return "", fmt.Errorf("decode active Docker context endpoint: %w", err)
	}
	parsedEndpoint, err := url.Parse(endpoint.Host)
	if err != nil || parsedEndpoint.Scheme != "unix" || parsedEndpoint.Host != "" || parsedEndpoint.Path == "" || !filepath.IsAbs(parsedEndpoint.Path) || filepath.Clean(parsedEndpoint.Path) != parsedEndpoint.Path || parsedEndpoint.RawQuery != "" || parsedEndpoint.Fragment != "" {
		return "", errors.New("backup requires an active Docker context with a local Unix socket endpoint")
	}
	output, err := m.Executor.Run(ctx, m.ComposeBin, "/", "info", "--format", "{{.DockerRootDir}}")
	if err != nil {
		return "", fmt.Errorf("read Docker root directory: %w", err)
	}
	root := strings.TrimSpace(string(output))
	if err := validateAbsolutePath(root); err != nil {
		return "", errors.New("Docker returned an invalid root directory")
	}
	canonical, err := filepath.EvalSymlinks(root)
	if err != nil || !filepath.IsAbs(canonical) || filepath.Clean(canonical) != canonical {
		return "", errors.New("Docker root directory is unavailable or non-canonical")
	}
	info, err := os.Stat(canonical)
	if err != nil || !info.IsDir() {
		return "", errors.New("Docker root directory is not a directory")
	}
	return canonical, nil
}

func (m Manager) inspectVolume(ctx context.Context, name string) (inspectedVolume, error) {
	output, err := m.Executor.Run(ctx, m.ComposeBin, "/", "volume", "inspect", "--format", "{{json .}}", name)
	if err != nil {
		return inspectedVolume{}, fmt.Errorf("inspect Docker volume %s: %w", name, err)
	}
	var volume inspectedVolume
	if err := json.Unmarshal(output, &volume); err != nil {
		return inspectedVolume{}, fmt.Errorf("decode Docker volume %s inspection: %w", name, err)
	}
	return volume, nil
}

func verifyVolume(dockerRoot, appID string, spec volumeSpec, volume inspectedVolume) (string, error) {
	if volume.Name != spec.name || volume.Driver != "local" || len(volume.Options) != 0 {
		return "", errors.New("volume name, driver, or options do not match HomeOS local-volume policy")
	}
	if volume.Labels["io.homeos.managed"] != "true" || volume.Labels["io.homeos.app-id"] != appID || volume.Labels["io.homeos.data-name"] != spec.dataName {
		return "", errors.New("volume does not carry the exact expected HomeOS ownership labels")
	}
	expected := filepath.Join(dockerRoot, "volumes", spec.name, "_data")
	if volume.Mountpoint != expected {
		return "", errors.New("volume mountpoint is not its canonical Docker local-volume path")
	}
	parentInfo, err := os.Lstat(filepath.Dir(expected))
	if err != nil || !parentInfo.IsDir() || parentInfo.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("Docker volume parent directory is missing or unsafe")
	}
	info, err := os.Lstat(expected)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("Docker volume data path is missing or unsafe")
	}
	canonical, err := filepath.EvalSymlinks(expected)
	if err != nil || canonical != expected {
		return "", errors.New("Docker volume data path does not resolve to its canonical location")
	}
	return canonical, nil
}

func (m Manager) requireNoRunningAttachment(ctx context.Context, name string) error {
	output, err := m.Executor.Run(ctx, m.ComposeBin, "/", "ps", "--filter", "volume="+name, "--quiet")
	if err != nil {
		return fmt.Errorf("check running containers attached to volume %s: %w", name, err)
	}
	if strings.TrimSpace(string(output)) != "" {
		return fmt.Errorf("running containers are attached to volume %s", name)
	}
	return nil
}

func volumeSpecs(app manifest.Manifest, maxVolumes int) ([]volumeSpec, error) {
	byName := make(map[string][]string)
	for _, service := range app.Services {
		for _, mount := range service.Storage {
			if mount.Name == "" || mount.ContainerPath == "" {
				return nil, errors.New("app manifest contains an invalid storage declaration")
			}
			byName[mount.Name] = append(byName[mount.Name], mount.ContainerPath)
		}
	}
	if len(byName) == 0 {
		return nil, errors.New("app has no declared persistent volumes to back up")
	}
	if len(byName) > maxVolumes {
		return nil, errors.New("app declares more volumes than the backup limit")
	}
	names := make([]string, 0, len(byName))
	for name := range byName {
		names = append(names, name)
	}
	sort.Strings(names)
	volumes := make([]volumeSpec, 0, len(names))
	for _, name := range names {
		paths := byName[name]
		sort.Strings(paths)
		volumes = append(volumes, volumeSpec{name: "homeos_" + app.AppID + "_" + name, dataName: name, paths: paths})
	}
	return volumes, nil
}

func openAbsoluteDirectory(path string) (int, error) {
	if err := validateAbsolutePath(path); err != nil {
		return -1, err
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	if path == "/" {
		return fd, nil
	}
	for _, component := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		if component == "" || component == "." || component == ".." {
			_ = unix.Close(fd)
			return -1, errors.New("directory path has an invalid component")
		}
		next, openErr := unix.Openat(fd, component, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		_ = unix.Close(fd)
		if openErr != nil {
			return -1, openErr
		}
		fd = next
	}
	return fd, nil
}

func validateAbsolutePath(path string) error {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errors.New("path must be absolute and normalized")
	}
	return nil
}

func writeDurableFileAt(dirFD int, name string, contents []byte, mode uint32) error {
	fd, err := unix.Openat(dirFD, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, mode)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), name)
	_, writeErr := file.Write(contents)
	syncErr := file.Sync()
	closeErr := file.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil {
		return errors.Join(writeErr, syncErr, closeErr)
	}
	return nil
}

func removePrivateBackupDir(parentFD int, name string) error {
	dirFD, err := unix.Openat(parentFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return err
	}
	file := os.NewFile(uintptr(dirFD), name)
	entries, readErr := file.ReadDir(-1)
	if readErr != nil {
		_ = file.Close()
		return readErr
	}
	for _, entry := range entries {
		if err := unix.Unlinkat(dirFD, entry.Name(), 0); err != nil && !errors.Is(err, unix.ENOENT) {
			_ = file.Close()
			return err
		}
	}
	if err := file.Close(); err != nil {
		return err
	}
	return unix.Unlinkat(parentFD, name, unix.AT_REMOVEDIR)
}

func randomToken(size int) (string, error) {
	data := make([]byte, size)
	if _, err := rand.Read(data); err != nil {
		return "", fmt.Errorf("generate backup identifier: %w", err)
	}
	return hex.EncodeToString(data), nil
}

func mibToBytes(value int64) (int64, error) {
	if value <= 0 || value > (1<<63-1)/(1<<20) {
		return 0, errors.New("declared maximum disk value is out of range")
	}
	return value * (1 << 20), nil
}

func minUint64(values ...uint64) uint64 {
	if len(values) == 0 {
		return 0
	}
	minimum := values[0]
	for _, value := range values[1:] {
		if value < minimum {
			minimum = value
		}
	}
	return minimum
}

type systemOutputFilesystem struct{}

// OpenDirectory opens an absolute directory without following symlinks.
func OpenDirectory(path string) (int, error) {
	return openAbsoluteDirectory(path)
}

// OpenProtectedDirectory opens an absolute path without following symlinks,
// requiring root-owned ancestors and a non-group/world-writable final folder.
func OpenProtectedDirectory(path string) (int, error) {
	if err := validateAbsolutePath(path); err != nil {
		return -1, err
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return -1, err
	}
	if path == "/" {
		return fd, nil
	}
	components := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for index, component := range components {
		if component == "" || component == "." || component == ".." {
			_ = unix.Close(fd)
			return -1, errors.New("directory path has an invalid component")
		}
		next, openErr := unix.Openat(fd, component, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		_ = unix.Close(fd)
		if openErr != nil {
			return -1, openErr
		}
		fd = next
		var stat unix.Stat_t
		if err := unix.Fstat(fd, &stat); err != nil {
			_ = unix.Close(fd)
			return -1, err
		}
		isFinal := index == len(components)-1
		if stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Mode&0o022 != 0 || (!isFinal && stat.Uid != 0) {
			_ = unix.Close(fd)
			return -1, errors.New("directory path contains an unprotected component")
		}
	}
	return fd, nil
}

func (systemOutputFilesystem) ValidateDirectory(fd int) (uint64, error) {
	var outputStat, rootStat unix.Stat_t
	if err := unix.Fstat(fd, &outputStat); err != nil {
		return 0, fmt.Errorf("inspect backup target: %w", err)
	}
	if outputStat.Mode&unix.S_IFMT != unix.S_IFDIR || outputStat.Uid != 0 || outputStat.Mode&0o7777 != 0o700 {
		return 0, errors.New("backup output directory must be pre-existing, root-owned, and mode 0700")
	}
	if err := unix.Stat("/", &rootStat); err != nil {
		return 0, fmt.Errorf("inspect root filesystem: %w", err)
	}
	if outputStat.Dev == rootStat.Dev {
		return 0, errors.New("backup output directory must be on a filesystem separate from /")
	}
	var filesystem unix.Statfs_t
	if err := unix.Fstatfs(fd, &filesystem); err != nil {
		return 0, fmt.Errorf("inspect backup target free space: %w", err)
	}
	if filesystem.Bsize <= 0 {
		return 0, errors.New("backup target free space is unavailable")
	}
	blocks := uint64(filesystem.Bavail)
	blockSize := uint64(filesystem.Bsize)
	if blocks > ^uint64(0)/blockSize {
		return 0, errors.New("backup target free-space value overflowed")
	}
	available := blocks * blockSize
	return available, nil
}
