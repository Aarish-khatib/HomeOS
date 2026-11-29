//go:build linux

package appbackup

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"regexp"
	"time"

	"golang.org/x/sys/unix"

	"homeos/internal/manifest"
	compose "homeos/internal/runtime/compose"
	"homeos/internal/volumearchive"
)

var portableExportNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,118}\.tar\.age$`)
var portableAppIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)

type portableExportManifest struct {
	Format        string    `json:"format"`
	SchemaVersion int       `json:"schemaVersion"`
	CreatedAt     time.Time `json:"createdAt"`
	AppID         string    `json:"appId"`
	AppVersion    string    `json:"appVersion"`
	AppDigest     string    `json:"appDigest"`
	ExportName    string    `json:"exportName"`
	Volume        string    `json:"volume"`
	Subpath       string    `json:"subpath"`
}

// ExportResult reports only bounded metadata about a completed encrypted app
// data export. It deliberately excludes source paths and user file names.
type ExportResult struct {
	OutputName   string
	AppID        string
	ExportName   string
	Entries      int
	DataBytes    int64
	ArchiveBytes int64
	CipherBytes  int64
}

// portableExportFilesystemOperations keeps archive publication failure points
// injectable in package tests while production retains direct Linux syscalls.
type portableExportFilesystemOperations struct {
	encrypted       encryptedFileOperations
	renameNoReplace func(int, string, int, string) error
	syncDirectory   func(int) error
	unlinkAt        func(int, string, int) error
}

func (operations portableExportFilesystemOperations) withDefaults() portableExportFilesystemOperations {
	operations.encrypted = operations.encrypted.withDefaults()
	if operations.renameNoReplace == nil {
		operations.renameNoReplace = func(oldDirFD int, oldPath string, newDirFD int, newPath string) error {
			return unix.Renameat2(oldDirFD, oldPath, newDirFD, newPath, unix.RENAME_NOREPLACE)
		}
	}
	if operations.syncDirectory == nil {
		operations.syncDirectory = unix.Fsync
	}
	if operations.unlinkAt == nil {
		operations.unlinkAt = unix.Unlinkat
	}
	return operations
}

// Export creates an encrypted portable archive of one exact signed-manifest
// volume export. It never starts or stops app services or modifies app data.
func (m Manager) Export(ctx context.Context, appID, exportName, outputPath string) (ExportResult, error) {
	operations := m.exportOps.withDefaults()
	if m.Apps == nil || m.Executor == nil || m.ComposeBin == "" || m.ProjectRoot == "" {
		return ExportResult{}, errors.New("portable app export dependencies are incomplete")
	}
	getUID := m.EffectiveUID
	if getUID == nil {
		getUID = unix.Geteuid
	}
	if getUID() != 0 {
		return ExportResult{}, errors.New("portable app export must run as root")
	}
	if !portableAppIDPattern.MatchString(appID) || !manifestNamePattern.MatchString(exportName) {
		return ExportResult{}, errors.New("app ID or logical export name is invalid")
	}
	if len(m.Recipients) == 0 {
		return ExportResult{}, errors.New("portable app export requires age recipients")
	}
	recipients, err := parseRecipients(m.Recipients)
	if err != nil {
		return ExportResult{}, errors.New("portable app export recipients are invalid")
	}
	if !filepath.IsAbs(outputPath) || filepath.Clean(outputPath) != outputPath || !portableExportNamePattern.MatchString(filepath.Base(outputPath)) {
		return ExportResult{}, errors.New("portable app export output must be a new absolute .tar.age file")
	}
	outputDir := filepath.Dir(outputPath)
	outputFD, err := openAbsoluteDirectory(outputDir)
	if err != nil {
		return ExportResult{}, errors.New("portable app export directory is unavailable")
	}
	defer unix.Close(outputFD)
	outputFS := m.OutputFS
	if outputFS == nil {
		outputFS = systemOutputFilesystem{}
	}
	available, err := outputFS.ValidateDirectory(outputFD)
	if err != nil {
		return ExportResult{}, err
	}
	if err := m.requireInactiveServices(ctx); err != nil {
		return ExportResult{}, err
	}
	app, err := m.Apps.GetApp(ctx, appID)
	if err != nil || app.ID != appID || app.State != "stopped" {
		return ExportResult{}, errors.New("app must be installed and marked stopped")
	}
	appManifest, err := manifest.Parse(app.Manifest)
	if err != nil || appManifest.AppID != appID {
		return ExportResult{}, errors.New("installed app manifest is invalid")
	}
	digest, err := appManifest.Digest()
	if err != nil || digest != app.Digest {
		return ExportResult{}, errors.New("installed app manifest digest is invalid")
	}
	var selected *manifest.VolumeExport
	for index := range appManifest.VolumeExports {
		if appManifest.VolumeExports[index].Name == exportName {
			selected = &appManifest.VolumeExports[index]
			break
		}
	}
	if selected == nil {
		return ExportResult{}, errors.New("logical export is not declared by the installed signed manifest")
	}
	if err := requireExportComposeStopped(ctx, m, appManifest); err != nil {
		return ExportResult{}, err
	}
	dockerRoot, err := m.dockerRoot(ctx)
	if err != nil {
		return ExportResult{}, errors.New("could not verify the local container runtime")
	}
	volumes, err := volumeSpecs(appManifest, 128)
	if err != nil {
		return ExportResult{}, errors.New("installed app volume declarations are invalid")
	}
	var volume *volumeSpec
	for index := range volumes {
		if volumes[index].dataName == selected.Volume {
			volume = &volumes[index]
			break
		}
	}
	if volume == nil {
		return ExportResult{}, errors.New("declared export volume is not installed")
	}
	inspected, err := m.inspectVolume(ctx, volume.name)
	if err != nil {
		return ExportResult{}, errors.New("declared export volume is unavailable")
	}
	volumeRoot, err := verifyVolume(dockerRoot, appID, *volume, inspected)
	if err != nil {
		return ExportResult{}, errors.New("declared export volume is not a verified HomeOS volume")
	}
	if err := m.requireNoRunningAttachment(ctx, volume.name); err != nil {
		return ExportResult{}, errors.New("declared export volume is attached to a running container")
	}
	limits := m.Limits
	if limits.MaxArchiveBytes <= 0 {
		limits.MaxArchiveBytes = DefaultMaxArchiveBytes
	}
	if limits.MaxEntries <= 0 {
		limits.MaxEntries = DefaultMaxEntries
	}
	if limits.MaxPathBytes <= 0 {
		limits.MaxPathBytes = DefaultMaxPathBytes
	}
	if limits.MaxArchiveBytes < 1<<20 || limits.MaxEntries < 1 || limits.MaxPathBytes < 128 {
		return ExportResult{}, errors.New("portable app export limits are invalid")
	}
	const reserve = int64(1 << 20)
	if available <= uint64(reserve) {
		return ExportResult{}, errors.New("portable app export target has insufficient free space")
	}
	archiveLimit := limits.MaxArchiveBytes - reserve
	if uint64(archiveLimit) > available-uint64(reserve) {
		archiveLimit = int64(available - uint64(reserve))
	}
	if archiveLimit <= 0 {
		return ExportResult{}, errors.New("portable app export target has insufficient free space")
	}
	now := time.Now
	if m.Now != nil {
		now = m.Now
	}
	createdAt := now().UTC()
	if createdAt.IsZero() {
		return ExportResult{}, errors.New("portable app export clock is invalid")
	}
	metadata, err := json.Marshal(portableExportManifest{Format: "homeos-app-data-export", SchemaVersion: 1,
		CreatedAt: createdAt, AppID: appID, AppVersion: app.Version, AppDigest: digest,
		ExportName: selected.Name, Volume: selected.Volume, Subpath: selected.Subpath})
	if err != nil || len(metadata) > 64<<10 {
		return ExportResult{}, errors.New("portable app export metadata is invalid")
	}
	token, err := randomToken(16)
	if err != nil {
		return ExportResult{}, errors.New("could not allocate a private export staging name")
	}
	temporaryName := ".homeos-app-export-" + token + ".tmp"
	published := false
	defer func() {
		if !published {
			_ = operations.unlinkAt(outputFD, temporaryName, 0)
		}
	}()
	archiveLimit-- // Leave room for tar end blocks and the fixed manifest entry.
	var report volumearchive.Report
	cipherSize, _, err := encryptFileAtWithOperations(outputFD, temporaryName, recipients, archiveLimit+reserve, func(encrypted io.Writer) error {
		var archiveErr error
		report, archiveErr = volumearchive.ArchiveSubpath(volumeRoot, selected.Subpath, encrypted, volumearchive.Limits{
			MaxEntries: limits.MaxEntries, MaxFileBytes: archiveLimit, MaxTotalBytes: archiveLimit,
			MaxArchiveBytes: archiveLimit, MaxPathBytes: limits.MaxPathBytes,
		}, metadata)
		return archiveErr
	}, operations.encrypted)
	if err != nil {
		return ExportResult{}, errors.New("could not create the bounded encrypted portable export")
	}
	if err := requireExportComposeStopped(ctx, m, appManifest); err != nil {
		return ExportResult{}, errors.New("app service state changed during portable export")
	}
	if err := m.requireNoRunningAttachment(ctx, volume.name); err != nil {
		return ExportResult{}, errors.New("export volume attachment state changed during portable export")
	}
	var staged unix.Stat_t
	if err := unix.Fstatat(outputFD, temporaryName, &staged, unix.AT_SYMLINK_NOFOLLOW); err != nil || staged.Mode&unix.S_IFMT != unix.S_IFREG || staged.Uid != 0 || staged.Mode&0o7777 != 0o600 || staged.Nlink != 1 {
		_ = operations.unlinkAt(outputFD, temporaryName, 0)
		return ExportResult{}, errors.New("portable export staging file failed its safety check")
	}
	outputName := filepath.Base(outputPath)
	if err := operations.renameNoReplace(outputFD, temporaryName, outputFD, outputName); err != nil {
		return ExportResult{}, errors.New("could not publish portable export without overwriting")
	}
	published = true
	if err := operations.syncDirectory(outputFD); err != nil {
		var publishedStat unix.Stat_t
		if statErr := unix.Fstatat(outputFD, outputName, &publishedStat, unix.AT_SYMLINK_NOFOLLOW); statErr == nil && samePublishedObject(&staged, &publishedStat) {
			_ = operations.unlinkAt(outputFD, outputName, 0)
			_ = operations.syncDirectory(outputFD)
			published = false
		}
		return ExportResult{}, errors.New("could not durably publish portable export")
	}
	return ExportResult{OutputName: outputName, AppID: appID, ExportName: exportName,
		Entries: report.Entries, DataBytes: report.DataBytes, ArchiveBytes: report.ArchiveBytes, CipherBytes: cipherSize}, nil
}

// A successful rename changes ctime, so sameObjectStat cannot identify the
// moved file. Compare stable inode identity and publication invariants before
// removing the file after a failed directory sync.
func samePublishedObject(staged, published *unix.Stat_t) bool {
	return staged.Dev == published.Dev && staged.Ino == published.Ino && staged.Mode == published.Mode &&
		staged.Uid == published.Uid && staged.Gid == published.Gid && staged.Nlink == published.Nlink &&
		staged.Size == published.Size && staged.Mtim == published.Mtim
}

var manifestNamePattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}$`)

func requireExportComposeStopped(ctx context.Context, m Manager, app manifest.Manifest) error {
	runner := compose.Runner{Binary: m.ComposeBin, ProjectRoot: m.ProjectRoot, Executor: m.Executor, Egress: m.Egress, Policy: m.ComposePolicy}
	output, err := runner.Status(ctx, app)
	if err != nil {
		return errors.New("could not read app service status")
	}
	if err := compose.ConfirmTargetState(output, app, "stopped"); err != nil {
		return errors.New("all declared app services must already be stopped")
	}
	return nil
}
