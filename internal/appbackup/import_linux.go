//go:build linux

package appbackup

import (
	"archive/tar"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"filippo.io/age"
	"golang.org/x/sys/unix"

	"homeos/internal/manifest"
	"homeos/internal/volumearchive"
)

// ImportResult contains bounded, content-free import information.
type ImportResult struct {
	AppID        string
	ExportName   string
	Entries      int
	DataBytes    int64
	ArchiveBytes int64
}

// Import restores one encrypted portable export into its exact declared,
// currently empty subtree. It never starts the app or changes the source file.
func (m Manager) Import(ctx context.Context, appID, exportName, inputPath string) (result ImportResult, returnErr error) {
	importOps := m.importOps.withDefaults()
	if m.Apps == nil || m.Executor == nil || m.ComposeBin == "" || m.ProjectRoot == "" || m.IdentityFile == "" {
		return ImportResult{}, errors.New("portable app import dependencies are incomplete")
	}
	if err := m.requireRoot(); err != nil {
		return ImportResult{}, err
	}
	if !portableAppIDPattern.MatchString(appID) || !manifestNamePattern.MatchString(exportName) || validateAbsolutePath(inputPath) != nil || !portableExportNamePattern.MatchString(filepath.Base(inputPath)) {
		return ImportResult{}, errors.New("app ID, export name, or absolute .tar.age input is invalid")
	}
	identities, err := loadIdentitiesFile(m.IdentityFile)
	if err != nil {
		return ImportResult{}, errors.New("protected age identity file is unavailable or invalid")
	}
	if err := m.requireInactiveServices(ctx); err != nil {
		return ImportResult{}, err
	}
	app, err := m.Apps.GetApp(ctx, appID)
	if err != nil || app.ID != appID || app.State != "stopped" {
		return ImportResult{}, errors.New("app must be installed and marked stopped")
	}
	appManifest, err := manifest.Parse(app.Manifest)
	if err != nil || appManifest.AppID != appID {
		return ImportResult{}, errors.New("installed app manifest is invalid")
	}
	digest, err := appManifest.Digest()
	if err != nil || digest != app.Digest || app.Version != appManifest.Version {
		return ImportResult{}, errors.New("installed app manifest digest is invalid")
	}
	var selected *manifest.VolumeExport
	for index := range appManifest.VolumeExports {
		if appManifest.VolumeExports[index].Name == exportName {
			selected = &appManifest.VolumeExports[index]
			break
		}
	}
	if selected == nil {
		return ImportResult{}, errors.New("logical import target is not declared by the installed signed manifest")
	}
	if err := requireExportComposeStopped(ctx, m, appManifest); err != nil {
		return ImportResult{}, err
	}
	inputFD, inputStat, err := openPortableInput(inputPath)
	if err != nil {
		return ImportResult{}, errors.New("portable import input is unavailable or unsafe")
	}
	defer unix.Close(inputFD)
	if err := requireVolatileRun(); err != nil {
		return ImportResult{}, errors.New("portable import requires private staging on volatile /run tmpfs")
	}
	identity, err := os.CreateTemp("/run", "homeos-portable-import-decrypted-")
	if err != nil {
		return ImportResult{}, errors.New("private volatile import staging is unavailable")
	}
	identityPath := identity.Name()
	defer os.Remove(identityPath)
	if err := identity.Chmod(0o600); err != nil {
		identity.Close()
		return ImportResult{}, errors.New("could not protect private import staging")
	}
	decryptReader, err := age.Decrypt(unixFileReader{fd: inputFD}, identities...)
	if err != nil {
		identity.Close()
		return ImportResult{}, errors.New("portable export could not be decrypted with the supplied identity")
	}
	archiveBytes, err := io.Copy(identity, io.LimitReader(decryptReader, DefaultMaxArchiveBytes+1))
	if err == nil && archiveBytes > DefaultMaxArchiveBytes {
		err = errors.New("archive size limit exceeded")
	}
	if err == nil {
		err = identity.Sync()
	}
	closeErr := identity.Close()
	if err != nil || closeErr != nil {
		return ImportResult{}, errors.New("portable export decryption or archive-size validation failed")
	}
	var inputAfterDecrypt unix.Stat_t
	if err := unix.Fstat(inputFD, &inputAfterDecrypt); err != nil || !sameObjectStat(&inputStat, &inputAfterDecrypt) {
		return ImportResult{}, errors.New("portable import source changed while being read")
	}
	var metadata portableExportManifest
	cleanArchive, metadata, err := normalizePortableArchive(identityPath, DefaultMaxArchiveBytes)
	if err != nil {
		return ImportResult{}, errors.New("portable export archive or metadata is invalid")
	}
	defer func() { _ = unix.Close(cleanArchive) }()
	if metadata.Format != "homeos-app-data-export" || metadata.SchemaVersion != 1 || metadata.AppID != appID || metadata.AppVersion != app.Version || metadata.AppDigest != digest || metadata.ExportName != selected.Name || metadata.Volume != selected.Volume || metadata.Subpath != selected.Subpath || metadata.CreatedAt.IsZero() || metadata.CreatedAt.After(time.Now().Add(5*time.Minute)) {
		return ImportResult{}, errors.New("portable export metadata does not match the exact installed app and declared target")
	}
	if err := m.requireInactiveServices(ctx); err != nil {
		return ImportResult{}, err
	}
	if err := requireExportComposeStopped(ctx, m, appManifest); err != nil {
		return ImportResult{}, err
	}
	volumes, err := volumeSpecs(appManifest, 128)
	if err != nil {
		return ImportResult{}, errors.New("installed app volume declarations are invalid")
	}
	var volume *volumeSpec
	for index := range volumes {
		if volumes[index].dataName == selected.Volume {
			volume = &volumes[index]
			break
		}
	}
	if volume == nil {
		return ImportResult{}, errors.New("declared import volume is not installed")
	}
	dockerRoot, err := m.dockerRoot(ctx)
	if err != nil {
		return ImportResult{}, errors.New("could not verify the local container runtime")
	}
	inspected, err := m.inspectVolume(ctx, volume.name)
	if err != nil {
		return ImportResult{}, errors.New("declared import volume is unavailable")
	}
	volumeRoot, err := verifyVolume(dockerRoot, appID, *volume, inspected)
	if err != nil {
		return ImportResult{}, errors.New("declared import volume is not a verified HomeOS volume")
	}
	if err := m.requireNoRunningAttachment(ctx, volume.name); err != nil {
		return ImportResult{}, errors.New("import volume is attached to a running container")
	}
	volumesFD, err := OpenProtectedDirectory(filepath.Join(dockerRoot, "volumes"))
	if err != nil {
		return ImportResult{}, errors.New("protected Docker volume directory is unavailable")
	}
	defer unix.Close(volumesFD)
	lockFD, err := acquireRestoreLock(volumesFD)
	if err != nil {
		return ImportResult{}, err
	}
	defer unix.Close(lockFD)
	if err := ensureNoConflictingVolumeTransactions(volumesFD); err != nil {
		return ImportResult{}, err
	}
	parentFD, leaf, err := openPortableTarget(volumeRoot, selected.Subpath)
	if err != nil {
		return ImportResult{}, errors.New("declared import target is missing or unsafe")
	}
	defer unix.Close(parentFD)
	var target unix.Stat_t
	if err := unix.Fstatat(parentFD, leaf, &target, unix.AT_SYMLINK_NOFOLLOW); err != nil || target.Mode&unix.S_IFMT != unix.S_IFDIR {
		return ImportResult{}, errors.New("declared import target must be an existing directory")
	}
	if err := requirePortableTargetMount(volumeRoot, parentFD, leaf, uint64(target.Dev)); err != nil {
		return ImportResult{}, err
	}
	targetFD, err := unix.Openat(parentFD, leaf, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return ImportResult{}, errors.New("declared import target could not be opened safely")
	}
	empty, err := directoryIsEmpty(targetFD)
	if err != nil || !empty {
		unix.Close(targetFD)
		return ImportResult{}, errors.New("portable import requires the declared target directory to be empty")
	}
	var volumesStat unix.Stat_t
	if err := unix.Fstat(volumesFD, &volumesStat); err != nil || target.Dev != volumesStat.Dev {
		unix.Close(targetFD)
		return ImportResult{}, errors.New("portable import requires the managed volume and private transaction directory on one filesystem")
	}
	var filesystem unix.Statfs_t
	if err := unix.Fstatfs(volumesFD, &filesystem); err != nil || filesystem.Bsize <= 0 || filesystem.Bavail > ^uint64(0)/uint64(filesystem.Bsize) {
		unix.Close(targetFD)
		return ImportResult{}, errors.New("could not inspect available space for portable import staging")
	}
	availableBytes := filesystem.Bavail * uint64(filesystem.Bsize)
	if archiveBytes > int64(^uint64(0)>>1)-(16<<20) || availableBytes < uint64(archiveBytes+(16<<20)) {
		unix.Close(targetFD)
		return ImportResult{}, errors.New("managed Docker filesystem has insufficient space for private import staging")
	}
	token, err := randomToken(16)
	if err != nil {
		unix.Close(targetFD)
		return ImportResult{}, errors.New("could not allocate private import staging")
	}
	transactionName := portableImportTransactionPrefix + token
	if err := unix.Mkdirat(volumesFD, transactionName, 0o700); err != nil {
		unix.Close(targetFD)
		return ImportResult{}, errors.New("could not create private import transaction")
	}
	if err := importOps.syncDirectory(volumesFD); err != nil {
		unix.Close(targetFD)
		return ImportResult{}, errors.New("could not sync portable import transaction directory")
	}
	transactionFD, err := unix.Openat(volumesFD, transactionName, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		unix.Close(targetFD)
		return ImportResult{}, errors.New("could not open private import transaction")
	}
	var transactionStat unix.Stat_t
	if err := unix.Fstat(transactionFD, &transactionStat); err != nil || transactionStat.Uid != 0 || transactionStat.Mode&0o7777 != 0o700 || transactionStat.Dev != volumesStat.Dev {
		unix.Close(transactionFD)
		unix.Close(targetFD)
		return ImportResult{}, errors.New("could not verify private import transaction")
	}
	transactionLive := true
	exchangeDone := false
	defer func() {
		if transactionLive && !exchangeDone {
			cleanupErr := cleanupUnpublishedPortableImport(volumesFD, transactionName, uint64(transactionStat.Dev), transactionStat.Ino,
				parentFD, leaf, uint64(target.Dev), target.Ino, target.Uid, target.Gid, target.Mode&0o777, importOps)
			if cleanupErr == nil {
				transactionLive = false
			} else {
				returnErr = errors.Join(returnErr, fmt.Errorf("portable import did not publish; preserve its journal and run --recover-import: %w", cleanupErr))
			}
		}
		if err := unix.Close(transactionFD); err != nil {
			returnErr = errors.Join(returnErr, err)
		}
		_ = unix.Close(targetFD)
	}()
	journal := portableImportJournal{
		SchemaVersion: 1, ID: token, AppID: appID, AppDigest: digest, ExportName: exportName,
		VolumeName: volume.name, DataName: volume.dataName, Subpath: selected.Subpath,
		State: "staging", CreatedAt: time.Now().UTC(), TargetDevice: uint64(target.Dev), TargetInode: target.Ino,
		TargetUID: int(target.Uid), TargetGID: int(target.Gid), TargetMode: target.Mode & 0o777,
	}
	if m.Now != nil {
		journal.CreatedAt = m.Now().UTC()
	}
	if err := importOps.writeJournal(transactionFD, journal); err != nil {
		return ImportResult{}, errors.New("could not persist portable import journal")
	}
	if err := unix.Mkdirat(transactionFD, "payload", 0o700); err != nil {
		return ImportResult{}, errors.New("could not create private import payload")
	}
	if err := importOps.syncDirectory(transactionFD); err != nil {
		return ImportResult{}, errors.New("could not sync private import payload")
	}
	stageFD, err := unix.Openat(transactionFD, "payload", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return ImportResult{}, errors.New("could not open private import payload")
	}
	var stageStat unix.Stat_t
	if err := unix.Fstat(stageFD, &stageStat); err != nil || stageStat.Uid != 0 || stageStat.Mode&0o7777 != 0o700 || stageStat.Dev != transactionStat.Dev {
		unix.Close(stageFD)
		return ImportResult{}, errors.New("could not verify private import payload")
	}
	journal.PayloadDevice, journal.PayloadInode = uint64(stageStat.Dev), stageStat.Ino
	if err := importOps.writeJournal(transactionFD, journal); err != nil {
		unix.Close(stageFD)
		return ImportResult{}, errors.New("could not persist portable import payload identity")
	}
	report, err := importOps.extractArchive(cleanArchive, stageFD, volumearchive.RootMetadata{UID: int(target.Uid), GID: int(target.Gid), Mode: target.Mode & 0o777}, volumearchive.Limits{
		MaxEntries: DefaultMaxEntries, MaxFileBytes: DefaultMaxArchiveBytes, MaxTotalBytes: DefaultMaxArchiveBytes,
		MaxArchiveBytes: DefaultMaxArchiveBytes, MaxPathBytes: DefaultMaxPathBytes,
	})
	if err == nil {
		err = importOps.syncDirectory(stageFD)
	}
	if closeErr := unix.Close(stageFD); err == nil {
		err = closeErr
	}
	if err != nil {
		return ImportResult{}, errors.New("portable export contains unsafe or invalid app data")
	}
	journal.State = "ready"
	if err := importOps.writeJournal(transactionFD, journal); err != nil {
		return ImportResult{}, errors.New("could not persist ready portable import journal")
	}
	if err := m.requireInactiveServices(ctx); err != nil {
		return ImportResult{}, err
	}
	if err := requireExportComposeStopped(ctx, m, appManifest); err != nil {
		return ImportResult{}, err
	}
	if err := m.requireNoRunningAttachment(ctx, volume.name); err != nil {
		return ImportResult{}, errors.New("import volume attachment state changed during staging")
	}
	if err := requireDirectoryIdentity(parentFD, leaf, uint64(target.Dev), target.Ino); err != nil {
		return ImportResult{}, errors.New("declared import target changed during staging")
	}
	currentTargetFD, err := unix.Openat(parentFD, leaf, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return ImportResult{}, errors.New("declared import target changed during staging")
	}
	stillEmpty, emptyErr := directoryIsEmpty(currentTargetFD)
	closeTargetErr := unix.Close(currentTargetFD)
	if emptyErr != nil || closeTargetErr != nil || !stillEmpty {
		return ImportResult{}, errors.New("declared import target is no longer empty")
	}
	if err := requireDirectoryIdentity(transactionFD, "payload", journal.PayloadDevice, journal.PayloadInode); err != nil {
		return ImportResult{}, errors.New("private import staging changed before publication")
	}
	journal.State = "swapping"
	if err := importOps.writeJournal(transactionFD, journal); err != nil {
		return ImportResult{}, errors.New("could not persist portable import publication intent")
	}
	if err := importOps.renameAt(transactionFD, "payload", parentFD, leaf, unix.RENAME_EXCHANGE); err != nil {
		return ImportResult{}, errors.New("could not atomically publish imported app data")
	}
	exchangeDone = true
	if err := importOps.syncDirectory(parentFD); err != nil {
		return ImportResult{}, errors.New("import exchange needs recovery; preserve both trees and run --recover-import")
	}
	if err := importOps.syncDirectory(transactionFD); err != nil {
		return ImportResult{}, errors.New("import exchange needs recovery; preserve both trees and run --recover-import")
	}
	if err := requireDirectoryIdentity(parentFD, leaf, journal.PayloadDevice, journal.PayloadInode); err != nil {
		return ImportResult{}, errors.New("import exchange identity is ambiguous; preserve both trees for --recover-import")
	}
	if err := requireDirectoryIdentity(transactionFD, "payload", uint64(target.Dev), target.Ino); err != nil {
		return ImportResult{}, errors.New("import exchange identity is ambiguous; preserve both trees for --recover-import")
	}
	if err := verifyPortableImportEmptyDirectory(transactionFD, "payload", uint64(target.Dev), target.Ino, int(target.Uid), int(target.Gid), target.Mode&0o777); err != nil {
		return ImportResult{}, errors.New("original empty target changed during import; preserve both trees for --recover-import")
	}
	if err := m.requireInactiveServices(ctx); err != nil {
		return ImportResult{}, errors.New("import exchange needs recovery after HomeOS service state changed")
	}
	if err := requireExportComposeStopped(ctx, m, appManifest); err != nil {
		return ImportResult{}, errors.New("import exchange needs recovery after app service state changed")
	}
	if err := m.requireNoRunningAttachment(ctx, volume.name); err != nil {
		return ImportResult{}, errors.New("import exchange needs recovery after volume attachment state changed")
	}
	journal.State = "committed"
	if err := importOps.writeJournal(transactionFD, journal); err != nil {
		return ImportResult{}, errors.New("import exchange is not durably committed; run --recover-import")
	}
	if err := importOps.removeTree(transactionFD, "payload", uint64(target.Dev), target.Ino); err != nil {
		return ImportResult{}, errors.New("import committed but old empty-target cleanup needs --recover-import")
	}
	if err := importOps.syncDirectory(transactionFD); err != nil {
		return ImportResult{}, errors.New("import committed but cleanup sync needs --recover-import")
	}
	if err := importOps.removeTree(volumesFD, transactionName, uint64(transactionStat.Dev), transactionStat.Ino); err != nil {
		return ImportResult{}, errors.New("import committed but transaction cleanup needs --recover-import")
	}
	if err := importOps.syncDirectory(volumesFD); err != nil {
		transactionLive = false
		return ImportResult{}, errors.New("import committed but Docker volume directory sync failed")
	}
	transactionLive = false
	return ImportResult{AppID: appID, ExportName: exportName, Entries: report.Entries, DataBytes: report.DataBytes, ArchiveBytes: archiveBytes}, nil
}

func cleanupUnpublishedPortableImport(volumesFD int, transactionName string, transactionDevice, transactionInode uint64, targetParentFD int, targetLeaf string, targetDevice, targetInode uint64, targetUID, targetGID uint32, targetMode uint32, operations portableImportFilesystemOperations) error {
	if err := verifyPortableImportEmptyDirectory(targetParentFD, targetLeaf, targetDevice, targetInode, int(targetUID), int(targetGID), targetMode); err != nil {
		return err
	}
	if err := operations.removeTree(volumesFD, transactionName, transactionDevice, transactionInode); err != nil {
		return err
	}
	return operations.syncDirectory(volumesFD)
}

func requireVolatileRun() error {
	fd, err := openAbsoluteDirectory("/run")
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var stat unix.Stat_t
	var filesystem unix.Statfs_t
	if err := unix.Fstat(fd, &stat); err != nil || stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Uid != 0 {
		return errors.New("/run directory is not root-owned")
	}
	if err := unix.Fstatfs(fd, &filesystem); err != nil || uint64(filesystem.Type) != 0x01021994 {
		return errors.New("/run is not tmpfs")
	}
	return nil
}

func openPortableInput(path string) (int, unix.Stat_t, error) {
	var zero unix.Stat_t
	parentFD, err := openAbsoluteDirectory(filepath.Dir(path))
	if err != nil {
		return -1, zero, err
	}
	defer unix.Close(parentFD)
	fd, err := unix.Openat(parentFD, filepath.Base(path), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return -1, zero, err
	}
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Uid != 0 || stat.Mode&0o7777 != 0o600 || stat.Nlink != 1 || stat.Size <= 0 || stat.Size > DefaultMaxArchiveBytes+(1<<20) {
		unix.Close(fd)
		return -1, zero, errors.New("portable import source must be a bounded root-owned mode-0600 regular file")
	}
	return fd, stat, nil
}

func normalizePortableArchive(path string, limit int64) (int, portableExportManifest, error) {
	var metadata portableExportManifest
	input, err := os.Open(path)
	if err != nil {
		return -1, metadata, err
	}
	defer input.Close()
	reader := tar.NewReader(input)
	header, err := reader.Next()
	if err != nil || header.Name != "homeos-export.json" || (header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeRegA) || header.Size <= 0 || header.Size > 64<<10 || header.Mode != 0o600 || header.Uid != 0 || header.Gid != 0 {
		return -1, metadata, errors.New("portable metadata entry is missing or invalid")
	}
	data, err := io.ReadAll(io.LimitReader(reader, (64<<10)+1))
	if err != nil || int64(len(data)) != header.Size || len(data) > 64<<10 {
		return -1, metadata, errors.New("portable metadata size is invalid")
	}
	if err := manifest.ValidateJSON(data); err != nil {
		return -1, metadata, errors.New("portable metadata JSON is invalid")
	}
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&metadata); err != nil {
		return -1, metadata, err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return -1, metadata, errors.New("portable metadata contains trailing data")
	}
	stage, err := os.CreateTemp("/run", "homeos-portable-import-tar-")
	if err != nil {
		return -1, metadata, err
	}
	stagePath := stage.Name()
	defer os.Remove(stagePath)
	if err := stage.Chmod(0o600); err != nil {
		stage.Close()
		return -1, metadata, err
	}
	writer := tar.NewWriter(stage)
	var written int64
	entries := 0
	for {
		next, nextErr := reader.Next()
		if nextErr == io.EOF {
			break
		}
		if nextErr != nil {
			writer.Close()
			stage.Close()
			return -1, metadata, nextErr
		}
		entries++
		if entries > DefaultMaxEntries || next.Size < 0 || next.Size > limit-written {
			writer.Close()
			stage.Close()
			return -1, metadata, errors.New("portable archive exceeds its size limit")
		}
		if next.Typeflag != tar.TypeDir && next.Typeflag != tar.TypeReg && next.Typeflag != tar.TypeRegA && next.Typeflag != tar.TypeSymlink {
			writer.Close()
			stage.Close()
			return -1, metadata, errors.New("portable archive contains a special or unsupported member")
		}
		if next.Typeflag == tar.TypeSymlink && !volumearchive.SafePortableSymlink(next.Name, next.Linkname) {
			writer.Close()
			stage.Close()
			return -1, metadata, errors.New("portable archive symlink escapes its selected subtree")
		}
		if err := writer.WriteHeader(next); err != nil {
			writer.Close()
			stage.Close()
			return -1, metadata, err
		}
		n, copyErr := io.CopyN(writer, reader, next.Size)
		if copyErr != nil || n != next.Size {
			writer.Close()
			stage.Close()
			return -1, metadata, errors.New("portable archive member is truncated")
		}
		written += n
	}
	if err := writer.Close(); err != nil {
		stage.Close()
		return -1, metadata, err
	}
	if err := stage.Sync(); err != nil {
		stage.Close()
		return -1, metadata, err
	}
	if err := stage.Close(); err != nil {
		return -1, metadata, err
	}
	fd, err := unix.Open(stagePath, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return -1, metadata, err
	}
	return fd, metadata, nil
}

func openPortableTarget(volumeRoot, subpath string) (int, string, error) {
	if subpath == "" || filepath.IsAbs(subpath) || filepath.ToSlash(filepath.Clean(filepath.FromSlash(subpath))) != subpath || strings.Contains(subpath, `\`) {
		return -1, "", errors.New("unsafe target subpath")
	}
	rootFD, err := openAbsoluteDirectory(volumeRoot)
	if err != nil {
		return -1, "", err
	}
	parts := strings.Split(subpath, "/")
	for _, component := range parts[:len(parts)-1] {
		if component == "" || component == "." || component == ".." {
			unix.Close(rootFD)
			return -1, "", errors.New("unsafe target component")
		}
		next, openErr := unix.Openat(rootFD, component, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		unix.Close(rootFD)
		if openErr != nil {
			return -1, "", openErr
		}
		rootFD = next
	}
	leaf := parts[len(parts)-1]
	if leaf == "" || leaf == "." || leaf == ".." {
		unix.Close(rootFD)
		return -1, "", errors.New("unsafe target leaf")
	}
	return rootFD, leaf, nil
}

func directoryIsEmpty(fd int) (bool, error) {
	dup, err := unix.Openat(fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return false, err
	}
	dir := os.NewFile(uintptr(dup), "portable-import-target")
	entries, readErr := dir.ReadDir(1)
	closeErr := dir.Close()
	if errors.Is(readErr, io.EOF) {
		readErr = nil
	}
	return len(entries) == 0, errors.Join(readErr, closeErr)
}
