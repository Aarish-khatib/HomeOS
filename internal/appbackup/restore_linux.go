//go:build linux

package appbackup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"filippo.io/age"
	"golang.org/x/sys/unix"

	"homeos/internal/manifest"
	"homeos/internal/store"
	"homeos/internal/volumearchive"
)

const restoreSpaceReserve = uint64(16 << 20)

type restoreJournal struct {
	SchemaVersion int                    `json:"schemaVersion"`
	ID            string                 `json:"id"`
	AppID         string                 `json:"appId"`
	AppDigest     string                 `json:"appDigest"`
	BackupDigest  string                 `json:"backupDigest"`
	State         string                 `json:"state"`
	CreatedAt     time.Time              `json:"createdAt"`
	Volumes       []restoreJournalVolume `json:"volumes"`
}

type restoreJournalVolume struct {
	Name          string   `json:"name"`
	DataName      string   `json:"dataName"`
	ContainerPath []string `json:"containerPaths"`
	Archive       string   `json:"archive"`
	ArchiveSHA256 string   `json:"archiveSha256"`
	Phase         string   `json:"phase"`
	OldDevice     uint64   `json:"oldDevice"`
	OldInode      uint64   `json:"oldInode"`
	StageDevice   uint64   `json:"stageDevice"`
	StageInode    uint64   `json:"stageInode"`
	RootUID       int      `json:"rootUid"`
	RootGID       int      `json:"rootGid"`
	RootMode      uint32   `json:"rootMode"`
}

type restoreTarget struct {
	journal restoreJournalVolume
	parent  int
	oldStat unix.Stat_t
}

// restoreFilesystemOperations keeps the live rename and directory-sync
// boundaries replaceable in package tests. A zero value uses direct Linux
// syscalls; production callers cannot configure these operations.
type restoreFilesystemOperations struct {
	renameAt       func(int, string, int, string, uint) error
	syncParents    func(int, int) error
	syncDirectory  func(int) error
	syncFile       func(*os.File) error
	copyStream     func(io.Writer, io.Reader) (int64, error)
	extractArchive func(int, int, volumearchive.RootMetadata, volumearchive.Limits) (volumearchive.Report, error)
	writeJournal   func(int, restoreJournal) error
}

func (operations restoreFilesystemOperations) withDefaults() restoreFilesystemOperations {
	if operations.renameAt == nil {
		operations.renameAt = func(oldDirFD int, oldPath string, newDirFD int, newPath string, flags uint) error {
			return unix.Renameat2(oldDirFD, oldPath, newDirFD, newPath, flags)
		}
	}
	if operations.syncParents == nil {
		operations.syncParents = syncRenameParents
	}
	if operations.syncDirectory == nil {
		operations.syncDirectory = unix.Fsync
	}
	if operations.syncFile == nil {
		operations.syncFile = (*os.File).Sync
	}
	if operations.copyStream == nil {
		operations.copyStream = io.Copy
	}
	if operations.extractArchive == nil {
		operations.extractArchive = volumearchive.Extract
	}
	if operations.writeJournal == nil {
		operations.writeJournal = writeRestoreJournal
	}
	return operations
}

// Restore restores one schema-version-2 backup while retaining each original
// volume tree until a durable all-volumes commit record has been written.
func (m Manager) Restore(ctx context.Context, backupDirectory, confirmAppID string) error {
	restoreOps := m.restoreOps.withDefaults()
	if err := m.requireRoot(); err != nil {
		return err
	}
	if err := validateAbsolutePath(backupDirectory); err != nil {
		return fmt.Errorf("invalid backup directory: %w", err)
	}
	if !safeBackupComponent(confirmAppID) {
		return errors.New("restore requires an explicit valid app ID confirmation")
	}
	backupFD, err := OpenDirectory(backupDirectory)
	if err != nil {
		return fmt.Errorf("open backup directory without following symlinks: %w", err)
	}
	defer unix.Close(backupFD)
	var identities []age.Identity
	if m.IdentityFile != "" {
		identities, err = loadIdentitiesFile(m.IdentityFile)
		if err != nil {
			return err
		}
	}
	verification, backup, archives, err := verifyBackupDirectoryFD(backupFD, identities, m.TrustedKeys)
	if err != nil {
		return fmt.Errorf("verify complete app backup: %w", err)
	}
	defer closeVerifiedArchives(archives)
	if m.RequireSignedBackups && !verification.CreatorAuthenticated && !m.AllowUnsignedLegacy {
		return errors.New("legacy backup has no creator signature; pass the explicit legacy-restore confirmation to continue")
	}
	if backup.SchemaVersion == 1 {
		return errors.New("schema-version-1 backups cannot be restored because source ownership metadata was not recorded")
	}
	if backup.AppID != confirmAppID {
		return errors.New("confirmed app ID does not match the backup app ID")
	}
	if err := m.requireInactiveServices(ctx); err != nil {
		return err
	}
	app, appManifest, err := m.loadBackupTargetApp(ctx, backup.AppID, backup.AppDigest)
	if err != nil {
		return err
	}
	if err := m.requireComposeStoppedOrEmpty(ctx, appManifest); err != nil {
		return err
	}
	dockerRoot, err := m.dockerRoot(ctx)
	if err != nil {
		return err
	}
	targets, err := m.openRestoreTargets(ctx, appManifest, backup, dockerRoot)
	if err != nil {
		return err
	}
	defer closeRestoreTargets(targets)
	if len(targets) != len(backup.Volumes) {
		return errors.New("backup and current app volume sets do not match")
	}
	volumesPath := filepath.Join(dockerRoot, "volumes")
	volumesFD, err := OpenProtectedDirectory(volumesPath)
	if err != nil {
		return fmt.Errorf("open protected Docker volumes directory: %w", err)
	}
	defer unix.Close(volumesFD)
	lockFD, err := acquireRestoreLock(volumesFD)
	if err != nil {
		return err
	}
	defer unix.Close(lockFD)
	var volumesStat unix.Stat_t
	if err := unix.Fstat(volumesFD, &volumesStat); err != nil {
		return fmt.Errorf("inspect Docker volumes directory: %w", err)
	}
	for _, target := range targets {
		if target.oldStat.Dev != volumesStat.Dev {
			return errors.New("restore requires every Docker volume and transaction directory on the same filesystem")
		}
	}
	if err := ensureNoConflictingVolumeTransactions(volumesFD); err != nil {
		return err
	}
	if err := checkRestoreSpace(volumesFD, verification); err != nil {
		return err
	}
	id, err := randomToken(16)
	if err != nil {
		return err
	}
	transactionName := ".homeos-apprestore-" + id
	if err := unix.Mkdirat(volumesFD, transactionName, 0o700); err != nil {
		return fmt.Errorf("create private restore transaction directory: %w", err)
	}
	if err := restoreOps.syncDirectory(volumesFD); err != nil {
		_ = unix.Unlinkat(volumesFD, transactionName, unix.AT_REMOVEDIR)
		return fmt.Errorf("sync Docker volumes directory after transaction creation: %w", err)
	}
	transactionFD, err := unix.Openat(volumesFD, transactionName, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("open restore transaction directory: %w", err)
	}
	transactionLive := false
	defer func() {
		if transactionLive {
			// Preserve a journaled transaction for the explicit recovery command.
			_ = unix.Close(transactionFD)
			return
		}
		if stat, statErr := directoryStat(transactionFD); statErr == nil {
			_ = removeTreeAtExpected(volumesFD, transactionName, uint64(stat.Dev), stat.Ino)
		}
		_ = unix.Close(transactionFD)
	}()

	manifestDigest := sha256.Sum256(mustJSON(backup))
	journal := restoreJournal{SchemaVersion: 1, ID: id, AppID: backup.AppID, AppDigest: backup.AppDigest,
		BackupDigest: hex.EncodeToString(manifestDigest[:]), State: "staging", CreatedAt: time.Now().UTC(),
		Volumes: make([]restoreJournalVolume, len(targets))}
	for index, target := range targets {
		journal.Volumes[index] = target.journal
	}
	if err := restoreOps.writeJournal(transactionFD, journal); err != nil {
		return fmt.Errorf("write initial restore journal: %w", err)
	}
	transactionLive = true

	rollbackOnError := func(cause error) error {
		if rollbackErr := rollbackRestore(transactionFD, volumesFD, transactionName, &journal, targets, restoreOps); rollbackErr != nil {
			transactionLive = true
			return errors.Join(cause, fmt.Errorf("restore rollback requires recovery: %w", rollbackErr))
		}
		transactionLive = false
		return cause
	}
	for index := range targets {
		target := &targets[index]
		stageName := restoreStageName(target.journal.DataName)
		if err := unix.Mkdirat(transactionFD, stageName, 0o700); err != nil {
			return rollbackOnError(fmt.Errorf("create staged volume tree: %w", err))
		}
		stageFD, err := unix.Openat(transactionFD, stageName, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if err != nil {
			return rollbackOnError(fmt.Errorf("open staged volume tree: %w", err))
		}
		var stageStat unix.Stat_t
		if err := unix.Fstat(stageFD, &stageStat); err != nil {
			unix.Close(stageFD)
			return rollbackOnError(fmt.Errorf("inspect staged volume tree: %w", err))
		}
		journal.Volumes[index].StageDevice, journal.Volumes[index].StageInode = uint64(stageStat.Dev), stageStat.Ino
		journal.Volumes[index].Phase = "staging"
		if err := restoreOps.writeJournal(transactionFD, journal); err != nil {
			unix.Close(stageFD)
			return rollbackOnError(fmt.Errorf("journal staged volume identity: %w", err))
		}
		record := backup.Volumes[index]
		archive := archives[record.Archive]
		limits := volumearchive.Limits{MaxEntries: DefaultMaxEntries, MaxFileBytes: DefaultMaxArchiveBytes,
			MaxTotalBytes: DefaultMaxArchiveBytes, MaxArchiveBytes: DefaultMaxArchiveBytes, MaxPathBytes: DefaultMaxPathBytes}
		var snapshotFD int
		var snapshotStat unix.Stat_t
		var snapshotErr error
		verifiedRecord := record
		if backupIsEncrypted(backup) {
			snapshotFD, snapshotStat, snapshotErr = decryptVerifiedArchive(transactionFD, archive.fd, archive.stat, &verifiedRecord, identities, restoreOps)
			verifiedRecord.CiphertextBytes = 0
		} else {
			snapshotFD, snapshotStat, snapshotErr = copyVerifiedArchive(transactionFD, archive.fd, archive.stat, record, restoreOps)
		}
		report, extractErr := volumearchive.Report{}, snapshotErr
		if extractErr == nil {
			report, extractErr = restoreOps.extractArchive(snapshotFD, stageFD, volumearchive.RootMetadata{
				UID: record.RootUID, GID: record.RootGID, Mode: record.RootMode,
			}, limits)
		}
		if extractErr == nil && (report.Entries != record.Entries || report.DataBytes != record.DataBytes) {
			extractErr = errors.New("staged entry counts do not match the verified backup manifest")
		}
		if extractErr == nil {
			extractErr = recheckVerifiedArchive(snapshotFD, snapshotStat, verifiedRecord)
		}
		if snapshotFD >= 0 {
			if closeErr := unix.Close(snapshotFD); extractErr == nil {
				extractErr = closeErr
			}
		}
		if snapshotErr == nil {
			if unlinkErr := unix.Unlinkat(transactionFD, restoreArchiveCopyName(record.DataName), 0); extractErr == nil {
				extractErr = unlinkErr
			}
			if extractErr == nil {
				extractErr = restoreOps.syncDirectory(transactionFD)
			}
		}
		if extractErr == nil {
			extractErr = restoreOps.syncDirectory(transactionFD)
		}
		if extractErr == nil {
			journal.Volumes[index].Phase = "staged"
			extractErr = restoreOps.writeJournal(transactionFD, journal)
		}
		closeErr := unix.Close(stageFD)
		if extractErr != nil || closeErr != nil {
			return rollbackOnError(errors.Join(fmt.Errorf("stage volume %q: %w", record.Name, extractErr), closeErr))
		}
	}
	if err := m.requireInactiveServices(ctx); err != nil {
		return rollbackOnError(err)
	}
	if err := m.requireComposeStoppedOrEmpty(ctx, appManifest); err != nil {
		return rollbackOnError(fmt.Errorf("app state changed during restore staging: %w", err))
	}
	for _, target := range targets {
		if err := m.requireNoRunningAttachment(ctx, target.journal.Name); err != nil {
			return rollbackOnError(fmt.Errorf("volume attachment changed during restore staging: %w", err))
		}
	}
	journal.State = "swapping"
	if err := restoreOps.writeJournal(transactionFD, journal); err != nil {
		return rollbackOnError(fmt.Errorf("journal restore swap phase: %w", err))
	}
	for index := range targets {
		journal.Volumes[index].Phase = "moving-old"
		if err := restoreOps.writeJournal(transactionFD, journal); err != nil {
			return rollbackOnError(fmt.Errorf("journal original volume move: %w", err))
		}
		oldName := restoreOldName(targets[index].journal.DataName)
		if err := requireDirectoryIdentity(targets[index].parent, "_data", journal.Volumes[index].OldDevice, journal.Volumes[index].OldInode); err != nil {
			return rollbackOnError(fmt.Errorf("current volume %q changed before swap: %w", targets[index].journal.Name, err))
		}
		if err := restoreOps.renameAt(targets[index].parent, "_data", transactionFD, oldName, unix.RENAME_NOREPLACE); err != nil {
			return rollbackOnError(fmt.Errorf("move original volume %q into transaction: %w", targets[index].journal.Name, err))
		}
		if err := restoreOps.syncParents(targets[index].parent, transactionFD); err != nil {
			return rollbackOnError(fmt.Errorf("sync original volume move: %w", err))
		}
		if err := requireDirectoryIdentity(transactionFD, oldName, journal.Volumes[index].OldDevice, journal.Volumes[index].OldInode); err != nil {
			return rollbackOnError(fmt.Errorf("retained original volume %q changed during swap: %w", targets[index].journal.Name, err))
		}
		journal.Volumes[index].Phase = "old-moved"
		if err := restoreOps.writeJournal(transactionFD, journal); err != nil {
			return rollbackOnError(fmt.Errorf("journal original volume move completion: %w", err))
		}
		stageName := restoreStageName(targets[index].journal.DataName)
		journal.Volumes[index].Phase = "moving-new"
		if err := restoreOps.writeJournal(transactionFD, journal); err != nil {
			return rollbackOnError(fmt.Errorf("journal restored volume move intent: %w", err))
		}
		if err := requireDirectoryIdentity(transactionFD, stageName, journal.Volumes[index].StageDevice, journal.Volumes[index].StageInode); err != nil {
			return rollbackOnError(fmt.Errorf("staged volume %q changed before publication: %w", targets[index].journal.Name, err))
		}
		if err := restoreOps.renameAt(transactionFD, stageName, targets[index].parent, "_data", unix.RENAME_NOREPLACE); err != nil {
			return rollbackOnError(fmt.Errorf("publish restored volume %q: %w", targets[index].journal.Name, err))
		}
		if err := restoreOps.syncParents(transactionFD, targets[index].parent); err != nil {
			return rollbackOnError(fmt.Errorf("sync restored volume publication: %w", err))
		}
		if err := requireDirectoryIdentity(targets[index].parent, "_data", journal.Volumes[index].StageDevice, journal.Volumes[index].StageInode); err != nil {
			return rollbackOnError(fmt.Errorf("published volume %q changed during swap: %w", targets[index].journal.Name, err))
		}
		journal.Volumes[index].Phase = "new-moved"
		if err := restoreOps.writeJournal(transactionFD, journal); err != nil {
			return rollbackOnError(fmt.Errorf("journal restored volume publication: %w", err))
		}
	}
	if err := m.requireInactiveServices(ctx); err != nil {
		return rollbackOnError(err)
	}
	if err := m.requireComposeStoppedOrEmpty(ctx, appManifest); err != nil {
		return rollbackOnError(fmt.Errorf("app state changed before restore commit: %w", err))
	}
	for _, target := range targets {
		if err := m.requireNoRunningAttachment(ctx, target.journal.Name); err != nil {
			return rollbackOnError(fmt.Errorf("volume attachment changed before restore commit: %w", err))
		}
	}
	journal.State = "committed"
	rollbackIntentDurable, commitErr := persistCommitOrRollbackIntent(&journal, func() error {
		return restoreOps.writeJournal(transactionFD, journal)
	})
	if commitErr != nil {
		if !rollbackIntentDurable {
			transactionLive = true
			return fmt.Errorf("%w; rollback intent could not be durably recorded, so the transaction is preserved for recovery", commitErr)
		}
		return rollbackOnError(commitErr)
	}
	if err := cleanupCommittedRestore(transactionFD, volumesFD, transactionName, journal, targets); err != nil {
		transactionLive = true
		return fmt.Errorf("restore committed but old-volume cleanup needs recovery: %w", err)
	}
	transactionLive = false
	_ = app
	return nil
}

func (m Manager) requireRoot() error {
	getUID := m.EffectiveUID
	if getUID == nil {
		getUID = unix.Geteuid
	}
	if getUID() != 0 {
		return errors.New("app volume restore must run as root")
	}
	if m.Apps == nil || m.Executor == nil || m.ComposeBin == "" || m.ProjectRoot == "" {
		return errors.New("app restore dependencies are incomplete")
	}
	return nil
}

func (m Manager) loadBackupTargetApp(ctx context.Context, appID, digest string) (store.App, manifest.Manifest, error) {
	app, err := m.Apps.GetApp(ctx, appID)
	if err != nil {
		return store.App{}, manifest.Manifest{}, fmt.Errorf("load restore target app: %w", err)
	}
	if app.ID != appID || app.State != "stopped" || app.Digest != digest {
		return store.App{}, manifest.Manifest{}, errors.New("restore requires the exact matching app version to be installed and stopped")
	}
	appManifest, err := manifest.Parse(app.Manifest)
	if err != nil || appManifest.AppID != appID {
		return store.App{}, manifest.Manifest{}, errors.New("stored restore target manifest is invalid")
	}
	computedDigest, err := appManifest.Digest()
	if err != nil || computedDigest != app.Digest {
		return store.App{}, manifest.Manifest{}, errors.New("stored restore target digest does not match its manifest")
	}
	return app, appManifest, nil
}

func (m Manager) openRestoreTargets(ctx context.Context, app manifest.Manifest, backup backupManifest, dockerRoot string) ([]restoreTarget, error) {
	specs, err := volumeSpecs(app, 128)
	if err != nil {
		return nil, err
	}
	if len(specs) != len(backup.Volumes) {
		return nil, errors.New("backup volume set does not match the stored app manifest")
	}
	backupByDataName := make(map[string]volumeRecord, len(backup.Volumes))
	for _, volume := range backup.Volumes {
		backupByDataName[volume.DataName] = volume
	}
	targets := make([]restoreTarget, 0, len(specs))
	closeTargets := func() { closeRestoreTargets(targets) }
	for _, spec := range specs {
		record, exists := backupByDataName[spec.dataName]
		if !exists || record.Name != spec.name || !sameStrings(record.ContainerPath, spec.paths) {
			closeTargets()
			return nil, fmt.Errorf("backup volume %q does not match the current app manifest", spec.name)
		}
		inspected, err := m.inspectVolume(ctx, spec.name)
		if err != nil {
			closeTargets()
			return nil, err
		}
		mountpoint, err := verifyVolume(dockerRoot, app.AppID, spec, inspected)
		if err != nil {
			closeTargets()
			return nil, fmt.Errorf("verify restore volume %s: %w", spec.name, err)
		}
		if err := m.requireNoRunningAttachment(ctx, spec.name); err != nil {
			closeTargets()
			return nil, err
		}
		parentPath := filepath.Dir(mountpoint)
		parentFD, err := openAbsoluteDirectory(parentPath)
		if err != nil {
			closeTargets()
			return nil, fmt.Errorf("open volume parent without following symlinks: %w", err)
		}
		var parentStat, dataStat unix.Stat_t
		if err := unix.Fstat(parentFD, &parentStat); err != nil || parentStat.Mode&unix.S_IFMT != unix.S_IFDIR || parentStat.Uid != 0 || parentStat.Mode&0o022 != 0 {
			unix.Close(parentFD)
			closeTargets()
			return nil, fmt.Errorf("volume parent for %s is not a protected root-owned directory", spec.name)
		}
		dataFD, err := unix.Openat(parentFD, "_data", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if err != nil {
			unix.Close(parentFD)
			closeTargets()
			return nil, fmt.Errorf("open current volume data directory %s without following symlinks: %w", spec.name, err)
		}
		statErr := unix.Fstat(dataFD, &dataStat)
		unix.Close(dataFD)
		if statErr != nil || dataStat.Mode&unix.S_IFMT != unix.S_IFDIR || dataStat.Dev != parentStat.Dev {
			unix.Close(parentFD)
			closeTargets()
			return nil, fmt.Errorf("current volume data directory %s is not a same-filesystem directory", spec.name)
		}
		targets = append(targets, restoreTarget{journal: restoreJournalVolume{
			Name: spec.name, DataName: spec.dataName, ContainerPath: append([]string(nil), spec.paths...),
			Archive: record.Archive, ArchiveSHA256: record.SHA256, Phase: "planned",
			OldDevice: uint64(dataStat.Dev), OldInode: dataStat.Ino,
			RootUID: record.RootUID, RootGID: record.RootGID, RootMode: record.RootMode,
		}, parent: parentFD, oldStat: dataStat})
	}
	return targets, nil
}

func closeRestoreTargets(targets []restoreTarget) {
	for _, target := range targets {
		if target.parent >= 0 {
			_ = unix.Close(target.parent)
		}
	}
}

func checkRestoreSpace(volumesFD int, verification Verification) error {
	if verification.DataBytes < 0 || verification.Entries < 0 || verification.ArchiveBytes < 0 {
		return errors.New("verified backup size metadata is invalid")
	}
	data := uint64(verification.DataBytes)
	entries := uint64(verification.Entries)
	if entries > (^uint64(0)-restoreSpaceReserve)/4096 {
		return errors.New("restore disk-space calculation overflowed")
	}
	metadata := entries * 4096
	maximum := ^uint64(0)
	if data > maximum-metadata {
		return errors.New("restore disk-space calculation overflowed")
	}
	dataAndMetadata := data + metadata
	archives := uint64(verification.ArchiveBytes)
	if archives > maximum-dataAndMetadata || restoreSpaceReserve > maximum-dataAndMetadata-archives {
		return errors.New("restore disk-space calculation overflowed")
	}
	required := dataAndMetadata + archives + restoreSpaceReserve
	var statfs unix.Statfs_t
	if err := unix.Fstatfs(volumesFD, &statfs); err != nil {
		return fmt.Errorf("check Docker volume filesystem capacity: %w", err)
	}
	if statfs.Bavail < 0 || statfs.Bsize <= 0 {
		return errors.New("filesystem returned invalid free-space metadata")
	}
	available := uint64(statfs.Bavail) * uint64(statfs.Bsize)
	if statfs.Bsize > 0 && available/uint64(statfs.Bsize) != uint64(statfs.Bavail) {
		return errors.New("available disk-space calculation overflowed")
	}
	if available < required {
		return fmt.Errorf("restore requires at least %d free bytes on the Docker volume filesystem", required)
	}
	return nil
}

func sameStrings(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func restoreStageName(dataName string) string       { return "stage-" + dataName }
func restoreOldName(dataName string) string         { return "old-" + dataName }
func restoreArchiveCopyName(dataName string) string { return "archive-" + dataName + ".tar" }

func mustJSON(value any) []byte {
	data, _ := json.Marshal(value)
	return data
}

func recheckVerifiedArchive(fd int, before unix.Stat_t, volume volumeRecord) error {
	if _, err := unix.Seek(fd, 0, io.SeekStart); err != nil {
		return fmt.Errorf("rewind restored archive for integrity recheck: %w", err)
	}
	hasher := sha256.New()
	n, err := io.CopyN(hasher, unixFDReader{fd: fd}, before.Size)
	var after unix.Stat_t
	statErr := unix.Fstat(fd, &after)
	if err != nil || n != before.Size || statErr != nil || !sameObjectStat(&before, &after) || hex.EncodeToString(hasher.Sum(nil)) != volume.SHA256 {
		return errors.New("opened backup archive changed or failed its SHA-256 recheck during restore")
	}
	return nil
}

func decryptVerifiedArchive(transactionFD, sourceFD int, sourceBefore unix.Stat_t, volume *volumeRecord, identities []age.Identity, injected ...restoreFilesystemOperations) (int, unix.Stat_t, error) {
	operations := restoreFilesystemOperations{}.withDefaults()
	if len(injected) > 0 {
		operations = injected[0].withDefaults()
	}
	var empty unix.Stat_t
	if len(identities) == 0 {
		return -1, empty, errors.New("encrypted backup restore requires an age identity")
	}
	var sourceNow unix.Stat_t
	if err := unix.Fstat(sourceFD, &sourceNow); err != nil || !sameObjectStat(&sourceBefore, &sourceNow) || sourceNow.Size != volume.CiphertextBytes {
		return -1, empty, errors.New("verified encrypted archive changed before decryption")
	}
	if _, err := unix.Seek(sourceFD, 0, io.SeekStart); err != nil {
		return -1, empty, fmt.Errorf("rewind encrypted archive: %w", err)
	}
	reader, err := age.Decrypt(unixFDReader{fd: sourceFD}, identities...)
	if err != nil {
		return -1, empty, errors.New("decrypt volume archive with the supplied age identity")
	}
	name := restoreArchiveCopyName(volume.DataName)
	destinationFD, err := unix.Openat(transactionFD, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return -1, empty, fmt.Errorf("create private decrypted archive snapshot: %w", err)
	}
	file := os.NewFile(uintptr(destinationFD), name)
	hasher := sha256.New()
	copied, copyErr := operations.copyStream(io.MultiWriter(file, hasher), io.LimitReader(reader, volume.ArchiveBytes+1))
	if copyErr == nil && copied == volume.ArchiveBytes {
		_, copyErr = io.Copy(io.Discard, reader)
	}
	syncErr := operations.syncFile(file)
	closeErr := file.Close()
	if copyErr != nil || syncErr != nil || closeErr != nil || copied != volume.ArchiveBytes {
		_ = unix.Unlinkat(transactionFD, name, 0)
		_ = operations.syncDirectory(transactionFD)
		return -1, empty, errors.Join(errors.New("decrypted archive failed authentication or exact-size check"), copyErr, syncErr, closeErr)
	}
	digest := hex.EncodeToString(hasher.Sum(nil))
	var sourceAfter unix.Stat_t
	if digest == "" || unix.Fstat(sourceFD, &sourceAfter) != nil || !sameObjectStat(&sourceBefore, &sourceAfter) {
		_ = unix.Unlinkat(transactionFD, name, 0)
		_ = operations.syncDirectory(transactionFD)
		return -1, empty, errors.New("encrypted source changed during decryption")
	}
	// The encrypted manifest digest authenticates ciphertext; use the plaintext
	// digest only for the private transaction copy's subsequent integrity check.
	volume.SHA256 = digest
	if err := operations.syncDirectory(transactionFD); err != nil {
		_ = unix.Unlinkat(transactionFD, name, 0)
		_ = operations.syncDirectory(transactionFD)
		return -1, empty, fmt.Errorf("sync decrypted archive snapshot directory: %w", err)
	}
	snapshotFD, err := unix.Openat(transactionFD, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return -1, empty, fmt.Errorf("open decrypted archive snapshot: %w", err)
	}
	var snapshotStat unix.Stat_t
	if err := unix.Fstat(snapshotFD, &snapshotStat); err != nil || snapshotStat.Mode&unix.S_IFMT != unix.S_IFREG || snapshotStat.Uid != 0 || snapshotStat.Mode&0o7777 != 0o600 || snapshotStat.Nlink != 1 || snapshotStat.Size != volume.ArchiveBytes {
		unix.Close(snapshotFD)
		return -1, empty, errors.New("decrypted archive snapshot is not a bounded root-owned regular file")
	}
	if _, err := unix.Seek(snapshotFD, 0, io.SeekStart); err != nil {
		unix.Close(snapshotFD)
		return -1, empty, err
	}
	return snapshotFD, snapshotStat, nil
}

func copyVerifiedArchive(transactionFD, sourceFD int, sourceBefore unix.Stat_t, volume volumeRecord, injected ...restoreFilesystemOperations) (int, unix.Stat_t, error) {
	operations := restoreFilesystemOperations{}.withDefaults()
	if len(injected) > 0 {
		operations = injected[0].withDefaults()
	}
	var empty unix.Stat_t
	name := restoreArchiveCopyName(volume.DataName)
	var sourceNow unix.Stat_t
	if err := unix.Fstat(sourceFD, &sourceNow); err != nil || !sameObjectStat(&sourceBefore, &sourceNow) || sourceNow.Size != volume.ArchiveBytes {
		return -1, empty, errors.New("verified archive changed before private snapshot copy")
	}
	if _, err := unix.Seek(sourceFD, 0, io.SeekStart); err != nil {
		return -1, empty, fmt.Errorf("rewind verified archive before snapshot copy: %w", err)
	}
	destinationFD, err := unix.Openat(transactionFD, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return -1, empty, fmt.Errorf("create private verified archive snapshot: %w", err)
	}
	file := os.NewFile(uintptr(destinationFD), name)
	hasher := sha256.New()
	copied, copyErr := operations.copyStream(io.MultiWriter(file, hasher), io.LimitReader(unixFDReader{fd: sourceFD}, volume.ArchiveBytes+1))
	syncErr := operations.syncFile(file)
	closeErr := file.Close()
	if copyErr != nil || syncErr != nil || closeErr != nil || copied != volume.ArchiveBytes || hex.EncodeToString(hasher.Sum(nil)) != volume.SHA256 {
		_ = unix.Unlinkat(transactionFD, name, 0)
		_ = operations.syncDirectory(transactionFD)
		return -1, empty, errors.Join(errors.New("private archive snapshot failed its exact-size or SHA-256 check"), copyErr, syncErr, closeErr)
	}
	if err := unix.Fstat(sourceFD, &sourceNow); err != nil || !sameObjectStat(&sourceBefore, &sourceNow) {
		_ = unix.Unlinkat(transactionFD, name, 0)
		_ = operations.syncDirectory(transactionFD)
		return -1, empty, errors.New("verified source archive changed while creating private snapshot")
	}
	if err := operations.syncDirectory(transactionFD); err != nil {
		_ = unix.Unlinkat(transactionFD, name, 0)
		_ = operations.syncDirectory(transactionFD)
		return -1, empty, fmt.Errorf("sync private archive snapshot directory: %w", err)
	}
	snapshotFD, err := unix.Openat(transactionFD, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return -1, empty, fmt.Errorf("open private archive snapshot: %w", err)
	}
	var snapshotStat unix.Stat_t
	if err := unix.Fstat(snapshotFD, &snapshotStat); err != nil || snapshotStat.Mode&unix.S_IFMT != unix.S_IFREG || snapshotStat.Uid != 0 || snapshotStat.Mode&0o7777 != 0o600 || snapshotStat.Nlink != 1 || snapshotStat.Size != volume.ArchiveBytes {
		unix.Close(snapshotFD)
		return -1, empty, errors.New("private archive snapshot is not a bounded root-owned regular file")
	}
	if _, err := unix.Seek(snapshotFD, 0, io.SeekStart); err != nil {
		unix.Close(snapshotFD)
		return -1, empty, err
	}
	return snapshotFD, snapshotStat, nil
}

type unixFDReader struct{ fd int }

func (r unixFDReader) Read(data []byte) (int, error) {
	n, err := unix.Read(r.fd, data)
	if err == nil && n == 0 {
		return 0, io.EOF
	}
	return n, err
}

func sameObjectStat(before, after *unix.Stat_t) bool {
	return before.Dev == after.Dev && before.Ino == after.Ino && before.Mode == after.Mode && before.Size == after.Size &&
		before.Mtim == after.Mtim && before.Ctim == after.Ctim
}

func syncRenameParents(sourceFD, destinationFD int) error {
	return errors.Join(unix.Fsync(sourceFD), unix.Fsync(destinationFD))
}

type restoreJournalOperations struct {
	writeFile func(*os.File, []byte) (int, error)
	syncFile  func(*os.File) error
	closeFile func(*os.File) error
	rename    func(oldDirFD int, oldPath string, newDirFD int, newPath string) error
	syncDir   func(int) error
}

func writeRestoreJournal(transactionFD int, journal restoreJournal) error {
	return writeRestoreJournalWithOperations(transactionFD, journal, restoreJournalOperations{})
}

func writeRestoreJournalWithOperations(transactionFD int, journal restoreJournal, operations restoreJournalOperations) error {
	if err := validateRestoreJournal(journal, ".homeos-apprestore-"+journal.ID); err != nil {
		return err
	}
	data, err := json.Marshal(journal)
	if err != nil || len(data) > MaxManifestBytes {
		return errors.New("restore journal is invalid or exceeds its size limit")
	}
	if err := removeJournalTempIfPresent(transactionFD); err != nil {
		return err
	}
	fd, err := unix.Openat(transactionFD, "journal.next", unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return fmt.Errorf("create restore journal temporary file: %w", err)
	}
	file := os.NewFile(uintptr(fd), "restore-journal-next")
	writeFile := operations.writeFile
	if writeFile == nil {
		writeFile = func(file *os.File, data []byte) (int, error) { return file.Write(data) }
	}
	syncFile := operations.syncFile
	if syncFile == nil {
		syncFile = (*os.File).Sync
	}
	closeFile := operations.closeFile
	if closeFile == nil {
		closeFile = (*os.File).Close
	}
	n, writeErr := writeFile(file, data)
	if writeErr == nil && n != len(data) {
		writeErr = io.ErrShortWrite
	}
	syncErr := syncFile(file)
	closeErr := closeFile(file)
	if writeErr != nil || syncErr != nil || closeErr != nil {
		_ = unix.Unlinkat(transactionFD, "journal.next", 0)
		return errors.Join(writeErr, syncErr, closeErr)
	}
	rename := operations.rename
	if rename == nil {
		rename = unix.Renameat
	}
	if err := rename(transactionFD, "journal.next", transactionFD, "journal.json"); err != nil {
		return fmt.Errorf("publish restore journal atomically: %w", err)
	}
	syncDir := operations.syncDir
	if syncDir == nil {
		syncDir = unix.Fsync
	}
	if err := syncDir(transactionFD); err != nil {
		return fmt.Errorf("sync restore journal directory: %w", err)
	}
	return nil
}

func removeJournalTempIfPresent(transactionFD int) error {
	var stat unix.Stat_t
	if err := unix.Fstatat(transactionFD, "journal.next", &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Uid != 0 || stat.Mode&0o7777 != 0o600 || stat.Nlink != 1 {
		return errors.New("restore journal temporary path is not a private root-owned regular file")
	}
	if err := unix.Unlinkat(transactionFD, "journal.next", 0); err != nil {
		return err
	}
	return unix.Fsync(transactionFD)
}

func validateRestoreJournal(j restoreJournal, directoryName string) error {
	if j.SchemaVersion != 1 || len(j.ID) != 32 || directoryName != ".homeos-apprestore-"+j.ID || !safeBackupComponent(j.AppID) || !validAppDigest(j.AppDigest) || !validSHA256(j.BackupDigest) || j.CreatedAt.IsZero() || len(j.Volumes) == 0 || len(j.Volumes) > 128 {
		return errors.New("restore transaction journal identity or schema is invalid")
	}
	if j.State != "staging" && j.State != "swapping" && j.State != "rolling-back" && j.State != "committed" {
		return errors.New("restore transaction journal state is invalid")
	}
	seen := make(map[string]bool, len(j.Volumes))
	for _, volume := range j.Volumes {
		legacyArchive := volume.Archive == "volume-"+volume.DataName+".tar"
		encryptedArchive := len(volume.Archive) == len("volume-000.tar.age") && strings.HasPrefix(volume.Archive, "volume-") && strings.HasSuffix(volume.Archive, ".tar.age")
		if encryptedArchive {
			for _, digit := range volume.Archive[len("volume-") : len("volume-")+3] {
				if digit < '0' || digit > '9' {
					encryptedArchive = false
					break
				}
			}
		}
		if !safeBackupComponent(volume.DataName) || volume.Name != "homeos_"+j.AppID+"_"+volume.DataName || (!legacyArchive && !encryptedArchive) || !validSHA256(volume.ArchiveSHA256) || seen[volume.DataName] || len(volume.ContainerPath) == 0 {
			return errors.New("restore transaction journal volume record is invalid")
		}
		seen[volume.DataName] = true
		if volume.Phase != "planned" && volume.Phase != "staging" && volume.Phase != "staged" && volume.Phase != "moving-old" && volume.Phase != "old-moved" && volume.Phase != "moving-new" && volume.Phase != "new-moved" {
			return errors.New("restore transaction journal volume phase is invalid")
		}
		if volume.RootUID < 0 || volume.RootGID < 0 || uint64(volume.RootUID) > uint64(^uint32(0)) || uint64(volume.RootGID) > uint64(^uint32(0)) || volume.RootMode&^uint32(0o777) != 0 {
			return errors.New("restore transaction journal root metadata is invalid")
		}
		if volume.Phase != "planned" && (volume.OldInode == 0 || volume.StageInode == 0) {
			return errors.New("restore transaction journal is missing a recorded directory identity")
		}
	}
	return nil
}

func persistCommitOrRollbackIntent(journal *restoreJournal, persist func() error) (bool, error) {
	journal.State = "committed"
	if err := persist(); err == nil {
		return false, nil
	} else {
		commitErr := fmt.Errorf("persist restore commit: %w", err)
		journal.State = "rolling-back"
		if intentErr := persist(); intentErr != nil {
			return false, errors.Join(commitErr, fmt.Errorf("persist rollback intent: %w", intentErr))
		}
		return true, commitErr
	}
}

func cleanupCommittedRestore(transactionFD, volumesFD int, transactionName string, journal restoreJournal, targets []restoreTarget) error {
	if journal.State != "committed" {
		return errors.New("refusing committed cleanup without a durable commit state")
	}
	for index, target := range targets {
		if err := requireDirectoryIdentity(target.parent, "_data", journal.Volumes[index].StageDevice, journal.Volumes[index].StageInode); err != nil {
			return fmt.Errorf("validate restored volume %q before cleanup: %w", target.journal.Name, err)
		}
		oldName := restoreOldName(target.journal.DataName)
		if err := requireDirectoryIdentity(transactionFD, oldName, journal.Volumes[index].OldDevice, journal.Volumes[index].OldInode); err != nil {
			if !errors.Is(err, unix.ENOENT) {
				return fmt.Errorf("validate retained original volume %q: %w", target.journal.Name, err)
			}
			continue
		}
		if err := removeTreeAtExpected(transactionFD, oldName, journal.Volumes[index].OldDevice, journal.Volumes[index].OldInode); err != nil {
			return fmt.Errorf("remove retained original volume %q: %w", target.journal.Name, err)
		}
	}
	if err := removeArchiveCopies(transactionFD, journal); err != nil {
		return err
	}
	if err := validateTransactionEntries(transactionFD, journal); err != nil {
		return err
	}
	txStat, err := directoryStat(transactionFD)
	if err != nil {
		return err
	}
	return removeTreeAtExpected(volumesFD, transactionName, uint64(txStat.Dev), txStat.Ino)
}

func requireDirectoryIdentity(parentFD int, name string, device, inode uint64) error {
	var stat unix.Stat_t
	if err := unix.Fstatat(parentFD, name, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFDIR || uint64(stat.Dev) != device || stat.Ino != inode {
		return errors.New("directory identity does not match the recorded transaction object")
	}
	return nil
}

func validateTransactionEntries(transactionFD int, journal restoreJournal) error {
	duplicate, err := unix.Dup(transactionFD)
	if err != nil {
		return err
	}
	directory := os.NewFile(uintptr(duplicate), "restore-transaction")
	entries, readErr := directory.ReadDir(256)
	closeErr := directory.Close()
	if errors.Is(readErr, io.EOF) {
		readErr = nil
	}
	if readErr != nil || closeErr != nil {
		return errors.Join(readErr, closeErr)
	}
	type expectedDirectory struct{ device, inode uint64 }
	expected := map[string]expectedDirectory{}
	archiveCopies := make(map[string]bool, len(journal.Volumes))
	for _, volume := range journal.Volumes {
		if volume.StageInode != 0 {
			expected[restoreStageName(volume.DataName)] = expectedDirectory{volume.StageDevice, volume.StageInode}
		}
		if volume.OldInode != 0 {
			expected[restoreOldName(volume.DataName)] = expectedDirectory{volume.OldDevice, volume.OldInode}
		}
		archiveCopies[restoreArchiveCopyName(volume.DataName)] = true
	}
	for _, entry := range entries {
		if entry.Name() == "journal.next" || entry.Name() == "journal.json" {
			var stat unix.Stat_t
			if unix.Fstatat(transactionFD, entry.Name(), &stat, unix.AT_SYMLINK_NOFOLLOW) != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Uid != 0 || stat.Mode&0o7777 != 0o600 || stat.Nlink != 1 {
				return errors.New("restore transaction contains an unsafe journal file")
			}
			continue
		}
		if archiveCopies[entry.Name()] {
			var stat unix.Stat_t
			if unix.Fstatat(transactionFD, entry.Name(), &stat, unix.AT_SYMLINK_NOFOLLOW) != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Uid != 0 || stat.Mode&0o7777 != 0o600 || stat.Nlink != 1 || stat.Size < 0 || stat.Size > DefaultMaxArchiveBytes {
				return errors.New("restore transaction contains an unsafe private archive snapshot")
			}
			continue
		}
		identity, ok := expected[entry.Name()]
		if !ok {
			for _, volume := range journal.Volumes {
				if entry.Name() == restoreStageName(volume.DataName) && volume.Phase == "planned" && volume.StageInode == 0 {
					if err := validateOrphanStage(transactionFD, entry.Name()); err != nil {
						return err
					}
					ok = true
					break
				}
			}
		}
		if !ok {
			return errors.New("restore transaction contains an unrecognized path")
		}
		if identity.inode != 0 {
			if err := requireDirectoryIdentity(transactionFD, entry.Name(), identity.device, identity.inode); err != nil {
				return fmt.Errorf("restore transaction directory %q has an unexpected identity: %w", entry.Name(), err)
			}
		}
	}
	if len(entries) > 255 {
		return errors.New("restore transaction contains too many paths")
	}
	return nil
}

func validateOrphanStage(transactionFD int, stageName string) error {
	stageFD, err := unix.Openat(transactionFD, stageName, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("open unjournaled staged directory safely: %w", err)
	}
	defer unix.Close(stageFD)
	var transactionStat, stageStat unix.Stat_t
	if err := unix.Fstat(transactionFD, &transactionStat); err != nil {
		return err
	}
	if err := unix.Fstat(stageFD, &stageStat); err != nil || stageStat.Uid != 0 || stageStat.Mode&0o7777 != 0o700 || stageStat.Dev != transactionStat.Dev {
		return errors.New("unjournaled stage is not a private root-owned directory on the transaction filesystem")
	}
	parentMount, err := mountIDAt(transactionFD, ".")
	if err != nil {
		return err
	}
	stageMount, err := mountIDAt(transactionFD, stageName)
	if err != nil || stageMount != parentMount {
		return errors.New("unjournaled stage crosses a mount boundary")
	}
	entries, err := readDirectoryNames(stageFD)
	if err != nil {
		return err
	}
	if len(entries) != 0 {
		return errors.New("unjournaled stage is not empty; preserving it for manual inspection")
	}
	return nil
}

// RecoverRestores rolls back every uncommitted restore transaction and finishes
// cleanup for transactions whose all-volume commit record is durable.
func (m Manager) RecoverRestores(ctx context.Context) error {
	restoreOps := m.restoreOps.withDefaults()
	if err := m.requireRoot(); err != nil {
		return err
	}
	if err := m.requireInactiveServices(ctx); err != nil {
		return err
	}
	dockerRoot, err := m.dockerRoot(ctx)
	if err != nil {
		return err
	}
	volumesFD, err := OpenProtectedDirectory(filepath.Join(dockerRoot, "volumes"))
	if err != nil {
		return fmt.Errorf("open protected Docker volumes directory: %w", err)
	}
	defer unix.Close(volumesFD)
	lockFD, err := acquireRestoreLock(volumesFD)
	if err != nil {
		return err
	}
	defer unix.Close(lockFD)
	var volumesStat unix.Stat_t
	if err := unix.Fstat(volumesFD, &volumesStat); err != nil {
		return err
	}
	entries, err := readDirectoryNames(volumesFD)
	if err != nil {
		return err
	}
	var transactions []string
	for _, name := range entries {
		if strings.HasPrefix(name, ".homeos-apprestore-") {
			transactions = append(transactions, name)
		}
	}
	sort.Strings(transactions)
	for _, name := range transactions {
		if len(name) != len(".homeos-apprestore-")+32 {
			return fmt.Errorf("unrecognized restore transaction path %q requires manual inspection", name)
		}
		transactionFD, err := unix.Openat(volumesFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if err != nil {
			return fmt.Errorf("open restore transaction %q: %w", name, err)
		}
		var dirStat unix.Stat_t
		if err := unix.Fstat(transactionFD, &dirStat); err != nil || dirStat.Uid != 0 || dirStat.Mode&0o7777 != 0o700 || dirStat.Dev != volumesStat.Dev {
			unix.Close(transactionFD)
			return fmt.Errorf("restore transaction %q is not a private root-owned directory", name)
		}
		names, err := readDirectoryNames(transactionFD)
		if err != nil {
			unix.Close(transactionFD)
			return err
		}
		hasJournal := false
		for _, entry := range names {
			hasJournal = hasJournal || entry == "journal.json"
		}
		if !hasJournal {
			if err := cleanupJournalLessTransaction(transactionFD, volumesFD, name, names); err != nil {
				unix.Close(transactionFD)
				return fmt.Errorf("recover journal-less transaction %q: %w", name, err)
			}
			unix.Close(transactionFD)
			continue
		}
		journal, err := readRestoreJournal(transactionFD, name)
		if err != nil {
			unix.Close(transactionFD)
			return fmt.Errorf("read restore transaction %q: %w", name, err)
		}
		if err := removeJournalTempIfPresent(transactionFD); err != nil {
			unix.Close(transactionFD)
			return fmt.Errorf("clean restore journal temporary file %q: %w", name, err)
		}
		if err := validateTransactionEntries(transactionFD, journal); err != nil {
			unix.Close(transactionFD)
			return fmt.Errorf("validate restore transaction %q: %w", name, err)
		}
		app, appManifest, err := m.loadBackupTargetApp(ctx, journal.AppID, journal.AppDigest)
		if err != nil {
			unix.Close(transactionFD)
			return err
		}
		_ = app
		if err := m.requireComposeStoppedOrEmpty(ctx, appManifest); err != nil {
			unix.Close(transactionFD)
			return err
		}
		targets, err := m.openJournalTargets(ctx, appManifest, journal, dockerRoot)
		if err != nil {
			unix.Close(transactionFD)
			return err
		}
		for _, target := range targets {
			var parentStat unix.Stat_t
			if err := unix.Fstat(target.parent, &parentStat); err != nil || parentStat.Dev != volumesStat.Dev {
				closeRestoreTargets(targets)
				unix.Close(transactionFD)
				return errors.New("recovery requires volume parents and transaction directory on the same filesystem")
			}
			if err := m.requireNoRunningAttachment(ctx, target.journal.Name); err != nil {
				closeRestoreTargets(targets)
				unix.Close(transactionFD)
				return err
			}
		}
		if journal.State == "committed" {
			err = cleanupCommittedRestore(transactionFD, volumesFD, name, journal, targets)
		} else {
			err = rollbackRestore(transactionFD, volumesFD, name, &journal, targets, restoreOps)
		}
		closeRestoreTargets(targets)
		closeErr := unix.Close(transactionFD)
		if err != nil || closeErr != nil {
			return errors.Join(fmt.Errorf("recover restore transaction %q: %w", name, err), closeErr)
		}
	}
	return nil
}

func (m Manager) openJournalTargets(ctx context.Context, app manifest.Manifest, journal restoreJournal, dockerRoot string) ([]restoreTarget, error) {
	specs, err := volumeSpecs(app, 128)
	if err != nil {
		return nil, err
	}
	if len(specs) != len(journal.Volumes) {
		return nil, errors.New("restore journal volume set does not match the installed app")
	}
	targets := make([]restoreTarget, 0, len(specs))
	closeTargets := func() { closeRestoreTargets(targets) }
	for i, spec := range specs {
		volume := journal.Volumes[i]
		if volume.Name != spec.name || volume.DataName != spec.dataName || !sameStrings(volume.ContainerPath, spec.paths) {
			closeTargets()
			return nil, errors.New("restore journal volume ordering does not match the app manifest")
		}
		inspected, err := m.inspectVolume(ctx, spec.name)
		if err != nil {
			closeTargets()
			return nil, err
		}
		expectedMountpoint := filepath.Join(dockerRoot, "volumes", spec.name, "_data")
		if inspected.Name != spec.name || inspected.Driver != "local" || len(inspected.Options) != 0 || inspected.Labels["io.homeos.managed"] != "true" || inspected.Labels["io.homeos.app-id"] != app.AppID || inspected.Labels["io.homeos.data-name"] != spec.dataName || inspected.Mountpoint != expectedMountpoint {
			closeTargets()
			return nil, fmt.Errorf("restore volume %q no longer matches its HomeOS Docker identity", spec.name)
		}
		if err := m.requireNoRunningAttachment(ctx, spec.name); err != nil {
			closeTargets()
			return nil, err
		}
		parentFD, err := openAbsoluteDirectory(filepath.Dir(expectedMountpoint))
		if err != nil {
			closeTargets()
			return nil, fmt.Errorf("open restore volume parent %q: %w", spec.name, err)
		}
		var parentStat, currentStat unix.Stat_t
		if err := unix.Fstat(parentFD, &parentStat); err != nil || parentStat.Mode&unix.S_IFMT != unix.S_IFDIR || parentStat.Uid != 0 || parentStat.Mode&0o022 != 0 {
			unix.Close(parentFD)
			closeTargets()
			return nil, fmt.Errorf("restore volume parent %q is not a protected root-owned directory", spec.name)
		}
		currentExists := true
		if err := unix.Fstatat(parentFD, "_data", &currentStat, unix.AT_SYMLINK_NOFOLLOW); err == nil {
			if currentStat.Mode&unix.S_IFMT != unix.S_IFDIR || currentStat.Dev != parentStat.Dev {
				unix.Close(parentFD)
				closeTargets()
				return nil, fmt.Errorf("restore volume %q current path is not a same-filesystem directory", spec.name)
			}
		} else if errors.Is(err, unix.ENOENT) {
			currentExists = false
		} else {
			unix.Close(parentFD)
			closeTargets()
			return nil, fmt.Errorf("inspect restore volume %q current path: %w", spec.name, err)
		}
		if currentExists && parentStat.Dev != currentStat.Dev {
			unix.Close(parentFD)
			closeTargets()
			return nil, fmt.Errorf("restore volume %q is on a different filesystem", spec.name)
		}
		targets = append(targets, restoreTarget{journal: volume, parent: parentFD, oldStat: unix.Stat_t{Dev: volume.OldDevice, Ino: volume.OldInode}})
	}
	return targets, nil
}

func ensureNoConflictingVolumeTransactions(volumesFD int) error {
	entries, err := readDirectoryNames(volumesFD)
	if err != nil {
		return err
	}
	for _, name := range entries {
		if strings.HasPrefix(name, portableImportTransactionPrefix) {
			return fmt.Errorf("unfinished portable import transaction %q exists; run --recover-import before another volume operation", name)
		}
		if strings.HasPrefix(name, ".homeos-apprestore-") {
			return fmt.Errorf("unfinished restore transaction %q exists; run --recover-restore before starting another restore", name)
		}
		if strings.HasPrefix(name, ".homeos-import-") {
			return fmt.Errorf("interrupted portable import staging %q exists; keep services stopped and inspect it before another volume operation", name)
		}
	}
	return nil
}

func acquireRestoreLock(volumesFD int) (int, error) {
	fd, err := unix.Openat(volumesFD, ".homeos-apprestore.lock", unix.O_RDWR|unix.O_CREAT|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return -1, fmt.Errorf("open app restore lock safely: %w", err)
	}
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Uid != 0 || stat.Mode&0o7777 != 0o600 || stat.Nlink != 1 {
		unix.Close(fd)
		return -1, errors.New("app restore lock is not a private root-owned regular file")
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		unix.Close(fd)
		return -1, errors.New("another app restore or recovery operation is already running")
	}
	return fd, nil
}

func readDirectoryNames(directoryFD int) ([]string, error) {
	duplicate, err := unix.Openat(directoryFD, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	directory := os.NewFile(uintptr(duplicate), "restore-directory")
	entries, readErr := directory.ReadDir(-1)
	closeErr := directory.Close()
	if errors.Is(readErr, io.EOF) {
		readErr = nil
	}
	if readErr != nil || closeErr != nil {
		return nil, errors.Join(readErr, closeErr)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names, nil
}

func readRestoreJournal(transactionFD int, directoryName string) (restoreJournal, error) {
	data, err := readBoundedRegularFileAt(transactionFD, "journal.json", MaxManifestBytes)
	if err != nil {
		return restoreJournal{}, err
	}
	if err := manifest.ValidateJSON(data); err != nil {
		return restoreJournal{}, err
	}
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	var journal restoreJournal
	if err := decoder.Decode(&journal); err != nil {
		return restoreJournal{}, err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return restoreJournal{}, errors.New("restore journal contains trailing JSON data")
	}
	if err := validateRestoreJournal(journal, directoryName); err != nil {
		return restoreJournal{}, err
	}
	return journal, nil
}

func cleanupJournalLessTransaction(transactionFD, volumesFD int, transactionName string, names []string) error {
	for _, name := range names {
		if name != "journal.next" {
			return errors.New("journal is missing while the transaction contains volume data; preserving it for manual inspection")
		}
	}
	if len(names) == 1 {
		if err := removeJournalTempIfPresent(transactionFD); err != nil {
			return err
		}
	}
	txStat, err := directoryStat(transactionFD)
	if err != nil {
		return err
	}
	return removeTreeAtExpected(volumesFD, transactionName, uint64(txStat.Dev), txStat.Ino)
}

func removeArchiveCopies(transactionFD int, journal restoreJournal) error {
	for _, volume := range journal.Volumes {
		name := restoreArchiveCopyName(volume.DataName)
		var stat unix.Stat_t
		if err := unix.Fstatat(transactionFD, name, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if errors.Is(err, unix.ENOENT) {
				continue
			}
			return err
		}
		if stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Uid != 0 || stat.Mode&0o7777 != 0o600 || stat.Nlink != 1 || stat.Size < 0 || stat.Size > DefaultMaxArchiveBytes {
			return fmt.Errorf("private archive snapshot %q is unsafe; preserving transaction", name)
		}
		if err := unix.Unlinkat(transactionFD, name, 0); err != nil {
			return err
		}
		if err := unix.Fsync(transactionFD); err != nil {
			return err
		}
	}
	return nil
}

func restoreDirectoryIdentity(parentFD int, name string) (uint64, uint64, bool, error) {
	var stat unix.Stat_t
	if err := unix.Fstatat(parentFD, name, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return 0, 0, false, nil
		}
		return 0, 0, false, err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFDIR {
		return 0, 0, false, errors.New("restore path is not a directory")
	}
	return uint64(stat.Dev), stat.Ino, true, nil
}

func rollbackRestore(transactionFD, volumesFD int, transactionName string, journal *restoreJournal, targets []restoreTarget, injected ...restoreFilesystemOperations) error {
	operations := restoreFilesystemOperations{}.withDefaults()
	if len(injected) > 0 {
		operations = injected[0].withDefaults()
	}
	for index := len(targets) - 1; index >= 0; index-- {
		volume := journal.Volumes[index]
		target := targets[index]
		oldName, stageName := restoreOldName(volume.DataName), restoreStageName(volume.DataName)
		oldDev, oldIno, oldExists, err := restoreDirectoryIdentity(transactionFD, oldName)
		if err != nil {
			return fmt.Errorf("inspect retained original %q: %w", volume.Name, err)
		}
		if oldExists && (oldDev != volume.OldDevice || oldIno != volume.OldInode) {
			return fmt.Errorf("retained original %q has an unexpected identity", volume.Name)
		}
		currentDev, currentIno, currentExists, err := restoreDirectoryIdentity(target.parent, "_data")
		if err != nil {
			return fmt.Errorf("inspect current volume %q: %w", volume.Name, err)
		}
		currentIsOld := currentExists && currentDev == volume.OldDevice && currentIno == volume.OldInode
		currentIsStage := currentExists && volume.StageInode != 0 && currentDev == volume.StageDevice && currentIno == volume.StageInode
		if currentExists && !currentIsOld && !currentIsStage {
			return fmt.Errorf("current volume %q has an unrecognized identity; preserving all paths", volume.Name)
		}
		if oldExists && currentIsOld {
			return fmt.Errorf("original volume %q appears in two locations; preserving all paths", volume.Name)
		}
		if !oldExists && !currentExists {
			return fmt.Errorf("original volume %q is absent from both locations; preserving the staged data for manual recovery", volume.Name)
		}
		if currentIsStage {
			if !oldExists {
				return fmt.Errorf("new volume %q is installed but the original is missing; preserving all paths", volume.Name)
			}
			if err := removeTreeAtExpected(target.parent, "_data", volume.StageDevice, volume.StageInode); err != nil {
				return fmt.Errorf("remove exact staged volume %q: %w", volume.Name, err)
			}
			currentExists = false
		}
		if !currentExists && oldExists {
			if err := operations.renameAt(transactionFD, oldName, target.parent, "_data", unix.RENAME_NOREPLACE); err != nil {
				return fmt.Errorf("restore original volume %q: %w", volume.Name, err)
			}
			if err := operations.syncParents(transactionFD, target.parent); err != nil {
				return fmt.Errorf("sync original volume rollback %q: %w", volume.Name, err)
			}
		}
		stageDev, stageIno, stageExists, err := restoreDirectoryIdentity(transactionFD, stageName)
		if err != nil {
			return fmt.Errorf("inspect staged volume %q: %w", volume.Name, err)
		}
		if stageExists {
			if volume.StageInode == 0 && volume.Phase == "planned" {
				if err := validateOrphanStage(transactionFD, stageName); err != nil {
					return err
				}
			} else if volume.StageInode == 0 || stageDev != volume.StageDevice || stageIno != volume.StageInode {
				return fmt.Errorf("staged volume %q has an unexpected identity; preserving it", volume.Name)
			}
			if err := removeTreeAtExpected(transactionFD, stageName, stageDev, stageIno); err != nil {
				return fmt.Errorf("remove staged volume %q: %w", volume.Name, err)
			}
		}
		journal.Volumes[index].Phase = "planned"
		if err := operations.writeJournal(transactionFD, *journal); err != nil {
			return fmt.Errorf("journal rollback of volume %q: %w", volume.Name, err)
		}
	}
	journal.State = "staging"
	if err := operations.writeJournal(transactionFD, *journal); err != nil {
		return fmt.Errorf("journal completed restore rollback: %w", err)
	}
	if err := removeArchiveCopies(transactionFD, *journal); err != nil {
		return err
	}
	if err := validateTransactionEntries(transactionFD, *journal); err != nil {
		return err
	}
	txStat, err := directoryStat(transactionFD)
	if err != nil {
		return err
	}
	return removeTreeAtExpected(volumesFD, transactionName, uint64(txStat.Dev), txStat.Ino)
}

func directoryStat(fd int) (unix.Stat_t, error) {
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return stat, err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFDIR {
		return stat, errors.New("opened cleanup handle is not a directory")
	}
	return stat, nil
}

func removeTreeAt(parentFD int, name string) error {
	var stat unix.Stat_t
	if err := unix.Fstatat(parentFD, name, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return err
	}
	return removeTreeAtExpected(parentFD, name, uint64(stat.Dev), stat.Ino)
}

func removeTreeAtExpected(parentFD int, name string, expectedDevice, expectedInode uint64) error {
	var stat unix.Stat_t
	if err := unix.Fstatat(parentFD, name, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFDIR || uint64(stat.Dev) != expectedDevice || stat.Ino != expectedInode {
		return fmt.Errorf("refusing recursive cleanup of %q because its directory identity changed", name)
	}
	mountID, err := mountIDAt(parentFD, name)
	if err != nil {
		return err
	}
	return removeTreeAtMount(parentFD, name, mountID, expectedDevice, expectedInode)
}

func removeTreeAtMount(parentFD int, name string, expectedMountID, expectedDevice, expectedInode uint64) error {
	var stat unix.Stat_t
	if err := unix.Fstatat(parentFD, name, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFDIR || uint64(stat.Dev) != expectedDevice || stat.Ino != expectedInode {
		return fmt.Errorf("refusing recursive cleanup of %q because its identity changed", name)
	}
	entryMountID, err := mountIDAt(parentFD, name)
	if err != nil {
		return err
	}
	if entryMountID != expectedMountID {
		return fmt.Errorf("refusing recursive cleanup across mount boundary at %q", name)
	}
	directoryFD, err := unix.Openat(parentFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	var openedStat unix.Stat_t
	if err := unix.Fstat(directoryFD, &openedStat); err != nil || openedStat.Dev != stat.Dev || openedStat.Ino != stat.Ino {
		unix.Close(directoryFD)
		return errors.New("directory identity changed while opening for recursive cleanup")
	}
	openedMountID, err := mountIDAt(directoryFD, ".")
	if err != nil || openedMountID != expectedMountID {
		unix.Close(directoryFD)
		return errors.New("directory mount identity changed during recursive cleanup")
	}
	duplicate, err := unix.Dup(directoryFD)
	if err != nil {
		unix.Close(directoryFD)
		return err
	}
	directory := os.NewFile(uintptr(duplicate), "restore-remove-tree")
	entries, readErr := directory.ReadDir(-1)
	closeErr := directory.Close()
	if errors.Is(readErr, io.EOF) {
		readErr = nil
	}
	if readErr != nil || closeErr != nil {
		unix.Close(directoryFD)
		return errors.Join(readErr, closeErr)
	}
	for _, entry := range entries {
		var childStat unix.Stat_t
		if err := unix.Fstatat(directoryFD, entry.Name(), &childStat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			unix.Close(directoryFD)
			return err
		}
		if childStat.Mode&unix.S_IFMT != unix.S_IFDIR {
			childMountID, err := mountIDAt(directoryFD, entry.Name())
			if err != nil || childMountID != expectedMountID {
				unix.Close(directoryFD)
				return fmt.Errorf("refusing cleanup across mount boundary at %q", entry.Name())
			}
			var finalChildStat unix.Stat_t
			if err := unix.Fstatat(directoryFD, entry.Name(), &finalChildStat, unix.AT_SYMLINK_NOFOLLOW); err != nil || finalChildStat.Dev != childStat.Dev || finalChildStat.Ino != childStat.Ino || finalChildStat.Mode != childStat.Mode {
				unix.Close(directoryFD)
				return fmt.Errorf("refusing to unlink a replaced child path %q", entry.Name())
			}
			if err := unix.Unlinkat(directoryFD, entry.Name(), 0); err != nil {
				unix.Close(directoryFD)
				return err
			}
			if err := unix.Fsync(directoryFD); err != nil {
				unix.Close(directoryFD)
				return err
			}
			continue
		}
		if err := removeTreeAtMount(directoryFD, entry.Name(), expectedMountID, uint64(childStat.Dev), childStat.Ino); err != nil {
			unix.Close(directoryFD)
			return err
		}
	}
	if err := unix.Close(directoryFD); err != nil {
		return err
	}
	var finalStat unix.Stat_t
	if err := unix.Fstatat(parentFD, name, &finalStat, unix.AT_SYMLINK_NOFOLLOW); err != nil || finalStat.Mode&unix.S_IFMT != unix.S_IFDIR || uint64(finalStat.Dev) != expectedDevice || finalStat.Ino != expectedInode {
		return errors.New("refusing to unlink a replaced directory after recursive cleanup")
	}
	finalMountID, err := mountIDAt(parentFD, name)
	if err != nil || finalMountID != expectedMountID {
		return errors.New("refusing to unlink a directory that changed mount identity during cleanup")
	}
	if err := unix.Unlinkat(parentFD, name, unix.AT_REMOVEDIR); err != nil {
		return err
	}
	return unix.Fsync(parentFD)
}

func mountIDAt(directoryFD int, name string) (uint64, error) {
	var stat unix.Statx_t
	if err := unix.Statx(directoryFD, name, unix.AT_SYMLINK_NOFOLLOW, unix.STATX_MNT_ID, &stat); err != nil {
		return 0, fmt.Errorf("read mount identity for safe cleanup: %w", err)
	}
	if stat.Mask&unix.STATX_MNT_ID == 0 || stat.Mnt_id == 0 {
		return 0, errors.New("filesystem does not provide mount identity; refusing recursive cleanup")
	}
	return stat.Mnt_id, nil
}
