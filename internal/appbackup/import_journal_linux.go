//go:build linux

package appbackup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"homeos/internal/manifest"
	"homeos/internal/volumearchive"
)

const portableImportTransactionPrefix = ".homeos-appimport-"

type portableImportJournal struct {
	SchemaVersion int       `json:"schemaVersion"`
	ID            string    `json:"id"`
	AppID         string    `json:"appId"`
	AppDigest     string    `json:"appDigest"`
	ExportName    string    `json:"exportName"`
	VolumeName    string    `json:"volumeName"`
	DataName      string    `json:"dataName"`
	Subpath       string    `json:"subpath"`
	State         string    `json:"state"`
	CreatedAt     time.Time `json:"createdAt"`
	TargetDevice  uint64    `json:"targetDevice"`
	TargetInode   uint64    `json:"targetInode"`
	PayloadDevice uint64    `json:"payloadDevice,omitempty"`
	PayloadInode  uint64    `json:"payloadInode,omitempty"`
	TargetUID     int       `json:"targetUid"`
	TargetGID     int       `json:"targetGid"`
	TargetMode    uint32    `json:"targetMode"`
}

type portableImportJournalWriteOperations struct {
	openTemp      func(int) (*os.File, error)
	writeFile     func(*os.File, []byte) (int, error)
	syncFile      func(*os.File) error
	closeFile     func(*os.File) error
	removeTemp    func(int) error
	rename        func(int, string, int, string) error
	syncDirectory func(int) error
}

func (operations portableImportJournalWriteOperations) withDefaults() portableImportJournalWriteOperations {
	if operations.openTemp == nil {
		operations.openTemp = func(transactionFD int) (*os.File, error) {
			fd, err := unix.Openat(transactionFD, "journal.next", unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
			if err != nil {
				return nil, err
			}
			return os.NewFile(uintptr(fd), "portable-import-journal-next"), nil
		}
	}
	if operations.writeFile == nil {
		operations.writeFile = func(file *os.File, data []byte) (int, error) { return file.Write(data) }
	}
	if operations.syncFile == nil {
		operations.syncFile = func(file *os.File) error { return file.Sync() }
	}
	if operations.closeFile == nil {
		operations.closeFile = func(file *os.File) error { return file.Close() }
	}
	if operations.removeTemp == nil {
		operations.removeTemp = func(transactionFD int) error { return unix.Unlinkat(transactionFD, "journal.next", 0) }
	}
	if operations.rename == nil {
		operations.rename = unix.Renameat
	}
	if operations.syncDirectory == nil {
		operations.syncDirectory = unix.Fsync
	}
	return operations
}

type portableImportFilesystemOperations struct {
	renameAt       func(int, string, int, string, uint) error
	syncDirectory  func(int) error
	extractArchive func(int, int, volumearchive.RootMetadata, volumearchive.Limits) (volumearchive.Report, error)
	writeJournal   func(int, portableImportJournal) error
	removeTree     func(int, string, uint64, uint64) error
}

func (operations portableImportFilesystemOperations) withDefaults() portableImportFilesystemOperations {
	if operations.renameAt == nil {
		operations.renameAt = unix.Renameat2
	}
	if operations.syncDirectory == nil {
		operations.syncDirectory = unix.Fsync
	}
	if operations.extractArchive == nil {
		operations.extractArchive = volumearchive.Extract
	}
	if operations.writeJournal == nil {
		operations.writeJournal = writePortableImportJournal
	}
	if operations.removeTree == nil {
		operations.removeTree = removeTreeAtExpected
	}
	return operations
}

func validatePortableImportJournal(journal portableImportJournal, directoryName string) error {
	if journal.SchemaVersion != 1 || len(journal.ID) != 32 || directoryName != portableImportTransactionPrefix+journal.ID || !lowerHexString(journal.ID) ||
		!portableAppIDPattern.MatchString(journal.AppID) || !validAppDigest(journal.AppDigest) || !manifestNamePattern.MatchString(journal.ExportName) ||
		!safeBackupComponent(journal.VolumeName) || journal.VolumeName != "homeos_"+journal.AppID+"_"+journal.DataName || !safeBackupComponent(journal.DataName) ||
		journal.Subpath == "" || filepath.IsAbs(journal.Subpath) || filepath.ToSlash(filepath.Clean(filepath.FromSlash(journal.Subpath))) != journal.Subpath || strings.Contains(journal.Subpath, `\`) ||
		journal.CreatedAt.IsZero() || journal.CreatedAt.After(time.Now().Add(5*time.Minute)) || journal.TargetDevice == 0 || journal.TargetInode == 0 ||
		journal.TargetUID < 0 || journal.TargetGID < 0 || uint64(journal.TargetUID) > uint64(^uint32(0)) || uint64(journal.TargetGID) > uint64(^uint32(0)) || journal.TargetMode&^uint32(0o777) != 0 {
		return errors.New("portable import journal identity or target is invalid")
	}
	for _, component := range strings.Split(journal.Subpath, "/") {
		if component == "" || component == "." || component == ".." {
			return errors.New("portable import journal subpath is invalid")
		}
	}
	if journal.State != "staging" && journal.State != "ready" && journal.State != "swapping" && journal.State != "committed" {
		return errors.New("portable import journal state is invalid")
	}
	if journal.PayloadInode == 0 && (journal.PayloadDevice != 0 || journal.State != "staging") {
		return errors.New("portable import journal payload identity is invalid")
	}
	if journal.PayloadInode != 0 && journal.PayloadDevice == 0 {
		return errors.New("portable import journal payload device is invalid")
	}
	return nil
}

func lowerHexString(value string) bool {
	for _, char := range value {
		if !(char >= '0' && char <= '9' || char >= 'a' && char <= 'f') {
			return false
		}
	}
	return true
}

func writePortableImportJournal(transactionFD int, journal portableImportJournal) error {
	return writePortableImportJournalWithOperations(transactionFD, journal, portableImportJournalWriteOperations{})
}

func writePortableImportJournalWithOperations(transactionFD int, journal portableImportJournal, operations portableImportJournalWriteOperations) error {
	operations = operations.withDefaults()
	if err := validatePortableImportJournal(journal, portableImportTransactionPrefix+journal.ID); err != nil {
		return err
	}
	data, err := json.Marshal(journal)
	if err != nil || len(data) > MaxManifestBytes {
		return errors.New("portable import journal is invalid or exceeds its size limit")
	}
	if err := removePortableImportJournalTempIfPresent(transactionFD); err != nil {
		return err
	}
	file, err := operations.openTemp(transactionFD)
	if err != nil {
		return fmt.Errorf("create portable import journal temporary file: %w", err)
	}
	n, writeErr := operations.writeFile(file, data)
	if writeErr == nil && n != len(data) {
		writeErr = io.ErrShortWrite
	}
	syncErr := operations.syncFile(file)
	closeErr := operations.closeFile(file)
	if writeErr != nil || syncErr != nil || closeErr != nil {
		_ = operations.removeTemp(transactionFD)
		return errors.Join(writeErr, syncErr, closeErr)
	}
	if err := operations.rename(transactionFD, "journal.next", transactionFD, "journal.json"); err != nil {
		return fmt.Errorf("publish portable import journal atomically: %w", err)
	}
	if err := operations.syncDirectory(transactionFD); err != nil {
		return fmt.Errorf("sync portable import journal directory: %w", err)
	}
	return nil
}

func removePortableImportJournalTempIfPresent(transactionFD int) error {
	var stat unix.Stat_t
	if err := unix.Fstatat(transactionFD, "journal.next", &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Uid != 0 || stat.Mode&0o7777 != 0o600 || stat.Nlink != 1 || stat.Size < 0 || stat.Size > MaxManifestBytes {
		return errors.New("portable import journal temporary path is unsafe")
	}
	if err := unix.Unlinkat(transactionFD, "journal.next", 0); err != nil {
		return err
	}
	return unix.Fsync(transactionFD)
}

func readPortableImportJournal(transactionFD int, directoryName string) (portableImportJournal, error) {
	var journal portableImportJournal
	data, err := readBoundedRegularFileAt(transactionFD, "journal.json", MaxManifestBytes)
	if err != nil {
		return journal, err
	}
	if err := manifest.ValidateJSON(data); err != nil {
		return journal, err
	}
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&journal); err != nil {
		return portableImportJournal{}, err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return portableImportJournal{}, errors.New("portable import journal contains trailing JSON")
	}
	if err := validatePortableImportJournal(journal, directoryName); err != nil {
		return portableImportJournal{}, err
	}
	return journal, nil
}

func validatePortableImportTransactionEntries(transactionFD int, directoryName string, journal portableImportJournal) error {
	if err := validatePortableImportJournal(journal, directoryName); err != nil {
		return err
	}
	names, err := readDirectoryNames(transactionFD)
	if err != nil {
		return err
	}
	txMountID, err := mountIDAt(transactionFD, ".")
	if err != nil {
		return err
	}
	for _, name := range names {
		switch name {
		case "journal.json", "journal.next":
			var stat unix.Stat_t
			if err := unix.Fstatat(transactionFD, name, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Uid != 0 || stat.Mode&0o7777 != 0o600 || stat.Nlink != 1 || stat.Size < 0 || stat.Size > MaxManifestBytes {
				return errors.New("portable import transaction contains an unsafe journal")
			}
		case "payload":
			var stat unix.Stat_t
			if err := unix.Fstatat(transactionFD, name, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil || stat.Mode&unix.S_IFMT != unix.S_IFDIR {
				return errors.New("portable import payload identity changed")
			}
			payloadMountID, err := mountIDAt(transactionFD, name)
			if err != nil || payloadMountID != txMountID {
				return errors.New("portable import payload crosses a mount boundary")
			}
			payloadIsStage := uint64(stat.Dev) == journal.PayloadDevice && stat.Ino == journal.PayloadInode && journal.PayloadInode != 0
			payloadIsOriginalTarget := uint64(stat.Dev) == journal.TargetDevice && stat.Ino == journal.TargetInode && (journal.State == "swapping" || journal.State == "committed")
			if !payloadIsStage && !payloadIsOriginalTarget {
				if journal.PayloadInode == 0 && journal.State == "staging" && uint64(stat.Dev) == journal.TargetDevice && stat.Mode&unix.S_IFMT == unix.S_IFDIR && stat.Uid == 0 && stat.Mode&0o7777 == 0o700 {
					fd, openErr := unix.Openat(transactionFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
					if openErr != nil {
						return errors.New("unrecorded portable import payload is unsafe")
					}
					empty, emptyErr := directoryIsEmpty(fd)
					closeErr := unix.Close(fd)
					if emptyErr == nil && closeErr == nil && empty {
						continue
					}
				}
				return errors.New("portable import payload identity changed")
			}
			if payloadIsStage {
				rootMetadataIsPrivate := stat.Uid == 0 && stat.Gid == 0 && stat.Mode&0o7777 == 0o700
				rootMetadataMatchesTarget := int(stat.Uid) == journal.TargetUID && int(stat.Gid) == journal.TargetGID && stat.Mode&0o777 == journal.TargetMode
				if !rootMetadataIsPrivate && !rootMetadataMatchesTarget {
					return errors.New("portable import payload root metadata is unexpected")
				}
				if journal.State == "ready" && !rootMetadataMatchesTarget {
					return errors.New("ready portable import payload root metadata does not match target")
				}
			} else if int(stat.Uid) != journal.TargetUID || int(stat.Gid) != journal.TargetGID || stat.Mode&0o777 != journal.TargetMode {
				return errors.New("retained portable import target metadata changed")
			} else {
				empty, err := directoryEmptyAt(transactionFD, name)
				if err != nil || !empty {
					return errors.New("retained portable import target is not the recorded empty directory")
				}
			}
		default:
			return fmt.Errorf("portable import transaction contains unrecognized path %q", name)
		}
	}
	if (journal.State == "ready" || journal.State == "swapping") && journal.PayloadInode == 0 {
		return errors.New("portable import state requires a recorded payload identity")
	}
	if len(names) > 3 {
		return errors.New("portable import transaction contains too many paths")
	}
	return nil
}

// RecoverImports rolls back every import without a durable commit record and
// finishes cleanup for committed imports. Ambiguous trees remain untouched.
func (m Manager) RecoverImports(ctx context.Context) error {
	if m.Apps == nil || m.Executor == nil || m.ComposeBin == "" || m.ProjectRoot == "" {
		return errors.New("portable import recovery dependencies are incomplete")
	}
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
	volumesMountID, err := mountIDAt(volumesFD, ".")
	if err != nil {
		return err
	}
	names, err := readDirectoryNames(volumesFD)
	if err != nil {
		return err
	}
	var transactions []string
	for _, name := range names {
		if strings.HasPrefix(name, ".homeos-apprestore-") {
			return fmt.Errorf("unfinished app restore transaction %q exists; run --recover-restore first", name)
		}
		if strings.HasPrefix(name, ".homeos-import-") {
			return fmt.Errorf("legacy unjournaled portable import staging %q is preserved for manual inspection", name)
		}
		if strings.HasPrefix(name, portableImportTransactionPrefix) {
			transactions = append(transactions, name)
		}
	}
	sort.Strings(transactions)
	for _, name := range transactions {
		if len(name) != len(portableImportTransactionPrefix)+32 {
			return fmt.Errorf("unrecognized portable import transaction %q requires manual inspection", name)
		}
		txFD, openErr := unix.Openat(volumesFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if openErr != nil {
			return fmt.Errorf("open portable import transaction %q: %w", name, openErr)
		}
		var txStat unix.Stat_t
		txMountID, mountErr := mountIDAt(volumesFD, name)
		if err := unix.Fstat(txFD, &txStat); err != nil || txStat.Uid != 0 || txStat.Mode&0o7777 != 0o700 || txStat.Dev != volumesStat.Dev || mountErr != nil || txMountID != volumesMountID {
			unix.Close(txFD)
			return fmt.Errorf("portable import transaction %q is not a private root-owned directory", name)
		}
		journal, journalErr := readPortableImportJournal(txFD, name)
		if journalErr != nil {
			names, readErr := readDirectoryNames(txFD)
			if readErr != nil {
				unix.Close(txFD)
				return readErr
			}
			if len(names) == 0 || (len(names) == 1 && names[0] == "journal.next") {
				if len(names) == 1 {
					if err := removePortableImportJournalTempIfPresent(txFD); err != nil {
						unix.Close(txFD)
						return err
					}
				}
				if err := unix.Close(txFD); err != nil {
					return err
				}
				if err := m.importOps.withDefaults().removeTree(volumesFD, name, uint64(txStat.Dev), txStat.Ino); err != nil {
					return fmt.Errorf("remove empty journal-less portable import transaction %q: %w", name, err)
				}
				if err := unix.Fsync(volumesFD); err != nil {
					return err
				}
				continue
			}
			unix.Close(txFD)
			return fmt.Errorf("portable import transaction %q has no valid durable journal; preserving it: %w", name, journalErr)
		}
		if err := removePortableImportJournalTempIfPresent(txFD); err != nil {
			unix.Close(txFD)
			return fmt.Errorf("clean portable import journal temporary path %q: %w", name, err)
		}
		if err := validatePortableImportTransactionEntries(txFD, name, journal); err != nil {
			unix.Close(txFD)
			return fmt.Errorf("validate portable import transaction %q: %w", name, err)
		}
		parentFD, leaf, err := m.openPortableImportRecoveryTarget(ctx, dockerRoot, journal)
		if err != nil {
			unix.Close(txFD)
			return fmt.Errorf("resolve portable import target %q: %w", name, err)
		}
		if err := m.recoverPortableImportTransaction(ctx, volumesFD, txFD, name, parentFD, leaf, journal, m.importOps.withDefaults()); err != nil {
			unix.Close(parentFD)
			unix.Close(txFD)
			return fmt.Errorf("recover portable import transaction %q: %w", name, err)
		}
		if err := unix.Close(parentFD); err != nil {
			unix.Close(txFD)
			return err
		}
		if err := unix.Close(txFD); err != nil {
			return err
		}
		if err := unix.Fsync(volumesFD); err != nil {
			return err
		}
	}
	return nil
}

func (m Manager) openPortableImportRecoveryTarget(ctx context.Context, dockerRoot string, journal portableImportJournal) (int, string, error) {
	app, err := m.Apps.GetApp(ctx, journal.AppID)
	if err != nil || app.ID != journal.AppID || app.State != "stopped" || app.Digest != journal.AppDigest {
		return -1, "", errors.New("installed app must match the journal digest and remain stopped")
	}
	appManifest, err := manifest.Parse(app.Manifest)
	if err != nil || appManifest.AppID != journal.AppID {
		return -1, "", errors.New("installed app manifest is invalid")
	}
	digest, err := appManifest.Digest()
	if err != nil || digest != journal.AppDigest || app.Version != appManifest.Version {
		return -1, "", errors.New("installed app manifest digest changed")
	}
	if err := requireExportComposeStopped(ctx, m, appManifest); err != nil {
		return -1, "", err
	}
	var selected *manifest.VolumeExport
	for index := range appManifest.VolumeExports {
		if appManifest.VolumeExports[index].Name == journal.ExportName && appManifest.VolumeExports[index].Volume == journal.DataName && appManifest.VolumeExports[index].Subpath == journal.Subpath {
			selected = &appManifest.VolumeExports[index]
			break
		}
	}
	if selected == nil {
		return -1, "", errors.New("journal target is not declared by the exact installed manifest")
	}
	volumes, err := volumeSpecs(appManifest, 128)
	if err != nil {
		return -1, "", err
	}
	var spec *volumeSpec
	for index := range volumes {
		if volumes[index].dataName == journal.DataName && volumes[index].name == journal.VolumeName {
			spec = &volumes[index]
			break
		}
	}
	if spec == nil {
		return -1, "", errors.New("journal volume is not declared by the installed manifest")
	}
	inspected, err := m.inspectVolume(ctx, spec.name)
	if err != nil {
		return -1, "", errors.New("journal volume is unavailable")
	}
	volumeRoot, err := verifyVolume(dockerRoot, journal.AppID, *spec, inspected)
	if err != nil {
		return -1, "", errors.New("journal volume is not the exact HomeOS-managed volume")
	}
	if err := m.requireNoRunningAttachment(ctx, spec.name); err != nil {
		return -1, "", err
	}
	parentFD, leaf, err := openPortableTarget(volumeRoot, selected.Subpath)
	if err != nil {
		return -1, "", errors.New("journal target path is missing or unsafe")
	}
	if err := requirePortableTargetMount(volumeRoot, parentFD, leaf, journal.TargetDevice); err != nil {
		unix.Close(parentFD)
		return -1, "", err
	}
	return parentFD, leaf, nil
}

func requirePortableTargetMount(volumeRoot string, parentFD int, leaf string, expectedDevice uint64) error {
	rootFD, err := openAbsoluteDirectory(volumeRoot)
	if err != nil {
		return errors.New("managed volume root is unavailable")
	}
	defer unix.Close(rootFD)
	var rootStat, parentStat, targetStat unix.Stat_t
	if err := unix.Fstat(rootFD, &rootStat); err != nil || uint64(rootStat.Dev) != expectedDevice {
		return errors.New("managed volume root device changed")
	}
	if err := unix.Fstat(parentFD, &parentStat); err != nil || uint64(parentStat.Dev) != expectedDevice {
		return errors.New("portable target parent device changed")
	}
	if err := unix.Fstatat(parentFD, leaf, &targetStat, unix.AT_SYMLINK_NOFOLLOW); err != nil || targetStat.Mode&unix.S_IFMT != unix.S_IFDIR || uint64(targetStat.Dev) != expectedDevice {
		return errors.New("portable target is not a same-device directory")
	}
	rootMount, err := mountIDAt(rootFD, ".")
	if err != nil {
		return err
	}
	parentMount, err := mountIDAt(parentFD, ".")
	if err != nil {
		return err
	}
	targetMount, err := mountIDAt(parentFD, leaf)
	if err != nil || rootMount != parentMount || rootMount != targetMount {
		return errors.New("portable target crosses a mount boundary")
	}
	return nil
}

func (m Manager) recoverPortableImportTransaction(ctx context.Context, volumesFD, transactionFD int, transactionName string, targetParentFD int, targetLeaf string, journal portableImportJournal, operations portableImportFilesystemOperations) error {
	if err := m.requireInactiveServices(ctx); err != nil {
		return err
	}
	if err := requireDirectoryIdentity(targetParentFD, targetLeaf, journal.TargetDevice, journal.TargetInode); err != nil {
		if journal.State != "swapping" && journal.State != "committed" {
			return errors.New("uncommitted import target changed; preserving transaction")
		}
	}
	payloadExists := true
	var payloadStat unix.Stat_t
	if err := unix.Fstatat(transactionFD, "payload", &payloadStat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if !errors.Is(err, unix.ENOENT) {
			return err
		}
		payloadExists = false
	} else if payloadStat.Mode&unix.S_IFMT != unix.S_IFDIR {
		return errors.New("transaction payload is not a directory")
	} else if payloadExists && journal.PayloadInode != 0 {
		isRecordedStage := uint64(payloadStat.Dev) == journal.PayloadDevice && payloadStat.Ino == journal.PayloadInode
		isExchangedOriginal := (journal.State == "swapping" || journal.State == "committed") && uint64(payloadStat.Dev) == journal.TargetDevice && payloadStat.Ino == journal.TargetInode
		if !isRecordedStage && !isExchangedOriginal {
			return errors.New("transaction payload identity changed; preserving transaction")
		}
	}
	targetDevice, targetInode, targetExists, err := portableImportDirectoryIdentity(targetParentFD, targetLeaf)
	if err != nil {
		return err
	}
	if journal.State == "committed" {
		if !targetExists || targetDevice != journal.PayloadDevice || targetInode != journal.PayloadInode {
			return errors.New("committed import target does not contain the recorded payload")
		}
		if payloadExists {
			if uint64(payloadStat.Dev) != journal.TargetDevice || payloadStat.Ino != journal.TargetInode {
				return errors.New("committed import retained directory identity changed")
			}
			if err := verifyPortableImportEmptyDirectory(transactionFD, "payload", journal.TargetDevice, journal.TargetInode, journal.TargetUID, journal.TargetGID, journal.TargetMode); err != nil {
				return err
			}
			if err := operations.removeTree(transactionFD, "payload", journal.TargetDevice, journal.TargetInode); err != nil {
				return err
			}
			if err := operations.syncDirectory(transactionFD); err != nil {
				return err
			}
		}
		return removePortableImportTransaction(volumesFD, transactionFD, transactionName, operations)
	}
	if journal.State == "swapping" && targetExists && targetDevice == journal.PayloadDevice && targetInode == journal.PayloadInode && payloadExists && uint64(payloadStat.Dev) == journal.TargetDevice && payloadStat.Ino == journal.TargetInode {
		if err := verifyPortableImportEmptyDirectory(transactionFD, "payload", journal.TargetDevice, journal.TargetInode, journal.TargetUID, journal.TargetGID, journal.TargetMode); err != nil {
			return err
		}
		if err := operations.renameAt(targetParentFD, targetLeaf, transactionFD, "payload", unix.RENAME_EXCHANGE); err != nil {
			return fmt.Errorf("roll back uncommitted portable import exchange: %w", err)
		}
		if err := operations.syncDirectory(targetParentFD); err != nil {
			return fmt.Errorf("sync portable import rollback target parent: %w", err)
		}
		if err := operations.syncDirectory(transactionFD); err != nil {
			return fmt.Errorf("sync portable import rollback: %w", err)
		}
		targetDevice, targetInode, targetExists, err = portableImportDirectoryIdentity(targetParentFD, targetLeaf)
		if err != nil || !targetExists || targetDevice != journal.TargetDevice || targetInode != journal.TargetInode {
			return errors.New("portable import rollback did not restore the original target")
		}
		payloadStat, err = statDirectoryAt(transactionFD, "payload")
		if err != nil || uint64(payloadStat.Dev) != journal.PayloadDevice || payloadStat.Ino != journal.PayloadInode {
			return errors.New("portable import rollback did not preserve the staged tree")
		}
	}
	if !targetExists || targetDevice != journal.TargetDevice || targetInode != journal.TargetInode {
		return errors.New("uncommitted portable import target is ambiguous; preserving transaction")
	}
	if err := verifyPortableImportEmptyDirectory(targetParentFD, targetLeaf, journal.TargetDevice, journal.TargetInode, journal.TargetUID, journal.TargetGID, journal.TargetMode); err != nil {
		return err
	}
	if payloadExists {
		if journal.PayloadInode == 0 {
			empty, err := emptyPrivateDirectoryAt(transactionFD, "payload")
			if err != nil || !empty {
				return errors.New("unrecorded payload is not empty and private; preserving transaction")
			}
			payloadStat, err = statDirectoryAt(transactionFD, "payload")
			if err != nil {
				return err
			}
			journal.PayloadDevice, journal.PayloadInode = uint64(payloadStat.Dev), payloadStat.Ino
		}
		if err := operations.removeTree(transactionFD, "payload", journal.PayloadDevice, journal.PayloadInode); err != nil {
			return fmt.Errorf("remove uncommitted staged import: %w", err)
		}
		if err := operations.syncDirectory(transactionFD); err != nil {
			return err
		}
	}
	return removePortableImportTransaction(volumesFD, transactionFD, transactionName, operations)
}

func portableImportDirectoryIdentity(parentFD int, name string) (uint64, uint64, bool, error) {
	var stat unix.Stat_t
	if err := unix.Fstatat(parentFD, name, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return 0, 0, false, nil
		}
		return 0, 0, false, err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFDIR {
		return 0, 0, false, errors.New("portable import path is not a directory")
	}
	return uint64(stat.Dev), stat.Ino, true, nil
}

func statDirectoryAt(parentFD int, name string) (unix.Stat_t, error) {
	var stat unix.Stat_t
	if err := unix.Fstatat(parentFD, name, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return stat, err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFDIR {
		return unix.Stat_t{}, errors.New("portable import path is not a directory")
	}
	return stat, nil
}

func verifyPortableImportEmptyDirectory(parentFD int, name string, device, inode uint64, uid, gid int, mode uint32) error {
	stat, err := statDirectoryAt(parentFD, name)
	if err != nil || uint64(stat.Dev) != device || stat.Ino != inode || int(stat.Uid) != uid || int(stat.Gid) != gid || stat.Mode&0o777 != mode {
		return errors.New("portable import original directory identity or metadata changed")
	}
	fd, err := unix.Openat(parentFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	empty, emptyErr := directoryIsEmpty(fd)
	closeErr := unix.Close(fd)
	if emptyErr != nil || closeErr != nil || !empty {
		return errors.New("portable import original directory is not empty")
	}
	return nil
}

func emptyPrivateDirectoryAt(parentFD int, name string) (bool, error) {
	fd, err := unix.Openat(parentFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return false, err
	}
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil || stat.Uid != 0 || stat.Mode&0o7777 != 0o700 {
		unix.Close(fd)
		return false, errors.New("unrecorded portable import payload is not private")
	}
	empty, emptyErr := directoryIsEmpty(fd)
	closeErr := unix.Close(fd)
	return empty, errors.Join(emptyErr, closeErr)
}

func directoryEmptyAt(parentFD int, name string) (bool, error) {
	fd, err := unix.Openat(parentFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return false, err
	}
	empty, emptyErr := directoryIsEmpty(fd)
	closeErr := unix.Close(fd)
	return empty, errors.Join(emptyErr, closeErr)
}

func removePortableImportTransaction(volumesFD, transactionFD int, transactionName string, operations portableImportFilesystemOperations) error {
	stat, err := directoryStat(transactionFD)
	if err != nil {
		return err
	}
	if err := operations.removeTree(volumesFD, transactionName, uint64(stat.Dev), stat.Ino); err != nil {
		return err
	}
	return operations.syncDirectory(volumesFD)
}
