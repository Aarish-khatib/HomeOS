package runnerclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"homeos/internal/manifest"
	minecraftremote "homeos/internal/minecraft/remote"
)

const (
	transferStageDirectoryName = "transfers"
	transferStageLockName      = ".store.lock"
	transferStageTransferLock  = ".transfer.lock"
	transferStageCiphertext    = "ciphertext.enc"
	transferStageRecordName    = "transfer.json"
	transferStageRecordVersion = 1
	maxTransferStageRecord     = 32 << 10
	maxTransferStageObjects    = 64
	maxTransferStageStoreBytes = uint64(minecraftremote.MaxEncryptedTransferBytes) * 4
)

var transferStagePartPattern = regexp.MustCompile(`^\.(?:ciphertext|record)-[0-9a-f]{32}\.part$`)

// transferStageRecord is the durable, non-secret identity of a verified
// ciphertext. Canonical JSON encoding is required when reading this record.
type transferStageRecord struct {
	Version          uint32                           `json:"version"`
	State            string                           `json:"state"`
	TransferID       string                           `json:"transferId"`
	Manifest         minecraftremote.TransferManifest `json:"manifest"`
	Signature        string                           `json:"signature"`
	CiphertextBytes  uint64                           `json:"ciphertextBytes"`
	CiphertextSHA256 string                           `json:"ciphertextSha256"`
	ChunkCount       uint64                           `json:"chunkCount"`
	CreatedAt        time.Time                        `json:"createdAt"`
	UpdatedAt        time.Time                        `json:"updatedAt"`
}

// MinecraftTransferStageStore owns one open descriptor for the private
// runner transfer directory and its process-wide serialization lock.
type MinecraftTransferStageStore struct {
	rootFD         int
	lockFD         int
	mu             sync.Mutex
	active         bool
	closed         bool
	fail           func(string) error
	maxBytes       uint64
	maxObjectBytes uint64
	maxObjects     int
}

// MinecraftTransferStage represents one exclusively locked transfer
// directory. Close releases its descriptors and removes only its own
// unpublished partial ciphertext inode.
type MinecraftTransferStage struct {
	TransferID string
	File       *os.File
	store      *MinecraftTransferStageStore
	dirFD      int
	lockFD     int
	fileName   string
	fileDev    uint64
	fileIno    uint64
	closed     bool
}

// OpenMinecraftTransferStageStore opens the fixed, pre-provisioned transfers
// directory beneath the protected runner state directory. It never creates or
// changes the state directory or its transfers child.
func OpenMinecraftTransferStageStore(stateDir string) (*MinecraftTransferStageStore, error) {
	stateFD, err := openStateDirectory(stateDir, false)
	if err != nil {
		return nil, ErrStateUnavailable
	}
	defer unix.Close(stateFD)
	return openMinecraftTransferStageStoreAt(stateFD, unix.Geteuid(), unix.Getegid())
}

func openMinecraftTransferStageStoreAt(stateFD int, uid, gid int) (*MinecraftTransferStageStore, error) {
	rootFD, err := unix.Openat(stateFD, transferStageDirectoryName,
		unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, ErrStateUnavailable
	}
	if !transferStageDirectoryStat(rootFD, uint32(uid), uint32(gid)) {
		unix.Close(rootFD)
		return nil, ErrStateUnavailable
	}
	lockFD, err := openTransferStageRegularFDAt(rootFD, transferStageLockName, unix.O_RDWR|unix.O_CREAT, 0600,
		uint32(uid), uint32(gid))
	if err != nil {
		unix.Close(rootFD)
		return nil, ErrStateUnavailable
	}
	if unix.Fsync(rootFD) != nil {
		_ = unix.Close(lockFD)
		_ = unix.Close(rootFD)
		return nil, ErrStateUnavailable
	}
	return &MinecraftTransferStageStore{rootFD: rootFD, lockFD: lockFD,
		maxBytes: maxTransferStageStoreBytes, maxObjectBytes: uint64(minecraftremote.MaxEncryptedTransferBytes),
		maxObjects: maxTransferStageObjects}, nil
}

// openMinecraftTransferStageStoreForTest opens a test-owned state directory;
// production callers must use OpenMinecraftTransferStageStore.
func openMinecraftTransferStageStoreForTest(stateDir string) (*MinecraftTransferStageStore, error) {
	if !filepath.IsAbs(stateDir) || filepath.Clean(stateDir) != stateDir {
		return nil, ErrStateUnavailable
	}
	stateFD, err := unix.Open(stateDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, ErrStateUnavailable
	}
	defer unix.Close(stateFD)
	var stat unix.Stat_t
	if unix.Fstat(stateFD, &stat) != nil || stat.Mode&unix.S_IFMT != unix.S_IFDIR ||
		stat.Uid != uint32(unix.Geteuid()) || stat.Gid != uint32(unix.Getegid()) || stat.Mode&07777 != 0700 {
		return nil, ErrStateUnavailable
	}
	return openMinecraftTransferStageStoreAt(stateFD, unix.Geteuid(), unix.Getegid())
}

// ensureStageCapacity places a conservative ceiling on retained ciphertext
// and transfer-directory count. New work reserves the per-object protocol
// maximum, so repeated acknowledged transfers cannot fill the disk without
// bound. Existing acknowledged artifacts are never evicted implicitly.
func (s *MinecraftTransferStageStore) ensureStageCapacity(additionalBytes uint64, addingObject bool) error {
	if s == nil || s.rootFD < 0 || s.maxBytes == 0 || s.maxObjectBytes == 0 || s.maxObjects <= 0 ||
		additionalBytes > s.maxObjectBytes {
		return ErrControlUnavailable
	}
	fd, err := unix.Openat(s.rootFD, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return ErrControlUnavailable
	}
	entries, err := readTransferStageDirectory(fd)
	_ = unix.Close(fd)
	if err != nil {
		return ErrControlUnavailable
	}
	var usedBytes uint64
	objectCount := 0
	uid, gid := uint32(unix.Geteuid()), uint32(unix.Getegid())
	for _, entry := range entries {
		name := entry.Name()
		if name == transferStageLockName {
			if !validStageEntryAt(s.rootFD, name, uid, gid) {
				return ErrControlUnavailable
			}
			continue
		}
		if !controlTransferIDPattern.MatchString(name) {
			return ErrControlUnavailable
		}
		dirFD, openErr := unix.Openat(s.rootFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if openErr != nil || !transferStageDirectoryStat(dirFD, uid, gid) || !sameDirectoryEntry(s.rootFD, name, dirFD) {
			if dirFD >= 0 {
				_ = unix.Close(dirFD)
			}
			return ErrControlUnavailable
		}
		objectCount++
		children, readErr := readTransferStageDirectory(dirFD)
		if readErr != nil {
			_ = unix.Close(dirFD)
			return ErrControlUnavailable
		}
		for _, child := range children {
			childName := child.Name()
			isPartial := transferStagePartPattern.MatchString(childName)
			if childName != transferStageTransferLock && childName != transferStageCiphertext &&
				childName != transferStageRecordName && !isPartial {
				_ = unix.Close(dirFD)
				return ErrControlUnavailable
			}
			if !validTransferStageRegularEntry(dirFD, childName, uid, gid) {
				_ = unix.Close(dirFD)
				return ErrControlUnavailable
			}
			if childName == transferStageCiphertext || strings.HasPrefix(childName, ".ciphertext-") {
				var stat unix.Stat_t
				if unix.Fstatat(dirFD, childName, &stat, unix.AT_SYMLINK_NOFOLLOW) != nil || stat.Size < 0 ||
					uint64(stat.Size) > s.maxObjectBytes || uint64(stat.Size) > s.maxBytes-usedBytes {
					_ = unix.Close(dirFD)
					return ErrControlUnavailable
				}
				usedBytes += uint64(stat.Size)
			}
			if childName == transferStageRecordName {
				var stat unix.Stat_t
				if unix.Fstatat(dirFD, childName, &stat, unix.AT_SYMLINK_NOFOLLOW) != nil || stat.Size < 0 ||
					stat.Size > maxTransferStageRecord {
					_ = unix.Close(dirFD)
					return ErrControlUnavailable
				}
			}
		}
		if unix.Close(dirFD) != nil {
			return ErrControlUnavailable
		}
	}
	if objectCount > s.maxObjects || addingObject && objectCount >= s.maxObjects || usedBytes > s.maxBytes ||
		additionalBytes > s.maxBytes-usedBytes {
		return ErrControlUnavailable
	}
	return nil
}

func readTransferStageDirectory(fd int) ([]os.DirEntry, error) {
	duplicate, err := unix.Openat(fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, ErrControlUnavailable
	}
	directory := os.NewFile(uintptr(duplicate), "minecraft-transfer-directory-scan")
	if directory == nil {
		_ = unix.Close(duplicate)
		return nil, ErrControlUnavailable
	}
	entries, readErr := directory.ReadDir(-1)
	closeErr := directory.Close()
	if readErr != nil || closeErr != nil {
		return nil, ErrControlUnavailable
	}
	return entries, nil
}

// Close releases the store descriptors. It refuses to close while a stage is
// active so callers cannot invalidate a live operation's lock.
func (s *MinecraftTransferStageStore) Close() error {
	if s == nil {
		return ErrControlUnavailable
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.active {
		return ErrControlUnavailable
	}
	s.closed = true
	lockErr := unix.Close(s.lockFD)
	rootErr := unix.Close(s.rootFD)
	if lockErr != nil || rootErr != nil {
		return ErrControlUnavailable
	}
	return nil
}

// Begin serializes access, opens or creates only the ID-named child, removes
// safe stale partial files, and creates a private partial ciphertext when no
// final ciphertext already exists.
func (s *MinecraftTransferStageStore) Begin(ctx context.Context, transferID string) (*MinecraftTransferStage, error) {
	if s == nil || ctx == nil || !controlTransferIDPattern.MatchString(transferID) {
		return nil, ErrControlUnavailable
	}
	s.mu.Lock()
	if s.closed || s.active {
		s.mu.Unlock()
		return nil, ErrControlUnavailable
	}
	s.active = true
	s.mu.Unlock()
	resetActive := func() {
		s.mu.Lock()
		s.active = false
		s.mu.Unlock()
	}
	if err := flockContext(ctx, s.lockFD); err != nil {
		resetActive()
		return nil, ErrControlUnavailable
	}
	if err := ctx.Err(); err != nil {
		_ = unix.Flock(s.lockFD, unix.LOCK_UN)
		resetActive()
		return nil, ErrControlUnavailable
	}
	var existingEntry unix.Stat_t
	entryErr := unix.Fstatat(s.rootFD, transferID, &existingEntry, unix.AT_SYMLINK_NOFOLLOW)
	newObject := errors.Is(entryErr, unix.ENOENT)
	if entryErr != nil && !newObject || newObject && s.ensureStageCapacity(s.maxObjectBytes, true) != nil {
		_ = unix.Flock(s.lockFD, unix.LOCK_UN)
		resetActive()
		return nil, ErrControlUnavailable
	}
	if err := unix.Mkdirat(s.rootFD, transferID, 0700); err != nil && !errors.Is(err, unix.EEXIST) {
		_ = unix.Flock(s.lockFD, unix.LOCK_UN)
		resetActive()
		return nil, ErrControlUnavailable
	} else if err == nil && unix.Fsync(s.rootFD) != nil {
		_ = unix.Flock(s.lockFD, unix.LOCK_UN)
		resetActive()
		return nil, ErrControlUnavailable
	}
	dirFD, err := unix.Openat(s.rootFD, transferID, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil || !transferStageDirectoryStat(dirFD, uint32(unix.Geteuid()), uint32(unix.Getegid())) ||
		!sameDirectoryEntry(s.rootFD, transferID, dirFD) {
		if dirFD >= 0 {
			_ = unix.Close(dirFD)
		}
		_ = unix.Flock(s.lockFD, unix.LOCK_UN)
		resetActive()
		return nil, ErrControlUnavailable
	}
	transferLockFD, err := openTransferStageRegularFDAt(dirFD, transferStageTransferLock,
		unix.O_RDWR|unix.O_CREAT, 0600, uint32(unix.Geteuid()), uint32(unix.Getegid()))
	if err != nil || flockContext(ctx, transferLockFD) != nil {
		if transferLockFD >= 0 {
			_ = unix.Close(transferLockFD)
		}
		_ = unix.Close(dirFD)
		_ = unix.Flock(s.lockFD, unix.LOCK_UN)
		resetActive()
		return nil, ErrControlUnavailable
	}
	stage := &MinecraftTransferStage{TransferID: transferID, store: s, dirFD: dirFD, lockFD: transferLockFD}
	if err := stage.cleanAndInspectEntries(); err != nil {
		_ = stage.Close()
		return nil, ErrControlUnavailable
	}
	artifactExists, err := stage.entryExists(transferStageCiphertext)
	recordExists, recordErr := stage.entryExists(transferStageRecordName)
	if err != nil || recordErr != nil {
		_ = stage.Close()
		return nil, ErrControlUnavailable
	}
	if !artifactExists && !recordExists {
		if !newObject && s.ensureStageCapacity(s.maxObjectBytes, false) != nil {
			_ = stage.Close()
			return nil, ErrControlUnavailable
		}
		if err := stage.createPartialCiphertext(); err != nil {
			_ = stage.Close()
			return nil, ErrControlUnavailable
		}
	}
	return stage, nil
}

// Close removes an unpublished partial only if its name still resolves to the
// exact inode created by this stage, then releases all locks and descriptors.
func (stage *MinecraftTransferStage) Close() error {
	if stage == nil || stage.closed {
		return ErrControlUnavailable
	}
	stage.closed = true
	var resultErr error
	if stage.File != nil {
		if stage.fileName != "" && stage.fileIno != 0 {
			var entry unix.Stat_t
			if err := unix.Fstatat(stage.dirFD, stage.fileName, &entry, unix.AT_SYMLINK_NOFOLLOW); err == nil {
				if entry.Mode&unix.S_IFMT == unix.S_IFREG && uint64(entry.Dev) == stage.fileDev && entry.Ino == stage.fileIno &&
					entry.Nlink == 1 && entry.Uid == uint32(unix.Geteuid()) && entry.Gid == uint32(unix.Getegid()) &&
					entry.Mode&07777 == 0600 {
					if unix.Unlinkat(stage.dirFD, stage.fileName, 0) == nil {
						if stage.syncDir("dir-sync-partial-cleanup") != nil {
							resultErr = ErrControlUnavailable
						}
					} else {
						resultErr = ErrControlUnavailable
					}
				} else {
					resultErr = ErrControlUnavailable
				}
			} else if !errors.Is(err, unix.ENOENT) {
				resultErr = ErrControlUnavailable
			}
			stage.fileName = ""
		}
		if stage.File.Close() != nil {
			resultErr = ErrControlUnavailable
		}
		stage.File = nil
	}
	if stage.lockFD >= 0 {
		if unix.Flock(stage.lockFD, unix.LOCK_UN) != nil || unix.Close(stage.lockFD) != nil {
			resultErr = ErrControlUnavailable
		}
		stage.lockFD = -1
	}
	if stage.dirFD >= 0 {
		if unix.Close(stage.dirFD) != nil {
			resultErr = ErrControlUnavailable
		}
		stage.dirFD = -1
	}
	if stage.store != nil {
		if unix.Flock(stage.store.lockFD, unix.LOCK_UN) != nil {
			resultErr = ErrControlUnavailable
		}
		stage.store.mu.Lock()
		stage.store.active = false
		stage.store.mu.Unlock()
	}
	return resultErr
}

// Publish syncs, rehashes, and no-replace publishes the ciphertext, then
// publishes its canonical ready record. A record is never acknowledged here.
func (stage *MinecraftTransferStage) Publish(result MinecraftTransferDownloadResult, now time.Time) (transferStageRecord, error) {
	if stage == nil || stage.closed || stage.File == nil || stage.fileName == "" ||
		result.TransferID != stage.TransferID || !validTransferDownloadResult(result) {
		return transferStageRecord{}, ErrControlUnavailable
	}
	if err := stage.checkpoint("ciphertext-sync"); err != nil || stage.File.Sync() != nil {
		return transferStageRecord{}, ErrControlUnavailable
	}
	if err := validateStageFile(stage.File, uint32(unix.Geteuid()), uint32(unix.Getegid()), result.CiphertextBytes,
		result.CiphertextSHA256); err != nil {
		return transferStageRecord{}, ErrControlUnavailable
	}
	if err := stage.checkpoint("ciphertext-rename"); err != nil ||
		unix.Renameat2(stage.dirFD, stage.fileName, stage.dirFD, transferStageCiphertext, unix.RENAME_NOREPLACE) != nil {
		return transferStageRecord{}, ErrControlUnavailable
	}
	stage.fileName = ""
	if err := stage.syncDir("dir-sync-ciphertext"); err != nil {
		return transferStageRecord{}, ErrControlUnavailable
	}
	record, err := newTransferStageRecord(result, now)
	if err != nil {
		return transferStageRecord{}, ErrControlUnavailable
	}
	if err := stage.publishRecord(record, true); err != nil {
		return transferStageRecord{}, ErrControlUnavailable
	}
	return record, nil
}

// AdoptExisting publishes a ready record only after a pre-existing crash-shaped
// artifact has been matched to the current HomeOS-signed manifest and digest.
func (stage *MinecraftTransferStage) AdoptExisting(result MinecraftTransferDownloadResult, now time.Time) (transferStageRecord, error) {
	if stage == nil || stage.closed || stage.File != nil || result.TransferID != stage.TransferID ||
		!validTransferDownloadResult(result) {
		return transferStageRecord{}, ErrControlUnavailable
	}
	if err := validateTransferArtifactAt(stage.dirFD, result, uint32(unix.Geteuid()), uint32(unix.Getegid())); err != nil {
		return transferStageRecord{}, ErrControlUnavailable
	}
	record, err := newTransferStageRecord(result, now)
	if err != nil || stage.publishRecord(record, true) != nil {
		return transferStageRecord{}, ErrControlUnavailable
	}
	return record, nil
}

// LoadReady opens and revalidates a canonical record and its complete
// ciphertext. Cryptographic pin checks are performed by StageMinecraftTransfer.
func (stage *MinecraftTransferStage) LoadReady(transferID string) (transferStageRecord, *os.File, error) {
	if stage == nil || stage.closed || transferID != stage.TransferID || !controlTransferIDPattern.MatchString(transferID) {
		return transferStageRecord{}, nil, ErrControlUnavailable
	}
	record, err := stage.readRecord()
	if err != nil || record.State != "ready" && record.State != "acknowledged" ||
		!validTransferStageRecord(record, transferID) {
		return transferStageRecord{}, nil, ErrControlUnavailable
	}
	file, err := openTransferStageRegularFileAt(stage.dirFD, transferStageCiphertext, unix.O_RDWR,
		uint32(unix.Geteuid()), uint32(unix.Getegid()))
	if err != nil || file.Sync() != nil || validateStageFile(file, uint32(unix.Geteuid()), uint32(unix.Getegid()),
		record.CiphertextBytes, record.CiphertextSHA256) != nil {
		if file != nil {
			_ = file.Close()
		}
		return transferStageRecord{}, nil, ErrControlUnavailable
	}
	if err := stage.syncDir("dir-sync-revalidate"); err != nil {
		_ = file.Close()
		return transferStageRecord{}, nil, ErrControlUnavailable
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		_ = file.Close()
		return transferStageRecord{}, nil, ErrControlUnavailable
	}
	return record, file, nil
}

// MarkAcknowledged atomically changes only the exact ready record to
// acknowledged after a valid HomeOS completion response has been received.
func (stage *MinecraftTransferStage) MarkAcknowledged(record transferStageRecord, now time.Time) error {
	if stage == nil || stage.closed || record.TransferID != stage.TransferID || record.State != "ready" ||
		!validTransferStageRecord(record, stage.TransferID) || !validTransferStageTime(now) {
		return ErrControlUnavailable
	}
	current, err := stage.readRecord()
	if err != nil || current.State != "ready" || !sameTransferStageRecord(current, record) {
		return ErrControlUnavailable
	}
	current.State = "acknowledged"
	current.UpdatedAt = canonicalTransferStageTime(now)
	if err := stage.publishRecord(current, false); err != nil {
		return ErrControlUnavailable
	}
	return nil
}

func (stage *MinecraftTransferStage) publishRecord(record transferStageRecord, noReplace bool) error {
	if !validTransferStageRecord(record, stage.TransferID) {
		return ErrControlUnavailable
	}
	data, err := json.Marshal(record)
	if err != nil || len(data) == 0 || len(data) > maxTransferStageRecord {
		return ErrControlUnavailable
	}
	partialName, fd, err := stage.createPartialRecord()
	if err != nil {
		return ErrControlUnavailable
	}
	file := os.NewFile(uintptr(fd), "transfer-record-stage")
	if file == nil {
		_ = unix.Close(fd)
		_ = unix.Unlinkat(stage.dirFD, partialName, 0)
		return ErrControlUnavailable
	}
	writeErr := stage.checkpoint("record-write")
	if writeErr == nil {
		writeErr = writeAll(file, data)
	}
	clear(data)
	if writeErr == nil {
		writeErr = stage.checkpoint("record-sync")
	}
	if writeErr == nil {
		writeErr = file.Sync()
	}
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil {
		_ = unlinkExact(stage.dirFD, partialName, uint32(unix.Geteuid()), uint32(unix.Getegid()))
		return ErrControlUnavailable
	}
	flags := uint(unix.RENAME_NOREPLACE)
	if !noReplace {
		flags = 0
		currentFD, openErr := unix.Openat(stage.dirFD, transferStageRecordName,
			unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if openErr != nil || !validTransferStageRegularFD(currentFD, uint32(unix.Geteuid()), uint32(unix.Getegid())) {
			if currentFD >= 0 {
				_ = unix.Close(currentFD)
			}
			_ = unlinkExact(stage.dirFD, partialName, uint32(unix.Geteuid()), uint32(unix.Getegid()))
			return ErrControlUnavailable
		}
		_ = unix.Close(currentFD)
	}
	if err := stage.checkpoint("record-rename"); err != nil ||
		unix.Renameat2(stage.dirFD, partialName, stage.dirFD, transferStageRecordName, flags) != nil {
		_ = unlinkExact(stage.dirFD, partialName, uint32(unix.Geteuid()), uint32(unix.Getegid()))
		return ErrControlUnavailable
	}
	if err := stage.syncDir("dir-sync-record"); err != nil {
		return ErrControlUnavailable
	}
	return nil
}

func (stage *MinecraftTransferStage) readRecord() (transferStageRecord, error) {
	file, err := openTransferStageRegularFileAt(stage.dirFD, transferStageRecordName, unix.O_RDWR,
		uint32(unix.Geteuid()), uint32(unix.Getegid()))
	if err != nil {
		return transferStageRecord{}, ErrControlUnavailable
	}
	defer file.Close()
	if file.Sync() != nil {
		return transferStageRecord{}, ErrControlUnavailable
	}
	stat, err := file.Stat()
	if err != nil || stat.Size() <= 0 || stat.Size() > maxTransferStageRecord {
		return transferStageRecord{}, ErrControlUnavailable
	}
	data, err := io.ReadAll(io.LimitReader(file, maxTransferStageRecord+1))
	if err != nil || len(data) == 0 || len(data) > maxTransferStageRecord || manifest.ValidateJSON(data) != nil {
		clear(data)
		return transferStageRecord{}, ErrControlUnavailable
	}
	var record transferStageRecord
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&record) != nil || decoder.Decode(new(any)) != io.EOF {
		clear(data)
		return transferStageRecord{}, ErrControlUnavailable
	}
	canonical, marshalErr := json.Marshal(record)
	if marshalErr != nil || !bytes.Equal(data, canonical) {
		clear(data)
		clear(canonical)
		return transferStageRecord{}, ErrControlUnavailable
	}
	clear(data)
	clear(canonical)
	if !validTransferStageRecord(record, record.TransferID) {
		return transferStageRecord{}, ErrControlUnavailable
	}
	return record, nil
}

func (stage *MinecraftTransferStage) createPartialCiphertext() error {
	name, err := transferStagePartialName("ciphertext")
	if err != nil {
		return ErrControlUnavailable
	}
	fd, err := unix.Openat(stage.dirFD, name,
		unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return ErrControlUnavailable
	}
	var stat unix.Stat_t
	if unix.Fstat(fd, &stat) != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Uid != uint32(unix.Geteuid()) ||
		stat.Gid != uint32(unix.Getegid()) || stat.Mode&07777 != 0600 || stat.Nlink != 1 {
		_ = unix.Close(fd)
		_ = unix.Unlinkat(stage.dirFD, name, 0)
		return ErrControlUnavailable
	}
	stage.File = os.NewFile(uintptr(fd), "minecraft-transfer-ciphertext-stage")
	if stage.File == nil {
		_ = unix.Close(fd)
		_ = unix.Unlinkat(stage.dirFD, name, 0)
		return ErrControlUnavailable
	}
	stage.fileName, stage.fileDev, stage.fileIno = name, uint64(stat.Dev), stat.Ino
	return nil
}

func (stage *MinecraftTransferStage) createPartialRecord() (string, int, error) {
	for attempts := 0; attempts < 4; attempts++ {
		name, err := transferStagePartialName("record")
		if err != nil {
			return "", -1, ErrControlUnavailable
		}
		fd, err := unix.Openat(stage.dirFD, name,
			unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
		if err == nil {
			var stat unix.Stat_t
			if unix.Fstat(fd, &stat) != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Uid != uint32(unix.Geteuid()) ||
				stat.Gid != uint32(unix.Getegid()) || stat.Mode&07777 != 0600 || stat.Nlink != 1 {
				_ = unix.Close(fd)
				_ = unix.Unlinkat(stage.dirFD, name, 0)
				return "", -1, ErrControlUnavailable
			}
			return name, fd, nil
		}
		if !errors.Is(err, unix.EEXIST) {
			return "", -1, ErrControlUnavailable
		}
	}
	return "", -1, ErrControlUnavailable
}

func (stage *MinecraftTransferStage) cleanAndInspectEntries() error {
	fd, err := unix.Openat(stage.dirFD, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return ErrControlUnavailable
	}
	directory := os.NewFile(uintptr(fd), "minecraft-transfer-stage-directory")
	if directory == nil {
		_ = unix.Close(fd)
		return ErrControlUnavailable
	}
	entries, readErr := directory.ReadDir(-1)
	closeErr := directory.Close()
	if readErr != nil || closeErr != nil {
		return ErrControlUnavailable
	}
	removed := false
	for _, entry := range entries {
		name := entry.Name()
		if name == transferStageCiphertext || name == transferStageRecordName || name == transferStageTransferLock {
			if !validStageEntryAt(stage.dirFD, name, uint32(unix.Geteuid()), uint32(unix.Getegid())) {
				return ErrControlUnavailable
			}
			continue
		}
		if !transferStagePartPattern.MatchString(name) || !validTransferStageRegularEntry(stage.dirFD, name,
			uint32(unix.Geteuid()), uint32(unix.Getegid())) {
			return ErrControlUnavailable
		}
		if err := stage.checkpoint("partial-cleanup"); err != nil || unix.Unlinkat(stage.dirFD, name, 0) != nil {
			return ErrControlUnavailable
		}
		removed = true
	}
	if removed {
		return stage.syncDir("dir-sync-partials")
	}
	return nil
}

func (stage *MinecraftTransferStage) entryExists(name string) (bool, error) {
	var stat unix.Stat_t
	err := unix.Fstatat(stage.dirFD, name, &stat, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, unix.ENOENT) {
		return false, nil
	}
	if err != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Uid != uint32(unix.Geteuid()) ||
		stat.Gid != uint32(unix.Getegid()) || stat.Mode&07777 != 0600 || stat.Nlink != 1 {
		return false, ErrControlUnavailable
	}
	return true, nil
}

func (stage *MinecraftTransferStage) checkpoint(name string) error {
	if stage == nil || stage.store == nil || stage.store.fail == nil {
		return nil
	}
	return stage.store.fail(name)
}

func (stage *MinecraftTransferStage) syncDir(point string) error {
	if err := stage.checkpoint(point); err != nil {
		return ErrControlUnavailable
	}
	if unix.Fsync(stage.dirFD) != nil {
		return ErrControlUnavailable
	}
	return nil
}

func (stage *MinecraftTransferStage) downloadWriter() io.Writer {
	return transferStageWriter{stage: stage, file: stage.File}
}

type transferStageWriter struct {
	stage *MinecraftTransferStage
	file  *os.File
}

func (writer transferStageWriter) Write(data []byte) (int, error) {
	if writer.stage == nil || writer.file == nil || writer.stage.checkpoint("partial-write") != nil {
		return 0, ErrControlUnavailable
	}
	return writer.file.Write(data)
}

func newTransferStageRecord(result MinecraftTransferDownloadResult, now time.Time) (transferStageRecord, error) {
	if !validTransferDownloadResult(result) || !validTransferStageTime(now) {
		return transferStageRecord{}, ErrControlUnavailable
	}
	now = canonicalTransferStageTime(now)
	record := transferStageRecord{Version: transferStageRecordVersion, State: "ready", TransferID: result.TransferID,
		Manifest: result.Manifest, Signature: result.Signature, CiphertextBytes: result.CiphertextBytes,
		CiphertextSHA256: result.CiphertextSHA256, ChunkCount: result.ChunkCount, CreatedAt: now, UpdatedAt: now}
	if !validTransferStageRecord(record, record.TransferID) {
		return transferStageRecord{}, ErrControlUnavailable
	}
	return record, nil
}

func validTransferDownloadResult(result MinecraftTransferDownloadResult) bool {
	if !controlTransferIDPattern.MatchString(result.TransferID) || result.Manifest.ManifestID != result.TransferID ||
		!isCanonicalTransferDigest(result.CiphertextSHA256) || result.CiphertextBytes == 0 ||
		result.CiphertextBytes > uint64(minecraftremote.MaxEncryptedTransferBytes) {
		return false
	}
	response := minecraftTransferManifestResponse{TransferID: result.TransferID, Manifest: result.Manifest,
		Signature: result.Signature, CiphertextBytes: result.CiphertextBytes,
		CiphertextSHA256: result.CiphertextSHA256, ChunkCount: result.ChunkCount}
	maximumCiphertextBytes, err := minecraftremote.MaxEncryptedArchiveSize(result.Manifest.ArchiveBytes)
	if err != nil || result.CiphertextBytes < result.Manifest.ArchiveBytes || result.CiphertextBytes > maximumCiphertextBytes {
		return false
	}
	expectedChunks := (result.CiphertextBytes + minecraftremote.TransferChunkSize - 1) / minecraftremote.TransferChunkSize
	return result.ChunkCount == expectedChunks && result.ChunkCount > 0 && result.ChunkCount <= uint64(^uint32(0))+1 &&
		minecraftremote.ValidateTransferManifest(result.Manifest) == nil && canonicalTransferSignature(result.Signature) &&
		result.Manifest.SourceID == "local" && result.Manifest.Direction == "local-to-remote" && response.TransferID == result.TransferID
}

func canonicalTransferSignature(value string) bool {
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil || len(decoded) != ed25519.SignatureSize || base64.RawURLEncoding.EncodeToString(decoded) != value {
		clear(decoded)
		return false
	}
	clear(decoded)
	return true
}

func validTransferStageRecord(record transferStageRecord, transferID string) bool {
	if record.Version != transferStageRecordVersion || (record.State != "ready" && record.State != "acknowledged") ||
		record.TransferID != transferID || !controlTransferIDPattern.MatchString(transferID) ||
		!validTransferStageTime(record.CreatedAt) || !validTransferStageTime(record.UpdatedAt) ||
		record.UpdatedAt.Before(record.CreatedAt) || !isCanonicalTransferDigest(record.CiphertextSHA256) ||
		record.CiphertextBytes == 0 || record.CiphertextBytes > uint64(minecraftremote.MaxEncryptedTransferBytes) ||
		record.ChunkCount == 0 || record.ChunkCount > uint64(^uint32(0))+1 || record.Manifest.ManifestID != transferID ||
		minecraftremote.ValidateTransferManifest(record.Manifest) != nil || !canonicalTransferSignature(record.Signature) ||
		record.Manifest.SourceID != "local" || record.Manifest.Direction != "local-to-remote" {
		return false
	}
	maxCiphertext, err := minecraftremote.MaxEncryptedArchiveSize(record.Manifest.ArchiveBytes)
	if err != nil || record.CiphertextBytes < record.Manifest.ArchiveBytes || record.CiphertextBytes > maxCiphertext {
		return false
	}
	wantChunks := (record.CiphertextBytes + minecraftremote.TransferChunkSize - 1) / minecraftremote.TransferChunkSize
	return record.ChunkCount == wantChunks
}

func validTransferStageTime(value time.Time) bool {
	return !value.IsZero() && value.Year() >= 2020 && value.Year() <= 2200 && value.Location() != nil &&
		value.UTC().Equal(value) && value.Nanosecond() >= 0
}

func canonicalTransferStageTime(value time.Time) time.Time { return value.UTC().Round(0) }

func (c *ControlClient) validateTransferStageRecord(record transferStageRecord, transferID string) bool {
	if c == nil || !validTransferStageRecord(record, transferID) || record.State != "ready" && record.State != "acknowledged" ||
		!c.validRunnerTransferRecipientBinding() {
		return false
	}
	key, keyID, ok := c.transferSigningPinCopy()
	if !ok {
		return false
	}
	defer clear(key)
	response := minecraftTransferManifestResponse{TransferID: record.TransferID, Manifest: record.Manifest,
		Signature: record.Signature, CiphertextBytes: record.CiphertextBytes,
		CiphertextSHA256: record.CiphertextSHA256, ChunkCount: record.ChunkCount}
	return c.validMinecraftTransferManifest(response, transferID, key, keyID)
}

func transferStageResult(record transferStageRecord) MinecraftTransferDownloadResult {
	return MinecraftTransferDownloadResult{TransferID: record.TransferID, Manifest: record.Manifest,
		Signature: record.Signature, CiphertextBytes: record.CiphertextBytes,
		CiphertextSHA256: record.CiphertextSHA256, ChunkCount: record.ChunkCount}
}

func sameTransferStageRecord(left, right transferStageRecord) bool {
	leftData, leftErr := json.Marshal(left)
	rightData, rightErr := json.Marshal(right)
	defer clear(leftData)
	defer clear(rightData)
	return leftErr == nil && rightErr == nil && bytes.Equal(leftData, rightData)
}

func validateStageFile(file *os.File, uid, gid uint32, expectedBytes uint64, expectedDigest string) error {
	if file == nil || expectedBytes == 0 || expectedBytes > uint64(minecraftremote.MaxEncryptedTransferBytes) ||
		!isCanonicalTransferDigest(expectedDigest) {
		return ErrControlUnavailable
	}
	fd := int(file.Fd())
	var stat unix.Stat_t
	if unix.Fstat(fd, &stat) != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Uid != uid || stat.Gid != gid ||
		stat.Mode&07777 != 0600 || stat.Nlink != 1 || stat.Size < 0 || uint64(stat.Size) != expectedBytes {
		return ErrControlUnavailable
	}
	actualDigest, actualBytes, err := hashStageFile(file, expectedBytes)
	if err != nil || actualBytes != expectedBytes || actualDigest != expectedDigest {
		return ErrControlUnavailable
	}
	var after unix.Stat_t
	if unix.Fstat(fd, &after) != nil || !sameStageFileIdentity(stat, after) {
		return ErrControlUnavailable
	}
	return nil
}

func validateTransferArtifactAt(dirFD int, result MinecraftTransferDownloadResult, uid, gid uint32) error {
	file, err := openTransferStageRegularFileAt(dirFD, transferStageCiphertext, unix.O_RDWR, uid, gid)
	if err != nil {
		return ErrControlUnavailable
	}
	defer file.Close()
	if file.Sync() != nil || unix.Fsync(dirFD) != nil {
		return ErrControlUnavailable
	}
	return validateStageFile(file, uid, gid, result.CiphertextBytes, result.CiphertextSHA256)
}

func hashStageFile(file *os.File, expectedBytes uint64) (string, uint64, error) {
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return "", 0, ErrControlUnavailable
	}
	hasher := sha256.New()
	count, err := io.CopyN(hasher, file, int64(expectedBytes))
	if err != nil || uint64(count) != expectedBytes {
		return "", uint64(max(count, 0)), ErrControlUnavailable
	}
	var extra [1]byte
	extraCount, extraErr := file.Read(extra[:])
	if extraCount != 0 || extraErr != io.EOF {
		return "", uint64(count), ErrControlUnavailable
	}
	return hex.EncodeToString(hasher.Sum(nil)), uint64(count), nil
}

func sameStageFileIdentity(before, after unix.Stat_t) bool {
	return before.Dev == after.Dev && before.Ino == after.Ino && before.Mode == after.Mode && before.Uid == after.Uid &&
		before.Gid == after.Gid && before.Nlink == after.Nlink && before.Size == after.Size &&
		before.Mtim == after.Mtim && before.Ctim == after.Ctim
}

func openTransferStageRegularFileAt(dirFD int, name string, flags int, uid, gid uint32) (*os.File, error) {
	fd, err := unix.Openat(dirFD, name, flags|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, ErrControlUnavailable
	}
	if !validTransferStageRegularFD(fd, uid, gid) || !sameRegularEntry(dirFD, name, fd) {
		_ = unix.Close(fd)
		return nil, ErrControlUnavailable
	}
	file := os.NewFile(uintptr(fd), name)
	if file == nil {
		_ = unix.Close(fd)
		return nil, ErrControlUnavailable
	}
	return file, nil
}

func openTransferStageRegularFDAt(dirFD int, name string, flags, mode int, uid, gid uint32) (int, error) {
	fd, err := unix.Openat(dirFD, name, flags|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, uint32(mode))
	if err != nil {
		return -1, ErrControlUnavailable
	}
	if !validTransferStageRegularFD(fd, uid, gid) || !sameRegularEntry(dirFD, name, fd) {
		_ = unix.Close(fd)
		return -1, ErrControlUnavailable
	}
	return fd, nil
}

func validTransferStageRegularFD(fd int, uid, gid uint32) bool {
	var stat unix.Stat_t
	return unix.Fstat(fd, &stat) == nil && stat.Mode&unix.S_IFMT == unix.S_IFREG && stat.Uid == uid && stat.Gid == gid &&
		stat.Mode&07777 == 0600 && stat.Nlink == 1
}

func validTransferStageRegularEntry(dirFD int, name string, uid, gid uint32) bool {
	var stat unix.Stat_t
	return unix.Fstatat(dirFD, name, &stat, unix.AT_SYMLINK_NOFOLLOW) == nil && stat.Mode&unix.S_IFMT == unix.S_IFREG &&
		stat.Uid == uid && stat.Gid == gid && stat.Mode&07777 == 0600 && stat.Nlink == 1
}

func validStageEntryAt(dirFD int, name string, uid, gid uint32) bool {
	file, err := openTransferStageRegularFileAt(dirFD, name, unix.O_RDONLY, uid, gid)
	if err != nil {
		return false
	}
	return file.Close() == nil
}

func transferStageDirectoryStat(fd int, uid, gid uint32) bool {
	var stat unix.Stat_t
	return fd >= 0 && unix.Fstat(fd, &stat) == nil && stat.Mode&unix.S_IFMT == unix.S_IFDIR && stat.Uid == uid &&
		stat.Gid == gid && stat.Mode&07777 == 0700
}

func sameDirectoryEntry(parentFD int, name string, childFD int) bool {
	var pathStat, fdStat unix.Stat_t
	return unix.Fstatat(parentFD, name, &pathStat, unix.AT_SYMLINK_NOFOLLOW) == nil &&
		unix.Fstat(childFD, &fdStat) == nil && pathStat.Mode&unix.S_IFMT == unix.S_IFDIR &&
		pathStat.Dev == fdStat.Dev && pathStat.Ino == fdStat.Ino
}

func sameRegularEntry(parentFD int, name string, fd int) bool {
	var pathStat, fdStat unix.Stat_t
	return unix.Fstatat(parentFD, name, &pathStat, unix.AT_SYMLINK_NOFOLLOW) == nil &&
		unix.Fstat(fd, &fdStat) == nil && pathStat.Mode&unix.S_IFMT == unix.S_IFREG &&
		pathStat.Dev == fdStat.Dev && pathStat.Ino == fdStat.Ino && pathStat.Nlink == fdStat.Nlink
}

func flockContext(ctx context.Context, fd int) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return nil
		}
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EAGAIN) && !errors.Is(err, unix.EINTR) {
			return err
		}
		timer := time.NewTimer(20 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func transferStagePartialName(prefix string) (string, error) {
	var randomBytes [16]byte
	if _, err := io.ReadFull(rand.Reader, randomBytes[:]); err != nil {
		return "", err
	}
	name := "." + prefix + "-" + hex.EncodeToString(randomBytes[:]) + ".part"
	clear(randomBytes[:])
	return name, nil
}

func unlinkExact(dirFD int, name string, uid, gid uint32) error {
	if !transferStagePartPattern.MatchString(name) || !validTransferStageRegularEntry(dirFD, name, uid, gid) {
		return ErrControlUnavailable
	}
	return unix.Unlinkat(dirFD, name, 0)
}

func writeAll(file *os.File, data []byte) error {
	for len(data) > 0 {
		written, err := file.Write(data)
		if written < 0 || written > len(data) {
			return ErrControlUnavailable
		}
		data = data[written:]
		if err != nil {
			return err
		}
		if written == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

// StageMinecraftTransfer durably publishes and validates ciphertext before it
// sends HomeOS the completion request. A true reused result means a published
// ready or acknowledged object was verified and reused.
func (c *ControlClient) StageMinecraftTransfer(ctx context.Context, stateDir, transferID string) (MinecraftTransferDownloadResult, bool, error) {
	return c.stageMinecraftTransfer(ctx, stateDir, transferID, OpenMinecraftTransferStageStore)
}

func (c *ControlClient) stageMinecraftTransfer(ctx context.Context, stateDir, transferID string,
	openStore func(string) (*MinecraftTransferStageStore, error)) (MinecraftTransferDownloadResult, bool, error) {
	if c == nil || ctx == nil || !controlTransferIDPattern.MatchString(transferID) || ctx.Err() != nil {
		return MinecraftTransferDownloadResult{}, false, ErrControlUnavailable
	}
	if openStore == nil {
		return MinecraftTransferDownloadResult{}, false, ErrControlUnavailable
	}
	store, err := openStore(stateDir)
	if err != nil {
		return MinecraftTransferDownloadResult{}, false, ErrControlUnavailable
	}
	defer store.Close()
	stage, err := store.Begin(ctx, transferID)
	if err != nil {
		return MinecraftTransferDownloadResult{}, false, ErrControlUnavailable
	}
	defer stage.Close()
	recordExists, err := stage.entryExists(transferStageRecordName)
	if err != nil {
		return MinecraftTransferDownloadResult{}, false, ErrControlUnavailable
	}
	if recordExists {
		record, ciphertext, err := stage.LoadReady(transferID)
		if err != nil || c.validateTransferStageRecord(record, transferID) != true {
			if ciphertext != nil {
				_ = ciphertext.Close()
			}
			return MinecraftTransferDownloadResult{}, false, ErrControlUnavailable
		}
		_ = ciphertext.Close()
		if record.State == "acknowledged" {
			return transferStageResult(record), true, nil
		}
		if err := c.AcknowledgeMinecraftTransferDownload(ctx, record); err != nil ||
			stage.MarkAcknowledged(record, c.now().UTC()) != nil {
			return MinecraftTransferDownloadResult{}, false, ErrControlUnavailable
		}
		return transferStageResult(transferStageRecord{Version: record.Version, State: "acknowledged", TransferID: record.TransferID,
			Manifest: record.Manifest, Signature: record.Signature, CiphertextBytes: record.CiphertextBytes,
			CiphertextSHA256: record.CiphertextSHA256, ChunkCount: record.ChunkCount,
			CreatedAt: record.CreatedAt, UpdatedAt: canonicalTransferStageTime(c.now().UTC())}), true, nil
	}

	transferKey, transferKeyID, ok := c.transferSigningPinCopy()
	if !ok || !c.validRunnerTransferRecipientBinding() {
		clear(transferKey)
		return MinecraftTransferDownloadResult{}, false, ErrControlUnavailable
	}
	response, err := c.getMinecraftTransferManifest(ctx, transferID, transferKey, transferKeyID)
	clear(transferKey)
	if err != nil {
		return MinecraftTransferDownloadResult{}, false, ErrControlUnavailable
	}
	result := MinecraftTransferDownloadResult{TransferID: response.TransferID, Manifest: response.Manifest,
		Signature: response.Signature, CiphertextBytes: response.CiphertextBytes,
		CiphertextSHA256: response.CiphertextSHA256, ChunkCount: response.ChunkCount}
	artifactExists, err := stage.entryExists(transferStageCiphertext)
	if err != nil {
		return MinecraftTransferDownloadResult{}, false, ErrControlUnavailable
	}
	if artifactExists {
		if err := validateTransferArtifactAt(stage.dirFD, result, uint32(unix.Geteuid()), uint32(unix.Getegid())); err != nil {
			return MinecraftTransferDownloadResult{}, false, ErrControlUnavailable
		}
		if _, err := stage.AdoptExisting(result, c.now().UTC()); err != nil {
			return MinecraftTransferDownloadResult{}, false, ErrControlUnavailable
		}
	} else {
		if stage.File == nil {
			return MinecraftTransferDownloadResult{}, false, ErrControlUnavailable
		}
		result, err = c.downloadMinecraftTransferChunks(ctx, transferID, response, stage.downloadWriter())
		if err != nil {
			return MinecraftTransferDownloadResult{}, false, ErrControlUnavailable
		}
		if _, err := stage.Publish(result, c.now().UTC()); err != nil {
			return MinecraftTransferDownloadResult{}, false, ErrControlUnavailable
		}
	}
	record, ciphertext, err := stage.LoadReady(transferID)
	if err != nil || c.validateTransferStageRecord(record, transferID) != true {
		if ciphertext != nil {
			_ = ciphertext.Close()
		}
		return MinecraftTransferDownloadResult{}, false, ErrControlUnavailable
	}
	_ = ciphertext.Close()
	if err := c.AcknowledgeMinecraftTransferDownload(ctx, record); err != nil ||
		stage.MarkAcknowledged(record, c.now().UTC()) != nil {
		return MinecraftTransferDownloadResult{}, false, ErrControlUnavailable
	}
	return transferStageResult(transferStageRecord{Version: record.Version, State: "acknowledged", TransferID: record.TransferID,
		Manifest: record.Manifest, Signature: record.Signature, CiphertextBytes: record.CiphertextBytes,
		CiphertextSHA256: record.CiphertextSHA256, ChunkCount: record.ChunkCount,
		CreatedAt: record.CreatedAt, UpdatedAt: canonicalTransferStageTime(c.now().UTC())}), false, nil
}

func (c *ControlClient) AcknowledgeMinecraftTransferDownload(ctx context.Context, record transferStageRecord) error {
	if err := c.acknowledgeMinecraftTransferDownloadDetailed(ctx, record); err != nil {
		return ErrControlUnavailable
	}
	return nil
}

func (c *ControlClient) acknowledgeMinecraftTransferDownloadDetailed(ctx context.Context, record transferStageRecord) error {
	if c == nil || ctx == nil || record.State != "ready" || !c.validateTransferStageRecord(record, record.TransferID) {
		return errors.New("ack record validation failed")
	}
	body, err := json.Marshal(struct {
		CiphertextBytes  uint64 `json:"ciphertextBytes"`
		CiphertextSHA256 string `json:"ciphertextSha256"`
	}{CiphertextBytes: record.CiphertextBytes, CiphertextSHA256: record.CiphertextSHA256})
	if err != nil || len(body) == 0 || len(body) > 1024 {
		clear(body)
		return errors.New("ack request encoding failed")
	}
	defer clear(body)
	path := minecraftTransferManifestPath + c.identity.RunnerID + "/transfers/" + record.TransferID + "/complete"
	status, headers, responseBody, err := c.postTransferCompletion(ctx, path, body)
	if err != nil {
		return errors.New("ack HTTP request rejected")
	}
	defer clear(responseBody)
	if status != 200 || !hasExactResponseHeader(headers, "Cache-Control", "private, no-store") ||
		!hasExactResponseHeader(headers, "Content-Type", "application/json; charset=utf-8") ||
		!hasExactResponseHeader(headers, "X-Content-Type-Options", "nosniff") || len(headers.Values("Content-Encoding")) != 0 ||
		len(headers.Values("Retry-After")) != 0 || len(responseBody) == 0 || manifest.ValidateJSON(responseBody) != nil {
		return errors.New("ack HTTP response metadata rejected")
	}
	var response struct {
		TransferID *string `json:"transferId"`
		State      *string `json:"state"`
		Replayed   *bool   `json:"replayed"`
	}
	decoder := json.NewDecoder(bytes.NewReader(responseBody))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&response) != nil || decoder.Decode(new(any)) != io.EOF || response.TransferID == nil ||
		response.State == nil || response.Replayed == nil || *response.TransferID != record.TransferID || *response.State != "downloaded" {
		return errors.New("ack JSON response rejected")
	}
	return nil
}

func (c *ControlClient) postTransferCompletion(ctx context.Context, path string, body []byte) (int, http.Header, []byte, error) {
	status, headers, responseBody, _, err := c.postCompletionRequest(ctx, path, body, 1024)
	return status, headers, responseBody, err
}

type minecraftTargetStageCompletionResponse struct {
	TransferID  string                            `json:"transferId"`
	CandidateID string                            `json:"candidateId"`
	Placement   minecraftremote.Placement         `json:"placement"`
	Job         minecraftTargetStageCompletionJob `json:"job"`
	Replayed    *bool                             `json:"replayed"`
}

type minecraftTargetStageCompletionJob struct {
	JobID              string                           `json:"jobId"`
	ProfileID          string                           `json:"profileId"`
	RequestID          string                           `json:"requestId"`
	Action             string                           `json:"action"`
	State              string                           `json:"state"`
	WorkflowID         string                           `json:"workflowId,omitempty"`
	WorkflowKind       minecraftremote.PlacementJobKind `json:"workflowKind,omitempty"`
	PlacementJobID     string                           `json:"placementJobId,omitempty"`
	PlacementJobKind   minecraftremote.PlacementJobKind `json:"placementJobKind,omitempty"`
	PriorWorkloadEpoch uint64                           `json:"priorWorkloadEpoch"`
	WorkloadEpoch      uint64                           `json:"workloadEpoch"`
	ResultingRevision  uint64                           `json:"resultingRevision"`
	Placement          minecraftremote.Placement        `json:"placement"`
	ReceiptDigest      string                           `json:"receiptDigest,omitempty"`
	CreatedAt          time.Time                        `json:"createdAt"`
	UpdatedAt          time.Time                        `json:"updatedAt"`
}

func (c *ControlClient) completeMinecraftTargetStageReceipt(ctx context.Context, transferID string, body []byte,
	envelope minecraftremote.MinecraftTargetStageReceiptEnvelope) error {
	if c == nil || ctx == nil || !controlTransferIDPattern.MatchString(transferID) ||
		len(body) == 0 || len(body) > 4096 || envelope.Receipt.TransferID != transferID ||
		envelope.Receipt.TargetID != c.identity.RunnerID {
		return ErrControlUnavailable
	}
	parsedEnvelope, err := minecraftremote.ParseMinecraftTargetStageReceiptEnvelope(body)
	if err != nil || parsedEnvelope != envelope {
		return ErrControlUnavailable
	}
	digest, err := minecraftremote.MinecraftTargetStageReceiptDigestHex(envelope.Receipt)
	if err != nil || !hex64Pattern.MatchString(digest) {
		return ErrControlUnavailable
	}
	path := minecraftTransferManifestPath + c.identity.RunnerID + "/transfers/" + transferID + "/stage-receipt"
	status, headers, responseBody, requestID, err := c.postCompletionRequest(ctx, path, body, 8192)
	if err != nil {
		return ErrControlUnavailable
	}
	defer clear(responseBody)
	if status != http.StatusOK || !hasExactResponseHeader(headers, "Cache-Control", "private, no-store") ||
		!hasExactResponseHeader(headers, "Content-Type", "application/json; charset=utf-8") ||
		!hasExactResponseHeader(headers, "X-Content-Type-Options", "nosniff") || len(headers.Values("Content-Encoding")) != 0 ||
		len(headers.Values("Retry-After")) != 0 {
		return ErrControlUnavailable
	}
	var response minecraftTargetStageCompletionResponse
	if decodeControlJSON(responseBody, &response) != nil || response.Replayed == nil ||
		response.TransferID != transferID || response.CandidateID != envelope.Receipt.CandidateID {
		return ErrControlUnavailable
	}
	placement, job := response.Placement, response.Job
	if placement.OwnerID != envelope.Receipt.OwnerID || placement.ProfileID != envelope.Receipt.ProfileID ||
		placement.ActiveLocation != minecraftremote.LocationLocal || placement.PendingLocation != "" ||
		placement.TargetID != envelope.Receipt.TargetID || placement.RuntimeState != minecraftremote.RuntimeStopped ||
		placement.TargetProfileID != envelope.Receipt.TargetProfileID ||
		placement.Phase != minecraftremote.PhaseTargetStaged || placement.Epoch != envelope.Receipt.PlacementEpoch ||
		placement.Revision == 0 || placement.JobID != envelope.Receipt.PlacementJobID || placement.JobKind != minecraftremote.JobOffload ||
		placement.BackupID != envelope.Receipt.SourceBackupID || placement.BackupSHA256 != envelope.Receipt.SourceBackupSHA256 ||
		placement.BackupBytes != envelope.Receipt.SourceBackupBytes ||
		!controlJobIDPattern.MatchString(job.JobID) || job.ProfileID != envelope.Receipt.ProfileID ||
		job.RequestID != requestID || !controlJobIDPattern.MatchString(job.RequestID) ||
		job.Action != string(minecraftremote.ActionTargetStaged) || job.State != "active" ||
		job.PlacementJobID != envelope.Receipt.PlacementJobID || job.PlacementJobKind != minecraftremote.JobOffload ||
		job.PriorWorkloadEpoch != placement.Epoch || job.WorkloadEpoch != placement.Epoch ||
		job.ResultingRevision != placement.Revision || job.Placement != placement || job.ReceiptDigest != digest ||
		job.CreatedAt.IsZero() || job.UpdatedAt.IsZero() {
		return ErrControlUnavailable
	}
	return nil
}

func (c *ControlClient) postCompletionRequest(ctx context.Context, path string, body []byte, maxResponseBytes int64) (int, http.Header, []byte, string, error) {
	if c == nil || ctx == nil || !validControlPath(path) || !runnerIDPattern.MatchString(c.identity.RunnerID) || c.identity.RunnerID == "local" {
		return 0, nil, nil, "", ErrControlUnavailable
	}
	if maxResponseBytes <= 0 || maxResponseBytes > maxControlBodyBytes {
		return 0, nil, nil, "", ErrControlUnavailable
	}
	key, ok := c.privateKeyCopy()
	if !ok {
		return 0, nil, nil, "", ErrControlUnavailable
	}
	defer clear(key)
	now := c.now().UTC()
	issuedAt := now.Unix()
	if issuedAt <= 0 {
		return 0, nil, nil, "", ErrControlUnavailable
	}
	var requestIDBytes [16]byte
	if _, err := io.ReadFull(rand.Reader, requestIDBytes[:]); err != nil {
		clear(requestIDBytes[:])
		return 0, nil, nil, "", ErrControlUnavailable
	}
	requestID := hex.EncodeToString(requestIDBytes[:])
	clear(requestIDBytes[:])
	signature, err := minecraftremote.SignRequest(minecraftremote.Request{Method: "POST", EscapedPath: path,
		QueryPresent: false, Timestamp: issuedAt, RequestID: requestID, Body: body}, key)
	if err != nil {
		return 0, nil, nil, "", ErrControlUnavailable
	}
	request, err := http.NewRequestWithContext(ctx, "POST", c.identity.Origin+path, bytes.NewReader(body))
	if err != nil || request.URL.RawQuery != "" || request.URL.ForceQuery {
		return 0, nil, nil, "", ErrControlUnavailable
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Accept-Encoding", "identity")
	request.Header.Set("X-HomeOS-Request-ID", requestID)
	request.Header.Set("X-HomeOS-Timestamp", strconv.FormatInt(issuedAt, 10))
	request.Header.Set("X-HomeOS-Runner-Signature", string(signature))
	response, err := c.client.Do(request)
	if err != nil {
		return 0, nil, nil, "", ErrControlUnavailable
	}
	defer response.Body.Close()
	if response.Request == nil || response.Request.URL == nil || response.Request.URL.String() != request.URL.String() ||
		response.StatusCode != http.StatusOK || response.ContentLength > maxResponseBytes || len(response.Header.Values("Content-Encoding")) != 0 {
		return response.StatusCode, response.Header.Clone(), nil, "", ErrControlUnavailable
	}
	responseBody, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
	if err != nil || int64(len(responseBody)) > maxResponseBytes {
		clear(responseBody)
		return response.StatusCode, response.Header.Clone(), nil, "", ErrControlUnavailable
	}
	return response.StatusCode, response.Header.Clone(), responseBody, requestID, nil
}
