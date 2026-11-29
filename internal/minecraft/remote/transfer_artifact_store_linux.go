//go:build linux

package remote

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	transferArtifactParent      = "/var/lib/homeos/minecraft"
	transferArtifactRootName    = "transfers"
	transferArtifactChunkMode   = 0o600
	transferArtifactDirMode     = 0o700
	transferArtifactLockName    = ".store.lock"
	transferArtifactPendingName = "artifact.pending"
)

var (
	transferChunkFilePattern           = regexp.MustCompile(`^chunk-[0-9]{5}$`)
	transferChunkTempPattern           = regexp.MustCompile(`^\.chunk-[0-9]{5}-[0-9a-f]{32}\.part$`)
	transferArtifactTempPattern        = regexp.MustCompile(`^\.artifact-[0-9a-f]{32}\.part$`)
	transferArtifactPendingTempPattern = regexp.MustCompile(`^\.artifact-pending-[0-9a-f]{32}\.part$`)
)

// OpenTransferArtifactStore opens the only production cache location. The
// parent follows the installed HomeOS ownership contract; the child is private
// to the HomeOS service account and stores encrypted transit bytes only.
func OpenTransferArtifactStore() (*TransferArtifactStore, error) {
	parentFD, err := openAbsoluteDirectoryNoFollow(transferArtifactParent)
	if err != nil {
		return nil, ErrTransferArtifactStoreUnavailable
	}
	defer unix.Close(parentFD)
	if err := validateHomeOSMinecraftParent(parentFD); err != nil {
		return nil, ErrTransferArtifactStoreUnavailable
	}
	if err := unix.Mkdirat(parentFD, transferArtifactRootName, transferArtifactDirMode); err != nil {
		if !errors.Is(err, unix.EEXIST) {
			return nil, ErrTransferArtifactStoreUnavailable
		}
	}
	rootFD, err := unix.Openat(parentFD, transferArtifactRootName,
		unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, ErrTransferArtifactStoreUnavailable
	}
	if err := validateOwnedDirectoryFD(rootFD, unix.Geteuid(), unix.Getegid(), transferArtifactDirMode); err != nil {
		unix.Close(rootFD)
		return nil, ErrTransferArtifactStoreUnavailable
	}
	if err := unix.Fsync(rootFD); err != nil {
		unix.Close(rootFD)
		return nil, ErrTransferArtifactStoreUnavailable
	}
	if err := unix.Fsync(parentFD); err != nil {
		unix.Close(rootFD)
		return nil, ErrTransferArtifactStoreUnavailable
	}
	lockFD, err := openTransferStoreLock(rootFD)
	if err != nil {
		unix.Close(rootFD)
		return nil, err
	}
	return &TransferArtifactStore{
		rootFD: rootFD, lockFD: lockFD, initialized: true,
		durableTransferDirs: make(map[string]struct{}), verifiedArtifacts: make(map[string]transferArtifactCacheEntry),
	}, nil
}

func openTransferArtifactStoreAtForTest(path string) (*TransferArtifactStore, error) {
	rootFD, err := openAbsoluteDirectoryNoFollow(path)
	if err != nil {
		return nil, ErrTransferArtifactStoreUnavailable
	}
	if err := validateOwnedDirectoryFD(rootFD, unix.Geteuid(), unix.Getegid(), transferArtifactDirMode); err != nil {
		unix.Close(rootFD)
		return nil, ErrTransferArtifactStoreUnavailable
	}
	lockFD, err := openTransferStoreLock(rootFD)
	if err != nil {
		unix.Close(rootFD)
		return nil, err
	}
	return &TransferArtifactStore{
		rootFD: rootFD, lockFD: lockFD, initialized: true,
		durableTransferDirs: make(map[string]struct{}), verifiedArtifacts: make(map[string]transferArtifactCacheEntry),
	}, nil
}

func openTransferStoreLock(rootFD int) (int, error) {
	lockFD, err := unix.Openat(rootFD, transferArtifactLockName,
		unix.O_RDWR|unix.O_CREAT|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, transferArtifactChunkMode)
	if err != nil {
		return -1, ErrTransferArtifactStoreUnavailable
	}
	if err := validateOwnedRegularFD(lockFD, unix.Geteuid(), unix.Getegid(), transferArtifactChunkMode, -1); err != nil {
		unix.Close(lockFD)
		return -1, ErrTransferArtifactStoreConflict
	}
	if err := unix.Flock(lockFD, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		unix.Close(lockFD)
		return -1, ErrTransferArtifactStoreConflict
	}
	if err := unix.Fsync(lockFD); err != nil {
		unix.Close(lockFD)
		return -1, ErrTransferArtifactStoreUnavailable
	}
	if err := unix.Fsync(rootFD); err != nil {
		unix.Close(lockFD)
		return -1, ErrTransferArtifactStoreUnavailable
	}
	return lockFD, nil
}

func (s *TransferArtifactStore) Close() error {
	if s == nil {
		return ErrTransferArtifactStoreUnavailable
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.initialized {
		return ErrTransferArtifactStoreUnavailable
	}
	if s.closed {
		return os.ErrClosed
	}
	s.closed = true
	s.verifiedArtifacts = nil
	lockErr := unix.Close(s.lockFD)
	s.lockFD = -1
	rootErr := unix.Close(s.rootFD)
	s.rootFD = -1
	if lockErr != nil || rootErr != nil {
		return ErrTransferArtifactStoreUnavailable
	}
	return nil
}

// PutChunk durably stores one already-authenticated ciphertext frame. Callers
// commit its SQLite receipt only after this method returns without error.
func (s *TransferArtifactStore) PutChunk(metadata TransferArtifactMetadata, encoded []byte) (bool, error) {
	if s == nil || validateTransferArtifactMetadata(metadata, false) != nil {
		return false, ErrTransferArtifactStoreUnavailable
	}
	frame, err := DecodeTransferChunk(encoded, metadata.TransferID, metadata.TotalBytes, metadata.SHA256, MaxEncryptedTransferBytes)
	if err != nil {
		return false, ErrTransferArtifactStoreUnavailable
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.initialized || s.closed {
		return false, os.ErrClosed
	}
	dirFD, err := s.transferDirectory(metadata.TransferID, true)
	if err != nil {
		return false, err
	}
	defer unix.Close(dirFD)
	if err := cleanTransferTemporaryFiles(dirFD); err != nil {
		return false, err
	}
	if pendingFD, pendingErr := openPreparedArtifactAt(dirFD, transferArtifactPendingName); pendingErr == nil {
		unix.Close(pendingFD)
		return false, ErrTransferArtifactStoreConflict
	} else if !errors.Is(pendingErr, unix.ENOENT) {
		return false, ErrTransferArtifactStoreConflict
	}
	name := transferChunkName(frame.Index)
	if fileFD, openErr := openVerifiedFileAt(dirFD, name, int64(len(frame.Data))); openErr == nil {
		same, compareErr := fileEquals(fileFD, frame.Data)
		unix.Close(fileFD)
		if compareErr != nil || !same {
			return false, ErrTransferArtifactStoreConflict
		}
		if err := unix.Fsync(dirFD); err != nil {
			return false, ErrTransferArtifactStoreUnavailable
		}
		return true, nil
	} else if !errors.Is(openErr, unix.ENOENT) {
		return false, ErrTransferArtifactStoreConflict
	}
	if artifactFD, artifactErr := openVerifiedFileAt(dirFD, "artifact.enc", int64(metadata.TotalBytes)); artifactErr == nil {
		artifact, verifyErr := verifyArtifactFD(metadata, artifactFD)
		if verifyErr != nil {
			return false, verifyErr
		}
		part := make([]byte, len(frame.Data))
		count, readErr := artifact.file.ReadAt(part, int64(frame.Offset))
		closeErr := artifact.Close()
		if readErr != nil || closeErr != nil || count != len(frame.Data) || !equalBytes(part, frame.Data) {
			return false, ErrTransferArtifactStoreConflict
		}
		return true, nil
	} else if !errors.Is(artifactErr, unix.ENOENT) {
		return false, ErrTransferArtifactStoreConflict
	}
	if err := ensureAvailableBytes(s.rootFD, uint64(len(frame.Data))); err != nil {
		return false, err
	}
	tempName, err := newTransferTemporaryName(".chunk-" + fmt.Sprintf("%05d", frame.Index) + "-")
	if err != nil {
		return false, ErrTransferArtifactStoreUnavailable
	}
	fileFD, err := unix.Openat(dirFD, tempName,
		unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, transferArtifactChunkMode)
	if err != nil {
		return false, ErrTransferArtifactStoreUnavailable
	}
	keepTemp := false
	defer func() {
		unix.Close(fileFD)
		if !keepTemp {
			_ = unix.Unlinkat(dirFD, tempName, 0)
		}
	}()
	if err := validateOwnedRegularFD(fileFD, unix.Geteuid(), unix.Getegid(), transferArtifactChunkMode, -1); err != nil {
		return false, ErrTransferArtifactStoreUnavailable
	}
	if err := writeAllFD(fileFD, frame.Data); err != nil {
		return false, ErrTransferArtifactStoreUnavailable
	}
	if err := s.failAtForTest("before_chunk_file_sync"); err != nil {
		keepTemp = true
		return false, ErrTransferArtifactStoreUnavailable
	}
	if err := unix.Fsync(fileFD); err != nil {
		keepTemp = true
		return false, ErrTransferArtifactStoreUnavailable
	}
	if err := s.failAtForTest("after_chunk_file_sync"); err != nil {
		keepTemp = true
		return false, ErrTransferArtifactStoreUnavailable
	}
	if err := unix.Close(fileFD); err != nil {
		fileFD = -1
		keepTemp = true
		return false, ErrTransferArtifactStoreUnavailable
	}
	fileFD = -1
	if err := s.failAtForTest("before_chunk_publish"); err != nil {
		keepTemp = true
		return false, ErrTransferArtifactStoreUnavailable
	}
	if err := unix.Renameat2(dirFD, tempName, dirFD, name, unix.RENAME_NOREPLACE); err != nil {
		if errors.Is(err, unix.EEXIST) {
			if existingFD, existingErr := openVerifiedFileAt(dirFD, name, int64(len(frame.Data))); existingErr == nil {
				same, compareErr := fileEquals(existingFD, frame.Data)
				unix.Close(existingFD)
				if compareErr == nil && same {
					_ = unix.Unlinkat(dirFD, tempName, 0)
					if syncErr := unix.Fsync(dirFD); syncErr == nil {
						return true, nil
					}
				}
			}
			return false, ErrTransferArtifactStoreConflict
		}
		return false, ErrTransferArtifactStoreUnavailable
	}
	keepTemp = true // Renameat2 consumed the temporary name.
	if err := s.failAtForTest("after_chunk_publish"); err != nil {
		return false, ErrTransferArtifactStoreUnavailable
	}
	if err := unix.Fsync(dirFD); err != nil {
		return false, ErrTransferArtifactStoreUnavailable
	}
	if err := s.failAtForTest("after_chunk_directory_sync"); err != nil {
		return false, ErrTransferArtifactStoreUnavailable
	}
	return false, nil
}

// PublishEncryptedArtifact atomically publishes one already-encrypted
// ciphertext stream as artifact.enc. The metadata must describe a fresh
// outbound transfer: active with no chunk receipts. The source is consumed
// exactly once, bounded by the protocol size limit, and must match the durable
// byte count and digest. An identical existing artifact is an idempotent
// success; conflicting bytes or metadata are never replaced.
func (s *TransferArtifactStore) PublishEncryptedArtifact(metadata TransferArtifactMetadata, src io.Reader) (alreadyPublished bool, resultErr error) {
	if s == nil || src == nil || validateOutboundTransferArtifactMetadata(metadata) != nil {
		return false, ErrTransferArtifactStoreUnavailable
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.initialized || s.closed {
		return false, os.ErrClosed
	}
	delete(s.verifiedArtifacts, metadata.TransferID)
	dirFD, err := s.transferDirectory(metadata.TransferID, true)
	if err != nil {
		return false, err
	}
	defer unix.Close(dirFD)
	if err := cleanTransferTemporaryFiles(dirFD); err != nil {
		return false, err
	}

	if artifactFD, openErr := openVerifiedFileAt(dirFD, "artifact.enc", int64(metadata.TotalBytes)); openErr == nil {
		before, statErr := fstat(artifactFD)
		if statErr != nil {
			unix.Close(artifactFD)
			return false, ErrTransferArtifactStoreConflict
		}
		artifact, verifyErr := verifyArtifactFD(metadata, artifactFD)
		if verifyErr != nil {
			return false, verifyErr
		}
		afterVerify, statErr := fstat(int(artifact.file.Fd()))
		if statErr != nil || !sameTransferArtifactSnapshot(before, afterVerify) ||
			validateOwnedRegularFD(int(artifact.file.Fd()), unix.Geteuid(), unix.Getegid(), transferArtifactChunkMode, int64(metadata.TotalBytes)) != nil {
			_ = artifact.Close()
			return false, ErrTransferArtifactStoreConflict
		}
		if err := verifyEncryptedArtifactSource(metadata, src, artifact.file); err != nil {
			_ = artifact.Close()
			return false, err
		}
		afterCompare, statErr := fstat(int(artifact.file.Fd()))
		if statErr != nil || !sameTransferArtifactSnapshot(afterVerify, afterCompare) ||
			validateOwnedRegularFD(int(artifact.file.Fd()), unix.Geteuid(), unix.Getegid(), transferArtifactChunkMode, int64(metadata.TotalBytes)) != nil {
			_ = artifact.Close()
			return false, ErrTransferArtifactStoreConflict
		}
		if err := validateTransferDirectoryEntries(dirFD, 0, true); err != nil {
			_ = artifact.Close()
			return false, err
		}
		if err := unix.Fsync(dirFD); err != nil {
			_ = artifact.Close()
			return false, ErrTransferArtifactStoreUnavailable
		}
		if err := artifact.Close(); err != nil {
			return false, ErrTransferArtifactStoreUnavailable
		}
		return true, nil
	} else if !errors.Is(openErr, unix.ENOENT) {
		return false, ErrTransferArtifactStoreConflict
	}
	if err := validateTransferDirectoryEntries(dirFD, 0, false); err != nil {
		return false, err
	}
	if err := ensureAvailableBytes(s.rootFD, metadata.TotalBytes); err != nil {
		return false, err
	}
	tempName, err := newTransferTemporaryName(".artifact-")
	if err != nil {
		return false, ErrTransferArtifactStoreUnavailable
	}
	tempFD, err := unix.Openat(dirFD, tempName,
		unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, transferArtifactChunkMode)
	if err != nil {
		return false, ErrTransferArtifactStoreUnavailable
	}
	tempFile := os.NewFile(uintptr(tempFD), tempName)
	if tempFile == nil {
		unix.Close(tempFD)
		_ = unix.Unlinkat(dirFD, tempName, 0)
		_ = unix.Fsync(dirFD)
		return false, ErrTransferArtifactStoreUnavailable
	}
	defer func() {
		if tempFile != nil {
			if closeErr := tempFile.Close(); closeErr != nil && resultErr == nil {
				resultErr = ErrTransferArtifactStoreUnavailable
			}
		}
		if tempName != "" {
			if unlinkErr := unix.Unlinkat(dirFD, tempName, 0); unlinkErr != nil && !errors.Is(unlinkErr, unix.ENOENT) {
				resultErr = ErrTransferArtifactStoreUnavailable
			} else if syncErr := unix.Fsync(dirFD); syncErr != nil {
				resultErr = ErrTransferArtifactStoreUnavailable
			}
		}
	}()
	if err := validateOwnedRegularFD(tempFD, unix.Geteuid(), unix.Getegid(), transferArtifactChunkMode, 0); err != nil {
		return false, ErrTransferArtifactStoreUnavailable
	}
	if err := s.writeAndVerifyEncryptedArtifact(metadata, tempFile, src); err != nil {
		return false, err
	}
	if err := tempFile.Close(); err != nil {
		tempFile = nil
		return false, ErrTransferArtifactStoreUnavailable
	}
	tempFile = nil
	if err := s.failAtForTest("before_artifact_publish"); err != nil {
		return false, ErrTransferArtifactStoreUnavailable
	}
	if err := unix.Renameat2(dirFD, tempName, dirFD, "artifact.enc", unix.RENAME_NOREPLACE); err != nil {
		if !errors.Is(err, unix.EEXIST) {
			return false, ErrTransferArtifactStoreUnavailable
		}
		artifactFD, openErr := openVerifiedFileAt(dirFD, "artifact.enc", int64(metadata.TotalBytes))
		if openErr != nil {
			return false, ErrTransferArtifactStoreConflict
		}
		before, statErr := fstat(artifactFD)
		if statErr != nil {
			unix.Close(artifactFD)
			return false, ErrTransferArtifactStoreConflict
		}
		artifact, verifyErr := verifyArtifactFD(metadata, artifactFD)
		if verifyErr != nil {
			return false, verifyErr
		}
		sourceFD, sourceErr := openVerifiedFileAt(dirFD, tempName, int64(metadata.TotalBytes))
		if sourceErr != nil {
			_ = artifact.Close()
			return false, ErrTransferArtifactStoreConflict
		}
		sourceFile := os.NewFile(uintptr(sourceFD), tempName)
		if sourceFile == nil {
			unix.Close(sourceFD)
			_ = artifact.Close()
			return false, ErrTransferArtifactStoreUnavailable
		}
		compareErr := verifyEncryptedArtifactSource(metadata, sourceFile, artifact.file)
		closeSourceErr := sourceFile.Close()
		if compareErr != nil || closeSourceErr != nil {
			_ = artifact.Close()
			if compareErr != nil {
				return false, compareErr
			}
			return false, ErrTransferArtifactStoreUnavailable
		}
		afterCompare, statErr := fstat(int(artifact.file.Fd()))
		if statErr != nil || !sameTransferArtifactSnapshot(before, afterCompare) ||
			validateOwnedRegularFD(int(artifact.file.Fd()), unix.Geteuid(), unix.Getegid(), transferArtifactChunkMode, int64(metadata.TotalBytes)) != nil {
			_ = artifact.Close()
			return false, ErrTransferArtifactStoreConflict
		}
		names, namesErr := transferDirectoryNames(dirFD)
		if namesErr != nil || len(names) != 2 || !containsTransferArtifactName(names, "artifact.enc") || !containsTransferArtifactName(names, tempName) {
			_ = artifact.Close()
			return false, ErrTransferArtifactStoreConflict
		}
		if err := unix.Fsync(dirFD); err != nil {
			_ = artifact.Close()
			return false, ErrTransferArtifactStoreUnavailable
		}
		if err := artifact.Close(); err != nil {
			return false, ErrTransferArtifactStoreUnavailable
		}
		return true, nil
	}
	tempName = "" // rename consumed the temporary entry
	if err := s.failAtForTest("after_artifact_publish"); err != nil {
		return false, ErrTransferArtifactStoreUnavailable
	}
	if err := unix.Fsync(dirFD); err != nil {
		return false, ErrTransferArtifactStoreUnavailable
	}
	if err := s.failAtForTest("after_artifact_directory_sync"); err != nil {
		return false, ErrTransferArtifactStoreUnavailable
	}
	return false, nil
}

// ReadArtifactChunk returns one raw ciphertext chunk from a freshly opened
// artifact. A cache miss verifies the full artifact digest; later reads skip
// that large rescan only when the private file descriptor fingerprint remains
// identical. Ownership, type, mode, link count, and size are checked on every
// open, and a changed fingerprint is fully rehashed before any bytes are
// returned. The caller builds the canonical transfer frame.
func (s *TransferArtifactStore) ReadArtifactChunk(metadata TransferArtifactMetadata, index uint32) ([]byte, error) {
	if s == nil || validateOutboundTransferArtifactMetadata(metadata) != nil || uint64(index) >= metadata.ExpectedChunkCount {
		return nil, ErrTransferArtifactStoreUnavailable
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.initialized || s.closed {
		return nil, os.ErrClosed
	}
	dirFD, err := s.transferDirectory(metadata.TransferID, false)
	if err != nil {
		return nil, err
	}
	defer unix.Close(dirFD)
	if err := cleanTransferTemporaryFiles(dirFD); err != nil {
		delete(s.verifiedArtifacts, metadata.TransferID)
		return nil, err
	}
	if err := validateTransferDirectoryEntries(dirFD, 0, true); err != nil {
		delete(s.verifiedArtifacts, metadata.TransferID)
		return nil, err
	}
	artifactFD, err := openVerifiedFileAt(dirFD, "artifact.enc", int64(metadata.TotalBytes))
	if err != nil {
		delete(s.verifiedArtifacts, metadata.TransferID)
		if errors.Is(err, unix.ENOENT) {
			return nil, ErrTransferArtifactStoreConflict
		}
		return nil, ErrTransferArtifactStoreConflict
	}
	before, err := fstat(artifactFD)
	if err != nil {
		unix.Close(artifactFD)
		delete(s.verifiedArtifacts, metadata.TransferID)
		return nil, ErrTransferArtifactStoreConflict
	}
	entry, cached := s.verifiedArtifacts[metadata.TransferID]
	cacheHit := cached && transferArtifactCacheMatches(entry, metadata, before)
	var artifact *VerifiedTransferArtifact
	snapshot := before
	if cacheHit {
		file := os.NewFile(uintptr(artifactFD), "verified-minecraft-transfer-artifact")
		if file == nil {
			unix.Close(artifactFD)
			return nil, ErrTransferArtifactStoreUnavailable
		}
		artifact = &VerifiedTransferArtifact{TransferID: metadata.TransferID, Bytes: metadata.TotalBytes,
			SHA256: metadata.SHA256, file: file}
	} else {
		delete(s.verifiedArtifacts, metadata.TransferID)
		if err := s.failAtForTest("before_outbound_artifact_hash"); err != nil {
			unix.Close(artifactFD)
			return nil, ErrTransferArtifactStoreUnavailable
		}
		artifact, err = verifyArtifactFD(metadata, artifactFD)
		if err != nil {
			return nil, err
		}
		afterVerify, statErr := fstat(int(artifact.file.Fd()))
		if statErr != nil || !sameTransferArtifactSnapshot(before, afterVerify) ||
			validateOwnedRegularFD(int(artifact.file.Fd()), unix.Geteuid(), unix.Getegid(), transferArtifactChunkMode, int64(metadata.TotalBytes)) != nil {
			_ = artifact.Close()
			return nil, ErrTransferArtifactStoreConflict
		}
		snapshot = afterVerify
		s.rememberVerifiedTransferArtifact(metadata, afterVerify)
	}
	defer artifact.Close()
	offset := uint64(index) * TransferChunkSize
	chunkBytes := TransferChunkSize
	if remaining := metadata.TotalBytes - offset; remaining < chunkBytes {
		chunkBytes = remaining
	}
	data := make([]byte, int(chunkBytes))
	count, readErr := artifact.file.ReadAt(data, int64(offset))
	if readErr != nil || count != len(data) {
		delete(s.verifiedArtifacts, metadata.TransferID)
		clear(data)
		return nil, ErrTransferArtifactStoreConflict
	}
	after, statErr := fstat(int(artifact.file.Fd()))
	if statErr != nil || !sameTransferArtifactSnapshot(snapshot, after) ||
		validateOwnedRegularFD(int(artifact.file.Fd()), unix.Geteuid(), unix.Getegid(), transferArtifactChunkMode, int64(metadata.TotalBytes)) != nil {
		delete(s.verifiedArtifacts, metadata.TransferID)
		clear(data)
		return nil, ErrTransferArtifactStoreConflict
	}
	return data, nil
}

const maxVerifiedTransferArtifactCacheEntries = 64

func transferArtifactCacheMatches(entry transferArtifactCacheEntry, metadata TransferArtifactMetadata, stat unix.Stat_t) bool {
	return entry.metadata == metadata && entry.device == uint64(stat.Dev) && entry.inode == uint64(stat.Ino) &&
		entry.mode == stat.Mode && entry.uid == stat.Uid && entry.gid == stat.Gid && entry.links == uint64(stat.Nlink) &&
		entry.size == stat.Size && entry.mtimeSec == stat.Mtim.Sec && entry.mtimeNS == stat.Mtim.Nsec &&
		entry.ctimeSec == stat.Ctim.Sec && entry.ctimeNS == stat.Ctim.Nsec
}

func containsTransferArtifactName(names []string, expected string) bool {
	for _, name := range names {
		if name == expected {
			return true
		}
	}
	return false
}

func (s *TransferArtifactStore) rememberVerifiedTransferArtifact(metadata TransferArtifactMetadata, stat unix.Stat_t) {
	if s.verifiedArtifacts == nil {
		s.verifiedArtifacts = make(map[string]transferArtifactCacheEntry)
	}
	if _, exists := s.verifiedArtifacts[metadata.TransferID]; !exists && len(s.verifiedArtifacts) >= maxVerifiedTransferArtifactCacheEntries {
		for transferID := range s.verifiedArtifacts {
			delete(s.verifiedArtifacts, transferID)
			break
		}
	}
	s.verifiedArtifacts[metadata.TransferID] = transferArtifactCacheEntry{
		metadata: metadata, device: uint64(stat.Dev), inode: uint64(stat.Ino), mode: stat.Mode,
		uid: stat.Uid, gid: stat.Gid, links: uint64(stat.Nlink), size: stat.Size,
		mtimeSec: stat.Mtim.Sec, mtimeNS: stat.Mtim.Nsec, ctimeSec: stat.Ctim.Sec, ctimeNS: stat.Ctim.Nsec,
	}
}

func validateOutboundTransferArtifactMetadata(metadata TransferArtifactMetadata) error {
	if validateTransferArtifactMetadata(metadata, false) != nil || metadata.State != stringTransferActive ||
		metadata.ReceivedChunkCount != 0 || metadata.ReceivedBytes != 0 {
		return ErrTransferArtifactStoreConflict
	}
	return nil
}

func verifyEncryptedArtifactSource(metadata TransferArtifactMetadata, src io.Reader, artifact *os.File) error {
	if src == nil || artifact == nil {
		return ErrTransferArtifactStoreConflict
	}
	const compareBufferBytes = 64 << 10
	sourceBuffer := make([]byte, compareBufferBytes)
	artifactBuffer := make([]byte, compareBufferBytes)
	defer clear(sourceBuffer)
	defer clear(artifactBuffer)
	hasher := sha256.New()
	var offset uint64
	for offset < metadata.TotalBytes {
		chunkBytes := uint64(compareBufferBytes)
		if remaining := metadata.TotalBytes - offset; remaining < chunkBytes {
			chunkBytes = remaining
		}
		sourceChunk := sourceBuffer[:int(chunkBytes)]
		artifactChunk := artifactBuffer[:int(chunkBytes)]
		readBytes, readErr := io.ReadFull(src, sourceChunk)
		if readErr != nil || readBytes != len(sourceChunk) {
			return ErrTransferArtifactStoreConflict
		}
		artifactBytes, artifactErr := artifact.ReadAt(artifactChunk, int64(offset))
		if artifactErr != nil || artifactBytes != len(artifactChunk) || !equalBytes(sourceChunk, artifactChunk) {
			return ErrTransferArtifactStoreConflict
		}
		_, _ = hasher.Write(sourceChunk)
		offset += chunkBytes
	}
	var extra [1]byte
	extraBytes, extraErr := io.ReadFull(src, extra[:])
	if extraBytes != 0 || extraErr != io.EOF || hex.EncodeToString(hasher.Sum(nil)) != metadata.SHA256 {
		return ErrTransferArtifactStoreConflict
	}
	return nil
}

func (s *TransferArtifactStore) writeAndVerifyEncryptedArtifact(metadata TransferArtifactMetadata, file *os.File, src io.Reader) error {
	hasher := sha256.New()
	limit := int64(metadata.TotalBytes) + 1
	count, err := io.Copy(io.MultiWriter(file, hasher), io.LimitReader(src, limit))
	if err != nil {
		return ErrTransferArtifactStoreUnavailable
	}
	if uint64(count) != metadata.TotalBytes || hex.EncodeToString(hasher.Sum(nil)) != metadata.SHA256 {
		return ErrTransferArtifactStoreConflict
	}
	if err := s.failAtForTest("before_artifact_file_sync"); err != nil {
		return ErrTransferArtifactStoreUnavailable
	}
	if err := file.Sync(); err != nil {
		return ErrTransferArtifactStoreUnavailable
	}
	if err := s.failAtForTest("after_artifact_file_sync"); err != nil {
		return ErrTransferArtifactStoreUnavailable
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return ErrTransferArtifactStoreUnavailable
	}
	verifiedBytes, verifiedDigest, verifyErr := HashEncryptedTransfer(file, MaxEncryptedTransferBytes)
	if verifyErr != nil || ValidateCompletedTransfer(metadata.TotalBytes, metadata.SHA256, verifiedDigest, verifiedBytes) != nil {
		return ErrTransferArtifactStoreConflict
	}
	return nil
}

func sameTransferArtifactSnapshot(before, after unix.Stat_t) bool {
	return before.Dev == after.Dev && before.Ino == after.Ino && before.Mode == after.Mode &&
		before.Uid == after.Uid && before.Gid == after.Gid && before.Nlink == after.Nlink && before.Size == after.Size &&
		before.Mtim.Sec == after.Mtim.Sec && before.Mtim.Nsec == after.Mtim.Nsec &&
		before.Ctim.Sec == after.Ctim.Sec && before.Ctim.Nsec == after.Ctim.Nsec
}

// Assemble publishes artifact.enc only when every expected chunk exists in
// order and the resulting complete ciphertext matches the journal snapshot.
func (s *TransferArtifactStore) Assemble(metadata TransferArtifactMetadata) (*VerifiedTransferArtifact, error) {
	if s == nil || validateTransferArtifactMetadata(metadata, true) != nil {
		return nil, ErrTransferArtifactStoreConflict
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.initialized || s.closed {
		return nil, os.ErrClosed
	}
	dirFD, err := s.transferDirectory(metadata.TransferID, false)
	if err != nil {
		return nil, err
	}
	defer unix.Close(dirFD)
	if err := cleanTransferTemporaryFiles(dirFD); err != nil {
		return nil, err
	}
	if artifactFD, openErr := openVerifiedFileAt(dirFD, "artifact.enc", int64(metadata.TotalBytes)); openErr == nil {
		if err := validateTransferDirectoryEntries(dirFD, metadata.ExpectedChunkCount, true); err != nil {
			unix.Close(artifactFD)
			return nil, err
		}
		artifact, verifyErr := verifyArtifactFD(metadata, artifactFD)
		if verifyErr != nil {
			return nil, verifyErr
		}
		if err := removeTransferChunks(dirFD, metadata.ExpectedChunkCount); err != nil {
			artifact.Close()
			return nil, err
		}
		if err := unix.Fsync(dirFD); err != nil {
			artifact.Close()
			return nil, ErrTransferArtifactStoreUnavailable
		}
		return artifact, nil
	} else if !errors.Is(openErr, unix.ENOENT) {
		return nil, ErrTransferArtifactStoreConflict
	}
	if err := validateTransferDirectoryEntries(dirFD, metadata.ExpectedChunkCount, false); err != nil {
		return nil, err
	}
	if err := ensureAvailableBytes(s.rootFD, metadata.TotalBytes); err != nil {
		return nil, err
	}
	if metadata.TotalBytes > math.MaxInt64 {
		return nil, ErrTransferArtifactStoreUnavailable
	}
	tempName, err := newTransferTemporaryName(".artifact-")
	if err != nil {
		return nil, ErrTransferArtifactStoreUnavailable
	}
	tempFD, err := unix.Openat(dirFD, tempName,
		unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, transferArtifactChunkMode)
	if err != nil {
		return nil, ErrTransferArtifactStoreUnavailable
	}
	keepTemp := false
	tempFile := os.NewFile(uintptr(tempFD), tempName)
	if tempFile == nil {
		unix.Close(tempFD)
		_ = unix.Unlinkat(dirFD, tempName, 0)
		return nil, ErrTransferArtifactStoreUnavailable
	}
	tempClosed := false
	defer func() {
		if !tempClosed {
			_ = tempFile.Close()
		}
		if !keepTemp {
			_ = unix.Unlinkat(dirFD, tempName, 0)
		}
	}()
	if err := validateOwnedRegularFD(tempFD, unix.Geteuid(), unix.Getegid(), transferArtifactChunkMode, 0); err != nil {
		return nil, ErrTransferArtifactStoreUnavailable
	}
	var written uint64
	for index := uint64(0); index < metadata.ExpectedChunkCount; index++ {
		name := transferChunkName(uint32(index))
		chunkBytes := TransferChunkSize
		remaining := metadata.TotalBytes - written
		if remaining < chunkBytes {
			chunkBytes = remaining
		}
		chunkFD, openErr := openVerifiedFileAt(dirFD, name, int64(chunkBytes))
		if openErr != nil {
			return nil, ErrTransferArtifactStoreConflict
		}
		chunk := os.NewFile(uintptr(chunkFD), name)
		copied, copyErr := io.CopyN(tempFile, chunk, int64(chunkBytes))
		chunk.Close()
		if copyErr != nil || copied != int64(chunkBytes) {
			return nil, ErrTransferArtifactStoreUnavailable
		}
		written += uint64(copied)
	}
	if written != metadata.TotalBytes {
		return nil, ErrTransferArtifactStoreConflict
	}
	if err := s.failAtForTest("before_artifact_file_sync"); err != nil {
		keepTemp = true
		return nil, ErrTransferArtifactStoreUnavailable
	}
	if err := tempFile.Sync(); err != nil {
		keepTemp = true
		return nil, ErrTransferArtifactStoreUnavailable
	}
	if err := s.failAtForTest("after_artifact_file_sync"); err != nil {
		keepTemp = true
		return nil, ErrTransferArtifactStoreUnavailable
	}
	if _, err := tempFile.Seek(0, io.SeekStart); err != nil {
		return nil, ErrTransferArtifactStoreUnavailable
	}
	verifiedBytes, actualDigest, hashErr := HashEncryptedTransfer(tempFile, MaxEncryptedTransferBytes)
	if hashErr != nil || ValidateCompletedTransfer(metadata.TotalBytes, metadata.SHA256, actualDigest, verifiedBytes) != nil || verifiedBytes != written {
		return nil, ErrTransferArtifactStoreConflict
	}
	if _, err := tempFile.Seek(0, io.SeekStart); err != nil {
		return nil, ErrTransferArtifactStoreUnavailable
	}
	if err := tempFile.Close(); err != nil {
		tempClosed = true
		keepTemp = true
		return nil, ErrTransferArtifactStoreUnavailable
	}
	tempClosed = true
	if err := s.failAtForTest("before_artifact_publish"); err != nil {
		keepTemp = true
		return nil, ErrTransferArtifactStoreUnavailable
	}
	if err := unix.Renameat2(dirFD, tempName, dirFD, "artifact.enc", unix.RENAME_NOREPLACE); err != nil {
		if !errors.Is(err, unix.EEXIST) {
			return nil, ErrTransferArtifactStoreUnavailable
		}
		_ = unix.Unlinkat(dirFD, tempName, 0)
		keepTemp = true
		artifactFD, openErr := openVerifiedFileAt(dirFD, "artifact.enc", int64(metadata.TotalBytes))
		if openErr != nil {
			return nil, ErrTransferArtifactStoreConflict
		}
		artifact, verifyErr := verifyArtifactFD(metadata, artifactFD)
		if verifyErr != nil {
			return nil, verifyErr
		}
		return artifact, nil
	}
	keepTemp = true
	if err := s.failAtForTest("after_artifact_publish"); err != nil {
		return nil, ErrTransferArtifactStoreUnavailable
	}
	if err := unix.Fsync(dirFD); err != nil {
		return nil, ErrTransferArtifactStoreUnavailable
	}
	if err := s.failAtForTest("after_artifact_directory_sync"); err != nil {
		return nil, ErrTransferArtifactStoreUnavailable
	}
	artifactFD, err := openVerifiedFileAt(dirFD, "artifact.enc", int64(metadata.TotalBytes))
	if err != nil {
		return nil, ErrTransferArtifactStoreConflict
	}
	artifact, verifyErr := verifyArtifactFD(metadata, artifactFD)
	if verifyErr != nil {
		if unlinkErr := unix.Unlinkat(dirFD, "artifact.enc", 0); unlinkErr == nil {
			_ = unix.Fsync(dirFD)
		}
		return nil, verifyErr
	}
	if err := removeTransferChunks(dirFD, metadata.ExpectedChunkCount); err != nil {
		artifact.Close()
		return nil, err
	}
	if err := unix.Fsync(dirFD); err != nil {
		artifact.Close()
		return nil, ErrTransferArtifactStoreUnavailable
	}
	return artifact, nil
}

// Remove deletes only known regular files within one validated transfer
// directory. Unknown names and symlinks block cleanup for operator review.
func (s *TransferArtifactStore) Remove(transferID string) error {
	if s == nil || !manifestIDPattern.MatchString(transferID) {
		return ErrTransferArtifactStoreUnavailable
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.initialized || s.closed {
		return os.ErrClosed
	}
	delete(s.verifiedArtifacts, transferID)
	dirFD, err := s.transferDirectory(transferID, false)
	if errors.Is(err, unix.ENOENT) {
		delete(s.durableTransferDirs, transferID)
		if hookErr := s.failAtForTest("before_absent_transfer_directory_sync"); hookErr != nil {
			return ErrTransferArtifactStoreUnavailable
		}
		if syncErr := unix.Fsync(s.rootFD); syncErr != nil {
			return ErrTransferArtifactStoreUnavailable
		}
		return nil
	}
	if err != nil {
		return err
	}
	defer unix.Close(dirFD)
	names, err := transferDirectoryNames(dirFD)
	if err != nil {
		return ErrTransferArtifactStoreUnavailable
	}
	validNames := make([]string, 0, len(names))
	for _, name := range names {
		if name != "artifact.enc" && name != transferArtifactPendingName && !transferChunkFilePattern.MatchString(name) &&
			!transferChunkTempPattern.MatchString(name) && !transferArtifactTempPattern.MatchString(name) &&
			!transferArtifactPendingTempPattern.MatchString(name) {
			return ErrTransferArtifactStoreConflict
		}
		fd, openErr := unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
		if openErr != nil {
			return ErrTransferArtifactStoreConflict
		}
		if statErr := validateOwnedRegularFD(fd, unix.Geteuid(), unix.Getegid(), transferArtifactChunkMode, -1); statErr != nil {
			unix.Close(fd)
			return ErrTransferArtifactStoreConflict
		}
		unix.Close(fd)
		validNames = append(validNames, name)
	}
	for _, name := range validNames {
		if err := unix.Unlinkat(dirFD, name, 0); err != nil {
			return ErrTransferArtifactStoreUnavailable
		}
	}
	if err := unix.Fsync(dirFD); err != nil {
		return ErrTransferArtifactStoreUnavailable
	}
	if err := unix.Unlinkat(s.rootFD, transferID, unix.AT_REMOVEDIR); err != nil && !errors.Is(err, unix.ENOENT) {
		return ErrTransferArtifactStoreUnavailable
	}
	// The old directory entry is gone even if the following parent sync fails.
	// A later recreation must therefore sync the new entry.
	delete(s.durableTransferDirs, transferID)
	if err := s.failAtForTest("after_transfer_directory_unlink"); err != nil {
		return ErrTransferArtifactStoreUnavailable
	}
	if err := unix.Fsync(s.rootFD); err != nil {
		return ErrTransferArtifactStoreUnavailable
	}
	delete(s.durableTransferDirs, transferID)
	return nil
}

func (s *TransferArtifactStore) transferDirectory(transferID string, create bool) (int, error) {
	if !manifestIDPattern.MatchString(transferID) {
		return -1, ErrTransferArtifactStoreUnavailable
	}
	if create {
		if err := unix.Mkdirat(s.rootFD, transferID, transferArtifactDirMode); err != nil && !errors.Is(err, unix.EEXIST) {
			return -1, ErrTransferArtifactStoreUnavailable
		}
	}
	fd, err := unix.Openat(s.rootFD, transferID, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return -1, unix.ENOENT
		}
		return -1, ErrTransferArtifactStoreConflict
	}
	if err := validateOwnedDirectoryFD(fd, unix.Geteuid(), unix.Getegid(), transferArtifactDirMode); err != nil {
		unix.Close(fd)
		return -1, ErrTransferArtifactStoreConflict
	}
	if _, synced := s.durableTransferDirs[transferID]; !synced {
		if err := s.failAtForTest("before_transfer_directory_sync"); err != nil {
			unix.Close(fd)
			return -1, ErrTransferArtifactStoreUnavailable
		}
		if err := unix.Fsync(s.rootFD); err != nil {
			unix.Close(fd)
			return -1, ErrTransferArtifactStoreUnavailable
		}
		s.durableTransferDirs[transferID] = struct{}{}
	}
	return fd, nil
}

func openAbsoluteDirectoryNoFollow(path string) (int, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.Contains(path, "\\") {
		return -1, unix.EINVAL
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return -1, err
	}
	for _, component := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		if component == "" {
			continue
		}
		if component == "." || component == ".." {
			unix.Close(fd)
			return -1, unix.EINVAL
		}
		next, openErr := unix.Openat(fd, component, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		unix.Close(fd)
		if openErr != nil {
			return -1, openErr
		}
		fd = next
	}
	return fd, nil
}

func validateHomeOSMinecraftParent(fd int) error {
	stat, err := fstat(fd)
	if err != nil || !modeIsDirectory(stat.Mode) || stat.Uid != uint32(unix.Geteuid()) ||
		stat.Gid != uint32(unix.Getegid()) || stat.Mode&0o7777 != 0o700 {
		return ErrTransferArtifactStoreUnavailable
	}
	return nil
}

func validateOwnedDirectoryFD(fd int, uid, gid int, mode uint32) error {
	stat, err := fstat(fd)
	if err != nil || !modeIsDirectory(stat.Mode) || stat.Uid != uint32(uid) || stat.Gid != uint32(gid) || stat.Mode&0o7777 != mode {
		return ErrTransferArtifactStoreUnavailable
	}
	return nil
}

func validateOwnedRegularFD(fd int, uid, gid int, mode uint32, exactSize int64) error {
	stat, err := fstat(fd)
	if err != nil || !modeIsRegular(stat.Mode) || stat.Uid != uint32(uid) || stat.Gid != uint32(gid) ||
		stat.Mode&0o7777 != mode || stat.Nlink != 1 || (exactSize >= 0 && stat.Size != exactSize) {
		return ErrTransferArtifactStoreUnavailable
	}
	return nil
}

func fstat(fd int) (unix.Stat_t, error) {
	var stat unix.Stat_t
	err := unix.Fstat(fd, &stat)
	return stat, err
}

func modeIsDirectory(mode uint32) bool {
	return mode&unix.S_IFMT == unix.S_IFDIR
}

func modeIsRegular(mode uint32) bool {
	return mode&unix.S_IFMT == unix.S_IFREG
}

func ensureAvailableBytes(fd int, required uint64) error {
	var fs unix.Statfs_t
	if err := unix.Fstatfs(fd, &fs); err != nil || fs.Bsize <= 0 {
		return ErrTransferArtifactStoreUnavailable
	}
	available := uint64(fs.Bavail)
	blockSize := uint64(fs.Bsize)
	if available > math.MaxUint64/blockSize || available*blockSize < required {
		return ErrTransferArtifactStoreUnavailable
	}
	return nil
}

func transferChunkName(index uint32) string {
	return fmt.Sprintf("chunk-%05d", index)
}

func newTransferTemporaryName(prefix string) (string, error) {
	id, err := randomHexID()
	if err != nil {
		return "", err
	}
	return prefix + id + ".part", nil
}

func openVerifiedFileAt(dirFD int, name string, exactSize int64) (int, error) {
	fd, err := unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return -1, err
	}
	if err := validateOwnedRegularFD(fd, unix.Geteuid(), unix.Getegid(), transferArtifactChunkMode, exactSize); err != nil {
		unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

func fileEquals(fd int, expected []byte) (bool, error) {
	data := make([]byte, len(expected)+1)
	read := 0
	for read < len(data) {
		count, err := unix.Read(fd, data[read:])
		read += count
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return false, err
		}
		if count == 0 {
			break
		}
	}
	if read != len(expected) {
		return false, nil
	}
	return equalBytes(data[:read], expected), nil
}

func equalBytes(left, right []byte) bool {
	if len(left) != len(right) {
		return false
	}
	var difference byte
	for index := range left {
		difference |= left[index] ^ right[index]
	}
	return difference == 0
}

func writeAllFD(fd int, data []byte) error {
	for len(data) > 0 {
		count, err := unix.Write(fd, data)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return err
		}
		if count <= 0 {
			return io.ErrShortWrite
		}
		data = data[count:]
	}
	return nil
}

func transferDirectoryNames(dirFD int) ([]string, error) {
	copyFD, err := unix.Openat(dirFD, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(copyFD), "minecraft-transfer-directory")
	if file == nil {
		unix.Close(copyFD)
		return nil, ErrTransferArtifactStoreUnavailable
	}
	defer file.Close()
	entries, err := file.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names, nil
}

func cleanTransferTemporaryFiles(dirFD int) error {
	names, err := transferDirectoryNames(dirFD)
	if err != nil {
		return ErrTransferArtifactStoreUnavailable
	}
	removed := false
	for _, name := range names {
		if !transferChunkTempPattern.MatchString(name) && !transferArtifactTempPattern.MatchString(name) &&
			!transferArtifactPendingTempPattern.MatchString(name) {
			continue
		}
		fd, openErr := unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
		if openErr != nil || validateOwnedRegularFD(fd, unix.Geteuid(), unix.Getegid(), transferArtifactChunkMode, -1) != nil {
			if fd >= 0 {
				unix.Close(fd)
			}
			return ErrTransferArtifactStoreConflict
		}
		unix.Close(fd)
		if err := unix.Unlinkat(dirFD, name, 0); err != nil {
			return ErrTransferArtifactStoreUnavailable
		}
		removed = true
	}
	if removed {
		if err := unix.Fsync(dirFD); err != nil {
			return ErrTransferArtifactStoreUnavailable
		}
	}
	return nil
}

func validateTransferDirectoryEntries(dirFD int, chunkCount uint64, artifactAllowed bool) error {
	names, err := transferDirectoryNames(dirFD)
	if err != nil {
		return ErrTransferArtifactStoreUnavailable
	}
	allowed := make(map[string]struct{}, chunkCount+1)
	for index := uint64(0); index < chunkCount; index++ {
		allowed[transferChunkName(uint32(index))] = struct{}{}
	}
	if artifactAllowed {
		allowed["artifact.enc"] = struct{}{}
	}
	for _, name := range names {
		if _, ok := allowed[name]; !ok {
			return ErrTransferArtifactStoreConflict
		}
	}
	return nil
}

func removeTransferChunks(dirFD int, chunkCount uint64) error {
	for index := uint64(0); index < chunkCount; index++ {
		name := transferChunkName(uint32(index))
		fd, err := openVerifiedFileAt(dirFD, name, -1)
		if errors.Is(err, unix.ENOENT) {
			continue
		}
		if err != nil {
			return ErrTransferArtifactStoreConflict
		}
		unix.Close(fd)
		if err := unix.Unlinkat(dirFD, name, 0); err != nil {
			return ErrTransferArtifactStoreUnavailable
		}
	}
	return nil
}

func verifyArtifactFD(metadata TransferArtifactMetadata, fd int) (*VerifiedTransferArtifact, error) {
	file := os.NewFile(uintptr(fd), "verified-minecraft-transfer-artifact")
	if file == nil {
		unix.Close(fd)
		return nil, ErrTransferArtifactStoreUnavailable
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		file.Close()
		return nil, ErrTransferArtifactStoreUnavailable
	}
	count, digest, err := HashEncryptedTransfer(file, MaxEncryptedTransferBytes)
	if err != nil || ValidateCompletedTransfer(metadata.TotalBytes, metadata.SHA256, digest, count) != nil {
		file.Close()
		return nil, ErrTransferArtifactStoreConflict
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		file.Close()
		return nil, ErrTransferArtifactStoreUnavailable
	}
	return &VerifiedTransferArtifact{TransferID: metadata.TransferID, Bytes: count, SHA256: digest, file: file}, nil
}
