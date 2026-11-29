//go:build linux

package remote

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// PrepareEncryptedArtifact durably stores ciphertext under a transfer ID and
// returns its exact size and SHA-256. If the same transfer already has a
// pending or published artifact, the method rehashes and returns those bytes
// without consuming src. It never replaces bytes for an existing transfer.
func (s *TransferArtifactStore) PrepareEncryptedArtifact(transferID string, src io.Reader) (uint64, string, error) {
	if s == nil || src == nil || !manifestIDPattern.MatchString(transferID) {
		return 0, "", ErrTransferArtifactStoreUnavailable
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.initialized || s.closed {
		return 0, "", os.ErrClosed
	}
	delete(s.verifiedArtifacts, transferID)
	dirFD, err := s.transferDirectory(transferID, true)
	if err != nil {
		return 0, "", err
	}
	defer unix.Close(dirFD)
	if err := cleanTransferTemporaryFiles(dirFD); err != nil {
		return 0, "", err
	}
	if err := validatePreparedArtifactDirectoryEntries(dirFD); err != nil {
		return 0, "", err
	}

	pendingFD, pendingErr := openPreparedArtifactAt(dirFD, transferArtifactPendingName)
	if pendingErr != nil && !errors.Is(pendingErr, unix.ENOENT) {
		return 0, "", ErrTransferArtifactStoreConflict
	}
	finalFD, finalErr := openPreparedArtifactAt(dirFD, "artifact.enc")
	if finalErr != nil && !errors.Is(finalErr, unix.ENOENT) {
		if pendingFD >= 0 {
			unix.Close(pendingFD)
		}
		return 0, "", ErrTransferArtifactStoreConflict
	}
	if pendingFD >= 0 || finalFD >= 0 {
		var count uint64
		var digest string
		if pendingFD >= 0 {
			count, digest, err = hashPrivateArtifactFD(pendingFD)
			if err != nil {
				if finalFD >= 0 {
					unix.Close(finalFD)
				}
				return 0, "", err
			}
		}
		if finalFD >= 0 {
			finalCount, finalDigest, hashErr := hashPrivateArtifactFD(finalFD)
			if hashErr != nil {
				return 0, "", hashErr
			}
			if pendingFD >= 0 && (finalCount != count || finalDigest != digest) {
				return 0, "", ErrTransferArtifactStoreConflict
			}
			count, digest = finalCount, finalDigest
		}
		if err := unix.Fsync(dirFD); err != nil {
			return 0, "", ErrTransferArtifactStoreUnavailable
		}
		return count, digest, nil
	}

	if err := ensureAvailableBytes(s.rootFD, 1); err != nil {
		return 0, "", err
	}
	tempName, err := newTransferTemporaryName(".artifact-pending-")
	if err != nil {
		return 0, "", ErrTransferArtifactStoreUnavailable
	}
	tempFD, err := unix.Openat(dirFD, tempName,
		unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, transferArtifactChunkMode)
	if err != nil {
		return 0, "", ErrTransferArtifactStoreUnavailable
	}
	tempFile := os.NewFile(uintptr(tempFD), tempName)
	if tempFile == nil {
		unix.Close(tempFD)
		_ = unix.Unlinkat(dirFD, tempName, 0)
		_ = unix.Fsync(dirFD)
		return 0, "", ErrTransferArtifactStoreUnavailable
	}
	keepTemp := false
	tempClosed := false
	defer func() {
		if !tempClosed {
			if closeErr := tempFile.Close(); closeErr != nil {
				keepTemp = true
			}
		}
		if !keepTemp && tempName != "" {
			if unlinkErr := unix.Unlinkat(dirFD, tempName, 0); unlinkErr == nil {
				_ = unix.Fsync(dirFD)
			}
		}
	}()
	if err := validateOwnedRegularFD(tempFD, unix.Geteuid(), unix.Getegid(), transferArtifactChunkMode, 0); err != nil {
		return 0, "", ErrTransferArtifactStoreUnavailable
	}
	if err := s.failAtForTest("before_pending_stream"); err != nil {
		return 0, "", ErrTransferArtifactStoreUnavailable
	}
	count, digest, err := writeAndHashBounded(&transferSpaceCheckedWriter{rootFD: s.rootFD, dst: tempFile}, src, MaxEncryptedTransferBytes)
	if err != nil {
		return 0, "", err
	}
	if err := s.failAtForTest("before_pending_file_sync"); err != nil {
		return 0, "", ErrTransferArtifactStoreUnavailable
	}
	if err := tempFile.Sync(); err != nil {
		return 0, "", ErrTransferArtifactStoreUnavailable
	}
	if err := s.failAtForTest("after_pending_file_sync"); err != nil {
		return 0, "", ErrTransferArtifactStoreUnavailable
	}
	if _, err := tempFile.Seek(0, io.SeekStart); err != nil {
		return 0, "", ErrTransferArtifactStoreUnavailable
	}
	verifiedBytes, verifiedDigest, verifyErr := HashEncryptedTransfer(tempFile, MaxEncryptedTransferBytes)
	if verifyErr != nil || verifiedBytes != count || verifiedDigest != digest {
		return 0, "", ErrTransferArtifactStoreConflict
	}
	if _, err := tempFile.Seek(0, io.SeekStart); err != nil {
		return 0, "", ErrTransferArtifactStoreUnavailable
	}
	if err := s.failAtForTest("before_pending_publish"); err != nil {
		return 0, "", ErrTransferArtifactStoreUnavailable
	}
	if err := unix.Renameat2(dirFD, tempName, dirFD, transferArtifactPendingName, unix.RENAME_NOREPLACE); err != nil {
		if !errors.Is(err, unix.EEXIST) {
			return 0, "", ErrTransferArtifactStoreUnavailable
		}
		pendingFD, openErr := openVerifiedFileAt(dirFD, transferArtifactPendingName, int64(count))
		if openErr != nil {
			return 0, "", ErrTransferArtifactStoreConflict
		}
		pendingCount, pendingDigest, hashErr := hashPrivateArtifactFD(pendingFD)
		if hashErr != nil || pendingCount != count || pendingDigest != digest {
			return 0, "", ErrTransferArtifactStoreConflict
		}
		pendingFD, openErr = openVerifiedFileAt(dirFD, transferArtifactPendingName, int64(count))
		if openErr != nil {
			return 0, "", ErrTransferArtifactStoreConflict
		}
		equal, compareErr := compareArtifactFDs(tempFD, pendingFD, count)
		unix.Close(pendingFD)
		if compareErr != nil || !equal {
			return 0, "", ErrTransferArtifactStoreConflict
		}
		if err := unix.Fsync(dirFD); err != nil {
			return 0, "", ErrTransferArtifactStoreUnavailable
		}
		return count, digest, nil
	}
	keepTemp = true
	tempName = ""
	if err := tempFile.Close(); err != nil {
		tempClosed = true
		return 0, "", ErrTransferArtifactStoreUnavailable
	}
	tempClosed = true
	if err := s.failAtForTest("after_pending_publish"); err != nil {
		return 0, "", ErrTransferArtifactStoreUnavailable
	}
	if err := unix.Fsync(dirFD); err != nil {
		return 0, "", ErrTransferArtifactStoreUnavailable
	}
	if err := s.failAtForTest("after_pending_directory_sync"); err != nil {
		return 0, "", ErrTransferArtifactStoreUnavailable
	}
	return count, digest, nil
}

// VerifyPreparedArtifact rehashes the pending artifact, or its already
// promoted final object, against the exact durable transfer metadata.
func (s *TransferArtifactStore) VerifyPreparedArtifact(metadata TransferArtifactMetadata) error {
	if s == nil || validateOutboundTransferArtifactMetadata(metadata) != nil {
		return ErrTransferArtifactStoreUnavailable
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.initialized || s.closed {
		return os.ErrClosed
	}
	delete(s.verifiedArtifacts, metadata.TransferID)
	dirFD, err := s.transferDirectory(metadata.TransferID, false)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return ErrTransferArtifactStoreConflict
		}
		return err
	}
	defer unix.Close(dirFD)
	if err := cleanTransferTemporaryFiles(dirFD); err != nil {
		return err
	}
	if err := validatePreparedArtifactDirectoryEntries(dirFD); err != nil {
		return err
	}
	count := 0
	for _, name := range []string{transferArtifactPendingName, "artifact.enc"} {
		fd, openErr := openPreparedArtifactAt(dirFD, name)
		if errors.Is(openErr, unix.ENOENT) {
			continue
		}
		if openErr != nil {
			return ErrTransferArtifactStoreConflict
		}
		count++
		artifact, _, verifyErr := openVerifiedPreparedArtifact(metadata, fd)
		if verifyErr != nil {
			return verifyErr
		}
		if err := artifact.Close(); err != nil {
			return ErrTransferArtifactStoreUnavailable
		}
	}
	if count == 0 {
		return ErrTransferArtifactStoreConflict
	}
	return nil
}

// PromotePreparedArtifact no-replace renames the verified pending object to
// artifact.enc and syncs the containing directory. Exact replay returns true.
func (s *TransferArtifactStore) PromotePreparedArtifact(metadata TransferArtifactMetadata) (bool, error) {
	if s == nil || validateOutboundTransferArtifactMetadata(metadata) != nil {
		return false, ErrTransferArtifactStoreUnavailable
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.initialized || s.closed {
		return false, os.ErrClosed
	}
	delete(s.verifiedArtifacts, metadata.TransferID)
	dirFD, err := s.transferDirectory(metadata.TransferID, false)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return false, ErrTransferArtifactStoreConflict
		}
		return false, err
	}
	defer unix.Close(dirFD)
	if err := cleanTransferTemporaryFiles(dirFD); err != nil {
		return false, err
	}
	if err := validatePreparedArtifactDirectoryEntries(dirFD); err != nil {
		return false, err
	}
	pendingFD, pendingErr := openPreparedArtifactAt(dirFD, transferArtifactPendingName)
	if pendingErr != nil && !errors.Is(pendingErr, unix.ENOENT) {
		return false, ErrTransferArtifactStoreConflict
	}
	finalFD, finalErr := openPreparedArtifactAt(dirFD, "artifact.enc")
	if finalErr != nil && !errors.Is(finalErr, unix.ENOENT) {
		if pendingFD >= 0 {
			unix.Close(pendingFD)
		}
		return false, ErrTransferArtifactStoreConflict
	}
	if pendingFD < 0 && finalFD < 0 {
		return false, ErrTransferArtifactStoreConflict
	}
	var pendingArtifact, finalArtifact *VerifiedTransferArtifact
	var pendingSnapshot, finalSnapshot unix.Stat_t
	if pendingFD >= 0 {
		pendingArtifact, pendingSnapshot, err = openVerifiedPreparedArtifact(metadata, pendingFD)
		if err != nil {
			if finalFD >= 0 {
				unix.Close(finalFD)
			}
			return false, err
		}
	}
	if finalFD >= 0 {
		finalArtifact, finalSnapshot, err = openVerifiedPreparedArtifact(metadata, finalFD)
		if err != nil {
			if pendingArtifact != nil {
				_ = pendingArtifact.Close()
			}
			return false, err
		}
	}
	if pendingArtifact != nil && finalArtifact != nil {
		equal, compareErr := compareArtifactFDs(int(pendingArtifact.file.Fd()), int(finalArtifact.file.Fd()), metadata.TotalBytes)
		if compareErr != nil || !equal || !preparedSnapshotStillMatches(pendingArtifact, pendingSnapshot) ||
			!preparedSnapshotStillMatches(finalArtifact, finalSnapshot) {
			_ = pendingArtifact.Close()
			_ = finalArtifact.Close()
			return false, ErrTransferArtifactStoreConflict
		}
		if err := unix.Unlinkat(dirFD, transferArtifactPendingName, 0); err != nil {
			_ = pendingArtifact.Close()
			_ = finalArtifact.Close()
			return false, ErrTransferArtifactStoreUnavailable
		}
		if err := unix.Fsync(dirFD); err != nil {
			_ = pendingArtifact.Close()
			_ = finalArtifact.Close()
			return false, ErrTransferArtifactStoreUnavailable
		}
		pendingCloseErr := pendingArtifact.Close()
		finalCloseErr := finalArtifact.Close()
		if pendingCloseErr != nil || finalCloseErr != nil {
			return false, ErrTransferArtifactStoreUnavailable
		}
		return true, nil
	}
	if finalArtifact != nil {
		if !preparedSnapshotStillMatches(finalArtifact, finalSnapshot) {
			_ = finalArtifact.Close()
			return false, ErrTransferArtifactStoreConflict
		}
		if err := unix.Fsync(dirFD); err != nil {
			_ = finalArtifact.Close()
			return false, ErrTransferArtifactStoreUnavailable
		}
		if err := finalArtifact.Close(); err != nil {
			return false, ErrTransferArtifactStoreUnavailable
		}
		return true, nil
	}
	if !preparedSnapshotStillMatches(pendingArtifact, pendingSnapshot) {
		_ = pendingArtifact.Close()
		return false, ErrTransferArtifactStoreConflict
	}
	if err := s.failAtForTest("before_pending_promotion"); err != nil {
		_ = pendingArtifact.Close()
		return false, ErrTransferArtifactStoreUnavailable
	}
	if err := unix.Renameat2(dirFD, transferArtifactPendingName, dirFD, "artifact.enc", unix.RENAME_NOREPLACE); err != nil {
		if !errors.Is(err, unix.EEXIST) {
			_ = pendingArtifact.Close()
			return false, ErrTransferArtifactStoreUnavailable
		}
		finalFD, openErr := openPreparedArtifactAt(dirFD, "artifact.enc")
		if openErr != nil {
			_ = pendingArtifact.Close()
			return false, ErrTransferArtifactStoreConflict
		}
		finalArtifact, finalSnapshot, verifyErr := openVerifiedPreparedArtifact(metadata, finalFD)
		if verifyErr != nil {
			_ = pendingArtifact.Close()
			return false, verifyErr
		}
		equal, compareErr := compareArtifactFDs(int(pendingArtifact.file.Fd()), int(finalArtifact.file.Fd()), metadata.TotalBytes)
		if compareErr != nil || !equal || !preparedSnapshotStillMatches(pendingArtifact, pendingSnapshot) ||
			!preparedSnapshotStillMatches(finalArtifact, finalSnapshot) {
			_ = finalArtifact.Close()
			_ = pendingArtifact.Close()
			return false, ErrTransferArtifactStoreConflict
		}
		if err := unix.Unlinkat(dirFD, transferArtifactPendingName, 0); err != nil {
			_ = finalArtifact.Close()
			_ = pendingArtifact.Close()
			return false, ErrTransferArtifactStoreUnavailable
		}
		if err := unix.Fsync(dirFD); err != nil {
			_ = finalArtifact.Close()
			_ = pendingArtifact.Close()
			return false, ErrTransferArtifactStoreUnavailable
		}
		finalCloseErr := finalArtifact.Close()
		pendingCloseErr := pendingArtifact.Close()
		if finalCloseErr != nil || pendingCloseErr != nil {
			return false, ErrTransferArtifactStoreUnavailable
		}
		return true, nil
	}
	if err := s.failAtForTest("after_pending_promotion"); err != nil {
		_ = pendingArtifact.Close()
		return false, ErrTransferArtifactStoreUnavailable
	}
	finalFD, openErr := openPreparedArtifactAt(dirFD, "artifact.enc")
	if openErr != nil {
		_ = pendingArtifact.Close()
		return false, ErrTransferArtifactStoreConflict
	}
	finalArtifact, finalSnapshot, verifyErr := openVerifiedPreparedArtifact(metadata, finalFD)
	if verifyErr != nil {
		_ = pendingArtifact.Close()
		return false, verifyErr
	}
	if pendingSnapshot.Dev != finalSnapshot.Dev || pendingSnapshot.Ino != finalSnapshot.Ino {
		_ = finalArtifact.Close()
		_ = pendingArtifact.Close()
		return false, ErrTransferArtifactStoreConflict
	}
	if err := finalArtifact.Close(); err != nil {
		_ = pendingArtifact.Close()
		return false, ErrTransferArtifactStoreUnavailable
	}
	if err := unix.Fsync(dirFD); err != nil {
		_ = pendingArtifact.Close()
		return false, ErrTransferArtifactStoreUnavailable
	}
	if err := s.failAtForTest("after_pending_promotion_directory_sync"); err != nil {
		_ = pendingArtifact.Close()
		return false, ErrTransferArtifactStoreUnavailable
	}
	if err := pendingArtifact.Close(); err != nil {
		return false, ErrTransferArtifactStoreUnavailable
	}
	return false, nil
}

func validatePreparedArtifactDirectoryEntries(dirFD int) error {
	names, err := transferDirectoryNames(dirFD)
	if err != nil {
		return ErrTransferArtifactStoreUnavailable
	}
	for _, name := range names {
		if name != transferArtifactPendingName && name != "artifact.enc" {
			return ErrTransferArtifactStoreConflict
		}
	}
	return nil
}

func openPreparedArtifactAt(dirFD int, name string) (int, error) {
	if name != transferArtifactPendingName && name != "artifact.enc" {
		return -1, ErrTransferArtifactStoreConflict
	}
	return unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
}

func hashPrivateArtifactFD(fd int) (uint64, string, error) {
	file := os.NewFile(uintptr(fd), "prepared-minecraft-transfer-artifact")
	if file == nil {
		unix.Close(fd)
		return 0, "", ErrTransferArtifactStoreUnavailable
	}
	before, err := fstat(fd)
	if err != nil || validateOwnedRegularFD(fd, unix.Geteuid(), unix.Getegid(), transferArtifactChunkMode, -1) != nil {
		file.Close()
		return 0, "", ErrTransferArtifactStoreConflict
	}
	count, digest, hashErr := HashEncryptedTransfer(file, MaxEncryptedTransferBytes)
	after, statErr := fstat(fd)
	closeErr := file.Close()
	if hashErr != nil || statErr != nil || closeErr != nil || !sameTransferArtifactSnapshot(before, after) ||
		validateOwnedRegularSnapshot(after, unix.Geteuid(), unix.Getegid(), transferArtifactChunkMode) != nil {
		return 0, "", ErrTransferArtifactStoreConflict
	}
	return count, digest, nil
}

func openVerifiedPreparedArtifact(metadata TransferArtifactMetadata, fd int) (*VerifiedTransferArtifact, unix.Stat_t, error) {
	before, err := fstat(fd)
	if err != nil || validateOwnedRegularFD(fd, unix.Geteuid(), unix.Getegid(), transferArtifactChunkMode, int64(metadata.TotalBytes)) != nil {
		unix.Close(fd)
		return nil, unix.Stat_t{}, ErrTransferArtifactStoreConflict
	}
	artifact, err := verifyArtifactFD(metadata, fd)
	if err != nil {
		return nil, unix.Stat_t{}, err
	}
	after, statErr := fstat(int(artifact.file.Fd()))
	if statErr != nil || !sameTransferArtifactSnapshot(before, after) ||
		validateOwnedRegularSnapshot(after, unix.Geteuid(), unix.Getegid(), transferArtifactChunkMode) != nil {
		_ = artifact.Close()
		return nil, unix.Stat_t{}, ErrTransferArtifactStoreConflict
	}
	return artifact, before, nil
}

func preparedSnapshotStillMatches(artifact *VerifiedTransferArtifact, expected unix.Stat_t) bool {
	if artifact == nil || artifact.file == nil {
		return false
	}
	current, err := fstat(int(artifact.file.Fd()))
	return err == nil && sameTransferArtifactSnapshot(expected, current) &&
		validateOwnedRegularSnapshot(current, unix.Geteuid(), unix.Getegid(), transferArtifactChunkMode) == nil
}

func validateOwnedRegularSnapshot(stat unix.Stat_t, uid, gid int, mode uint32) error {
	if !modeIsRegular(stat.Mode) || stat.Uid != uint32(uid) || stat.Gid != uint32(gid) ||
		stat.Mode&0o7777 != mode || stat.Nlink != 1 || stat.Size < 0 {
		return ErrTransferArtifactStoreConflict
	}
	return nil
}

type transferSpaceCheckedWriter struct {
	rootFD     int
	dst        io.Writer
	checkAfter uint64
}

const transferArtifactSpaceCheckInterval = 8 << 20

func (w *transferSpaceCheckedWriter) Write(data []byte) (int, error) {
	if w.rootFD < 0 || w.dst == nil {
		return 0, ErrTransferArtifactStoreUnavailable
	}
	if len(data) > 0 && w.checkAfter == 0 {
		if err := ensureAvailableBytes(w.rootFD, uint64(len(data))); err != nil {
			return 0, ErrTransferArtifactStoreUnavailable
		}
	}
	written, err := w.dst.Write(data)
	if written > 0 {
		if uint64(written) >= w.checkAfter {
			w.checkAfter = transferArtifactSpaceCheckInterval
		} else {
			w.checkAfter -= uint64(written)
		}
	}
	return written, err
}

func writeAndHashBounded(dst io.Writer, src io.Reader, maxBytes int64) (uint64, string, error) {
	if dst == nil || src == nil || maxBytes <= 0 || maxBytes > MaxEncryptedTransferBytes {
		return 0, "", ErrTransferArtifactStoreUnavailable
	}
	hasher := sha256.New()
	count, err := io.Copy(io.MultiWriter(dst, hasher), io.LimitReader(src, maxBytes+1))
	if err != nil {
		return 0, "", ErrTransferArtifactStoreUnavailable
	}
	if count <= 0 {
		return 0, "", ErrTransferArtifactStoreConflict
	}
	if count > maxBytes {
		return 0, "", ErrTransferArtifactStoreUnavailable
	}
	return uint64(count), hex.EncodeToString(hasher.Sum(nil)), nil
}

func compareArtifactFDs(leftFD, rightFD int, expectedBytes uint64) (bool, error) {
	const compareChunkBytes = 64 * 1024
	left := make([]byte, compareChunkBytes)
	right := make([]byte, compareChunkBytes)
	var offset uint64
	for offset < expectedBytes {
		count := uint64(compareChunkBytes)
		if remaining := expectedBytes - offset; remaining < count {
			count = remaining
		}
		leftRead, leftErr := unix.Pread(leftFD, left[:int(count)], int64(offset))
		rightRead, rightErr := unix.Pread(rightFD, right[:int(count)], int64(offset))
		if leftErr != nil || rightErr != nil || leftRead != int(count) || rightRead != int(count) {
			return false, ErrTransferArtifactStoreUnavailable
		}
		if !equalBytes(left[:leftRead], right[:rightRead]) {
			return false, nil
		}
		offset += count
	}
	return true, nil
}
