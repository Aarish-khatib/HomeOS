// Package packstore keeps fixed-ID Modrinth .mrpack uploads in a private,
// durable spool directory. Its Linux implementation uses directory-relative
// no-follow operations and atomic hard-link publication.
package packstore

import (
	"errors"
	"fmt"
	"io"
	"regexp"
	"sync"
	"time"

	"homeos/internal/minecraft/mrpack"
)

var (
	ErrInvalidID      = errors.New("invalid pack archive ID")
	ErrInvalidDigest  = errors.New("invalid pack archive SHA-256")
	ErrTooLarge       = errors.New("pack archive exceeds the size limit")
	ErrSizeMismatch   = errors.New("pack archive size does not match the declaration")
	ErrDigestMismatch = errors.New("pack archive digest does not match the declaration")
	ErrConflict       = errors.New("pack archive ID already contains different content")
	ErrUnsupportedOS  = errors.New("secure pack archive storage is supported only on Linux")
	ErrStoreClosed    = errors.New("pack archive store is closed")
)

var (
	idPattern     = regexp.MustCompile(`^[a-f0-9]{32}$`)
	digestPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
	tempToken     = regexp.MustCompile(`^[a-f0-9]{32}$`)
)

const tempPrefix = ".homeos-mrpack-upload-"

// Store retains a handle to the initialized spool directory so later
// operations remain bound to that real directory even if its path is renamed.
type Store struct {
	mu        sync.RWMutex
	directory int
	closed    bool
	maxBytes  int64
}

// Open initializes or opens a private real spool directory.
func Open(directory string) (*Store, error) { return openStore(directory, mrpack.MaxArchiveBytes) }

func (s *Store) Close() error { return closeStore(s) }

// Put streams and verifies one archive. Repeating an ID with the same size and
// SHA-256 is idempotent; an ID can never replace existing content.
func (s *Store) Put(id string, source io.Reader, expectedSize int64, expectedSHA256 string) error {
	if !idPattern.MatchString(id) {
		return ErrInvalidID
	}
	if source == nil || expectedSize <= 0 {
		return ErrSizeMismatch
	}
	if !digestPattern.MatchString(expectedSHA256) {
		return ErrInvalidDigest
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return ErrStoreClosed
	}
	if expectedSize > s.maxBytes {
		return ErrTooLarge
	}
	name := id + ".mrpack"
	if existing, err := inspectExisting(s.directory, name, s.maxBytes); err == nil {
		if existing.size == expectedSize && existing.digest == expectedSHA256 {
			return nil
		}
		return ErrConflict
	} else if !isNotExist(err) {
		return fmt.Errorf("inspect existing pack archive: %w", err)
	}
	return putArchive(s.directory, name, expectedSize, expectedSHA256, source, s.maxBytes)
}

// Open opens a verified-shape regular archive without following symlinks.
// Content integrity is checked by Put and can be checked by the consumer when
// it reads the returned file.
func (s *Store) Open(id string) (io.ReadCloser, error) {
	if !idPattern.MatchString(id) {
		return nil, ErrInvalidID
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return nil, ErrStoreClosed
	}
	return openArchive(s.directory, id+".mrpack", s.maxBytes)
}

// Delete removes one archive without following links and syncs the directory.
// Missing IDs are treated as already deleted.
func (s *Store) Delete(id string) error {
	if !idPattern.MatchString(id) {
		return ErrInvalidID
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return ErrStoreClosed
	}
	return deleteArchive(s.directory, id+".mrpack")
}

// CleanupStaleTemps removes only aged, regular, owner-owned upload staging
// files. It never follows symlinks and does not touch published archives.
func (s *Store) CleanupStaleTemps(olderThan time.Duration) (int, error) {
	if olderThan <= 0 {
		return 0, errors.New("stale temporary-file age must be positive")
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return 0, ErrStoreClosed
	}
	return cleanupStaleTemps(s.directory, olderThan)
}

// CleanupUnreferenced removes only aged private archives whose fixed IDs are
// absent from keepIDs. Unknown files and symlinks are left untouched.
func (s *Store) CleanupUnreferenced(keepIDs []string, olderThan time.Duration) (int, error) {
	if olderThan <= 0 {
		return 0, errors.New("unreferenced archive age must be positive")
	}
	keep := make(map[string]struct{}, len(keepIDs))
	for _, id := range keepIDs {
		if !idPattern.MatchString(id) {
			return 0, ErrInvalidID
		}
		keep[id] = struct{}{}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return 0, ErrStoreClosed
	}
	return cleanupUnreferenced(s.directory, keep, olderThan)
}
