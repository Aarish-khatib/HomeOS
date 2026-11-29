//go:build linux

package packstore

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

type archiveInfo struct {
	size   int64
	digest string
}

func openStore(directory string, maxBytes int64) (*Store, error) {
	if directory == "" || !filepath.IsAbs(directory) || filepath.Clean(directory) != directory || directory == string(filepath.Separator) {
		return nil, errors.New("pack archive spool path must be absolute and normalized")
	}
	parent, err := openAbsoluteDirectory(filepath.Dir(directory))
	if err != nil {
		return nil, fmt.Errorf("open pack archive spool parent: %w", err)
	}
	defer unix.Close(parent)
	name := filepath.Base(directory)
	if name == "" || name == "." || name == ".." || strings.Contains(name, string(filepath.Separator)) {
		return nil, errors.New("pack archive spool directory name is invalid")
	}
	fd, err := unix.Openat(parent, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if errors.Is(err, unix.ENOENT) {
		if mkdirErr := unix.Mkdirat(parent, name, 0o700); mkdirErr != nil && !errors.Is(mkdirErr, unix.EEXIST) {
			return nil, fmt.Errorf("create private pack archive spool: %w", mkdirErr)
		}
		fd, err = unix.Openat(parent, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	}
	if err != nil {
		return nil, fmt.Errorf("open private pack archive spool without following links: %w", err)
	}
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("inspect pack archive spool: %w", err)
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Uid != uint32(os.Geteuid()) {
		_ = unix.Close(fd)
		return nil, errors.New("pack archive spool must be a real directory owned by this account")
	}
	if stat.Mode&0o777 != 0o700 {
		if err := unix.Fchmod(fd, 0o700); err != nil {
			_ = unix.Close(fd)
			return nil, fmt.Errorf("secure pack archive spool permissions: %w", err)
		}
		if err := unix.Fstat(fd, &stat); err != nil || stat.Mode&0o777 != 0o700 {
			_ = unix.Close(fd)
			return nil, errors.New("pack archive spool permissions are not private")
		}
	}
	if err := unix.Fsync(parent); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("sync pack archive spool parent: %w", err)
	}
	return &Store{directory: fd, maxBytes: maxBytes}, nil
}

func closeStore(s *Store) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	return unix.Close(s.directory)
}

func openAbsoluteDirectory(path string) (int, error) {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return -1, errors.New("directory path must be absolute and normalized")
	}
	fd, err := unix.Open(string(filepath.Separator), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return -1, err
	}
	if path == string(filepath.Separator) {
		return fd, nil
	}
	for _, component := range strings.Split(strings.TrimPrefix(path, string(filepath.Separator)), string(filepath.Separator)) {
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

func putArchive(dir int, name string, expectedSize int64, expectedDigest string, source io.Reader, maximum int64) error {
	tempName, err := randomTempName()
	if err != nil {
		return err
	}
	fd, err := unix.Openat(dir, tempName, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return fmt.Errorf("create private pack archive staging file: %w", err)
	}
	if err := unix.Fchmod(fd, 0o600); err != nil {
		_ = unix.Close(fd)
		_ = unix.Unlinkat(dir, tempName, 0)
		return fmt.Errorf("set private pack archive staging permissions: %w", err)
	}
	file := os.NewFile(uintptr(fd), tempName)
	if file == nil {
		_ = unix.Close(fd)
		_ = unix.Unlinkat(dir, tempName, 0)
		return errors.New("open private pack archive staging file")
	}
	published := false
	defer func() {
		_ = file.Close()
		if !published {
			_ = unix.Unlinkat(dir, tempName, 0)
		}
	}()
	hash := sha256.New()
	count, err := io.Copy(io.MultiWriter(file, hash), io.LimitReader(source, maximum+1))
	if err != nil {
		return fmt.Errorf("stream pack archive: %w", err)
	}
	if count > maximum {
		return ErrTooLarge
	}
	if count != expectedSize {
		return ErrSizeMismatch
	}
	if hex.EncodeToString(hash.Sum(nil)) != expectedDigest {
		return ErrDigestMismatch
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("sync pack archive staging file: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close pack archive staging file: %w", err)
	}
	err = unix.Linkat(dir, tempName, dir, name, 0)
	if errors.Is(err, unix.EEXIST) {
		info, inspectErr := inspectExisting(dir, name, maximum)
		if inspectErr != nil {
			return fmt.Errorf("inspect concurrent pack archive: %w", inspectErr)
		}
		if info.size != expectedSize || info.digest != expectedDigest {
			return ErrConflict
		}
		return syncAndRemoveTemp(dir, tempName)
	}
	if err != nil {
		return fmt.Errorf("publish pack archive without replacement: %w", err)
	}
	if err := unix.Fsync(dir); err != nil {
		published = true
		return fmt.Errorf("pack archive published but spool directory sync failed: %w", err)
	}
	published = true
	return syncAndRemoveTemp(dir, tempName)
}

func syncAndRemoveTemp(dir int, name string) error {
	if err := unix.Unlinkat(dir, name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("remove pack archive staging link: %w", err)
	}
	if err := unix.Fsync(dir); err != nil {
		return fmt.Errorf("sync pack archive spool directory: %w", err)
	}
	return nil
}

func inspectExisting(dir int, name string, maximum int64) (archiveInfo, error) {
	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return archiveInfo{}, err
	}
	file := os.NewFile(uintptr(fd), name)
	if file == nil {
		_ = unix.Close(fd)
		return archiveInfo{}, errors.New("open existing pack archive")
	}
	defer file.Close()
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return archiveInfo{}, err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Uid != uint32(os.Geteuid()) || stat.Mode&0o777 != 0o600 || stat.Size < 0 || stat.Size > maximum {
		return archiveInfo{}, errors.New("existing pack archive is not a private bounded regular file")
	}
	hash := sha256.New()
	count, err := io.Copy(hash, io.LimitReader(file, maximum+1))
	if err != nil {
		return archiveInfo{}, err
	}
	if count != stat.Size || count > maximum {
		return archiveInfo{}, errors.New("existing pack archive size changed while reading")
	}
	return archiveInfo{size: count, digest: hex.EncodeToString(hash.Sum(nil))}, nil
}

func openArchive(dir int, name string, maximum int64) (io.ReadCloser, error) {
	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Uid != uint32(os.Geteuid()) || stat.Mode&0o777 != 0o600 || stat.Size <= 0 || stat.Size > maximum {
		_ = unix.Close(fd)
		return nil, errors.New("pack archive is not a private bounded regular file")
	}
	file := os.NewFile(uintptr(fd), name)
	if file == nil {
		_ = unix.Close(fd)
		return nil, errors.New("open pack archive")
	}
	return file, nil
}

func deleteArchive(dir int, name string) error {
	var stat unix.Stat_t
	if err := unix.Fstatat(dir, name, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Uid != uint32(os.Geteuid()) || stat.Mode&0o777 != 0o600 {
		return errors.New("refusing to delete a non-private pack archive entry")
	}
	if err := unix.Unlinkat(dir, name, 0); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return err
	}
	return unix.Fsync(dir)
}

func cleanupStaleTemps(dir int, olderThan time.Duration) (int, error) {
	duplicate, err := unix.Openat(dir, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return 0, err
	}
	directory := os.NewFile(uintptr(duplicate), "packstore")
	entries, err := directory.ReadDir(-1)
	closeErr := directory.Close()
	if err != nil {
		return 0, err
	}
	if closeErr != nil {
		return 0, closeErr
	}
	cutoff := time.Now().Add(-olderThan)
	removed := 0
	for _, entry := range entries {
		name := entry.Name()
		if !validTempName(name) {
			continue
		}
		var stat unix.Stat_t
		if err := unix.Fstatat(dir, name, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if errors.Is(err, unix.ENOENT) {
				continue
			}
			return removed, err
		}
		modified := time.Unix(stat.Mtim.Sec, stat.Mtim.Nsec)
		if stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Uid != uint32(os.Geteuid()) || stat.Mode&0o777 != 0o600 || !modified.Before(cutoff) {
			continue
		}
		if err := unix.Unlinkat(dir, name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
			return removed, err
		}
		removed++
	}
	if removed > 0 {
		if err := unix.Fsync(dir); err != nil {
			return removed, err
		}
	}
	return removed, nil
}

func cleanupUnreferenced(dir int, keep map[string]struct{}, olderThan time.Duration) (int, error) {
	duplicate, err := unix.Openat(dir, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return 0, err
	}
	directory := os.NewFile(uintptr(duplicate), "packstore")
	entries, err := directory.ReadDir(-1)
	closeErr := directory.Close()
	if err != nil {
		return 0, err
	}
	if closeErr != nil {
		return 0, closeErr
	}
	cutoff := time.Now().Add(-olderThan)
	removed := 0
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".mrpack") {
			continue
		}
		id := strings.TrimSuffix(name, ".mrpack")
		if !idPattern.MatchString(id) {
			continue
		}
		if _, retained := keep[id]; retained {
			continue
		}
		var stat unix.Stat_t
		if err := unix.Fstatat(dir, name, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if errors.Is(err, unix.ENOENT) {
				continue
			}
			return removed, err
		}
		modified := time.Unix(stat.Mtim.Sec, stat.Mtim.Nsec)
		if stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Uid != uint32(os.Geteuid()) ||
			stat.Mode&0o777 != 0o600 || !modified.Before(cutoff) {
			continue
		}
		if err := unix.Unlinkat(dir, name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
			return removed, err
		}
		removed++
	}
	if removed > 0 {
		if err := unix.Fsync(dir); err != nil {
			return removed, err
		}
	}
	return removed, nil
}

func randomTempName() (string, error) {
	var token [16]byte
	if _, err := rand.Read(token[:]); err != nil {
		return "", fmt.Errorf("generate pack archive staging name: %w", err)
	}
	return tempPrefix + hex.EncodeToString(token[:]) + ".tmp", nil
}

func validTempName(name string) bool {
	if !strings.HasPrefix(name, tempPrefix) || !strings.HasSuffix(name, ".tmp") {
		return false
	}
	token := strings.TrimSuffix(strings.TrimPrefix(name, tempPrefix), ".tmp")
	return tempToken.MatchString(token)
}

func isNotExist(err error) bool { return errors.Is(err, unix.ENOENT) }
