//go:build linux

package appbackup

import (
	"errors"
	"fmt"
	"path/filepath"

	"golang.org/x/sys/unix"
)

const DefaultMaintenanceLockPath = "/var/lib/homeos-app-backup/scheduler.lock"

// AcquireMaintenanceLock obtains the root-owned nonblocking lock shared by
// scheduled backups and app runtime mutations.
func AcquireMaintenanceLock(path string) (func(), error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || filepath.Base(path) != "scheduler.lock" {
		return nil, errors.New("maintenance lock path is invalid")
	}
	directoryFD, err := OpenProtectedDirectory(filepath.Dir(path))
	if err != nil {
		return nil, errors.New("maintenance lock directory is unavailable or unprotected")
	}
	defer unix.Close(directoryFD)
	fd, err := unix.Openat(directoryFD, filepath.Base(path), unix.O_RDWR|unix.O_CREAT|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, errors.New("could not open the protected maintenance lock")
	}
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Uid != 0 || stat.Mode&0o7777 != 0o600 || stat.Nlink != 1 {
		_ = unix.Close(fd)
		return nil, errors.New("maintenance lock is not a private root-owned regular file")
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("another scheduled backup, recovery, runtime mutation, or app backup is active: %w", err)
	}
	return func() { _ = unix.Close(fd) }, nil
}
