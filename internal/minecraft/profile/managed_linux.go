//go:build linux

package profile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

type FileAccess string

const (
	ManagedReadOnly      FileAccess = "read-only"
	ManagedCreateNewFile FileAccess = "create-new-file"
)

// OpenManagedDir securely opens one of the fixed profile directories and
// returns a descriptor that remains attached to that directory even if its
// pathname is subsequently renamed or replaced. Callers must close the handle.
func (s *Store) OpenManagedDir(id, kind string) (*ManagedDir, error) {
	if s == nil || !idPattern.MatchString(id) {
		return nil, errors.New("invalid instance ID")
	}
	relative, err := managedDirectory(kind)
	if err != nil {
		return nil, err
	}
	rootFD, err := openDirectoryTree(s.root)
	if err != nil {
		return nil, fmt.Errorf("open profile root safely: %w", err)
	}
	currentFD := rootFD
	components := append([]string{id}, strings.Split(relative, "/")...)
	for _, component := range components {
		nextFD, openErr := unix.Openat(currentFD, component, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if currentFD != rootFD {
			_ = unix.Close(currentFD)
		}
		if openErr != nil {
			_ = unix.Close(rootFD)
			return nil, fmt.Errorf("open managed directory component %q without following symlinks: %w", component, openErr)
		}
		currentFD = nextFD
	}
	_ = unix.Close(rootFD)
	return &ManagedDir{file: os.NewFile(uintptr(currentFD), filepath.Join(s.instanceRoot(id), filepath.FromSlash(relative)))}, nil
}

// OpenManagedFile opens a regular file relative to a fixed managed directory.
// Creation is exclusive and private; arbitrary truncate/write flags are not
// exposed. Nested parent directories must already exist and cannot be symlinks.
func (s *Store) OpenManagedFile(id, kind, relative string, access FileAccess) (*os.File, error) {
	directory, err := s.OpenManagedDir(id, kind)
	if err != nil {
		return nil, err
	}
	defer directory.Close()
	return directory.OpenFile(relative, access)
}

// OpenFile opens a file beneath this managed directory descriptor. The
// descriptor, not its display pathname, anchors every traversal step.
func (d *ManagedDir) OpenFile(relative string, access FileAccess) (*os.File, error) {
	if d == nil {
		return nil, errors.New("managed directory handle is invalid")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.file == nil || d.file.Fd() == ^uintptr(0) {
		return nil, errors.New("managed directory handle is closed")
	}
	if err := ValidateRelativePath(relative); err != nil {
		return nil, err
	}
	rootFD := int(d.file.Fd())
	var stat unix.Stat_t
	if err := unix.Fstat(rootFD, &stat); err != nil || stat.Mode&unix.S_IFMT != unix.S_IFDIR {
		return nil, errors.New("managed file parent is not an open directory")
	}
	flags := 0
	switch access {
	case ManagedReadOnly:
		flags = unix.O_RDONLY | unix.O_NONBLOCK
	case ManagedCreateNewFile:
		flags = unix.O_WRONLY | unix.O_CREAT | unix.O_EXCL | unix.O_NONBLOCK
	default:
		return nil, errors.New("unsupported managed file access mode")
	}
	components := strings.Split(relative, "/")
	currentFD, err := unix.Dup(rootFD)
	if err != nil {
		return nil, fmt.Errorf("duplicate managed directory handle: %w", err)
	}
	for _, component := range components[:len(components)-1] {
		nextFD, openErr := unix.Openat(currentFD, component, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		_ = unix.Close(currentFD)
		if openErr != nil {
			return nil, fmt.Errorf("open managed file parent %q without following symlinks: %w", component, openErr)
		}
		currentFD = nextFD
	}
	fileFD, err := unix.Openat(currentFD, components[len(components)-1], flags|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	_ = unix.Close(currentFD)
	if err != nil {
		return nil, fmt.Errorf("open managed file without following symlinks: %w", err)
	}
	if err := unix.Fstat(fileFD, &stat); err != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG {
		_ = unix.Close(fileFD)
		return nil, errors.New("managed file is not a regular file")
	}
	return os.NewFile(uintptr(fileFD), components[len(components)-1]), nil
}

func openDirectoryTree(absolute string) (int, error) {
	if !filepath.IsAbs(absolute) || filepath.Clean(absolute) != absolute {
		return -1, errors.New("profile root is not a normalized absolute path")
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	if absolute == "/" {
		return fd, nil
	}
	for _, component := range strings.Split(strings.TrimPrefix(absolute, "/"), "/") {
		if component == "" || component == "." || component == ".." {
			_ = unix.Close(fd)
			return -1, errors.New("profile root contains an unsafe path component")
		}
		nextFD, openErr := unix.Openat(fd, component, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		_ = unix.Close(fd)
		if openErr != nil {
			return -1, openErr
		}
		fd = nextFD
	}
	return fd, nil
}

func managedDirectory(kind string) (string, error) {
	switch kind {
	case "game":
		return "game", nil
	case "worlds":
		return "game/saves", nil
	case "mods":
		return "game/mods", nil
	case "config":
		return "game/config", nil
	case "resource-packs":
		return "game/resourcepacks", nil
	case "shader-packs":
		return "game/shaderpacks", nil
	case "screenshots":
		return "game/screenshots", nil
	case "logs":
		return "game/logs", nil
	case "runtime":
		return "runtime", nil
	default:
		return "", errors.New("unknown managed instance directory")
	}
}
