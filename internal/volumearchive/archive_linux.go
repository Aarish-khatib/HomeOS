//go:build linux

// Package volumearchive creates bounded tar streams from Linux filesystem trees
// without following symlinks. Callers must independently verify that the source
// is a stopped, HomeOS-owned volume and must publish output atomically.
package volumearchive

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const MaxPathBytes = 4096

type Limits struct {
	MaxEntries      int
	MaxFileBytes    int64
	MaxTotalBytes   int64
	MaxArchiveBytes int64
	MaxPathBytes    int
}

type Report struct {
	Entries      int
	DataBytes    int64
	ArchiveBytes int64
	RootUID      int
	RootGID      int
	RootMode     uint32
}

var errArchiveOutputLimit = errors.New("volume archive output size limit exceeded")

// Archive writes regular files, directories, and symlink records below root.
// It does not follow links, preserve ownership, or accept special files.
// A failed call may leave a partial tar stream; callers must discard it.
func Archive(root string, destination io.Writer, limits Limits) (Report, error) {
	return archive(root, destination, limits, nil, false)
}

// ArchiveSubpath archives exactly one publisher-declared relative subtree. The
// fixed metadata entry is written first, and all remaining member paths are
// relative to the selected subtree rather than the containing volume.
func ArchiveSubpath(volumeRoot, relativeSubpath string, destination io.Writer, limits Limits, metadata []byte) (Report, error) {
	if !safeRelativeSubpath(relativeSubpath) || len(metadata) == 0 || len(metadata) > 64<<10 {
		return Report{}, errors.New("portable export subpath or metadata is invalid")
	}
	root := filepath.Join(volumeRoot, filepath.FromSlash(relativeSubpath))
	if !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return Report{}, errors.New("portable export source path is invalid")
	}
	return archive(root, destination, limits, metadata, true)
}

func archive(root string, destination io.Writer, limits Limits, metadata []byte, portable bool) (Report, error) {
	if root == "" || !filepath.IsAbs(root) || filepath.Clean(root) != root || root == "/" {
		return Report{}, errors.New("volume archive root must be non-root, absolute, and normalized")
	}
	if destination == nil || limits.MaxEntries < 1 || limits.MaxFileBytes < 0 || limits.MaxTotalBytes < 0 || limits.MaxArchiveBytes < 1 || limits.MaxPathBytes < 1 {
		return Report{}, errors.New("volume archive destination and non-negative limits are required")
	}
	rootFD, err := openDirectoryPath(root)
	if err != nil {
		return Report{}, fmt.Errorf("open volume root without following symlinks: %w", err)
	}
	defer unix.Close(rootFD)
	rootStat, err := statFD(rootFD)
	if err != nil || rootStat.Mode&unix.S_IFMT != unix.S_IFDIR {
		return Report{}, errors.New("volume archive root could not be inspected as a directory")
	}

	bounded := &limitWriter{destination: destination, limit: limits.MaxArchiveBytes}
	writer := tar.NewWriter(bounded)
	report := Report{RootUID: int(rootStat.Uid), RootGID: int(rootStat.Gid), RootMode: rootStat.Mode & 0o777}
	if metadata != nil {
		header := &tar.Header{Name: "homeos-export.json", Mode: 0o600, Size: int64(len(metadata)), Typeflag: tar.TypeReg, ModTime: time.Unix(0, 0).UTC()}
		if err := writer.WriteHeader(header); err != nil {
			_ = writer.Close()
			return Report{}, fmt.Errorf("write portable export metadata header: %w", err)
		}
		if _, err := writer.Write(metadata); err != nil {
			_ = writer.Close()
			return Report{}, fmt.Errorf("write portable export metadata: %w", err)
		}
	}
	if err := archiveDirectory(writer, rootFD, "", limits, &report, portable); err != nil {
		_ = writer.Close()
		report.ArchiveBytes = bounded.written
		return report, err
	}
	if err := writer.Close(); err != nil {
		report.ArchiveBytes = bounded.written
		return report, fmt.Errorf("finish volume archive: %w", err)
	}
	report.ArchiveBytes = bounded.written
	return report, nil
}

func safeRelativeSubpath(value string) bool {
	if value == "" || len(value) > 256 || strings.Contains(value, `\`) || strings.Contains(value, "//") || strings.HasPrefix(value, "/") || path.Clean(value) != value {
		return false
	}
	for _, part := range strings.Split(value, "/") {
		if !safeComponent(part) {
			return false
		}
	}
	return true
}

type limitWriter struct {
	destination io.Writer
	limit       int64
	written     int64
}

func (w *limitWriter) Write(data []byte) (int, error) {
	remaining := w.limit - w.written
	if int64(len(data)) > remaining {
		n := 0
		if remaining > 0 {
			var err error
			n, err = w.destination.Write(data[:int(remaining)])
			w.written += int64(n)
			if err != nil {
				return n, err
			}
			if int64(n) != remaining {
				return n, io.ErrShortWrite
			}
		}
		return n, errArchiveOutputLimit
	}
	n, err := w.destination.Write(data)
	w.written += int64(n)
	if err != nil {
		return n, err
	}
	if n != len(data) {
		return n, io.ErrShortWrite
	}
	return n, nil
}

func openDirectoryPath(absolute string) (int, error) {
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	if absolute == "/" {
		return fd, nil
	}
	for _, component := range strings.Split(strings.TrimPrefix(absolute, "/"), "/") {
		if component == "" || component == "." || component == ".." {
			unix.Close(fd)
			return -1, errors.New("volume root contains an invalid path component")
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

func archiveDirectory(writer *tar.Writer, dirFD int, prefix string, limits Limits, report *Report, portable bool) error {
	before, err := statFD(dirFD)
	if err != nil {
		return fmt.Errorf("inspect volume directory: %w", err)
	}
	if before.Mode&unix.S_IFMT != unix.S_IFDIR {
		return errors.New("volume archive traversal encountered a non-directory")
	}
	entries, err := readDirectory(dirFD)
	if err != nil {
		return fmt.Errorf("read volume directory: %w", err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if !safeComponent(name) {
			return errors.New("volume contains a non-portable or unsafe file name")
		}
		archiveName := name
		if prefix != "" {
			archiveName = path.Join(prefix, name)
		}
		if len(archiveName) > limits.MaxPathBytes || path.IsAbs(archiveName) || path.Clean(archiveName) != archiveName || archiveName == ".." || strings.HasPrefix(archiveName, "../") {
			return errors.New("volume archive path exceeds limits or escapes its root")
		}
		if report.Entries >= limits.MaxEntries {
			return errors.New("volume archive entry limit exceeded")
		}
		var info unix.Stat_t
		if err := unix.Fstatat(dirFD, name, &info, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return fmt.Errorf("inspect volume entry %q: %w", archiveName, err)
		}
		switch info.Mode & unix.S_IFMT {
		case unix.S_IFDIR:
			childFD, err := unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
			if err != nil {
				return fmt.Errorf("open volume directory %q without following symlinks: %w", archiveName, err)
			}
			var opened unix.Stat_t
			if err := unix.Fstat(childFD, &opened); err != nil || !sameObject(&info, &opened) {
				unix.Close(childFD)
				return fmt.Errorf("volume directory %q changed during inspection", archiveName)
			}
			if err := writeHeader(writer, archiveName, &info, tar.TypeDir, "", 0); err != nil {
				unix.Close(childFD)
				return err
			}
			report.Entries++
			if err := archiveDirectory(writer, childFD, archiveName, limits, report, portable); err != nil {
				unix.Close(childFD)
				return err
			}
			var after unix.Stat_t
			statErr := unix.Fstat(childFD, &after)
			unix.Close(childFD)
			if statErr != nil || !sameObject(&opened, &after) {
				return fmt.Errorf("volume directory %q changed during archive", archiveName)
			}
		case unix.S_IFREG:
			if info.Size < 0 || info.Size > limits.MaxFileBytes || report.DataBytes > limits.MaxTotalBytes-info.Size {
				return fmt.Errorf("volume file %q exceeds archive byte limits", archiveName)
			}
			fileFD, err := unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
			if err != nil {
				return fmt.Errorf("open volume file %q without following symlinks: %w", archiveName, err)
			}
			var opened unix.Stat_t
			if err := unix.Fstat(fileFD, &opened); err != nil || !sameObject(&info, &opened) || opened.Mode&unix.S_IFMT != unix.S_IFREG {
				unix.Close(fileFD)
				return fmt.Errorf("volume file %q changed during inspection", archiveName)
			}
			if err := writeHeader(writer, archiveName, &opened, tar.TypeReg, "", opened.Size); err != nil {
				unix.Close(fileFD)
				return err
			}
			file := os.NewFile(uintptr(fileFD), archiveName)
			copied, copyErr := io.CopyN(writer, file, opened.Size)
			var after unix.Stat_t
			statErr := unix.Fstat(fileFD, &after)
			closeErr := file.Close()
			if errors.Is(copyErr, errArchiveOutputLimit) {
				return copyErr
			}
			if copyErr != nil || copied != opened.Size || statErr != nil || !sameObject(&opened, &after) || closeErr != nil {
				return fmt.Errorf("volume file %q was unreadable or changed during archive", archiveName)
			}
			report.Entries++
			report.DataBytes += copied
		case unix.S_IFLNK:
			linkTarget, err := readLinkAt(dirFD, name)
			if err != nil {
				return fmt.Errorf("read volume symlink %q: %w", archiveName, err)
			}
			if portable && !safePortableLink(archiveName, linkTarget) {
				return fmt.Errorf("portable export symlink %q has a non-portable target", archiveName)
			}
			var after unix.Stat_t
			if err := unix.Fstatat(dirFD, name, &after, unix.AT_SYMLINK_NOFOLLOW); err != nil || !sameObject(&info, &after) {
				return fmt.Errorf("volume symlink %q changed during inspection", archiveName)
			}
			if err := writeHeader(writer, archiveName, &info, tar.TypeSymlink, linkTarget, 0); err != nil {
				return err
			}
			report.Entries++
		default:
			return fmt.Errorf("volume entry %q is a special file and cannot be backed up", archiveName)
		}
	}
	var after unix.Stat_t
	if err := unix.Fstat(dirFD, &after); err != nil || !sameObject(&before, &after) {
		return fmt.Errorf("volume directory %q changed during archive", prefix)
	}
	return nil
}

func safePortableLink(name, target string) bool {
	if target == "" || path.IsAbs(target) || strings.ContainsAny(target, "\\\x00") {
		return false
	}
	resolved := path.Clean(path.Join(path.Dir(name), target))
	return resolved != ".." && !strings.HasPrefix(resolved, "../") && !path.IsAbs(resolved)
}

// SafePortableSymlink reports whether a relative archive symlink stays inside
// its selected portable export subtree.
func SafePortableSymlink(name, target string) bool {
	return safePortableLink(name, target)
}

func readDirectory(fd int) ([]os.DirEntry, error) {
	duplicate, err := unix.Dup(fd)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(duplicate), "volume-directory")
	entries, readErr := file.ReadDir(-1)
	closeErr := file.Close()
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	return entries, nil
}

func writeHeader(writer *tar.Writer, name string, stat *unix.Stat_t, kind byte, link string, size int64) error {
	mode := int64(stat.Mode & 0o777)
	modTime := time.Unix(stat.Mtim.Sec, stat.Mtim.Nsec).UTC()
	header := &tar.Header{Name: name, Mode: mode, Size: size, Typeflag: kind, ModTime: modTime,
		Uid: int(stat.Uid), Gid: int(stat.Gid), Uname: "", Gname: "", Linkname: link}
	if kind == tar.TypeDir {
		header.Size = 0
	}
	if err := writer.WriteHeader(header); err != nil {
		return fmt.Errorf("write volume archive header for %q: %w", name, err)
	}
	return nil
}

func readLinkAt(dirFD int, name string) (string, error) {
	buffer := make([]byte, 4097)
	count, err := unix.Readlinkat(dirFD, name, buffer)
	if err != nil {
		return "", err
	}
	if count == len(buffer) {
		return "", errors.New("symlink target exceeds 4096 bytes")
	}
	return string(buffer[:count]), nil
}

func safeComponent(name string) bool {
	return name != "" && name != "." && name != ".." && !strings.ContainsAny(name, "/\\\x00")
}

func statFD(fd int) (unix.Stat_t, error) {
	var stat unix.Stat_t
	err := unix.Fstat(fd, &stat)
	return stat, err
}

func sameObject(before, after *unix.Stat_t) bool {
	return before.Dev == after.Dev && before.Ino == after.Ino && before.Mode == after.Mode && before.Size == after.Size &&
		before.Mtim == after.Mtim && before.Ctim == after.Ctim
}
