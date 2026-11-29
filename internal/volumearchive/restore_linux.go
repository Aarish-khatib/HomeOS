//go:build linux

package volumearchive

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"

	"golang.org/x/sys/unix"
)

// Extract materializes a previously verified tar stream below destinationFD.
// The caller owns both descriptors and must discard the private destination on
// any error. The source FD is rewound before reading and left at EOF.
type RootMetadata struct {
	UID  int
	GID  int
	Mode uint32
}

type extractOperations struct {
	writeFile func(int, []byte) (int, error)
	syncFD    func(int) error
}

func (operations extractOperations) withDefaults() extractOperations {
	if operations.writeFile == nil {
		operations.writeFile = unix.Write
	}
	if operations.syncFD == nil {
		operations.syncFD = unix.Fsync
	}
	return operations
}

func Extract(sourceFD, destinationFD int, root RootMetadata, limits Limits) (Report, error) {
	return extractWithOperations(sourceFD, destinationFD, root, limits, extractOperations{})
}

func extractWithOperations(sourceFD, destinationFD int, root RootMetadata, limits Limits, operations extractOperations) (Report, error) {
	operations = operations.withDefaults()
	var report Report
	if sourceFD < 0 || destinationFD < 0 || limits.MaxEntries < 1 || limits.MaxFileBytes < 0 || limits.MaxTotalBytes < 0 || limits.MaxArchiveBytes < 1 || limits.MaxPathBytes < 1 {
		return report, errors.New("restore descriptors and non-negative extraction limits are required")
	}
	if root.UID < 0 || root.GID < 0 || uint64(root.UID) > uint64(^uint32(0)) || uint64(root.GID) > uint64(^uint32(0)) || root.Mode&^uint32(0o777) != 0 {
		return report, errors.New("restore volume-root ownership or mode is invalid")
	}
	var destinationStat unix.Stat_t
	if err := unix.Fstat(destinationFD, &destinationStat); err != nil || destinationStat.Mode&unix.S_IFMT != unix.S_IFDIR {
		return report, errors.New("restore destination handle is not a directory")
	}
	if _, err := unix.Seek(sourceFD, 0, io.SeekStart); err != nil {
		return report, fmt.Errorf("rewind verified volume archive: %w", err)
	}
	reader := tar.NewReader(unixFDReader{fd: sourceFD})
	seen := make(map[string]byte)
	directories := make([]directoryMetadata, 0)
	symlinks := make([]symlinkMetadata, 0)
	for {
		header, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return report, fmt.Errorf("read verified volume archive: %w", err)
		}
		if report.Entries >= limits.MaxEntries || !safeArchivePath(header.Name, limits.MaxPathBytes) {
			return report, errors.New("restore archive entry count or path is invalid")
		}
		if _, exists := seen[header.Name]; exists {
			return report, errors.New("restore archive contains a duplicate path")
		}
		for parent := path.Dir(header.Name); parent != "."; parent = path.Dir(parent) {
			if seen[parent] != tar.TypeDir {
				return report, errors.New("restore archive entry is nested beneath a missing or non-directory path")
			}
		}
		if header.Uid < 0 || header.Gid < 0 || uint64(header.Uid) > uint64(^uint32(0)) || uint64(header.Gid) > uint64(^uint32(0)) || header.Mode < 0 || header.Mode&^int64(0o777) != 0 {
			return report, errors.New("restore archive ownership or mode is invalid")
		}
		switch header.Typeflag {
		case tar.TypeDir:
			if header.Size != 0 {
				return report, errors.New("restore archive directory has a nonzero size")
			}
			if err := createDirectoryAt(destinationFD, header.Name, operations); err != nil {
				return report, fmt.Errorf("create staged directory %q: %w", header.Name, err)
			}
			directories = append(directories, directoryMetadata{name: header.Name, uid: header.Uid, gid: header.Gid, mode: uint32(header.Mode)})
		case tar.TypeReg, tar.TypeRegA:
			if header.Size < 0 || header.Size > limits.MaxFileBytes || report.DataBytes > limits.MaxTotalBytes-header.Size {
				return report, errors.New("restore archive file exceeds the declared data limit")
			}
			if err := extractRegularAt(destinationFD, header, reader, operations); err != nil {
				return report, fmt.Errorf("restore staged file %q: %w", header.Name, err)
			}
			report.DataBytes += header.Size
		case tar.TypeSymlink:
			if header.Size != 0 || len(header.Linkname) > MaxPathBytes || strings.ContainsRune(header.Linkname, '\x00') {
				return report, errors.New("restore archive symlink metadata is invalid")
			}
			symlinks = append(symlinks, symlinkMetadata{name: header.Name, target: header.Linkname, uid: header.Uid, gid: header.Gid})
		default:
			return report, errors.New("restore archive contains a hardlink or special file")
		}
		seen[header.Name] = header.Typeflag
		report.Entries++
	}
	for _, link := range symlinks {
		parentFD, leaf, err := openParentAt(destinationFD, link.name)
		if err != nil {
			return report, err
		}
		err = unix.Symlinkat(link.target, parentFD, leaf)
		if err == nil {
			err = unix.Fchownat(parentFD, leaf, link.uid, link.gid, unix.AT_SYMLINK_NOFOLLOW)
		}
		if err == nil {
			err = operations.syncFD(parentFD)
		}
		if closeErr := unix.Close(parentFD); err == nil {
			err = closeErr
		}
		if err != nil {
			return report, fmt.Errorf("create staged symlink %q without following it: %w", link.name, err)
		}
	}
	sortDirectoriesDeepestFirst(directories)
	for _, directory := range directories {
		fd, err := openDirectoryAt(destinationFD, directory.name)
		if err != nil {
			return report, fmt.Errorf("open staged directory %q: %w", directory.name, err)
		}
		if err := unix.Fchown(fd, directory.uid, directory.gid); err != nil {
			unix.Close(fd)
			return report, fmt.Errorf("set staged directory ownership %q: %w", directory.name, err)
		}
		if err := unix.Fchmod(fd, directory.mode); err != nil {
			unix.Close(fd)
			return report, fmt.Errorf("set staged directory mode %q: %w", directory.name, err)
		}
		if err := operations.syncFD(fd); err != nil {
			unix.Close(fd)
			return report, fmt.Errorf("sync staged directory %q: %w", directory.name, err)
		}
		if err := unix.Close(fd); err != nil {
			return report, err
		}
	}
	if err := unix.Fchown(destinationFD, root.UID, root.GID); err != nil {
		return report, fmt.Errorf("set restored volume-root ownership: %w", err)
	}
	if err := unix.Fchmod(destinationFD, root.Mode); err != nil {
		return report, fmt.Errorf("set restored volume-root mode: %w", err)
	}
	if err := operations.syncFD(destinationFD); err != nil {
		return report, fmt.Errorf("sync restored volume staging directory: %w", err)
	}
	return report, nil
}

type unixFDReader struct{ fd int }

func (r unixFDReader) Read(buffer []byte) (int, error) {
	n, err := unix.Read(r.fd, buffer)
	if err == nil && n == 0 {
		return 0, io.EOF
	}
	return n, err
}

type directoryMetadata struct {
	name string
	uid  int
	gid  int
	mode uint32
}

type symlinkMetadata struct {
	name   string
	target string
	uid    int
	gid    int
}

func extractRegularAt(rootFD int, header *tar.Header, reader io.Reader, operations extractOperations) error {
	parentFD, leaf, err := openParentAt(rootFD, header.Name)
	if err != nil {
		return err
	}
	fd, err := unix.Openat(parentFD, leaf, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		unix.Close(parentFD)
		return err
	}
	remaining := header.Size
	buffer := make([]byte, 128*1024)
	for remaining > 0 {
		chunk := buffer
		if int64(len(chunk)) > remaining {
			chunk = chunk[:int(remaining)]
		}
		n, readErr := io.ReadFull(reader, chunk)
		if readErr != nil {
			err = readErr
			break
		}
		written := 0
		for written < n {
			count, writeErr := operations.writeFile(fd, chunk[written:n])
			if writeErr == unix.EINTR {
				continue
			}
			if writeErr != nil || count == 0 {
				err = writeErr
				if err == nil {
					err = io.ErrShortWrite
				}
				break
			}
			written += count
		}
		if err != nil {
			break
		}
		remaining -= int64(n)
	}
	if err == nil {
		err = unix.Fchown(fd, header.Uid, header.Gid)
	}
	if err == nil {
		err = unix.Fchmod(fd, uint32(header.Mode))
	}
	if err == nil {
		err = operations.syncFD(fd)
	}
	closeErr := unix.Close(fd)
	parentSyncErr := operations.syncFD(parentFD)
	parentCloseErr := unix.Close(parentFD)
	return errors.Join(err, closeErr, parentSyncErr, parentCloseErr)
}

func createDirectoryAt(rootFD int, name string, operations extractOperations) error {
	parentFD, leaf, err := openParentAt(rootFD, name)
	if err != nil {
		return err
	}
	if err := unix.Mkdirat(parentFD, leaf, 0o700); err != nil {
		unix.Close(parentFD)
		return err
	}
	err = operations.syncFD(parentFD)
	return errors.Join(err, unix.Close(parentFD))
}

func openParentAt(rootFD int, name string) (int, string, error) {
	if !safeArchivePath(name, MaxPathBytes) {
		return -1, "", errors.New("restore path is unsafe")
	}
	parent := path.Dir(name)
	if parent == "." {
		fd, err := unix.Dup(rootFD)
		return fd, path.Base(name), err
	}
	fd, err := openDirectoryAt(rootFD, parent)
	if err != nil {
		return -1, "", err
	}
	return fd, path.Base(name), nil
}

func openDirectoryAt(rootFD int, relative string) (int, error) {
	if relative == "." || relative == "" {
		return unix.Dup(rootFD)
	}
	if !safeArchivePath(relative, MaxPathBytes) {
		return -1, errors.New("restore directory path is unsafe")
	}
	current, err := unix.Dup(rootFD)
	if err != nil {
		return -1, err
	}
	for _, component := range strings.Split(relative, "/") {
		next, openErr := unix.Openat(current, component, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		unix.Close(current)
		if openErr != nil {
			return -1, openErr
		}
		current = next
	}
	return current, nil
}

func safeArchivePath(name string, maxPath int) bool {
	if name == "" || len(name) > maxPath || strings.ContainsAny(name, "\\\x00") || path.IsAbs(name) || path.Clean(name) != name || name == "." || name == ".." || strings.HasPrefix(name, "../") {
		return false
	}
	for _, component := range strings.Split(name, "/") {
		if component == "" || component == "." || component == ".." {
			return false
		}
	}
	return true
}

func sortDirectoriesDeepestFirst(directories []directoryMetadata) {
	sort.Slice(directories, func(i, j int) bool {
		return strings.Count(directories[i].name, "/") > strings.Count(directories[j].name, "/")
	})
}
