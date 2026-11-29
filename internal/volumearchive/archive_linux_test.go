//go:build linux

package volumearchive

import (
	"archive/tar"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestArchiveRecordsFilesAndDoesNotFollowSymlinks(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "config"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "config", "settings.json"), []byte(`{"theme":"dark"}`), 0o640); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside-secret")
	if err := os.WriteFile(outside, []byte("must not be included"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "outside-link")); err != nil {
		t.Fatal(err)
	}

	var archive bytes.Buffer
	report, err := Archive(root, &archive, testLimits())
	if err != nil {
		t.Fatalf("Archive() error = %v", err)
	}
	if report.Entries != 3 || report.DataBytes != int64(len(`{"theme":"dark"}`)) {
		t.Fatalf("archive report = %#v", report)
	}
	reader := tar.NewReader(&archive)
	seen := map[string]bool{}
	for {
		header, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		seen[header.Name] = true
		if header.Uid != os.Getuid() || header.Gid != os.Getgid() || header.Mode&0o7000 != 0 {
			t.Fatalf("archive ownership or special mode for %q = uid %d gid %d mode %o", header.Name, header.Uid, header.Gid, header.Mode)
		}
		if header.Name == "outside-link" {
			if header.Typeflag != tar.TypeSymlink || header.Linkname != outside {
				t.Fatalf("symlink was not archived as a link: %#v", header)
			}
		} else if header.Typeflag == tar.TypeReg {
			data, err := io.ReadAll(reader)
			if err != nil || string(data) != `{"theme":"dark"}` {
				t.Fatalf("regular file contents = %q, err=%v", data, err)
			}
		}
	}
	if !seen["config"] || !seen["config/settings.json"] || !seen["outside-link"] || strings.Contains(string(archive.Bytes()), "must not be included") {
		t.Fatalf("unexpected archive entries: %#v", seen)
	}
}

func TestArchiveSubpathContainsOnlyDeclaredTreeAndFixedManifest(t *testing.T) {
	volume := t.TempDir()
	selected := filepath.Join(volume, "UserData", "Sync")
	if err := os.MkdirAll(filepath.Join(selected, "docs"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(selected, "docs", "note.txt"), []byte("portable user file"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(volume, "UserData", "PrivateConfig"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(volume, "UserData", "PrivateConfig", "token"), []byte("must not be exported"), 0o600); err != nil {
		t.Fatal(err)
	}
	metadata := []byte(`{"format":"homeos-app-data-export","schemaVersion":1}`)
	var archive bytes.Buffer
	report, err := ArchiveSubpath(volume, "UserData/Sync", &archive, testLimits(), metadata)
	if err != nil {
		t.Fatalf("ArchiveSubpath() error = %v", err)
	}
	if report.Entries != 2 || report.DataBytes != int64(len("portable user file")) {
		t.Fatalf("ArchiveSubpath() report = %#v", report)
	}
	reader := tar.NewReader(&archive)
	var names []string
	var manifest []byte
	for {
		header, nextErr := reader.Next()
		if nextErr == io.EOF {
			break
		}
		if nextErr != nil {
			t.Fatal(nextErr)
		}
		names = append(names, header.Name)
		if header.Name == "homeos-export.json" {
			manifest, err = io.ReadAll(reader)
			if err != nil || string(manifest) != string(metadata) || header.Mode != 0o600 {
				t.Fatalf("portable metadata entry = %q header=%#v err=%v", manifest, header, err)
			}
		}
	}
	if strings.Join(names, ",") != "homeos-export.json,docs,docs/note.txt" {
		t.Fatalf("archive members = %v", names)
	}
	if strings.Contains(string(archive.Bytes()), "must not be exported") || strings.Contains(string(archive.Bytes()), "PrivateConfig") {
		t.Fatal("archive contains data outside the declared export subtree")
	}
}

func TestArchiveSubpathRejectsUnsafeAndSymlinkedPaths(t *testing.T) {
	volume := t.TempDir()
	actual := filepath.Join(volume, "actual")
	if err := os.Mkdir(actual, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(actual, filepath.Join(volume, "linked")); err != nil {
		t.Fatal(err)
	}
	for _, subpath := range []string{"", ".", "..", "../actual", "/actual", "linked", `actual\\child`, "actual//child"} {
		if _, err := ArchiveSubpath(volume, subpath, &bytes.Buffer{}, testLimits(), []byte(`{}`)); err == nil {
			t.Errorf("ArchiveSubpath() accepted unsafe path %q", subpath)
		}
	}
	if _, err := ArchiveSubpath(volume, "actual", &bytes.Buffer{}, testLimits(), nil); err == nil {
		t.Fatal("ArchiveSubpath() accepted missing metadata")
	}
}

func TestArchiveSubpathRejectsEscapingSymlinkTargets(t *testing.T) {
	volume := t.TempDir()
	selected := filepath.Join(volume, "Sync")
	if err := os.Mkdir(selected, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../outside-secret", filepath.Join(selected, "outside")); err != nil {
		t.Fatal(err)
	}
	if _, err := ArchiveSubpath(volume, "Sync", &bytes.Buffer{}, testLimits(), []byte(`{}`)); err == nil || !strings.Contains(err.Error(), "non-portable target") {
		t.Fatalf("ArchiveSubpath() escaping symlink error = %v", err)
	}
}

func TestArchiveRejectsSymlinkedRootAndSpecialFiles(t *testing.T) {
	if _, err := Archive("/", &bytes.Buffer{}, testLimits()); err == nil {
		t.Fatal("Archive() accepted the host filesystem root")
	}
	parent := t.TempDir()
	actual := filepath.Join(parent, "actual")
	if err := os.Mkdir(actual, 0o700); err != nil {
		t.Fatal(err)
	}
	linked := filepath.Join(parent, "linked")
	if err := os.Symlink(actual, linked); err != nil {
		t.Fatal(err)
	}
	if _, err := Archive(linked, &bytes.Buffer{}, testLimits()); err == nil {
		t.Fatal("Archive() followed a symlinked root")
	}
	if err := unix.Mkfifo(filepath.Join(actual, "pipe"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Archive(actual, &bytes.Buffer{}, testLimits()); err == nil || !strings.Contains(err.Error(), "special file") {
		t.Fatalf("Archive() special-file error = %v", err)
	}
}

func TestArchiveEnforcesEntryPathAndByteLimits(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "file"), []byte("12345"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "second"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		limits Limits
		want   string
	}{
		{name: "entries", limits: Limits{MaxEntries: 1, MaxFileBytes: 10, MaxTotalBytes: 10, MaxArchiveBytes: 1 << 20, MaxPathBytes: 20}, want: "entry limit"},
		{name: "single file", limits: Limits{MaxEntries: 5, MaxFileBytes: 4, MaxTotalBytes: 10, MaxArchiveBytes: 1 << 20, MaxPathBytes: 20}, want: "byte limits"},
		{name: "total bytes", limits: Limits{MaxEntries: 5, MaxFileBytes: 10, MaxTotalBytes: 4, MaxArchiveBytes: 1 << 20, MaxPathBytes: 20}, want: "byte limits"},
		{name: "path", limits: Limits{MaxEntries: 5, MaxFileBytes: 10, MaxTotalBytes: 10, MaxArchiveBytes: 1 << 20, MaxPathBytes: 3}, want: "path exceeds"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := Archive(root, &bytes.Buffer{}, test.limits)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Archive() error = %v, want substring %q", err, test.want)
			}
		})
	}
	if err := os.WriteFile(filepath.Join(root, `bad\name`), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Archive(root, &bytes.Buffer{}, testLimits()); err == nil || !strings.Contains(err.Error(), "unsafe file name") {
		t.Fatalf("Archive() non-portable filename error = %v", err)
	}
}

func TestExtractRestoresContentsOwnershipModesAndSymlinksWithoutFollowing(t *testing.T) {
	var archive bytes.Buffer
	writer := tar.NewWriter(&archive)
	entries := []*tar.Header{
		{Name: "config", Typeflag: tar.TypeDir, Mode: 0o750, Uid: os.Getuid(), Gid: os.Getgid()},
		{Name: "config/settings", Typeflag: tar.TypeReg, Mode: 0o640, Size: 4, Uid: os.Getuid(), Gid: os.Getgid()},
		{Name: "config/current", Typeflag: tar.TypeSymlink, Mode: 0o777, Linkname: "settings", Uid: os.Getuid(), Gid: os.Getgid()},
	}
	for _, header := range entries {
		if err := writer.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if header.Name == "config/settings" {
			if _, err := writer.Write([]byte("data")); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	archivePath := filepath.Join(t.TempDir(), "volume.tar")
	if err := os.WriteFile(archivePath, archive.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	destination := t.TempDir()
	sourceFD, err := unix.Open(archivePath, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(sourceFD)
	destinationFD, err := openDirectoryPath(destination)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(destinationFD)
	limits := testLimits()
	limits.MaxEntries = 8
	limits.MaxTotalBytes = 1024
	limits.MaxFileBytes = 1024
	limits.MaxArchiveBytes = 1 << 20
	rootMetadata := RootMetadata{UID: os.Getuid(), GID: os.Getgid(), Mode: 0o750}
	report, err := Extract(sourceFD, destinationFD, rootMetadata, limits)
	if err != nil {
		t.Fatalf("Extract() error = %v", err)
	}
	if report.Entries != 3 || report.DataBytes != 4 {
		t.Fatalf("Extract() report = %#v", report)
	}
	rootInfo, err := os.Stat(destination)
	if err != nil || rootInfo.Mode().Perm() != 0o750 {
		t.Fatalf("restored volume-root mode = %v, err = %v", rootInfo, err)
	}
	data, err := os.ReadFile(filepath.Join(destination, "config", "settings"))
	if err != nil || string(data) != "data" {
		t.Fatalf("restored file data = %q, err = %v", data, err)
	}
	fileInfo, err := os.Stat(filepath.Join(destination, "config", "settings"))
	if err != nil || fileInfo.Mode().Perm() != 0o640 {
		t.Fatalf("restored file mode = %v, err = %v", fileInfo, err)
	}
	var fileStat unix.Stat_t
	fileFD, err := unix.Open(filepath.Join(destination, "config", "settings"), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Fstat(fileFD, &fileStat); err != nil {
		t.Fatal(err)
	}
	unix.Close(fileFD)
	if int(fileStat.Uid) != os.Getuid() || int(fileStat.Gid) != os.Getgid() {
		t.Fatalf("restored file ownership = %d:%d", fileStat.Uid, fileStat.Gid)
	}
	linkInfo, err := os.Lstat(filepath.Join(destination, "config", "current"))
	if err != nil || linkInfo.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("restored link info = %v, err = %v", linkInfo, err)
	}
	linkTarget, err := os.Readlink(filepath.Join(destination, "config", "current"))
	if err != nil || linkTarget != "settings" {
		t.Fatalf("restored link target = %q, err = %v", linkTarget, err)
	}
}

func TestExtractReportsPartialWriteAndFileSyncFailures(t *testing.T) {
	for _, failAt := range []string{"partial write", "file sync"} {
		t.Run(failAt, func(t *testing.T) {
			var archive bytes.Buffer
			writer := tar.NewWriter(&archive)
			if err := writer.WriteHeader(&tar.Header{Name: "payload", Typeflag: tar.TypeReg, Mode: 0o600, Size: 4, Uid: os.Getuid(), Gid: os.Getgid()}); err != nil {
				t.Fatal(err)
			}
			if _, err := writer.Write([]byte("data")); err != nil {
				t.Fatal(err)
			}
			if err := writer.Close(); err != nil {
				t.Fatal(err)
			}
			archivePath := filepath.Join(t.TempDir(), "volume.tar")
			if err := os.WriteFile(archivePath, archive.Bytes(), 0o600); err != nil {
				t.Fatal(err)
			}
			destination := t.TempDir()
			sourceFD, err := unix.Open(archivePath, unix.O_RDONLY|unix.O_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(sourceFD)
			destinationFD, err := openDirectoryPath(destination)
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(destinationFD)

			operations := extractOperations{}
			if failAt == "partial write" {
				operations.writeFile = func(fd int, data []byte) (int, error) {
					count := len(data)
					if count > 2 {
						count = 2
					}
					written, err := unix.Write(fd, data[:count])
					if err != nil {
						return written, err
					}
					return written, unix.EIO
				}
			} else {
				calls := 0
				operations.syncFD = func(fd int) error {
					calls++
					if calls == 1 {
						return unix.EIO
					}
					return unix.Fsync(fd)
				}
			}
			if _, err := extractWithOperations(sourceFD, destinationFD, RootMetadata{UID: os.Getuid(), GID: os.Getgid(), Mode: 0o700}, testLimits(), operations); err == nil {
				t.Fatal("injected extraction failure was not returned")
			}
			data, err := os.ReadFile(filepath.Join(destination, "payload"))
			if err != nil {
				t.Fatal(err)
			}
			if failAt == "partial write" && string(data) != "da" {
				t.Fatalf("partial staged file contents = %q, want %q", data, "da")
			}
			if failAt == "file sync" && string(data) != "data" {
				t.Fatalf("file staged before sync failure = %q, want %q", data, "data")
			}
		})
	}
}

func TestExtractRejectsTraversalAndHardlinks(t *testing.T) {
	for _, test := range []struct {
		name   string
		header *tar.Header
	}{
		{name: "traversal", header: &tar.Header{Name: "../escape", Typeflag: tar.TypeReg, Mode: 0o600}},
		{name: "hardlink", header: &tar.Header{Name: "linked", Typeflag: tar.TypeLink, Linkname: "target", Mode: 0o600}},
		{name: "set-id mode", header: &tar.Header{Name: "unsafe-mode", Typeflag: tar.TypeReg, Mode: 0o4600}},
	} {
		t.Run(test.name, func(t *testing.T) {
			var archive bytes.Buffer
			writer := tar.NewWriter(&archive)
			if err := writer.WriteHeader(test.header); err != nil {
				t.Fatal(err)
			}
			if err := writer.Close(); err != nil {
				t.Fatal(err)
			}
			archivePath := filepath.Join(t.TempDir(), "bad.tar")
			if err := os.WriteFile(archivePath, archive.Bytes(), 0o600); err != nil {
				t.Fatal(err)
			}
			destination := t.TempDir()
			sourceFD, err := unix.Open(archivePath, unix.O_RDONLY|unix.O_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(sourceFD)
			destinationFD, err := openDirectoryPath(destination)
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(destinationFD)
			if _, err := Extract(sourceFD, destinationFD, RootMetadata{UID: os.Getuid(), GID: os.Getgid(), Mode: uint32(0o700)}, testLimits()); err == nil {
				t.Fatal("Extract() accepted an unsafe archive entry")
			}
			entries, err := os.ReadDir(destination)
			if err != nil || len(entries) != 0 {
				t.Fatalf("destination after rejection = %#v, err = %v", entries, err)
			}
		})
	}
}

func TestArchiveEnforcesSerializedArchiveLimit(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "file"), []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	limits := testLimits()
	limits.MaxArchiveBytes = 512
	var archive bytes.Buffer
	report, err := Archive(root, &archive, limits)
	if err == nil || !strings.Contains(err.Error(), "archive output size limit") {
		t.Fatalf("Archive() error = %v, want archive output size limit", err)
	}
	if report.ArchiveBytes > limits.MaxArchiveBytes || int64(archive.Len()) > limits.MaxArchiveBytes {
		t.Fatalf("archive exceeded serialized limit: report=%#v bytes=%d", report, archive.Len())
	}
}

func TestArchiveAcceptsExactSerializedArchiveLimit(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "file"), []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	var baseline bytes.Buffer
	if _, err := Archive(root, &baseline, testLimits()); err != nil {
		t.Fatal(err)
	}
	limits := testLimits()
	limits.MaxArchiveBytes = int64(baseline.Len())
	var exact bytes.Buffer
	report, err := Archive(root, &exact, limits)
	if err != nil {
		t.Fatalf("Archive() at exact output limit error = %v", err)
	}
	if report.ArchiveBytes != limits.MaxArchiveBytes || exact.Len() != baseline.Len() {
		t.Fatalf("exact-limit report=%#v output=%d baseline=%d", report, exact.Len(), baseline.Len())
	}
	limits.MaxArchiveBytes--
	if _, err := Archive(root, &bytes.Buffer{}, limits); err == nil || !strings.Contains(err.Error(), "archive output size limit") {
		t.Fatalf("Archive() below exact limit error = %v", err)
	}
}

func testLimits() Limits {
	return Limits{MaxEntries: 100, MaxFileBytes: 1 << 20, MaxTotalBytes: 1 << 20, MaxArchiveBytes: 2 << 20, MaxPathBytes: 4096}
}
