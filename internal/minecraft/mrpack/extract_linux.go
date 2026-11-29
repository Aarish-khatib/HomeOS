//go:build linux

package mrpack

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// ExtractOverridesIntoStage writes the common and selected-side overrides into
// a caller-owned private staging directory. It never follows links, creates
// archive symlinks, or replaces an existing staged file. The caller must throw
// away the entire stage if this function returns an error.
func ExtractOverridesIntoStage(reader io.ReaderAt, archiveSize int64, side Side, stageFD int) (Pack, error) {
	pack, err := Inspect(reader, archiveSize, side)
	if err != nil {
		return Pack{}, err
	}
	var stageStat unix.Stat_t
	if stageFD < 0 || unix.Fstat(stageFD, &stageStat) != nil || stageStat.Mode&unix.S_IFMT != unix.S_IFDIR ||
		stageStat.Uid != uint32(os.Geteuid()) || stageStat.Mode&0o022 != 0 {
		return Pack{}, errors.New("Modrinth override destination must be a private directory owned by the current user")
	}
	archive, err := zip.NewReader(reader, archiveSize)
	if err != nil {
		return Pack{}, fmt.Errorf("reopen Modrinth archive for override staging: %w", err)
	}
	expected := make(map[string]Override, len(pack.Overrides))
	selectedSide := make(map[string]struct{})
	for _, override := range pack.Overrides {
		expected[override.Layer+"\x00"+override.Path] = override
		if override.Layer == string(side) {
			selectedSide[strings.ToLower(override.Path)] = struct{}{}
		}
	}
	for _, entry := range archive.File {
		name, isDirectory, nameErr := validateArchiveName(entry.Name)
		if nameErr != nil || isDirectory {
			continue
		}
		layer, relativePath, ok := overrideEntry(name, side)
		if !ok {
			continue
		}
		if layer == "common" {
			if _, shadowed := selectedSide[strings.ToLower(relativePath)]; shadowed {
				delete(expected, layer+"\x00"+relativePath)
				continue
			}
		}
		override, found := expected[layer+"\x00"+relativePath]
		if !found || int64(entry.UncompressedSize64) != override.Size {
			return Pack{}, fmt.Errorf("Modrinth override %q changed after inspection", relativePath)
		}
		if err := extractOverrideEntry(stageFD, entry, relativePath, override.Size, override.SHA256); err != nil {
			return Pack{}, fmt.Errorf("stage Modrinth override %q: %w", relativePath, err)
		}
		delete(expected, layer+"\x00"+relativePath)
	}
	if len(expected) != 0 {
		return Pack{}, errors.New("Modrinth archive changed while overrides were being staged")
	}
	if err := unix.Fsync(stageFD); err != nil {
		return Pack{}, fmt.Errorf("sync staged Modrinth overrides: %w", err)
	}
	return pack, nil
}

func overrideEntry(name string, side Side) (layer, relativePath string, ok bool) {
	for _, candidate := range []struct{ prefix, layer string }{
		{"overrides/", "common"},
		{"server-overrides/", "server"},
		{"client-overrides/", "client"},
	} {
		if strings.HasPrefix(name, candidate.prefix) {
			if candidate.layer != "common" && candidate.layer != string(side) {
				return "", "", false
			}
			return candidate.layer, strings.TrimPrefix(name, candidate.prefix), true
		}
	}
	return "", "", false
}

func extractOverrideEntry(rootFD int, entry *zip.File, relativePath string, expectedSize int64, expectedSHA256 string) error {
	parts := strings.Split(relativePath, "/")
	parentFD, err := unix.Dup(rootFD)
	if err != nil {
		return err
	}
	for _, component := range parts[:len(parts)-1] {
		mkdirErr := unix.Mkdirat(parentFD, component, 0o700)
		if mkdirErr != nil && mkdirErr != unix.EEXIST {
			unix.Close(parentFD)
			return mkdirErr
		}
		if mkdirErr == nil {
			if err := unix.Fsync(parentFD); err != nil {
				unix.Close(parentFD)
				return fmt.Errorf("sync staged directory parent: %w", err)
			}
		}
		next, openErr := unix.Openat(parentFD, component, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		unix.Close(parentFD)
		if openErr != nil {
			return fmt.Errorf("open staged parent %q without following links: %w", component, openErr)
		}
		parentFD = next
	}
	leaf := parts[len(parts)-1]
	fileFD, err := unix.Openat(parentFD, leaf, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		unix.Close(parentFD)
		return fmt.Errorf("create staged file without replacement: %w", err)
	}
	input, openErr := entry.Open()
	if openErr != nil {
		unix.Close(fileFD)
		unix.Close(parentFD)
		return openErr
	}
	output := os.NewFile(uintptr(fileFD), relativePath)
	hasher := sha256.New()
	copied, copyErr := io.CopyN(io.MultiWriter(output, hasher), input, expectedSize)
	extraBytes, tailErr := io.CopyN(io.Discard, input, 1)
	if tailErr == io.EOF && extraBytes == 0 {
		tailErr = nil
	} else if tailErr == nil || extraBytes != 0 {
		tailErr = errors.New("override entry is longer than its inspected size")
	}
	inputCloseErr := input.Close()
	if copyErr == nil && copied != expectedSize {
		copyErr = io.ErrShortWrite
	}
	if copyErr == nil && hex.EncodeToString(hasher.Sum(nil)) != expectedSHA256 {
		copyErr = errors.New("override content failed its inspected SHA-256 check")
	}
	if err := errors.Join(copyErr, tailErr, inputCloseErr, output.Sync(), output.Close()); err != nil {
		unix.Close(parentFD)
		return err
	}
	if err := unix.Fsync(parentFD); err != nil {
		unix.Close(parentFD)
		return err
	}
	return unix.Close(parentFD)
}
