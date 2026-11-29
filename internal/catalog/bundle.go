package catalog

import (
	"bytes"
	"context"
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
	"homeos/internal/manifest"
)

const MaxBundleBytes = 128 << 20

type GenerationStore interface {
	GetCatalogGeneration(context.Context, string) (uint64, string, bool, error)
	AcceptCatalogGeneration(context.Context, string, uint64, string) error
}

type ImportedBundle struct {
	Index        VerifiedIndex
	IndexDigest  string
	PackageCount int
	TotalBytes   int64
}

// VerifiedBundle is a signed catalog snapshot that passed offline validation.
// Its package bytes remain private to this package so callers can inspect the
// verified index without gaining a path or write capability.
type VerifiedBundle struct {
	Index        VerifiedIndex
	IndexDigest  string
	PackageCount int
	TotalBytes   int64
	artifacts    []bundleArtifact
	indexBytes   []byte
}

type bundleArtifact struct {
	entry IndexEntry
	bytes []byte
}

// VerifyBundle validates a signed snapshot and every indexed package without
// writing to the bundle, cache, or generation store.
func VerifyBundle(ctx context.Context, bundleDirectory string, verifier *Verifier, now time.Time) (VerifiedBundle, error) {
	if verifier == nil {
		return VerifiedBundle{}, errors.New("catalog verifier is required")
	}
	bundleFD, err := openDirectoryPath(bundleDirectory, false)
	if err != nil {
		return VerifiedBundle{}, fmt.Errorf("open catalog bundle directory: %w", err)
	}
	defer bundleFD.Close()
	indexBytes, err := readRegularAt(int(bundleFD.Fd()), "index.json", MaxIndexBytes)
	if err != nil {
		return VerifiedBundle{}, fmt.Errorf("read catalog index: %w", err)
	}
	index, err := verifier.VerifyIndex(indexBytes, now)
	if err != nil {
		return VerifiedBundle{}, fmt.Errorf("verify catalog index: %w", err)
	}
	packagesFD, err := openDirectoryAt(int(bundleFD.Fd()), "packages", false)
	if err != nil {
		return VerifiedBundle{}, fmt.Errorf("open catalog packages directory: %w", err)
	}
	defer packagesFD.Close()
	artifacts := make([]bundleArtifact, 0, len(index.Packages))
	manifestsByPackage := make(map[string]manifest.Manifest, len(index.Packages))
	var totalBytes int64 = int64(len(indexBytes))
	for _, entry := range index.Packages {
		if err := ctx.Err(); err != nil {
			return VerifiedBundle{}, err
		}
		if !packageDigestPattern.MatchString(entry.PackageDigest) {
			return VerifiedBundle{}, fmt.Errorf("package %s@%s has an invalid content digest", entry.AppID, entry.Version)
		}
		filename := strings.TrimPrefix(entry.PackageDigest, "sha256:") + ".hospkg"
		packageBytes, err := readRegularAt(int(packagesFD.Fd()), filename, MaxPackageBytes)
		if err != nil {
			return VerifiedBundle{}, fmt.Errorf("read package artifact %s@%s: %w", entry.AppID, entry.Version, err)
		}
		totalBytes += int64(len(packageBytes))
		if totalBytes > MaxBundleBytes {
			return VerifiedBundle{}, errors.New("catalog bundle exceeds the 128 MiB import limit")
		}
		verified, err := verifier.VerifyIndexedPackage(index, entry, packageBytes, now)
		if err != nil {
			return VerifiedBundle{}, fmt.Errorf("verify package artifact %s@%s: %w", entry.AppID, entry.Version, err)
		}
		manifestsByPackage[entry.AppID+"@"+entry.Version] = verified.Manifest
		artifacts = append(artifacts, bundleArtifact{entry: entry, bytes: packageBytes})
	}
	for _, entry := range index.Packages {
		closure, err := index.Resolve(entry.AppID, entry.Version)
		if err != nil {
			return VerifiedBundle{}, fmt.Errorf("catalog dependency graph is invalid: %w", err)
		}
		manifests := make([]manifest.Manifest, 0, len(closure))
		for _, dependency := range closure {
			verifiedManifest, exists := manifestsByPackage[dependency.AppID+"@"+dependency.Version]
			if !exists {
				return VerifiedBundle{}, fmt.Errorf("catalog dependency package %s@%s is absent", dependency.AppID, dependency.Version)
			}
			manifests = append(manifests, verifiedManifest)
		}
		if err := manifest.ValidateVolumeShareClosure(manifests); err != nil {
			return VerifiedBundle{}, fmt.Errorf("catalog shared-volume dependency closure is invalid: %w", err)
		}
	}
	indexDigest := contentDigest(indexBytes)
	return VerifiedBundle{Index: index, IndexDigest: indexDigest, PackageCount: len(artifacts), TotalBytes: totalBytes, artifacts: artifacts, indexBytes: indexBytes}, nil
}

// ImportBundle verifies a signed offline snapshot and all package artifacts
// before writing an immutable content-addressed cache. The accepted generation
// is advanced last, so a crash cannot make a partial cache current.
func ImportBundle(ctx context.Context, bundleDirectory, cacheDirectory string, verifier *Verifier, generations GenerationStore, now time.Time) (ImportedBundle, error) {
	if generations == nil {
		return ImportedBundle{}, errors.New("catalog generation store is required")
	}
	verifiedBundle, err := VerifyBundle(ctx, bundleDirectory, verifier, now)
	if err != nil {
		return ImportedBundle{}, err
	}
	index := verifiedBundle.Index
	indexDigest := verifiedBundle.IndexDigest
	currentGeneration, currentDigest, exists, err := generations.GetCatalogGeneration(ctx, index.SourceID)
	if err != nil {
		return ImportedBundle{}, fmt.Errorf("check accepted catalog generation: %w", err)
	}
	if exists && (index.Generation < currentGeneration || index.Generation == currentGeneration && indexDigest != currentDigest) {
		return ImportedBundle{}, fmt.Errorf("catalog rollback or same-generation substitution rejected: received generation %d, accepted generation %d", index.Generation, currentGeneration)
	}
	cacheFD, err := openDirectoryPath(cacheDirectory, true)
	if err != nil {
		return ImportedBundle{}, fmt.Errorf("open catalog cache directory: %w", err)
	}
	defer cacheFD.Close()
	if err := ensurePrivateDirectory(int(cacheFD.Fd())); err != nil {
		return ImportedBundle{}, fmt.Errorf("catalog cache directory is not private: %w", err)
	}
	sourceFD, err := openDirectoryAt(int(cacheFD.Fd()), index.SourceID, true)
	if err != nil {
		return ImportedBundle{}, fmt.Errorf("open source cache directory: %w", err)
	}
	defer sourceFD.Close()
	if err := ensurePrivateDirectory(int(sourceFD.Fd())); err != nil {
		return ImportedBundle{}, fmt.Errorf("source cache directory is not private: %w", err)
	}
	packageCacheFD, err := openDirectoryAt(int(sourceFD.Fd()), "packages", true)
	if err != nil {
		return ImportedBundle{}, fmt.Errorf("open package cache directory: %w", err)
	}
	defer packageCacheFD.Close()
	if err := ensurePrivateDirectory(int(packageCacheFD.Fd())); err != nil {
		return ImportedBundle{}, fmt.Errorf("package cache directory is not private: %w", err)
	}
	indexCacheFD, err := openDirectoryAt(int(sourceFD.Fd()), "indexes", true)
	if err != nil {
		return ImportedBundle{}, fmt.Errorf("open index cache directory: %w", err)
	}
	defer indexCacheFD.Close()
	if err := ensurePrivateDirectory(int(indexCacheFD.Fd())); err != nil {
		return ImportedBundle{}, fmt.Errorf("index cache directory is not private: %w", err)
	}
	for _, artifact := range verifiedBundle.artifacts {
		name := strings.TrimPrefix(artifact.entry.PackageDigest, "sha256:") + ".hospkg"
		if err := writeImmutableAt(int(packageCacheFD.Fd()), name, artifact.bytes, artifact.entry.PackageDigest); err != nil {
			return ImportedBundle{}, fmt.Errorf("cache package %s@%s: %w", artifact.entry.AppID, artifact.entry.Version, err)
		}
	}
	indexName := strings.TrimPrefix(indexDigest, "sha256:") + ".json"
	if err := writeImmutableAt(int(indexCacheFD.Fd()), indexName, verifiedBundle.indexBytes, indexDigest); err != nil {
		return ImportedBundle{}, fmt.Errorf("cache signed catalog index: %w", err)
	}
	if err := generations.AcceptCatalogGeneration(ctx, index.SourceID, index.Generation, indexDigest); err != nil {
		return ImportedBundle{}, fmt.Errorf("record accepted catalog generation: %w", err)
	}
	return ImportedBundle{Index: index, IndexDigest: indexDigest, PackageCount: verifiedBundle.PackageCount, TotalBytes: verifiedBundle.TotalBytes}, nil
}

func openDirectoryPath(path string, create bool) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("directory path must be absolute and normalized")
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	parts := strings.Split(strings.TrimPrefix(path, string(filepath.Separator)), string(filepath.Separator))
	for _, part := range parts {
		if part == "" {
			continue
		}
		next, openErr := openDirectoryFDAt(fd, part, create)
		unix.Close(fd)
		if openErr != nil {
			return nil, openErr
		}
		fd = next
	}
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		unix.Close(fd)
		return nil, err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Mode&0o022 != 0 {
		unix.Close(fd)
		return nil, errors.New("directory must be a real directory not writable by group or other")
	}
	return os.NewFile(uintptr(fd), path), nil
}

func openDirectoryAt(parentFD int, name string, create bool) (*os.File, error) {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\\`) {
		return nil, errors.New("invalid directory component")
	}
	fd, err := openDirectoryFDAt(parentFD, name, create)
	if err != nil {
		return nil, err
	}
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		unix.Close(fd)
		return nil, err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Mode&0o022 != 0 {
		unix.Close(fd)
		return nil, errors.New("directory must be a real directory not writable by group or other")
	}
	return os.NewFile(uintptr(fd), name), nil
}

func openDirectoryFDAt(parentFD int, name string, create bool) (int, error) {
	fd, err := unix.Openat(parentFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err == nil || !create || !errors.Is(err, unix.ENOENT) {
		return fd, err
	}
	if err := unix.Mkdirat(parentFD, name, 0o700); err != nil && !errors.Is(err, unix.EEXIST) {
		return -1, err
	}
	if err := unix.Fsync(parentFD); err != nil {
		return -1, fmt.Errorf("sync parent directory after cache directory creation: %w", err)
	}
	return unix.Openat(parentFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
}

func ensurePrivateDirectory(fd int) error {
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Mode&0o077 != 0 {
		return errors.New("directory permissions must not grant group or other access")
	}
	return nil
}

func readRegularAt(directoryFD int, name string, maximum int64) ([]byte, error) {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\\`) {
		return nil, errors.New("invalid file component")
	}
	fd, err := unix.Openat(directoryFD, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), name)
	defer file.Close()
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return nil, err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Size < 0 || stat.Size > maximum {
		return nil, errors.New("artifact must be a bounded regular file")
	}
	data, err := io.ReadAll(io.LimitReader(file, maximum+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maximum {
		return nil, errors.New("artifact exceeds the configured size limit")
	}
	return data, nil
}

func writeImmutableAt(directoryFD int, name string, data []byte, expectedDigest string) error {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\\`) || contentDigest(data) != expectedDigest {
		return errors.New("immutable artifact name or digest is invalid")
	}
	if existing, err := readRegularAt(directoryFD, name, int64(len(data))); err == nil {
		if !bytes.Equal(existing, data) {
			return errors.New("cached artifact path already contains different bytes")
		}
		return nil
	} else if !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("inspect existing cached artifact: %w", err)
	}
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return fmt.Errorf("create temporary cache name: %w", err)
	}
	tempName := ".tmp-" + hex.EncodeToString(random[:])
	fd, err := unix.Openat(directoryFD, tempName, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return fmt.Errorf("create temporary cache artifact: %w", err)
	}
	file := os.NewFile(uintptr(fd), tempName)
	if _, err := file.Write(data); err != nil {
		file.Close()
		unix.Unlinkat(directoryFD, tempName, 0)
		return fmt.Errorf("write temporary cache artifact: %w", err)
	}
	if err := file.Sync(); err != nil {
		file.Close()
		unix.Unlinkat(directoryFD, tempName, 0)
		return fmt.Errorf("sync temporary cache artifact: %w", err)
	}
	if err := file.Close(); err != nil {
		unix.Unlinkat(directoryFD, tempName, 0)
		return fmt.Errorf("close temporary cache artifact: %w", err)
	}
	if err := unix.Linkat(directoryFD, tempName, directoryFD, name, 0); err != nil {
		if errors.Is(err, unix.EEXIST) {
			existing, readErr := readRegularAt(directoryFD, name, int64(len(data)))
			if readErr == nil && bytes.Equal(existing, data) {
				unix.Unlinkat(directoryFD, tempName, 0)
				return nil
			}
		}
		unix.Unlinkat(directoryFD, tempName, 0)
		return fmt.Errorf("activate immutable cache artifact: %w", err)
	}
	if err := unix.Unlinkat(directoryFD, tempName, 0); err != nil {
		return fmt.Errorf("remove temporary cache artifact: %w", err)
	}
	if err := unix.Fsync(directoryFD); err != nil {
		return fmt.Errorf("sync artifact cache directory: %w", err)
	}
	return nil
}

func contentDigest(data []byte) string {
	digest := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(digest[:])
}
