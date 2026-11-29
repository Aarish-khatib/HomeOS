package catalog

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// LoadAcceptedIndexes reads only the index digests durably accepted in state,
// then rechecks the cache bytes and signature. Unreferenced/failed imports are
// never exposed by the catalog API.
func LoadAcceptedIndexes(ctx context.Context, cacheDirectory string, keys []TrustedKey, generations GenerationStore, now time.Time) (map[string]VerifiedIndex, error) {
	if generations == nil {
		return nil, errors.New("catalog generation store is required")
	}
	verifier, err := NewVerifier(keys)
	if err != nil {
		return nil, err
	}
	indexes := make(map[string]VerifiedIndex, len(keys))
	var failures []error
	for _, key := range keys {
		generation, digest, exists, err := generations.GetCatalogGeneration(ctx, key.SourceID)
		if err != nil {
			failures = append(failures, fmt.Errorf("read accepted catalog source %q: %w", key.SourceID, err))
			continue
		}
		if !exists {
			continue
		}
		raw, err := ReadCachedIndex(cacheDirectory, key.SourceID, digest)
		if err != nil {
			failures = append(failures, fmt.Errorf("read accepted catalog index for %q: %w", key.SourceID, err))
			continue
		}
		if contentDigest(raw) != digest {
			failures = append(failures, fmt.Errorf("cached catalog index for %q does not match accepted digest", key.SourceID))
			continue
		}
		index, err := verifier.VerifyIndex(raw, now)
		if err != nil {
			failures = append(failures, fmt.Errorf("verify accepted catalog index for %q: %w", key.SourceID, err))
			continue
		}
		if index.SourceID != key.SourceID || index.Generation != generation {
			failures = append(failures, fmt.Errorf("cached catalog index for %q does not match accepted generation", key.SourceID))
			continue
		}
		indexes[key.SourceID] = index
	}
	return indexes, errors.Join(failures...)
}

func ReadCachedIndex(cacheDirectory, sourceID, indexDigest string) ([]byte, error) {
	if !sourceIDPattern.MatchString(sourceID) || !packageDigestPattern.MatchString(indexDigest) {
		return nil, errors.New("catalog source ID or index digest is invalid")
	}
	return readCachedArtifact(cacheDirectory, sourceID, "indexes", stringsTrimDigest(indexDigest)+".json", MaxIndexBytes)
}

func ReadCachedPackage(cacheDirectory, sourceID, packageDigest string) ([]byte, error) {
	if !sourceIDPattern.MatchString(sourceID) || !packageDigestPattern.MatchString(packageDigest) {
		return nil, errors.New("catalog source ID or package digest is invalid")
	}
	return readCachedArtifact(cacheDirectory, sourceID, "packages", stringsTrimDigest(packageDigest)+".hospkg", MaxPackageBytes)
}

func readCachedArtifact(cacheDirectory, sourceID, directoryName, filename string, maximum int64) ([]byte, error) {
	cacheFD, err := openDirectoryPath(cacheDirectory, false)
	if err != nil {
		return nil, err
	}
	defer cacheFD.Close()
	if err := ensurePrivateDirectory(int(cacheFD.Fd())); err != nil {
		return nil, err
	}
	sourceFD, err := openDirectoryAt(int(cacheFD.Fd()), sourceID, false)
	if err != nil {
		return nil, err
	}
	defer sourceFD.Close()
	if err := ensurePrivateDirectory(int(sourceFD.Fd())); err != nil {
		return nil, err
	}
	artifactFD, err := openDirectoryAt(int(sourceFD.Fd()), directoryName, false)
	if err != nil {
		return nil, err
	}
	defer artifactFD.Close()
	if err := ensurePrivateDirectory(int(artifactFD.Fd())); err != nil {
		return nil, err
	}
	data, err := readRegularAt(int(artifactFD.Fd()), filename, maximum)
	if err != nil {
		return nil, err
	}
	return data, nil
}

func stringsTrimDigest(value string) string { return value[len("sha256:"):] }

func (i VerifiedIndex) ValidAt(now time.Time) bool {
	return i.hasVerifiedContents() && i.ExpiresAt.After(now)
}
