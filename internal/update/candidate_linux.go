//go:build linux

package update

import (
	"context"
	"errors"
	"fmt"
	"time"

	"homeos/internal/catalog"
)

type CandidateInput struct {
	SourceID string
	AppID    string
	Version  string
}

type Candidate struct {
	Entry         catalog.IndexEntry
	Index         catalog.VerifiedIndex
	Package       catalog.VerifiedPackage
	PackageDigest string
}

// LoadCandidate rechecks the durably accepted index and signed package at the moment an update is prepared.
func LoadCandidate(ctx context.Context, cacheDirectory string, keys []catalog.TrustedKey, generations catalog.GenerationStore,
	input CandidateInput, now time.Time) (Candidate, error) {
	if input.SourceID == "" || input.AppID == "" || input.Version == "" || generations == nil {
		return Candidate{}, errors.New("update candidate identity or catalog generation store is missing")
	}
	indexes, err := catalog.LoadAcceptedIndexes(ctx, cacheDirectory, keys, generations, now)
	if err != nil {
		return Candidate{}, fmt.Errorf("load currently accepted signed catalog indexes: %w", err)
	}
	index, exists := indexes[input.SourceID]
	if !exists {
		return Candidate{}, fmt.Errorf("catalog source %q has no current accepted index", input.SourceID)
	}
	var entry catalog.IndexEntry
	for _, indexed := range index.Packages {
		if indexed.AppID == input.AppID && indexed.Version == input.Version {
			entry = indexed
			break
		}
	}
	if entry.AppID == "" {
		return Candidate{}, fmt.Errorf("catalog source %q does not contain %s@%s", input.SourceID, input.AppID, input.Version)
	}
	packageBytes, err := catalog.ReadCachedPackage(cacheDirectory, input.SourceID, entry.PackageDigest)
	if err != nil {
		return Candidate{}, fmt.Errorf("read update package from the protected cache: %w", err)
	}
	verifier, err := catalog.NewVerifier(keys)
	if err != nil {
		return Candidate{}, fmt.Errorf("configure trusted catalog keys: %w", err)
	}
	verified, err := verifier.VerifyIndexedPackage(index, entry, packageBytes, now)
	if err != nil {
		return Candidate{}, fmt.Errorf("reverify indexed update package: %w", err)
	}
	if verified.Manifest.AppID != input.AppID || verified.Manifest.Version != input.Version || verified.SourceID != input.SourceID {
		return Candidate{}, errors.New("verified update package identity does not match the requested candidate")
	}
	return Candidate{Entry: entry, Index: index, Package: verified, PackageDigest: entry.PackageDigest}, nil
}
