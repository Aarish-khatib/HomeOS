package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"homeos/internal/catalog"
)

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(value string) error {
	*s = append(*s, value)
	return nil
}

func main() {
	var packagePaths stringList
	flag.Var(&packagePaths, "package", "signed package JSON path to include (repeatable)")
	sourceID := flag.String("source-id", "", "trusted catalog source ID")
	generation := flag.Uint64("generation", 0, "monotonically increasing generation for this source")
	keyPath := flag.String("signing-key", "", "path to private Ed25519 key file (base64url raw 64 bytes)")
	outputPath := flag.String("output", "", "path for signed index output")
	ttl := flag.Duration("ttl", 7*24*time.Hour, "index validity duration (maximum 30 days and no longer than included packages)")
	flag.Parse()
	if len(packagePaths) == 0 || *sourceID == "" || *generation == 0 || *keyPath == "" || *outputPath == "" {
		fail("at least one --package plus --source-id, positive --generation, --signing-key, and --output are required")
	}
	if *ttl <= 0 || *ttl > catalog.MaxPackageLifetime {
		fail("index TTL must be positive and no longer than 30 days")
	}
	privateKey, err := catalog.LoadSigningKey(*keyPath)
	if err != nil {
		fail("load signing key: %v", err)
	}
	publicKey := privateKey.Public().(ed25519.PublicKey)
	verifier, err := catalog.NewVerifier([]catalog.TrustedKey{{SourceID: *sourceID, Public: publicKey}})
	if err != nil {
		fail("configure local package verification: %v", err)
	}
	now := time.Now().UTC()
	entries := make([]catalog.IndexEntry, 0, len(packagePaths))
	packagesByID := make(map[string]catalog.VerifiedPackage, len(packagePaths))
	expiresAt := now.Add(*ttl)
	for _, path := range packagePaths {
		packageBytes, err := readBounded(path, catalog.MaxPackageBytes)
		if err != nil {
			fail("read signed package %q: %v", path, err)
		}
		verified, err := verifier.Verify(packageBytes, now)
		if err != nil {
			fail("verify signed package %q: %v", path, err)
		}
		if verified.SourceID != *sourceID {
			fail("package %q belongs to a different catalog source", path)
		}
		if _, duplicate := packagesByID[verified.Manifest.AppID]; duplicate {
			fail("snapshot must contain exactly one version of app %q", verified.Manifest.AppID)
		}
		packagesByID[verified.Manifest.AppID] = verified
		if verified.ExpiresAt.Before(expiresAt) {
			expiresAt = verified.ExpiresAt
		}
		digest := packageDigest(packageBytes)
		entries = append(entries, catalog.IndexEntry{AppID: verified.Manifest.AppID, Version: verified.Manifest.Version, PackageDigest: digest})
	}
	for index := range entries {
		verified := packagesByID[entries[index].AppID]
		for _, dependencyID := range verified.Manifest.Dependencies {
			dependency, exists := packagesByID[dependencyID]
			if !exists {
				fail("package %s@%s requires %q, which is not in this snapshot", verified.Manifest.AppID, verified.Manifest.Version, dependencyID)
			}
			entries[index].Dependencies = append(entries[index].Dependencies, catalog.IndexDependency{AppID: dependencyID, Version: dependency.Manifest.Version})
		}
	}
	indexBytes, err := catalog.SignIndex(entries, *sourceID, *generation, privateKey, now, expiresAt)
	if err != nil {
		fail("sign catalog index: %v", err)
	}
	verifiedIndex, err := verifier.VerifyIndex(indexBytes, now)
	if err != nil {
		fail("verify generated catalog index: %v", err)
	}
	for _, entry := range verifiedIndex.Packages {
		if _, err := verifiedIndex.Resolve(entry.AppID, entry.Version); err != nil {
			fail("catalog dependency graph is invalid: %v", err)
		}
	}
	output, err := os.OpenFile(*outputPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		fail("create signed index without overwriting an existing file: %v", err)
	}
	if _, err := output.Write(indexBytes); err != nil {
		output.Close()
		os.Remove(*outputPath)
		fail("write signed index: %v", err)
	}
	if err := output.Sync(); err != nil {
		output.Close()
		os.Remove(*outputPath)
		fail("sync signed index: %v", err)
	}
	if err := output.Close(); err != nil {
		os.Remove(*outputPath)
		fail("close signed index: %v", err)
	}
	fmt.Println("Signed offline HomeOS catalog index written.")
}

func readBounded(path string, maximum int64) ([]byte, error) {
	input, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer input.Close()
	data, err := io.ReadAll(io.LimitReader(input, maximum+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maximum {
		return nil, fmt.Errorf("file exceeds %d bytes", maximum)
	}
	return data, nil
}

func packageDigest(data []byte) string {
	digest := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(digest[:])
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(2)
}
