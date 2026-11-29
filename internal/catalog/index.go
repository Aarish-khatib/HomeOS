package catalog

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"time"

	"homeos/internal/manifest"
)

const (
	MaxIndexBytes    = 4 << 20
	MaxIndexPackages = 1000
)

var (
	packageDigestPattern = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	indexAppIDPattern    = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
	versionPattern       = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+([.][0-9]+)?([+-][0-9A-Za-z.-]+)?$`)
)

// Index is a signed, offline catalog snapshot. PackageDigest names the exact
// signed package artifact in the local content store; it is never interpreted
// as a filesystem path or fetched as a URL.
type Index struct {
	SchemaVersion int          `json:"schemaVersion"`
	SourceID      string       `json:"sourceId"`
	KeyID         string       `json:"keyId"`
	Generation    uint64       `json:"generation"`
	IssuedAt      time.Time    `json:"issuedAt"`
	ExpiresAt     time.Time    `json:"expiresAt"`
	Packages      []IndexEntry `json:"packages"`
	Signature     string       `json:"signature"`
}

type IndexEntry struct {
	AppID         string            `json:"appId"`
	Version       string            `json:"version"`
	PackageDigest string            `json:"packageDigest"`
	Dependencies  []IndexDependency `json:"dependencies,omitempty"`
}

type IndexDependency struct {
	AppID   string `json:"appId"`
	Version string `json:"version"`
}

type VerifiedIndex struct {
	SourceID    string
	KeyID       string
	Generation  uint64
	Digest      string
	IssuedAt    time.Time
	ExpiresAt   time.Time
	Packages    []IndexEntry
	verified    bool
	contentHash [32]byte
}

func SignIndex(entries []IndexEntry, sourceID string, generation uint64, privateKey ed25519.PrivateKey, issuedAt, expiresAt time.Time) ([]byte, error) {
	if !sourceIDPattern.MatchString(sourceID) || len(privateKey) != ed25519.PrivateKeySize {
		return nil, errors.New("catalog source ID or signing key is invalid")
	}
	if generation == 0 {
		return nil, errors.New("catalog index generation must be positive")
	}
	issuedAt, expiresAt = issuedAt.UTC(), expiresAt.UTC()
	if err := validateIndexLifetime(issuedAt, expiresAt); err != nil {
		return nil, err
	}
	canonical, err := canonicalIndexEntries(entries)
	if err != nil {
		return nil, err
	}
	keyID := KeyID(privateKey.Public().(ed25519.PublicKey))
	payload, err := indexSigningPayload(sourceID, keyID, generation, issuedAt, expiresAt, canonical)
	if err != nil {
		return nil, err
	}
	envelope := Index{SchemaVersion: SchemaVersion, SourceID: sourceID, KeyID: keyID, Generation: generation,
		IssuedAt: issuedAt, ExpiresAt: expiresAt, Packages: canonical,
		Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(privateKey, payload))}
	encoded, err := json.MarshalIndent(envelope, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode signed catalog index: %w", err)
	}
	if len(encoded) > MaxIndexBytes {
		return nil, errors.New("signed catalog index exceeds the size limit")
	}
	return append(encoded, '\n'), nil
}

func (v *Verifier) VerifyIndex(raw []byte, now time.Time) (VerifiedIndex, error) {
	if v == nil || len(raw) == 0 || len(raw) > MaxIndexBytes {
		return VerifiedIndex{}, errors.New("catalog index is empty or too large")
	}
	if err := manifest.ValidateJSON(raw); err != nil {
		return VerifiedIndex{}, fmt.Errorf("catalog index JSON is ambiguous or malformed: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var envelope Index
	if err := decoder.Decode(&envelope); err != nil {
		return VerifiedIndex{}, fmt.Errorf("decode signed catalog index: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); err == nil {
		return VerifiedIndex{}, errors.New("catalog index contains multiple JSON values")
	} else if !errors.Is(err, io.EOF) {
		return VerifiedIndex{}, fmt.Errorf("decode trailing catalog index data: %w", err)
	}
	key, exists := v.keys[trustedKeyRef(envelope.SourceID, envelope.KeyID)]
	if !exists || envelope.SchemaVersion != SchemaVersion {
		return VerifiedIndex{}, errors.New("catalog index source or key is not trusted")
	}
	issuedAt, expiresAt := envelope.IssuedAt.UTC(), envelope.ExpiresAt.UTC()
	if envelope.Generation == 0 {
		return VerifiedIndex{}, errors.New("catalog index generation must be positive")
	}
	if err := validateIndexLifetime(issuedAt, expiresAt); err != nil {
		return VerifiedIndex{}, err
	}
	if issuedAt.After(now.Add(5*time.Minute)) || !expiresAt.After(now) {
		return VerifiedIndex{}, errors.New("catalog index is not currently valid")
	}
	canonical, err := canonicalIndexEntries(envelope.Packages)
	if err != nil {
		return VerifiedIndex{}, err
	}
	if !sameEntries(canonical, envelope.Packages) {
		return VerifiedIndex{}, errors.New("catalog index packages are not in canonical order")
	}
	payload, err := indexSigningPayload(envelope.SourceID, envelope.KeyID, envelope.Generation, issuedAt, expiresAt, canonical)
	if err != nil {
		return VerifiedIndex{}, err
	}
	signature, err := base64.RawURLEncoding.DecodeString(envelope.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize || !ed25519.Verify(key.Public, payload, signature) {
		return VerifiedIndex{}, errors.New("catalog index signature did not verify")
	}
	digest := contentDigest(raw)
	contentHash := verifiedIndexMarker(payload, digest)
	return VerifiedIndex{SourceID: envelope.SourceID, KeyID: key.KeyID, Generation: envelope.Generation, Digest: digest, IssuedAt: issuedAt,
		ExpiresAt: expiresAt, Packages: canonical, verified: true, contentHash: contentHash}, nil
}

// Resolve returns an exact, dependency-first install sequence. It detects
// cycles and missing versions instead of guessing a compatible release.
func (i VerifiedIndex) Resolve(appID, version string) ([]IndexEntry, error) {
	if !i.hasVerifiedContents() {
		return nil, errors.New("catalog index contents have not been verified")
	}
	entries := make(map[string]IndexEntry, len(i.Packages))
	for _, entry := range i.Packages {
		entries[indexKey(entry.AppID, entry.Version)] = entry
	}
	state := make(map[string]uint8)
	selectedVersions := make(map[string]string)
	ordered := make([]IndexEntry, 0)
	var visit func(string, string) error
	visit = func(id, wantedVersion string) error {
		if selected, exists := selectedVersions[id]; exists && selected != wantedVersion {
			return fmt.Errorf("catalog dependency conflict: %s is required at both %s and %s", id, selected, wantedVersion)
		}
		selectedVersions[id] = wantedVersion
		key := indexKey(id, wantedVersion)
		switch state[key] {
		case 1:
			return fmt.Errorf("catalog dependency cycle includes %s@%s", id, wantedVersion)
		case 2:
			return nil
		}
		entry, exists := entries[key]
		if !exists {
			return fmt.Errorf("catalog dependency %s@%s is missing", id, wantedVersion)
		}
		state[key] = 1
		for _, dependency := range entry.Dependencies {
			if err := visit(dependency.AppID, dependency.Version); err != nil {
				return err
			}
		}
		state[key] = 2
		ordered = append(ordered, entry)
		return nil
	}
	if err := visit(appID, version); err != nil {
		return nil, err
	}
	return ordered, nil
}

// VerifyIndexedPackage binds a locally cached artifact to its signed index
// metadata and separately verifies the package's own publisher signature.
func (v *Verifier) VerifyIndexedPackage(index VerifiedIndex, entry IndexEntry, packageBytes []byte, now time.Time) (VerifiedPackage, error) {
	if !index.hasVerifiedContents() || !index.ExpiresAt.After(now) {
		return VerifiedPackage{}, errors.New("catalog index has not been verified or has expired")
	}
	entryFound := false
	for _, indexed := range index.Packages {
		if indexed.AppID == entry.AppID && indexed.Version == entry.Version && sameEntries([]IndexEntry{indexed}, []IndexEntry{entry}) {
			entryFound = true
			break
		}
	}
	if !entryFound {
		return VerifiedPackage{}, errors.New("catalog package entry is not present in the verified index")
	}
	if !packageDigestPattern.MatchString(entry.PackageDigest) {
		return VerifiedPackage{}, errors.New("catalog package digest is invalid")
	}
	digest := sha256.Sum256(packageBytes)
	if entry.PackageDigest != "sha256:"+hex.EncodeToString(digest[:]) {
		return VerifiedPackage{}, errors.New("catalog package bytes do not match the signed index digest")
	}
	verified, err := v.Verify(packageBytes, now)
	if err != nil {
		return VerifiedPackage{}, err
	}
	if verified.SourceID != index.SourceID || verified.Manifest.AppID != entry.AppID || verified.Manifest.Version != entry.Version {
		return VerifiedPackage{}, errors.New("catalog package identity does not match its signed index entry")
	}
	manifestDependencies := append([]string(nil), verified.Manifest.Dependencies...)
	sort.Strings(manifestDependencies)
	indexDependencies := make([]string, 0, len(entry.Dependencies))
	for _, dependency := range entry.Dependencies {
		indexDependencies = append(indexDependencies, dependency.AppID)
	}
	sort.Strings(indexDependencies)
	if strings.Join(manifestDependencies, "\x00") != strings.Join(indexDependencies, "\x00") {
		return VerifiedPackage{}, errors.New("catalog index dependency set does not match the signed package manifest")
	}
	return verified, nil
}

func (i VerifiedIndex) hasVerifiedContents() bool {
	if !i.verified || i.Generation == 0 {
		return false
	}
	payload, err := indexSigningPayload(i.SourceID, i.KeyID, i.Generation, i.IssuedAt, i.ExpiresAt, i.Packages)
	if err != nil {
		return false
	}
	return packageDigestPattern.MatchString(i.Digest) && verifiedIndexMarker(payload, i.Digest) == i.contentHash
}

func verifiedIndexMarker(payload []byte, digest string) [32]byte {
	return sha256.Sum256(append(append([]byte(nil), payload...), []byte("\x00"+digest)...))
}

func canonicalIndexEntries(entries []IndexEntry) ([]IndexEntry, error) {
	if len(entries) == 0 || len(entries) > MaxIndexPackages {
		return nil, fmt.Errorf("catalog index must contain between 1 and %d package entries", MaxIndexPackages)
	}
	canonical := make([]IndexEntry, len(entries))
	for index, entry := range entries {
		if !indexAppIDPattern.MatchString(entry.AppID) || len(entry.Version) > 128 || !versionPattern.MatchString(entry.Version) || !packageDigestPattern.MatchString(entry.PackageDigest) {
			return nil, fmt.Errorf("catalog index entry %d has invalid identity, version, or digest", index)
		}
		canonical[index] = entry
		canonical[index].Dependencies = append([]IndexDependency(nil), entry.Dependencies...)
	}
	sort.Slice(canonical, func(i, j int) bool {
		if canonical[i].AppID == canonical[j].AppID {
			return canonical[i].Version < canonical[j].Version
		}
		return canonical[i].AppID < canonical[j].AppID
	})
	byKey := make(map[string]IndexEntry, len(canonical))
	for entryIndex := range canonical {
		entry := &canonical[entryIndex]
		sort.Slice(entry.Dependencies, func(i, j int) bool {
			if entry.Dependencies[i].AppID == entry.Dependencies[j].AppID {
				return entry.Dependencies[i].Version < entry.Dependencies[j].Version
			}
			return entry.Dependencies[i].AppID < entry.Dependencies[j].AppID
		})
		key := indexKey(entry.AppID, entry.Version)
		if _, duplicate := byKey[key]; duplicate {
			return nil, fmt.Errorf("catalog index repeats package %s@%s", entry.AppID, entry.Version)
		}
		byKey[key] = *entry
		for dependencyIndex, dependency := range entry.Dependencies {
			if !indexAppIDPattern.MatchString(dependency.AppID) || len(dependency.Version) > 128 || !versionPattern.MatchString(dependency.Version) || dependency.AppID == entry.AppID && dependency.Version == entry.Version {
				return nil, fmt.Errorf("catalog entry %s@%s has an invalid dependency", entry.AppID, entry.Version)
			}
			if dependencyIndex > 0 && dependency == entry.Dependencies[dependencyIndex-1] {
				return nil, fmt.Errorf("catalog entry %s@%s repeats dependency %s@%s", entry.AppID, entry.Version, dependency.AppID, dependency.Version)
			}
		}
	}
	for _, entry := range canonical {
		for _, dependency := range entry.Dependencies {
			if _, exists := byKey[indexKey(dependency.AppID, dependency.Version)]; !exists {
				return nil, fmt.Errorf("catalog dependency %s@%s is not present in the index", dependency.AppID, dependency.Version)
			}
		}
	}
	return canonical, nil
}

func indexSigningPayload(sourceID, keyID string, generation uint64, issuedAt, expiresAt time.Time, entries []IndexEntry) ([]byte, error) {
	return json.Marshal(struct {
		SchemaVersion int          `json:"schemaVersion"`
		SourceID      string       `json:"sourceId"`
		KeyID         string       `json:"keyId"`
		Generation    uint64       `json:"generation"`
		IssuedAt      time.Time    `json:"issuedAt"`
		ExpiresAt     time.Time    `json:"expiresAt"`
		Packages      []IndexEntry `json:"packages"`
	}{SchemaVersion, sourceID, keyID, generation, issuedAt.UTC(), expiresAt.UTC(), entries})
}

func validateIndexLifetime(issuedAt, expiresAt time.Time) error {
	if issuedAt.IsZero() || expiresAt.IsZero() || !expiresAt.After(issuedAt) || expiresAt.Sub(issuedAt) > MaxPackageLifetime {
		return errors.New("catalog index lifetime must be positive and no longer than 30 days")
	}
	return nil
}

func indexKey(appID, version string) string { return appID + "\x00" + version }

func sameEntries(left, right []IndexEntry) bool {
	a, _ := json.Marshal(left)
	b, _ := json.Marshal(right)
	return bytes.Equal(a, b)
}
