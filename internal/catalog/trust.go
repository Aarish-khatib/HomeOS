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
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"

	"homeos/internal/manifest"
)

const (
	SchemaVersion      = 1
	MaxPackageBytes    = 2 << 20
	MaxPackageLifetime = 30 * 24 * time.Hour
)

var sourceIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)

type Package struct {
	SchemaVersion int             `json:"schemaVersion"`
	SourceID      string          `json:"sourceId"`
	KeyID         string          `json:"keyId"`
	IssuedAt      time.Time       `json:"issuedAt"`
	ExpiresAt     time.Time       `json:"expiresAt"`
	Manifest      json.RawMessage `json:"manifest"`
	Signature     string          `json:"signature"`
}

type TrustedKey struct {
	SourceID string
	KeyID    string
	Public   ed25519.PublicKey
}

type VerifiedPackage struct {
	SourceID  string
	KeyID     string
	Manifest  manifest.Manifest
	Digest    string
	ExpiresAt time.Time
}

type Verifier struct {
	keys map[string]TrustedKey
}

func trustedKeyRef(sourceID, keyID string) string { return sourceID + "\x00" + keyID }

func SignPackage(rawManifest []byte, sourceID string, privateKey ed25519.PrivateKey, issuedAt, expiresAt time.Time) ([]byte, error) {
	if !sourceIDPattern.MatchString(sourceID) || len(privateKey) != ed25519.PrivateKeySize {
		return nil, errors.New("catalog source ID or signing key is invalid")
	}
	app, err := manifest.Parse(rawManifest)
	if err != nil {
		return nil, fmt.Errorf("catalog manifest is invalid: %w", err)
	}
	issuedAt, expiresAt = issuedAt.UTC(), expiresAt.UTC()
	if issuedAt.IsZero() || expiresAt.IsZero() || !expiresAt.After(issuedAt) || expiresAt.Sub(issuedAt) > MaxPackageLifetime {
		return nil, errors.New("catalog package lifetime must be positive and no longer than 30 days")
	}
	digest, err := app.Digest()
	if err != nil {
		return nil, err
	}
	publicKey := privateKey.Public().(ed25519.PublicKey)
	keyID := KeyID(publicKey)
	payload, err := signingPayload(sourceID, keyID, issuedAt, expiresAt, digest)
	if err != nil {
		return nil, err
	}
	envelope := Package{SchemaVersion: SchemaVersion, SourceID: sourceID, KeyID: keyID,
		IssuedAt: issuedAt, ExpiresAt: expiresAt, Manifest: json.RawMessage(rawManifest),
		Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(privateKey, payload))}
	encoded, err := json.MarshalIndent(envelope, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode signed catalog package: %w", err)
	}
	return append(encoded, '\n'), nil
}

func NewVerifier(keys []TrustedKey) (*Verifier, error) {
	trusted := make(map[string]TrustedKey, len(keys))
	for _, key := range keys {
		if !sourceIDPattern.MatchString(key.SourceID) || len(key.Public) != ed25519.PublicKeySize {
			return nil, errors.New("trusted catalog source has an invalid ID or public key")
		}
		keyID := KeyID(key.Public)
		if key.KeyID != "" && key.KeyID != keyID {
			return nil, fmt.Errorf("trusted catalog source %q has an incorrect key ID", key.SourceID)
		}
		keyRef := trustedKeyRef(key.SourceID, keyID)
		if _, exists := trusted[keyRef]; exists {
			return nil, fmt.Errorf("trusted catalog key %q for source %q is configured more than once", keyID, key.SourceID)
		}
		trusted[keyRef] = TrustedKey{SourceID: key.SourceID, KeyID: keyID, Public: append(ed25519.PublicKey(nil), key.Public...)}
	}
	return &Verifier{keys: trusted}, nil
}

func KeyID(public ed25519.PublicKey) string {
	digest := sha256.Sum256(public)
	return hex.EncodeToString(digest[:8])
}

func (v *Verifier) Verify(raw []byte, now time.Time) (VerifiedPackage, error) {
	if v == nil || len(raw) == 0 || len(raw) > MaxPackageBytes {
		return VerifiedPackage{}, errors.New("catalog package is empty or too large")
	}
	if err := manifest.ValidateJSON(raw); err != nil {
		return VerifiedPackage{}, fmt.Errorf("catalog package JSON is ambiguous or malformed: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var envelope Package
	if err := decoder.Decode(&envelope); err != nil {
		return VerifiedPackage{}, fmt.Errorf("decode signed catalog package: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); err == nil {
		return VerifiedPackage{}, errors.New("catalog package contains multiple JSON values")
	} else if !errors.Is(err, io.EOF) {
		return VerifiedPackage{}, fmt.Errorf("decode trailing catalog data: %w", err)
	}
	key, exists := v.keys[trustedKeyRef(envelope.SourceID, envelope.KeyID)]
	if !exists || envelope.SchemaVersion != SchemaVersion {
		return VerifiedPackage{}, errors.New("catalog package source or key is not trusted")
	}
	issuedAt, expiresAt := envelope.IssuedAt.UTC(), envelope.ExpiresAt.UTC()
	if issuedAt.IsZero() || expiresAt.IsZero() || issuedAt.After(now.Add(5*time.Minute)) ||
		!expiresAt.After(now) || !expiresAt.After(issuedAt) || expiresAt.Sub(issuedAt) > MaxPackageLifetime {
		return VerifiedPackage{}, errors.New("catalog package is not currently valid")
	}
	app, err := manifest.Parse(envelope.Manifest)
	if err != nil {
		return VerifiedPackage{}, fmt.Errorf("catalog package manifest is invalid: %w", err)
	}
	digest, err := app.Digest()
	if err != nil {
		return VerifiedPackage{}, err
	}
	signature, err := base64.RawURLEncoding.DecodeString(envelope.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return VerifiedPackage{}, errors.New("catalog package signature is malformed")
	}
	payload, err := signingPayload(envelope.SourceID, envelope.KeyID, issuedAt, expiresAt, digest)
	if err != nil {
		return VerifiedPackage{}, err
	}
	if !ed25519.Verify(key.Public, payload, signature) {
		return VerifiedPackage{}, errors.New("catalog package signature did not verify")
	}
	return VerifiedPackage{SourceID: envelope.SourceID, KeyID: key.KeyID, Manifest: app, Digest: digest, ExpiresAt: expiresAt}, nil
}

func signingPayload(sourceID, keyID string, issuedAt, expiresAt time.Time, digest string) ([]byte, error) {
	return json.Marshal(struct {
		SchemaVersion  int       `json:"schemaVersion"`
		SourceID       string    `json:"sourceId"`
		KeyID          string    `json:"keyId"`
		IssuedAt       time.Time `json:"issuedAt"`
		ExpiresAt      time.Time `json:"expiresAt"`
		ManifestDigest string    `json:"manifestDigest"`
	}{SchemaVersion, sourceID, keyID, issuedAt.UTC(), expiresAt.UTC(), digest})
}

func LoadTrustedKeys(directory string) ([]TrustedKey, error) {
	if !filepath.IsAbs(directory) || filepath.Clean(directory) != directory {
		return nil, errors.New("catalog trust directory must be absolute and normalized")
	}
	info, err := os.Lstat(directory)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("inspect catalog trust directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o022 != 0 || !rootOwned(info) {
		return nil, errors.New("catalog trust path must be a root-owned, non-writable real directory")
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil, fmt.Errorf("read catalog trust directory: %w", err)
	}
	keys := make([]TrustedKey, 0, len(entries))
	for _, entry := range entries {
		path := filepath.Join(directory, entry.Name())
		if entry.Type()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("catalog trust entry %q must not be a symlink", entry.Name())
		}
		if entry.IsDir() {
			sourceID := entry.Name()
			if !sourceIDPattern.MatchString(sourceID) {
				return nil, fmt.Errorf("catalog key directory %q has an invalid source ID", entry.Name())
			}
			keysInSource, err := loadKeyDirectory(path, sourceID)
			if err != nil {
				return nil, err
			}
			keys = append(keys, keysInSource...)
			continue
		}
		if !strings.HasSuffix(entry.Name(), ".pub") {
			return nil, fmt.Errorf("unexpected catalog trust entry %q", entry.Name())
		}
		sourceID := strings.TrimSuffix(entry.Name(), ".pub")
		if !sourceIDPattern.MatchString(sourceID) {
			return nil, fmt.Errorf("catalog key filename %q has an invalid source ID", entry.Name())
		}
		public, err := readTrustedPublicKey(path)
		if err != nil {
			return nil, fmt.Errorf("catalog public key %q: %w", entry.Name(), err)
		}
		keys = append(keys, TrustedKey{SourceID: sourceID, KeyID: KeyID(public), Public: public})
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].SourceID == keys[j].SourceID {
			return keys[i].KeyID < keys[j].KeyID
		}
		return keys[i].SourceID < keys[j].SourceID
	})
	return keys, nil
}

func loadKeyDirectory(path, sourceID string) ([]TrustedKey, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o022 != 0 || !rootOwned(info) {
		return nil, fmt.Errorf("catalog key directory %q is not a safe root-owned directory", sourceID)
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil, fmt.Errorf("read catalog key directory %q: %w", sourceID, err)
	}
	keys := make([]TrustedKey, 0, len(entries))
	for _, entry := range entries {
		keyID := strings.TrimSuffix(entry.Name(), ".pub")
		if !strings.HasSuffix(entry.Name(), ".pub") || !validKeyID(keyID) || entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("catalog key directory %q contains an invalid entry %q", sourceID, entry.Name())
		}
		public, err := readTrustedPublicKey(filepath.Join(path, entry.Name()))
		if err != nil {
			return nil, fmt.Errorf("catalog key %q for source %q: %w", entry.Name(), sourceID, err)
		}
		if KeyID(public) != keyID {
			return nil, fmt.Errorf("catalog key filename %q does not match its public key ID", entry.Name())
		}
		keys = append(keys, TrustedKey{SourceID: sourceID, KeyID: keyID, Public: public})
	}
	return keys, nil
}

func readTrustedPublicKey(path string) (ed25519.PublicKey, error) {
	fileInfo, err := os.Lstat(path)
	if err != nil || !fileInfo.Mode().IsRegular() || fileInfo.Mode()&os.ModeSymlink != 0 || fileInfo.Mode().Perm()&0o022 != 0 || !rootOwned(fileInfo) || fileInfo.Size() > 512 {
		return nil, errors.New("is not a safe root-owned regular file")
	}
	encoded, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	public, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(string(encoded)))
	if err != nil || len(public) != ed25519.PublicKeySize {
		return nil, errors.New("must contain a 32-byte base64url Ed25519 key")
	}
	return ed25519.PublicKey(public), nil
}

func validKeyID(value string) bool {
	if len(value) != 16 {
		return false
	}
	for _, character := range value {
		if !(character >= '0' && character <= '9' || character >= 'a' && character <= 'f') {
			return false
		}
	}
	return true
}

func rootOwned(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == 0
}
