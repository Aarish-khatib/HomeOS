package memostransfer

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"sync"
	"time"
)

const (
	PreviewLifetime = 10 * time.Minute
	MaxPreviews     = 32
)

var (
	ErrPreviewUnavailable = errors.New("Memos import preview is unavailable")
	ErrPreviewCapacity    = errors.New("Memos import preview capacity reached")
)

type PreviewClaims struct {
	OwnerSubject   string
	DeviceID       string
	ManifestDigest string
	Username       string
	UploadID       string
	PreviewDigest  string
	ArchiveSize    int64
	ExpiresAt      time.Time
}

type previewRecord struct {
	claims PreviewClaims
}

// PreviewManager holds only opaque transfer claims in process memory. It
// stores neither credentials nor archive data, and restart invalidates every
// issued handle by construction.
type PreviewManager struct {
	mu      sync.Mutex
	entries map[[32]byte]previewRecord
	now     func() time.Time
}

func NewPreviewManager() *PreviewManager {
	return &PreviewManager{entries: make(map[[32]byte]previewRecord), now: func() time.Time { return time.Now().UTC() }}
}

func (m *PreviewManager) Issue(claims PreviewClaims) (string, error) {
	if m == nil || claims.OwnerSubject == "" || claims.DeviceID == "" || claims.ManifestDigest == "" ||
		claims.Username == "" || claims.UploadID == "" || claims.PreviewDigest == "" || claims.ArchiveSize <= 0 || claims.ArchiveSize > MaxArchiveBytes {
		return "", ErrPreviewUnavailable
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(raw[:])
	digest := sha256.Sum256([]byte(token))
	now := m.now().UTC()
	claims.ExpiresAt = now.Add(PreviewLifetime)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneLocked(now)
	if len(m.entries) >= MaxPreviews {
		return "", ErrPreviewCapacity
	}
	m.entries[digest] = previewRecord{claims: claims}
	return token, nil
}

func (m *PreviewManager) Lookup(token string, owner, device, manifestDigest, username string) (PreviewClaims, error) {
	if m == nil || len(token) != 43 {
		return PreviewClaims{}, ErrPreviewUnavailable
	}
	digest := sha256.Sum256([]byte(token))
	now := m.now().UTC()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneLocked(now)
	record, ok := m.entries[digest]
	if !ok || record.claims.OwnerSubject != owner || record.claims.DeviceID != device ||
		manifestDigest != "" && record.claims.ManifestDigest != manifestDigest || record.claims.Username != username {
		return PreviewClaims{}, ErrPreviewUnavailable
	}
	return record.claims, nil
}

// BeginCommit consumes the handle before a non-idempotent upstream commit.
// Callers must not restore it after a timeout or connection failure.
func (m *PreviewManager) BeginCommit(token string, owner, device, manifestDigest, username string) (PreviewClaims, error) {
	if m == nil || len(token) != 43 {
		return PreviewClaims{}, ErrPreviewUnavailable
	}
	digest := sha256.Sum256([]byte(token))
	now := m.now().UTC()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneLocked(now)
	record, ok := m.entries[digest]
	if !ok || record.claims.OwnerSubject != owner || record.claims.DeviceID != device ||
		record.claims.ManifestDigest != manifestDigest || record.claims.Username != username {
		return PreviewClaims{}, ErrPreviewUnavailable
	}
	delete(m.entries, digest)
	return record.claims, nil
}

func (m *PreviewManager) pruneLocked(now time.Time) {
	for key, record := range m.entries {
		if !now.Before(record.claims.ExpiresAt) {
			delete(m.entries, key)
		}
	}
}
