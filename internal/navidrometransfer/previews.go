package navidrometransfer

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"
)

const (
	PreviewLifetime   = 5 * time.Minute
	maxActivePreviews = 32
)

var ErrPreviewUnavailable = errors.New("playlist transfer preview unavailable")

type PreviewClaims struct {
	OwnerSubject   string
	DeviceID       string
	Username       string
	ManifestDigest string
	PreviewDigest  string
	ExpiresAt      time.Time
	Preview        Preview
	Resolved       ResolvedPlan
}

type previewEntry struct {
	claims PreviewClaims
}

type PreviewManager struct {
	mu      sync.Mutex
	entries map[string]previewEntry
	now     func() time.Time
}

func NewPreviewManager() *PreviewManager {
	return &PreviewManager{entries: make(map[string]previewEntry), now: func() time.Time { return time.Now().UTC() }}
}

func (m *PreviewManager) Issue(claims PreviewClaims) (string, error) {
	if m == nil || claims.OwnerSubject == "" || claims.DeviceID == "" || !validText(claims.Username, MaxUsername) ||
		!validDigest(strings.TrimPrefix(claims.ManifestDigest, "sha256:")) || !validDigest(claims.PreviewDigest) || claims.Preview.Matched < 1 {
		return "", ErrPreviewUnavailable
	}
	now := m.now()
	claims.ExpiresAt = now.Add(PreviewLifetime)
	identifierBytes := make([]byte, 32)
	if _, err := rand.Read(identifierBytes); err != nil {
		return "", ErrPreviewUnavailable
	}
	id := base64.RawURLEncoding.EncodeToString(identifierBytes)
	m.mu.Lock()
	defer m.mu.Unlock()
	for key, entry := range m.entries {
		if !entry.claims.ExpiresAt.After(now) {
			delete(m.entries, key)
		}
	}
	if len(m.entries) >= maxActivePreviews {
		return "", ErrPreviewUnavailable
	}
	m.entries[id] = previewEntry{claims: cloneClaims(claims)}
	return id, nil
}

func (m *PreviewManager) Lookup(id, subject, device, username, manifestDigest, previewDigest string) (PreviewClaims, error) {
	if m == nil || !validPreviewID(id) {
		return PreviewClaims{}, ErrPreviewUnavailable
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	entry, ok := m.entries[id]
	if !ok || !entry.claims.ExpiresAt.After(m.now()) || entry.claims.OwnerSubject != subject || entry.claims.DeviceID != device ||
		entry.claims.Username != username || entry.claims.ManifestDigest != manifestDigest || entry.claims.PreviewDigest != previewDigest {
		return PreviewClaims{}, ErrPreviewUnavailable
	}
	return cloneClaims(entry.claims), nil
}

func (m *PreviewManager) BeginCommit(id, subject, device, username, manifestDigest, previewDigest string) (PreviewClaims, error) {
	claims, err := m.Lookup(id, subject, device, username, manifestDigest, previewDigest)
	if err != nil {
		return PreviewClaims{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	entry, ok := m.entries[id]
	if !ok || !entry.claims.ExpiresAt.After(m.now()) || entry.claims.OwnerSubject != subject || entry.claims.DeviceID != device ||
		entry.claims.Username != username || entry.claims.ManifestDigest != manifestDigest || entry.claims.PreviewDigest != previewDigest {
		return PreviewClaims{}, ErrPreviewUnavailable
	}
	delete(m.entries, id)
	return cloneClaims(claims), nil
}

func cloneClaims(claims PreviewClaims) PreviewClaims {
	claims.Preview.Playlists = append([]PlaylistPreview(nil), claims.Preview.Playlists...)
	original := claims.Resolved.Playlists
	claims.Resolved.Playlists = make([]ResolvedPlaylist, len(original))
	for index, playlist := range original {
		claims.Resolved.Playlists[index] = playlist
		claims.Resolved.Playlists[index].SongIDs = append([]string(nil), playlist.SongIDs...)
	}
	return claims
}

func validDigest(value string) bool {
	if len(value) != 64 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func PreviewDigest(preview Preview, username, manifestDigest string) string {
	data := struct {
		Preview        Preview `json:"preview"`
		Username       string  `json:"username"`
		ManifestDigest string  `json:"manifestDigest"`
	}{preview, username, manifestDigest}
	encoded, _ := json.Marshal(data)
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:])
}

func validPreviewID(value string) bool {
	if len(value) != 43 {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(decoded) == 32
}
