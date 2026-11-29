package mealie

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"sync"
	"time"
)

const (
	PreviewLifetime = 5 * time.Minute
	MaxPreviews     = 32
)

var (
	ErrPreviewUnavailable = errors.New("Mealie import preview is unavailable")
	ErrPreviewCapacity    = errors.New("Mealie import preview capacity reached")
)

type PreviewRecipe struct {
	File   string `json:"-"`
	Name   string `json:"name"`
	Slug   string `json:"slug"`
	Skip   bool   `json:"skip"`
	Reason string `json:"reason,omitempty"`
}

type Preview struct {
	Recipes        []PreviewRecipe `json:"recipes"`
	ImportCount    int             `json:"importCount"`
	SkippedCount   int             `json:"skippedCount"`
	ConflictPolicy string          `json:"conflictPolicy"`
}

type PreviewClaims struct {
	OwnerSubject   string
	DeviceID       string
	ManifestDigest string
	AccountID      string
	ArchiveDigest  string
	PreviewDigest  string
	Recipes        []PreviewRecipe
	ExpiresAt      time.Time
}

type previewRecord struct{ claims PreviewClaims }

type PreviewManager struct {
	mu      sync.Mutex
	entries map[[32]byte]previewRecord
	now     func() time.Time
}

func NewPreviewManager() *PreviewManager {
	return &PreviewManager{entries: make(map[[32]byte]previewRecord), now: func() time.Time { return time.Now().UTC() }}
}

func ArchiveDigest(data []byte) string {
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}

func NewPreview(recipes []PreviewRecipe) (Preview, string, error) {
	if len(recipes) == 0 || len(recipes) > MaxRecipes {
		return Preview{}, "", ErrInvalidArchive
	}
	copyRows := append([]PreviewRecipe(nil), recipes...)
	sort.Slice(copyRows, func(i, j int) bool { return copyRows[i].File < copyRows[j].File })
	seen := make(map[string]bool, len(copyRows))
	preview := Preview{Recipes: copyRows, ConflictPolicy: "SKIP"}
	for index := range preview.Recipes {
		recipe := &preview.Recipes[index]
		if !validSlug(recipe.Slug) || !validRecipeName(recipe.Name) || !recipeFilePattern.MatchString(recipe.File) {
			return Preview{}, "", ErrInvalidArchive
		}
		if seen[recipe.Slug] {
			recipe.Skip = true
			recipe.Reason = "duplicate_bundle"
		}
		seen[recipe.Slug] = true
		if recipe.Skip {
			preview.SkippedCount++
		} else {
			preview.ImportCount++
		}
	}
	encoded, err := json.Marshal(preview)
	if err != nil {
		return Preview{}, "", ErrInvalidArchive
	}
	digest := sha256.Sum256(encoded)
	return preview, hex.EncodeToString(digest[:]), nil
}

func (m *PreviewManager) Issue(claims PreviewClaims) (string, error) {
	if m == nil || claims.OwnerSubject == "" || claims.DeviceID == "" || claims.ManifestDigest == "" ||
		claims.AccountID == "" || len(claims.ArchiveDigest) != 64 || len(claims.PreviewDigest) != 64 || len(claims.Recipes) == 0 || len(claims.Recipes) > MaxRecipes {
		return "", ErrPreviewUnavailable
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(raw[:])
	now := m.now().UTC()
	claims.ExpiresAt = now.Add(PreviewLifetime)
	claims.Recipes = append([]PreviewRecipe(nil), claims.Recipes...)
	digest := sha256.Sum256([]byte(token))
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneLocked(now)
	if len(m.entries) >= MaxPreviews {
		return "", ErrPreviewCapacity
	}
	m.entries[digest] = previewRecord{claims: claims}
	return token, nil
}

func (m *PreviewManager) Lookup(token, owner, device, manifestDigest, accountID string) (PreviewClaims, error) {
	if m == nil || len(token) != 43 {
		return PreviewClaims{}, ErrPreviewUnavailable
	}
	digest := sha256.Sum256([]byte(token))
	now := m.now().UTC()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneLocked(now)
	record, ok := m.entries[digest]
	if !ok || record.claims.OwnerSubject != owner || record.claims.DeviceID != device || record.claims.ManifestDigest != manifestDigest || record.claims.AccountID != accountID {
		return PreviewClaims{}, ErrPreviewUnavailable
	}
	return record.claims, nil
}

func (m *PreviewManager) BeginCommit(token, owner, device, manifestDigest, accountID string) (PreviewClaims, error) {
	if m == nil || len(token) != 43 {
		return PreviewClaims{}, ErrPreviewUnavailable
	}
	digest := sha256.Sum256([]byte(token))
	now := m.now().UTC()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneLocked(now)
	record, ok := m.entries[digest]
	if !ok || record.claims.OwnerSubject != owner || record.claims.DeviceID != device || record.claims.ManifestDigest != manifestDigest || record.claims.AccountID != accountID {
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
