package profile

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"homeos/internal/manifest"
)

const (
	metadataFile   = "profile.json"
	maxRecordBytes = 64 << 10
)

type Store struct {
	root string
	mu   sync.Mutex
}

// Open creates or opens a dedicated private metadata root. The returned root
// path is absolute and symlink-free.
func Open(root string) (*Store, error) {
	if root == "" {
		return nil, errors.New("profile root is required")
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("resolve profile root: %w", err)
	}
	volumeRoot := filepath.Clean(filepath.VolumeName(abs) + string(filepath.Separator))
	if filepath.Clean(abs) == volumeRoot {
		return nil, errors.New("profile root cannot be a filesystem root")
	}
	if err := rejectSymlinkComponents(abs); err != nil {
		return nil, fmt.Errorf("profile root path is unsafe: %w", err)
	}
	if err := ensurePrivateDirectory(abs, true); err != nil {
		return nil, fmt.Errorf("profile root must be a dedicated private directory: %w", err)
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil || filepath.Clean(resolved) != filepath.Clean(abs) {
		return nil, errors.New("profile root must not resolve through a symlink")
	}
	return &Store{root: resolved}, nil
}

// Create reserves a new isolated instance directory and publishes its metadata
// without overwriting an existing record. Initial directories are fixed and
// derived from the manifest, never from caller-supplied paths.
func (s *Store) Create(name, gameVersion string, loader Loader, java Java, memory Memory, migration *Migration) (Instance, error) {
	if s == nil {
		return Instance{}, errors.New("profile store is unavailable")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for attempt := 0; attempt < 4; attempt++ {
		id, err := newID()
		if err != nil {
			return Instance{}, err
		}
		instance, _, err := s.createWithIDLocked(id, name, gameVersion, loader, java, memory, migration, false)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		return instance, err
	}
	return Instance{}, errors.New("could not allocate a unique instance ID")
}

// CreateWithID supports durable API idempotency by assigning a stable ID to a
// signed create request. Repeating the same request returns the existing record;
// reusing that ID with different metadata fails without overwriting it.
func (s *Store) CreateWithID(id, name, gameVersion string, loader Loader, java Java, memory Memory, migration *Migration) (Instance, bool, error) {
	if s == nil || !idPattern.MatchString(id) {
		return Instance{}, false, errors.New("invalid instance ID")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.createWithIDLocked(id, name, gameVersion, loader, java, memory, migration, true)
}

func (s *Store) createWithIDLocked(id, name, gameVersion string, loader Loader, java Java, memory Memory, migration *Migration, idempotent bool) (Instance, bool, error) {
	if err := ValidateName(name); err != nil {
		return Instance{}, false, err
	}
	if !versionPattern.MatchString(gameVersion) {
		return Instance{}, false, errors.New("Minecraft version must be a bounded path-safe version ID")
	}
	if err := loader.Validate(); err != nil {
		return Instance{}, false, err
	}
	if err := java.Validate(); err != nil {
		return Instance{}, false, err
	}
	if idempotent {
		if existing, err := s.Get(id); err == nil {
			if sameCreateInput(existing, name, gameVersion, loader, java, memory, migration) {
				return existing, false, nil
			}
			return Instance{}, false, ErrCreateIDConflict
		} else if !errors.Is(err, os.ErrNotExist) {
			return Instance{}, false, err
		}
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	instance := Instance{
		SchemaVersion: SchemaVersion, ID: id, Name: name, GameVersion: gameVersion,
		Loader: loader, Java: java, Memory: memory, Paths: pathsFor(java),
		Migration: cloneMigration(migration), CreatedAt: now, UpdatedAt: now,
	}
	if err := instance.Validate(); err != nil {
		return Instance{}, false, err
	}
	instanceRoot := s.instanceRoot(id)
	if err := os.Mkdir(instanceRoot, 0o700); err != nil {
		return Instance{}, false, fmt.Errorf("reserve new instance directory: %w", err)
	}
	for _, relative := range directoryLayout(instance) {
		if err := os.MkdirAll(filepath.Join(instanceRoot, filepath.FromSlash(relative)), 0o700); err != nil {
			_ = os.RemoveAll(instanceRoot)
			return Instance{}, false, fmt.Errorf("create isolated instance directory %q: %w", relative, err)
		}
	}
	if err := writeRecord(s.recordPath(id), instance, false); err != nil {
		_ = os.RemoveAll(instanceRoot)
		return Instance{}, false, err
	}
	if err := syncDirectory(filepath.Dir(instanceRoot)); err != nil {
		return Instance{}, false, fmt.Errorf("sync instance directory publication: %w", err)
	}
	return instance, true, nil
}

func sameCreateInput(existing Instance, name, gameVersion string, loader Loader, java Java, memory Memory, migration *Migration) bool {
	if existing.Name != name || existing.GameVersion != gameVersion || existing.Loader != loader || existing.Java != java || existing.Memory != memory {
		return false
	}
	if existing.Migration == nil || migration == nil {
		return existing.Migration == nil && migration == nil
	}
	return existing.Migration.Source == migration.Source && existing.Migration.SourceID == migration.SourceID &&
		existing.Migration.ImportedAt.Equal(migration.ImportedAt) && existing.Migration.SourceFormat == migration.SourceFormat
}

func (s *Store) Get(id string) (Instance, error) {
	if s == nil || !idPattern.MatchString(id) {
		return Instance{}, errors.New("invalid instance ID")
	}
	root := s.instanceRoot(id)
	if err := ensureContained(s.root, root); err != nil {
		return Instance{}, err
	}
	if err := rejectSymlinkPath(s.root, root); err != nil {
		return Instance{}, fmt.Errorf("instance path is unsafe: %w", err)
	}
	if err := rejectSymlink(root); err != nil {
		return Instance{}, fmt.Errorf("instance path is unsafe: %w", err)
	}
	metadataPath := s.recordPath(id)
	metadataInfo, err := os.Lstat(metadataPath)
	if err != nil {
		return Instance{}, fmt.Errorf("inspect instance metadata: %w", err)
	}
	if metadataInfo.Mode()&os.ModeSymlink != 0 || !metadataInfo.Mode().IsRegular() || metadataInfo.Mode().Perm()&0o077 != 0 {
		return Instance{}, errors.New("instance metadata must be a private regular file")
	}
	data, err := os.ReadFile(metadataPath)
	if err != nil {
		return Instance{}, fmt.Errorf("read instance metadata: %w", err)
	}
	if len(data) == 0 || len(data) > maxRecordBytes {
		return Instance{}, errors.New("instance metadata size is outside the supported range")
	}
	if err := manifest.ValidateJSON(data); err != nil {
		return Instance{}, fmt.Errorf("instance metadata JSON is invalid: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var instance Instance
	if err := decoder.Decode(&instance); err != nil {
		return Instance{}, fmt.Errorf("decode instance metadata: %w", err)
	}
	if err := requireJSONEOF(decoder); err != nil {
		return Instance{}, err
	}
	if instance.ID != id {
		return Instance{}, errors.New("instance metadata ID does not match its directory")
	}
	if err := instance.Validate(); err != nil {
		return Instance{}, fmt.Errorf("instance metadata is invalid: %w", err)
	}
	return instance, nil
}

// Update uses a compare-and-swap timestamp to reject edits based on stale data.
// Only safe metadata fields are editable; paths, identity and migration origin
// remain fixed. The replacement is written and synced before atomic rename.
func (s *Store) Update(id string, expectedUpdatedAt time.Time, changes Changes) (Instance, error) {
	if s == nil || !idPattern.MatchString(id) {
		return Instance{}, errors.New("invalid instance ID")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	current, err := s.Get(id)
	if err != nil {
		return Instance{}, err
	}
	if err := ValidateName(changes.Name); err != nil {
		return Instance{}, err
	}
	if !versionPattern.MatchString(changes.GameVersion) {
		return Instance{}, errors.New("Minecraft version must be a bounded path-safe version ID")
	}
	if err := changes.Loader.Validate(); err != nil {
		return Instance{}, err
	}
	if err := changes.Java.Validate(); err != nil {
		return Instance{}, err
	}
	if !current.UpdatedAt.Equal(expectedUpdatedAt) {
		if sameChanges(current, changes) {
			return current, nil
		}
		return Instance{}, ErrStaleUpdate
	}
	current.Name = changes.Name
	current.GameVersion = changes.GameVersion
	current.Loader = changes.Loader
	current.Java = changes.Java
	current.Memory = changes.Memory
	current.Paths = pathsFor(changes.Java)
	current.UpdatedAt = time.Now().UTC().Truncate(time.Microsecond)
	if !current.UpdatedAt.After(current.CreatedAt) {
		current.UpdatedAt = current.CreatedAt.Add(time.Microsecond)
	}
	if err := current.Validate(); err != nil {
		return Instance{}, err
	}
	if err := writeRecord(s.recordPath(id), current, true); err != nil {
		return Instance{}, err
	}
	return current, nil
}

func sameChanges(current Instance, changes Changes) bool {
	return current.Name == changes.Name && current.GameVersion == changes.GameVersion && current.Loader == changes.Loader &&
		current.Java == changes.Java && current.Memory == changes.Memory
}

// ExportRecord returns a bounded portable JSON record. It deliberately omits
// host absolute paths and runtime artifacts; exporting data is separate work.
func (s *Store) ExportRecord(id string) ([]byte, error) {
	instance, err := s.Get(id)
	if err != nil {
		return nil, err
	}
	encoded, err := json.MarshalIndent(instance, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode portable instance metadata: %w", err)
	}
	if len(encoded) > maxRecordBytes {
		return nil, errors.New("portable instance metadata exceeds the supported size")
	}
	return append(encoded, '\n'), nil
}

func (s *Store) List() ([]Instance, error) {
	if s == nil {
		return nil, errors.New("profile store is unavailable")
	}
	entries, err := os.ReadDir(s.root)
	if err != nil {
		return nil, fmt.Errorf("list Minecraft instances: %w", err)
	}
	instances := make([]Instance, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() || !idPattern.MatchString(entry.Name()) {
			continue
		}
		instance, err := s.Get(entry.Name())
		if err != nil {
			return nil, err
		}
		instances = append(instances, instance)
	}
	sort.Slice(instances, func(i, j int) bool {
		left, right := strings.ToLower(instances[i].Name), strings.ToLower(instances[j].Name)
		if left == right {
			return instances[i].ID < instances[j].ID
		}
		return left < right
	})
	return instances, nil
}

// ResolvePath returns a canonical path for display and diagnostics. File I/O
// must use OpenManagedDir or OpenManagedFile, since a returned path can change
// after this method has checked it.
func (s *Store) ResolvePath(id, kind string) (string, error) {
	instance, err := s.Get(id)
	if err != nil {
		return "", err
	}
	var relative string
	switch kind {
	case "game":
		relative = instance.Paths.Game
	case "worlds":
		relative = instance.Paths.Worlds
	case "mods":
		relative = instance.Paths.Mods
	case "config":
		relative = instance.Paths.Config
	case "resource-packs":
		relative = instance.Paths.ResourcePacks
	case "shader-packs":
		relative = instance.Paths.ShaderPacks
	case "screenshots":
		relative = instance.Paths.Screenshots
	case "logs":
		relative = instance.Paths.Logs
	case "runtime":
		relative = instance.Paths.Runtime
	default:
		return "", errors.New("unknown managed instance path")
	}
	return canonicalBoundPath(s.instanceRoot(id), relative)
}

func (s *Store) instanceRoot(id string) string {
	return filepath.Join(s.root, id)
}

func (s *Store) recordPath(id string) string {
	return filepath.Join(s.instanceRoot(id), metadataFile)
}

func directoryLayout(i Instance) []string {
	paths := []string{i.Paths.Game, i.Paths.Worlds, i.Paths.Mods, i.Paths.Config, i.Paths.ResourcePacks,
		i.Paths.ShaderPacks, i.Paths.Screenshots, i.Paths.Logs, "runtime"}
	if i.Java.Source == RuntimeManaged {
		paths = append(paths, i.Java.HomePath)
	}
	return paths
}

func newID() (string, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", fmt.Errorf("generate instance ID: %w", err)
	}
	return hex.EncodeToString(id[:]), nil
}

func writeRecord(path string, instance Instance, replace bool) error {
	data, err := json.MarshalIndent(instance, "", "  ")
	if err != nil {
		return fmt.Errorf("encode instance metadata: %w", err)
	}
	if len(data) > maxRecordBytes {
		return errors.New("instance metadata exceeds the supported size")
	}
	data = append(data, '\n')
	directory := filepath.Dir(path)
	temporary, err := os.CreateTemp(directory, ".profile-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary instance metadata: %w", err)
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("restrict temporary metadata permissions: %w", err)
	}
	if _, err := io.Copy(temporary, bytes.NewReader(data)); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("write temporary instance metadata: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("sync temporary instance metadata: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close temporary instance metadata: %w", err)
	}
	if replace {
		if err := os.Rename(temporaryPath, path); err != nil {
			return fmt.Errorf("atomically replace instance metadata: %w", err)
		}
	} else {
		if err := os.Link(temporaryPath, path); err != nil {
			if errors.Is(err, os.ErrExist) {
				return errors.New("instance metadata already exists")
			}
			return fmt.Errorf("publish instance metadata without overwriting: %w", err)
		}
	}
	if err := syncDirectory(directory); err != nil {
		return fmt.Errorf("sync instance metadata directory: %w", err)
	}
	return nil
}

func canonicalBoundPath(root, relative string) (string, error) {
	if err := ValidateRelativePath(relative); err != nil {
		return "", err
	}
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	rootReal, err := filepath.EvalSymlinks(rootAbs)
	if err != nil {
		return "", err
	}
	joined := filepath.Join(rootReal, filepath.FromSlash(relative))
	if err := ensureContained(rootReal, joined); err != nil {
		return "", err
	}
	if err := rejectSymlinkPath(rootReal, joined); err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(joined); err == nil {
		if err := ensureContained(rootReal, resolved); err != nil {
			return "", err
		}
		return resolved, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	return joined, nil
}

func rejectSymlinkPath(root, target string) error {
	if err := ensureContained(root, target); err != nil {
		return err
	}
	relative, err := filepath.Rel(root, target)
	if err != nil {
		return err
	}
	current := root
	for _, component := range strings.Split(relative, string(filepath.Separator)) {
		if component == "" || component == "." {
			continue
		}
		current = filepath.Join(current, component)
		info, err := os.Lstat(current)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return errors.New("managed path contains a symlink")
		}
	}
	return nil
}

func ensureContained(root, target string) error {
	relative, err := filepath.Rel(root, target)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) || filepath.IsAbs(relative) {
		return errors.New("managed path escapes its profile root")
	}
	return nil
}

func rejectSymlink(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return errors.New("expected a real directory, not a symlink or non-directory")
	}
	return nil
}

func ensurePrivateDirectory(path string, createParents bool) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		if createParents {
			err = os.MkdirAll(path, 0o700)
		} else {
			err = os.Mkdir(path, 0o700)
		}
		if err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
		info, err = os.Lstat(path)
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return errors.New("path is not a real directory")
	}
	if info.Mode().Perm()&0o077 != 0 || info.Mode().Perm()&0o700 != 0o700 {
		return errors.New("directory must grant owner access only (mode 0700 or stricter with owner read/write/execute)")
	}
	return nil
}

func rejectSymlinkComponents(absolute string) error {
	if !filepath.IsAbs(absolute) || filepath.Clean(absolute) != absolute {
		return errors.New("directory path must be normalized and absolute")
	}
	volume := filepath.VolumeName(absolute)
	current := volume + string(filepath.Separator)
	rest := strings.TrimPrefix(strings.TrimPrefix(absolute, volume), string(filepath.Separator))
	for _, component := range strings.Split(rest, string(filepath.Separator)) {
		if component == "" {
			continue
		}
		current = filepath.Join(current, component)
		info, err := os.Lstat(current)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("path component %q is a symlink", current)
		}
	}
	return nil
}

func syncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}

func requireJSONEOF(decoder *json.Decoder) error {
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("instance metadata contains trailing JSON")
		}
		return fmt.Errorf("validate instance metadata end: %w", err)
	}
	return nil
}

func cloneMigration(migration *Migration) *Migration {
	if migration == nil {
		return nil
	}
	copy := *migration
	copy.ImportedAt = copy.ImportedAt.UTC()
	return &copy
}
