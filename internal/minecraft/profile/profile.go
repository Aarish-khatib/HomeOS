// Package profile stores portable, non-secret Minecraft instance metadata.
// It does not download, install, or execute game or Java artifacts.
package profile

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const SchemaVersion = 1

var (
	ErrStaleUpdate      = errors.New("instance metadata changed since it was read")
	ErrCreateIDConflict = errors.New("idempotency key was already used for different instance metadata")
)

type LoaderKind string

const (
	LoaderVanilla  LoaderKind = "vanilla"
	LoaderFabric   LoaderKind = "fabric"
	LoaderForge    LoaderKind = "forge"
	LoaderNeoForge LoaderKind = "neoforge"
	LoaderQuilt    LoaderKind = "quilt"
)

type RuntimeSource string

const (
	RuntimeManaged RuntimeSource = "managed"
	RuntimeSystem  RuntimeSource = "system"
)

type MigrationSource string

const (
	MigrationHomeOS     MigrationSource = "homeos"
	MigrationPrism      MigrationSource = "prism"
	MigrationModrinth   MigrationSource = "modrinth"
	MigrationATLauncher MigrationSource = "atlauncher"
	MigrationHMCL       MigrationSource = "hmcl"
	MigrationXMCL       MigrationSource = "xmcl"
)

// Instance is an export-safe manifest. It contains no account tokens, absolute
// paths, environment variables, or arbitrary process arguments.
type Instance struct {
	SchemaVersion int        `json:"schemaVersion"`
	ID            string     `json:"id"`
	Name          string     `json:"name"`
	GameVersion   string     `json:"gameVersion"`
	Loader        Loader     `json:"loader"`
	Java          Java       `json:"java"`
	Memory        Memory     `json:"memory"`
	Paths         Paths      `json:"paths"`
	Migration     *Migration `json:"migration,omitempty"`
	CreatedAt     time.Time  `json:"createdAt"`
	UpdatedAt     time.Time  `json:"updatedAt"`
}

type Loader struct {
	Kind    LoaderKind `json:"kind"`
	Version string     `json:"version,omitempty"`
}

type Java struct {
	MajorVersion int           `json:"majorVersion"`
	Source       RuntimeSource `json:"source"`
	// HomePath is a canonical path relative to this instance, and is present
	// only for a HomeOS-managed runtime. System runtimes are resolved later by
	// a trusted runtime registry and are never stored as host absolute paths.
	HomePath string `json:"homePath,omitempty"`
}

type Memory struct {
	MinimumMiB int `json:"minimumMiB"`
	MaximumMiB int `json:"maximumMiB"`
}

type Paths struct {
	Game          string `json:"game"`
	Worlds        string `json:"worlds"`
	Mods          string `json:"mods"`
	Config        string `json:"config"`
	ResourcePacks string `json:"resourcePacks"`
	ShaderPacks   string `json:"shaderPacks"`
	Screenshots   string `json:"screenshots"`
	Logs          string `json:"logs"`
	Runtime       string `json:"runtime"`
}

type Migration struct {
	Source       MigrationSource `json:"source"`
	SourceID     string          `json:"sourceId"`
	ImportedAt   time.Time       `json:"importedAt"`
	SourceFormat string          `json:"sourceFormat,omitempty"`
}

type Changes struct {
	Name        string
	GameVersion string
	Loader      Loader
	Java        Java
	Memory      Memory
}

var (
	idPattern       = regexp.MustCompile(`^[0-9a-f]{32}$`)
	versionPattern  = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9._+ \-]{0,62}[A-Za-z0-9])?$`)
	sourceIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+\-]{0,127}$`)
)

func (i Instance) Validate() error {
	if i.SchemaVersion != SchemaVersion {
		return fmt.Errorf("unsupported Minecraft instance schema version %d", i.SchemaVersion)
	}
	if err := ValidateID(i.ID); err != nil {
		return err
	}
	if err := ValidateName(i.Name); err != nil {
		return err
	}
	if !versionPattern.MatchString(i.GameVersion) {
		return errors.New("Minecraft version must be a bounded path-safe version ID")
	}
	if err := i.Loader.Validate(); err != nil {
		return err
	}
	if err := i.Java.Validate(); err != nil {
		return err
	}
	if i.Memory.MinimumMiB < 512 || i.Memory.MaximumMiB < i.Memory.MinimumMiB || i.Memory.MaximumMiB > 32768 {
		return errors.New("instance memory must be between 512 MiB and 32768 MiB, with maximum at least minimum")
	}
	if i.Paths != pathsFor(i.Java) {
		return errors.New("instance paths do not match the canonical profile layout")
	}
	if i.Migration != nil {
		if !validMigrationSource(i.Migration.Source) || !sourceIDPattern.MatchString(i.Migration.SourceID) ||
			i.Migration.ImportedAt.IsZero() || !i.Migration.ImportedAt.Equal(i.Migration.ImportedAt.UTC()) ||
			len(i.Migration.SourceFormat) > 64 || i.Migration.SourceFormat != "" && !versionPattern.MatchString(i.Migration.SourceFormat) {
			return errors.New("migration provenance is invalid")
		}
	}
	if i.CreatedAt.IsZero() || i.UpdatedAt.IsZero() || i.CreatedAt.After(i.UpdatedAt) ||
		!i.CreatedAt.Equal(i.CreatedAt.UTC()) || !i.UpdatedAt.Equal(i.UpdatedAt.UTC()) {
		return errors.New("instance timestamps must be valid UTC values in chronological order")
	}
	return nil
}

func (l Loader) Validate() error {
	switch l.Kind {
	case LoaderVanilla:
		if l.Version != "" {
			return errors.New("vanilla loader must not declare a loader version")
		}
	case LoaderFabric, LoaderForge, LoaderNeoForge, LoaderQuilt:
		if !versionPattern.MatchString(l.Version) {
			return errors.New("mod loader requires a bounded version token")
		}
	default:
		return errors.New("unsupported Minecraft loader kind")
	}
	return nil
}

func (j Java) Validate() error {
	if j.MajorVersion < 8 || j.MajorVersion > 99 {
		return errors.New("Java major version is outside the supported range")
	}
	switch j.Source {
	case RuntimeManaged:
		if j.HomePath != fmt.Sprintf("runtime/java-%d", j.MajorVersion) {
			return errors.New("managed Java home must use the canonical profile-relative path")
		}
	case RuntimeSystem:
		if j.HomePath != "" {
			return errors.New("system Java is resolved by major version and cannot store an absolute path")
		}
	default:
		return errors.New("unsupported Java runtime source")
	}
	return nil
}

func ValidateName(name string) error {
	if !utf8.ValidString(name) || name == "" || strings.TrimSpace(name) != name || len(name) > 256 || utf8.RuneCountInString(name) > 80 {
		return errors.New("instance name must be 1-80 characters with no surrounding whitespace")
	}
	for _, r := range name {
		if unicode.IsControl(r) || r == '/' || r == '\\' {
			return errors.New("instance name contains a control character or path separator")
		}
	}
	return nil
}

func ValidateID(id string) error {
	if !idPattern.MatchString(id) {
		return errors.New("instance ID must be 32 lowercase hexadecimal characters")
	}
	return nil
}

func ValidateRelativePath(value string) error {
	if value == "" || strings.ContainsAny(value, "\\:\x00") || strings.HasPrefix(value, "/") ||
		path.Clean(value) != value || value == "." || value == ".." || strings.HasPrefix(value, "../") {
		return errors.New("path must be a canonical relative path without traversal")
	}
	for _, component := range strings.Split(value, "/") {
		if component == "" || component == "." || component == ".." {
			return errors.New("path contains an invalid component")
		}
	}
	return nil
}

func pathsFor(j Java) Paths {
	paths := Paths{
		Game: "game", Worlds: "game/saves", Mods: "game/mods", Config: "game/config",
		ResourcePacks: "game/resourcepacks", ShaderPacks: "game/shaderpacks",
		Screenshots: "game/screenshots", Logs: "game/logs", Runtime: "runtime",
	}
	if j.Source == RuntimeManaged {
		paths.Runtime = fmt.Sprintf("runtime/java-%d", j.MajorVersion)
	}
	return paths
}

func validMigrationSource(source MigrationSource) bool {
	switch source {
	case MigrationHomeOS, MigrationPrism, MigrationModrinth, MigrationATLauncher, MigrationHMCL, MigrationXMCL:
		return true
	default:
		return false
	}
}
