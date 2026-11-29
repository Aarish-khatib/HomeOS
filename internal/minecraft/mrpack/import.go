package mrpack

import (
	"archive/zip"
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"homeos/internal/manifest"
)

const (
	MaxArchiveBytes      = 1 << 30
	MaxExpandedBytes     = 2 << 30
	MaxEntryBytes        = 512 << 20
	MaxIndexBytes        = 1 << 20
	MaxArchiveEntries    = 20000
	MaxPackFiles         = 10000
	MaxDownloadURLs      = 16
	MaxOverrideFiles     = 10000
	MaxPathBytes         = 1024
	MaxNameBytes         = 256
	MaxSummaryBytes      = 2048
	MaxDownloadURLLength = 4096
)

var hashPattern = regexp.MustCompile(`^[0-9a-fA-F]+$`)

type Side string

const (
	Client Side = "client"
	Server Side = "server"
)

type Environment struct {
	Client string `json:"client,omitempty"`
	Server string `json:"server,omitempty"`
}

type File struct {
	Path      string            `json:"path"`
	Hashes    map[string]string `json:"hashes"`
	Env       Environment       `json:"env,omitempty"`
	Downloads []string          `json:"downloads"`
	FileSize  int64             `json:"fileSize"`
	Optional  bool              `json:"optional,omitempty"`
}

type Override struct {
	Path   string `json:"path"`
	Layer  string `json:"layer"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

type Pack struct {
	FormatVersion int               `json:"formatVersion"`
	Game          string            `json:"game"`
	VersionID     string            `json:"versionId"`
	Name          string            `json:"name"`
	Summary       string            `json:"summary,omitempty"`
	Dependencies  map[string]string `json:"dependencies"`
	Files         []File            `json:"files"`
	Overrides     []Override        `json:"overrides"`
}

// SelectFiles returns all required files and only the optional files whose
// exact relative paths were selected by the caller. Selection is deliberately
// performed after side filtering so client/server-only files cannot leak into
// the opposite profile.
func SelectFiles(pack Pack, selectedOptionalPaths []string) ([]File, error) {
	if len(pack.Files) > MaxPackFiles || len(selectedOptionalPaths) > MaxPackFiles {
		return nil, errors.New("Modrinth file selection exceeds the supported limit")
	}
	optional := make(map[string]string, len(pack.Files))
	seenPackFiles := make(map[string]struct{}, len(pack.Files))
	for _, file := range pack.Files {
		clean, err := validateRelativePath(file.Path)
		if err != nil || clean != file.Path {
			return nil, fmt.Errorf("Modrinth pack contains an invalid selected-file path %q", file.Path)
		}
		key := strings.ToLower(clean)
		if _, exists := seenPackFiles[key]; exists {
			return nil, fmt.Errorf("Modrinth pack repeats selected-file path %q", clean)
		}
		seenPackFiles[key] = struct{}{}
		if file.Optional {
			optional[key] = file.Path
		}
	}
	selected := make(map[string]struct{}, len(selectedOptionalPaths))
	for _, path := range selectedOptionalPaths {
		clean, err := validateRelativePath(path)
		if err != nil || clean != path {
			return nil, fmt.Errorf("selected optional Modrinth path %q is invalid", path)
		}
		key := strings.ToLower(clean)
		if _, exists := selected[key]; exists {
			return nil, fmt.Errorf("selected optional Modrinth path %q is duplicated", clean)
		}
		expected, exists := optional[key]
		if !exists || clean != expected {
			return nil, fmt.Errorf("selected Modrinth path %q is not an optional file for this side", clean)
		}
		selected[key] = struct{}{}
	}
	result := make([]File, 0, len(pack.Files))
	for _, file := range pack.Files {
		if !file.Optional {
			result = append(result, file)
			continue
		}
		if _, include := selected[strings.ToLower(file.Path)]; include {
			result = append(result, file)
		}
	}
	return result, nil
}

type index struct {
	FormatVersion int               `json:"formatVersion"`
	Game          string            `json:"game"`
	VersionID     string            `json:"versionId"`
	Name          string            `json:"name"`
	Summary       string            `json:"summary,omitempty"`
	Files         []indexFile       `json:"files"`
	Dependencies  map[string]string `json:"dependencies"`
}

type indexFile struct {
	Path      string            `json:"path"`
	Hashes    map[string]string `json:"hashes"`
	Env       Environment       `json:"env,omitempty"`
	Downloads []string          `json:"downloads"`
	FileSize  int64             `json:"fileSize"`
}

// Inspect validates an untrusted Modrinth pack archive without extracting files or
// contacting providers. Returned paths are normalized slash-separated relative paths.
func Inspect(reader io.ReaderAt, archiveSize int64, side Side) (Pack, error) {
	if reader == nil || archiveSize <= 0 || archiveSize > MaxArchiveBytes {
		return Pack{}, errors.New("Modrinth archive size is outside the supported range")
	}
	if side != Client && side != Server {
		return Pack{}, errors.New("target side must be client or server")
	}
	archive, err := zip.NewReader(reader, archiveSize)
	if err != nil {
		return Pack{}, fmt.Errorf("open Modrinth ZIP archive: %w", err)
	}
	if len(archive.File) == 0 || len(archive.File) > MaxArchiveEntries {
		return Pack{}, errors.New("Modrinth archive entry count is outside the supported range")
	}
	var indexBytes []byte
	entries := make(map[string]struct{}, len(archive.File))
	archivePaths := make(map[string]bool, len(archive.File))
	var expandedBytes int64
	for _, file := range archive.File {
		name, isDirectory, err := validateArchiveName(file.Name)
		if err != nil {
			return Pack{}, fmt.Errorf("invalid archive entry: %w", err)
		}
		if _, exists := entries[name]; exists {
			return Pack{}, fmt.Errorf("archive contains duplicate path %q", name)
		}
		entries[name] = struct{}{}
		if err := addPortablePath(archivePaths, name, isDirectory); err != nil {
			return Pack{}, fmt.Errorf("archive path %q is not portable: %w", name, err)
		}
		mode := file.Mode()
		if mode&os.ModeSymlink != 0 || mode&(os.ModeDevice|os.ModeNamedPipe|os.ModeSocket|os.ModeCharDevice) != 0 ||
			isDirectory && mode.Type() != 0 && !mode.IsDir() || !isDirectory && mode.IsDir() {
			return Pack{}, fmt.Errorf("archive entry %q has an unsupported file type", name)
		}
		if file.UncompressedSize64 > MaxEntryBytes {
			return Pack{}, fmt.Errorf("archive entry %q exceeds the per-file size limit", name)
		}
		if file.UncompressedSize64 > uint64(MaxExpandedBytes-expandedBytes) {
			return Pack{}, errors.New("expanded archive exceeds the total size limit")
		}
		expandedBytes += int64(file.UncompressedSize64)
		if err := validateArchiveLocation(name, isDirectory); err != nil {
			return Pack{}, err
		}
		captureIndex := name == "modrinth.index.json"
		if captureIndex && file.UncompressedSize64 > MaxIndexBytes {
			return Pack{}, errors.New("modrinth.index.json exceeds the metadata size limit")
		}
		contents, err := inspectEntry(file, isDirectory, captureIndex)
		if err != nil {
			return Pack{}, fmt.Errorf("read archive entry %q: %w", name, err)
		}
		if name == "modrinth.index.json" {
			if isDirectory || len(contents) == 0 || len(contents) > MaxIndexBytes {
				return Pack{}, errors.New("modrinth.index.json is empty or too large")
			}
			indexBytes = contents
		}
	}
	if len(indexBytes) == 0 {
		return Pack{}, errors.New("Modrinth archive is missing modrinth.index.json")
	}
	packIndex, err := parseIndex(indexBytes)
	if err != nil {
		return Pack{}, err
	}
	result := Pack{
		FormatVersion: packIndex.FormatVersion,
		Game:          packIndex.Game,
		VersionID:     packIndex.VersionID,
		Name:          packIndex.Name,
		Summary:       packIndex.Summary,
		Dependencies:  packIndex.Dependencies,
		Files:         make([]File, 0, len(packIndex.Files)),
		Overrides:     make([]Override, 0),
	}
	seenFilePaths := make(map[string]struct{}, len(packIndex.Files))
	fileDestinations := make(map[string]bool)
	for _, entry := range packIndex.Files {
		file, include, err := validateIndexFile(entry, side)
		if err != nil {
			return Pack{}, err
		}
		if include {
			key := strings.ToLower(file.Path)
			if _, exists := seenFilePaths[key]; exists {
				return Pack{}, fmt.Errorf("Modrinth pack repeats destination path %q", file.Path)
			}
			if err := addPortablePath(fileDestinations, file.Path, false); err != nil {
				return Pack{}, fmt.Errorf("Modrinth destination %q is not portable: %w", file.Path, err)
			}
			seenFilePaths[key] = struct{}{}
			result.Files = append(result.Files, file)
		}
	}
	if len(result.Files) > MaxPackFiles {
		return Pack{}, errors.New("Modrinth pack file count exceeds the supported limit")
	}
	seenOverrides := make(map[string]struct{})
	for _, file := range archive.File {
		name, isDirectory, err := validateArchiveName(file.Name)
		if err != nil || isDirectory {
			continue
		}
		for _, root := range []struct{ prefix, layer string }{
			{"overrides/", "common"},
			{"server-overrides/", "server"},
			{"client-overrides/", "client"},
		} {
			if !strings.HasPrefix(name, root.prefix) || len(name) == len(root.prefix) {
				continue
			}
			if root.layer != "common" && root.layer != string(side) {
				break
			}
			overridePath := strings.TrimPrefix(name, root.prefix)
			key := strings.ToLower(overridePath)
			if _, exists := seenFilePaths[key]; exists {
				return Pack{}, fmt.Errorf("override path %q collides with a downloaded file", overridePath)
			}
			layerKey := root.layer + "\x00" + key
			if _, exists := seenOverrides[layerKey]; exists {
				return Pack{}, fmt.Errorf("override layer %q repeats path %q", root.layer, overridePath)
			}
			if existingFile, exists := fileDestinations[key]; !exists || !existingFile {
				if err := addPortablePath(fileDestinations, overridePath, false); err != nil {
					return Pack{}, fmt.Errorf("override destination %q is not portable: %w", overridePath, err)
				}
			}
			seenOverrides[layerKey] = struct{}{}
			digest, err := digestArchiveEntry(file)
			if err != nil {
				return Pack{}, fmt.Errorf("hash Modrinth override %q: %w", overridePath, err)
			}
			result.Overrides = append(result.Overrides, Override{Path: overridePath, Layer: root.layer, Size: int64(file.UncompressedSize64), SHA256: digest})
			break
		}
	}
	if len(result.Overrides) > MaxOverrideFiles {
		return Pack{}, errors.New("Modrinth pack override count exceeds the supported limit")
	}
	sort.Slice(result.Overrides, func(i, j int) bool {
		left, right := result.Overrides[i], result.Overrides[j]
		if left.Layer != right.Layer {
			return left.Layer == "common"
		}
		return left.Path < right.Path
	})
	return result, nil
}

func digestArchiveEntry(file *zip.File) (string, error) {
	reader, err := file.Open()
	if err != nil {
		return "", err
	}
	defer reader.Close()
	hasher := sha256.New()
	limit := int64(file.UncompressedSize64)
	read, err := io.Copy(hasher, io.LimitReader(reader, limit+1))
	if err != nil {
		return "", err
	}
	if read != limit {
		return "", errors.New("archive entry size does not match its ZIP header")
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

func parseIndex(raw []byte) (index, error) {
	if err := manifest.ValidateJSON(raw); err != nil {
		return index{}, fmt.Errorf("Modrinth index JSON is invalid: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var result index
	if err := decoder.Decode(&result); err != nil {
		return index{}, fmt.Errorf("decode Modrinth index: %w", err)
	}
	if result.FormatVersion != 1 || result.Game != "minecraft" {
		return index{}, errors.New("unsupported Modrinth format version or game")
	}
	if !boundedText(result.VersionID, 128, true) || !boundedText(result.Name, MaxNameBytes, true) || !boundedText(result.Summary, MaxSummaryBytes, false) {
		return index{}, errors.New("Modrinth pack name, version ID, or summary is invalid")
	}
	if len(result.Files) > MaxPackFiles || len(result.Dependencies) == 0 || len(result.Dependencies) > 8 {
		return index{}, errors.New("Modrinth pack dependency or file count is outside the supported range")
	}
	if _, exists := result.Dependencies["minecraft"]; !exists || result.Dependencies["minecraft"] == "" {
		return index{}, errors.New("Modrinth pack must declare a Minecraft version")
	}
	loaderCount := 0
	for dependency, version := range result.Dependencies {
		if !boundedText(dependency, 32, true) || !boundedText(version, 128, true) {
			return index{}, errors.New("Modrinth dependency ID or version is invalid")
		}
		switch dependency {
		case "minecraft":
		case "forge", "neoforge", "fabric-loader", "quilt-loader":
			loaderCount++
		default:
			return index{}, fmt.Errorf("unsupported Modrinth dependency %q", dependency)
		}
	}
	if loaderCount > 1 {
		return index{}, errors.New("Modrinth pack declares conflicting loader dependencies")
	}
	return result, nil
}

func validateIndexFile(entry indexFile, side Side) (File, bool, error) {
	cleanPath, err := validateRelativePath(entry.Path)
	if err != nil {
		return File{}, false, fmt.Errorf("invalid Modrinth file path: %w", err)
	}
	if len(entry.Hashes["sha1"]) != sha1.Size*2 || !hashPattern.MatchString(entry.Hashes["sha1"]) ||
		len(entry.Hashes["sha512"]) != sha512.Size*2 || !hashPattern.MatchString(entry.Hashes["sha512"]) {
		return File{}, false, fmt.Errorf("Modrinth file %q requires valid SHA-1 and SHA-512 hashes", cleanPath)
	}
	if entry.FileSize <= 0 || entry.FileSize > MaxEntryBytes || len(entry.Downloads) == 0 || len(entry.Downloads) > MaxDownloadURLs {
		return File{}, false, fmt.Errorf("Modrinth file %q has invalid size or download count", cleanPath)
	}
	for _, download := range entry.Downloads {
		if err := validateDownloadURL(download); err != nil {
			return File{}, false, fmt.Errorf("Modrinth file %q: %w", cleanPath, err)
		}
	}
	if !validEnvironment(entry.Env.Client) || !validEnvironment(entry.Env.Server) {
		return File{}, false, fmt.Errorf("Modrinth file %q has invalid environment metadata", cleanPath)
	}
	environment := entry.Env.Client
	if side == Server {
		environment = entry.Env.Server
	}
	if environment == "unsupported" {
		return File{}, false, nil
	}
	return File{Path: cleanPath, Hashes: entry.Hashes, Env: entry.Env, Downloads: entry.Downloads, FileSize: entry.FileSize, Optional: environment == "optional"}, true, nil
}

func validateArchiveName(name string) (string, bool, error) {
	if name == "" || len(name) > MaxPathBytes || !utf8.ValidString(name) || strings.ContainsAny(name, "\\\x00:") || strings.HasPrefix(name, "/") || strings.HasPrefix(name, "~") {
		return "", false, errors.New("archive path is absolute or invalid")
	}
	isDirectory := strings.HasSuffix(name, "/")
	clean := strings.TrimSuffix(name, "/")
	if clean == "" || path.Clean(clean) != clean || clean == "." || strings.HasPrefix(clean, "../") {
		return "", false, errors.New("archive path traversal is not allowed")
	}
	for _, part := range strings.Split(clean, "/") {
		if part == "" || part == "." || part == ".." || strings.Contains(part, "\x00") {
			return "", false, errors.New("archive path contains an invalid component")
		}
		if err := validatePortableComponent(part); err != nil {
			return "", false, err
		}
	}
	if len(clean) >= 2 && ((clean[0] >= 'A' && clean[0] <= 'Z') || (clean[0] >= 'a' && clean[0] <= 'z')) && clean[1] == ':' {
		return "", false, errors.New("archive path contains a drive prefix")
	}
	return clean, isDirectory, nil
}

// addPortablePath reserves a file or directory in a case-insensitive namespace.
// This rejects paths that are distinct on Linux but collide on Windows or
// default case-insensitive macOS filesystems, including file/parent conflicts.
func addPortablePath(paths map[string]bool, value string, isDirectory bool) error {
	key := strings.ToLower(strings.TrimSuffix(value, "/"))
	if existingIsFile, exists := paths[key]; exists {
		if isDirectory || !existingIsFile {
			return errors.New("a file and directory use the same path")
		}
		return errors.New("path is duplicated with different letter casing")
	}
	for parent := path.Dir(key); parent != "."; parent = path.Dir(parent) {
		if parentIsFile, exists := paths[parent]; exists && parentIsFile {
			return errors.New("a file path is also used as a parent directory")
		}
	}
	if !isDirectory {
		prefix := key + "/"
		for existing := range paths {
			if strings.HasPrefix(existing, prefix) {
				return errors.New("a file path conflicts with an existing child path")
			}
		}
	}
	paths[key] = !isDirectory
	return nil
}

func validatePortableComponent(component string) error {
	if strings.HasSuffix(component, ".") || strings.HasSuffix(component, " ") {
		return errors.New("path component ends with a dot or space")
	}
	for _, char := range component {
		if char < 0x20 || strings.ContainsRune(`<>:"|?*`, char) {
			return errors.New("path component contains a character unsupported on common platforms")
		}
	}
	base, _, _ := strings.Cut(component, ".")
	base = strings.ToUpper(base)
	switch base {
	case "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
		return errors.New("path component is a reserved device name on Windows")
	}
	return nil
}

func validateArchiveLocation(name string, isDirectory bool) error {
	if name == "modrinth.index.json" || isDirectory && (name == "overrides" || name == "server-overrides" || name == "client-overrides") ||
		strings.HasPrefix(name, "overrides/") || strings.HasPrefix(name, "server-overrides/") || strings.HasPrefix(name, "client-overrides/") {
		return nil
	}
	return fmt.Errorf("archive entry %q is outside the index and supported override folders", name)
}

func inspectEntry(file *zip.File, isDirectory, capture bool) ([]byte, error) {
	reader, err := file.Open()
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	if isDirectory {
		var one [1]byte
		count, err := reader.Read(one[:])
		if count != 0 || err != io.EOF {
			return nil, errors.New("directory entry contains data")
		}
		return nil, nil
	}
	limit := int64(file.UncompressedSize64)
	if capture {
		contents, err := io.ReadAll(io.LimitReader(reader, limit+1))
		if err != nil {
			return nil, err
		}
		if int64(len(contents)) != limit {
			return nil, errors.New("archive entry size does not match its ZIP header")
		}
		return contents, nil
	}
	read, err := io.Copy(io.Discard, io.LimitReader(reader, limit+1))
	if err != nil {
		return nil, err
	}
	if read != limit {
		return nil, errors.New("archive entry size does not match its ZIP header")
	}
	return nil, nil
}

func validateRelativePath(value string) (string, error) {
	clean, isDirectory, err := validateArchiveName(value)
	if err != nil || isDirectory {
		return "", errors.New("path must be a normalized relative file path")
	}
	return clean, nil
}

func validateDownloadURL(value string) error {
	if value == "" || len(value) > MaxDownloadURLLength || strings.ContainsAny(value, " \t\r\n") {
		return errors.New("download URL is empty, too long, or contains whitespace")
	}
	parsed, err := url.ParseRequestURI(value)
	if err != nil || !strings.EqualFold(parsed.Scheme, "https") || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" {
		return errors.New("download URL must be a valid HTTPS URL")
	}
	if parsed.Port() != "" && parsed.Port() != "443" {
		return errors.New("download URL must use the standard HTTPS port")
	}
	host := strings.ToLower(parsed.Hostname())
	switch host {
	case "cdn.modrinth.com", "github.com", "raw.githubusercontent.com", "gitlab.com":
		return nil
	default:
		return fmt.Errorf("download host %q is not approved", host)
	}
}

func validEnvironment(value string) bool {
	return value == "" || value == "required" || value == "optional" || value == "unsupported"
}

func boundedText(value string, maximum int, required bool) bool {
	if len(value) > maximum || required && strings.TrimSpace(value) == "" {
		return false
	}
	for _, character := range value {
		if character < 0x20 || character == 0x7f {
			return false
		}
	}
	return true
}
