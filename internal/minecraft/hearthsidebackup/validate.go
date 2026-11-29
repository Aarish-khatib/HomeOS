// Package hearthsidebackup validates the bounded tar.gz format produced by
// Hearthside before a caller is allowed to stage or publish its contents.
// Validation never extracts files or changes server/profile state.
package hearthsidebackup

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"path"
	"strings"
	"unicode/utf8"

	minecraftremote "homeos/internal/minecraft/remote"
)

const (
	maxArchiveEntries       = 100_000
	maxArchiveMemberBytes   = uint64(16 << 30)
	maxArchiveUnpackedBytes = uint64(64 << 30)
	maxExpansionRatio       = uint64(500)
	minExpansionAllowance   = uint64(64 << 20)
	maxProfileJSONBytes     = 4096
)

var ErrInvalidArchive = errors.New("Hearthside backup archive is invalid")

// Metadata describes the identity embedded in a validated Hearthside backup.
// It contains no server paths or file contents.
type Metadata struct {
	ProfileID   string `json:"profileId"`
	Family      string `json:"family"`
	GameVersion string `json:"gameVersion"`
}

// ValidateArchive checks a Hearthside-produced tar.gz stream against an
// expected transfer manifest whose signature and recipient binding were
// already authenticated by the caller. The reader must contain exactly
// compressedBytes bytes. It consumes the stream through the gzip checksum and
// rejects compressed trailing data. It never extracts files.
func ValidateArchive(reader io.Reader, compressedBytes uint64, manifest minecraftremote.TransferManifest) error {
	_, err := validateArchive(reader, compressedBytes, manifest)
	return err
}

func validateArchive(reader io.Reader, compressedBytes uint64, manifest minecraftremote.TransferManifest) (Metadata, error) {
	if reader == nil || minecraftremote.ValidateTransferManifest(manifest) != nil ||
		compressedBytes == 0 || compressedBytes > uint64(minecraftremote.MaxTransferArchiveBytes) || manifest.ArchiveBytes != compressedBytes {
		return Metadata{}, ErrInvalidArchive
	}

	limited := &io.LimitedReader{R: reader, N: int64(compressedBytes)}
	counted := &countingReader{reader: limited}
	buffered := bufio.NewReaderSize(counted, 32*1024)
	compressed, err := gzip.NewReader(buffered)
	if err != nil {
		return Metadata{}, ErrInvalidArchive
	}
	compressed.Multistream(false)
	defer compressed.Close()

	maxPayload := expansionLimit(manifest.ArchiveBytes)
	maxStream := maxPayload + uint64(maxArchiveEntries+4)*512
	bounded := &boundedReader{reader: compressed, max: maxStream}
	archive := newTarReader(bounded)
	metadata := Metadata{}
	paths := newPathIndex()
	entries := 0
	var payloadBytes uint64
	hasServerFile := false
	hasProfile := false
	hasEntrypoint := false

	for {
		header, nextErr := archive.next()
		if errors.Is(nextErr, io.EOF) {
			break
		}
		if nextErr != nil || header == nil {
			return Metadata{}, ErrInvalidArchive
		}
		entries++
		if entries > maxArchiveEntries {
			return Metadata{}, ErrInvalidArchive
		}
		name, isDir, isRegular, size, body, ok := normalizeMember(header)
		if !ok || size > maxArchiveMemberBytes || size > uint64(math.MaxInt64) {
			return Metadata{}, ErrInvalidArchive
		}
		if name == "profile.json" {
			if isDir || !isRegular || hasProfile || size > maxProfileJSONBytes {
				return Metadata{}, ErrInvalidArchive
			}
			data, readErr := io.ReadAll(io.LimitReader(body, int64(size)))
			if readErr != nil || uint64(len(data)) != size {
				return Metadata{}, ErrInvalidArchive
			}
			payloadBytes += size
			if payloadBytes > maxPayload {
				return Metadata{}, ErrInvalidArchive
			}
			parsed, parseErr := parseMetadata(data)
			if parseErr != nil || parsed.ProfileID != manifest.ProfileID || parsed.Family != manifest.SoftwareFamily ||
				parsed.GameVersion != manifest.GameVersion {
				return Metadata{}, ErrInvalidArchive
			}
			metadata = parsed
			hasProfile = true
		} else {
			if name == "server" && !isDir {
				return Metadata{}, ErrInvalidArchive
			}
			if strings.HasPrefix(name, "server/") && isRegular {
				hasServerFile = true
			}
			if manifest.Version == minecraftremote.TransferManifestVersion && name == "server/"+manifest.Entrypoint {
				if !isRegular || hasEntrypoint || size == 0 || size > maxPayload-payloadBytes {
					return Metadata{}, ErrInvalidArchive
				}
				digest := sha256.New()
				copied, copyErr := io.CopyN(digest, body, int64(size))
				if copyErr != nil || uint64(copied) != size || hex.EncodeToString(digest.Sum(nil)) != manifest.EntrypointSHA256 {
					return Metadata{}, ErrInvalidArchive
				}
				hasEntrypoint = true
				payloadBytes += size
			} else if !isDir {
				if size > maxPayload-payloadBytes {
					return Metadata{}, ErrInvalidArchive
				}
				payloadBytes += size
				if _, copyErr := io.CopyN(io.Discard, body, int64(size)); copyErr != nil {
					return Metadata{}, ErrInvalidArchive
				}
			} else if _, copyErr := io.CopyN(io.Discard, body, int64(size)); copyErr != nil {
				return Metadata{}, ErrInvalidArchive
			}
		}

		if !paths.add(name, isDir) {
			return Metadata{}, ErrInvalidArchive
		}
	}

	if !hasProfile || !paths.isDirectory("server") || !hasServerFile || !paths.validLayout() ||
		manifest.Version == minecraftremote.TransferManifestVersion && !hasEntrypoint {
		return Metadata{}, ErrInvalidArchive
	}

	// tar.Reader stops at its end marker. Drain the remainder so gzip's CRC is
	// checked, rejecting any nonzero bytes after the tar stream.
	var tail [32 * 1024]byte
	for {
		n, readErr := bounded.Read(tail[:])
		for _, value := range tail[:n] {
			if value != 0 {
				return Metadata{}, ErrInvalidArchive
			}
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return Metadata{}, ErrInvalidArchive
		}
	}
	if bounded.exceeded || bounded.count > maxStream {
		return Metadata{}, ErrInvalidArchive
	}
	if _, peekErr := buffered.Peek(1); !errors.Is(peekErr, io.EOF) {
		return Metadata{}, ErrInvalidArchive
	}
	if counted.count != compressedBytes || limited.N != 0 {
		return Metadata{}, ErrInvalidArchive
	}
	return metadata, nil
}

type memberHeader struct {
	name     string
	linkname string
	typeflag byte
	size     int64
	body     io.Reader
	sparse   bool
}

type tarStream interface {
	next() (*memberHeader, error)
}

// The adapter keeps archive/tar's Header type out of the package's API.
// Implemented in tar.go to keep format parsing isolated from validation.
func newTarReader(reader io.Reader) tarStream { return newTarStream(reader) }

func normalizeMember(header *memberHeader) (string, bool, bool, uint64, io.Reader, bool) {
	if header == nil || header.size < 0 || header.linkname != "" || header.sparse {
		return "", false, false, 0, nil, false
	}
	name := header.name
	isDir := header.typeflag == '5'
	isRegular := header.typeflag == '0' || header.typeflag == 0
	if isDir && strings.HasSuffix(name, "/") {
		name = strings.TrimSuffix(name, "/")
	}
	if !canonicalMemberName(name) || !(isDir || isRegular) {
		return "", false, false, 0, nil, false
	}
	if name == "profile.json" {
		if isDir || !isRegular {
			return "", false, false, 0, nil, false
		}
	} else if name != "server" && !strings.HasPrefix(name, "server/") {
		return "", false, false, 0, nil, false
	}
	if isDir && header.size != 0 {
		return "", false, false, 0, nil, false
	}
	return name, isDir, isRegular, uint64(header.size), header.body, true
}

func canonicalMemberName(name string) bool {
	if name == "" || !utf8.ValidString(name) || len(name) > 4096 || strings.ContainsAny(name, "\\\x00") || strings.HasPrefix(name, "/") || path.Clean(name) != name {
		return false
	}
	for _, part := range strings.Split(name, "/") {
		if part == "" || part == "." || part == ".." || len(part) > 255 {
			return false
		}
	}
	for _, character := range name {
		if character < 0x20 || character == 0x7f {
			return false
		}
	}
	return true
}

func parseMetadata(data []byte) (Metadata, error) {
	if !utf8.Valid(data) {
		return Metadata{}, ErrInvalidArchive
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	first, err := decoder.Token()
	if err != nil || first != json.Delim('{') {
		return Metadata{}, ErrInvalidArchive
	}
	values := make(map[string]json.RawMessage, 4)
	for decoder.More() {
		token, tokenErr := decoder.Token()
		key, ok := token.(string)
		if tokenErr != nil || !ok || key == "" {
			return Metadata{}, ErrInvalidArchive
		}
		if _, duplicate := values[key]; duplicate {
			return Metadata{}, ErrInvalidArchive
		}
		var value json.RawMessage
		if decoder.Decode(&value) != nil {
			return Metadata{}, ErrInvalidArchive
		}
		values[key] = value
	}
	if _, err = decoder.Token(); err != nil {
		return Metadata{}, ErrInvalidArchive
	}
	if _, err = decoder.Token(); !errors.Is(err, io.EOF) || len(values) != 4 {
		return Metadata{}, ErrInvalidArchive
	}
	for key := range values {
		if key != "profile_id" && key != "family" && key != "game_version" && key != "private_tunnel_tokens_excluded" {
			return Metadata{}, ErrInvalidArchive
		}
	}
	var parsed struct {
		ProfileID      string `json:"profile_id"`
		Family         string `json:"family"`
		GameVersion    string `json:"game_version"`
		TokensExcluded string `json:"private_tunnel_tokens_excluded"`
	}
	if json.Unmarshal(data, &parsed) != nil || parsed.ProfileID == "" || parsed.Family == "" ||
		parsed.GameVersion == "" || parsed.TokensExcluded != "true" {
		return Metadata{}, ErrInvalidArchive
	}
	return Metadata{ProfileID: parsed.ProfileID, Family: parsed.Family, GameVersion: parsed.GameVersion}, nil
}

func expansionLimit(archiveBytes uint64) uint64 {
	limit := maxArchiveUnpackedBytes
	if archiveBytes <= math.MaxUint64/maxExpansionRatio {
		limit = archiveBytes * maxExpansionRatio
	}
	if limit < minExpansionAllowance {
		limit = minExpansionAllowance
	}
	if limit > maxArchiveUnpackedBytes {
		limit = maxArchiveUnpackedBytes
	}
	return limit
}

type countingReader struct {
	reader io.Reader
	count  uint64
}

func (r *countingReader) Read(buffer []byte) (int, error) {
	n, err := r.reader.Read(buffer)
	r.count += uint64(n)
	return n, err
}

type boundedReader struct {
	reader   io.Reader
	max      uint64
	count    uint64
	exceeded bool
}

func (r *boundedReader) Read(buffer []byte) (int, error) {
	remaining := r.max - r.count
	if remaining == 0 {
		var probe [1]byte
		n, err := r.reader.Read(probe[:])
		if n > 0 {
			r.exceeded = true
			return 0, ErrInvalidArchive
		}
		return 0, err
	}
	if uint64(len(buffer)) > remaining {
		buffer = buffer[:remaining]
	}
	n, err := r.reader.Read(buffer)
	r.count += uint64(n)
	return n, err
}
