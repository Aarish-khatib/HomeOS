// Package memostransfer contains strict, bounded validation for Memos' plain
// ZIP transfer archives. It deliberately does not extract or persist content.
package memostransfer

import (
	"archive/zip"
	"bytes"
	"errors"
	"io"
	"path"
	"strings"
)

const (
	MaxArchiveBytes          = 256 << 20
	MaxArchiveEntries        = 100_000
	MaxMemberUncompressed    = 64 << 20
	MaxTotalUncompressed     = 1 << 30
	MaxCompressionRatio      = 1000
	maxArchiveValidationRead = MaxTotalUncompressed
)

var ErrInvalidArchive = errors.New("invalid Memos transfer archive")

// ValidateArchive checks names, entry types, declared expansion bounds, and
// reads every regular member so truncated streams and CRC errors are rejected.
func ValidateArchive(data []byte) error {
	if len(data) == 0 || len(data) > MaxArchiveBytes {
		return ErrInvalidArchive
	}
	reader, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil || len(reader.File) == 0 || len(reader.File) > MaxArchiveEntries {
		return ErrInvalidArchive
	}
	seen := make(map[string]bool, len(reader.File))
	var total uint64
	for _, file := range reader.File {
		name := file.Name
		if !safeArchiveName(name) {
			return ErrInvalidArchive
		}
		canonical := strings.TrimSuffix(name, "/")
		isDirectory := file.FileInfo().IsDir()
		if _, ok := seen[canonical]; ok {
			return ErrInvalidArchive
		}
		for parent := path.Dir(canonical); parent != "."; parent = path.Dir(parent) {
			if parentIsDirectory, exists := seen[parent]; exists && !parentIsDirectory {
				return ErrInvalidArchive
			}
		}
		if !isDirectory {
			for existing := range seen {
				if strings.HasPrefix(existing, canonical+"/") {
					return ErrInvalidArchive
				}
			}
		}
		seen[canonical] = isDirectory
		mode := file.Mode()
		if !mode.IsRegular() && !mode.IsDir() {
			return ErrInvalidArchive
		}
		if file.UncompressedSize64 > MaxMemberUncompressed {
			return ErrInvalidArchive
		}
		if file.UncompressedSize64 > 0 {
			if file.CompressedSize64 == 0 || file.CompressedSize64 <= ^uint64(0)/MaxCompressionRatio &&
				file.UncompressedSize64 > file.CompressedSize64*MaxCompressionRatio {
				return ErrInvalidArchive
			}
		}
		if total > MaxTotalUncompressed-file.UncompressedSize64 {
			return ErrInvalidArchive
		}
		total += file.UncompressedSize64
		if file.FileInfo().IsDir() {
			if file.UncompressedSize64 != 0 {
				return ErrInvalidArchive
			}
			continue
		}
		body, err := file.Open()
		if err != nil {
			return ErrInvalidArchive
		}
		copied, copyErr := io.Copy(io.Discard, io.LimitReader(body, maxArchiveValidationRead+1))
		closeErr := body.Close()
		if copyErr != nil || closeErr != nil || uint64(copied) != file.UncompressedSize64 {
			return ErrInvalidArchive
		}
	}
	return nil
}

func safeArchiveName(name string) bool {
	if name == "" || strings.ContainsAny(name, "\\\x00") || strings.HasPrefix(name, "/") || path.IsAbs(name) {
		return false
	}
	trimmed := strings.TrimSuffix(name, "/")
	if trimmed == "" || path.Clean(trimmed) != trimmed || trimmed == "." || strings.HasPrefix(trimmed, "../") {
		return false
	}
	for _, part := range strings.Split(trimmed, "/") {
		if part == "" || part == "." || part == ".." || strings.Contains(part, ":") {
			return false
		}
	}
	return true
}
