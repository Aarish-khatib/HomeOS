package navidrometransfer

import (
	"errors"
	"path"
	"strings"
	"unicode"
	"unicode/utf8"
)

var ErrInvalidArchive = errors.New("invalid playlist archive")

const (
	MaxArchiveBytes         = 8 << 20
	maxExpandedBytes        = 32 << 20
	maxPlaylists            = 32
	maxPlaylistBytes        = 4 << 20
	maxTracksPerTransfer    = 500
	maxTracksPerPlaylist    = 500
	maxPlaylistNameBytes    = 256
	maxTrackFieldBytes      = 1024
	maxTrackDurationSeconds = 24 * 60 * 60
)

func validText(value string, limit int) bool {
	if value == "" || len(value) > limit || !utf8.ValidString(value) {
		return false
	}
	return !hasControl(value)
}

func hasControl(value string) bool {
	for _, r := range value {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func validID(value string) bool {
	if value == "" || len(value) > 128 {
		return false
	}
	for _, r := range value {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

func validRelativePath(value string) bool {
	if value == "" || len(value) > maxTrackFieldBytes || strings.ContainsAny(value, "\\:\x00") || strings.HasPrefix(value, "/") || hasControl(value) {
		return false
	}
	clean := path.Clean(value)
	if clean == "." || clean != value {
		return false
	}
	for _, part := range strings.Split(clean, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}
