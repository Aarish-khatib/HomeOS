package navidrometransfer

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

const metadataFilename = "homeos-playlists.json"

type Track struct {
	Title    string `json:"title"`
	Artist   string `json:"artist,omitempty"`
	Album    string `json:"album,omitempty"`
	Duration int    `json:"duration,omitempty"`
	Path     string `json:"path"`
}

type ImportedPlaylist struct {
	Name   string  `json:"name"`
	Tracks []Track `json:"tracks"`
}

type archiveMetadata struct {
	SchemaVersion int             `json:"schemaVersion"`
	Playlists     []metadataEntry `json:"playlists"`
}

type metadataEntry struct {
	File   string  `json:"file"`
	Name   string  `json:"name"`
	Tracks []Track `json:"tracks"`
}

func BuildArchive(playlists []Playlist) ([]byte, error) {
	if len(playlists) == 0 || len(playlists) > maxPlaylists {
		return nil, ErrInvalidArchive
	}
	ordered := append([]Playlist(nil), playlists...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].ID < ordered[j].ID })
	metadata := archiveMetadata{SchemaVersion: 1, Playlists: make([]metadataEntry, 0, len(ordered))}
	var totalTracks int
	for index, playlist := range ordered {
		name := strings.TrimSpace(playlist.Name)
		if !validID(playlist.ID) || !validText(name, maxPlaylistNameBytes) {
			return nil, ErrInvalidArchive
		}
		if len(playlist.Entries) > maxTracksPerPlaylist {
			return nil, ErrInvalidArchive
		}
		totalTracks += len(playlist.Entries)
		if totalTracks > maxTracksPerTransfer {
			return nil, ErrInvalidArchive
		}
		file := fmt.Sprintf("playlists/%02d.m3u8", index+1)
		tracks := make([]Track, 0, len(playlist.Entries))
		var m3u strings.Builder
		m3u.WriteString("#EXTM3U\n")
		for _, song := range playlist.Entries {
			track := Track{Title: song.Title, Artist: song.Artist, Album: song.Album, Duration: song.Duration, Path: portablePath(song.Path)}
			if !validTrack(track) {
				return nil, ErrInvalidArchive
			}
			tracks = append(tracks, track)
			m3u.WriteString("#EXTINF:")
			m3u.WriteString(strconv.Itoa(track.Duration))
			m3u.WriteByte(',')
			m3u.WriteString(track.Artist)
			if track.Artist != "" {
				m3u.WriteString(" - ")
			}
			m3u.WriteString(track.Title)
			m3u.WriteByte('\n')
			m3u.WriteString(track.Path)
			m3u.WriteByte('\n')
		}
		if m3u.Len() > maxPlaylistBytes {
			return nil, ErrInvalidArchive
		}
		metadata.Playlists = append(metadata.Playlists, metadataEntry{File: file, Name: name, Tracks: tracks})
	}
	metadataBytes, err := json.Marshal(metadata)
	if err != nil || len(metadataBytes) > maxPlaylistBytes {
		return nil, ErrInvalidArchive
	}
	var archive bytes.Buffer
	writer := zip.NewWriter(&archive)
	if err := writeZipMember(writer, metadataFilename, metadataBytes); err != nil {
		return nil, err
	}
	for index, playlist := range ordered {
		var content strings.Builder
		content.WriteString("#EXTM3U\n")
		for _, song := range playlist.Entries {
			content.WriteString("#EXTINF:")
			content.WriteString(strconv.Itoa(song.Duration))
			content.WriteByte(',')
			content.WriteString(song.Artist)
			if song.Artist != "" {
				content.WriteString(" - ")
			}
			content.WriteString(song.Title)
			content.WriteByte('\n')
			content.WriteString(portablePath(song.Path))
			content.WriteByte('\n')
		}
		if err := writeZipMember(writer, fmt.Sprintf("playlists/%02d.m3u8", index+1), []byte(content.String())); err != nil {
			return nil, err
		}
	}
	if err := writer.Close(); err != nil || archive.Len() > MaxArchiveBytes {
		return nil, ErrInvalidArchive
	}
	return archive.Bytes(), nil
}

func ParseArchive(data []byte) ([]ImportedPlaylist, error) {
	if len(data) == 0 || len(data) > MaxArchiveBytes {
		return nil, ErrInvalidArchive
	}
	reader, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil || len(reader.File) == 0 || len(reader.File) > maxPlaylists+1 {
		return nil, ErrInvalidArchive
	}
	seen := make(map[string]struct{}, len(reader.File))
	files := make(map[string][]byte, len(reader.File))
	var expanded int64
	for _, file := range reader.File {
		name := file.Name
		if !validArchiveName(name) || file.FileInfo().IsDir() || file.Mode()&fs.ModeSymlink != 0 || file.Flags&1 != 0 || (file.Method != zip.Store && file.Method != zip.Deflate) {
			return nil, ErrInvalidArchive
		}
		key := normalizeText(name)
		if _, exists := seen[key]; exists {
			return nil, ErrInvalidArchive
		}
		seen[key] = struct{}{}
		if file.UncompressedSize64 > maxPlaylistBytes {
			return nil, ErrInvalidArchive
		}
		expanded += int64(file.UncompressedSize64)
		if expanded > maxExpandedBytes {
			return nil, ErrInvalidArchive
		}
		member, err := file.Open()
		if err != nil {
			return nil, ErrInvalidArchive
		}
		content, readErr := io.ReadAll(io.LimitReader(member, maxPlaylistBytes+1))
		closeErr := member.Close()
		if readErr != nil || closeErr != nil || len(content) > maxPlaylistBytes || !utf8.Valid(content) {
			return nil, ErrInvalidArchive
		}
		files[name] = content
	}
	metadataBytes, hasMetadata := files[metadataFilename]
	var metadata archiveMetadata
	if hasMetadata {
		if err := decodeMetadata(metadataBytes, &metadata); err != nil || metadata.SchemaVersion != 1 || len(metadata.Playlists) == 0 || len(metadata.Playlists) > maxPlaylists {
			return nil, ErrInvalidArchive
		}
	}
	playlistNames := make([]string, 0, maxPlaylists)
	for name := range files {
		if name == metadataFilename {
			continue
		}
		if !strings.EqualFold(path.Ext(name), ".m3u") && !strings.EqualFold(path.Ext(name), ".m3u8") {
			return nil, ErrInvalidArchive
		}
		playlistNames = append(playlistNames, name)
	}
	if len(playlistNames) == 0 || len(playlistNames) > maxPlaylists || (hasMetadata && len(playlistNames) != len(metadata.Playlists)) {
		return nil, ErrInvalidArchive
	}
	sort.Strings(playlistNames)
	metaByFile := make(map[string]metadataEntry, len(metadata.Playlists))
	for _, entry := range metadata.Playlists {
		if _, ok := files[entry.File]; !ok || entry.File == metadataFilename || !validText(entry.Name, maxPlaylistNameBytes) || len(entry.Tracks) > maxTracksPerPlaylist {
			return nil, ErrInvalidArchive
		}
		if _, exists := metaByFile[entry.File]; exists {
			return nil, ErrInvalidArchive
		}
		metaByFile[entry.File] = entry
	}
	result := make([]ImportedPlaylist, 0, len(playlistNames))
	totalTracks := 0
	for _, filename := range playlistNames {
		name := strings.TrimSuffix(path.Base(filename), path.Ext(filename))
		var expected []Track
		if hasMetadata {
			entry, ok := metaByFile[filename]
			if !ok {
				return nil, ErrInvalidArchive
			}
			name, expected = entry.Name, entry.Tracks
		}
		if !validText(name, maxPlaylistNameBytes) {
			return nil, ErrInvalidArchive
		}
		tracks, err := parseM3U(files[filename])
		if err != nil || (expected != nil && len(expected) != len(tracks)) {
			return nil, ErrInvalidArchive
		}
		if expected != nil {
			for index := range tracks {
				if !validTrack(expected[index]) || portablePath(expected[index].Path) != tracks[index].Path {
					return nil, ErrInvalidArchive
				}
				tracks[index] = expected[index]
			}
		}
		totalTracks += len(tracks)
		if totalTracks > maxTracksPerTransfer {
			return nil, ErrInvalidArchive
		}
		result = append(result, ImportedPlaylist{Name: name, Tracks: tracks})
	}
	return result, nil
}

func parseM3U(content []byte) ([]Track, error) {
	if len(content) == 0 || len(content) > maxPlaylistBytes || !utf8.Valid(content) {
		return nil, ErrInvalidArchive
	}
	lines := strings.Split(strings.ReplaceAll(string(content), "\r\n", "\n"), "\n")
	var tracks []Track
	var titleLine string
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || line == "#EXTM3U" {
			continue
		}
		if strings.HasPrefix(line, "#EXTINF:") {
			if titleLine != "" || len(line) > maxTrackFieldBytes+32 {
				return nil, ErrInvalidArchive
			}
			titleLine = strings.TrimPrefix(line, "#EXTINF:")
			continue
		}
		if strings.HasPrefix(line, "#") {
			return nil, ErrInvalidArchive
		}
		cleanPath := portablePath(line)
		if !validRelativePath(cleanPath) {
			return nil, ErrInvalidArchive
		}
		track := Track{Path: cleanPath}
		if titleLine != "" {
			durationText, display, ok := strings.Cut(titleLine, ",")
			if !ok {
				return nil, ErrInvalidArchive
			}
			duration, err := strconv.Atoi(durationText)
			if err != nil || duration < -1 || duration > maxTrackDurationSeconds || !validText(display, maxTrackFieldBytes) {
				return nil, ErrInvalidArchive
			}
			track.Duration = max(duration, 0)
			track.Artist, track.Title = parseDisplayTitle(display)
		}
		if track.Title == "" {
			track.Title = strings.TrimSuffix(path.Base(cleanPath), path.Ext(cleanPath))
		}
		if !validTrack(track) {
			return nil, ErrInvalidArchive
		}
		tracks = append(tracks, track)
		if len(tracks) > maxTracksPerPlaylist {
			return nil, ErrInvalidArchive
		}
		titleLine = ""
	}
	if titleLine != "" {
		return nil, ErrInvalidArchive
	}
	return tracks, nil
}

func parseDisplayTitle(value string) (artist, title string) {
	artist, title, ok := strings.Cut(value, " - ")
	if !ok || !validText(strings.TrimSpace(artist), maxTrackFieldBytes) {
		return "", value
	}
	return strings.TrimSpace(artist), strings.TrimSpace(title)
}

func writeZipMember(writer *zip.Writer, name string, content []byte) error {
	header := &zip.FileHeader{Name: name, Method: zip.Deflate}
	header.SetMode(0o600)
	header.SetModTime(time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC))
	file, err := writer.CreateHeader(header)
	if err != nil {
		return ErrInvalidArchive
	}
	if _, err := file.Write(content); err != nil {
		return ErrInvalidArchive
	}
	return nil
}

func decodeMetadata(raw []byte, out *archiveMetadata) error {
	if err := rejectDuplicateJSONKeys(raw); err != nil {
		return ErrInvalidArchive
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(out); err != nil {
		return errors.Join(ErrInvalidArchive, err)
	}
	if decoder.Decode(new(any)) != io.EOF {
		return ErrInvalidArchive
	}
	return nil
}

func rejectDuplicateJSONKeys(raw []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	var scanValue func() error
	scanValue = func() error {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		delimiter, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		switch delimiter {
		case '{':
			seen := make(map[string]struct{})
			for decoder.More() {
				keyToken, err := decoder.Token()
				if err != nil {
					return err
				}
				key, ok := keyToken.(string)
				if !ok {
					return ErrInvalidArchive
				}
				if _, exists := seen[key]; exists {
					return ErrInvalidArchive
				}
				seen[key] = struct{}{}
				if err := scanValue(); err != nil {
					return err
				}
			}
			closing, err := decoder.Token()
			if err != nil || closing != json.Delim('}') {
				return ErrInvalidArchive
			}
		case '[':
			for decoder.More() {
				if err := scanValue(); err != nil {
					return err
				}
			}
			closing, err := decoder.Token()
			if err != nil || closing != json.Delim(']') {
				return ErrInvalidArchive
			}
		default:
			return ErrInvalidArchive
		}
		return nil
	}
	if err := scanValue(); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return ErrInvalidArchive
	}
	return nil
}

func validArchiveName(name string) bool {
	if name == metadataFilename {
		return true
	}
	if name == "" || len(name) > 128 || strings.ContainsAny(name, "\\:\x00") || strings.HasPrefix(name, "/") || path.Clean(name) != name {
		return false
	}
	for _, part := range strings.Split(name, "/") {
		if part == "" || part == "." || part == ".." || hasControl(part) {
			return false
		}
	}
	if strings.Contains(name, "/") {
		return strings.HasPrefix(name, "playlists/") && strings.Count(name, "/") == 1
	}
	return strings.EqualFold(path.Ext(name), ".m3u") || strings.EqualFold(path.Ext(name), ".m3u8")
}

func validTrack(track Track) bool {
	return validText(track.Title, maxTrackFieldBytes) && (track.Artist == "" || validText(track.Artist, maxTrackFieldBytes)) &&
		(track.Album == "" || validText(track.Album, maxTrackFieldBytes)) && track.Duration >= 0 && track.Duration <= maxTrackDurationSeconds && validRelativePath(portablePath(track.Path))
}

func portablePath(value string) string {
	value = strings.TrimSpace(value)
	if strings.HasPrefix(value, "/") && !strings.HasPrefix(value, "//") {
		value = strings.TrimPrefix(value, "/")
	}
	return value
}

func normalizeText(value string) string {
	value = strings.ToLower(norm.NFKC.String(strings.TrimSpace(value)))
	return strings.Join(strings.Fields(value), " ")
}
