package navidrometransfer

import (
	"archive/zip"
	"bytes"
	"errors"
	"testing"
)

func TestBuildArchiveIsDeterministicAndRoundTripsMetadata(t *testing.T) {
	input := []Playlist{{ID: "b", Name: "Later", Entries: []Song{{ID: "s2", Title: "Second", Artist: "Group", Album: "Album", Path: "/Group/Album/Second.mp3", Duration: 201}}},
		{ID: "a", Name: "Road Mix", Entries: []Song{{ID: "s1", Title: "First", Artist: "Band", Album: "Record", Path: "/Band/Record/First.mp3", Duration: 180}}}}
	first, err := BuildArchive(input)
	if err != nil {
		t.Fatal(err)
	}
	second, err := BuildArchive(input)
	if err != nil || !bytes.Equal(first, second) {
		t.Fatalf("BuildArchive() is not deterministic: err=%v", err)
	}
	playlists, err := ParseArchive(first)
	if err != nil || len(playlists) != 2 || playlists[0].Name != "Road Mix" || playlists[0].Tracks[0].Artist != "Band" || playlists[0].Tracks[0].Path != "Band/Record/First.mp3" {
		t.Fatalf("ParseArchive() = %#v, %v", playlists, err)
	}
}

func TestParseArchiveAcceptsExternalM3UAndDerivesBoundedMetadata(t *testing.T) {
	archive := makeZip(t, map[string][]byte{"Road Mix.m3u8": []byte("#EXTM3U\n#EXTINF:180,Band - First Song\nBand/Record/First.mp3\n")})
	playlists, err := ParseArchive(archive)
	if err != nil || len(playlists) != 1 || playlists[0].Name != "Road Mix" || len(playlists[0].Tracks) != 1 || playlists[0].Tracks[0].Artist != "Band" || playlists[0].Tracks[0].Title != "First Song" {
		t.Fatalf("ParseArchive(external) = %#v, %v", playlists, err)
	}
}

func TestParseArchiveRejectsUnsafeAndUnexpectedMembers(t *testing.T) {
	for name, files := range map[string]map[string][]byte{
		"traversal":        {"../escape.m3u": []byte("#EXTM3U\n")},
		"absolute":         {"/escape.m3u": []byte("#EXTM3U\n")},
		"unsupported file": {"notes.txt": []byte("hello")},
		"path traversal":   {"list.m3u": []byte("#EXTM3U\n../outside.mp3\n")},
		"windows path":     {"list.m3u": []byte("#EXTM3U\nC:\\music\\song.mp3\n")},
		"invalid UTF-8":    {"list.m3u": {0xff, 0xfe}},
		"empty bundle":     {},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseArchive(makeZip(t, files)); !errors.Is(err, ErrInvalidArchive) {
				t.Fatalf("ParseArchive() error = %v", err)
			}
		})
	}
}

func TestParseArchiveRejectsDuplicateNormalizedNamesAndMismatchedMetadata(t *testing.T) {
	duplicate := makeDuplicateZip(t)
	if _, err := ParseArchive(duplicate); !errors.Is(err, ErrInvalidArchive) {
		t.Fatalf("duplicate ZIP member error = %v", err)
	}
	metadata := []byte(`{"schemaVersion":1,"playlists":[{"file":"playlists/01.m3u8","name":"One","tracks":[{"title":"Track","path":"A/Track.mp3"}]}]}`)
	changed := []byte("#EXTM3U\n#EXTINF:0,Track\nA/Other.mp3\n")
	archive := makeZip(t, map[string][]byte{metadataFilename: metadata, "playlists/01.m3u8": changed})
	if _, err := ParseArchive(archive); !errors.Is(err, ErrInvalidArchive) {
		t.Fatalf("metadata/M3U path mismatch error = %v", err)
	}
}

func makeZip(t *testing.T, entries map[string][]byte) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := zip.NewWriter(&buffer)
	for name, body := range entries {
		member, err := writer.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := member.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func makeDuplicateZip(t *testing.T) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := zip.NewWriter(&buffer)
	for _, name := range []string{"Road.m3u", "road.M3U"} {
		member, err := writer.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = member.Write([]byte("#EXTM3U\n"))
	}
	_ = writer.Close()
	return buffer.Bytes()
}
