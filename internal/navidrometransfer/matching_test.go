package navidrometransfer

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
)

func TestResolveTracksRequiresExactMetadataAndReportsConflicts(t *testing.T) {
	client, err := NewClient("127.0.0.1", 4533, doerFunc(func(request *http.Request) (*http.Response, error) {
		_ = request.ParseForm()
		query := request.Form.Get("query")
		var songs []Song
		if query != "Missing" {
			songs = []Song{{ID: "dest-1", Title: query, Artist: "Band", Album: "Album"}, {ID: "other", Title: query, Artist: "Different", Album: "Album"}}
		}
		response := map[string]any{"subsonic-response": map[string]any{"status": "ok", "version": ProtocolVersion,
			"searchResult3": map[string]any{"song": songs}}}
		body, _ := json.Marshal(response)
		return jsonResponse(string(body)), nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	imported := []ImportedPlaylist{
		{Name: "New Mix", Tracks: []Track{{Title: "Song A", Artist: "Band", Album: "Album", Path: "Band/Album/SongA.mp3"}, {Title: "Missing", Artist: "Band", Album: "Album", Path: "Band/Album/Missing.mp3"}}},
		{Name: "Already Here", Tracks: []Track{{Title: "Song B", Artist: "Band", Album: "Album", Path: "Band/Album/SongB.mp3"}}},
	}
	preview, plan, err := ResolveTracks(context.Background(), client, Credentials{Username: "alice", Password: "secret"}, imported,
		[]Playlist{{Name: "already here"}})
	if err != nil {
		t.Fatal(err)
	}
	if preview.PlaylistCount != 2 || preview.TrackCount != 3 || preview.Matched != 1 || preview.Unmatched != 1 || preview.Skipped != 1 || preview.Ambiguous != 0 || preview.Conflict != "SKIP" {
		t.Fatalf("preview = %#v", preview)
	}
	if len(plan.Playlists) != 2 || len(plan.Playlists[0].SongIDs) != 1 || plan.Playlists[0].SongIDs[0] != "dest-1" || plan.Playlists[1].SkipReason != "name-conflict" {
		t.Fatalf("resolved plan = %#v", plan)
	}
}

func TestResolveTracksMarksDuplicatesAmbiguousAndRejectsNoSafeMatch(t *testing.T) {
	client, err := NewClient("127.0.0.1", 4533, doerFunc(func(request *http.Request) (*http.Response, error) {
		_ = request.ParseForm()
		query := request.Form.Get("query")
		response := map[string]any{"subsonic-response": map[string]any{"status": "ok", "version": ProtocolVersion,
			"searchResult3": map[string]any{"song": []Song{{ID: "one", Title: query, Artist: "Band", Album: "Record"}, {ID: "two", Title: query, Artist: "Band", Album: "Record"}}}}}
		body, _ := json.Marshal(response)
		return jsonResponse(string(body)), nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	playlist := []ImportedPlaylist{{Name: "Ambiguous", Tracks: []Track{{Title: "Track", Artist: "Band", Album: "Record", Path: "Artist/Record/Track.mp3"}}}}
	preview, plan, err := ResolveTracks(context.Background(), client, Credentials{Username: "alice", Password: "secret"}, playlist, nil)
	if !errors.Is(err, ErrNoMatches) || preview.Ambiguous != 1 || len(plan.Playlists) != 0 {
		t.Fatalf("all-ambiguous resolution = %#v, %#v, %v", preview, plan, err)
	}
}

func TestResolveTracksSkipsLaterDuplicatePlaylistNames(t *testing.T) {
	client, err := NewClient("127.0.0.1", 4533, doerFunc(func(request *http.Request) (*http.Response, error) {
		_ = request.ParseForm()
		query := request.Form.Get("query")
		response := map[string]any{"subsonic-response": map[string]any{"status": "ok", "version": ProtocolVersion,
			"searchResult3": map[string]any{"song": []Song{{ID: "dest-1", Title: query, Artist: "Band", Album: "Album"}}}}}
		body, _ := json.Marshal(response)
		return jsonResponse(string(body)), nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	imported := []ImportedPlaylist{
		{Name: "Road Mix", Tracks: []Track{{Title: "First", Artist: "Band", Album: "Album", Path: "Band/Album/First.mp3"}}},
		{Name: " road   mix ", Tracks: []Track{{Title: "Second", Artist: "Band", Album: "Album", Path: "Band/Album/Second.mp3"}}},
	}
	preview, plan, err := ResolveTracks(context.Background(), client, Credentials{Username: "alice", Password: "secret"}, imported, nil)
	if err != nil || preview.Matched != 1 || preview.Unmatched != 0 || preview.Skipped != 1 || len(plan.Playlists) != 2 {
		t.Fatalf("duplicate-name preview = %#v, plan=%#v, err=%v", preview, plan, err)
	}
	if plan.Playlists[0].SkipReason != "" || len(plan.Playlists[0].SongIDs) != 1 || plan.Playlists[1].SkipReason != "name-conflict" || preview.Playlists[1].ConflictReason != "duplicate-in-bundle" {
		t.Fatalf("duplicate-name resolution = %#v / %#v", preview.Playlists, plan.Playlists)
	}
}

func TestResolveTracksRejectsWeakExternalM3UMatches(t *testing.T) {
	client, err := NewClient("127.0.0.1", 4533, doerFunc(func(request *http.Request) (*http.Response, error) {
		_ = request.ParseForm()
		query := request.Form.Get("query")
		response := map[string]any{"subsonic-response": map[string]any{"status": "ok", "version": ProtocolVersion,
			"searchResult3": map[string]any{"song": []Song{{ID: "one", Title: query, Artist: "Band", Album: "Record"}, {ID: "two", Title: query, Artist: "Other", Album: "Record"}}}}}
		body, _ := json.Marshal(response)
		return jsonResponse(string(body)), nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	playlist := []ImportedPlaylist{{Name: "External", Tracks: []Track{{Title: "Track", Path: "Record/Track.mp3"}}}}
	preview, _, err := ResolveTracks(context.Background(), client, Credentials{Username: "alice", Password: "secret"}, playlist, nil)
	if !errors.Is(err, ErrNoMatches) || preview.Ambiguous != 1 {
		t.Fatalf("ambiguous title-only match = %#v, %v", preview, err)
	}
}
