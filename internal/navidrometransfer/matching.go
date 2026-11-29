package navidrometransfer

import (
	"context"
	"errors"
	"strings"
)

var ErrNoMatches = errors.New("playlist transfer contains no safely matched tracks")

type PlaylistPreview struct {
	Name           string `json:"name"`
	Tracks         int    `json:"tracks"`
	Matched        int    `json:"matched"`
	Unmatched      int    `json:"unmatched"`
	Ambiguous      int    `json:"ambiguous"`
	Conflict       string `json:"conflictPolicy"`
	ConflictReason string `json:"conflictReason,omitempty"`
	Skipped        int    `json:"skipped"`
}

type Preview struct {
	PlaylistCount int               `json:"playlistCount"`
	TrackCount    int               `json:"trackCount"`
	Matched       int               `json:"matched"`
	Unmatched     int               `json:"unmatched"`
	Ambiguous     int               `json:"ambiguous"`
	Skipped       int               `json:"skippedTracks"`
	Conflict      string            `json:"conflictPolicy"`
	Playlists     []PlaylistPreview `json:"playlists"`
}

type ResolvedPlaylist struct {
	Name       string
	SongIDs    []string
	SkipReason string
}

type ResolvedPlan struct {
	Playlists []ResolvedPlaylist
}

func ResolveTracks(ctx context.Context, client *Client, credentials Credentials, imported []ImportedPlaylist, destination []Playlist) (Preview, ResolvedPlan, error) {
	if client == nil || !validCredentials(credentials) || len(imported) == 0 || len(imported) > maxPlaylists {
		return Preview{}, ResolvedPlan{}, ErrUpstream
	}
	conflicts := make(map[string]struct{}, len(destination))
	for _, playlist := range destination {
		if validText(playlist.Name, maxPlaylistNameBytes) {
			conflicts[normalizeText(playlist.Name)] = struct{}{}
		}
	}
	preview := Preview{PlaylistCount: len(imported), Conflict: "SKIP", Playlists: make([]PlaylistPreview, 0, len(imported))}
	plan := ResolvedPlan{Playlists: make([]ResolvedPlaylist, 0, len(imported))}
	seenBundleNames := make(map[string]struct{}, len(imported))
	for _, playlist := range imported {
		if !validText(playlist.Name, maxPlaylistNameBytes) || len(playlist.Tracks) > maxTracksPerPlaylist || preview.TrackCount+len(playlist.Tracks) > maxTracksPerTransfer {
			return Preview{}, ResolvedPlan{}, ErrInvalidArchive
		}
		detail := PlaylistPreview{Name: playlist.Name, Tracks: len(playlist.Tracks), Conflict: "SKIP"}
		resolved := ResolvedPlaylist{Name: playlist.Name}
		nameKey := normalizeText(playlist.Name)
		_, duplicateInBundle := seenBundleNames[nameKey]
		seenBundleNames[nameKey] = struct{}{}
		_, conflictsWithTarget := conflicts[nameKey]
		if duplicateInBundle || conflictsWithTarget {
			resolved.SkipReason = "name-conflict"
			if duplicateInBundle {
				detail.ConflictReason = "duplicate-in-bundle"
			} else {
				detail.ConflictReason = "existing-playlist"
			}
			detail.Matched = 0
			detail.Skipped = len(playlist.Tracks)
			preview.TrackCount += len(playlist.Tracks)
			preview.Skipped += len(playlist.Tracks)
			preview.Playlists = append(preview.Playlists, detail)
			plan.Playlists = append(plan.Playlists, resolved)
			continue
		}
		for _, track := range playlist.Tracks {
			if !validTrack(track) {
				return Preview{}, ResolvedPlan{}, ErrInvalidArchive
			}
			candidates, err := client.SearchSongs(ctx, credentials, track.Title)
			if err != nil {
				return Preview{}, ResolvedPlan{}, err
			}
			matches := exactTrackMatches(candidates, track)
			switch len(matches) {
			case 0:
				detail.Unmatched++
			case 1:
				detail.Matched++
				resolved.SongIDs = append(resolved.SongIDs, matches[0].ID)
			default:
				detail.Ambiguous++
			}
		}
		preview.TrackCount += detail.Tracks
		preview.Matched += detail.Matched
		preview.Unmatched += detail.Unmatched
		preview.Ambiguous += detail.Ambiguous
		preview.Playlists = append(preview.Playlists, detail)
		plan.Playlists = append(plan.Playlists, resolved)
	}
	if preview.Matched == 0 {
		return preview, ResolvedPlan{}, ErrNoMatches
	}
	return preview, plan, nil
}

func exactTrackMatches(candidates []Song, wanted Track) []Song {
	var matches []Song
	for _, candidate := range candidates {
		if normalizeText(candidate.Title) != normalizeText(wanted.Title) {
			continue
		}
		if wanted.Artist != "" && normalizeText(candidate.Artist) != normalizeText(wanted.Artist) {
			continue
		}
		if wanted.Album != "" && normalizeText(candidate.Album) != normalizeText(wanted.Album) {
			continue
		}
		matches = append(matches, candidate)
	}
	if len(candidates) == MaxSearchItems {
		// A full page can hide another exact match; treat one observed result as ambiguous.
		if len(matches) == 1 {
			return []Song{matches[0], {ID: matches[0].ID + "_overflow"}}
		}
	}
	return matches
}

func TracksForCommit(plan ResolvedPlan, preview Preview) []ResolvedPlaylist {
	result := make([]ResolvedPlaylist, 0, len(plan.Playlists))
	for index, playlist := range plan.Playlists {
		if index >= len(preview.Playlists) {
			break
		}
		if playlist.SkipReason == "" && len(playlist.SongIDs) > 0 {
			result = append(result, playlist)
		}
	}
	return result
}

func normalizedUsername(value string) string { return strings.ToLower(strings.TrimSpace(value)) }
