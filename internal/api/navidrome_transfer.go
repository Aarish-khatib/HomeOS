package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"homeos/internal/authz"
	"homeos/internal/navidrometransfer"
)

const (
	navidromeAppID        = "navidrome"
	navidromeVersion      = "0.64.2"
	navidromePort         = 4533
	navidromeImage        = "ghcr.io/navidrome/navidrome@sha256:38dc2727bfcfd5ede290f8ada114fc90368146f265ae4701ddddbcbe2a44ee52"
	navidromeRequestLimit = 16 << 10
	navidromeFormOverhead = 64 << 10
	navidromeTimeout      = 5 * time.Minute
)

type navidromeCredentials struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type navidromeImportForm struct {
	Username string
	Password string
	Archive  []byte
}

type navidromePreviewRequest struct {
	Username      string `json:"username"`
	Password      string `json:"password"`
	PreviewDigest string `json:"previewDigest"`
	Confirm       bool   `json:"confirm"`
}

type navidromePreviewResponse struct {
	PreviewID string                    `json:"previewId"`
	Digest    string                    `json:"previewDigest"`
	ExpiresAt time.Time                 `json:"expiresAt"`
	Preview   navidrometransfer.Preview `json:"preview"`
	Conflict  string                    `json:"conflictPolicy"`
}

type navidromeCommitResponse struct {
	Outcome         string                    `json:"outcome"`
	Created         int                       `json:"created"`
	Skipped         int                       `json:"skipped"`
	Failed          int                       `json:"failed"`
	UnmatchedTracks int                       `json:"unmatchedTracks"`
	AmbiguousTracks int                       `json:"ambiguousTracks"`
	Unknown         bool                      `json:"unknown"`
	Playlists       []navidromePlaylistCommit `json:"playlists"`
}

type navidromePlaylistCommit struct {
	Name      string `json:"name"`
	Outcome   string `json:"outcome"`
	Matched   int    `json:"matched"`
	Unmatched int    `json:"unmatched"`
	Ambiguous int    `json:"ambiguous"`
}

func (s *Server) exportNavidromePlaylists(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	r.Body = http.MaxBytesReader(w, r.Body, navidromeRequestLimit)
	session, device, ok := s.authorizeStreamingRequest(w, r, navidromeAppID, authz.Operate)
	if !ok {
		return
	}
	credentials, ok := readNavidromeJSON[navidromeCredentials](w, r, "navidrome_request_too_large")
	if !ok || !validNavidromeCredentials(credentials) {
		if ok {
			writeError(w, http.StatusBadRequest, "invalid_navidrome_credentials", "A valid Navidrome account is required")
		}
		return
	}
	if !s.acquireNavidromeSlot(w) {
		return
	}
	defer func() { <-s.navidromeSlots }()
	client, _, err := s.navidromeTransferClient(r.Context())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "navidrome_transfer_unavailable", "The installed Navidrome service is unavailable")
		return
	}
	if err := s.recordAPIAction(r.Context(), r, session, device, "navidrome.playlists.export", navidromeAppID, "success"); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "Playlist export could not be audited")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), navidromeTimeout)
	defer cancel()
	if err := client.Ping(ctx, navidromeCredentialsForClient(credentials)); err != nil {
		writeError(w, http.StatusBadGateway, "navidrome_authentication_failed", "Navidrome could not authenticate this account")
		return
	}
	playlists, err := client.ListPlaylists(ctx, navidromeCredentialsForClient(credentials))
	if err != nil {
		writeError(w, http.StatusBadGateway, "navidrome_export_failed", "Navidrome could not provide the playlists")
		return
	}
	full := make([]navidrometransfer.Playlist, 0, len(playlists))
	for _, playlist := range playlists {
		value, err := client.GetPlaylist(ctx, navidromeCredentialsForClient(credentials), playlist.ID)
		if err != nil {
			writeError(w, http.StatusBadGateway, "navidrome_export_failed", "Navidrome could not provide a complete playlist export")
			return
		}
		full = append(full, value)
	}
	archive, err := navidrometransfer.BuildArchive(full)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "navidrome_export_invalid", "The playlists exceed supported transfer limits")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="navidrome-playlists.zip"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Length", strconv.Itoa(len(archive)))
	_, _ = w.Write(archive)
}

func (s *Server) previewNavidromePlaylistImport(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	maxWire := int64(navidrometransfer.MaxArchiveBytes + navidromeFormOverhead)
	r.Body = http.MaxBytesReader(w, r.Body, maxWire)
	session, device, ok := s.authorizeStreamingRequest(w, r, navidromeAppID, authz.Operate)
	if !ok {
		return
	}
	if !s.acquireNavidromeSlot(w) {
		return
	}
	defer func() { <-s.navidromeSlots }()
	input, ok := readNavidromeMultipart(w, r)
	if !ok {
		return
	}
	defer clear(input.Archive)
	credentials := navidrometransfer.Credentials{Username: input.Username, Password: input.Password}
	if !validNavidromeCredentials(navidromeCredentials{Username: input.Username, Password: input.Password}) {
		writeError(w, http.StatusBadRequest, "invalid_navidrome_credentials", "A valid Navidrome account is required")
		return
	}
	playlists, err := navidrometransfer.ParseArchive(input.Archive)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "navidrome_archive_invalid", "The playlist bundle is invalid or exceeds supported limits")
		return
	}
	client, manifestDigest, err := s.navidromeTransferClient(r.Context())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "navidrome_transfer_unavailable", "The installed Navidrome service is unavailable")
		return
	}
	if err := s.recordAPIAction(r.Context(), r, session, device, "navidrome.playlists.import.preview", navidromeAppID, "success"); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "Playlist import preview could not be audited")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), navidromeTimeout)
	defer cancel()
	if err := client.Ping(ctx, credentials); err != nil {
		writeError(w, http.StatusBadGateway, "navidrome_authentication_failed", "Navidrome could not authenticate this account")
		return
	}
	destination, err := client.ListPlaylists(ctx, credentials)
	if err != nil {
		writeError(w, http.StatusBadGateway, "navidrome_preview_failed", "Navidrome could not inspect destination playlists")
		return
	}
	preview, plan, err := navidrometransfer.ResolveTracks(ctx, client, credentials, playlists, destination)
	if err != nil {
		if errors.Is(err, navidrometransfer.ErrNoMatches) || errors.Is(err, navidrometransfer.ErrInvalidArchive) {
			writeError(w, http.StatusUnprocessableEntity, "navidrome_preview_invalid", "No safely matched playlist tracks were found")
		} else {
			writeError(w, http.StatusBadGateway, "navidrome_preview_failed", "Navidrome could not resolve the destination tracks")
		}
		return
	}
	previewDigest := navidrometransfer.PreviewDigest(preview, input.Username, manifestDigest)
	previewID, err := s.navidromePreviews.Issue(navidrometransfer.PreviewClaims{OwnerSubject: session.Subject, DeviceID: device.ID,
		Username: input.Username, ManifestDigest: manifestDigest, PreviewDigest: previewDigest, Preview: preview, Resolved: plan})
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "navidrome_preview_unavailable", "Too many playlist previews are active; retry after one expires")
		return
	}
	writeJSON(w, http.StatusOK, navidromePreviewResponse{PreviewID: previewID, Digest: previewDigest, ExpiresAt: time.Now().UTC().Add(navidrometransfer.PreviewLifetime), Preview: preview, Conflict: "SKIP"})
}

func (s *Server) commitNavidromePlaylistImport(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	r.Body = http.MaxBytesReader(w, r.Body, navidromeRequestLimit)
	session, device, ok := s.authorizeStreamingRequest(w, r, navidromeAppID, authz.Operate)
	if !ok {
		return
	}
	input, ok := readNavidromeJSON[navidromePreviewRequest](w, r, "navidrome_request_too_large")
	if !ok || !validNavidromeCredentials(navidromeCredentials{Username: input.Username, Password: input.Password}) || !input.Confirm || len(input.PreviewDigest) != 64 {
		if ok {
			writeError(w, http.StatusBadRequest, "invalid_navidrome_commit", "Fresh account authentication and explicit confirmation are required")
		}
		return
	}
	if !s.acquireNavidromeSlot(w) {
		return
	}
	defer func() { <-s.navidromeSlots }()
	client, manifestDigest, err := s.navidromeTransferClient(r.Context())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "navidrome_transfer_unavailable", "The installed Navidrome service is unavailable")
		return
	}
	previewID := r.PathValue("previewID")
	_, err = s.navidromePreviews.Lookup(previewID, session.Subject, device.ID, input.Username, manifestDigest, input.PreviewDigest)
	if err != nil {
		writeError(w, http.StatusNotFound, "navidrome_preview_unavailable", "Playlist import preview was not found or has expired")
		return
	}
	credentials := navidrometransfer.Credentials{Username: input.Username, Password: input.Password}
	ctx, cancel := context.WithTimeout(r.Context(), navidromeTimeout)
	defer cancel()
	if err := s.recordAPIAction(r.Context(), r, session, device, "navidrome.playlists.import.commit", navidromeAppID, "success"); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "Playlist import could not be audited")
		return
	}
	if err := client.Ping(ctx, credentials); err != nil {
		writeError(w, http.StatusBadGateway, "navidrome_authentication_failed", "Navidrome could not authenticate this account")
		return
	}
	claims, err := s.navidromePreviews.BeginCommit(previewID, session.Subject, device.ID, input.Username, manifestDigest, input.PreviewDigest)
	if err != nil {
		writeError(w, http.StatusNotFound, "navidrome_preview_unavailable", "Playlist import preview was not found or has expired")
		return
	}
	result := navidromeCommitResponse{Outcome: "complete", UnmatchedTracks: claims.Preview.Unmatched, AmbiguousTracks: claims.Preview.Ambiguous}
	if result.UnmatchedTracks > 0 || result.AmbiguousTracks > 0 {
		result.Outcome = "partial"
	}
	for index, playlist := range claims.Resolved.Playlists {
		if index >= len(claims.Preview.Playlists) {
			result.Outcome = "unknown"
			result.Unknown = true
			result.Failed++
			break
		}
		detail := claims.Preview.Playlists[index]
		item := navidromePlaylistCommit{Name: playlist.Name, Matched: detail.Matched, Unmatched: detail.Unmatched, Ambiguous: detail.Ambiguous}
		if playlist.SkipReason != "" || len(playlist.SongIDs) == 0 {
			result.Skipped++
			item.Outcome = "skipped"
			result.Playlists = append(result.Playlists, item)
			continue
		}
		if err := client.CreatePlaylist(ctx, credentials, playlist.Name, playlist.SongIDs); err != nil {
			result.Failed++
			result.Unknown = true
			result.Outcome = "unknown"
			item.Outcome = "unknown"
			result.Playlists = append(result.Playlists, item)
			for _, pending := range claims.Resolved.Playlists[index+1:] {
				result.Playlists = append(result.Playlists, navidromePlaylistCommit{Name: pending.Name, Outcome: "not-attempted"})
			}
			writeJSON(w, http.StatusServiceUnavailable, result)
			return
		}
		result.Created++
		item.Outcome = "created"
		result.Playlists = append(result.Playlists, item)
	}
	if result.Failed > 0 || result.Skipped > 0 {
		result.Outcome = "partial"
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) navidromeTransferClient(ctx context.Context) (*navidrometransfer.Client, string, error) {
	app, appManifest, port, status := s.loadProxyableApp(ctx, navidromeAppID)
	if status != "" || app.ID != navidromeAppID || app.State != "running" || appManifest.Version != navidromeVersion || !s.ensureWebAppRuntime(ctx, app, appManifest) {
		return nil, "", navidrometransfer.ErrUpstream
	}
	webService, ok := appManifest.WebService()
	if !ok || webService.Name != navidromeAppID || webService.Image != navidromeImage || port != navidromePort {
		return nil, "", navidrometransfer.ErrUpstream
	}
	endpoint, ok := s.resolveAppWebEndpoint(ctx, appManifest, port)
	if !ok {
		return nil, "", navidrometransfer.ErrUpstream
	}
	client, err := navidrometransfer.NewClient(endpoint.Address, endpoint.Port, s.navidromeHTTPDoer)
	if err != nil {
		return nil, "", err
	}
	return client, app.Digest, nil
}

func (s *Server) acquireNavidromeSlot(w http.ResponseWriter) bool {
	select {
	case s.navidromeSlots <- struct{}{}:
		return true
	default:
		writeError(w, http.StatusTooManyRequests, "navidrome_transfer_busy", "Another bounded playlist transfer is in progress")
		return false
	}
}

func readNavidromeJSON[T any](w http.ResponseWriter, r *http.Request, tooLargeCode string) (T, bool) {
	var value T
	if r.ContentLength <= 0 || r.ContentLength > navidromeRequestLimit {
		writeError(w, http.StatusRequestEntityTooLarge, tooLargeCode, "Request size is invalid")
		return value, false
	}
	mediaType, _, mediaTypeErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if mediaTypeErr != nil || mediaType != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "unsupported_navidrome_request_type", "Request body must be JSON")
		return value, false
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, navidromeRequestLimit+1))
	if err != nil || len(body) > navidromeRequestLimit {
		writeError(w, http.StatusRequestEntityTooLarge, tooLargeCode, "Request size is invalid")
		return value, false
	}
	defer clear(body)
	if len(body) == 0 || !utf8.Valid(body) || rejectNavidromeDuplicateJSONKeys(body) != nil {
		writeError(w, http.StatusBadRequest, "invalid_navidrome_request", "Request body is invalid")
		return value, false
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&value); err != nil || decoder.Decode(new(any)) != io.EOF {
		writeError(w, http.StatusBadRequest, "invalid_navidrome_request", "Request body is invalid")
		return value, false
	}
	return value, true
}

func readNavidromeMultipart(w http.ResponseWriter, r *http.Request) (navidromeImportForm, bool) {
	var result navidromeImportForm
	if r.ContentLength <= 0 || r.ContentLength > int64(navidrometransfer.MaxArchiveBytes+navidromeFormOverhead) {
		writeError(w, http.StatusRequestEntityTooLarge, "navidrome_request_too_large", "Playlist upload exceeds its size limit")
		return result, false
	}
	mediaType, parameters, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "multipart/form-data" || parameters["boundary"] == "" {
		writeError(w, http.StatusBadRequest, "invalid_navidrome_upload", "Playlist upload must use multipart form data")
		return result, false
	}
	reader := multipart.NewReader(r.Body, parameters["boundary"])
	seen := make(map[string]bool, 3)
	for parts := 0; ; parts++ {
		part, err := reader.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_navidrome_upload", "Playlist upload is malformed")
			return result, false
		}
		if parts >= 3 {
			_ = part.Close()
			writeError(w, http.StatusBadRequest, "invalid_navidrome_upload", "Playlist upload contains too many fields")
			return result, false
		}
		name := part.FormName()
		if (name != "username" && name != "password" && name != "archive") || seen[name] || part.FileName() != "" && name != "archive" {
			_ = part.Close()
			writeError(w, http.StatusBadRequest, "invalid_navidrome_upload", "Playlist upload fields are invalid")
			return result, false
		}
		seen[name] = true
		limit := int64(2048)
		if name == "password" {
			limit = navidrometransfer.MaxPassword
		} else if name == "username" {
			limit = navidrometransfer.MaxUsername
		} else {
			limit = navidrometransfer.MaxArchiveBytes
		}
		value, readErr := io.ReadAll(io.LimitReader(part, limit+1))
		closeErr := part.Close()
		if readErr != nil || closeErr != nil || int64(len(value)) > limit || name != "archive" && !utf8Valid(value) {
			clear(value)
			writeError(w, http.StatusBadRequest, "invalid_navidrome_upload", "Playlist upload fields are invalid")
			return result, false
		}
		switch name {
		case "username":
			result.Username = string(value)
			clear(value)
		case "password":
			result.Password = string(value)
			clear(value)
		case "archive":
			result.Archive = value
		}
	}
	if !seen["username"] || !seen["password"] || !seen["archive"] || len(result.Archive) == 0 {
		writeError(w, http.StatusBadRequest, "invalid_navidrome_upload", "Username, password, and playlist archive are required")
		return result, false
	}
	return result, true
}

func validNavidromeCredentials(credentials navidromeCredentials) bool {
	if credentials.Username == "" || strings.TrimSpace(credentials.Username) != credentials.Username || len(credentials.Username) > navidrometransfer.MaxUsername ||
		!utf8.ValidString(credentials.Username) || credentials.Password == "" || len(credentials.Password) > navidrometransfer.MaxPassword || !utf8.ValidString(credentials.Password) {
		return false
	}
	for _, value := range credentials.Username + credentials.Password {
		if unicode.IsControl(value) {
			return false
		}
	}
	return true
}

func navidromeCredentialsForClient(credentials navidromeCredentials) navidrometransfer.Credentials {
	return navidrometransfer.Credentials{Username: credentials.Username, Password: credentials.Password}
}

func utf8Valid(value []byte) bool {
	return utf8.Valid(value)
}

func rejectNavidromeDuplicateJSONKeys(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	var scan func() error
	scan = func() error {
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
					return errors.New("invalid object key")
				}
				if _, exists := seen[key]; exists {
					return errors.New("duplicate object key")
				}
				seen[key] = struct{}{}
				if err := scan(); err != nil {
					return err
				}
			}
			closing, err := decoder.Token()
			if err != nil || closing != json.Delim('}') {
				return errors.New("invalid object")
			}
		case '[':
			for decoder.More() {
				if err := scan(); err != nil {
					return err
				}
			}
			closing, err := decoder.Token()
			if err != nil || closing != json.Delim(']') {
				return errors.New("invalid array")
			}
		default:
			return errors.New("invalid JSON delimiter")
		}
		return nil
	}
	if err := scan(); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errors.New("trailing JSON data")
	}
	return nil
}
