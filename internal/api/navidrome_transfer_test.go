package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"homeos/internal/manifest"
	"homeos/internal/navidrometransfer"
	"homeos/internal/store"
)

type navidromeTestDoer struct {
	server *httptest.Server
	client *http.Client
}

func (d navidromeTestDoer) Do(request *http.Request) (*http.Response, error) {
	copy := request.Clone(request.Context())
	copy.URL.Scheme = "http"
	copy.URL.Host = strings.TrimPrefix(d.server.URL, "http://")
	copy.Host = copy.URL.Host
	return d.client.Do(copy)
}

func installRunningNavidromeForTest(t *testing.T, repository *store.Store) manifest.Manifest {
	t.Helper()
	raw, err := os.ReadFile("../../catalog/starter/manifests/navidrome.json")
	if err != nil {
		t.Fatal(err)
	}
	app, err := manifest.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repository.Install(context.Background(), app); err != nil {
		t.Fatal(err)
	}
	if err := repository.SetAppState(context.Background(), app.AppID, "running", ""); err != nil {
		t.Fatal(err)
	}
	return app
}

func TestNavidromeExportPreviewAndAdditiveImport(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	installRunningNavidromeForTest(t, repository)
	var requests, mutations int
	var exportUsername string
	var createdName string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.Method != http.MethodPost || r.URL.RawQuery != "" || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
			t.Errorf("unsafe Subsonic request = %s %s, %q", r.Method, r.URL.String(), r.Header.Get("Content-Type"))
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if err := r.ParseForm(); err != nil {
			t.Errorf("parse Subsonic form: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if r.Form.Get("p") != "" || len(r.Form.Get("s")) < 6 || len(r.Form.Get("t")) != 32 || r.Form.Get("v") != navidrometransfer.ProtocolVersion || r.Form.Get("f") != "json" {
			t.Errorf("invalid Subsonic authentication form: %#v", r.Form)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		username := r.Form.Get("u")
		switch {
		case strings.HasSuffix(r.URL.Path, "/ping.view"):
			writeSubsonicFixture(w, map[string]any{})
		case strings.HasSuffix(r.URL.Path, "/getPlaylists.view"):
			if username == "alice" {
				exportUsername = username
				writeSubsonicFixture(w, map[string]any{"playlists": map[string]any{"playlist": map[string]any{"id": "source-1", "name": "Road Mix", "songCount": 2}}})
			} else {
				writeSubsonicFixture(w, map[string]any{"playlists": map[string]any{}})
			}
		case strings.HasSuffix(r.URL.Path, "/getPlaylist.view"):
			writeSubsonicFixture(w, map[string]any{"playlist": map[string]any{"id": r.Form.Get("id"), "name": "Road Mix", "songCount": 2,
				"entry": []map[string]any{
					{"id": "source-song-1", "title": "First Song", "artist": "Band", "album": "Record", "path": "/Band/Record/First Song.mp3", "duration": 180},
					{"id": "source-song-2", "title": "Missing Song", "artist": "Band", "album": "Record", "path": "/Band/Record/Missing Song.mp3", "duration": 190},
				}}})
		case strings.HasSuffix(r.URL.Path, "/search3.view"):
			query := r.Form.Get("query")
			var songs []map[string]any
			if query == "First Song" {
				songs = []map[string]any{{"id": "dest-song-1", "title": query, "artist": "Band", "album": "Record", "duration": 180}}
			}
			writeSubsonicFixture(w, map[string]any{"searchResult3": map[string]any{"song": songs}})
		case strings.HasSuffix(r.URL.Path, "/createPlaylist.view"):
			mutations++
			createdName = r.Form.Get("name")
			if username != "bob" || createdName != "Road Mix" || len(r.Form["songId"]) != 1 || r.Form["songId"][0] != "dest-song-1" {
				t.Errorf("createPlaylist request = %#v", r.Form)
			}
			writeSubsonicFixture(w, map[string]any{})
		default:
			t.Errorf("unexpected Subsonic request: %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()
	server.navidromeHTTPDoer = navidromeTestDoer{server: upstream, client: upstream.Client()}
	server.host = apiStatusHost{output: []byte(`[{"Service":"data-setup","State":"running","Health":"healthy"},{"Service":"navidrome","State":"running","Health":"healthy"}]`)}

	credentials, _ := json.Marshal(navidromeCredentials{Username: "alice", Password: "source-secret"})
	exportPath := "/api/v1/apps/navidrome/portable-export"
	export := signedMemosStreamingRequest(t, codec, privateKey, exportPath, "application/json", credentials,
		"navidrome-export-request-0001", "navidrome-export-idempotency-001", "")
	exportResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(exportResponse, export)
	if exportResponse.Code != http.StatusOK || exportResponse.Header().Get("Cache-Control") != "no-store" || exportUsername != "alice" {
		t.Fatalf("export response = %d %s", exportResponse.Code, exportResponse.Body.String())
	}
	importArchive, err := navidrometransfer.BuildArchive([]navidrometransfer.Playlist{{ID: "portable", Name: "Road Mix", Entries: []navidrometransfer.Song{
		{ID: "source-1", Title: "First Song", Artist: "Band", Album: "Record", Path: "Band/Record/First Song.mp3", Duration: 180},
		{ID: "source-2", Title: "Missing Song", Artist: "Band", Album: "Record", Path: "Band/Record/Missing Song.mp3", Duration: 190},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	var multipartBody bytes.Buffer
	form := multipart.NewWriter(&multipartBody)
	_ = form.WriteField("username", "bob")
	_ = form.WriteField("password", "target-secret")
	file, err := form.CreateFormFile("archive", "playlists.zip")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = file.Write(importArchive)
	_ = form.Close()
	previewPath := "/api/v1/apps/navidrome/portable-imports"
	previewReq := signedMemosStreamingRequest(t, codec, privateKey, previewPath, form.FormDataContentType(), multipartBody.Bytes(),
		"navidrome-preview-request-0001", "navidrome-preview-idempotency-01", "")
	previewResp := httptest.NewRecorder()
	server.Handler().ServeHTTP(previewResp, previewReq)
	if previewResp.Code != http.StatusOK {
		t.Fatalf("preview response = %d %s", previewResp.Code, previewResp.Body.String())
	}
	var preview struct {
		PreviewID string `json:"previewId"`
		Digest    string `json:"previewDigest"`
		Preview   struct {
			Matched   int `json:"matched"`
			Unmatched int `json:"unmatched"`
		} `json:"preview"`
	}
	if err := json.Unmarshal(previewResp.Body.Bytes(), &preview); err != nil || preview.PreviewID == "" || preview.Preview.Matched != 1 || preview.Preview.Unmatched != 1 {
		t.Fatalf("preview = %#v, %v, body=%s", preview, err, previewResp.Body.String())
	}
	commitBody, _ := json.Marshal(navidromePreviewRequest{Username: "bob", Password: "target-secret", PreviewDigest: preview.Digest, Confirm: true})
	commitPath := "/api/v1/apps/navidrome/portable-imports/" + preview.PreviewID + "/commit"
	commitReq := signedMemosStreamingRequest(t, codec, privateKey, commitPath, "application/json", commitBody,
		"navidrome-commit-request-0001", "navidrome-commit-idempotency-001", "")
	commitResp := httptest.NewRecorder()
	server.Handler().ServeHTTP(commitResp, commitReq)
	if commitResp.Code != http.StatusOK || !strings.Contains(commitResp.Body.String(), `"outcome":"partial"`) || !strings.Contains(commitResp.Body.String(), `"created":1`) ||
		!strings.Contains(commitResp.Body.String(), `"unmatchedTracks":1`) || mutations != 1 || createdName != "Road Mix" {
		t.Fatalf("commit response = %d %s; mutations=%d", commitResp.Code, commitResp.Body.String(), mutations)
	}
	if strings.Contains(exportResponseText(exportResponse), "source-secret") || strings.Contains(previewResp.Body.String(), "Band/Record") || strings.Contains(commitResp.Body.String(), "target-secret") {
		t.Fatal("password or private music path appeared in a response")
	}
	if requests < 8 {
		t.Fatalf("upstream request count = %d", requests)
	}
	audit, err := repository.ListAudit(context.Background(), 30)
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(audit)
	for _, sentinel := range []string{"source-secret", "target-secret", "Band/Record", "First Song"} {
		if bytes.Contains(encoded, []byte(sentinel)) {
			t.Fatalf("sensitive sentinel %q entered audit records", sentinel)
		}
	}
}

func TestNavidromePlaylistRoutesRejectViewerBeforeUpstream(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "viewer")
	defer repository.Close()
	installRunningNavidromeForTest(t, repository)
	var calls int
	upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls++ }))
	defer upstream.Close()
	server.navidromeHTTPDoer = navidromeTestDoer{server: upstream, client: upstream.Client()}
	body, _ := json.Marshal(navidromeCredentials{Username: "alice", Password: "secret"})
	request := signedMemosStreamingRequest(t, codec, privateKey, "/api/v1/apps/navidrome/portable-export", "application/json", body,
		"navidrome-viewer-denied-0001", "navidrome-viewer-idempotency-01", "")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusForbidden || calls != 0 {
		t.Fatalf("viewer response = %d %s; upstream calls=%d", response.Code, response.Body.String(), calls)
	}
}

func TestNavidromeExportRejectsWrongMediaTypeAndDuplicateJSONKeysNoStore(t *testing.T) {
	for _, test := range []struct {
		name        string
		contentType string
		body        string
		status      int
	}{
		{name: "wrong media type", contentType: "text/plain", body: `{"username":"alice","password":"secret"}`, status: http.StatusUnsupportedMediaType},
		{name: "duplicate credential key", contentType: "application/json", body: `{"username":"alice","password":"secret","username":"bob"}`, status: http.StatusBadRequest},
	} {
		t.Run(test.name, func(t *testing.T) {
			server, repository, privateKey, codec := newTestServer(t, "owner")
			defer repository.Close()
			installRunningNavidromeForTest(t, repository)
			var calls int
			upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls++ }))
			defer upstream.Close()
			server.navidromeHTTPDoer = navidromeTestDoer{server: upstream, client: upstream.Client()}
			request := signedMemosStreamingRequest(t, codec, privateKey, "/api/v1/apps/navidrome/portable-export", test.contentType, []byte(test.body),
				"navidrome-bad-input-00001", "navidrome-bad-input-idem01", "")
			response := httptest.NewRecorder()
			server.Handler().ServeHTTP(response, request)
			if response.Code != test.status || response.Header().Get("Cache-Control") != "no-store" || calls != 0 {
				t.Fatalf("response = %d %s cache=%q upstream calls=%d", response.Code, response.Body.String(), response.Header().Get("Cache-Control"), calls)
			}
		})
	}
}

func TestNavidromeExportRejectsInstalledVersionMismatchBeforeUpstream(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	raw, err := os.ReadFile("../../catalog/starter/manifests/navidrome.json")
	if err != nil {
		t.Fatal(err)
	}
	wrongVersion := bytes.Replace(raw, []byte(`"version": "0.64.2"`), []byte(`"version": "0.64.1"`), 1)
	if bytes.Equal(raw, wrongVersion) {
		t.Fatal("test failed to alter the installed Navidrome version")
	}
	app, err := manifest.Parse(wrongVersion)
	if err != nil {
		t.Fatalf("parse wrong-version Navidrome manifest: %v", err)
	}
	if _, err := repository.Install(context.Background(), app); err != nil {
		t.Fatal(err)
	}
	if err := repository.SetAppState(context.Background(), app.AppID, "running", ""); err != nil {
		t.Fatal(err)
	}
	var calls int
	upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls++ }))
	defer upstream.Close()
	server.navidromeHTTPDoer = navidromeTestDoer{server: upstream, client: upstream.Client()}
	body, _ := json.Marshal(navidromeCredentials{Username: "alice", Password: "secret"})
	request := signedMemosStreamingRequest(t, codec, privateKey, "/api/v1/apps/navidrome/portable-export", "application/json", body,
		"navidrome-version-mismatch-001", "navidrome-version-mismatch-id01", "")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable || response.Header().Get("Cache-Control") != "no-store" || calls != 0 {
		t.Fatalf("wrong-version response = %d %s cache=%q upstream=%d", response.Code, response.Body.String(), response.Header().Get("Cache-Control"), calls)
	}
}

func TestNavidromeCommitReportsUnknownAndConsumesPreviewAfterLostCreateResponse(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	_ = installRunningNavidromeForTest(t, repository)
	installed, err := repository.GetApp(context.Background(), navidromeAppID)
	if err != nil {
		t.Fatal(err)
	}
	server.host = apiStatusHost{output: []byte(`[{"Service":"data-setup","State":"running","Health":"healthy"},{"Service":"navidrome","State":"running","Health":"healthy"}]`), endpointAddress: "172.20.0.2"}
	var creates int
	server.navidromeHTTPDoer = navidromeTestDoerFunc(func(request *http.Request) (*http.Response, error) {
		if strings.HasSuffix(request.URL.Path, "/createPlaylist.view") {
			creates++
			return nil, errors.New("private upstream timeout sentinel")
		}
		if !strings.HasSuffix(request.URL.Path, "/ping.view") {
			return nil, errors.New("unexpected upstream operation")
		}
		return navidromeTestJSONResponse(`{"subsonic-response":{"status":"ok","version":"1.16.1"}}`), nil
	})
	preview := navidrometransfer.Preview{PlaylistCount: 1, TrackCount: 1, Matched: 1, Conflict: "SKIP", Playlists: []navidrometransfer.PlaylistPreview{{
		Name: "New Mix", Tracks: 1, Matched: 1, Conflict: "SKIP",
	}}}
	digest := navidrometransfer.PreviewDigest(preview, "alice", installed.Digest)
	previewID, err := server.navidromePreviews.Issue(navidrometransfer.PreviewClaims{OwnerSubject: "user-1", DeviceID: "device-1", Username: "alice",
		ManifestDigest: installed.Digest, PreviewDigest: digest, Preview: preview,
		Resolved: navidrometransfer.ResolvedPlan{Playlists: []navidrometransfer.ResolvedPlaylist{{Name: "New Mix", SongIDs: []string{"song-1"}}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(navidromePreviewRequest{Username: "alice", Password: "account-secret", PreviewDigest: digest, Confirm: true})
	path := "/api/v1/apps/navidrome/portable-imports/" + previewID + "/commit"
	request := signedMemosStreamingRequest(t, codec, privateKey, path, "application/json", body, "navidrome-unknown-commit-0001", "navidrome-unknown-commit-id01", "")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable || !strings.Contains(response.Body.String(), `"outcome":"unknown"`) ||
		!strings.Contains(response.Body.String(), `"unknown":true`) || strings.Contains(response.Body.String(), "private upstream timeout sentinel") || creates != 1 {
		t.Fatalf("lost create response = %d %s; creates=%d", response.Code, response.Body.String(), creates)
	}
	retry := signedMemosStreamingRequest(t, codec, privateKey, path, "application/json", body, "navidrome-unknown-commit-0002", "navidrome-unknown-commit-id02", "")
	retryResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(retryResponse, retry)
	if retryResponse.Code != http.StatusNotFound || creates != 1 {
		t.Fatalf("consumed preview replay = %d %s; creates=%d", retryResponse.Code, retryResponse.Body.String(), creates)
	}
}

type navidromeTestDoerFunc func(*http.Request) (*http.Response, error)

func (f navidromeTestDoerFunc) Do(request *http.Request) (*http.Response, error) { return f(request) }

func navidromeTestJSONResponse(body string) *http.Response {
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"application/json"}},
		Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body))}
}

func writeSubsonicFixture(w http.ResponseWriter, payload map[string]any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"subsonic-response": map[string]any{"status": "ok", "version": navidrometransfer.ProtocolVersion, "serverVersion": "0.64.2",
		"playlists": payload["playlists"], "playlist": payload["playlist"], "searchResult3": payload["searchResult3"]}})
}

func exportResponseText(response *httptest.ResponseRecorder) string { return response.Body.String() }
