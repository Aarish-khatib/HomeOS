package api

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"homeos/internal/navidrometransfer"
)

func TestNavidromePlaylistRoutesAgainstDisposableDocker(t *testing.T) {
	if os.Getenv("HOMEOS_TEST_NAVIDROME_DOCKER_HOMEOS") != "1" {
		t.Skip("set HOMEOS_TEST_NAVIDROME_DOCKER_HOMEOS=1 to run the HomeOS-to-Navidrome 0.64.2 playlist round trip")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	identifier := strconv.FormatInt(time.Now().UnixNano(), 36)
	containerName := "homeos-api-navidrome-qa-" + identifier
	volumeName := containerName + "-data"
	if output, err := exec.CommandContext(ctx, "docker", "volume", "create", volumeName).CombinedOutput(); err != nil {
		t.Fatalf("create disposable Navidrome volume: %v: %s", err, strings.TrimSpace(string(output)))
	}
	t.Cleanup(func() {
		_ = exec.Command("docker", "rm", "--force", containerName).Run()
		_ = exec.Command("docker", "volume", "rm", "--force", volumeName).Run()
	})
	musicDir := t.TempDir()
	if err := os.Chmod(musicDir, 0o755); err != nil {
		t.Fatal(err)
	}
	trackFilename := "HomeOS Portability Probe.wav"
	if err := os.WriteFile(filepath.Join(musicDir, trackFilename), navidromeTestWAV(1), 0o644); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()
	if output, err := exec.CommandContext(ctx, "docker", "run", "--detach", "--name", containerName,
		"--publish", fmt.Sprintf("127.0.0.1:%d:4533", port), "--volume", volumeName+":/data",
		"--volume", musicDir+":/music:ro", "--env", "ND_MUSICFOLDER=/music", "--env", "ND_DATAFOLDER=/data", navidromeImage).CombinedOutput(); err != nil {
		t.Fatalf("start disposable pinned Navidrome: %v: %s", err, strings.TrimSpace(string(output)))
	}
	baseURL := fmt.Sprintf("http://127.0.0.1:%d", port)
	upstreamHTTP := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	deadline := time.Now().Add(90 * time.Second)
	for {
		request, _ := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/ping", nil)
		response, requestErr := upstreamHTTP.Do(request)
		if requestErr == nil {
			_ = response.Body.Close()
			if response.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("pinned Navidrome did not become ready in time")
		}
		select {
		case <-ctx.Done():
			t.Fatal("timed out waiting for pinned Navidrome")
		case <-time.After(500 * time.Millisecond):
		}
	}

	sourceUsername := "homeos" + identifier
	sourcePassword := "HomeOS-Navidrome-" + identifier + "-Password!"
	targetUsername := "target" + identifier
	targetPassword := "HomeOS-Navidrome-Target-" + identifier + "-Password!"
	adminBody, _ := json.Marshal(navidromeCredentials{Username: sourceUsername, Password: sourcePassword})
	adminRequest, _ := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/auth/createAdmin", bytes.NewReader(adminBody))
	adminRequest.Header.Set("Content-Type", "application/json")
	adminResponse, err := upstreamHTTP.Do(adminRequest)
	if err != nil {
		t.Fatalf("create disposable Navidrome admin: %v", err)
	}
	adminBodyResponse, readErr := io.ReadAll(io.LimitReader(adminResponse.Body, 16<<10))
	_ = adminResponse.Body.Close()
	if readErr != nil || adminResponse.StatusCode != http.StatusOK {
		t.Fatalf("create disposable Navidrome admin returned %d", adminResponse.StatusCode)
	}
	var adminSession struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(adminBodyResponse, &adminSession); err != nil || adminSession.Token == "" {
		t.Fatal("Navidrome initial admin response did not contain an authenticated session")
	}
	apiCreateNavidromeUser(t, ctx, upstreamHTTP, baseURL, adminSession.Token, targetUsername, targetPassword)

	deadline = time.Now().Add(60 * time.Second)
	var client *navidrometransfer.Client
	for {
		client, err = navidrometransfer.NewClient("127.0.0.1", port, upstreamHTTP)
		if err == nil {
			probe, probeErr := client.SearchSongs(ctx, navidrometransfer.Credentials{Username: sourceUsername, Password: sourcePassword}, strings.TrimSuffix(trackFilename, filepath.Ext(trackFilename)))
			if probeErr == nil && len(probe) == 1 {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("Navidrome did not index the disposable track: %v", err)
		}
		select {
		case <-ctx.Done():
			t.Fatal("timed out waiting for the disposable track scan")
		case <-time.After(500 * time.Millisecond):
		}
	}
	sourceCredentials := navidrometransfer.Credentials{Username: sourceUsername, Password: sourcePassword}
	targetCredentials := navidrometransfer.Credentials{Username: targetUsername, Password: targetPassword}
	probe, err := client.SearchSongs(ctx, sourceCredentials, strings.TrimSuffix(trackFilename, filepath.Ext(trackFilename)))
	if err != nil || len(probe) != 1 {
		t.Fatalf("search disposable track: count=%d err=%v", len(probe), err)
	}
	if err := client.CreatePlaylist(ctx, sourceCredentials, "HomeOS Source", []string{probe[0].ID}); err != nil {
		t.Fatalf("create source playlist: %v", err)
	}

	server, repository, privateKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	installRunningNavidromeForTest(t, repository)
	server.host = apiStatusHost{output: []byte(`[{"Service":"data-setup","State":"running","Health":"healthy"},{"Service":"navidrome","State":"running","Health":"healthy"}]`), endpointAddress: "172.20.0.2"}
	server.navidromeHTTPDoer = memosDockerForwarder{baseURL: baseURL, client: upstreamHTTP}
	defer server.Close()

	credentialsBody, _ := json.Marshal(navidromeCredentials{Username: sourceUsername, Password: sourcePassword})
	exportPath := "/api/v1/apps/navidrome/portable-export"
	exportRequest := signedMemosStreamingRequest(t, codec, privateKey, exportPath, "application/json", credentialsBody,
		"navidrome-live-export-request-01", "navidrome-live-export-idempotency-01", "")
	exportResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(exportResponse, exportRequest)
	if exportResponse.Code != http.StatusOK || exportResponse.Header().Get("Content-Type") != "application/zip" || !bytes.HasPrefix(exportResponse.Body.Bytes(), []byte("PK")) {
		t.Fatalf("HomeOS live Navidrome export = %d bytes=%d body=%s", exportResponse.Code, exportResponse.Body.Len(), exportResponse.Body.String())
	}
	exported, err := navidrometransfer.ParseArchive(exportResponse.Body.Bytes())
	if err != nil || len(exported) != 1 || len(exported[0].Tracks) != 1 {
		t.Fatalf("parse HomeOS live Navidrome export: %#v, %v", exported, err)
	}
	if err := client.CreatePlaylist(ctx, targetCredentials, "HomeOS Source", []string{probe[0].ID}); err != nil {
		t.Fatalf("seed destination collision playlist: %v", err)
	}
	imported := exported[0]
	sourceTrack := navidrometransfer.Song{
		ID: "source", Title: imported.Tracks[0].Title, Artist: imported.Tracks[0].Artist, Album: imported.Tracks[0].Album,
		Path: imported.Tracks[0].Path, Duration: imported.Tracks[0].Duration,
	}
	imported.Name = "HomeOS Copied Playlist"
	importArchive, err := navidrometransfer.BuildArchive([]navidrometransfer.Playlist{
		{ID: "homeos-collision", Name: "HomeOS Source", Entries: []navidrometransfer.Song{sourceTrack}},
		{ID: "homeos-copy", Name: imported.Name, Entries: []navidrometransfer.Song{sourceTrack}},
	})
	if err != nil {
		t.Fatalf("build disposable import archive: %v", err)
	}
	server.navidromeHTTPDoer = &navidromeDropCreateResponseDoer{forwarder: memosDockerForwarder{baseURL: baseURL, client: upstreamHTTP}}
	var multipartBody bytes.Buffer
	form := multipart.NewWriter(&multipartBody)
	_ = form.WriteField("username", targetUsername)
	_ = form.WriteField("password", targetPassword)
	archivePart, err := form.CreateFormFile("archive", "playlist.zip")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = archivePart.Write(importArchive)
	_ = form.Close()
	previewPath := "/api/v1/apps/navidrome/portable-imports"
	previewRequest := signedMemosStreamingRequest(t, codec, privateKey, previewPath, form.FormDataContentType(), multipartBody.Bytes(),
		"navidrome-live-preview-request-01", "navidrome-live-preview-idempotency-01", "")
	previewResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(previewResponse, previewRequest)
	if previewResponse.Code != http.StatusOK {
		t.Fatalf("HomeOS live Navidrome preview = %d %s", previewResponse.Code, previewResponse.Body.String())
	}
	var preview struct {
		PreviewID string `json:"previewId"`
		Digest    string `json:"previewDigest"`
		Preview   struct {
			Matched int `json:"matched"`
			Skipped int `json:"skippedTracks"`
		} `json:"preview"`
	}
	if err := json.Unmarshal(previewResponse.Body.Bytes(), &preview); err != nil || preview.PreviewID == "" || preview.Preview.Matched != 1 || preview.Preview.Skipped != 1 {
		t.Fatalf("HomeOS live Navidrome preview = %#v (%v): %s", preview, err, previewResponse.Body.String())
	}
	commitBody, _ := json.Marshal(navidromePreviewRequest{Username: targetUsername, Password: targetPassword, PreviewDigest: preview.Digest, Confirm: true})
	commitPath := previewPath + "/" + preview.PreviewID + "/commit"
	invalidCredentialsBody, _ := json.Marshal(navidromePreviewRequest{Username: targetUsername, Password: targetPassword + "-wrong", PreviewDigest: preview.Digest, Confirm: true})
	invalidCredentialsRequest := signedMemosStreamingRequest(t, codec, privateKey, commitPath, "application/json", invalidCredentialsBody,
		"navidrome-live-invalid-account-01", "navidrome-live-invalid-account-id01", "")
	invalidCredentialsResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(invalidCredentialsResponse, invalidCredentialsRequest)
	if invalidCredentialsResponse.Code != http.StatusBadGateway || strings.Contains(invalidCredentialsResponse.Body.String(), targetPassword) {
		t.Fatalf("invalid target credentials response = %d %s", invalidCredentialsResponse.Code, invalidCredentialsResponse.Body.String())
	}
	if doer, ok := server.navidromeHTTPDoer.(*navidromeDropCreateResponseDoer); !ok || doer.createCalls != 0 {
		t.Fatal("invalid credentials reached playlist mutation")
	}
	commitRequest := signedMemosStreamingRequest(t, codec, privateKey, commitPath, "application/json", commitBody,
		"navidrome-live-commit-request-01", "navidrome-live-commit-idempotency-01", "")
	commitResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(commitResponse, commitRequest)
	if commitResponse.Code != http.StatusServiceUnavailable || !strings.Contains(commitResponse.Body.String(), `"outcome":"unknown"`) ||
		!strings.Contains(commitResponse.Body.String(), `"unknown":true`) || !strings.Contains(commitResponse.Body.String(), `"skipped":1`) ||
		strings.Contains(commitResponse.Body.String(), "deliberately dropped") {
		t.Fatalf("HomeOS live Navidrome commit = %d %s", commitResponse.Code, commitResponse.Body.String())
	}
	replayRequest := signedMemosStreamingRequest(t, codec, privateKey, commitPath, "application/json", commitBody,
		"navidrome-live-commit-replay-01", "navidrome-live-commit-replay-idem01", "")
	replayResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(replayResponse, replayRequest)
	if replayResponse.Code != http.StatusNotFound {
		t.Fatalf("replayed live Navidrome preview = %d %s", replayResponse.Code, replayResponse.Body.String())
	}
	if doer, ok := server.navidromeHTTPDoer.(*navidromeDropCreateResponseDoer); !ok || doer.createCalls != 1 {
		t.Fatalf("uncertain live mutation dispatch count = %#v", server.navidromeHTTPDoer)
	}
	playlists, err := client.ListPlaylists(ctx, targetCredentials)
	if err != nil {
		t.Fatalf("list Navidrome playlists after commit: %v", err)
	}
	var copiedID string
	for _, playlist := range playlists {
		if playlist.Name == imported.Name {
			copiedID = playlist.ID
		}
	}
	if copiedID == "" {
		t.Fatal("committed playlist was not visible to the destination account")
	}
	copied, err := client.GetPlaylist(ctx, targetCredentials, copiedID)
	if err != nil || len(copied.Entries) != 1 || copied.Entries[0].ID != probe[0].ID {
		t.Fatalf("committed playlist contents = %#v, %v", copied, err)
	}
	var collisionID string
	for _, playlist := range playlists {
		if playlist.Name == "HomeOS Source" {
			collisionID = playlist.ID
		}
	}
	if collisionID == "" {
		t.Fatal("pre-existing collision playlist disappeared")
	}
	collision, err := client.GetPlaylist(ctx, targetCredentials, collisionID)
	if err != nil || len(collision.Entries) != 1 || collision.Entries[0].ID != probe[0].ID {
		t.Fatalf("pre-existing collision playlist changed: %#v, %v", collision, err)
	}
	audit, err := repository.ListAudit(ctx, 20)
	if err != nil {
		t.Fatal(err)
	}
	encodedAudit, _ := json.Marshal(audit)
	if bytes.Contains(encodedAudit, []byte(sourcePassword)) || bytes.Contains(encodedAudit, []byte(targetPassword)) || bytes.Contains(encodedAudit, []byte(trackFilename)) || bytes.Contains(previewResponse.Body.Bytes(), []byte("/music")) {
		t.Fatal("live Navidrome credentials or source music path escaped into HomeOS audit or preview")
	}
}

type navidromeDropCreateResponseDoer struct {
	forwarder   memosDockerForwarder
	createCalls int
}

func (d *navidromeDropCreateResponseDoer) Do(request *http.Request) (*http.Response, error) {
	response, err := d.forwarder.Do(request)
	if err != nil {
		return nil, err
	}
	if strings.HasSuffix(request.URL.Path, "/createPlaylist.view") {
		d.createCalls++
		_ = response.Body.Close()
		return nil, errors.New("deliberately dropped createPlaylist response")
	}
	return response, nil
}

func navidromeTestWAV(seconds int) []byte {
	const sampleRate = 8000
	dataBytes := seconds * sampleRate
	content := make([]byte, 44+dataBytes)
	copy(content[0:4], "RIFF")
	binary.LittleEndian.PutUint32(content[4:8], uint32(len(content)-8))
	copy(content[8:16], "WAVEfmt ")
	binary.LittleEndian.PutUint32(content[16:20], 16)
	binary.LittleEndian.PutUint16(content[20:22], 1)
	binary.LittleEndian.PutUint16(content[22:24], 1)
	binary.LittleEndian.PutUint32(content[24:28], sampleRate)
	binary.LittleEndian.PutUint32(content[28:32], sampleRate)
	binary.LittleEndian.PutUint16(content[32:34], 1)
	binary.LittleEndian.PutUint16(content[34:36], 8)
	copy(content[36:40], "data")
	binary.LittleEndian.PutUint32(content[40:44], uint32(dataBytes))
	return content
}

func apiCreateNavidromeUser(t *testing.T, ctx context.Context, client *http.Client, baseURL, adminToken, username, password string) {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"userName": username, "name": username, "email": username + "@example.test", "password": password, "isAdmin": false})
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/api/user/", bytes.NewReader(body))
	if err != nil {
		t.Fatal("create disposable Navidrome user request")
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-ND-Authorization", "Bearer "+adminToken)
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("create disposable Navidrome user: %v", err)
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 16<<10))
	if response.StatusCode != http.StatusOK && response.StatusCode != http.StatusCreated {
		t.Fatalf("create disposable Navidrome user returned HTTP %d", response.StatusCode)
	}
}
