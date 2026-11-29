package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

const memosDockerTransferImage = "ghcr.io/usememos/memos@sha256:5dcd6e6b973a55b964f2fe2ccdaa33319463ab448a23404ebb5d2acbd19299ba"

func TestMemosPortableRoutesAgainstDisposableDocker(t *testing.T) {
	if os.Getenv("HOMEOS_TEST_MEMOS_DOCKER_HOMEOS") != "1" {
		t.Skip("set HOMEOS_TEST_MEMOS_DOCKER_HOMEOS=1 to run the HomeOS-to-Memos 26.11.1 route round trip")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	identifier := strconv.FormatInt(time.Now().UnixNano(), 36)
	containerName := "homeos-api-memos-qa-" + identifier
	volumeName := containerName + "-data"
	if output, err := exec.CommandContext(ctx, "docker", "volume", "create", volumeName).CombinedOutput(); err != nil {
		t.Fatalf("create disposable Memos volume: %v: %s", err, strings.TrimSpace(string(output)))
	}
	t.Cleanup(func() {
		_ = exec.Command("docker", "rm", "--force", containerName).Run()
		_ = exec.Command("docker", "volume", "rm", "--force", volumeName).Run()
	})
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()
	if output, err := exec.CommandContext(ctx, "docker", "run", "--detach", "--name", containerName,
		"--publish", fmt.Sprintf("127.0.0.1:%d:5230", port), "--volume", volumeName+":/var/opt/memos",
		memosDockerTransferImage).CombinedOutput(); err != nil {
		t.Fatalf("start disposable pinned Memos: %v: %s", err, strings.TrimSpace(string(output)))
	}
	baseURL := fmt.Sprintf("http://127.0.0.1:%d", port)
	memosHTTP := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	deadline := time.Now().Add(90 * time.Second)
	for {
		request, _ := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/healthz", nil)
		response, requestErr := memosHTTP.Do(request)
		if requestErr == nil {
			_ = response.Body.Close()
			if response.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("pinned Memos did not become healthy in time")
		}
		select {
		case <-ctx.Done():
			t.Fatal("timed out waiting for pinned Memos")
		case <-time.After(500 * time.Millisecond):
		}
	}

	sourcePassword := "Source-" + identifier + "-Password!"
	targetPassword := "Target-" + identifier + "-Password!"
	apiCreateMemosUser(t, ctx, memosHTTP, baseURL, "source", sourcePassword, "")
	sourceSession := apiMemosSignIn(t, ctx, memosHTTP, baseURL, "source", sourcePassword)
	apiCreateMemosUser(t, ctx, memosHTTP, baseURL, "target", targetPassword, sourceSession)
	sourcePAT := apiMemosCreatePAT(t, ctx, memosHTTP, baseURL, "source", sourceSession)
	targetSession := apiMemosSignIn(t, ctx, memosHTTP, baseURL, "target", targetPassword)
	targetPAT := apiMemosCreatePAT(t, ctx, memosHTTP, baseURL, "target", targetSession)
	marker := "homeos-route-disposable-" + identifier
	memoBody, _ := json.Marshal(map[string]string{"content": marker})
	apiMemosRequest(t, ctx, memosHTTP, http.MethodPost, baseURL+"/api/memos", sourceSession, memoBody, http.StatusOK, http.StatusCreated)

	server, repository, privateKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	installRunningMemosForTest(t, repository)
	server.host = apiStatusHost{output: []byte(`[{"Service":"memos","State":"running","Health":"healthy"}]`), endpointAddress: "172.20.0.2"}
	server.memosHTTPDoer = memosDockerForwarder{baseURL: baseURL, client: memosHTTP}
	defer server.Close()
	loadedApp, loadedManifest, loadedPort, loadStatus := server.loadProxyableApp(ctx, memosAppID)
	if loadStatus != "" || loadedApp.State != "running" || loadedManifest.Version != memosVersion || loadedPort != memosPort {
		t.Fatalf("disposable HomeOS Memos app state mismatch: status=%q app=%q state=%q version=%q port=%d", loadStatus, loadedApp.ID, loadedApp.State, loadedManifest.Version, loadedPort)
	}
	if !server.ensureWebAppRuntime(ctx, loadedApp, loadedManifest) {
		t.Fatal("disposable HomeOS Memos Compose status was not accepted")
	}
	if endpoint, ok := server.resolveAppWebEndpoint(ctx, loadedManifest, loadedPort); !ok || endpoint.Address != "172.20.0.2" {
		t.Fatalf("disposable HomeOS Memos endpoint mismatch: endpoint=%#v ok=%v", endpoint, ok)
	}

	credentials, _ := json.Marshal(memosCredentials{Username: "source", PAT: sourcePAT})
	exportPath := "/api/v1/apps/memos/portable-export"
	exportRequest := signedMemosStreamingRequest(t, codec, privateKey, exportPath, "application/json", credentials,
		"memos-live-export-request-01", "memos-live-export-idempotency-01", "")
	exportResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(exportResponse, exportRequest)
	if exportResponse.Code != http.StatusOK || exportResponse.Header().Get("Content-Type") != "application/zip" ||
		!bytes.HasPrefix(exportResponse.Body.Bytes(), []byte("PK")) {
		t.Fatalf("HomeOS live Memos export = %d, bytes=%d, body=%s", exportResponse.Code, exportResponse.Body.Len(), exportResponse.Body.String())
	}

	var multipartBody bytes.Buffer
	form := multipart.NewWriter(&multipartBody)
	if err := form.WriteField("username", "target"); err != nil {
		t.Fatal(err)
	}
	if err := form.WriteField("pat", targetPAT); err != nil {
		t.Fatal(err)
	}
	archivePart, err := form.CreateFormFile("archive", "memos-export.zip")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := archivePart.Write(exportResponse.Body.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := form.Close(); err != nil {
		t.Fatal(err)
	}
	previewPath := "/api/v1/apps/memos/portable-imports"
	previewRequest := signedMemosStreamingRequest(t, codec, privateKey, previewPath, form.FormDataContentType(), multipartBody.Bytes(),
		"memos-live-preview-request-01", "memos-live-preview-idempotency-01", "")
	previewResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(previewResponse, previewRequest)
	if previewResponse.Code != http.StatusOK {
		t.Fatalf("HomeOS live Memos preview = %d %s", previewResponse.Code, previewResponse.Body.String())
	}
	var preview struct {
		PreviewID string `json:"previewId"`
		Preview   struct {
			Digest    string `json:"digest"`
			MemoCount int    `json:"memoCount"`
			New       int    `json:"new"`
			Renamed   int    `json:"renamed"`
		} `json:"preview"`
		Conflict string `json:"conflictPolicy"`
	}
	if err := json.Unmarshal(previewResponse.Body.Bytes(), &preview); err != nil {
		t.Fatal(err)
	}
	if preview.PreviewID == "" || preview.Preview.MemoCount != 1 || preview.Preview.New+preview.Preview.Renamed != 1 || preview.Conflict != "SKIP" {
		t.Fatalf("HomeOS live Memos preview is inconsistent: count=%d new=%d renamed=%d conflict=%q", preview.Preview.MemoCount, preview.Preview.New, preview.Preview.Renamed, preview.Conflict)
	}
	commitBody, _ := json.Marshal(memosPreviewRequest{PreviewDigest: preview.Preview.Digest, Username: "target", PAT: targetPAT, Confirm: true})
	commitPath := previewPath + "/" + preview.PreviewID + "/commit"
	commitRequest := signedMemosStreamingRequest(t, codec, privateKey, commitPath, "application/json", commitBody,
		"memos-live-commit-request-01", "memos-live-commit-idempotency-01", "")
	commitResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(commitResponse, commitRequest)
	if commitResponse.Code != http.StatusOK || !strings.Contains(commitResponse.Body.String(), `"outcome":"complete"`) {
		t.Fatalf("HomeOS live Memos commit = %d %s", commitResponse.Code, commitResponse.Body.String())
	}

	targetMemos := apiMemosRequest(t, ctx, memosHTTP, http.MethodGet, baseURL+"/api/memos", targetSession, nil, http.StatusOK)
	sourceMemos := apiMemosRequest(t, ctx, memosHTTP, http.MethodGet, baseURL+"/api/memos", sourceSession, nil, http.StatusOK)
	if !bytes.Contains(targetMemos, []byte(marker)) || !bytes.Contains(sourceMemos, []byte(marker)) {
		t.Fatalf("HomeOS live Memos transfer content check failed: targetHasMarker=%v sourceHasMarker=%v", bytes.Contains(targetMemos, []byte(marker)), bytes.Contains(sourceMemos, []byte(marker)))
	}
	audit, err := repository.ListAudit(context.Background(), 20)
	if err != nil {
		t.Fatal(err)
	}
	encodedAudit, _ := json.Marshal(audit)
	if bytes.Contains(encodedAudit, []byte(sourcePAT)) || bytes.Contains(encodedAudit, []byte(targetPAT)) || bytes.Contains(encodedAudit, []byte(marker)) {
		t.Fatal("live Memos credentials or content entered HomeOS audit records")
	}
}

type memosDockerForwarder struct {
	baseURL string
	client  *http.Client
}

func (d memosDockerForwarder) Do(request *http.Request) (*http.Response, error) {
	base, err := http.NewRequestWithContext(request.Context(), request.Method, d.baseURL+request.URL.Path, request.Body)
	if err != nil {
		return nil, err
	}
	base.Header = request.Header.Clone()
	base.ContentLength = request.ContentLength
	base.GetBody = request.GetBody
	return d.client.Do(base)
}

func (d memosDockerForwarder) CloseIdleConnections() { d.client.CloseIdleConnections() }

func apiCreateMemosUser(t *testing.T, ctx context.Context, client *http.Client, baseURL, username, password, bearer string) {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"username": username, "password": password})
	apiMemosRequest(t, ctx, client, http.MethodPost, baseURL+"/api/users", bearer, body, http.StatusOK, http.StatusCreated)
}

func apiMemosSignIn(t *testing.T, ctx context.Context, client *http.Client, baseURL, username, password string) string {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"passwordCredentials": map[string]string{"username": username, "password": password}})
	data := apiMemosRequest(t, ctx, client, http.MethodPost, baseURL+"/api/auth/signin", "", body, http.StatusOK)
	var result struct {
		AccessToken string `json:"accessToken"`
	}
	if json.Unmarshal(data, &result) != nil || result.AccessToken == "" {
		t.Fatal("disposable Memos sign-in returned no access token")
	}
	return result.AccessToken
}

func apiMemosCreatePAT(t *testing.T, ctx context.Context, client *http.Client, baseURL, username, session string) string {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"parent": "users/" + username, "description": "HomeOS disposable transfer", "expiresInDays": 1})
	data := apiMemosRequest(t, ctx, client, http.MethodPost, baseURL+"/api/users/"+username+"/personalAccessTokens", session, body, http.StatusOK)
	var result struct {
		Token string `json:"token"`
	}
	if json.Unmarshal(data, &result) != nil || !strings.HasPrefix(result.Token, "memos_pat_") {
		t.Fatal("disposable Memos did not return a one-time personal access token")
	}
	return result.Token
}

func apiMemosRequest(t *testing.T, ctx context.Context, client *http.Client, method, address, bearer string, body []byte, statuses ...int) []byte {
	t.Helper()
	request, err := http.NewRequestWithContext(ctx, method, address, bytes.NewReader(body))
	if err != nil {
		t.Fatal("create disposable Memos request")
	}
	request.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		request.Header.Set("Authorization", "Bearer "+bearer)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("disposable Memos request failed: %v", err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		t.Fatalf("read disposable Memos response: %v", err)
	}
	for _, status := range statuses {
		if response.StatusCode == status {
			return data
		}
	}
	var safeError struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	}
	_ = json.Unmarshal(data, &safeError)
	t.Fatalf("disposable Memos request returned HTTP %d (%s): %s", response.StatusCode, safeError.Code, safeError.Message)
	return nil
}
