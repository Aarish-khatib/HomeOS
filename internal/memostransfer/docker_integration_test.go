package memostransfer

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

const realMemosImage = "ghcr.io/usememos/memos@sha256:5dcd6e6b973a55b964f2fe2ccdaa33319463ab448a23404ebb5d2acbd19299ba"

func TestRealDockerMemosTransferRoundTrip(t *testing.T) {
	if os.Getenv("HOMEOS_TEST_MEMOS_DOCKER") != "1" {
		t.Skip("set HOMEOS_TEST_MEMOS_DOCKER=1 to run the disposable Memos 26.11.1 round trip")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	identifier := strconv.FormatInt(time.Now().UnixNano(), 36)
	containerName := "homeos-memos-qa-" + identifier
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
		realMemosImage).CombinedOutput(); err != nil {
		t.Fatalf("start disposable pinned Memos: %v: %s", err, strings.TrimSpace(string(output)))
	}
	baseURL := fmt.Sprintf("http://127.0.0.1:%d", port)
	client := &http.Client{Timeout: 10 * time.Second}
	deadline := time.Now().Add(90 * time.Second)
	for {
		request, _ := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/healthz", nil)
		response, requestErr := client.Do(request)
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
	createUser := func(username, password, bearer string) {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"username": username, "password": password})
		memosDockerRequest(t, ctx, client, http.MethodPost, baseURL+"/api/users", bearer, body, http.StatusOK, http.StatusCreated)
	}
	createUser("source", sourcePassword, "")
	sourceSession := memosDockerSignIn(t, ctx, client, baseURL, "source", sourcePassword)
	createUser("target", targetPassword, sourceSession)
	sourcePAT := memosDockerCreatePAT(t, ctx, client, baseURL, "source", sourceSession)
	targetSession := memosDockerSignIn(t, ctx, client, baseURL, "target", targetPassword)
	targetPAT := memosDockerCreatePAT(t, ctx, client, baseURL, "target", targetSession)

	marker := "homeos-disposable-transfer-" + identifier
	memoBody, _ := json.Marshal(map[string]string{"content": marker})
	memosDockerRequest(t, ctx, client, http.MethodPost, baseURL+"/api/memos", sourceSession, memoBody, http.StatusOK, http.StatusCreated)

	upstream := &memosDockerStatusDoer{client: client}
	transfer, err := NewClient("127.0.0.1", port, upstream)
	if err != nil {
		t.Fatal("create pinned Memos transfer client")
	}
	exportResponse, err := transfer.OpenExport(ctx, "source", sourcePAT)
	if err != nil {
		t.Fatalf("admin PAT could not export source account: %v", err)
	}
	archive, readErr := io.ReadAll(io.LimitReader(exportResponse.Body, MaxArchiveBytes+1))
	_ = exportResponse.Body.Close()
	if readErr != nil || len(archive) == 0 || len(archive) > MaxArchiveBytes || ValidateArchive(archive) != nil {
		t.Fatalf("pinned Memos export was not a valid bounded archive: read error=%v bytes=%d", readErr, len(archive))
	}
	uploadID, archiveSize, preview, err := transfer.UploadAndPreview(ctx, "target", targetPAT, archive)
	if err != nil || archiveSize != int64(len(archive)) || preview.New+preview.Renamed != 1 || preview.MemoCount != 1 {
		t.Fatalf("pinned Memos preview mismatch: status=%d size=%d preview=%#v responses=%v err=%v", upstream.status, archiveSize, preview, upstream.summaries, err)
	}
	result, err := transfer.Commit(ctx, "target", targetPAT, uploadID, archiveSize)
	if err != nil || result.Created != 1 || result.Updated != 0 || result.Failed != 0 {
		t.Fatalf("pinned Memos commit mismatch: result=%#v err=%v", result, err)
	}
	targetMemos := memosDockerRequest(t, ctx, client, http.MethodGet, baseURL+"/api/memos", targetSession, nil, http.StatusOK)
	sourceMemos := memosDockerRequest(t, ctx, client, http.MethodGet, baseURL+"/api/memos", sourceSession, nil, http.StatusOK)
	if !bytes.Contains(targetMemos, []byte(marker)) || bytes.Contains(sourceMemos, []byte(marker)) == false {
		t.Fatalf("pinned Memos round trip content check failed: targetHasMarker=%v sourceHasMarker=%v targetBytes=%d sourceBytes=%d", bytes.Contains(targetMemos, []byte(marker)), bytes.Contains(sourceMemos, []byte(marker)), len(targetMemos), len(sourceMemos))
	}
}

type memosDockerStatusDoer struct {
	client    *http.Client
	status    int
	summaries []string
}

func (d *memosDockerStatusDoer) Do(request *http.Request) (*http.Response, error) {
	response, err := d.client.Do(request)
	if response != nil {
		d.status = response.StatusCode
		if strings.Contains(request.URL.Path, ":importMemos") {
			data, _ := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
			_ = response.Body.Close()
			response.Body = io.NopCloser(bytes.NewReader(data))
			var fields map[string]json.RawMessage
			_ = json.Unmarshal(data, &fields)
			var uploadID string
			var committed protoInt64
			var chunk int64
			_ = json.Unmarshal(fields["uploadId"], &uploadID)
			_ = json.Unmarshal(fields["committedSize"], &committed)
			_ = json.Unmarshal(fields["maxChunkSize"], &chunk)
			d.summaries = append(d.summaries, fmt.Sprintf("status=%d fields=%v idLen=%d committed=%d chunk=%d bytes=%d", response.StatusCode, sortedJSONKeys(fields), len(uploadID), committed, chunk, len(data)))
		}
	}
	return response, err
}

func sortedJSONKeys(values map[string]json.RawMessage) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func memosDockerRequest(t *testing.T, ctx context.Context, client *http.Client, method, address, bearer string, body []byte, statuses ...int) []byte {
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

func memosDockerSignIn(t *testing.T, ctx context.Context, client *http.Client, baseURL, username, password string) string {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"passwordCredentials": map[string]string{"username": username, "password": password}})
	data := memosDockerRequest(t, ctx, client, http.MethodPost, baseURL+"/api/auth/signin", "", body, http.StatusOK)
	var result struct {
		AccessToken string `json:"accessToken"`
	}
	if json.Unmarshal(data, &result) != nil || result.AccessToken == "" {
		t.Fatal("disposable Memos sign-in returned no access token")
	}
	return result.AccessToken
}

func memosDockerCreatePAT(t *testing.T, ctx context.Context, client *http.Client, baseURL, username, session string) string {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"parent": "users/" + username, "description": "HomeOS disposable transfer", "expiresInDays": 1})
	data := memosDockerRequest(t, ctx, client, http.MethodPost, baseURL+"/api/users/"+username+"/personalAccessTokens", session, body, http.StatusOK)
	var result struct {
		Token string `json:"token"`
	}
	if json.Unmarshal(data, &result) != nil || !validPAT(result.Token) {
		t.Fatal("disposable Memos did not return a valid one-time PAT")
	}
	return result.Token
}
