package memostransfer

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

func testArchive(t *testing.T) []byte {
	t.Helper()
	var buffer bytes.Buffer
	w := zip.NewWriter(&buffer)
	file, err := w.Create("memos.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write([]byte(`{"memos":[]}`)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func clientForServer(t *testing.T, server *httptest.Server) *Client {
	t.Helper()
	parsed, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(parsed.Port())
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewClient(parsed.Hostname(), port, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func TestClientUploadPreviewAndConfirmedSkipCommit(t *testing.T) {
	archive := testArchive(t)
	var received []byte
	var uploadID string
	committing := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer memos_pat_test_123456" {
			t.Errorf("authorization header leaked or missing: %q", r.Header.Get("Authorization"))
		}
		if r.URL.Path != "/api/users/alice:importMemos" {
			t.Errorf("upstream path = %q", r.URL.Path)
		}
		if committing {
			body, _ := io.ReadAll(r.Body)
			if bytes.Contains(body, []byte("memos_pat_test_123456")) {
				t.Error("PAT appeared in upstream request body")
			}
			var request map[string]any
			if err := json.Unmarshal(body, &request); err != nil {
				t.Error(err)
			}
			if request["conflictPolicy"] != "SKIP" || request["finishWrite"] != true || request["uploadId"] != uploadID || request["writeOffset"] != float64(len(archive)) {
				t.Errorf("commit request = %#v", request)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"uploadId": uploadID, "committedSize": len(archive),
				"report": map[string]any{"created": 2, "updated": 0, "skipped": 1, "failed": 0,
					"failures": []any{}, "warnings": []any{map[string]any{"memoUid": "hidden", "message": "safe short warning"}}}})
			return
		}
		var request struct {
			Name string `json:"name"`
			Spec *struct {
				TotalSize int64 `json:"totalSize"`
			} `json:"spec"`
			UploadID       string `json:"uploadId"`
			WriteOffset    int64  `json:"writeOffset"`
			Data           []byte `json:"data"`
			FinishWrite    bool   `json:"finishWrite"`
			ValidateOnly   bool   `json:"validateOnly"`
			ConflictPolicy string `json:"conflictPolicy"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Errorf("decode upstream request: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if request.Name != "users/alice" {
			t.Errorf("Memos import target = %q", request.Name)
		}
		if request.Spec != nil {
			if request.Spec.TotalSize != int64(len(archive)) || request.WriteOffset != 0 || len(request.Data) != 0 {
				t.Errorf("new upload spec/offset invalid: %#v", request)
			}
			uploadID = "staged-test-upload"
			_ = json.NewEncoder(w).Encode(map[string]any{"uploadId": uploadID, "committedSize": 0, "maxChunkSize": importChunkBytes})
			return
		}
		if request.UploadID != uploadID || request.WriteOffset != int64(len(received)) || !request.FinishWrite || !request.ValidateOnly {
			t.Errorf("continuation request invalid: %#v", request)
		}
		received = append(received, request.Data...)
		if !bytes.Equal(received, archive) {
			t.Errorf("upstream received different archive")
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"uploadId": uploadID, "committedSize": len(received), "maxChunkSize": importChunkBytes,
			"plan": map[string]any{"memoCount": 3, "attachmentCount": 1, "new": 2, "existing": 1, "renamed": 0, "warnings": []any{}}})
	}))
	defer server.Close()
	client := clientForServer(t, server)
	id, size, preview, err := client.UploadAndPreview(context.Background(), "alice", "memos_pat_test_123456", archive)
	if err != nil {
		t.Fatal(err)
	}
	if id != uploadID || size != int64(len(archive)) || preview.MemoCount != 3 || preview.Existing != 1 || len(preview.Digest) != 64 {
		t.Fatalf("upload/preview = %q %d %#v", id, size, preview)
	}

	committing = true
	result, err := client.Commit(context.Background(), "alice", "memos_pat_test_123456", id, size)
	if err != nil {
		t.Fatal(err)
	}
	if result.Created != 2 || result.Updated != 0 || result.Skipped != 1 || result.WarningCount != 1 || result.FailureCount != 0 {
		t.Fatalf("commit result = %#v", result)
	}
}

func TestClientExportBoundsAndRedirects(t *testing.T) {
	archive := testArchive(t)
	var authorization string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authorization = r.Header.Get("Authorization")
		if r.Method != http.MethodGet || r.URL.Path != "/file/users/alice/export" {
			t.Errorf("export request = %s %s", r.Method, r.URL.Path)
		}
		w.Header().Set("Content-Type", ExportMediaType)
		w.Header().Set("Content-Length", strconv.Itoa(len(archive)))
		_, _ = w.Write(archive)
	}))
	defer server.Close()
	response, err := clientForServer(t, server).OpenExport(context.Background(), "alice", "memos_pat_test_123456")
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil || !bytes.Equal(got, archive) || authorization != "Bearer memos_pat_test_123456" {
		t.Fatalf("export bytes or auth mismatch: err=%v auth=%q", err, authorization)
	}

	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://example.invalid/steal", http.StatusFound)
	}))
	defer redirect.Close()
	parsed, _ := url.Parse(redirect.URL)
	port, _ := strconv.Atoi(parsed.Port())
	noRedirect := redirect.Client()
	noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	client, err := NewClient(parsed.Hostname(), port, noRedirect)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.OpenExport(context.Background(), "alice", "memos_pat_test_123456"); !errors.Is(err, ErrUpstream) {
		t.Fatalf("redirect response error = %v", err)
	}
}

func TestClientRejectsInvalidInputsAndSanitizesIssueText(t *testing.T) {
	if _, err := NewClient("example.com", 5230, nil); err == nil {
		t.Fatal("hostname endpoint accepted")
	}
	if _, err := NewClient("127.0.0.1", 0, nil); err == nil {
		t.Fatal("invalid port accepted")
	}
	for _, name := range []string{"../../other", "with space", "bad/owner", "雪", strings.Repeat("a", 40), "_leading", "trailing-"} {
		if validUsername(name) {
			t.Fatalf("invalid username accepted: %q", name)
		}
	}
	if !validUsername("alice-7") {
		t.Fatal("valid Memos username rejected")
	}
	raw := json.RawMessage(fmt.Sprintf(`{"created":1,"updated":0,"skipped":0,"failed":0,"warnings":[{"memoUid":"","message":"%s"}],"failures":[]}`, strings.Repeat("private memo text", 10)))
	result, err := decodeImportResult(raw)
	if err != nil || result.WarningCount != 1 {
		t.Fatalf("sanitized result = %#v, %v", result, err)
	}
	if strings.Contains(fmt.Sprint(result), "private memo text") {
		t.Fatal("upstream issue text escaped summary")
	}
}

func TestClientCommitTreatsUncertainOrReplacingReportAsUnknown(t *testing.T) {
	for name, handler := range map[string]http.HandlerFunc{
		"upstream-error": func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "secret error body", http.StatusInternalServerError)
		},
		"unexpected-replacement": func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{"uploadId": "upload", "committedSize": 64,
				"report": map[string]any{"created": 0, "updated": 1, "skipped": 0, "failed": 0}})
		},
	} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(handler)
			defer server.Close()
			client := clientForServer(t, server)
			_, err := client.Commit(context.Background(), "alice", "memos_pat_test_123456", "upload", 64)
			if !errors.Is(err, ErrUnknown) {
				t.Fatalf("commit error = %v", err)
			}
		})
	}
}
