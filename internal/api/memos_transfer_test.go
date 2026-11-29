package api

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"homeos/internal/auth"
	"homeos/internal/manifest"
	"homeos/internal/memostransfer"
	"homeos/internal/store"
)

type memosTestDoer struct {
	server *httptest.Server
	client *http.Client
}

func (d memosTestDoer) Do(request *http.Request) (*http.Response, error) {
	copy := request.Clone(request.Context())
	copy.URL.Scheme = "http"
	copy.URL.Host = strings.TrimPrefix(d.server.URL, "http://")
	copy.Host = copy.URL.Host
	return d.client.Do(copy)
}

func memosTestArchive(t *testing.T) []byte {
	t.Helper()
	var result bytes.Buffer
	writer := zip.NewWriter(&result)
	file, err := writer.Create("memos.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write([]byte(`{"memos":[]}`)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return result.Bytes()
}

func signedMemosStreamingRequest(t *testing.T, codec *auth.SessionCodec, privateKey ed25519.PrivateKey,
	path, contentType string, body []byte, requestID, idempotencyKey, digest string) *http.Request {
	t.Helper()
	if digest == "" {
		sum := sha256.Sum256(body)
		digest = hex.EncodeToString(sum[:])
	}
	now := time.Now().UTC().Truncate(time.Second)
	payload, err := auth.DeviceProofContentDigestPayload(http.MethodPost, path, requestID, now, int64(len(body)), digest, idempotencyKey)
	if err != nil {
		t.Fatal(err)
	}
	token, csrf, err := codec.Issue("user-1", "device-1")
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	request.ContentLength = int64(len(body))
	request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
	request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
	request.Header.Set("Content-Type", contentType)
	request.Header.Set("Content-Length", strconv.Itoa(len(body)))
	request.Header.Set("Origin", "https://homeos.test")
	request.Header.Set("X-HomeOS-Content-SHA256", digest)
	request.Header.Set("X-HomeOS-Request-ID", requestID)
	request.Header.Set("X-HomeOS-Timestamp", now.Format(time.RFC3339))
	request.Header.Set("X-HomeOS-Device-Signature", base64.RawURLEncoding.EncodeToString(ed25519.Sign(privateKey, payload)))
	request.Header.Set("Idempotency-Key", idempotencyKey)
	request.Header.Set("X-CSRF-Token", csrf)
	return request
}

func installRunningMemosForTest(t *testing.T, repository *store.Store) manifest.Manifest {
	t.Helper()
	raw, err := os.ReadFile("../../catalog/starter/manifests/memos.json")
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

func TestMemosPortableExportPreviewAndOneUseCommit(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	installRunningMemosForTest(t, repository)
	archive := memosTestArchive(t)
	var upstreamCalls int
	var staged []byte
	const upstreamUploadID = "memos-test-upload-1"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls++
		if r.Header.Get("Authorization") != "Bearer memos_pat_test_secret_123456" {
			t.Errorf("Memos PAT header = %q", r.Header.Get("Authorization"))
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/file/users/alice/export":
			w.Header().Set("Content-Type", memostransfer.ExportMediaType)
			w.Header().Set("Content-Length", strconv.Itoa(len(archive)))
			_, _ = w.Write(archive)
		case r.Method == http.MethodPost && r.URL.Path == "/api/users/alice:importMemos":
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
				t.Errorf("decode import request: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if request.Name != "users/alice" {
				t.Errorf("Memos import target name = %q", request.Name)
			}
			if request.Spec != nil {
				if request.Spec.TotalSize != int64(len(archive)) || request.WriteOffset != 0 || len(request.Data) != 0 {
					t.Errorf("upload creation request = %#v", request)
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"uploadId": upstreamUploadID, "maxChunkSize": 64 << 10})
				return
			}
			if request.UploadID != upstreamUploadID || request.WriteOffset != int64(len(staged)) {
				t.Errorf("upload continuation = %#v", request)
			}
			staged = append(staged, request.Data...)
			if request.ConflictPolicy == "SKIP" {
				if !request.FinishWrite || request.ValidateOnly || len(request.Data) != 0 || !bytes.Equal(staged, archive) {
					t.Errorf("confirmed commit request invalid: %#v", request)
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"uploadId": upstreamUploadID, "committedSize": len(archive),
					"report": map[string]any{"created": 1, "updated": 0, "skipped": 0, "failed": 0,
						"warnings": []any{map[string]any{"memoUid": "private-uid", "message": "private note text"}}, "failures": []any{}}})
				return
			}
			if request.ValidateOnly {
				if !request.FinishWrite || !bytes.Equal(staged, archive) {
					t.Errorf("preview finish invalid: %#v", request)
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"uploadId": upstreamUploadID, "committedSize": len(archive), "maxChunkSize": 64 << 10,
					"plan": map[string]any{"memoCount": 2, "attachmentCount": 1, "new": 2, "existing": 0, "renamed": 0,
						"warnings": []any{map[string]any{"memoUid": "private-uid", "message": "private warning"}}}})
				return
			}
			t.Errorf("unexpected Memos import request: %#v", request)
			w.WriteHeader(http.StatusBadRequest)
		default:
			t.Errorf("unexpected Memos upstream request: %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()
	server.memosHTTPDoer = memosTestDoer{server: upstream, client: upstream.Client()}
	server.host = apiStatusHost{output: []byte(`[{"Service":"memos","State":"running","Health":"healthy"}]`)}

	credentials, _ := json.Marshal(memosCredentials{Username: "alice", PAT: "memos_pat_test_secret_123456"})
	exportPath := "/api/v1/apps/memos/portable-export"
	exportRequest := signedMemosStreamingRequest(t, codec, privateKey, exportPath, "application/json", credentials,
		"memos-export-request-0001", "memos-export-idempotency-0001", "")
	exportResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(exportResponse, exportRequest)
	if exportResponse.Code != http.StatusOK || !bytes.Equal(exportResponse.Body.Bytes(), archive) || exportResponse.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("Memos export response = %d %s", exportResponse.Code, exportResponse.Body.String())
	}

	var multipartBody bytes.Buffer
	form := multipart.NewWriter(&multipartBody)
	if err := form.WriteField("username", "alice"); err != nil {
		t.Fatal(err)
	}
	if err := form.WriteField("pat", "memos_pat_test_secret_123456"); err != nil {
		t.Fatal(err)
	}
	file, err := form.CreateFormFile("archive", "memos.zip")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write(archive); err != nil {
		t.Fatal(err)
	}
	if err := form.Close(); err != nil {
		t.Fatal(err)
	}
	previewPath := "/api/v1/apps/memos/portable-imports"
	previewRequest := signedMemosStreamingRequest(t, codec, privateKey, previewPath, form.FormDataContentType(), multipartBody.Bytes(),
		"memos-preview-request-0001", "memos-preview-idempotency-0001", "")
	previewResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(previewResponse, previewRequest)
	if previewResponse.Code != http.StatusOK {
		t.Fatalf("Memos preview response = %d %s", previewResponse.Code, previewResponse.Body.String())
	}
	var preview struct {
		PreviewID string `json:"previewId"`
		Preview   struct {
			Digest       string `json:"digest"`
			MemoCount    int    `json:"memoCount"`
			WarningCount int    `json:"warningCount"`
		} `json:"preview"`
		Conflict string `json:"conflictPolicy"`
	}
	if err := json.Unmarshal(previewResponse.Body.Bytes(), &preview); err != nil {
		t.Fatal(err)
	}
	if preview.PreviewID == "" || preview.Preview.MemoCount != 2 || preview.Preview.WarningCount != 1 || preview.Conflict != "SKIP" || strings.Contains(previewResponse.Body.String(), "private warning") {
		t.Fatalf("unsafe or incomplete Memos preview response: %s", previewResponse.Body.String())
	}

	commitBody, _ := json.Marshal(memosPreviewRequest{PreviewDigest: preview.Preview.Digest,
		Username: "alice", PAT: "memos_pat_test_secret_123456", Confirm: true})
	commitPath := "/api/v1/apps/memos/portable-imports/" + preview.PreviewID + "/commit"
	commitRequest := signedMemosStreamingRequest(t, codec, privateKey, commitPath, "application/json", commitBody,
		"memos-commit-request-0001", "memos-commit-idempotency-0001", "")
	commitResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(commitResponse, commitRequest)
	if commitResponse.Code != http.StatusOK || !strings.Contains(commitResponse.Body.String(), `"outcome":"complete"`) || strings.Contains(commitResponse.Body.String(), "private note text") {
		t.Fatalf("Memos commit response = %d %s", commitResponse.Code, commitResponse.Body.String())
	}
	if upstreamCalls != 4 {
		t.Fatalf("upstream request count = %d, want export, upload-init, upload+preview, commit", upstreamCalls)
	}

	replayBody, _ := json.Marshal(memosPreviewRequest{PreviewDigest: preview.Preview.Digest,
		Username: "alice", PAT: "memos_pat_test_secret_123456", Confirm: true})
	replay := signedMemosStreamingRequest(t, codec, privateKey, commitPath, "application/json", replayBody,
		"memos-commit-request-0002", "memos-commit-idempotency-0002", "")
	replayResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(replayResponse, replay)
	if replayResponse.Code != http.StatusNotFound || upstreamCalls != 4 {
		t.Fatalf("replayed preview commit = %d, calls=%d body=%s", replayResponse.Code, upstreamCalls, replayResponse.Body.String())
	}

	audit, err := repository.ListAudit(context.Background(), 20)
	if err != nil {
		t.Fatal(err)
	}
	encodedAudit, _ := json.Marshal(audit)
	if bytes.Contains(encodedAudit, []byte("memos_pat_test_secret_123456")) || bytes.Contains(encodedAudit, []byte("private note text")) {
		t.Fatal("Memos credentials or note text entered HomeOS audit records")
	}
}

func TestMemosPortableImportRejectsBodyDigestMismatchAndViewer(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	installRunningMemosForTest(t, repository)
	archive := memosTestArchive(t)
	var multipartBody bytes.Buffer
	form := multipart.NewWriter(&multipartBody)
	_ = form.WriteField("username", "alice")
	_ = form.WriteField("pat", "memos_pat_test_secret_123456")
	file, _ := form.CreateFormFile("archive", "memos.zip")
	_, _ = file.Write(archive)
	_ = form.Close()
	path := "/api/v1/apps/memos/portable-imports"
	request := signedMemosStreamingRequest(t, codec, privateKey, path, form.FormDataContentType(), multipartBody.Bytes(),
		"memos-digest-mismatch-0001", "memos-digest-idempotency-0001", strings.Repeat("0", 64))
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "memos_body_digest_invalid") {
		t.Fatalf("body digest mismatch response = %d %s", response.Code, response.Body.String())
	}
	trailingBody := append(append([]byte(nil), multipartBody.Bytes()...), []byte("unparsed-epilogue")...)
	trailing := signedMemosStreamingRequest(t, codec, privateKey, path, form.FormDataContentType(), trailingBody,
		"memos-trailing-data-00001", "memos-trailing-idempotency-01", "")
	trailingResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(trailingResponse, trailing)
	if trailingResponse.Code != http.StatusBadRequest {
		t.Fatalf("multipart epilogue response = %d %s", trailingResponse.Code, trailingResponse.Body.String())
	}

	viewerServer, viewerRepository, viewerKey, viewerCodec := newTestServer(t, "viewer")
	defer viewerRepository.Close()
	installRunningMemosForTest(t, viewerRepository)
	credentials, _ := json.Marshal(memosCredentials{Username: "alice", PAT: "memos_pat_test_secret_123456"})
	exportDenied := signedMemosStreamingRequest(t, viewerCodec, viewerKey, "/api/v1/apps/memos/portable-export", "application/json", credentials,
		"memos-export-viewer-denied-01", "memos-export-viewer-idempotency", "")
	exportDeniedResponse := httptest.NewRecorder()
	viewerServer.Handler().ServeHTTP(exportDeniedResponse, exportDenied)
	if exportDeniedResponse.Code != http.StatusForbidden {
		t.Fatalf("viewer Memos export = %d %s", exportDeniedResponse.Code, exportDeniedResponse.Body.String())
	}
	denied := signedMemosStreamingRequest(t, viewerCodec, viewerKey, path, form.FormDataContentType(), multipartBody.Bytes(),
		"memos-viewer-denied-000001", "memos-viewer-idempotency-0001", "")
	deniedResponse := httptest.NewRecorder()
	viewerServer.Handler().ServeHTTP(deniedResponse, denied)
	if deniedResponse.Code != http.StatusForbidden {
		t.Fatalf("viewer import preview = %d %s", deniedResponse.Code, deniedResponse.Body.String())
	}
}

func TestMemosMultipartRejectsWrongOrderAndUnexpectedParts(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	archive := memosTestArchive(t)
	for index, scenario := range []string{"wrong-order", "extra-part"} {
		var body bytes.Buffer
		form := multipart.NewWriter(&body)
		if scenario == "wrong-order" {
			_ = form.WriteField("pat", "memos_pat_test_secret_123456")
			_ = form.WriteField("username", "alice")
		} else {
			_ = form.WriteField("username", "alice")
			_ = form.WriteField("pat", "memos_pat_test_secret_123456")
		}
		file, err := form.CreateFormFile("archive", "memos.zip")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = file.Write(archive)
		if scenario == "extra-part" {
			_ = form.WriteField("unexpected", "value")
		}
		_ = form.Close()
		request := signedMemosStreamingRequest(t, codec, privateKey, "/api/v1/apps/memos/portable-imports", form.FormDataContentType(), body.Bytes(),
			fmt.Sprintf("memos-multipart-invalid-%06d", index), fmt.Sprintf("memos-multipart-idempotency-%06d", index), "")
		response := httptest.NewRecorder()
		server.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusBadRequest {
			t.Fatalf("%s multipart response = %d %s", scenario, response.Code, response.Body.String())
		}
	}
}
