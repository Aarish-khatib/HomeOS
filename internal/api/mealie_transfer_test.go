package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"homeos/internal/manifest"
	mealietransfer "homeos/internal/mealie"
	"homeos/internal/store"
)

func installRunningMealieForTest(t *testing.T, repository *store.Store) {
	t.Helper()
	raw, err := os.ReadFile("../../catalog/starter/manifests/mealie.json")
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
}

type mealieTestDoer struct {
	server *httptest.Server
	client *http.Client
}

func (d mealieTestDoer) Do(request *http.Request) (*http.Response, error) {
	copy := request.Clone(request.Context())
	copy.URL.Scheme = "http"
	copy.URL.Host = strings.TrimPrefix(d.server.URL, "http://")
	copy.Host = copy.URL.Host
	return d.client.Do(copy)
}

func TestMealieSignedExportPreviewAndImport(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	installRunningMealieForTest(t, repository)
	server.host = apiStatusHost{output: []byte(`[{"Service":"mealie","State":"running","Health":"healthy"}]`)}
	sourceID := "00000000-0000-0000-0000-000000000001"
	targetID := "00000000-0000-0000-0000-000000000002"
	var creates atomic.Int32
	var dropNextCreate atomic.Bool
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/users/self":
			id := sourceID
			if token == "target-token-abcdefghijkl" {
				id = targetID
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"id":"`+id+`"}`)
		case r.Method == http.MethodGet && r.URL.Path == "/api/recipes/source-pie":
			if token != "source-token-abcdefghijkl" {
				t.Errorf("source fetch used wrong token")
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, string(sourceRecipeJSON()))
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/recipes/") && r.URL.Path != "/api/recipes/source-pie":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{}`)
		case r.Method == http.MethodPost && r.URL.Path == "/api/recipes/create/html-or-json":
			if token != "target-token-abcdefghijkl" {
				t.Errorf("create used wrong account token")
			}
			var body struct {
				Data       string `json:"data"`
				URL        string `json:"url"`
				Tags       bool   `json:"includeTags"`
				Categories bool   `json:"includeCategories"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("decode create body: %v", err)
			}
			if body.URL != "" || !body.Tags || !body.Categories || !strings.Contains(body.Data, `"name":"Apple Pie"`) || strings.Contains(body.Data, `"userId"`) {
				t.Errorf("unsafe or incomplete create payload: %+v", body)
			}
			creates.Add(1)
			if dropNextCreate.Swap(false) {
				connection, _, hijackErr := w.(http.Hijacker).Hijack()
				if hijackErr != nil {
					t.Errorf("hijack dropped Mealie create: %v", hijackErr)
					return
				}
				_ = connection.Close()
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `"pie"`)
		default:
			t.Errorf("unexpected Mealie request: %s %s", r.Method, r.URL.String())
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()
	server.mealieHTTPDoer = mealieTestDoer{server: upstream, client: upstream.Client()}

	exportBody, _ := json.Marshal(mealieExportRequest{PAT: "source-token-abcdefghijkl", RecipeSlugs: []string{"source-pie"}})
	exportRequest := signedMemosStreamingRequest(t, codec, privateKey, "/api/v1/apps/mealie/portable-export", "application/json", exportBody,
		"mealie-export-request-0001", "mealie-export-idempotency-001", "")
	exportResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(exportResponse, exportRequest)
	if exportResponse.Code != http.StatusOK || exportResponse.Header().Get("Cache-Control") != "no-store" || exportResponse.Header().Get("Content-Type") != "application/zip" {
		t.Fatalf("export response = %d %s", exportResponse.Code, exportResponse.Body.String())
	}
	exportedRecipes, err := mealietransfer.ParseArchive(exportResponse.Body.Bytes())
	if err != nil || len(exportedRecipes) != 1 || strings.Contains(string(exportedRecipes[0].Data), sourceID) {
		t.Fatalf("export archive did not remove source identity: recipes=%d err=%v", len(exportedRecipes), err)
	}

	archive, _, err := mealietransfer.BuildArchive([][]byte{sourceRecipeJSON()})
	if err != nil {
		t.Fatal(err)
	}
	previewBody := mealieMultipart(t, "target-token-abcdefghijkl", "", "", false, archive)
	previewRequest := signedMemosStreamingRequest(t, codec, privateKey, "/api/v1/apps/mealie/portable-imports", previewBody.contentType, previewBody.data,
		"mealie-preview-request-0001", "mealie-preview-idempotency-001", "")
	previewResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(previewResponse, previewRequest)
	if previewResponse.Code != http.StatusCreated {
		t.Fatalf("preview response = %d %s", previewResponse.Code, previewResponse.Body.String())
	}
	var preview struct {
		PreviewID     string                 `json:"previewId"`
		PreviewDigest string                 `json:"previewDigest"`
		ArchiveDigest string                 `json:"archiveDigest"`
		Preview       mealietransfer.Preview `json:"preview"`
	}
	if err := json.Unmarshal(previewResponse.Body.Bytes(), &preview); err != nil || preview.PreviewID == "" || preview.Preview.ImportCount != 1 {
		t.Fatalf("preview=%+v err=%v body=%s", preview, err, previewResponse.Body.String())
	}
	if strings.Contains(previewResponse.Body.String(), "ingredient") || strings.Contains(previewResponse.Body.String(), sourceID) {
		t.Fatalf("preview leaked recipe data: %s", previewResponse.Body.String())
	}

	commitBody := mealieMultipart(t, "target-token-abcdefghijkl", preview.PreviewID, preview.PreviewDigest, true, archive)
	commitPath := "/api/v1/apps/mealie/portable-imports/" + preview.PreviewID + "/commit"
	// A valid PAT for a different Mealie account cannot use the preview or
	// consume it. The matching target PAT remains able to complete the import.
	wrongAccountBody := mealieMultipart(t, "source-token-abcdefghijkl", preview.PreviewID, preview.PreviewDigest, true, archive)
	wrongAccountRequest := signedMemosStreamingRequest(t, codec, privateKey, commitPath, wrongAccountBody.contentType, wrongAccountBody.data,
		"mealie-commit-wrong-account", "mealie-commit-wrong-account-1", "")
	wrongAccountResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(wrongAccountResponse, wrongAccountRequest)
	if wrongAccountResponse.Code != http.StatusConflict || creates.Load() != 0 {
		t.Fatalf("wrong-account commit=%d %s creates=%d", wrongAccountResponse.Code, wrongAccountResponse.Body.String(), creates.Load())
	}
	// The preview ID in the URL and multipart body must agree.
	mismatchedPath := "/api/v1/apps/mealie/portable-imports/" + strings.Repeat("A", 43) + "/commit"
	mismatchedRequest := signedMemosStreamingRequest(t, codec, privateKey, mismatchedPath, commitBody.contentType, commitBody.data,
		"mealie-commit-path-mismatch", "mealie-commit-path-mismatch1", "")
	mismatchedResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(mismatchedResponse, mismatchedRequest)
	if mismatchedResponse.Code != http.StatusBadRequest || creates.Load() != 0 {
		t.Fatalf("path-mismatch commit=%d %s creates=%d", mismatchedResponse.Code, mismatchedResponse.Body.String(), creates.Load())
	}
	commitRequest := signedMemosStreamingRequest(t, codec, privateKey, commitPath, commitBody.contentType, commitBody.data,
		"mealie-commit-request-0001", "mealie-commit-idempotency-001", "")
	commitResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(commitResponse, commitRequest)
	var result mealieCommitResponse
	if err := json.Unmarshal(commitResponse.Body.Bytes(), &result); err != nil || commitResponse.Code != http.StatusOK || result.Outcome != "complete" || result.CreatedCount != 1 || creates.Load() != 1 {
		t.Fatalf("commit response=%d body=%s result=%+v creates=%d err=%v", commitResponse.Code, commitResponse.Body.String(), result, creates.Load(), err)
	}
	// Replay is refused before another upstream create.
	replayRequest := signedMemosStreamingRequest(t, codec, privateKey, commitPath, commitBody.contentType, commitBody.data,
		"mealie-commit-request-0002", "mealie-commit-idempotency-002", "")
	replayResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(replayResponse, replayRequest)
	if replayResponse.Code != http.StatusConflict || creates.Load() != 1 {
		t.Fatalf("replay response=%d creates=%d body=%s", replayResponse.Code, creates.Load(), replayResponse.Body.String())
	}

	unknownRecipe := bytes.Replace(sourceRecipeJSON(), []byte(`"slug":"pie"`), []byte(`"slug":"pie-unknown"`), 1)
	unknownArchive, _, err := mealietransfer.BuildArchive([][]byte{unknownRecipe})
	if err != nil {
		t.Fatal(err)
	}
	unknownPreviewBody := mealieMultipart(t, "target-token-abcdefghijkl", "", "", false, unknownArchive)
	unknownPreviewRequest := signedMemosStreamingRequest(t, codec, privateKey, "/api/v1/apps/mealie/portable-imports", unknownPreviewBody.contentType, unknownPreviewBody.data,
		"mealie-preview-request-0002", "mealie-preview-idempotency-002", "")
	unknownPreviewResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(unknownPreviewResponse, unknownPreviewRequest)
	var unknownPreview struct {
		PreviewID     string `json:"previewId"`
		PreviewDigest string `json:"previewDigest"`
	}
	if err := json.Unmarshal(unknownPreviewResponse.Body.Bytes(), &unknownPreview); err != nil || unknownPreviewResponse.Code != http.StatusCreated {
		t.Fatalf("unknown preview=%d %s err=%v", unknownPreviewResponse.Code, unknownPreviewResponse.Body.String(), err)
	}
	dropNextCreate.Store(true)
	unknownCommitBody := mealieMultipart(t, "target-token-abcdefghijkl", unknownPreview.PreviewID, unknownPreview.PreviewDigest, true, unknownArchive)
	unknownCommitPath := "/api/v1/apps/mealie/portable-imports/" + unknownPreview.PreviewID + "/commit"
	unknownCommitRequest := signedMemosStreamingRequest(t, codec, privateKey, unknownCommitPath, unknownCommitBody.contentType, unknownCommitBody.data,
		"mealie-unknown-request-0001", "mealie-unknown-idempotency-01", "")
	unknownCommitResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(unknownCommitResponse, unknownCommitRequest)
	var unknownResult mealieCommitResponse
	if err := json.Unmarshal(unknownCommitResponse.Body.Bytes(), &unknownResult); err != nil || unknownCommitResponse.Code != http.StatusOK || unknownResult.Outcome != "unknown" || creates.Load() != 2 {
		t.Fatalf("unknown commit=%d %s result=%+v creates=%d err=%v", unknownCommitResponse.Code, unknownCommitResponse.Body.String(), unknownResult, creates.Load(), err)
	}
	unknownReplay := signedMemosStreamingRequest(t, codec, privateKey, unknownCommitPath, unknownCommitBody.contentType, unknownCommitBody.data,
		"mealie-unknown-request-0002", "mealie-unknown-idempotency-02", "")
	unknownReplayResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(unknownReplayResponse, unknownReplay)
	if unknownReplayResponse.Code != http.StatusConflict || creates.Load() != 2 {
		t.Fatalf("unknown replay=%d creates=%d body=%s", unknownReplayResponse.Code, creates.Load(), unknownReplayResponse.Body.String())
	}
}

type mealieMultipartBody struct {
	data        []byte
	contentType string
}

func mealieMultipart(t *testing.T, pat, previewID, previewDigest string, confirm bool, archive []byte) mealieMultipartBody {
	t.Helper()
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	_ = form.WriteField("pat", pat)
	if previewID != "" {
		_ = form.WriteField("previewId", previewID)
		_ = form.WriteField("previewDigest", previewDigest)
		_ = form.WriteField("confirm", strconv.FormatBool(confirm))
	}
	file, err := form.CreateFormFile("archive", "recipes.zip")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = file.Write(archive)
	contentType := form.FormDataContentType()
	if err := form.Close(); err != nil {
		t.Fatal(err)
	}
	return mealieMultipartBody{data: body.Bytes(), contentType: contentType}
}

func sourceRecipeJSON() []byte {
	return []byte(`{"id":"` + "00000000-0000-0000-0000-000000000099" + `","userId":"source-user","householdId":"source-house","groupId":"source-group","name":"Apple Pie","slug":"pie","image":"pie.webp","assets":[{"name":"photo"}],"comments":[{"text":"private"}],"recipeIngredient":[{"referenceId":"10000000-0000-4000-8000-000000000001","quantity":2,"food":{"id":"source-food","name":"apple"},"unit":{"id":"source-unit","name":"cup"}}],"recipeInstructions":[{"text":"Bake"}],"tags":[{"id":"source-tag","groupId":"source-group","name":"dessert","slug":"dessert"}],"recipeCategory":[{"id":"source-category","groupId":"source-group","name":"pies","slug":"pies"}]}`)
}
