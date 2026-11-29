//go:build linux

package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	mealietransfer "homeos/internal/mealie"
)

type liveMealieDoer interface {
	Do(*http.Request) (*http.Response, error)
}

type dropMealieCreateResponse struct {
	base liveMealieDoer
	next atomic.Bool
}

func (d *dropMealieCreateResponse) Do(request *http.Request) (*http.Response, error) {
	response, err := d.base.Do(request)
	if err == nil && response != nil && request.Method == http.MethodPost && request.URL.Path == "/api/recipes/create/html-or-json" && d.next.CompareAndSwap(true, false) {
		return response, errors.New("disposable Mealie response intentionally dropped")
	}
	return response, err
}

// TestMealieSignedRoutesExactImageDisposableDocker runs the signed HomeOS
// export/preview/commit routes against the pinned Mealie container. It uses
// throwaway source/target groups, a private Docker bridge and tmpfs-only data.
func TestMealieSignedRoutesExactImageDisposableDocker(t *testing.T) {
	if os.Getenv("HOMEOS_TEST_MEALIE_TRANSFER_DOCKER") != "1" {
		t.Skip("set HOMEOS_TEST_MEALIE_TRANSFER_DOCKER=1 to qualify signed Mealie routes against disposable Docker")
	}
	if os.Geteuid() != 0 {
		t.Skip("disposable Mealie route qualification requires root")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skipf("Docker CLI is unavailable: %v", err)
	}
	if output, err := exec.Command("docker", "info", "--format", "{{.ServerVersion}}").CombinedOutput(); err != nil {
		t.Skipf("local Docker engine is unavailable: %v: %s", err, output)
	}
	var nonce [8]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	name := "homeos-mealie-api-qa-" + hex.EncodeToString(nonce[:])
	network := name + "-net"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if output, err := exec.CommandContext(ctx, "docker", "network", "create", network).CombinedOutput(); err != nil {
		t.Fatalf("create disposable Mealie network: %v: %s", err, output)
	}
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cleanupCancel()
		_ = exec.CommandContext(cleanupCtx, "docker", "rm", "--force", name).Run()
		_ = exec.CommandContext(cleanupCtx, "docker", "network", "rm", network).Run()
	})
	args := []string{"run", "--detach", "--name", name, "--network", network, "--tmpfs", "/app/data:rw,size=256m",
		"--env", "ALLOW_SIGNUP=true", "--env", "BASE_URL=http://mealie:9000", "--entrypoint", "/bin/bash", mealieImage,
		"-ec", "cd /app && . /opt/mealie/bin/activate && chown 911:911 /app/data && exec setpriv --reuid=911 --regid=911 --clear-groups --inh-caps=-all --ambient-caps=-all -- mealie"}
	if output, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput(); err != nil {
		t.Fatalf("start pinned Mealie container: %v: %s", err, output)
	}
	inspect, err := exec.CommandContext(ctx, "docker", "inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", name).Output()
	if err != nil || net.ParseIP(strings.TrimSpace(string(inspect))) == nil {
		t.Fatalf("inspect Mealie address: %v", err)
	}
	ip := strings.TrimSpace(string(inspect))
	transport := &http.Transport{Proxy: nil}
	baseDoer := &http.Client{Transport: transport, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	t.Cleanup(transport.CloseIdleConnections)
	upstream := "http://" + net.JoinHostPort(ip, "9000")
	waitForLiveMealieAPI(t, ctx, upstream, baseDoer)
	sourcePAT, sourceAccount, _ := createLiveMealieAccount(t, ctx, baseDoer, upstream, "source", "Disposable-HomeOS-QA-2026")
	targetPAT, targetAccount, _ := createLiveMealieAccount(t, ctx, baseDoer, upstream, "target", "Disposable-HomeOS-QA-2026")
	foodID, unitID := createLiveMealieOrganizers(t, ctx, baseDoer, upstream, sourcePAT)
	createLiveMealieRecipe(t, ctx, baseDoer, upstream, sourcePAT, "HomeOS QA Apple Pie", "homeos-qa-apple-pie", foodID, unitID, "10000000-0000-4000-8000-000000000001")
	createLiveMealieRecipe(t, ctx, baseDoer, upstream, sourcePAT, "HomeOS QA Tomato Soup", "homeos-qa-tomato-soup", foodID, unitID, "20000000-0000-4000-8000-000000000002")
	createLiveMealieRecipe(t, ctx, baseDoer, upstream, sourcePAT, "HomeOS QA Dropped Cake", "homeos-qa-dropped-cake", foodID, unitID, "30000000-0000-4000-8000-000000000003")

	dropper := &dropMealieCreateResponse{base: baseDoer}
	server, repository, privateKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	installRunningMealieForTest(t, repository)
	server.host = apiStatusHost{output: []byte(`[{"Service":"mealie","State":"running","Health":"healthy"}]`), endpointAddress: ip}
	server.mealieHTTPDoer = dropper

	// Pre-create one of the source recipes in the target group so preview and
	// commit exercise the live destination SKIP recheck.
	client, err := mealietransfer.NewClient(ip, 9000, baseDoer)
	if err != nil {
		t.Fatal(err)
	}
	conflictRaw, err := client.FetchRecipe(ctx, sourcePAT, "homeos-qa-apple-pie")
	if err != nil {
		t.Fatalf("fetch conflict fixture: %v", err)
	}
	conflictArchive, _, err := mealietransfer.BuildArchive([][]byte{conflictRaw})
	clear(conflictRaw)
	if err != nil {
		t.Fatalf("build conflict fixture archive: %v", err)
	}
	conflictRows, err := mealietransfer.ParseArchive(conflictArchive)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.CreateRecipe(ctx, targetPAT, conflictRows[0].Data); err != nil {
		t.Fatalf("create target collision fixture: %v", err)
	}
	clearMealieTestRows(conflictRows)
	clear(conflictArchive)

	exportBody, _ := json.Marshal(mealieExportRequest{PAT: sourcePAT, RecipeSlugs: []string{"homeos-qa-apple-pie", "homeos-qa-tomato-soup"}})
	exportRequest := signedMemosStreamingRequest(t, codec, privateKey, "/api/v1/apps/mealie/portable-export", "application/json", exportBody,
		"live-mealie-export-0001", "live-mealie-export-idempotency1", "")
	exportResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(exportResponse, exportRequest)
	if exportResponse.Code != http.StatusOK {
		t.Fatalf("live signed Mealie export = %d %s", exportResponse.Code, exportResponse.Body.String())
	}
	archive := append([]byte(nil), exportResponse.Body.Bytes()...)
	defer clear(archive)
	rows, err := mealietransfer.ParseArchive(archive)
	if err != nil || len(rows) != 2 {
		t.Fatalf("live signed export archive rows=%d err=%v", len(rows), err)
	}
	var portableRecipe map[string]any
	if err := json.Unmarshal(rows[0].Data, &portableRecipe); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"id", "userId", "householdId", "image", "assets", "comments"} {
		if _, exists := portableRecipe[key]; exists {
			t.Fatalf("live signed export retained source field %q", key)
		}
	}
	if portableRecipe["groupId"] != "00000000-0000-4000-8000-000000000000" {
		t.Fatal("live signed export did not use the portable UUIDv4 group sentinel")
	}
	clearMealieTestRows(rows)

	previewBody := mealieMultipart(t, targetPAT, "", "", false, archive)
	previewRequest := signedMemosStreamingRequest(t, codec, privateKey, "/api/v1/apps/mealie/portable-imports", previewBody.contentType, previewBody.data,
		"live-mealie-preview-0001", "live-mealie-preview-idempo1", "")
	previewResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(previewResponse, previewRequest)
	if previewResponse.Code != http.StatusCreated {
		t.Fatalf("live signed Mealie preview = %d %s", previewResponse.Code, previewResponse.Body.String())
	}
	var preview mealiePreviewResponse
	if err := json.Unmarshal(previewResponse.Body.Bytes(), &preview); err != nil || preview.Preview.ImportCount != 1 || preview.Preview.SkippedCount != 1 {
		t.Fatalf("live preview conflict policy = import %d skip %d err %v", preview.Preview.ImportCount, preview.Preview.SkippedCount, err)
	}
	commitBody := mealieMultipart(t, targetPAT, preview.PreviewID, preview.PreviewDigest, true, archive)
	commitPath := "/api/v1/apps/mealie/portable-imports/" + preview.PreviewID + "/commit"
	commitRequest := signedMemosStreamingRequest(t, codec, privateKey, commitPath, commitBody.contentType, commitBody.data,
		"live-mealie-commit-0001", "live-mealie-commit-idempotent1", "")
	commitResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(commitResponse, commitRequest)
	var committed mealieCommitResponse
	if err := json.Unmarshal(commitResponse.Body.Bytes(), &committed); err != nil || commitResponse.Code != http.StatusOK || committed.Outcome != "complete" || committed.CreatedCount != 1 || committed.SkippedCount != 1 {
		t.Fatalf("live commit = %d %s result=%+v err=%v", commitResponse.Code, commitResponse.Body.String(), committed, err)
	}
	if exists, err := client.RecipeExists(ctx, targetPAT, "homeos-qa-tomato-soup"); err != nil || !exists {
		t.Fatalf("live import did not create the non-conflicting recipe: exists=%v err=%v", exists, err)
	}

	droppedExportBody, _ := json.Marshal(mealieExportRequest{PAT: sourcePAT, RecipeSlugs: []string{"homeos-qa-dropped-cake"}})
	droppedExportRequest := signedMemosStreamingRequest(t, codec, privateKey, "/api/v1/apps/mealie/portable-export", "application/json", droppedExportBody,
		"live-mealie-export-0002", "live-mealie-export-idempotency2", "")
	droppedExportResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(droppedExportResponse, droppedExportRequest)
	if droppedExportResponse.Code != http.StatusOK {
		t.Fatalf("live dropped-response fixture export = %d %s", droppedExportResponse.Code, droppedExportResponse.Body.String())
	}
	droppedArchive := append([]byte(nil), droppedExportResponse.Body.Bytes()...)
	defer clear(droppedArchive)
	droppedPreviewBody := mealieMultipart(t, targetPAT, "", "", false, droppedArchive)
	droppedPreviewRequest := signedMemosStreamingRequest(t, codec, privateKey, "/api/v1/apps/mealie/portable-imports", droppedPreviewBody.contentType, droppedPreviewBody.data,
		"live-mealie-preview-0002", "live-mealie-preview-idempotency2", "")
	droppedPreviewResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(droppedPreviewResponse, droppedPreviewRequest)
	var droppedPreview mealiePreviewResponse
	if err := json.Unmarshal(droppedPreviewResponse.Body.Bytes(), &droppedPreview); err != nil || droppedPreviewResponse.Code != http.StatusCreated {
		t.Fatalf("live dropped preview = %d %s err=%v", droppedPreviewResponse.Code, droppedPreviewResponse.Body.String(), err)
	}
	dropper.next.Store(true)
	droppedCommitBody := mealieMultipart(t, targetPAT, droppedPreview.PreviewID, droppedPreview.PreviewDigest, true, droppedArchive)
	droppedCommitPath := "/api/v1/apps/mealie/portable-imports/" + droppedPreview.PreviewID + "/commit"
	droppedCommitRequest := signedMemosStreamingRequest(t, codec, privateKey, droppedCommitPath, droppedCommitBody.contentType, droppedCommitBody.data,
		"live-mealie-dropped-commit1", "live-mealie-dropped-idempot1", "")
	droppedCommitResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(droppedCommitResponse, droppedCommitRequest)
	var droppedResult mealieCommitResponse
	if err := json.Unmarshal(droppedCommitResponse.Body.Bytes(), &droppedResult); err != nil || droppedCommitResponse.Code != http.StatusOK || droppedResult.Outcome != "unknown" {
		t.Fatalf("live dropped commit = %d %s result=%+v err=%v", droppedCommitResponse.Code, droppedCommitResponse.Body.String(), droppedResult, err)
	}
	if exists, err := client.RecipeExists(ctx, targetPAT, "homeos-qa-dropped-cake"); err != nil || !exists {
		t.Fatalf("dropped-response fixture was not actually applied upstream: exists=%v err=%v", exists, err)
	}
	droppedReplay := signedMemosStreamingRequest(t, codec, privateKey, droppedCommitPath, droppedCommitBody.contentType, droppedCommitBody.data,
		"live-mealie-dropped-replay1", "live-mealie-dropped-replayid1", "")
	droppedReplayResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(droppedReplayResponse, droppedReplay)
	if droppedReplayResponse.Code != http.StatusConflict {
		t.Fatalf("live dropped-write replay was not refused: %d %s", droppedReplayResponse.Code, droppedReplayResponse.Body.String())
	}
	if sourceAccount == targetAccount {
		t.Fatal("live source and target account IDs unexpectedly match")
	}
}

func clearMealieTestRows(rows []mealietransfer.Recipe) {
	for i := range rows {
		clear(rows[i].Data)
		rows[i].Data = nil
	}
}

func waitForLiveMealieAPI(t *testing.T, ctx context.Context, endpoint string, client *http.Client) {
	t.Helper()
	deadline := time.NewTimer(2 * time.Minute)
	defer deadline.Stop()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		request, _ := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+"/api/app/about", nil)
		response, err := client.Do(request)
		if err == nil && response != nil {
			body, readErr := io.ReadAll(io.LimitReader(response.Body, 64<<10))
			_ = response.Body.Close()
			if readErr == nil && response.StatusCode == http.StatusOK && strings.Contains(string(body), `"version":"v3.31.0"`) {
				return
			}
		}
		select {
		case <-ctx.Done():
			t.Fatalf("wait for disposable Mealie: %v", ctx.Err())
		case <-deadline.C:
			t.Fatal("disposable Mealie did not become ready")
		case <-ticker.C:
		}
	}
}

func createLiveMealieAccount(t *testing.T, ctx context.Context, client *http.Client, base, suffix, password string) (pat, accountID, groupID string) {
	t.Helper()
	username := "qa-" + suffix
	registration := map[string]any{"group": "homeos-" + suffix, "email": username + "@example.test", "username": username,
		"fullName": "HomeOS QA " + suffix, "password": password, "passwordConfirm": password, "seedData": false}
	_, body := mealieJSONRequest(t, ctx, client, base, http.MethodPost, "/api/users/register", "", registration, http.StatusCreated)
	var created struct {
		ID      string `json:"id"`
		GroupID string `json:"groupId"`
	}
	if err := json.Unmarshal(body, &created); err != nil || created.ID == "" || created.GroupID == "" {
		t.Fatal("disposable account registration response is invalid")
	}
	form := url.Values{"username": {username}, "password": {password}, "remember_me": {"false"}}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/api/auth/token", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("authenticate disposable Mealie account: %v", err)
	}
	loginBody, readErr := io.ReadAll(io.LimitReader(response.Body, 64<<10))
	_ = response.Body.Close()
	if readErr != nil || response.StatusCode != http.StatusOK {
		t.Fatal("disposable Mealie account authentication failed")
	}
	var login struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(loginBody, &login); err != nil || login.AccessToken == "" {
		t.Fatal("disposable Mealie access token is invalid")
	}
	_, tokenBody := mealieJSONRequest(t, ctx, client, base, http.MethodPost, "/api/users/api-tokens", login.AccessToken,
		map[string]string{"name": "HomeOS disposable qualification", "integrationId": "generic"}, http.StatusCreated)
	var token struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(tokenBody, &token); err != nil || token.Token == "" {
		t.Fatal("disposable Mealie API token is invalid")
	}
	accountID, err = liveMealieSelfID(ctx, base, client, token.Token)
	if err != nil || accountID != created.ID {
		t.Fatalf("bind Mealie token to account UUID: %v", err)
	}
	return token.Token, accountID, created.GroupID
}

func liveMealieSelfID(ctx context.Context, base string, client *http.Client, pat string) (string, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/api/users/self", nil)
	if err != nil {
		return "", err
	}
	request.Header.Set("Authorization", "Bearer "+pat)
	response, err := client.Do(request)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", mealietransfer.ErrUpstream
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 64<<10))
	if err != nil {
		return "", err
	}
	var user struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &user); err != nil || !mealietransferAccountIDValid(user.ID) {
		return "", mealietransfer.ErrUpstream
	}
	return strings.ToLower(user.ID), nil
}

func mealietransferAccountIDValid(value string) bool {
	if len(value) != 36 {
		return false
	}
	for index, char := range value {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			if char != '-' {
				return false
			}
			continue
		}
		if !(char >= '0' && char <= '9' || char >= 'a' && char <= 'f' || char >= 'A' && char <= 'F') {
			return false
		}
	}
	return true
}

func createLiveMealieOrganizers(t *testing.T, ctx context.Context, client *http.Client, base, pat string) (string, string) {
	t.Helper()
	_, foodBody := mealieJSONRequest(t, ctx, client, base, http.MethodPost, "/api/foods", pat, map[string]string{"name": "QA Apple"}, http.StatusCreated)
	_, unitBody := mealieJSONRequest(t, ctx, client, base, http.MethodPost, "/api/units", pat, map[string]string{"name": "QA Cup", "abbreviation": "cup"}, http.StatusCreated)
	var food, unit struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if err := json.Unmarshal(foodBody, &food); err != nil || food.ID == "" || food.Name == "" {
		t.Fatal("create disposable Mealie food")
	}
	if err := json.Unmarshal(unitBody, &unit); err != nil || unit.ID == "" || unit.Name == "" {
		t.Fatal("create disposable Mealie unit")
	}
	return food.ID, unit.ID
}

func createLiveMealieRecipe(t *testing.T, ctx context.Context, client *http.Client, base, pat, name, slug, foodID, unitID, referenceID string) {
	t.Helper()
	_, body := mealieJSONRequest(t, ctx, client, base, http.MethodPost, "/api/recipes", pat, map[string]string{"name": name}, http.StatusCreated)
	var actualSlug string
	if err := json.Unmarshal(body, &actualSlug); err != nil || actualSlug != slug {
		t.Fatalf("create disposable Mealie recipe slug: want %q", slug)
	}
	recipe := map[string]any{"name": name, "description": "Disposable HomeOS portability test",
		"recipeIngredient": []any{map[string]any{"referenceId": referenceID, "quantity": 2,
			"food": map[string]any{"id": foodID, "name": "QA Apple"}, "unit": map[string]any{"id": unitID, "name": "QA Cup"}}},
		"recipeInstructions": []any{map[string]any{"text": "Bake the recipe", "ingredientReferences": []any{map[string]any{"referenceId": referenceID}}}},
		"tags":               []any{map[string]any{"name": "QA Dessert", "slug": "qa-dessert"}},
		"recipeCategory":     []any{map[string]any{"name": "QA Pies", "slug": "qa-pies"}}}
	mealieJSONRequest(t, ctx, client, base, http.MethodPut, "/api/recipes/"+slug, pat, recipe, http.StatusOK)
}

func mealieJSONRequest(t *testing.T, ctx context.Context, client *http.Client, base string, method, path, pat string, value any, expectedStatus int) (int, []byte) {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequestWithContext(ctx, method, base+path, strings.NewReader(string(encoded)))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	if pat != "" {
		request.Header.Set("Authorization", "Bearer "+pat)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("Mealie %s %s request failed: %v", method, path, err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil || response.StatusCode != expectedStatus {
		t.Fatalf("Mealie %s %s status=%d, expected=%d (response body omitted)", method, path, response.StatusCode, expectedStatus)
	}
	return response.StatusCode, body
}
