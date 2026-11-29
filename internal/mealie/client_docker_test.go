//go:build linux

package mealie

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

const mealieQualificationImage = "ghcr.io/mealie-recipes/mealie@sha256:97e21ac96e9a8d1ee15aaf558ba3f14998936b9d6f334e40ebb4c6c2127dc12f"

// TestExactMealieRecipeTransferDisposableDocker exercises HomeOS's archive
// normalization and fixed Mealie client against two real accounts in the exact
// supported image. It creates no host-published port or persistent volume.
func TestExactMealieRecipeTransferDisposableDocker(t *testing.T) {
	if os.Getenv("HOMEOS_TEST_MEALIE_TRANSFER_DOCKER") != "1" {
		t.Skip("set HOMEOS_TEST_MEALIE_TRANSFER_DOCKER=1 to qualify recipe transfer against disposable Mealie 3.31.0")
	}
	if os.Geteuid() != 0 {
		t.Skip("disposable Mealie qualification requires root for the exact startup-user contract")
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
	name := "homeos-mealie-qa-" + hex.EncodeToString(nonce[:])
	network := name + "-net"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if output, err := exec.CommandContext(ctx, "docker", "network", "create", network).CombinedOutput(); err != nil {
		t.Fatalf("create disposable Docker network: %v: %s", err, output)
	}
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cleanupCancel()
		_ = exec.CommandContext(cleanupCtx, "docker", "rm", "--force", name).Run()
		_ = exec.CommandContext(cleanupCtx, "docker", "network", "rm", network).Run()
	})
	containerArgs := []string{"run", "--detach", "--name", name, "--network", network,
		"--tmpfs", "/app/data:rw,size=256m", "--env", "ALLOW_SIGNUP=true",
		"--env", "BASE_URL=http://mealie-transfer-qa:9000", "--entrypoint", "/bin/bash",
		mealieQualificationImage, "-ec", "cd /app && . /opt/mealie/bin/activate && chown 911:911 /app/data && exec setpriv --reuid=911 --regid=911 --clear-groups --inh-caps=-all --ambient-caps=-all -- mealie"}
	if output, err := exec.CommandContext(ctx, "docker", containerArgs...).CombinedOutput(); err != nil {
		t.Fatalf("start exact Mealie image: %v: %s", err, output)
	}
	inspect, err := exec.CommandContext(ctx, "docker", "inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", name).Output()
	if err != nil || net.ParseIP(strings.TrimSpace(string(inspect))) == nil {
		t.Fatalf("inspect disposable Mealie address: %v", err)
	}
	ip := strings.TrimSpace(string(inspect))
	transport := &http.Transport{Proxy: nil}
	doer := &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	t.Cleanup(transport.CloseIdleConnections)
	base := "http://" + net.JoinHostPort(ip, "9000")
	waitForMealie(t, ctx, base, doer)

	password := "Disposable-Mealie-QA-2026"
	sourcePAT, sourceAccount, sourceGroup := createMealieQAAccount(t, ctx, doer, base, "source", password)
	targetPAT, targetAccount, targetGroup := createMealieQAAccount(t, ctx, doer, base, "target", password)
	if sourceAccount == targetAccount || sourceGroup == targetGroup {
		t.Fatal("disposable source and target accounts were not isolated")
	}

	createMealieQARecipe(t, ctx, doer, base, sourcePAT)
	sourceClient, err := NewClient(ip, 9000, doer)
	if err != nil {
		t.Fatal(err)
	}
	targetClient, err := NewClient(ip, 9000, doer)
	if err != nil {
		t.Fatal(err)
	}
	if id, err := sourceClient.AccountID(ctx, sourcePAT); err != nil || id != sourceAccount {
		t.Fatalf("source account binding failed: account=%q err=%v", id, err)
	}
	if id, err := targetClient.AccountID(ctx, targetPAT); err != nil || id != targetAccount {
		t.Fatalf("target account binding failed: account=%q err=%v", id, err)
	}
	rawRecipe, err := sourceClient.FetchRecipe(ctx, sourcePAT, "homeos-qa-apple-pie")
	if err != nil {
		t.Fatalf("fetch source recipe: %v", err)
	}
	defer clear(rawRecipe)
	archive, _, err := BuildArchive([][]byte{rawRecipe})
	if err != nil {
		t.Fatalf("build portable archive from actual Mealie recipe: %v", err)
	}
	defer clear(archive)
	portable, err := ParseArchive(archive)
	if err != nil || len(portable) != 1 {
		t.Fatalf("parse portable archive: count=%d err=%v", len(portable), err)
	}
	defer func() {
		for i := range portable {
			clear(portable[i].Data)
		}
	}()
	var archiveRecipe map[string]any
	if err := json.Unmarshal(portable[0].Data, &archiveRecipe); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"id", "userId", "householdId", "image", "assets", "comments"} {
		if _, exists := archiveRecipe[key]; exists {
			t.Fatalf("portable recipe retained source field %q", key)
		}
	}
	if archiveRecipe["groupId"] != neutralGroupID {
		t.Fatal("portable recipe did not receive the UUIDv4 group sentinel")
	}
	if exists, err := targetClient.RecipeExists(ctx, targetPAT, "homeos-qa-apple-pie"); err != nil || exists {
		t.Fatalf("target slug preflight exists=%v err=%v", exists, err)
	}
	createdSlug, err := targetClient.CreateRecipe(ctx, targetPAT, portable[0].Data)
	if err != nil || createdSlug != "homeos-qa-apple-pie" {
		t.Fatalf("create portable recipe in target group: slug=%q err=%v", createdSlug, err)
	}
	if exists, err := targetClient.RecipeExists(ctx, targetPAT, createdSlug); err != nil || !exists {
		t.Fatalf("target recipe existence check exists=%v err=%v", exists, err)
	}
	created, err := targetClient.FetchRecipe(ctx, targetPAT, createdSlug)
	if err != nil {
		t.Fatalf("fetch created target recipe: %v", err)
	}
	defer clear(created)
	var result struct {
		UserID           string `json:"userId"`
		GroupID          string `json:"groupId"`
		Name             string `json:"name"`
		RecipeIngredient []struct {
			Quantity float64 `json:"quantity"`
			Food     struct {
				Name string `json:"name"`
			} `json:"food"`
			Unit struct {
				Name string `json:"name"`
			} `json:"unit"`
		} `json:"recipeIngredient"`
		RecipeInstructions []struct {
			Text string `json:"text"`
		} `json:"recipeInstructions"`
		Tags []struct {
			Name string `json:"name"`
		} `json:"tags"`
		RecipeCategory []struct {
			Name string `json:"name"`
		} `json:"recipeCategory"`
	}
	if err := json.Unmarshal(created, &result); err != nil {
		t.Fatal(err)
	}
	if result.UserID != targetAccount || result.GroupID != targetGroup || result.Name != "HomeOS QA Apple Pie" ||
		len(result.RecipeIngredient) != 1 || result.RecipeIngredient[0].Quantity != 2 || result.RecipeIngredient[0].Food.Name != "QA Apple" || result.RecipeIngredient[0].Unit.Name != "QA Cup" ||
		len(result.RecipeInstructions) != 1 || result.RecipeInstructions[0].Text != "Bake the pie" ||
		len(result.Tags) != 1 || result.Tags[0].Name != "QA Dessert" || len(result.RecipeCategory) != 1 || result.RecipeCategory[0].Name != "QA Pies" {
		t.Fatalf("real target recipe lost structured fields or retained source ownership: %+v", result)
	}
}

func waitForMealie(t *testing.T, ctx context.Context, base string, client *http.Client) {
	t.Helper()
	deadline := time.NewTimer(2 * time.Minute)
	defer deadline.Stop()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		request, _ := http.NewRequestWithContext(ctx, http.MethodGet, base+"/api/app/about", nil)
		response, err := client.Do(request)
		if err == nil && response != nil {
			body, readErr := io.ReadAll(io.LimitReader(response.Body, 64<<10))
			_ = response.Body.Close()
			if readErr == nil && response.StatusCode == http.StatusOK && bytes.Contains(body, []byte(`"version":"v3.31.0"`)) {
				return
			}
		}
		select {
		case <-ctx.Done():
			t.Fatalf("wait for disposable Mealie health: %v", ctx.Err())
		case <-deadline.C:
			t.Fatalf("disposable Mealie did not become ready")
		case <-ticker.C:
		}
	}
}

func createMealieQAAccount(t *testing.T, ctx context.Context, client *http.Client, base, suffix, password string) (pat, accountID, groupID string) {
	t.Helper()
	username := "qa-" + suffix
	requestBody := map[string]any{"group": "homeos-" + suffix, "email": username + "@example.test", "username": username,
		"fullName": "HomeOS QA " + suffix, "password": password, "passwordConfirm": password, "seedData": false}
	_, body := mealieJSONRequest(t, ctx, client, base, http.MethodPost, "/api/users/register", "", requestBody, http.StatusCreated)
	var created struct {
		ID      string `json:"id"`
		GroupID string `json:"groupId"`
	}
	if err := json.Unmarshal(body, &created); err != nil || created.ID == "" || created.GroupID == "" {
		t.Fatalf("decode disposable account registration: %v", err)
	}
	form := url.Values{"username": {username}, "password": {password}, "remember_me": {"false"}}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/api/auth/token", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("authenticate disposable account: %v", err)
	}
	responseBody, readErr := io.ReadAll(io.LimitReader(response.Body, 64<<10))
	_ = response.Body.Close()
	if readErr != nil || response.StatusCode != http.StatusOK {
		t.Fatal("disposable account authentication failed")
	}
	var login struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(responseBody, &login); err != nil || login.AccessToken == "" {
		t.Fatal("disposable account authentication response is invalid")
	}
	_, tokenBody := mealieJSONRequest(t, ctx, client, base, http.MethodPost, "/api/users/api-tokens", login.AccessToken,
		map[string]string{"name": "HomeOS disposable qualification", "integrationId": "generic"}, http.StatusCreated)
	var token struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(tokenBody, &token); err != nil || token.Token == "" {
		t.Fatal("disposable Mealie API token response is invalid")
	}
	accountID, err = accountIDFromMealieSelf(ctx, base, client, token.Token)
	if err != nil || accountID != created.ID {
		t.Fatalf("bind API token to created Mealie account: err=%v", err)
	}
	return token.Token, accountID, created.GroupID
}

func createMealieQARecipe(t *testing.T, ctx context.Context, client *http.Client, base, pat string) {
	t.Helper()
	_, foodBody := mealieJSONRequest(t, ctx, client, base, http.MethodPost, "/api/foods", pat, map[string]string{"name": "QA Apple"}, http.StatusCreated)
	_, unitBody := mealieJSONRequest(t, ctx, client, base, http.MethodPost, "/api/units", pat, map[string]string{"name": "QA Cup", "abbreviation": "cup"}, http.StatusCreated)
	var food, unit struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if err := json.Unmarshal(foodBody, &food); err != nil || food.ID == "" {
		t.Fatal("create disposable food fixture")
	}
	if err := json.Unmarshal(unitBody, &unit); err != nil || unit.ID == "" {
		t.Fatal("create disposable unit fixture")
	}
	_, slugBody := mealieJSONRequest(t, ctx, client, base, http.MethodPost, "/api/recipes", pat, map[string]string{"name": "HomeOS QA Apple Pie"}, http.StatusCreated)
	var slug string
	if err := json.Unmarshal(slugBody, &slug); err != nil || slug != "homeos-qa-apple-pie" {
		t.Fatal("create disposable recipe fixture")
	}
	recipe := map[string]any{"name": "HomeOS QA Apple Pie", "description": "Disposable transfer qualification",
		"recipeIngredient": []any{map[string]any{"referenceId": "10000000-0000-4000-8000-000000000001", "quantity": 2,
			"food": map[string]any{"id": food.ID, "name": food.Name}, "unit": map[string]any{"id": unit.ID, "name": unit.Name}}},
		"recipeInstructions": []any{map[string]any{"text": "Bake the pie", "ingredientReferences": []any{map[string]any{"referenceId": "10000000-0000-4000-8000-000000000001"}}}},
		"tags":               []any{map[string]any{"name": "QA Dessert", "slug": "qa-dessert"}},
		"recipeCategory":     []any{map[string]any{"name": "QA Pies", "slug": "qa-pies"}}}
	mealieJSONRequest(t, ctx, client, base, http.MethodPut, "/api/recipes/"+slug, pat, recipe, http.StatusOK)
}

func accountIDFromMealieSelf(ctx context.Context, base string, client *http.Client, pat string) (string, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/api/users/self", nil)
	if err != nil {
		return "", err
	}
	request.Header.Set("Authorization", "Bearer "+pat)
	response, err := client.Do(request)
	if err != nil {
		return "", err
	}
	defer closeResponse(response)
	if response.StatusCode != http.StatusOK {
		return "", ErrUpstream
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 64<<10))
	if err != nil {
		return "", err
	}
	var account struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &account); err != nil || !accountIDPattern.MatchString(account.ID) {
		return "", ErrUpstream
	}
	return strings.ToLower(account.ID), nil
}

func mealieJSONRequest(t *testing.T, ctx context.Context, client *http.Client, base string, method, path, pat string, value any, expectedStatus int) (int, []byte) {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(encoded))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	if pat != "" {
		request.Header.Set("Authorization", "Bearer "+pat)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("Mealie %s %s failed: %v", method, path, err)
	}
	defer closeResponse(response)
	body, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil || response.StatusCode != expectedStatus {
		t.Fatalf("Mealie %s %s status=%d, expected=%d (body omitted)", method, path, response.StatusCode, expectedStatus)
	}
	return response.StatusCode, body
}
