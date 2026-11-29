package mealie

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

type doerFunc func(*http.Request) (*http.Response, error)

func (f doerFunc) Do(request *http.Request) (*http.Response, error) { return f(request) }

func TestNewClientRestrictsPortAndHost(t *testing.T) {
	if _, err := NewClient("127.0.0.1", 9001, doerFunc(func(*http.Request) (*http.Response, error) { return nil, nil })); err == nil {
		t.Fatal("accepted nonstandard port")
	}
	if _, err := NewClient("127.0.0.1/path", 9000, doerFunc(func(*http.Request) (*http.Response, error) { return nil, nil })); err == nil {
		t.Fatal("accepted path in host")
	}
}

func TestFetchRecipeUsesFixedAuthenticatedEndpoint(t *testing.T) {
	called := false
	client, err := NewClient("127.0.0.1", 9000, doerFunc(func(request *http.Request) (*http.Response, error) {
		called = true
		if request.Method != http.MethodGet || request.URL.Path != "/api/recipes/apple-pie" || request.URL.RawQuery != "" || request.Header.Get("Authorization") != "Bearer test-token" {
			t.Fatalf("unexpected upstream request: %s %s auth=%q", request.Method, request.URL.String(), request.Header.Get("Authorization"))
		}
		return jsonResponse(http.StatusOK, `{"name":"Pie"}`), nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	body, err := client.FetchRecipe(context.Background(), "test-token", "apple-pie")
	if err != nil || !called || string(body) != `{"name":"Pie"}` {
		t.Fatalf("FetchRecipe body=%q err=%v called=%v", body, err, called)
	}
}

func TestRecipeExistsDistinguishesNotFound(t *testing.T) {
	client, err := NewClient("127.0.0.1", 9000, doerFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.Path == "/api/recipes/missing" {
			return jsonResponse(http.StatusNotFound, `{}`), nil
		}
		return jsonResponse(http.StatusOK, `{"slug":"exists"}`), nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	if exists, err := client.RecipeExists(context.Background(), "test-token", "missing"); err != nil || exists {
		t.Fatalf("missing recipe exists=%v err=%v", exists, err)
	}
	if exists, err := client.RecipeExists(context.Background(), "test-token", "exists"); err != nil || !exists {
		t.Fatalf("existing recipe exists=%v err=%v", exists, err)
	}
}

func TestAccountIDReadsCurrentMealieUser(t *testing.T) {
	client, err := NewClient("127.0.0.1", 9000, doerFunc(func(request *http.Request) (*http.Response, error) {
		if request.Method != http.MethodGet || request.URL.Path != "/api/users/self" || request.Header.Get("Authorization") != "Bearer account-token" {
			t.Fatalf("unexpected account request: %s %s", request.Method, request.URL.String())
		}
		return jsonResponse(http.StatusOK, `{"id":"00000000-0000-0000-0000-000000000001"}`), nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	account, err := client.AccountID(context.Background(), "account-token")
	if err != nil || account != "00000000-0000-0000-0000-000000000001" {
		t.Fatalf("account=%q err=%v", account, err)
	}
}

func TestCreateRecipeTransportFailureIsUnknown(t *testing.T) {
	archive, recipes, err := BuildArchive([][]byte{validRecipeJSON()})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseArchive(archive)
	if err != nil {
		t.Fatal(err)
	}
	if len(recipes) != 1 || len(parsed) != 1 {
		t.Fatal("recipe fixture failed")
	}
	client, err := NewClient("127.0.0.1", 9000, doerFunc(func(*http.Request) (*http.Response, error) { return nil, io.ErrUnexpectedEOF }))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.CreateRecipe(context.Background(), "target-token", parsed[0].Data); err != ErrOutcomeUnknown {
		t.Fatalf("create error=%v, want unknown", err)
	}
}

func TestCreateRecipeUnexpectedSuccessOrRedirectIsUnknown(t *testing.T) {
	archive, _, err := BuildArchive([][]byte{validRecipeJSON()})
	if err != nil {
		t.Fatal(err)
	}
	recipes, err := ParseArchive(archive)
	if err != nil {
		t.Fatal(err)
	}
	for _, status := range []int{http.StatusAccepted, http.StatusNoContent, http.StatusFound} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			client, err := NewClient("127.0.0.1", 9000, doerFunc(func(*http.Request) (*http.Response, error) {
				return jsonResponse(status, `"pie"`), nil
			}))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := client.CreateRecipe(context.Background(), "target-token", recipes[0].Data); err != ErrOutcomeUnknown {
				t.Fatalf("create error=%v, want unknown for HTTP %d", err, status)
			}
		})
	}
}

func TestCreateRecipeMalformedSuccessIsUnknown(t *testing.T) {
	archive, _, err := BuildArchive([][]byte{validRecipeJSON()})
	if err != nil {
		t.Fatal(err)
	}
	recipes, err := ParseArchive(archive)
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewClient("127.0.0.1", 9000, doerFunc(func(*http.Request) (*http.Response, error) {
		response := jsonResponse(http.StatusCreated, `"pie"`)
		response.Header.Set("Content-Type", "text/plain")
		return response, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.CreateRecipe(context.Background(), "target-token", recipes[0].Data); err != ErrOutcomeUnknown {
		t.Fatalf("create error=%v, want unknown for malformed success", err)
	}
}

func TestCreateRecipeUsesStructuredJSONOnly(t *testing.T) {
	input := validRecipeJSON()
	archive, recipes, err := BuildArchive([][]byte{input})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseArchive(archive)
	if err != nil || len(parsed) != 1 || len(recipes) != 1 {
		t.Fatalf("archive setup parsed=%d err=%v", len(parsed), err)
	}
	client, err := NewClient("127.0.0.1", 9000, doerFunc(func(request *http.Request) (*http.Response, error) {
		if request.Method != http.MethodPost || request.URL.Path != createPath || request.URL.RawQuery != "" || request.Header.Get("Authorization") != "Bearer target-token" || request.Header.Get("Content-Type") != "application/json" {
			t.Fatalf("unexpected create request: %s %s", request.Method, request.URL.String())
		}
		body, err := io.ReadAll(request.Body)
		if err != nil || strings.Contains(string(body), `"url":`) || !strings.Contains(string(body), `"includeTags":true`) || !strings.Contains(string(body), `"includeCategories":true`) {
			t.Fatalf("create request body is not structured JSON-only: %s err=%v", body, err)
		}
		return jsonResponse(http.StatusCreated, `"pie"`), nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	slug, err := client.CreateRecipe(context.Background(), "target-token", parsed[0].Data)
	if err != nil || slug != "pie" {
		t.Fatalf("CreateRecipe slug=%q err=%v", slug, err)
	}
}

func TestClientDoesNotExposeUpstreamBodies(t *testing.T) {
	client, err := NewClient("127.0.0.1", 9000, doerFunc(func(*http.Request) (*http.Response, error) {
		return jsonResponse(http.StatusInternalServerError, `secret upstream response`), nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.FetchRecipe(context.Background(), "test-token", "pie")
	if err == nil || strings.Contains(err.Error(), "secret upstream response") || strings.Contains(err.Error(), "test-token") {
		t.Fatalf("upstream detail leaked: %v", err)
	}
}

func jsonResponse(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body))}
}
