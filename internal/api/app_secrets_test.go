package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"homeos/internal/hostrpc"
	"homeos/internal/manifest"
)

func TestAppSecretAPIUsesDeclaredNamesAndRedactsValues(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	appManifest := apiTestManifest(t)
	appManifest.Services[0].Secrets = []string{"token"}
	app, err := repository.Install(context.Background(), appManifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := repository.SetAppState(context.Background(), app.ID, "running", ""); err != nil {
		t.Fatal(err)
	}
	host := &apiAppSecretHost{result: hostrpc.AppSecretMutationResult{Set: true, Runtime: "services-restarted"}}
	server.host = host
	secret := "private-value-that-must-not-escape"
	body, _ := json.Marshal(map[string]string{"value": secret})
	request := signedAPIRequest(t, codec, privateKey, http.MethodPut, "/api/v1/apps/demo/secrets/token", body, true, "nonce-app-secret-set-000001")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), secret) || !strings.Contains(response.Body.String(), `"set":true`) {
		t.Fatalf("secret API response leaked or failed: %d %s", response.Code, response.Body.String())
	}
	if string(host.lastValue) != secret || host.lastName != "token" || !host.lastRestart {
		t.Fatal("helper did not receive the typed declared secret request")
	}
	items, err := repository.ListAppSecretPresence(context.Background(), "demo", []string{"token"})
	if err != nil || len(items) != 1 || !items[0].Set {
		t.Fatalf("metadata presence = %#v, %v", items, err)
	}
	audit, err := repository.ListAudit(context.Background(), 20)
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range audit {
		if strings.Contains(event.Target, secret) || strings.Contains(event.Action, secret) || strings.Contains(event.Result, secret) {
			t.Fatal("audit event contains secret bytes")
		}
	}
	get := signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/apps/demo/secrets", nil, false, "nonce-app-secret-list-000001")
	listed := httptest.NewRecorder()
	server.Handler().ServeHTTP(listed, get)
	if listed.Code != http.StatusOK || strings.Contains(listed.Body.String(), secret) || !strings.Contains(listed.Body.String(), `"name":"token"`) || !strings.Contains(listed.Body.String(), `"set":true`) {
		t.Fatalf("secret list response = %d %s", listed.Code, listed.Body.String())
	}
	unknownBody := []byte(`{"value":"should-not-be-forwarded"}`)
	unknown := signedAPIRequest(t, codec, privateKey, http.MethodPut, "/api/v1/apps/demo/secrets/undeclared", unknownBody, true, "nonce-app-secret-unknown-0001")
	unknownResult := httptest.NewRecorder()
	server.Handler().ServeHTTP(unknownResult, unknown)
	if unknownResult.Code != http.StatusNotFound || host.calls != 1 || strings.Contains(unknownResult.Body.String(), "should-not-be-forwarded") {
		t.Fatalf("unknown secret name behavior = %d %s", unknownResult.Code, unknownResult.Body.String())
	}
	deleteRequest := signedAPIRequest(t, codec, privateKey, http.MethodDelete, "/api/v1/apps/demo/secrets/token", nil, true, "nonce-app-secret-delete-0001")
	deleted := httptest.NewRecorder()
	server.Handler().ServeHTTP(deleted, deleteRequest)
	if deleted.Code != http.StatusOK || !strings.Contains(deleted.Body.String(), `"set":false`) || strings.Contains(deleted.Body.String(), secret) {
		t.Fatalf("secret delete response = %d %s", deleted.Code, deleted.Body.String())
	}
	items, err = repository.ListAppSecretPresence(context.Background(), "demo", []string{"token"})
	if err != nil || len(items) != 1 || items[0].Set {
		t.Fatalf("metadata after delete = %#v, %v", items, err)
	}
}

type apiAppSecretHost struct {
	calls       int
	lastName    string
	lastValue   []byte
	lastRestart bool
	result      hostrpc.AppSecretMutationResult
}

func (h *apiAppSecretHost) Call(context.Context, hostrpc.Operation, *manifest.Manifest, string) (hostrpc.Response, error) {
	return hostrpc.Response{Version: hostrpc.ProtocolVersion, OK: true}, nil
}
func (h *apiAppSecretHost) CallAppSecret(_ context.Context, _ *manifest.Manifest, name string, value []byte, remove, restart bool) (hostrpc.Response, error) {
	h.calls++
	h.lastName = name
	h.lastValue = append([]byte(nil), value...)
	h.lastRestart = restart
	if remove {
		h.result.Set = false
		h.result.Runtime = "services-stopped"
	}
	data, err := json.Marshal(h.result)
	if err != nil {
		return hostrpc.Response{}, err
	}
	return hostrpc.Response{Version: hostrpc.ProtocolVersion, OK: true, Output: data}, nil
}
