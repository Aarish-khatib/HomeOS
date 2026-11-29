package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"homeos/internal/hostrpc"
	"homeos/internal/manifest"
)

type apiDataStorageHost struct {
	output []byte
	err    error
	calls  int
	op     hostrpc.Operation
}

func (h *apiDataStorageHost) Call(_ context.Context, operation hostrpc.Operation, _ *manifest.Manifest, requestID string) (hostrpc.Response, error) {
	h.calls++
	h.op = operation
	if h.err != nil {
		return hostrpc.Response{}, h.err
	}
	return hostrpc.Response{Version: hostrpc.ProtocolVersion, RequestID: requestID, OK: true, Output: h.output}, nil
}

func TestAppDataStorageRequiresGlobalAdminAndReturnsRedactedEvidence(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	app := apiTestManifest(t)
	app.Services[0].Storage = []manifest.StorageMount{{Name: "config", ContainerPath: "/var/lib/app"}}
	app.Services[0].Secrets = []string{"token"}
	if err := app.Validate(); err != nil {
		t.Fatal(err)
	}
	stored, err := repository.Install(context.Background(), app)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := app.Digest()
	if err != nil {
		t.Fatal(err)
	}
	output, err := json.Marshal(hostrpc.AppStorageInventory{AppID: stored.ID, ManifestDigest: digest, ObservedAt: time.Date(2026, 11, 19, 1, 2, 3, 0, time.UTC),
		Volumes: []hostrpc.AppStorageObservation{{Volume: "config", Status: "verified"}}, Secrets: []hostrpc.AppSecretObservation{{Secret: "token", Status: "set"}}})
	if err != nil {
		t.Fatal(err)
	}
	host := &apiDataStorageHost{output: output}
	server.host = host
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/apps/demo/data-storage", nil, false, "nonce-data-storage-owner-0001"))
	if response.Code != http.StatusOK || host.calls != 1 || host.op != hostrpc.ReadAppStorage {
		t.Fatalf("storage response = %d %s; host calls=%d operation=%s", response.Code, response.Body.String(), host.calls, host.op)
	}
	for _, forbidden := range []string{"/var/lib/app", "Mountpoint", "Labels", "dockerRoot", "settings.txt", "secret-value"} {
		if strings.Contains(response.Body.String(), forbidden) {
			t.Fatalf("storage response leaked %q: %s", forbidden, response.Body.String())
		}
	}

	viewer, viewerRepo, viewerKey, viewerCodec := newTestServer(t, "viewer")
	defer viewerRepo.Close()
	if _, err := viewerRepo.Install(context.Background(), app); err != nil {
		t.Fatal(err)
	}
	deniedHost := &apiDataStorageHost{output: output}
	viewer.host = deniedHost
	denied := httptest.NewRecorder()
	viewer.Handler().ServeHTTP(denied, signedAPIRequest(t, viewerCodec, viewerKey, http.MethodGet, "/api/v1/apps/demo/data-storage", nil, false, "nonce-data-storage-viewer-001"))
	if denied.Code != http.StatusForbidden || deniedHost.calls != 0 {
		t.Fatalf("non-admin storage response = %d %s; host calls=%d", denied.Code, denied.Body.String(), deniedHost.calls)
	}
}

func TestAppDataStorageRejectsHostFailureAndMismatchedEvidence(t *testing.T) {
	for _, test := range []struct {
		name string
		host func(string) *apiDataStorageHost
	}{
		{name: "host unavailable", host: func(string) *apiDataStorageHost { return &apiDataStorageHost{err: errors.New("private helper error")} }},
		{name: "wrong manifest digest", host: func(string) *apiDataStorageHost {
			data, _ := json.Marshal(hostrpc.AppStorageInventory{AppID: "demo", ManifestDigest: "sha256:" + strings.Repeat("b", 64), ObservedAt: time.Now().UTC(), Volumes: []hostrpc.AppStorageObservation{{Volume: "config", Status: "verified"}}, Secrets: []hostrpc.AppSecretObservation{}})
			return &apiDataStorageHost{output: data}
		}},
		{name: "unexpected logical volume", host: func(digest string) *apiDataStorageHost {
			data, _ := json.Marshal(hostrpc.AppStorageInventory{AppID: "demo", ManifestDigest: digest, ObservedAt: time.Now().UTC(), Volumes: []hostrpc.AppStorageObservation{{Volume: "other", Status: "verified"}}, Secrets: []hostrpc.AppSecretObservation{}})
			return &apiDataStorageHost{output: data}
		}},
		{name: "unexpected secret name", host: func(digest string) *apiDataStorageHost {
			data, _ := json.Marshal(hostrpc.AppStorageInventory{AppID: "demo", ManifestDigest: digest, ObservedAt: time.Now().UTC(), Volumes: []hostrpc.AppStorageObservation{{Volume: "config", Status: "verified"}}, Secrets: []hostrpc.AppSecretObservation{{Secret: "other", Status: "set"}}})
			return &apiDataStorageHost{output: data}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			server, repository, privateKey, codec := newTestServer(t, "owner")
			defer repository.Close()
			app := apiTestManifest(t)
			app.Services[0].Storage = []manifest.StorageMount{{Name: "config", ContainerPath: "/var/lib/app"}}
			app.Services[0].Secrets = []string{"token"}
			stored, err := repository.Install(context.Background(), app)
			if err != nil {
				t.Fatal(err)
			}
			digest, err := app.Digest()
			if err != nil {
				t.Fatal(err)
			}
			_ = stored
			server.host = test.host(digest)
			response := httptest.NewRecorder()
			server.Handler().ServeHTTP(response, signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/apps/demo/data-storage", nil, false, "nonce-data-storage-invalid-0001"))
			if response.Code != http.StatusServiceUnavailable || strings.Contains(response.Body.String(), "private helper error") || strings.Contains(response.Body.String(), "/var/lib") {
				t.Fatalf("unsafe helper result response = %d %s", response.Code, response.Body.String())
			}
		})
	}
}

func TestAppDataStorageAuditFailureBlocksHostAndEmptyAppStorageIsArray(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	app := apiTestManifest(t)
	if _, err := repository.Install(context.Background(), app); err != nil {
		t.Fatal(err)
	}
	server.host = &apiDataStorageHost{}
	server.repo = apiFailAuditRepository{Repository: repository}
	blocked := httptest.NewRecorder()
	server.Handler().ServeHTTP(blocked, signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/apps/demo/data-storage", nil, false, "nonce-data-storage-audit-001"))
	if blocked.Code != http.StatusServiceUnavailable || server.host.(*apiDataStorageHost).calls != 0 {
		t.Fatalf("audit failure response = %d %s; helper calls=%d", blocked.Code, blocked.Body.String(), server.host.(*apiDataStorageHost).calls)
	}

	server.repo = repository
	appDigest, err := app.Digest()
	if err != nil {
		t.Fatal(err)
	}
	output, err := json.Marshal(hostrpc.AppStorageInventory{AppID: "demo", ManifestDigest: appDigest, ObservedAt: time.Now().UTC(), Volumes: []hostrpc.AppStorageObservation{}, Secrets: []hostrpc.AppSecretObservation{}})
	if err != nil {
		t.Fatal(err)
	}
	host := &apiDataStorageHost{output: output}
	server.host = host
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/apps/demo/data-storage", nil, false, "nonce-data-storage-empty-001"))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"volumes":[]`) || host.calls != 1 {
		t.Fatalf("empty app storage response = %d %s; host calls=%d", response.Code, response.Body.String(), host.calls)
	}
}
