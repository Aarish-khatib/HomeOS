package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"homeos/internal/manifest"
)

func TestSyncthingFilesGatewayUsesOpaqueIdentityAndStopsAfterDeviceRevocation(t *testing.T) {
	var upstreamRequests atomic.Int32
	var upstreamIdentity atomic.Value
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamRequests.Add(1)
		upstreamIdentity.Store(r.Header.Get("X-HomeOS-User"))
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()

	parsed, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	upstreamPort, err := strconv.Atoi(parsed.Port())
	if err != nil {
		t.Fatal(err)
	}

	manifestPath := filepath.Join("..", "..", "catalog", "starter", "manifests", "syncthing-files.json")
	encodedManifest, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("read Syncthing files candidate manifest: %v", err)
	}
	appManifest, err := manifest.Parse(encodedManifest)
	if err != nil {
		t.Fatalf("parse Syncthing files candidate manifest: %v", err)
	}
	if appManifest.AppID != "syncthing-files" || len(appManifest.Services) != 3 || !appManifest.Services[2].HomeOSIdentity {
		t.Fatalf("candidate does not opt its file service into HomeOS identity: %#v", appManifest)
	}
	if len(appManifest.Services[2].Ports) != 1 || !appManifest.Services[2].Ports[0].Web {
		t.Fatalf("candidate file service does not have exactly one web port: %#v", appManifest.Services[2].Ports)
	}
	appManifest.Services[2].Ports[0].HostPort = upstreamPort

	server, repository, privateKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	mapPrivateGatewayTestEndpoint(t, server, upstream)
	server.config.AppDomain = "apps.homeos.test"
	installed, err := repository.Install(context.Background(), appManifest)
	if err != nil {
		t.Fatalf("install candidate manifest into test store: %v", err)
	}
	if err := repository.SetAppState(context.Background(), installed.ID, "running", "test candidate ready"); err != nil {
		t.Fatal(err)
	}
	server.host = apiStatusHost{output: []byte(`[
		{"Service":"syncthing","State":"running","Health":"healthy"},
		{"Service":"folder-setup","State":"running","Health":"healthy"},
		{"Service":"filebrowser","State":"running","Health":"healthy"}
	]`)}

	issued := httptest.NewRecorder()
	server.Handler().ServeHTTP(issued, signedAPIRequest(t, codec, privateKey, http.MethodPost,
		"/api/v1/apps/syncthing-files/access-tickets", nil, true, "nonce-syncthing-files-ticket-issue-0001"))
	if issued.Code != http.StatusCreated {
		t.Fatalf("issue candidate app access ticket = %d %s", issued.Code, issued.Body.String())
	}
	var ticket appAccessTicketResponse
	if err := json.Unmarshal(issued.Body.Bytes(), &ticket); err != nil {
		t.Fatal(err)
	}
	exchange := httptest.NewRequest(http.MethodPost, appExchangePath, strings.NewReader(`{"ticket":"`+ticket.Ticket+`"}`))
	exchange.Host = "syncthing-files.apps.homeos.test"
	exchange.Header.Set("Origin", "https://homeos.test")
	exchange.Header.Set("Content-Type", "application/json")
	exchanged := httptest.NewRecorder()
	server.Handler().ServeHTTP(exchanged, exchange)
	if exchanged.Code != http.StatusNoContent || len(exchanged.Result().Cookies()) != 1 {
		t.Fatalf("exchange candidate app access ticket = %d %s cookies=%#v", exchanged.Code, exchanged.Body.String(), exchanged.Result().Cookies())
	}
	appCookie := exchanged.Result().Cookies()[0]

	request := httptest.NewRequest(http.MethodGet, "https://syncthing-files.apps.homeos.test/", nil)
	request.Host = "syncthing-files.apps.homeos.test"
	request.AddCookie(appCookie)
	request.Header.Set("X-HomeOS-User", "attacker-controlled")
	proxied := httptest.NewRecorder()
	server.Handler().ServeHTTP(proxied, request)
	wantIdentity := opaqueAppUsername("syncthing-files", "user-1")
	if proxied.Code != http.StatusNoContent || upstreamRequests.Load() != 1 || upstreamIdentity.Load() != wantIdentity {
		t.Fatalf("candidate gateway request = %d, upstream calls=%d identity=%v, want opaque identity %q",
			proxied.Code, upstreamRequests.Load(), upstreamIdentity.Load(), wantIdentity)
	}
	if strings.Contains(wantIdentity, "user-1") || wantIdentity == "attacker-controlled" {
		t.Fatalf("candidate gateway identity is not opaque: %q", wantIdentity)
	}

	if err := repository.RevokeDevice(context.Background(), "device-1"); err != nil {
		t.Fatal(err)
	}
	requestAfterRevocation := httptest.NewRequest(http.MethodGet, "https://syncthing-files.apps.homeos.test/", nil)
	requestAfterRevocation.Host = "syncthing-files.apps.homeos.test"
	requestAfterRevocation.AddCookie(appCookie)
	denied := httptest.NewRecorder()
	server.Handler().ServeHTTP(denied, requestAfterRevocation)
	if denied.Code != http.StatusForbidden || !strings.Contains(denied.Body.String(), "app_access_revoked") || upstreamRequests.Load() != 1 {
		t.Fatalf("candidate gateway after device revocation = %d %s, upstream calls=%d",
			denied.Code, denied.Body.String(), upstreamRequests.Load())
	}
}
