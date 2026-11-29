package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"homeos/internal/auth"
	"homeos/internal/manifest"
	"homeos/internal/store"
)

func TestDataInventoryBuildsExplicitUnverifiedAndUndeclaredRows(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	declared := apiTestManifest(t)
	declared.DataDeclarations = []manifest.DataDeclaration{{
		ID: "profile", Class: "content", Description: "Household profile", Purpose: "Display the profile",
		Locations:   []manifest.DataLocation{{Kind: "container-ephemeral", Service: "web"}},
		Sensitivity: "sensitive", Retention: "unspecified", Export: "manual", Deletion: "manual",
		ExternalProcessors: []string{"Example processor"},
	}}
	if _, err := repository.Install(context.Background(), declared); err != nil {
		t.Fatal(err)
	}
	undeclared := apiTestManifest(t)
	undeclared.AppID = "other"
	if _, err := repository.Install(context.Background(), undeclared); err != nil {
		t.Fatal(err)
	}
	request := signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/data-inventory", nil, false, "nonce-data-inventory-basic-0001")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("inventory status = %d, body = %s", response.Code, response.Body.String())
	}
	var result dataInventoryResponse
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Items) != 2 || result.Items[0].AppID != "demo" || result.Items[0].EvidenceStatus != "publisher_declared_unverified" || result.Items[0].DeclarationID != "profile" {
		t.Fatalf("declared row missing or not marked unverified: %#v", result.Items)
	}
	if result.Items[1].AppID != "other" || result.Items[1].DeclarationStatus != "not_declared" {
		t.Fatalf("undeclared row is not explicit: %#v", result.Items[1])
	}
	for _, forbidden := range []string{"/var/lib/", "/config", "raw manifest", "secretValue", "containerPath"} {
		if strings.Contains(response.Body.String(), forbidden) {
			t.Fatalf("inventory leaked %q: %s", forbidden, response.Body.String())
		}
	}
	if result.SnapshotDigest == "" {
		t.Fatal("inventory omitted snapshot digest")
	}
}

func TestDataInventoryEmptyInventoryReturnsEmptyArray(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/data-inventory", nil, false, "nonce-data-inventory-empty-0001"))
	if response.Code != http.StatusOK {
		t.Fatalf("empty inventory status = %d: %s", response.Code, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), `"items":[]`) || strings.Contains(response.Body.String(), `"items":null`) {
		t.Fatalf("empty inventory items must be an empty JSON array: %s", response.Body.String())
	}
}

func TestDataInventoryCursorPastLastRowReturnsEmptyPage(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	if _, err := repository.Install(context.Background(), apiTestManifest(t)); err != nil {
		t.Fatal(err)
	}
	apps, err := repository.ListApps(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	items, snapshot, err := buildDataInventory(apps)
	if err != nil || len(items) != 1 {
		t.Fatalf("build inventory = %d rows, %v", len(items), err)
	}
	session := structSession("user-1", "device-1")
	last := items[len(items)-1]
	cursor, err := server.encodeDataInventoryCursor(snapshot, last.AppID, last.DeclarationID, session, store.Device{ID: session.DeviceID})
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/data-inventory?cursor="+cursor, nil, false, "nonce-data-inventory-empty-page-001"))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"items":[]`) || strings.Contains(response.Body.String(), `"items":null`) {
		t.Fatalf("past-last-row page = %d %s", response.Code, response.Body.String())
	}
}

func TestDataInventoryPaginationAndStaleSnapshot(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	for _, id := range []string{"alpha", "beta", "gamma"} {
		app := apiTestManifest(t)
		app.AppID = id
		if _, err := repository.Install(context.Background(), app); err != nil {
			t.Fatal(err)
		}
	}
	first := httptest.NewRecorder()
	server.Handler().ServeHTTP(first, signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/data-inventory?limit=1", nil, false, "nonce-data-inventory-page-00001"))
	if first.Code != http.StatusOK {
		t.Fatalf("first page = %d %s", first.Code, first.Body.String())
	}
	var page dataInventoryResponse
	if err := json.Unmarshal(first.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 1 || page.Items[0].AppID != "alpha" || page.NextCursor == "" {
		t.Fatalf("first page does not have expected item and cursor: %#v", page)
	}
	secondTarget := "/api/v1/data-inventory?limit=1&cursor=" + page.NextCursor
	second := httptest.NewRecorder()
	server.Handler().ServeHTTP(second, signedAPIRequest(t, codec, privateKey, http.MethodGet, secondTarget, nil, false, "nonce-data-inventory-page-00002"))
	if second.Code != http.StatusOK {
		t.Fatalf("second page = %d %s", second.Code, second.Body.String())
	}
	if err := repository.SetAppState(context.Background(), "gamma", "stopped", ""); err != nil {
		t.Fatal(err)
	}
	stale := httptest.NewRecorder()
	thirdTarget := "/api/v1/data-inventory?limit=1&cursor=" + page.NextCursor
	server.Handler().ServeHTTP(stale, signedAPIRequest(t, codec, privateKey, http.MethodGet, thirdTarget, nil, false, "nonce-data-inventory-page-00003"))
	if stale.Code != http.StatusConflict || !strings.Contains(stale.Body.String(), `"error":"inventory_changed"`) || strings.Contains(stale.Body.String(), `"items"`) {
		t.Fatalf("stale cursor response = %d %s", stale.Code, stale.Body.String())
	}
}

func TestDataInventoryRejectsQueriesOutsideContract(t *testing.T) {
	for _, raw := range []string{
		"?limit=0", "?limit=101", "?limit=01", "?limit=1&limit=2", "?cursor=&cursor=x", "?unknown=value", "?limit=%zz",
	} {
		if _, _, err := parseDataInventoryQuery(strings.TrimPrefix(raw, "?")); err == nil {
			t.Errorf("accepted invalid query %q", raw)
		}
	}
	limit, cursor, err := parseDataInventoryQuery("")
	if err != nil || limit != dataInventoryDefaultLimit || cursor != "" {
		t.Fatalf("default query = %d %q %v", limit, cursor, err)
	}
	limit, _, err = parseDataInventoryQuery("limit=100")
	if err != nil || limit != 100 {
		t.Fatalf("max query = %d %v", limit, err)
	}
}

func TestDataInventoryRequiresGlobalAdminAndFailsClosedOnAudit(t *testing.T) {
	viewer, viewerRepo, viewerKey, viewerCodec := newTestServer(t, "viewer")
	defer viewerRepo.Close()
	app := apiTestManifest(t)
	if _, err := viewerRepo.Install(context.Background(), app); err != nil {
		t.Fatal(err)
	}
	denied := httptest.NewRecorder()
	viewer.Handler().ServeHTTP(denied, signedAPIRequest(t, viewerCodec, viewerKey, http.MethodGet, "/api/v1/data-inventory", nil, false, "nonce-data-inventory-viewer-001"))
	if denied.Code != http.StatusForbidden {
		t.Fatalf("viewer status = %d %s", denied.Code, denied.Body.String())
	}
	admin, adminRepo, adminKey, adminCodec := newTestServer(t, "admin")
	defer adminRepo.Close()
	if _, err := adminRepo.Install(context.Background(), apiTestManifest(t)); err != nil {
		t.Fatal(err)
	}
	adminResponse := httptest.NewRecorder()
	admin.Handler().ServeHTTP(adminResponse, signedAPIRequest(t, adminCodec, adminKey, http.MethodGet, "/api/v1/data-inventory", nil, false, "nonce-data-inventory-admin-0001"))
	if adminResponse.Code != http.StatusOK {
		t.Fatalf("global admin status = %d %s", adminResponse.Code, adminResponse.Body.String())
	}

	perApp, perAppRepo, perAppKey, perAppCodec := newTestServer(t, "")
	defer perAppRepo.Close()
	if err := perAppRepo.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", AppID: "demo", Role: "admin"}); err != nil {
		t.Fatal(err)
	}
	if _, err := perAppRepo.Install(context.Background(), app); err != nil {
		t.Fatal(err)
	}
	perAppDenied := httptest.NewRecorder()
	perApp.Handler().ServeHTTP(perAppDenied, signedAPIRequest(t, perAppCodec, perAppKey, http.MethodGet, "/api/v1/data-inventory", nil, false, "nonce-data-inventory-perapp-001"))
	if perAppDenied.Code != http.StatusForbidden {
		t.Fatalf("per-app admin status = %d %s", perAppDenied.Code, perAppDenied.Body.String())
	}

	owner, ownerRepo, ownerKey, ownerCodec := newTestServer(t, "owner")
	defer ownerRepo.Close()
	if _, err := ownerRepo.Install(context.Background(), app); err != nil {
		t.Fatal(err)
	}
	owner.repo = apiFailAuditRepository{Repository: ownerRepo}
	auditFailure := httptest.NewRecorder()
	owner.Handler().ServeHTTP(auditFailure, signedAPIRequest(t, ownerCodec, ownerKey, http.MethodGet, "/api/v1/data-inventory", nil, false, "nonce-data-inventory-audit-001"))
	if auditFailure.Code != http.StatusServiceUnavailable || strings.Contains(auditFailure.Body.String(), `"items"`) {
		t.Fatalf("audit failure leaked inventory: %d %s", auditFailure.Code, auditFailure.Body.String())
	}
}

func TestDataInventoryInvalidManifestIsRedacted(t *testing.T) {
	app := store.App{ID: "broken", Publisher: "publisher", Source: "https://user:password@example.test/repo?token=secret", Version: "1.0", Digest: "sha256:test", State: "failed", Manifest: json.RawMessage(`secret raw bytes /var/lib/homeos/private`)}
	items, _, err := buildDataInventory([]store.App{app})
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(items)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].DeclarationStatus != "manifest_invalid" || items[0].Source != "" || strings.Contains(string(encoded), "secret raw bytes") || strings.Contains(string(encoded), "/var/lib/homeos/private") || strings.Contains(string(encoded), "password") || strings.Contains(string(encoded), "token=secret") {
		t.Fatalf("invalid manifest was not safely summarized: %s", encoded)
	}
}

func TestDataInventorySourceSanitization(t *testing.T) {
	valid := "https://example.test/source"
	for input, want := range map[string]string{
		valid: "https://example.test/source",
		"https://user:password@example.test/repo": "",
		"https://example.test/repo?token=secret":  "",
		"https://example.test/repo#secret":        "",
		"http://example.test/repo":                "",
		strings.Repeat("x", 2049):                 "",
	} {
		if got := safeDataInventorySource(input); got != want {
			t.Errorf("safeDataInventorySource(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestDataInventoryCursorIsBoundToSessionDevice(t *testing.T) {
	server, repository, _, _ := newTestServer(t, "owner")
	defer repository.Close()
	token, err := server.encodeDataInventoryCursor("sha256:abc", "app", "", structSession("user-1", "device-1"), store.Device{ID: "device-1"})
	if err != nil || token == "" {
		t.Fatalf("encode cursor = %q, %v", token, err)
	}
	claims, ok, err := server.decodeDataInventoryCursor(token, structSession("user-1", "device-1"), store.Device{ID: "device-1"})
	if err != nil || !ok || claims.LastAppID != "app" {
		t.Fatalf("decode cursor = %#v, %v, %v", claims, ok, err)
	}
	if _, _, err := server.decodeDataInventoryCursor(token, structSession("another-subject", "device-1"), store.Device{ID: "device-1"}); err == nil {
		t.Fatal("accepted cursor from another subject")
	}
	if _, _, err := server.decodeDataInventoryCursor(token, structSession("user-1", "other-device"), store.Device{ID: "other-device"}); err == nil {
		t.Fatal("accepted cursor from another device")
	}
}

func structSession(subject, device string) auth.Session {
	return auth.Session{Subject: subject, DeviceID: device}
}
