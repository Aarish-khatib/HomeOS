package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"homeos/internal/atlas/aircraft"
	"homeos/internal/atlas/disasters"
	"homeos/internal/atlas/earthquakes"
	"homeos/internal/atlas/evidence"
	"homeos/internal/atlas/fires"
	"homeos/internal/auth"
	"homeos/internal/authz"
	"homeos/internal/camera/frigate"
	"homeos/internal/catalog"
	"homeos/internal/hostrpc"
	"homeos/internal/jobs"
	"homeos/internal/manifest"
	"homeos/internal/minecraft/hearthside"
	"homeos/internal/minecraft/profile"
	"homeos/internal/store"
)

func TestMakeRecoveryAttemptValidatesAndHashesOneTimeCode(t *testing.T) {
	token := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	publicKey := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))
	attempt, ok := makeRecoveryAttempt("new-device", token, publicKey, "Replacement")
	if !ok || attempt.device.ID != "new-device" || attempt.device.PublicKey != publicKey || attempt.device.Label != "Replacement" {
		t.Fatalf("valid recovery attempt = %#v, %v", attempt, ok)
	}
	digest := sha256.Sum256([]byte(token))
	if attempt.tokenHash != hex.EncodeToString(digest[:]) {
		t.Fatal("recovery attempt did not retain only the token hash")
	}
	if _, ok := makeRecoveryAttempt("new-device", token+"x", publicKey, "Replacement"); ok {
		t.Fatal("malformed recovery code was accepted")
	}
	if _, ok := makeRecoveryAttempt("new-device", token, publicKey, " "); ok {
		t.Fatal("blank recovery label was accepted")
	}
}

func TestHealthIsPublicButAppRoutesRequireSessionAndDeviceProof(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "viewer")
	defer repository.Close()
	handler := server.Handler()

	publicHealth := httptest.NewRecorder()
	handler.ServeHTTP(publicHealth, httptest.NewRequest(http.MethodGet, "/api/v1/health", nil))
	if publicHealth.Code != http.StatusOK {
		t.Fatalf("health status = %d, want 200", publicHealth.Code)
	}

	unauthenticated := httptest.NewRecorder()
	handler.ServeHTTP(unauthenticated, httptest.NewRequest(http.MethodGet, "/api/v1/apps", nil))
	if unauthenticated.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated app list status = %d, want 401", unauthenticated.Code)
	}

	appManifest := apiTestManifest(t)
	if _, err := repository.Install(context.Background(), appManifest); err != nil {
		t.Fatal(err)
	}
	valid := signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/apps", nil, false, "nonce-valid-0000000000000001")
	validResult := httptest.NewRecorder()
	handler.ServeHTTP(validResult, valid)
	if validResult.Code != http.StatusOK || !strings.Contains(validResult.Body.String(), "demo") {
		t.Fatalf("signed app list response = %d %s", validResult.Code, validResult.Body.String())
	}

	replay := signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/apps", nil, false, "nonce-valid-0000000000000001")
	replayResult := httptest.NewRecorder()
	handler.ServeHTTP(replayResult, replay)
	if replayResult.Code != http.StatusUnauthorized {
		t.Fatalf("replayed device proof status = %d, want 401", replayResult.Code)
	}
}

func TestDisabledAccountCannotUseExistingSession(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	if err := repository.PutUser(context.Background(), store.User{Subject: "user-1", DisplayName: "Test User", Disabled: true}); err != nil {
		t.Fatal(err)
	}
	request := signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/catalog", nil, false, "nonce-disabled-account-000001")
	result := httptest.NewRecorder()
	server.Handler().ServeHTTP(result, request)
	if result.Code != http.StatusUnauthorized || !strings.Contains(result.Body.String(), "account_denied") {
		t.Fatalf("disabled session response = %d %s", result.Code, result.Body.String())
	}
}

func TestRuntimeStatusUsesAuthorizedTypedHostStatus(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "viewer")
	defer repository.Close()
	app := apiTestManifest(t)
	if _, err := repository.Install(context.Background(), app); err != nil {
		t.Fatal(err)
	}
	server.host = apiStatusHost{output: []byte(`[{"Service":"web","State":"running","Health":"healthy"}]`)}
	request := signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/apps/demo/runtime-status", nil, false, "nonce-runtime-status-00000001")
	result := httptest.NewRecorder()
	server.Handler().ServeHTTP(result, request)
	if result.Code != http.StatusOK || !strings.Contains(result.Body.String(), `"Service":"web"`) || !strings.Contains(result.Body.String(), `"Health":"healthy"`) {
		t.Fatalf("runtime status response = %d %s", result.Code, result.Body.String())
	}
	server.host = apiStatusHost{output: []byte(`not-json`)}
	invalidRequest := signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/apps/demo/runtime-status", nil, false, "nonce-runtime-status-00000002")
	invalidResult := httptest.NewRecorder()
	server.Handler().ServeHTTP(invalidResult, invalidRequest)
	if invalidResult.Code != http.StatusBadGateway || !strings.Contains(invalidResult.Body.String(), "runtime_status_invalid") {
		t.Fatalf("invalid runtime status response = %d %s", invalidResult.Code, invalidResult.Body.String())
	}
}

func TestAtlasEarthquakeRouteIsScopedCachedAndRedactsFailures(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "viewer")
	defer repository.Close()
	reader := &fakeAtlasEarthquakeReader{snapshot: earthquakes.Snapshot{
		Items: []evidence.Observation{}, Source: earthquakes.SourceState{
			SourceID: "usgs-earthquakes", Availability: "offline", Freshness: "stale", RecordCount: 42,
		},
	}}
	server.atlasEarthquakes = reader
	request := signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/modules/atlas/earthquakes", nil, false, "nonce-atlas-earthquakes-0000001")
	result := httptest.NewRecorder()
	server.Handler().ServeHTTP(result, request)
	if result.Code != http.StatusOK || !strings.Contains(result.Body.String(), `"availability":"offline"`) || reader.calls != 1 {
		t.Fatalf("cached atlas route = %d %s; calls=%d", result.Code, result.Body.String(), reader.calls)
	}

	deniedServer, deniedRepository, deniedKey, deniedCodec := newTestServer(t, "")
	defer deniedRepository.Close()
	if err := deniedRepository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", AppID: "minecraft", Role: "viewer"}); err != nil {
		t.Fatal(err)
	}
	denied := signedAPIRequest(t, deniedCodec, deniedKey, http.MethodGet, "/api/v1/modules/atlas/earthquakes", nil, false, "nonce-atlas-scope-denied-000001")
	deniedResult := httptest.NewRecorder()
	deniedServer.Handler().ServeHTTP(deniedResult, denied)
	if deniedResult.Code != http.StatusForbidden {
		t.Fatalf("unrelated module grant status = %d %s", deniedResult.Code, deniedResult.Body.String())
	}

	server.atlasEarthquakes = &fakeAtlasEarthquakeReader{err: errors.New("raw upstream token secret")}
	failure := signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/modules/atlas/earthquakes", nil, false, "nonce-atlas-error-redaction-01")
	failureResult := httptest.NewRecorder()
	server.Handler().ServeHTTP(failureResult, failure)
	if failureResult.Code != http.StatusServiceUnavailable || strings.Contains(failureResult.Body.String(), "secret") {
		t.Fatalf("atlas cache error leaked details: %d %s", failureResult.Code, failureResult.Body.String())
	}
}

func TestAtlasAircraftRouteIsScopedCachedAndRedactsFailures(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "viewer")
	defer repository.Close()
	reader := &fakeAtlasAircraftReader{snapshot: aircraft.Snapshot{Items: []evidence.Observation{}, Source: aircraft.SourceState{
		SourceID: "adsblol-aircraft", Availability: "offline", Freshness: "unknown",
	}}}
	server.atlasAircraft = reader
	request := signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/modules/atlas/aircraft", nil, false, "nonce-atlas-aircraft-000000001")
	result := httptest.NewRecorder()
	server.Handler().ServeHTTP(result, request)
	if result.Code != http.StatusOK || !strings.Contains(result.Body.String(), `"sourceId":"adsblol-aircraft"`) || reader.calls != 1 {
		t.Fatalf("cached aircraft route = %d %s; calls=%d", result.Code, result.Body.String(), reader.calls)
	}
	server.atlasAircraft = nil
	unconfigured := signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/modules/atlas/aircraft", nil, false, "nonce-atlas-aircraft-disabled-01")
	unconfiguredResult := httptest.NewRecorder()
	server.Handler().ServeHTTP(unconfiguredResult, unconfigured)
	if unconfiguredResult.Code != http.StatusServiceUnavailable {
		t.Fatalf("disabled aircraft source status = %d %s", unconfiguredResult.Code, unconfiguredResult.Body.String())
	}

	deniedServer, deniedRepository, deniedKey, deniedCodec := newTestServer(t, "")
	defer deniedRepository.Close()
	if err := deniedRepository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", AppID: "minecraft", Role: "viewer"}); err != nil {
		t.Fatal(err)
	}
	denied := signedAPIRequest(t, deniedCodec, deniedKey, http.MethodGet, "/api/v1/modules/atlas/aircraft", nil, false, "nonce-atlas-aircraft-denied-001")
	deniedResult := httptest.NewRecorder()
	deniedServer.Handler().ServeHTTP(deniedResult, denied)
	if deniedResult.Code != http.StatusForbidden {
		t.Fatalf("unrelated module grant status = %d %s", deniedResult.Code, deniedResult.Body.String())
	}

	server.atlasAircraft = &fakeAtlasAircraftReader{err: aircraft.ErrNoSnapshot}
	missing := signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/modules/atlas/aircraft", nil, false, "nonce-atlas-aircraft-empty-cache-1")
	missingResult := httptest.NewRecorder()
	server.Handler().ServeHTTP(missingResult, missing)
	if missingResult.Code != http.StatusServiceUnavailable || strings.Contains(missingResult.Body.String(), "no aircraft feed snapshot") {
		t.Fatalf("first-run cache miss is not generic: %d %s", missingResult.Code, missingResult.Body.String())
	}
	server.atlasAircraft = &fakeAtlasAircraftReader{err: errors.New("raw upstream token secret")}
	failure := signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/modules/atlas/aircraft", nil, false, "nonce-atlas-aircraft-error-001")
	failureResult := httptest.NewRecorder()
	server.Handler().ServeHTTP(failureResult, failure)
	if failureResult.Code != http.StatusServiceUnavailable || strings.Contains(failureResult.Body.String(), "secret") {
		t.Fatalf("aircraft cache error leaked details: %d %s", failureResult.Code, failureResult.Body.String())
	}
}

func TestAtlasFIRMSRouteIsScopedCachedAndRedactsFailures(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "viewer")
	defer repository.Close()
	reader := &fakeAtlasFIRMSReader{snapshot: fires.Snapshot{Items: []evidence.Observation{{
		ID: "firms:fire:test", Source: evidence.Source{ProductID: "VIIRS_NOAA20_NRT", RequiredCitation: "NASA FIRMS citation",
			RequiredDisclaimer: "Do not use for preservation of life or property.", DisclaimerURL: "https://firms.modaps.eosdis.nasa.gov/map/index.html"},
	}}, Source: fires.SourceState{
		SourceID: "firms-fire-detections", Availability: "offline", Freshness: "stale", RecordCount: 0,
	}}}
	server.atlasFires = reader
	request := signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/modules/atlas/fires", nil, false, "nonce-atlas-firms-0000000001")
	result := httptest.NewRecorder()
	server.Handler().ServeHTTP(result, request)
	if result.Code != http.StatusOK || !strings.Contains(result.Body.String(), `"sourceId":"firms-fire-detections"`) ||
		!strings.Contains(result.Body.String(), `"productId":"VIIRS_NOAA20_NRT"`) ||
		!strings.Contains(result.Body.String(), `"requiredCitation":"NASA FIRMS citation"`) ||
		!strings.Contains(result.Body.String(), `"requiredDisclaimer":"Do not use for preservation of life or property."`) ||
		!strings.Contains(result.Body.String(), `"disclaimerUrl":"https://firms.modaps.eosdis.nasa.gov/map/index.html"`) || reader.calls != 1 {
		t.Fatalf("cached FIRMS route = %d %s; calls=%d", result.Code, result.Body.String(), reader.calls)
	}
	if strings.Contains(result.Body.String(), strings.Repeat("a", 32)) || strings.Contains(result.Body.String(), "72.5") || strings.Contains(result.Body.String(), "82.5") {
		t.Fatalf("FIRMS route disclosed secret or area: %s", result.Body.String())
	}
	server.atlasFires = nil
	unconfigured := signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/modules/atlas/fires", nil, false, "nonce-atlas-firms-disabled-01")
	unconfiguredResult := httptest.NewRecorder()
	server.Handler().ServeHTTP(unconfiguredResult, unconfigured)
	if unconfiguredResult.Code != http.StatusServiceUnavailable {
		t.Fatalf("disabled FIRMS source status = %d %s", unconfiguredResult.Code, unconfiguredResult.Body.String())
	}
	deniedServer, deniedRepository, deniedKey, deniedCodec := newTestServer(t, "")
	defer deniedRepository.Close()
	if err := deniedRepository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", AppID: "minecraft", Role: "viewer"}); err != nil {
		t.Fatal(err)
	}
	denied := signedAPIRequest(t, deniedCodec, deniedKey, http.MethodGet, "/api/v1/modules/atlas/fires", nil, false, "nonce-atlas-firms-denied-0001")
	deniedResult := httptest.NewRecorder()
	deniedServer.Handler().ServeHTTP(deniedResult, denied)
	if deniedResult.Code != http.StatusForbidden {
		t.Fatalf("unrelated module grant status = %d %s", deniedResult.Code, deniedResult.Body.String())
	}
	server.atlasFires = &fakeAtlasFIRMSReader{err: errors.New("raw upstream key=" + strings.Repeat("b", 32))}
	failure := signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/modules/atlas/fires", nil, false, "nonce-atlas-firms-error-00001")
	failureResult := httptest.NewRecorder()
	server.Handler().ServeHTTP(failureResult, failure)
	if failureResult.Code != http.StatusServiceUnavailable || strings.Contains(failureResult.Body.String(), strings.Repeat("b", 32)) {
		t.Fatalf("FIRMS cache error leaked details: %d %s", failureResult.Code, failureResult.Body.String())
	}
}

func TestAtlasGDACSRouteIsScopedCachedAndRedactsFailures(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "viewer")
	defer repository.Close()
	reader := &fakeAtlasDisastersReader{snapshot: disasters.Snapshot{Items: []evidence.Observation{}, Source: disasters.SourceState{
		SourceID: "gdacs-global-disasters", Availability: "offline", Freshness: "unknown", RecordCount: 0,
	}}}
	server.atlasDisasters = reader
	request := signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/modules/atlas/disasters", nil, false, "nonce-atlas-gdacs-cache-000001")
	result := httptest.NewRecorder()
	server.Handler().ServeHTTP(result, request)
	if result.Code != http.StatusOK || !strings.Contains(result.Body.String(), `"sourceId":"gdacs-global-disasters"`) || reader.calls != 1 {
		t.Fatalf("cached GDACS route = %d %s; calls=%d", result.Code, result.Body.String(), reader.calls)
	}

	server.atlasDisasters = nil
	unconfigured := signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/modules/atlas/disasters", nil, false, "nonce-atlas-gdacs-disabled-0001")
	unconfiguredResult := httptest.NewRecorder()
	server.Handler().ServeHTTP(unconfiguredResult, unconfigured)
	if unconfiguredResult.Code != http.StatusServiceUnavailable {
		t.Fatalf("disabled GDACS source status = %d %s", unconfiguredResult.Code, unconfiguredResult.Body.String())
	}

	deniedServer, deniedRepository, deniedKey, deniedCodec := newTestServer(t, "")
	defer deniedRepository.Close()
	if err := deniedRepository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", AppID: "minecraft", Role: "viewer"}); err != nil {
		t.Fatal(err)
	}
	denied := signedAPIRequest(t, deniedCodec, deniedKey, http.MethodGet, "/api/v1/modules/atlas/disasters", nil, false, "nonce-atlas-gdacs-denied-00001")
	deniedResult := httptest.NewRecorder()
	deniedServer.Handler().ServeHTTP(deniedResult, denied)
	if deniedResult.Code != http.StatusForbidden {
		t.Fatalf("unrelated module grant status = %d %s", deniedResult.Code, deniedResult.Body.String())
	}

	server.atlasDisasters = &fakeAtlasDisastersReader{err: disasters.ErrNoSnapshot}
	missing := signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/modules/atlas/disasters", nil, false, "nonce-atlas-gdacs-empty-cache-1")
	missingResult := httptest.NewRecorder()
	server.Handler().ServeHTTP(missingResult, missing)
	if missingResult.Code != http.StatusServiceUnavailable || strings.Contains(missingResult.Body.String(), "no successful GDACS") {
		t.Fatalf("first-run cache miss is not generic: %d %s", missingResult.Code, missingResult.Body.String())
	}
	server.atlasDisasters = &fakeAtlasDisastersReader{err: errors.New("raw upstream secret")}
	failure := signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/modules/atlas/disasters", nil, false, "nonce-atlas-gdacs-error-redaction")
	failureResult := httptest.NewRecorder()
	server.Handler().ServeHTTP(failureResult, failure)
	if failureResult.Code != http.StatusServiceUnavailable || strings.Contains(failureResult.Body.String(), "secret") {
		t.Fatalf("GDACS cache error leaked details: %d %s", failureResult.Code, failureResult.Body.String())
	}
}

func TestWorkerPairingRedeemInventoryAndTerminalRevocation(t *testing.T) {
	server, repository, ownerKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	issueBody, _ := json.Marshal(map[string]string{"workerId": "living-room-pc"})
	issue := signedAPIRequest(t, codec, ownerKey, http.MethodPost, "/api/v1/workers/pairings", issueBody, true, "nonce-worker-pairing-issue-0001")
	issued := httptest.NewRecorder()
	server.Handler().ServeHTTP(issued, issue)
	if issued.Code != http.StatusCreated {
		t.Fatalf("issue worker pairing = %d %s", issued.Code, issued.Body.String())
	}
	var pairing struct {
		WorkerID string    `json:"workerId"`
		Code     string    `json:"pairingCode"`
		Expires  time.Time `json:"expiresAt"`
	}
	if err := json.Unmarshal(issued.Body.Bytes(), &pairing); err != nil || pairing.WorkerID != "living-room-pc" || len(pairing.Code) != 43 ||
		!pairing.Expires.After(time.Now().Add(9*time.Minute)) || !pairing.Expires.Before(time.Now().Add(11*time.Minute)) {
		t.Fatalf("invalid one-time pairing response: %#v, %v", pairing, err)
	}
	workerPublic, workerPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	redeemBody, err := json.Marshal(map[string]any{"workerId": pairing.WorkerID, "pairingCode": pairing.Code, "label": "Living room PC",
		"platform": "linux", "declaredCapabilities": []string{"compute.cpu", "ocr"}, "publicKey": base64.RawURLEncoding.EncodeToString(workerPublic)})
	if err != nil {
		t.Fatal(err)
	}
	_, impostorPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	forged := signedWorkerRedeemRequest(t, impostorPrivate, "/api/v1/workers/redeem", redeemBody, "nonce-worker-forged-proof-00001")
	forgedResult := httptest.NewRecorder()
	server.Handler().ServeHTTP(forgedResult, forged)
	if forgedResult.Code != http.StatusUnauthorized {
		t.Fatalf("worker accepted without proof of key possession: %d %s", forgedResult.Code, forgedResult.Body.String())
	}
	redeem := signedWorkerRedeemRequest(t, workerPrivate, "/api/v1/workers/redeem", redeemBody, "nonce-worker-redeem-000000001")
	redeemed := httptest.NewRecorder()
	server.Handler().ServeHTTP(redeemed, redeem)
	if redeemed.Code != http.StatusCreated || strings.Contains(redeemed.Body.String(), pairing.Code) ||
		strings.Contains(redeemed.Body.String(), base64.RawURLEncoding.EncodeToString(workerPublic)) ||
		!strings.Contains(redeemed.Body.String(), `"state":"active"`) {
		t.Fatalf("redeem worker pairing = %d %s", redeemed.Code, redeemed.Body.String())
	}
	replay := signedWorkerRedeemRequest(t, workerPrivate, "/api/v1/workers/redeem", redeemBody, "nonce-worker-redeem-replay-00001")
	replayed := httptest.NewRecorder()
	server.Handler().ServeHTTP(replayed, replay)
	if replayed.Code != http.StatusForbidden {
		t.Fatalf("worker pairing code replay status = %d %s", replayed.Code, replayed.Body.String())
	}
	getInventory := func(requestID string) *httptest.ResponseRecorder {
		request := signedAPIRequest(t, codec, ownerKey, http.MethodGet, "/api/v1/workers", nil, false, requestID)
		result := httptest.NewRecorder()
		server.Handler().ServeHTTP(result, request)
		return result
	}
	inventory := getInventory("nonce-worker-list-inventory-0001")
	if inventory.Code != http.StatusOK || !strings.Contains(inventory.Body.String(), pairing.WorkerID) ||
		strings.Contains(inventory.Body.String(), base64.RawURLEncoding.EncodeToString(workerPublic)) || strings.Contains(inventory.Body.String(), pairing.Code) {
		t.Fatalf("owner worker inventory = %d %s", inventory.Code, inventory.Body.String())
	}
	for index, action := range []string{"pause", "resume", "revoke"} {
		requestID := fmt.Sprintf("nonce-worker-%s-%012d", action, index+1)
		request := signedAPIRequest(t, codec, ownerKey, http.MethodPost, "/api/v1/workers/"+pairing.WorkerID+"/"+action, nil, true, requestID)
		result := httptest.NewRecorder()
		server.Handler().ServeHTTP(result, request)
		want := `"state":"` + map[string]string{"pause": "paused", "resume": "active", "revoke": "revoked"}[action] + `"`
		if result.Code != http.StatusOK || !strings.Contains(result.Body.String(), want) {
			t.Fatalf("worker %s = %d %s", action, result.Code, result.Body.String())
		}
	}
	resume := signedAPIRequest(t, codec, ownerKey, http.MethodPost, "/api/v1/workers/"+pairing.WorkerID+"/resume", nil, true, "nonce-worker-resume-revoked-01")
	conflict := httptest.NewRecorder()
	server.Handler().ServeHTTP(conflict, resume)
	if conflict.Code != http.StatusConflict {
		t.Fatalf("revoked worker resumed: %d %s", conflict.Code, conflict.Body.String())
	}

	adminServer, adminRepository, adminKey, adminCodec := newTestServer(t, "admin")
	defer adminRepository.Close()
	adminRequest := signedAPIRequest(t, adminCodec, adminKey, http.MethodGet, "/api/v1/workers", nil, false, "nonce-worker-admin-denied-0001")
	adminResult := httptest.NewRecorder()
	adminServer.Handler().ServeHTTP(adminResult, adminRequest)
	if adminResult.Code != http.StatusForbidden {
		t.Fatalf("non-owner worker inventory status = %d %s", adminResult.Code, adminResult.Body.String())
	}
}

func signedWorkerRedeemRequest(t *testing.T, privateKey ed25519.PrivateKey, target string, body []byte, requestID string) *http.Request {
	t.Helper()
	timestamp := time.Now().UTC().Truncate(time.Second)
	payload, err := auth.DeviceProofPayload(http.MethodPost, target, requestID, timestamp, body)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, target, strings.NewReader(string(body)))
	request.Header.Set("X-HomeOS-Request-ID", requestID)
	request.Header.Set("X-HomeOS-Timestamp", timestamp.Format(time.RFC3339))
	request.Header.Set("X-HomeOS-Device-Signature", base64.RawURLEncoding.EncodeToString(ed25519.Sign(privateKey, payload)))
	return request
}

func TestPrivateCameraRoutesRequireTheirOwnGrantAndReturnOnlyPrivateCameraData(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "viewer")
	defer repository.Close()
	reader := &fakePrivateCameraReader{snapshot: frigate.Snapshot{Cameras: []frigate.Camera{{Name: "porch", CameraFPS: 5, DetectionFPS: 4}}}, image: []byte{0xff, 0xd8, 1, 2, 0xff, 0xd9}}
	server.privateCameras = reader

	status := signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/modules/private-cameras/cameras", nil, false, "nonce-private-cameras-status-0001")
	statusResult := httptest.NewRecorder()
	server.Handler().ServeHTTP(statusResult, status)
	if statusResult.Code != http.StatusOK || !strings.Contains(statusResult.Body.String(), `"name":"porch"`) || strings.Contains(statusResult.Body.String(), "atlas") {
		t.Fatalf("private camera status = %d %s", statusResult.Code, statusResult.Body.String())
	}
	image := signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/modules/private-cameras/birdseye.jpg", nil, false, "nonce-private-cameras-birdseye-0001")
	imageResult := httptest.NewRecorder()
	server.Handler().ServeHTTP(imageResult, image)
	if imageResult.Code != http.StatusOK || imageResult.Header().Get("Content-Type") != "image/jpeg" || !bytes.Equal(imageResult.Body.Bytes(), reader.image) || reader.height != 720 {
		t.Fatalf("private Birdseye = %d %q %x height=%d", imageResult.Code, imageResult.Header().Get("Content-Type"), imageResult.Body.Bytes(), reader.height)
	}

	deniedServer, deniedRepository, deniedKey, deniedCodec := newTestServer(t, "")
	defer deniedRepository.Close()
	if err := deniedRepository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", DeviceID: "other-device", AppID: "private-cameras", Role: "viewer"}); err != nil {
		t.Fatal(err)
	}
	denied := signedAPIRequest(t, deniedCodec, deniedKey, http.MethodGet, "/api/v1/modules/private-cameras/cameras", nil, false, "nonce-private-camera-denied-00001")
	deniedResult := httptest.NewRecorder()
	deniedServer.Handler().ServeHTTP(deniedResult, denied)
	if deniedResult.Code != http.StatusForbidden {
		t.Fatalf("unrelated grant access status = %d %s", deniedResult.Code, deniedResult.Body.String())
	}
}

type fakeAtlasFIRMSReader struct {
	snapshot fires.Snapshot
	err      error
	calls    int
}

type fakeAtlasDisastersReader struct {
	snapshot disasters.Snapshot
	err      error
	calls    int
}

func (r *fakeAtlasDisastersReader) Snapshot(context.Context) (disasters.Snapshot, error) {
	r.calls++
	return r.snapshot, r.err
}

func (r *fakeAtlasFIRMSReader) Snapshot(context.Context) (fires.Snapshot, error) {
	r.calls++
	return r.snapshot, r.err
}

type fakeAtlasAircraftReader struct {
	snapshot aircraft.Snapshot
	err      error
	calls    int
}

func (r *fakeAtlasAircraftReader) Snapshot(context.Context) (aircraft.Snapshot, error) {
	r.calls++
	return r.snapshot, r.err
}

type fakeAtlasEarthquakeReader struct {
	snapshot earthquakes.Snapshot
	err      error
	calls    int
}

type fakePrivateCameraReader struct {
	snapshot    frigate.Snapshot
	image       []byte
	height      int
	events      frigate.EventSnapshot
	eventCamera string
	eventLimit  int
	eventCalls  int
	err         error
}

func (r *fakePrivateCameraReader) Snapshot(context.Context) (frigate.Snapshot, error) {
	return r.snapshot, r.err
}

func (r *fakePrivateCameraReader) BirdseyeJPEG(_ context.Context, height int) ([]byte, error) {
	r.height = height
	return r.image, r.err
}

func (r *fakePrivateCameraReader) RecentEvents(_ context.Context, camera string, limit int) (frigate.EventSnapshot, error) {
	r.eventCalls++
	r.eventCamera = camera
	r.eventLimit = limit
	return r.events, r.err
}

func (r *fakeAtlasEarthquakeReader) Snapshot(context.Context) (earthquakes.Snapshot, error) {
	r.calls++
	return r.snapshot, r.err
}

func TestResourceUsageIsAppScopedAndValidated(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "viewer")
	defer repository.Close()
	app := apiTestManifest(t)
	if _, err := repository.Install(context.Background(), app); err != nil {
		t.Fatal(err)
	}
	host := &apiRecoveryHost{output: []byte(`[{"ID":"abc123","Name":"homeos-web-1","CPUPerc":"0.50%","MemUsage":"12MiB / 1GiB","MemPerc":"1.17%","NetIO":"0B / 0B","BlockIO":"0B / 0B","PIDs":"2"}]`)}
	server.host = host
	request := signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/apps/demo/resource-usage", nil, false, "nonce-resource-usage-00000001")
	result := httptest.NewRecorder()
	server.Handler().ServeHTTP(result, request)
	if result.Code != http.StatusOK || !strings.Contains(result.Body.String(), `"cpuPercent":"0.50%"`) || host.lastOperation != hostrpc.ReadAppStats {
		t.Fatalf("resource usage response = %d %s; operation = %q", result.Code, result.Body.String(), host.lastOperation)
	}
	host.output = []byte(`[{"ID":"abc123","Name":"bad\nname"}]`)
	invalid := signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/apps/demo/resource-usage", nil, false, "nonce-resource-usage-00000002")
	invalidResult := httptest.NewRecorder()
	server.Handler().ServeHTTP(invalidResult, invalid)
	if invalidResult.Code != http.StatusBadGateway || !strings.Contains(invalidResult.Body.String(), "resource_usage_invalid") {
		t.Fatalf("invalid resource usage response = %d %s", invalidResult.Code, invalidResult.Body.String())
	}
}

func TestHostResourceUsageRequiresAdminAndUsesFixedReadOnlyOperation(t *testing.T) {
	viewer, viewerRepo, viewerKey, viewerCodec := newTestServer(t, "viewer")
	defer viewerRepo.Close()
	viewerHost := &apiRecoveryHost{output: []byte(`{}`)}
	viewer.host = viewerHost
	denied := httptest.NewRecorder()
	viewer.Handler().ServeHTTP(denied, signedAPIRequest(t, viewerCodec, viewerKey, http.MethodGet,
		"/api/v1/system/resources", nil, false, "nonce-host-resources-viewer-01"))
	if denied.Code != http.StatusForbidden || viewerHost.calls != 0 {
		t.Fatalf("viewer host-resource response = %d %s; host calls=%d", denied.Code, denied.Body.String(), viewerHost.calls)
	}

	admin, adminRepo, adminKey, adminCodec := newTestServer(t, "admin")
	defer adminRepo.Close()
	observed := time.Now().UTC().Truncate(time.Second)
	adminHost := &apiRecoveryHost{output: []byte(`{"observedAt":"` + observed.Format(time.RFC3339) + `","loadAverage1m":0.5,"loadAverage5m":0.4,"loadAverage15m":0.3,"memoryTotalBytes":4096,"memoryAvailableBytes":2048,"rootTotalBytes":8192,"rootAvailableBytes":4096,"rootInodesTotal":1000,"rootInodesAvailable":700}`)}
	admin.host = adminHost
	response := httptest.NewRecorder()
	admin.Handler().ServeHTTP(response, signedAPIRequest(t, adminCodec, adminKey, http.MethodGet,
		"/api/v1/system/resources", nil, false, "nonce-host-resources-admin-0001"))
	if response.Code != http.StatusOK || adminHost.lastOperation != hostrpc.ReadHostResources || !strings.Contains(response.Body.String(), `"memoryAvailableBytes":2048`) || !strings.Contains(response.Body.String(), `"rootInodesAvailable":700`) {
		t.Fatalf("admin host-resource response = %d %s; operation=%q", response.Code, response.Body.String(), adminHost.lastOperation)
	}
	for index, at := range []time.Time{time.Now().Add(-2 * time.Minute), time.Now().Add(time.Minute)} {
		adminHost.output = []byte(`{"observedAt":"` + at.UTC().Format(time.RFC3339) + `","loadAverage1m":0.5,"loadAverage5m":0.4,"loadAverage15m":0.3,"memoryTotalBytes":4096,"memoryAvailableBytes":2048,"rootTotalBytes":8192,"rootAvailableBytes":4096}`)
		requestID := []string{"nonce-host-resources-stale-00001", "nonce-host-resources-future-0001"}[index]
		staleOrFuture := httptest.NewRecorder()
		admin.Handler().ServeHTTP(staleOrFuture, signedAPIRequest(t, adminCodec, adminKey, http.MethodGet,
			"/api/v1/system/resources", nil, false, requestID))
		if staleOrFuture.Code != http.StatusBadGateway || !strings.Contains(staleOrFuture.Body.String(), "host_resources_invalid") {
			t.Fatalf("invalid timestamp response = %d %s", staleOrFuture.Code, staleOrFuture.Body.String())
		}
	}
}

func TestResourceHistoryAuthorizationAndCursorPagination(t *testing.T) {
	ctx := context.Background()
	viewer, repository, privateKey, codec := newTestServer(t, "viewer")
	defer repository.Close()
	if _, err := repository.Install(ctx, apiTestManifest(t)); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	from, to := now.Add(-time.Hour), now
	for index := 0; index < 5; index++ {
		observedAt := from.Add(time.Duration(index+1) * time.Minute)
		if err := repository.RecordResourceSample(ctx, store.ResourceSample{Scope: "app", AppID: "demo", ObservedAt: observedAt,
			Payload: json.RawMessage(`{"appId":"demo","containers":[]}`)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := repository.RecordResourceSample(ctx, store.ResourceSample{Scope: "system", ObservedAt: now.Add(-time.Minute), Payload: json.RawMessage(`{"memoryAvailableBytes":512}`)}); err != nil {
		t.Fatal(err)
	}
	denied := httptest.NewRecorder()
	viewer.Handler().ServeHTTP(denied, signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/system/resources/history", nil, false, "nonce-resource-history-system-01"))
	if denied.Code != http.StatusForbidden {
		t.Fatalf("viewer system history status = %d %s", denied.Code, denied.Body.String())
	}
	path := "/api/v1/apps/demo/resource-usage/history?from=" + from.Format(time.RFC3339) + "&to=" + to.Format(time.RFC3339) + "&limit=2"
	first := httptest.NewRecorder()
	viewer.Handler().ServeHTTP(first, signedAPIRequest(t, codec, privateKey, http.MethodGet, path, nil, false, "nonce-resource-history-app-0001"))
	if first.Code != http.StatusOK {
		t.Fatalf("first app history page = %d %s", first.Code, first.Body.String())
	}
	var firstPage resourceHistoryPage
	if err := json.Unmarshal(first.Body.Bytes(), &firstPage); err != nil {
		t.Fatal(err)
	}
	if firstPage.Scope != "app" || firstPage.AppID != "demo" || len(firstPage.Samples) != 2 || firstPage.NextBefore == nil ||
		!firstPage.Samples[0].ObservedAt.Equal(from.Add(4*time.Minute)) || !firstPage.Samples[1].ObservedAt.Equal(from.Add(5*time.Minute)) {
		t.Fatalf("first resource page = %#v", firstPage)
	}
	secondPath := path + "&before=" + firstPage.NextBefore.Format(time.RFC3339Nano)
	second := httptest.NewRecorder()
	viewer.Handler().ServeHTTP(second, signedAPIRequest(t, codec, privateKey, http.MethodGet, secondPath, nil, false, "nonce-resource-history-app-0002"))
	if second.Code != http.StatusOK {
		t.Fatalf("second app history page = %d %s", second.Code, second.Body.String())
	}
	var secondPage resourceHistoryPage
	if err := json.Unmarshal(second.Body.Bytes(), &secondPage); err != nil {
		t.Fatal(err)
	}
	if len(secondPage.Samples) != 2 || !secondPage.Samples[0].ObservedAt.Equal(from.Add(2*time.Minute)) || !secondPage.Samples[1].ObservedAt.Equal(from.Add(3*time.Minute)) {
		t.Fatalf("second resource page = %#v", secondPage)
	}

	appOnly, appOnlyRepo, appOnlyKey, appOnlyCodec := newTestServer(t, "")
	defer appOnlyRepo.Close()
	if _, err := appOnlyRepo.Install(ctx, apiTestManifest(t)); err != nil {
		t.Fatal(err)
	}
	if err := appOnlyRepo.AddRoleGrant(ctx, store.RoleGrant{UserSubject: "user-1", AppID: "demo", Role: "viewer"}); err != nil {
		t.Fatal(err)
	}
	if err := appOnlyRepo.RecordResourceSample(ctx, store.ResourceSample{Scope: "app", AppID: "demo", ObservedAt: now.Add(-time.Minute), Payload: json.RawMessage(`{"containers":[]}`)}); err != nil {
		t.Fatal(err)
	}
	allowed := httptest.NewRecorder()
	appOnly.Handler().ServeHTTP(allowed, signedAPIRequest(t, appOnlyCodec, appOnlyKey, http.MethodGet,
		"/api/v1/apps/demo/resource-usage/history", nil, false, "nonce-resource-history-app-grant-01"))
	if allowed.Code != http.StatusOK {
		t.Fatalf("app-only read grant response = %d %s", allowed.Code, allowed.Body.String())
	}
	deniedApp := httptest.NewRecorder()
	appOnly.Handler().ServeHTTP(deniedApp, signedAPIRequest(t, appOnlyCodec, appOnlyKey, http.MethodGet,
		"/api/v1/apps/other/resource-usage/history", nil, false, "nonce-resource-history-other-denied"))
	if deniedApp.Code != http.StatusForbidden {
		t.Fatalf("unrelated app history response = %d %s", deniedApp.Code, deniedApp.Body.String())
	}
}

func TestResourceHistoryRejectsInvalidWindowsAndLimits(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "admin")
	defer repository.Close()
	now := time.Now().UTC().Truncate(time.Second)
	validFrom, validTo := now.Add(-time.Hour).Format(time.RFC3339), now.Format(time.RFC3339)
	queries := []string{
		"?from=bad&to=" + validTo,
		"?from=" + now.Format(time.RFC3339) + "&to=" + now.Add(-time.Hour).Format(time.RFC3339),
		"?from=" + now.Add(-8*24*time.Hour).Format(time.RFC3339) + "&to=" + validTo,
		"?from=" + validFrom + "&to=" + validTo + "&limit=1001",
		"?from=" + validFrom + "&to=" + validTo + "&mystery=1",
		"?from=" + validFrom + "&from=" + validFrom + "&to=" + validTo,
	}
	for index, query := range queries {
		response := httptest.NewRecorder()
		server.Handler().ServeHTTP(response, signedAPIRequest(t, codec, privateKey, http.MethodGet,
			"/api/v1/system/resources/history"+query, nil, false, fmt.Sprintf("nonce-resource-history-invalid-%04d", index)))
		if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "resource_history_invalid_query") {
			t.Errorf("invalid history query %q response = %d %s", query, response.Code, response.Body.String())
		}
	}
	empty := httptest.NewRecorder()
	server.Handler().ServeHTTP(empty, signedAPIRequest(t, codec, privateKey, http.MethodGet,
		"/api/v1/system/resources/history", nil, false, "nonce-resource-history-empty-0001"))
	if empty.Code != http.StatusOK || !strings.Contains(empty.Body.String(), `"samples":[]`) {
		t.Fatalf("empty resource history response = %d %s", empty.Code, empty.Body.String())
	}
}

func TestAppLogsRequireAdminAndAreAudited(t *testing.T) {
	ctx := context.Background()
	viewer, viewerRepo, viewerKey, viewerCodec := newTestServer(t, "viewer")
	defer viewerRepo.Close()
	app := apiTestManifest(t)
	if _, err := viewerRepo.Install(ctx, app); err != nil {
		t.Fatal(err)
	}
	viewerCalls := 0
	viewer.host = apiLogHost{calls: &viewerCalls, output: []byte("secret-like output\n")}
	denied := httptest.NewRecorder()
	viewer.Handler().ServeHTTP(denied, signedAPIRequest(t, viewerCodec, viewerKey, http.MethodGet, "/api/v1/apps/demo/logs", nil, false, "nonce-logs-viewer-denied-00001"))
	if denied.Code != http.StatusForbidden || viewerCalls != 0 {
		t.Fatalf("viewer log response = %d %s; host calls=%d", denied.Code, denied.Body.String(), viewerCalls)
	}

	admin, adminRepo, adminKey, adminCodec := newTestServer(t, "admin")
	defer adminRepo.Close()
	if _, err := adminRepo.Install(ctx, app); err != nil {
		t.Fatal(err)
	}
	adminCalls := 0
	admin.host = apiLogHost{calls: &adminCalls, output: []byte("Authorization: Bearer abc.def.ghi\n{\"password\":\"hunter2\",\"message\":\"healthy\"}\n")}
	result := httptest.NewRecorder()
	admin.Handler().ServeHTTP(result, signedAPIRequest(t, adminCodec, adminKey, http.MethodGet, "/api/v1/apps/demo/logs", nil, false, "nonce-logs-admin-allowed-0001"))
	if result.Code != http.StatusOK || !strings.Contains(result.Body.String(), "Authorization: [REDACTED]") || !strings.Contains(result.Body.String(), `"password":"[REDACTED]"`) || !strings.Contains(result.Body.String(), `"message":"healthy"`) || strings.Contains(result.Body.String(), "abc.def.ghi") || strings.Contains(result.Body.String(), "hunter2") || result.Header().Get("Content-Type") != "text/plain; charset=utf-8" || adminCalls != 1 {
		t.Fatalf("admin log response = %d %q, content-type %q; host calls=%d", result.Code, result.Body.String(), result.Header().Get("Content-Type"), adminCalls)
	}
	admin.host = apiLogHost{calls: &adminCalls, output: bytes.Repeat([]byte{'x'}, (1<<20)+1)}
	oversized := httptest.NewRecorder()
	admin.Handler().ServeHTTP(oversized, signedAPIRequest(t, adminCodec, adminKey, http.MethodGet, "/api/v1/apps/demo/logs", nil, false, "nonce-logs-admin-too-large-001"))
	if oversized.Code != http.StatusBadGateway || oversized.Body.String() == string(bytes.Repeat([]byte{'x'}, (1<<20)+1)) || strings.Contains(oversized.Body.String(), "xxxxx") {
		t.Fatalf("oversized raw app logs were released: %d body length %d", oversized.Code, oversized.Body.Len())
	}
	events, err := adminRepo.ListAudit(ctx, 10)
	if err != nil || len(events) != 1 || events[0].Action != "app.logs.read" || events[0].Target != "demo" || events[0].Result != "success" {
		t.Fatalf("log access audit = %#v, err=%v", events, err)
	}
	admin.repo = apiFailAuditRepository{Repository: admin.repo}
	admin.host = apiLogHost{calls: &adminCalls, output: []byte("password=must-not-escape\n")}
	auditFailure := httptest.NewRecorder()
	admin.Handler().ServeHTTP(auditFailure, signedAPIRequest(t, adminCodec, adminKey, http.MethodGet, "/api/v1/apps/demo/logs", nil, false, "nonce-logs-audit-failure-00001"))
	if auditFailure.Code != http.StatusServiceUnavailable || strings.Contains(auditFailure.Body.String(), "must-not-escape") {
		t.Fatalf("log response escaped without an audit record: %d %q", auditFailure.Code, auditFailure.Body.String())
	}
}

func TestLifecycleReconciliationRequiresAdminAndVerifiedLiveState(t *testing.T) {
	ctx := context.Background()
	viewer, viewerRepo, viewerKey, viewerCodec := newTestServer(t, "viewer")
	defer viewerRepo.Close()
	viewerDenied := httptest.NewRecorder()
	viewer.Handler().ServeHTTP(viewerDenied, signedAPIRequest(t, viewerCodec, viewerKey, http.MethodGet, "/api/v1/jobs/reconciliation", nil, false, "nonce-reconcile-viewer-denied-01"))
	if viewerDenied.Code != http.StatusForbidden {
		t.Fatalf("viewer reconciliation queue response = %d %s", viewerDenied.Code, viewerDenied.Body.String())
	}
	server, repository, privateKey, codec := newTestServer(t, "admin")
	defer repository.Close()
	app, err := repository.Install(ctx, apiTestManifest(t))
	if err != nil {
		t.Fatal(err)
	}
	job, _, err := repository.CreateJob(ctx, store.Job{ID: "interrupted-start", AppID: app.ID, RequestKey: "interrupted-start-key", Operation: "start", State: "queued", RequestedBy: "user-1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := repository.TransitionJob(ctx, job.ID, "queued", "needs-reconciliation", "interrupted"); err != nil {
		t.Fatal(err)
	}
	reader := &apiRecoveryHost{output: []byte(`[{"Service":"web","State":"exited"}]`)}
	server.host = reader
	queue := httptest.NewRecorder()
	server.Handler().ServeHTTP(queue, signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/jobs/reconciliation", nil, false, "nonce-reconcile-queue-00000001"))
	if queue.Code != http.StatusOK || !strings.Contains(queue.Body.String(), job.ID) {
		t.Fatalf("reconciliation queue response = %d %s", queue.Code, queue.Body.String())
	}
	badConfirm := httptest.NewRecorder()
	badBody := []byte(`{"action":"confirm-observed-state"}`)
	server.Handler().ServeHTTP(badConfirm, signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/jobs/"+job.ID+"/reconcile", badBody, true, "nonce-reconcile-bad-000000001"))
	if badConfirm.Code != http.StatusConflict || !strings.Contains(badConfirm.Body.String(), "runtime_state_not_confirmed") {
		t.Fatalf("unverified state confirmation = %d %s", badConfirm.Code, badConfirm.Body.String())
	}
	stillPending, err := repository.GetJob(ctx, job.ID)
	if err != nil || stillPending.State != "needs-reconciliation" {
		t.Fatalf("job after mismatched runtime state = %#v, err=%v", stillPending, err)
	}
	reader.output = []byte(`[{"Service":"web","State":"running"}]`)
	confirmed := httptest.NewRecorder()
	server.Handler().ServeHTTP(confirmed, signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/jobs/"+job.ID+"/reconcile", badBody, true, "nonce-reconcile-good-00000001"))
	if confirmed.Code != http.StatusOK || !strings.Contains(confirmed.Body.String(), `"state":"succeeded"`) {
		t.Fatalf("verified state confirmation = %d %s", confirmed.Code, confirmed.Body.String())
	}
	if reader.calls != 2 || reader.lastOperation != hostrpc.ReadAppStatus {
		t.Fatalf("reconciliation host reads = %d operation=%q", reader.calls, reader.lastOperation)
	}
}

func TestLifecycleReconciliationAcceptsOnlyDeclaredStableOutcomes(t *testing.T) {
	tests := []struct {
		name      string
		operation string
		prior     string
		observed  string
		appState  string
		jobState  string
		wantOK    bool
	}{
		{"install intended", "install", "staged", "running", "running", "succeeded", true},
		{"install prior empty", "install", "staged", "empty", "staged", "failed", true},
		{"install prior stopped", "install", "stopped", "stopped", "stopped", "failed", true},
		{"install missing prior", "install", "", "empty", "staged", "failed", false},
		{"start intended", "start", "stopped", "running", "running", "succeeded", true},
		{"start prior", "start", "stopped", "stopped", "stopped", "failed", true},
		{"restart intended", "restart", "running", "running", "running", "succeeded", true},
		{"restart prior unsupported", "restart", "running", "stopped", "stopped", "failed", false},
		{"stop intended", "stop", "running", "stopped", "stopped", "succeeded", true},
		{"stop prior", "stop", "running", "running", "running", "failed", true},
		{"remove intended", "remove", "running", "empty", "removed", "succeeded", true},
		{"remove prior running", "remove", "running", "running", "running", "failed", true},
		{"remove prior mismatch", "remove", "stopped", "running", "running", "failed", false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			appState, jobState, ok := lifecycleReconciledOutcome(test.operation, test.prior, test.observed)
			if ok != test.wantOK || (ok && (appState != test.appState || jobState != test.jobState)) {
				t.Fatalf("lifecycleReconciledOutcome(%q,%q,%q) = (%q,%q,%v)", test.operation, test.prior, test.observed, appState, jobState, ok)
			}
		})
	}
}

func TestHearthsideStatusRequiresMinecraftReadGrantAndReturnsTypedState(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "")
	defer repository.Close()
	calls := 0
	server.minecraftStatus = apiMinecraftStatusReader{calls: &calls, status: hearthside.Status{
		SchemaVersion: 1, ModuleID: "minecraft", Provider: "hearthside", ObservedAt: time.Date(2026, 11, 14, 0, 0, 0, 0, time.UTC), State: "running",
		Service: &hearthside.ServiceStatus{Unit: "minecraft-server-kit.service", LoadState: "loaded", ActiveState: "active", SubState: "running", Result: "success"},
	}}
	unauthorized := signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/modules/minecraft/status", nil, false, "nonce-minecraft-status-denied-0001")
	denied := httptest.NewRecorder()
	server.Handler().ServeHTTP(denied, unauthorized)
	if denied.Code != http.StatusForbidden || calls != 0 {
		t.Fatalf("ungranted status response = %d %s; reader calls=%d", denied.Code, denied.Body.String(), calls)
	}
	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", AppID: "minecraft", Role: "viewer"}); err != nil {
		t.Fatal(err)
	}
	allowed := signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/modules/minecraft/status", nil, false, "nonce-minecraft-status-allowed-001")
	result := httptest.NewRecorder()
	server.Handler().ServeHTTP(result, allowed)
	if result.Code != http.StatusOK || !strings.Contains(result.Body.String(), `"state":"running"`) || !strings.Contains(result.Body.String(), "minecraft-server-kit.service") || calls != 1 {
		t.Fatalf("authorized status response = %d %s; reader calls=%d", result.Code, result.Body.String(), calls)
	}

	server.minecraftStatus = apiMinecraftStatusReader{status: hearthside.Status{
		SchemaVersion: 1, ModuleID: "minecraft", Provider: "hearthside", ObservedAt: time.Now().UTC(), State: "unknown", ErrorCode: "systemctl_query_failed",
	}}
	unknown := signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/modules/minecraft/status", nil, false, "nonce-minecraft-status-unknown-001")
	unknownResult := httptest.NewRecorder()
	server.Handler().ServeHTTP(unknownResult, unknown)
	if unknownResult.Code != http.StatusServiceUnavailable || !strings.Contains(unknownResult.Body.String(), `"errorCode":"systemctl_query_failed"`) {
		t.Fatalf("unknown module status response = %d %s", unknownResult.Code, unknownResult.Body.String())
	}
}

func TestMinecraftServerControlsRequireScopedAdminAndAuditFixedOperations(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "")
	defer repository.Close()
	useAPITestPlacements(server, repository, apiLocalPlacement(t, "paper-main", false))
	host := &apiMinecraftControlHost{profileOutput: apiServerProfileOutput(t, "paper-main", "paper-main")}
	server.host = host
	handler := server.Handler()
	denied := httptest.NewRecorder()
	handler.ServeHTTP(denied, signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/modules/minecraft/server/start", nil, true, "nonce-mc-control-denied-00001"))
	if denied.Code != http.StatusForbidden || host.calls != 0 {
		t.Fatalf("ungranted Minecraft control = %d calls=%d body=%s", denied.Code, host.calls, denied.Body.String())
	}
	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", AppID: "minecraft", Role: "admin"}); err != nil {
		t.Fatal(err)
	}
	for _, action := range []struct {
		path          string
		operation     hostrpc.Operation
		profileAction string
	}{
		{"start", hostrpc.ControlMinecraftProfile, "start"}, {"stop", hostrpc.ControlMinecraftProfile, "stop"},
		{"restart", hostrpc.ControlMinecraftProfile, "restart"}, {"backup", hostrpc.BackupMinecraft, ""},
	} {
		request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/modules/minecraft/server/"+action.path, nil, true, "nonce-mc-control-"+action.path+"-00000001")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusOK || host.lastOperation != action.operation || !strings.Contains(response.Body.String(), `"completed":true`) {
			t.Fatalf("Minecraft %s result = %d op=%s body=%s", action.path, response.Code, host.lastOperation, response.Body.String())
		}
		if action.profileAction != "" && (host.lastProfileControlID != "paper-main" || host.lastProfileControlAction != action.profileAction) {
			t.Fatalf("Minecraft %s was not bound to selected profile: id=%q action=%q", action.path, host.lastProfileControlID, host.lastProfileControlAction)
		}
		if action.path == "backup" && time.Until(host.deadline) < 30*time.Minute {
			t.Fatalf("manual backup request deadline is too short: %s", time.Until(host.deadline))
		}
		if action.path == "backup" && !strings.Contains(response.Body.String(), `"unit":"minecraft-server-kit-manual-backup.service"`) {
			t.Fatalf("manual backup response reports the wrong unit: %s", response.Body.String())
		}
	}
	noCSRF := httptest.NewRecorder()
	handler.ServeHTTP(noCSRF, signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/modules/minecraft/server/start", nil, false, "nonce-mc-control-nocsrf-0001"))
	if noCSRF.Code != http.StatusForbidden || host.calls != 8 {
		t.Fatalf("Minecraft control without CSRF = %d calls=%d", noCSRF.Code, host.calls)
	}
	host.err = errors.New("private helper error")
	failed := httptest.NewRecorder()
	handler.ServeHTTP(failed, signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/modules/minecraft/server/restart", nil, true, "nonce-mc-control-fail-000001"))
	if failed.Code != http.StatusBadGateway || strings.Contains(failed.Body.String(), "private helper error") {
		t.Fatalf("failed Minecraft control leaked helper details: %d %s", failed.Code, failed.Body.String())
	}
	audit, err := repository.ListAudit(context.Background(), 100)
	if err != nil {
		t.Fatal(err)
	}
	var successes, failures int
	for _, event := range audit {
		if strings.HasPrefix(event.Action, "minecraft.server.") {
			if event.Result == "success" {
				successes++
			}
			if event.Result == "failure" {
				failures++
			}
		}
	}
	if successes != 9 || failures != 1 {
		t.Fatalf("Minecraft control audit outcomes = success %d failure %d", successes, failures)
	}
}

func TestMinecraftBackupListAndRestoreEnforceScopedRolesConfirmationAndAudit(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "")
	defer repository.Close()
	useAPITestPlacements(server, repository, apiLocalPlacement(t, "paper-main", false))
	backupID := strings.Repeat("a", 32)
	listOutput := []byte(`{"version":1,"backups":[{"backupId":"` + backupID + `","name":"server-20261116T010203Z-a1b2c3d4.tar.gz","location":"Travel disk","sizeBytes":4096,"modified":"2026-11-16T01:02:03Z"}]}`)
	host := &apiMinecraftControlHost{backupOutput: listOutput, profileOutput: apiServerProfileOutput(t, "paper-main", "paper-main"),
		restoreOutput: []byte(`{"version":1,"privateTunnelTokensExcluded":true}`)}
	server.host = host
	handler := server.Handler()
	denied := httptest.NewRecorder()
	handler.ServeHTTP(denied, signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/modules/minecraft/backups", nil, false, "nonce-minecraft-backups-denied-01"))
	if denied.Code != http.StatusForbidden || host.calls != 0 {
		t.Fatalf("ungranted backup list = %d calls=%d body=%s", denied.Code, host.calls, denied.Body.String())
	}
	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", AppID: "minecraft", Role: "viewer"}); err != nil {
		t.Fatal(err)
	}
	listed := httptest.NewRecorder()
	handler.ServeHTTP(listed, signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/modules/minecraft/backups", nil, false, "nonce-minecraft-backups-viewer-1"))
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), backupID) || strings.Contains(listed.Body.String(), "storage_id") || strings.Contains(listed.Body.String(), "/mnt/") {
		t.Fatalf("authorized backup list = %d %s", listed.Code, listed.Body.String())
	}
	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", AppID: "minecraft", Role: "admin"}); err != nil {
		t.Fatal(err)
	}
	noCSRF := httptest.NewRecorder()
	noCSRFRequest := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/modules/minecraft/backups/"+backupID+"/restore", []byte(`{"confirmBackupId":"`+backupID+`"}`), false, "nonce-minecraft-restore-nocsrf-01")
	handler.ServeHTTP(noCSRF, noCSRFRequest)
	if noCSRF.Code != http.StatusForbidden || host.calls != 1 {
		t.Fatalf("restore without CSRF = %d calls=%d", noCSRF.Code, host.calls)
	}
	mismatch := httptest.NewRecorder()
	badConfirmation := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/modules/minecraft/backups/"+backupID+"/restore", []byte(`{"confirmBackupId":"`+strings.Repeat("b", 32)+`"}`), true, "nonce-minecraft-restore-mismatch-1")
	handler.ServeHTTP(mismatch, badConfirmation)
	if mismatch.Code != http.StatusBadRequest || host.calls != 1 {
		t.Fatalf("restore with mismatched confirmation = %d calls=%d", mismatch.Code, host.calls)
	}
	restored := httptest.NewRecorder()
	validRestore := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/modules/minecraft/backups/"+backupID+"/restore", []byte(`{"confirmBackupId":"`+backupID+`"}`), true, "nonce-minecraft-restore-valid-001")
	handler.ServeHTTP(restored, validRestore)
	if restored.Code != http.StatusOK || !strings.Contains(restored.Body.String(), `"completed":true`) || !strings.Contains(restored.Body.String(), `"privateTunnelTokensExcluded":true`) {
		t.Fatalf("restore result = %d %s", restored.Code, restored.Body.String())
	}
	if host.lastOperation != hostrpc.RestoreMinecraftBackup || host.lastBackupID != backupID || host.lastConfirmID != backupID || len(host.lastRequestID) != 32 || time.Until(host.deadline) > 32*time.Minute {
		t.Fatalf("restore host call = %#v", host)
	}
	audit, err := repository.ListAudit(context.Background(), 100)
	if err != nil {
		t.Fatal(err)
	}
	var requestAudit, resultAudit bool
	for _, event := range audit {
		if event.Target != backupID || event.ActorSubject != "user-1" || event.DeviceID != "device-1" {
			continue
		}
		if event.Action == "minecraft.backup.restore.request" && event.Result == "success" {
			requestAudit = true
		}
		if event.Action == "minecraft.backup.restore" && event.Result == "success" {
			resultAudit = true
		}
	}
	if !requestAudit || !resultAudit {
		t.Fatalf("restore audit records missing: request=%v result=%v events=%#v", requestAudit, resultAudit, audit)
	}
}

func TestMinecraftServerProfileListRequiresScopedReadAndReturnsOnlySummaryFields(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "")
	defer repository.Close()
	host := &apiMinecraftControlHost{profileOutput: []byte(`{"version":1,"profiles":[{"profileId":"fabric-default","name":"Main Fabric","family":"fabric","minecraftVersion":"26.3","softwareVersion":"fabric-loader-0.20.1","javaMajorVersion":25,"memoryMiB":3072,"installState":"ready","active":true,"available":true}]}`)}
	server.host = host
	handler := server.Handler()
	denied := httptest.NewRecorder()
	handler.ServeHTTP(denied, signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/modules/minecraft/server-profiles", nil, false, "nonce-mc-server-profiles-deny1"))
	if denied.Code != http.StatusForbidden || host.calls != 0 {
		t.Fatalf("ungranted server-profile list = %d calls=%d", denied.Code, host.calls)
	}
	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", AppID: "minecraft", Role: "viewer"}); err != nil {
		t.Fatal(err)
	}
	listed := httptest.NewRecorder()
	handler.ServeHTTP(listed, signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/modules/minecraft/server-profiles", nil, false, "nonce-mc-server-profiles-read1"))
	body := listed.Body.String()
	if listed.Code != http.StatusOK || !strings.Contains(body, `"profileId":"fabric-default"`) || !strings.Contains(body, `"memoryMiB":3072`) ||
		strings.Contains(body, "directory") || strings.Contains(body, "entrypoint") || strings.Contains(body, "java_args") || strings.Contains(body, "/srv/") || host.lastOperation != hostrpc.ListMinecraftProfiles {
		t.Fatalf("authorized server-profile response = %d %s operation=%s", listed.Code, body, host.lastOperation)
	}
}

func TestMinecraftProfileUpdatePreviewRequiresAdminAndReturnsPinnedSafeMetadata(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "")
	defer repository.Close()
	useAPITestPlacements(server, repository, apiLocalPlacement(t, "paper-main", false))
	host := &apiMinecraftControlHost{updatePreviewOutput: []byte(`{"profileId":"paper-main","sourceManifestDigest":"` + strings.Repeat("a", 64) + `","family":"paper","gameVersion":"1.21.4","currentSoftwareVersion":"paper-100","targetSoftwareVersion":"paper-101","provider":"PaperMC","artifactChecksumAlgorithm":"sha1","artifactChecksum":"` + strings.Repeat("b", 40) + `","requiredBytes":4096,"worldMayMigrate":true}`)}
	server.host = host
	path := "/api/v1/modules/minecraft/server-profiles/paper-main/update-preview"
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, signedAPIRequest(t, codec, privateKey, http.MethodPost, path, nil, false, "nonce-mc-update-preview-deny"))
	if response.Code != http.StatusForbidden || host.calls != 0 {
		t.Fatalf("preview without Admin = %d calls=%d", response.Code, host.calls)
	}
	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", AppID: "minecraft", Role: "admin"}); err != nil {
		t.Fatal(err)
	}
	response = httptest.NewRecorder()
	server.Handler().ServeHTTP(response, signedAPIRequest(t, codec, privateKey, http.MethodPost, path, nil, false, "nonce-mc-update-preview-ok"))
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, `"artifactChecksumAlgorithm":"sha1"`) || strings.Contains(body, "/srv/") || strings.Contains(body, "artifactSha256") ||
		host.lastOperation != hostrpc.PreviewMinecraftProfileUpdate || host.lastUpdateProfileID != "paper-main" || time.Until(host.deadline) > 20*time.Second {
		t.Fatalf("preview response = %d %s host=%#v", response.Code, body, host)
	}
}

func TestMinecraftProfileUpdateApplyRequiresCSRFIdempotencyConfirmationAndAudits(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "")
	defer repository.Close()
	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", AppID: "minecraft", Role: "admin"}); err != nil {
		t.Fatal(err)
	}
	useAPITestPlacements(server, repository, apiLocalPlacement(t, "paper-main", false))
	profileID, target := "paper-main", "paper-101"
	digest, checksum, backup, artifactSHA := strings.Repeat("a", 64), strings.Repeat("b", 40), strings.Repeat("c", 32), strings.Repeat("d", 64)
	body := []byte(`{"sourceManifestDigest":"` + digest + `","targetSoftwareVersion":"` + target + `","artifactChecksumAlgorithm":"sha1","artifactChecksum":"` + checksum + `","confirmTarget":"UPDATE paper-main TO paper-101"}`)
	candidate := []byte(`{"profileId":"paper-successor","name":"Paper successor","family":"paper","gameVersion":"1.21.4","softwareVersion":"paper-101","sourceProfileId":"paper-main","backupId":"` + backup + `","artifactSha256":"` + artifactSHA + `","selected":false}`)
	host := &apiMinecraftControlHost{updateCandidateOutput: candidate}
	server.host = host
	path := "/api/v1/modules/minecraft/server-profiles/" + profileID + "/update"
	key := strings.Repeat("k", 24)
	noKey := httptest.NewRecorder()
	server.Handler().ServeHTTP(noKey, signedAPIRequest(t, codec, privateKey, http.MethodPost, path, body, true, "nonce-mc-update-no-key"))
	if noKey.Code != http.StatusBadRequest || host.calls != 0 {
		t.Fatalf("apply without Idempotency-Key = %d calls=%d", noKey.Code, host.calls)
	}
	noCSRF := httptest.NewRecorder()
	server.Handler().ServeHTTP(noCSRF, signedAPIRequest(t, codec, privateKey, http.MethodPost, path, body, false, "nonce-mc-update-nocsrf", key))
	if noCSRF.Code != http.StatusForbidden || host.calls != 0 {
		t.Fatalf("apply without CSRF = %d calls=%d", noCSRF.Code, host.calls)
	}
	wrong := []byte(strings.Replace(string(body), "UPDATE paper-main TO paper-101", "paper-101", 1))
	badConfirmation := httptest.NewRecorder()
	server.Handler().ServeHTTP(badConfirmation, signedAPIRequest(t, codec, privateKey, http.MethodPost, path, wrong, true, "nonce-mc-update-wrong-confirm", key))
	if badConfirmation.Code != http.StatusBadRequest || host.calls != 0 {
		t.Fatalf("wrong confirmation = %d calls=%d", badConfirmation.Code, host.calls)
	}
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, signedAPIRequest(t, codec, privateKey, http.MethodPost, path, body, true, "nonce-mc-update-valid", key))
	result := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(result, `"selected":false`) || strings.Contains(result, "/srv/") || strings.Contains(result, "entrypoint") ||
		host.lastOperation != hostrpc.ApplyMinecraftProfileUpdate || host.lastUpdateProfileID != profileID || host.lastUpdateSourceDigest != digest ||
		host.lastUpdateTarget != target || host.lastUpdateAlgorithm != "sha1" || host.lastUpdateChecksum != checksum ||
		host.lastUpdateConfirmation != "UPDATE paper-main TO paper-101" || time.Until(host.deadline) > 32*time.Minute {
		t.Fatalf("apply response = %d %s host=%#v", response.Code, result, host)
	}
	audit, err := repository.ListAudit(context.Background(), 100)
	if err != nil {
		t.Fatal(err)
	}
	var requestAudit, resultAudit bool
	for _, event := range audit {
		if event.ActorSubject != "user-1" || event.DeviceID != "device-1" {
			continue
		}
		if event.Action == "minecraft.server-profile.update.request" && event.Target == profileID && event.Result == "success" {
			requestAudit = true
		}
		if event.Action == "minecraft.server-profile.update" && event.Target == "paper-successor" && event.Result == "success" {
			resultAudit = true
		}
	}
	if !requestAudit || !resultAudit {
		t.Fatalf("profile update audits missing: request=%v result=%v", requestAudit, resultAudit)
	}
}

func TestMinecraftProfileUpdateDoesNotCallHostWhenRequestAuditFails(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "")
	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", AppID: "minecraft", Role: "admin"}); err != nil {
		t.Fatal(err)
	}
	host := &apiMinecraftControlHost{}
	server.host = host
	server.repo = apiFailAuditRepository{Repository: repository}
	useAPITestPlacements(server, repository, apiLocalPlacement(t, "paper-main", false))
	body := []byte(`{"sourceManifestDigest":"` + strings.Repeat("a", 64) + `","targetSoftwareVersion":"paper-101","artifactChecksumAlgorithm":"sha1","artifactChecksum":"` + strings.Repeat("b", 40) + `","confirmTarget":"UPDATE paper-main TO paper-101"}`)
	request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/modules/minecraft/server-profiles/paper-main/update", body, true, "nonce-mc-update-audit-fail", strings.Repeat("k", 24))
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable || host.calls != 0 {
		t.Fatalf("audit failure = %d calls=%d %s", response.Code, host.calls, response.Body.String())
	}
}

func TestMinecraftServerProfileSelectionRequiresAdminConfirmationAndAudits(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "")
	defer repository.Close()
	profileID := "paper-main"
	profileJSON := `{"profileId":"paper-main","name":"Paper Main","family":"paper","minecraftVersion":"26.3","softwareVersion":"paper-build-1","javaMajorVersion":25,"memoryMiB":3072,"installState":"ready","active":true,"available":true}`
	useAPITestPlacements(server, repository, apiLocalPlacement(t, "fabric-default", false), apiLocalPlacement(t, "paper-main", false))
	host := &apiMinecraftControlHost{profileOutput: apiServerProfileOutput(t, "fabric-default", "fabric-default", "paper-main"), selectionOutput: []byte(profileJSON)}
	server.host = host
	server.minecraftStatus = apiMinecraftStatusReader{status: apiMinecraftStatus("stopped")}
	handler := server.Handler()
	path := "/api/v1/modules/minecraft/server-profiles/" + profileID + "/select"
	denied := httptest.NewRecorder()
	handler.ServeHTTP(denied, signedAPIRequest(t, codec, privateKey, http.MethodPost, path,
		[]byte(`{"confirmProfileId":"paper-main"}`), true, "nonce-mc-profile-select-deny1"))
	if denied.Code != http.StatusForbidden || host.calls != 0 {
		t.Fatalf("ungranted profile selection = %d calls=%d", denied.Code, host.calls)
	}
	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", AppID: "minecraft", Role: "viewer"}); err != nil {
		t.Fatal(err)
	}
	viewer := httptest.NewRecorder()
	handler.ServeHTTP(viewer, signedAPIRequest(t, codec, privateKey, http.MethodPost, path,
		[]byte(`{"confirmProfileId":"paper-main"}`), true, "nonce-mc-profile-select-viewer"))
	if viewer.Code != http.StatusForbidden || host.calls != 0 {
		t.Fatalf("viewer profile selection = %d calls=%d", viewer.Code, host.calls)
	}
	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", AppID: "minecraft", Role: "admin"}); err != nil {
		t.Fatal(err)
	}
	noCSRF := httptest.NewRecorder()
	handler.ServeHTTP(noCSRF, signedAPIRequest(t, codec, privateKey, http.MethodPost, path,
		[]byte(`{"confirmProfileId":"paper-main"}`), false, "nonce-mc-profile-select-nocsrf"))
	if noCSRF.Code != http.StatusForbidden || host.calls != 0 {
		t.Fatalf("profile selection without CSRF = %d calls=%d", noCSRF.Code, host.calls)
	}
	mismatch := httptest.NewRecorder()
	handler.ServeHTTP(mismatch, signedAPIRequest(t, codec, privateKey, http.MethodPost, path,
		[]byte(`{"confirmProfileId":"fabric-default"}`), true, "nonce-mc-profile-select-mismatch"))
	if mismatch.Code != http.StatusBadRequest || host.calls != 0 {
		t.Fatalf("mismatched profile confirmation = %d calls=%d", mismatch.Code, host.calls)
	}
	selected := httptest.NewRecorder()
	handler.ServeHTTP(selected, signedAPIRequest(t, codec, privateKey, http.MethodPost, path,
		[]byte(`{"confirmProfileId":"paper-main"}`), true, "nonce-mc-profile-select-valid-1"))
	body := selected.Body.String()
	if selected.Code != http.StatusOK || !strings.Contains(body, `"selectedProfile":{"profileId":"paper-main"`) ||
		!strings.Contains(body, `"completed":true`) || strings.Contains(body, "/srv/") || strings.Contains(body, "entrypoint") ||
		host.lastOperation != hostrpc.SelectMinecraftProfile || host.lastBackupID != profileID || host.lastConfirmID != profileID ||
		len(host.lastRequestID) != 32 || time.Until(host.deadline) > 32*time.Minute || len(host.gateCalls) != 1 ||
		host.gateCalls[0] != hostrpc.WriteMinecraftPlacementGate || host.gateState.ProfileID != "paper-main" {
		t.Fatalf("profile selection result = %d %s host=%#v", selected.Code, body, host)
	}
	audit, err := repository.ListAudit(context.Background(), 100)
	if err != nil {
		t.Fatal(err)
	}
	var requestAudit, resultAudit bool
	for _, event := range audit {
		if event.Target != profileID || event.ActorSubject != "user-1" || event.DeviceID != "device-1" {
			continue
		}
		if event.Action == "minecraft.server-profile.select.request" && event.Result == "success" {
			requestAudit = true
		}
		if event.Action == "minecraft.server-profile.select" && event.Result == "success" {
			resultAudit = true
		}
	}
	if !requestAudit || !resultAudit {
		t.Fatalf("profile selection audit records missing: request=%v result=%v", requestAudit, resultAudit)
	}
}

func TestMinecraftServerProfileSelectionDoesNotCallHostWhenIntentAuditFails(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "")
	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", AppID: "minecraft", Role: "admin"}); err != nil {
		t.Fatal(err)
	}
	host := &apiMinecraftControlHost{selectionOutput: []byte(`{}`)}
	server.host = host
	server.repo = apiFailAuditRepository{Repository: repository}
	useAPITestPlacements(server, repository, apiLocalPlacement(t, "paper-main", false))
	server.minecraftStatus = apiMinecraftStatusReader{status: apiMinecraftStatus("stopped")}
	host.profileOutput = apiServerProfileOutput(t, "paper-main", "paper-main")
	request := signedAPIRequest(t, codec, privateKey, http.MethodPost,
		"/api/v1/modules/minecraft/server-profiles/paper-main/select", []byte(`{"confirmProfileId":"paper-main"}`), true,
		"nonce-mc-profile-select-audit-fail")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable || host.calls != 1 || host.lastOperation != hostrpc.ListMinecraftProfiles {
		t.Fatalf("profile selection with unavailable audit store = %d calls=%d %s", response.Code, host.calls, response.Body.String())
	}
}

func TestMinecraftRestoreDoesNotCallHostWhenRequestAuditFails(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "")
	backupID := strings.Repeat("d", 32)
	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", AppID: "minecraft", Role: "admin"}); err != nil {
		t.Fatal(err)
	}
	host := &apiMinecraftControlHost{restoreOutput: []byte(`{"version":1,"privateTunnelTokensExcluded":false}`)}
	server.host = host
	server.repo = apiFailAuditRepository{Repository: repository}
	useAPITestPlacements(server, repository, apiLocalPlacement(t, "paper-main", false))
	host.profileOutput = apiServerProfileOutput(t, "paper-main", "paper-main")
	request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/modules/minecraft/backups/"+backupID+"/restore", []byte(`{"confirmBackupId":"`+backupID+`"}`), true, "nonce-minecraft-restore-audit-fail1")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable || host.calls != 1 || host.lastOperation != hostrpc.ListMinecraftProfiles {
		t.Fatalf("restore with unavailable audit store = %d host calls=%d body=%s", response.Code, host.calls, response.Body.String())
	}
}

func TestMinecraftInstanceAPIRequiresScopedRolesAndSupportsIdempotentMetadataWrites(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "")
	defer repository.Close()
	profileRoot := filepath.Join(t.TempDir(), "minecraft", "instances")
	profiles, err := profile.Open(profileRoot)
	if err != nil {
		t.Fatal(err)
	}
	server.minecraftProfiles = profiles
	handler := server.Handler()

	deniedRead := httptest.NewRecorder()
	handler.ServeHTTP(deniedRead, signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/modules/minecraft/instances", nil, false, "nonce-mc-list-denied-00000001"))
	if deniedRead.Code != http.StatusForbidden {
		t.Fatalf("ungranted module list status = %d", deniedRead.Code)
	}
	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", AppID: "minecraft", Role: "viewer"}); err != nil {
		t.Fatal(err)
	}
	listed := httptest.NewRecorder()
	handler.ServeHTTP(listed, signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/modules/minecraft/instances", nil, false, "nonce-mc-list-allowed-000001"))
	if listed.Code != http.StatusOK || strings.TrimSpace(listed.Body.String()) != "[]" {
		t.Fatalf("scoped viewer list = %d %s", listed.Code, listed.Body.String())
	}

	createBody, err := json.Marshal(createMinecraftInstanceRequest{
		Name: "Household Survival", GameVersion: "1.21.1", Loader: profile.Loader{Kind: profile.LoaderFabric, Version: "0.16.9"},
		Java: profile.Java{MajorVersion: 21, Source: profile.RuntimeSystem}, Memory: profile.Memory{MinimumMiB: 1024, MaximumMiB: 4096},
	})
	if err != nil {
		t.Fatal(err)
	}
	viewerCreate := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/modules/minecraft/instances", createBody, true, "nonce-mc-create-viewer-0001", strings.Repeat("c", 24))
	viewerResult := httptest.NewRecorder()
	handler.ServeHTTP(viewerResult, viewerCreate)
	if viewerResult.Code != http.StatusForbidden {
		t.Fatalf("scoped viewer create status = %d %s", viewerResult.Code, viewerResult.Body.String())
	}
	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", AppID: "minecraft", Role: "admin"}); err != nil {
		t.Fatal(err)
	}
	noCSRF := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/modules/minecraft/instances", createBody, false, "nonce-mc-create-no-csrf-001", strings.Repeat("n", 24))
	noCSRFResult := httptest.NewRecorder()
	handler.ServeHTTP(noCSRFResult, noCSRF)
	if noCSRFResult.Code != http.StatusForbidden {
		t.Fatalf("module admin create without CSRF = %d %s", noCSRFResult.Code, noCSRFResult.Body.String())
	}
	create := func(body []byte, requestID, key string) *httptest.ResponseRecorder {
		t.Helper()
		request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/modules/minecraft/instances", body, true, requestID, key)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	key := strings.Repeat("create-mc-instance-", 2)
	created := create(createBody, "nonce-mc-create-admin-0001", key)
	if created.Code != http.StatusCreated {
		t.Fatalf("module admin create = %d %s", created.Code, created.Body.String())
	}
	var instance profile.Instance
	if err := json.Unmarshal(created.Body.Bytes(), &instance); err != nil {
		t.Fatal(err)
	}
	if instance.ID == "" || instance.Name != "Household Survival" {
		t.Fatalf("unexpected created instance: %#v", instance)
	}
	replay := create(createBody, "nonce-mc-create-replay-0001", key)
	if replay.Code != http.StatusOK || !strings.Contains(replay.Body.String(), instance.ID) {
		t.Fatalf("idempotent create replay = %d %s", replay.Code, replay.Body.String())
	}
	changedCreateBody := bytes.Replace(createBody, []byte("Household Survival"), []byte("Different Profile"), 1)
	conflict := create(changedCreateBody, "nonce-mc-create-conflict-01", key)
	if conflict.Code != http.StatusConflict {
		t.Fatalf("reused create key with different body = %d %s", conflict.Code, conflict.Body.String())
	}

	instanceURL := "/api/v1/modules/minecraft/instances/" + instance.ID
	get := httptest.NewRecorder()
	handler.ServeHTTP(get, signedAPIRequest(t, codec, privateKey, http.MethodGet, instanceURL, nil, false, "nonce-mc-get-allowed-00000001"))
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), instance.ID) {
		t.Fatalf("scoped viewer get = %d %s", get.Code, get.Body.String())
	}
	exported := httptest.NewRecorder()
	handler.ServeHTTP(exported, signedAPIRequest(t, codec, privateKey, http.MethodGet, instanceURL+"/export", nil, false, "nonce-mc-export-allowed-0001"))
	if exported.Code != http.StatusOK || !strings.Contains(exported.Header().Get("Content-Disposition"), instance.ID) || strings.Contains(exported.Body.String(), profileRoot) {
		t.Fatalf("portable export = %d headers=%v body=%s", exported.Code, exported.Header(), exported.Body.String())
	}

	updatedInput := updateMinecraftInstanceRequest{ExpectedUpdatedAt: instance.UpdatedAt, Name: "Household Fabric", GameVersion: instance.GameVersion,
		Loader: instance.Loader, Java: instance.Java, Memory: profile.Memory{MinimumMiB: 2048, MaximumMiB: 6144}}
	updateBody, err := json.Marshal(updatedInput)
	if err != nil {
		t.Fatal(err)
	}
	missingKey := signedAPIRequest(t, codec, privateKey, http.MethodPut, instanceURL, updateBody, true, "nonce-mc-update-no-key-0001")
	missingKeyResult := httptest.NewRecorder()
	handler.ServeHTTP(missingKeyResult, missingKey)
	if missingKeyResult.Code != http.StatusBadRequest {
		t.Fatalf("update without idempotency key = %d", missingKeyResult.Code)
	}
	update := func(body []byte, requestID, requestKey string) *httptest.ResponseRecorder {
		t.Helper()
		request := signedAPIRequest(t, codec, privateKey, http.MethodPut, instanceURL, body, true, requestID, requestKey)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	updateKey := strings.Repeat("update-mc-instance-", 2)
	updated := update(updateBody, "nonce-mc-update-admin-00001", updateKey)
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), "Household Fabric") {
		t.Fatalf("module admin update = %d %s", updated.Code, updated.Body.String())
	}
	updateReplay := update(updateBody, "nonce-mc-update-replay-0001", updateKey)
	if updateReplay.Code != http.StatusOK || !strings.Contains(updateReplay.Body.String(), "Household Fabric") {
		t.Fatalf("idempotent update replay = %d %s", updateReplay.Code, updateReplay.Body.String())
	}
	updatedInput.Name = "Conflicting Update"
	conflictBody, err := json.Marshal(updatedInput)
	if err != nil {
		t.Fatal(err)
	}
	stale := update(conflictBody, "nonce-mc-update-stale-000001", strings.Repeat("stale-mc-update-", 2))
	if stale.Code != http.StatusConflict {
		t.Fatalf("stale different update = %d %s", stale.Code, stale.Body.String())
	}

	audit, err := repository.ListAudit(context.Background(), 100)
	if err != nil {
		t.Fatal(err)
	}
	successes, failures := 0, 0
	for _, event := range audit {
		if event.Action == "minecraft.instance.create" || event.Action == "minecraft.instance.update" {
			if event.Result == "success" {
				successes++
			} else if event.Result == "failure" {
				failures++
			}
		}
	}
	if successes < 4 || failures < 2 {
		t.Fatalf("Minecraft mutation outcomes were not audited: successes=%d failures=%d events=%#v", successes, failures, audit)
	}
}

func TestMutatingRouteRequiresAppRoleAndCSRF(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "viewer")
	defer repository.Close()
	if _, err := repository.Install(context.Background(), apiTestManifest(t)); err != nil {
		t.Fatal(err)
	}
	handler := server.Handler()
	request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/apps/demo/start", nil, true, "nonce-viewer-0000000000000001", strings.Repeat("i", 24))
	result := httptest.NewRecorder()
	handler.ServeHTTP(result, request)
	if result.Code != http.StatusForbidden {
		t.Fatalf("viewer start status = %d, want 403", result.Code)
	}

	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", AppID: "demo", Role: "operator"}); err != nil {
		t.Fatal(err)
	}
	wrongOrigin := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/apps/demo/start", nil, true, "nonce-csrf-000000000000000001", strings.Repeat("j", 24))
	wrongOrigin.Header.Set("Origin", "https://attacker.test")
	wrongOriginResult := httptest.NewRecorder()
	handler.ServeHTTP(wrongOriginResult, wrongOrigin)
	if wrongOriginResult.Code != http.StatusForbidden {
		t.Fatalf("foreign origin status = %d, want 403", wrongOriginResult.Code)
	}

	allowed := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/apps/demo/start", nil, true, "nonce-allowed-00000000000000001", strings.Repeat("k", 24))
	allowedResult := httptest.NewRecorder()
	handler.ServeHTTP(allowedResult, allowed)
	if allowedResult.Code != http.StatusAccepted {
		t.Fatalf("operator start response = %d %s, want 202", allowedResult.Code, allowedResult.Body.String())
	}

	tampered := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/apps/demo/start", nil, true, "nonce-idempotency-tampered-01", strings.Repeat("m", 24))
	tampered.Header.Set("Idempotency-Key", strings.Repeat("x", 24))
	tamperedResult := httptest.NewRecorder()
	handler.ServeHTTP(tamperedResult, tampered)
	if tamperedResult.Code != http.StatusUnauthorized {
		t.Fatalf("changed idempotency key after signing = %d %s, want 401", tamperedResult.Code, tamperedResult.Body.String())
	}
}

func TestEventStreamRejectsMalformedAndNegativeCursors(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "viewer")
	defer repository.Close()
	handler := server.Handler()
	for i, target := range []string{"/api/v1/events?after=-1", "/api/v1/events?after=not-a-number", "/api/v1/events?after=2"} {
		requestID := strings.Repeat("e", 20) + string(rune('0'+i))
		request := signedAPIRequest(t, codec, privateKey, http.MethodGet, target, nil, false, requestID)
		result := httptest.NewRecorder()
		handler.ServeHTTP(result, request)
		if result.Code != http.StatusBadRequest || !strings.Contains(result.Body.String(), "invalid_event_cursor") {
			t.Fatalf("event cursor %q response = %d %s, want 400", target, result.Code, result.Body.String())
		}
	}
}

func TestEventStreamUsesCallerBoundOpaqueCursorsAndFiltersHiddenEvents(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "")
	defer repository.Close()
	ctx := context.Background()
	if err := repository.AddRoleGrant(ctx, store.RoleGrant{UserSubject: "user-1", AppID: "visible-app", Role: "viewer"}); err != nil {
		t.Fatal(err)
	}
	for _, event := range []struct{ appID, message string }{
		{"hidden-app", "hidden-before"},
		{"visible-app", "visible-one"},
		{"hidden-app", "hidden-after"},
	} {
		if err := repository.AddEvent(ctx, event.appID, "state", event.message); err != nil {
			t.Fatal(err)
		}
	}

	serve := func(target, requestID string) *cancelOnFirstFlush {
		t.Helper()
		request := signedAPIRequest(t, codec, privateKey, http.MethodGet, target, nil, false, requestID)
		requestCtx, cancel := context.WithCancel(request.Context())
		request = request.WithContext(requestCtx)
		writer := &cancelOnFirstFlush{ResponseRecorder: httptest.NewRecorder(), cancel: cancel}
		server.Handler().ServeHTTP(writer, request)
		cancel()
		return writer
	}
	first := serve("/api/v1/events", "opaque-event-stream-0001")
	body := first.Body.String()
	if !strings.Contains(body, "visible-one") || strings.Contains(body, "hidden-before") || strings.Contains(body, "hidden-after") ||
		strings.Contains(body, `"id":`) || strings.Contains(body, "id: 1\n") || strings.Contains(body, "id: 2\n") || strings.Contains(body, "id: 3\n") {
		t.Fatalf("event stream leaked global IDs or inaccessible event data: %s", body)
	}
	var cursors []string
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, "id: ") {
			cursors = append(cursors, strings.TrimPrefix(line, "id: "))
		}
	}
	if len(cursors) != 1 || len(cursors[0]) < 40 {
		t.Fatalf("event stream IDs = %#v, want one opaque cursor for the visible event", cursors)
	}
	firstPosition, err := server.decodeEventCursor(cursors[0], auth.Session{Subject: "user-1", DeviceID: "device-1"}, store.Device{ID: "device-1"})
	if err != nil || firstPosition != 2 {
		t.Fatalf("first opaque cursor position = %d, err=%v; want visible event position 2", firstPosition, err)
	}
	if _, err := server.decodeEventCursor(cursors[0], auth.Session{Subject: "someone-else", DeviceID: "device-1"}, store.Device{ID: "device-1"}); err == nil {
		t.Fatal("event cursor was accepted for another owner")
	}
	if _, err := server.decodeEventCursor(cursors[0], auth.Session{Subject: "user-1", DeviceID: "another-device"}, store.Device{ID: "another-device"}); err == nil {
		t.Fatal("event cursor was accepted for another device")
	}
	if err := repository.AddEvent(ctx, "visible-app", "state", "visible-two"); err != nil {
		t.Fatal(err)
	}
	second := serve("/api/v1/events?after="+cursors[0], "opaque-event-stream-0002")
	if !strings.Contains(second.Body.String(), "visible-two") || strings.Contains(second.Body.String(), "visible-one") {
		t.Fatalf("resumed event stream = %s; want only the next authorized event", second.Body.String())
	}
}

func TestEventStreamDoesNotAdvanceWhenGrantLookupFails(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "viewer")
	defer repository.Close()
	if err := repository.AddEvent(context.Background(), "demo", "state", "must-not-be-skipped"); err != nil {
		t.Fatal(err)
	}
	access, err := authz.NewManager(failingGrantLookupRepository{Store: repository})
	if err != nil {
		t.Fatal(err)
	}
	server.access = access
	request := signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/events", nil, false, "event-grant-failure-0001")
	requestCtx, cancel := context.WithCancel(request.Context())
	defer cancel()
	request = request.WithContext(requestCtx)
	result := httptest.NewRecorder()
	server.Handler().ServeHTTP(result, request)
	if result.Code != http.StatusOK || strings.Contains(result.Body.String(), "must-not-be-skipped") || strings.Contains(result.Body.String(), "id: ") {
		t.Fatalf("event stream advanced after grant-store failure: %d %s", result.Code, result.Body.String())
	}
}

type failingGrantLookupRepository struct {
	*store.Store
}

func (failingGrantLookupRepository) ListRoleGrants(context.Context, string) ([]store.RoleGrant, error) {
	return nil, errors.New("simulated grant database failure")
}

type cancelOnFirstFlush struct {
	*httptest.ResponseRecorder
	cancel context.CancelFunc
}

func (w *cancelOnFirstFlush) Flush() {
	w.ResponseRecorder.Flush()
	w.cancel()
}

func TestInstallRejectsUnsignedManifest(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	raw, err := json.Marshal(apiTestManifest(t))
	if err != nil {
		t.Fatal(err)
	}
	request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/apps", raw, true, "nonce-install-unsigned-00000001", strings.Repeat("u", 24))
	result := httptest.NewRecorder()
	server.Handler().ServeHTTP(result, request)
	if result.Code != http.StatusBadRequest || !strings.Contains(result.Body.String(), "untrusted_catalog_package") {
		t.Fatalf("unsigned install response = %d %s, want untrusted package rejection", result.Code, result.Body.String())
	}
	apps, err := repository.ListApps(context.Background())
	if err != nil || len(apps) != 0 {
		t.Fatalf("unsigned app was staged: apps=%#v, err=%v", apps, err)
	}
	events, err := repository.ListAudit(context.Background(), 10)
	if err != nil || len(events) != 1 || events[0].RequestID != "nonce-install-unsigned-00000001" ||
		events[0].DeviceID != "device-1" || events[0].Action != "app.install" || events[0].Result != "failure" {
		t.Fatalf("unsigned install audit = %#v, err=%v", events, err)
	}
}

func TestCachedCatalogIsFilteredAndServesOnlyVerifiedPackageBytes(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	public, signingKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	appManifest := apiTestManifest(t)
	manifestBytes, err := json.Marshal(appManifest)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	packageBytes, err := catalog.SignPackage(manifestBytes, "homeos-test", signingKey, now, now.Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	packageDigest := testCatalogDigest(packageBytes)
	entry := catalog.IndexEntry{AppID: appManifest.AppID, Version: appManifest.Version, PackageDigest: packageDigest}
	indexBytes, err := catalog.SignIndex([]catalog.IndexEntry{entry}, "homeos-test", 1, signingKey, now, now.Add(12*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(t.TempDir(), "bundle")
	if err := os.Mkdir(bundle, 0o700); err != nil {
		t.Fatal(err)
	}
	packageDir := filepath.Join(bundle, "packages")
	if err := os.Mkdir(packageDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundle, "index.json"), indexBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(packageDir, strings.TrimPrefix(packageDigest, "sha256:")+".hospkg"), packageBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	verifier, err := catalog.NewVerifier([]catalog.TrustedKey{{SourceID: "homeos-test", Public: public}})
	if err != nil {
		t.Fatal(err)
	}
	cacheDir := filepath.Join(t.TempDir(), "cache")
	imported, err := catalog.ImportBundle(context.Background(), bundle, cacheDir, verifier, repository, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("ImportBundle() error = %v", err)
	}
	server.catalog = verifier
	server.catalogIndexes = map[string]catalog.VerifiedIndex{"homeos-test": imported.Index}
	server.config.CatalogCacheDir = cacheDir
	handler := server.Handler()

	listRequest := signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/catalog", nil, false, "nonce-catalog-list-000000000001")
	listResult := httptest.NewRecorder()
	handler.ServeHTTP(listResult, listRequest)
	if listResult.Code != http.StatusOK || !strings.Contains(listResult.Body.String(), "homeos-test") || !strings.Contains(listResult.Body.String(), "demo") {
		t.Fatalf("catalog list response = %d %s", listResult.Code, listResult.Body.String())
	}

	packageRoute := "/api/v1/catalog/homeos-test/demo/1.2.3/package"
	packageRequest := signedAPIRequest(t, codec, privateKey, http.MethodGet, packageRoute, nil, false, "nonce-catalog-pack-000000000001")
	packageResult := httptest.NewRecorder()
	handler.ServeHTTP(packageResult, packageRequest)
	if packageResult.Code != http.StatusOK || !bytes.Equal(packageResult.Body.Bytes(), packageBytes) || packageResult.Header().Get("Content-Type") != "application/vnd.homeos.catalog-package+json" {
		t.Fatalf("catalog package response = %d %s", packageResult.Code, packageResult.Body.String())
	}
	audit, err := repository.ListAudit(context.Background(), 10)
	if err != nil || len(audit) != 1 || audit[0].Action != "catalog.package.read" || audit[0].Target != "demo@1.2.3" {
		t.Fatalf("catalog package audit = %#v, err=%v", audit, err)
	}
	planEngine, err := jobs.NewInstallPlanEngine(repository, apiPlanNoopWorker{}, 8)
	if err != nil {
		t.Fatal(err)
	}
	planContext, cancelPlans := context.WithCancel(context.Background())
	defer cancelPlans()
	if err := planEngine.Start(planContext, 1); err != nil {
		t.Fatal(err)
	}
	server.installPlans = planEngine
	server.config.ResourceBudget = manifest.Resources{MaxMemoryMiB: 2048, MaxDiskMiB: 4096, CPUCores: 8}
	planRequestBody := []byte(`{"sourceId":"homeos-test","indexDigest":"` + imported.IndexDigest + `","roots":[{"appId":"demo","version":"1.2.3"}]}`)
	planRequest := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/catalog/install-plans", planRequestBody, true, "nonce-install-plan-create-01", strings.Repeat("p", 24))
	planResult := httptest.NewRecorder()
	handler.ServeHTTP(planResult, planRequest)
	if planResult.Code != http.StatusAccepted || !strings.Contains(planResult.Body.String(), "planId") || !strings.Contains(planResult.Body.String(), "demo") {
		t.Fatalf("install plan response = %d %s", planResult.Code, planResult.Body.String())
	}
	var planResponse struct {
		Plan struct {
			ID    string `json:"planId"`
			State string `json:"state"`
		} `json:"plan"`
	}
	if err := json.Unmarshal(planResult.Body.Bytes(), &planResponse); err != nil || planResponse.Plan.ID == "" || planResponse.Plan.State != "queued" {
		t.Fatalf("install plan response payload = %#v, err=%v", planResponse, err)
	}
	statusRequest := signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/install-plans/"+planResponse.Plan.ID, nil, false, "nonce-install-plan-status-01")
	statusResult := httptest.NewRecorder()
	handler.ServeHTTP(statusResult, statusRequest)
	if statusResult.Code != http.StatusOK || !strings.Contains(statusResult.Body.String(), "queued") {
		t.Fatalf("install plan status = %d %s", statusResult.Code, statusResult.Body.String())
	}
	if err := repository.TransitionInstallPlan(context.Background(), planResponse.Plan.ID, "queued", "validating", ""); err != nil {
		t.Fatal(err)
	}
	if err := repository.TransitionInstallPlan(context.Background(), planResponse.Plan.ID, "validating", "needs-reconciliation", "simulated interrupted plan"); err != nil {
		t.Fatal(err)
	}
	reconcileBody := []byte(`{"action":"rollback"}`)
	reconcileRequest := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/install-plans/"+planResponse.Plan.ID+"/reconcile", reconcileBody, true, "nonce-install-plan-reconcile-01", strings.Repeat("r", 24))
	reconcileResult := httptest.NewRecorder()
	handler.ServeHTTP(reconcileResult, reconcileRequest)
	if reconcileResult.Code != http.StatusAccepted || !strings.Contains(reconcileResult.Body.String(), "rolling-back") {
		t.Fatalf("install plan reconciliation response = %d %s", reconcileResult.Code, reconcileResult.Body.String())
	}
	if err := repository.AcceptCatalogGeneration(context.Background(), "homeos-test", 2, "sha256:"+strings.Repeat("9", 64)); err != nil {
		t.Fatal(err)
	}
	staleRequest := signedAPIRequest(t, codec, privateKey, http.MethodGet, packageRoute, nil, false, "nonce-catalog-stale-generation-01")
	staleResult := httptest.NewRecorder()
	handler.ServeHTTP(staleResult, staleRequest)
	if staleResult.Code != http.StatusNotFound {
		t.Fatalf("stale catalog snapshot served package: status=%d body=%s", staleResult.Code, staleResult.Body.String())
	}
}

func TestCancelInstallPlanRequiresCSRFAndOnlyCancelsQueuedPlans(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	indexDigest := "sha256:" + strings.Repeat("c", 64)
	if err := repository.AcceptCatalogGeneration(context.Background(), "homeos-test", 1, indexDigest); err != nil {
		t.Fatal(err)
	}
	app := apiTestManifest(t)
	app.AppID = "cancel-test-app"
	createPlan := func(id string) store.InstallPlan {
		t.Helper()
		plan, _, err := repository.CreateInstallPlan(context.Background(), store.CreateInstallPlanInput{ID: id, RequestKey: id + "-request", RequestedBy: "owner",
			SourceID: "homeos-test", IndexDigest: indexDigest, IndexGeneration: 1,
			Steps:  []store.InstallPlanStepInput{{PackageDigest: "sha256:" + strings.Repeat("a", 64), Manifest: app}},
			Budget: manifest.Resources{MaxMemoryMiB: 4096, MaxDiskMiB: 8192, CPUCores: 16}})
		if err != nil {
			t.Fatal(err)
		}
		return plan
	}
	queued := createPlan("cancel-plan-queued")
	handler := server.Handler()
	noCSRF := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/install-plans/"+queued.ID+"/cancel", nil, false, "nonce-cancel-plan-nocsrf-001")
	noCSRFResult := httptest.NewRecorder()
	handler.ServeHTTP(noCSRFResult, noCSRF)
	if noCSRFResult.Code != http.StatusForbidden {
		t.Fatalf("cancel without CSRF = %d %s", noCSRFResult.Code, noCSRFResult.Body.String())
	}
	request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/install-plans/"+queued.ID+"/cancel", nil, true, "nonce-cancel-plan-valid-0001")
	result := httptest.NewRecorder()
	handler.ServeHTTP(result, request)
	if result.Code != http.StatusOK || !strings.Contains(result.Body.String(), `"state":"cancelled"`) {
		t.Fatalf("queued install plan cancellation = %d %s", result.Code, result.Body.String())
	}
	if got, err := repository.GetInstallPlan(context.Background(), queued.ID); err != nil || got.State != "cancelled" {
		t.Fatalf("cancelled plan = %#v err=%v", got, err)
	}
	started := createPlan("cancel-plan-started")
	if err := repository.TransitionInstallPlan(context.Background(), started.ID, "queued", "validating", ""); err != nil {
		t.Fatal(err)
	}
	startedRequest := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/install-plans/"+started.ID+"/cancel", nil, true, "nonce-cancel-plan-started-001")
	startedResult := httptest.NewRecorder()
	handler.ServeHTTP(startedResult, startedRequest)
	if startedResult.Code != http.StatusConflict {
		t.Fatalf("started install plan cancellation = %d %s", startedResult.Code, startedResult.Body.String())
	}
}

func TestInstallRejectsPackagesWithUnmanagedDependencies(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	public, signingKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	appManifest := apiTestManifest(t)
	appManifest.Dependencies = []string{"database"}
	manifestBytes, err := json.Marshal(appManifest)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	packageBytes, err := catalog.SignPackage(manifestBytes, "homeos-test", signingKey, now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	server.catalog, err = catalog.NewVerifier([]catalog.TrustedKey{{SourceID: "homeos-test", Public: public}})
	if err != nil {
		t.Fatal(err)
	}
	request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/apps", packageBytes, true, "nonce-install-dependent-000001", strings.Repeat("d", 24))
	result := httptest.NewRecorder()
	server.Handler().ServeHTTP(result, request)
	if result.Code != http.StatusConflict || !strings.Contains(result.Body.String(), "dependency_install_unavailable") {
		t.Fatalf("dependent app install response = %d %s", result.Code, result.Body.String())
	}
	apps, err := repository.ListApps(context.Background())
	if err != nil || len(apps) != 0 {
		t.Fatalf("dependent app was staged without its dependency: %#v, err=%v", apps, err)
	}
}

func testCatalogDigest(data []byte) string {
	digest := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(digest[:])
}

func newTestServer(t *testing.T, role string) (*Server, *store.Store, ed25519.PrivateKey, *auth.SessionCodec) {
	t.Helper()
	ctx := context.Background()
	repository, err := store.Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		repository.Close()
		t.Fatal(err)
	}
	if err := repository.PutUser(ctx, store.User{Subject: "user-1", DisplayName: "Test User"}); err != nil {
		repository.Close()
		t.Fatal(err)
	}
	if err := repository.EnrollDevice(ctx, store.Device{ID: "device-1", UserSubject: "user-1",
		PublicKey: base64.RawURLEncoding.EncodeToString(publicKey), Label: "Test Device"}); err != nil {
		repository.Close()
		t.Fatal(err)
	}
	if role != "" {
		if err := repository.AddRoleGrant(ctx, store.RoleGrant{UserSubject: "user-1", Role: role}); err != nil {
			repository.Close()
			t.Fatal(err)
		}
	}
	codec, err := auth.NewSessionCodec([]byte(strings.Repeat("s", 32)))
	if err != nil {
		repository.Close()
		t.Fatal(err)
	}
	manager, err := jobs.NewManager(repository)
	if err != nil {
		repository.Close()
		t.Fatal(err)
	}
	engine, err := jobs.NewEngine(manager, repository, apiNoopExecutor{}, 8)
	if err != nil {
		repository.Close()
		t.Fatal(err)
	}
	access, err := authz.NewManager(repository)
	if err != nil {
		repository.Close()
		t.Fatal(err)
	}
	server, err := NewServer(Config{PublicOrigin: "https://homeos.test"}, repository, &auth.OIDC{}, codec, access, engine)
	if err != nil {
		repository.Close()
		t.Fatal(err)
	}
	t.Cleanup(server.Close)
	return server, repository, privateKey, codec
}

func signedAPIRequest(t *testing.T, codec *auth.SessionCodec, privateKey ed25519.PrivateKey,
	method, target string, body []byte, mutating bool, requestID string, idempotencyKeys ...string) *http.Request {
	t.Helper()
	timestamp := time.Now().UTC().Truncate(time.Second)
	var payload []byte
	var err error
	if len(idempotencyKeys) > 1 {
		t.Fatal("signedAPIRequest accepts at most one idempotency key")
	}
	if len(idempotencyKeys) == 1 {
		payload, err = auth.DeviceProofPayloadWithIdempotency(method, target, requestID, timestamp, body, idempotencyKeys[0])
	} else {
		payload, err = auth.DeviceProofPayload(method, target, requestID, timestamp, body)
	}
	if err != nil {
		t.Fatal(err)
	}
	token, csrf, err := codec.Issue("user-1", "device-1")
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(method, target, strings.NewReader(string(body)))
	request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
	request.Header.Set("X-HomeOS-Request-ID", requestID)
	request.Header.Set("X-HomeOS-Timestamp", timestamp.Format(time.RFC3339))
	request.Header.Set("X-HomeOS-Device-Signature", base64.RawURLEncoding.EncodeToString(ed25519.Sign(privateKey, payload)))
	if len(idempotencyKeys) == 1 {
		request.Header.Set("Idempotency-Key", idempotencyKeys[0])
	}
	if mutating {
		request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
		request.Header.Set("X-CSRF-Token", csrf)
		request.Header.Set("Origin", "https://homeos.test")
	}
	return request
}

type apiNoopExecutor struct{}

func (apiNoopExecutor) Execute(context.Context, store.Job) error { return nil }

type apiPlanNoopWorker struct{}

func (apiPlanNoopWorker) Execute(context.Context, string) error           { return nil }
func (apiPlanNoopWorker) ReconcileRollback(context.Context, string) error { return nil }

type apiStatusHost struct {
	output          []byte
	endpointAddress string
}

func (h apiStatusHost) Call(_ context.Context, operation hostrpc.Operation, app *manifest.Manifest, requestID string) (hostrpc.Response, error) {
	output := h.output
	if operation == hostrpc.ResolveAppWebEndpoint && app != nil {
		address := h.endpointAddress
		if address == "" {
			address = "172.20.0.2"
		}
		digest, err := app.Digest()
		if err != nil {
			return hostrpc.Response{}, err
		}
		port, ok := app.WebPort()
		if !ok {
			return hostrpc.Response{}, errors.New("app has no web port")
		}
		output, err = json.Marshal(hostrpc.AppWebEndpoint{AppID: app.AppID, ManifestDigest: digest, Address: address, Port: port})
		if err != nil {
			return hostrpc.Response{}, err
		}
	}
	return hostrpc.Response{Version: hostrpc.ProtocolVersion, RequestID: requestID, OK: true, Output: output}, nil
}

type apiMinecraftControlHost struct {
	calls                    int
	lastOperation            hostrpc.Operation
	lastBackupID             string
	lastConfirmID            string
	lastRequestID            string
	deadline                 time.Time
	err                      error
	profileListErr           error
	gateProvisionErr         error
	gateWriteErr             error
	gateCalls                []hostrpc.Operation
	gateState                hostrpc.MinecraftPlacementGateState
	backupOutput             []byte
	profileOutput            []byte
	selectionOutput          []byte
	restoreOutput            []byte
	updatePreviewOutput      []byte
	updateCandidateOutput    []byte
	lastUpdateProfileID      string
	lastUpdateSourceDigest   string
	lastUpdateTarget         string
	lastUpdateAlgorithm      string
	lastUpdateChecksum       string
	lastUpdateConfirmation   string
	lastProfileControlID     string
	lastProfileControlAction string
}

func (h *apiMinecraftControlHost) CallMinecraftProfileControl(ctx context.Context, profileID, action, requestID string) (hostrpc.Response, error) {
	h.calls++
	h.lastOperation = hostrpc.ControlMinecraftProfile
	h.lastProfileControlID = profileID
	h.lastProfileControlAction = action
	h.lastRequestID = requestID
	h.deadline, _ = ctx.Deadline()
	if h.err != nil {
		return hostrpc.Response{}, h.err
	}
	return hostrpc.Response{Version: hostrpc.ProtocolVersion, RequestID: requestID, OK: true}, nil
}

func (h *apiMinecraftControlHost) CallMinecraftProfileUpdate(ctx context.Context, operation hostrpc.Operation, profileID, sourceDigest, targetVersion, checksumAlgorithm, checksum, confirmation, requestID string) (hostrpc.Response, error) {
	h.calls++
	h.lastOperation = operation
	h.lastRequestID = requestID
	h.lastUpdateProfileID, h.lastUpdateSourceDigest, h.lastUpdateTarget = profileID, sourceDigest, targetVersion
	h.lastUpdateAlgorithm, h.lastUpdateChecksum, h.lastUpdateConfirmation = checksumAlgorithm, checksum, confirmation
	h.deadline, _ = ctx.Deadline()
	if h.err != nil {
		return hostrpc.Response{}, h.err
	}
	output := h.updatePreviewOutput
	if operation == hostrpc.ApplyMinecraftProfileUpdate {
		output = h.updateCandidateOutput
	}
	return hostrpc.Response{Version: hostrpc.ProtocolVersion, RequestID: requestID, OK: true, Output: output}, nil
}

func (h *apiMinecraftControlHost) Call(ctx context.Context, operation hostrpc.Operation, app *manifest.Manifest, _ string) (hostrpc.Response, error) {
	h.calls++
	h.lastOperation = operation
	h.deadline, _ = ctx.Deadline()
	if app != nil {
		return hostrpc.Response{}, errors.New("Minecraft control unexpectedly included an app manifest")
	}
	if h.err != nil {
		return hostrpc.Response{}, h.err
	}
	return hostrpc.Response{Version: hostrpc.ProtocolVersion, OK: true}, nil
}

func (h *apiMinecraftControlHost) CallMinecraft(ctx context.Context, operation hostrpc.Operation, backupID, confirmationID, requestID string) (hostrpc.Response, error) {
	h.calls++
	h.lastOperation = operation
	h.lastBackupID = backupID
	h.lastConfirmID = confirmationID
	h.lastRequestID = requestID
	h.deadline, _ = ctx.Deadline()
	if operation == hostrpc.ListMinecraftProfiles && h.profileListErr != nil {
		return hostrpc.Response{}, h.profileListErr
	}
	if h.err != nil && operation != hostrpc.ListMinecraftProfiles {
		return hostrpc.Response{}, h.err
	}
	output := h.backupOutput
	if operation == hostrpc.RestoreMinecraftBackup {
		output = h.restoreOutput
	} else if operation == hostrpc.ListMinecraftProfiles {
		output = h.profileOutput
	} else if operation == hostrpc.SelectMinecraftProfile {
		output = h.selectionOutput
	}
	return hostrpc.Response{Version: hostrpc.ProtocolVersion, RequestID: requestID, OK: true, Output: output}, nil
}

func (h *apiMinecraftControlHost) CallMinecraftPlacementGate(_ context.Context, operation hostrpc.Operation, state hostrpc.MinecraftPlacementGateState, requestID string) (hostrpc.Response, error) {
	h.gateCalls = append(h.gateCalls, operation)
	h.gateState = state
	if operation == hostrpc.ProvisionMinecraftPlacementGate && h.gateProvisionErr != nil {
		return hostrpc.Response{}, h.gateProvisionErr
	}
	if operation == hostrpc.WriteMinecraftPlacementGate && h.gateWriteErr != nil {
		return hostrpc.Response{}, h.gateWriteErr
	}
	return hostrpc.Response{Version: hostrpc.ProtocolVersion, RequestID: requestID, OK: true}, nil
}

type apiLogHost struct {
	calls  *int
	output []byte
}

type apiFailAuditRepository struct {
	Repository
}

func (apiFailAuditRepository) RecordAudit(context.Context, store.AuditEvent) (store.AuditEvent, error) {
	return store.AuditEvent{}, errors.New("injected audit failure")
}

type apiRecoveryHost struct {
	output        []byte
	calls         int
	lastOperation hostrpc.Operation
}

type apiAppBackupHost struct {
	operation hostrpc.Operation
	requestID string
	output    []byte
	err       error
}

func (h *apiAppBackupHost) Call(_ context.Context, operation hostrpc.Operation, _ *manifest.Manifest, requestID string) (hostrpc.Response, error) {
	h.operation, h.requestID = operation, requestID
	if h.err != nil {
		return hostrpc.Response{}, h.err
	}
	return hostrpc.Response{Version: hostrpc.ProtocolVersion, RequestID: requestID, OK: true, Output: h.output}, nil
}

func (h *apiRecoveryHost) Call(_ context.Context, operation hostrpc.Operation, _ *manifest.Manifest, _ string) (hostrpc.Response, error) {
	h.calls++
	h.lastOperation = operation
	return hostrpc.Response{Version: hostrpc.ProtocolVersion, OK: true, Output: h.output}, nil
}

func (h apiLogHost) Call(_ context.Context, operation hostrpc.Operation, _ *manifest.Manifest, _ string) (hostrpc.Response, error) {
	if operation != hostrpc.ReadAppLogs {
		return hostrpc.Response{}, errors.New("unexpected host operation")
	}
	*h.calls++
	return hostrpc.Response{Version: hostrpc.ProtocolVersion, OK: true, Output: h.output}, nil
}

type apiMinecraftStatusReader struct {
	status hearthside.Status
	err    error
	calls  *int
}

func (r apiMinecraftStatusReader) Read(context.Context) (hearthside.Status, error) {
	if r.calls != nil {
		(*r.calls)++
	}
	return r.status, r.err
}

func apiTestManifest(t *testing.T) manifest.Manifest {
	t.Helper()
	raw := `{"schemaVersion":1,"appId":"demo","publisher":"test","source":"https://github.com/example/demo","version":"1.2.3","license":"MIT","architectures":["amd64"],"services":[{"name":"web","image":"ghcr.io/example/demo@sha256:` + strings.Repeat("a", 64) + `","resources":{"idleMemoryMiB":64,"expectedMemoryMiB":128,"maxMemoryMiB":512,"expectedDiskMiB":64,"maxDiskMiB":1024,"cpuCores":1}}],"resources":{"idleMemoryMiB":64,"expectedMemoryMiB":128,"maxMemoryMiB":512,"expectedDiskMiB":64,"maxDiskMiB":1024,"cpuCores":1},"updatePolicy":"manual","removalPolicy":"keep-data"}`
	app, err := manifest.Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	return app
}

func TestCreateAppBackupQueuesDurableOwnerJob(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "owner")
	appManifest := apiTestManifest(t)
	app, err := repository.Install(context.Background(), appManifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := repository.SetAppState(context.Background(), app.ID, "stopped", ""); err != nil {
		t.Fatal(err)
	}
	server.host = &apiAppBackupHost{}
	request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/apps/demo/backups", nil, true,
		"nonce-app-backup-create-0001", "app-backup-request-0001")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusAccepted {
		t.Fatalf("backup create status = %d, body = %s", response.Code, response.Body.String())
	}
	var job store.Job
	if err := json.Unmarshal(response.Body.Bytes(), &job); err != nil {
		t.Fatal(err)
	}
	if job.Operation != "backup" || job.State != "queued" || job.AppID != app.ID || len(job.ID) != 32 {
		t.Fatalf("unexpected backup job: %#v", job)
	}
	if got := response.Header().Get("Location"); got != "/api/v1/jobs/"+job.ID {
		t.Fatalf("backup job Location = %q", got)
	}
	audit, err := repository.ListAudit(context.Background(), 20)
	if err != nil {
		t.Fatal(err)
	}
	foundRequest := false
	for _, event := range audit {
		if event.Action == "app.backup.request" && event.Target == app.ID && event.Result == "success" {
			foundRequest = true
		}
	}
	if !foundRequest {
		t.Fatal("durable backup request audit event was not recorded")
	}
}

func TestReconcileAppBackupReadsJournalAndCommitsInventory(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "owner")
	appManifest := apiTestManifest(t)
	app, err := repository.Install(context.Background(), appManifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := repository.SetAppState(context.Background(), app.ID, "stopped", ""); err != nil {
		t.Fatal(err)
	}
	const jobID = "0123456789abcdef0123456789abcdef"
	job, _, err := repository.CreateAppBackupJob(context.Background(), store.Job{ID: jobID, AppID: app.ID,
		RequestKey: "backup-reconcile-test", Operation: "backup", State: "queued", RequestedBy: "user-1"},
		store.AuditEvent{RequestID: jobID, ActorSubject: "user-1", DeviceID: "device-1", Action: "app.backup.request", Target: app.ID, Result: "success"})
	if err != nil {
		t.Fatal(err)
	}
	manager, err := jobs.NewManager(repository)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Transition(context.Background(), job.ID, jobs.Validating, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := repository.PrepareLifecycleJob(context.Background(), job.ID, app.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Transition(context.Background(), job.ID, jobs.Running, ""); err != nil {
		t.Fatal(err)
	}
	if err := repository.RequireAppBackupReconciliation(context.Background(), job.ID, "helper response was interrupted",
		store.AuditEvent{RequestID: job.ID, ActorSubject: "user-1", Action: "app.backup.reconcile.required", Target: job.ID, Result: "failure"}); err != nil {
		t.Fatal(err)
	}
	backupID, signingKeyID := "abcdef0123456789abcdef0123456789", strings.Repeat("b", 64)
	server.host = &apiAppBackupHost{output: []byte(`{"state":"complete","result":{"backupId":"` + backupID + `","signingKeyId":"` + signingKeyID + `"}}`)}
	request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/jobs/"+job.ID+"/reconcile",
		[]byte(`{"action":"reconcile-app-backup"}`), true, "nonce-app-backup-reconcile-01")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("backup reconcile status = %d, body = %s", response.Code, response.Body.String())
	}
	var updated store.Job
	if err := json.Unmarshal(response.Body.Bytes(), &updated); err != nil {
		t.Fatal(err)
	}
	if updated.State != "succeeded" || updated.Result == nil {
		t.Fatalf("reconciled backup job = %#v", updated)
	}
	backups, err := repository.ListAppBackups(context.Background(), app.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(backups) != 1 || backups[0].ID != backupID || backups[0].SigningKeyID != signingKeyID {
		t.Fatalf("unexpected reconciled backup inventory: %#v", backups)
	}
	listRequest := signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/apps/"+app.ID+"/backups?limit=1", nil, false,
		"nonce-app-backup-list-0001")
	listResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(listResponse, listRequest)
	if listResponse.Code != http.StatusOK || !strings.Contains(listResponse.Body.String(), `"backupId":"`+backupID+`"`) {
		t.Fatalf("backup inventory response = %d, body = %s", listResponse.Code, listResponse.Body.String())
	}
	if got := server.host.(*apiAppBackupHost).operation; got != hostrpc.ReadAppBackupJournal {
		t.Fatalf("journal reconciliation used host operation %q", got)
	}
}
