package api

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"homeos/internal/auth"
	"homeos/internal/manifest"
	"homeos/internal/store"
)

func signedNotificationAccountRequest(t *testing.T, codec *auth.SessionCodec, privateKey ed25519.PrivateKey,
	subject, deviceID, method, target, requestID string, mutating bool) *http.Request {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	payload, err := auth.DeviceProofPayload(method, target, requestID, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	token, csrf, err := codec.Issue(subject, deviceID)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(method, target, nil)
	request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
	request.Header.Set("X-HomeOS-Request-ID", requestID)
	request.Header.Set("X-HomeOS-Timestamp", now.Format(time.RFC3339))
	request.Header.Set("X-HomeOS-Device-Signature", base64.RawURLEncoding.EncodeToString(ed25519.Sign(privateKey, payload)))
	if mutating {
		request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
		request.Header.Set("X-CSRF-Token", csrf)
		request.Header.Set("Origin", "https://homeos.test")
	}
	return request
}

func TestNotificationInboxRequiresSignedDeviceAndReturnsFixedMetadata(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "viewer")
	manifestBytes := []byte(`{"schemaVersion":1,"appId":"notice-test","publisher":"HomeOS test fixture","source":"https://github.com/example/demo","version":"1.2.3","license":"MIT","architectures":["amd64"],"services":[{"name":"web","image":"ghcr.io/example/demo@sha256:` + strings.Repeat("a", 64) + `","resources":{"idleMemoryMiB":64,"expectedMemoryMiB":128,"maxMemoryMiB":512,"expectedDiskMiB":64,"maxDiskMiB":1024,"cpuCores":1}}],"resources":{"idleMemoryMiB":64,"expectedMemoryMiB":128,"maxMemoryMiB":512,"expectedDiskMiB":64,"maxDiskMiB":1024,"cpuCores":1},"updatePolicy":"manual","removalPolicy":"keep-data"}`)
	app, err := manifest.Parse(manifestBytes)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repository.Install(context.Background(), app); err != nil {
		t.Fatal(err)
	}
	jobID := "abcdef0123456789abcdef0123456789"
	job, _, err := repository.CreateJob(context.Background(), store.Job{ID: jobID, AppID: app.AppID,
		RequestKey: "notification-test-job", Operation: "install", State: "queued", RequestedBy: "user-1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := repository.TransitionJob(context.Background(), job.ID, "queued", "failed", "private host path must not reach the inbox"); err != nil {
		t.Fatal(err)
	}

	request := signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/notifications", nil, false, "notification-list-request-0001")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("list status = %d: %s", response.Code, response.Body.String())
	}
	var payload struct {
		Notifications []map[string]json.RawMessage `json:"notifications"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil || len(payload.Notifications) != 1 {
		t.Fatalf("list body = %s; err=%v", response.Body.String(), err)
	}
	otherPublicKey, otherPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := repository.PutUser(context.Background(), store.User{Subject: "other-user", DisplayName: "Other User"}); err != nil {
		t.Fatal(err)
	}
	if err := repository.EnrollDevice(context.Background(), store.Device{ID: "other-device", UserSubject: "other-user",
		PublicKey: base64.RawURLEncoding.EncodeToString(otherPublicKey), Label: "Other Device"}); err != nil {
		t.Fatal(err)
	}
	otherList := signedNotificationAccountRequest(t, codec, otherPrivateKey, "other-user", "other-device",
		http.MethodGet, "/api/v1/notifications", "notification-other-list-request-0001", false)
	otherListResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(otherListResponse, otherList)
	var otherPayload struct {
		Notifications []json.RawMessage `json:"notifications"`
	}
	if otherListResponse.Code != http.StatusOK || json.Unmarshal(otherListResponse.Body.Bytes(), &otherPayload) != nil || len(otherPayload.Notifications) != 0 {
		t.Fatalf("other account list = %d %s", otherListResponse.Code, otherListResponse.Body.String())
	}
	item := payload.Notifications[0]
	if string(item["eventType"]) != `"app-job-failed"` || string(item["sourceId"]) != `"`+jobID+`"` {
		t.Fatalf("notification metadata = %s", response.Body.String())
	}
	for _, forbidden := range []string{"userSubject", "private host path", "lastError", "inputText"} {
		if strings.Contains(response.Body.String(), forbidden) {
			t.Fatalf("notification response leaked %q: %s", forbidden, response.Body.String())
		}
	}

	var id string
	if err := json.Unmarshal(item["id"], &id); err != nil || len(id) != 32 {
		t.Fatalf("notification ID = %s, %v", item["id"], err)
	}
	readPath := "/api/v1/notifications/" + id + "/read"
	readRequest := signedAPIRequest(t, codec, privateKey, http.MethodPost, readPath, nil, true, "notification-read-request-0001")
	readResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(readResponse, readRequest)
	if readResponse.Code != http.StatusOK || !strings.Contains(readResponse.Body.String(), `"state":"read"`) {
		t.Fatalf("mark read status/body = %d, %s", readResponse.Code, readResponse.Body.String())
	}
	otherRead := signedNotificationAccountRequest(t, codec, otherPrivateKey, "other-user", "other-device",
		http.MethodPost, readPath, "notification-other-read-request-0001", true)
	otherReadResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(otherReadResponse, otherRead)
	if otherReadResponse.Code != http.StatusNotFound || !strings.Contains(otherReadResponse.Body.String(), "notification_not_found") {
		t.Fatalf("cross-account read status/body = %d, %s", otherReadResponse.Code, otherReadResponse.Body.String())
	}
	audit, err := repository.ListAudit(context.Background(), 10)
	if err != nil || len(audit) != 1 || audit[0].Action != "notification.read" || audit[0].Target != "inbox" || strings.Contains(audit[0].Target, id) {
		t.Fatalf("notification read audit = %#v, %v", audit, err)
	}

	unauthenticated := httptest.NewRequest(http.MethodGet, "/api/v1/notifications", nil)
	unauthenticatedResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(unauthenticatedResponse, unauthenticated)
	if unauthenticatedResponse.Code != http.StatusUnauthorized {
		t.Fatalf("unsigned list status = %d, want 401", unauthenticatedResponse.Code)
	}
}

func TestNotificationInboxRejectsInvalidPaginationAndHidesUnknownIDs(t *testing.T) {
	server, _, privateKey, codec := newTestServer(t, "viewer")
	for index, target := range []string{"/api/v1/notifications?limit=101", "/api/v1/notifications?before=01"} {
		request := signedAPIRequest(t, codec, privateKey, http.MethodGet, target, nil, false, "notification-invalid-page-000"+strconv.Itoa(index+1))
		response := httptest.NewRecorder()
		server.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusBadRequest {
			t.Fatalf("invalid pagination %q status = %d: %s", target, response.Code, response.Body.String())
		}
	}
	request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/notifications/99999999999999999999999999999999/read", nil, true, "notification-missing-read-0001")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusNotFound || !strings.Contains(response.Body.String(), "notification_not_found") {
		t.Fatalf("unknown notification status/body = %d, %s", response.Code, response.Body.String())
	}
}
