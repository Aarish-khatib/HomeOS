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

	"homeos/internal/store"
)

func TestDAVCredentialCreateReplayListAndRevoke(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "operator")
	defer repository.Close()
	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", AppID: "calendar", Role: "operator"}); err != nil {
		t.Fatal(err)
	}
	handler := server.Handler()
	path := "/api/v1/apps/calendar/dav-credentials"
	body := []byte(`{}`)
	key := strings.Repeat("dav-create-key-", 2)
	create := func(requestID string) *httptest.ResponseRecorder {
		t.Helper()
		request := signedAPIRequest(t, codec, privateKey, http.MethodPost, path, body, true, requestID, key)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	first := create("nonce-dav-create-credential-01")
	if first.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", first.Code, first.Body.String())
	}
	var created map[string]any
	if err := json.Unmarshal(first.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	password, _ := created["password"].(string)
	id, _ := created["id"].(string)
	if len(password) != 43 || len(id) != 32 || created["url"] != "https://homeos.test/dav/homeos-household/" {
		t.Fatalf("unexpected credential response: %#v", created)
	}
	replay := create("nonce-dav-create-credential-02")
	if replay.Code != http.StatusOK || strings.Contains(replay.Body.String(), password) || strings.Contains(replay.Body.String(), `"password"`) {
		t.Fatalf("replay disclosed a secret or had wrong status: %d %s", replay.Code, replay.Body.String())
	}
	otherBody, err := json.Marshal(map[string]string{"expiresAt": time.Now().UTC().Add(90 * 24 * time.Hour).Format(time.RFC3339)})
	if err != nil {
		t.Fatal(err)
	}
	conflict := signedAPIRequest(t, codec, privateKey, http.MethodPost, path, otherBody, true, "nonce-dav-create-conflict-000001", key)
	conflictResponse := httptest.NewRecorder()
	handler.ServeHTTP(conflictResponse, conflict)
	if conflictResponse.Code != http.StatusConflict {
		t.Fatalf("changed replay = %d %s", conflictResponse.Code, conflictResponse.Body.String())
	}
	if err := repository.PutUser(context.Background(), store.User{Subject: "user-2", DisplayName: "Other User"}); err != nil {
		t.Fatal(err)
	}
	if err := repository.EnrollDevice(context.Background(), store.Device{ID: "device-2", UserSubject: "user-2", PublicKey: "different-test-key", Label: "Tablet"}); err != nil {
		t.Fatal(err)
	}
	otherCredential := store.DAVCredential{ID: strings.Repeat("e", 32), Owner: "user-2", DeviceID: "device-2", AppID: "calendar",
		SecretHash: strings.Repeat("c", 64), CreatedAt: time.Now().UTC()}
	if _, _, err := repository.CreateDAVCredential(context.Background(), otherCredential, strings.Repeat("other-user-idempotency-", 2), strings.Repeat("d", 64)); err != nil {
		t.Fatal(err)
	}
	listRequest := signedAPIRequest(t, codec, privateKey, http.MethodGet, path, nil, false, "nonce-dav-list-credential-01")
	listResponse := httptest.NewRecorder()
	handler.ServeHTTP(listResponse, listRequest)
	if listResponse.Code != http.StatusOK || strings.Contains(listResponse.Body.String(), password) || strings.Contains(listResponse.Body.String(), "secretHash") ||
		!strings.Contains(listResponse.Body.String(), id) || strings.Contains(listResponse.Body.String(), otherCredential.ID) {
		t.Fatalf("list leaked credential secret: %d %s", listResponse.Code, listResponse.Body.String())
	}
	otherRevoke := signedAPIRequest(t, codec, privateKey, http.MethodDelete, path+"/"+otherCredential.ID, nil, true, "nonce-dav-revoke-other-owner-01")
	otherRevokeResponse := httptest.NewRecorder()
	handler.ServeHTTP(otherRevokeResponse, otherRevoke)
	if otherRevokeResponse.Code != http.StatusNotFound {
		t.Fatalf("other-owner revoke = %d %s", otherRevokeResponse.Code, otherRevokeResponse.Body.String())
	}
	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", DeviceID: "device-1", Role: "admin"}); err != nil {
		t.Fatal(err)
	}
	deviceAdminRequest := signedAPIRequest(t, codec, privateKey, http.MethodGet, path, nil, false, "nonce-dav-device-admin-list-01")
	deviceAdminResponse := httptest.NewRecorder()
	handler.ServeHTTP(deviceAdminResponse, deviceAdminRequest)
	if deviceAdminResponse.Code != http.StatusOK || strings.Contains(deviceAdminResponse.Body.String(), otherCredential.ID) {
		t.Fatalf("device-scoped admin saw another owner's credential: %d %s", deviceAdminResponse.Code, deviceAdminResponse.Body.String())
	}
	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", Role: "admin"}); err != nil {
		t.Fatal(err)
	}
	adminListRequest := signedAPIRequest(t, codec, privateKey, http.MethodGet, path, nil, false, "nonce-dav-list-admin-credential-01")
	adminListResponse := httptest.NewRecorder()
	handler.ServeHTTP(adminListResponse, adminListRequest)
	if adminListResponse.Code != http.StatusOK || !strings.Contains(adminListResponse.Body.String(), otherCredential.ID) || !strings.Contains(adminListResponse.Body.String(), `"ownerSubject":"user-2"`) {
		t.Fatalf("household admin list = %d %s", adminListResponse.Code, adminListResponse.Body.String())
	}
	adminRevoke := signedAPIRequest(t, codec, privateKey, http.MethodDelete, path+"/"+otherCredential.ID, nil, true, "nonce-dav-admin-revoke-other-01")
	adminRevokeResponse := httptest.NewRecorder()
	handler.ServeHTTP(adminRevokeResponse, adminRevoke)
	if adminRevokeResponse.Code != http.StatusNoContent {
		t.Fatalf("household admin revoke = %d %s", adminRevokeResponse.Code, adminRevokeResponse.Body.String())
	}
	revokePath := path + "/" + id
	revokeRequest := signedAPIRequest(t, codec, privateKey, http.MethodDelete, revokePath, nil, true, "nonce-dav-revoke-credential-01")
	revokeResponse := httptest.NewRecorder()
	handler.ServeHTTP(revokeResponse, revokeRequest)
	if revokeResponse.Code != http.StatusNoContent {
		t.Fatalf("revoke = %d %s", revokeResponse.Code, revokeResponse.Body.String())
	}
	revokeAgain := signedAPIRequest(t, codec, privateKey, http.MethodDelete, revokePath, nil, true, "nonce-dav-revoke-credential-02")
	revokeAgainResponse := httptest.NewRecorder()
	handler.ServeHTTP(revokeAgainResponse, revokeAgain)
	if revokeAgainResponse.Code != http.StatusNoContent {
		t.Fatalf("repeat revoke = %d %s", revokeAgainResponse.Code, revokeAgainResponse.Body.String())
	}
}

type davCredentialAuditFailure struct{ *store.Store }

func (davCredentialAuditFailure) RecordAudit(context.Context, store.AuditEvent) (store.AuditEvent, error) {
	return store.AuditEvent{}, errors.New("injected audit failure")
}

func TestDAVCredentialCreateFailsClosedWhenAuditUnavailable(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	seed := store.DAVCredential{ID: strings.Repeat("f", 32), Owner: "user-1", DeviceID: "device-1", AppID: "calendar",
		SecretHash: strings.Repeat("c", 64), CreatedAt: time.Now().UTC()}
	if _, _, err := repository.CreateDAVCredential(context.Background(), seed, strings.Repeat("seed-key-", 3), strings.Repeat("d", 64)); err != nil {
		t.Fatal(err)
	}
	server.repo = davCredentialAuditFailure{repository}
	path := "/api/v1/apps/calendar/dav-credentials"
	key := strings.Repeat("dav-audit-failure-", 2)
	request := signedAPIRequest(t, codec, privateKey, http.MethodPost, path, []byte(`{}`), true, "nonce-dav-audit-failure-001", key)
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusInternalServerError {
		t.Fatalf("create with audit failure = %d %s", response.Code, response.Body.String())
	}
	items, err := repository.ListDAVCredentials(context.Background(), "user-1")
	if err != nil || len(items) != 1 || !items[0].RevokedAt.IsZero() {
		t.Fatalf("credentials after audit failure = %#v, err=%v", items, err)
	}
	revoke := signedAPIRequest(t, codec, privateKey, http.MethodDelete, path+"/"+seed.ID, nil, true, "nonce-dav-revoke-audit-failure-01")
	revokeResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(revokeResponse, revoke)
	if revokeResponse.Code != http.StatusInternalServerError {
		t.Fatalf("revoke with audit failure = %d %s", revokeResponse.Code, revokeResponse.Body.String())
	}
	items, err = repository.ListDAVCredentials(context.Background(), "user-1")
	if err != nil || len(items) != 1 || !items[0].RevokedAt.IsZero() {
		t.Fatalf("credential changed after revoke audit failure = %#v, err=%v", items, err)
	}
}
