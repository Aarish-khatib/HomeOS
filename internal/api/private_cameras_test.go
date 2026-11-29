package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"homeos/internal/camera/frigate"
)

func TestPrivateCameraEventRouteRequiresGrantAuditsAndReturnsNoStoreProjection(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "viewer")
	defer repository.Close()
	reader := &fakePrivateCameraReader{events: frigate.EventSnapshot{
		Events:     []frigate.Event{{ID: "event-1", Label: "person", Camera: "porch", StartTime: 10, Zones: []string{"entry"}, HasClip: true}},
		ObservedAt: time.Date(2026, 11, 19, 1, 0, 0, 0, time.UTC),
	}}
	server.privateCameras = reader
	response := httptest.NewRecorder()
	request := signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/modules/private-cameras/events?camera=porch&limit=7", nil, false, "nonce-private-camera-events-0001")
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "private, no-store" ||
		!strings.Contains(response.Body.String(), `"id":"event-1"`) || reader.eventCalls != 1 || reader.eventCamera != "porch" || reader.eventLimit != 7 {
		t.Fatalf("camera events status=%d cache=%q reader=%#v body=%s", response.Code, response.Header().Get("Cache-Control"), reader, response.Body.String())
	}
	if strings.Contains(response.Body.String(), "thumbnail") || strings.Contains(response.Body.String(), "sub_label") || strings.Contains(response.Body.String(), "data") {
		t.Fatalf("camera events exposed an upstream-only field: %s", response.Body.String())
	}
	logs, err := repository.ListAudit(context.Background(), 20)
	if err != nil {
		t.Fatal(err)
	}
	var audited bool
	for _, event := range logs {
		audited = audited || event.Action == "private_cameras.events.read" && event.Target == "frigate-events:porch" && event.Result == "success"
	}
	if !audited {
		t.Fatalf("event read was not audited: %#v", logs)
	}
}

func TestPrivateCameraEventRouteRejectsMalformedQueriesBeforeCallingFrigate(t *testing.T) {
	for i, query := range []string{"?limit=0", "?limit=51", "?limit=2&limit=3", "?camera=", "?camera=porch&label=person", "?camera=../private", "?limit=two", "?limit=%zz"} {
		server, repository, privateKey, codec := newTestServer(t, "viewer")
		reader := &fakePrivateCameraReader{}
		server.privateCameras = reader
		response := httptest.NewRecorder()
		path := "/api/v1/modules/private-cameras/events" + query
		requestID := "nonce-camera-event-invalid-" + string(rune('a'+i))
		server.Handler().ServeHTTP(response, signedAPIRequest(t, codec, privateKey, http.MethodGet, path, nil, false, requestID))
		if response.Code != http.StatusBadRequest || reader.eventCalls != 0 || response.Header().Get("Cache-Control") != "private, no-store" {
			t.Fatalf("query %q status=%d calls=%d cache=%q body=%s", query, response.Code, reader.eventCalls, response.Header().Get("Cache-Control"), response.Body.String())
		}
		repository.Close()
	}
}

func TestPrivateCameraEventRouteWithholdsDataWhenAuditFails(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "viewer")
	defer repository.Close()
	server.privateCameras = &fakePrivateCameraReader{events: frigate.EventSnapshot{
		Events: []frigate.Event{{ID: "secret-event-id", Label: "person", Camera: "porch", StartTime: 10}},
	}}
	server.repo = &assistantNthAuditFailureRepository{Repository: server.repo, failAt: 1}
	response := httptest.NewRecorder()
	request := signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/modules/private-cameras/events", nil, false, "nonce-private-camera-audit-fail-001")
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable || strings.Contains(response.Body.String(), "secret-event-id") {
		t.Fatalf("audit failure exposed camera events: status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestPrivateCameraEventRouteRequiresItsReadGrant(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "")
	defer repository.Close()
	reader := &fakePrivateCameraReader{events: frigate.EventSnapshot{Events: []frigate.Event{{ID: "event-1"}}}}
	server.privateCameras = reader
	response := httptest.NewRecorder()
	request := signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/modules/private-cameras/events", nil, false, "nonce-camera-events-no-grant-001")
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusForbidden || reader.eventCalls != 0 {
		t.Fatalf("ungranted event read status=%d calls=%d body=%s", response.Code, reader.eventCalls, response.Body.String())
	}
}
