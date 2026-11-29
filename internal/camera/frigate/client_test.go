package frigate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSnapshotUsesBearerAndReturnsOnlyCameraFields(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/login" {
			var credentials map[string]string
			if json.NewDecoder(r.Body).Decode(&credentials) != nil || credentials["user"] != "homeos" || credentials["password"] != "secret-password" {
				t.Fatalf("login request body = %#v", credentials)
			}
			http.SetCookie(w, &http.Cookie{Name: "frigate_token", Value: "session-token"})
			return
		}
		if r.URL.Path != "/api/stats" || r.Header.Get("Authorization") != "Bearer session-token" {
			t.Fatalf("request = %s %s auth=%q", r.Method, r.URL, r.Header.Get("Authorization"))
		}
		_, _ = w.Write([]byte(`{"cameras":{"porch":{"camera_fps":5.2,"detection_fps":4.9,"private":"strip"}},"detectors":{"tpu":{"secret":"strip"}}}`))
	}))
	defer server.Close()
	client, err := NewClient(server.URL, "homeos", "secret-password")
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := client.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Cameras) != 1 || snapshot.Cameras[0].Name != "porch" || snapshot.Cameras[0].CameraFPS != 5.2 || snapshot.Cameras[0].DetectionFPS != 4.9 {
		t.Fatalf("snapshot = %#v", snapshot)
	}
}

func TestRecentEventsUsesFixedAuthenticatedQueryAndProjectsSafeFields(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/login" {
			http.SetCookie(w, &http.Cookie{Name: "frigate_token", Value: "session-token"})
			return
		}
		if r.URL.Path != "/api/events" || r.Header.Get("Authorization") != "Bearer session-token" ||
			r.URL.Query().Get("camera") != "porch" || r.URL.Query().Get("limit") != "7" ||
			r.URL.Query().Get("include_thumbnails") != "0" || r.URL.Query().Get("timezone") != "utc" ||
			len(r.URL.Query()) != 4 {
			t.Fatalf("Frigate event request = %s auth=%q", r.URL.String(), r.Header.Get("Authorization"))
		}
		_, _ = w.Write([]byte(`[{"id":"event-1","label":"person","camera":"porch","start_time":1790000000.25,"end_time":null,"zones":["front_door"],"has_clip":true,"has_snapshot":true,"thumbnail":"sensitive-image","sub_label":"Alice","model_hash":"private-model","data":{"recognized_license_plate":"ABC123"}}]`))
	}))
	defer server.Close()
	client, err := NewClient(server.URL, "homeos", "secret-password")
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := client.RecentEvents(context.Background(), "porch", 7)
	if err != nil || len(snapshot.Events) != 1 {
		t.Fatalf("RecentEvents = %#v, %v", snapshot, err)
	}
	event := snapshot.Events[0]
	if event.ID != "event-1" || event.Label != "person" || event.Camera != "porch" || event.StartTime != 1790000000.25 || event.EndTime != nil ||
		len(event.Zones) != 1 || event.Zones[0] != "front_door" || !event.HasClip || !event.HasSnapshot {
		t.Fatalf("projected event = %#v", event)
	}
	encoded, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	for _, sensitive := range []string{"thumbnail", "Alice", "model_hash", "recognized_license_plate", "ABC123"} {
		if strings.Contains(string(encoded), sensitive) {
			t.Fatalf("response leaked %q: %s", sensitive, encoded)
		}
	}
}

func TestRecentEventsRejectsInvalidInputsAndUnsafeUpstreamResponses(t *testing.T) {
	for _, input := range []struct {
		camera string
		limit  int
	}{{"", 0}, {"", 51}, {"bad/name", 10}} {
		client, err := NewClient("http://127.0.0.1:1", "homeos", "password")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.RecentEvents(context.Background(), input.camera, input.limit); err == nil {
			t.Fatalf("accepted invalid query %#v", input)
		}
	}

	valid := `{"id":"event-1","label":"person","camera":"porch","start_time":1,"end_time":null,"zones":[],"has_clip":true,"has_snapshot":false,"sub_label":"private"}`
	for _, body := range []string{
		`not-json`,
		`[{"id":"../secret","label":"person","camera":"porch","start_time":1,"end_time":null,"zones":[],"has_clip":true,"has_snapshot":false}]`,
		`[{"id":"event-1","label":"person","camera":"porch","start_time":-1,"end_time":null,"zones":[],"has_clip":true,"has_snapshot":false}]`,
		`[{"id":"event-1","label":"person","camera":"porch","start_time":2,"end_time":1,"zones":[],"has_clip":true,"has_snapshot":false}]`,
		`[{"id":"event-1","label":"person","camera":"porch","start_time":1,"end_time":null,"zones":["bad\nzone"],"has_clip":true,"has_snapshot":false}]`,
		`[` + valid + `,` + valid + `]`,
		fmt.Sprintf(`[%s]`, `{"id":"event-1","label":"person","camera":"porch","start_time":1,"end_time":null,"zones":[],"has_clip":true,"has_snapshot":false,"pad":"`+strings.Repeat("x", maxEventBytes)+`"}`),
	} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/login" {
				http.SetCookie(w, &http.Cookie{Name: "frigate_token", Value: "session-token"})
				return
			}
			_, _ = w.Write([]byte(body))
		}))
		client, err := NewClient(server.URL, "homeos", "password")
		if err != nil {
			server.Close()
			t.Fatal(err)
		}
		if _, err := client.RecentEvents(context.Background(), "", 1); err == nil || !errors.Is(err, ErrUnavailable) {
			server.Close()
			t.Fatalf("accepted unsafe event response %q, error=%v", body[:min(len(body), 80)], err)
		}
		server.Close()
	}
}

func TestBirdseyeRequiresJPEGAndBoundsHeight(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/login" {
			http.SetCookie(w, &http.Cookie{Name: "frigate_token", Value: "session-token"})
			return
		}
		if r.URL.Path != "/api/birdseye/latest.jpg" || r.URL.Query().Get("h") != "720" {
			t.Fatalf("Birdseye request = %s", r.URL.String())
		}
		_, _ = w.Write([]byte{0xff, 0xd8, 0x01, 0x02, 0xff, 0xd9})
	}))
	defer server.Close()
	client, err := NewClient(server.URL, "homeos", "secret-password")
	if err != nil {
		t.Fatal(err)
	}
	image, err := client.BirdseyeJPEG(context.Background(), 720)
	if err != nil || len(image) == 0 {
		t.Fatalf("BirdseyeJPEG = %x, %v", image, err)
	}
	if _, err := client.BirdseyeJPEG(context.Background(), 2161); err == nil {
		t.Fatal("accepted oversized image height")
	}
}

func TestUnauthorizedResponseRefreshesFrigateSessionOnce(t *testing.T) {
	loginCount := 0
	apiCount := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/login" {
			loginCount++
			http.SetCookie(w, &http.Cookie{Name: "frigate_token", Value: fmt.Sprintf("session-%d", loginCount)})
			return
		}
		apiCount++
		if r.Header.Get("Authorization") == "Bearer session-1" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"cameras":{}}`))
	}))
	defer server.Close()
	client, err := NewClient(server.URL, "homeos", "password")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Snapshot(context.Background()); err != nil {
		t.Fatal(err)
	}
	if loginCount != 2 || apiCount != 2 {
		t.Fatalf("login/API attempts = %d/%d, want exactly 2/2", loginCount, apiCount)
	}
}

func TestClientRejectsInsecureOrMalformedOriginsAndRedirects(t *testing.T) {
	for _, raw := range []string{"http://camera.lan", "https://user:pass@camera.lan", "https://camera.lan/path", "https://camera.lan/?token=secret"} {
		if _, err := NewClient(raw, "homeos", "password"); err == nil {
			t.Fatalf("accepted invalid origin %q", raw)
		}
	}

	targetHit := false
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/login" {
			http.SetCookie(w, &http.Cookie{Name: "frigate_token", Value: "session-token"})
			return
		}
		targetHit = r.Header.Get("Authorization") != ""
		http.Redirect(w, r, "http://127.0.0.1:1/steal", http.StatusFound)
	}))
	defer redirect.Close()
	client, err := NewClient(redirect.URL, "homeos", "top-secret")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Snapshot(context.Background()); err == nil {
		t.Fatal("accepted redirect response")
	}
	if !targetHit {
		t.Fatal("Frigate API request did not carry the returned bearer session")
	}
}

func TestSnapshotRejectsMalformedAndOversizedStats(t *testing.T) {
	for _, body := range []string{`not-json`, `{"cameras":{"bad/name":{"camera_fps":1,"detection_fps":1}}}`, fmt.Sprintf(`{"cameras":{"porch":{"camera_fps":1,"detection_fps":1}},"pad":%q}`, string(make([]byte, maxStatsBytes)))} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/login" {
				http.SetCookie(w, &http.Cookie{Name: "frigate_token", Value: "session-token"})
				return
			}
			_, _ = w.Write([]byte(body))
		}))
		client, err := NewClient(server.URL, "homeos", "password")
		if err != nil {
			server.Close()
			t.Fatal(err)
		}
		if _, err := client.Snapshot(context.Background()); err == nil {
			t.Fatalf("accepted malformed stats body of %d bytes", len(body))
		}
		server.Close()
	}
}
