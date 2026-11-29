package homeassistant

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const validStateJSON = `{"entity_id":"sensor.kitchen_temperature","state":"21.4","last_changed":"2026-11-16T03:00:00Z","attributes":{"friendly_name":"Kitchen temperature","unit_of_measurement":"°C","private_value":"do not expose"}}`

func TestNewClientRequiresPrivateLiteralOriginAndExplicitAllowlist(t *testing.T) {
	for _, rawURL := range []string{
		"https://ha.example.test",
		"http://8.8.8.8:8123",
		"https://8.8.8.8:8123",
		"http://127.0.0.1:8123/path",
		"http://127.0.0.1:8123?token=x",
		"http://user:pass@127.0.0.1:8123",
	} {
		if _, err := NewClient(rawURL, "token", []string{"sensor.room"}); err == nil {
			t.Fatalf("accepted URL %q", rawURL)
		}
	}
	for _, pair := range []struct {
		token    string
		entities []string
	}{
		{"", []string{"sensor.room"}},
		{"token", nil},
		{"token", []string{"sensor.room", "sensor.room"}},
		{"token", []string{"sensor.room", "../states"}},
		{"token", []string{"sensor.room?x=y"}},
	} {
		if _, err := NewClient("http://127.0.0.1:8123", pair.token, pair.entities); err == nil {
			t.Fatalf("accepted token/allowlist %#v", pair)
		}
	}
	tooMany := make([]string, MaxEntities+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("sensor.room_%d", i)
	}
	if _, err := NewClient("http://127.0.0.1:8123", "token", tooMany); err == nil {
		t.Fatal("accepted more than the entity cap")
	}
	for _, rawURL := range []string{"http://10.0.0.8:8123", "http://192.168.1.10:8123", "http://[fd00::8]:8123"} {
		if _, err := NewClient(rawURL, "token", []string{"sensor.room"}); err != nil {
			t.Fatalf("rejected private origin %q: %v", rawURL, err)
		}
	}
}

func TestReadStateUsesOnlyAllowedGETAndNormalizesSelectedFields(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Method != http.MethodGet || r.URL.EscapedPath() != "/api/states/sensor.kitchen_temperature" || r.URL.RawQuery != "" {
			t.Fatalf("request = %s %s?%s", r.Method, r.URL.EscapedPath(), r.URL.RawQuery)
		}
		if r.Header.Get("Authorization") != "Bearer secret-token" || r.Header.Get("Accept") != "application/json" {
			t.Fatalf("headers = %#v", r.Header)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(validStateJSON))
	}))
	defer server.Close()
	client, err := NewClient(server.URL, "secret-token", []string{"sensor.kitchen_temperature", "switch.lamp"})
	if err != nil {
		t.Fatal(err)
	}
	state, err := client.ReadState(context.Background(), "sensor.kitchen_temperature")
	if err != nil {
		t.Fatal(err)
	}
	if state.EntityID != "sensor.kitchen_temperature" || state.State != "21.4" || state.FriendlyName != "Kitchen temperature" || state.UnitOfMeasurement != "°C" || !state.LastChanged.Equal(time.Date(2026, 11, 16, 3, 0, 0, 0, time.UTC)) {
		t.Fatalf("normalized state = %#v", state)
	}
	encoded, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "private_value") || strings.Contains(string(encoded), "do not expose") {
		t.Fatalf("raw attributes leaked: %s", encoded)
	}
	if got := client.AllowedEntityIDs(); len(got) != 2 || got[0] != "sensor.kitchen_temperature" || got[1] != "switch.lamp" {
		t.Fatalf("allowlist = %#v", got)
	}
	if _, err := client.ReadState(context.Background(), "sensor.other_room"); !errors.Is(err, ErrUnavailable) || calls != 1 {
		t.Fatalf("disallowed entity err=%v calls=%d", err, calls)
	}
}

func TestReadStateRejectsRedirectAndDoesNotFollowIt(t *testing.T) {
	redirectCalls := 0
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { redirectCalls++ }))
	defer target.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret-token" {
			t.Fatalf("authorization header missing")
		}
		http.Redirect(w, r, target.URL+"/collect", http.StatusFound)
	}))
	defer server.Close()
	client, err := NewClient(server.URL, "secret-token", []string{"sensor.room"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.ReadState(context.Background(), "sensor.room"); !errors.Is(err, ErrUnavailable) || redirectCalls != 0 {
		t.Fatalf("redirect result err=%v target calls=%d", err, redirectCalls)
	}
}

func TestReadStateRejectsMalformedAndOversizedResponses(t *testing.T) {
	for _, body := range []string{
		`{"entity_id":"sensor.room","state":"on","last_changed":"not-a-time"}`,
		`{"entity_id":"sensor.room","entity_id":"sensor.other","state":"on","last_changed":"2026-11-16T03:00:00Z"}`,
		`{"entity_id":"sensor.other","state":"on","last_changed":"2026-11-16T03:00:00Z"}`,
		`{"entity_id":"sensor.room","state":"` + strings.Repeat("x", maxStateText+1) + `","last_changed":"2026-11-16T03:00:00Z"}`,
		`{"entity_id":"sensor.room","state":"` + strings.Repeat("x", maxStateBytes) + `"}`,
	} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) }))
		client, err := NewClient(server.URL, "token", []string{"sensor.room"})
		if err != nil {
			server.Close()
			t.Fatal(err)
		}
		if _, err := client.ReadState(context.Background(), "sensor.room"); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("accepted malformed/oversized response (%d bytes): %v", len(body), err)
		}
		server.Close()
	}
}

func TestReadStateIgnoresEnvironmentProxies(t *testing.T) {
	proxyCalls := 0
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		proxyCalls++
		_, _ = w.Write([]byte(validStateJSON))
	}))
	defer proxy.Close()
	t.Setenv("HTTP_PROXY", proxy.URL)
	t.Setenv("http_proxy", proxy.URL)
	t.Setenv("ALL_PROXY", proxy.URL)
	t.Setenv("all_proxy", proxy.URL)
	t.Setenv("HTTPS_PROXY", proxy.URL)
	t.Setenv("https_proxy", proxy.URL)
	direct := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(validStateJSON)) }))
	defer direct.Close()
	client, err := NewClient(direct.URL, "token", []string{"sensor.kitchen_temperature"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.ReadState(context.Background(), "sensor.kitchen_temperature"); err != nil || proxyCalls != 0 {
		t.Fatalf("direct result err=%v proxy calls=%d", err, proxyCalls)
	}
}

func TestReadStateRejectsUpstreamErrorsWithoutExposingBody(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("token=secret database details"))
	}))
	defer server.Close()
	client, err := NewClient(server.URL, "token", []string{"sensor.room"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.ReadState(context.Background(), "sensor.room")
	if !errors.Is(err, ErrUnavailable) || strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "database") {
		t.Fatalf("unsafe upstream error = %v", err)
	}
}

func TestNewClientWithControlRequiresSeparateLightSwitchAllowlist(t *testing.T) {
	for _, control := range []ControlConfig{
		{Token: "", EntityIDs: []string{"light.room"}},
		{Token: "control", EntityIDs: nil},
		{Token: "read", EntityIDs: []string{"light.room"}},
		{Token: "control", EntityIDs: []string{"sensor.room"}},
		{Token: "control", EntityIDs: []string{"light.room", "light.room"}},
		{Token: "control", EntityIDs: []string{"light.room", "switch.bad?query"}},
	} {
		if _, err := NewClientWithControl("http://127.0.0.1:8123", "read", []string{"sensor.room"}, control); err == nil {
			t.Fatalf("accepted unsafe control config %#v", control)
		}
	}
	readOnly, err := NewClient("http://127.0.0.1:8123", "read", []string{"sensor.room"})
	if err != nil {
		t.Fatal(err)
	}
	if err := readOnly.ControlEntity(context.Background(), "light.room", "turn_on"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("read-only client accepted control: %v", err)
	}
}

func TestControlEntityPostsOnlyFixedIdempotentServiceAndMinimalBody(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Method != http.MethodPost || r.URL.EscapedPath() != "/api/services/light/turn_on" || r.URL.RawQuery != "" {
			t.Fatalf("control request = %s %s?%s", r.Method, r.URL.EscapedPath(), r.URL.RawQuery)
		}
		if r.Header.Get("Authorization") != "Bearer separate-control-token" || r.Header.Get("Content-Type") != "application/json" {
			t.Fatalf("control headers = %#v", r.Header)
		}
		body, err := io.ReadAll(r.Body)
		if err != nil || string(body) != `{"entity_id":"light.kitchen"}` {
			t.Fatalf("control body=%s err=%v", body, err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"entity_id":"light.kitchen","attributes":{"secret":"must not escape"}}]`))
	}))
	defer server.Close()
	client, err := NewClientWithControl(server.URL, "read-token", []string{"sensor.room"}, ControlConfig{
		Token: "separate-control-token", EntityIDs: []string{"switch.plug", "light.kitchen"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.ControlEntity(context.Background(), "light.kitchen", "turn_on"); err != nil {
		t.Fatal(err)
	}
	if got := client.AllowedControlEntityIDs(); len(got) != 2 || got[0] != "light.kitchen" || got[1] != "switch.plug" {
		t.Fatalf("control entity allowlist = %#v", got)
	}
	for _, request := range []struct{ entity, service string }{
		{"light.other", "turn_on"}, {"sensor.room", "turn_off"}, {"switch.plug", "toggle"},
	} {
		if err := client.ControlEntity(context.Background(), request.entity, request.service); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("accepted control request %#v: %v", request, err)
		}
	}
	if calls != 1 {
		t.Fatalf("unsafe requests reached Home Assistant: %d calls", calls)
	}
}

func TestControlEntityDoesNotFollowRedirectsOrReadOversizedResponse(t *testing.T) {
	targetCalls := 0
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { targetCalls++ }))
	defer target.Close()
	for _, handler := range []http.HandlerFunc{
		func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target.URL, http.StatusFound) },
		func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(strings.Repeat("x", maxControlBody+1)))
		},
	} {
		server := httptest.NewServer(handler)
		client, err := NewClientWithControl(server.URL, "read", []string{"sensor.room"}, ControlConfig{Token: "control", EntityIDs: []string{"light.room"}})
		if err != nil {
			server.Close()
			t.Fatal(err)
		}
		if err := client.ControlEntity(context.Background(), "light.room", "turn_off"); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("accepted redirect/oversized control response: %v", err)
		}
		server.Close()
	}
	if targetCalls != 0 {
		t.Fatalf("control redirect was followed: %d calls", targetCalls)
	}
}
