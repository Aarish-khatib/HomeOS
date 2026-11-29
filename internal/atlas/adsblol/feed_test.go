package adsblol

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type doerFunc func(*http.Request) (*http.Response, error)

func (f doerFunc) Do(request *http.Request) (*http.Response, error) { return f(request) }

func TestQueryValidatesFixedAreaBounds(t *testing.T) {
	for _, query := range []Query{
		{Latitude: 91, Longitude: 0, RadiusNM: 10},
		{Latitude: 0, Longitude: 181, RadiusNM: 10},
		{Latitude: 0, Longitude: 0, RadiusNM: 0},
		{Latitude: 0, Longitude: 0, RadiusNM: 251},
	} {
		if err := query.Validate(); err == nil {
			t.Fatalf("Validate() accepted %#v", query)
		}
	}
	got, err := BuildURL(Query{Latitude: 12.5, Longitude: 77.6, RadiusNM: 25})
	if err != nil || got != "https://api.adsb.lol/v2/lat/12.5/lon/77.6/dist/25" {
		t.Fatalf("BuildURL() = %q, %v", got, err)
	}
}

func TestParseSnapshotNormalizesLatestPositionsAndFiltersProtectedAircraft(t *testing.T) {
	now := time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)
	body := fmt.Sprintf(`{"ctime":%d,"total":3,"ac":[
		{"hex":"ABC123","lat":12.9,"lon":77.5,"seen_pos":12,"rc":80,"dbFlags":0},
		{"hex":"DEF456","lat":13,"lon":78,"seen_pos":3,"dbFlags":4},
		{"hex":"123ABC","lat":13.1,"lon":78.1,"seen_pos":4,"dbFlags":8}
	]}`, now.Add(-2*time.Second).UnixMilli())
	snapshot, err := ParseSnapshot([]byte(body), now)
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Observations) != 1 {
		t.Fatalf("observations = %d, want only the unflagged aircraft", len(snapshot.Observations))
	}
	item := snapshot.Observations[0]
	if item.ID != "adsblol:aircraft:abc123" || item.Subject.ID != "icao:abc123" || item.Source.License != "Open Database License (ODbL) 1.0" {
		t.Fatalf("normalized identity/license = %#v", item)
	}
	if item.Location == nil || item.Location.AccuracyMetres == nil || *item.Location.AccuracyMetres != 80 || item.ObservedFrom != now.Add(-14*time.Second) {
		t.Fatalf("normalized position = %#v observed=%s", item.Location, item.ObservedFrom)
	}
	if item.Status.Freshness != "current" || item.ValidUntil == nil || !item.ValidUntil.Equal(item.ObservedFrom.Add(currentPositionAge)) {
		t.Fatalf("freshness/expiry = %#v %#v", item.Status, item.ValidUntil)
	}
}

func TestParseSnapshotRejectsMalformedOrOversizedData(t *testing.T) {
	now := time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)
	valid := func(ac string, total int, ctime time.Time) []byte {
		return []byte(fmt.Sprintf(`{"ctime":%d,"total":%d,"ac":%s}`, ctime.UnixMilli(), total, ac))
	}
	tests := []struct {
		name string
		data []byte
	}{
		{name: "bad JSON", data: []byte(`{"ac":]`)},
		{name: "count mismatch", data: valid(`[{}]`, 2, now)},
		{name: "duplicate address", data: valid(`[{"hex":"abc123","lat":1,"lon":2,"seen_pos":1},{"hex":"ABC123","lat":2,"lon":3,"seen_pos":1}]`, 2, now)},
		{name: "invalid coordinate", data: valid(`[{"hex":"abc123","lat":91,"lon":2,"seen_pos":1}]`, 1, now)},
		{name: "invalid address", data: valid(`[{"hex":"../bad","lat":1,"lon":2,"seen_pos":1}]`, 1, now)},
		{name: "old cache", data: valid(`[]`, 0, now.Add(-maximumCacheAge-time.Second))},
		{name: "future cache", data: valid(`[]`, 0, now.Add(maximumFutureSkew+time.Second))},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseSnapshot(tc.data, now); err == nil {
				t.Fatal("ParseSnapshot() accepted invalid response")
			}
		})
	}
	if _, err := ParseSnapshot([]byte(strings.Repeat("x", maxResponseBytes+1)), now); err == nil {
		t.Fatal("ParseSnapshot() accepted an oversized body")
	}
}

func TestClientUsesOnlyFixedOriginAndRejectsRedirects(t *testing.T) {
	now := time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)
	query := Query{Latitude: 12.5, Longitude: 77.6, RadiusNM: 25}
	var requested string
	client := Client{now: func() time.Time { return now }, httpDoer: doerFunc(func(request *http.Request) (*http.Response, error) {
		requested = request.URL.String()
		if request.Method != http.MethodGet || request.Header.Get("Accept") != "application/json" || request.Header.Get("User-Agent") == "" {
			t.Fatalf("unexpected request: %s %#v", request.Method, request.Header)
		}
		response := responseFor(request, http.StatusOK, fmt.Sprintf(`{"ctime":%d,"total":0,"ac":[]}`, now.UnixMilli()))
		return response, nil
	})}
	if _, err := client.FetchSnapshot(context.Background(), query); err != nil {
		t.Fatal(err)
	}
	if requested != "https://api.adsb.lol/v2/lat/12.5/lon/77.6/dist/25" {
		t.Fatalf("request URL = %q", requested)
	}
	client.httpDoer = doerFunc(func(request *http.Request) (*http.Response, error) {
		response := responseFor(request, http.StatusFound, "redirect")
		response.Request, _ = http.NewRequest(http.MethodGet, "https://attacker.invalid/", nil)
		return response, nil
	})
	if _, err := client.FetchSnapshot(context.Background(), query); err == nil {
		t.Fatal("FetchSnapshot followed or accepted a redirect")
	}
}

func TestClientSanitizesNetworkAndRateLimitErrors(t *testing.T) {
	now := time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)
	query := Query{Latitude: 12.5, Longitude: 77.6, RadiusNM: 25}
	secretURL, _ := BuildURL(query)
	client := Client{now: func() time.Time { return now }, httpDoer: doerFunc(func(*http.Request) (*http.Response, error) {
		return nil, fmt.Errorf("dial failed for %s", secretURL)
	})}
	if _, err := client.FetchSnapshot(context.Background(), query); err == nil || strings.Contains(err.Error(), secretURL) || strings.Contains(err.Error(), "12.5") {
		t.Fatalf("network error leaked query location: %v", err)
	}
	client.httpDoer = doerFunc(func(request *http.Request) (*http.Response, error) {
		response := responseFor(request, http.StatusTooManyRequests, `{"detail":"secret body"}`)
		response.Header.Set("Retry-After", "600")
		return response, nil
	})
	_, err := client.FetchSnapshot(context.Background(), query)
	var limited *RateLimitError
	if !errors.As(err, &limited) || limited.RetryAfter != 10*time.Minute || strings.Contains(err.Error(), "secret body") {
		t.Fatalf("rate limit error = %v (%#v)", err, limited)
	}
}

func responseFor(request *http.Request, status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"application/json"}},
		Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body)), Request: request}
}
