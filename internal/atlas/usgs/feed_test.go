package usgs

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type fakeDoer func(*http.Request) (*http.Response, error)

func (f fakeDoer) Do(request *http.Request) (*http.Response, error) { return f(request) }

func TestParseNormalizesDeterministicSourceReportedEvents(t *testing.T) {
	now := time.Date(2026, time.November, 14, 12, 0, 0, 0, time.UTC)
	empty, err := Parse(makeFeed(t, now), now)
	if err != nil || len(empty) != 0 {
		t.Fatalf("empty valid feed = %#v, %v", empty, err)
	}
	data := makeFeed(t, now, testFeature("us7000zeta", now.Add(-time.Hour), 20, -155), testFeature("us7000alpha", now.Add(-time.Minute), 37, -122))
	observations, err := Parse(data, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(observations) != 2 || observations[0].ID != "usgs:earthquake:us7000alpha" || observations[1].ID != "usgs:earthquake:us7000zeta" {
		t.Fatalf("observations are not sorted by stable ID: %#v", observations)
	}
	observation := observations[0]
	if observation.SchemaVersion != 2 || observation.Location == nil || observation.Location.AccuracyMetres != nil {
		t.Fatalf("location precision must remain explicitly unknown: %#v", observation.Location)
	}
	if observation.Uncertainty.TimeSeconds != nil || observation.Uncertainty.LocationMetres != nil || !strings.Contains(observation.Uncertainty.Note, "no numeric") {
		t.Fatalf("unknown uncertainty not represented honestly: %#v", observation.Uncertainty)
	}
	if observation.Status.Freshness != "current" || observation.Status.Availability != "online" {
		t.Fatalf("feed freshness = %#v", observation.Status)
	}
	if observation.Source.ID != "usgs-earthquakes" || observation.Source.AttributionURL != attributionURL || observation.Source.TermsURL != termsURL {
		t.Fatalf("source attribution is incomplete: %#v", observation.Source)
	}
	if observation.ObservedFrom != now.Add(-time.Minute) || observation.ObservedTo != observation.ObservedFrom || observation.RetrievedAt != now {
		t.Fatalf("event and retrieval timestamps were mixed: %#v", observation)
	}
}

func TestParseMarksStaleAndUnknownFeedGeneration(t *testing.T) {
	now := time.Date(2026, time.November, 14, 12, 0, 0, 0, time.UTC)
	stale, err := Parse(makeFeedGenerated(t, now.Add(-freshnessWindow-time.Second), testFeature("stale", now.Add(-time.Minute), 1, 2)), now)
	if err != nil || stale[0].Status.Freshness != "stale" {
		t.Fatalf("stale feed result = %#v, %v", stale, err)
	}
	unknown, err := Parse(makeFeedGenerated(t, time.Time{}, testFeature("unknown", now.Add(-time.Minute), 1, 2)), now)
	if err != nil || unknown[0].Status.Freshness != "unknown" {
		t.Fatalf("unknown feed generation result = %#v, %v", unknown, err)
	}
	future, err := Parse(makeFeedGenerated(t, now.Add(maximumFutureSkew+time.Second), testFeature("future", now.Add(-time.Minute), 1, 2)), now)
	if err != nil || future[0].Status.Freshness != "unknown" {
		t.Fatalf("future feed generation result = %#v, %v", future, err)
	}
}

func TestParseRejectsDuplicateIDsKeysAndMalformedFeaturesWithoutPartialResults(t *testing.T) {
	now := time.Date(2026, time.November, 14, 12, 0, 0, 0, time.UTC)
	valid := testFeature("repeat", now.Add(-time.Minute), 1, 2)
	if observations, err := Parse(makeFeed(t, now, valid, valid), now); err == nil || observations != nil {
		t.Fatalf("duplicate feature IDs produced a partial snapshot: %#v, %v", observations, err)
	}
	data := makeFeed(t, now, valid)
	data = []byte(strings.Replace(string(data), `"type":"FeatureCollection"`, `"type":"FeatureCollection","type":"FeatureCollection"`, 1))
	if observations, err := Parse(data, now); err == nil || observations != nil {
		t.Fatalf("duplicate JSON key produced a partial snapshot: %#v, %v", observations, err)
	}
	malformed := testFeature("bad", now.Add(-time.Minute), 1, 2)
	malformed.Properties.URL = "https://attacker.example/earthquakes/eventpage/bad"
	if observations, err := Parse(makeFeed(t, now, valid, malformed), now); err == nil || observations != nil {
		t.Fatalf("malformed feature produced a partial snapshot: %#v, %v", observations, err)
	}
}

func TestParseRequiresConsistentUSGSMetadata(t *testing.T) {
	now := time.Date(2026, time.November, 14, 12, 0, 0, 0, time.UTC)
	valid := testFeature("metadata", now.Add(-time.Minute), 1, 2)
	for _, edit := range []func(*feedDocument){
		func(document *feedDocument) { document.Metadata.Count++ },
		func(document *feedDocument) { document.Metadata.Status = http.StatusInternalServerError },
	} {
		document := feedDocument{Type: "FeatureCollection", Features: []feedFeature{valid}}
		document.Metadata.Count = 1
		document.Metadata.Status = http.StatusOK
		edit(&document)
		data, err := json.Marshal(document)
		if err != nil {
			t.Fatal(err)
		}
		if observations, err := Parse(data, now); err == nil || observations != nil {
			t.Fatalf("inconsistent feed metadata accepted: %#v, %v", observations, err)
		}
	}
}

func TestParseRejectsInvalidCoordinatesAndTimestamps(t *testing.T) {
	now := time.Date(2026, time.November, 14, 12, 0, 0, 0, time.UTC)
	data := strings.Replace(string(makeFeed(t, now, testFeature("bad-coordinate", now.Add(-time.Minute), 1, 2))), `"coordinates":[2,1,10]`, `"coordinates":[null,1,10]`, 1)
	if observations, err := Parse([]byte(data), now); err == nil || observations != nil {
		t.Fatalf("null longitude was accepted: %#v, %v", observations, err)
	}
	future := testFeature("future-event", now.Add(time.Hour), 1, 2)
	future.Properties.Time = 9999999999999
	if observations, err := Parse(makeFeed(t, now, future), now); err == nil || observations != nil {
		t.Fatalf("unreasonable future timestamp was accepted: %#v, %v", observations, err)
	}
}

func TestParseEnforcesBodyAndFeatureLimits(t *testing.T) {
	now := time.Date(2026, time.November, 14, 12, 0, 0, 0, time.UTC)
	if observations, err := Parse(make([]byte, maxResponseBytes+1), now); err == nil || observations != nil {
		t.Fatalf("oversized body accepted: %d observations, %v", len(observations), err)
	}
	features := make([]feedFeature, maxFeatures+1)
	data, err := json.Marshal(feedDocument{Type: "FeatureCollection", Features: features})
	if err != nil {
		t.Fatal(err)
	}
	if observations, err := Parse(data, now); err == nil || observations != nil {
		t.Fatalf("excess feature count accepted: %d observations, %v", len(observations), err)
	}
}

func TestFetchEnforcesFixedHTTPSResponseAndBounds(t *testing.T) {
	now := time.Date(2026, time.November, 14, 12, 0, 0, 0, time.UTC)
	body := makeFeed(t, now, testFeature("http", now.Add(-time.Minute), 1, 2))
	tests := []struct {
		name   string
		status int
		url    string
		type_  string
		body   string
	}{
		{name: "valid", status: http.StatusOK, url: FeedURL, type_: "application/geo+json", body: string(body)},
		{name: "redirect", status: http.StatusFound, url: FeedURL, type_: "text/html", body: "redirect"},
		{name: "wrong final endpoint", status: http.StatusOK, url: "https://example.test/feed", type_: "application/json", body: string(body)},
		{name: "wrong content type", status: http.StatusOK, url: FeedURL, type_: "text/html", body: string(body)},
		{name: "oversized body", status: http.StatusOK, url: FeedURL, type_: "application/json", body: strings.Repeat("x", maxResponseBytes+1)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := Client{now: func() time.Time { return now }, httpDoer: fakeDoer(func(request *http.Request) (*http.Response, error) {
				if request.URL.String() != FeedURL || request.Method != http.MethodGet || request.Header.Get("Cookie") != "" || request.URL.RawQuery != "" {
					t.Fatalf("unsafe request constructed: %#v", request)
				}
				responseURL, _ := http.NewRequest(http.MethodGet, test.url, nil)
				contentLength := int64(len(test.body))
				if test.name == "oversized body" {
					contentLength = -1
				}
				return &http.Response{StatusCode: test.status, Header: http.Header{"Content-Type": []string{test.type_}}, Body: io.NopCloser(strings.NewReader(test.body)), ContentLength: contentLength, Request: responseURL}, nil
			})}
			observations, err := client.Fetch(context.Background())
			if test.name == "valid" {
				if err != nil || len(observations) != 1 {
					t.Fatalf("valid feed = %d observations, %v", len(observations), err)
				}
			} else if err == nil || observations != nil {
				t.Fatalf("invalid HTTP response returned a snapshot: %d observations, %v", len(observations), err)
			}
		})
	}
}

func TestNewClientUsesTimeoutAndRefusesRedirects(t *testing.T) {
	client := NewClient()
	httpClient, ok := client.httpDoer.(*http.Client)
	if !ok || httpClient.Timeout != requestTimeout || httpClient.CheckRedirect == nil || httpClient.Transport.(*http.Transport).Proxy != nil {
		t.Fatalf("default HTTP client is not bounded: %#v", client.httpDoer)
	}
	if err := httpClient.CheckRedirect(&http.Request{}, nil); err == nil {
		t.Fatal("default HTTP client accepted a redirect")
	}
}

func TestFetchPropagatesCancellationAndTransportErrors(t *testing.T) {
	now := time.Now().UTC()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	client := Client{now: func() time.Time { return now }, httpDoer: fakeDoer(func(request *http.Request) (*http.Response, error) {
		return nil, request.Context().Err()
	})}
	if observations, err := client.Fetch(ctx); err == nil || observations != nil {
		t.Fatalf("cancelled fetch returned a snapshot: %d observations, %v", len(observations), err)
	}
	client.httpDoer = fakeDoer(func(*http.Request) (*http.Response, error) { return nil, fmt.Errorf("connection failed") })
	if observations, err := client.Fetch(context.Background()); err == nil || observations != nil {
		t.Fatalf("transport failure returned a snapshot: %d observations, %v", len(observations), err)
	}
}

func makeFeed(t *testing.T, now time.Time, features ...feedFeature) []byte {
	t.Helper()
	return makeFeedGenerated(t, now, features...)
}

func makeFeedGenerated(t *testing.T, generatedAt time.Time, features ...feedFeature) []byte {
	t.Helper()
	document := feedDocument{Type: "FeatureCollection", Features: features}
	document.Metadata.Count = len(features)
	document.Metadata.Status = http.StatusOK
	if !generatedAt.IsZero() {
		document.Metadata.Generated = generatedAt.UnixMilli()
	}
	data, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func testFeature(id string, eventAt time.Time, latitude, longitude float64) feedFeature {
	return feedFeature{
		Type: "Feature", ID: id,
		Properties: struct {
			Title string `json:"title"`
			Time  int64  `json:"time"`
			URL   string `json:"url"`
		}{Title: "M 2.5 - Test event", Time: eventAt.UnixMilli(), URL: "https://earthquake.usgs.gov/earthquakes/eventpage/" + id},
		Geometry: struct {
			Type        string            `json:"type"`
			Coordinates []json.RawMessage `json:"coordinates"`
		}{Type: "Point", Coordinates: []json.RawMessage{json.RawMessage(fmt.Sprint(longitude)), json.RawMessage(fmt.Sprint(latitude)), json.RawMessage("10")}},
	}
}
