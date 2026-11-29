// Package usgs normalizes the fixed USGS earthquake GeoJSON summary feed into
// HomeOS evidence records. It does not persist data or expose an API.
package usgs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"homeos/internal/atlas/evidence"
	"homeos/internal/manifest"
)

const (
	FeedURL           = "https://earthquake.usgs.gov/earthquakes/feed/v1.0/summary/2.5_day.geojson"
	attributionURL    = "https://www.usgs.gov/information-policies-and-instructions/acknowledging-or-crediting-usgs"
	termsURL          = "https://www.usgs.gov/information-policies-and-instructions/copyrights-and-credits"
	maxResponseBytes  = 8 << 20
	maxFeatures       = 5_000
	requestTimeout    = 8 * time.Second
	freshnessWindow   = 3 * time.Minute
	maximumFutureSkew = 30 * time.Second
	uncertaintyNote   = "USGS summary coordinates and event time are source-reported; the feed provides no numeric horizontal or timing error radius."
)

type HTTPDoer interface {
	Do(*http.Request) (*http.Response, error)
}

// Client can only retrieve the documented USGS summary feed. Its dependencies
// are private so callers cannot substitute a URL, credentials, or redirect policy.
type Client struct {
	httpDoer HTTPDoer
	now      func() time.Time
}

type FeedSnapshot struct {
	Observations []evidence.Observation
	GeneratedAt  time.Time
	RetrievedAt  time.Time
	Freshness    string
}

func NewClient() Client {
	return Client{
		httpDoer: &http.Client{Timeout: requestTimeout, Transport: &http.Transport{Proxy: nil},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		now: time.Now,
	}
}

// Fetch retrieves one all-or-error snapshot. The fixed request has no cookies,
// credentials, query parameters, caller-supplied headers, or redirect support.
func (c Client) Fetch(ctx context.Context) ([]evidence.Observation, error) {
	snapshot, err := c.FetchSnapshot(ctx)
	return snapshot.Observations, err
}

// FetchSnapshot retains source-generation metadata even for a valid empty feed.
func (c Client) FetchSnapshot(ctx context.Context) (FeedSnapshot, error) {
	doer := c.httpDoer
	if doer == nil {
		doer = NewClient().httpDoer
	}
	clock := c.now
	if clock == nil {
		clock = time.Now
	}
	now := clock().UTC()
	if now.IsZero() {
		return FeedSnapshot{}, errors.New("USGS fetch clock returned an invalid time")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, FeedURL, nil)
	if err != nil {
		return FeedSnapshot{}, fmt.Errorf("build USGS feed request: %w", err)
	}
	request.Header.Set("Accept", "application/geo+json, application/json")
	response, err := doer.Do(request)
	if err != nil {
		return FeedSnapshot{}, fmt.Errorf("fetch USGS earthquake feed: %w", err)
	}
	if response == nil || response.Body == nil {
		return FeedSnapshot{}, errors.New("USGS feed returned an empty HTTP response")
	}
	defer response.Body.Close()
	if response.Request == nil || response.Request.URL == nil || response.Request.URL.String() != FeedURL {
		return FeedSnapshot{}, errors.New("USGS feed response did not come from the fixed HTTPS endpoint")
	}
	if response.StatusCode != http.StatusOK {
		return FeedSnapshot{}, fmt.Errorf("USGS feed returned HTTP status %d", response.StatusCode)
	}
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/geo+json" && mediaType != "application/json" {
		return FeedSnapshot{}, errors.New("USGS feed response has an unsupported content type")
	}
	if response.ContentLength > maxResponseBytes {
		return FeedSnapshot{}, errors.New("USGS feed response exceeds the 8 MiB limit")
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
	if err != nil {
		return FeedSnapshot{}, fmt.Errorf("read USGS feed response: %w", err)
	}
	if len(data) > maxResponseBytes {
		return FeedSnapshot{}, errors.New("USGS feed response exceeds the 8 MiB limit")
	}
	return ParseSnapshot(data, now)
}

type feedDocument struct {
	Type     string `json:"type"`
	Metadata struct {
		Generated int64 `json:"generated"`
		Count     int   `json:"count"`
		Status    int   `json:"status"`
	} `json:"metadata"`
	Features []feedFeature `json:"features"`
}

type feedFeature struct {
	Type       string `json:"type"`
	ID         string `json:"id"`
	Properties struct {
		Title string `json:"title"`
		Time  int64  `json:"time"`
		URL   string `json:"url"`
	} `json:"properties"`
	Geometry struct {
		Type        string            `json:"type"`
		Coordinates []json.RawMessage `json:"coordinates"`
	} `json:"geometry"`
}

// Parse converts one complete USGS summary response into deterministic evidence.
func Parse(data []byte, now time.Time) ([]evidence.Observation, error) {
	snapshot, err := ParseSnapshot(data, now)
	return snapshot.Observations, err
}

func ParseSnapshot(data []byte, now time.Time) (FeedSnapshot, error) {
	if len(data) == 0 || len(data) > maxResponseBytes {
		return FeedSnapshot{}, errors.New("USGS feed body must be between 1 byte and 8 MiB")
	}
	if now.IsZero() {
		return FeedSnapshot{}, errors.New("USGS normalization time is required")
	}
	if err := manifest.ValidateJSON(data); err != nil {
		return FeedSnapshot{}, fmt.Errorf("USGS feed JSON is invalid: %w", err)
	}
	var document feedDocument
	if err := json.Unmarshal(data, &document); err != nil {
		return FeedSnapshot{}, fmt.Errorf("decode USGS feed: %w", err)
	}
	if document.Type != "FeatureCollection" || document.Metadata.Status != http.StatusOK || document.Metadata.Count != len(document.Features) || len(document.Features) > maxFeatures {
		return FeedSnapshot{}, errors.New("USGS feed type or feature count is invalid")
	}
	generatedAt, generationKnown := timestampMillis(document.Metadata.Generated)
	freshness := feedFreshness(now.UTC(), generatedAt, generationKnown)
	observations := make([]evidence.Observation, 0, len(document.Features))
	seenIDs := make(map[string]struct{}, len(document.Features))
	for index, feature := range document.Features {
		observation, err := normalizeFeature(feature, now.UTC(), freshness)
		if err != nil {
			return FeedSnapshot{}, fmt.Errorf("normalize USGS feature %d: %w", index, err)
		}
		if _, exists := seenIDs[observation.ID]; exists {
			return FeedSnapshot{}, fmt.Errorf("USGS feed contains duplicate event ID %q", observation.ID)
		}
		seenIDs[observation.ID] = struct{}{}
		observations = append(observations, observation)
	}
	sort.Slice(observations, func(i, j int) bool { return observations[i].ID < observations[j].ID })
	return FeedSnapshot{Observations: observations, GeneratedAt: generatedAt, RetrievedAt: now.UTC(), Freshness: freshness}, nil
}

func normalizeFeature(feature feedFeature, retrievedAt time.Time, freshness string) (evidence.Observation, error) {
	if feature.Type != "Feature" || feature.Geometry.Type != "Point" || len(feature.Geometry.Coordinates) < 2 || len(feature.Geometry.Coordinates) > 3 {
		return evidence.Observation{}, errors.New("feature type or point coordinates are invalid")
	}
	if feature.ID == "" || len(feature.ID) > 80 || strings.TrimSpace(feature.ID) != feature.ID {
		return evidence.Observation{}, errors.New("feature ID is empty or invalid")
	}
	eventAt, ok := timestampMillis(feature.Properties.Time)
	if !ok || eventAt.After(retrievedAt.Add(maximumFutureSkew)) {
		return evidence.Observation{}, errors.New("event timestamp is missing or unreasonably far in the future")
	}
	latitude, err := jsonNumber(feature.Geometry.Coordinates[1])
	if err != nil {
		return evidence.Observation{}, errors.New("latitude is not a finite number")
	}
	longitude, err := jsonNumber(feature.Geometry.Coordinates[0])
	if err != nil {
		return evidence.Observation{}, errors.New("longitude is not a finite number")
	}
	if err := validateEventURL(feature.Properties.URL); err != nil {
		return evidence.Observation{}, err
	}
	claim := feature.Properties.Title
	if strings.TrimSpace(claim) == "" {
		claim = "USGS reports earthquake event " + feature.ID
	}
	sourceID := "usgs:" + feature.ID
	observation := evidence.Observation{
		SchemaVersion: evidence.SchemaVersion,
		ID:            "usgs:earthquake:" + feature.ID,
		Subject:       evidence.Subject{Kind: "natural-hazard", ID: sourceID},
		Claim:         claim,
		Source: evidence.Source{
			ID: "usgs-earthquakes", Name: "USGS Earthquake Hazards Program",
			URL: FeedURL, AttributionURL: attributionURL, TermsURL: termsURL,
			License: "USGS public-domain information; verify third-party material",
		},
		ObservedFrom: eventAt, ObservedTo: eventAt, RetrievedAt: retrievedAt,
		Location:    &evidence.Location{Latitude: latitude, Longitude: longitude},
		Confidence:  evidence.Confidence{Score: 1, Basis: "source-reported"},
		Uncertainty: evidence.Uncertainty{Note: uncertaintyNote},
		Status:      evidence.Status{Availability: "online", Freshness: freshness, CheckedAt: retrievedAt},
		Provenance: evidence.Provenance{Steps: []evidence.ProvenanceStep{
			{Operation: "source-record"},
			{Operation: "normalized", InputEvidenceIDs: []string{sourceID}},
		}},
	}
	if err := observation.Validate(); err != nil {
		return evidence.Observation{}, fmt.Errorf("normalized evidence failed validation: %w", err)
	}
	return observation, nil
}

func timestampMillis(value int64) (time.Time, bool) {
	if value <= 0 {
		return time.Time{}, false
	}
	result := time.UnixMilli(value).UTC()
	if result.Year() < 1900 || result.Year() > 9999 {
		return time.Time{}, false
	}
	return result, true
}

func feedFreshness(now, generatedAt time.Time, known bool) string {
	if !known || generatedAt.After(now.Add(maximumFutureSkew)) {
		return "unknown"
	}
	return evidence.AssessFreshness(now, generatedAt, nil, freshnessWindow)
}

func jsonNumber(raw json.RawMessage) (float64, error) {
	var value float64
	if len(raw) == 0 || string(raw) == "null" {
		return 0, errors.New("coordinate is absent")
	}
	if err := json.Unmarshal(raw, &value); err != nil {
		return 0, err
	}
	return value, nil
}

func validateEventURL(raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Host != "earthquake.usgs.gov" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || !strings.HasPrefix(parsed.Path, "/earthquakes/eventpage/") {
		return errors.New("USGS event URL is not a safe earthquake event-page link")
	}
	return nil
}
