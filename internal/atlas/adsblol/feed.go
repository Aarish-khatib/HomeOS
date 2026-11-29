// Package adsblol retrieves bounded, current-area ADS-B positions from the
// fixed ADSB.lol API and normalizes them into HomeOS evidence records.
package adsblol

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"homeos/internal/atlas/evidence"
	"homeos/internal/manifest"
)

const (
	Endpoint           = "https://api.adsb.lol/v2/lat/"
	SourceID           = "adsblol-aircraft"
	AttributionURL     = "https://adsb.lol/"
	TermsURL           = "https://opendatacommons.org/licenses/odbl/1-0/"
	maxResponseBytes   = 4 << 20
	maxAircraft        = 1_000
	requestTimeout     = 8 * time.Second
	maximumCacheAge    = 10 * time.Minute
	maximumPositionAge = 10 * time.Minute
	maximumFutureSkew  = 30 * time.Second
	currentPositionAge = 60 * time.Second
)

type HTTPDoer interface {
	Do(*http.Request) (*http.Response, error)
}

type Query struct {
	Latitude  float64
	Longitude float64
	RadiusNM  int
}

type FeedSnapshot struct {
	CachedAt     time.Time
	Observations []evidence.Observation
}

// Client has a fixed provider origin. Its query can only be selected from
// validated numeric area settings; credentials and response bodies are never
// included in errors.
type Client struct {
	httpDoer HTTPDoer
	now      func() time.Time
}

func NewClient() Client {
	return Client{
		httpDoer: &http.Client{Timeout: requestTimeout, Transport: &http.Transport{Proxy: nil},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		now: time.Now,
	}
}

func (c Client) FetchSnapshot(ctx context.Context, query Query) (FeedSnapshot, error) {
	if err := query.Validate(); err != nil {
		return FeedSnapshot{}, err
	}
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
		return FeedSnapshot{}, errors.New("aircraft feed clock is invalid")
	}
	requestURL, err := BuildURL(query)
	if err != nil {
		return FeedSnapshot{}, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL, nil)
	if err != nil {
		return FeedSnapshot{}, errors.New("could not build the fixed aircraft feed request")
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "HomeOS-Atlas/1.0")
	response, err := doer.Do(request)
	if err != nil {
		return FeedSnapshot{}, errors.New("aircraft feed request failed")
	}
	if response == nil || response.Body == nil {
		return FeedSnapshot{}, errors.New("aircraft feed returned an empty HTTP response")
	}
	defer response.Body.Close()
	if response.Request == nil || response.Request.URL == nil || response.Request.URL.String() != requestURL {
		return FeedSnapshot{}, errors.New("aircraft feed response did not come from the configured fixed endpoint")
	}
	if response.StatusCode == http.StatusTooManyRequests {
		return FeedSnapshot{}, parseRateLimit(response.Header.Get("Retry-After"), now)
	}
	if response.StatusCode != http.StatusOK {
		return FeedSnapshot{}, fmt.Errorf("aircraft feed returned HTTP status %d", response.StatusCode)
	}
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return FeedSnapshot{}, errors.New("aircraft feed response has an unsupported content type")
	}
	if response.ContentLength > maxResponseBytes {
		return FeedSnapshot{}, errors.New("aircraft feed response exceeds the 4 MiB limit")
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
	if err != nil {
		return FeedSnapshot{}, errors.New("aircraft feed response could not be read")
	}
	if len(data) == 0 || len(data) > maxResponseBytes {
		return FeedSnapshot{}, errors.New("aircraft feed response is empty or exceeds the 4 MiB limit")
	}
	return ParseSnapshot(data, now)
}

func (q Query) Validate() error {
	if math.IsNaN(q.Latitude) || math.IsInf(q.Latitude, 0) || q.Latitude < -90 || q.Latitude > 90 ||
		math.IsNaN(q.Longitude) || math.IsInf(q.Longitude, 0) || q.Longitude < -180 || q.Longitude > 180 || q.RadiusNM < 1 || q.RadiusNM > 250 {
		return errors.New("aircraft area query is invalid")
	}
	return nil
}

type response struct {
	Aircraft []aircraft `json:"ac"`
	CacheMS  *int64     `json:"ctime"`
	Total    *int       `json:"total"`
}

type aircraft struct {
	Hex                string   `json:"hex"`
	Latitude           *float64 `json:"lat"`
	Longitude          *float64 `json:"lon"`
	SeenPos            *float64 `json:"seen_pos"`
	ContainmentRadiusM *int     `json:"rc"`
	DBFlags            *int     `json:"dbFlags"`
}

func ParseSnapshot(data []byte, now time.Time) (FeedSnapshot, error) {
	if len(data) == 0 || len(data) > maxResponseBytes {
		return FeedSnapshot{}, errors.New("aircraft feed body must be between 1 byte and 4 MiB")
	}
	if now.IsZero() {
		return FeedSnapshot{}, errors.New("aircraft normalization time is required")
	}
	if err := manifest.ValidateJSON(data); err != nil {
		return FeedSnapshot{}, errors.New("aircraft feed JSON is invalid")
	}
	var document response
	if err := json.Unmarshal(data, &document); err != nil {
		return FeedSnapshot{}, errors.New("aircraft feed envelope is invalid")
	}
	if document.Total == nil || document.CacheMS == nil || document.Aircraft == nil || *document.Total < 0 || *document.Total > maxAircraft || len(document.Aircraft) != *document.Total {
		return FeedSnapshot{}, errors.New("aircraft feed count is inconsistent or exceeds the 1,000-record limit")
	}
	cachedAt := time.UnixMilli(*document.CacheMS).UTC()
	if *document.CacheMS <= 0 || cachedAt.After(now.Add(maximumFutureSkew)) || now.Sub(cachedAt) > maximumCacheAge {
		return FeedSnapshot{}, errors.New("aircraft feed cache timestamp is invalid or too old")
	}
	observations := make([]evidence.Observation, 0, len(document.Aircraft))
	seen := make(map[string]struct{}, len(document.Aircraft))
	for index, item := range document.Aircraft {
		address := strings.ToLower(item.Hex)
		if len(address) != 6 || !isHex(address) {
			return FeedSnapshot{}, fmt.Errorf("aircraft record %d has an invalid transponder address", index)
		}
		if _, exists := seen[address]; exists {
			return FeedSnapshot{}, errors.New("aircraft feed contains duplicate transponder addresses")
		}
		seen[address] = struct{}{}
		if item.DBFlags != nil && *item.DBFlags&(4|8) != 0 { // ADSB.lol flags PIA and LADD.
			continue
		}
		if item.Latitude == nil && item.Longitude == nil {
			continue
		}
		observation, err := normalizeAircraft(item, address, now.UTC(), cachedAt)
		if err != nil {
			return FeedSnapshot{}, fmt.Errorf("aircraft record %d is invalid", index)
		}
		observations = append(observations, observation)
	}
	return FeedSnapshot{CachedAt: cachedAt, Observations: observations}, nil
}

func normalizeAircraft(item aircraft, address string, retrievedAt, cachedAt time.Time) (evidence.Observation, error) {
	if item.Latitude == nil || item.Longitude == nil || item.SeenPos == nil ||
		math.IsNaN(*item.Latitude) || math.IsInf(*item.Latitude, 0) || *item.Latitude < -90 || *item.Latitude > 90 ||
		math.IsNaN(*item.Longitude) || math.IsInf(*item.Longitude, 0) || *item.Longitude < -180 || *item.Longitude > 180 ||
		math.IsNaN(*item.SeenPos) || math.IsInf(*item.SeenPos, 0) || *item.SeenPos < 0 || *item.SeenPos > maximumPositionAge.Seconds() {
		return evidence.Observation{}, errors.New("position, age, or coordinates are invalid")
	}
	positionAt := cachedAt.Add(-time.Duration(*item.SeenPos * float64(time.Second)))
	if positionAt.IsZero() || positionAt.After(retrievedAt.Add(maximumFutureSkew)) {
		return evidence.Observation{}, errors.New("position timestamp is invalid")
	}
	var accuracy *float64
	if item.ContainmentRadiusM != nil {
		if *item.ContainmentRadiusM < 0 || *item.ContainmentRadiusM > evidence.MaxLocationAccuracyMetre {
			return evidence.Observation{}, errors.New("position containment radius is invalid")
		}
		if *item.ContainmentRadiusM > 0 {
			value := float64(*item.ContainmentRadiusM)
			accuracy = &value
		}
	}
	locationUncertainty := accuracy
	note := "ADSB.lol supplies a position timestamp but no separate time-error bound or numeric containment radius for this fix."
	if accuracy != nil {
		note = "ADSB.lol reports the containment radius for this position; it supplies no separate time-error bound."
	}
	freshness := "current"
	if retrievedAt.Sub(positionAt) > currentPositionAge {
		freshness = "stale"
	}
	validUntil := positionAt.Add(currentPositionAge)
	observation := evidence.Observation{
		SchemaVersion: evidence.SchemaVersion,
		ID:            "adsblol:aircraft:" + address,
		Subject:       evidence.Subject{Kind: "aircraft", ID: "icao:" + address},
		Claim:         "ADSB.lol reports a current aircraft position.",
		Source: evidence.Source{
			ID: SourceID, Name: "ADSB.lol",
			URL: "https://api.adsb.lol/docs", AttributionURL: AttributionURL,
			License: "Open Database License (ODbL) 1.0", TermsURL: TermsURL,
		},
		ObservedFrom: positionAt, ObservedTo: positionAt, RetrievedAt: retrievedAt, ValidUntil: &validUntil,
		Location:    &evidence.Location{Latitude: *item.Latitude, Longitude: *item.Longitude, AccuracyMetres: accuracy},
		Confidence:  evidence.Confidence{Score: 0.75, Basis: "source-reported"},
		Uncertainty: evidence.Uncertainty{LocationMetres: locationUncertainty, Note: note},
		Status:      evidence.Status{Availability: "online", Freshness: freshness, CheckedAt: retrievedAt},
		Provenance:  evidence.Provenance{Steps: []evidence.ProvenanceStep{{Operation: "source-record"}, {Operation: "normalized"}}},
	}
	if err := observation.Validate(); err != nil {
		return evidence.Observation{}, err
	}
	return observation, nil
}

func parseRateLimit(value string, now time.Time) error {
	if value == "" || len(value) > 128 {
		return errors.New("aircraft feed rate limit exceeded")
	}
	if seconds, err := strconv.Atoi(value); err == nil && seconds >= 0 && seconds <= 7*24*60*60 {
		return &RateLimitError{RetryAfter: time.Duration(seconds) * time.Second}
	}
	if retryAt, err := http.ParseTime(value); err == nil {
		delay := retryAt.Sub(now)
		if delay >= 0 && delay <= 7*24*time.Hour {
			return &RateLimitError{RetryAfter: delay}
		}
	}
	return errors.New("aircraft feed rate limit exceeded with an invalid retry interval")
}

type RateLimitError struct {
	RetryAfter time.Duration
}

func (e *RateLimitError) Error() string { return "aircraft feed rate limit exceeded" }

func isHex(value string) bool {
	for _, r := range value {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return false
		}
	}
	return value != ""
}

func BuildURL(query Query) (string, error) {
	if err := query.Validate(); err != nil {
		return "", err
	}
	urlValue := Endpoint + strconv.FormatFloat(query.Latitude, 'f', -1, 64) + "/lon/" +
		strconv.FormatFloat(query.Longitude, 'f', -1, 64) + "/dist/" + strconv.Itoa(query.RadiusNM)
	parsed, err := url.Parse(urlValue)
	if err != nil || parsed.Scheme != "https" || parsed.Host != "api.adsb.lol" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", errors.New("aircraft feed endpoint is invalid")
	}
	return parsed.String(), nil
}
