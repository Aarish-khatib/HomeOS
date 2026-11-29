// Package firms reads one bounded NASA FIRMS area snapshot and normalizes it
// into the shared Atlas public-observation contract.
package firms

import (
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"homeos/internal/atlas/evidence"
)

const (
	SourceID           = "firms-fire-detections"
	SourceDataset      = "VIIRS_NOAA20_NRT"
	SourceURL          = "https://firms.modaps.eosdis.nasa.gov/"
	AttributionURL     = "https://firms.modaps.eosdis.nasa.gov/"
	TermsURL           = "https://www.earthdata.nasa.gov/learn/use-data/data-use-policy"
	DisclaimerURL      = "https://firms.modaps.eosdis.nasa.gov/map/index.html"
	RequiredCitation   = "We acknowledge the use of data and/or imagery from NASA’s Fire Information for Resource Management System (FIRMS) (https://www.earthdata.nasa.gov/data/tools/firms), part of NASA’s Earth Science Data and Information Systems (ESDIS)."
	RequiredDisclaimer = "Do not use for the preservation of life or property. Satellite-derived active fire / thermal anomalies have limited accuracy. Detections may be from fire, hot smoke, agriculture, or other sources."
	maxResponseBytes   = 8 << 20
	maxRecords         = 1_000
	requestTimeout     = 10 * time.Second
	maxAge             = 72 * time.Hour
	maxFutureSkew      = 30 * time.Second
	maxRetryAfter      = 24 * time.Hour
	uncertaintyNote    = "FIRMS reports a satellite thermal anomaly, not a confirmed wildfire or perimeter. Scan and track describe pixel dimensions, not a location error radius."
	confidenceUnknown  = "unknown"
)

var csvHeaders = []string{"latitude", "longitude", "bright_ti4", "scan", "track", "acq_date", "acq_time", "satellite", "instrument", "confidence", "version", "bright_ti5", "frp", "daynight"}

type Area struct {
	West  float64
	South float64
	East  float64
	North float64
}

func ParseArea(value string) (Area, error) {
	parts := strings.Split(value, ",")
	if len(parts) != 4 {
		return Area{}, errors.New("FIRMS area must contain four WGS84 coordinates")
	}
	values := [4]float64{}
	for index, part := range parts {
		parsed, err := strconv.ParseFloat(strings.TrimSpace(part), 64)
		if err != nil || math.IsNaN(parsed) || math.IsInf(parsed, 0) {
			return Area{}, errors.New("FIRMS area contains an invalid coordinate")
		}
		values[index] = parsed
	}
	area := Area{West: values[0], South: values[1], East: values[2], North: values[3]}
	if err := area.Validate(); err != nil {
		return Area{}, err
	}
	return area, nil
}

func (a Area) Validate() error {
	if math.IsNaN(a.West) || math.IsNaN(a.South) || math.IsNaN(a.East) || math.IsNaN(a.North) ||
		math.IsInf(a.West, 0) || math.IsInf(a.South, 0) || math.IsInf(a.East, 0) || math.IsInf(a.North, 0) ||
		a.West < -180 || a.West > 180 || a.East < -180 || a.East > 180 ||
		a.South < -90 || a.South > 90 || a.North < -90 || a.North > 90 ||
		a.West >= a.East || a.South >= a.North || a.East-a.West > 30 || a.North-a.South > 30 ||
		(a.East-a.West)*(a.North-a.South) > 300 {
		return errors.New("FIRMS area must be an ordered WGS84 rectangle no larger than 30 degrees per side or 300 square degrees")
	}
	return nil
}

func (a Area) String() string {
	return strings.Join([]string{
		strconv.FormatFloat(a.West, 'f', -1, 64), strconv.FormatFloat(a.South, 'f', -1, 64),
		strconv.FormatFloat(a.East, 'f', -1, 64), strconv.FormatFloat(a.North, 'f', -1, 64),
	}, ",")
}

type HTTPDoer interface {
	Do(*http.Request) (*http.Response, error)
}

type Client struct {
	httpDoer HTTPDoer
	now      func() time.Time
}

type Snapshot struct {
	Observations []evidence.Observation
	RetrievedAt  time.Time
}

type RateLimitError struct {
	RetryAfter time.Duration
}

func (e *RateLimitError) Error() string { return "FIRMS source rate limit was reached" }

func NewClient() Client {
	return Client{
		httpDoer: &http.Client{Timeout: requestTimeout, Transport: &http.Transport{Proxy: nil},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		now: time.Now,
	}
}

func (c Client) FetchSnapshot(ctx context.Context, mapKey string, area Area) (Snapshot, error) {
	if err := validateMapKey(mapKey); err != nil {
		return Snapshot{}, err
	}
	if err := area.Validate(); err != nil {
		return Snapshot{}, errors.New("FIRMS area configuration is invalid")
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
		return Snapshot{}, errors.New("FIRMS fetch clock returned an invalid time")
	}
	requestURL := "https://firms.modaps.eosdis.nasa.gov/api/area/csv/" + mapKey + "/" + SourceDataset + "/" + area.String() + "/1"
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL, nil)
	if err != nil {
		return Snapshot{}, errors.New("build FIRMS request")
	}
	request.Header.Set("Accept", "text/csv")
	request.Header.Set("User-Agent", "HomeOS/0.1 (Atlas FIRMS feed)")
	response, err := doer.Do(request)
	if err != nil {
		return Snapshot{}, errors.New("fetch FIRMS fire-detection snapshot")
	}
	if response == nil || response.Body == nil {
		return Snapshot{}, errors.New("FIRMS returned an empty HTTP response")
	}
	defer response.Body.Close()
	if response.Request == nil || response.Request.URL == nil || response.Request.URL.String() != requestURL {
		return Snapshot{}, errors.New("FIRMS response did not come from the configured fixed endpoint")
	}
	if response.StatusCode == http.StatusTooManyRequests {
		return Snapshot{}, rateLimitError(response.Header.Get("Retry-After"), now)
	}
	if response.StatusCode != http.StatusOK {
		return Snapshot{}, fmt.Errorf("FIRMS source returned HTTP status %d", response.StatusCode)
	}
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "text/csv" && mediaType != "application/csv" {
		return Snapshot{}, errors.New("FIRMS response has an unsupported content type")
	}
	if response.ContentLength > maxResponseBytes {
		return Snapshot{}, errors.New("FIRMS response exceeds the 8 MiB limit")
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
	if err != nil || len(body) > maxResponseBytes {
		return Snapshot{}, errors.New("FIRMS response is unreadable or exceeds the 8 MiB limit")
	}
	return ParseSnapshot(body, now)
}

func validateMapKey(value string) error {
	if len(value) != 32 {
		return errors.New("FIRMS MAP_KEY must be a 32-character hexadecimal value")
	}
	if _, err := hex.DecodeString(value); err != nil {
		return errors.New("FIRMS MAP_KEY must be a 32-character hexadecimal value")
	}
	return nil
}

// ValidateMapKey checks a FIRMS MAP_KEY without including it in error text.
func ValidateMapKey(value string) error { return validateMapKey(value) }

func rateLimitError(value string, now time.Time) error {
	if strings.TrimSpace(value) == "" {
		return &RateLimitError{}
	}
	if seconds, err := strconv.Atoi(strings.TrimSpace(value)); err == nil && seconds >= 0 {
		if time.Duration(seconds) > maxRetryAfter/time.Second {
			return &RateLimitError{RetryAfter: maxRetryAfter}
		}
		return &RateLimitError{RetryAfter: time.Duration(seconds) * time.Second}
	}
	if parsed, err := http.ParseTime(value); err == nil && parsed.After(now) {
		duration := parsed.Sub(now)
		if duration > maxRetryAfter {
			duration = maxRetryAfter
		}
		return &RateLimitError{RetryAfter: duration}
	}
	return &RateLimitError{}
}

func ParseSnapshot(data []byte, now time.Time) (Snapshot, error) {
	if len(data) == 0 || len(data) > maxResponseBytes {
		return Snapshot{}, errors.New("FIRMS response must be between 1 byte and 8 MiB")
	}
	if now.IsZero() {
		return Snapshot{}, errors.New("FIRMS normalization time is required")
	}
	reader := csv.NewReader(strings.NewReader(string(data)))
	reader.FieldsPerRecord = len(csvHeaders)
	reader.ReuseRecord = false
	header, err := reader.Read()
	if err != nil || len(header) != len(csvHeaders) {
		return Snapshot{}, errors.New("FIRMS CSV header is missing or invalid")
	}
	for index, expected := range csvHeaders {
		if strings.TrimSpace(header[index]) != expected {
			return Snapshot{}, errors.New("FIRMS CSV header is unsupported")
		}
	}
	observations := make([]evidence.Observation, 0)
	seen := make(map[string]struct{})
	for rowIndex := 0; ; rowIndex++ {
		row, readErr := reader.Read()
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return Snapshot{}, fmt.Errorf("FIRMS CSV row %d is malformed", rowIndex+2)
		}
		if len(observations) >= maxRecords {
			return Snapshot{}, errors.New("FIRMS response exceeds the 1,000-record limit")
		}
		observation, id, parseErr := normalizeRow(row, now.UTC())
		if parseErr != nil {
			return Snapshot{}, fmt.Errorf("FIRMS CSV row %d is invalid: %w", rowIndex+2, parseErr)
		}
		if _, duplicate := seen[id]; duplicate {
			return Snapshot{}, errors.New("FIRMS response contains duplicate detections")
		}
		seen[id] = struct{}{}
		observations = append(observations, observation)
	}
	return Snapshot{Observations: observations, RetrievedAt: now.UTC()}, nil
}

func normalizeRow(row []string, retrievedAt time.Time) (evidence.Observation, string, error) {
	if len(row) != len(csvHeaders) {
		return evidence.Observation{}, "", errors.New("column count is invalid")
	}
	latitude, err := parseFinite(row[0], -90, 90)
	if err != nil {
		return evidence.Observation{}, "", errors.New("latitude is invalid")
	}
	longitude, err := parseFinite(row[1], -180, 180)
	if err != nil {
		return evidence.Observation{}, "", errors.New("longitude is invalid")
	}
	if _, err := parseFinite(row[2], 0, 1000); err != nil {
		return evidence.Observation{}, "", errors.New("brightness is invalid")
	}
	if _, err := parseFinite(row[3], 0.001, 100); err != nil {
		return evidence.Observation{}, "", errors.New("scan pixel dimension is invalid")
	}
	if _, err := parseFinite(row[4], 0.001, 100); err != nil {
		return evidence.Observation{}, "", errors.New("track pixel dimension is invalid")
	}
	observedAt, err := parseAcquisition(row[5], row[6])
	if err != nil || observedAt.After(retrievedAt.Add(maxFutureSkew)) || retrievedAt.Sub(observedAt) > maxAge {
		return evidence.Observation{}, "", errors.New("acquisition timestamp is invalid or outside the 72-hour retention window")
	}
	if row[7] != "N20" || row[8] != "VIIRS" || !bounded(row[10], 1, 32) || row[11] == "" || row[13] != "D" && row[13] != "N" {
		return evidence.Observation{}, "", errors.New("satellite, instrument, product version, brightness, or day/night value is invalid")
	}
	confidence := strings.ToLower(strings.TrimSpace(row[9]))
	confidenceName, ok := map[string]string{"n": "nominal", "l": "low", "h": "high"}[confidence]
	if !ok {
		return evidence.Observation{}, "", errors.New("confidence category is unsupported")
	}
	if _, err := parseFinite(row[11], 0, 1000); err != nil {
		return evidence.Observation{}, "", errors.New("second brightness value is invalid")
	}
	if _, err := parseFinite(row[12], 0, 1_000_000); err != nil {
		return evidence.Observation{}, "", errors.New("fire radiative power is invalid")
	}
	identity := fmt.Sprintf("%s|%s|%s|%.6f|%.6f", SourceDataset, row[7], observedAt.Format(time.RFC3339), latitude, longitude)
	digest := sha256.Sum256([]byte(identity))
	id := "firms:fire:" + hex.EncodeToString(digest[:16])
	freshness := "current"
	if retrievedAt.Sub(observedAt) > 30*time.Minute {
		freshness = "stale"
	}
	observation := evidence.Observation{
		SchemaVersion: evidence.SchemaVersion, ID: id,
		Subject: evidence.Subject{Kind: "natural-hazard", ID: id},
		Claim:   fmt.Sprintf("NASA FIRMS reports a VIIRS thermal anomaly with %s confidence from NOAA-20.", confidenceName),
		Source: evidence.Source{ID: SourceID, Name: "NASA FIRMS", URL: SourceURL, AttributionURL: AttributionURL,
			TermsURL: TermsURL, License: "NASA/NOAA public data; product-specific terms apply", ProductID: SourceDataset,
			RequiredCitation: RequiredCitation, RequiredDisclaimer: RequiredDisclaimer, DisclaimerURL: DisclaimerURL},
		ObservedFrom: observedAt, ObservedTo: observedAt, RetrievedAt: retrievedAt,
		Location:    &evidence.Location{Latitude: latitude, Longitude: longitude},
		Confidence:  evidence.Confidence{Score: 1, Basis: "source-reported"},
		Uncertainty: evidence.Uncertainty{Note: uncertaintyNote},
		Status:      evidence.Status{Availability: "online", Freshness: freshness, CheckedAt: retrievedAt},
		Provenance:  evidence.Provenance{Steps: []evidence.ProvenanceStep{{Operation: "source-record"}, {Operation: "normalized"}}},
	}
	if err := observation.Validate(); err != nil {
		return evidence.Observation{}, "", fmt.Errorf("normalized evidence failed validation: %w", err)
	}
	return observation, id, nil
}

func parseFinite(value string, minimum, maximum float64) (float64, error) {
	parsed, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
	if err != nil || math.IsNaN(parsed) || math.IsInf(parsed, 0) || parsed < minimum || parsed > maximum {
		return 0, errors.New("value is outside its finite numeric bounds")
	}
	return parsed, nil
}

func parseAcquisition(dateValue, timeValue string) (time.Time, error) {
	day, err := time.Parse("2006-01-02", strings.TrimSpace(dateValue))
	if err != nil || len(strings.TrimSpace(timeValue)) < 1 || len(strings.TrimSpace(timeValue)) > 4 {
		return time.Time{}, errors.New("date or time is invalid")
	}
	minuteOfDay, err := strconv.Atoi(strings.TrimSpace(timeValue))
	if err != nil || minuteOfDay < 0 || minuteOfDay > 2359 || minuteOfDay%100 > 59 {
		return time.Time{}, errors.New("acquisition time is invalid")
	}
	hour, minute := minuteOfDay/100, minuteOfDay%100
	if hour > 23 {
		return time.Time{}, errors.New("acquisition hour is invalid")
	}
	return time.Date(day.Year(), day.Month(), day.Day(), hour, minute, 0, 0, time.UTC), nil
}

func bounded(value string, minimum, maximum int) bool {
	return len(value) >= minimum && len(value) <= maximum && strings.TrimSpace(value) == value
}
