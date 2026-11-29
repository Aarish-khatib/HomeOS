//go:build linux

package firms

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

const validCSV = "latitude,longitude,bright_ti4,scan,track,acq_date,acq_time,satellite,instrument,confidence,version,bright_ti5,frp,daynight\n" +
	"12.5,77.25,340.1,0.4,0.5,2026-11-15,1234,N20,VIIRS,h,2.0NRT,290.2,3.4,D\n"

func TestParseAreaRequiresExplicitBoundedWGS84Rectangle(t *testing.T) {
	valid, err := ParseArea("72.5,8.0,82.5,28.0")
	if err != nil || valid.String() != "72.5,8,82.5,28" {
		t.Fatalf("ParseArea() = %#v, %q, %v", valid, valid.String(), err)
	}
	for _, value := range []string{"", "1,2,3", "0,0,0,0", "-181,-1,1,1", "0,0,31,1", "0,0,20,20", "1,2,nan,4", "1,2,3,4,5"} {
		if _, err := ParseArea(value); err == nil {
			t.Errorf("ParseArea(%q) accepted invalid or unbounded area", value)
		}
	}
}

func TestParseSnapshotNormalizesRecordsWithoutInventingAccuracy(t *testing.T) {
	now := time.Date(2026, 11, 15, 12, 35, 0, 0, time.UTC)
	snapshot, err := ParseSnapshot([]byte(validCSV), now)
	if err != nil || len(snapshot.Observations) != 1 {
		t.Fatalf("ParseSnapshot() = %#v, %v", snapshot, err)
	}
	item := snapshot.Observations[0]
	if item.Subject.Kind != "natural-hazard" || item.Source.ID != SourceID || item.Location == nil ||
		item.Location.AccuracyMetres != nil || item.ObservedFrom.Format(time.RFC3339) != "2026-11-15T12:34:00Z" ||
		!strings.Contains(item.Uncertainty.Note, "not a location error radius") || !strings.Contains(item.Claim, "thermal anomaly") ||
		item.Source.ProductID != SourceDataset || item.Source.RequiredCitation != RequiredCitation ||
		item.Source.RequiredDisclaimer != RequiredDisclaimer || item.Source.DisclaimerURL != DisclaimerURL {
		t.Fatalf("normalized fire observation lost its evidence limits: %#v", item)
	}
	if err := item.Validate(); err != nil {
		t.Fatalf("normalized observation invalid: %v", err)
	}
	if _, err := ParseSnapshot([]byte(validCSV), now); err != nil {
		t.Fatalf("same provider record was not deterministic: %v", err)
	}
	empty := strings.Split(validCSV, "\n")[0] + "\n"
	if snapshot, err := ParseSnapshot([]byte(empty), now); err != nil || len(snapshot.Observations) != 0 {
		t.Fatalf("valid empty snapshot = %#v, %v", snapshot, err)
	}
}

func TestParseSnapshotRejectsMalformedRowsAndDuplicates(t *testing.T) {
	valid, err := ParseSnapshot([]byte(validCSV), time.Date(2026, 11, 15, 12, 35, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string]string{
		"bad header":         strings.Replace(validCSV, "latitude,longitude", "lat,longitude", 1),
		"invalid latitude":   strings.Replace(validCSV, "12.5,77.25", "91,77.25", 1),
		"invalid longitude":  strings.Replace(validCSV, "12.5,77.25", "12.5,181", 1),
		"unknown confidence": strings.Replace(validCSV, ",h,2.0NRT", ",x,2.0NRT", 1),
		"other satellite":    strings.Replace(validCSV, ",N20,VIIRS,", ",SNPP,VIIRS,", 1),
		"bad time":           strings.Replace(validCSV, "1234,N20", "2460,N20", 1),
		"duplicate":          validCSV + strings.Split(validCSV, "\n")[1] + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseSnapshot([]byte(raw), time.Date(2026, 11, 15, 12, 35, 0, 0, time.UTC)); err == nil {
				t.Fatal("malformed FIRMS snapshot was accepted")
			}
		})
	}
	if len(valid.Observations) != 1 {
		t.Fatal("test setup did not parse the valid observation")
	}
}

func TestClientUsesFixedOriginAndRedactsKeyAndArea(t *testing.T) {
	now := time.Date(2026, 11, 15, 12, 35, 0, 0, time.UTC)
	client := Client{now: func() time.Time { return now }, httpDoer: doerFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.Scheme != "https" || request.URL.Host != "firms.modaps.eosdis.nasa.gov" ||
			!strings.Contains(request.URL.Path, "/VIIRS_NOAA20_NRT/") || !strings.HasSuffix(request.URL.Path, "/1") {
			t.Fatalf("request escaped fixed FIRMS route: %s", request.URL.Redacted())
		}
		if strings.Contains(request.URL.String(), "hostile") || request.URL.Query().Get("key") != "" {
			t.Fatalf("unexpected request components: %s", request.URL.Redacted())
		}
		return csvResponse(http.StatusOK, "text/csv; charset=utf-8", validCSV), nil
	})}
	snapshot, err := client.FetchSnapshot(context.Background(), strings.Repeat("a", 32), Area{West: 72.5, South: 8, East: 82.5, North: 28})
	if err != nil || len(snapshot.Observations) != 1 {
		t.Fatalf("FetchSnapshot() = %#v, %v", snapshot, err)
	}

	failed := Client{now: func() time.Time { return now }, httpDoer: doerFunc(func(*http.Request) (*http.Response, error) {
		return csvResponse(http.StatusUnauthorized, "text/plain", "denied"), nil
	})}
	secret := strings.Repeat("b", 32)
	_, err = failed.FetchSnapshot(context.Background(), secret, Area{West: 72.5, South: 8, East: 82.5, North: 28})
	if err == nil || strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "72") || strings.Contains(err.Error(), "firms.modaps") {
		t.Fatalf("provider error was absent or disclosed key/area/origin: %v", err)
	}
}

func TestClientRejectsRedirectWrongContentTypeAndOversizedBody(t *testing.T) {
	for name, response := range map[string]*http.Response{
		"redirect":     responseWith(http.StatusFound, "text/csv", validCSV, "https://evil.example/"),
		"content type": responseWith(http.StatusOK, "application/json", validCSV, "https://firms.modaps.eosdis.nasa.gov/api/area/csv/"+strings.Repeat("a", 32)+"/VIIRS_NOAA20_NRT/72.5,8,82.5,28/1"),
		"oversized":    responseWith(http.StatusOK, "text/csv", strings.Repeat("x", maxResponseBytes+1), "https://firms.modaps.eosdis.nasa.gov/api/area/csv/"+strings.Repeat("a", 32)+"/VIIRS_NOAA20_NRT/72.5,8,82.5,28/1"),
	} {
		t.Run(name, func(t *testing.T) {
			client := Client{now: time.Now, httpDoer: doerFunc(func(*http.Request) (*http.Response, error) { return response, nil })}
			if _, err := client.FetchSnapshot(context.Background(), strings.Repeat("a", 32), Area{West: 72.5, South: 8, East: 82.5, North: 28}); err == nil {
				t.Fatal("invalid FIRMS response was accepted")
			}
		})
	}
}

func TestClientRejectsNilResponsesAndCanceledRequests(t *testing.T) {
	area := Area{West: 72.5, South: 8, East: 82.5, North: 28}
	for name, response := range map[string]*http.Response{
		"nil response":      nil,
		"nil response body": {StatusCode: http.StatusOK},
	} {
		t.Run(name, func(t *testing.T) {
			client := Client{httpDoer: doerFunc(func(*http.Request) (*http.Response, error) { return response, nil })}
			if _, err := client.FetchSnapshot(context.Background(), strings.Repeat("a", 32), area); err == nil {
				t.Fatal("invalid HTTP response was accepted")
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	client := Client{httpDoer: doerFunc(func(request *http.Request) (*http.Response, error) {
		return nil, request.Context().Err()
	})}
	if _, err := client.FetchSnapshot(ctx, strings.Repeat("a", 32), area); err == nil || strings.Contains(err.Error(), strings.Repeat("a", 32)) {
		t.Fatalf("canceled request did not fail safely: %v", err)
	}
}

func TestClientRequiresValidKeyAndAreaBeforeNetwork(t *testing.T) {
	called := false
	client := Client{httpDoer: doerFunc(func(*http.Request) (*http.Response, error) { called = true; return nil, nil })}
	for _, key := range []string{"", "../" + strings.Repeat("a", 32), strings.Repeat("z", 32)} {
		if _, err := client.FetchSnapshot(context.Background(), key, Area{West: 0, South: 0, East: 1, North: 1}); err == nil {
			t.Errorf("invalid key %q accepted", key)
		}
	}
	if _, err := client.FetchSnapshot(context.Background(), strings.Repeat("a", 32), Area{}); err == nil {
		t.Fatal("empty area accepted")
	}
	if called {
		t.Fatal("invalid configuration made an upstream request")
	}
}

func TestRateLimitRetryAfterIsBoundedWithoutOverflow(t *testing.T) {
	now := time.Date(2026, 11, 15, 12, 35, 0, 0, time.UTC)
	for value, expected := range map[string]time.Duration{
		"60":                time.Minute,
		"99999999999999999": maxRetryAfter,
		"-1":                0,
		"invalid":           0,
	} {
		var rateLimit *RateLimitError
		if err := rateLimitError(value, now); !errors.As(err, &rateLimit) || rateLimit.RetryAfter != expected {
			t.Errorf("Retry-After %q = %#v, want %s", value, rateLimit, expected)
		}
	}
}

type doerFunc func(*http.Request) (*http.Response, error)

func (f doerFunc) Do(request *http.Request) (*http.Response, error) { return f(request) }

func csvResponse(status int, contentType, body string) *http.Response {
	path := "/api/area/csv/" + strings.Repeat("a", 32) + "/VIIRS_NOAA20_NRT/72,8,89,30/1"
	path = strings.Replace(path, "72,8,89,30", "72.5,8,82.5,28", 1)
	return responseWith(status, contentType, body, "https://firms.modaps.eosdis.nasa.gov"+path)
}

func responseWith(status int, contentType, body, rawURL string) *http.Response {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		panic(err)
	}
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{contentType}},
		Body: io.NopCloser(strings.NewReader(body)), Request: &http.Request{URL: parsed}}
}

func TestParseSnapshotCapsRecordCount(t *testing.T) {
	rows := strings.Builder{}
	rows.WriteString(strings.Split(validCSV, "\n")[0] + "\n")
	for index := 0; index < maxRecords+1; index++ {
		rows.WriteString(fmt.Sprintf("12.5,77.25,340.1,0.4,0.5,2026-11-15,%04d,N20,VIIRS,h,2.0NRT,290.2,3.4,D\n", 1+index))
	}
	if _, err := ParseSnapshot([]byte(rows.String()), time.Date(2026, 11, 15, 12, 35, 0, 0, time.UTC)); err == nil {
		t.Fatal("oversized FIRMS record set was accepted")
	}
}
