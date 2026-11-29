package gdacs

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

const validItem = `<item>
<title>Earthquake in Example</title><description>Magnitude 5.2, model-derived estimate.</description>
<guid isPermaLink="false">EQ1578046</guid><link>https://www.gdacs.org/report.aspx?eventid=1578046</link>
<dc:subject>Earthquake</dc:subject><gdacs:fromdate>Wed, 18 Nov 2026 19:14:23 GMT</gdacs:fromdate>
<gdacs:todate>Wed, 18 Nov 2026 20:14:23 GMT</gdacs:todate><gdacs:iscurrent>true</gdacs:iscurrent>
<georss:point>-57.7514 -146.746</georss:point></item>`

func rss(items ...string) []byte {
	return []byte(`<?xml version="1.0"?><rss version="2.0" xmlns:gdacs="http://www.gdacs.org" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:georss="http://www.georss.org/georss"><channel>` + strings.Join(items, "") + `</channel></rss>`)
}

func TestParseSnapshotNormalizesGDACSEvent(t *testing.T) {
	retrieved := time.Date(2026, 11, 19, 0, 0, 0, 0, time.UTC)
	observations, err := ParseSnapshot(rss(validItem), retrieved)
	if err != nil {
		t.Fatal(err)
	}
	if len(observations) != 1 {
		t.Fatalf("got %d observations, want 1", len(observations))
	}
	o := observations[0]
	if o.Source.ID != SourceID || o.Source.Name != RequiredCitation || o.Source.URL != FeedURL || o.Source.AttributionURL != AttributionURL || o.Source.TermsURL != TermsURL || o.Source.License != "GDACS terms of use" {
		t.Fatalf("unexpected source attribution: %+v", o.Source)
	}
	if o.Location == nil || o.Location.Latitude != -57.7514 || o.Location.Longitude != -146.746 {
		t.Fatalf("GeoRSS point was not parsed lat/lon: %+v", o.Location)
	}
	if o.Status.Freshness != "current" || o.ObservedFrom.Location() != time.UTC || o.ObservedTo.Before(o.ObservedFrom) {
		t.Fatalf("unexpected event interval/status: %+v %+v", o.ObservedFrom, o.Status)
	}
	if !strings.Contains(o.Uncertainty.Note, "model-derived") || !strings.Contains(o.Source.RequiredDisclaimer, "not a substitute") {
		t.Fatalf("missing model-derived/official warning: %+v", o)
	}
	if strings.Contains(o.Claim, "eventid=") || strings.Contains(o.Claim, "<item>") {
		t.Fatal("raw feed payload or link query leaked into normalized claim")
	}
	if err := o.Validate(); err != nil {
		t.Fatalf("normalized observation is invalid: %v", err)
	}
}

func TestParseSnapshotAllowsLegalXMLWhitespaceAfterRoot(t *testing.T) {
	body := append(rss(validItem), []byte(" \n\t")...)
	if _, err := ParseSnapshot(body, time.Now()); err != nil {
		t.Fatalf("legal trailing XML whitespace rejected: %v", err)
	}
}

func TestParseSnapshotAcceptsOfficialGDACSEventLinkOverHTTPWithoutRetainingIt(t *testing.T) {
	item := strings.Replace(validItem, "https://www.gdacs.org/", "http://www.gdacs.org/", 1)
	observations, err := ParseSnapshot(rss(item), time.Now())
	if err != nil {
		t.Fatalf("official GDACS event link rejected: %v", err)
	}
	if len(observations) != 1 || strings.Contains(observations[0].Claim, "eventid=") || strings.Contains(observations[0].Claim, "http://www.gdacs.org") {
		t.Fatalf("event link was unexpectedly retained: %+v", observations)
	}
}

func TestParseSnapshotRejectsInvalidAndOversizedInput(t *testing.T) {
	for name, data := range map[string][]byte{
		"bad XML":       []byte(`<rss><channel>`),
		"oversized":     make([]byte, MaxResponseBytes+1),
		"too many":      rss(manyItems(MaxEvents + 1)...),
		"trailing data": append(rss(validItem), []byte("garbage")...),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseSnapshot(data, time.Now()); err == nil {
				t.Fatal("expected input to be rejected")
			}
		})
	}
}

func TestParseSnapshotSkipsUnknownAndDeduplicatesIDs(t *testing.T) {
	unknown := strings.Replace(validItem, "EQ1578046", "XX1578046", 1)
	duplicate := strings.Replace(validItem, "Earthquake in Example", "duplicate title", 1)
	observations, err := ParseSnapshot(rss(unknown, validItem, duplicate), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(observations) != 1 || !strings.Contains(observations[0].Claim, "Earthquake in Example") {
		t.Fatalf("unknown or duplicate event was emitted: %+v", observations)
	}
}

func TestParseSnapshotRejectsMalformedSupportedEvents(t *testing.T) {
	cases := map[string]string{
		"timestamp":        strings.Replace(validItem, "Wed, 18 Nov 2026 19:14:23 GMT", "yesterday", 1),
		"non-UTC":          strings.Replace(validItem, "Wed, 18 Nov 2026 19:14:23 GMT", "Wed, 18 Nov 2026 19:14:23 PST", 1),
		"latitude":         strings.Replace(validItem, "-57.7514 -146.746", "91 -146.746", 1),
		"longitude":        strings.Replace(validItem, "-57.7514 -146.746", "-57.7514 181", 1),
		"nan":              strings.Replace(validItem, "-57.7514 -146.746", "NaN 0", 1),
		"point":            strings.Replace(validItem, "-57.7514 -146.746", "-57.7514", 1),
		"link host":        strings.Replace(validItem, "https://www.gdacs.org/", "https://evil.example/", 1),
		"link credentials": strings.Replace(validItem, "https://www.gdacs.org/", "https://user:pass@www.gdacs.org/", 1),
	}
	for name, item := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseSnapshot(rss(item), time.Now()); err == nil {
				t.Fatal("expected malformed event to be rejected")
			}
		})
	}
}

func TestFetchSnapshotFixedRequestAndBounds(t *testing.T) {
	body := rss(validItem)
	clock := time.Date(2026, 11, 19, 0, 0, 0, 0, time.UTC)
	doer := doerFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.String() != FeedURL || request.URL.RawQuery != "" || request.URL.User != nil {
			t.Fatalf("request escaped fixed endpoint: %s", request.URL)
		}
		if request.Header.Get("Authorization") != "" || request.Header.Get("Cookie") != "" || strings.Contains(request.Header.Get("User-Agent"), "@") {
			t.Fatal("unexpected credentials or identifying request header")
		}
		return response(request, http.StatusOK, body), nil
	})
	client := Client{httpDoer: doer, now: func() time.Time { return clock }}
	snapshot, err := client.FetchSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Observations) != 1 || !snapshot.RetrievedAt.Equal(clock) {
		t.Fatalf("unexpected snapshot: %+v", snapshot)
	}

	oversize := Client{httpDoer: doerFunc(func(request *http.Request) (*http.Response, error) {
		resp := response(request, http.StatusOK, make([]byte, MaxResponseBytes+1))
		resp.ContentLength = -1
		return resp, nil
	})}
	if _, err := oversize.FetchSnapshot(context.Background()); err == nil {
		t.Fatal("expected oversized response rejection")
	}
}

func TestFetchSnapshotRejectsRedirectAndHostSubstitution(t *testing.T) {
	for name, build := range map[string]func(*http.Request) *http.Response{
		"redirect": func(r *http.Request) *http.Response {
			resp := response(r, http.StatusFound, nil)
			resp.Header.Set("Location", "https://attacker.example/feed")
			return resp
		},
		"host substitution": func(r *http.Request) *http.Response {
			resp := response(r, http.StatusOK, rss(validItem))
			resp.Request.URL, _ = url.Parse("https://attacker.example/xml/rss.xml")
			return resp
		},
	} {
		t.Run(name, func(t *testing.T) {
			client := Client{httpDoer: doerFunc(func(r *http.Request) (*http.Response, error) { return build(r), nil })}
			if _, err := client.FetchSnapshot(context.Background()); err == nil {
				t.Fatal("expected response to be rejected")
			}
		})
	}
}

func TestLiveGDACSFeedSmokeWhenEnabled(t *testing.T) {
	if os.Getenv("HOMEOS_GDACS_LIVE_SMOKE") != "1" {
		t.Skip("set HOMEOS_GDACS_LIVE_SMOKE=1 to contact the fixed public GDACS feed")
	}
	snapshot, err := NewClient().FetchSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Observations) > MaxEvents || snapshot.RetrievedAt.IsZero() {
		t.Fatalf("live GDACS snapshot violates its bounds: %d observations", len(snapshot.Observations))
	}
	for _, observation := range snapshot.Observations {
		if err := observation.Validate(); err != nil {
			t.Fatalf("live GDACS observation %q failed validation: %v", observation.ID, err)
		}
	}
	t.Logf("normalized %d current GDACS observations at %s", len(snapshot.Observations), snapshot.RetrievedAt.UTC().Format(time.RFC3339))
}

type doerFunc func(*http.Request) (*http.Response, error)

func (f doerFunc) Do(request *http.Request) (*http.Response, error) { return f(request) }

func response(request *http.Request, status int, body []byte) *http.Response {
	return &http.Response{
		StatusCode: status, Header: http.Header{"Content-Type": []string{"application/rss+xml; charset=utf-8"}},
		Body: io.NopCloser(strings.NewReader(string(body))), Request: request, ContentLength: int64(len(body)),
	}
}

func manyItems(count int) []string {
	items := make([]string, count)
	for i := range items {
		items[i] = strings.Replace(validItem, "EQ1578046", fmt.Sprintf("EQ%d", i+1), 1)
	}
	return items
}
