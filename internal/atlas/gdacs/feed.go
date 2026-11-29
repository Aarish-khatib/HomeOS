// Package gdacs reads the official global GDACS RSS feed and normalizes its
// supported disaster events into source-attributed HomeOS evidence records.
package gdacs

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"homeos/internal/atlas/evidence"
)

const (
	SourceID           = "gdacs-global-disasters"
	FeedURL            = "https://www.gdacs.org/xml/rss.xml"
	AttributionURL     = "https://www.gdacs.org/"
	TermsURL           = "https://www.gdacs.org/Documents/2025/GDACS_Terms_of_use_Oct_25.pdf"
	RequiredCitation   = "Global Disaster Awareness and Coordination System (GDACS)"
	RequiredDisclaimer = "Model-derived and incomplete information; not a substitute for official national or local warnings. Confirm with competent authorities before taking action."
	MaxResponseBytes   = 4 << 20
	MaxEvents          = 500
	RequestTimeout     = 10 * time.Second
)

var eventIDPattern = regexp.MustCompile(`^(EQ|TC|FL|VO|DR|WF)[0-9]{1,12}$`)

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

func NewClient() Client {
	return Client{
		httpDoer: &http.Client{
			Timeout:   RequestTimeout,
			Transport: &http.Transport{Proxy: nil},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		now: time.Now,
	}
}

// FetchSnapshot retrieves the fixed global feed. It sends no household
// coordinates, provider credentials, filters, or other identifying query.
func (c Client) FetchSnapshot(ctx context.Context) (Snapshot, error) {
	doer := c.httpDoer
	if doer == nil {
		doer = NewClient().httpDoer
	}
	clock := c.now
	if clock == nil {
		clock = time.Now
	}
	retrievedAt := clock().UTC()
	if retrievedAt.IsZero() {
		return Snapshot{}, errors.New("GDACS fetch clock returned an invalid time")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, FeedURL, nil)
	if err != nil {
		return Snapshot{}, errors.New("build GDACS request")
	}
	request.Header.Set("Accept", "application/rss+xml, application/xml, text/xml")
	request.Header.Set("User-Agent", "HomeOS/0.1 (Argos Atlas global disaster feed)")
	response, err := doer.Do(request)
	if err != nil {
		return Snapshot{}, errors.New("fetch GDACS global disaster snapshot")
	}
	if response == nil || response.Body == nil {
		return Snapshot{}, errors.New("GDACS returned an empty HTTP response")
	}
	defer response.Body.Close()
	if response.Request == nil || response.Request.URL == nil || response.Request.URL.String() != FeedURL {
		return Snapshot{}, errors.New("GDACS response did not come from the fixed HTTPS feed")
	}
	if response.StatusCode != http.StatusOK {
		return Snapshot{}, fmt.Errorf("GDACS source returned HTTP status %d", response.StatusCode)
	}
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/rss+xml" && mediaType != "application/xml" && mediaType != "text/xml" {
		return Snapshot{}, errors.New("GDACS response has an unsupported content type")
	}
	if response.ContentLength > MaxResponseBytes {
		return Snapshot{}, errors.New("GDACS response exceeds the 4 MiB limit")
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, MaxResponseBytes+1))
	if err != nil || len(body) == 0 || len(body) > MaxResponseBytes {
		return Snapshot{}, errors.New("GDACS response is unreadable or exceeds the 4 MiB limit")
	}
	observations, err := ParseSnapshot(body, retrievedAt)
	if err != nil {
		return Snapshot{}, err
	}
	return Snapshot{Observations: observations, RetrievedAt: retrievedAt}, nil
}

type rssDocument struct {
	XMLName xml.Name   `xml:"rss"`
	Version string     `xml:"version,attr"`
	Channel rssChannel `xml:"channel"`
}

type rssChannel struct {
	Items []rssItem `xml:"item"`
}

type rssItem struct {
	Title       string `xml:"title"`
	Description string `xml:"description"`
	GUID        string `xml:"guid"`
	Link        string `xml:"link"`
	Subject     string `xml:"http://purl.org/dc/elements/1.1/ subject"`
	FromDate    string `xml:"http://www.gdacs.org fromdate"`
	ToDate      string `xml:"http://www.gdacs.org todate"`
	IsCurrent   string `xml:"http://www.gdacs.org iscurrent"`
	GeoRSSPoint string `xml:"http://www.georss.org/georss point"`
}

// ParseSnapshot strictly normalizes a bounded GDACS RSS response. Future or
// currently unsupported event types are skipped; malformed supported events
// reject the whole snapshot so callers can retain their last good cache.
func ParseSnapshot(data []byte, retrievedAt time.Time) ([]evidence.Observation, error) {
	if len(data) == 0 || len(data) > MaxResponseBytes {
		return nil, errors.New("GDACS feed must be between 1 byte and 4 MiB")
	}
	if retrievedAt.IsZero() {
		return nil, errors.New("GDACS retrieval timestamp is required")
	}
	var document rssDocument
	decoder := xml.NewDecoder(strings.NewReader(string(data)))
	decoder.Strict = true
	if err := decoder.Decode(&document); err != nil || document.XMLName.Local != "rss" || document.Version != "2.0" {
		return nil, errors.New("GDACS feed is not valid RSS")
	}
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, errors.New("GDACS feed contains trailing XML data")
		}
		switch trailing := token.(type) {
		case xml.CharData:
			if strings.TrimSpace(string(trailing)) != "" {
				return nil, errors.New("GDACS feed contains trailing XML data")
			}
		case xml.Comment, xml.ProcInst:
			// XML permits comments and processing instructions outside the root.
		default:
			return nil, errors.New("GDACS feed contains trailing XML data")
		}
	}
	if len(document.Channel.Items) > MaxEvents {
		return nil, errors.New("GDACS feed exceeds the 500 event limit")
	}
	retrievedAt = retrievedAt.UTC()
	observations := make([]evidence.Observation, 0, len(document.Channel.Items))
	seen := make(map[string]struct{}, len(document.Channel.Items))
	for index, item := range document.Channel.Items {
		guid := strings.TrimSpace(item.GUID)
		if !eventIDPattern.MatchString(guid) {
			// GDACS can add products outside HomeOS's intentionally small,
			// fixed natural-hazard taxonomy. Ignore those without persisting them.
			continue
		}
		if _, exists := seen[guid]; exists {
			continue
		}
		if err := validateItemText(item); err != nil {
			return nil, fmt.Errorf("GDACS event %d is invalid", index)
		}
		if !safeEventLink(item.Link) {
			return nil, fmt.Errorf("GDACS event %d link is outside the official host", index)
		}
		from, err := parseEventTime(item.FromDate)
		if err != nil {
			return nil, fmt.Errorf("GDACS event %d has an invalid start time", index)
		}
		to, err := parseEventTime(item.ToDate)
		if err != nil || to.Before(from) {
			return nil, fmt.Errorf("GDACS event %d has an invalid end time", index)
		}
		current, err := parseBoolean(item.IsCurrent)
		if err != nil {
			return nil, fmt.Errorf("GDACS event %d has an invalid current status", index)
		}
		latitude, longitude, err := parsePoint(item.GeoRSSPoint)
		if err != nil {
			return nil, fmt.Errorf("GDACS event %d has an invalid location", index)
		}
		observation := makeObservation(item, guid, from, to, current, latitude, longitude, retrievedAt)
		if err := observation.Validate(); err != nil {
			return nil, fmt.Errorf("GDACS event %d failed normalized evidence validation", index)
		}
		seen[guid] = struct{}{}
		observations = append(observations, observation)
	}
	sort.Slice(observations, func(i, j int) bool {
		if observations[i].ObservedFrom.Equal(observations[j].ObservedFrom) {
			return observations[i].ID < observations[j].ID
		}
		return observations[i].ObservedFrom.After(observations[j].ObservedFrom)
	})
	return observations, nil
}

func makeObservation(item rssItem, guid string, from, to time.Time, current bool, latitude, longitude float64, retrievedAt time.Time) evidence.Observation {
	state := "stale"
	if current {
		state = "current"
	}
	claim := strings.TrimSpace(item.Title)
	if description := strings.TrimSpace(item.Description); description != "" && !strings.Contains(claim, description) {
		claim += " " + description
	}
	claim = truncateRunes(claim, evidence.MaxClaimRunes)
	return evidence.Observation{
		SchemaVersion: evidence.SchemaVersion,
		ID:            "gdacs:disaster:" + guid,
		Subject:       evidence.Subject{Kind: "natural-hazard", ID: "gdacs:disaster:" + guid},
		Claim:         claim,
		Source: evidence.Source{
			ID:                 SourceID,
			Name:               "Global Disaster Awareness and Coordination System (GDACS)",
			URL:                FeedURL,
			AttributionURL:     AttributionURL,
			License:            "GDACS terms of use",
			TermsURL:           TermsURL,
			ProductID:          "global-disaster-rss",
			RequiredCitation:   RequiredCitation,
			RequiredDisclaimer: RequiredDisclaimer,
			DisclaimerURL:      TermsURL,
		},
		ObservedFrom: from,
		ObservedTo:   to,
		RetrievedAt:  retrievedAt,
		Location:     &evidence.Location{Latitude: latitude, Longitude: longitude},
		Confidence:   evidence.Confidence{Score: 0, Basis: "unknown"},
		Uncertainty:  evidence.Uncertainty{Note: "GDACS impact and alert levels are model-derived, can be uncertain, and are not official local warnings; point accuracy and numeric confidence intervals are not provided by this feed."},
		Status:       evidence.Status{Availability: "online", Freshness: state, CheckedAt: retrievedAt},
		Provenance:   evidence.Provenance{Steps: []evidence.ProvenanceStep{{Operation: "source-record"}}},
	}
}

func validateItemText(item rssItem) error {
	for _, value := range []string{item.Title, item.Description, item.GUID, item.Subject, item.Link, item.FromDate, item.ToDate, item.IsCurrent, item.GeoRSSPoint} {
		if !utf8.ValidString(value) || len(value) > 4096 || strings.ContainsRune(value, '\x00') {
			return errors.New("event fields are invalid or oversized")
		}
	}
	if strings.TrimSpace(item.Title) == "" || strings.TrimSpace(item.Description) == "" || strings.TrimSpace(item.Subject) == "" {
		return errors.New("event is missing required source metadata")
	}
	return nil
}

func safeEventLink(raw string) bool {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !strings.EqualFold(parsed.Hostname(), "www.gdacs.org") || parsed.User != nil || parsed.Opaque != "" || parsed.Fragment != "" {
		return false
	}
	switch strings.ToLower(parsed.Scheme) {
	case "https":
		return parsed.Port() == "" || parsed.Port() == "443"
	case "http":
		return parsed.Port() == "" || parsed.Port() == "80"
	default:
		return false
	}
}

func parseEventTime(value string) (time.Time, error) {
	value = strings.TrimSpace(value)
	if !(strings.HasSuffix(value, "Z") || strings.HasSuffix(value, "+00:00") || strings.HasSuffix(value, "+0000") || strings.HasSuffix(value, " GMT") || strings.HasSuffix(value, " UTC")) {
		return time.Time{}, errors.New("GDACS timestamp must explicitly use UTC")
	}
	for _, layout := range []string{time.RFC1123Z, time.RFC1123, time.RFC3339, time.RFC3339Nano} {
		parsed, err := time.Parse(layout, value)
		if err == nil {
			_, offset := parsed.Zone()
			if offset != 0 {
				continue
			}
			return parsed.UTC(), nil
		}
	}
	return time.Time{}, errors.New("invalid GDACS timestamp")
}

func parseBoolean(value string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return false, errors.New("invalid boolean")
	}
}

func parsePoint(value string) (float64, float64, error) {
	parts := strings.Fields(value)
	if len(parts) != 2 {
		return 0, 0, errors.New("point must contain latitude and longitude")
	}
	latitude, errLat := strconv.ParseFloat(parts[0], 64)
	longitude, errLon := strconv.ParseFloat(parts[1], 64)
	if errLat != nil || errLon != nil || math.IsNaN(latitude) || math.IsInf(latitude, 0) ||
		math.IsNaN(longitude) || math.IsInf(longitude, 0) || latitude < -90 || latitude > 90 || longitude < -180 || longitude > 180 {
		return 0, 0, errors.New("point is outside WGS84")
	}
	return latitude, longitude, nil
}

func truncateRunes(value string, limit int) string {
	runes := []rune(value)
	if len(runes) > limit {
		return string(runes[:limit])
	}
	return value
}
