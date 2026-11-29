package evidence

import (
	"encoding/json"
	"math"
	"testing"
	"time"
)

func validObservation() Observation {
	now := time.Date(2026, time.November, 14, 12, 0, 0, 0, time.UTC)
	return Observation{
		SchemaVersion: SchemaVersion,
		ID:            "usgs:earthquake:abc123",
		Subject:       Subject{Kind: "natural-hazard", ID: "usgs:abc123"},
		Claim:         "Earthquake of reported magnitude 3.2",
		Source: Source{
			ID: "usgs", Name: "USGS Earthquake Hazards Program",
			URL:            "https://earthquake.usgs.gov/earthquakes/feed/",
			AttributionURL: "https://earthquake.usgs.gov/", License: "public-domain",
			TermsURL: "https://www.usgs.gov/information-policies-and-instructions/copyrights-and-credits",
		},
		ObservedFrom: now.Add(-time.Minute), ObservedTo: now.Add(-time.Minute), RetrievedAt: now,
		Location:    &Location{Latitude: 37.7, Longitude: -122.4, AccuracyMetres: float64Pointer(100)},
		Confidence:  Confidence{Score: 0.8, Basis: "source-reported"},
		Uncertainty: Uncertainty{TimeSeconds: int64Pointer(30), LocationMetres: float64Pointer(100), Note: "provider-reported coordinates"},
		Status:      Status{Availability: "online", Freshness: "current", CheckedAt: now},
		Provenance:  Provenance{Steps: []ProvenanceStep{{Operation: "source-record"}, {Operation: "normalized", InputEvidenceIDs: []string{"upstream:abc123"}}}},
	}
}

func float64Pointer(value float64) *float64 { return &value }
func int64Pointer(value int64) *int64       { return &value }

func TestValidObservationAndDecode(t *testing.T) {
	observation := validObservation()
	if err := observation.Validate(); err != nil {
		t.Fatalf("valid observation rejected: %v", err)
	}
	raw, err := json.Marshal(observation)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := Decode(raw)
	if err != nil {
		t.Fatalf("decode valid observation: %v", err)
	}
	if decoded.ID != observation.ID || decoded.Status.Availability != "online" {
		t.Fatalf("decoded observation differs: %#v", decoded)
	}
}

func TestOfflineStaleObservationIsValid(t *testing.T) {
	observation := validObservation()
	observation.Status.Availability = "offline"
	observation.Status.Freshness = "stale"
	if err := observation.Validate(); err != nil {
		t.Fatalf("offline stale observation rejected: %v", err)
	}
}

func TestValidateRejectsOutOfBoundsAndUnsafeValues(t *testing.T) {
	tests := []struct {
		name string
		edit func(*Observation)
	}{
		{"private person subject", func(o *Observation) { o.Subject.Kind = "person" }},
		{"confidence above one", func(o *Observation) { o.Confidence.Score = 1.01 }},
		{"non-finite coordinate", func(o *Observation) { o.Location.Latitude = math.NaN() }},
		{"invalid longitude", func(o *Observation) { o.Location.Longitude = 181 }},
		{"accuracy exceeds bound", func(o *Observation) {
			o.Location.AccuracyMetres = float64Pointer(MaxLocationAccuracyMetre + 1)
			o.Uncertainty.LocationMetres = float64Pointer(MaxLocationAccuracyMetre + 1)
		}},
		{"uncertainty smaller than reported accuracy", func(o *Observation) { o.Uncertainty.LocationMetres = float64Pointer(99) }},
		{"source URL credentials", func(o *Observation) { o.Source.URL = "https://user:secret@example.test/feed" }},
		{"non-HTTPS source URL", func(o *Observation) { o.Source.URL = "http://example.test/feed" }},
		{"source URL query credentials", func(o *Observation) { o.Source.URL = "https://example.test/feed?access_token=secret" }},
		{"attribution URL fragment", func(o *Observation) { o.Source.AttributionURL = "https://example.test/source#private" }},
		{"terms URL query", func(o *Observation) { o.Source.TermsURL = "https://example.test/terms?key=secret" }},
		{"incomplete product attribution", func(o *Observation) { o.Source.ProductID = "dataset-1" }},
		{"oversized required citation", func(o *Observation) {
			o.Source.ProductID = "dataset-1"
			o.Source.RequiredCitation = string(make([]rune, 513))
			o.Source.RequiredDisclaimer = "Use with caution"
			o.Source.DisclaimerURL = "https://example.test/disclaimer"
		}},
		{"disclaimer URL with fragment", func(o *Observation) {
			o.Source.ProductID = "dataset-1"
			o.Source.RequiredCitation = "Required citation"
			o.Source.RequiredDisclaimer = "Use with caution"
			o.Source.DisclaimerURL = "https://example.test/disclaimer#private"
		}},
		{"reversed observed interval", func(o *Observation) { o.ObservedFrom, o.ObservedTo = o.ObservedTo, o.ObservedFrom.Add(-time.Hour) }},
		{"validity ends before observation interval", func(o *Observation) { until := o.ObservedTo.Add(-time.Nanosecond); o.ValidUntil = &until }},
		{"invalid availability value", func(o *Observation) { o.Status.Availability = "unavailable" }},
		{"unknown provenance operation", func(o *Observation) { o.Provenance.Steps[0].Operation = "fetch-private-profile" }},
		{"oversized claim", func(o *Observation) { o.Claim = string(make([]rune, MaxClaimRunes+1)) }},
		{"control character claim", func(o *Observation) { o.Claim = "claim\nwith line break" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			observation := validObservation()
			test.edit(&observation)
			if err := observation.Validate(); err == nil {
				t.Fatal("invalid observation accepted")
			}
		})
	}
}

func TestValidityMayEqualObservedIntervalEnd(t *testing.T) {
	observation := validObservation()
	validUntil := observation.ObservedTo
	observation.ValidUntil = &validUntil
	if err := observation.Validate(); err != nil {
		t.Fatalf("validity equal to observation end rejected: %v", err)
	}
}

func TestDecodeRejectsUnknownAndDuplicateFields(t *testing.T) {
	raw, err := json.Marshal(validObservation())
	if err != nil {
		t.Fatal(err)
	}
	unknown := append(append([]byte(nil), raw[:len(raw)-1]...), []byte(`,"unexpected":true}`)...)
	if _, err := Decode(unknown); err == nil {
		t.Fatal("unknown field accepted")
	}
	duplicate := append(append([]byte(nil), raw[:len(raw)-1]...), []byte(`,"id":"second"}`)...)
	if _, err := Decode(duplicate); err == nil {
		t.Fatal("duplicate field accepted")
	}
	if _, err := Decode(make([]byte, MaxJSONBytes+1)); err == nil {
		t.Fatal("oversized payload accepted")
	}
}

func TestAssessFreshness(t *testing.T) {
	now := time.Date(2026, time.November, 14, 12, 0, 0, 0, time.UTC)
	observed := now.Add(-time.Hour)
	past := now.Add(-time.Minute)
	future := now.Add(time.Hour)
	tests := []struct {
		name       string
		observed   time.Time
		validUntil *time.Time
		maxAge     time.Duration
		want       string
	}{
		{"age current", observed, nil, 2 * time.Hour, "current"},
		{"age stale", observed, nil, 30 * time.Minute, "stale"},
		{"validity expired", observed, &past, 2 * time.Hour, "stale"},
		{"no policy", observed, nil, 0, "unknown"},
		{"future validity does not force current without age policy", observed, &future, 0, "unknown"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := AssessFreshness(now, test.observed, test.validUntil, test.maxAge); got != test.want {
				t.Fatalf("AssessFreshness() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestSchemaV1CompatibilityAndSchemaV2UnknownMeasurements(t *testing.T) {
	legacy := validObservation()
	legacy.SchemaVersion = 1
	if err := legacy.Validate(); err != nil {
		t.Fatalf("valid v1 record rejected: %v", err)
	}
	legacyData, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if decoded, err := Decode(legacyData); err != nil || decoded.SchemaVersion != 1 {
		t.Fatalf("valid v1 JSON was not preserved: %#v, %v", decoded, err)
	}
	legacy.Uncertainty.TimeSeconds = nil
	if err := legacy.Validate(); err == nil {
		t.Fatal("v1 record with missing numeric uncertainty accepted")
	}

	current := validObservation()
	current.Location.AccuracyMetres = nil
	current.Uncertainty.TimeSeconds = nil
	current.Uncertainty.LocationMetres = nil
	current.Uncertainty.Note = "Source does not provide numeric location or time error bounds."
	if err := current.Validate(); err != nil {
		t.Fatalf("v2 unknown measurements with an explanation rejected: %v", err)
	}
	current.Uncertainty.Note = " "
	if err := current.Validate(); err == nil {
		t.Fatal("v2 unknown measurements without an explanation accepted")
	}
}
