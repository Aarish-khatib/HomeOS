// Package evidence defines a bounded, source-attributed contract for public
// time and location observations. It performs no collection or network I/O.
package evidence

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"strings"
	"time"

	"homeos/internal/manifest"
)

const (
	SchemaVersion            = 2
	MaxJSONBytes             = 32 << 10
	MaxClaimRunes            = 512
	MaxUncertaintySeconds    = 365 * 24 * 60 * 60
	MaxLocationAccuracyMetre = 20_000_000
	MaxProvenanceSteps       = 16
	MaxInputEvidenceIDs      = 16
)

var idPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,95}$`)

// Observation is one source-attributed public claim with optional WGS84
// position. Raw source payloads and credentials are deliberately not part of
// this contract.
type Observation struct {
	SchemaVersion int         `json:"schemaVersion"`
	ID            string      `json:"id"`
	Subject       Subject     `json:"subject"`
	Claim         string      `json:"claim"`
	Source        Source      `json:"source"`
	ObservedFrom  time.Time   `json:"observedFrom"`
	ObservedTo    time.Time   `json:"observedTo"`
	RetrievedAt   time.Time   `json:"retrievedAt"`
	ValidUntil    *time.Time  `json:"validUntil,omitempty"`
	Location      *Location   `json:"location,omitempty"`
	Confidence    Confidence  `json:"confidence"`
	Uncertainty   Uncertainty `json:"uncertainty"`
	Status        Status      `json:"status"`
	Provenance    Provenance  `json:"provenance"`
}

// SubjectKind intentionally excludes private people and user accounts.
type Subject struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
}

type Source struct {
	ID                 string `json:"id"`
	Name               string `json:"name"`
	URL                string `json:"url"`
	AttributionURL     string `json:"attributionUrl"`
	License            string `json:"license"`
	TermsURL           string `json:"termsUrl,omitempty"`
	ProductID          string `json:"productId,omitempty"`
	RequiredCitation   string `json:"requiredCitation,omitempty"`
	RequiredDisclaimer string `json:"requiredDisclaimer,omitempty"`
	DisclaimerURL      string `json:"disclaimerUrl,omitempty"`
}

// Location uses WGS84 decimal degrees. Accuracy is a radius in metres.
type Location struct {
	Latitude       float64  `json:"latitude"`
	Longitude      float64  `json:"longitude"`
	AccuracyMetres *float64 `json:"accuracyMetres,omitempty"`
}

type Confidence struct {
	Score float64 `json:"score"`
	Basis string  `json:"basis"`
}

type Uncertainty struct {
	TimeSeconds    *int64   `json:"timeSeconds,omitempty"`
	LocationMetres *float64 `json:"locationMetres,omitempty"`
	Note           string   `json:"note,omitempty"`
}

// Status distinguishes fetch availability from data freshness. Offline means
// the observation was read from a local copy; it does not mean it is current.
type Status struct {
	Availability string    `json:"availability"` // online | offline
	Freshness    string    `json:"freshness"`    // current | stale | unknown
	CheckedAt    time.Time `json:"checkedAt"`
}

type Provenance struct {
	Steps []ProvenanceStep `json:"steps"`
}

type ProvenanceStep struct {
	Operation        string   `json:"operation"`
	InputEvidenceIDs []string `json:"inputEvidenceIds,omitempty"`
}

// Decode accepts only the defined contract, rejects duplicate JSON keys,
// unknown fields, and payloads larger than MaxJSONBytes.
func Decode(data []byte) (Observation, error) {
	if len(data) == 0 || len(data) > MaxJSONBytes {
		return Observation{}, fmt.Errorf("evidence JSON size must be between 1 and %d bytes", MaxJSONBytes)
	}
	if err := manifest.ValidateJSON(data); err != nil {
		return Observation{}, fmt.Errorf("invalid evidence JSON: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var observation Observation
	if err := decoder.Decode(&observation); err != nil {
		return Observation{}, fmt.Errorf("decode evidence: %w", err)
	}
	if err := observation.Validate(); err != nil {
		return Observation{}, err
	}
	return observation, nil
}

func (o Observation) Validate() error {
	if (o.SchemaVersion != 1 && o.SchemaVersion != SchemaVersion) || !idPattern.MatchString(o.ID) {
		return errors.New("evidence identity or schema version is invalid")
	}
	if !validSubjectKind(o.Subject.Kind) || !idPattern.MatchString(o.Subject.ID) {
		return errors.New("evidence subject is invalid")
	}
	if !boundedText(o.Claim, MaxClaimRunes) || strings.TrimSpace(o.Claim) == "" {
		return errors.New("evidence claim is empty or exceeds its limit")
	}
	if err := o.Source.Validate(); err != nil {
		return err
	}
	if o.ObservedFrom.IsZero() || o.ObservedTo.IsZero() || o.RetrievedAt.IsZero() || o.ObservedTo.Before(o.ObservedFrom) {
		return errors.New("evidence observation and retrieval times are invalid")
	}
	if o.ValidUntil != nil && (o.ValidUntil.IsZero() || o.ValidUntil.Before(o.ObservedTo)) {
		return errors.New("evidence validity end is invalid")
	}
	if o.Location != nil {
		if err := o.Location.Validate(); err != nil {
			return err
		}
	}
	if math.IsNaN(o.Confidence.Score) || math.IsInf(o.Confidence.Score, 0) || o.Confidence.Score < 0 || o.Confidence.Score > 1 || !validConfidenceBasis(o.Confidence.Basis) {
		return errors.New("evidence confidence is invalid")
	}
	if o.Uncertainty.TimeSeconds != nil && (*o.Uncertainty.TimeSeconds < 0 || *o.Uncertainty.TimeSeconds > MaxUncertaintySeconds) ||
		o.Uncertainty.LocationMetres != nil && (math.IsNaN(*o.Uncertainty.LocationMetres) || math.IsInf(*o.Uncertainty.LocationMetres, 0) ||
			*o.Uncertainty.LocationMetres < 0 || *o.Uncertainty.LocationMetres > MaxLocationAccuracyMetre) ||
		!boundedText(o.Uncertainty.Note, 256) {
		return errors.New("evidence uncertainty is invalid")
	}
	unknownMeasurement := o.Uncertainty.TimeSeconds == nil || o.Uncertainty.LocationMetres == nil || o.Location != nil && o.Location.AccuracyMetres == nil
	if o.SchemaVersion == 1 && unknownMeasurement {
		return errors.New("schema v1 requires every numeric uncertainty and location accuracy value")
	}
	if o.SchemaVersion == SchemaVersion && unknownMeasurement && strings.TrimSpace(o.Uncertainty.Note) == "" {
		return errors.New("schema v2 unknown numeric uncertainty requires an explanatory note")
	}
	if o.Location != nil && o.Location.AccuracyMetres != nil && o.Uncertainty.LocationMetres != nil && *o.Uncertainty.LocationMetres < *o.Location.AccuracyMetres {
		return errors.New("location uncertainty must be at least the location accuracy radius")
	}
	if err := o.Status.Validate(); err != nil {
		return err
	}
	return o.Provenance.Validate()
}

func (s Source) Validate() error {
	if !idPattern.MatchString(s.ID) || !boundedText(s.Name, 128) || strings.TrimSpace(s.Name) == "" ||
		!boundedText(s.License, 128) || strings.TrimSpace(s.License) == "" {
		return errors.New("evidence source identity, name, or license is invalid")
	}
	for _, candidate := range []string{s.URL, s.AttributionURL} {
		if err := validatePublicURL(candidate); err != nil {
			return fmt.Errorf("evidence source URL is invalid: %w", err)
		}
	}
	if s.TermsURL != "" {
		if err := validatePublicURL(s.TermsURL); err != nil {
			return fmt.Errorf("evidence terms URL is invalid: %w", err)
		}
	}
	metadataPresent := s.ProductID != "" || s.RequiredCitation != "" || s.RequiredDisclaimer != "" || s.DisclaimerURL != ""
	if metadataPresent {
		if !boundedText(s.ProductID, 96) || strings.TrimSpace(s.ProductID) == "" ||
			!boundedText(s.RequiredCitation, 512) || strings.TrimSpace(s.RequiredCitation) == "" ||
			!boundedText(s.RequiredDisclaimer, 512) || strings.TrimSpace(s.RequiredDisclaimer) == "" {
			return errors.New("evidence product attribution metadata is incomplete or exceeds its limits")
		}
		if err := validatePublicURL(s.DisclaimerURL); err != nil {
			return fmt.Errorf("evidence disclaimer URL is invalid: %w", err)
		}
	}
	return nil
}

func (l Location) Validate() error {
	if math.IsNaN(l.Latitude) || math.IsInf(l.Latitude, 0) || l.Latitude < -90 || l.Latitude > 90 ||
		math.IsNaN(l.Longitude) || math.IsInf(l.Longitude, 0) || l.Longitude < -180 || l.Longitude > 180 {
		return errors.New("evidence location is outside WGS84 or accuracy bounds")
	}
	if l.AccuracyMetres != nil && (math.IsNaN(*l.AccuracyMetres) || math.IsInf(*l.AccuracyMetres, 0) || *l.AccuracyMetres <= 0 || *l.AccuracyMetres > MaxLocationAccuracyMetre) {
		return errors.New("evidence location is outside WGS84 or accuracy bounds")
	}
	return nil
}

func (s Status) Validate() error {
	if s.Availability != "online" && s.Availability != "offline" {
		return errors.New("evidence availability must be online or offline")
	}
	if s.Freshness != "current" && s.Freshness != "stale" && s.Freshness != "unknown" {
		return errors.New("evidence freshness is invalid")
	}
	if s.CheckedAt.IsZero() {
		return errors.New("evidence status check time is required")
	}
	return nil
}

func (p Provenance) Validate() error {
	if len(p.Steps) == 0 || len(p.Steps) > MaxProvenanceSteps {
		return errors.New("evidence provenance step count is invalid")
	}
	for _, step := range p.Steps {
		if !validOperation(step.Operation) || len(step.InputEvidenceIDs) > MaxInputEvidenceIDs {
			return errors.New("evidence provenance step is invalid")
		}
		for _, id := range step.InputEvidenceIDs {
			if !idPattern.MatchString(id) || id == "" {
				return errors.New("evidence provenance input ID is invalid")
			}
		}
	}
	return nil
}

// AssessFreshness is a pure helper for importers. A zero maxAge means no
// freshness policy was supplied, so the result is unknown unless validUntil
// has already passed.
func AssessFreshness(now, observedAt time.Time, validUntil *time.Time, maxAge time.Duration) string {
	if validUntil != nil && now.After(*validUntil) {
		return "stale"
	}
	if maxAge <= 0 || observedAt.IsZero() || now.IsZero() {
		return "unknown"
	}
	if now.Sub(observedAt) > maxAge {
		return "stale"
	}
	return "current"
}

func validatePublicURL(raw string) error {
	if len(raw) == 0 || len(raw) > 2048 || strings.TrimSpace(raw) != raw {
		return errors.New("URL is empty or too long")
	}
	if strings.ContainsAny(raw, "?#") {
		return errors.New("URL must not contain a query or fragment")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Opaque != "" {
		return errors.New("URL must be absolute and contain no credentials")
	}
	if u.Scheme != "https" {
		return errors.New("URL must use HTTPS")
	}
	return nil
}

func boundedText(value string, maxRunes int) bool {
	if len([]rune(value)) > maxRunes {
		return false
	}
	for _, character := range value {
		if character < 0x20 || character == 0x7f {
			return false
		}
	}
	return true
}

func validSubjectKind(value string) bool {
	switch value {
	case "public-asset", "public-event", "aircraft", "vessel", "natural-hazard", "satellite", "public-camera", "infrastructure":
		return true
	default:
		return false
	}
}

func validConfidenceBasis(value string) bool {
	switch value {
	case "source-reported", "analyst-reviewed", "derived", "unknown":
		return true
	default:
		return false
	}
}

func validOperation(value string) bool {
	switch value {
	case "source-record", "normalized", "geocoded", "estimated", "aggregated", "analyst-reviewed":
		return true
	default:
		return false
	}
}
