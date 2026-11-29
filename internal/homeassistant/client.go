package homeassistant

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"homeos/internal/manifest"
)

const (
	MaxEntities     = 32
	maxTokenBytes   = 4096
	maxStateBytes   = 32 << 10
	maxStateText    = 256
	maxControlBody  = 32 << 10
	maxFriendlyName = 128
	maxUnitText     = 32
	requestTimeout  = 5 * time.Second
)

var (
	ErrUnavailable = errors.New("Home Assistant is unavailable")
	entityPattern  = regexp.MustCompile(`^[a-z0-9_]{1,64}\.[a-z0-9_]{1,64}$`)
)

// State contains the small, normalized portion of an entity state that HomeOS
// may pass to a read-only assistant. Raw attributes are deliberately omitted.
type State struct {
	EntityID          string    `json:"entityId"`
	State             string    `json:"state"`
	LastChanged       time.Time `json:"lastChanged"`
	FriendlyName      string    `json:"friendlyName,omitempty"`
	UnitOfMeasurement string    `json:"unitOfMeasurement,omitempty"`
}

type ControlConfig struct {
	Token     string
	EntityIDs []string
}

type Client struct {
	base            *url.URL
	token           string
	entities        map[string]struct{}
	controlToken    string
	controlEntities map[string]struct{}
	http            *http.Client
}

// NewClient creates a reader restricted to a literal private IP origin and an
// explicit set of entity IDs. Plain HTTP is accepted only for private or
// loopback addresses; HTTPS is preferred and keeps normal certificate checks.
func NewClient(rawURL, token string, entityIDs []string) (*Client, error) {
	return NewClientWithControl(rawURL, token, entityIDs, ControlConfig{})
}

// NewClientWithControl adds a separate, explicitly allowlisted write token.
// The ordinary read token never gains control permission implicitly.
func NewClientWithControl(rawURL, token string, entityIDs []string, control ControlConfig) (*Client, error) {
	base, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || base == nil || base.Host == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" || (base.Path != "" && base.Path != "/") {
		return nil, errors.New("Home Assistant URL must be a literal private IP origin without credentials, path, query, or fragment")
	}
	if base.Scheme != "https" && base.Scheme != "http" {
		return nil, errors.New("Home Assistant URL must use HTTP or HTTPS")
	}
	ip := net.ParseIP(base.Hostname())
	if ip == nil || !(ip.IsLoopback() || ip.IsPrivate()) {
		return nil, errors.New("Home Assistant URL must use a literal private or loopback IP address")
	}
	if base.Scheme == "http" && !(ip.IsLoopback() || ip.IsPrivate()) {
		return nil, errors.New("Home Assistant HTTP is allowed only on a private or loopback IP address")
	}
	token = strings.TrimSpace(token)
	if token == "" || len(token) > maxTokenBytes || strings.ContainsAny(token, "\r\n\x00") {
		return nil, errors.New("Home Assistant bearer token is invalid")
	}
	for _, r := range token {
		if r < 0x21 || r > 0x7e {
			return nil, errors.New("Home Assistant bearer token is invalid")
		}
	}
	if len(entityIDs) == 0 || len(entityIDs) > MaxEntities {
		return nil, errors.New("Home Assistant requires between 1 and 32 explicit entity IDs")
	}
	allowlist := make(map[string]struct{}, len(entityIDs))
	for _, entityID := range entityIDs {
		if !entityPattern.MatchString(entityID) {
			return nil, errors.New("Home Assistant entity ID is invalid")
		}
		if _, exists := allowlist[entityID]; exists {
			return nil, errors.New("Home Assistant entity IDs must be unique")
		}
		allowlist[entityID] = struct{}{}
	}
	controlEntities := make(map[string]struct{}, len(control.EntityIDs))
	if control.Token != "" || len(control.EntityIDs) > 0 {
		control.Token = strings.TrimSpace(control.Token)
		if err := validateToken(control.Token); err != nil || control.Token == token || len(control.EntityIDs) == 0 || len(control.EntityIDs) > MaxEntities {
			return nil, errors.New("Home Assistant control requires a separate token and between 1 and 32 explicit entity IDs")
		}
		for _, entityID := range control.EntityIDs {
			if !entityPattern.MatchString(entityID) {
				return nil, errors.New("Home Assistant control entity ID is invalid")
			}
			domain, _, _ := strings.Cut(entityID, ".")
			if domain != "light" && domain != "switch" {
				return nil, errors.New("Home Assistant control supports only light and switch entities")
			}
			if _, exists := controlEntities[entityID]; exists {
				return nil, errors.New("Home Assistant control entity IDs must be unique")
			}
			controlEntities[entityID] = struct{}{}
		}
	}
	base.Path = ""
	base.RawPath = ""
	return &Client{base: base, token: token, entities: allowlist, controlToken: control.Token, controlEntities: controlEntities, http: &http.Client{
		Timeout: requestTimeout,
		// Entity state and the bearer token must not leave the configured local
		// network through an environment-configured HTTP proxy.
		Transport:     &http.Transport{Proxy: nil},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func validateToken(token string) error {
	token = strings.TrimSpace(token)
	if token == "" || len(token) > maxTokenBytes || strings.ContainsAny(token, "\r\n\x00") {
		return errors.New("Home Assistant bearer token is invalid")
	}
	for _, r := range token {
		if r < 0x21 || r > 0x7e {
			return errors.New("Home Assistant bearer token is invalid")
		}
	}
	return nil
}

// AllowedEntityIDs returns a stable, sorted copy of the configured allowlist.
func (c *Client) AllowedEntityIDs() []string {
	if c == nil {
		return nil
	}
	out := make([]string, 0, len(c.entities))
	for entityID := range c.entities {
		out = append(out, entityID)
	}
	sort.Strings(out)
	return out
}

func (c *Client) AllowedControlEntityIDs() []string {
	if c == nil {
		return nil
	}
	out := make([]string, 0, len(c.controlEntities))
	for entityID := range c.controlEntities {
		out = append(out, entityID)
	}
	sort.Strings(out)
	return out
}

// ControlEntity issues only idempotent light/switch on/off services for a
// separately configured entity allowlist. It never returns HA response data.
func (c *Client) ControlEntity(ctx context.Context, entityID, service string) error {
	if c == nil || c.base == nil || c.controlToken == "" {
		return ErrUnavailable
	}
	if _, ok := c.controlEntities[entityID]; !ok || (service != "turn_on" && service != "turn_off") {
		return ErrUnavailable
	}
	domain, _, _ := strings.Cut(entityID, ".")
	if domain != "light" && domain != "switch" {
		return ErrUnavailable
	}
	target := *c.base
	target.Path = "/api/services/" + domain + "/" + service
	target.RawPath = target.Path
	body, err := json.Marshal(struct {
		EntityID string `json:"entity_id"`
	}{EntityID: entityID})
	if err != nil {
		return ErrUnavailable
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), strings.NewReader(string(body)))
	if err != nil {
		return ErrUnavailable
	}
	req.Header.Set("Authorization", "Bearer "+c.controlToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	response, err := c.http.Do(req)
	if err != nil {
		return ErrUnavailable
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return ErrUnavailable
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxControlBody+1))
	if err != nil || len(data) > maxControlBody {
		return ErrUnavailable
	}
	return nil
}

// ReadState fetches one configured entity over the Home Assistant REST API.
// No caller-controlled path or query parameter is accepted.
func (c *Client) ReadState(ctx context.Context, entityID string) (State, error) {
	if c == nil || c.base == nil {
		return State{}, ErrUnavailable
	}
	if _, ok := c.entities[entityID]; !ok {
		return State{}, ErrUnavailable
	}
	target := *c.base
	segment := url.PathEscape(entityID)
	target.Path = "/api/states/" + entityID
	target.RawPath = "/api/states/" + segment
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return State{}, ErrUnavailable
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	response, err := c.http.Do(req)
	if err != nil {
		return State{}, ErrUnavailable
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return State{}, ErrUnavailable
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxStateBytes+1))
	if err != nil || len(data) > maxStateBytes || manifest.ValidateJSON(data) != nil {
		return State{}, ErrUnavailable
	}
	var raw struct {
		EntityID    string `json:"entity_id"`
		State       string `json:"state"`
		LastChanged string `json:"last_changed"`
		Attributes  struct {
			FriendlyName      string `json:"friendly_name"`
			UnitOfMeasurement string `json:"unit_of_measurement"`
		} `json:"attributes"`
	}
	if err := json.Unmarshal(data, &raw); err != nil || raw.EntityID != entityID || raw.State == "" || !validText(raw.State, maxStateText) || !validText(raw.Attributes.FriendlyName, maxFriendlyName) || !validText(raw.Attributes.UnitOfMeasurement, maxUnitText) {
		return State{}, ErrUnavailable
	}
	changed, err := time.Parse(time.RFC3339Nano, raw.LastChanged)
	if err != nil {
		return State{}, ErrUnavailable
	}
	return State{EntityID: raw.EntityID, State: raw.State, LastChanged: changed.UTC(), FriendlyName: raw.Attributes.FriendlyName, UnitOfMeasurement: raw.Attributes.UnitOfMeasurement}, nil
}

func validText(value string, max int) bool {
	if len(value) > max || !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}
