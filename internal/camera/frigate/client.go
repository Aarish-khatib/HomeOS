package frigate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	maxStatsBytes = 2 << 20
	maxImageBytes = 8 << 20
	maxEventBytes = 1 << 20
	maxEvents     = 50
)

var ErrUnavailable = errors.New("Frigate is unavailable")

type Camera struct {
	Name         string  `json:"name"`
	CameraFPS    float64 `json:"cameraFps"`
	DetectionFPS float64 `json:"detectionFps"`
}

type Snapshot struct {
	Cameras    []Camera  `json:"cameras"`
	ObservedAt time.Time `json:"observedAt"`
}

// Event is the deliberately small, non-media projection of a Frigate event.
type Event struct {
	ID          string   `json:"id"`
	Label       string   `json:"label"`
	Camera      string   `json:"camera"`
	StartTime   float64  `json:"startTime"`
	EndTime     *float64 `json:"endTime"`
	Zones       []string `json:"zones"`
	HasClip     bool     `json:"hasClip"`
	HasSnapshot bool     `json:"hasSnapshot"`
}

type EventSnapshot struct {
	Events     []Event   `json:"events"`
	ObservedAt time.Time `json:"observedAt"`
}

type Client struct {
	base       *url.URL
	username   string
	password   string
	http       *http.Client
	tokenMu    sync.Mutex
	token      string
	tokenAt    time.Time
	loginRetry time.Time
}

func NewClient(rawURL, username, password string) (*Client, error) {
	base, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || base.Host == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" || (base.Path != "" && base.Path != "/") {
		return nil, errors.New("Frigate URL must be an origin without credentials, path, query, or fragment")
	}
	if base.Scheme != "https" && !(base.Scheme == "http" && (strings.EqualFold(base.Hostname(), "localhost") || isLoopback(base.Hostname()))) {
		return nil, errors.New("Frigate URL must use HTTPS or loopback HTTP")
	}
	if strings.TrimSpace(username) == "" || strings.TrimSpace(password) == "" {
		return nil, errors.New("Frigate username and password are required")
	}
	return &Client{base: base, username: strings.TrimSpace(username), password: password, http: &http.Client{
		Timeout:       8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func (c *Client) Snapshot(ctx context.Context) (Snapshot, error) {
	data, err := c.get(ctx, "/api/stats", nil, maxStatsBytes)
	if err != nil {
		return Snapshot{}, err
	}
	var raw struct {
		Cameras map[string]struct {
			CameraFPS    float64 `json:"camera_fps"`
			DetectionFPS float64 `json:"detection_fps"`
		} `json:"cameras"`
	}
	if err := json.Unmarshal(data, &raw); err != nil || len(raw.Cameras) > 256 {
		return Snapshot{}, ErrUnavailable
	}
	out := Snapshot{Cameras: make([]Camera, 0, len(raw.Cameras)), ObservedAt: time.Now().UTC()}
	for name, status := range raw.Cameras {
		if !validCameraName(name) || !finiteNonNegative(status.CameraFPS) || !finiteNonNegative(status.DetectionFPS) {
			return Snapshot{}, ErrUnavailable
		}
		out.Cameras = append(out.Cameras, Camera{Name: name, CameraFPS: status.CameraFPS, DetectionFPS: status.DetectionFPS})
	}
	sort.Slice(out.Cameras, func(i, j int) bool { return out.Cameras[i].Name < out.Cameras[j].Name })
	return out, nil
}

// RecentEvents fetches at most 50 Frigate event records, then projects only
// fields approved for the HomeOS private-camera API. Unknown upstream fields
// such as sub_label, thumbnail, model metadata, and data are discarded.
func (c *Client) RecentEvents(ctx context.Context, camera string, limit int) (EventSnapshot, error) {
	if limit < 1 || limit > maxEvents || (camera != "" && !validCameraName(camera)) {
		return EventSnapshot{}, errors.New("invalid Frigate event query")
	}
	query := url.Values{
		"limit":              {fmt.Sprintf("%d", limit)},
		"include_thumbnails": {"0"},
		"timezone":           {"utc"},
	}
	if camera != "" {
		query.Set("camera", camera)
	}
	data, err := c.get(ctx, "/api/events", query, maxEventBytes)
	if err != nil {
		return EventSnapshot{}, err
	}
	var raw []struct {
		ID          string   `json:"id"`
		Label       string   `json:"label"`
		Camera      string   `json:"camera"`
		StartTime   *float64 `json:"start_time"`
		EndTime     *float64 `json:"end_time"`
		Zones       []string `json:"zones"`
		HasClip     *bool    `json:"has_clip"`
		HasSnapshot *bool    `json:"has_snapshot"`
	}
	if err := json.Unmarshal(data, &raw); err != nil || raw == nil || len(raw) > limit || len(raw) > maxEvents {
		return EventSnapshot{}, ErrUnavailable
	}
	out := EventSnapshot{Events: make([]Event, 0, len(raw)), ObservedAt: time.Now().UTC()}
	seenIDs := make(map[string]struct{}, len(raw))
	for _, item := range raw {
		if !validEventID(item.ID) || !validSafeText(item.Label, 64) || !validCameraName(item.Camera) ||
			(camera != "" && item.Camera != camera) || item.StartTime == nil || !finiteEventTime(*item.StartTime) ||
			(item.EndTime != nil && (!finiteEventTime(*item.EndTime) || *item.EndTime < *item.StartTime)) ||
			item.HasClip == nil || item.HasSnapshot == nil || item.Zones == nil || len(item.Zones) > 32 {
			return EventSnapshot{}, ErrUnavailable
		}
		if _, exists := seenIDs[item.ID]; exists {
			return EventSnapshot{}, ErrUnavailable
		}
		seenIDs[item.ID] = struct{}{}
		zones := make([]string, 0, len(item.Zones))
		seenZones := make(map[string]struct{}, len(item.Zones))
		for _, zone := range item.Zones {
			if !validSafeText(zone, 64) {
				return EventSnapshot{}, ErrUnavailable
			}
			if _, exists := seenZones[zone]; exists {
				return EventSnapshot{}, ErrUnavailable
			}
			seenZones[zone] = struct{}{}
			zones = append(zones, zone)
		}
		out.Events = append(out.Events, Event{ID: item.ID, Label: item.Label, Camera: item.Camera,
			StartTime: *item.StartTime, EndTime: item.EndTime, Zones: zones, HasClip: *item.HasClip, HasSnapshot: *item.HasSnapshot})
	}
	return out, nil
}

func (c *Client) BirdseyeJPEG(ctx context.Context, height int) ([]byte, error) {
	if height < 0 || height > 2160 {
		return nil, errors.New("Birdseye image height must be between 0 and 2160")
	}
	path := "/api/birdseye/latest.jpg"
	query := url.Values{}
	if height > 0 {
		query.Set("h", fmt.Sprintf("%d", height))
	}
	data, err := c.get(ctx, path, query, maxImageBytes)
	if err != nil {
		return nil, err
	}
	if len(data) < 4 || data[0] != 0xff || data[1] != 0xd8 || data[len(data)-2] != 0xff || data[len(data)-1] != 0xd9 {
		return nil, ErrUnavailable
	}
	return data, nil
}

func (c *Client) get(ctx context.Context, path string, query url.Values, maxBytes int64) ([]byte, error) {
	token, err := c.getToken(ctx, false, "")
	if err != nil {
		return nil, ErrUnavailable
	}
	data, status, err := c.request(ctx, path, query, maxBytes, token)
	if err != nil {
		return nil, ErrUnavailable
	}
	if status == http.StatusUnauthorized {
		token, err = c.getToken(ctx, true, token)
		if err != nil {
			return nil, ErrUnavailable
		}
		data, status, err = c.request(ctx, path, query, maxBytes, token)
	}
	if err != nil || status != http.StatusOK {
		return nil, ErrUnavailable
	}
	return data, nil
}

func (c *Client) request(ctx context.Context, path string, query url.Values, maxBytes int64, token string) ([]byte, int, error) {
	target := *c.base
	target.Path = path
	target.RawPath = ""
	if query != nil {
		target.RawQuery = query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json, image/jpeg")
	response, err := c.http.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusUnauthorized {
		return nil, response.StatusCode, nil
	}
	if response.StatusCode != http.StatusOK {
		return nil, response.StatusCode, nil
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxBytes+1))
	if err != nil || int64(len(data)) > maxBytes {
		return nil, 0, ErrUnavailable
	}
	return data, response.StatusCode, nil
}

func (c *Client) getToken(ctx context.Context, force bool, oldToken string) (string, error) {
	c.tokenMu.Lock()
	defer c.tokenMu.Unlock()
	now := time.Now()
	if force && oldToken != "" && c.token != oldToken {
		return c.token, nil
	}
	if !force && c.token != "" && now.Sub(c.tokenAt) < 12*time.Hour {
		return c.token, nil
	}
	if now.Before(c.loginRetry) {
		return "", ErrUnavailable
	}
	body, err := json.Marshal(map[string]string{"user": c.username, "password": c.password})
	if err != nil {
		return "", ErrUnavailable
	}
	target := *c.base
	target.Path = "/api/login"
	target.RawPath = ""
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), strings.NewReader(string(body)))
	if err != nil {
		return "", ErrUnavailable
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	response, err := c.http.Do(req)
	if err != nil {
		c.loginRetry = now.Add(30 * time.Second)
		return "", ErrUnavailable
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		c.loginRetry = now.Add(30 * time.Second)
		return "", ErrUnavailable
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
	for _, cookie := range response.Cookies() {
		if cookie.Name == "frigate_token" && cookie.Value != "" {
			c.token = cookie.Value
			c.tokenAt = now
			c.loginRetry = time.Time{}
			return c.token, nil
		}
	}
	c.loginRetry = now.Add(30 * time.Second)
	return "", ErrUnavailable
}

func validCameraName(name string) bool {
	if len(name) == 0 || len(name) > 64 {
		return false
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z') && !(r >= 'A' && r <= 'Z') && !(r >= '0' && r <= '9') && r != '_' && r != '-' {
			return false
		}
	}
	return true
}

func finiteNonNegative(value float64) bool {
	return value >= 0 && value < 1e9
}

func validEventID(value string) bool {
	if len(value) == 0 || len(value) > 128 {
		return false
	}
	for _, r := range value {
		if !(r >= 'a' && r <= 'z') && !(r >= 'A' && r <= 'Z') && !(r >= '0' && r <= '9') && r != '_' && r != '-' && r != '.' {
			return false
		}
	}
	return true
}

func validSafeText(value string, maxBytes int) bool {
	if len(value) == 0 || len(value) > maxBytes || !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func finiteEventTime(value float64) bool {
	return value >= 0 && value < 1e12
}

func isLoopback(host string) bool {
	parsed := net.ParseIP(host)
	return parsed != nil && parsed.IsLoopback()
}
