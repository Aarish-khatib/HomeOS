package navidrometransfer

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	ProtocolVersion = "1.16.1"
	clientName      = "homeos"
	MaxUsername     = 128
	MaxPassword     = 1024
	MaxResponse     = 1 << 20
	MaxSearchItems  = 25
)

var ErrUpstream = errors.New("Navidrome playlist service failed")

type HTTPDoer interface {
	Do(*http.Request) (*http.Response, error)
}

type Credentials struct {
	Username string
	Password string
}

type Client struct {
	baseURL string
	doer    HTTPDoer
}

type Song struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Artist   string `json:"artist"`
	Album    string `json:"album"`
	Path     string `json:"path"`
	Duration int    `json:"duration"`
}

type Playlist struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Owner     string `json:"owner"`
	SongCount int    `json:"songCount"`
	Public    bool   `json:"public"`
	Entries   []Song `json:"entry,omitempty"`
}

type responseEnvelope struct {
	Status  string          `json:"status"`
	Version string          `json:"version"`
	Error   json.RawMessage `json:"error"`
}

func NewClient(address string, port int, doer HTTPDoer) (*Client, error) {
	ip := net.ParseIP(address)
	if ip == nil || port < 1 || port > 65535 {
		return nil, ErrUpstream
	}
	if doer == nil {
		transport := &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			ResponseHeaderTimeout: 10 * time.Second, TLSHandshakeTimeout: 5 * time.Second, MaxIdleConnsPerHost: 2}
		client := &http.Client{Transport: transport, Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		doer = client
	}
	if client, ok := doer.(*http.Client); ok {
		copy := *client
		copy.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		doer = &copy
	}
	return &Client{baseURL: "http://" + net.JoinHostPort(ip.String(), strconv.Itoa(port)) + "/rest/", doer: doer}, nil
}

func (c *Client) Ping(ctx context.Context, credentials Credentials) error {
	return c.call(ctx, credentials, "ping", nil, nil)
}

func (c *Client) ListPlaylists(ctx context.Context, credentials Credentials) ([]Playlist, error) {
	var payload struct {
		Playlists struct {
			Playlist json.RawMessage `json:"playlist"`
		} `json:"playlists"`
	}
	if err := c.call(ctx, credentials, "getPlaylists", nil, &payload); err != nil {
		return nil, err
	}
	var playlists []Playlist
	if err := decodeObjectOrArray(payload.Playlists.Playlist, &playlists); err != nil || len(playlists) > maxPlaylists {
		return nil, ErrUpstream
	}
	for i := range playlists {
		if !validID(playlists[i].ID) || !validText(playlists[i].Name, maxPlaylistNameBytes) || playlists[i].SongCount < 0 || playlists[i].SongCount > maxTracksPerPlaylist {
			return nil, ErrUpstream
		}
	}
	return playlists, nil
}

func (c *Client) GetPlaylist(ctx context.Context, credentials Credentials, id string) (Playlist, error) {
	if !validID(id) {
		return Playlist{}, ErrUpstream
	}
	var payload struct {
		Playlist struct {
			ID        string          `json:"id"`
			Name      string          `json:"name"`
			Owner     string          `json:"owner"`
			SongCount int             `json:"songCount"`
			Public    bool            `json:"public"`
			Entry     json.RawMessage `json:"entry"`
		} `json:"playlist"`
	}
	if err := c.call(ctx, credentials, "getPlaylist", url.Values{"id": {id}}, &payload); err != nil {
		return Playlist{}, err
	}
	playlist := Playlist{ID: payload.Playlist.ID, Name: payload.Playlist.Name, Owner: payload.Playlist.Owner,
		SongCount: payload.Playlist.SongCount, Public: payload.Playlist.Public}
	if !validID(playlist.ID) || playlist.ID != id || !validText(playlist.Name, maxPlaylistNameBytes) {
		return Playlist{}, ErrUpstream
	}
	if err := decodeObjectOrArray(payload.Playlist.Entry, &playlist.Entries); err != nil || len(playlist.Entries) > maxTracksPerPlaylist {
		return Playlist{}, ErrUpstream
	}
	if playlist.SongCount != len(playlist.Entries) {
		return Playlist{}, ErrUpstream
	}
	for index := range playlist.Entries {
		song := &playlist.Entries[index]
		song.Path = portablePath(song.Path)
		if !validID(song.ID) || !validText(song.Title, maxTrackFieldBytes) || !validText(song.Artist, maxTrackFieldBytes) ||
			!validText(song.Album, maxTrackFieldBytes) || !validRelativePath(song.Path) || song.Duration < 0 || song.Duration > maxTrackDurationSeconds {
			return Playlist{}, ErrUpstream
		}
	}
	return playlist, nil
}

func (c *Client) SearchSongs(ctx context.Context, credentials Credentials, query string) ([]Song, error) {
	if !validText(query, maxTrackFieldBytes) {
		return nil, ErrUpstream
	}
	var payload struct {
		SearchResult struct {
			Song json.RawMessage `json:"song"`
		} `json:"searchResult3"`
	}
	values := url.Values{"query": {query}, "songCount": {strconv.Itoa(MaxSearchItems)}, "songOffset": {"0"}, "artistCount": {"0"}, "albumCount": {"0"}}
	if err := c.call(ctx, credentials, "search3", values, &payload); err != nil {
		return nil, err
	}
	var songs []Song
	if err := decodeObjectOrArray(payload.SearchResult.Song, &songs); err != nil || len(songs) > MaxSearchItems {
		return nil, ErrUpstream
	}
	for _, song := range songs {
		if !validID(song.ID) || !validText(song.Title, maxTrackFieldBytes) || !validText(song.Artist, maxTrackFieldBytes) ||
			!validText(song.Album, maxTrackFieldBytes) || song.Duration < 0 || song.Duration > maxTrackDurationSeconds {
			return nil, ErrUpstream
		}
	}
	return songs, nil
}

func (c *Client) CreatePlaylist(ctx context.Context, credentials Credentials, name string, songIDs []string) error {
	if !validText(name, maxPlaylistNameBytes) || len(songIDs) == 0 || len(songIDs) > maxTracksPerPlaylist {
		return ErrUpstream
	}
	values := url.Values{"name": {name}}
	for _, id := range songIDs {
		if !validID(id) {
			return ErrUpstream
		}
		values.Add("songId", id)
	}
	return c.call(ctx, credentials, "createPlaylist", values, nil)
}

func (c *Client) call(ctx context.Context, credentials Credentials, method string, extra url.Values, out any) error {
	if c == nil || c.doer == nil || !validCredentials(credentials) || !validMethod(method) {
		return ErrUpstream
	}
	saltBytes := make([]byte, 18)
	if _, err := rand.Read(saltBytes); err != nil {
		return ErrUpstream
	}
	salt := hex.EncodeToString(saltBytes)
	passwordBytes := []byte(credentials.Password)
	defer clear(passwordBytes)
	material := make([]byte, 0, len(passwordBytes)+len(salt))
	material = append(material, passwordBytes...)
	material = append(material, salt...)
	digest := md5.Sum(material) // Required by the Subsonic token-authentication protocol.
	clear(material)
	values := url.Values{"u": {credentials.Username}, "t": {hex.EncodeToString(digest[:])}, "s": {salt},
		"v": {ProtocolVersion}, "c": {clientName}, "f": {"json"}}
	for key, items := range extra {
		if key == "u" || key == "t" || key == "s" || key == "v" || key == "c" || key == "f" {
			return ErrUpstream
		}
		for _, item := range items {
			values.Add(key, item)
		}
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+method+".view", strings.NewReader(values.Encode()))
	if err != nil {
		return ErrUpstream
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept", "application/json")
	response, err := c.doer.Do(request)
	if err != nil {
		return ErrUpstream
	}
	defer response.Body.Close()
	contentType, _, contentTypeErr := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if response.StatusCode != http.StatusOK || response.Body == nil || response.ContentLength > MaxResponse || contentTypeErr != nil || contentType != "application/json" {
		return ErrUpstream
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, MaxResponse+1))
	if err != nil || len(body) == 0 || len(body) > MaxResponse || !json.Valid(body) || rejectDuplicateJSONKeys(body) != nil {
		return ErrUpstream
	}
	var envelope struct {
		Response responseEnvelope `json:"subsonic-response"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil || envelope.Response.Status != "ok" || envelope.Response.Version != ProtocolVersion || len(envelope.Response.Error) != 0 {
		return ErrUpstream
	}
	if out == nil {
		return nil
	}
	var decoded struct {
		Response json.RawMessage `json:"subsonic-response"`
	}
	if err := json.Unmarshal(body, &decoded); err != nil {
		return ErrUpstream
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(decoded.Response, &object); err != nil {
		return ErrUpstream
	}
	delete(object, "status")
	delete(object, "version")
	delete(object, "error")
	payload, err := json.Marshal(object)
	if err != nil {
		return ErrUpstream
	}
	if err := json.Unmarshal(payload, out); err != nil {
		return ErrUpstream
	}
	return nil
}

func decodeObjectOrArray(raw json.RawMessage, out any) error {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return nil
	}
	if raw[0] == '{' {
		var one map[string]json.RawMessage
		if err := json.Unmarshal(raw, &one); err != nil || len(one) == 0 {
			return ErrUpstream
		}
		raw = append(append([]byte{'['}, raw...), ']')
	}
	if len(raw) == 0 || raw[0] != '[' {
		return ErrUpstream
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("invalid Navidrome list response: %w", ErrUpstream)
	}
	return nil
}

func validCredentials(credentials Credentials) bool {
	return validText(credentials.Username, MaxUsername) && credentials.Password != "" && len(credentials.Password) <= MaxPassword && !hasControl(credentials.Password)
}

func validMethod(method string) bool {
	switch method {
	case "ping", "getPlaylists", "getPlaylist", "search3", "createPlaylist":
		return true
	default:
		return false
	}
}
