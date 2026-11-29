package navidrometransfer

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

type doerFunc func(*http.Request) (*http.Response, error)

func (f doerFunc) Do(request *http.Request) (*http.Response, error) { return f(request) }

func TestSubsonicCallsUseFreshSaltedTokensInPOSTBodies(t *testing.T) {
	var salts []string
	var methods []string
	doer := doerFunc(func(request *http.Request) (*http.Response, error) {
		if request.Method != http.MethodPost || request.URL.RawQuery != "" || request.URL.Host != "127.0.0.1:4533" {
			t.Fatalf("request target = %s %s", request.Method, request.URL.String())
		}
		if request.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
			t.Fatalf("content type = %q", request.Header.Get("Content-Type"))
		}
		body, err := io.ReadAll(request.Body)
		if err != nil {
			t.Fatal(err)
		}
		values, err := url.ParseQuery(string(body))
		if err != nil {
			t.Fatal(err)
		}
		if values.Get("u") != "alice" || values.Get("v") != ProtocolVersion || values.Get("c") != clientName || values.Get("f") != "json" {
			t.Fatalf("fixed Subsonic parameters = %#v", values)
		}
		salt, token := values.Get("s"), values.Get("t")
		if len(salt) < 6 || len(token) != 32 || values.Get("p") != "" || strings.Contains(string(body), "secret") {
			t.Fatalf("unsafe auth fields: %q", body)
		}
		digest := md5.Sum([]byte("secret" + salt))
		if token != hex.EncodeToString(digest[:]) {
			t.Fatalf("token = %q, expected salted token", token)
		}
		salts = append(salts, salt)
		methods = append(methods, request.URL.Path)
		return jsonResponse(`{"subsonic-response":{"status":"ok","version":"1.16.1"}}`), nil
	})
	client, err := NewClient("127.0.0.1", 4533, doer)
	if err != nil {
		t.Fatal(err)
	}
	credentials := Credentials{Username: "alice", Password: "secret"}
	for _, method := range []func() error{
		func() error { return client.Ping(context.Background(), credentials) },
		func() error { _, err := client.ListPlaylists(context.Background(), credentials); return err },
	} {
		if err := method(); err != nil {
			t.Fatal(err)
		}
	}
	if len(salts) != 2 || salts[0] == salts[1] || methods[0] != "/rest/ping.view" || methods[1] != "/rest/getPlaylists.view" {
		t.Fatalf("requests = %v, salts = %v", methods, salts)
	}
}

func TestSubsonicListAndPlaylistDecodeSingleAndMultipleSongs(t *testing.T) {
	responses := []string{
		`{"subsonic-response":{"status":"ok","version":"1.16.1","playlists":{"playlist":{"id":"pl1","name":"Road Mix","songCount":1}}}}`,
		`{"subsonic-response":{"status":"ok","version":"1.16.1","playlist":{"id":"pl1","name":"Road Mix","songCount":1,"entry":{"id":"song1","title":"First","artist":"Band","album":"Record","path":"/Band/Record/First.mp3","duration":180}}}}`,
		`{"subsonic-response":{"status":"ok","version":"1.16.1","searchResult3":{"song":[{"id":"song1","title":"First","artist":"Band","album":"Record","duration":180},{"id":"song2","title":"First","artist":"Other","album":"Record","duration":180}]}}}`,
	}
	index := 0
	client, err := NewClient("127.0.0.1", 4533, doerFunc(func(*http.Request) (*http.Response, error) {
		if index >= len(responses) {
			t.Fatal("unexpected Subsonic request")
		}
		body := responses[index]
		index++
		return jsonResponse(body), nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	credentials := Credentials{Username: "alice", Password: "secret"}
	playlists, err := client.ListPlaylists(context.Background(), credentials)
	if err != nil || len(playlists) != 1 || playlists[0].Name != "Road Mix" {
		t.Fatalf("ListPlaylists() = %#v, %v", playlists, err)
	}
	playlist, err := client.GetPlaylist(context.Background(), credentials, "pl1")
	if err != nil || len(playlist.Entries) != 1 || playlist.Entries[0].Path != "Band/Record/First.mp3" {
		t.Fatalf("GetPlaylist() = %#v, %v", playlist, err)
	}
	songs, err := client.SearchSongs(context.Background(), credentials, "First")
	if err != nil || len(songs) != 2 {
		t.Fatalf("SearchSongs() = %#v, %v", songs, err)
	}
}

func TestSubsonicRejectsInvalidOriginCredentialsAndResponseEnvelopes(t *testing.T) {
	for _, address := range []string{"navidrome", "https://127.0.0.1", "127.0.0.1/"} {
		if _, err := NewClient(address, 4533, nil); err == nil {
			t.Fatalf("NewClient accepted origin %q", address)
		}
	}
	if _, err := NewClient("127.0.0.1", 0, nil); err == nil {
		t.Fatal("NewClient accepted an invalid port")
	}
	for _, responseBody := range []string{
		`{"subsonic-response":{"status":"failed","version":"1.16.1","error":{"code":40}}}`,
		`{"subsonic-response":{"status":"ok","version":"1.15.0"}}`,
		`{"subsonic-response":{"status":"ok","version":"1.16.1"}} {}`, "",
	} {
		client, err := NewClient("127.0.0.1", 4533, doerFunc(func(*http.Request) (*http.Response, error) { return jsonResponse(responseBody), nil }))
		if err != nil {
			t.Fatal(err)
		}
		if err := client.Ping(context.Background(), Credentials{Username: "alice", Password: "secret"}); err == nil {
			t.Fatalf("Ping accepted response %q", responseBody)
		}
	}
	client, err := NewClient("127.0.0.1", 4533, doerFunc(func(*http.Request) (*http.Response, error) {
		return jsonResponse(`{"subsonic-response":{"status":"ok","version":"1.16.1"}}`), nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	for _, credentials := range []Credentials{{}, {Username: "alice", Password: strings.Repeat("x", MaxPassword+1)}, {Username: "bad\nname", Password: "secret"}} {
		if err := client.Ping(context.Background(), credentials); err == nil {
			t.Fatalf("Ping accepted invalid credentials %#v", credentials)
		}
	}
}

func jsonResponse(body string) *http.Response {
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body))}
}
