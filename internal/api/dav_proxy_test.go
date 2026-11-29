package api

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"homeos/internal/authz"
	"homeos/internal/manifest"
	"homeos/internal/store"
)

func TestDAVProxyPropagatesCallerCancellation(t *testing.T) {
	type receivedRequest struct {
		body string
		err  error
	}
	received := make(chan receivedRequest, 1)
	bodyForwarded := make(chan struct{})
	upstreamCanceled := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		received <- receivedRequest{body: string(body), err: err}
		close(bodyForwarded)
		<-r.Context().Done()
		close(upstreamCanceled)
	}))
	defer upstream.Close()
	target, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(target.Port())
	if err != nil {
		t.Fatal(err)
	}
	transport := newAppProxyTransport()
	defer transport.CloseIdleConnections()
	server := &Server{config: Config{PublicOrigin: "https://homeos.test"}, appProxyTransport: transport}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	request := httptest.NewRequest(http.MethodPut, "https://homeos.test/dav/calendar.ics", strings.NewReader("bounded calendar body"))
	request = request.WithContext(ctx)
	response := httptest.NewRecorder()
	proxyDone := make(chan struct{})
	go func() {
		select {
		case <-bodyForwarded:
			cancel()
		case <-time.After(2 * time.Second):
			cancel()
		}
	}()
	go func() {
		server.proxyDAVRequest(response, request, target.Hostname(), port)
		close(proxyDone)
	}()
	select {
	case got := <-received:
		if got.err != nil || got.body != "bounded calendar body" {
			t.Fatalf("upstream body = %q, err=%v", got.body, got.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("upstream did not receive the bounded request body")
	}
	select {
	case <-upstreamCanceled:
	case <-time.After(2 * time.Second):
		t.Fatal("caller cancellation did not reach the upstream request")
	}
	select {
	case <-proxyDone:
	case <-time.After(2 * time.Second):
		t.Fatal("reverse proxy did not return after caller cancellation")
	}
}

type mutableDAVGrantSource struct {
	Repository
	grants interface {
		ListRoleGrants(context.Context, string) ([]store.RoleGrant, error)
	}
	revoked bool
}

func (r *mutableDAVGrantSource) ListRoleGrants(ctx context.Context, subject string) ([]store.RoleGrant, error) {
	if r.revoked {
		return nil, nil
	}
	return r.grants.ListRoleGrants(ctx, subject)
}

func TestDAVProxyRechecksCredentialAccountAndGrantRevocationPerRequest(t *testing.T) {
	for _, scenario := range []string{"credential", "account", "grant", "app-removal"} {
		t.Run(scenario, func(t *testing.T) {
			var upstreamCalls int
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				upstreamCalls++
				w.WriteHeader(http.StatusMultiStatus)
			}))
			defer upstream.Close()
			upstreamURL, err := url.Parse(upstream.URL)
			if err != nil {
				t.Fatal(err)
			}
			server, repository, _, _ := newTestServer(t, "operator")
			defer repository.Close()
			if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", AppID: "calendar", Role: "operator"}); err != nil {
				t.Fatal(err)
			}
			rawManifest, err := os.ReadFile("../../catalog/starter/manifests/calendar.json")
			if err != nil {
				t.Fatal(err)
			}
			app, err := manifest.Parse(rawManifest)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := repository.Install(context.Background(), app); err != nil {
				t.Fatal(err)
			}
			if err := repository.SetAppState(context.Background(), "calendar", "running", "ready"); err != nil {
				t.Fatal(err)
			}
			server.host = apiStatusHost{output: []byte(`[{"Service":"radicale","State":"running","Health":"healthy"}]`)}
			server.appProxyTransport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
				if strings.HasPrefix(address, "172.20.0.2:") {
					address = upstreamURL.Host
				}
				return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, address)
			}

			password := base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
			digest := sha256.Sum256([]byte(password))
			credential := store.DAVCredential{ID: strings.Repeat("c", 32), Owner: "user-1", DeviceID: "device-1", AppID: "calendar",
				SecretHash: hex.EncodeToString(digest[:]), CreatedAt: time.Now().UTC().Truncate(time.Second)}
			requestHash := sha256.Sum256([]byte("revocation matrix " + scenario))
			if _, created, err := repository.CreateDAVCredential(context.Background(), credential, strings.Repeat("k", 24), hex.EncodeToString(requestHash[:])); err != nil || !created {
				t.Fatalf("create test credential: created=%v err=%v", created, err)
			}
			grantSource := &mutableDAVGrantSource{Repository: repository, grants: repository}
			access, err := authz.NewManager(grantSource)
			if err != nil {
				t.Fatal(err)
			}
			server.access = access
			doRequest := func() *httptest.ResponseRecorder {
				req := httptest.NewRequest(http.MethodGet, "https://homeos.test/dav/", nil)
				req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(credential.ID+":"+password)))
				response := httptest.NewRecorder()
				server.Handler().ServeHTTP(response, req)
				return response
			}
			if response := doRequest(); response.Code != http.StatusMultiStatus || upstreamCalls != 1 {
				t.Fatalf("initial authorized request = %d %s; upstream calls=%d", response.Code, response.Body.String(), upstreamCalls)
			}
			credentials, err := repository.ListDAVCredentials(context.Background(), "user-1")
			if err != nil || len(credentials) != 1 || credentials[0].LastUsedAt.IsZero() {
				t.Fatalf("successful request did not record last use: %#v, err=%v", credentials, err)
			}
			lastUsed := credentials[0].LastUsedAt
			switch scenario {
			case "credential":
				if found, err := repository.RevokeDAVCredential(context.Background(), credential.ID, "user-1", false, time.Now().UTC()); err != nil || !found {
					t.Fatalf("revoke credential: found=%v err=%v", found, err)
				}
			case "account":
				if err := repository.PutUser(context.Background(), store.User{Subject: "user-1", DisplayName: "Disabled", Disabled: true}); err != nil {
					t.Fatal(err)
				}
			case "grant":
				grantSource.revoked = true
			case "app-removal":
				if err := repository.SetAppState(context.Background(), "calendar", "removed", "test removal"); err != nil {
					t.Fatal(err)
				}
				if _, err := repository.Install(context.Background(), app); err != nil {
					t.Fatalf("restage removed calendar: %v", err)
				}
				if err := repository.SetAppState(context.Background(), "calendar", "running", ""); err != nil {
					t.Fatalf("simulate calendar reinstall: %v", err)
				}
			}
			response := doRequest()
			if response.Code != http.StatusUnauthorized && response.Code != http.StatusForbidden {
				t.Fatalf("request after %s revocation = %d %s; want denied", scenario, response.Code, response.Body.String())
			}
			if upstreamCalls != 1 {
				t.Fatalf("request after %s revocation reached upstream; calls=%d", scenario, upstreamCalls)
			}
			credentials, err = repository.ListDAVCredentials(context.Background(), "user-1")
			if err != nil || len(credentials) != 1 || !credentials[0].LastUsedAt.Equal(lastUsed) {
				t.Fatalf("denied request after %s revocation changed last-use: %#v, err=%v", scenario, credentials, err)
			}
		})
	}
}

func TestDAVProxyAuthenticatesEveryRequestAndReplacesIdentityHeaders(t *testing.T) {
	var seen int
	var seenAuth, seenCookie, seenRemote, seenScript, seenForwarded string
	var seenForwardedHost, seenForwardedProto, seenForwardedPort string
	var seenPath, seenMethod string
	streamingFirstByte := make(chan error, 1)
	partialUploadFirstByte := make(chan error, 1)
	partialUploadReadErr := make(chan error, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen++
		seenAuth, seenCookie = r.Header.Get("Authorization"), r.Header.Get("Cookie")
		seenRemote, seenScript = r.Header.Get("Remote-User"), r.Header.Get("X-Script-Name")
		seenForwarded, seenPath, seenMethod = r.Header.Get("Forwarded"), r.URL.RequestURI(), r.Method
		seenForwardedHost, seenForwardedProto, seenForwardedPort = r.Header.Get("X-Forwarded-Host"), r.Header.Get("X-Forwarded-Proto"), r.Header.Get("X-Forwarded-Port")
		if r.URL.Path == "/dav/streaming.ics" || r.URL.Path == "/dav/cancel.ics" {
			var first [1]byte
			_, readErr := io.ReadFull(r.Body, first[:])
			if r.URL.Path == "/dav/streaming.ics" {
				streamingFirstByte <- readErr
			} else {
				partialUploadFirstByte <- readErr
			}
			if readErr == nil {
				_, copyErr := io.Copy(io.Discard, r.Body)
				if r.URL.Path == "/dav/cancel.ics" {
					partialUploadReadErr <- copyErr
				}
			}
		} else {
			_, _ = io.Copy(io.Discard, r.Body)
		}
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusMultiStatus)
		_, _ = w.Write([]byte("upstream response"))
	}))
	defer upstream.Close()
	parsed, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	var upstreamPort int
	if _, err := fmt.Sscan(parsed.Port(), &upstreamPort); err != nil {
		t.Fatal(err)
	}

	server, repository, _, _ := newTestServer(t, "operator")
	defer repository.Close()
	authNow := time.Now().UTC()
	server.davAuthFailures = newDAVAuthFailureLimiter(func() time.Time { return authNow })
	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", AppID: "calendar", Role: "operator"}); err != nil {
		t.Fatal(err)
	}
	rawManifest, err := os.ReadFile("../../catalog/starter/manifests/calendar.json")
	if err != nil {
		t.Fatal(err)
	}
	app, err := manifest.Parse(rawManifest)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repository.Install(context.Background(), app); err != nil {
		t.Fatal(err)
	}
	if err := repository.SetAppState(context.Background(), "calendar", "running", "ready"); err != nil {
		t.Fatal(err)
	}
	server.host = apiStatusHost{output: []byte(`[{"Service":"radicale","State":"running","Health":"healthy"}]`)}
	server.appProxyTransport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if strings.HasPrefix(address, "172.20.0.2:") {
			address = parsed.Host
		}
		return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, address)
	}

	password := base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	digest := sha256.Sum256([]byte(password))
	credential := store.DAVCredential{ID: strings.Repeat("a", 32), Owner: "user-1", DeviceID: "device-1", AppID: "calendar",
		SecretHash: hex.EncodeToString(digest[:]), CreatedAt: time.Now().UTC().Truncate(time.Second)}
	requestHash := sha256.Sum256([]byte("dav test credential"))
	if _, created, err := repository.CreateDAVCredential(context.Background(), credential, strings.Repeat("i", 24), hex.EncodeToString(requestHash[:])); err != nil || !created {
		t.Fatalf("create test credential: created=%v err=%v", created, err)
	}

	request := httptest.NewRequest("PROPFIND", "https://homeos.test/dav/?depth=1", strings.NewReader("<propfind/>"))
	request.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(credential.ID+":"+password)))
	request.Header.Set("Cookie", "session=client")
	request.Header.Set("Remote-User", "attacker")
	request.Header.Set("X-Remote-User", "attacker")
	request.Header.Set("X-Script-Name", "/attacker")
	request.Header.Set("X-Forwarded-For", "192.0.2.1")
	request.Header.Set("X-Forwarded-Host", "attacker.invalid")
	request.Header.Set("X-Forwarded-Proto", "http")
	request.Header.Set("X-Forwarded-Port", "80")
	request.Header.Set("Forwarded", "for=192.0.2.1")
	response := &davReadDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusMultiStatus || seen != 1 {
		t.Fatalf("DAV proxy response = %d %s, upstream calls=%d", response.Code, response.Body.String(), seen)
	}
	if seenAuth != "" || seenCookie != "" || seenRemote != radicalePrincipal || seenScript != "/dav" || seenForwarded != "" || seenPath != "/dav/?depth=1" {
		t.Fatalf("upstream request leaked or lost fields: auth=%q cookie=%q remote=%q script=%q forwarded=%q path=%q", seenAuth, seenCookie, seenRemote, seenScript, seenForwarded, seenPath)
	}
	if seenForwardedHost != "homeos.test" || seenForwardedProto != "https" || seenForwardedPort != "443" {
		t.Fatalf("untrusted forwarded headers were not replaced by the fixed origin: host=%q proto=%q port=%q", seenForwardedHost, seenForwardedProto, seenForwardedPort)
	}
	if len(response.deadlines) != 2 || time.Until(response.deadlines[0]) < davBodyReadTimeout-time.Second || !response.deadlines[1].IsZero() {
		t.Fatalf("DAV body deadline was not bounded and reset: %#v", response.deadlines)
	}
	credentials, err := repository.ListDAVCredentials(context.Background(), "user-1")
	if err != nil || len(credentials) != 1 || credentials[0].LastUsedAt.IsZero() {
		t.Fatalf("successful DAV request did not record last use: %#v, err=%v", credentials, err)
	}
	firstUsedAt := credentials[0].LastUsedAt
	put := httptest.NewRequest("PUT", "https://homeos.test/dav/calendar.ics", strings.NewReader("BEGIN:VCALENDAR\r\nEND:VCALENDAR"))
	put.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(credential.ID+":"+password)))
	putResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(putResponse, put)
	if putResponse.Code != http.StatusMultiStatus || seen != 2 || seenMethod != http.MethodPut {
		t.Fatalf("authorized DAV write = %d %s, upstream calls=%d method=%q", putResponse.Code, putResponse.Body.String(), seen, seenMethod)
	}
	credentials, err = repository.ListDAVCredentials(context.Background(), "user-1")
	if err != nil || len(credentials) != 1 || credentials[0].LastUsedAt.Before(firstUsedAt) {
		t.Fatalf("second successful DAV request lost last-use state: %#v, err=%v", credentials, err)
	}
	if response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("DAV response cache policy = %q", response.Header().Get("Cache-Control"))
	}
	oversized := httptest.NewRequest("PUT", "https://homeos.test/dav/calendar.ics", strings.NewReader(strings.Repeat("x", maxDAVRequestBody+1)))
	oversized.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(credential.ID+":"+password)))
	oversizedResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(oversizedResponse, oversized)
	if oversizedResponse.Code != http.StatusRequestEntityTooLarge || seen != 2 {
		t.Fatalf("oversized request = %d, upstream calls=%d", oversizedResponse.Code, seen)
	}
	unknownLengthOversized := httptest.NewRequest("PUT", "https://homeos.test/dav/calendar.ics", strings.NewReader(strings.Repeat("x", maxDAVRequestBody+1)))
	unknownLengthOversized.ContentLength = -1
	unknownLengthOversized.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(credential.ID+":"+password)))
	unknownLengthResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(unknownLengthResponse, unknownLengthOversized)
	if unknownLengthResponse.Code != http.StatusRequestEntityTooLarge || seen != 2 {
		t.Fatalf("unknown-length oversized request = %d, upstream calls=%d", unknownLengthResponse.Code, seen)
	}
	unchanged, err := repository.ListDAVCredentials(context.Background(), "user-1")
	if err != nil || len(unchanged) != 1 || !unchanged[0].LastUsedAt.Equal(credentials[0].LastUsedAt) {
		t.Fatalf("rejected oversized request changed last-use time: %#v, err=%v", unchanged, err)
	}
	lastUsedBeforeAuditFailure := unchanged[0].LastUsedAt
	server.repo = davAuditFailureRepository{Repository: repository, davCredentials: repository}
	auditFailure := httptest.NewRecorder()
	auditRequest := httptest.NewRequest(http.MethodGet, "https://homeos.test/dav/", nil)
	auditRequest.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(credential.ID+":"+password)))
	server.Handler().ServeHTTP(auditFailure, auditRequest)
	server.repo = repository
	if auditFailure.Code != http.StatusServiceUnavailable || seen != 2 {
		t.Fatalf("audit failure was not fail-closed: status=%d upstream calls=%d", auditFailure.Code, seen)
	}
	unchanged, err = repository.ListDAVCredentials(context.Background(), "user-1")
	if err != nil || len(unchanged) != 1 || !unchanged[0].LastUsedAt.Equal(lastUsedBeforeAuditFailure) {
		t.Fatalf("unaudited request changed last-use time: %#v, err=%v", unchanged, err)
	}
	badPassword := "0123456789abcdef0123456789abcdef"
	for attempt := 1; attempt <= davAuthCredentialLimit; attempt++ {
		badAuth := httptest.NewRequest(http.MethodGet, "https://homeos.test/dav/", nil)
		badAuth.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(credential.ID+":"+badPassword)))
		badResponse := httptest.NewRecorder()
		server.Handler().ServeHTTP(badResponse, badAuth)
		if badResponse.Code != http.StatusUnauthorized || seen != 2 {
			t.Fatalf("invalid DAV credential attempt %d = %d, upstream calls=%d", attempt, badResponse.Code, seen)
		}
	}
	throttled := httptest.NewRequest(http.MethodGet, "https://homeos.test/dav/", nil)
	throttled.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(credential.ID+":"+badPassword)))
	throttledResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(throttledResponse, throttled)
	if throttledResponse.Code != http.StatusTooManyRequests || throttledResponse.Header().Get("Retry-After") != "60" || seen != 2 {
		t.Fatalf("DAV throttle response=%d retry-after=%q upstream calls=%d", throttledResponse.Code, throttledResponse.Header().Get("Retry-After"), seen)
	}
	authNow = authNow.Add(davAuthCooldown)
	validAfterCooldown := httptest.NewRequest(http.MethodGet, "https://homeos.test/dav/", nil)
	validAfterCooldown.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(credential.ID+":"+password)))
	validAfterCooldownResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(validAfterCooldownResponse, validAfterCooldown)
	if validAfterCooldownResponse.Code != http.StatusMultiStatus || seen != 3 {
		t.Fatalf("valid DAV credential after cooldown=%d, upstream calls=%d", validAfterCooldownResponse.Code, seen)
	}
	credentials, err = repository.ListDAVCredentials(context.Background(), "user-1")
	if err != nil || len(credentials) != 1 {
		t.Fatalf("list credential after throttle recovery: %#v, err=%v", credentials, err)
	}
	streamReader, streamWriter := io.Pipe()
	defer streamWriter.Close()
	streamBody := "BEGIN:VCALENDAR\r\nEND:VCALENDAR"
	streamRequest := httptest.NewRequest(http.MethodPut, "https://homeos.test/dav/streaming.ics", streamReader)
	streamRequest.ContentLength = int64(len(streamBody))
	streamRequest.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(credential.ID+":"+password)))
	streamResponse := httptest.NewRecorder()
	streamDone := make(chan struct{})
	go func() {
		server.Handler().ServeHTTP(streamResponse, streamRequest)
		close(streamDone)
	}()
	if _, err := streamWriter.Write([]byte(streamBody[:1])); err != nil {
		t.Fatalf("send DAV streaming prefix: %v", err)
	}
	select {
	case readErr := <-streamingFirstByte:
		if readErr != nil {
			t.Fatalf("read DAV streaming prefix upstream: %v", readErr)
		}
	case <-time.After(2 * time.Second):
		_ = streamWriter.CloseWithError(errors.New("stop non-streaming regression test"))
		<-streamDone
		t.Fatal("upstream did not receive a known-length DAV body prefix before the client finished sending it")
	}
	if _, err := streamWriter.Write([]byte(streamBody[1:])); err != nil {
		t.Fatalf("send DAV streaming remainder: %v", err)
	}
	if err := streamWriter.Close(); err != nil {
		t.Fatalf("finish DAV streaming body: %v", err)
	}
	select {
	case <-streamDone:
	case <-time.After(2 * time.Second):
		t.Fatal("DAV streaming request did not complete")
	}
	if streamResponse.Code != http.StatusMultiStatus || seen != 4 {
		t.Fatalf("DAV streaming response=%d, upstream calls=%d", streamResponse.Code, seen)
	}
	partialReader, partialWriter := io.Pipe()
	partialRequestContext, cancelPartialRequest := context.WithCancel(context.Background())
	defer cancelPartialRequest()
	partialRequest := httptest.NewRequest(http.MethodPut, "https://homeos.test/dav/cancel.ics", partialReader).WithContext(partialRequestContext)
	partialRequest.ContentLength = 64
	partialRequest.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(credential.ID+":"+password)))
	partialResponse := httptest.NewRecorder()
	partialDone := make(chan struct{})
	go func() {
		server.Handler().ServeHTTP(partialResponse, partialRequest)
		close(partialDone)
	}()
	if _, err := partialWriter.Write([]byte("p")); err != nil {
		t.Fatalf("send partial DAV upload: %v", err)
	}
	select {
	case readErr := <-partialUploadFirstByte:
		if readErr != nil {
			t.Fatalf("upstream rejected initial partial DAV upload: %v", readErr)
		}
	case <-time.After(2 * time.Second):
		cancelPartialRequest()
		_ = partialWriter.CloseWithError(errors.New("cancel partial upload test"))
		<-partialDone
		t.Fatal("upstream did not receive streamed DAV upload bytes before client cancellation")
	}
	cancelPartialRequest()
	_ = partialWriter.CloseWithError(errors.New("client canceled partial DAV upload"))
	select {
	case readErr := <-partialUploadReadErr:
		if readErr == nil {
			t.Fatal("upstream treated a canceled, incomplete DAV upload as complete")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("upstream body reader did not stop after caller cancellation")
	}
	select {
	case <-partialDone:
	case <-time.After(2 * time.Second):
		t.Fatal("DAV proxy did not return after mid-upload cancellation")
	}
	credentials, err = repository.ListDAVCredentials(context.Background(), "user-1")
	if err != nil || len(credentials) != 1 {
		t.Fatalf("list credential after streaming request: %#v, err=%v", credentials, err)
	}
	lastUsedBeforeRevocation := credentials[0].LastUsedAt

	denied := httptest.NewRequest("PUT", "https://homeos.test/dav/calendar.ics", strings.NewReader("BEGIN:VCALENDAR"))
	denied.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(credential.ID+":"+password)))
	if err := repository.RevokeDevice(context.Background(), "device-1"); err != nil {
		t.Fatal(err)
	}
	deniedResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(deniedResponse, denied)
	if deniedResponse.Code != http.StatusForbidden || seen != 5 {
		t.Fatalf("revoked-device request = %d %s, upstream calls=%d", deniedResponse.Code, deniedResponse.Body.String(), seen)
	}
	unchanged, err = repository.ListDAVCredentials(context.Background(), "user-1")
	if err != nil || len(unchanged) != 1 || !unchanged[0].LastUsedAt.Equal(lastUsedBeforeRevocation) {
		t.Fatalf("denied revoked-device request changed last-use time: %#v, err=%v", unchanged, err)
	}
}

type davReadDeadlineRecorder struct {
	*httptest.ResponseRecorder
	deadlines []time.Time
}

func (w *davReadDeadlineRecorder) SetReadDeadline(deadline time.Time) error {
	w.deadlines = append(w.deadlines, deadline)
	return nil
}

type countingDAVBody struct{ reads int }

func (body *countingDAVBody) Read([]byte) (int, error) {
	body.reads++
	return 0, io.EOF
}

func (*countingDAVBody) Close() error { return nil }

func TestDAVProxyDoesNotReadBodyBeforeCredentialAuthorization(t *testing.T) {
	server, repository, _, _ := newTestServer(t, "operator")
	defer repository.Close()
	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", AppID: "calendar", Role: "operator"}); err != nil {
		t.Fatal(err)
	}
	storedPassword := base64.RawURLEncoding.EncodeToString([]byte("fedcba9876543210fedcba9876543210"))
	storedDigest := sha256.Sum256([]byte(storedPassword))
	credential := store.DAVCredential{ID: strings.Repeat("b", 32), Owner: "user-1", DeviceID: "device-1", AppID: "calendar",
		SecretHash: hex.EncodeToString(storedDigest[:]), CreatedAt: time.Now().UTC().Truncate(time.Second)}
	requestHash := sha256.Sum256([]byte("unauthorized dav body test"))
	if _, created, err := repository.CreateDAVCredential(context.Background(), credential, strings.Repeat("j", 24), hex.EncodeToString(requestHash[:])); err != nil || !created {
		t.Fatalf("create test credential: created=%v err=%v", created, err)
	}
	body := &countingDAVBody{}
	for attempt := 1; attempt <= davAuthCredentialLimit+1; attempt++ {
		request := httptest.NewRequest(http.MethodPut, "https://homeos.test/dav/entry.ics", nil)
		request.Body = body
		request.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(credential.ID+":"+"0123456789abcdef0123456789abcdef")))
		response := httptest.NewRecorder()
		server.Handler().ServeHTTP(response, request)
		if attempt <= davAuthCredentialLimit {
			if response.Code != http.StatusUnauthorized {
				t.Fatalf("bad credential attempt %d status=%d; want unauthorized", attempt, response.Code)
			}
		} else if response.Code != http.StatusTooManyRequests || response.Header().Get("Retry-After") != "60" {
			t.Fatalf("throttled credential attempt status=%d retry-after=%q body=%s", response.Code, response.Header().Get("Retry-After"), response.Body.String())
		}
		if body.reads != 0 {
			t.Fatalf("bad credential attempt %d read the request body %d times", attempt, body.reads)
		}
	}
}

type davAuditFailureRepository struct {
	Repository
	davCredentials davCredentialLookup
}

func (r davAuditFailureRepository) GetDAVCredential(ctx context.Context, id string) (store.DAVCredential, error) {
	return r.davCredentials.GetDAVCredential(ctx, id)
}

func (r davAuditFailureRepository) MarkDAVCredentialUsed(ctx context.Context, id string, usedAt time.Time) error {
	return r.davCredentials.MarkDAVCredentialUsed(ctx, id, usedAt)
}

func (davAuditFailureRepository) RecordAudit(context.Context, store.AuditEvent) (store.AuditEvent, error) {
	return store.AuditEvent{}, fmt.Errorf("injected DAV audit failure")
}

func TestDAVProxyRejectsBadCredentialsMethodsAndOversizedBodyBeforeUpstream(t *testing.T) {
	server, repository, _, _ := newTestServer(t, "operator")
	defer repository.Close()
	for _, tc := range []struct {
		method, path string
		body         string
		want         int
	}{
		{method: "GET", path: "/dav/", want: http.StatusUnauthorized},
		{method: "TRACE", path: "/dav/", want: http.StatusMethodNotAllowed},
	} {
		request := httptest.NewRequest(tc.method, "https://homeos.test"+tc.path, strings.NewReader(tc.body))
		if tc.method == "GET" {
			request.Header.Add("Authorization", "Basic YTpi")
			request.Header.Add("Authorization", "Basic Yzpk")
		}
		response := httptest.NewRecorder()
		server.Handler().ServeHTTP(response, request)
		if response.Code != tc.want {
			t.Errorf("%s %s response = %d, want %d: %s", tc.method, tc.path, response.Code, tc.want, response.Body.String())
		}
	}
}

func TestDAVProxyRewritesOnlySafeLocationHeaders(t *testing.T) {
	target, err := url.Parse("http://172.20.0.2:5232")
	if err != nil {
		t.Fatal(err)
	}
	publicOrigin, err := url.Parse("https://homeos.example")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		location string
		want     string
		ok       bool
	}{
		{name: "relative path", location: "next/", want: "next/", ok: true},
		{name: "absolute path", location: "/dav/homeos-household/", want: "/dav/homeos-household/", ok: true},
		{name: "same upstream origin", location: "http://172.20.0.2:5232/dav/homeos-household/", want: "https://homeos.example/dav/homeos-household/", ok: true},
		{name: "same upstream authority", location: "//172.20.0.2:5232/dav/homeos-household/", want: "https://homeos.example/dav/homeos-household/", ok: true},
		{name: "external host", location: "https://attacker.example/collect", ok: false},
		{name: "scheme-relative external host", location: "//attacker.example/collect", ok: false},
		{name: "non-http scheme", location: "javascript:alert(1)", ok: false},
		{name: "userinfo", location: "http://user@172.20.0.2:5232/path", ok: false},
		{name: "backslash authority form", location: `\\attacker.example\collect`, ok: false},
		{name: "malformed escape", location: "%zz", ok: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := rewriteDAVLocation(tc.location, target, publicOrigin)
			if got != tc.want || ok != tc.ok {
				t.Fatalf("rewriteDAVLocation(%q) = (%q, %v), want (%q, %v)", tc.location, got, ok, tc.want, tc.ok)
			}
		})
	}
	if got, ok := rewriteDAVLocation("http://172.20.0.2:5232/path", target, nil); ok || got != "" {
		t.Fatalf("internal absolute redirect without public origin = (%q, %v), want empty and denied", got, ok)
	}
}
