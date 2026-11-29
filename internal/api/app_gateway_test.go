package api

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"homeos/internal/appaccess"
	"homeos/internal/manifest"
	"homeos/internal/store"
)

func TestCalendarCredentialEndpointCannotUseGenericBrowserGateway(t *testing.T) {
	s := &Server{}

	ticketRequest := httptest.NewRequest(http.MethodPost, "/api/v1/apps/calendar/access-tickets", nil)
	ticketRequest.SetPathValue("appID", "calendar")
	ticketResponse := httptest.NewRecorder()
	s.createAppAccessTicket(ticketResponse, ticketRequest)
	if ticketResponse.Code != http.StatusNotFound {
		t.Fatalf("calendar browser ticket status = %d, want 404", ticketResponse.Code)
	}

	for _, path := range []string{"/", appExchangePath, "/.well-known/caldav"} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		response := httptest.NewRecorder()
		s.serveAppGateway(response, request, "calendar")
		if response.Code != http.StatusNotFound {
			t.Errorf("calendar generic gateway path %q status = %d, want 404", path, response.Code)
		}
	}
}

func TestAppAccessTicketExchangeIsOneUseAndOriginBound(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "operator")
	defer repository.Close()
	installRunningWebApp(t, server, repository, 38123)
	server.config.AppDomain = "apps.homeos.test"

	request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/apps/demo/access-tickets", nil, true, "nonce-app-ticket-issue-000001")
	issued := httptest.NewRecorder()
	server.Handler().ServeHTTP(issued, request)
	if issued.Code != http.StatusCreated {
		t.Fatalf("issue ticket = %d %s", issued.Code, issued.Body.String())
	}
	var response appAccessTicketResponse
	if err := json.Unmarshal(issued.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.AppOrigin != "https://demo.apps.homeos.test" || response.ExchangePath != appExchangePath || response.Ticket == "" || time.Until(response.ExpiresAt) > appaccess.TicketLifetime {
		t.Fatalf("ticket response = %#v", response)
	}

	badOrigin := httptest.NewRequest(http.MethodPost, appExchangePath, strings.NewReader(`{"ticket":"`+response.Ticket+`"}`))
	badOrigin.Host = "demo.apps.homeos.test"
	badOrigin.Header.Set("Origin", "https://attacker.test")
	badOrigin.Header.Set("Content-Type", "application/json")
	badOriginResult := httptest.NewRecorder()
	server.Handler().ServeHTTP(badOriginResult, badOrigin)
	if badOriginResult.Code != http.StatusForbidden {
		t.Fatalf("wrong-origin exchange = %d %s", badOriginResult.Code, badOriginResult.Body.String())
	}

	exchange := appTicketExchangeRequest(response.Ticket)
	exchanged := httptest.NewRecorder()
	server.Handler().ServeHTTP(exchanged, exchange)
	if exchanged.Code != http.StatusNoContent {
		t.Fatalf("ticket exchange = %d %s", exchanged.Code, exchanged.Body.String())
	}
	cookies := exchanged.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != appAccessCookieName || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode || cookies[0].Domain != "" || cookies[0].Path != "/" {
		t.Fatalf("app access cookie = %#v", cookies)
	}
	if exchanged.Header().Get("Access-Control-Allow-Origin") != "https://homeos.test" || exchanged.Header().Get("Access-Control-Allow-Credentials") != "true" {
		t.Fatalf("ticket exchange CORS headers = %#v", exchanged.Header())
	}

	replay := appTicketExchangeRequest(response.Ticket)
	replayed := httptest.NewRecorder()
	server.Handler().ServeHTTP(replayed, replay)
	if replayed.Code != http.StatusUnauthorized || len(replayed.Result().Cookies()) != 0 {
		t.Fatalf("ticket replay = %d %s cookies=%#v", replayed.Code, replayed.Body.String(), replayed.Result().Cookies())
	}
}

func TestAppAccessTicketRequiresCSRFAndRunningDeclaredWebApp(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "operator")
	defer repository.Close()
	installRunningWebApp(t, server, repository, 38124)
	server.config.AppDomain = "apps.homeos.test"

	noCSRF := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/apps/demo/access-tickets", nil, false, "nonce-app-ticket-no-csrf-001")
	noCSRFResult := httptest.NewRecorder()
	server.Handler().ServeHTTP(noCSRFResult, noCSRF)
	if noCSRFResult.Code != http.StatusForbidden {
		t.Fatalf("ticket without CSRF = %d %s", noCSRFResult.Code, noCSRFResult.Body.String())
	}

	if err := repository.SetAppState(context.Background(), "demo", "stopped", "test"); err != nil {
		t.Fatal(err)
	}
	stopped := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/apps/demo/access-tickets", nil, true, "nonce-app-ticket-stopped-001")
	stoppedResult := httptest.NewRecorder()
	server.Handler().ServeHTTP(stoppedResult, stopped)
	if stoppedResult.Code != http.StatusServiceUnavailable || !strings.Contains(stoppedResult.Body.String(), "app_not_running") {
		t.Fatalf("ticket for stopped app = %d %s", stoppedResult.Code, stoppedResult.Body.String())
	}

	viewerServer, viewerRepository, viewerKey, viewerCodec := newTestServer(t, "viewer")
	defer viewerRepository.Close()
	installRunningWebApp(t, viewerServer, viewerRepository, 38125)
	viewerServer.config.AppDomain = "apps.homeos.test"
	viewerRequest := signedAPIRequest(t, viewerCodec, viewerKey, http.MethodPost, "/api/v1/apps/demo/access-tickets", nil, true, "nonce-app-ticket-viewer-denied")
	viewerResult := httptest.NewRecorder()
	viewerServer.Handler().ServeHTTP(viewerResult, viewerRequest)
	if viewerResult.Code != http.StatusForbidden || !strings.Contains(viewerResult.Body.String(), "access_denied") {
		t.Fatalf("viewer app-page access = %d %s", viewerResult.Code, viewerResult.Body.String())
	}
}

func TestAppAccessTicketBodiesAreBoundedBeforeGrantConsumption(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "operator")
	defer repository.Close()
	installRunningWebApp(t, server, repository, 38127)
	server.config.AppDomain = "apps.homeos.test"

	oversizedIssueBody := bytes.Repeat([]byte("x"), maxAppTicketBody+1)
	issue := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/apps/demo/access-tickets", oversizedIssueBody, true, "nonce-app-ticket-oversized-issue")
	issueResult := httptest.NewRecorder()
	server.Handler().ServeHTTP(issueResult, issue)
	if issueResult.Code != http.StatusBadRequest || !strings.Contains(issueResult.Body.String(), "invalid_ticket_request") {
		t.Fatalf("oversized ticket issue = %d %s", issueResult.Code, issueResult.Body.String())
	}

	issued := httptest.NewRecorder()
	server.Handler().ServeHTTP(issued, signedAPIRequest(t, codec, privateKey, http.MethodPost,
		"/api/v1/apps/demo/access-tickets", nil, true, "nonce-app-ticket-oversized-exchange"))
	if issued.Code != http.StatusCreated {
		t.Fatalf("issue ticket = %d %s", issued.Code, issued.Body.String())
	}
	var response appAccessTicketResponse
	if err := json.Unmarshal(issued.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	oversizedExchangeBody := append([]byte(`{"ticket":"`+response.Ticket+`"}`), bytes.Repeat([]byte(" "), maxAppTicketBody+1)...)
	exchange := httptest.NewRequest(http.MethodPost, appExchangePath, bytes.NewReader(oversizedExchangeBody))
	exchange.Host = "demo.apps.homeos.test"
	exchange.Header.Set("Origin", "https://homeos.test")
	exchange.Header.Set("Content-Type", "application/json")
	exchangeResult := httptest.NewRecorder()
	server.Handler().ServeHTTP(exchangeResult, exchange)
	if exchangeResult.Code != http.StatusBadRequest || len(exchangeResult.Result().Cookies()) != 0 {
		t.Fatalf("oversized ticket exchange = %d %s cookies=%#v", exchangeResult.Code, exchangeResult.Body.String(), exchangeResult.Result().Cookies())
	}

	validExchange := httptest.NewRecorder()
	server.Handler().ServeHTTP(validExchange, appTicketExchangeRequest(response.Ticket))
	if validExchange.Code != http.StatusNoContent {
		t.Fatalf("oversized request consumed the valid ticket: %d %s", validExchange.Code, validExchange.Body.String())
	}
}

func TestAppAccessTicketExchangeBodyReadFailureIsBoundedAndDoesNotConsumeTicket(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "operator")
	defer repository.Close()
	installRunningWebApp(t, server, repository, 38129)
	server.config.AppDomain = "apps.homeos.test"

	issued := httptest.NewRecorder()
	server.Handler().ServeHTTP(issued, signedAPIRequest(t, codec, privateKey, http.MethodPost,
		"/api/v1/apps/demo/access-tickets", nil, true, "nonce-app-ticket-read-failure-issue"))
	if issued.Code != http.StatusCreated {
		t.Fatalf("issue ticket = %d %s", issued.Code, issued.Body.String())
	}
	var ticket appAccessTicketResponse
	if err := json.Unmarshal(issued.Body.Bytes(), &ticket); err != nil {
		t.Fatal(err)
	}

	validBody := []byte(`{"ticket":"` + ticket.Ticket + `"}`)
	readFailure := errors.New("injected body read failure")
	failedRequest := appTicketExchangeRequest(ticket.Ticket)
	failedRequest.Body = io.NopCloser(&appGatewayFailingReader{reader: bytes.NewReader(validBody), err: readFailure})
	failedExchange := httptest.NewRecorder()
	server.Handler().ServeHTTP(failedExchange, failedRequest)
	if failedExchange.Code != http.StatusBadRequest || len(failedExchange.Result().Cookies()) != 0 {
		t.Fatalf("body read failure exchange = %d %s cookies=%#v", failedExchange.Code, failedExchange.Body.String(), failedExchange.Result().Cookies())
	}

	oversizedBody := append(append([]byte(nil), validBody...), bytes.Repeat([]byte(" "), maxAppTicketBody+1)...)
	countedRequest := appTicketExchangeRequest(ticket.Ticket)
	countedBody := &appGatewayCountingReader{reader: bytes.NewReader(oversizedBody)}
	countedRequest.Body = io.NopCloser(countedBody)
	oversizedExchange := httptest.NewRecorder()
	server.Handler().ServeHTTP(oversizedExchange, countedRequest)
	if oversizedExchange.Code != http.StatusBadRequest || len(oversizedExchange.Result().Cookies()) != 0 {
		t.Fatalf("oversized body exchange = %d %s cookies=%#v", oversizedExchange.Code, oversizedExchange.Body.String(), oversizedExchange.Result().Cookies())
	}
	if countedBody.read != maxAppTicketBody+1 {
		t.Fatalf("oversized exchange read %d bytes, want exactly the %d-byte limit probe", countedBody.read, maxAppTicketBody+1)
	}

	validExchange := httptest.NewRecorder()
	server.Handler().ServeHTTP(validExchange, appTicketExchangeRequest(ticket.Ticket))
	if validExchange.Code != http.StatusNoContent {
		t.Fatalf("failed body reads consumed the valid ticket: %d %s", validExchange.Code, validExchange.Body.String())
	}
}

type appGatewayFailingReader struct {
	reader *bytes.Reader
	err    error
}

func (r *appGatewayFailingReader) Read(p []byte) (int, error) {
	if r.reader.Len() == 0 {
		return 0, r.err
	}
	return r.reader.Read(p)
}

type appGatewayCountingReader struct {
	reader *bytes.Reader
	read   int
}

func (r *appGatewayCountingReader) Read(p []byte) (int, error) {
	n, err := r.reader.Read(p)
	r.read += n
	return n, err
}

func TestAppAccessAuditFailuresWithholdTicketsAndSessionCookies(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "operator")
	defer repository.Close()
	installRunningWebApp(t, server, repository, 38128)
	server.config.AppDomain = "apps.homeos.test"

	server.repo = apiFailAuditRepository{Repository: repository}
	failedIssue := httptest.NewRecorder()
	server.Handler().ServeHTTP(failedIssue, signedAPIRequest(t, codec, privateKey, http.MethodPost,
		"/api/v1/apps/demo/access-tickets", nil, true, "nonce-app-ticket-issue-auditfail"))
	if failedIssue.Code != http.StatusServiceUnavailable || !strings.Contains(failedIssue.Body.String(), "audit_unavailable") ||
		strings.Contains(failedIssue.Body.String(), `"ticket"`) || len(failedIssue.Result().Cookies()) != 0 {
		t.Fatalf("ticket audit failure leaked a grant: %d %s cookies=%#v", failedIssue.Code, failedIssue.Body.String(), failedIssue.Result().Cookies())
	}
	server.repo = repository

	issued := httptest.NewRecorder()
	server.Handler().ServeHTTP(issued, signedAPIRequest(t, codec, privateKey, http.MethodPost,
		"/api/v1/apps/demo/access-tickets", nil, true, "nonce-app-ticket-redeem-auditfail"))
	if issued.Code != http.StatusCreated {
		t.Fatalf("issue ticket for redemption failure = %d %s", issued.Code, issued.Body.String())
	}
	var response appAccessTicketResponse
	if err := json.Unmarshal(issued.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	server.repo = apiFailAuditRepository{Repository: repository}
	failedExchange := httptest.NewRecorder()
	server.Handler().ServeHTTP(failedExchange, appTicketExchangeRequest(response.Ticket))
	if failedExchange.Code != http.StatusServiceUnavailable || !strings.Contains(failedExchange.Body.String(), "audit_unavailable") || len(failedExchange.Result().Cookies()) != 0 {
		t.Fatalf("redemption audit failure leaked a session: %d %s cookies=%#v", failedExchange.Code, failedExchange.Body.String(), failedExchange.Result().Cookies())
	}
	server.repo = repository
	replayedExchange := httptest.NewRecorder()
	server.Handler().ServeHTTP(replayedExchange, appTicketExchangeRequest(response.Ticket))
	if replayedExchange.Code != http.StatusUnauthorized || len(replayedExchange.Result().Cookies()) != 0 {
		t.Fatalf("ticket from audit-failed redemption was replayable: %d %s cookies=%#v", replayedExchange.Code, replayedExchange.Body.String(), replayedExchange.Result().Cookies())
	}
}

func TestAppGatewayPinsLoopbackAndIsolatesCookiesAndForwardedHeaders(t *testing.T) {
	var upstreamSeen struct {
		Host           string
		Path           string
		Cookie         string
		Forwarded      string
		ForwardedHost  string
		ForwardedProto string
		ForwardedFor   string
		HomeOSUser     string
	}
	var upstreamPort int
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamSeen.Host = r.Host
		upstreamSeen.Path = r.URL.RequestURI()
		upstreamSeen.Cookie = r.Header.Get("Cookie")
		upstreamSeen.Forwarded = r.Header.Get("Forwarded")
		upstreamSeen.ForwardedHost = r.Header.Get("X-Forwarded-Host")
		upstreamSeen.ForwardedProto = r.Header.Get("X-Forwarded-Proto")
		upstreamSeen.ForwardedFor = r.Header.Get("X-Forwarded-For")
		upstreamSeen.HomeOSUser = r.Header.Get("X-HomeOS-User")
		w.Header().Add("Set-Cookie", "app_session=ok; Domain=127.0.0.1; Path=/; HttpOnly")
		w.Header().Add("Set-Cookie", appAccessCookieName+"=attacker; Path=/; Secure")
		if r.URL.Path == "/redirect" {
			w.Header().Set("Location", "http://127.0.0.1:"+fmt.Sprint(upstreamPort)+"/root-relative")
			w.WriteHeader(http.StatusFound)
			return
		}
		_, _ = fmt.Fprintf(w, "host=%s path=%s", r.Host, r.URL.RequestURI())
	}))
	defer upstream.Close()
	parsed, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Sscan(parsed.Port(), &upstreamPort); err != nil {
		t.Fatal(err)
	}

	server, repository, privateKey, codec := newTestServer(t, "operator")
	defer repository.Close()
	installRunningWebAppWithIdentity(t, server, repository, upstreamPort, true)
	mapPrivateGatewayTestEndpoint(t, server, upstream)
	server.config.AppDomain = "apps.homeos.test"

	issued := httptest.NewRecorder()
	server.Handler().ServeHTTP(issued, signedAPIRequest(t, codec, privateKey, http.MethodPost,
		"/api/v1/apps/demo/access-tickets", nil, true, "nonce-app-proxy-ticket-001"))
	if issued.Code != http.StatusCreated {
		t.Fatalf("issue ticket = %d %s", issued.Code, issued.Body.String())
	}
	var ticket appAccessTicketResponse
	if err := json.Unmarshal(issued.Body.Bytes(), &ticket); err != nil {
		t.Fatal(err)
	}
	exchanged := httptest.NewRecorder()
	server.Handler().ServeHTTP(exchanged, appTicketExchangeRequest(ticket.Ticket))
	if exchanged.Code != http.StatusNoContent {
		t.Fatalf("exchange ticket = %d %s", exchanged.Code, exchanged.Body.String())
	}
	accessCookie := exchanged.Result().Cookies()[0]

	get := httptest.NewRequest(http.MethodGet, "https://demo.apps.homeos.test/root-relative?item=one", nil)
	get.Host = "demo.apps.homeos.test"
	get.AddCookie(accessCookie)
	get.AddCookie(&http.Cookie{Name: "app_session", Value: "kept"})
	get.Header.Set("Forwarded", "for=attacker;host=attacker.test")
	get.Header.Set("X-Forwarded-For", "198.51.100.2")
	get.Header.Set("X-Forwarded-Host", "attacker.test")
	get.Header.Set("X-Forwarded-Proto", "http")
	get.Header.Set("X-HomeOS-User", "attacker-controlled")
	get.Host = "demo.apps.homeos.test"
	get.URL.Scheme = "http"
	get.RequestURI = "/root-relative?item=one"
	result := httptest.NewRecorder()
	server.Handler().ServeHTTP(result, get)
	if result.Code != http.StatusOK || result.Body.String() != "host=demo.apps.homeos.test path=/root-relative?item=one" {
		t.Fatalf("proxied response = %d %s", result.Code, result.Body.String())
	}
	if upstreamSeen.Host != "demo.apps.homeos.test" || upstreamSeen.Path != "/root-relative?item=one" || upstreamSeen.Cookie != "app_session=kept" || upstreamSeen.Forwarded != "" || upstreamSeen.ForwardedFor != "" || upstreamSeen.ForwardedHost != "demo.apps.homeos.test" || upstreamSeen.ForwardedProto != "https" || upstreamSeen.HomeOSUser != opaqueAppUsername("demo", "user-1") {
		t.Fatalf("upstream received unsafe or rewritten data: %#v", upstreamSeen)
	}
	setCookies := result.Result().Cookies()
	if len(setCookies) != 1 || setCookies[0].Name != "app_session" || setCookies[0].Domain != "" {
		t.Fatalf("rewritten app cookies = %#v", setCookies)
	}

	crossAppWrite := httptest.NewRequest(http.MethodPost, "https://demo.apps.homeos.test/change", strings.NewReader("action=run"))
	crossAppWrite.Host = "demo.apps.homeos.test"
	crossAppWrite.AddCookie(accessCookie)
	crossAppWrite.Header.Set("Origin", "https://other.apps.homeos.test")
	crossAppWrite.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	crossAppWriteResult := httptest.NewRecorder()
	server.Handler().ServeHTTP(crossAppWriteResult, crossAppWrite)
	if crossAppWriteResult.Code != http.StatusForbidden || upstreamSeen.Path != "/root-relative?item=one" {
		t.Fatalf("cross-app write was not rejected before proxying: %d %s upstream=%#v", crossAppWriteResult.Code, crossAppWriteResult.Body.String(), upstreamSeen)
	}

	redirect := httptest.NewRequest(http.MethodGet, "http://demo.apps.homeos.test/redirect", nil)
	redirect.Host = "demo.apps.homeos.test"
	redirect.AddCookie(accessCookie)
	redirectResult := httptest.NewRecorder()
	server.Handler().ServeHTTP(redirectResult, redirect)
	if redirectResult.Code != http.StatusFound || redirectResult.Header().Get("Location") != "https://demo.apps.homeos.test/root-relative" {
		t.Fatalf("private upstream redirect was not rewritten: %d %s", redirectResult.Code, redirectResult.Header().Get("Location"))
	}
}

func TestAppGatewayStripsIdentityHeaderWhenManifestDoesNotOptIn(t *testing.T) {
	var upstreamUser string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamUser = r.Header.Get("X-HomeOS-User")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	parsed, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	var port int
	if _, err := fmt.Sscan(parsed.Port(), &port); err != nil {
		t.Fatal(err)
	}
	server, repository, privateKey, codec := newTestServer(t, "operator")
	defer repository.Close()
	installRunningWebAppWithIdentity(t, server, repository, port, false)
	mapPrivateGatewayTestEndpoint(t, server, upstream)
	server.config.AppDomain = "apps.homeos.test"
	issued := httptest.NewRecorder()
	server.Handler().ServeHTTP(issued, signedAPIRequest(t, codec, privateKey, http.MethodPost,
		"/api/v1/apps/demo/access-tickets", nil, true, "nonce-app-identity-optout-issue"))
	if issued.Code != http.StatusCreated {
		t.Fatalf("issue ticket = %d %s", issued.Code, issued.Body.String())
	}
	var ticket appAccessTicketResponse
	if err := json.Unmarshal(issued.Body.Bytes(), &ticket); err != nil {
		t.Fatal(err)
	}
	exchanged := httptest.NewRecorder()
	server.Handler().ServeHTTP(exchanged, appTicketExchangeRequest(ticket.Ticket))
	if exchanged.Code != http.StatusNoContent {
		t.Fatalf("exchange ticket = %d %s", exchanged.Code, exchanged.Body.String())
	}
	request := httptest.NewRequest(http.MethodGet, "https://demo.apps.homeos.test/", nil)
	request.Host = "demo.apps.homeos.test"
	request.AddCookie(exchanged.Result().Cookies()[0])
	request.Header.Set("X-HomeOS-User", "attacker-controlled")
	result := httptest.NewRecorder()
	server.Handler().ServeHTTP(result, request)
	if result.Code != http.StatusNoContent || upstreamUser != "" {
		t.Fatalf("non-opted-in app received identity header: status=%d upstream=%q body=%s", result.Code, upstreamUser, result.Body.String())
	}
}

func TestOpaqueAppUsernameIsStableAndScoped(t *testing.T) {
	first := opaqueAppUsername("files", "oidc|subject|one")
	if first == "" || len(first) != len("homeos_")+64 || first != opaqueAppUsername("files", "oidc|subject|one") {
		t.Fatalf("opaque alias is invalid or unstable: %q", first)
	}
	if first == opaqueAppUsername("other-app", "oidc|subject|one") || first == opaqueAppUsername("files", "oidc|subject|two") {
		t.Fatal("opaque alias did not scope app and user independently")
	}
}

func TestAppGatewaySupportsWebSocketUpgrade(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, buffer, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		key := r.Header.Get("Sec-WebSocket-Key")
		digest := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		_, _ = fmt.Fprintf(buffer, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", base64.StdEncoding.EncodeToString(digest[:]))
		_ = buffer.Flush()
		_, _ = io.Copy(io.Discard, buffer)
	}))
	defer upstream.Close()
	parsed, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	var port int
	if _, err := fmt.Sscan(parsed.Port(), &port); err != nil {
		t.Fatal(err)
	}

	server, repository, privateKey, codec := newTestServer(t, "operator")
	defer repository.Close()
	installRunningWebApp(t, server, repository, port)
	mapPrivateGatewayTestEndpoint(t, server, upstream)
	server.config.AppDomain = "apps.homeos.test"
	issued := httptest.NewRecorder()
	server.Handler().ServeHTTP(issued, signedAPIRequest(t, codec, privateKey, http.MethodPost,
		"/api/v1/apps/demo/access-tickets", nil, true, "nonce-app-ws-ticket-000001"))
	if issued.Code != http.StatusCreated {
		t.Fatalf("issue ticket = %d %s", issued.Code, issued.Body.String())
	}
	var ticket appAccessTicketResponse
	if err := json.Unmarshal(issued.Body.Bytes(), &ticket); err != nil {
		t.Fatal(err)
	}
	exchanged := httptest.NewRecorder()
	server.Handler().ServeHTTP(exchanged, appTicketExchangeRequest(ticket.Ticket))
	if exchanged.Code != http.StatusNoContent {
		t.Fatalf("exchange ticket = %d %s", exchanged.Code, exchanged.Body.String())
	}

	gateway := httptest.NewServer(server.Handler())
	defer gateway.Close()
	connection, err := net.DialTimeout("tcp", strings.TrimPrefix(gateway.URL, "http://"), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	key := "dGhlIHNhbXBsZSBub25jZQ=="
	cookie := exchanged.Result().Cookies()[0]
	_, _ = fmt.Fprintf(connection, "GET /socket HTTP/1.1\r\nHost: demo.apps.homeos.test\r\nOrigin: https://demo.apps.homeos.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nCookie: %s=%s\r\n\r\n", key, cookie.Name, cookie.Value)
	_ = connection.SetReadDeadline(time.Now().Add(3 * time.Second))
	status, err := bufio.NewReader(connection).ReadString('\n')
	if err != nil || !strings.Contains(status, "101 Switching Protocols") {
		t.Fatalf("WebSocket upgrade status = %q, err=%v", status, err)
	}
}

func TestAppGatewayWebSocketClosesAfterDeviceRevocation(t *testing.T) {
	server, repository, _, _ := newTestServer(t, "owner")
	defer repository.Close()
	appID := apiTestManifest(t).AppID
	appSession := appaccess.Session{AppID: appID, Subject: "user-1", DeviceID: "device-1", ExpiresAt: time.Now().Add(time.Hour)}
	ctx, cancel := server.monitorAppWebSocketWithInterval(context.Background(), appSession, appID, 5*time.Millisecond)
	defer cancel()
	if err := repository.RevokeDevice(context.Background(), "device-1"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("WebSocket authorization monitor did not close after device revocation")
	}
}

func TestAppGatewayBoundsUpstreamResponseHeaders(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(50 * time.Millisecond)
		_, _ = io.WriteString(w, "too late")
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
	installRunningWebApp(t, server, repository, upstreamPort)
	mapPrivateGatewayTestEndpoint(t, server, upstream)
	server.config.AppDomain = "apps.homeos.test"
	server.appProxyTransport.ResponseHeaderTimeout = 10 * time.Millisecond
	rawTicket, _, err := server.appAccess.Issue("demo", "user-1", "device-1", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	rawSession, _, err := server.appAccess.Redeem(rawTicket, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "https://demo.apps.homeos.test/slow", nil)
	request.Host = "demo.apps.homeos.test"
	request.AddCookie(&http.Cookie{Name: appAccessCookieName, Value: rawSession})
	result := httptest.NewRecorder()
	server.Handler().ServeHTTP(result, request)
	if result.Code != http.StatusBadGateway {
		t.Fatalf("slow app response = %d %s, want bounded 502", result.Code, result.Body.String())
	}
}

func installRunningWebApp(t *testing.T, server *Server, repository *store.Store, port int) {
	installRunningWebAppWithIdentity(t, server, repository, port, false)
}

func installRunningWebAppWithIdentity(t *testing.T, server *Server, repository *store.Store, port int, identity bool) {
	t.Helper()
	app := apiTestManifest(t)
	app.Services[0].Ports = []manifest.Port{{ContainerPort: port, HostPort: port, Protocol: "tcp", Exposure: "loopback", Web: true}}
	app.Services[0].HomeOSIdentity = identity
	if _, err := repository.Install(context.Background(), app); err != nil {
		t.Fatal(err)
	}
	if err := repository.SetAppState(context.Background(), app.AppID, "running", "test app ready"); err != nil {
		t.Fatal(err)
	}
	server.host = apiStatusHost{output: []byte(`[{"Service":"web","State":"running","Health":"healthy"}]`)}
}

func mapPrivateGatewayTestEndpoint(t *testing.T, server *Server, upstream *httptest.Server) {
	t.Helper()
	parsed, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	server.appProxyTransport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if strings.HasPrefix(address, "172.20.0.2:") {
			address = parsed.Host
		}
		return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, address)
	}
}

func appTicketExchangeRequest(ticket string) *http.Request {
	request := httptest.NewRequest(http.MethodPost, appExchangePath, strings.NewReader(`{"ticket":"`+ticket+`"}`))
	request.Host = "demo.apps.homeos.test"
	request.Header.Set("Origin", "https://homeos.test")
	request.Header.Set("Content-Type", "application/json")
	return request
}
