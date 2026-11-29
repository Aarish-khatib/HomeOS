package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"homeos/internal/appaccess"
	"homeos/internal/authz"
	"homeos/internal/hostrpc"
	"homeos/internal/manifest"
	"homeos/internal/runtime/compose"
	"homeos/internal/store"
)

const (
	appAccessCookieName      = "__Host-homeos_app_session"
	appExchangePath          = "/.well-known/homeos/session"
	maxAppTicketBody         = 1024
	appWebSocketAuthInterval = 30 * time.Second
)

var appDNSLabelPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

type appAccessTicketResponse struct {
	AppID        string    `json:"appId"`
	AppOrigin    string    `json:"appOrigin"`
	Ticket       string    `json:"ticket"`
	ExpiresAt    time.Time `json:"expiresAt"`
	ExchangePath string    `json:"exchangePath"`
}

type appAccessTicketRequest struct {
	Ticket string `json:"ticket"`
}

type appGatewayRuntimeState struct {
	digest    string
	running   bool
	expiresAt time.Time
}

func validateAppGatewayDomain(publicOrigin, appDomain string) error {
	if appDomain == "" {
		return nil
	}
	origin, err := url.Parse(publicOrigin)
	if err != nil || origin.Scheme != "https" || origin.Host == "" || origin.User != nil || origin.Path != "" || origin.RawQuery != "" || origin.Fragment != "" {
		return errors.New("app gateway requires an HTTPS HomeOS origin")
	}
	homeHost := strings.ToLower(origin.Hostname())
	if homeHost == "" || net.ParseIP(homeHost) != nil || homeHost == "localhost" || appDomain != "apps."+homeHost || !validGatewayDNSName(appDomain) {
		return errors.New("app gateway domain must be apps.<HTTPS HomeOS hostname>")
	}
	return nil
}

func validGatewayDNSName(host string) bool {
	if len(host) == 0 || len(host) > 253 || strings.ToLower(host) != host || strings.HasSuffix(host, ".") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if !appDNSLabelPattern.MatchString(label) {
			return false
		}
	}
	return true
}

// appIDForHost recognizes only a single valid app-ID label below the configured
// suffix. An explicit external TLS port is accepted only when it is 443.
func (s *Server) appIDForHost(authority string) (string, bool) {
	if s.config.AppDomain == "" || authority == "" || strings.TrimSpace(authority) != authority {
		return "", false
	}
	host := authority
	if strings.Contains(authority, ":") {
		parsedHost, port, err := net.SplitHostPort(authority)
		if err != nil || port != "443" {
			return "", false
		}
		host = parsedHost
	}
	host = strings.ToLower(host)
	suffix := "." + s.config.AppDomain
	if !strings.HasSuffix(host, suffix) {
		return "", false
	}
	appID := strings.TrimSuffix(host, suffix)
	if strings.Contains(appID, ".") || !appDNSLabelPattern.MatchString(appID) {
		return "", false
	}
	return appID, true
}

func (s *Server) setAppContentSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
}

func (s *Server) createAppAccessTicket(w http.ResponseWriter, r *http.Request) {
	if r.PathValue("appID") == "calendar" {
		writeError(w, http.StatusNotFound, "app_access_unavailable", "App browser access is unavailable")
		return
	}
	if s.config.AppDomain == "" || s.appAccess == nil {
		writeError(w, http.StatusNotFound, "app_access_unavailable", "App browser access is unavailable")
		return
	}
	appID := r.PathValue("appID")
	session, device, ok := s.authorizeRequest(w, r, appID, authz.Operate, true)
	if !ok {
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1))
	if err != nil || len(body) != 0 {
		writeError(w, http.StatusBadRequest, "invalid_ticket_request", "App access tickets do not accept a request body")
		return
	}
	app, appManifest, _, status := s.loadProxyableApp(r.Context(), appID)
	if status != "" {
		writeProxyableAppError(w, status)
		return
	}
	if app.State != "running" {
		writeError(w, http.StatusServiceUnavailable, "app_not_running", "The app is not running")
		return
	}
	if !s.ensureWebAppRuntime(r.Context(), app, appManifest) {
		writeError(w, http.StatusServiceUnavailable, "app_not_running", "The app is not running")
		return
	}
	ticket, expiresAt, err := s.appAccess.Issue(appID, session.Subject, device.ID, time.Now())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "app_access_unavailable", "App browser access could not be issued")
		return
	}
	if err := s.recordAPIAction(r.Context(), r, session, device, "app.web_access.ticket", appID, "success"); err != nil {
		s.appAccess.RevokeTicket(ticket)
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "App browser access could not be audited")
		return
	}
	host := appID + "." + s.config.AppDomain
	writeJSON(w, http.StatusCreated, appAccessTicketResponse{AppID: appID, AppOrigin: "https://" + host,
		Ticket: ticket, ExpiresAt: expiresAt, ExchangePath: appExchangePath})
}

func (s *Server) serveAppGateway(w http.ResponseWriter, r *http.Request, appID string) {
	if appID == "calendar" {
		writeError(w, http.StatusNotFound, "app_access_unavailable", "App browser access is unavailable")
		return
	}
	if r.URL.Path == appExchangePath {
		s.exchangeAppAccessTicket(w, r, appID)
		return
	}
	if r.Method == http.MethodOptions && r.Header.Get("Origin") != "" {
		writeError(w, http.StatusForbidden, "app_origin_denied", "App access origin was denied")
		return
	}
	cookie, err := r.Cookie(appAccessCookieName)
	if err != nil || s.appAccess == nil {
		writeError(w, http.StatusUnauthorized, "app_session_required", "App access is required")
		return
	}
	appSession, err := s.appAccess.Lookup(cookie.Value, appID, time.Now())
	if err != nil {
		clearAppAccessCookie(w)
		writeError(w, http.StatusUnauthorized, "app_session_invalid", "App access is required")
		return
	}
	app, appManifest, port, status := s.loadProxyableApp(r.Context(), appID)
	if status != "" {
		writeProxyableAppError(w, status)
		return
	}
	if app.State != "running" {
		writeError(w, http.StatusServiceUnavailable, "app_not_running", "The app is not running")
		return
	}
	if !s.ensureWebAppRuntime(r.Context(), app, appManifest) {
		writeError(w, http.StatusServiceUnavailable, "app_not_running", "The app is not running")
		return
	}
	if err := s.authorizeAppAccessSession(r.Context(), appSession, appID); err != nil {
		clearAppAccessCookie(w)
		writeError(w, http.StatusForbidden, "app_access_revoked", "App access is no longer available")
		return
	}
	if !validAppRequestOrigin(r, appID, s.config.AppDomain) {
		writeError(w, http.StatusForbidden, "app_origin_denied", "App request origin was denied")
		return
	}
	if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		ctx, cancel := s.monitorAppWebSocket(r.Context(), appSession, appID)
		defer cancel()
		r = r.WithContext(ctx)
	}
	webService, ok := appManifest.WebService()
	if !ok {
		writeProxyableAppError(w, "invalid")
		return
	}
	username := ""
	if webService.HomeOSIdentity {
		username = opaqueAppUsername(appID, appSession.Subject)
		if username == "" {
			writeError(w, http.StatusForbidden, "app_identity_invalid", "App identity is unavailable")
			return
		}
	}
	endpoint, ok := s.resolveAppWebEndpoint(r.Context(), appManifest, port)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "app_upstream_unavailable", "The app did not respond")
		return
	}
	s.proxyAppWebRequest(w, r, appID, appManifest, endpoint.Address, endpoint.Port, username)
}

func (s *Server) resolveAppWebEndpoint(ctx context.Context, app manifest.Manifest, expectedPort int) (hostrpc.AppWebEndpoint, bool) {
	if s.host == nil {
		return hostrpc.AppWebEndpoint{}, false
	}
	digest, err := app.Digest()
	if err != nil {
		return hostrpc.AppWebEndpoint{}, false
	}
	requestID, err := newAppBackupJobID()
	if err != nil {
		return hostrpc.AppWebEndpoint{}, false
	}
	checkCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	response, err := s.host.Call(checkCtx, hostrpc.ResolveAppWebEndpoint, &app, requestID)
	if err != nil || !response.OK || response.Version != hostrpc.ProtocolVersion || response.RequestID != requestID {
		return hostrpc.AppWebEndpoint{}, false
	}
	endpoint, err := hostrpc.DecodeAppWebEndpoint(response.Output)
	if err != nil || endpoint.AppID != app.AppID || endpoint.ManifestDigest != digest || endpoint.Port != expectedPort {
		return hostrpc.AppWebEndpoint{}, false
	}
	return endpoint, true
}

func opaqueAppUsername(appID, subject string) string {
	if appID == "" || subject == "" {
		return ""
	}
	hash := sha256.New()
	hash.Write([]byte("homeos-app-user-v1\x00"))
	var size [8]byte
	binary.BigEndian.PutUint64(size[:], uint64(len(appID)))
	hash.Write(size[:])
	hash.Write([]byte(appID))
	binary.BigEndian.PutUint64(size[:], uint64(len(subject)))
	hash.Write(size[:])
	hash.Write([]byte(subject))
	return "homeos_" + hex.EncodeToString(hash.Sum(nil))
}

// monitorAppWebSocket keeps an upgraded connection tied to the same current
// app grant as ordinary requests. ReverseProxy observes context cancellation
// and closes the tunnel when access is revoked or the app session expires.
func (s *Server) monitorAppWebSocket(parent context.Context, appSession appaccess.Session, appID string) (context.Context, context.CancelFunc) {
	return s.monitorAppWebSocketWithInterval(parent, appSession, appID, appWebSocketAuthInterval)
}

func (s *Server) monitorAppWebSocketWithInterval(parent context.Context, appSession appaccess.Session, appID string, interval time.Duration) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(parent)
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if !time.Now().Before(appSession.ExpiresAt) {
					cancel()
					return
				}
				checkCtx, checkCancel := context.WithTimeout(ctx, 5*time.Second)
				err := s.authorizeAppAccessSession(checkCtx, appSession, appID)
				checkCancel()
				if err != nil {
					cancel()
					return
				}
			}
		}
	}()
	return ctx, cancel
}

func validAppRequestOrigin(r *http.Request, appID, appDomain string) bool {
	appOrigin := "https://" + appID + "." + appDomain
	origin := r.Header.Get("Origin")
	if origin != "" && origin != appOrigin {
		return false
	}
	websocket := strings.EqualFold(r.Header.Get("Upgrade"), "websocket")
	mutating := r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions
	if (websocket || mutating) && origin != appOrigin {
		return false
	}
	if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
		return false
	}
	if r.Header.Get("Sec-Fetch-Site") == "same-site" {
		if referer, err := url.Parse(r.Referer()); err == nil && referer.Host != "" {
			if otherAppID, isAppHost := appIDForHostInDomain(referer.Host, appDomain); isAppHost && otherAppID != appID {
				return false
			}
		}
	}
	return true
}

func appIDForHostInDomain(authority, appDomain string) (string, bool) {
	host := authority
	if strings.Contains(authority, ":") {
		parsedHost, port, err := net.SplitHostPort(authority)
		if err != nil || port != "443" {
			return "", false
		}
		host = parsedHost
	}
	host = strings.ToLower(host)
	suffix := "." + appDomain
	if !strings.HasSuffix(host, suffix) {
		return "", false
	}
	appID := strings.TrimSuffix(host, suffix)
	if strings.Contains(appID, ".") || !appDNSLabelPattern.MatchString(appID) {
		return "", false
	}
	return appID, true
}

func (s *Server) exchangeAppAccessTicket(w http.ResponseWriter, r *http.Request, appID string) {
	if r.Method == http.MethodOptions {
		s.appExchangePreflight(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST, OPTIONS")
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Only POST is allowed")
		return
	}
	if r.Header.Get("Origin") != s.config.PublicOrigin {
		writeError(w, http.StatusForbidden, "app_origin_denied", "App access origin was denied")
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "app_ticket_invalid", "App access ticket request is invalid")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxAppTicketBody+1))
	if err != nil || len(body) == 0 || len(body) > maxAppTicketBody || manifest.ValidateJSON(body) != nil {
		writeError(w, http.StatusBadRequest, "app_ticket_invalid", "App access ticket request is invalid")
		return
	}
	var input appAccessTicketRequest
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil || decoder.Decode(new(any)) != io.EOF || input.Ticket == "" {
		writeError(w, http.StatusBadRequest, "app_ticket_invalid", "App access ticket request is invalid")
		return
	}
	if s.appAccess == nil {
		writeError(w, http.StatusServiceUnavailable, "app_access_unavailable", "App browser access is unavailable")
		return
	}
	rawSession, appSession, err := s.appAccess.Redeem(input.Ticket, time.Now())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "app_ticket_invalid", "App access ticket is invalid or expired")
		return
	}
	if appSession.AppID != appID {
		s.appAccess.Revoke(rawSession)
		writeError(w, http.StatusUnauthorized, "app_ticket_invalid", "App access ticket is invalid or expired")
		return
	}
	if err := s.authorizeAppAccessSession(r.Context(), appSession, appID); err != nil {
		s.appAccess.Revoke(rawSession)
		writeError(w, http.StatusForbidden, "app_access_revoked", "App access is no longer available")
		return
	}
	if err := s.auditAppGateway(r.Context(), appSession, "app.web_access.redeem", appID, "success"); err != nil {
		s.appAccess.Revoke(rawSession)
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "App browser access could not be audited")
		return
	}
	setAppAccessCookie(w, rawSession, time.Until(appSession.ExpiresAt))
	setAppExchangeCORS(w, s.config.PublicOrigin)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) appExchangePreflight(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Origin") != s.config.PublicOrigin || r.Header.Get("Access-Control-Request-Method") != http.MethodPost {
		writeError(w, http.StatusForbidden, "app_origin_denied", "App access origin was denied")
		return
	}
	requestedHeaders := strings.ToLower(strings.TrimSpace(r.Header.Get("Access-Control-Request-Headers")))
	if requestedHeaders != "content-type" {
		writeError(w, http.StatusForbidden, "app_origin_denied", "App access origin was denied")
		return
	}
	setAppExchangeCORS(w, s.config.PublicOrigin)
	w.Header().Set("Access-Control-Allow-Methods", "POST, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
	w.Header().Set("Access-Control-Max-Age", "300")
	w.WriteHeader(http.StatusNoContent)
}

func setAppExchangeCORS(w http.ResponseWriter, origin string) {
	w.Header().Set("Access-Control-Allow-Origin", origin)
	w.Header().Set("Access-Control-Allow-Credentials", "true")
	w.Header().Add("Vary", "Origin")
}

func (s *Server) loadProxyableApp(ctx context.Context, appID string) (store.App, manifest.Manifest, int, string) {
	if !appDNSLabelPattern.MatchString(appID) {
		return store.App{}, manifest.Manifest{}, 0, "not_found"
	}
	app, err := s.repo.GetApp(ctx, appID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return store.App{}, manifest.Manifest{}, 0, "not_found"
		}
		return store.App{}, manifest.Manifest{}, 0, "unavailable"
	}
	appManifest, err := manifest.Parse(app.Manifest)
	if err != nil || appManifest.AppID != appID {
		return store.App{}, manifest.Manifest{}, 0, "invalid"
	}
	digest, err := appManifest.Digest()
	if err != nil || digest != app.Digest {
		return store.App{}, manifest.Manifest{}, 0, "invalid"
	}
	port, ok := appManifest.WebPort()
	if !ok {
		return store.App{}, manifest.Manifest{}, 0, "not_found"
	}
	return app, appManifest, port, ""
}

func writeProxyableAppError(w http.ResponseWriter, status string) {
	switch status {
	case "not_found":
		writeError(w, http.StatusNotFound, "app_not_found", "The app was not found")
	case "invalid":
		writeError(w, http.StatusServiceUnavailable, "app_definition_invalid", "The installed app definition is unavailable")
	default:
		writeError(w, http.StatusServiceUnavailable, "app_unavailable", "The app is unavailable")
	}
}

func (s *Server) authorizeAppAccessSession(ctx context.Context, session appaccess.Session, appID string) error {
	if session.AppID != appID || session.Subject == "" || session.DeviceID == "" || !time.Now().Before(session.ExpiresAt) {
		return authz.ErrDenied
	}
	_, err := s.access.Authorize(ctx, session.Subject, session.DeviceID, appID, authz.Operate)
	return err
}

// ensureWebAppRuntime confirms that Compose still owns every declared app
// service before the gateway connects to its loopback host port. The short
// cache avoids a Docker status call for every static asset while keeping stale
// database state from authorizing a long-lived impersonating local listener.
func (s *Server) ensureWebAppRuntime(ctx context.Context, app store.App, appManifest manifest.Manifest) bool {
	if app.State != "running" || s.host == nil {
		return false
	}
	now := time.Now()
	s.appGatewayMu.Lock()
	if cached, ok := s.appGatewayRuntime[app.ID]; ok && cached.digest == app.Digest && now.Before(cached.expiresAt) {
		s.appGatewayMu.Unlock()
		return cached.running
	}
	s.appGatewayMu.Unlock()

	var requestIDBytes [16]byte
	if _, err := rand.Read(requestIDBytes[:]); err != nil {
		return false
	}
	requestID := hex.EncodeToString(requestIDBytes[:])
	checkCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	response, err := s.host.Call(checkCtx, hostrpc.ReadAppStatus, &appManifest, requestID)
	running := err == nil && response.OK && compose.AllServicesRunning(response.Output, manifest.SortedServiceNames(appManifest)) == nil
	s.appGatewayMu.Lock()
	s.appGatewayRuntime[app.ID] = appGatewayRuntimeState{digest: app.Digest, running: running, expiresAt: now.Add(500 * time.Millisecond)}
	s.appGatewayMu.Unlock()
	return running
}

func (s *Server) auditAppGateway(ctx context.Context, session appaccess.Session, action, target, result string) error {
	var requestID [16]byte
	if _, err := rand.Read(requestID[:]); err != nil {
		return errors.New("create app access audit request ID")
	}
	_, err := s.repo.RecordAudit(ctx, store.AuditEvent{RequestID: hex.EncodeToString(requestID[:]), ActorSubject: session.Subject,
		DeviceID: session.DeviceID, Action: action, Target: target, Result: result})
	return err
}

func newAppProxyTransport() *http.Transport {
	return &http.Transport{
		Proxy:             nil,
		DialContext:       (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2: false, MaxIdleConns: 64, MaxIdleConnsPerHost: 16, MaxConnsPerHost: 64,
		IdleConnTimeout: 90 * time.Second, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 15 * time.Second,
		ExpectContinueTimeout: time.Second, MaxResponseHeaderBytes: 64 << 10,
	}
}

func (s *Server) proxyAppWebRequest(w http.ResponseWriter, r *http.Request, appID string, appManifest manifest.Manifest, address string, port int, homeOSUsername string) {
	target := &url.URL{Scheme: "http", Host: net.JoinHostPort(address, strconv.Itoa(port))}
	appHost := appID + "." + s.config.AppDomain
	proxy := &httputil.ReverseProxy{Rewrite: func(proxyRequest *httputil.ProxyRequest) {
		proxyRequest.SetURL(target)
		out := proxyRequest.Out
		out.Host = appHost
		out.Header.Del("X-HomeOS-User")
		if homeOSUsername != "" {
			out.Header.Set("X-HomeOS-User", homeOSUsername)
		}
		requestCookies := out.Cookies()
		out.Header.Del("Forwarded")
		for name := range out.Header {
			if strings.HasPrefix(strings.ToLower(name), "x-forwarded-") {
				out.Header.Del(name)
			}
		}
		out.Header.Set("X-Forwarded-Host", appHost)
		out.Header.Set("X-Forwarded-Proto", "https")
		out.Header.Set("X-Forwarded-Port", "443")
		out.Header.Del("Cookie")
		var cookies []string
		for _, cookie := range requestCookies {
			if cookie.Name != appAccessCookieName {
				cookies = append(cookies, cookie.String())
			}
		}
		if len(cookies) != 0 {
			out.Header.Set("Cookie", strings.Join(cookies, "; "))
		}
	}}
	proxy.Transport = s.appProxyTransport
	proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		writeError(w, http.StatusBadGateway, "app_upstream_unavailable", "The app did not respond")
	}
	proxy.ModifyResponse = func(response *http.Response) error {
		if err := rewriteAppResponseHeaders(response, target, appHost); err != nil {
			return err
		}
		return nil
	}
	proxy.ServeHTTP(w, r)
}

func rewriteAppResponseHeaders(response *http.Response, target *url.URL, appHost string) error {
	locations := response.Header.Values("Location")
	if len(locations) != 0 {
		response.Header.Del("Location")
	}
	for _, location := range locations {
		parsed, err := url.Parse(location)
		if err == nil && parsed.Host != "" && parsed.Port() == target.Port() && isLoopbackAppHost(parsed.Hostname()) {
			parsed.Scheme = "https"
			parsed.Host = appHost
			parsed.Opaque = ""
			response.Header.Add("Location", parsed.String())
		} else {
			response.Header.Add("Location", location)
		}
	}
	if cookies := response.Header.Values("Set-Cookie"); len(cookies) != 0 {
		response.Header.Del("Set-Cookie")
		for _, raw := range cookies {
			parsed := (&http.Response{Header: http.Header{"Set-Cookie": []string{raw}}}).Cookies()
			if len(parsed) != 1 || parsed[0].Name == appAccessCookieName || strings.HasPrefix(parsed[0].Name, "__Host-homeos_") {
				continue
			}
			cookie := parsed[0]
			cookie.Domain = ""
			response.Header.Add("Set-Cookie", cookie.String())
		}
	}
	return nil
}

func isLoopbackAppHost(host string) bool {
	return strings.EqualFold(host, "localhost") || func() bool {
		ip := net.ParseIP(host)
		return ip != nil && ip.IsLoopback()
	}()
}

func setAppAccessCookie(w http.ResponseWriter, value string, lifetime time.Duration) {
	if lifetime < 0 {
		lifetime = 0
	}
	http.SetCookie(w, &http.Cookie{Name: appAccessCookieName, Value: value, Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteStrictMode, MaxAge: int(lifetime.Seconds()), Expires: time.Now().Add(lifetime)})
}

func clearAppAccessCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: appAccessCookieName, Value: "", Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteStrictMode, MaxAge: -1, Expires: time.Unix(1, 0)})
}
