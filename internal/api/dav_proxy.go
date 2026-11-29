package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"homeos/internal/authz"
	"homeos/internal/store"
)

const (
	maxDAVRequestBody      = 10 << 20
	maxDAVRequestPathBytes = 4096
	maxDAVRequestQuery     = 2048
	davBodyReadTimeout     = 5 * time.Minute
	radicalePrincipal      = "homeos-household"
)

var davProxySlots = make(chan struct{}, 12)

type davDeadlineBody struct {
	io.ReadCloser
	controller *http.ResponseController
	once       sync.Once
	err        error
}

func (b *davDeadlineBody) resetDeadline() error {
	b.once.Do(func() { b.err = b.controller.SetReadDeadline(time.Time{}) })
	return b.err
}

func (b *davDeadlineBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil {
		if resetErr := b.resetDeadline(); resetErr != nil {
			return n, resetErr
		}
	}
	return n, err
}

func (b *davDeadlineBody) Close() error {
	closeErr := b.ReadCloser.Close()
	if resetErr := b.resetDeadline(); closeErr == nil {
		closeErr = resetErr
	}
	return closeErr
}

type davCredentialLookup interface {
	GetDAVCredential(context.Context, string) (store.DAVCredential, error)
	MarkDAVCredentialUsed(context.Context, string, time.Time) error
}

var davReadMethods = map[string]struct{}{
	http.MethodOptions: {}, http.MethodGet: {}, http.MethodHead: {}, "PROPFIND": {}, "REPORT": {},
}

var davWriteMethods = map[string]struct{}{
	http.MethodPut: {}, http.MethodDelete: {}, "MKCOL": {}, "MKCALENDAR": {}, "PROPPATCH": {},
	"MOVE": {}, "COPY": {}, http.MethodPost: {},
}

const davAllowHeader = "OPTIONS, GET, HEAD, PROPFIND, REPORT, PUT, DELETE, MKCOL, MKCALENDAR, PROPPATCH, MOVE, COPY, POST"

func davActionForMethod(method string) (authz.Action, bool) {
	if _, ok := davReadMethods[method]; ok {
		return authz.Read, true
	}
	if _, ok := davWriteMethods[method]; ok {
		return authz.Operate, true
	}
	return "", false
}

func parseDAVBasicAuthorization(values []string) (string, string, bool) {
	if len(values) != 1 {
		return "", "", false
	}
	value := values[0]
	space := strings.IndexByte(value, ' ')
	if space < 1 || !strings.EqualFold(value[:space], "Basic") || strings.ContainsAny(value[space+1:], " \t\r\n") || value[space+1:] == "" {
		return "", "", false
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(value[space+1:])
	if err != nil || !utf8.Valid(decoded) {
		return "", "", false
	}
	separator := bytes.IndexByte(decoded, ':')
	if separator != 32 || len(decoded)-separator-1 != 43 {
		return "", "", false
	}
	username, password := string(decoded[:separator]), string(decoded[separator+1:])
	if len(username) != 32 || strings.ToLower(username) != username {
		return "", "", false
	}
	if _, err := hex.DecodeString(username); err != nil {
		return "", "", false
	}
	if _, err := base64.RawURLEncoding.DecodeString(password); err != nil {
		return "", "", false
	}
	return username, password, true
}

func writeDAVUnauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Basic realm="HomeOS Calendar", charset="UTF-8"`)
	writeError(w, http.StatusUnauthorized, "dav_credentials_required", "Calendar credentials are required")
}

func writeDAVRateLimited(w http.ResponseWriter) {
	w.Header().Set("Retry-After", strconv.Itoa(int(davAuthCooldown.Seconds())))
	writeError(w, http.StatusTooManyRequests, "dav_rate_limited", "Too many failed calendar credentials")
}

func (s *Server) serveDAV(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.URL.Path != "/dav/" && !strings.HasPrefix(r.URL.Path, "/dav/") {
		http.NotFound(w, r)
		return
	}
	if len(r.URL.Path) > maxDAVRequestPathBytes || len(r.URL.RawQuery) > maxDAVRequestQuery {
		writeError(w, http.StatusRequestURITooLong, "dav_request_too_large", "Calendar request is too large")
		return
	}
	headerBytes := 0
	for name, values := range r.Header {
		headerBytes += len(name) + 4
		for _, value := range values {
			headerBytes += len(value) + 2
		}
	}
	if headerBytes > 64<<10 {
		writeError(w, http.StatusRequestHeaderFieldsTooLarge, "dav_headers_too_large", "Calendar request headers are too large")
		return
	}
	action, allowed := davActionForMethod(r.Method)
	if !allowed {
		w.Header().Set("Allow", davAllowHeader)
		writeError(w, http.StatusMethodNotAllowed, "dav_method_not_allowed", "Calendar method is not supported")
		return
	}
	limiter := s.davAuthFailures
	if limiter == nil {
		writeError(w, http.StatusServiceUnavailable, "dav_credentials_unavailable", "Calendar credentials are unavailable")
		return
	}
	credentialID, password, parsed := parseDAVBasicAuthorization(r.Header.Values("Authorization"))
	if !limiter.allow(credentialID) {
		writeDAVRateLimited(w)
		return
	}
	if !parsed {
		limiter.failure(credentialID)
		writeDAVUnauthorized(w)
		return
	}
	lookup, ok := s.repo.(davCredentialLookup)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "dav_credentials_unavailable", "Calendar credentials are unavailable")
		return
	}
	credential, err := lookup.GetDAVCredential(r.Context(), credentialID)
	if errors.Is(err, sql.ErrNoRows) || err == nil && (credential.AppID != "calendar" || !credential.RevokedAt.IsZero() || !credential.ExpiresAt.IsZero() && !time.Now().Before(credential.ExpiresAt)) {
		limiter.failure(credentialID)
		writeDAVUnauthorized(w)
		return
	}
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "dav_credentials_unavailable", "Calendar credentials are unavailable")
		return
	}
	providedDigest := sha256.Sum256([]byte(password))
	storedDigest, decodeErr := hex.DecodeString(credential.SecretHash)
	if decodeErr != nil || len(storedDigest) != sha256.Size || subtle.ConstantTimeCompare(providedDigest[:], storedDigest) != 1 {
		limiter.failure(credentialID)
		writeDAVUnauthorized(w)
		return
	}
	limiter.success(credentialID)
	if _, err := s.access.Authorize(r.Context(), credential.Owner, credential.DeviceID, "calendar", action); err != nil {
		if errors.Is(err, authz.ErrDenied) {
			writeError(w, http.StatusForbidden, "access_denied", "Calendar access was denied")
		} else {
			writeError(w, http.StatusServiceUnavailable, "access_unavailable", "Calendar access could not be checked")
		}
		return
	}
	select {
	case davProxySlots <- struct{}{}:
		defer func() { <-davProxySlots }()
	default:
		writeError(w, http.StatusServiceUnavailable, "dav_busy", "Calendar service is busy")
		return
	}
	if r.ContentLength > maxDAVRequestBody {
		writeError(w, http.StatusRequestEntityTooLarge, "dav_request_too_large", "Calendar request body is too large")
		return
	}
	responseController := http.NewResponseController(w)
	deadlineSupported := true
	if err := responseController.SetReadDeadline(time.Now().Add(davBodyReadTimeout)); errors.Is(err, http.ErrNotSupported) {
		deadlineSupported = false
	} else if err != nil {
		writeError(w, http.StatusServiceUnavailable, "dav_body_timeout_unavailable", "Calendar request could not be safely read")
		return
	}
	if r.ContentLength < 0 {
		// Unknown-length bodies cannot be safely streamed: an over-limit prefix
		// might already mutate the DAV backend. Buffer only this bounded fallback
		// so the complete size is known before any upstream request is made.
		body, bodyErr := io.ReadAll(io.LimitReader(r.Body, maxDAVRequestBody+1))
		if deadlineSupported {
			if err := responseController.SetReadDeadline(time.Time{}); err != nil {
				writeError(w, http.StatusServiceUnavailable, "dav_body_timeout_unavailable", "Calendar request could not be safely read")
				return
			}
			deadlineSupported = false
		}
		if bodyErr != nil || len(body) > maxDAVRequestBody {
			writeError(w, http.StatusRequestEntityTooLarge, "dav_request_too_large", "Calendar request body is too large")
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
	} else {
		// A known, prevalidated Content-Length lets ReverseProxy stream the body
		// while the backend's own parser can reject a truncated request before
		// applying it. The wrapper keeps the client-body deadline active through
		// upload and clears it when the stream ends or is closed.
		r.Body = http.MaxBytesReader(w, r.Body, maxDAVRequestBody)
		if deadlineSupported {
			r.Body = &davDeadlineBody{ReadCloser: r.Body, controller: responseController}
			deadlineSupported = false
		}
	}
	app, appManifest, port, status := s.loadProxyableApp(r.Context(), "calendar")
	if status != "" {
		writeProxyableAppError(w, status)
		return
	}
	if app.State != "running" || !s.ensureWebAppRuntime(r.Context(), app, appManifest) {
		writeError(w, http.StatusServiceUnavailable, "calendar_unavailable", "Calendar service is unavailable")
		return
	}
	endpoint, ok := s.resolveAppWebEndpoint(r.Context(), appManifest, port)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "calendar_unavailable", "Calendar service is unavailable")
		return
	}
	if err := s.auditDAVRequest(r.Context(), credential, action); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "Calendar request could not be audited")
		return
	}
	if err := lookup.MarkDAVCredentialUsed(r.Context(), credential.ID, time.Now().UTC()); err != nil {
		writeError(w, http.StatusServiceUnavailable, "dav_credentials_unavailable", "Calendar request could not be recorded")
		return
	}
	s.proxyDAVRequest(w, r, endpoint.Address, endpoint.Port)
}

func (s *Server) auditDAVRequest(ctx context.Context, credential store.DAVCredential, action authz.Action) error {
	var requestID [16]byte
	if _, err := rand.Read(requestID[:]); err != nil {
		return err
	}
	verb := "read"
	if action == authz.Operate {
		verb = "write"
	}
	_, err := s.repo.RecordAudit(ctx, store.AuditEvent{RequestID: hex.EncodeToString(requestID[:]), ActorSubject: credential.Owner,
		DeviceID: credential.DeviceID, Action: "calendar.dav." + verb + ".request", Target: "calendar", Result: "success"})
	return err
}

func (s *Server) proxyDAVRequest(w http.ResponseWriter, r *http.Request, address string, port int) {
	target := &url.URL{Scheme: "http", Host: net.JoinHostPort(address, strconv.Itoa(port))}
	origin, _ := url.Parse(s.config.PublicOrigin)
	proxy := &httputil.ReverseProxy{ErrorLog: log.New(io.Discard, "", 0), Rewrite: func(request *httputil.ProxyRequest) {
		request.SetURL(target)
		out := request.Out
		out.Host = target.Host
		for _, header := range []string{"Authorization", "Proxy-Authorization", "Cookie", "Remote-User", "X-Remote-User", "X-HomeOS-User", "Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Forwarded-Port", "X-Script-Name"} {
			out.Header.Del(header)
		}
		for name := range out.Header {
			if strings.HasPrefix(strings.ToLower(name), "x-forwarded-") {
				out.Header.Del(name)
			}
		}
		out.Header.Set("Remote-User", radicalePrincipal)
		out.Header.Set("X-Script-Name", "/dav")
		if origin != nil {
			out.Header.Set("X-Forwarded-Host", origin.Host)
			out.Header.Set("X-Forwarded-Proto", origin.Scheme)
			port := origin.Port()
			if port == "" {
				if origin.Scheme == "https" {
					port = "443"
				} else {
					port = "80"
				}
			}
			out.Header.Set("X-Forwarded-Port", port)
		}
	}}
	proxy.Transport = s.appProxyTransport
	proxy.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, _ error) {
		writeError(w, http.StatusBadGateway, "calendar_unavailable", "Calendar service is unavailable")
	}
	proxy.ModifyResponse = func(response *http.Response) error {
		response.Header.Set("Cache-Control", "no-store")
		response.Header.Set("X-Content-Type-Options", "nosniff")
		response.Header.Del("Set-Cookie")
		response.Header.Del("Server")
		response.Header.Del("X-Powered-By")
		locations := response.Header.Values("Location")
		if len(locations) != 0 {
			response.Header.Del("Location")
			for _, raw := range locations {
				if safe, ok := rewriteDAVLocation(raw, target, origin); ok {
					response.Header.Add("Location", safe)
				}
			}
		}
		return nil
	}
	proxy.ServeHTTP(w, r)
}

func rewriteDAVLocation(raw string, target, publicOrigin *url.URL) (string, bool) {
	if strings.ContainsAny(raw, "\\\r\n") {
		return "", false
	}
	location, err := url.Parse(raw)
	if err != nil || location.User != nil {
		return "", false
	}
	if location.Scheme != "" || location.Host != "" {
		if target == nil || publicOrigin == nil || !strings.EqualFold(location.Host, target.Host) {
			return "", false
		}
		if location.Scheme != "" && !strings.EqualFold(location.Scheme, "http") && !strings.EqualFold(location.Scheme, "https") {
			return "", false
		}
		location.Scheme = publicOrigin.Scheme
		location.Host = publicOrigin.Host
	}
	return location.String(), true
}
