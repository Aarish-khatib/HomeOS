package api

import (
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	minecraftRunnerPairingRateWindow  = time.Minute
	minecraftRunnerPairingRateLimit   = 12
	minecraftRunnerPairingRateEntries = 4096
)

type minecraftRunnerPairingRateEntry struct {
	windowStarted time.Time
	lastAllowed   time.Time
	requests      int
}

type minecraftRunnerPairingRateLimiter struct {
	mu      sync.Mutex
	now     func() time.Time
	entries map[string]minecraftRunnerPairingRateEntry
}

func newMinecraftRunnerPairingRateLimiter(now func() time.Time) *minecraftRunnerPairingRateLimiter {
	if now == nil {
		now = time.Now
	}
	return &minecraftRunnerPairingRateLimiter{now: now, entries: make(map[string]minecraftRunnerPairingRateEntry)}
}

func (l *minecraftRunnerPairingRateLimiter) allow(remoteAddr string) (bool, time.Duration) {
	if l == nil {
		return false, minecraftRunnerPairingRateWindow
	}
	now := l.now().UTC()
	peer := minecraftRunnerPeerKey(remoteAddr)
	l.mu.Lock()
	defer l.mu.Unlock()
	for key, entry := range l.entries {
		if now.Sub(entry.lastAllowed) >= 2*minecraftRunnerPairingRateWindow {
			delete(l.entries, key)
		}
	}
	entry, found := l.entries[peer]
	if !found {
		if len(l.entries) >= minecraftRunnerPairingRateEntries {
			return false, minecraftRunnerPairingRateWindow
		}
		entry = minecraftRunnerPairingRateEntry{windowStarted: now}
	} else if now.Before(entry.windowStarted) || now.Sub(entry.windowStarted) >= minecraftRunnerPairingRateWindow {
		entry = minecraftRunnerPairingRateEntry{windowStarted: now}
	}
	if entry.requests >= minecraftRunnerPairingRateLimit {
		remaining := minecraftRunnerPairingRateWindow - now.Sub(entry.windowStarted)
		if remaining < time.Second {
			remaining = time.Second
		}
		return false, remaining
	}
	entry.requests++
	entry.lastAllowed = now
	l.entries[peer] = entry
	return true, 0
}

func minecraftRunnerPeerKey(remoteAddr string) string {
	remoteAddr = strings.TrimSpace(remoteAddr)
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	if len(host) > 255 {
		return "unknown"
	}
	address := net.ParseIP(host)
	if address == nil {
		return "unknown"
	}
	return address.String()
}

func (s *Server) allowMinecraftRunnerPairingRequest(w http.ResponseWriter, r *http.Request) bool {
	if s == nil || s.minecraftRunnerPairingLimiter == nil {
		writeError(w, http.StatusServiceUnavailable, "runner_pairing_unavailable", "Minecraft runner pairing is unavailable")
		return false
	}
	allowed, retryAfter := s.minecraftRunnerPairingLimiter.allow(r.RemoteAddr)
	if allowed {
		return true
	}
	seconds := int((retryAfter + time.Second - 1) / time.Second)
	if seconds < 1 {
		seconds = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(seconds))
	writeError(w, http.StatusTooManyRequests, "runner_pairing_rate_limited", "Too many Minecraft runner pairing requests; retry later")
	return false
}
