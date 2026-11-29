package api

import (
	"container/list"
	"sync"
	"time"
)

const (
	davAuthFailureWindow   = time.Minute
	davAuthCredentialLimit = 5
	davAuthGlobalLimit     = 1200
	davAuthCooldown        = time.Minute
	davAuthLimiterEntries  = 4096
)

type davAuthFailureBucket struct {
	windowStarted time.Time
	blockedUntil  time.Time
	failures      int
}

func (b *davAuthFailureBucket) blocked(now time.Time) bool {
	if now.Before(b.blockedUntil) {
		return true
	}
	if b.windowStarted.IsZero() || !now.Before(b.windowStarted.Add(davAuthFailureWindow)) {
		*b = davAuthFailureBucket{}
	}
	return false
}

func (b *davAuthFailureBucket) record(now time.Time, limit int) {
	if b.blocked(now) {
		return
	}
	if b.windowStarted.IsZero() {
		b.windowStarted = now
	}
	if b.failures < limit {
		b.failures++
	}
	if b.failures >= limit {
		b.blockedUntil = now.Add(davAuthCooldown)
	}
}

type davAuthFailureEntry struct {
	id     string
	bucket davAuthFailureBucket
}

// davAuthFailureLimiter stores no passwords, source addresses, or request
// paths. Per-ID history is bounded by an LRU, with a fixed global bucket so
// rotating attacker-chosen IDs cannot grow memory or avoid all throttling.
type davAuthFailureLimiter struct {
	mu      sync.Mutex
	now     func() time.Time
	global  davAuthFailureBucket
	entries map[string]*list.Element
	lru     *list.List
}

func newDAVAuthFailureLimiter(now func() time.Time) *davAuthFailureLimiter {
	if now == nil {
		now = time.Now
	}
	return &davAuthFailureLimiter{now: now, entries: make(map[string]*list.Element), lru: list.New()}
}

func (l *davAuthFailureLimiter) allow(credentialID string) bool {
	if l == nil {
		return false
	}
	now := l.now()
	if now.IsZero() {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.global.blocked(now) {
		return false
	}
	element := l.entries[credentialID]
	if element == nil {
		return true
	}
	entry := element.Value.(*davAuthFailureEntry)
	l.lru.MoveToFront(element)
	return !entry.bucket.blocked(now)
}

func (l *davAuthFailureLimiter) failure(credentialID string) {
	if l == nil {
		return
	}
	now := l.now()
	if now.IsZero() {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.global.record(now, davAuthGlobalLimit)
	element := l.entries[credentialID]
	if element == nil {
		if l.lru.Len() >= davAuthLimiterEntries {
			oldest := l.lru.Back()
			if oldest != nil {
				delete(l.entries, oldest.Value.(*davAuthFailureEntry).id)
				l.lru.Remove(oldest)
			}
		}
		entry := &davAuthFailureEntry{id: credentialID}
		element = l.lru.PushFront(entry)
		l.entries[credentialID] = element
	}
	entry := element.Value.(*davAuthFailureEntry)
	l.lru.MoveToFront(element)
	entry.bucket.record(now, davAuthCredentialLimit)
}

func (l *davAuthFailureLimiter) success(credentialID string) {
	if l == nil || credentialID == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if element := l.entries[credentialID]; element != nil {
		delete(l.entries, credentialID)
		l.lru.Remove(element)
	}
}
