package api

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestDAVAuthFailureLimiterIsPerCredentialAndExpires(t *testing.T) {
	now := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	limiter := newDAVAuthFailureLimiter(func() time.Time { return now })
	credentialID := strings.Repeat("a", 32)
	otherCredentialID := strings.Repeat("b", 32)

	for attempt := 0; attempt < davAuthCredentialLimit; attempt++ {
		if !limiter.allow(credentialID) {
			t.Fatalf("credential was blocked before failed attempt %d", attempt+1)
		}
		limiter.failure(credentialID)
	}
	if limiter.allow(credentialID) {
		t.Fatal("credential remained usable after the failure threshold")
	}
	if !limiter.allow(otherCredentialID) {
		t.Fatal("failure threshold for one credential blocked an unrelated credential")
	}

	now = now.Add(davAuthCooldown)
	if !limiter.allow(credentialID) {
		t.Fatal("credential remained blocked after its cooldown and window expired")
	}
	limiter.failure(credentialID)
	limiter.success(credentialID)
	for attempt := 0; attempt < davAuthCredentialLimit; attempt++ {
		if !limiter.allow(credentialID) {
			t.Fatalf("successful authentication did not clear failure history before attempt %d", attempt+1)
		}
		limiter.failure(credentialID)
	}
	if limiter.allow(credentialID) {
		t.Fatal("credential was not throttled after a fresh series of failures")
	}
}

func TestDAVAuthFailureLimiterGlobalFallbackAndBoundedState(t *testing.T) {
	now := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	global := newDAVAuthFailureLimiter(func() time.Time { return now })
	for attempt := 0; attempt < davAuthGlobalLimit; attempt++ {
		global.failure(fmt.Sprintf("%032x", attempt))
	}
	if global.allow("new-credential") {
		t.Fatal("rotating credential IDs bypassed the global failure fallback")
	}
	now = now.Add(davAuthCooldown)
	if !global.allow("new-credential") {
		t.Fatal("global failure fallback remained blocked after its cooldown")
	}

	bounded := newDAVAuthFailureLimiter(func() time.Time { return now })
	for attempt := 0; attempt < davAuthLimiterEntries+128; attempt++ {
		bounded.failure(fmt.Sprintf("%032x", attempt))
	}
	if got := len(bounded.entries); got != davAuthLimiterEntries || bounded.lru.Len() != davAuthLimiterEntries {
		t.Fatalf("attacker-controlled limiter state grew beyond its cap: map=%d lru=%d", got, bounded.lru.Len())
	}
}

func TestDAVAuthFailureLimiterIsSafeUnderConcurrentFailures(t *testing.T) {
	limiter := newDAVAuthFailureLimiter(time.Now)
	credentialID := strings.Repeat("c", 32)
	var wait sync.WaitGroup
	for attempt := 0; attempt < 128; attempt++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			if limiter.allow(credentialID) {
				limiter.failure(credentialID)
			}
		}()
	}
	wait.Wait()
	if limiter.allow(credentialID) {
		t.Fatal("concurrent invalid attempts did not leave the credential throttled")
	}
	if got := len(limiter.entries); got > davAuthLimiterEntries {
		t.Fatalf("concurrent requests exceeded state cap: %d", got)
	}
}
