package api

import (
	"strconv"
	"testing"
	"time"
)

func TestTranscriptionLimiterEnforcesRollingWindowAndRetry(t *testing.T) {
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	limiter := newTranscriptionLimiter(func() time.Time { return now })
	for i := 0; i < maxTranscriptionsPerDevice; i++ {
		if allowed, retry := limiter.allow("device-a"); !allowed || retry != 0 {
			t.Fatalf("request %d: allowed=%v retry=%s", i+1, allowed, retry)
		}
		now = now.Add(10 * time.Second)
	}
	if allowed, retry := limiter.allow("device-a"); allowed || retry != 30*time.Second {
		t.Fatalf("fourth request: allowed=%v retry=%s, want false/30s", allowed, retry)
	}
	if allowed, retry := limiter.allow("device-b"); !allowed || retry != 0 {
		t.Fatalf("one device's quota affected another: allowed=%v retry=%s", allowed, retry)
	}
	now = now.Add(30 * time.Second)
	if allowed, retry := limiter.allow("device-a"); !allowed || retry != 0 {
		t.Fatalf("request at expiry: allowed=%v retry=%s", allowed, retry)
	}
}

func TestTranscriptionLimiterPrunesExpiredDevicesAndFailsClosedAtCapacity(t *testing.T) {
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	limiter := newTranscriptionLimiter(func() time.Time { return now })
	for i := 0; i < maxTranscriptionDevices; i++ {
		if allowed, _ := limiter.allow(deviceIDForTest(i)); !allowed {
			t.Fatalf("device %d was unexpectedly rejected", i)
		}
	}
	if allowed, retry := limiter.allow("new-device"); allowed || retry != transcriptionWindow {
		t.Fatalf("capacity was not fail-closed: allowed=%v retry=%s", allowed, retry)
	}
	if len(limiter.devices) != maxTranscriptionDevices {
		t.Fatalf("device map grew past its cap: %d", len(limiter.devices))
	}
	now = now.Add(transcriptionWindow)
	if allowed, retry := limiter.allow("new-device"); !allowed || retry != 0 {
		t.Fatalf("expired device entries were not pruned: allowed=%v retry=%s", allowed, retry)
	}
	if len(limiter.devices) != 1 {
		t.Fatalf("expired entries remain after pruning: %d", len(limiter.devices))
	}
}

func deviceIDForTest(index int) string {
	return "device-" + strconv.Itoa(index)
}
