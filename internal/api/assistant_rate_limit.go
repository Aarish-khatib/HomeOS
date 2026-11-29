package api

import (
	"sync"
	"time"
)

const (
	maxTranscriptionsPerDevice = 3
	transcriptionWindow        = time.Minute
	maxTranscriptionDevices    = 1024
)

type transcriptionWindowState struct {
	accepted []time.Time
}

// transcriptionLimiter keeps only short-lived request timestamps keyed by an
// authenticated device ID. It never stores audio, transcript text, or IP data.
type transcriptionLimiter struct {
	mu      sync.Mutex
	now     func() time.Time
	devices map[string]transcriptionWindowState
}

func newTranscriptionLimiter(now func() time.Time) *transcriptionLimiter {
	if now == nil {
		now = time.Now
	}
	return &transcriptionLimiter{now: now, devices: make(map[string]transcriptionWindowState)}
}

// allow grants up to three accepted transcription submissions per device in
// the rolling minute. A non-positive retry duration means the request passed.
func (l *transcriptionLimiter) allow(deviceID string) (bool, time.Duration) {
	if l == nil || deviceID == "" || len(deviceID) > 128 {
		return false, transcriptionWindow
	}
	now := l.now()
	if now.IsZero() {
		return false, transcriptionWindow
	}
	now = now.UTC()
	cutoff := now.Add(-transcriptionWindow)
	l.mu.Lock()
	defer l.mu.Unlock()

	for id, state := range l.devices {
		kept := state.accepted[:0]
		for _, acceptedAt := range state.accepted {
			if acceptedAt.After(cutoff) {
				kept = append(kept, acceptedAt)
			}
		}
		if len(kept) == 0 {
			delete(l.devices, id)
			continue
		}
		state.accepted = kept
		l.devices[id] = state
	}

	state, exists := l.devices[deviceID]
	if !exists {
		if len(l.devices) >= maxTranscriptionDevices {
			return false, transcriptionWindow
		}
		state = transcriptionWindowState{}
	}
	if len(state.accepted) >= maxTranscriptionsPerDevice {
		return false, state.accepted[0].Add(transcriptionWindow).Sub(now)
	}
	state.accepted = append(state.accepted, now)
	l.devices[deviceID] = state
	return true, 0
}
