// Package appaccess manages short-lived, app-scoped browser tickets and
// sessions. Only hashes of bearer tokens are retained in memory.
package appaccess

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	TicketLifetime  = 60 * time.Second
	SessionLifetime = 8 * time.Hour
	MaxGrants       = 4096
)

var (
	ErrInvalidGrant = errors.New("app access grant is invalid or expired")
	ErrCapacity     = errors.New("app access grant capacity is full")

	appIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
)

// Session is the authorization context bound to an app-host cookie. It does
// not contain the bearer token used to look it up.
type Session struct {
	AppID     string    `json:"appId"`
	Subject   string    `json:"subject"`
	DeviceID  string    `json:"deviceId"`
	ExpiresAt time.Time `json:"expiresAt"`
}

type ticket struct {
	appID     string
	subject   string
	deviceID  string
	expiresAt time.Time
}

// Manager is intentionally process-local: restarting HomeOS invalidates app
// browser sessions and tickets. A caller must re-check the device and app
// grant after Lookup succeeds.
type Manager struct {
	mu       sync.Mutex
	tickets  map[[sha256.Size]byte]ticket
	sessions map[[sha256.Size]byte]Session
}

func NewManager() *Manager {
	return &Manager{
		tickets:  make(map[[sha256.Size]byte]ticket),
		sessions: make(map[[sha256.Size]byte]Session),
	}
}

// Issue creates a random one-use ticket valid for one minute.
func (m *Manager) Issue(appID, subject, deviceID string, now time.Time) (string, time.Time, error) {
	if m == nil || now.IsZero() || !appIDPattern.MatchString(appID) || !validIdentity(subject, 512) || !validIdentity(deviceID, 64) {
		return "", time.Time{}, ErrInvalidGrant
	}
	raw, digest, err := newToken()
	if err != nil {
		return "", time.Time{}, errors.New("create app access grant")
	}
	expiresAt := now.Add(TicketLifetime)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureMapsLocked()
	m.pruneLocked(now)
	if m.grantCountLocked() >= MaxGrants {
		return "", time.Time{}, ErrCapacity
	}
	m.tickets[digest] = ticket{appID: appID, subject: subject, deviceID: deviceID, expiresAt: expiresAt}
	return raw, expiresAt, nil
}

// Redeem consumes a ticket exactly once and creates an app-scoped session.
// Session lifetime is capped at eight hours from redemption.
func (m *Manager) Redeem(rawTicket string, now time.Time) (string, Session, error) {
	if m == nil || now.IsZero() {
		return "", Session{}, ErrInvalidGrant
	}
	ticketDigest, ok := tokenDigest(rawTicket)
	if !ok {
		return "", Session{}, ErrInvalidGrant
	}
	rawSession, sessionDigest, err := newToken()
	if err != nil {
		return "", Session{}, errors.New("create app access session")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureMapsLocked()
	m.pruneLocked(now)
	grant, exists := m.tickets[ticketDigest]
	if !exists || !now.Before(grant.expiresAt) {
		return "", Session{}, ErrInvalidGrant
	}
	// A redeemed ticket cannot be replayed, even if session allocation later
	// reaches its cap. Replacing a ticket with its session keeps the total count
	// unchanged.
	delete(m.tickets, ticketDigest)
	if m.grantCountLocked() >= MaxGrants {
		return "", Session{}, ErrCapacity
	}
	session := Session{AppID: grant.appID, Subject: grant.subject, DeviceID: grant.deviceID, ExpiresAt: now.Add(SessionLifetime)}
	m.sessions[sessionDigest] = session
	return rawSession, session, nil
}

// Lookup returns the session only when its cookie is canonical, unexpired, and
// bound to the requested app ID.
func (m *Manager) Lookup(rawSession, appID string, now time.Time) (Session, error) {
	if m == nil || now.IsZero() || !appIDPattern.MatchString(appID) {
		return Session{}, ErrInvalidGrant
	}
	digest, ok := tokenDigest(rawSession)
	if !ok {
		return Session{}, ErrInvalidGrant
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureMapsLocked()
	m.pruneLocked(now)
	session, exists := m.sessions[digest]
	if !exists || session.AppID != appID || !now.Before(session.ExpiresAt) {
		return Session{}, ErrInvalidGrant
	}
	return session, nil
}

// Revoke removes an app session immediately. It is used when ticket redemption
// succeeds but a downstream authorization or audit gate fails before the
// browser receives its cookie.
func (m *Manager) Revoke(rawSession string) bool {
	if m == nil {
		return false
	}
	digest, ok := tokenDigest(rawSession)
	if !ok {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureMapsLocked()
	if _, exists := m.sessions[digest]; !exists {
		return false
	}
	delete(m.sessions, digest)
	return true
}

// RevokeTicket removes an issued ticket when a downstream audit or delivery
// step fails before the caller can receive it.
func (m *Manager) RevokeTicket(rawTicket string) bool {
	if m == nil {
		return false
	}
	digest, ok := tokenDigest(rawTicket)
	if !ok {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureMapsLocked()
	if _, exists := m.tickets[digest]; !exists {
		return false
	}
	delete(m.tickets, digest)
	return true
}

func (m *Manager) ensureMapsLocked() {
	if m.tickets == nil {
		m.tickets = make(map[[sha256.Size]byte]ticket)
	}
	if m.sessions == nil {
		m.sessions = make(map[[sha256.Size]byte]Session)
	}
}

func (m *Manager) grantCountLocked() int { return len(m.tickets) + len(m.sessions) }

func (m *Manager) pruneLocked(now time.Time) {
	for digest, grant := range m.tickets {
		if !now.Before(grant.expiresAt) {
			delete(m.tickets, digest)
		}
	}
	for digest, session := range m.sessions {
		if !now.Before(session.ExpiresAt) {
			delete(m.sessions, digest)
		}
	}
}

func newToken() (string, [sha256.Size]byte, error) {
	var value [32]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", [sha256.Size]byte{}, err
	}
	return base64.RawURLEncoding.EncodeToString(value[:]), sha256.Sum256(value[:]), nil
}

func tokenDigest(raw string) ([sha256.Size]byte, bool) {
	var zero [sha256.Size]byte
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil || len(decoded) != 32 || base64.RawURLEncoding.EncodeToString(decoded) != raw {
		return zero, false
	}
	return sha256.Sum256(decoded), true
}

func validIdentity(value string, max int) bool {
	if value == "" || len(value) > max || strings.TrimSpace(value) != value {
		return false
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}
