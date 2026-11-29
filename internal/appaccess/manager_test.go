package appaccess

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestIssueRedeemAndLookupBindsAppAndIdentity(t *testing.T) {
	now := time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)
	manager := NewManager()
	ticket, ticketExpiry, err := manager.Issue("memos", "oidc|user-1", "device-1", now)
	if err != nil {
		t.Fatal(err)
	}
	if !ticketExpiry.Equal(now.Add(TicketLifetime)) {
		t.Fatalf("ticket expiry = %s, want %s", ticketExpiry, now.Add(TicketLifetime))
	}
	sessionToken, session, err := manager.Redeem(ticket, now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if session.AppID != "memos" || session.Subject != "oidc|user-1" || session.DeviceID != "device-1" || !session.ExpiresAt.Equal(now.Add(time.Second+SessionLifetime)) {
		t.Fatalf("session = %#v", session)
	}
	got, err := manager.Lookup(sessionToken, "memos", now.Add(2*time.Second))
	if err != nil || got != session {
		t.Fatalf("Lookup = %#v, %v; want %#v", got, err, session)
	}
	if _, err := manager.Lookup(sessionToken, "actual-budget", now.Add(2*time.Second)); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("wrong-app lookup error = %v, want generic invalid-grant error", err)
	}
	if _, _, err := manager.Redeem(ticket, now.Add(2*time.Second)); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("ticket replay error = %v, want generic invalid-grant error", err)
	}
}

func TestGrantExpiryAndCleanupBoundaries(t *testing.T) {
	now := time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)
	manager := NewManager()
	ticket, _, err := manager.Issue("uptime-kuma", "owner", "phone", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := manager.Redeem(ticket, now.Add(TicketLifetime)); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("ticket at exact expiry error = %v", err)
	}
	if len(manager.tickets) != 0 {
		t.Fatalf("expired tickets were not pruned: %d", len(manager.tickets))
	}
	ticket, _, err = manager.Issue("uptime-kuma", "owner", "phone", now)
	if err != nil {
		t.Fatal(err)
	}
	sessionToken, _, err := manager.Redeem(ticket, now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Lookup(sessionToken, "uptime-kuma", now.Add(time.Second+SessionLifetime)); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("session at exact expiry error = %v", err)
	}
	if len(manager.sessions) != 0 {
		t.Fatalf("expired sessions were not pruned: %d", len(manager.sessions))
	}
}

func TestIssueRejectsInvalidBinding(t *testing.T) {
	now := time.Now().UTC()
	for _, input := range []struct{ appID, subject, deviceID string }{
		{"../escape", "owner", "phone"},
		{"app", "", "phone"},
		{"app", "owner", ""},
		{"app", " owner", "phone"},
		{"app", "owner\nattacker", "phone"},
		{"app", "owner", "phone\x00"},
	} {
		if _, _, err := NewManager().Issue(input.appID, input.subject, input.deviceID, now); !errors.Is(err, ErrInvalidGrant) {
			t.Errorf("Issue(%q,%q,%q) error = %v, want invalid-grant", input.appID, input.subject, input.deviceID, err)
		}
	}
}

func TestMalformedAndTamperedTokensAreGeneric(t *testing.T) {
	now := time.Now().UTC()
	manager := NewManager()
	for _, raw := range []string{"", "not-a-token", base64.RawURLEncoding.EncodeToString([]byte("short")), "\n"} {
		if _, _, err := manager.Redeem(raw, now); !errors.Is(err, ErrInvalidGrant) {
			t.Errorf("Redeem(%q) error = %v, want generic invalid-grant", raw, err)
		}
		if _, err := manager.Lookup(raw, "memos", now); !errors.Is(err, ErrInvalidGrant) {
			t.Errorf("Lookup(%q) error = %v, want generic invalid-grant", raw, err)
		}
	}
	ticket, _, err := manager.Issue("memos", "owner", "phone", now)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := base64.RawURLEncoding.DecodeString(ticket)
	if err != nil {
		t.Fatal(err)
	}
	decoded[0] ^= 1
	tampered := base64.RawURLEncoding.EncodeToString(decoded)
	if _, _, err := manager.Redeem(tampered, now); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("tampered ticket error = %v, want generic invalid-grant", err)
	}
}

func TestGrantCapacityAndExpiredRecordPruning(t *testing.T) {
	now := time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)
	manager := NewManager()
	for i := 0; i < MaxGrants; i++ {
		if _, _, err := manager.Issue("memos", "owner", "phone", now); err != nil {
			t.Fatalf("Issue #%d: %v", i+1, err)
		}
	}
	if len(manager.tickets)+len(manager.sessions) != MaxGrants {
		t.Fatalf("grant count = %d, want %d", len(manager.tickets)+len(manager.sessions), MaxGrants)
	}
	if _, _, err := manager.Issue("memos", "owner", "phone", now); !errors.Is(err, ErrCapacity) {
		t.Fatalf("Issue at capacity error = %v, want ErrCapacity", err)
	}
	if _, _, err := manager.Issue("memos", "owner", "phone", now.Add(TicketLifetime)); err != nil {
		t.Fatalf("Issue after expired grants should prune old entries: %v", err)
	}
	if len(manager.tickets)+len(manager.sessions) != 1 {
		t.Fatalf("grant count after pruning = %d, want 1", len(manager.tickets)+len(manager.sessions))
	}
}

func TestOnlyTokenHashesAreRetained(t *testing.T) {
	manager := NewManager()
	now := time.Now().UTC()
	ticket, _, err := manager.Issue("memos", "owner", "phone", now)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := base64.RawURLEncoding.DecodeString(ticket)
	if err != nil {
		t.Fatal(err)
	}
	var raw [32]byte
	copy(raw[:], decoded)
	if _, exists := manager.tickets[raw]; exists {
		t.Fatal("manager retained the raw ticket bytes as a lookup key")
	}
	if _, exists := manager.tickets[sha256sum(raw)]; !exists {
		t.Fatal("manager did not index ticket by SHA-256 digest")
	}
}

func TestConcurrentRedemptionConsumesTicketOnce(t *testing.T) {
	now := time.Now().UTC()
	manager := NewManager()
	ticket, _, err := manager.Issue("memos", "owner", "phone", now)
	if err != nil {
		t.Fatal(err)
	}
	const attempts = 64
	var wg sync.WaitGroup
	var mu sync.Mutex
	successes := 0
	for i := 0; i < attempts; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, _, err := manager.Redeem(ticket, now); err == nil {
				mu.Lock()
				successes++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if successes != 1 {
		t.Fatalf("successful redeems = %d, want exactly one", successes)
	}
}

func TestRevokeRemovesOnlyTheMatchingAppSession(t *testing.T) {
	now := time.Now().UTC()
	manager := NewManager()
	ticket, _, err := manager.Issue("memos", "owner", "phone", now)
	if err != nil {
		t.Fatal(err)
	}
	sessionToken, _, err := manager.Redeem(ticket, now)
	if err != nil {
		t.Fatal(err)
	}
	if !manager.Revoke(sessionToken) {
		t.Fatal("Revoke returned false for an active session")
	}
	if _, err := manager.Lookup(sessionToken, "memos", now); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("Lookup after revoke error = %v, want invalid grant", err)
	}
	if manager.Revoke(sessionToken) {
		t.Fatal("Revoke returned true for an already removed session")
	}
}

func TestRevokeTicketRemovesAnIssuedGrant(t *testing.T) {
	now := time.Now().UTC()
	manager := NewManager()
	ticket, _, err := manager.Issue("memos", "owner", "phone", now)
	if err != nil {
		t.Fatal(err)
	}
	if !manager.RevokeTicket(ticket) {
		t.Fatal("RevokeTicket returned false for an active ticket")
	}
	if _, _, err := manager.Redeem(ticket, now); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("Redeem after ticket revocation error = %v, want invalid grant", err)
	}
	if manager.RevokeTicket(ticket) {
		t.Fatal("RevokeTicket returned true for an already removed ticket")
	}
}

func sha256sum(value [32]byte) [32]byte {
	return sha256.Sum256(value[:])
}
