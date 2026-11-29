package auth

import (
	"strings"
	"testing"
	"time"
)

func TestSessionTokenIsSignedBoundAndExpires(t *testing.T) {
	now := time.Now().UTC()
	codec, err := NewSessionCodec([]byte(strings.Repeat("k", 32)))
	if err != nil {
		t.Fatal(err)
	}
	codec.now = func() time.Time { return now }
	token, csrf, err := codec.Issue("user-1", "device-1")
	if err != nil {
		t.Fatal(err)
	}
	session, err := codec.Verify(token)
	if err != nil || session.Subject != "user-1" || session.DeviceID != "device-1" {
		t.Fatalf("Verify() = %#v, %v", session, err)
	}
	if !VerifyCSRF(session, csrf, csrf, "https://homeos.lan", "https://homeos.lan") ||
		VerifyCSRF(session, csrf, "wrong", "https://homeos.lan", "https://homeos.lan") ||
		VerifyCSRF(session, csrf, csrf, "https://attacker.example", "https://homeos.lan") {
		t.Fatal("CSRF check accepted a missing token or foreign origin")
	}
	tamperedByte := byte('A')
	if token[0] == tamperedByte {
		tamperedByte = 'B'
	}
	tampered := string(tamperedByte) + token[1:]
	if _, err := codec.Verify(tampered); err == nil {
		t.Fatal("Verify() accepted a modified token")
	}
	codec.now = func() time.Time { return now.Add(SessionLifetime + time.Second) }
	if _, err := codec.Verify(token); err == nil {
		t.Fatal("Verify() accepted an expired session")
	}
}

func TestSessionCodecRejectsWeakKey(t *testing.T) {
	if _, err := NewSessionCodec([]byte("short")); err == nil {
		t.Fatal("NewSessionCodec() accepted a weak key")
	}
}

func TestOpaqueTokensAreEncryptedAuthenticatedAndPurposeBound(t *testing.T) {
	codec, err := NewSessionCodec([]byte(strings.Repeat("k", 32)))
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte(`{"position":12345,"subject":"owner"}`)
	token, err := codec.SealOpaque("event-cursor-v1", payload)
	if err != nil {
		t.Fatalf("SealOpaque() error = %v", err)
	}
	if strings.Contains(token, "12345") || strings.Contains(token, "owner") {
		t.Fatalf("opaque token exposes its payload: %q", token)
	}
	opened, err := codec.OpenOpaque("event-cursor-v1", token)
	if err != nil || string(opened) != string(payload) {
		t.Fatalf("OpenOpaque() = %q, %v", opened, err)
	}
	if _, err := codec.OpenOpaque("different-purpose", token); err == nil {
		t.Fatal("OpenOpaque() accepted a token from a different purpose")
	}
	tamperedByte := byte('A')
	if token[len(token)-1] == tamperedByte {
		tamperedByte = 'B'
	}
	tampered := token[:len(token)-1] + string(tamperedByte)
	if _, err := codec.OpenOpaque("event-cursor-v1", tampered); err == nil {
		t.Fatal("OpenOpaque() accepted a modified token")
	}
	if _, err := codec.SealOpaque("bad/purpose", payload); err == nil {
		t.Fatal("SealOpaque() accepted an invalid purpose")
	}
}

func TestSessionLifetimeDoesNotExceedIdentityExpiry(t *testing.T) {
	now := time.Now().UTC()
	codec, err := NewSessionCodec([]byte(strings.Repeat("k", 32)))
	if err != nil {
		t.Fatal(err)
	}
	codec.now = func() time.Time { return now }
	identityExpiry := now.Add(90 * time.Second)
	token, _, expiresAt, err := codec.IssueBefore("user-1", "device-1", identityExpiry)
	if err != nil || !expiresAt.Equal(identityExpiry) {
		t.Fatalf("IssueBefore() expiry = %v, err=%v; want identity expiry %v", expiresAt, err, identityExpiry)
	}
	session, err := codec.Verify(token)
	if err != nil || !session.ExpiresAt.Equal(identityExpiry) {
		t.Fatalf("Verify() session expiry = %v, err=%v", session.ExpiresAt, err)
	}
	if _, _, _, err := codec.IssueBefore("user-1", "device-1", now.Add(-time.Second)); err == nil {
		t.Fatal("IssueBefore() accepted an already-expired upstream identity")
	}
}
