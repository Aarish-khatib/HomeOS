package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

const SessionLifetime = 15 * time.Minute

type Session struct {
	Subject   string    `json:"sub"`
	DeviceID  string    `json:"device"`
	CSRFToken string    `json:"csrf"`
	IssuedAt  time.Time `json:"iat"`
	ExpiresAt time.Time `json:"exp"`
}

type SessionCodec struct {
	key []byte
	now func() time.Time
}

func NewSessionCodec(key []byte) (*SessionCodec, error) {
	if len(key) < 32 {
		return nil, errors.New("session signing key must contain at least 32 bytes")
	}
	return &SessionCodec{key: append([]byte(nil), key...), now: time.Now}, nil
}

func (c *SessionCodec) Issue(subject, deviceID string) (string, string, error) {
	token, csrf, _, err := c.IssueBefore(subject, deviceID, time.Time{})
	return token, csrf, err
}

func (c *SessionCodec) IssueBefore(subject, deviceID string, upstreamExpiry time.Time) (string, string, time.Time, error) {
	if strings.TrimSpace(subject) == "" || strings.TrimSpace(deviceID) == "" {
		return "", "", time.Time{}, errors.New("session subject and device are required")
	}
	csrf, err := randomValue(32)
	if err != nil {
		return "", "", time.Time{}, fmt.Errorf("create CSRF token: %w", err)
	}
	now := c.now().UTC()
	expiresAt := now.Add(SessionLifetime)
	if !upstreamExpiry.IsZero() && upstreamExpiry.Before(expiresAt) {
		expiresAt = upstreamExpiry.UTC()
	}
	if !expiresAt.After(now) {
		return "", "", time.Time{}, errors.New("upstream identity expires before a HomeOS session can be issued")
	}
	session := Session{Subject: subject, DeviceID: deviceID, CSRFToken: csrf, IssuedAt: now, ExpiresAt: expiresAt}
	payload, err := json.Marshal(session)
	if err != nil {
		return "", "", time.Time{}, fmt.Errorf("encode session: %w", err)
	}
	encodedPayload := base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, c.key)
	_, _ = mac.Write([]byte(encodedPayload))
	token := encodedPayload + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return token, csrf, expiresAt, nil
}

func (c *SessionCodec) Verify(token string) (Session, error) {
	if len(token) > 4096 {
		return Session{}, errors.New("session token is invalid")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return Session{}, errors.New("session token is invalid")
	}
	providedMAC, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || base64.RawURLEncoding.EncodeToString(providedMAC) != parts[1] {
		return Session{}, errors.New("session token is invalid")
	}
	mac := hmac.New(sha256.New, c.key)
	_, _ = mac.Write([]byte(parts[0]))
	if !hmac.Equal(providedMAC, mac.Sum(nil)) {
		return Session{}, errors.New("session token signature is invalid")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || base64.RawURLEncoding.EncodeToString(payload) != parts[0] {
		return Session{}, errors.New("session token is invalid")
	}
	var session Session
	decoder := json.NewDecoder(strings.NewReader(string(payload)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&session); err != nil {
		return Session{}, errors.New("session claims are invalid")
	}
	now := c.now()
	if session.Subject == "" || session.DeviceID == "" || session.CSRFToken == "" ||
		session.IssuedAt.After(now.Add(30*time.Second)) || !session.ExpiresAt.After(now) ||
		session.ExpiresAt.Sub(session.IssuedAt) > SessionLifetime {
		return Session{}, errors.New("session is expired or invalid")
	}
	return session, nil
}

// SealOpaque encrypts small resumable tokens with a purpose-specific key derived
// from the persistent session key. Callers must bind decoded claims to the
// authenticated identity before using them.
func (c *SessionCodec) SealOpaque(purpose string, plaintext []byte) (string, error) {
	if !validOpaquePurpose(purpose) || len(plaintext) == 0 || len(plaintext) > 4096 {
		return "", errors.New("opaque token purpose or payload is invalid")
	}
	block, err := aes.NewCipher(c.deriveOpaqueKey(purpose))
	if err != nil {
		return "", fmt.Errorf("create opaque token cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("create opaque token authenticator: %w", err)
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("create opaque token nonce: %w", err)
	}
	token := aead.Seal(nonce, nonce, plaintext, []byte(purpose))
	return base64.RawURLEncoding.EncodeToString(token), nil
}

// OpenOpaque decrypts a purpose-specific resumable token. The decoded payload
// is still untrusted until its claims are checked by the caller.
func (c *SessionCodec) OpenOpaque(purpose, token string) ([]byte, error) {
	if !validOpaquePurpose(purpose) || len(token) == 0 || len(token) > 8192 {
		return nil, errors.New("opaque token purpose or value is invalid")
	}
	encoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || base64.RawURLEncoding.EncodeToString(encoded) != token {
		return nil, errors.New("opaque token encoding is invalid")
	}
	block, err := aes.NewCipher(c.deriveOpaqueKey(purpose))
	if err != nil {
		return nil, fmt.Errorf("create opaque token cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create opaque token authenticator: %w", err)
	}
	if len(encoded) < aead.NonceSize()+aead.Overhead() {
		return nil, errors.New("opaque token is truncated")
	}
	nonce, ciphertext := encoded[:aead.NonceSize()], encoded[aead.NonceSize():]
	plaintext, err := aead.Open(nil, nonce, ciphertext, []byte(purpose))
	if err != nil {
		return nil, errors.New("opaque token authentication failed")
	}
	if len(plaintext) > 4096 {
		return nil, errors.New("opaque token payload is too large")
	}
	return plaintext, nil
}

func (c *SessionCodec) deriveOpaqueKey(purpose string) []byte {
	mac := hmac.New(sha256.New, c.key)
	_, _ = mac.Write([]byte("homeos-opaque-token-v1:" + purpose))
	return mac.Sum(nil)
}

func validOpaquePurpose(purpose string) bool {
	if len(purpose) < 1 || len(purpose) > 64 || purpose[0] < 'a' || purpose[0] > 'z' {
		return false
	}
	for _, character := range purpose {
		if (character < 'a' || character > 'z') && (character < '0' || character > '9') && character != '-' {
			return false
		}
	}
	return true
}

func VerifyCSRF(session Session, cookieValue, headerValue, requestOrigin, expectedOrigin string) bool {
	if requestOrigin == "" || expectedOrigin == "" || requestOrigin != expectedOrigin ||
		cookieValue == "" || headerValue == "" || cookieValue != headerValue {
		return false
	}
	return hmac.Equal([]byte(session.CSRFToken), []byte(cookieValue))
}

func NewSessionSigningKey() ([]byte, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generate session signing key: %w", err)
	}
	return key, nil
}

func LoadSessionSigningKey(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("inspect session signing key: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("session signing key must be a regular file")
	}
	if info.Mode().Perm()&0o027 != 0 {
		return nil, errors.New("session signing key must not be writable by group or accessible by other users")
	}
	key, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read session signing key: %w", err)
	}
	if len(key) != 32 {
		return nil, errors.New("session signing key file must contain exactly 32 random bytes")
	}
	return key, nil
}
