package auth

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"homeos/internal/deviceproof"
)

var (
	proofRequestID      = regexp.MustCompile(`^[A-Za-z0-9._-]{20,128}$`)
	proofIdempotencyKey = regexp.MustCompile(`^[A-Za-z0-9._~-]{20,128}$`)
	proofContentSHA256  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type DeviceProof struct {
	RequestID string
	IssuedAt  time.Time
}

func VerifyDeviceProof(encodedPublicKey, method, requestTarget, requestID, timestampValue, encodedSignature string, body []byte, now time.Time) (DeviceProof, error) {
	return VerifyDeviceProofWithIdempotency(encodedPublicKey, method, requestTarget, requestID, timestampValue, encodedSignature, body, "", now)
}

// VerifyDeviceProofWithIdempotency verifies v1 proofs when no idempotency key is
// present and v2 proofs when a key is supplied. The exact key value is bound.
func VerifyDeviceProofWithIdempotency(encodedPublicKey, method, requestTarget, requestID, timestampValue, encodedSignature string, body []byte, idempotencyKey string, now time.Time) (DeviceProof, error) {
	key, err := base64.RawURLEncoding.DecodeString(encodedPublicKey)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return DeviceProof{}, errors.New("device public key is invalid")
	}
	signature, err := base64.RawURLEncoding.DecodeString(encodedSignature)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return DeviceProof{}, errors.New("device signature is invalid")
	}
	if !proofRequestID.MatchString(requestID) {
		return DeviceProof{}, errors.New("device proof request ID is invalid")
	}
	issuedAt, err := time.Parse(time.RFC3339, timestampValue)
	if err != nil || issuedAt.Before(now.Add(-90*time.Second)) || issuedAt.After(now.Add(10*time.Second)) {
		return DeviceProof{}, errors.New("device proof timestamp is invalid or expired")
	}
	var payload []byte
	if idempotencyKey == "" {
		payload, err = DeviceProofPayload(method, requestTarget, requestID, issuedAt, body)
	} else {
		payload, err = DeviceProofPayloadWithIdempotency(method, requestTarget, requestID, issuedAt, body, idempotencyKey)
	}
	if err != nil || !ed25519.Verify(ed25519.PublicKey(key), payload, signature) {
		return DeviceProof{}, errors.New("device proof signature does not match request")
	}
	return DeviceProof{RequestID: requestID, IssuedAt: issuedAt}, nil
}

// VerifyDeviceProofWithContentDigest verifies a v3 device proof for a streamed
// body. The exact byte length and lowercase SHA-256 digest are signed so the
// caller can stream the body without buffering it in memory.
func VerifyDeviceProofWithContentDigest(encodedPublicKey, method, requestTarget, requestID, timestampValue, encodedSignature string,
	contentLength int64, contentSHA256, idempotencyKey string, now time.Time) (DeviceProof, error) {
	key, err := base64.RawURLEncoding.DecodeString(encodedPublicKey)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return DeviceProof{}, errors.New("device public key is invalid")
	}
	signature, err := base64.RawURLEncoding.DecodeString(encodedSignature)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return DeviceProof{}, errors.New("device signature is invalid")
	}
	if !proofRequestID.MatchString(requestID) {
		return DeviceProof{}, errors.New("device proof request ID is invalid")
	}
	issuedAt, err := time.Parse(time.RFC3339, timestampValue)
	if err != nil || issuedAt.Before(now.Add(-90*time.Second)) || issuedAt.After(now.Add(10*time.Second)) {
		return DeviceProof{}, errors.New("device proof timestamp is invalid or expired")
	}
	payload, err := DeviceProofContentDigestPayload(method, requestTarget, requestID, issuedAt, contentLength, contentSHA256, idempotencyKey)
	if err != nil || !ed25519.Verify(ed25519.PublicKey(key), payload, signature) {
		return DeviceProof{}, errors.New("device signature does not match streamed request")
	}
	return DeviceProof{RequestID: requestID, IssuedAt: issuedAt}, nil
}

// DeviceProofContentDigestPayload constructs the v3 signing input used by
// streaming uploads. The digest is lowercase hex and idempotency key is mandatory.
func DeviceProofContentDigestPayload(method, requestTarget, requestID string, issuedAt time.Time, contentLength int64,
	contentSHA256, idempotencyKey string) ([]byte, error) {
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" || strings.ContainsAny(method, "\r\n") || !strings.HasPrefix(requestTarget, "/") ||
		strings.ContainsAny(requestTarget, "\r\n") || !proofRequestID.MatchString(requestID) || issuedAt.IsZero() ||
		contentLength <= 0 || !proofContentSHA256.MatchString(contentSHA256) || !validIdempotencyKey(idempotencyKey) {
		return nil, errors.New("streaming device proof fields are invalid")
	}
	canonical := fmt.Sprintf("HomeOS-Device-Proof-v3\n%s\n%s\n%s\n%s\n%s\n%s\n%s",
		method, requestTarget, requestID, issuedAt.UTC().Format(time.RFC3339), strconv.FormatInt(contentLength, 10), contentSHA256, idempotencyKey)
	return []byte(canonical), nil
}

func DeviceProofPayloadWithIdempotency(method, requestTarget, requestID string, issuedAt time.Time, body []byte, idempotencyKey string) ([]byte, error) {
	if !validIdempotencyKey(idempotencyKey) {
		return nil, errors.New("device proof idempotency key is invalid")
	}
	base, err := deviceProofV1Payload(method, requestTarget, requestID, issuedAt, body)
	if err != nil {
		return nil, err
	}
	lines := strings.Split(string(base), "\n")
	lines[0] = "HomeOS-Device-Proof-v2"
	return []byte(strings.Join(append(lines, idempotencyKey), "\n")), nil
}

func DeviceProofPayload(method, requestTarget, requestID string, issuedAt time.Time, body []byte) ([]byte, error) {
	return deviceproof.Payload(method, requestTarget, requestID, issuedAt, body)
}

func deviceProofV1Payload(method, requestTarget, requestID string, issuedAt time.Time, body []byte) ([]byte, error) {
	return deviceproof.Payload(method, requestTarget, requestID, issuedAt, body)
}

func validIdempotencyKey(value string) bool {
	return proofIdempotencyKey.MatchString(value)
}
