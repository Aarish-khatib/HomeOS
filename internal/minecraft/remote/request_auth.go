// Package remote defines the authenticated request contract for a future
// HomeOS Minecraft runner. It contains no networking, persistence, or host
// control code.
//
// Version 1 signs a sequence of length-prefixed fields in this order:
// protocol label, four-byte big-endian protocol version, uppercase HTTP
// method, exact origin-form escaped path, exact raw query plus its presence
// bit, eight-byte big-endian UTC Unix timestamp in seconds, 32-character hexadecimal request ID, and the
// SHA-256 digest of the exact request body. Every field is prefixed by its
// four-byte big-endian byte length. This encoding is unambiguous and is the
// cross-language wire contract; callers must pass the escaped path exactly as
// it appears in the request target and must not decode or normalize it.
package remote

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"regexp"
	"strings"
	"time"
)

const (
	// ProtocolLabel identifies this signature protocol and prevents the same
	// key from being reused across unrelated HomeOS request protocols.
	ProtocolLabel = "HomeOS-Minecraft-Runner-Request"

	// ProtocolVersion is encoded as an unsigned four-byte big-endian field.
	ProtocolVersion uint32 = 1

	// MaxEscapedPathBytes bounds path processing and matches a practical HTTP
	// request-target limit for the fixed runner API.
	MaxEscapedPathBytes = 8192
	MaxRawQueryBytes    = 4096

	// MaxMethodBytes bounds the HTTP method token accepted by this protocol.
	MaxMethodBytes = 32

	// MaxRequestBodyBytes bounds the exact body bytes covered by one request
	// signature. Large files must be transferred in bounded chunks.
	MaxRequestBodyBytes      = 4 * 1024 * 1024
	MaxEncodedSignatureBytes = 128

	// RequestTimeWindow is the inclusive amount of clock skew accepted by v1.
	RequestTimeWindow = 2 * time.Minute
)

var (
	requestIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

	// ErrInvalidRequest reports malformed method, path, timestamp-independent
	// request metadata, or request identifier fields.
	ErrInvalidRequest = errors.New("Minecraft runner request fields are invalid")
	// ErrInvalidKey reports an Ed25519 public or private key of the wrong size.
	ErrInvalidKey = errors.New("Minecraft runner Ed25519 key is invalid")
	// ErrInvalidClock reports a zero verifier clock.
	ErrInvalidClock = errors.New("Minecraft runner verifier clock is invalid")
	// ErrInvalidSignature reports a malformed, noncanonical, or incorrect signature.
	ErrInvalidSignature = errors.New("Minecraft runner signature is invalid")
	// ErrTimestampOutsideWindow reports a timestamp more than two minutes from now.
	ErrTimestampOutsideWindow = errors.New("Minecraft runner request timestamp is outside the accepted window")
)

// Request contains the exact values covered by a v1 signature. Timestamp is
// the number of whole seconds since the Unix epoch in UTC. Body is hashed as
// supplied; callers must pass the exact bytes sent over HTTP.
type Request struct {
	Method       string
	EscapedPath  string
	RawQuery     string
	QueryPresent bool
	Timestamp    int64
	RequestID    string
	Body         []byte
}

// Signature is the unpadded base64url encoding of a 64-byte Ed25519 signature.
type Signature string

// SignRequest validates request fields and returns their v1 Ed25519
// signature. The private key must be a complete 64-byte Ed25519 private key.
// SignRequest signs the supplied timestamp as-is; receivers enforce its
// freshness through VerifyRequest.
func SignRequest(request Request, privateKey ed25519.PrivateKey) (Signature, error) {
	if !validPrivateKey(privateKey) {
		return "", ErrInvalidKey
	}
	payload, err := signingPayload(request)
	if err != nil {
		return "", err
	}
	signature := ed25519.Sign(privateKey, payload)
	return Signature(base64.RawURLEncoding.EncodeToString(signature)), nil
}

// VerifyRequest validates the request, key, signature, and timestamp before
// accepting a v1 request. The timestamp window includes exactly two minutes
// in either direction. now is explicit so callers and tests use the same
// clock value for every decision in one request.
func VerifyRequest(request Request, signature Signature, publicKey ed25519.PublicKey, now time.Time) error {
	if len(publicKey) != ed25519.PublicKeySize {
		return ErrInvalidKey
	}
	if len(signature) == 0 || len(signature) > MaxEncodedSignatureBytes {
		return ErrInvalidSignature
	}
	if now.IsZero() {
		return ErrInvalidClock
	}
	payload, err := signingPayload(request)
	if err != nil {
		return err
	}
	issuedAt := time.Unix(request.Timestamp, 0).UTC()
	current := now.UTC()
	if issuedAt.Before(current.Add(-RequestTimeWindow)) || issuedAt.After(current.Add(RequestTimeWindow)) {
		return ErrTimestampOutsideWindow
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(string(signature))
	if err != nil || len(decoded) != ed25519.SignatureSize || base64.RawURLEncoding.EncodeToString(decoded) != string(signature) {
		return ErrInvalidSignature
	}
	if !ed25519.Verify(publicKey, payload, decoded) {
		return ErrInvalidSignature
	}
	return nil
}

func signingPayload(request Request) ([]byte, error) {
	if !validMethod(request.Method) || !validEscapedPath(request.EscapedPath) || !validRawQuery(request.RawQuery) ||
		(request.RawQuery != "" && !request.QueryPresent) || !requestIDPattern.MatchString(request.RequestID) || len(request.Body) > MaxRequestBodyBytes {
		return nil, ErrInvalidRequest
	}
	version := make([]byte, 4)
	binary.BigEndian.PutUint32(version, ProtocolVersion)
	timestamp := make([]byte, 8)
	binary.BigEndian.PutUint64(timestamp, uint64(request.Timestamp))
	bodyDigest := sha256.Sum256(request.Body)
	fields := [][]byte{
		[]byte(ProtocolLabel),
		version,
		[]byte(request.Method),
		[]byte(request.EscapedPath),
		[]byte{boolByte(request.QueryPresent)},
		[]byte(request.RawQuery),
		timestamp,
		[]byte(request.RequestID),
		bodyDigest[:],
	}
	// Every field has a fixed-width length prefix. All current fields are far
	// below uint32's limit; the path limit is checked above.
	var payload []byte
	for _, field := range fields {
		var length [4]byte
		binary.BigEndian.PutUint32(length[:], uint32(len(field)))
		payload = append(payload, length[:]...)
		payload = append(payload, field...)
	}
	return payload, nil
}

func validMethod(method string) bool {
	if len(method) == 0 || len(method) > MaxMethodBytes || method != strings.ToUpper(method) {
		return false
	}
	for index := 0; index < len(method); index++ {
		character := method[index]
		if character >= 'A' && character <= 'Z' || character >= '0' && character <= '9' {
			continue
		}
		switch character {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
			continue
		default:
			return false
		}
	}
	return true
}

func validRawQuery(query string) bool {
	if len(query) > MaxRawQueryBytes {
		return false
	}
	for index := 0; index < len(query); index++ {
		character := query[index]
		if character == '%' {
			if index+2 >= len(query) || !isHex(query[index+1]) || !isHex(query[index+2]) {
				return false
			}
			index += 2
			continue
		}
		if character >= 'A' && character <= 'Z' || character >= 'a' && character <= 'z' || character >= '0' && character <= '9' {
			continue
		}
		switch character {
		case '-', '.', '_', '~', '!', '$', '&', '\'', '(', ')', '*', '+', ',', ';', '=', ':', '@', '/', '?':
			continue
		default:
			return false
		}
	}
	return true
}

func boolByte(value bool) byte {
	if value {
		return 1
	}
	return 0
}

func validPrivateKey(privateKey ed25519.PrivateKey) bool {
	if len(privateKey) != ed25519.PrivateKeySize {
		return false
	}
	derived := ed25519.NewKeyFromSeed(privateKey.Seed())
	return subtle.ConstantTimeCompare(derived, privateKey) == 1
}

func validEscapedPath(path string) bool {
	if len(path) == 0 || len(path) > MaxEscapedPathBytes || path[0] != '/' || strings.HasPrefix(path, "//") {
		return false
	}
	for index := 0; index < len(path); index++ {
		character := path[index]
		if character == '%' {
			if index+2 >= len(path) || !isHex(path[index+1]) || !isHex(path[index+2]) {
				return false
			}
			index += 2
			continue
		}
		if character >= 'A' && character <= 'Z' || character >= 'a' && character <= 'z' || character >= '0' && character <= '9' {
			continue
		}
		switch character {
		case '-', '.', '_', '~', '!', '$', '&', '\'', '(', ')', '*', '+', ',', ';', '=', ':', '@', '/':
			continue
		default:
			// In particular, raw query/fragment delimiters, backslashes,
			// whitespace, controls, and non-ASCII bytes are not origin paths.
			return false
		}
	}
	return true
}

func isHex(character byte) bool {
	return character >= '0' && character <= '9' || character >= 'a' && character <= 'f' || character >= 'A' && character <= 'F'
}
