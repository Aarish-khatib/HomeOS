package deviceproof

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

var requestIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{20,128}$`)

// Payload returns the platform-independent v1 device-proof signing bytes.
func Payload(method, requestTarget, requestID string, issuedAt time.Time, body []byte) ([]byte, error) {
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" || strings.ContainsAny(method, "\r\n") || !strings.HasPrefix(requestTarget, "/") ||
		strings.ContainsAny(requestTarget, "\r\n") || !requestIDPattern.MatchString(requestID) || issuedAt.IsZero() {
		return nil, errors.New("device proof request fields are invalid")
	}
	bodyDigest := sha256.Sum256(body)
	canonical := fmt.Sprintf("HomeOS-Device-Proof-v1\n%s\n%s\n%s\n%s\n%s",
		method, requestTarget, requestID, issuedAt.UTC().Format(time.RFC3339), base64.RawURLEncoding.EncodeToString(bodyDigest[:]))
	return []byte(canonical), nil
}
