package remote

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestSignAndVerifyRequest(t *testing.T) {
	publicKey, privateKey := testKeyPair(t)
	request := testRequest()
	signature, err := SignRequest(request, privateKey)
	if err != nil {
		t.Fatalf("SignRequest() error = %v", err)
	}
	if err := VerifyRequest(request, signature, publicKey, time.Unix(request.Timestamp, 0).UTC()); err != nil {
		t.Fatalf("VerifyRequest() error = %v", err)
	}
}

func TestSigningPayloadV1GoldenVector(t *testing.T) {
	request := Request{
		Method:      "POST",
		EscapedPath: "/runner/v1/worlds/a%2Fb/start",
		Timestamp:   1_800_000_000,
		RequestID:   "0123456789abcdef0123456789abcdef",
		Body:        []byte(`{"world":"main"}`),
	}
	payload, err := signingPayload(request)
	if err != nil {
		t.Fatal(err)
	}
	const wantHex = "0000001f486f6d654f532d4d696e6563726166742d52756e6e65722d52657175657374000000040000000100000004504f53540000001d2f72756e6e65722f76312f776f726c64732f61253246622f737461727400000001000000000000000008000000006b49d20000000020303132333435363738396162636465663031323334353637383961626364656600000020a12d29f4e9e662cbfe9a0fb5c72cde40f1f57f2e5bd9d9593274b37f4b8231bd"
	if got := hex.EncodeToString(payload); got != wantHex {
		t.Fatalf("v1 signing payload hex = %s, want %s", got, wantHex)
	}
}

func TestSignatureBindsEveryRequestFieldAndExactBody(t *testing.T) {
	publicKey, privateKey := testKeyPair(t)
	request := testRequest()
	signature, err := SignRequest(request, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		mutate func(*Request)
	}{
		{name: "method", mutate: func(value *Request) { value.Method = "DELETE" }},
		{name: "escaped path", mutate: func(value *Request) { value.EscapedPath = "/runner/v1/other" }},
		{name: "raw query", mutate: func(value *Request) { value.QueryPresent = true; value.RawQuery = "cursor=other" }},
		{name: "query presence", mutate: func(value *Request) { value.QueryPresent = true }},
		{name: "timestamp", mutate: func(value *Request) { value.Timestamp++ }},
		{name: "request id", mutate: func(value *Request) { value.RequestID = "fedcba9876543210fedcba9876543210" }},
		{name: "body", mutate: func(value *Request) { value.Body = append([]byte(nil), value.Body...); value.Body[0] ^= 0xff }},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			changed := request
			test.mutate(&changed)
			if err := VerifyRequest(changed, signature, publicKey, time.Unix(request.Timestamp, 0).UTC()); err == nil {
				t.Fatal("signature accepted a changed request field")
			}
		})
	}
}

func TestSignRequestRejectsMalformedMethodPathAndRequestID(t *testing.T) {
	_, privateKey := testKeyPair(t)
	cases := []struct {
		name   string
		mutate func(*Request)
	}{
		{name: "empty method", mutate: func(value *Request) { value.Method = "" }},
		{name: "lowercase method", mutate: func(value *Request) { value.Method = "post" }},
		{name: "method whitespace", mutate: func(value *Request) { value.Method = "GET /" }},
		{name: "method control", mutate: func(value *Request) { value.Method = "POST\n" }},
		{name: "method too long", mutate: func(value *Request) { value.Method = "A" + string(make([]byte, MaxMethodBytes)) }},
		{name: "path not absolute", mutate: func(value *Request) { value.EscapedPath = "runner/v1/status" }},
		{name: "network path", mutate: func(value *Request) { value.EscapedPath = "//other-host/runner/v1/status" }},
		{name: "query is not an escaped path", mutate: func(value *Request) { value.EscapedPath = "/runner/v1/status?x=1" }},
		{name: "query delimiter must be explicit", mutate: func(value *Request) { value.RawQuery = "x=1" }},
		{name: "malformed query escape", mutate: func(value *Request) { value.QueryPresent = true; value.RawQuery = "x=%2" }},
		{name: "query fragment", mutate: func(value *Request) { value.QueryPresent = true; value.RawQuery = "x=1#fragment" }},
		{name: "query backslash", mutate: func(value *Request) { value.QueryPresent = true; value.RawQuery = "x=\\y" }},
		{name: "oversized query", mutate: func(value *Request) {
			value.QueryPresent = true
			value.RawQuery = strings.Repeat("a", MaxRawQueryBytes+1)
		}},
		{name: "fragment is not an escaped path", mutate: func(value *Request) { value.EscapedPath = "/runner/v1/status#x" }},
		{name: "malformed percent escape", mutate: func(value *Request) { value.EscapedPath = "/runner/v1/%2" }},
		{name: "backslash", mutate: func(value *Request) { value.EscapedPath = "/runner\\status" }},
		{name: "space", mutate: func(value *Request) { value.EscapedPath = "/runner/status here" }},
		{name: "non-ascii unescaped path", mutate: func(value *Request) { value.EscapedPath = "/runner/café" }},
		{name: "oversized path", mutate: func(value *Request) { value.EscapedPath = "/" + string(make([]byte, MaxEscapedPathBytes)) }},
		{name: "short request id", mutate: func(value *Request) { value.RequestID = "0123456789abcdef" }},
		{name: "non-hex request id", mutate: func(value *Request) { value.RequestID = "0123456789abcdef0123456789abcdeg" }},
		{name: "uppercase request id is not canonical", mutate: func(value *Request) { value.RequestID = "0123456789abcdef0123456789ABCDEF" }},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			request := testRequest()
			test.mutate(&request)
			if _, err := SignRequest(request, privateKey); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("SignRequest() error = %v, want ErrInvalidRequest", err)
			}
		})
	}
}

func TestSigningPayloadBindsExactRawQueryAndEmptyQueryMarker(t *testing.T) {
	publicKey, privateKey := testKeyPair(t)
	request := testRequest()
	request.QueryPresent = true
	request.RawQuery = "page=2&sort=name%2Fdesc"
	signature, err := SignRequest(request, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	if err = VerifyRequest(request, signature, publicKey, time.Unix(request.Timestamp, 0)); err != nil {
		t.Fatalf("signed raw query rejected: %v", err)
	}
	changed := request
	changed.RawQuery = "sort=name%2Fdesc&page=2"
	if err = VerifyRequest(changed, signature, publicKey, time.Unix(request.Timestamp, 0)); err == nil {
		t.Fatal("reordered query parameters were treated as the same signed request target")
	}
	withoutQuery := testRequest()
	emptyQuery := withoutQuery
	emptyQuery.QueryPresent = true
	withoutSignature, err := SignRequest(withoutQuery, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	emptySignature, err := SignRequest(emptyQuery, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	if withoutSignature == emptySignature {
		t.Fatal("empty query marker was not included in the signed target")
	}
	if err = VerifyRequest(emptyQuery, withoutSignature, publicKey, time.Unix(emptyQuery.Timestamp, 0)); err == nil {
		t.Fatal("signature for a path without query accepted a trailing empty query marker")
	}
}

func TestEscapedPathPreservesEncodedBytesWithoutNormalization(t *testing.T) {
	_, privateKey := testKeyPair(t)
	first := testRequest()
	first.EscapedPath = "/runner/a%2Fb"
	second := first
	second.EscapedPath = "/runner/a%2fb"
	firstSignature, err := SignRequest(first, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	secondSignature, err := SignRequest(second, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	if firstSignature == secondSignature {
		t.Fatal("signature normalized the exact escaped path")
	}
}

func TestSignRequestAcceptsMaximumMethodAndEscapedPathLengths(t *testing.T) {
	_, privateKey := testKeyPair(t)
	request := testRequest()
	request.Method = strings.Repeat("A", MaxMethodBytes)
	request.EscapedPath = "/" + strings.Repeat("a", MaxEscapedPathBytes-1)
	if _, err := SignRequest(request, privateKey); err != nil {
		t.Fatalf("SignRequest() rejected exact method/path size limits: %v", err)
	}
}

func TestSignAndVerifyRejectInvalidEd25519KeySizes(t *testing.T) {
	request := testRequest()
	if _, err := SignRequest(request, make(ed25519.PrivateKey, ed25519.PrivateKeySize-1)); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("SignRequest() error = %v, want ErrInvalidKey", err)
	}
	_, inconsistentPrivateKey := testKeyPair(t)
	inconsistentPrivateKey[ed25519.SeedSize] ^= 1
	if _, err := SignRequest(request, inconsistentPrivateKey); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("SignRequest() with inconsistent public half error = %v, want ErrInvalidKey", err)
	}
	_, privateKey := testKeyPair(t)
	signature, err := SignRequest(request, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyRequest(request, signature, make(ed25519.PublicKey, ed25519.PublicKeySize-1), time.Unix(request.Timestamp, 0).UTC()); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("VerifyRequest() error = %v, want ErrInvalidKey", err)
	}
}

func TestVerifyRequestBoundsEncodedSignatureBeforeDecoding(t *testing.T) {
	publicKey, _ := testKeyPair(t)
	request := testRequest()
	if err := VerifyRequest(request, Signature(strings.Repeat("A", MaxEncodedSignatureBytes+1)), publicKey, time.Unix(request.Timestamp, 0)); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("oversized signature was not rejected before decoding: %v", err)
	}
}

func TestVerifyRejectsMalformedAndChangedSignatures(t *testing.T) {
	publicKey, privateKey := testKeyPair(t)
	request := testRequest()
	signature, err := SignRequest(request, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	cases := []Signature{
		"",
		"not-base64!",
		Signature(base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.SignatureSize-1))),
		Signature(string(signature) + "="),
	}
	for index, invalid := range cases {
		if err := VerifyRequest(request, invalid, publicKey, time.Unix(request.Timestamp, 0).UTC()); !errors.Is(err, ErrInvalidSignature) {
			t.Errorf("case %d VerifyRequest() error = %v, want ErrInvalidSignature", index, err)
		}
	}
	changed := []byte(signature)
	changed[len(changed)-1] ^= 1
	if err := VerifyRequest(request, Signature(changed), publicKey, time.Unix(request.Timestamp, 0).UTC()); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("tampered signature error = %v, want ErrInvalidSignature", err)
	}
}

func TestVerifyTimestampWindowIsInclusiveAtTwoMinutes(t *testing.T) {
	publicKey, privateKey := testKeyPair(t)
	now := time.Unix(1_800_000_000, 0).UTC()
	for _, delta := range []int64{-120, 0, 120} {
		request := testRequest()
		request.Timestamp = now.Unix() + delta
		signature, err := SignRequest(request, privateKey)
		if err != nil {
			t.Fatal(err)
		}
		if err := VerifyRequest(request, signature, publicKey, now); err != nil {
			t.Errorf("delta %d seconds rejected at inclusive boundary: %v", delta, err)
		}
	}
}

func TestVerifyRejectsTimestampOutsideTwoMinuteWindow(t *testing.T) {
	publicKey, privateKey := testKeyPair(t)
	now := time.Unix(1_800_000_000, 0).UTC()
	for _, delta := range []int64{-121, 121} {
		request := testRequest()
		request.Timestamp = now.Unix() + delta
		signature, err := SignRequest(request, privateKey)
		if err != nil {
			t.Fatal(err)
		}
		if err := VerifyRequest(request, signature, publicKey, now); !errors.Is(err, ErrTimestampOutsideWindow) {
			t.Errorf("delta %d seconds error = %v, want ErrTimestampOutsideWindow", delta, err)
		}
	}
}

func TestVerifyRejectsZeroVerifierClock(t *testing.T) {
	publicKey, privateKey := testKeyPair(t)
	request := testRequest()
	signature, err := SignRequest(request, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyRequest(request, signature, publicKey, time.Time{}); !errors.Is(err, ErrInvalidClock) {
		t.Fatalf("VerifyRequest() error = %v, want ErrInvalidClock", err)
	}
}

func TestSigningPayloadHashesExactBodyBytes(t *testing.T) {
	first := testRequest()
	second := first
	second.Body = append([]byte(nil), first.Body...)
	second.Body = append(second.Body, '\n')
	firstPayload, err := signingPayload(first)
	if err != nil {
		t.Fatal(err)
	}
	secondPayload, err := signingPayload(second)
	if err != nil {
		t.Fatal(err)
	}
	if string(firstPayload) == string(secondPayload) {
		t.Fatal("payload did not change when the exact body bytes changed")
	}
	digest := sha256.Sum256(first.Body)
	if got := firstPayload[len(firstPayload)-sha256.Size:]; string(got) != string(digest[:]) {
		t.Fatal("final length-prefixed field is not the exact body SHA-256 digest")
	}
}

func TestSigningPayloadEnforcesMaximumRequestBodySize(t *testing.T) {
	request := testRequest()
	request.Body = make([]byte, MaxRequestBodyBytes)
	if _, err := signingPayload(request); err != nil {
		t.Fatalf("signingPayload() rejected exact body size limit: %v", err)
	}
	request.Body = append(request.Body, 0)
	if _, err := signingPayload(request); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("signingPayload() error = %v, want ErrInvalidRequest for over-limit body", err)
	}
}

func testKeyPair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	for index := range seed {
		seed[index] = byte(index)
	}
	privateKey := ed25519.NewKeyFromSeed(seed)
	publicKey := privateKey.Public().(ed25519.PublicKey)
	return publicKey, privateKey
}

func testRequest() Request {
	return Request{
		Method:      "POST",
		EscapedPath: "/runner/v1/worlds/main/start",
		Timestamp:   1_800_000_000,
		RequestID:   "0123456789abcdef0123456789abcdef",
		Body:        []byte(`{"confirmed":true}`),
	}
}
