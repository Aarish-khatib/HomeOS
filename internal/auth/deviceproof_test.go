package auth

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

func TestDeviceProofBindsMethodPathTimestampAndBody(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	requestID := strings.Repeat("a", 32)
	body := []byte(`{"appId":"demo"}`)
	payload, err := DeviceProofPayload("POST", "/api/v1/apps?mode=install", requestID, now, body)
	if err != nil {
		t.Fatal(err)
	}
	signature := ed25519.Sign(privateKey, payload)
	keyText := base64.RawURLEncoding.EncodeToString(publicKey)
	signatureText := base64.RawURLEncoding.EncodeToString(signature)
	proof, err := VerifyDeviceProof(keyText, "POST", "/api/v1/apps?mode=install", requestID,
		now.Format(time.RFC3339), signatureText, body, now)
	if err != nil || proof.RequestID != requestID {
		t.Fatalf("VerifyDeviceProof() = %#v, %v", proof, err)
	}
	if _, err := VerifyDeviceProof(keyText, "DELETE", "/api/v1/apps?mode=install", requestID,
		now.Format(time.RFC3339), signatureText, body, now); err == nil {
		t.Fatal("proof was accepted for a different method")
	}
	if _, err := VerifyDeviceProof(keyText, "POST", "/api/v1/apps?mode=install", requestID,
		now.Format(time.RFC3339), signatureText, []byte("different body"), now); err == nil {
		t.Fatal("proof was accepted for a different body")
	}
	if _, err := VerifyDeviceProof(keyText, "POST", "/api/v1/apps", requestID,
		now.Add(-2*time.Minute).Format(time.RFC3339), signatureText, body, now); err == nil {
		t.Fatal("proof was accepted after its timestamp expired")
	}
}

func TestDeviceProofV3BindsStreamLengthDigestAndIdempotency(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	requestID := strings.Repeat("z", 32)
	idempotencyKey := strings.Repeat("p", 24)
	body := []byte("bounded streamed archive body")
	digestBytes := sha256.Sum256(body)
	digest := hex.EncodeToString(digestBytes[:])
	path := "/api/v1/workers/worker-id/minecraft-pack-uploads"
	payload, err := DeviceProofContentDigestPayload("POST", path, requestID, now, int64(len(body)), digest, idempotencyKey)
	if err != nil {
		t.Fatal(err)
	}
	signature := base64.RawURLEncoding.EncodeToString(ed25519.Sign(privateKey, payload))
	key := base64.RawURLEncoding.EncodeToString(publicKey)
	if _, err := VerifyDeviceProofWithContentDigest(key, "POST", path, requestID, now.Format(time.RFC3339), signature,
		int64(len(body)), digest, idempotencyKey, now); err != nil {
		t.Fatalf("v3 proof rejected: %v", err)
	}
	if _, err := VerifyDeviceProofWithContentDigest(key, "POST", path, requestID, now.Format(time.RFC3339), signature,
		int64(len(body)+1), digest, idempotencyKey, now); err == nil {
		t.Fatal("v3 proof accepted a different content length")
	}
	if _, err := VerifyDeviceProofWithContentDigest(key, "POST", path, requestID, now.Format(time.RFC3339), signature,
		int64(len(body)), strings.Repeat("a", 64), idempotencyKey, now); err == nil {
		t.Fatal("v3 proof accepted a different content digest")
	}
	if _, err := VerifyDeviceProofWithContentDigest(key, "POST", path, requestID, now.Format(time.RFC3339), signature,
		int64(len(body)), digest, strings.Repeat("q", 24), now); err == nil {
		t.Fatal("v3 proof accepted a different idempotency key")
	}
}

func TestDeviceProofV2BindsExactIdempotencyKeyAndPreservesV1WithoutKey(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	requestID := strings.Repeat("v", 32)
	body := []byte(`{"action":"start"}`)
	idempotencyKey := strings.Repeat("k", 24)
	payload, err := DeviceProofPayloadWithIdempotency("POST", "/api/v1/apps/demo/start", requestID, now, body, idempotencyKey)
	if err != nil {
		t.Fatal(err)
	}
	signatureText := base64.RawURLEncoding.EncodeToString(ed25519.Sign(privateKey, payload))
	publicKeyText := base64.RawURLEncoding.EncodeToString(publicKey)
	if _, err := VerifyDeviceProofWithIdempotency(publicKeyText, "POST", "/api/v1/apps/demo/start", requestID,
		now.Format(time.RFC3339), signatureText, body, idempotencyKey, now); err != nil {
		t.Fatalf("v2 proof failed with the signed key: %v", err)
	}
	if _, err := VerifyDeviceProofWithIdempotency(publicKeyText, "POST", "/api/v1/apps/demo/start", requestID,
		now.Format(time.RFC3339), signatureText, body, strings.Repeat("x", 24), now); err == nil {
		t.Fatal("v2 proof accepted a different idempotency key")
	}
	if _, err := VerifyDeviceProof(publicKeyText, "POST", "/api/v1/apps/demo/start", requestID,
		now.Format(time.RFC3339), signatureText, body, now); err == nil {
		t.Fatal("v2 proof was accepted as a v1 proof without an idempotency key")
	}

	v1Payload, err := DeviceProofPayload("GET", "/api/v1/apps", requestID, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	v1Signature := base64.RawURLEncoding.EncodeToString(ed25519.Sign(privateKey, v1Payload))
	if _, err := VerifyDeviceProofWithIdempotency(publicKeyText, "GET", "/api/v1/apps", requestID,
		now.Format(time.RFC3339), v1Signature, nil, "", now); err != nil {
		t.Fatalf("legacy v1 proof without key failed: %v", err)
	}
}
