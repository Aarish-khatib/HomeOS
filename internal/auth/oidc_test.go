package auth

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

func TestOIDCFlowVerifiesStateNonceIssuerAndAudience(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var issuer, expectedNonce, expectedChallenge string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			issuer = "http://" + r.Host
			writeJSON(t, w, map[string]any{
				"issuer": issuer, "authorization_endpoint": issuer + "/authorize", "token_endpoint": issuer + "/token",
				"jwks_uri": issuer + "/jwks", "response_types_supported": []string{"code"},
				"subject_types_supported": []string{"public"}, "id_token_signing_alg_values_supported": []string{"RS256"},
			})
		case "/jwks":
			exponent := big.NewInt(int64(privateKey.PublicKey.E)).Bytes()
			writeJSON(t, w, map[string]any{"keys": []any{map[string]string{
				"kty": "RSA", "use": "sig", "kid": "test-key", "alg": "RS256",
				"n": base64.RawURLEncoding.EncodeToString(privateKey.PublicKey.N.Bytes()),
				"e": base64.RawURLEncoding.EncodeToString(exponent),
			}}})
		case "/token":
			if err := r.ParseForm(); err != nil {
				t.Errorf("ParseForm() error = %v", err)
			}
			if r.Form.Get("code_verifier") == "" || oauth2.S256ChallengeFromVerifier(r.Form.Get("code_verifier")) != expectedChallenge {
				t.Errorf("token request has invalid PKCE verifier")
			}
			rawToken := signIDToken(t, privateKey, issuer, "homeos-client", expectedNonce, time.Now().Add(5*time.Minute))
			writeJSON(t, w, map[string]any{"access_token": "access", "token_type": "Bearer", "expires_in": 300, "id_token": rawToken})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	ctx := oidc.InsecureIssuerURLContext(context.Background(), server.URL)
	provider, err := NewOIDC(ctx, Config{
		Issuer: server.URL, ClientID: "homeos-client", ClientSecret: strings.Repeat("s", 40),
		RedirectURL: server.URL + "/callback",
	})
	if err != nil {
		t.Fatalf("NewOIDC() error = %v", err)
	}
	authorizationURL, state, err := provider.BeginLoginForDevice("device-1")
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(authorizationURL)
	if err != nil {
		t.Fatal(err)
	}
	expectedNonce = parsed.Query().Get("nonce")
	expectedChallenge = parsed.Query().Get("code_challenge")
	if parsed.Query().Get("code_challenge_method") != "S256" || parsed.Query().Get("state") != state || expectedNonce == "" {
		t.Fatalf("authorization URL lacks security parameters: %s", authorizationURL)
	}
	identity, deviceID, err := provider.CompleteLoginForDevice(context.Background(), state, "authorization-code")
	if err != nil {
		t.Fatalf("CompleteLogin() error = %v", err)
	}
	if identity.Subject != "user-1" || identity.Name != "Home User" || !identity.EmailVerified || !identity.ExpiresAt.After(time.Now()) || deviceID != "device-1" {
		t.Fatalf("identity = %#v, device=%q", identity, deviceID)
	}
	if _, err := provider.CompleteLogin(context.Background(), state, "authorization-code"); err == nil {
		t.Fatal("CompleteLogin() accepted a replayed state")
	}
}

func TestNewOIDCRejectsWeakOrRemoteHTTPConfiguration(t *testing.T) {
	ctx := context.Background()
	for _, config := range []Config{
		{Issuer: "http://example.com", ClientID: "id", ClientSecret: strings.Repeat("x", 40), RedirectURL: "https://homeos.example/callback"},
		{Issuer: "https://id.example", ClientID: "id", ClientSecret: "short", RedirectURL: "https://homeos.example/callback"},
		{Issuer: "https://id.example", ClientID: "id", ClientSecret: strings.Repeat("x", 40), RedirectURL: "http://example.com/callback"},
	} {
		if _, err := NewOIDC(ctx, config); err == nil {
			t.Fatalf("NewOIDC() accepted invalid config: %#v", config)
		}
	}
}

func writeJSON(t *testing.T, w http.ResponseWriter, value any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(value); err != nil {
		t.Errorf("encode test response: %v", err)
	}
}

func signIDToken(t *testing.T, key *rsa.PrivateKey, issuer, audience, nonce string, expiry time.Time) string {
	t.Helper()
	header, err := json.Marshal(map[string]string{"alg": "RS256", "kid": "test-key", "typ": "JWT"})
	if err != nil {
		t.Fatal(err)
	}
	claims, err := json.Marshal(map[string]any{
		"iss": issuer, "sub": "user-1", "aud": audience, "exp": expiry.Unix(),
		"iat": time.Now().Unix(), "nonce": nonce, "name": "Home User",
		"email": "home@example.test", "email_verified": true,
	})
	if err != nil {
		t.Fatal(err)
	}
	encodedHeader := base64.RawURLEncoding.EncodeToString(header)
	encodedClaims := base64.RawURLEncoding.EncodeToString(claims)
	signingInput := encodedHeader + "." + encodedClaims
	hash := sha256.Sum256([]byte(signingInput))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, hash[:])
	if err != nil {
		t.Fatal(err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(signature)
}
