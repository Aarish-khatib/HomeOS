package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	flowLifetime = 5 * time.Minute
	maxPending   = 1024
)

type Config struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	RedirectURL  string
}

type Identity struct {
	Subject       string
	Name          string
	Email         string
	EmailVerified bool
	ExpiresAt     time.Time
}

type loginFlow struct {
	nonce     string
	verifier  string
	expiresAt time.Time
	deviceID  string
}

type OIDC struct {
	oauth    oauth2.Config
	verifier *oidc.IDTokenVerifier
	mu       sync.Mutex
	pending  map[string]loginFlow
	now      func() time.Time
}

func NewOIDC(ctx context.Context, config Config) (*OIDC, error) {
	issuer, err := url.Parse(strings.TrimSpace(config.Issuer))
	if err != nil || !validProviderURL(issuer) {
		return nil, errors.New("OIDC issuer must be an HTTPS URL or a loopback development URL")
	}
	if strings.TrimSpace(config.ClientID) == "" || strings.TrimSpace(config.ClientSecret) == "" || len(config.ClientSecret) < 32 {
		return nil, errors.New("OIDC client ID and a client secret of at least 32 characters are required")
	}
	redirect, err := url.Parse(strings.TrimSpace(config.RedirectURL))
	if err != nil || !validRedirectURL(redirect) {
		return nil, errors.New("OIDC redirect URL must use HTTPS or a loopback development URL")
	}
	provider, err := oidc.NewProvider(ctx, issuer.String())
	if err != nil {
		return nil, fmt.Errorf("discover OIDC provider: %w", err)
	}
	verifier := provider.Verifier(&oidc.Config{
		ClientID:             config.ClientID,
		SupportedSigningAlgs: []string{"RS256", "ES256"},
	})
	oauthConfig := oauth2.Config{
		ClientID: config.ClientID, ClientSecret: config.ClientSecret, RedirectURL: redirect.String(),
		Endpoint: provider.Endpoint(), Scopes: []string{oidc.ScopeOpenID, oidc.ScopeProfile, oidc.ScopeEmail},
	}
	return &OIDC{oauth: oauthConfig, verifier: verifier, pending: make(map[string]loginFlow), now: time.Now}, nil
}

func (p *OIDC) BeginLogin() (string, string, error) {
	return p.BeginLoginForDevice("")
}

func (p *OIDC) BeginLoginForDevice(deviceID string) (string, string, error) {
	if len(deviceID) > 128 || strings.ContainsAny(deviceID, "\r\n") {
		return "", "", errors.New("device ID is invalid")
	}
	state, err := randomValue(32)
	if err != nil {
		return "", "", fmt.Errorf("create OIDC state: %w", err)
	}
	nonce, err := randomValue(32)
	if err != nil {
		return "", "", fmt.Errorf("create OIDC nonce: %w", err)
	}
	verifier := oauth2.GenerateVerifier()
	now := p.now()
	p.mu.Lock()
	defer p.mu.Unlock()
	for key, flow := range p.pending {
		if !flow.expiresAt.After(now) {
			delete(p.pending, key)
		}
	}
	if len(p.pending) >= maxPending {
		return "", "", errors.New("too many pending OIDC login attempts")
	}
	p.pending[state] = loginFlow{nonce: nonce, verifier: verifier, expiresAt: now.Add(flowLifetime), deviceID: deviceID}
	url := p.oauth.AuthCodeURL(state, oauth2.S256ChallengeOption(verifier), oidc.Nonce(nonce))
	return url, state, nil
}

func (p *OIDC) CompleteLogin(ctx context.Context, state, code string) (Identity, error) {
	identity, _, err := p.CompleteLoginForDevice(ctx, state, code)
	return identity, err
}

func (p *OIDC) CompleteLoginForDevice(ctx context.Context, state, code string) (Identity, string, error) {
	if state == "" || code == "" || len(code) > 4096 {
		return Identity{}, "", errors.New("OIDC callback is missing state or has an invalid authorization code")
	}
	p.mu.Lock()
	flow, exists := p.pending[state]
	delete(p.pending, state)
	p.mu.Unlock()
	if !exists || !flow.expiresAt.After(p.now()) {
		return Identity{}, "", errors.New("OIDC login state is invalid, expired, or already used")
	}
	token, err := p.oauth.Exchange(ctx, code, oauth2.VerifierOption(flow.verifier))
	if err != nil {
		return Identity{}, "", fmt.Errorf("exchange OIDC authorization code: %w", err)
	}
	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		return Identity{}, "", errors.New("OIDC provider response did not include an ID token")
	}
	idToken, err := p.verifier.Verify(ctx, rawIDToken)
	if err != nil {
		return Identity{}, "", fmt.Errorf("verify OIDC ID token: %w", err)
	}
	var claims struct {
		Subject       string `json:"sub"`
		Name          string `json:"name"`
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
		Nonce         string `json:"nonce"`
	}
	if err := idToken.Claims(&claims); err != nil {
		return Identity{}, "", fmt.Errorf("read OIDC identity claims: %w", err)
	}
	if claims.Subject == "" || subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(flow.nonce)) != 1 {
		return Identity{}, "", errors.New("OIDC ID token subject or nonce is invalid")
	}
	name := strings.TrimSpace(claims.Name)
	if name == "" {
		name = strings.TrimSpace(claims.Email)
	}
	if name == "" {
		name = claims.Subject
	}
	return Identity{Subject: claims.Subject, Name: name, Email: claims.Email,
		EmailVerified: claims.EmailVerified, ExpiresAt: idToken.Expiry}, flow.deviceID, nil
}

func validProviderURL(value *url.URL) bool {
	if value == nil || value.User != nil || value.Host == "" {
		return false
	}
	if value.Scheme == "https" {
		return true
	}
	return value.Scheme == "http" && isLoopbackHost(value.Hostname())
}

func validRedirectURL(value *url.URL) bool {
	if value == nil || value.User != nil || value.Host == "" {
		return false
	}
	return value.Scheme == "https" || (value.Scheme == "http" && isLoopbackHost(value.Hostname()))
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func randomValue(size int) (string, error) {
	value := make([]byte, size)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(value), nil
}
