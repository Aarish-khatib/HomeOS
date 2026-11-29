// Package runnerclient implements one-use enrollment and the signed,
// diagnostic-only status/preflight service for a Linux Minecraft runner. It
// cannot start Minecraft, claim lifecycle jobs, or perform remote control.
package runnerclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"time"

	"homeos/internal/manifest"
	minecraftremote "homeos/internal/minecraft/remote"
)

const (
	MaxPairingResponseBytes = 16 << 10
	IdentityFileName        = "identity.json"
	identityVersion         = 1
	defaultRequestTimeout   = 15 * time.Second
)

var (
	ErrInvalidEnrollment = errors.New("Minecraft runner enrollment configuration is invalid")
	ErrEnrollmentFailed  = errors.New("Minecraft runner enrollment failed")
	ErrStateUnavailable  = errors.New("Minecraft runner identity state is unavailable")
	runnerIDPattern      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
)

// Options contains nonsecret pairing configuration. TrustedRoots is normally
// nil so Go's system trust store validates public HTTPS certificates. It is
// injectable for a private, owner-managed CA and for tests. HTTP proxy and
// redirect behavior is fixed off regardless of environment variables.
type Options struct {
	Origin       string
	RunnerID     string
	StateDir     string
	TrustedRoots *x509.CertPool
	Now          func() time.Time
}

// Identity contains public enrollment metadata. Private values stay in
// unexported fields and are exposed only through explicit copy-returning
// methods for runner protocol code.
type Identity struct {
	Origin                         string
	RunnerID                       string
	Status                         string
	AgeBinding                     minecraftremote.AgeRecipientBinding
	AgeBindingSignature            string
	signingPublicKey               ed25519.PublicKey
	signingPrivateKey              ed25519.PrivateKey
	placementSigningKeyID          string
	placementSigningPublicKey      ed25519.PublicKey
	transferSigningKeyID           string
	transferSigningPublicKey       ed25519.PublicKey
	homeOSTransferRecipientBinding minecraftremote.AgeRecipientBinding
	ageIdentity                    string
}

// SigningPublicKey returns a copy of the runner's Ed25519 public key.
func (identity Identity) SigningPublicKey() ed25519.PublicKey {
	return append(ed25519.PublicKey(nil), identity.signingPublicKey...)
}

// SigningPrivateKey returns a copy of the Ed25519 private key.
// Callers must not log, serialize, or expose the returned bytes.
func (identity Identity) SigningPrivateKey() ed25519.PrivateKey {
	return append(ed25519.PrivateKey(nil), identity.signingPrivateKey...)
}

// AgePrivateIdentity returns the age identity text needed to
// decrypt future HomeOS transfer challenges. Callers must keep it secret.
func (identity Identity) AgePrivateIdentity() string { return identity.ageIdentity }

// PlacementSigningKeyID identifies the HomeOS authority key pinned during pairing.
// An empty value means remote stop is unavailable on this runner.
func (identity Identity) PlacementSigningKeyID() string { return identity.placementSigningKeyID }

// PlacementSigningPublicKey returns a copy of the pinned HomeOS authority key.
func (identity Identity) PlacementSigningPublicKey() ed25519.PublicKey {
	return append(ed25519.PublicKey(nil), identity.placementSigningPublicKey...)
}

// TransferSigningKeyID identifies the HomeOS transfer-manifest authority pinned during pairing.
// An empty value means this runner cannot verify HomeOS transfer manifests.
func (identity Identity) TransferSigningKeyID() string { return identity.transferSigningKeyID }

// TransferSigningPublicKey returns a copy of the public transfer-signing pin.
func (identity Identity) TransferSigningPublicKey() ed25519.PublicKey {
	return append(ed25519.PublicKey(nil), identity.transferSigningPublicKey...)
}

// HomeOSTransferRecipientBinding returns the verified public HomeOS encryption
// recipient pinned during pairing. An empty entity ID means no recipient was
// provisioned when this runner paired.
func (identity Identity) HomeOSTransferRecipientBinding() minecraftremote.AgeRecipientBinding {
	return identity.homeOSTransferRecipientBinding
}

// Clear erases the identity's private key copies after the caller has handed
// them to a client that owns its own short-lived key copy.
func (identity *Identity) Clear() {
	if identity == nil {
		return
	}
	clear(identity.signingPrivateKey)
	identity.signingPrivateKey = nil
	clear(identity.placementSigningPublicKey)
	identity.placementSigningPublicKey = nil
	clear(identity.transferSigningPublicKey)
	identity.transferSigningPublicKey = nil
	identity.ageIdentity = ""
}

type candidateRequest struct {
	RunnerID            string                              `json:"runnerId"`
	PairingCode         string                              `json:"pairingCode"`
	PublicKey           string                              `json:"publicKey"`
	AgeBinding          minecraftremote.AgeRecipientBinding `json:"ageBinding"`
	AgeBindingSignature string                              `json:"ageBindingSignature"`
}

type redeemRequest struct {
	RunnerID            string                              `json:"runnerId"`
	PairingCode         string                              `json:"pairingCode"`
	PublicKey           string                              `json:"publicKey"`
	AgeBinding          minecraftremote.AgeRecipientBinding `json:"ageBinding"`
	AgeBindingSignature string                              `json:"ageBindingSignature"`
	Proof               minecraftremote.AgeRecipientProof   `json:"proof"`
}

type runnerResponse struct {
	RunnerID     string                              `json:"runnerId"`
	State        string                              `json:"state"`
	SigningKeyID string                              `json:"signingKeyId"`
	AgeBinding   minecraftremote.AgeRecipientBinding `json:"ageBinding"`
	PairedAt     time.Time                           `json:"pairedAt"`
	UpdatedAt    time.Time                           `json:"updatedAt"`
}

// Pair enrolls a new runner through the signed HTTPS challenge/redeem routes.
// Pairing code bytes are cleared before return. Before sending the one-use
// redeem request, the generated identity is atomically saved with status
// "pending" so a lost response cannot destroy the only copy of keys the server
// may already have accepted. A verified 201 response atomically changes status
// to "paired". On any uncertain redeem result the pending identity is kept.
func Pair(ctx context.Context, options Options, pairingCode []byte) (Identity, error) {
	if pairingCode != nil {
		defer clear(pairingCode)
	}
	origin, err := validateOrigin(options.Origin)
	if err != nil || !runnerIDPattern.MatchString(options.RunnerID) || options.RunnerID == "local" || !validPairingCode(pairingCode) {
		return Identity{}, ErrInvalidEnrollment
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	if err := prepareStateDirectory(options.StateDir); err != nil {
		return Identity{}, ErrStateUnavailable
	}
	httpClient := newHTTPClient(options.TrustedRoots)
	defer closeHTTPClient(httpClient)

	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return Identity{}, ErrEnrollmentFailed
	}
	defer clear(privateKey)
	agePair, err := minecraftremote.GenerateAgeKeyPair()
	if err != nil {
		return Identity{}, ErrEnrollmentFailed
	}
	binding, err := minecraftremote.NewAgeRecipientBinding(options.RunnerID, agePair.KeyID(), agePair.Recipient(), publicKey)
	if err != nil {
		return Identity{}, ErrEnrollmentFailed
	}
	bindingSignature, err := minecraftremote.SignAgeRecipientBinding(binding, privateKey)
	if err != nil {
		return Identity{}, ErrEnrollmentFailed
	}
	candidate := candidateRequest{
		RunnerID: options.RunnerID, PairingCode: string(pairingCode), PublicKey: base64.RawURLEncoding.EncodeToString(publicKey),
		AgeBinding: binding, AgeBindingSignature: bindingSignature,
	}
	challengeBody, err := json.Marshal(candidate)
	clearString := &candidate.PairingCode
	*clearString = ""
	if err != nil || len(challengeBody) == 0 || len(challengeBody) > MaxPairingResponseBytes {
		clear(challengeBody)
		return Identity{}, ErrEnrollmentFailed
	}
	var challenge minecraftremote.AgeRecipientChallenge
	challengePath := "/api/v1/minecraft/runner/" + options.RunnerID + "/pairing/challenge"
	if err := postSignedJSON(ctx, httpClient, origin, challengePath, challengeBody, privateKey, options.Now, http.StatusOK, true, &challenge); err != nil {
		clear(challengeBody)
		return Identity{}, err
	}
	clear(challengeBody)
	if challenge.EntityID != options.RunnerID || challenge.RecipientKeyID != binding.RecipientKeyID || challenge.SigningKeyID != binding.SigningKeyID {
		return Identity{}, ErrEnrollmentFailed
	}
	placementKeyID, placementPublicKey, err := decodePlacementSigningPin(challenge)
	if err != nil {
		return Identity{}, ErrEnrollmentFailed
	}
	defer clear(placementPublicKey)
	transferKeyID, transferPublicKey, err := decodeTransferSigningPin(challenge)
	if err != nil {
		return Identity{}, ErrEnrollmentFailed
	}
	defer clear(transferPublicKey)
	proof, err := minecraftremote.RespondToAgeRecipientChallenge(challenge, binding, agePair.SecretIdentity(), privateKey, options.Now().UTC())
	if err != nil {
		return Identity{}, ErrEnrollmentFailed
	}
	identity, stored, err := newIdentity(origin, options.RunnerID, "pending", publicKey, privateKey, agePair.SecretIdentity(), binding, bindingSignature)
	if err != nil {
		return Identity{}, ErrEnrollmentFailed
	}
	if len(placementPublicKey) != 0 {
		stored.PlacementSigningKeyID = placementKeyID
		stored.PlacementSigningPublicKey = base64.RawURLEncoding.EncodeToString(placementPublicKey)
		identity.placementSigningKeyID = placementKeyID
		identity.placementSigningPublicKey = append(ed25519.PublicKey(nil), placementPublicKey...)
	}
	if len(transferPublicKey) != 0 {
		stored.TransferSigningKeyID = transferKeyID
		stored.TransferSigningPublicKey = base64.RawURLEncoding.EncodeToString(transferPublicKey)
		identity.transferSigningKeyID = transferKeyID
		identity.transferSigningPublicKey = append(ed25519.PublicKey(nil), transferPublicKey...)
	}
	if challenge.HomeOSTransferRecipientBinding != nil {
		binding := *challenge.HomeOSTransferRecipientBinding
		stored.HomeOSTransferRecipientBinding = &binding
		stored.HomeOSTransferRecipientBindingSignature = challenge.HomeOSTransferRecipientBindingSignature
		identity.homeOSTransferRecipientBinding = binding
	}
	if err := writeIdentity(options.StateDir, stored, false); err != nil {
		return Identity{}, ErrStateUnavailable
	}
	redeem := redeemRequest{
		RunnerID: options.RunnerID, PairingCode: string(pairingCode), PublicKey: candidate.PublicKey,
		AgeBinding: binding, AgeBindingSignature: bindingSignature, Proof: proof,
	}
	redeemBody, err := json.Marshal(redeem)
	clearString = &redeem.PairingCode
	*clearString = ""
	redeem.Proof.Challenge = ""
	if err != nil || len(redeemBody) == 0 || len(redeemBody) > MaxPairingResponseBytes {
		clear(redeemBody)
		return Identity{}, ErrEnrollmentFailed
	}
	var response runnerResponse
	redeemPath := "/api/v1/minecraft/runner/" + options.RunnerID + "/pairing/redeem"
	if err := postSignedJSON(ctx, httpClient, origin, redeemPath, redeemBody, privateKey, options.Now, http.StatusCreated, false, &response); err != nil {
		clear(redeemBody)
		return Identity{}, err
	}
	clear(redeemBody)
	if !validRunnerResponse(response, options.RunnerID, publicKey, binding) {
		return Identity{}, ErrEnrollmentFailed
	}
	identity.Status = "paired"
	stored.Status = "paired"
	if err := writeIdentity(options.StateDir, stored, true); err != nil {
		return Identity{}, ErrStateUnavailable
	}
	return identity, nil
}

func decodePlacementSigningPin(challenge minecraftremote.AgeRecipientChallenge) (string, ed25519.PublicKey, error) {
	if challenge.PlacementSigningKeyID == "" && challenge.PlacementSigningPublicKey == "" {
		return "", nil, nil
	}
	if challenge.PlacementSigningKeyID == "" || challenge.PlacementSigningPublicKey == "" {
		return "", nil, ErrEnrollmentFailed
	}
	publicKey, err := base64.RawURLEncoding.Strict().DecodeString(challenge.PlacementSigningPublicKey)
	if err != nil || len(publicKey) != ed25519.PublicKeySize ||
		base64.RawURLEncoding.EncodeToString(publicKey) != challenge.PlacementSigningPublicKey ||
		challenge.PlacementSigningKeyID != minecraftremote.Ed25519KeyID(ed25519.PublicKey(publicKey)) {
		clear(publicKey)
		return "", nil, ErrEnrollmentFailed
	}
	return challenge.PlacementSigningKeyID, ed25519.PublicKey(publicKey), nil
}

func decodeTransferSigningPin(challenge minecraftremote.AgeRecipientChallenge) (string, ed25519.PublicKey, error) {
	if challenge.TransferSigningKeyID == "" && challenge.TransferSigningPublicKey == "" {
		return "", nil, nil
	}
	if challenge.TransferSigningKeyID == "" || challenge.TransferSigningPublicKey == "" {
		return "", nil, ErrEnrollmentFailed
	}
	publicKey, err := base64.RawURLEncoding.Strict().DecodeString(challenge.TransferSigningPublicKey)
	if err != nil || len(publicKey) != ed25519.PublicKeySize ||
		base64.RawURLEncoding.EncodeToString(publicKey) != challenge.TransferSigningPublicKey ||
		challenge.TransferSigningKeyID != minecraftremote.Ed25519KeyID(ed25519.PublicKey(publicKey)) {
		clear(publicKey)
		return "", nil, ErrEnrollmentFailed
	}
	return challenge.TransferSigningKeyID, ed25519.PublicKey(publicKey), nil
}

// Load reads and validates the root-owned identity file without following
// symlinks. It accepts both paired identities and pending identities left by
// an interrupted one-use redemption.
func Load(stateDir string) (Identity, error) {
	stored, err := readIdentity(stateDir)
	if err != nil {
		return Identity{}, ErrStateUnavailable
	}
	return stored.identity()
}

func postSignedJSON(ctx context.Context, client *http.Client, origin, escapedPath string, body []byte,
	privateKey ed25519.PrivateKey, now func() time.Time, expectedStatus int, requireNoStore bool, destination any) error {
	if len(body) == 0 || len(body) > MaxPairingResponseBytes {
		return ErrEnrollmentFailed
	}
	issuedAt := now().UTC().Unix()
	if issuedAt <= 0 {
		return ErrEnrollmentFailed
	}
	requestID := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, requestID); err != nil {
		return ErrEnrollmentFailed
	}
	requestIDText := hex.EncodeToString(requestID)
	clear(requestID)
	requestData := minecraftremote.Request{Method: http.MethodPost, EscapedPath: escapedPath, Timestamp: issuedAt,
		RequestID: requestIDText, Body: body}
	signature, err := minecraftremote.SignRequest(requestData, privateKey)
	if err != nil {
		return ErrEnrollmentFailed
	}
	requestURL := origin + escapedPath
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, requestURL, bytes.NewReader(body))
	if err != nil {
		return ErrEnrollmentFailed
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("X-HomeOS-Request-ID", requestIDText)
	request.Header.Set("X-HomeOS-Timestamp", strconv.FormatInt(issuedAt, 10))
	request.Header.Set("X-HomeOS-Runner-Signature", string(signature))
	response, err := client.Do(request)
	if err != nil {
		return ErrEnrollmentFailed
	}
	defer response.Body.Close()
	if response.StatusCode != expectedStatus {
		return ErrEnrollmentFailed
	}
	if requireNoStore {
		cacheControl := response.Header.Values("Cache-Control")
		if len(cacheControl) != 1 || cacheControl[0] != "private, no-store" {
			return ErrEnrollmentFailed
		}
	}
	responseBody, err := io.ReadAll(io.LimitReader(response.Body, MaxPairingResponseBytes+1))
	if err != nil || len(responseBody) == 0 || len(responseBody) > MaxPairingResponseBytes {
		clear(responseBody)
		return ErrEnrollmentFailed
	}
	defer clear(responseBody)
	if manifest.ValidateJSON(responseBody) != nil {
		return ErrEnrollmentFailed
	}
	decoder := json.NewDecoder(bytes.NewReader(responseBody))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return ErrEnrollmentFailed
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return ErrEnrollmentFailed
	}
	return nil
}

func newHTTPClient(roots *x509.CertPool) *http.Client {
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          4,
		MaxIdleConnsPerHost:   2,
		MaxConnsPerHost:       4,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 8 * time.Second,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
	}
	return &http.Client{Transport: transport, Timeout: defaultRequestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func closeHTTPClient(client *http.Client) {
	if transport, ok := client.Transport.(*http.Transport); ok {
		transport.CloseIdleConnections()
	}
}

func validateOrigin(raw string) (string, error) {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.Opaque != "" ||
		parsed.Path != "" || parsed.RawPath != "" || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" || parsed.RawFragment != "" ||
		parsed.Hostname() == "" || parsed.String() != raw {
		return "", ErrInvalidEnrollment
	}
	return raw, nil
}

func validPairingCode(code []byte) bool {
	if len(code) != 43 {
		return false
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(string(code))
	defer clear(decoded)
	return err == nil && len(decoded) == 32 && base64.RawURLEncoding.EncodeToString(decoded) == string(code)
}

func validRunnerResponse(response runnerResponse, runnerID string, publicKey ed25519.PublicKey, binding minecraftremote.AgeRecipientBinding) bool {
	if response.RunnerID != runnerID || response.State != "active" || response.SigningKeyID != minecraftremote.Ed25519KeyID(publicKey) ||
		response.AgeBinding != binding || response.PairedAt.IsZero() || response.UpdatedAt.Before(response.PairedAt) {
		return false
	}
	return true
}
