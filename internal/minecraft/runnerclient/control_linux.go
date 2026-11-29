package runnerclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"homeos/internal/manifest"
	minecraftremote "homeos/internal/minecraft/remote"
)

const (
	maxControlBodyBytes   = 16 << 10
	defaultControlTimeout = 15 * time.Second
	maxControlTimeout     = 60 * time.Second
	controlNoJobRetry     = 5 * time.Second
)

var (
	ErrControlUnavailable = errors.New("Minecraft runner control request failed")
	controlJobIDPattern   = regexp.MustCompile(`^[0-9a-f]{32}$`)
	controlProfilePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{2,31}$`)
)

// ControlOptions configures the signed, fixed-operation runner transport.
// HTTP proxies and redirects remain disabled regardless of environment.
type ControlOptions struct {
	TrustedRoots *x509.CertPool
	Now          func() time.Time
	Timeout      time.Duration
}

// ControlClient sends only the runner's bounded control and authenticated
// ciphertext transfer protocol. It has no start, stop, shell, or file-path
// operations.
type ControlClient struct {
	identity                  Identity
	client                    *http.Client
	now                       func() time.Time
	key                       ed25519.PrivateKey
	placementSigningPublicKey ed25519.PublicKey
	placementSigningKeyID     string
	transferSigningPublicKey  ed25519.PublicKey
	transferSigningKeyID      string
	mu                        sync.Mutex
	closed                    bool
}

// RunnerHeartbeat is the diagnostic report accepted by the HomeOS runner API.
type RunnerHeartbeat struct {
	RunnerVersion     string    `json:"runnerVersion"`
	Platform          string    `json:"platform"`
	HearthsideVersion string    `json:"hearthsideVersion"`
	Capabilities      []string  `json:"capabilities"`
	ProfileID         string    `json:"profileId,omitempty"`
	RuntimeState      string    `json:"runtimeState,omitempty"`
	HealthState       string    `json:"healthState,omitempty"`
	WorkloadEpoch     uint64    `json:"workloadEpoch,omitempty"`
	ObservedAt        time.Time `json:"observedAt"`
}

// RunnerHeartbeatReceipt contains only fixed server receipt metadata.
type RunnerHeartbeatReceipt struct {
	AcceptedAt      time.Time `json:"acceptedAt"`
	RunnerState     string    `json:"runnerState"`
	NextPollSeconds int       `json:"nextPollSeconds"`
}

// RemoteJobResult is limited to the status and preflight result vocabulary.
type RemoteJobResult struct {
	Code               string    `json:"code"`
	RuntimeState       string    `json:"runtimeState,omitempty"`
	HealthState        string    `json:"healthState,omitempty"`
	WorkloadEpoch      uint64    `json:"workloadEpoch,omitempty"`
	ProfileID          string    `json:"profileId,omitempty"`
	ObservedAt         time.Time `json:"observedAt,omitempty"`
	Platform           string    `json:"platform,omitempty"`
	SupportedJavaMajor int       `json:"supportedJavaMajor,omitempty"`
	AvailableMemoryMiB uint64    `json:"availableMemoryMiB,omitempty"`
	AvailableDiskBytes uint64    `json:"availableDiskBytes,omitempty"`
	HearthsideVersion  string    `json:"hearthsideVersion,omitempty"`
}

// RemoteStopResult is the only successful effect the remote-stop executor can
// report to HomeOS. Its flat fields match the dedicated stop-result route.
type RemoteStopResult struct {
	Code          string `json:"code"`
	RuntimeState  string `json:"runtimeState"`
	ProfileID     string `json:"profileId"`
	WorkloadEpoch uint64 `json:"workloadEpoch"`
}

// MinecraftRemoteStopResponse is the strict acknowledgement returned by the
// dedicated completion route.
type MinecraftRemoteStopResponse struct {
	Placement struct {
		ProfileID      string `json:"profileId"`
		ActiveLocation string `json:"activeLocation"`
		TargetID       string `json:"targetId,omitempty"`
		RuntimeState   string `json:"runtimeState"`
		Phase          string `json:"phase"`
		Epoch          uint64 `json:"epoch"`
		Revision       uint64 `json:"revision"`
		JobKind        string `json:"jobKind,omitempty"`
	} `json:"placement"`
	Job struct {
		JobID             string     `json:"jobId"`
		RunnerID          string     `json:"runnerId"`
		ProfileID         string     `json:"profileId"`
		Kind              string     `json:"kind"`
		State             string     `json:"state"`
		Phase             string     `json:"phase"`
		Progress          int        `json:"progress"`
		PlacementJobID    string     `json:"placementJobId"`
		PlacementJobKind  string     `json:"placementJobKind"`
		PlacementPhase    string     `json:"placementPhase"`
		PlacementRevision uint64     `json:"placementRevision"`
		WorkloadEpoch     uint64     `json:"workloadEpoch"`
		CreatedAt         time.Time  `json:"createdAt"`
		UpdatedAt         time.Time  `json:"updatedAt"`
		FinishedAt        *time.Time `json:"finishedAt,omitempty"`
	} `json:"job"`
	Replayed bool `json:"replayed"`
}

// RemoteJob is the strict JSON projection returned by the owner-safe remote
// job API. Placement fields are decoded and then required to be empty for this
// client, which only supports read-only status and preflight jobs.
type RemoteJob struct {
	JobID               string                            `json:"jobId"`
	RunnerID            string                            `json:"runnerId"`
	ProfileID           string                            `json:"profileId"`
	Kind                string                            `json:"kind"`
	State               string                            `json:"state"`
	Phase               string                            `json:"phase"`
	Progress            int                               `json:"progress"`
	AttemptCount        int                               `json:"attemptCount"`
	LeaseID             string                            `json:"leaseId,omitempty"`
	LeaseExpiresAt      time.Time                         `json:"leaseExpiresAt,omitempty"`
	PlacementRevision   uint64                            `json:"placementRevision,omitempty"`
	WorkloadEpoch       uint64                            `json:"workloadEpoch,omitempty"`
	PlacementJobID      string                            `json:"placementJobId,omitempty"`
	PlacementJobKind    minecraftremote.PlacementJobKind  `json:"placementJobKind,omitempty"`
	PlacementPhase      minecraftremote.PlacementPhase    `json:"placementPhase,omitempty"`
	BackupID            string                            `json:"backupId,omitempty"`
	BackupSHA256        string                            `json:"backupSha256,omitempty"`
	BackupBytes         uint64                            `json:"backupBytes,omitempty"`
	Permit              *minecraftremote.StartPermit      `json:"permit,omitempty"`
	PermitSignature     string                            `json:"permitSignature,omitempty"`
	StopPermit          *minecraftremote.RemoteStopPermit `json:"stopPermit,omitempty"`
	StopPermitSignature string                            `json:"stopPermitSignature,omitempty"`
	Result              RemoteJobResult                   `json:"result"`
	CreatedAt           time.Time                         `json:"createdAt"`
	UpdatedAt           time.Time                         `json:"updatedAt"`
	FinishedAt          *time.Time                        `json:"finishedAt,omitempty"`
}

// NewControlClient validates a paired identity and creates a verified HTTPS
// client with fixed transport security. The client owns a private-key copy;
// Close clears that copy and closes idle connections.
func NewControlClient(identity Identity, options ControlOptions) (*ControlClient, error) {
	origin, err := validateOrigin(identity.Origin)
	if err != nil || origin != identity.Origin || identity.Status != "paired" ||
		!runnerIDPattern.MatchString(identity.RunnerID) || identity.RunnerID == "local" ||
		len(identity.signingPrivateKey) != ed25519.PrivateKeySize || len(identity.signingPublicKey) != ed25519.PublicKeySize ||
		!bytes.Equal(identity.signingPrivateKey.Public().(ed25519.PublicKey), identity.signingPublicKey) {
		return nil, ErrStateUnavailable
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	if options.Timeout == 0 {
		options.Timeout = defaultControlTimeout
	}
	if options.Timeout < time.Second || options.Timeout > maxControlTimeout {
		return nil, ErrStateUnavailable
	}
	placementPublicKey := identity.PlacementSigningPublicKey()
	placementKeyID := identity.PlacementSigningKeyID()
	if (placementKeyID == "") != (len(placementPublicKey) == 0) ||
		(len(placementPublicKey) != 0 && placementKeyID != minecraftremote.Ed25519KeyID(placementPublicKey)) {
		clear(placementPublicKey)
		return nil, ErrStateUnavailable
	}
	transferPublicKey := identity.TransferSigningPublicKey()
	transferKeyID := identity.TransferSigningKeyID()
	if (transferKeyID == "") != (len(transferPublicKey) == 0) ||
		(len(transferPublicKey) != 0 && transferKeyID != minecraftremote.Ed25519KeyID(transferPublicKey)) {
		clear(placementPublicKey)
		clear(transferPublicKey)
		return nil, ErrStateUnavailable
	}
	client := newHTTPClient(options.TrustedRoots)
	client.Timeout = options.Timeout
	privateKey := append(ed25519.PrivateKey(nil), identity.signingPrivateKey...)
	identity.signingPrivateKey = nil
	identity.signingPublicKey = append(ed25519.PublicKey(nil), identity.signingPublicKey...)
	identity.ageIdentity = ""
	identity.placementSigningKeyID = placementKeyID
	identity.placementSigningPublicKey = nil
	identity.transferSigningPublicKey = nil
	return &ControlClient{identity: identity, client: client, now: options.Now, key: privateKey,
		placementSigningPublicKey: placementPublicKey, placementSigningKeyID: placementKeyID,
		transferSigningPublicKey: transferPublicKey, transferSigningKeyID: transferKeyID}, nil
}

// Close clears the control client's private-key copy and closes idle sockets.
// Calls already in flight retain only their short-lived signing-key copy.
func (c *ControlClient) Close() {
	if c == nil {
		return
	}
	c.mu.Lock()
	if !c.closed {
		c.closed = true
		clear(c.key)
		c.key = nil
		clear(c.placementSigningPublicKey)
		c.placementSigningPublicKey = nil
		clear(c.transferSigningPublicKey)
		c.transferSigningPublicKey = nil
		closeHTTPClient(c.client)
	}
	c.mu.Unlock()
}

// Heartbeat sends one signed diagnostic report. The server receipt time is
// returned separately from runner-observed timestamps.
func (c *ControlClient) Heartbeat(ctx context.Context, heartbeat RunnerHeartbeat) (RunnerHeartbeatReceipt, error) {
	if c == nil || !validRunnerHeartbeat(heartbeat) {
		return RunnerHeartbeatReceipt{}, ErrControlUnavailable
	}
	body, err := json.Marshal(heartbeat)
	if err != nil || len(body) == 0 || len(body) > maxControlBodyBytes {
		clear(body)
		return RunnerHeartbeatReceipt{}, ErrControlUnavailable
	}
	defer clear(body)
	path := "/api/v1/minecraft/runner/" + c.identity.RunnerID + "/heartbeat"
	var receipt RunnerHeartbeatReceipt
	if err := c.postJSON(ctx, path, body, http.StatusOK, &receipt); err != nil || receipt.AcceptedAt.IsZero() ||
		(receipt.RunnerState != "active" && receipt.RunnerState != "paused") || receipt.NextPollSeconds != 30 {
		return RunnerHeartbeatReceipt{}, ErrControlUnavailable
	}
	return receipt, nil
}

// Claim requests a single fixed read-only status or preflight job. A 204
// response returns found=false and the server's fixed five-second retry delay.
func (c *ControlClient) Claim(ctx context.Context) (RemoteJob, time.Duration, bool, error) {
	if c == nil {
		return RemoteJob{}, 0, false, ErrControlUnavailable
	}
	body, err := json.Marshal(struct {
		ProtocolVersion uint32 `json:"protocolVersion"`
	}{ProtocolVersion: minecraftremote.ProtocolVersion})
	if err != nil || len(body) == 0 || len(body) > maxControlBodyBytes {
		clear(body)
		return RemoteJob{}, 0, false, ErrControlUnavailable
	}
	defer clear(body)
	path := "/api/v1/minecraft/runner/" + c.identity.RunnerID + "/jobs/claim"
	status, headers, responseBody, err := c.post(ctx, path, body)
	if err != nil {
		return RemoteJob{}, 0, false, ErrControlUnavailable
	}
	defer clear(responseBody)
	switch status {
	case http.StatusNoContent:
		if len(responseBody) != 0 || headers.Get("Retry-After") != "5" || len(headers.Values("Retry-After")) != 1 {
			return RemoteJob{}, 0, false, ErrControlUnavailable
		}
		return RemoteJob{}, controlNoJobRetry, false, nil
	case http.StatusOK:
		if len(responseBody) == 0 || headers.Get("Retry-After") != "" {
			return RemoteJob{}, 0, false, ErrControlUnavailable
		}
		var job RemoteJob
		if decodeControlJSON(responseBody, &job) != nil || !c.validClaimedJob(job) {
			return RemoteJob{}, 0, false, ErrControlUnavailable
		}
		return job, 0, true, nil
	default:
		return RemoteJob{}, 0, false, ErrControlUnavailable
	}
}

// ReportProgress sends the only supported nonterminal update: a checking
// percentage for an already claimed status or preflight job.
func (c *ControlClient) ReportProgress(ctx context.Context, job RemoteJob, progress int) (RemoteJob, error) {
	if c == nil || !c.validActiveJob(job) || progress < 0 || progress >= 100 {
		return RemoteJob{}, ErrControlUnavailable
	}
	body, err := json.Marshal(struct {
		LeaseID  string `json:"leaseId"`
		Phase    string `json:"phase"`
		Progress int    `json:"progress"`
	}{LeaseID: job.LeaseID, Phase: runnerJobProgressPhase(job), Progress: progress})
	if err != nil || len(body) == 0 || len(body) > maxControlBodyBytes {
		clear(body)
		return RemoteJob{}, ErrControlUnavailable
	}
	defer clear(body)
	path := "/api/v1/minecraft/runner/" + c.identity.RunnerID + "/jobs/" + job.JobID + "/progress"
	var updated RemoteJob
	if err := c.postJSON(ctx, path, body, http.StatusOK, &updated); err != nil || !c.validProgressJob(updated, job, progress) {
		return RemoteJob{}, ErrControlUnavailable
	}
	return updated, nil
}

func runnerJobProgressPhase(job RemoteJob) string {
	if job.Kind == "stop" {
		return "stopping"
	}
	return "checking"
}

// ReportStopResult sends only the dedicated successful remote-stop result.
// Its strict body has no generic state, command output, or failure payload.
func (c *ControlClient) ReportStopResult(ctx context.Context, job RemoteJob, result RemoteStopResult) (MinecraftRemoteStopResponse, error) {
	if c == nil || job.Kind != "stop" || !c.validActiveJob(job) || !validRemoteStopResult(job, result) {
		return MinecraftRemoteStopResponse{}, ErrControlUnavailable
	}
	body, err := json.Marshal(struct {
		LeaseID       string `json:"leaseId"`
		Code          string `json:"code"`
		RuntimeState  string `json:"runtimeState"`
		ProfileID     string `json:"profileId"`
		WorkloadEpoch uint64 `json:"workloadEpoch"`
	}{LeaseID: job.LeaseID, Code: result.Code, RuntimeState: result.RuntimeState,
		ProfileID: result.ProfileID, WorkloadEpoch: result.WorkloadEpoch})
	if err != nil || len(body) == 0 || len(body) > maxControlBodyBytes {
		clear(body)
		return MinecraftRemoteStopResponse{}, ErrControlUnavailable
	}
	defer clear(body)
	path := "/api/v1/minecraft/runner/" + c.identity.RunnerID + "/jobs/" + job.JobID + "/stop-result"
	var response MinecraftRemoteStopResponse
	if err := c.postJSON(ctx, path, body, http.StatusOK, &response); err != nil || !validMinecraftRemoteStopResponse(response, job) {
		return MinecraftRemoteStopResponse{}, ErrControlUnavailable
	}
	return response, nil
}

// ReportResult completes one claimed status or preflight job with bounded,
// fixed-vocabulary facts. Arbitrary logs, paths, commands, and error strings
// are not representable in RemoteJobResult.
func (c *ControlClient) ReportResult(ctx context.Context, job RemoteJob, state string, result RemoteJobResult) (RemoteJob, error) {
	if c == nil || job.Kind == "stop" || !c.validActiveJob(job) || !validRemoteJobResult(job, state, result) {
		return RemoteJob{}, ErrControlUnavailable
	}
	body, err := json.Marshal(struct {
		LeaseID string `json:"leaseId"`
		State   string `json:"state"`
		RemoteJobResult
	}{LeaseID: job.LeaseID, State: state, RemoteJobResult: result})
	if err != nil || len(body) == 0 || len(body) > maxControlBodyBytes {
		clear(body)
		return RemoteJob{}, ErrControlUnavailable
	}
	defer clear(body)
	path := "/api/v1/minecraft/runner/" + c.identity.RunnerID + "/jobs/" + job.JobID + "/result"
	var updated RemoteJob
	if err := c.postJSON(ctx, path, body, http.StatusOK, &updated); err != nil || !c.validTerminalJob(updated, job, state, result) {
		return RemoteJob{}, ErrControlUnavailable
	}
	return updated, nil
}

func (c *ControlClient) postJSON(ctx context.Context, path string, body []byte, expectedStatus int, destination any) error {
	status, headers, responseBody, err := c.post(ctx, path, body)
	if err != nil {
		return ErrControlUnavailable
	}
	defer clear(responseBody)
	if status != expectedStatus || len(responseBody) == 0 || headers.Get("Retry-After") != "" || destination == nil {
		return ErrControlUnavailable
	}
	if decodeControlJSON(responseBody, destination) != nil {
		return ErrControlUnavailable
	}
	return nil
}

func (c *ControlClient) post(ctx context.Context, escapedPath string, body []byte) (int, http.Header, []byte, error) {
	if c == nil || ctx == nil || len(body) == 0 || len(body) > maxControlBodyBytes || !validControlPath(escapedPath) {
		return 0, nil, nil, ErrControlUnavailable
	}
	key, ok := c.privateKeyCopy()
	if !ok {
		return 0, nil, nil, ErrControlUnavailable
	}
	defer clear(key)
	now := c.now().UTC()
	issuedAt := now.Unix()
	if issuedAt <= 0 {
		return 0, nil, nil, ErrControlUnavailable
	}
	requestIDBytes := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, requestIDBytes); err != nil {
		clear(requestIDBytes)
		return 0, nil, nil, ErrControlUnavailable
	}
	requestID := hex.EncodeToString(requestIDBytes)
	clear(requestIDBytes)
	signature, err := minecraftremote.SignRequest(minecraftremote.Request{
		Method: http.MethodPost, EscapedPath: escapedPath, QueryPresent: false, Timestamp: issuedAt,
		RequestID: requestID, Body: body,
	}, key)
	if err != nil {
		return 0, nil, nil, ErrControlUnavailable
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.identity.Origin+escapedPath, bytes.NewReader(body))
	if err != nil {
		return 0, nil, nil, ErrControlUnavailable
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("X-HomeOS-Request-ID", requestID)
	request.Header.Set("X-HomeOS-Timestamp", strconv.FormatInt(issuedAt, 10))
	request.Header.Set("X-HomeOS-Runner-Signature", string(signature))
	response, err := c.client.Do(request)
	if err != nil {
		return 0, nil, nil, ErrControlUnavailable
	}
	defer response.Body.Close()
	cacheHeaders := response.Header.Values("Cache-Control")
	if len(cacheHeaders) != 1 || cacheHeaders[0] != "private, no-store" {
		return response.StatusCode, response.Header.Clone(), nil, ErrControlUnavailable
	}
	responseBody, err := io.ReadAll(io.LimitReader(response.Body, maxControlBodyBytes+1))
	if err != nil || len(responseBody) > maxControlBodyBytes {
		clear(responseBody)
		return response.StatusCode, response.Header.Clone(), nil, ErrControlUnavailable
	}
	return response.StatusCode, response.Header.Clone(), responseBody, nil
}

func (c *ControlClient) privateKeyCopy() (ed25519.PrivateKey, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || len(c.key) != ed25519.PrivateKeySize {
		return nil, false
	}
	return append(ed25519.PrivateKey(nil), c.key...), true
}

func validControlPath(path string) bool {
	if path == "" || strings.ContainsAny(path, "?#\\") || !strings.HasPrefix(path, "/api/v1/minecraft/runner/") {
		return false
	}
	parts := strings.Split(path, "/")
	for _, part := range parts {
		if part == "." || part == ".." || strings.Contains(part, "%") {
			return false
		}
	}
	return true
}

func decodeControlJSON(data []byte, destination any) error {
	if len(data) == 0 || len(data) > maxControlBodyBytes || manifest.ValidateJSON(data) != nil {
		return ErrControlUnavailable
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return ErrControlUnavailable
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return ErrControlUnavailable
	}
	return nil
}

func validRunnerHeartbeat(value RunnerHeartbeat) bool {
	if !validRunnerVersion(value.RunnerVersion) || !validRunnerVersion(value.HearthsideVersion) ||
		(value.Platform != "linux-amd64" && value.Platform != "linux-arm64") || value.ObservedAt.IsZero() ||
		(len(value.Capabilities) != 2 && len(value.Capabilities) != 3) || value.Capabilities[0] != "preflight" || value.Capabilities[1] != "status" ||
		(len(value.Capabilities) == 3 && value.Capabilities[2] != "stop") {
		return false
	}
	if value.ProfileID != "" && !controlProfilePattern.MatchString(value.ProfileID) {
		return false
	}
	if len(value.Capabilities) == 3 && (value.ProfileID == "" || value.RuntimeState != "running" || value.WorkloadEpoch == 0 || value.WorkloadEpoch > math.MaxInt64) {
		return false
	}
	return (value.RuntimeState == "" || value.RuntimeState == "running" || value.RuntimeState == "stopped" || value.RuntimeState == "unknown") &&
		(value.HealthState == "" || value.HealthState == "ready" || value.HealthState == "unready" || value.HealthState == "unknown")
}

func validRunnerVersion(value string) bool {
	if len(value) == 0 || len(value) > 64 || strings.TrimSpace(value) != value {
		return false
	}
	for _, char := range value {
		if !(char >= 'A' && char <= 'Z' || char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || strings.ContainsRune("._+()-", char)) {
			return false
		}
	}
	return true
}

func (c *ControlClient) validClaimedJob(job RemoteJob) bool {
	now := c.now().UTC()
	return controlJobIDPattern.MatchString(job.JobID) && job.RunnerID == c.identity.RunnerID && controlProfilePattern.MatchString(job.ProfileID) &&
		validClaimedKind(c, job) && job.State == "leased" && job.Phase == "claimed" && job.Progress == 0 &&
		job.AttemptCount >= 1 && job.AttemptCount <= 10 && controlJobIDPattern.MatchString(job.LeaseID) &&
		!job.CreatedAt.IsZero() && !job.UpdatedAt.IsZero() && !job.UpdatedAt.Before(job.CreatedAt) && !job.LeaseExpiresAt.IsZero() &&
		!job.UpdatedAt.After(now.Add(2*time.Minute)) && job.LeaseExpiresAt.After(job.UpdatedAt) &&
		job.LeaseExpiresAt.Sub(job.UpdatedAt) <= 90*time.Second &&
		job.FinishedAt == nil && job.Result == (RemoteJobResult{}) && validJobPlacement(c, job, true) && !now.IsZero()
}

func (c *ControlClient) validActiveJob(job RemoteJob) bool {
	validState := (job.State == "leased" && job.Phase == "claimed" && job.Progress == 0) ||
		(job.State == "running" && ((job.Kind == "status" || job.Kind == "preflight") && job.Phase == "checking" && job.Progress >= 0 && job.Progress < 100 ||
			job.Kind == "stop" && job.Phase == "stopping" && job.Progress >= 0 && job.Progress < 100))
	if c == nil || !validState || job.RunnerID != c.identity.RunnerID ||
		!controlJobIDPattern.MatchString(job.JobID) || !controlJobIDPattern.MatchString(job.LeaseID) ||
		!controlProfilePattern.MatchString(job.ProfileID) || (job.Kind != "status" && job.Kind != "preflight" && job.Kind != "stop") ||
		job.AttemptCount < 1 || job.AttemptCount > 10 || job.CreatedAt.IsZero() || job.UpdatedAt.IsZero() ||
		job.UpdatedAt.Before(job.CreatedAt) || job.UpdatedAt.After(c.now().UTC().Add(2*time.Minute)) || job.FinishedAt != nil ||
		job.Result != (RemoteJobResult{}) ||
		job.LeaseExpiresAt.Sub(job.UpdatedAt) <= 0 ||
		job.LeaseExpiresAt.Sub(job.UpdatedAt) > 90*time.Second || !validJobPlacement(c, job, false) {
		return false
	}
	return true
}

func validClaimedKind(c *ControlClient, job RemoteJob) bool {
	if job.Kind == "status" || job.Kind == "preflight" {
		return true
	}
	return c != nil && job.Kind == "stop" && len(c.placementSigningPublicKey) == ed25519.PublicKeySize &&
		c.placementSigningKeyID == minecraftremote.Ed25519KeyID(c.placementSigningPublicKey)
}

func validJobPlacement(c *ControlClient, job RemoteJob, requireCurrentValidity bool) bool {
	if job.Kind == "status" {
		if emptyPlacementFields(job) {
			return true
		}
		return c != nil && c.identity.RunnerID == job.RunnerID &&
			len(c.placementSigningPublicKey) == ed25519.PublicKeySize &&
			c.placementSigningKeyID == minecraftremote.Ed25519KeyID(c.placementSigningPublicKey) &&
			IsPlacementBoundReconciliationStatusJob(job)
	}
	if job.Kind == "preflight" {
		return emptyPlacementFields(job)
	}
	if c == nil || job.Kind != "stop" || len(c.placementSigningPublicKey) != ed25519.PublicKeySize ||
		c.placementSigningKeyID != minecraftremote.Ed25519KeyID(c.placementSigningPublicKey) ||
		job.PlacementRevision == 0 || job.WorkloadEpoch == 0 || !controlJobIDPattern.MatchString(job.PlacementJobID) ||
		(job.PlacementJobKind != minecraftremote.JobRemoteStop && job.PlacementJobKind != minecraftremote.JobReturn) ||
		job.PlacementPhase != minecraftremote.PhaseStoppingTarget ||
		job.BackupID != "" || job.BackupSHA256 != "" || job.BackupBytes != 0 || job.Permit != nil || job.PermitSignature != "" ||
		job.StopPermit == nil || job.StopPermitSignature == "" {
		return false
	}
	permit := *job.StopPermit
	if permit.TargetID != c.identity.RunnerID || permit.ProfileID != job.ProfileID || permit.JobID != job.PlacementJobID ||
		permit.Epoch != job.WorkloadEpoch || permit.SigningKeyID != c.placementSigningKeyID {
		return false
	}
	verificationTime := time.Unix(permit.IssuedAtUnix, 0).UTC()
	if requireCurrentValidity {
		verificationTime = c.now().UTC()
	}
	_, err := minecraftremote.VerifyRemoteStopPermit(permit, job.StopPermitSignature, c.placementSigningPublicKey,
		minecraftremote.RemoteStopPermitExpectation{OwnerID: permit.OwnerID, TargetID: c.identity.RunnerID,
			ProfileID: job.ProfileID, JobID: job.PlacementJobID, Epoch: job.WorkloadEpoch}, verificationTime)
	return err == nil
}

// IsPlacementBoundReconciliationStatusJob reports whether a status job carries
// the one supported immutable remote-stop reconciliation snapshot. It checks
// only the structural binding; callers must still compare RunnerID and
// ProfileID with their configured identity.
func IsPlacementBoundReconciliationStatusJob(job RemoteJob) bool {
	return job.Kind == "status" && runnerIDPattern.MatchString(job.RunnerID) && job.RunnerID != "local" &&
		controlProfilePattern.MatchString(job.ProfileID) && job.PlacementRevision > 0 && job.PlacementRevision <= math.MaxInt64 &&
		job.WorkloadEpoch > 0 && job.WorkloadEpoch <= math.MaxInt64 && controlJobIDPattern.MatchString(job.PlacementJobID) &&
		job.PlacementJobKind == minecraftremote.JobRemoteStop && job.PlacementPhase == minecraftremote.PhaseUncertain &&
		job.BackupID == "" && job.BackupSHA256 == "" && job.BackupBytes == 0 && job.Permit == nil && job.PermitSignature == "" &&
		job.StopPermit == nil && job.StopPermitSignature == ""
}

func sameRemoteJobPlacement(left, right RemoteJob) bool {
	return left.PlacementRevision == right.PlacementRevision && left.WorkloadEpoch == right.WorkloadEpoch &&
		left.PlacementJobID == right.PlacementJobID && left.PlacementJobKind == right.PlacementJobKind &&
		left.PlacementPhase == right.PlacementPhase && left.BackupID == right.BackupID &&
		left.BackupSHA256 == right.BackupSHA256 && left.BackupBytes == right.BackupBytes &&
		((left.Permit == nil && right.Permit == nil) || left.Permit != nil && right.Permit != nil && *left.Permit == *right.Permit) &&
		left.PermitSignature == right.PermitSignature &&
		((left.StopPermit == nil && right.StopPermit == nil) || left.StopPermit != nil && right.StopPermit != nil && *left.StopPermit == *right.StopPermit) &&
		left.StopPermitSignature == right.StopPermitSignature
}

func validRemoteStopResult(job RemoteJob, result RemoteStopResult) bool {
	return result.Code == "stopped" && result.RuntimeState == "stopped" && result.ProfileID == job.ProfileID &&
		result.WorkloadEpoch == job.WorkloadEpoch
}

func validMinecraftRemoteStopResponse(response MinecraftRemoteStopResponse, original RemoteJob) bool {
	placementComplete := response.Placement.Phase == string(minecraftremote.PhaseIdle) && response.Placement.JobKind == "" &&
		original.PlacementJobKind == minecraftremote.JobRemoteStop
	if original.PlacementJobKind == minecraftremote.JobReturn {
		placementComplete = response.Placement.Phase == string(minecraftremote.PhaseStagingReturn) &&
			response.Placement.JobKind == string(minecraftremote.JobReturn)
	}
	if response.Placement.ProfileID != original.ProfileID || response.Placement.ActiveLocation != "remote" ||
		response.Placement.TargetID != original.RunnerID || response.Placement.RuntimeState != "stopped" ||
		!placementComplete || response.Placement.Epoch != original.WorkloadEpoch ||
		response.Placement.Revision != original.PlacementRevision+1 ||
		response.Job.JobID != original.JobID || response.Job.RunnerID != original.RunnerID || response.Job.ProfileID != original.ProfileID ||
		response.Job.Kind != "stop" || response.Job.State != "succeeded" || response.Job.Phase != "completed" || response.Job.Progress != 100 ||
		response.Job.PlacementJobID != original.PlacementJobID || response.Job.PlacementJobKind != string(original.PlacementJobKind) ||
		response.Job.PlacementPhase != string(minecraftremote.PhaseStoppingTarget) || response.Job.PlacementRevision != original.PlacementRevision ||
		response.Job.WorkloadEpoch != original.WorkloadEpoch || response.Job.FinishedAt == nil ||
		!response.Job.FinishedAt.Equal(response.Job.UpdatedAt) || !response.Job.UpdatedAt.After(original.UpdatedAt) ||
		!response.Job.CreatedAt.Equal(original.CreatedAt) {
		return false
	}
	return true
}

func emptyPlacementFields(job RemoteJob) bool {
	return job.PlacementRevision == 0 && job.WorkloadEpoch == 0 && job.PlacementJobID == "" && job.PlacementJobKind == "" &&
		job.PlacementPhase == "" && job.BackupID == "" && job.BackupSHA256 == "" && job.BackupBytes == 0 && job.Permit == nil && job.PermitSignature == "" &&
		job.StopPermit == nil && job.StopPermitSignature == ""
}

func (c *ControlClient) validProgressJob(updated, original RemoteJob, progress int) bool {
	wantPhase := "checking"
	if original.Kind == "stop" {
		wantPhase = "stopping"
	}
	return updated.JobID == original.JobID && updated.RunnerID == original.RunnerID && updated.ProfileID == original.ProfileID &&
		updated.Kind == original.Kind && updated.State == "running" && updated.Phase == wantPhase && updated.Progress == progress &&
		updated.LeaseID == original.LeaseID && updated.LeaseExpiresAt.After(updated.UpdatedAt) &&
		updated.LeaseExpiresAt.Sub(updated.UpdatedAt) <= 90*time.Second &&
		updated.CreatedAt.Equal(original.CreatedAt) && updated.UpdatedAt.After(original.UpdatedAt) &&
		!updated.UpdatedAt.After(original.LeaseExpiresAt) && updated.AttemptCount == original.AttemptCount && updated.FinishedAt == nil &&
		sameRemoteJobPlacement(updated, original) && updated.Result == (RemoteJobResult{})
}

func (c *ControlClient) validTerminalJob(updated, original RemoteJob, state string, result RemoteJobResult) bool {
	wantState, wantPhase, wantProgress := "failed", "failed", 99
	if state == "succeeded" {
		wantState, wantPhase, wantProgress = "succeeded", "completed", 100
	}
	placementMatches := emptyPlacementFields(updated)
	if IsPlacementBoundReconciliationStatusJob(original) {
		placementMatches = sameRemoteJobPlacement(updated, original)
	}
	return updated.JobID == original.JobID && updated.RunnerID == original.RunnerID && updated.ProfileID == original.ProfileID &&
		updated.Kind == original.Kind && updated.State == wantState && updated.Phase == wantPhase && updated.Progress == wantProgress &&
		updated.LeaseID == "" && updated.LeaseExpiresAt.IsZero() && updated.CreatedAt.Equal(original.CreatedAt) &&
		updated.UpdatedAt.After(original.UpdatedAt) && updated.AttemptCount == original.AttemptCount && updated.FinishedAt != nil &&
		updated.FinishedAt.Equal(updated.UpdatedAt) &&
		placementMatches && sameRemoteJobResult(updated.Result, result)
}

func sameRemoteJobResult(left, right RemoteJobResult) bool {
	return left.Code == right.Code && left.RuntimeState == right.RuntimeState && left.HealthState == right.HealthState &&
		left.WorkloadEpoch == right.WorkloadEpoch && left.ProfileID == right.ProfileID && left.ObservedAt.Equal(right.ObservedAt) &&
		left.Platform == right.Platform && left.SupportedJavaMajor == right.SupportedJavaMajor &&
		left.AvailableMemoryMiB == right.AvailableMemoryMiB && left.AvailableDiskBytes == right.AvailableDiskBytes &&
		left.HearthsideVersion == right.HearthsideVersion
}

func validRemoteJobResult(job RemoteJob, state string, result RemoteJobResult) bool {
	validRuntime := result.RuntimeState == "running" || result.RuntimeState == "stopped" || result.RuntimeState == "unknown"
	validHealth := result.HealthState == "ready" || result.HealthState == "unready" || result.HealthState == "unknown"
	if state == "succeeded" {
		if result.Code != "ok" || result.ProfileID != job.ProfileID || !validDiagnosticTime(result.ObservedAt) || result.WorkloadEpoch > math.MaxInt64 {
			return false
		}
		if job.Kind == "status" {
			if !validRuntime || !validHealth || result.WorkloadEpoch == 0 || result.Platform != "" ||
				result.SupportedJavaMajor != 0 || result.AvailableMemoryMiB != 0 || result.AvailableDiskBytes != 0 || result.HearthsideVersion != "" {
				return false
			}
			if IsPlacementBoundReconciliationStatusJob(job) {
				return result.WorkloadEpoch == job.WorkloadEpoch &&
					(result.RuntimeState == "running" || result.RuntimeState == "stopped" && result.HealthState != "ready" ||
						result.RuntimeState == "unknown" && result.HealthState != "ready")
			}
			return result.WorkloadEpoch > 0 &&
				result.SupportedJavaMajor == 0 && result.AvailableMemoryMiB == 0 && result.AvailableDiskBytes == 0 && result.HearthsideVersion == ""
		}
		if job.Kind == "preflight" {
			return result.RuntimeState == "" && result.HealthState == "" && result.WorkloadEpoch == 0 &&
				(result.Platform == "linux-amd64" || result.Platform == "linux-arm64") && validJavaMajor(result.SupportedJavaMajor) &&
				result.AvailableMemoryMiB > 0 && result.AvailableMemoryMiB <= 1<<20 && result.AvailableDiskBytes > 0 &&
				result.AvailableDiskBytes <= 1<<40 && validRunnerVersion(result.HearthsideVersion)
		}
		return false
	}
	if state != "failed" || (result.Code != "unavailable" && result.Code != "preflight_failed" && result.Code != "insufficient_resources") {
		return false
	}
	if IsPlacementBoundReconciliationStatusJob(job) {
		return result.Code == "unavailable" && result.ProfileID == job.ProfileID && result.WorkloadEpoch == job.WorkloadEpoch &&
			result.RuntimeState == "unknown" && result.HealthState == "unknown" && result.ObservedAt.IsZero() &&
			result.Platform == "" && result.SupportedJavaMajor == 0 && result.AvailableMemoryMiB == 0 &&
			result.AvailableDiskBytes == 0 && result.HearthsideVersion == ""
	}
	return result.RuntimeState == "" && result.HealthState == "" && result.WorkloadEpoch == 0 && result.ProfileID == "" && result.ObservedAt.IsZero() &&
		result.Platform == "" && result.SupportedJavaMajor == 0 && result.AvailableMemoryMiB == 0 && result.AvailableDiskBytes == 0 && result.HearthsideVersion == ""
}

func validDiagnosticTime(value time.Time) bool {
	return !value.IsZero() && value.Year() >= 2020 && value.Year() <= 2200
}

func validJavaMajor(value int) bool {
	switch value {
	case 8, 11, 16, 17, 21, 25, 26:
		return true
	default:
		return false
	}
}
