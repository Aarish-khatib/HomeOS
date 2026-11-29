package workeragent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"

	"homeos/internal/deviceproof"
)

const (
	heartbeatEvery     = time.Minute
	jobPollEvery       = 15 * time.Second
	maxResponseSize    = 16 << 10
	maxJobResponseSize = 200 << 10
)

type PairOptions struct {
	Coordinator string
	WorkerID    string
	Label       string
	StateDir    string
	PairingCode string
	Input       io.Reader
	InputHandle uintptr
	HTTPClient  *http.Client
	Now         func() time.Time
}

type Client struct {
	HTTP *http.Client
	Now  func() time.Time
}

type config struct {
	Coordinator string `json:"coordinator"`
	WorkerID    string `json:"workerId"`
}

type pairRequest struct {
	WorkerID     string   `json:"workerId"`
	PairingCode  string   `json:"pairingCode"`
	Label        string   `json:"label"`
	Platform     string   `json:"platform"`
	Capabilities []string `json:"declaredCapabilities"`
	PublicKey    string   `json:"publicKey"`
}

func Pair(ctx context.Context, options PairOptions) error {
	if options.StateDir == "" {
		defaultDir, err := DefaultStateDir()
		if err != nil {
			return errors.New("worker state directory is unavailable")
		}
		options.StateDir = defaultDir
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	label := strings.TrimSpace(options.Label)
	if !validWorkerID(options.WorkerID) || label == "" || len([]rune(label)) > 128 || strings.IndexFunc(label, unicode.IsControl) >= 0 {
		return errors.New("worker ID or label is invalid")
	}
	base, err := validateCoordinator(options.Coordinator)
	if err != nil {
		return err
	}
	if options.PairingCode == "" {
		if options.Input == nil {
			return errors.New("pairing code input is required")
		}
		options.PairingCode, err = readPairingCode(options.Input, options.InputHandle)
		if err != nil {
			return err
		}
	}
	if err := validatePairingCode(options.PairingCode); err != nil {
		return err
	}
	if err := ensureStateDir(options.StateDir); err != nil {
		return err
	}

	workerConfig := config{Coordinator: base, WorkerID: options.WorkerID}
	privateKey, keyExists, err := existingPrivateKey(options.StateDir)
	if err != nil {
		return err
	}
	defer func() { wipeBytes(privateKey) }()
	configExists, err := existingConfigMatches(options.StateDir, workerConfig)
	if err != nil {
		return err
	}
	if !keyExists {
		_, privateKey, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return fmt.Errorf("generate worker key: %w", err)
		}
		if err := writePrivateKey(options.StateDir, privateKey); err != nil {
			return err
		}
	}
	if !configExists {
		if err := writeConfig(options.StateDir, workerConfig); err != nil {
			return err
		}
	}

	body, err := json.Marshal(pairRequest{WorkerID: options.WorkerID, PairingCode: options.PairingCode,
		Label: label, Platform: platformName(), Capabilities: []string{"cpu.word-count", "data.csv-summary", "data.json-summary", "data.log-summary", "data.markdown-heading-summary"},
		PublicKey: base64.RawURLEncoding.EncodeToString(privateKey.Public().(ed25519.PublicKey))})
	if err != nil {
		return fmt.Errorf("encode pairing request: %w", err)
	}
	target := "/api/v1/workers/redeem"
	client := options.HTTPClient
	if client == nil {
		client = newHTTPClient()
	}
	request, err := signedRequest(ctx, http.MethodPost, target, body, privateKey, options.Now())
	if err != nil {
		return err
	}
	request.URL, err = url.Parse(base + target)
	if err != nil {
		return errors.New("coordinator URL is invalid")
	}
	request.Host = request.URL.Host
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("send pairing request: %w", err)
	}
	defer response.Body.Close()
	if _, err := readBounded(response.Body); err != nil {
		return err
	}
	if response.StatusCode != http.StatusCreated {
		return fmt.Errorf("pairing was rejected (HTTP %d); check the code and coordinator status", response.StatusCode)
	}
	return nil
}

func NewHTTPClient() *http.Client { return newHTTPClient() }

func newHTTPClient() *http.Client {
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 5 * time.Second, ForceAttemptHTTP2: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func Heartbeat(ctx context.Context, stateDir string, client *http.Client, now func() time.Time) error {
	if stateDir == "" {
		var err error
		stateDir, err = DefaultStateDir()
		if err != nil {
			return errors.New("worker state directory is unavailable")
		}
	}
	if client == nil {
		client = newHTTPClient()
	}
	if now == nil {
		now = time.Now
	}
	workerConfig, privateKey, err := loadState(stateDir)
	if err != nil {
		return err
	}
	defer wipeBytes(privateKey)
	return sendHeartbeat(ctx, workerConfig, privateKey, client, now())
}

func Run(ctx context.Context, stateDir string, client *http.Client, now func() time.Time) error {
	if err := lowerWorkerSchedulingPriority(); err != nil {
		return errors.New("worker could not enter low-priority scheduling mode")
	}
	if stateDir == "" {
		var err error
		stateDir, err = DefaultStateDir()
		if err != nil {
			return errors.New("worker state directory is unavailable")
		}
	}
	if now == nil {
		now = time.Now
	}
	if client == nil {
		client = newHTTPClient()
	}
	workerConfig, privateKey, err := loadState(stateDir)
	if err != nil {
		return err
	}
	defer wipeBytes(privateKey)
	heartbeatTicker := time.NewTicker(heartbeatEvery)
	defer heartbeatTicker.Stop()
	jobTicker := time.NewTicker(jobPollEvery)
	defer jobTicker.Stop()
	if err := sendHeartbeat(ctx, workerConfig, privateKey, client, now()); err != nil {
		log.Printf("homeos-worker: heartbeat failed; will retry")
	}
	if ctx.Err() != nil {
		return nil
	}
	processAvailableJobs(ctx, stateDir, workerConfig, privateKey, client, now)
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-heartbeatTicker.C:
			if err := sendHeartbeat(ctx, workerConfig, privateKey, client, now()); err != nil {
				log.Printf("homeos-worker: heartbeat failed; will retry")
			}
		case <-jobTicker.C:
			processAvailableJobs(ctx, stateDir, workerConfig, privateKey, client, now)
		}
	}
}

func processAvailableJobs(ctx context.Context, stateDir string, workerConfig config, privateKey ed25519.PrivateKey, client *http.Client, now func() time.Time) {
	processAvailableJobsWithAdmission(ctx, workerConfig, privateKey, client, now, func() bool { return localWorkerMayAcceptJob(stateDir) })
}

func processAvailableJobsWithAdmission(ctx context.Context, workerConfig config, privateKey ed25519.PrivateKey, client *http.Client,
	now func() time.Time, mayAccept func() bool) {
	for {
		if ctx.Err() != nil || mayAccept == nil || !mayAccept() {
			return
		}
		worked, err := pollOnce(ctx, workerConfig, privateKey, client, now())
		if err != nil {
			log.Printf("homeos-worker: job polling or completion failed; will retry")
			return
		}
		if !worked || ctx.Err() != nil {
			return
		}
	}
}

func sendHeartbeat(ctx context.Context, workerConfig config, privateKey ed25519.PrivateKey, client *http.Client, issuedAt time.Time) error {
	target := "/api/v1/worker/" + workerConfig.WorkerID + "/heartbeat"
	request, err := signedRequest(ctx, http.MethodPost, target, nil, privateKey, issuedAt)
	if err != nil {
		return err
	}
	request.URL, err = url.Parse(workerConfig.Coordinator + target)
	if err != nil {
		return errors.New("coordinator URL is invalid")
	}
	request.Host = request.URL.Host
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("send heartbeat: %w", err)
	}
	defer response.Body.Close()
	if _, err := readBounded(response.Body); err != nil {
		return err
	}
	if response.StatusCode != http.StatusNoContent {
		return fmt.Errorf("heartbeat was rejected (HTTP %d)", response.StatusCode)
	}
	return nil
}

func signedRequest(ctx context.Context, method, target string, body []byte, privateKey ed25519.PrivateKey, issuedAt time.Time) (*http.Request, error) {
	requestIDBytes := make([]byte, 24)
	if _, err := rand.Read(requestIDBytes); err != nil {
		return nil, fmt.Errorf("generate request ID: %w", err)
	}
	requestID := base64.RawURLEncoding.EncodeToString(requestIDBytes)
	issuedAt = issuedAt.UTC().Truncate(time.Second)
	payload, err := deviceproof.Payload(method, target, requestID, issuedAt, body)
	if err != nil {
		return nil, fmt.Errorf("create request proof: %w", err)
	}
	request, err := http.NewRequestWithContext(ctx, method, "http://homeos.invalid"+target, strings.NewReader(string(body)))
	if err != nil {
		return nil, err
	}
	request.Header.Set("X-HomeOS-Request-ID", requestID)
	request.Header.Set("X-HomeOS-Timestamp", issuedAt.Format(time.RFC3339))
	request.Header.Set("X-HomeOS-Device-Signature", base64.RawURLEncoding.EncodeToString(ed25519.Sign(privateKey, payload)))
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	return request, nil
}

func validateCoordinator(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 2048 {
		return "", errors.New("coordinator URL is empty or too long")
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" ||
		(parsed.Path != "" && parsed.Path != "/") || parsed.Host == "" {
		return "", errors.New("coordinator must be an origin URL without path, query, credentials, or fragment")
	}
	if parsed.Scheme == "https" {
		return strings.TrimRight(parsed.String(), "/"), nil
	}
	if parsed.Scheme != "http" {
		return "", errors.New("coordinator must use HTTPS")
	}
	host, _, err := net.SplitHostPort(parsed.Host)
	if err != nil {
		host = strings.Trim(parsed.Host, "[]")
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return "", errors.New("plain HTTP is allowed only for a literal loopback address")
	}
	return strings.TrimRight(parsed.String(), "/"), nil
}

func validWorkerID(value string) bool {
	if len(value) < 1 || len(value) > 64 || !isASCIIAlphaNumeric(value[0]) {
		return false
	}
	for index := 1; index < len(value); index++ {
		char := value[index]
		if !isASCIIAlphaNumeric(char) && char != '.' && char != '_' && char != '-' {
			return false
		}
	}
	return true
}

func isASCIIAlphaNumeric(value byte) bool {
	return value >= 'a' && value <= 'z' || value >= 'A' && value <= 'Z' || value >= '0' && value <= '9'
}

func validatePairingCode(value string) error {
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil || len(decoded) != 32 || base64.RawURLEncoding.EncodeToString(decoded) != value {
		return errors.New("pairing code must be a 32-byte base64url value")
	}
	return nil
}

func readBounded(reader io.Reader) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(reader, maxResponseSize+1))
	if err != nil {
		return nil, fmt.Errorf("read coordinator response: %w", err)
	}
	if len(body) > maxResponseSize {
		return nil, errors.New("coordinator response exceeded its size limit")
	}
	return body, nil
}

func readPairingCode(input io.Reader, inputHandle uintptr) (string, error) {
	restoreEcho, err := disablePairingEcho(inputHandle)
	if err != nil {
		return "", errors.New("could not disable terminal echo while reading the pairing code")
	}
	if restoreEcho != nil {
		defer restoreEcho()
	}
	var line strings.Builder
	buf := make([]byte, 1)
	for line.Len() < 256 {
		n, err := input.Read(buf)
		if n > 0 {
			if buf[0] == '\n' || buf[0] == '\r' {
				break
			}
			line.WriteByte(buf[0])
		}
		if err != nil {
			if errors.Is(err, io.EOF) && line.Len() > 0 {
				break
			}
			return "", errors.New("read pairing code from stdin")
		}
	}
	return strings.TrimSpace(line.String()), nil
}

func wipeBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
