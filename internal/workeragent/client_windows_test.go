//go:build windows

package workeragent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"homeos/internal/auth"
	"homeos/internal/workerjob"
)

func TestWindowsWorkerPairsSignsHeartbeatClaimsAndCompletesFixedJob(t *testing.T) {
	const workerID = "windows-node"
	now := time.Now().UTC().Truncate(time.Second)
	jobs := []struct{ jobType, text string }{
		{workerjob.WordCountType, "windows worker counts words"},
		{workerjob.CSVSummaryType, "name,count\nserver,2\n"},
		{workerjob.JSONSummaryType, `{"worker":{"active":true},"count":2}`},
		{workerjob.LogSummaryType, "ERROR disk full\nINFO recovered\n"},
	}
	var publicKey ed25519.PublicKey
	var encodedPublicKey string
	var claimCount, completionCount int
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request body: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		verify := func() bool {
			t.Helper()
			if _, err := auth.VerifyDeviceProof(encodedPublicKey, r.Method, r.URL.RequestURI(), r.Header.Get("X-HomeOS-Request-ID"),
				r.Header.Get("X-HomeOS-Timestamp"), r.Header.Get("X-HomeOS-Device-Signature"), body, now); err != nil {
				t.Errorf("invalid Windows worker proof for %s: %v", r.URL.Path, err)
				w.WriteHeader(http.StatusUnauthorized)
				return false
			}
			return true
		}

		switch {
		case r.URL.Path == "/api/v1/workers/redeem":
			var request pairRequest
			if err := json.Unmarshal(body, &request); err != nil {
				t.Errorf("decode pairing request: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			wantCapabilities := []string{"cpu.word-count", "data.csv-summary", "data.json-summary", "data.log-summary", "data.markdown-heading-summary"}
			if request.WorkerID != workerID || request.Platform != "windows" || len(request.Capabilities) != len(wantCapabilities) {
				t.Errorf("unexpected Windows pairing identity: %#v", request)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			for i := range wantCapabilities {
				if request.Capabilities[i] != wantCapabilities[i] {
					t.Errorf("capabilities = %#v, want %#v", request.Capabilities, wantCapabilities)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
			}
			decoded, err := base64.RawURLEncoding.Strict().DecodeString(request.PublicKey)
			if err != nil || len(decoded) != ed25519.PublicKeySize {
				t.Errorf("invalid pairing public key: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			publicKey = ed25519.PublicKey(decoded)
			encodedPublicKey = request.PublicKey
			if !verify() {
				return
			}
			w.WriteHeader(http.StatusCreated)

		case r.URL.Path == "/api/v1/worker/"+workerID+"/heartbeat":
			if len(body) != 0 {
				t.Errorf("heartbeat sent a body: %q", body)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if verify() {
				w.WriteHeader(http.StatusNoContent)
			}

		case r.URL.Path == "/api/v1/worker/"+workerID+"/jobs/claim":
			if len(body) != 0 {
				t.Errorf("claim sent a body: %q", body)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if !verify() {
				return
			}
			if claimCount >= len(jobs) {
				t.Errorf("unexpected extra job claim")
				w.WriteHeader(http.StatusNoContent)
				return
			}
			job := jobs[claimCount]
			jobID := fmt.Sprintf("%032x", claimCount+1)
			claimCount++
			_ = json.NewEncoder(w).Encode(claimedWordCountJob{JobID: jobID,
				Type: job.jobType, Text: job.text, Attempt: 1,
				LeaseToken: base64.RawURLEncoding.EncodeToString(make([]byte, 32)), LeaseExpiresAt: now.Add(time.Minute)})

		case strings.HasPrefix(r.URL.Path, "/api/v1/worker/"+workerID+"/jobs/") && strings.HasSuffix(r.URL.Path, "/complete"):
			if !verify() {
				return
			}
			if completionCount >= len(jobs) || r.URL.Path != fmt.Sprintf("/api/v1/worker/%s/jobs/%032x/complete", workerID, completionCount+1) {
				t.Errorf("unexpected completion target: %s", r.URL.Path)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			var completion struct {
				LeaseToken string           `json:"leaseToken"`
				Result     workerjob.Result `json:"result"`
			}
			if err := json.Unmarshal(body, &completion); err != nil {
				t.Errorf("decode completion: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			job := jobs[completionCount]
			want, err := workerjob.Compute(job.jobType, job.text)
			if err != nil || completion.LeaseToken != base64.RawURLEncoding.EncodeToString(make([]byte, 32)) ||
				!sameWorkerJobResult(completion.Result, want) {
				t.Errorf("unexpected completion: %#v, expected result %#v, compute error %v", completion, want, err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			completionCount++
			w.WriteHeader(http.StatusNoContent)

		default:
			t.Errorf("unexpected Windows worker request: %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	stateDir := createPrivateTestDirectory(t)
	code := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	if err := Pair(context.Background(), PairOptions{Coordinator: server.URL, WorkerID: workerID, Label: "Windows test",
		StateDir: stateDir, PairingCode: code, Input: strings.NewReader(code), HTTPClient: server.Client(), Now: func() time.Time { return now }}); err != nil {
		t.Fatalf("Pair() failed: %v", err)
	}
	if len(publicKey) != ed25519.PublicKeySize {
		t.Fatal("pairing did not expose a valid worker identity to the fake coordinator")
	}
	if err := Heartbeat(context.Background(), stateDir, server.Client(), func() time.Time { return now }); err != nil {
		t.Fatalf("Heartbeat() failed: %v", err)
	}
	workerConfig, privateKey, err := loadState(stateDir)
	if err != nil {
		t.Fatalf("loadState() failed: %v", err)
	}
	defer wipeBytes(privateKey)
	for range jobs {
		worked, err := pollOnce(context.Background(), workerConfig, privateKey, server.Client(), now)
		if err != nil || !worked {
			t.Fatalf("pollOnce() = worked %v, error %v", worked, err)
		}
	}
	if claimCount != len(jobs) || completionCount != len(jobs) {
		t.Fatalf("claim/completion counts = %d/%d, want %d/%d", claimCount, completionCount, len(jobs), len(jobs))
	}
}

func sameWorkerJobResult(left, right workerjob.Result) bool {
	leftJSON, leftErr := json.Marshal(left)
	rightJSON, rightErr := json.Marshal(right)
	return leftErr == nil && rightErr == nil && bytes.Equal(leftJSON, rightJSON)
}

func TestWindowsWorkerHTTPClientDisablesProxyAndRedirects(t *testing.T) {
	client := NewHTTPClient()
	transport, ok := client.Transport.(*http.Transport)
	if !ok || transport.Proxy != nil {
		t.Fatal("Windows worker HTTP client enabled environment proxy handling")
	}
	if err := client.CheckRedirect(&http.Request{}, nil); err != http.ErrUseLastResponse {
		t.Fatalf("redirect policy = %v, want %v", err, http.ErrUseLastResponse)
	}
}
