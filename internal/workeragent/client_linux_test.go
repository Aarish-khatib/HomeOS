//go:build linux

package workeragent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"homeos/internal/auth"
)

func TestPairThenSignedHeartbeat(t *testing.T) {
	var enrolledPublic ed25519.PublicKey
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/workers/redeem":
			body, _ := io.ReadAll(r.Body)
			var input pairRequest
			if err := json.Unmarshal(body, &input); err != nil {
				t.Errorf("decode pairing body: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if input.PairingCode != strings.Repeat("A", 43) || input.Platform != "linux" || len(input.Capabilities) != 5 || input.Capabilities[0] != "cpu.word-count" || input.Capabilities[1] != "data.csv-summary" || input.Capabilities[2] != "data.json-summary" || input.Capabilities[3] != "data.log-summary" || input.Capabilities[4] != "data.markdown-heading-summary" {
				t.Errorf("unexpected pairing payload: %#v", input)
			}
			publicBytes, err := base64.RawURLEncoding.DecodeString(input.PublicKey)
			if err != nil {
				t.Errorf("decode public key: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			enrolledPublic = ed25519.PublicKey(publicBytes)
			if _, err := auth.VerifyDeviceProof(input.PublicKey, r.Method, r.URL.RequestURI(), r.Header.Get("X-HomeOS-Request-ID"),
				r.Header.Get("X-HomeOS-Timestamp"), r.Header.Get("X-HomeOS-Device-Signature"), body, time.Now()); err != nil {
				t.Errorf("pairing proof invalid: %v", err)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusCreated)
		case "/api/v1/worker/node-a/heartbeat":
			body, _ := io.ReadAll(r.Body)
			if len(body) != 0 {
				t.Errorf("heartbeat body was not empty: %q", body)
			}
			if _, err := auth.VerifyDeviceProof(base64.RawURLEncoding.EncodeToString(enrolledPublic), r.Method, r.URL.RequestURI(),
				r.Header.Get("X-HomeOS-Request-ID"), r.Header.Get("X-HomeOS-Timestamp"),
				r.Header.Get("X-HomeOS-Device-Signature"), body, time.Now()); err != nil {
				t.Errorf("heartbeat proof invalid: %v", err)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	stateDir := t.TempDir()
	if err := os.Chmod(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	code := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	if err := Pair(context.Background(), PairOptions{Coordinator: server.URL, WorkerID: "node-a", Label: "Test worker",
		StateDir: stateDir, PairingCode: code, HTTPClient: server.Client()}); err != nil {
		t.Fatalf("Pair() error = %v", err)
	}
	if err := Heartbeat(context.Background(), stateDir, server.Client(), time.Now); err != nil {
		t.Fatalf("Heartbeat() error = %v", err)
	}
}

func TestPairCanRetryRejectedCodeWithSameLocalKey(t *testing.T) {
	var attempts atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if attempts.Add(1) == 1 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusCreated)
	}))
	defer server.Close()
	stateDir := t.TempDir()
	if err := os.Chmod(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	options := PairOptions{Coordinator: server.URL, WorkerID: "X", Label: "Test worker", StateDir: stateDir,
		PairingCode: base64.RawURLEncoding.EncodeToString(make([]byte, 32)), HTTPClient: server.Client()}
	if err := Pair(context.Background(), options); err == nil {
		t.Fatal("first pairing attempt unexpectedly succeeded")
	}
	keyPath := filepath.Join(stateDir, "worker.key")
	keyBefore, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := Pair(context.Background(), options); err != nil {
		t.Fatalf("retry Pair() error = %v", err)
	}
	keyAfter, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(keyBefore) != string(keyAfter) || attempts.Load() != 2 {
		t.Fatal("retry did not reuse the original worker identity")
	}
}

func TestValidateCoordinatorRequiresHTTPSExceptLiteralLoopback(t *testing.T) {
	valid := []string{"https://home.example", "https://home.example/", "http://127.0.0.1:8780", "http://[::1]:8780"}
	for _, input := range valid {
		if _, err := validateCoordinator(input); err != nil {
			t.Errorf("validateCoordinator(%q): %v", input, err)
		}
	}
	invalid := []string{"http://home.example", "http://localhost:8780", "ftp://127.0.0.1", "https://user@home.example",
		"https://home.example/path", "https://home.example/?x=1", "https://home.example/#fragment"}
	for _, input := range invalid {
		if _, err := validateCoordinator(input); err == nil {
			t.Errorf("validateCoordinator(%q) unexpectedly succeeded", input)
		}
	}
}

func TestPairingCodeAndWorkerIDValidation(t *testing.T) {
	code := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	if err := validatePairingCode(code); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{"short", code + "=", strings.Repeat("A", 42)} {
		if err := validatePairingCode(invalid); err == nil {
			t.Errorf("accepted malformed pairing code %q", invalid)
		}
	}
	for _, valid := range []string{"X", "1node", "Node_1"} {
		if !validWorkerID(valid) {
			t.Errorf("rejected coordinator-valid worker ID %q", valid)
		}
	}
	for _, invalid := range []string{"", "bad/id", ".hidden", strings.Repeat("a", 65)} {
		if validWorkerID(invalid) {
			t.Errorf("accepted invalid worker ID %q", invalid)
		}
	}
}

func TestHTTPClientDoesNotFollowRedirectsOrUseProxy(t *testing.T) {
	client := newHTTPClient()
	if client.CheckRedirect == nil {
		t.Fatal("redirect policy is missing")
	}
	if err := client.CheckRedirect(&http.Request{}, nil); err != http.ErrUseLastResponse {
		t.Fatalf("redirect policy error = %v", err)
	}
	transport, ok := client.Transport.(*http.Transport)
	if !ok || transport.Proxy != nil {
		t.Fatal("worker HTTP transport must not use proxies")
	}
}

func TestResponseBodyIsBounded(t *testing.T) {
	if _, err := readBounded(strings.NewReader(strings.Repeat("x", maxResponseSize+1))); err == nil {
		t.Fatal("accepted an oversized response")
	}
	if _, err := readBounded(strings.NewReader(strings.Repeat("x", maxResponseSize))); err != nil {
		t.Fatalf("rejected maximum-sized response: %v", err)
	}
}

func TestRunSendsImmediateHeartbeatAndStopsOnSignal(t *testing.T) {
	stateDir := t.TempDir()
	if err := os.Chmod(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := writePrivateKey(stateDir, privateKey); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var count atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		w.WriteHeader(http.StatusNoContent)
		cancel()
	}))
	defer server.Close()
	if err := writeConfig(stateDir, config{Coordinator: server.URL, WorkerID: "node-a"}); err != nil {
		t.Fatal(err)
	}
	if err := Run(ctx, stateDir, server.Client(), time.Now); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if count.Load() != 1 {
		t.Fatalf("heartbeat count = %d, want one immediate heartbeat", count.Load())
	}
}

func TestPairRejectsInsecureCoordinatorBeforeCreatingState(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Pair(context.Background(), PairOptions{Coordinator: "http://example.com", WorkerID: "node-a", Label: "Worker",
		StateDir: directory, PairingCode: base64.RawURLEncoding.EncodeToString(make([]byte, 32))}); err == nil {
		t.Fatal("pairing accepted an insecure non-loopback coordinator")
	}
	entries, err := os.ReadDir(directory)
	if err != nil || len(entries) != 0 {
		t.Fatalf("insecure pairing created state: entries=%v err=%v", entries, err)
	}
}

func TestSigningUsesFreshRequestIDs(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	first, err := signedRequest(context.Background(), http.MethodPost, "/api/v1/worker/node-a/heartbeat", nil, privateKey, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	second, err := signedRequest(context.Background(), http.MethodPost, "/api/v1/worker/node-a/heartbeat", nil, privateKey, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if first.Header.Get("X-HomeOS-Request-ID") == second.Header.Get("X-HomeOS-Request-ID") {
		t.Fatal("request IDs were reused")
	}
	if _, err := auth.VerifyDeviceProof(base64.RawURLEncoding.EncodeToString(publicKey), http.MethodPost, first.URL.RequestURI(),
		first.Header.Get("X-HomeOS-Request-ID"), first.Header.Get("X-HomeOS-Timestamp"), first.Header.Get("X-HomeOS-Device-Signature"), nil, time.Now()); err != nil {
		t.Fatalf("verify signed heartbeat: %v", err)
	}
}
