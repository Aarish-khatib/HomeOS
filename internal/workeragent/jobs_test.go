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
	"strings"
	"testing"
	"time"

	"homeos/internal/auth"
	"homeos/internal/store"
	"homeos/internal/workerjob"
)

func TestPollOnceClaimsCountsAndCompletesSignedFixedJob(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	workerConfig := config{Coordinator: "", WorkerID: "word-node"}
	var coordinator *httptest.Server
	coordinator = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		encodedKey := base64.RawURLEncoding.EncodeToString(publicKey)
		switch r.URL.Path {
		case "/api/v1/worker/word-node/jobs/claim":
			body, _ := io.ReadAll(r.Body)
			if len(body) != 0 {
				t.Errorf("claim body = %q", body)
			}
			if _, err := auth.VerifyDeviceProof(encodedKey, r.Method, r.URL.RequestURI(), r.Header.Get("X-HomeOS-Request-ID"),
				r.Header.Get("X-HomeOS-Timestamp"), r.Header.Get("X-HomeOS-Device-Signature"), body, time.Now()); err != nil {
				t.Errorf("claim proof invalid: %v", err)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(claimedWordCountJob{JobID: "0123456789abcdef0123456789abcdef", Type: store.WorkerJobWordCountType,
				Text: "HomeOS worker\nनमस्ते 🌍", Attempt: 1, LeaseToken: base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
				LeaseExpiresAt: time.Now().Add(time.Minute).UTC()})
		case "/api/v1/worker/word-node/jobs/0123456789abcdef0123456789abcdef/complete":
			body, _ := io.ReadAll(r.Body)
			if _, err := auth.VerifyDeviceProof(encodedKey, r.Method, r.URL.RequestURI(), r.Header.Get("X-HomeOS-Request-ID"),
				r.Header.Get("X-HomeOS-Timestamp"), r.Header.Get("X-HomeOS-Device-Signature"), body, time.Now()); err != nil {
				t.Errorf("completion proof invalid: %v", err)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			var completion struct {
				LeaseToken string                `json:"leaseToken"`
				Result     store.WorkerJobResult `json:"result"`
			}
			if err := json.Unmarshal(body, &completion); err != nil || completion.LeaseToken == "" || completion.Result.Words != 4 || completion.Result.Bytes != len("HomeOS worker\nनमस्ते 🌍") {
				t.Errorf("completion = %#v err=%v body=%s", completion, err, body)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected worker path %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer coordinator.Close()
	workerConfig.Coordinator = coordinator.URL

	worked, err := pollOnce(context.Background(), workerConfig, privateKey, coordinator.Client(), time.Now())
	if err != nil || !worked {
		t.Fatalf("pollOnce = %v, %v", worked, err)
	}
}

func TestDecodeClaimedJobRejectsUnsafeOrUnboundedPayload(t *testing.T) {
	now := time.Now().UTC()
	valid := claimedWordCountJob{JobID: "0123456789abcdef0123456789abcdef", Type: store.WorkerJobWordCountType,
		Text: "safe", Attempt: 1, LeaseToken: base64.RawURLEncoding.EncodeToString(make([]byte, 32)), LeaseExpiresAt: now.Add(time.Minute)}
	body, _ := json.Marshal(valid)
	if _, err := decodeClaimedJob(body, now); err != nil {
		t.Fatalf("valid claim rejected: %v", err)
	}
	for name, mutate := range map[string]func(*claimedWordCountJob){
		"oversized text":        func(job *claimedWordCountJob) { job.Text = strings.Repeat("x", store.MaxWorkerJobInputBytes+1) },
		"unsupported operation": func(job *claimedWordCountJob) { job.Type = "shell.exec" },
		"expired lease":         func(job *claimedWordCountJob) { job.LeaseExpiresAt = now.Add(-time.Second) },
		"invalid token":         func(job *claimedWordCountJob) { job.LeaseToken = "short" },
	} {
		t.Run(name, func(t *testing.T) {
			bad := valid
			mutate(&bad)
			encoded, _ := json.Marshal(bad)
			if _, err := decodeClaimedJob(encoded, now); err == nil {
				t.Fatal("unsafe claim was accepted")
			}
		})
	}
}

func TestDecodeClaimedCSVSummaryJobAndRejectsMalformedCSV(t *testing.T) {
	now := time.Now().UTC()
	job := claimedWordCountJob{JobID: "0123456789abcdef0123456789abcdef", Type: store.WorkerJobCSVSummaryType,
		Text: "city,population\nParis,2\nRome,\n", Attempt: 1,
		LeaseToken: base64.RawURLEncoding.EncodeToString(make([]byte, 32)), LeaseExpiresAt: now.Add(time.Minute)}
	body, _ := json.Marshal(job)
	if _, err := decodeClaimedJob(body, now); err != nil {
		t.Fatalf("valid CSV summary claim rejected: %v", err)
	}
	job.Text = "city,population\nParis\n"
	body, _ = json.Marshal(job)
	if _, err := decodeClaimedJob(body, now); err == nil {
		t.Fatal("ragged CSV claim was accepted")
	}
}

func TestDecodeClaimedJSONSummaryRejectsUnknownMalformedAndOversizedClaims(t *testing.T) {
	now := time.Now().UTC()
	job := claimedWordCountJob{JobID: "0123456789abcdef0123456789abcdef", Type: store.WorkerJobJSONSummaryType,
		Text: `{"safe":true}`, Attempt: 1,
		LeaseToken: base64.RawURLEncoding.EncodeToString(make([]byte, 32)), LeaseExpiresAt: now.Add(time.Minute)}
	body, _ := json.Marshal(job)
	if _, err := decodeClaimedJob(body, now); err != nil {
		t.Fatalf("valid JSON summary claim rejected: %v", err)
	}
	unknownField := strings.TrimSuffix(string(body), "}") + `,"extra":true}`
	if _, err := decodeClaimedJob([]byte(unknownField), now); err == nil {
		t.Fatal("JSON summary claim with an unknown field was accepted")
	}
	job.Text = `{"safe":`
	body, _ = json.Marshal(job)
	if _, err := decodeClaimedJob(body, now); err == nil {
		t.Fatal("malformed JSON summary claim was accepted")
	}
	job.Text = strings.Repeat("x", store.MaxWorkerJobInputBytes+1)
	body, _ = json.Marshal(job)
	if _, err := decodeClaimedJob(body, now); err == nil {
		t.Fatal("oversized JSON summary claim was accepted")
	}
}

func TestPollOnceClaimsAndCompletesJSONSummaryWithoutEchoingValues(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	workerConfig := config{WorkerID: "json-node"}
	input := `{"name":"private","items":[1,true,null]}`
	var coordinator *httptest.Server
	coordinator = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		encodedKey := base64.RawURLEncoding.EncodeToString(publicKey)
		body, _ := io.ReadAll(r.Body)
		if _, err := auth.VerifyDeviceProof(encodedKey, r.Method, r.URL.RequestURI(), r.Header.Get("X-HomeOS-Request-ID"),
			r.Header.Get("X-HomeOS-Timestamp"), r.Header.Get("X-HomeOS-Device-Signature"), body, time.Now()); err != nil {
			t.Errorf("worker proof invalid: %v", err)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/v1/worker/json-node/jobs/claim":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(claimedWordCountJob{JobID: "0123456789abcdef0123456789abcdef", Type: workerjob.JSONSummaryType,
				Text: input, Attempt: 1, LeaseToken: base64.RawURLEncoding.EncodeToString(make([]byte, 32)), LeaseExpiresAt: time.Now().Add(time.Minute).UTC()})
		case "/api/v1/worker/json-node/jobs/0123456789abcdef0123456789abcdef/complete":
			var completion struct {
				LeaseToken string                `json:"leaseToken"`
				Result     store.WorkerJobResult `json:"result"`
			}
			if err := json.Unmarshal(body, &completion); err != nil || completion.Result.JSONSummary == nil ||
				completion.Result.JSONSummary.Objects != 1 || completion.Result.JSONSummary.Arrays != 1 ||
				completion.Result.JSONSummary.Strings != 1 || completion.Result.JSONSummary.Numbers != 1 ||
				completion.Result.JSONSummary.Booleans != 1 || completion.Result.JSONSummary.Nulls != 1 ||
				completion.Result.JSONSummary.ObjectKeys != 2 || completion.Result.JSONSummary.MaxDepth != 3 ||
				strings.Contains(string(body), "private") || strings.Contains(string(body), "items") {
				t.Errorf("JSON completion leaked input or had wrong result: %s", body)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected worker path %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer coordinator.Close()
	workerConfig.Coordinator = coordinator.URL
	worked, err := pollOnce(context.Background(), workerConfig, privateKey, coordinator.Client(), time.Now())
	if err != nil || !worked {
		t.Fatalf("pollOnce JSON summary=%v, %v", worked, err)
	}
}

func TestDecodeClaimedLogSummaryRejectsMalformedAndOversizedClaims(t *testing.T) {
	now := time.Now().UTC()
	job := claimedWordCountJob{JobID: "0123456789abcdef0123456789abcdef", Type: store.WorkerJobLogSummaryType,
		Text: "[INFO] ready\nprivate marker", Attempt: 1,
		LeaseToken: base64.RawURLEncoding.EncodeToString(make([]byte, 32)), LeaseExpiresAt: now.Add(time.Minute)}
	body, _ := json.Marshal(job)
	if _, err := decodeClaimedJob(body, now); err != nil {
		t.Fatalf("valid log-summary claim rejected: %v", err)
	}
	job.Text = strings.Repeat("line\n", workerjob.MaxLogSummaryLines) + "x"
	body, _ = json.Marshal(job)
	if _, err := decodeClaimedJob(body, now); err == nil {
		t.Fatal("over-limit log-summary claim was accepted")
	}
	job.Text = "valid"
	body, _ = json.Marshal(job)
	unknownField := strings.TrimSuffix(string(body), "}") + `,"unexpected":true}`
	if _, err := decodeClaimedJob([]byte(unknownField), now); err == nil {
		t.Fatal("log-summary claim with unknown field was accepted")
	}
}

func TestDecodeClaimedMarkdownSummaryRejectsOversizedClaims(t *testing.T) {
	now := time.Now().UTC()
	job := claimedWordCountJob{JobID: "0123456789abcdef0123456789abcdef", Type: store.WorkerJobMarkdownHeadingSummaryType,
		Text: "# heading", Attempt: 1, LeaseToken: base64.RawURLEncoding.EncodeToString(make([]byte, 32)), LeaseExpiresAt: now.Add(time.Minute)}
	body, _ := json.Marshal(job)
	if _, err := decodeClaimedJob(body, now); err != nil {
		t.Fatalf("valid Markdown summary claim rejected: %v", err)
	}
	job.Text = strings.Repeat("#\n", workerjob.MaxMarkdownLines) + "#\n"
	body, _ = json.Marshal(job)
	if _, err := decodeClaimedJob(body, now); err == nil {
		t.Fatal("over-limit Markdown summary claim was accepted")
	}
}

func TestPollOnceClaimsAndCompletesMarkdownSummaryWithoutEchoingInput(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	workerConfig := config{WorkerID: "markdown-node"}
	input := "# visible\n```md\n## private marker\n```\n### visible"
	var coordinator *httptest.Server
	coordinator = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		encodedKey := base64.RawURLEncoding.EncodeToString(publicKey)
		body, _ := io.ReadAll(r.Body)
		if _, err := auth.VerifyDeviceProof(encodedKey, r.Method, r.URL.RequestURI(), r.Header.Get("X-HomeOS-Request-ID"),
			r.Header.Get("X-HomeOS-Timestamp"), r.Header.Get("X-HomeOS-Device-Signature"), body, time.Now()); err != nil {
			t.Errorf("worker proof invalid: %v", err)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/v1/worker/markdown-node/jobs/claim":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(claimedWordCountJob{JobID: "0123456789abcdef0123456789abcdef", Type: workerjob.MarkdownHeadingSummaryType,
				Text: input, Attempt: 1, LeaseToken: base64.RawURLEncoding.EncodeToString(make([]byte, 32)), LeaseExpiresAt: time.Now().Add(time.Minute).UTC()})
		case "/api/v1/worker/markdown-node/jobs/0123456789abcdef0123456789abcdef/complete":
			var completion struct {
				LeaseToken string                `json:"leaseToken"`
				Result     store.WorkerJobResult `json:"result"`
			}
			if err := json.Unmarshal(body, &completion); err != nil || completion.Result.MarkdownSummary == nil ||
				completion.Result.MarkdownSummary.Lines != 5 || completion.Result.MarkdownSummary.Headings != 2 ||
				completion.Result.MarkdownSummary.Level1 != 1 || completion.Result.MarkdownSummary.Level3 != 1 ||
				strings.Contains(string(body), "private marker") || strings.Contains(string(body), "visible") {
				t.Errorf("Markdown summary completion leaked input or had wrong result: %s", body)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected worker path %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer coordinator.Close()
	workerConfig.Coordinator = coordinator.URL
	worked, err := pollOnce(context.Background(), workerConfig, privateKey, coordinator.Client(), time.Now())
	if err != nil || !worked {
		t.Fatalf("pollOnce Markdown summary=%v, %v", worked, err)
	}
}

func TestPollOnceClaimsAndCompletesLogSummaryWithoutEchoingInput(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	workerConfig := config{WorkerID: "log-node"}
	input := "[INFO] service started\nprivate marker\n \t\n[ERROR] failed"
	var coordinator *httptest.Server
	coordinator = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		encodedKey := base64.RawURLEncoding.EncodeToString(publicKey)
		body, _ := io.ReadAll(r.Body)
		if _, err := auth.VerifyDeviceProof(encodedKey, r.Method, r.URL.RequestURI(), r.Header.Get("X-HomeOS-Request-ID"),
			r.Header.Get("X-HomeOS-Timestamp"), r.Header.Get("X-HomeOS-Device-Signature"), body, time.Now()); err != nil {
			t.Errorf("worker proof invalid: %v", err)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/v1/worker/log-node/jobs/claim":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(claimedWordCountJob{JobID: "0123456789abcdef0123456789abcdef", Type: workerjob.LogSummaryType,
				Text: input, Attempt: 1, LeaseToken: base64.RawURLEncoding.EncodeToString(make([]byte, 32)), LeaseExpiresAt: time.Now().Add(time.Minute).UTC()})
		case "/api/v1/worker/log-node/jobs/0123456789abcdef0123456789abcdef/complete":
			var completion struct {
				LeaseToken string                `json:"leaseToken"`
				Result     store.WorkerJobResult `json:"result"`
			}
			if err := json.Unmarshal(body, &completion); err != nil || completion.Result.LogSummary == nil ||
				completion.Result.LogSummary.Lines != 4 || completion.Result.LogSummary.Info != 1 ||
				completion.Result.LogSummary.Error != 1 || completion.Result.LogSummary.BlankLines != 1 ||
				completion.Result.LogSummary.UnclassifiedLines != 1 || completion.Result.Words != 0 ||
				strings.Contains(string(body), "private marker") || strings.Contains(string(body), "service started") {
				t.Errorf("log-summary completion leaked input or had wrong result: %s", body)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected worker path %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer coordinator.Close()
	workerConfig.Coordinator = coordinator.URL
	worked, err := pollOnce(context.Background(), workerConfig, privateKey, coordinator.Client(), time.Now())
	if err != nil || !worked {
		t.Fatalf("pollOnce log summary=%v, %v", worked, err)
	}
}

func TestReadBoundedJobResponseAllowsEscapedUtf8LimitOnly(t *testing.T) {
	maximum := strings.Repeat("x", maxJobResponseSize)
	if _, err := readBoundedLimit(strings.NewReader(maximum), maxJobResponseSize); err != nil {
		t.Fatalf("maximum response rejected: %v", err)
	}
	if _, err := readBoundedLimit(strings.NewReader(maximum+"x"), maxJobResponseSize); err == nil {
		t.Fatal("oversized response accepted")
	}
}
