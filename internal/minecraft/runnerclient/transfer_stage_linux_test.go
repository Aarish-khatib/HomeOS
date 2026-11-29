package runnerclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	minecraftremote "homeos/internal/minecraft/remote"
)

func newTransferStageTestStore(t *testing.T) (*MinecraftTransferStageStore, string) {
	t.Helper()
	stateDir := newTransferStageStateDir(t)
	transfersDir := filepath.Join(stateDir, transferStageDirectoryName)
	if err := os.Mkdir(transfersDir, 0700); err != nil {
		t.Fatal(err)
	}
	store, err := openMinecraftTransferStageStoreForTest(stateDir)
	if err != nil {
		t.Fatalf("open test store: %v", err)
	}
	return store, stateDir
}

func newTransferStageStateDir(t *testing.T) string {
	t.Helper()
	stateDir, err := os.MkdirTemp("/tmp", "homeos-transfer-stage-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(stateDir, 0700); err != nil {
		_ = os.RemoveAll(stateDir)
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(stateDir) })
	return stateDir
}

func transferStageTestResult(t *testing.T) (*transferDownloadFixture, MinecraftTransferDownloadResult) {
	t.Helper()
	fixture := newTransferDownloadFixture(t)
	result := MinecraftTransferDownloadResult{TransferID: fixture.transferID, Manifest: fixture.manifest,
		Signature: fixture.signature, CiphertextBytes: uint64(len(fixture.ciphertext)),
		CiphertextSHA256: fixture.responseDigest,
		ChunkCount:       (uint64(len(fixture.ciphertext)) + minecraftremote.TransferChunkSize - 1) / minecraftremote.TransferChunkSize}
	if !validTransferDownloadResult(result) {
		t.Fatal("test transfer result is invalid")
	}
	return fixture, result
}

func TestMinecraftTransferStagePublishAndReloadCanonicalReadyRecord(t *testing.T) {
	fixture, result := transferStageTestResult(t)
	store, _ := newTransferStageTestStore(t)
	defer store.Close()
	stage, err := store.Begin(context.Background(), fixture.transferID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stage.File.Write(fixture.ciphertext); err != nil {
		t.Fatal(err)
	}
	record, err := stage.Publish(result, fixture.now)
	if err != nil {
		t.Fatalf("Publish() error = %v", err)
	}
	if record.State != "ready" || record.TransferID != fixture.transferID || record.Manifest != fixture.manifest ||
		record.Signature != fixture.signature || record.CiphertextBytes != result.CiphertextBytes ||
		record.CiphertextSHA256 != result.CiphertextSHA256 || record.ChunkCount != result.ChunkCount {
		t.Fatalf("published record = %#v", record)
	}
	loaded, file, err := stage.LoadReady(fixture.transferID)
	if err != nil {
		t.Fatalf("LoadReady() error = %v", err)
	}
	defer file.Close()
	if loaded.State != "ready" || !sameTransferStageRecord(loaded, record) {
		t.Fatalf("loaded record = %#v", loaded)
	}
	data, err := io.ReadAll(file)
	if err != nil || !bytes.Equal(data, fixture.ciphertext) {
		t.Fatalf("ciphertext read: err=%v bytes=%d", err, len(data))
	}
	clear(data)
	if err := stage.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestMinecraftTransferStageRecordRejectsMalformedFieldsAndNoncanonicalJSON(t *testing.T) {
	fixture, result := transferStageTestResult(t)
	record, err := newTransferStageRecord(result, fixture.now)
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*transferStageRecord){
		"unknown state":            func(value *transferStageRecord) { value.State = "pending" },
		"wrong transfer":           func(value *transferStageRecord) { value.TransferID = strings.Repeat("d", 32) },
		"noncanonical digest":      func(value *transferStageRecord) { value.CiphertextSHA256 = strings.ToUpper(value.CiphertextSHA256) },
		"missing signature":        func(value *transferStageRecord) { value.Signature = "" },
		"wrong chunk count":        func(value *transferStageRecord) { value.ChunkCount++ },
		"future timestamp":         func(value *transferStageRecord) { value.UpdatedAt = time.Date(2201, 1, 1, 0, 0, 0, 0, time.UTC) },
		"local-to-local direction": func(value *transferStageRecord) { value.Manifest.Direction = "remote-to-local" },
		"wrong source":             func(value *transferStageRecord) { value.Manifest.SourceID = "runner-other" },
	} {
		t.Run(name, func(t *testing.T) {
			mutated := record
			mutate(&mutated)
			if validTransferStageRecord(mutated, fixture.transferID) {
				t.Fatal("invalid record was accepted")
			}
		})
	}
	store, stateDir := newTransferStageTestStore(t)
	defer store.Close()
	stage, err := store.Begin(context.Background(), fixture.transferID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stage.File.Write(fixture.ciphertext); err != nil {
		t.Fatal(err)
	}
	if _, err := stage.Publish(result, fixture.now); err != nil {
		t.Fatal(err)
	}
	if err := stage.Close(); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	recordPath := filepath.Join(stateDir, transferStageDirectoryName, fixture.transferID, transferStageRecordName)
	canonical, err := os.ReadFile(recordPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(recordPath, append(canonical, ' '), 0600); err != nil {
		t.Fatal(err)
	}
	clear(canonical)
	store, err = openMinecraftTransferStageStoreForTest(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	stage, err = store.Begin(context.Background(), fixture.transferID)
	if err != nil {
		t.Fatal(err)
	}
	defer stage.Close()
	if _, _, err := stage.LoadReady(fixture.transferID); !errors.Is(err, ErrControlUnavailable) {
		t.Fatal("noncanonical record JSON was accepted")
	}
}

func TestMinecraftTransferStageRejectsUnknownAndUnsafeEntries(t *testing.T) {
	for _, test := range []struct {
		name   string
		create func(string) error
	}{
		{name: "unknown regular file", create: func(path string) error { return os.WriteFile(path, []byte("x"), 0600) }},
		{name: "symlink ciphertext", create: func(path string) error { return os.Symlink("missing", path) }},
		{name: "hardlinked ciphertext", create: func(path string) error {
			if err := os.WriteFile(path, []byte("x"), 0600); err != nil {
				return err
			}
			return os.Link(path, path+"-extra")
		}},
		{name: "fifo partial", create: func(path string) error { return syscall.Mkfifo(path, 0600) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture, _ := transferStageTestResult(t)
			store, stateDir := newTransferStageTestStore(t)
			defer store.Close()
			transferDir := filepath.Join(stateDir, transferStageDirectoryName, fixture.transferID)
			if err := os.Mkdir(transferDir, 0700); err != nil {
				t.Fatal(err)
			}
			entryName := "unexpected"
			if strings.Contains(test.name, "ciphertext") {
				entryName = transferStageCiphertext
			}
			if strings.Contains(test.name, "partial") {
				entryName = ".ciphertext-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.part"
			}
			if err := test.create(filepath.Join(transferDir, entryName)); err != nil {
				t.Fatal(err)
			}
			stage, err := store.Begin(context.Background(), fixture.transferID)
			if err == nil {
				_ = stage.Close()
				t.Fatal("unsafe directory entry was accepted")
			}
		})
	}
}

func TestMinecraftTransferStageAdoptsOnlyMatchingCrashArtifact(t *testing.T) {
	fixture, result := transferStageTestResult(t)
	store, stateDir := newTransferStageTestStore(t)
	stage, err := store.Begin(context.Background(), fixture.transferID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stage.File.Write(fixture.ciphertext); err != nil {
		t.Fatal(err)
	}
	if err := stage.File.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := unix.Renameat2(stage.dirFD, stage.fileName, stage.dirFD, transferStageCiphertext, unix.RENAME_NOREPLACE); err != nil {
		t.Fatal(err)
	}
	stage.fileName = ""
	if err := stage.syncDir("test-crash-artifact"); err != nil {
		t.Fatal(err)
	}
	if err := stage.Close(); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = openMinecraftTransferStageStoreForTest(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	stage, err = store.Begin(context.Background(), fixture.transferID)
	if err != nil {
		t.Fatal(err)
	}
	defer stage.Close()
	if _, err := stage.AdoptExisting(result, fixture.now); err != nil {
		t.Fatalf("matching artifact adoption failed: %v", err)
	}
	if _, _, err := stage.LoadReady(fixture.transferID); err != nil {
		t.Fatalf("adopted artifact is not ready: %v", err)
	}
}

func TestMinecraftTransferStageFailurePointsNeverAcknowledge(t *testing.T) {
	for _, failurePoint := range []string{"partial-write", "ciphertext-sync", "ciphertext-rename", "dir-sync-ciphertext",
		"record-write", "record-sync", "record-rename", "dir-sync-record"} {
		t.Run(failurePoint, func(t *testing.T) {
			fixture, result := transferStageTestResult(t)
			store, stateDir := newTransferStageTestStore(t)
			store.fail = func(point string) error {
				if point == failurePoint {
					return errors.New("injected sync failure")
				}
				return nil
			}
			stage, err := store.Begin(context.Background(), fixture.transferID)
			if err != nil {
				t.Fatal(err)
			}
			if failurePoint == "partial-write" {
				_, err = stage.downloadWriter().Write(fixture.ciphertext[:64])
				if err == nil {
					t.Fatal("injected partial write unexpectedly succeeded")
				}
			} else {
				if _, err := stage.File.Write(fixture.ciphertext); err != nil {
					t.Fatal(err)
				}
				if _, err := stage.Publish(result, fixture.now); err == nil {
					t.Fatal("injected publish failure unexpectedly succeeded")
				}
			}
			_ = stage.Close()
			_ = store.Close()
			transferDir := filepath.Join(stateDir, transferStageDirectoryName, fixture.transferID)
			recordPath := filepath.Join(transferDir, transferStageRecordName)
			if data, readErr := os.ReadFile(recordPath); readErr == nil {
				var record transferStageRecord
				if json.Unmarshal(data, &record) != nil || record.State != "ready" {
					t.Fatalf("failure left invalid or acknowledged record: %s", data)
				}
			} else if !errors.Is(readErr, os.ErrNotExist) {
				t.Fatal(readErr)
			}
			entries, err := os.ReadDir(transferDir)
			if err != nil {
				t.Fatal(err)
			}
			for _, entry := range entries {
				if transferStagePartPattern.MatchString(entry.Name()) {
					t.Fatalf("known partial file survived failed operation: %s", entry.Name())
				}
			}
		})
	}
}

func TestMinecraftTransferStageLockIsContextBoundAndExclusive(t *testing.T) {
	fixture, _ := transferStageTestResult(t)
	storeOne, stateDir := newTransferStageTestStore(t)
	defer storeOne.Close()
	stage, err := storeOne.Begin(context.Background(), fixture.transferID)
	if err != nil {
		t.Fatal(err)
	}
	defer stage.Close()
	storeTwo, err := openMinecraftTransferStageStoreForTest(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer storeTwo.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	if _, err := storeTwo.Begin(ctx, fixture.transferID); !errors.Is(err, ErrControlUnavailable) {
		t.Fatalf("contended Begin() error = %v", err)
	}
}

func TestMinecraftTransferStageQuotaRejectsNewBytesAndObjectWithoutDeletingData(t *testing.T) {
	const existingID = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	const newID = "dddddddddddddddddddddddddddddddd"
	store, stateDir := newTransferStageTestStore(t)
	stage, err := store.Begin(context.Background(), existingID)
	if err != nil {
		t.Fatal(err)
	}
	if err := stage.Close(); err != nil {
		t.Fatal(err)
	}
	existingArtifact := filepath.Join(stateDir, transferStageDirectoryName, existingID, transferStageCiphertext)
	if err := os.WriteFile(existingArtifact, bytes.Repeat([]byte{'x'}, 60), 0600); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = openMinecraftTransferStageStoreForTest(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	store.maxBytes = 100
	store.maxObjectBytes = 80
	store.maxObjects = 2
	if _, err := store.Begin(context.Background(), newID); !errors.Is(err, ErrControlUnavailable) {
		t.Fatalf("new transfer beyond aggregate ciphertext quota error = %v", err)
	}
	if data, err := os.ReadFile(existingArtifact); err != nil || len(data) != 60 {
		t.Fatalf("quota rejection changed acknowledged ciphertext: bytes=%d err=%v", len(data), err)
	}
	_ = store.Close()

	store, err = openMinecraftTransferStageStoreForTest(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	store.maxBytes = 1_000
	store.maxObjectBytes = 80
	store.maxObjects = 1
	if _, err := store.Begin(context.Background(), newID); !errors.Is(err, ErrControlUnavailable) {
		t.Fatalf("new transfer beyond object quota error = %v", err)
	}
	if data, err := os.ReadFile(existingArtifact); err != nil || len(data) != 60 {
		t.Fatalf("object-quota rejection changed acknowledged ciphertext: bytes=%d err=%v", len(data), err)
	}
	_ = store.Close()
}

func TestMinecraftTransferCompletionSignsExactBodyAndRejectsBadResponses(t *testing.T) {
	for _, test := range []struct {
		name        string
		status      int
		cache       string
		contentType string
		nosniff     string
		encoding    string
		body        string
	}{
		{name: "wrong status", status: http.StatusAccepted, cache: "private, no-store", contentType: "application/json; charset=utf-8", nosniff: "nosniff", body: `{"transferId":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","state":"downloaded","replayed":false}`},
		{name: "missing replay flag", status: http.StatusOK, cache: "private, no-store", contentType: "application/json; charset=utf-8", nosniff: "nosniff", body: `{"transferId":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","state":"downloaded"}`},
		{name: "wrong transfer", status: http.StatusOK, cache: "private, no-store", contentType: "application/json; charset=utf-8", nosniff: "nosniff", body: `{"transferId":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","state":"downloaded","replayed":false}`},
		{name: "wrong state", status: http.StatusOK, cache: "private, no-store", contentType: "application/json; charset=utf-8", nosniff: "nosniff", body: `{"transferId":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","state":"active","replayed":false}`},
		{name: "unknown response field", status: http.StatusOK, cache: "private, no-store", contentType: "application/json; charset=utf-8", nosniff: "nosniff", body: `{"transferId":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","state":"downloaded","replayed":false,"extra":true}`},
		{name: "missing nosniff", status: http.StatusOK, cache: "private, no-store", contentType: "application/json; charset=utf-8", nosniff: "", body: `{"transferId":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","state":"downloaded","replayed":false}`},
		{name: "wrong content type", status: http.StatusOK, cache: "private, no-store", contentType: "application/json", nosniff: "nosniff", body: `{"transferId":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","state":"downloaded","replayed":false}`},
		{name: "compressed response", status: http.StatusOK, cache: "private, no-store", contentType: "application/json; charset=utf-8", nosniff: "nosniff", encoding: "gzip", body: `{"transferId":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","state":"downloaded","replayed":false}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture, result := transferStageTestResult(t)
			record, err := newTransferStageRecord(result, fixture.now)
			if err != nil {
				t.Fatal(err)
			}
			options := transferCompletionTestOptions{status: test.status, cache: test.cache, contentType: test.contentType,
				nosniff: test.nosniff, encoding: test.encoding, body: test.body}
			client := newTransferCompletionTestClient(t, fixture, &options)
			defer client.Close()
			if err := client.AcknowledgeMinecraftTransferDownload(context.Background(), record); !errors.Is(err, ErrControlUnavailable) {
				t.Fatalf("acknowledgement error = %v", err)
			}
		})
	}
}

type transferCompletionTestOptions struct {
	status      int
	cache       string
	contentType string
	nosniff     string
	encoding    string
	body        string
	dropFirst   bool
	requests    []string
	mu          sync.Mutex
	commits     int
}

func newTransferCompletionTestClient(t *testing.T, fixture *transferDownloadFixture,
	options *transferCompletionTestOptions) *ControlClient {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/minecraft/runner/runner-test/transfers/{transferID}/complete", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 1025))
		verifyErr := verifySignedTestRequest(r, body, fixture.runnerPublic, fixture.now)
		if err != nil || len(body) > 1024 || r.URL.RawQuery != "" || r.URL.ForceQuery ||
			r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Accept-Encoding") != "identity" || verifyErr != nil {
			t.Errorf("completion precondition failed: readErr=%v bytes=%d method=%q path=%q query=%q forceQuery=%t contentType=%q acceptEncoding=%q signatureError=%v",
				err, len(body), r.Method, r.URL.EscapedPath(), r.URL.RawQuery, r.URL.ForceQuery,
				r.Header.Get("Content-Type"), r.Header.Get("Accept-Encoding"), verifyErr)
			http.Error(w, "invalid signed completion", http.StatusBadRequest)
			return
		}
		var input struct {
			CiphertextBytes  uint64 `json:"ciphertextBytes"`
			CiphertextSHA256 string `json:"ciphertextSha256"`
		}
		if json.Unmarshal(body, &input) != nil || input.CiphertextBytes != uint64(len(fixture.ciphertext)) ||
			input.CiphertextSHA256 != fixture.responseDigest || r.PathValue("transferID") != fixture.transferID {
			http.Error(w, "wrong completion body", http.StatusBadRequest)
			return
		}
		requestID := r.Header.Get("X-HomeOS-Request-ID")
		options.mu.Lock()
		options.requests = append(options.requests, requestID)
		options.commits++
		commitCount := options.commits
		options.mu.Unlock()
		if options.dropFirst && commitCount == 1 {
			hijacker, ok := w.(http.Hijacker)
			if !ok {
				t.Error("test server does not support hijacking")
				return
			}
			connection, _, err := hijacker.Hijack()
			if err == nil {
				_ = connection.Close()
			}
			return
		}
		cache := options.cache
		if cache == "" && options.status == 0 {
			cache = "private, no-store"
		}
		contentType := options.contentType
		if contentType == "" && options.status == 0 {
			contentType = "application/json; charset=utf-8"
		}
		nosniff := options.nosniff
		if nosniff == "" && options.status == 0 {
			nosniff = "nosniff"
		}
		if cache != "" {
			w.Header().Set("Cache-Control", cache)
		}
		if contentType != "" {
			w.Header().Set("Content-Type", contentType)
		}
		if nosniff != "" {
			w.Header().Set("X-Content-Type-Options", nosniff)
		}
		if options.encoding != "" {
			w.Header().Set("Content-Encoding", options.encoding)
		}
		status := options.status
		if status == 0 {
			status = http.StatusOK
		}
		w.WriteHeader(status)
		response := options.body
		if response == "" {
			encoded, err := json.Marshal(struct {
				TransferID string `json:"transferId"`
				State      string `json:"state"`
				Replayed   bool   `json:"replayed"`
			}{TransferID: fixture.transferID, State: "downloaded"})
			if err != nil {
				t.Errorf("marshal completion response: %v", err)
				return
			}
			response = string(encoded)
		}
		_, _ = io.WriteString(w, response)
	})
	server := httptest.NewTLSServer(mux)
	t.Cleanup(server.Close)
	identity := fixture.identity
	identity.Origin = server.URL
	client, err := newTestTransferControlClient(t, identity, fixture.runnerPrivate, server, fixture.now)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func TestMinecraftTransferCompletionRetriesAfterLostResponseWithFreshRequestID(t *testing.T) {
	fixture, result := transferStageTestResult(t)
	record, err := newTransferStageRecord(result, fixture.now)
	if err != nil {
		t.Fatal(err)
	}
	options := transferCompletionTestOptions{dropFirst: true}
	client := newTransferCompletionTestClient(t, fixture, &options)
	defer client.Close()
	if err := client.AcknowledgeMinecraftTransferDownload(context.Background(), record); !errors.Is(err, ErrControlUnavailable) {
		t.Fatalf("first acknowledgement = %v, want transport failure", err)
	}
	if err := client.acknowledgeMinecraftTransferDownloadDetailed(context.Background(), record); err != nil {
		t.Fatalf("exact replay acknowledgement = %v commits=%d", err, options.commits)
	}
	options.mu.Lock()
	defer options.mu.Unlock()
	if options.commits != 2 || len(options.requests) != 2 || options.requests[0] == options.requests[1] {
		t.Fatalf("completion replay IDs=%v commits=%d", options.requests, options.commits)
	}
}

func TestMinecraftTransferStageAcknowledgesOnlyAfterDurablePublishAndReusesReady(t *testing.T) {
	fixture, _ := transferStageTestResult(t)
	stateDir := newTransferStageStateDir(t)
	if err := os.Mkdir(filepath.Join(stateDir, transferStageDirectoryName), 0700); err != nil {
		t.Fatal(err)
	}
	options := transferCompletionTestOptions{}
	server := newTransferStageProtocolServer(t, fixture, &options)
	identity := fixture.identity
	identity.Origin = server.URL
	client, err := newTestTransferControlClient(t, identity, fixture.runnerPrivate, server, fixture.now)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	opener := func(path string) (*MinecraftTransferStageStore, error) {
		return openMinecraftTransferStageStoreForTest(path)
	}
	if _, reused, err := client.stageMinecraftTransfer(context.Background(), stateDir, fixture.transferID, opener); err != nil || reused {
		store, openErr := openMinecraftTransferStageStoreForTest(stateDir)
		if openErr == nil {
			stage, beginErr := store.Begin(context.Background(), fixture.transferID)
			if beginErr == nil {
				record, file, loadErr := stage.LoadReady(fixture.transferID)
				if file != nil {
					_ = file.Close()
				}
				pinValid := client.validateTransferStageRecord(record, fixture.transferID)
				_ = stage.Close()
				_ = store.Close()
				t.Fatalf("first stage: reused=%v err=%v commits=%d readyRecord=%#v loadErr=%v pinValid=%v", reused, err,
					options.commits, record, loadErr, pinValid)
			}
			_ = store.Close()
		}
		t.Fatalf("first stage: reused=%v err=%v commits=%d openErr=%v", reused, err, options.commits, openErr)
	}
	if options.commits != 1 {
		t.Fatalf("completion requests = %d", options.commits)
	}
	if _, reused, err := client.stageMinecraftTransfer(context.Background(), stateDir, fixture.transferID, opener); err != nil || !reused {
		t.Fatalf("acknowledged replay: reused=%v err=%v", reused, err)
	}
	if options.commits != 1 {
		t.Fatalf("acknowledged transfer sent another request: %d", options.commits)
	}
}

func TestMinecraftTransferStageAckTimeoutKeepsReadyObjectForRetry(t *testing.T) {
	fixture, _ := transferStageTestResult(t)
	stateDir := newTransferStageStateDir(t)
	if err := os.Mkdir(filepath.Join(stateDir, transferStageDirectoryName), 0700); err != nil {
		t.Fatal(err)
	}
	options := transferCompletionTestOptions{dropFirst: true}
	server := newTransferStageProtocolServer(t, fixture, &options)
	identity := fixture.identity
	identity.Origin = server.URL
	client, err := newTestTransferControlClient(t, identity, fixture.runnerPrivate, server, fixture.now)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	opener := func(path string) (*MinecraftTransferStageStore, error) {
		return openMinecraftTransferStageStoreForTest(path)
	}
	if _, _, err := client.stageMinecraftTransfer(context.Background(), stateDir, fixture.transferID, opener); !errors.Is(err, ErrControlUnavailable) {
		t.Fatalf("lost response stage error = %v", err)
	}
	transferDir := filepath.Join(stateDir, transferStageDirectoryName, fixture.transferID)
	store, err := openMinecraftTransferStageStoreForTest(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	stage, err := store.Begin(context.Background(), fixture.transferID)
	if err != nil {
		t.Fatal(err)
	}
	record, file, err := stage.LoadReady(fixture.transferID)
	if err != nil || record.State != "ready" || file == nil {
		t.Fatalf("ready record after uncertain ack: state=%s file=%v err=%v completionRequests=%d", record.State, file, err, options.commits)
	}
	_ = file.Close()
	_ = stage.Close()
	_ = store.Close()
	if _, reused, err := client.stageMinecraftTransfer(context.Background(), stateDir, fixture.transferID, opener); err != nil || !reused {
		t.Fatalf("retry stage: reused=%v err=%v", reused, err)
	}
	if options.commits != 2 {
		t.Fatalf("completion commits = %d", options.commits)
	}
	artifact, err := os.ReadFile(filepath.Join(transferDir, transferStageCiphertext))
	if err != nil || sha256Digest(artifact) != fixture.responseDigest {
		t.Fatalf("ciphertext was not retained after ack: err=%v", err)
	}
	clear(artifact)
}

func newTransferStageProtocolServer(t *testing.T, fixture *transferDownloadFixture,
	completion *transferCompletionTestOptions) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/minecraft/runner/runner-test/transfers/{transferID}/manifest", func(w http.ResponseWriter, r *http.Request) {
		if !validTransferDownloadTestRequest(fixture, r, minecraftTransferManifestContentType) {
			t.Errorf("signed manifest request rejected: method=%s path=%s query=%q", r.Method, r.URL.EscapedPath(), r.URL.RawQuery)
			http.Error(w, "invalid signed manifest", http.StatusBadRequest)
			return
		}
		body, err := json.Marshal(minecraftTransferManifestResponse{TransferID: fixture.transferID, Manifest: fixture.manifest,
			Signature: fixture.signature, CiphertextBytes: uint64(len(fixture.ciphertext)),
			CiphertextSHA256: fixture.responseDigest,
			ChunkCount:       (uint64(len(fixture.ciphertext)) + minecraftremote.TransferChunkSize - 1) / minecraftremote.TransferChunkSize})
		if err != nil {
			t.Fatal(err)
		}
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("Content-Type", minecraftTransferManifestResponseContentType)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		_, _ = w.Write(body)
	})
	mux.HandleFunc("GET /api/v1/minecraft/runner/runner-test/transfers/{transferID}/chunks/{index}", func(w http.ResponseWriter, r *http.Request) {
		if !validTransferDownloadTestRequest(fixture, r, minecraftTransferChunkContentType) {
			t.Errorf("signed chunk request rejected: method=%s path=%s query=%q", r.Method, r.URL.EscapedPath(), r.URL.RawQuery)
			http.Error(w, "invalid signed chunk", http.StatusBadRequest)
			return
		}
		index, err := strconv.ParseUint(r.PathValue("index"), 10, 32)
		if err != nil {
			http.Error(w, "invalid chunk index", http.StatusBadRequest)
			return
		}
		frame := transferDownloadFrame(t, fixture, transferDownloadTestOptions{}, index)
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("Content-Type", minecraftTransferChunkContentType)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Length", strconv.Itoa(len(frame)))
		_, _ = w.Write(frame)
	})
	mux.HandleFunc("POST /api/v1/minecraft/runner/runner-test/transfers/{transferID}/complete", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 1025))
		if err != nil || len(body) > 1024 || verifySignedTestRequest(r, body, fixture.runnerPublic, fixture.now) != nil {
			t.Errorf("signed completion request rejected: readErr=%v bodyBytes=%d method=%s path=%s contentType=%q encoding=%q",
				err, len(body), r.Method, r.URL.EscapedPath(), r.Header.Get("Content-Type"), r.Header.Get("Content-Encoding"))
			http.Error(w, "invalid signed completion", http.StatusBadRequest)
			return
		}
		completion.mu.Lock()
		completion.commits++
		count := completion.commits
		completion.mu.Unlock()
		if completion.dropFirst && count == 1 {
			hijacker, _ := w.(http.Hijacker)
			connection, _, hijackErr := hijacker.Hijack()
			if hijackErr == nil {
				_ = connection.Close()
			}
			return
		}
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		response, err := json.Marshal(struct {
			TransferID string `json:"transferId"`
			State      string `json:"state"`
			Replayed   bool   `json:"replayed"`
		}{TransferID: fixture.transferID, State: "downloaded", Replayed: count > 1})
		if err != nil {
			t.Errorf("marshal completion response: %v", err)
			return
		}
		_, _ = w.Write(response)
	})
	server := httptest.NewTLSServer(mux)
	t.Cleanup(server.Close)
	return server
}

func sha256Digest(data []byte) string {
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}
