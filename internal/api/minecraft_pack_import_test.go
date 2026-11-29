package api

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"homeos/internal/auth"
	"homeos/internal/minecraft/packstore"
	"homeos/internal/minecraft/profile"
	"homeos/internal/store"
)

func TestMinecraftPackUploadPagingSelectionAndReplay(t *testing.T) {
	server, repository, ownerKey, codec, worker, _ := newMinecraftPackAPITest(t)
	defer repository.Close()
	archive := minecraftPackTestArchive(t, map[string]string{"minecraft": "1.21.1"}, true)
	upload := postMinecraftPack(t, server, codec, ownerKey, worker.ID, archive, "pack-upload-idempotency-001", "pack-upload-request-001")
	if upload.Code != http.StatusAccepted {
		t.Fatalf("upload status=%d body=%s", upload.Code, upload.Body.String())
	}
	var first struct {
		UploadID   string `json:"uploadId"`
		ArchiveSHA string `json:"archiveSha256"`
		ReportID   string `json:"reportId"`
		ReportSHA  string `json:"reportSha256"`
	}
	if err := json.Unmarshal(upload.Body.Bytes(), &first); err != nil || first.UploadID == "" || first.ReportID != first.UploadID || first.ReportSHA == "" {
		t.Fatalf("upload response=%s err=%v", upload.Body.String(), err)
	}
	replay := postMinecraftPack(t, server, codec, ownerKey, worker.ID, archive, "pack-upload-idempotency-001", "pack-upload-request-002")
	var replayed struct {
		UploadID string `json:"uploadId"`
	}
	if replay.Code != http.StatusOK || json.Unmarshal(replay.Body.Bytes(), &replayed) != nil || replayed.UploadID != first.UploadID {
		t.Fatalf("upload replay status=%d body=%s", replay.Code, replay.Body.String())
	}

	pageTarget := fmt.Sprintf("/api/v1/workers/%s/minecraft-pack-uploads/%s/report?fileOffset=1&fileLimit=1&overrideOffset=0&overrideLimit=1", worker.ID, first.UploadID)
	pageRequest := signedAPIRequest(t, codec, ownerKey, http.MethodGet, pageTarget, nil, false, "pack-report-page-request-001")
	pageResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(pageResponse, pageRequest)
	var page struct {
		Files []struct {
			Path string `json:"path"`
		} `json:"files"`
		Overrides []struct {
			Path string `json:"path"`
		} `json:"overrides"`
		FileOffset     int `json:"fileOffset"`
		OverrideOffset int `json:"overrideOffset"`
	}
	if pageResponse.Code != http.StatusOK || json.Unmarshal(pageResponse.Body.Bytes(), &page) != nil || len(page.Files) != 1 ||
		page.Files[0].Path != "mods/optional.jar" || page.FileOffset != 1 || len(page.Overrides) != 1 ||
		page.Overrides[0].Path != "config/options.txt" || page.OverrideOffset != 0 {
		t.Fatalf("paged report status=%d body=%s", pageResponse.Code, pageResponse.Body.String())
	}

	selectionPath := fmt.Sprintf("/api/v1/workers/%s/minecraft-pack-uploads/%s/selections", worker.ID, first.UploadID)
	invalidBody, _ := json.Marshal(minecraftPackSelectionRequest{ReportID: first.ReportID, ReportSHA256: first.ReportSHA,
		SelectedOptionalPaths: []string{"mods/not-optional.jar"}})
	invalidRequest := signedAPIRequest(t, codec, ownerKey, http.MethodPost, selectionPath, invalidBody, true,
		"pack-selection-invalid-request-001", "pack-selection-idempotency-001")
	invalidResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(invalidResponse, invalidRequest)
	if invalidResponse.Code != http.StatusBadRequest {
		t.Fatalf("invalid optional selection status=%d body=%s", invalidResponse.Code, invalidResponse.Body.String())
	}
	validBody, _ := json.Marshal(minecraftPackSelectionRequest{ReportID: first.ReportID, ReportSHA256: first.ReportSHA,
		SelectedOptionalPaths: []string{"mods/optional.jar"}})
	selection := signedAPIRequest(t, codec, ownerKey, http.MethodPost, selectionPath, validBody, true,
		"pack-selection-valid-request-001", "pack-selection-idempotency-001")
	selectionResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(selectionResponse, selection)
	var firstSelection struct {
		SelectionID string `json:"selectionId"`
	}
	if selectionResponse.Code != http.StatusCreated || json.Unmarshal(selectionResponse.Body.Bytes(), &firstSelection) != nil || firstSelection.SelectionID == "" {
		t.Fatalf("selection status=%d body=%s", selectionResponse.Code, selectionResponse.Body.String())
	}
	selectionReplay := signedAPIRequest(t, codec, ownerKey, http.MethodPost, selectionPath, validBody, true,
		"pack-selection-replay-request-001", "pack-selection-idempotency-001")
	replayResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(replayResponse, selectionReplay)
	var replaySelection struct {
		SelectionID string `json:"selectionId"`
	}
	if replayResponse.Code != http.StatusOK || json.Unmarshal(replayResponse.Body.Bytes(), &replaySelection) != nil || replaySelection.SelectionID != firstSelection.SelectionID {
		t.Fatalf("selection replay status=%d body=%s", replayResponse.Code, replayResponse.Body.String())
	}
}

func TestMinecraftPackImportCoordinatorToLinuxDesktopAgentEndToEnd(t *testing.T) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		t.Skip("end-to-end desktop import requires the Linux x86-64 native filesystem adapter")
	}
	clientEngine, err := filepath.Abs(filepath.Join("..", "..", "minecraft", "client-engine"))
	if err != nil {
		t.Fatal(err)
	}
	nodeBinary, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node.js runtime is unavailable")
	}
	nodeVersion, err := exec.Command(nodeBinary, "-p", "process.versions.node").Output()
	if err != nil {
		t.Skip("Node.js runtime could not report its version")
	}
	nodeMajor, err := strconv.Atoi(strings.SplitN(strings.TrimSpace(string(nodeVersion)), ".", 2)[0])
	if err != nil || nodeMajor < 20 {
		t.Skip("client-engine end-to-end test requires Node.js 20 or newer")
	}
	if _, err := os.Stat(filepath.Join(clientEngine, "node_modules", ".bin", "tsx")); err != nil {
		t.Skip("client-engine dependencies are unavailable")
	}
	if _, err := os.Stat(filepath.Join(clientEngine, "node_modules", "tsx", "dist", "cli.mjs")); err != nil {
		t.Skip("the tsx package files are unavailable in this environment")
	}
	linuxNodeModules := filepath.Join(clientEngine, "native", "linux-test-deps", "node_modules")
	linuxESBuild := filepath.Join(linuxNodeModules, "@esbuild", "linux-x64", "bin", "esbuild")
	if _, err := os.Stat(linuxESBuild); err != nil {
		t.Skip("Linux client-engine test dependencies are unavailable")
	}
	server, repository, ownerKey, codec, worker, workerKey := newMinecraftPackAPITest(t)
	defer repository.Close()
	profileRoot := filepath.Join(t.TempDir(), "profile-metadata")
	profiles, err := profile.Open(profileRoot)
	if err != nil {
		t.Fatal(err)
	}
	server.minecraftProfiles = profiles
	var requestsMu sync.Mutex
	var requests []string
	coordinator := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capture := &minecraftPackE2EResponseWriter{ResponseWriter: w}
		var requestSummary string
		if strings.HasSuffix(r.URL.Path, "/complete") {
			body, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(body))
			var completion struct {
				Result json.RawMessage `json:"result"`
			}
			if json.Unmarshal(body, &completion) == nil {
				requestSummary = "result=" + string(completion.Result)
			}
		}
		server.Handler().ServeHTTP(capture, r)
		requestsMu.Lock()
		responseSummary := strings.TrimSpace(string(capture.body))
		if strings.HasSuffix(r.URL.Path, "/minecraft-jobs/claim") {
			responseSummary = "[claim response omitted]"
		} else if strings.HasPrefix(r.Header.Get("Content-Type"), "application/octet-stream") || strings.HasSuffix(r.URL.Path, "/modrinth/archive") {
			responseSummary = "[archive bytes omitted]"
		}
		requests = append(requests, fmt.Sprintf("%s %s %d %s %s", r.Method, r.URL.Path, capture.status, requestSummary, responseSummary))
		requestsMu.Unlock()
	}))
	defer coordinator.Close()

	archive := minecraftPackEmptyVanillaTestArchive(t)
	uploadResponse := postMinecraftPack(t, server, codec, ownerKey, worker.ID, archive,
		"pack-e2e-upload-idempotency-001", "pack-e2e-upload-request-001")
	var upload struct {
		UploadID  string `json:"uploadId"`
		ReportID  string `json:"reportId"`
		ReportSHA string `json:"reportSha256"`
	}
	if uploadResponse.Code != http.StatusAccepted || json.Unmarshal(uploadResponse.Body.Bytes(), &upload) != nil || upload.UploadID == "" {
		t.Fatalf("upload status=%d body=%s", uploadResponse.Code, uploadResponse.Body.String())
	}
	selectionTarget := fmt.Sprintf("/api/v1/workers/%s/minecraft-pack-uploads/%s/selections", worker.ID, upload.UploadID)
	selectionBody, _ := json.Marshal(minecraftPackSelectionRequest{ReportID: upload.ReportID, ReportSHA256: upload.ReportSHA, SelectedOptionalPaths: []string{}})
	selectionRequest := signedAPIRequest(t, codec, ownerKey, http.MethodPost, selectionTarget, selectionBody, true,
		"pack-e2e-selection-request-001", "pack-e2e-selection-idempotency-001")
	selectionResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(selectionResponse, selectionRequest)
	var selection struct {
		SelectionID string `json:"selectionId"`
	}
	if selectionResponse.Code != http.StatusCreated || json.Unmarshal(selectionResponse.Body.Bytes(), &selection) != nil || selection.SelectionID == "" {
		t.Fatalf("selection status=%d body=%s", selectionResponse.Code, selectionResponse.Body.String())
	}
	createBody, _ := json.Marshal(minecraftPackImportRequest{UploadID: upload.UploadID, ReportID: upload.ReportID,
		SelectionID: selection.SelectionID, Name: "E2E Vanilla Pack", Java: profile.Java{MajorVersion: 21, Source: profile.RuntimeSystem},
		Memory: profile.Memory{MinimumMiB: 1024, MaximumMiB: 4096}})
	createRequest := signedAPIRequest(t, codec, ownerKey, http.MethodPost,
		"/api/v1/workers/"+worker.ID+"/minecraft-pack-imports", createBody, true,
		"pack-e2e-create-request-001", "pack-e2e-create-idempotency-001")
	created := httptest.NewRecorder()
	server.Handler().ServeHTTP(created, createRequest)
	var job struct {
		JobID string `json:"jobId"`
		State string `json:"state"`
	}
	if created.Code != http.StatusAccepted || json.Unmarshal(created.Body.Bytes(), &job) != nil || job.JobID == "" || job.State != "queued" {
		t.Fatalf("job create status=%d body=%s", created.Code, created.Body.String())
	}

	privateDER, err := x509.MarshalPKCS8PrivateKey(workerKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "worker-key.pem")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	workerRoot := filepath.Join(t.TempDir(), "worker")
	dataHome := filepath.Join(t.TempDir(), "data")
	for _, dir := range []string{workerRoot, dataHome} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	command := exec.Command(filepath.Join(clientEngine, "node_modules", ".bin", "tsx"), "test/homeos-pack-import-e2e-worker.ts")
	command.Dir = clientEngine
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	command.Env = append(os.Environ(), "HOMEOS_E2E_COORDINATOR="+coordinator.URL, "HOMEOS_E2E_WORKER_ID="+worker.ID,
		"HOMEOS_E2E_PRIVATE_KEY="+keyPath, "HOMEOS_E2E_WORKER_STATE="+filepath.Join(workerRoot, "state"),
		"HOMEOS_E2E_DATA_HOME="+dataHome, "NODE_PATH="+linuxNodeModules, "ESBUILD_BINARY_PATH="+linuxESBuild)
	var output bytes.Buffer
	command.Stdout, command.Stderr = &output, &output
	if err := command.Start(); err != nil {
		t.Fatalf("start paired desktop agent: %v", err)
	}
	processDone := make(chan error, 1)
	processExited := make(chan struct{})
	go func() {
		processDone <- command.Wait()
		close(processExited)
	}()
	defer func() {
		select {
		case <-processExited:
			return
		default:
		}
		if command.Process != nil {
			_ = syscall.Kill(-command.Process.Pid, syscall.SIGKILL)
			<-processExited
		}
	}()

	// This end-to-end path starts tsx and esbuild from the Windows-mounted
	// workspace under WSL; cold filesystem metadata scans can consume most of
	// the former 30-second budget before the first worker poll. Keep the test
	// bounded, but leave enough time for the worker to start and claim the job.
	deadline := time.Now().Add(60 * time.Second)
	var completed store.MinecraftClientJob
	var lookupErr error
	for time.Now().Before(deadline) {
		completed, lookupErr = repository.GetMinecraftClientJob(context.Background(), "user-1", job.JobID)
		if lookupErr == nil && completed.State == "succeeded" {
			break
		}
		if lookupErr == nil && completed.State != "queued" && completed.State != "leased" {
			t.Fatalf("import job ended in %s (error=%s, output=%s)", completed.State, completed.ErrorCode, output.String())
		}
		select {
		case processErr := <-processDone:
			t.Fatalf("desktop agent exited early (%v): %s", processErr, output.String())
		default:
		}
		time.Sleep(50 * time.Millisecond)
	}
	if completed.State != "succeeded" {
		requestsMu.Lock()
		requestSummary := strings.Join(requests, "\n")
		requestsMu.Unlock()
		t.Fatalf("timed out waiting for desktop import; state=%q lookupError=%v requests=%s output=%s", completed.State, lookupErr, requestSummary, output.String())
	}
	instances, err := profiles.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(instances) != 1 || instances[0].Name != "E2E Vanilla Pack" || instances[0].GameVersion != "1.21.1" {
		t.Fatalf("coordinator profile list does not contain exactly the imported pack: %+v", instances)
	}
	published := filepath.Join(dataHome, "homeos", "minecraft", "instances", instances[0].ID)
	if _, err := os.Stat(filepath.Join(published, "profile.json")); err != nil {
		t.Fatalf("published profile metadata missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(published, "game", "versions", "1.21.1", "1.21.1.jar")); err != nil {
		t.Fatalf("mock vanilla client artifact missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(published, "game", "config", "e2e.txt")); err != nil {
		t.Fatalf("published pack override missing: %v", err)
	}
}

type minecraftPackE2EResponseWriter struct {
	http.ResponseWriter
	status int
	body   []byte
}

func (w *minecraftPackE2EResponseWriter) WriteHeader(status int) {
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

func (w *minecraftPackE2EResponseWriter) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	if len(w.body) < 512 {
		remaining := 512 - len(w.body)
		if remaining > len(body) {
			remaining = len(body)
		}
		w.body = append(w.body, body[:remaining]...)
	}
	return w.ResponseWriter.Write(body)
}

func minecraftPackEmptyVanillaTestArchive(t *testing.T) []byte {
	t.Helper()
	var buffer bytes.Buffer
	archive := zip.NewWriter(&buffer)
	index, err := archive.Create("modrinth.index.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := index.Write([]byte(`{"formatVersion":1,"game":"minecraft","versionId":"e2e-pack-v1","name":"E2E Vanilla Pack","files":[],"dependencies":{"minecraft":"1.21.1"}}`)); err != nil {
		t.Fatal(err)
	}
	override, err := archive.Create("overrides/config/e2e.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := override.Write([]byte("homeos e2e\n")); err != nil {
		t.Fatal(err)
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func TestMinecraftPackUploadV3RejectsDigestMismatchAndMalformedArchive(t *testing.T) {
	server, repository, ownerKey, codec, worker, _ := newMinecraftPackAPITest(t)
	defer repository.Close()
	validArchive := minecraftPackTestArchive(t, map[string]string{"minecraft": "1.21.1"}, false)
	actual := sha256.Sum256(validArchive)
	wrongDigest := strings.Repeat("0", 64)
	if hex.EncodeToString(actual[:]) == wrongDigest {
		wrongDigest = strings.Repeat("1", 64)
	}
	digestResponse := postMinecraftPackWithDigest(t, server, codec, ownerKey, worker.ID, validArchive, wrongDigest,
		"pack-digest-mismatch-idem-001", "pack-digest-mismatch-req-001")
	if digestResponse.Code != http.StatusBadRequest || !strings.Contains(digestResponse.Body.String(), "minecraft_pack_digest_mismatch") {
		t.Fatalf("digest mismatch status=%d body=%s", digestResponse.Code, digestResponse.Body.String())
	}
	malformed := []byte("this is not a ZIP archive")
	malformedResponse := postMinecraftPack(t, server, codec, ownerKey, worker.ID, malformed,
		"pack-malformed-upload-idem-01", "pack-malformed-upload-req-001")
	if malformedResponse.Code != http.StatusUnprocessableEntity || !strings.Contains(malformedResponse.Body.String(), "minecraft_pack_invalid") {
		t.Fatalf("malformed archive status=%d body=%s", malformedResponse.Code, malformedResponse.Body.String())
	}
}

func TestMinecraftPackResourcesAreConcealedFromOtherOwner(t *testing.T) {
	server, repository, ownerKey, codec, worker, _ := newMinecraftPackAPITest(t)
	defer repository.Close()
	archive := minecraftPackTestArchive(t, map[string]string{"minecraft": "1.21.1"}, false)
	upload := postMinecraftPack(t, server, codec, ownerKey, worker.ID, archive, "pack-owner-conceal-idem-01", "pack-owner-conceal-up-001")
	if upload.Code != http.StatusAccepted {
		t.Fatalf("upload status=%d body=%s", upload.Code, upload.Body.String())
	}
	var response struct {
		UploadID string `json:"uploadId"`
	}
	if json.Unmarshal(upload.Body.Bytes(), &response) != nil {
		t.Fatal("could not decode upload ID")
	}
	otherKey, _ := addMinecraftPackTestOwner(t, repository)
	request := signedAPIRequestFor(t, codec, otherKey, "user-2", "device-2", http.MethodGet,
		fmt.Sprintf("/api/v1/workers/%s/minecraft-pack-uploads/%s/report", worker.ID, response.UploadID), nil,
		false, "pack-owner-cross-read-001")
	result := httptest.NewRecorder()
	server.Handler().ServeHTTP(result, request)
	if result.Code != http.StatusNotFound || !strings.Contains(result.Body.String(), "minecraft_pack_not_found") {
		t.Fatalf("cross-owner read status=%d body=%s", result.Code, result.Body.String())
	}
}

func TestMinecraftPackImportBindsSelectionAndRejectsUnsupportedLoader(t *testing.T) {
	server, repository, ownerKey, codec, worker, _ := newMinecraftPackAPITest(t)
	defer repository.Close()
	profiles, err := profile.Open(t.TempDir() + "/profiles")
	if err != nil {
		t.Fatal(err)
	}
	server.minecraftProfiles = profiles
	archive := minecraftPackTestArchive(t, map[string]string{"minecraft": "1.21.1", "fabric-loader": "0.16.0"}, true)
	uploadResponse := postMinecraftPack(t, server, codec, ownerKey, worker.ID, archive, "pack-import-upload-idem-01", "pack-import-upload-req-001")
	var upload struct {
		UploadID  string `json:"uploadId"`
		ReportID  string `json:"reportId"`
		ReportSHA string `json:"reportSha256"`
	}
	if uploadResponse.Code != http.StatusAccepted || json.Unmarshal(uploadResponse.Body.Bytes(), &upload) != nil {
		t.Fatalf("upload status=%d body=%s", uploadResponse.Code, uploadResponse.Body.String())
	}
	selectionPath := fmt.Sprintf("/api/v1/workers/%s/minecraft-pack-uploads/%s/selections", worker.ID, upload.UploadID)
	selectionBody, _ := json.Marshal(minecraftPackSelectionRequest{ReportID: upload.ReportID, ReportSHA256: upload.ReportSHA})
	selectionRequest := signedAPIRequest(t, codec, ownerKey, http.MethodPost, selectionPath, selectionBody, true,
		"pack-import-selection-create-001", "pack-import-selection-idem-001")
	selectionResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(selectionResponse, selectionRequest)
	var selection struct {
		SelectionID string `json:"selectionId"`
	}
	if selectionResponse.Code != http.StatusCreated || json.Unmarshal(selectionResponse.Body.Bytes(), &selection) != nil {
		t.Fatalf("selection status=%d body=%s", selectionResponse.Code, selectionResponse.Body.String())
	}
	path := fmt.Sprintf("/api/v1/workers/%s/minecraft-pack-imports", worker.ID)
	requestBody, _ := json.Marshal(minecraftPackImportRequest{UploadID: upload.UploadID, ReportID: upload.ReportID,
		SelectionID: selection.SelectionID, Name: "Imported Fabric", Java: profile.Java{MajorVersion: 21, Source: profile.RuntimeSystem},
		Memory: profile.Memory{MinimumMiB: 1024, MaximumMiB: 4096}})
	otherUploadResponse := postMinecraftPack(t, server, codec, ownerKey, worker.ID, archive,
		"pack-import-other-upload-idem", "pack-import-other-upload-req-001")
	var otherUpload struct {
		UploadID  string `json:"uploadId"`
		ReportID  string `json:"reportId"`
		ReportSHA string `json:"reportSha256"`
	}
	if otherUploadResponse.Code != http.StatusAccepted || json.Unmarshal(otherUploadResponse.Body.Bytes(), &otherUpload) != nil {
		t.Fatalf("other upload status=%d body=%s", otherUploadResponse.Code, otherUploadResponse.Body.String())
	}
	otherSelectionTarget := fmt.Sprintf("/api/v1/workers/%s/minecraft-pack-uploads/%s/selections", worker.ID, otherUpload.UploadID)
	otherSelectionBody, _ := json.Marshal(minecraftPackSelectionRequest{ReportID: otherUpload.ReportID, ReportSHA256: otherUpload.ReportSHA})
	otherSelectionRequest := signedAPIRequest(t, codec, ownerKey, http.MethodPost, otherSelectionTarget, otherSelectionBody, true,
		"pack-import-other-selection-001", "pack-import-other-selection-idem")
	otherSelectionResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(otherSelectionResponse, otherSelectionRequest)
	var mismatchedSelection struct {
		SelectionID string `json:"selectionId"`
	}
	if otherSelectionResponse.Code != http.StatusCreated || json.Unmarshal(otherSelectionResponse.Body.Bytes(), &mismatchedSelection) != nil {
		t.Fatalf("other selection status=%d body=%s", otherSelectionResponse.Code, otherSelectionResponse.Body.String())
	}
	wrongBody, _ := json.Marshal(minecraftPackImportRequest{UploadID: upload.UploadID, ReportID: upload.ReportID,
		SelectionID: mismatchedSelection.SelectionID, Name: "Imported Fabric", Java: profile.Java{MajorVersion: 21, Source: profile.RuntimeSystem},
		Memory: profile.Memory{MinimumMiB: 1024, MaximumMiB: 4096}})
	wrongRequest := signedAPIRequest(t, codec, ownerKey, http.MethodPost, path, wrongBody, true,
		"pack-import-wrong-selection-01", "pack-import-wrong-selection-idem")
	wrongResult := httptest.NewRecorder()
	server.Handler().ServeHTTP(wrongResult, wrongRequest)
	if wrongResult.Code != http.StatusConflict {
		t.Fatalf("wrong selection status=%d body=%s", wrongResult.Code, wrongResult.Body.String())
	}
	createRequest := signedAPIRequest(t, codec, ownerKey, http.MethodPost, path, requestBody, true,
		"pack-import-create-request-001", "pack-import-create-idempotency-001")
	created := httptest.NewRecorder()
	server.Handler().ServeHTTP(created, createRequest)
	if created.Code != http.StatusAccepted || !strings.Contains(created.Body.String(), store.MinecraftClientImportModrinthPack) {
		t.Fatalf("import create status=%d body=%s", created.Code, created.Body.String())
	}
	// The persisted report is immutable but store validation deliberately permits
	// non-parser reports; the API must still reject an unsupported dependency.
	unsupportedUpload := store.MinecraftPackUpload{ID: strings.Repeat("a", 32), OwnerSubject: "user-1", WorkerID: worker.ID,
		RequestKey: "pack-import-unsupported-upload", ArchiveSHA256: strings.Repeat("b", 64), ArchiveSize: 123,
		ExpiresAt: time.Now().UTC().Add(24 * time.Hour)}
	if _, _, err := repository.CreateMinecraftPackUpload(context.Background(), unsupportedUpload,
		store.AuditEvent{RequestID: "pack-unsup-up-audit-001", ActorSubject: "user-1", DeviceID: "device-1", Action: "minecraft.pack.upload.create", Target: unsupportedUpload.ID, Result: "success"}); err != nil {
		t.Fatal(err)
	}
	unsupportedJSON := json.RawMessage(`{"formatVersion":1,"game":"minecraft","versionId":"1.21.1","name":"Unsupported","dependencies":{"minecraft":"1.21.1","unknown-loader":"1.0"},"files":[],"overrides":[]}`)
	unsupportedReport := store.MinecraftPackReport{ID: unsupportedUpload.ID, OwnerSubject: "user-1", WorkerID: worker.ID,
		UploadID: unsupportedUpload.ID, ArchiveSHA256: unsupportedUpload.ArchiveSHA256, ReportJSON: unsupportedJSON,
		RequestKey: "pack-import-unsupported-report", ExpiresAt: unsupportedUpload.ExpiresAt}
	storedReport, _, err := repository.CreateMinecraftPackReport(context.Background(), unsupportedReport,
		store.AuditEvent{RequestID: "pack-unsup-report-audit", ActorSubject: "user-1", DeviceID: "device-1", Action: "minecraft.pack.report.create", Target: unsupportedReport.ID, Result: "success"})
	if err != nil {
		t.Fatal(err)
	}
	unsupportedSelection := store.MinecraftPackSelection{ID: strings.Repeat("c", 32), OwnerSubject: "user-1", WorkerID: worker.ID,
		UploadID: unsupportedUpload.ID, ArchiveSHA256: unsupportedUpload.ArchiveSHA256, ReportID: storedReport.ID,
		ReportSHA256: storedReport.ReportSHA256, RequestKey: "pack-import-unsupported-selection", ExpiresAt: unsupportedUpload.ExpiresAt}
	storedSelection, _, err := repository.CreateMinecraftPackSelection(context.Background(), unsupportedSelection,
		store.AuditEvent{RequestID: "pack-unsup-select-audit", ActorSubject: "user-1", DeviceID: "device-1", Action: "minecraft.pack.selection.create", Target: unsupportedSelection.ID, Result: "success"})
	if err != nil {
		t.Fatal(err)
	}
	unsupportedBody, _ := json.Marshal(minecraftPackImportRequest{UploadID: unsupportedUpload.ID, ReportID: storedReport.ID,
		SelectionID: storedSelection.ID, Name: "Unsupported", Java: profile.Java{MajorVersion: 21, Source: profile.RuntimeSystem},
		Memory: profile.Memory{MinimumMiB: 1024, MaximumMiB: 4096}})
	unsupportedRequest := signedAPIRequest(t, codec, ownerKey, http.MethodPost, path, unsupportedBody, true,
		"pack-import-unsupported-loader", "pack-import-unsupported-loader-idem")
	unsupportedResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(unsupportedResponse, unsupportedRequest)
	if unsupportedResponse.Code != http.StatusUnprocessableEntity || !strings.Contains(unsupportedResponse.Body.String(), "minecraft_pack_unsupported") {
		t.Fatalf("unsupported loader status=%d body=%s", unsupportedResponse.Code, unsupportedResponse.Body.String())
	}
}

func TestMinecraftPackUploadToWorkerResourceHandoffRequiresLiveLease(t *testing.T) {
	server, repository, ownerKey, codec, worker, workerKey := newMinecraftPackAPITest(t)
	defer repository.Close()
	profiles, err := profile.Open(t.TempDir() + "/profiles")
	if err != nil {
		t.Fatal(err)
	}
	server.minecraftProfiles = profiles

	archive := minecraftPackTestArchive(t, map[string]string{"minecraft": "1.21.1", "fabric-loader": "0.16.0"}, true)
	uploadResponse := postMinecraftPack(t, server, codec, ownerKey, worker.ID, archive, "pack-handoff-upload-idem-001", "pack-handoff-upload-request-001")
	var upload struct {
		UploadID   string `json:"uploadId"`
		ArchiveSHA string `json:"archiveSha256"`
		ReportID   string `json:"reportId"`
		ReportSHA  string `json:"reportSha256"`
	}
	if uploadResponse.Code != http.StatusAccepted || json.Unmarshal(uploadResponse.Body.Bytes(), &upload) != nil || upload.UploadID == "" {
		t.Fatalf("upload status=%d body=%s", uploadResponse.Code, uploadResponse.Body.String())
	}

	selectionPath := fmt.Sprintf("/api/v1/workers/%s/minecraft-pack-uploads/%s/selections", worker.ID, upload.UploadID)
	selectionBody, _ := json.Marshal(minecraftPackSelectionRequest{ReportID: upload.ReportID, ReportSHA256: upload.ReportSHA,
		SelectedOptionalPaths: []string{"mods/optional.jar"}})
	selectionRequest := signedAPIRequest(t, codec, ownerKey, http.MethodPost, selectionPath, selectionBody, true,
		"pack-handoff-selection-request-001", "pack-handoff-selection-idem-001")
	selectionResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(selectionResponse, selectionRequest)
	var selection struct {
		SelectionID string `json:"selectionId"`
		SHA256      string `json:"selectionSha256"`
	}
	if selectionResponse.Code != http.StatusCreated || json.Unmarshal(selectionResponse.Body.Bytes(), &selection) != nil || selection.SelectionID == "" || selection.SHA256 == "" {
		t.Fatalf("selection status=%d body=%s", selectionResponse.Code, selectionResponse.Body.String())
	}

	createPath := "/api/v1/workers/" + worker.ID + "/minecraft-pack-imports"
	createBody, _ := json.Marshal(minecraftPackImportRequest{UploadID: upload.UploadID, ReportID: upload.ReportID, SelectionID: selection.SelectionID,
		Name: "Handoff Pack", Java: profile.Java{MajorVersion: 21, Source: profile.RuntimeSystem}, Memory: profile.Memory{MinimumMiB: 1024, MaximumMiB: 4096}})
	createRequest := signedAPIRequest(t, codec, ownerKey, http.MethodPost, createPath, createBody, true,
		"pack-handoff-job-create-request", "pack-handoff-job-create-idem")
	created := httptest.NewRecorder()
	server.Handler().ServeHTTP(created, createRequest)
	var ownerJob struct {
		JobID string `json:"jobId"`
		Type  string `json:"type"`
		State string `json:"state"`
	}
	if created.Code != http.StatusAccepted || json.Unmarshal(created.Body.Bytes(), &ownerJob) != nil || ownerJob.JobID == "" ||
		ownerJob.Type != store.MinecraftClientImportModrinthPack || ownerJob.State != "queued" {
		t.Fatalf("job create status=%d body=%s", created.Code, created.Body.String())
	}

	claimTarget := "/api/v1/worker/" + worker.ID + "/minecraft-jobs/claim"
	claimResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(claimResponse, signedWorkerJobRequest(t, http.MethodPost, claimTarget, nil, workerKey, "pack-handoff-worker-claim-001"))
	var claim struct {
		JobID      string `json:"jobId"`
		Type       string `json:"type"`
		LeaseToken string `json:"leaseToken"`
		Input      struct {
			InstanceID      string `json:"instanceId"`
			UploadID        string `json:"uploadId"`
			ArchiveSHA256   string `json:"archiveSha256"`
			ReportID        string `json:"reportId"`
			ReportSHA256    string `json:"reportSha256"`
			SelectionID     string `json:"selectionId"`
			SelectionSHA256 string `json:"selectionSha256"`
		} `json:"input"`
	}
	if claimResponse.Code != http.StatusOK || json.Unmarshal(claimResponse.Body.Bytes(), &claim) != nil || claim.JobID != ownerJob.JobID ||
		claim.Type != store.MinecraftClientImportModrinthPack || claim.LeaseToken == "" || claim.Input.UploadID != upload.UploadID ||
		claim.Input.ArchiveSHA256 != upload.ArchiveSHA || claim.Input.ReportID != upload.ReportID || claim.Input.ReportSHA256 != upload.ReportSHA ||
		claim.Input.SelectionID != selection.SelectionID || claim.Input.SelectionSHA256 != selection.SHA256 {
		t.Fatalf("worker claim status=%d body=%s", claimResponse.Code, claimResponse.Body.String())
	}

	resourcePath := "/api/v1/worker/" + worker.ID + "/minecraft-jobs/" + ownerJob.JobID + "/modrinth/"
	fetchResource := func(resource, token, requestID string) *httptest.ResponseRecorder {
		t.Helper()
		body, _ := json.Marshal(minecraftPackResourceRequest{LeaseToken: token})
		response := httptest.NewRecorder()
		server.Handler().ServeHTTP(response, signedWorkerJobRequest(t, http.MethodPost, resourcePath+resource, body, workerKey, requestID))
		return response
	}
	wrongLease := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	wrongLeaseResponse := fetchResource("report", wrongLease, "pack-handoff-wrong-lease-001")
	if wrongLeaseResponse.Code != http.StatusConflict || !strings.Contains(wrongLeaseResponse.Body.String(), "minecraft_pack_resource_unavailable") {
		t.Fatalf("wrong lease status=%d body=%s", wrongLeaseResponse.Code, wrongLeaseResponse.Body.String())
	}

	archiveResponse := fetchResource("archive", claim.LeaseToken, "pack-handoff-archive-fetch-001")
	archiveDigest := sha256.Sum256(archiveResponse.Body.Bytes())
	if archiveResponse.Code != http.StatusOK || !bytes.Equal(archiveResponse.Body.Bytes(), archive) ||
		archiveResponse.Header().Get("Content-Type") != "application/octet-stream" || archiveResponse.Header().Get("X-HomeOS-Resource-SHA256") != upload.ArchiveSHA ||
		hex.EncodeToString(archiveDigest[:]) != upload.ArchiveSHA {
		t.Fatalf("archive resource status=%d headers=%v body=%s", archiveResponse.Code, archiveResponse.Header(), archiveResponse.Body.String())
	}

	reportResponse := fetchResource("report", claim.LeaseToken, "pack-handoff-report-fetch-001")
	reportDigest := sha256.Sum256(reportResponse.Body.Bytes())
	if reportResponse.Code != http.StatusOK || reportResponse.Header().Get("X-HomeOS-Resource-SHA256") != upload.ReportSHA ||
		hex.EncodeToString(reportDigest[:]) != upload.ReportSHA || !json.Valid(reportResponse.Body.Bytes()) {
		t.Fatalf("report resource status=%d headers=%v body=%s", reportResponse.Code, reportResponse.Header(), reportResponse.Body.String())
	}

	selectionResource := fetchResource("selection", claim.LeaseToken, "pack-handoff-selection-fetch-001")
	selectionDigest := sha256.Sum256(selectionResource.Body.Bytes())
	var selected struct {
		Paths []string `json:"selectedOptionalPaths"`
	}
	if selectionResource.Code != http.StatusOK || selectionResource.Header().Get("X-HomeOS-Resource-SHA256") != selection.SHA256 ||
		hex.EncodeToString(selectionDigest[:]) != selection.SHA256 || json.Unmarshal(selectionResource.Body.Bytes(), &selected) != nil ||
		len(selected.Paths) != 1 || selected.Paths[0] != "mods/optional.jar" {
		t.Fatalf("selection resource status=%d headers=%v body=%s", selectionResource.Code, selectionResource.Header(), selectionResource.Body.String())
	}

	resultBody, _ := json.Marshal(map[string]any{"leaseToken": claim.LeaseToken, "result": map[string]any{
		"status": "imported", "instanceId": claim.Input.InstanceID, "archiveSha256": upload.ArchiveSHA, "reportId": upload.ReportID,
		"selectionSha256": selection.SHA256, "files": 4, "bytes": 100, "completedAt": time.Now().UTC().Format(time.RFC3339Nano),
	}})
	completePath := "/api/v1/worker/" + worker.ID + "/minecraft-jobs/" + ownerJob.JobID + "/complete"
	completed := httptest.NewRecorder()
	server.Handler().ServeHTTP(completed, signedWorkerJobRequest(t, http.MethodPost, completePath, resultBody, workerKey, "pack-handoff-worker-complete-001"))
	if completed.Code != http.StatusNoContent {
		t.Fatalf("job completion status=%d body=%s", completed.Code, completed.Body.String())
	}
	staleLeaseResponse := fetchResource("selection", claim.LeaseToken, "pack-handoff-stale-lease-001")
	if staleLeaseResponse.Code != http.StatusConflict || !strings.Contains(staleLeaseResponse.Body.String(), "minecraft_pack_resource_unavailable") {
		t.Fatalf("stale lease status=%d body=%s", staleLeaseResponse.Code, staleLeaseResponse.Body.String())
	}
}

func newMinecraftPackAPITest(t *testing.T) (*Server, *store.Store, ed25519.PrivateKey, *auth.SessionCodec, store.Worker, ed25519.PrivateKey) {
	t.Helper()
	server, repository, ownerKey, codec := newTestServer(t, "owner")
	spool, err := packstore.Open(t.TempDir() + "/pack-spool")
	if err != nil {
		repository.Close()
		t.Fatal(err)
	}
	server.minecraftPackUploads = spool
	t.Cleanup(func() { _ = spool.Close() })
	publicKey, workerKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	workerID := "aabbccddeeff00112233445566778899"
	pairingCode := "pack-pairing-code-" + workerID
	pairingDigest := sha256.Sum256([]byte(pairingCode))
	encodedDigest := hex.EncodeToString(pairingDigest[:])
	if err := repository.CreateWorkerPairing(context.Background(), "user-1", workerID, encodedDigest, time.Now().Add(store.WorkerPairingLifetime),
		store.AuditEvent{RequestID: "pack-worker-pair-issue-001", ActorSubject: "user-1", Action: "worker.pairing.issue", Target: workerID, Result: "success"}); err != nil {
		t.Fatal(err)
	}
	worker, err := repository.RedeemWorkerPairing(context.Background(), encodedDigest, store.Worker{ID: workerID,
		PublicKey: base64.RawURLEncoding.EncodeToString(publicKey), Label: "Pack test worker", Platform: "linux",
		Capabilities: []string{"minecraft.client", store.MinecraftPackImportWorkerCapability}},
		store.AuditEvent{RequestID: "pack-worker-pair-redeem-001", DeviceID: workerID, Action: "worker.pairing.redeem", Target: workerID, Result: "success"})
	if err != nil {
		t.Fatal(err)
	}
	return server, repository, ownerKey, codec, worker, workerKey
}

func postMinecraftPack(t *testing.T, server *Server, codec *auth.SessionCodec, privateKey ed25519.PrivateKey,
	workerID string, body []byte, idempotencyKey, requestID string) *httptest.ResponseRecorder {
	t.Helper()
	digest := sha256.Sum256(body)
	return postMinecraftPackWithDigest(t, server, codec, privateKey, workerID, body, hex.EncodeToString(digest[:]), idempotencyKey, requestID)
}

func postMinecraftPackWithDigest(t *testing.T, server *Server, codec *auth.SessionCodec, privateKey ed25519.PrivateKey,
	workerID string, body []byte, digest, idempotencyKey, requestID string) *httptest.ResponseRecorder {
	t.Helper()
	path := "/api/v1/workers/" + workerID + "/minecraft-pack-uploads"
	now := time.Now().UTC().Truncate(time.Second)
	payload, err := auth.DeviceProofContentDigestPayload(http.MethodPost, path, requestID, now, int64(len(body)), digest, idempotencyKey)
	if err != nil {
		t.Fatal(err)
	}
	token, csrf, err := codec.Issue("user-1", "device-1")
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	request.ContentLength = int64(len(body))
	request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
	request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
	request.Header.Set("Origin", "https://homeos.test")
	request.Header.Set("Content-Type", "application/octet-stream")
	request.Header.Set("Content-Length", fmt.Sprint(len(body)))
	request.Header.Set("X-HomeOS-Content-SHA256", digest)
	request.Header.Set("X-HomeOS-Request-ID", requestID)
	request.Header.Set("X-HomeOS-Timestamp", now.Format(time.RFC3339))
	request.Header.Set("X-HomeOS-Device-Signature", base64.RawURLEncoding.EncodeToString(ed25519.Sign(privateKey, payload)))
	request.Header.Set("Idempotency-Key", idempotencyKey)
	request.Header.Set("X-CSRF-Token", csrf)
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	return response
}

func minecraftPackTestArchive(t *testing.T, dependencies map[string]string, includeOverride bool) []byte {
	t.Helper()
	files := []map[string]any{
		{"path": "mods/required.jar", "hashes": map[string]string{"sha1": strings.Repeat("a", 40), "sha512": strings.Repeat("b", 128)},
			"downloads": []string{"https://cdn.modrinth.com/data/required.jar"}, "fileSize": 10},
		{"path": "mods/optional.jar", "hashes": map[string]string{"sha1": strings.Repeat("c", 40), "sha512": strings.Repeat("d", 128)},
			"env": map[string]string{"client": "optional"}, "downloads": []string{"https://cdn.modrinth.com/data/optional.jar"}, "fileSize": 12},
		{"path": "mods/second.jar", "hashes": map[string]string{"sha1": strings.Repeat("e", 40), "sha512": strings.Repeat("f", 128)},
			"downloads": []string{"https://cdn.modrinth.com/data/second.jar"}, "fileSize": 14},
	}
	index, err := json.Marshal(map[string]any{"formatVersion": 1, "game": "minecraft", "versionId": "test-pack-v1", "name": "Test Pack",
		"files": files, "dependencies": dependencies})
	if err != nil {
		t.Fatal(err)
	}
	var buffer bytes.Buffer
	archive := zip.NewWriter(&buffer)
	indexEntry, err := archive.Create("modrinth.index.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := indexEntry.Write(index); err != nil {
		t.Fatal(err)
	}
	if includeOverride {
		override, err := archive.Create("overrides/config/options.txt")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := override.Write([]byte("override=true\n")); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func addMinecraftPackTestOwner(t *testing.T, repository *store.Store) (ed25519.PrivateKey, *auth.SessionCodec) {
	t.Helper()
	if err := repository.PutUser(context.Background(), store.User{Subject: "user-2", DisplayName: "Other Owner"}); err != nil {
		t.Fatal(err)
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := repository.EnrollDevice(context.Background(), store.Device{ID: "device-2", UserSubject: "user-2",
		PublicKey: base64.RawURLEncoding.EncodeToString(publicKey), Label: "Other Owner Device"}); err != nil {
		t.Fatal(err)
	}
	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-2", Role: "owner"}); err != nil {
		t.Fatal(err)
	}
	codec, err := auth.NewSessionCodec([]byte(strings.Repeat("z", 32)))
	if err != nil {
		t.Fatal(err)
	}
	return privateKey, codec
}

func signedAPIRequestFor(t *testing.T, codec *auth.SessionCodec, privateKey ed25519.PrivateKey, subject, deviceID,
	method, target string, body []byte, mutating bool, requestID string) *http.Request {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	payload, err := auth.DeviceProofPayload(method, target, requestID, now, body)
	if err != nil {
		t.Fatal(err)
	}
	token, csrf, err := codec.Issue(subject, deviceID)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(method, target, bytes.NewReader(body))
	request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
	request.Header.Set("X-HomeOS-Request-ID", requestID)
	request.Header.Set("X-HomeOS-Timestamp", now.Format(time.RFC3339))
	request.Header.Set("X-HomeOS-Device-Signature", base64.RawURLEncoding.EncodeToString(ed25519.Sign(privateKey, payload)))
	if mutating {
		request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
		request.Header.Set("X-CSRF-Token", csrf)
		request.Header.Set("Origin", "https://homeos.test")
	}
	return request
}
