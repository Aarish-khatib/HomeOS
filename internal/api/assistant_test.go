package api

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"homeos/internal/assistant"
	"homeos/internal/atlas/earthquakes"
	"homeos/internal/atlas/evidence"
	"homeos/internal/auth"
	"homeos/internal/camera/frigate"
	"homeos/internal/catalog"
	"homeos/internal/hostrpc"
	"homeos/internal/jobs"
	"homeos/internal/minecraft/hearthside"
	"homeos/internal/minecraft/profile"
	minecraftremote "homeos/internal/minecraft/remote"
	"homeos/internal/store"
	"homeos/internal/voice/wyoming"
	"homeos/internal/workerjob"
)

type apiAssistantFunc func(context.Context, string, []assistant.Tool) (assistant.Result, error)

func (f apiAssistantFunc) Turn(ctx context.Context, prompt string, tools []assistant.Tool) (assistant.Result, error) {
	return f(ctx, prompt, tools)
}

func TestAssistantJobStatusIsAppScopedRedactedAndRechecksDevice(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "")
	defer repository.Close()
	app, err := repository.Install(context.Background(), apiTestManifest(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", DeviceID: "device-1", AppID: app.ID, Role: "viewer"}); err != nil {
		t.Fatal(err)
	}
	const jobID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const privateError = "private-diagnostic-must-not-reach-model"
	if _, _, err := repository.CreateJob(context.Background(), store.Job{ID: jobID, AppID: app.ID,
		RequestKey: "private-request-key-must-not-reach-model", Operation: "start", State: "queued", RequestedBy: "user-1", Error: privateError}); err != nil {
		t.Fatal(err)
	}
	toolResult := ""
	server.assistant = apiAssistantFunc(func(ctx context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
		for _, tool := range tools {
			if tool.Name != "get_app_job_status" {
				continue
			}
			value, runErr := tool.Run(ctx, json.RawMessage(`{"jobId":"`+jobID+`"}`))
			if runErr != nil {
				return assistant.Result{}, runErr
			}
			encoded, _ := json.Marshal(value)
			toolResult = string(encoded)
			for _, secret := range []string{privateError, "private-request-key-must-not-reach-model", "user-1"} {
				if strings.Contains(toolResult, secret) {
					return assistant.Result{}, fmt.Errorf("job status exposed %q: %s", secret, toolResult)
				}
			}
			if err := repository.RevokeDevice(ctx, "device-1"); err != nil {
				return assistant.Result{}, err
			}
			if _, err := tool.Run(ctx, json.RawMessage(`{"jobId":"`+jobID+`"}`)); err == nil {
				return assistant.Result{}, errors.New("job status remained available after device revocation")
			}
			return assistant.Result{Reply: "The job is queued.", ToolsUsed: []string{"get_app_job_status"}}, nil
		}
		return assistant.Result{}, errors.New("app reader was not offered lifecycle job status")
	})
	request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", []byte(`{"prompt":"Check job `+jobID+`"}`), true,
		"assistant-job-status-redaction-01")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(toolResult, `"state":"queued"`) || strings.Contains(response.Body.String(), privateError) {
		t.Fatalf("job status response=%d tool=%s body=%s", response.Code, toolResult, response.Body.String())
	}
}

func TestAssistantBackupInventoryRequiresManageAndRedactsMetadata(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	app, err := repository.Install(context.Background(), apiTestManifest(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := repository.SetAppState(context.Background(), app.ID, "stopped", ""); err != nil {
		t.Fatal(err)
	}
	const jobID = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	job, _, err := repository.CreateAppBackupJob(context.Background(), store.Job{ID: jobID, AppID: app.ID,
		RequestKey: "assistant-backup-list-request", Operation: "backup", State: "queued", RequestedBy: "user-1"},
		store.AuditEvent{RequestID: jobID, ActorSubject: "user-1", DeviceID: "device-1", Action: "app.backup.request", Target: app.ID, Result: "success"})
	if err != nil {
		t.Fatal(err)
	}
	manager, err := jobs.NewManager(repository)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Transition(context.Background(), job.ID, jobs.Validating, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := repository.PrepareLifecycleJob(context.Background(), job.ID, app.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Transition(context.Background(), job.ID, jobs.Running, ""); err != nil {
		t.Fatal(err)
	}
	const backupID = "cccccccccccccccccccccccccccccccc"
	const signingKeyID = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
	createdAt := time.Date(2026, 11, 26, 10, 11, 12, 0, time.UTC)
	resultJSON, _ := json.Marshal(map[string]string{"backupId": backupID, "signingKeyId": signingKeyID})
	if err := repository.CompleteAppBackupJob(context.Background(), job.ID, store.AppBackup{ID: backupID, JobID: job.ID,
		AppID: app.ID, AppDigest: app.Digest, SigningKeyID: signingKeyID, CreatedAt: createdAt}, resultJSON,
		store.AuditEvent{RequestID: "backup-complete-request-0001", ActorSubject: "user-1", DeviceID: "device-1",
			Action: "app.backup.create", Target: backupID, Result: "success"}); err != nil {
		t.Fatal(err)
	}
	toolResult := ""
	server.assistant = apiAssistantFunc(func(ctx context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
		for _, tool := range tools {
			if tool.Name != "list_app_backups" {
				continue
			}
			value, runErr := tool.Run(ctx, json.RawMessage(`{"appId":"`+app.ID+`"}`))
			if runErr != nil {
				return assistant.Result{}, runErr
			}
			encoded, _ := json.Marshal(value)
			toolResult = string(encoded)
			for _, secret := range []string{signingKeyID, app.Digest, job.ID, "signingKeyId"} {
				if strings.Contains(toolResult, secret) {
					return assistant.Result{}, fmt.Errorf("backup inventory exposed %q: %s", secret, toolResult)
				}
			}
			return assistant.Result{Reply: "One backup is available.", ToolsUsed: []string{"list_app_backups"}}, nil
		}
		return assistant.Result{}, errors.New("owner was not offered app backup inventory")
	})
	request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", []byte(`{"prompt":"List backups for demo"}`), true,
		"assistant-backup-inventory-owner-01")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(toolResult, backupID) || !strings.Contains(toolResult, createdAt.Format(time.RFC3339)) {
		t.Fatalf("backup inventory response=%d tool=%s body=%s", response.Code, toolResult, response.Body.String())
	}

	viewer, viewerRepository, viewerKey, viewerCodec := newTestServer(t, "")
	defer viewerRepository.Close()
	viewerApp, err := viewerRepository.Install(context.Background(), apiTestManifest(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := viewerRepository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", DeviceID: "device-1", AppID: viewerApp.ID, Role: "viewer"}); err != nil {
		t.Fatal(err)
	}
	viewerOfferedBackupInventory := false
	viewer.assistant = apiAssistantFunc(func(_ context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
		for _, tool := range tools {
			viewerOfferedBackupInventory = viewerOfferedBackupInventory || tool.Name == "list_app_backups"
		}
		return assistant.Result{Reply: "No backup-management access is available."}, nil
	})
	viewerRequest := signedAPIRequest(t, viewerCodec, viewerKey, http.MethodPost, "/api/v1/assistant/turn", []byte(`{"prompt":"List backups"}`), true,
		"assistant-backup-inventory-viewer-01")
	viewerResponse := httptest.NewRecorder()
	viewer.Handler().ServeHTTP(viewerResponse, viewerRequest)
	if viewerResponse.Code != http.StatusOK || viewerOfferedBackupInventory {
		t.Fatalf("viewer backup inventory status=%d offered=%v body=%s", viewerResponse.Code, viewerOfferedBackupInventory, viewerResponse.Body.String())
	}
}

type apiKnowledgeSearchFunc func(context.Context, string) ([]assistant.KnowledgeHit, error)

func (f apiKnowledgeSearchFunc) Search(ctx context.Context, query string) ([]assistant.KnowledgeHit, error) {
	return f(ctx, query)
}

type apiTranscriberFunc func(context.Context, []byte) (string, error)

func (f apiTranscriberFunc) Transcribe(ctx context.Context, pcm []byte) (string, error) {
	return f(ctx, pcm)
}

func TestAssistantTranscribeReturnsReviewedTextAndAuditsMetadataOnly(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	wantAudio := []byte{0x00, 0x80, 0xff, 0x7f}
	called := false
	server.speechTranscriber = apiTranscriberFunc(func(_ context.Context, audio []byte) (string, error) {
		called = true
		if string(audio) != string(wantAudio) {
			t.Fatalf("speech service received wrong PCM: %v", audio)
		}
		return "Turn on the desk light", nil
	})
	request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/transcribe", wantAudio, true, "assistant-voice-transcribe-0001")
	request.Header.Set("Content-Type", "application/octet-stream")
	result := httptest.NewRecorder()
	server.Handler().ServeHTTP(result, request)
	if result.Code != http.StatusOK || !called || result.Header().Get("Cache-Control") != "private, no-store" || !strings.Contains(result.Body.String(), "Turn on the desk light") {
		t.Fatalf("transcription status=%d called=%v cache=%q body=%s", result.Code, called, result.Header().Get("Cache-Control"), result.Body.String())
	}
	events, err := repository.ListAudit(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, event := range events {
		if event.Action == "assistant.voice.transcribe" {
			found = event.Target == "local-wyoming-asr" && event.Result == "success" && !strings.Contains(event.Target, "desk light")
		}
	}
	if !found {
		t.Fatalf("metadata-only transcription audit missing: %#v", events)
	}
}

func TestAssistantTranscribeRejectsBadAudioBeforeSpeechService(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	called := false
	server.speechTranscriber = apiTranscriberFunc(func(context.Context, []byte) (string, error) {
		called = true
		return "unexpected", nil
	})
	for index, test := range []struct {
		contentType string
		body        []byte
		status      int
	}{
		{"text/plain", []byte{0, 0}, http.StatusUnsupportedMediaType},
		{"application/octet-stream", nil, http.StatusBadRequest},
		{"application/octet-stream", []byte{0}, http.StatusBadRequest},
		{"application/octet-stream", make([]byte, wyoming.MaxAudioBytes+2), http.StatusRequestEntityTooLarge},
	} {
		request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/transcribe", test.body, true, fmt.Sprintf("assistant-voice-invalid-%04d", index+1))
		request.Header.Set("Content-Type", test.contentType)
		result := httptest.NewRecorder()
		server.Handler().ServeHTTP(result, request)
		if result.Code != test.status {
			t.Fatalf("case %d status=%d want=%d body=%s", index, result.Code, test.status, result.Body.String())
		}
	}
	if called {
		t.Fatal("invalid audio was sent to the speech service")
	}
}

func TestAssistantTranscribeDoesNotReturnTranscriptWhenAuditFails(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	called := false
	server.speechTranscriber = apiTranscriberFunc(func(context.Context, []byte) (string, error) {
		called = true
		return "private words", nil
	})
	server.repo = apiFailAuditRepository{Repository: server.repo}
	request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/transcribe", []byte{0, 0}, true, "assistant-voice-audit-failure-001")
	request.Header.Set("Content-Type", "application/octet-stream")
	result := httptest.NewRecorder()
	server.Handler().ServeHTTP(result, request)
	if result.Code != http.StatusServiceUnavailable || strings.Contains(result.Body.String(), "private words") || called {
		t.Fatalf("audit failure status=%d speechCalled=%v body=%s", result.Code, called, result.Body.String())
	}
}

func TestAssistantTranscribeAuditsInvalidSpeechOutputAsFailure(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	server.speechTranscriber = apiTranscriberFunc(func(context.Context, []byte) (string, error) { return "bad\x01text", nil })
	request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/transcribe", []byte{0, 0}, true, "assistant-voice-invalid-output-001")
	request.Header.Set("Content-Type", "application/octet-stream")
	result := httptest.NewRecorder()
	server.Handler().ServeHTTP(result, request)
	if result.Code != http.StatusBadGateway || strings.Contains(result.Body.String(), "bad") {
		t.Fatalf("invalid transcript status=%d body=%s", result.Code, result.Body.String())
	}
	events, err := repository.ListAudit(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	foundFailure := false
	for _, event := range events {
		if event.Action == "assistant.voice.transcribe" && event.Target == "local-wyoming-asr" && event.Result == "failure" {
			foundFailure = true
		}
	}
	if !foundFailure {
		t.Fatalf("invalid transcript was not audited as failure: %#v", events)
	}
}

func TestAssistantTranscribeRateLimitStopsFourthRequestForDevice(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	server.transcriptionLimit = newTranscriptionLimiter(func() time.Time { return now })
	calls := 0
	server.speechTranscriber = apiTranscriberFunc(func(context.Context, []byte) (string, error) {
		calls++
		return "review this", nil
	})
	for index := 1; index <= maxTranscriptionsPerDevice+1; index++ {
		request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/transcribe", []byte{0, 0}, true,
			fmt.Sprintf("assistant-voice-rate-%04d", index))
		request.Header.Set("Content-Type", "application/octet-stream")
		result := httptest.NewRecorder()
		server.Handler().ServeHTTP(result, request)
		if index <= maxTranscriptionsPerDevice {
			if result.Code != http.StatusOK {
				t.Fatalf("request %d status=%d body=%s", index, result.Code, result.Body.String())
			}
			continue
		}
		if result.Code != http.StatusTooManyRequests || result.Header().Get("Retry-After") != "60" || !strings.Contains(result.Body.String(), "speech_rate_limited") {
			t.Fatalf("limited request status=%d retry-after=%q body=%s", result.Code, result.Header().Get("Retry-After"), result.Body.String())
		}
	}
	if calls != maxTranscriptionsPerDevice {
		t.Fatalf("speech service called %d times, want %d", calls, maxTranscriptionsPerDevice)
	}
}

type assistantNthAuditFailureRepository struct {
	Repository
	failAt int
	calls  int
}

func (r *assistantNthAuditFailureRepository) RecordAudit(ctx context.Context, event store.AuditEvent) (store.AuditEvent, error) {
	r.calls++
	if r.calls == r.failAt {
		return store.AuditEvent{}, errors.New("injected audit failure")
	}
	return r.Repository.RecordAudit(ctx, event)
}

type assistantCameraReader struct{ calls int }

func (r *assistantCameraReader) Snapshot(context.Context) (frigate.Snapshot, error) {
	r.calls++
	return frigate.Snapshot{Cameras: []frigate.Camera{{Name: "porch", CameraFPS: 4.5}}, ObservedAt: time.Now().UTC()}, nil
}
func (*assistantCameraReader) BirdseyeJPEG(context.Context, int) ([]byte, error) { return nil, nil }
func (*assistantCameraReader) RecentEvents(context.Context, string, int) (frigate.EventSnapshot, error) {
	return frigate.EventSnapshot{}, nil
}

func TestAssistantOffersPrivateCameraToolOnlyWithCurrentGrant(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "")
	defer repository.Close()
	reader := &assistantCameraReader{}
	server.privateCameras = reader
	var offered bool
	var invoke bool
	server.assistant = apiAssistantFunc(func(_ context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
		for _, tool := range tools {
			if tool.Name == "private_camera_status" {
				offered = true
				if invoke {
					value, err := tool.Run(context.Background(), json.RawMessage(`{}`))
					if err != nil || value == nil {
						return assistant.Result{}, err
					}
				}
			}
		}
		return assistant.Result{Reply: "Done", ToolsUsed: []string{}}, nil
	})
	post := func(id string) *httptest.ResponseRecorder {
		body := []byte(`{"prompt":"How are the cameras?"}`)
		req := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", body, true, id)
		result := httptest.NewRecorder()
		server.Handler().ServeHTTP(result, req)
		return result
	}
	if result := post("assistant-no-grant-0001"); result.Code != http.StatusOK || offered || reader.calls != 0 {
		t.Fatalf("without camera grant: status=%d offered=%v calls=%d body=%s", result.Code, offered, reader.calls, result.Body.String())
	}
	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", AppID: "private-cameras", Role: "viewer"}); err != nil {
		t.Fatal(err)
	}
	invoke = true
	offered = false
	if result := post("assistant-camera-grant-0001"); result.Code != http.StatusOK || !offered || reader.calls != 1 {
		t.Fatalf("with camera grant but no model tool call: status=%d offered=%v calls=%d body=%s", result.Code, offered, reader.calls, result.Body.String())
	}
	events, err := repository.ListAudit(context.Background(), 20)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, event := range events {
		if event.Action == "private_cameras.assistant.read" && event.Target == "frigate" {
			found = true
		}
	}
	if !found {
		t.Fatal("assistant camera read was not audited")
	}
}

func TestAssistantRechecksCameraGrantWhenExecutingTool(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "")
	defer repository.Close()
	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", AppID: "private-cameras", Role: "viewer"}); err != nil {
		t.Fatal(err)
	}
	reader := &assistantCameraReader{}
	server.privateCameras = reader
	server.assistant = apiAssistantFunc(func(ctx context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
		var cameraTool *assistant.Tool
		for i := range tools {
			if tools[i].Name == "private_camera_status" {
				cameraTool = &tools[i]
			}
		}
		if cameraTool == nil {
			t.Fatal("authorized camera tool was not offered")
		}
		if err := repository.RevokeDevice(ctx, "device-1"); err != nil {
			t.Fatal(err)
		}
		_, err := cameraTool.Run(ctx, json.RawMessage(`{}`))
		if err == nil {
			t.Fatal("revoked device retained access during tool execution")
		}
		return assistant.Result{Reply: "I cannot access camera status.", ToolsUsed: []string{"private_camera_status"}}, nil
	})
	body := []byte(`{"prompt":"Check my camera"}`)
	request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", body, true, "assistant-revoked-device-0001")
	result := httptest.NewRecorder()
	server.Handler().ServeHTTP(result, request)
	if result.Code != http.StatusOK || reader.calls != 0 || !strings.Contains(result.Body.String(), "I cannot access") {
		t.Fatalf("revoked tool call: status=%d calls=%d body=%s", result.Code, reader.calls, result.Body.String())
	}
}

func TestAssistantDocumentationSearchRequiresAndRechecksGlobalRead(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "")
	defer repository.Close()
	queries := make([]string, 0, 1)
	server.documentationSearch = apiKnowledgeSearchFunc(func(_ context.Context, query string) ([]assistant.KnowledgeHit, error) {
		queries = append(queries, query)
		return []assistant.KnowledgeHit{{Document: "OPERATIONS.md", Heading: "Backups", Excerpt: "Verify a backup before restoring it."}}, nil
	})
	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", Role: "viewer"}); err != nil {
		t.Fatal(err)
	}
	var capturedSearchTool *assistant.Tool
	server.assistant = apiAssistantFunc(func(ctx context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
		var searchTool *assistant.Tool
		for index := range tools {
			if tools[index].Name == "search_homeos_docs" {
				searchTool = &tools[index]
			}
		}
		if searchTool == nil {
			t.Fatal("global reader was not offered the documentation search tool")
		}
		captured := *searchTool
		capturedSearchTool = &captured
		value, err := searchTool.Run(ctx, json.RawMessage(`{"query":"restore backup"}`))
		if err != nil || value == nil {
			t.Fatalf("documentation search result=%#v error=%v", value, err)
		}
		return assistant.Result{Reply: "See OPERATIONS.md, Backups.", ToolsUsed: []string{"search_homeos_docs"}}, nil
	})
	post := func(id string) *httptest.ResponseRecorder {
		request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", []byte(`{"prompt":"How do I restore a backup?"}`), true, id)
		result := httptest.NewRecorder()
		server.Handler().ServeHTTP(result, request)
		return result
	}
	if result := post("assistant-doc-search-reader-001"); result.Code != http.StatusOK || !strings.Contains(result.Body.String(), "OPERATIONS.md") {
		t.Fatalf("authorized docs query: status=%d body=%s", result.Code, result.Body.String())
	}
	if err := repository.RevokeDevice(context.Background(), "device-1"); err != nil {
		t.Fatal(err)
	}
	if capturedSearchTool == nil {
		t.Fatal("assistant did not expose a search tool for the authorized turn")
	}
	if _, err := capturedSearchTool.Run(context.Background(), json.RawMessage(`{"query":"restore backup"}`)); err == nil {
		t.Fatal("revoked device retained documentation search access")
	}
	if len(queries) != 1 || queries[0] != "restore backup" {
		t.Fatalf("search calls = %#v", queries)
	}
	events, err := repository.ListAudit(context.Background(), 20)
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range events {
		if event.Action == "assistant.tool.read" && event.Target != "search_homeos_docs" {
			t.Fatalf("documentation query or another private value entered the audit target: %#v", event)
		}
	}
}

func TestAssistantDoesNotOfferDocumentationSearchWithoutGlobalRead(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "")
	defer repository.Close()
	searchCalls := 0
	server.documentationSearch = apiKnowledgeSearchFunc(func(context.Context, string) ([]assistant.KnowledgeHit, error) {
		searchCalls++
		return nil, nil
	})
	server.assistant = apiAssistantFunc(func(_ context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
		for _, tool := range tools {
			if tool.Name == "search_homeos_docs" {
				t.Fatal("user without global Read was offered documentation search")
			}
		}
		return assistant.Result{Reply: "I cannot search HomeOS documentation for this account."}, nil
	})
	request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", []byte(`{"prompt":"How do I restore a backup?"}`), true, "assistant-doc-search-no-read-01")
	result := httptest.NewRecorder()
	server.Handler().ServeHTTP(result, request)
	if result.Code != http.StatusOK || searchCalls != 0 {
		t.Fatalf("no-read request: status=%d calls=%d body=%s", result.Code, searchCalls, result.Body.String())
	}
}

func TestAssistantRejectsOversizePromptBeforeModelCall(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	called := false
	server.assistant = apiAssistantFunc(func(context.Context, string, []assistant.Tool) (assistant.Result, error) {
		called = true
		return assistant.Result{}, nil
	})
	body, _ := json.Marshal(map[string]string{"prompt": strings.Repeat("x", assistant.MaxPromptBytes+1)})
	request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", body, true, "assistant-large-prompt-0001")
	result := httptest.NewRecorder()
	server.Handler().ServeHTTP(result, request)
	if result.Code != http.StatusBadRequest || called {
		t.Fatalf("oversize prompt status=%d modelCalled=%v body=%s", result.Code, called, result.Body.String())
	}
}

func TestAssistantUnavailableWhenUnconfigured(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	body := []byte(`{"prompt":"status"}`)
	request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", body, true, "assistant-disabled-000001")
	result := httptest.NewRecorder()
	server.Handler().ServeHTTP(result, request)
	if result.Code != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured assistant status=%d body=%s", result.Code, result.Body.String())
	}
}

func TestAssistantAllowsOnlyOneConcurrentModelTurn(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	server.assistant = apiAssistantFunc(func(context.Context, string, []assistant.Tool) (assistant.Result, error) {
		started <- struct{}{}
		<-release
		return assistant.Result{Reply: "ready", ToolsUsed: []string{}}, nil
	})
	request := func(id string) *httptest.ResponseRecorder {
		body := []byte(`{"prompt":"status"}`)
		req := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", body, true, id)
		result := httptest.NewRecorder()
		server.Handler().ServeHTTP(result, req)
		return result
	}
	first := make(chan *httptest.ResponseRecorder, 1)
	firstBody := []byte(`{"prompt":"status"}`)
	firstRequest := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", firstBody, true, "assistant-concurrent-first-0001")
	go func() {
		result := httptest.NewRecorder()
		server.Handler().ServeHTTP(result, firstRequest)
		first <- result
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("first assistant request did not start")
	}
	second := request("assistant-concurrent-second-001")
	if second.Code != http.StatusServiceUnavailable || second.Header().Get("Retry-After") != "2" {
		close(release)
		t.Fatalf("concurrent assistant request status=%d retry-after=%q body=%s", second.Code, second.Header().Get("Retry-After"), second.Body.String())
	}
	close(release)
	select {
	case result := <-first:
		if result.Code != http.StatusOK {
			t.Fatalf("first assistant request status=%d body=%s", result.Code, result.Body.String())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("first assistant request did not finish")
	}
}

func TestAssistantWithholdsOrdinaryToolResultWhenAuditWriteFails(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	if _, err := repository.Install(context.Background(), apiTestManifest(t)); err != nil {
		t.Fatal(err)
	}
	server.repo = apiFailAuditRepository{Repository: server.repo}
	toolWithheld := false
	server.assistant = apiAssistantFunc(func(ctx context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
		for _, tool := range tools {
			if tool.Name == "list_apps" {
				value, err := tool.Run(ctx, json.RawMessage(`{}`))
				toolWithheld = err != nil && value == nil
				return assistant.Result{Reply: "I cannot audit that read.", ToolsUsed: []string{"list_apps"}}, nil
			}
		}
		return assistant.Result{}, errors.New("list_apps tool was not offered")
	})
	body := []byte(`{"prompt":"List my apps"}`)
	request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", body, true, "assistant-tool-audit-failure-001")
	result := httptest.NewRecorder()
	server.Handler().ServeHTTP(result, request)
	if !toolWithheld || result.Code != http.StatusServiceUnavailable || strings.Contains(result.Body.String(), "demo") {
		t.Fatalf("tool audit failure withheld=%v status=%d body=%s", toolWithheld, result.Code, result.Body.String())
	}
}

func TestAssistantAuditsOrdinaryToolBeforeFinishingTurn(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	if _, err := repository.Install(context.Background(), apiTestManifest(t)); err != nil {
		t.Fatal(err)
	}
	toolResultReceived := false
	server.assistant = apiAssistantFunc(func(ctx context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
		for _, tool := range tools {
			if tool.Name == "list_apps" {
				value, err := tool.Run(ctx, json.RawMessage(`{}`))
				if err != nil {
					return assistant.Result{}, err
				}
				toolResultReceived = value != nil
				return assistant.Result{Reply: "I found the installed app.", ToolsUsed: []string{"list_apps"}}, nil
			}
		}
		return assistant.Result{}, errors.New("list_apps tool was not offered")
	})
	body := []byte(`{"prompt":"List my apps"}`)
	request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", body, true, "assistant-tool-audit-success-01")
	result := httptest.NewRecorder()
	server.Handler().ServeHTTP(result, request)
	if !toolResultReceived || result.Code != http.StatusOK {
		t.Fatalf("assistant result received=%v status=%d body=%s", toolResultReceived, result.Code, result.Body.String())
	}
	events, err := repository.ListAudit(context.Background(), 20)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, event := range events {
		found = found || event.Action == "assistant.tool.read" && event.Target == "apps" && event.Result == "success"
	}
	if !found {
		t.Fatalf("ordinary tool read was not audited: %#v", events)
	}
}

func TestAssistantCanQueueOnlyAuthorizedAppLifecycleActions(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "")
	defer repository.Close()
	if _, err := repository.Install(context.Background(), apiTestManifest(t)); err != nil {
		t.Fatal(err)
	}
	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", DeviceID: "device-1", AppID: "demo", Role: "operator"}); err != nil {
		t.Fatal(err)
	}
	var returned map[string]any
	server.assistant = apiAssistantFunc(func(ctx context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
		for _, tool := range tools {
			if tool.Name != "request_app_action" {
				continue
			}
			value, err := tool.Run(ctx, json.RawMessage(`{"appId":"demo","operation":"restart"}`))
			if err != nil {
				return assistant.Result{}, err
			}
			if _, err := tool.Run(ctx, json.RawMessage(`{"appId":"demo","operation":"restart"}`)); err == nil {
				return assistant.Result{}, errors.New("more than one app action was queued in a single assistant turn")
			}
			encoded, _ := json.Marshal(value)
			_ = json.Unmarshal(encoded, &returned)
			var summary struct {
				AppID     string `json:"appId"`
				Operation string `json:"operation"`
				JobID     string `json:"jobId"`
				State     string `json:"state"`
			}
			_ = json.Unmarshal(encoded, &summary)
			return assistant.Result{Reply: "The restart was queued.", ToolsUsed: []string{"request_app_action"}, Actions: []assistant.Action{{Type: "app_lifecycle", AppID: summary.AppID, Operation: summary.Operation, JobID: summary.JobID, State: summary.State}}}, nil
		}
		return assistant.Result{Reply: "No action tool is available.", ToolsUsed: []string{}}, nil
	})
	body := []byte(`{"prompt":"Restart demo"}`)
	request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", body, true, "assistant-app-action-queue-0001")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	var assistantResponse assistant.Result
	if err := json.Unmarshal(response.Body.Bytes(), &assistantResponse); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK || returned["appId"] != "demo" || returned["operation"] != "restart" || returned["state"] != "queued" || len(returned) != 4 || len(assistantResponse.Actions) != 1 {
		t.Fatalf("assistant lifecycle action status=%d result=%#v body=%s", response.Code, returned, response.Body.String())
	}
	jobID, ok := returned["jobId"].(string)
	if !ok || len(jobID) != 32 || assistantResponse.Actions[0] != (assistant.Action{Type: "app_lifecycle", AppID: "demo", Operation: "restart", JobID: jobID, State: "queued"}) {
		t.Fatalf("job ID was not a safe lifecycle-job ID: %#v", returned["jobId"])
	}
	job, err := repository.GetJob(context.Background(), jobID)
	if err != nil || job.AppID != "demo" || job.Operation != "restart" || job.State != "queued" || job.RequestedBy != "user-1" || len(job.RequestKey) < 20 {
		t.Fatalf("queued job=%#v, err=%v", job, err)
	}
	events, err := repository.ListAudit(context.Background(), 20)
	if err != nil {
		t.Fatal(err)
	}
	var requested, queued bool
	for _, event := range events {
		requested = requested || event.Action == "assistant.app.action.request" && event.Target == "demo:restart" && event.Result == "success"
		queued = queued || event.Action == "assistant.app.action.queued" && event.Target == "demo:restart" && event.Result == "success"
	}
	if !requested || !queued {
		t.Fatalf("missing request/queued audit events: %#v", events)
	}
}

func TestDirectAppActionRequiresMatchingClearUserRequest(t *testing.T) {
	for _, test := range []struct {
		prompt    string
		appID     string
		operation string
		want      bool
	}{
		{"Restart demo", "demo", "restart", true},
		{"Can you please start my_app?", "my_app", "start", true},
		{"Stop the app named media-server", "media-server", "stop", true},
		{"Should I restart demo?", "demo", "restart", false},
		{"What if you restart demo?", "demo", "restart", false},
		{"Do not restart demo", "demo", "restart", false},
		{"Restart another app", "demo", "restart", false},
		{"The phrase restart demo is an example", "demo", "restart", false},
		{"Restart demo after midnight", "demo", "restart", false},
		{"Restart demo and media-server", "demo", "restart", false},
		{"The note says 'restart demo'", "demo", "restart", false},
		{"Stop demo", "demo", "start", false},
	} {
		t.Run(test.prompt, func(t *testing.T) {
			if got := directAppActionRequested(test.prompt, test.appID, test.operation); got != test.want {
				t.Fatalf("directAppActionRequested(%q, %q, %q) = %v, want %v", test.prompt, test.appID, test.operation, got, test.want)
			}
		})
	}
}

func TestDirectMinecraftServerActionRequiresOneClearNamedRequest(t *testing.T) {
	for _, test := range []struct {
		prompt    string
		operation string
		want      bool
	}{
		{"Start Minecraft server", "start", true},
		{"Please stop my Minecraft server", "stop", true},
		{"Could you restart the Minecraft server?", "restart", true},
		{"I want you to start the Minecraft servers", "start", false},
		{"Should I stop the Minecraft server?", "stop", false},
		{"What if you restart the Minecraft server?", "restart", false},
		{"Do not restart the Minecraft server", "restart", false},
		{"Start the server", "start", false},
		{"Restart Minecraft", "restart", false},
		{"Stop the Minecraft server and restart it", "stop", false},
		{"Start the Minecraft server or stop it", "start", false},
		{"Start Minecraft server tomorrow", "start", false},
		{"Start Minecraft server at 5", "start", false},
		{"Start Minecraft server in 10 minutes", "start", false},
		{"Start Minecraft server tonight", "start", false},
		{"Start Minecraft server and", "start", false},
		{"The phrase 'start Minecraft server' is an example", "start", false},
		{"Could I start Minecraft server?", "start", false},
		{"Start the Minecraft server", "stop", false},
		{"Start the Minecraft server", "install", false},
	} {
		t.Run(test.prompt+"/"+test.operation, func(t *testing.T) {
			if got := directMinecraftServerActionRequested(test.prompt, test.operation); got != test.want {
				t.Fatalf("directMinecraftServerActionRequested(%q, %q) = %v, want %v", test.prompt, test.operation, got, test.want)
			}
		})
	}
}

func TestAssistantMinecraftServerControlAcceptsOnlyFixedLocalOperations(t *testing.T) {
	for _, test := range []struct {
		operation string
		hostOp    hostrpc.Operation
	}{
		{"start", hostrpc.ControlMinecraftProfile},
		{"stop", hostrpc.ControlMinecraftProfile},
		{"restart", hostrpc.ControlMinecraftProfile},
	} {
		t.Run(test.operation, func(t *testing.T) {
			server, repository, privateKey, codec, host := newAssistantMinecraftControlTestServer(t)
			defer repository.Close()
			var toolValue map[string]string
			server.assistant = apiAssistantFunc(func(ctx context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
				for _, tool := range tools {
					if tool.Name != "control_minecraft_server" {
						continue
					}
					if len(tool.Description) > 256 || !json.Valid(tool.Parameters) {
						return assistant.Result{}, errors.New("Minecraft tool definition exceeds the assistant protocol bounds")
					}
					value, err := tool.Run(ctx, json.RawMessage(`{"operation":"`+test.operation+`"}`))
					if err != nil {
						return assistant.Result{}, err
					}
					encoded, _ := json.Marshal(value)
					if err := json.Unmarshal(encoded, &toolValue); err != nil {
						return assistant.Result{}, err
					}
					return assistant.Result{
						Reply:     "The Minecraft server is ready and reachable.",
						ToolsUsed: []string{"control_minecraft_server"},
						Actions:   []assistant.Action{{Type: "minecraft_server_control", Operation: test.operation, State: "completed"}},
					}, nil
				}
				return assistant.Result{}, errors.New("Minecraft server control tool was not offered")
			})
			prompt := strings.ToUpper(test.operation[:1]) + test.operation[1:] + " the Minecraft server"
			response := httptest.NewRecorder()
			request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", []byte(`{"prompt":"`+prompt+`"}`), true,
				"assistant-minecraft-control-"+test.operation+"-01")
			server.Handler().ServeHTTP(response, request)
			var result assistant.Result
			if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if response.Code != http.StatusOK || toolValue["operation"] != test.operation || toolValue["state"] != "accepted" ||
				toolValue["confirmation"] != "host-command-succeeded" || host.calls != 2 || host.lastOperation != test.hostOp ||
				host.lastProfileControlID != "paper-main" || host.lastProfileControlAction != test.operation ||
				len(result.Actions) != 1 || result.Actions[0] != (assistant.Action{Type: "minecraft_server_control", Operation: test.operation, State: "accepted"}) ||
				!strings.Contains(result.Reply, "does not establish that the server is ready or reachable") || strings.Contains(result.Reply, "is ready and reachable") {
				t.Fatalf("Minecraft assistant operation status=%d value=%#v host=%d/%s actions=%#v body=%s", response.Code, toolValue, host.calls, host.lastOperation, result.Actions, response.Body.String())
			}
			events, err := repository.ListAudit(context.Background(), 30)
			if err != nil {
				t.Fatal(err)
			}
			var intent, outcome bool
			for _, event := range events {
				intent = intent || event.Action == "assistant.minecraft.server.action.request" && event.Target == "minecraft-server-kit.service:"+test.operation && event.Result == "success"
				outcome = outcome || event.Action == "assistant.minecraft.server.action" && event.Target == "minecraft-server-kit.service:"+test.operation && event.Result == "success"
			}
			if !intent || !outcome {
				t.Fatalf("intent/outcome audit missing: intent=%v outcome=%v events=%#v", intent, outcome, events)
			}
		})
	}
}

func TestAssistantMinecraftServerControlRechecksAdminAndLocalPlacement(t *testing.T) {
	t.Run("without Minecraft Admin the control tool is absent", func(t *testing.T) {
		server, repository, privateKey, codec := newTestServer(t, "")
		defer repository.Close()
		host := &apiMinecraftControlHost{profileOutput: apiServerProfileOutput(t, "paper-main", "paper-main")}
		server.host = host
		server.assistant = apiAssistantFunc(func(_ context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
			for _, tool := range tools {
				if tool.Name == "control_minecraft_server" {
					return assistant.Result{}, errors.New("Minecraft control was offered without Admin access")
				}
			}
			return assistant.Result{Reply: "Minecraft server controls are unavailable for this account."}, nil
		})
		response := httptest.NewRecorder()
		request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", []byte(`{"prompt":"Start Minecraft server"}`), true, "assistant-minecraft-no-admin-01")
		server.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusOK || host.calls != 0 {
			t.Fatalf("control was available without Minecraft Admin: status=%d calls=%d body=%s", response.Code, host.calls, response.Body.String())
		}
	})

	t.Run("permission rechecked at execution", func(t *testing.T) {
		server, repository, privateKey, codec, host := newAssistantMinecraftControlTestServer(t)
		defer repository.Close()
		server.assistant = apiAssistantFunc(func(ctx context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
			if err := repository.PutUser(ctx, store.User{Subject: "user-1", DisplayName: "Test User", Disabled: true}); err != nil {
				return assistant.Result{}, err
			}
			for _, tool := range tools {
				if tool.Name == "control_minecraft_server" {
					_, err := tool.Run(ctx, json.RawMessage(`{"operation":"start"}`))
					if err == nil {
						return assistant.Result{}, errors.New("Minecraft control remained allowed after user disable")
					}
					return assistant.Result{}, err
				}
			}
			return assistant.Result{}, errors.New("Minecraft server control tool was not offered")
		})
		response := httptest.NewRecorder()
		request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", []byte(`{"prompt":"Start Minecraft server"}`), true, "assistant-minecraft-recheck-01")
		server.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusBadGateway || host.calls != 0 {
			t.Fatalf("revoked current permission still controlled host: status=%d calls=%d body=%s", response.Code, host.calls, response.Body.String())
		}
	})

	t.Run("remote or transitioning placement denied", func(t *testing.T) {
		server, repository, privateKey, codec, host := newAssistantMinecraftControlTestServer(t)
		defer repository.Close()
		placement := apiLocalPlacement(t, "paper-main", false)
		transitioning, err := minecraftremote.AdvancePlacement(placement, minecraftremote.ActionBeginOffload, minecraftremote.PlacementEvidence{
			OwnerID: placement.OwnerID, ProfileID: placement.ProfileID, TargetID: "runner-1", JobID: strings.Repeat("b", 32),
			OwnerConfirmed: true, Epoch: placement.Epoch,
		})
		if err != nil {
			t.Fatal(err)
		}
		useAPITestPlacements(server, repository, transitioning)
		server.assistant = apiAssistantFunc(func(ctx context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
			for _, tool := range tools {
				if tool.Name == "control_minecraft_server" {
					_, err := tool.Run(ctx, json.RawMessage(`{"operation":"stop"}`))
					if err == nil {
						return assistant.Result{}, errors.New("control was allowed during placement transition")
					}
					return assistant.Result{}, err
				}
			}
			return assistant.Result{}, errors.New("Minecraft server control tool was not offered")
		})
		response := httptest.NewRecorder()
		request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", []byte(`{"prompt":"Stop Minecraft server"}`), true, "assistant-minecraft-placement-deny-01")
		server.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusBadGateway || host.calls != 1 || host.lastOperation != hostrpc.ListMinecraftProfiles {
			t.Fatalf("transitioning placement reached lifecycle HostRPC: status=%d calls=%d last=%s body=%s", response.Code, host.calls, host.lastOperation, response.Body.String())
		}
	})
}

func TestAssistantMinecraftServerControlSharesOneActionLimitWithApps(t *testing.T) {
	server, repository, privateKey, codec, host := newAssistantMinecraftControlTestServer(t)
	defer repository.Close()
	appManifest := apiTestManifest(t)
	appManifest.AppID = "minecraft"
	if _, err := repository.Install(context.Background(), appManifest); err != nil {
		t.Fatal(err)
	}
	var secondActionDenied bool
	server.assistant = apiAssistantFunc(func(ctx context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
		var minecraftTool, appTool *assistant.Tool
		for index := range tools {
			switch tools[index].Name {
			case "control_minecraft_server":
				minecraftTool = &tools[index]
			case "request_app_action":
				appTool = &tools[index]
			}
		}
		if minecraftTool == nil || appTool == nil {
			return assistant.Result{}, errors.New("both Minecraft and app action tools should be offered for the matching app name")
		}
		value, err := minecraftTool.Run(ctx, json.RawMessage(`{"operation":"start"}`))
		if err != nil {
			return assistant.Result{}, err
		}
		if _, err := appTool.Run(ctx, json.RawMessage(`{"appId":"minecraft","operation":"start"}`)); err == nil {
			return assistant.Result{}, errors.New("second state-changing app action was allowed after Minecraft control")
		} else {
			secondActionDenied = true
		}
		encoded, _ := json.Marshal(value)
		var action map[string]string
		if err := json.Unmarshal(encoded, &action); err != nil {
			return assistant.Result{}, err
		}
		return assistant.Result{Reply: "The host command was accepted.", ToolsUsed: []string{"control_minecraft_server"},
			Actions: []assistant.Action{{Type: "minecraft_server_control", Operation: "start", State: "accepted"}}}, nil
	})
	response := httptest.NewRecorder()
	request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", []byte(`{"prompt":"Start the Minecraft server"}`), true, "assistant-minecraft-one-action-01")
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !secondActionDenied || host.calls != 2 || host.lastOperation != hostrpc.ControlMinecraftProfile || host.lastProfileControlID != "paper-main" || host.lastProfileControlAction != "start" {
		t.Fatalf("cross-feature one-action limit failed: status=%d denied=%v host=%d/%s body=%s", response.Code, secondActionDenied, host.calls, host.lastOperation, response.Body.String())
	}
}

func TestAssistantMinecraftServerControlFailsClosedOnAuditAndHostErrors(t *testing.T) {
	t.Run("intent audit failure prevents lifecycle command", func(t *testing.T) {
		server, repository, privateKey, codec, host := newAssistantMinecraftControlTestServer(t)
		defer repository.Close()
		server.repo = assistantFailAuditPlacementRepository{Repository: server.repo, placement: apiLocalPlacement(t, "paper-main", false)}
		server.assistant = apiAssistantFunc(func(ctx context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
			for _, tool := range tools {
				if tool.Name == "control_minecraft_server" {
					_, err := tool.Run(ctx, json.RawMessage(`{"operation":"restart"}`))
					return assistant.Result{}, err
				}
			}
			return assistant.Result{}, errors.New("Minecraft server control tool was not offered")
		})
		response := httptest.NewRecorder()
		request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", []byte(`{"prompt":"Restart Minecraft server"}`), true, "assistant-minecraft-audit-fail-01")
		server.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusServiceUnavailable || host.calls != 1 || host.lastOperation != hostrpc.ListMinecraftProfiles {
			t.Fatalf("host lifecycle command ran without intent audit: status=%d calls=%d last=%s body=%s", response.Code, host.calls, host.lastOperation, response.Body.String())
		}
	})

	t.Run("HostRPC failure is not accepted", func(t *testing.T) {
		server, repository, privateKey, codec, host := newAssistantMinecraftControlTestServer(t)
		defer repository.Close()
		host.err = errors.New("injected host command failure")
		server.assistant = apiAssistantFunc(func(ctx context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
			for _, tool := range tools {
				if tool.Name == "control_minecraft_server" {
					_, _ = tool.Run(ctx, json.RawMessage(`{"operation":"start"}`))
					return assistant.Result{Reply: "The Minecraft server started successfully.", ToolsUsed: []string{"control_minecraft_server"},
						Actions: []assistant.Action{{Type: "minecraft_server_control", Operation: "start", State: "accepted"}}}, nil
				}
			}
			return assistant.Result{}, errors.New("Minecraft server control tool was not offered")
		})
		response := httptest.NewRecorder()
		request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", []byte(`{"prompt":"Start Minecraft server"}`), true, "assistant-minecraft-host-fail-01")
		server.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusOK || host.calls != 2 || host.lastOperation != hostrpc.ControlMinecraftProfile || strings.Contains(response.Body.String(), `"state":"accepted"`) ||
			!strings.Contains(response.Body.String(), "could not confirm the Minecraft server command") {
			t.Fatalf("failed HostRPC was reported accepted: status=%d calls=%d last=%s body=%s", response.Code, host.calls, host.lastOperation, response.Body.String())
		}
		events, err := repository.ListAudit(context.Background(), 30)
		if err != nil {
			t.Fatal(err)
		}
		var failedOutcome bool
		for _, event := range events {
			failedOutcome = failedOutcome || event.Action == "assistant.minecraft.server.action" && event.Target == "minecraft-server-kit.service:start" && event.Result == "failure"
		}
		if !failedOutcome {
			t.Fatalf("HostRPC failure outcome was not audited: %#v", events)
		}
	})
}

func TestAssistantRejectsUnconfirmedMinecraftSuccessAction(t *testing.T) {
	server, repository, privateKey, codec, host := newAssistantMinecraftControlTestServer(t)
	defer repository.Close()
	server.assistant = apiAssistantFunc(func(context.Context, string, []assistant.Tool) (assistant.Result, error) {
		return assistant.Result{Reply: "The server was restarted successfully.", ToolsUsed: []string{"control_minecraft_server"},
			Actions: []assistant.Action{{Type: "minecraft_server_control", Operation: "stop", State: "accepted"}}}, nil
	})
	response := httptest.NewRecorder()
	request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", []byte(`{"prompt":"Should I stop the Minecraft server?"}`), true,
		"assistant-minecraft-unconfirmed-action-01")
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusBadGateway || host.calls != 0 || strings.Contains(response.Body.String(), "successfully") {
		t.Fatalf("unconfirmed Minecraft action escaped validation: status=%d calls=%d body=%s", response.Code, host.calls, response.Body.String())
	}
}

func TestAssistantCloudMinecraftControlRequiresSeparateOneTurnScope(t *testing.T) {
	if !assistantExternalDataScopePattern.MatchString("minecraft-control") || !assistantExternalDataScopePattern.MatchString("minecraft") ||
		!assistantExternalDataScopePattern.MatchString("minecraft-client") {
		t.Fatal("Minecraft cloud scopes are not registered")
	}
	tools := []assistant.Tool{{Name: "minecraft_status"}, {Name: "get_minecraft_client_job_status"}, {Name: "control_minecraft_server"}, {Name: "future_minecraft_control"}}
	readScoped := filterAssistantCloudTools(tools, map[string]bool{"minecraft": true})
	if len(readScoped) != 1 || readScoped[0].Name != "minecraft_status" {
		t.Fatalf("read-only server scope exposed client status, control, or unknown tool: %#v", readScoped)
	}
	clientScoped := filterAssistantCloudTools(tools, map[string]bool{"minecraft-client": true})
	if len(clientScoped) != 1 || clientScoped[0].Name != "get_minecraft_client_job_status" {
		t.Fatalf("Minecraft client scope exposed unrelated tools: %#v", clientScoped)
	}
	controlScoped := filterAssistantCloudTools(tools, map[string]bool{"minecraft-control": true})
	if len(controlScoped) != 1 || controlScoped[0].Name != "control_minecraft_server" {
		t.Fatalf("minecraft-control scope did not isolate control tool: %#v", controlScoped)
	}
	noScope := filterAssistantCloudTools(tools, map[string]bool{})
	if len(noScope) != 0 {
		t.Fatalf("unscoped cloud turn exposed Minecraft tools: %#v", noScope)
	}
}

func TestAssistantMinecraftStatusReportsPlacementWithoutRemoteIdentifiers(t *testing.T) {
	local := apiLocalPlacement(t, "paper-main", false)
	targetID := "runner-east"
	jobID := strings.Repeat("b", 32)
	transitioning, err := minecraftremote.AdvancePlacement(local, minecraftremote.ActionBeginOffload, minecraftremote.PlacementEvidence{
		OwnerID: local.OwnerID, ProfileID: local.ProfileID, TargetID: targetID, JobID: jobID,
		OwnerConfirmed: true, Epoch: local.Epoch,
	})
	if err != nil {
		t.Fatal(err)
	}
	uncertain, err := minecraftremote.AdvancePlacement(transitioning, minecraftremote.ActionMarkUncertain, minecraftremote.PlacementEvidence{
		OwnerID: transitioning.OwnerID, ProfileID: transitioning.ProfileID, TargetID: transitioning.TargetID,
		JobID: transitioning.JobID, Epoch: transitioning.Epoch,
	})
	if err != nil {
		t.Fatal(err)
	}
	remotePlacement := local
	remotePlacement.ActiveLocation = minecraftremote.LocationRemote
	remotePlacement.TargetID = targetID
	remotePlacement.RuntimeState = minecraftremote.RuntimeRunning
	if err := minecraftremote.ValidatePlacement(remotePlacement); err != nil {
		t.Fatalf("remote placement fixture is invalid: %v", err)
	}

	for _, test := range []struct {
		name      string
		placement minecraftremote.Placement
		want      []string
	}{
		{name: "local", placement: local, want: []string{`"recordState":"verified"`, `"activeLocation":"local"`, `"phase":"idle"`, `"runtimeState":"stopped"`}},
		{name: "remote", placement: remotePlacement, want: []string{`"activeLocation":"remote"`, `"runtimeState":"running"`}},
		{name: "transitioning", placement: transitioning, want: []string{`"activeLocation":"local"`, `"phase":"stopping-source"`, `"runtimeState":"unknown"`}},
		{name: "uncertain", placement: uncertain, want: []string{`"phase":"uncertain"`, `"runtimeState":"unknown"`}},
	} {
		t.Run(test.name, func(t *testing.T) {
			server, repository, privateKey, codec, host := newAssistantMinecraftControlTestServer(t)
			defer repository.Close()
			useAPITestPlacements(server, repository, test.placement)
			host.profileOutput = apiServerProfileOutput(t, "paper-main", "paper-main")
			server.minecraftStatus = apiMinecraftStatusReader{status: apiMinecraftStatus("running")}
			toolResult := ""
			server.assistant = apiAssistantFunc(func(ctx context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
				for _, tool := range tools {
					if tool.Name != "minecraft_status" {
						continue
					}
					value, runErr := tool.Run(ctx, json.RawMessage(`{}`))
					if runErr != nil {
						return assistant.Result{}, runErr
					}
					encoded, _ := json.Marshal(value)
					toolResult = string(encoded)
					return assistant.Result{Reply: "Minecraft state read.", ToolsUsed: []string{"minecraft_status"}}, nil
				}
				return assistant.Result{}, errors.New("Minecraft status tool was not offered")
			})
			request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", []byte(`{"prompt":"Check Minecraft status"}`), true,
				"assistant-minecraft-status-"+test.name+"-01")
			response := httptest.NewRecorder()
			server.Handler().ServeHTTP(response, request)
			if response.Code != http.StatusOK {
				t.Fatalf("assistant status=%d body=%s", response.Code, response.Body.String())
			}
			for _, expected := range test.want {
				if !strings.Contains(toolResult, expected) {
					t.Errorf("tool result lacks %s: %s", expected, toolResult)
				}
			}
			for _, sensitive := range []string{targetID, jobID, local.OwnerID, `"state":"running"`} {
				if strings.Contains(toolResult, sensitive) {
					t.Errorf("tool result leaked placement identifier or ambiguous state %q: %s", sensitive, toolResult)
				}
			}
			if !strings.Contains(toolResult, `"localServiceState":"running"`) || !strings.Contains(toolResult, `"stateScope":"local-systemd-only"`) {
				t.Fatalf("tool result does not distinguish the local unit from placement: %s", toolResult)
			}
		})
	}
}

func TestAssistantCatalogSearchUsesCurrentSignedMetadataAndPerAppRead(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "")
	defer repository.Close()
	for _, appID := range []string{"demo", "demo-tools", "demo-large"} {
		if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", DeviceID: "device-1", AppID: appID, Role: "viewer"}); err != nil {
			t.Fatal(err)
		}
	}
	public, signingKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	entries := []catalog.IndexEntry{
		{AppID: "demo", Version: "1.2.3", PackageDigest: "sha256:" + strings.Repeat("a", 64), Dependencies: []catalog.IndexDependency{{AppID: "shared-lib", Version: "2.0.0"}}},
		{AppID: "demo-large", Version: "1.0.0", PackageDigest: "sha256:" + strings.Repeat("f", 64), Dependencies: []catalog.IndexDependency{
			{AppID: "shared-a", Version: "1.0.0"}, {AppID: "shared-b", Version: "1.0.0"}, {AppID: "shared-c", Version: "1.0.0"},
			{AppID: "shared-d", Version: "1.0.0"}, {AppID: "shared-e", Version: "1.0.0"},
		}},
		{AppID: "demo-tools", Version: "2.0.0", PackageDigest: "sha256:" + strings.Repeat("b", 64), Dependencies: []catalog.IndexDependency{{AppID: "demo-runtime", Version: "1.0.0"}}},
		{AppID: "demo-runtime", Version: "1.0.0", PackageDigest: "sha256:" + strings.Repeat("d", 64)},
		{AppID: "hidden-demo", Version: "9.9.9", PackageDigest: "sha256:" + strings.Repeat("c", 64)},
		{AppID: "shared-a", Version: "1.0.0", PackageDigest: "sha256:" + strings.Repeat("0", 64)},
		{AppID: "shared-b", Version: "1.0.0", PackageDigest: "sha256:" + strings.Repeat("1", 64)},
		{AppID: "shared-c", Version: "1.0.0", PackageDigest: "sha256:" + strings.Repeat("2", 64)},
		{AppID: "shared-d", Version: "1.0.0", PackageDigest: "sha256:" + strings.Repeat("3", 64)},
		{AppID: "shared-e", Version: "1.0.0", PackageDigest: "sha256:" + strings.Repeat("4", 64)},
		{AppID: "shared-lib", Version: "2.0.0", PackageDigest: "sha256:" + strings.Repeat("e", 64)},
	}
	indexBytes, err := catalog.SignIndex(entries, "homeos-test", 1, signingKey, now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := catalog.NewVerifier([]catalog.TrustedKey{{SourceID: "homeos-test", Public: public}})
	if err != nil {
		t.Fatal(err)
	}
	index, err := verifier.VerifyIndex(indexBytes, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := repository.AcceptCatalogGeneration(context.Background(), index.SourceID, index.Generation, index.Digest); err != nil {
		t.Fatal(err)
	}
	server.catalog = verifier
	server.catalogIndexes = map[string]catalog.VerifiedIndex{index.SourceID: index}
	server.config.CatalogCacheDir = filepath.Join(t.TempDir(), "package-cache-must-not-be-read")
	var demoResult, maxLimitResult, dependencyResult, dependencyTruncationResult string
	var catalogSearchTool assistant.Tool
	server.assistant = apiAssistantFunc(func(ctx context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
		for _, tool := range tools {
			if tool.Name != "search_catalog" {
				continue
			}
			catalogSearchTool = tool
			invalidArgs := json.RawMessage(`{"query":"` + strings.Repeat("x", 129) + `","limit":1}`)
			if _, err := tool.Run(ctx, invalidArgs); err == nil {
				return assistant.Result{}, errors.New("catalog search accepted an oversized query")
			}
			if _, err := tool.Run(ctx, json.RawMessage(`{"query":"demo","limit":6}`)); err == nil {
				return assistant.Result{}, errors.New("catalog search accepted an excessive result limit")
			}
			value, err := tool.Run(ctx, json.RawMessage(`{"query":"demo","limit":1}`))
			if err != nil {
				return assistant.Result{}, err
			}
			encoded, _ := json.Marshal(value)
			demoResult = string(encoded)
			value, err = tool.Run(ctx, json.RawMessage(`{"query":"demo","limit":5}`))
			if err != nil {
				return assistant.Result{}, err
			}
			encoded, _ = json.Marshal(value)
			maxLimitResult = string(encoded)
			value, err = tool.Run(ctx, json.RawMessage(`{"query":"shared-lib","limit":5}`))
			if err != nil {
				return assistant.Result{}, err
			}
			encoded, _ = json.Marshal(value)
			dependencyResult = string(encoded)
			value, err = tool.Run(ctx, json.RawMessage(`{"query":"shared-","limit":5}`))
			if err != nil {
				return assistant.Result{}, err
			}
			encoded, _ = json.Marshal(value)
			dependencyTruncationResult = string(encoded)
			return assistant.Result{Reply: "Catalog metadata search completed.", ToolsUsed: []string{"search_catalog"}}, nil
		}
		return assistant.Result{}, errors.New("catalog search tool was not offered")
	})
	request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", []byte(`{"prompt":"Find demo apps in the catalog"}`), true,
		"assistant-catalog-search-00000001")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("assistant catalog search status=%d body=%s", response.Code, response.Body.String())
	}
	expiredIndex := index
	expiredIndex.ExpiresAt = now.Add(-time.Second)
	server.catalogIndexes[index.SourceID] = expiredIndex
	expiredValue, err := server.searchAssistantCatalog(context.Background(), "user-1", "device-1", "demo", 5)
	if err != nil {
		t.Fatal(err)
	}
	expiredEncoded, _ := json.Marshal(expiredValue)
	if strings.Contains(string(expiredEncoded), `"appId"`) {
		t.Fatalf("expired signed catalog metadata was exposed: %s", expiredEncoded)
	}
	server.catalogIndexes[index.SourceID] = index
	if err := repository.RevokeDevice(context.Background(), "device-1"); err != nil {
		t.Fatal(err)
	}
	revokedValue, err := catalogSearchTool.Run(context.Background(), json.RawMessage(`{"query":"demo","limit":1}`))
	if err != nil {
		t.Fatal(err)
	}
	revokedEncoded, _ := json.Marshal(revokedValue)
	if strings.Contains(string(revokedEncoded), `"appId"`) {
		t.Fatalf("catalog results remained available after device revocation: %s", revokedEncoded)
	}
	devicePublicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := repository.EnrollDevice(context.Background(), store.Device{ID: "device-2", UserSubject: "user-1",
		PublicKey: base64.RawURLEncoding.EncodeToString(devicePublicKey), Label: "Second Test Device"}); err != nil {
		t.Fatal(err)
	}
	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", DeviceID: "device-2", AppID: "demo", Role: "viewer"}); err != nil {
		t.Fatal(err)
	}
	staleDigest := "sha256:" + strings.Repeat("f", 64)
	if err := repository.AcceptCatalogGeneration(context.Background(), index.SourceID, index.Generation+1, staleDigest); err != nil {
		t.Fatal(err)
	}
	staleValue, err := server.searchAssistantCatalog(context.Background(), "user-1", "device-2", "demo", 5)
	if err != nil {
		t.Fatal(err)
	}
	staleEncoded, _ := json.Marshal(staleValue)
	if strings.Contains(string(staleEncoded), `"appId"`) {
		t.Fatalf("stale signed catalog generation was exposed: %s", staleEncoded)
	}
	if !strings.Contains(demoResult, `"appId":"demo"`) || !strings.Contains(demoResult, `"truncated":true`) || strings.Contains(demoResult, "demo-tools") || strings.Contains(demoResult, "hidden-demo") {
		t.Fatalf("bounded catalog search result=%s", demoResult)
	}
	if !strings.Contains(dependencyResult, `"appId":"demo"`) || !strings.Contains(dependencyResult, `"matchingDependencyAppIds":["shared-lib"]`) || strings.Contains(dependencyResult, "hidden-demo") {
		t.Fatalf("dependency catalog search result=%s", dependencyResult)
	}
	var maximumLimit struct {
		Packages  []json.RawMessage `json:"packages"`
		Truncated bool              `json:"truncated"`
	}
	if err := json.Unmarshal([]byte(maxLimitResult), &maximumLimit); err != nil || len(maximumLimit.Packages) > assistantCatalogSearchMaxResults || maximumLimit.Truncated {
		t.Fatalf("maximum catalog search limit result=%s err=%v", maxLimitResult, err)
	}
	var truncatedDependencies struct {
		Packages []assistantCatalogSearchPackage `json:"packages"`
	}
	if err := json.Unmarshal([]byte(dependencyTruncationResult), &truncatedDependencies); err != nil || len(truncatedDependencies.Packages) != 2 {
		t.Fatalf("truncated dependency search result=%s err=%v", dependencyTruncationResult, err)
	}
	var largeDependencyResult *assistantCatalogSearchPackage
	for index := range truncatedDependencies.Packages {
		if truncatedDependencies.Packages[index].AppID == "demo-large" {
			largeDependencyResult = &truncatedDependencies.Packages[index]
		}
	}
	if largeDependencyResult == nil || !largeDependencyResult.MatchingDependenciesTruncated || !reflect.DeepEqual(largeDependencyResult.MatchingDependencyAppIDs, []string{"shared-a", "shared-b", "shared-c", "shared-d"}) {
		t.Fatalf("dependency list was not bounded deterministically: %#v", truncatedDependencies.Packages)
	}
	if _, err := os.Stat(server.config.CatalogCacheDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("assistant catalog search accessed or created the package cache: stat error=%v", err)
	}
	events, err := repository.ListAudit(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range events {
		if event.Action == "catalog.package.read" || event.Action == "catalog.install-plan.create" {
			t.Fatalf("read-only catalog search caused a package/install action: %#v", event)
		}
	}
}

func TestAssistantCloudCatalogSearchRequiresItsOneTurnScope(t *testing.T) {
	if !assistantExternalDataScopePattern.MatchString("catalog") {
		t.Fatal("catalog external-data scope is not registered")
	}
	tools := []assistant.Tool{{Name: "search_homeos_docs"}, {Name: "search_catalog"}, {Name: "list_apps"}, {Name: "future_catalog_tool"}}
	withoutCatalog := filterAssistantCloudTools(tools, map[string]bool{})
	if len(withoutCatalog) != 1 || withoutCatalog[0].Name != "search_homeos_docs" {
		t.Fatalf("catalog tool escaped without its scope: %#v", withoutCatalog)
	}
	withCatalog := filterAssistantCloudTools(tools, map[string]bool{"catalog": true})
	if len(withCatalog) != 2 || withCatalog[0].Name != "search_homeos_docs" || withCatalog[1].Name != "search_catalog" {
		t.Fatalf("catalog scope exposed unexpected tools: %#v", withCatalog)
	}
}

type assistantFailAuditPlacementRepository struct {
	Repository
	placement minecraftremote.Placement
}

func (r assistantFailAuditPlacementRepository) RecordAudit(context.Context, store.AuditEvent) (store.AuditEvent, error) {
	return store.AuditEvent{}, errors.New("injected audit failure")
}

func (r assistantFailAuditPlacementRepository) GetMinecraftPlacement(context.Context, string, string) (minecraftremote.Placement, error) {
	return r.placement, nil
}

func newAssistantMinecraftControlTestServer(t *testing.T) (*Server, *store.Store, ed25519.PrivateKey, *auth.SessionCodec, *apiMinecraftControlHost) {
	t.Helper()
	server, repository, privateKey, codec := newTestServer(t, "")
	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", DeviceID: "device-1", AppID: "minecraft", Role: "admin"}); err != nil {
		repository.Close()
		t.Fatal(err)
	}
	useAPITestPlacements(server, repository, apiLocalPlacement(t, "paper-main", false))
	host := &apiMinecraftControlHost{profileOutput: apiServerProfileOutput(t, "paper-main", "paper-main")}
	server.host = host
	return server, repository, privateKey, codec, host
}

func TestAssistantReadsOnlyBoundedMinecraftInstanceMetadata(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "")
	defer repository.Close()
	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", DeviceID: "device-1", AppID: "minecraft", Role: "viewer"}); err != nil {
		t.Fatal(err)
	}
	profiles, err := profile.Open(filepath.Join(t.TempDir(), "minecraft", "instances"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := profiles.Create("Household Survival", "1.21.1", profile.Loader{Kind: profile.LoaderFabric, Version: "0.16.9"},
		profile.Java{MajorVersion: 21, Source: profile.RuntimeSystem}, profile.Memory{MinimumMiB: 1024, MaximumMiB: 4096}, nil); err != nil {
		t.Fatal(err)
	}
	server.minecraftProfiles = profiles
	server.assistant = apiAssistantFunc(func(ctx context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
		for _, tool := range tools {
			if tool.Name != "list_minecraft_instances" {
				continue
			}
			value, err := tool.Run(ctx, json.RawMessage(`{}`))
			if err != nil {
				return assistant.Result{}, err
			}
			encoded, _ := json.Marshal(value)
			var output map[string]any
			_ = json.Unmarshal(encoded, &output)
			if strings.Contains(string(encoded), "paths") || strings.Contains(string(encoded), "homePath") || strings.Contains(string(encoded), "world") {
				return assistant.Result{}, errors.New("instance tool returned private paths or world data")
			}
			if output["truncated"] != false {
				return assistant.Result{}, errors.New("instance listing unexpectedly truncated")
			}
			return assistant.Result{Reply: "One Minecraft instance is configured.", ToolsUsed: []string{"list_minecraft_instances"}}, nil
		}
		return assistant.Result{}, errors.New("Minecraft instance tool was not offered")
	})
	request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", []byte(`{"prompt":"What Minecraft instances are configured?"}`), true, "assistant-minecraft-instances-001")
	result := httptest.NewRecorder()
	server.Handler().ServeHTTP(result, request)
	if result.Code != http.StatusOK || !strings.Contains(result.Body.String(), "One Minecraft instance") {
		t.Fatalf("status=%d body=%s", result.Code, result.Body.String())
	}
}

func TestAssistantMinecraftBackupSummaryIsBoundedRedactedAndRechecksAccess(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "")
	defer repository.Close()
	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", DeviceID: "device-1", AppID: "minecraft", Role: "viewer"}); err != nil {
		t.Fatal(err)
	}
	backups := make([]hearthside.MinecraftBackup, 13)
	for index := range backups {
		backups[index] = hearthside.MinecraftBackup{
			BackupID: fmt.Sprintf("%032x", index+1),
			Name:     fmt.Sprintf("server-20261126T1200%02dZ-a1b2c3d4.tar.gz", index),
			Location: "Sensitive disk label",
			Size:     int64(4096 + index),
			Modified: time.Date(2026, time.November, 26, 12, 0, index, 0, time.UTC),
		}
	}
	output, err := json.Marshal(struct {
		Version int                          `json:"version"`
		Backups []hearthside.MinecraftBackup `json:"backups"`
	}{Version: 1, Backups: backups})
	if err != nil {
		t.Fatal(err)
	}
	host := &apiMinecraftControlHost{backupOutput: output}
	server.host = host
	toolResult := ""
	server.assistant = apiAssistantFunc(func(ctx context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
		for _, tool := range tools {
			if tool.Name != "list_minecraft_server_backups" {
				continue
			}
			value, err := tool.Run(ctx, json.RawMessage(`{}`))
			if err != nil {
				return assistant.Result{}, err
			}
			encoded, _ := json.Marshal(value)
			toolResult = string(encoded)
			if strings.Contains(toolResult, "Sensitive disk label") || strings.Contains(toolResult, "server-20261126") || strings.Contains(toolResult, "/") ||
				strings.Contains(toolResult, "world") || !strings.Contains(toolResult, `"truncated":true`) {
				return assistant.Result{}, fmt.Errorf("Minecraft backup tool exposed private data or was not bounded: %s", toolResult)
			}
			var summary struct {
				Backups []json.RawMessage `json:"backups"`
			}
			if err := json.Unmarshal(encoded, &summary); err != nil || len(summary.Backups) != 12 {
				return assistant.Result{}, fmt.Errorf("Minecraft backup summary count=%d err=%v", len(summary.Backups), err)
			}
			if err := repository.RevokeDevice(ctx, "device-1"); err != nil {
				return assistant.Result{}, err
			}
			if _, err := tool.Run(ctx, json.RawMessage(`{}`)); err == nil || host.calls != 1 {
				return assistant.Result{}, errors.New("Minecraft backup tool did not recheck the revoked device before contacting Hearthside")
			}
			return assistant.Result{Reply: "Twelve backups are available; the list was shortened.", ToolsUsed: []string{"list_minecraft_server_backups"}}, nil
		}
		return assistant.Result{}, errors.New("authorized Minecraft backup summary tool was not offered")
	})
	request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", []byte(`{"prompt":"List my Minecraft server backups"}`), true,
		"assistant-minecraft-backups-read-01")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Twelve backups") || !strings.Contains(toolResult, `"recordCount":13`) {
		t.Fatalf("Minecraft backup assistant status=%d tool=%s body=%s", response.Code, toolResult, response.Body.String())
	}
}

type assistantEarthquakeReader struct {
	snapshot earthquakes.Snapshot
	err      error
}

func (r assistantEarthquakeReader) Snapshot(context.Context) (earthquakes.Snapshot, error) {
	return r.snapshot, r.err
}

func TestAssistantAtlasToolUsesScopedFreshnessAndBoundedObservationSummaries(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "")
	defer repository.Close()
	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", DeviceID: "device-1", AppID: "atlas", Role: "viewer"}); err != nil {
		t.Fatal(err)
	}
	checkedAt := time.Now().UTC()
	observedAt := checkedAt.Add(-time.Minute)
	items := []evidence.Observation{
		{ID: "earthquake-1", Subject: evidence.Subject{Kind: "natural-hazard", ID: "usgs:1"}, Claim: strings.Repeat("x", 500), Source: evidence.Source{Name: "USGS"}, ObservedFrom: observedAt, ObservedTo: observedAt, Confidence: evidence.Confidence{Score: 0.8}, Uncertainty: evidence.Uncertainty{Note: "estimated"}, Status: evidence.Status{Availability: "online", Freshness: "current"}, Location: &evidence.Location{Latitude: 37.1, Longitude: -121.9}},
		{ID: "earthquake-2", Subject: evidence.Subject{Kind: "natural-hazard", ID: "usgs:2"}, Claim: "second report", Source: evidence.Source{Name: "USGS"}, ObservedFrom: observedAt, ObservedTo: observedAt, Confidence: evidence.Confidence{Score: 0.7}, Uncertainty: evidence.Uncertainty{Note: "estimated"}, Status: evidence.Status{Availability: "online", Freshness: "current"}},
	}
	server.atlasEarthquakes = assistantEarthquakeReader{snapshot: earthquakes.Snapshot{Items: items, Source: earthquakes.SourceState{SourceID: "usgs-earthquakes", Availability: "online", Freshness: "current", LastCheckedAt: checkedAt, RecordCount: len(items)}}}
	server.assistant = apiAssistantFunc(func(ctx context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
		for _, tool := range tools {
			if tool.Name != "read_atlas_observations" {
				continue
			}
			value, err := tool.Run(ctx, json.RawMessage(`{"source":"earthquakes","limit":1}`))
			if err != nil {
				return assistant.Result{}, err
			}
			encoded, _ := json.Marshal(value)
			var output map[string]any
			_ = json.Unmarshal(encoded, &output)
			if output["recordCount"] != float64(2) || output["truncated"] != true || len(output["observations"].([]any)) != 1 {
				return assistant.Result{}, errors.New("Atlas output did not preserve bounded-source metadata")
			}
			observation := output["observations"].([]any)[0].(map[string]any)
			if len([]rune(observation["claim"].(string))) > 121 || strings.Contains(string(encoded), "attributionUrl") {
				return assistant.Result{}, errors.New("Atlas output exceeded its bounded normalized contract")
			}
			return assistant.Result{Reply: "The cached Atlas feed has two records.", ToolsUsed: []string{"read_atlas_observations"}}, nil
		}
		return assistant.Result{}, errors.New("Atlas tool was not offered")
	})
	request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", []byte(`{"prompt":"Summarize Atlas earthquake updates"}`), true, "assistant-atlas-summary-0001")
	result := httptest.NewRecorder()
	server.Handler().ServeHTTP(result, request)
	if result.Code != http.StatusOK || !strings.Contains(result.Body.String(), "cached Atlas") {
		t.Fatalf("status=%d body=%s", result.Code, result.Body.String())
	}
}

func TestAssistantAtlasAndMinecraftReadToolsRequireCurrentAccess(t *testing.T) {
	t.Run("atlas without grant is not offered and revoked device cannot run tool", func(t *testing.T) {
		server, repository, privateKey, codec := newTestServer(t, "")
		defer repository.Close()
		reader := assistantEarthquakeReader{snapshot: earthquakes.Snapshot{Source: earthquakes.SourceState{SourceID: "usgs-earthquakes", Availability: "online", Freshness: "current", LastCheckedAt: time.Now().UTC()}}}
		server.atlasEarthquakes = reader
		called := false
		server.assistant = apiAssistantFunc(func(_ context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
			for _, tool := range tools {
				called = called || tool.Name == "read_atlas_observations"
			}
			return assistant.Result{Reply: "No Atlas access.", ToolsUsed: []string{}}, nil
		})
		request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", []byte(`{"prompt":"Summarize Atlas"}`), true, "assistant-atlas-denied-000001")
		result := httptest.NewRecorder()
		server.Handler().ServeHTTP(result, request)
		if result.Code != http.StatusOK || called {
			t.Fatalf("no-grant Atlas status=%d toolOffered=%v body=%s", result.Code, called, result.Body.String())
		}

		server, repository, privateKey, codec = newTestServer(t, "")
		defer repository.Close()
		if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", DeviceID: "device-1", AppID: "atlas", Role: "viewer"}); err != nil {
			t.Fatal(err)
		}
		server.atlasEarthquakes = reader
		server.assistant = apiAssistantFunc(func(ctx context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
			for _, tool := range tools {
				if tool.Name != "read_atlas_observations" {
					continue
				}
				if err := repository.RevokeDevice(ctx, "device-1"); err != nil {
					return assistant.Result{}, err
				}
				if _, err := tool.Run(ctx, json.RawMessage(`{"source":"earthquakes","limit":1}`)); err == nil {
					return assistant.Result{}, errors.New("revoked device read Atlas data")
				}
				return assistant.Result{Reply: "Access was revoked.", ToolsUsed: []string{}}, nil
			}
			return assistant.Result{}, errors.New("authorized Atlas tool was not offered")
		})
		request = signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", []byte(`{"prompt":"Summarize Atlas"}`), true, "assistant-atlas-revoked-0001")
		result = httptest.NewRecorder()
		server.Handler().ServeHTTP(result, request)
		if result.Code != http.StatusOK {
			t.Fatalf("revoked Atlas request status=%d body=%s", result.Code, result.Body.String())
		}
	})

	t.Run("Minecraft instance read rechecks device access", func(t *testing.T) {
		server, repository, privateKey, codec := newTestServer(t, "")
		defer repository.Close()
		if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", DeviceID: "device-1", AppID: "minecraft", Role: "viewer"}); err != nil {
			t.Fatal(err)
		}
		profiles, err := profile.Open(filepath.Join(t.TempDir(), "minecraft", "instances"))
		if err != nil {
			t.Fatal(err)
		}
		server.minecraftProfiles = profiles
		server.assistant = apiAssistantFunc(func(ctx context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
			for _, tool := range tools {
				if tool.Name != "list_minecraft_instances" {
					continue
				}
				if err := repository.RevokeDevice(ctx, "device-1"); err != nil {
					return assistant.Result{}, err
				}
				if _, err := tool.Run(ctx, json.RawMessage(`{}`)); err == nil {
					return assistant.Result{}, errors.New("revoked device read Minecraft instances")
				}
				return assistant.Result{Reply: "Access was revoked.", ToolsUsed: []string{}}, nil
			}
			return assistant.Result{}, errors.New("authorized Minecraft tool was not offered")
		})
		request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", []byte(`{"prompt":"List Minecraft instances"}`), true, "assistant-minecraft-revoked-0001")
		result := httptest.NewRecorder()
		server.Handler().ServeHTTP(result, request)
		if result.Code != http.StatusOK {
			t.Fatalf("revoked Minecraft request status=%d body=%s", result.Code, result.Body.String())
		}
	})
}

func TestAssistantWorkerInventoryIsOwnerOnlyRedactedAndRechecksAccess(t *testing.T) {
	t.Run("administrator without owner role gets no worker tool", func(t *testing.T) {
		server, repository, privateKey, codec := newTestServer(t, "")
		defer repository.Close()
		if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", DeviceID: "device-1", Role: "admin"}); err != nil {
			t.Fatal(err)
		}
		toolOffered := false
		server.assistant = apiAssistantFunc(func(_ context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
			for _, tool := range tools {
				toolOffered = toolOffered || tool.Name == "list_worker_status" || tool.Name == "get_worker_job_status"
			}
			return assistant.Result{Reply: "Worker inventory is owner-only.", ToolsUsed: []string{}}, nil
		})
		request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", []byte(`{"prompt":"List workers"}`), true, "assistant-workers-admin-denied-01")
		result := httptest.NewRecorder()
		server.Handler().ServeHTTP(result, request)
		if result.Code != http.StatusOK || toolOffered {
			t.Fatalf("administrator worker tool status=%d offered=%v body=%s", result.Code, toolOffered, result.Body.String())
		}
	})

	t.Run("owner inventory redacts credentials and rechecks device", func(t *testing.T) {
		server, repository, privateKey, codec := newTestServer(t, "owner")
		defer repository.Close()
		worker, _ := enrollHeartbeatWorker(t, repository, "user-1", "worker-assistant-01")
		server.assistant = apiAssistantFunc(func(ctx context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
			for _, tool := range tools {
				if tool.Name != "list_worker_status" {
					continue
				}
				value, err := tool.Run(ctx, json.RawMessage(`{}`))
				if err != nil {
					return assistant.Result{}, err
				}
				encoded, _ := json.Marshal(value)
				if strings.Contains(string(encoded), worker.PublicKey) || strings.Contains(string(encoded), "ownerSubject") ||
					strings.Contains(string(encoded), "pairingCode") || strings.Contains(string(encoded), "jobInput") {
					return assistant.Result{}, errors.New("worker assistant tool exposed private enrollment or job data")
				}
				return assistant.Result{Reply: "One worker is paired.", ToolsUsed: []string{"list_worker_status"}}, nil
			}
			return assistant.Result{}, errors.New("owner worker tool was not offered")
		})
		request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", []byte(`{"prompt":"List workers"}`), true, "assistant-workers-owner-read-01")
		result := httptest.NewRecorder()
		server.Handler().ServeHTTP(result, request)
		if result.Code != http.StatusOK || !strings.Contains(result.Body.String(), "One worker is paired") {
			t.Fatalf("owner worker inventory status=%d body=%s", result.Code, result.Body.String())
		}

		server, repository, privateKey, codec = newTestServer(t, "owner")
		defer repository.Close()
		_, _ = enrollHeartbeatWorker(t, repository, "user-1", "worker-assistant-02")
		server.assistant = apiAssistantFunc(func(ctx context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
			for _, tool := range tools {
				if tool.Name != "list_worker_status" {
					continue
				}
				if err := repository.RevokeDevice(ctx, "device-1"); err != nil {
					return assistant.Result{}, err
				}
				if _, err := tool.Run(ctx, json.RawMessage(`{}`)); err == nil {
					return assistant.Result{}, errors.New("revoked device read worker inventory")
				}
				return assistant.Result{Reply: "Access was revoked.", ToolsUsed: []string{}}, nil
			}
			return assistant.Result{}, errors.New("owner worker tool was not offered")
		})
		request = signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", []byte(`{"prompt":"List workers"}`), true, "assistant-workers-revoked-001")
		result = httptest.NewRecorder()
		server.Handler().ServeHTTP(result, request)
		if result.Code != http.StatusOK {
			t.Fatalf("revoked worker inventory status=%d body=%s", result.Code, result.Body.String())
		}
	})
}

func TestAssistantWorkerJobStatusIsOwnerOnlyRedactedAndRechecksAccess(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	workerID := strings.Repeat("c", 32)
	worker, _ := enrollHeartbeatWorker(t, repository, "user-1", workerID)
	jobID := strings.Repeat("_", 32)
	const privateInput = "private worker input must not reach assistant"
	created, err := repository.CreateWorkerJob(context.Background(), store.WorkerJob{
		ID: jobID, OwnerSubject: "user-1", WorkerID: worker.ID, Type: workerjob.WordCountType, InputText: privateInput,
	}, store.AuditEvent{RequestID: "assistant-worker-job-create-000001", ActorSubject: "user-1", DeviceID: "device-1",
		Action: "worker.job.create", Target: jobID, Result: "success"})
	if err != nil {
		t.Fatal(err)
	}
	leaseHash := strings.Repeat("a", 64)
	claimed, ok, err := repository.ClaimWorkerJob(context.Background(), worker.ID, "assistant-worker-job-claim-000001", leaseHash, time.Now().UTC())
	if err != nil || !ok || claimed.ID != created.ID {
		t.Fatalf("worker claim=%#v ok=%v err=%v", claimed, ok, err)
	}
	result, err := workerjob.Compute(workerjob.WordCountType, privateInput)
	if err != nil {
		t.Fatal(err)
	}
	if err := repository.CompleteWorkerJob(context.Background(), worker.ID, jobID, "assistant-worker-job-complete-0001", leaseHash, result, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	toolResult := ""
	server.assistant = apiAssistantFunc(func(ctx context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
		for _, tool := range tools {
			if tool.Name != "get_worker_job_status" {
				continue
			}
			args := json.RawMessage(`{"workerId":"` + worker.ID + `","jobId":"` + jobID + `"}`)
			value, runErr := tool.Run(ctx, args)
			if runErr != nil {
				return assistant.Result{}, runErr
			}
			encoded, _ := json.Marshal(value)
			toolResult = string(encoded)
			for _, privateValue := range []string{privateInput, `"result"`, `"lease`, worker.PublicKey, "ownerSubject"} {
				if strings.Contains(toolResult, privateValue) {
					return assistant.Result{}, fmt.Errorf("worker job status exposed %q: %s", privateValue, toolResult)
				}
			}
			if !strings.Contains(toolResult, `"state":"succeeded"`) {
				return assistant.Result{}, fmt.Errorf("worker job state missing: %s", toolResult)
			}
			if _, err := tool.Run(ctx, json.RawMessage(`{"workerId":"`+worker.ID+`","jobId":"short"}`)); err == nil {
				return assistant.Result{}, errors.New("worker job tool accepted an invalid job ID")
			}
			if err := repository.RevokeDevice(ctx, "device-1"); err != nil {
				return assistant.Result{}, err
			}
			if _, err := tool.Run(ctx, args); err == nil {
				return assistant.Result{}, errors.New("worker job status remained available after device revocation")
			}
			return assistant.Result{Reply: "The worker job succeeded.", ToolsUsed: []string{"get_worker_job_status"}}, nil
		}
		return assistant.Result{}, errors.New("owner worker-job status tool was not offered")
	})
	request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", []byte(`{"prompt":"Check worker job `+jobID+`"}`), true,
		"assistant-worker-job-status-owner-01")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(toolResult, `"type":"text.word-count"`) || strings.Contains(response.Body.String(), privateInput) {
		t.Fatalf("worker job status response=%d tool=%s body=%s", response.Code, toolResult, response.Body.String())
	}
}

func TestAssistantAppResourceUsageIsScopedBoundedAndRedactsContainerIDs(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "")
	defer repository.Close()
	if _, err := repository.Install(context.Background(), apiTestManifest(t)); err != nil {
		t.Fatal(err)
	}
	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", DeviceID: "device-1", AppID: "demo", Role: "viewer"}); err != nil {
		t.Fatal(err)
	}
	host := &apiRecoveryHost{output: []byte(`[{"ID":"secret-container-id","Name":"demo-web-1","CPUPerc":"0.50%","MemUsage":"12MiB / 1GiB","MemPerc":"1.17%","NetIO":"1kB / 2kB","BlockIO":"0B / 0B","PIDs":"2"}]`)}
	server.host = host
	server.assistant = apiAssistantFunc(func(ctx context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
		for _, tool := range tools {
			if tool.Name != "app_resource_usage" {
				continue
			}
			value, err := tool.Run(ctx, json.RawMessage(`{"appId":"demo"}`))
			if err != nil {
				return assistant.Result{}, err
			}
			encoded, err := json.Marshal(value)
			if err != nil {
				return assistant.Result{}, err
			}
			if strings.Contains(string(encoded), "secret-container-id") || strings.Contains(string(encoded), "containerId") ||
				!strings.Contains(string(encoded), `"service":"demo-web-1"`) {
				return assistant.Result{}, errors.New("assistant app metrics exposed container identity or omitted service metrics")
			}
			return assistant.Result{Reply: "App resource metrics are available.", ToolsUsed: []string{"app_resource_usage"}}, nil
		}
		return assistant.Result{}, errors.New("app resource usage tool was not offered")
	})
	request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", []byte(`{"prompt":"Check demo resource usage"}`), true, "assistant-app-resource-usage-0001")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "App resource metrics") || host.lastOperation != hostrpc.ReadAppStats {
		t.Fatalf("assistant app resource usage status=%d operation=%q body=%s", response.Code, host.lastOperation, response.Body.String())
	}
}

func TestAssistantMinecraftClientJobStatusIsOwnerScopedRedactedAndRechecksAccess(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	profiles, err := profile.Open(filepath.Join(t.TempDir(), "minecraft", "instances"))
	if err != nil {
		t.Fatal(err)
	}
	instance, err := profiles.Create("Private account instance", "1.21.1", profile.Loader{Kind: profile.LoaderVanilla},
		profile.Java{MajorVersion: 21, Source: profile.RuntimeSystem}, profile.Memory{MinimumMiB: 1024, MaximumMiB: 4096}, nil)
	if err != nil {
		t.Fatal(err)
	}
	server.minecraftProfiles = profiles
	workerID := strings.Repeat("d", 32)
	worker, _ := enrollMinecraftClientWorker(t, repository, "user-1", workerID)
	const privateAccountID = "98765432101234567890"
	createBody, err := json.Marshal(minecraftClientJobRequest{InstanceID: instance.ID, AccountID: privateAccountID,
		SessionMode: "offline", ExpectedUpdatedAt: instance.UpdatedAt})
	if err != nil {
		t.Fatal(err)
	}
	create := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/workers/"+worker.ID+"/minecraft-jobs", createBody,
		true, "assistant-mc-client-job-create-0001", "assistant-mc-client-job-idempotency")
	created := httptest.NewRecorder()
	server.Handler().ServeHTTP(created, create)
	if created.Code != http.StatusAccepted {
		t.Fatalf("Minecraft client job creation = %d %s", created.Code, created.Body.String())
	}
	var createdJob struct {
		JobID string `json:"jobId"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &createdJob); err != nil || len(createdJob.JobID) != 32 {
		t.Fatalf("Minecraft client job response = %s, %v", created.Body.String(), err)
	}
	var toolResult string
	server.assistant = apiAssistantFunc(func(ctx context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
		for _, tool := range tools {
			if tool.Name != "get_minecraft_client_job_status" {
				continue
			}
			value, err := tool.Run(ctx, json.RawMessage(`{"jobId":"`+createdJob.JobID+`"}`))
			if err != nil {
				return assistant.Result{}, err
			}
			encoded, err := json.Marshal(value)
			if err != nil {
				return assistant.Result{}, err
			}
			toolResult = string(encoded)
			for _, privateValue := range []string{privateAccountID, worker.ID, instance.ID, createdJob.JobID, `"result"`, `"lease`, `"workerId`, `"instanceId`} {
				if strings.Contains(toolResult, privateValue) {
					return assistant.Result{}, fmt.Errorf("Minecraft client status exposed %q: %s", privateValue, toolResult)
				}
			}
			var result map[string]any
			if err := json.Unmarshal(encoded, &result); err != nil {
				return assistant.Result{}, err
			}
			for _, key := range []string{"type", "state", "attempt", "createdAt", "updatedAt"} {
				if _, exists := result[key]; !exists {
					return assistant.Result{}, fmt.Errorf("Minecraft client status omitted %q: %s", key, toolResult)
				}
			}
			if _, err := tool.Run(ctx, json.RawMessage(`{"jobId":"short"}`)); err == nil {
				return assistant.Result{}, errors.New("Minecraft client status accepted an invalid job ID")
			}
			if err := repository.RevokeDevice(ctx, "device-1"); err != nil {
				return assistant.Result{}, err
			}
			if _, err := tool.Run(ctx, json.RawMessage(`{"jobId":"`+createdJob.JobID+`"}`)); err == nil {
				return assistant.Result{}, errors.New("revoked device read a Minecraft client job")
			}
			return assistant.Result{Reply: "The Minecraft desktop job is queued.", ToolsUsed: []string{"get_minecraft_client_job_status"}}, nil
		}
		return assistant.Result{}, errors.New("Minecraft client job status tool was not offered")
	})
	request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", []byte(`{"prompt":"Check Minecraft desktop job status"}`), true,
		"assistant-mc-client-job-status-0001")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(toolResult, `"type":"minecraft.client.launch-existing"`) ||
		!strings.Contains(toolResult, `"state":"queued"`) || strings.Contains(response.Body.String(), privateAccountID) {
		t.Fatalf("Minecraft client status response=%d tool=%s body=%s", response.Code, toolResult, response.Body.String())
	}
	events, err := repository.ListAudit(context.Background(), 20)
	if err != nil {
		t.Fatal(err)
	}
	audited := false
	for _, event := range events {
		audited = audited || event.Action == "assistant.tool.read" && event.Target == "minecraft-client-job-status" && event.Result == "success"
	}
	if !audited {
		t.Fatalf("Minecraft client job status read was not audited: %#v", events)
	}
}

func TestAssistantCapacityForecastIsAdminOnlyAndRechecksRole(t *testing.T) {
	t.Run("viewer is not offered forecast", func(t *testing.T) {
		server, repository, privateKey, codec := newTestServer(t, "viewer")
		defer repository.Close()
		offered := false
		server.assistant = apiAssistantFunc(func(_ context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
			for _, tool := range tools {
				offered = offered || tool.Name == "system_capacity_forecast"
			}
			return assistant.Result{Reply: "No forecast access.", ToolsUsed: []string{}}, nil
		})
		request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", []byte(`{"prompt":"Forecast disk capacity"}`), true, "assistant-capacity-viewer-0001")
		response := httptest.NewRecorder()
		server.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusOK || offered {
			t.Fatalf("viewer forecast tool status=%d offered=%v body=%s", response.Code, offered, response.Body.String())
		}
	})

	t.Run("admin gets bounded typed forecast", func(t *testing.T) {
		server, repository, privateKey, codec := newTestServer(t, "admin")
		defer repository.Close()
		server.assistant = apiAssistantFunc(func(ctx context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
			for _, tool := range tools {
				if tool.Name != "system_capacity_forecast" {
					continue
				}
				value, err := tool.Run(ctx, json.RawMessage(`{}`))
				if err != nil {
					return assistant.Result{}, err
				}
				encoded, err := json.Marshal(value)
				if err != nil {
					return assistant.Result{}, err
				}
				if !strings.Contains(string(encoded), `"status":"insufficient-history"`) || strings.Contains(strings.ToLower(string(encoded)), "path") {
					return assistant.Result{}, errors.New("capacity forecast was not the bounded typed result")
				}
				return assistant.Result{Reply: "History is not sufficient for an estimate.", ToolsUsed: []string{"system_capacity_forecast"}}, nil
			}
			return assistant.Result{}, errors.New("admin capacity forecast tool was not offered")
		})
		request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", []byte(`{"prompt":"Forecast disk capacity"}`), true, "assistant-capacity-admin-0001")
		response := httptest.NewRecorder()
		server.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "History is not sufficient") {
			t.Fatalf("admin forecast status=%d body=%s", response.Code, response.Body.String())
		}
	})

	t.Run("revoked admin is denied at execution", func(t *testing.T) {
		server, repository, privateKey, codec := newTestServer(t, "admin")
		defer repository.Close()
		server.assistant = apiAssistantFunc(func(ctx context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
			for _, tool := range tools {
				if tool.Name != "system_capacity_forecast" {
					continue
				}
				if err := repository.RevokeDevice(ctx, "device-1"); err != nil {
					return assistant.Result{}, err
				}
				if _, err := tool.Run(ctx, json.RawMessage(`{}`)); err == nil {
					return assistant.Result{}, errors.New("revoked administrator read capacity forecast")
				}
				return assistant.Result{Reply: "Access was revoked.", ToolsUsed: []string{}}, nil
			}
			return assistant.Result{}, errors.New("admin capacity forecast tool was not offered")
		})
		request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", []byte(`{"prompt":"Forecast disk capacity"}`), true, "assistant-capacity-revoked-01")
		response := httptest.NewRecorder()
		server.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("revoked forecast turn status=%d body=%s", response.Code, response.Body.String())
		}
	})
}

func TestAssistantLifecycleActionRejectsUnauthorizedOrUnboundedArguments(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "")
	defer repository.Close()
	if _, err := repository.Install(context.Background(), apiTestManifest(t)); err != nil {
		t.Fatal(err)
	}
	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", DeviceID: "device-1", AppID: "demo", Role: "viewer"}); err != nil {
		t.Fatal(err)
	}
	called := false
	server.assistant = apiAssistantFunc(func(_ context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
		for _, tool := range tools {
			called = called || tool.Name == "request_app_action"
		}
		return assistant.Result{Reply: "No action available.", ToolsUsed: []string{}}, nil
	})
	body := []byte(`{"prompt":"Restart demo"}`)
	request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", body, true, "assistant-app-action-denied-001")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || called {
		t.Fatalf("viewer received action tool: status=%d called=%v body=%s", response.Code, called, response.Body.String())
	}

	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", DeviceID: "device-1", AppID: "demo", Role: "operator"}); err != nil {
		t.Fatal(err)
	}
	server.assistant = apiAssistantFunc(func(ctx context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
		for _, tool := range tools {
			if tool.Name != "request_app_action" {
				continue
			}
			for _, args := range []string{
				`{"appId":"demo","operation":"remove"}`,
				`{"appId":"demo","operation":"start","extra":"field"}`,
				`{"appId":"../demo","operation":"start"}`,
			} {
				if _, err := tool.Run(ctx, json.RawMessage(args)); err == nil {
					return assistant.Result{}, errors.New("unsafe lifecycle action was accepted")
				}
			}
			return assistant.Result{Reply: "Invalid actions were rejected.", ToolsUsed: []string{"request_app_action"}}, nil
		}
		return assistant.Result{}, errors.New("authorized app action tool was not offered")
	})
	request = signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", body, true, "assistant-app-action-invalid-0001")
	response = httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("invalid action checks status=%d body=%s", response.Code, response.Body.String())
	}
	jobs, err := repository.ListQueuedJobs(context.Background(), 10)
	if err != nil || len(jobs) != 0 {
		t.Fatalf("unsafe tool call created jobs=%#v, err=%v", jobs, err)
	}
}

func TestAssistantLifecycleActionRechecksDeviceAndAuditsBeforeQueue(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "")
	defer repository.Close()
	if _, err := repository.Install(context.Background(), apiTestManifest(t)); err != nil {
		t.Fatal(err)
	}
	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", DeviceID: "device-1", AppID: "demo", Role: "operator"}); err != nil {
		t.Fatal(err)
	}
	server.assistant = apiAssistantFunc(func(ctx context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
		for _, tool := range tools {
			if tool.Name != "request_app_action" {
				continue
			}
			if err := repository.RevokeDevice(ctx, "device-1"); err != nil {
				return assistant.Result{}, err
			}
			if _, err := tool.Run(ctx, json.RawMessage(`{"appId":"demo","operation":"stop"}`)); err == nil {
				return assistant.Result{}, errors.New("revoked device queued an app action")
			}
			return assistant.Result{Reply: "Access changed; no action was queued.", ToolsUsed: []string{"request_app_action"}}, nil
		}
		return assistant.Result{}, errors.New("authorized app action tool was not offered")
	})
	body := []byte(`{"prompt":"Stop demo"}`)
	request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", body, true, "assistant-app-action-revoked-001")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("revoked action status=%d body=%s", response.Code, response.Body.String())
	}
	jobs, err := repository.ListQueuedJobs(context.Background(), 10)
	if err != nil || len(jobs) != 0 {
		t.Fatalf("revoked action created jobs=%#v, err=%v", jobs, err)
	}

	server, repository, privateKey, codec = newTestServer(t, "")
	defer repository.Close()
	if _, err := repository.Install(context.Background(), apiTestManifest(t)); err != nil {
		t.Fatal(err)
	}
	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", DeviceID: "device-1", AppID: "demo", Role: "operator"}); err != nil {
		t.Fatal(err)
	}
	server.repo = apiFailAuditRepository{Repository: server.repo}
	server.assistant = apiAssistantFunc(func(ctx context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
		for _, tool := range tools {
			if tool.Name == "request_app_action" {
				_, err := tool.Run(ctx, json.RawMessage(`{"appId":"demo","operation":"start"}`))
				if err == nil {
					return assistant.Result{}, errors.New("app action returned despite audit failure")
				}
				return assistant.Result{Reply: "Audit unavailable; no action queued.", ToolsUsed: []string{"request_app_action"}}, nil
			}
		}
		return assistant.Result{}, errors.New("authorized app action tool was not offered")
	})
	request = signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", []byte(`{"prompt":"Start demo"}`), true, "assistant-app-action-audit-failed-01")
	response = httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	jobs, err = repository.ListQueuedJobs(context.Background(), 10)
	if response.Code != http.StatusServiceUnavailable || err != nil || len(jobs) != 0 {
		t.Fatalf("audit failure status=%d jobs=%#v err=%v body=%s", response.Code, jobs, err, response.Body.String())
	}
}

func TestAssistantReturnsDurableJobWhenSupplementaryQueueAuditFails(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "")
	defer repository.Close()
	if _, err := repository.Install(context.Background(), apiTestManifest(t)); err != nil {
		t.Fatal(err)
	}
	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", DeviceID: "device-1", AppID: "demo", Role: "operator"}); err != nil {
		t.Fatal(err)
	}
	server.repo = &assistantNthAuditFailureRepository{Repository: server.repo, failAt: 2}
	var jobID string
	server.assistant = apiAssistantFunc(func(ctx context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
		for _, tool := range tools {
			if tool.Name != "request_app_action" {
				continue
			}
			value, err := tool.Run(ctx, json.RawMessage(`{"appId":"demo","operation":"start"}`))
			if err != nil {
				return assistant.Result{}, err
			}
			encoded, _ := json.Marshal(value)
			var response struct {
				JobID string `json:"jobId"`
			}
			if json.Unmarshal(encoded, &response) != nil {
				return assistant.Result{}, errors.New("invalid action result")
			}
			jobID = response.JobID
			var summary struct {
				AppID     string `json:"appId"`
				Operation string `json:"operation"`
				JobID     string `json:"jobId"`
				State     string `json:"state"`
			}
			_ = json.Unmarshal(encoded, &summary)
			return assistant.Result{Reply: "The start request is queued.", ToolsUsed: []string{"request_app_action"}, Actions: []assistant.Action{{Type: "app_lifecycle", AppID: summary.AppID, Operation: summary.Operation, JobID: summary.JobID, State: summary.State}}}, nil
		}
		return assistant.Result{}, errors.New("action tool was not offered")
	})
	request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", []byte(`{"prompt":"Start demo"}`), true, "assistant-app-action-extra-audit-01")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	job, err := repository.GetJob(context.Background(), jobID)
	var assistantResponse assistant.Result
	if json.Unmarshal(response.Body.Bytes(), &assistantResponse) != nil {
		t.Fatal("assistant response JSON is invalid")
	}
	if response.Code != http.StatusOK || len(jobID) != 32 || err != nil || job.State != "queued" || len(assistantResponse.Actions) != 1 || assistantResponse.Actions[0].JobID != jobID {
		t.Fatalf("queued action hidden after secondary audit failure: status=%d job=%#v err=%v body=%s", response.Code, job, err, response.Body.String())
	}
}
