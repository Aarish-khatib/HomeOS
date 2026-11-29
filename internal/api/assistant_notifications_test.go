package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"homeos/internal/assistant"
	"homeos/internal/store"
)

func TestAssistantNotificationToolUsesAccountScopeAndRechecksReadAccess(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	ctx := context.Background()
	app, err := repository.Install(ctx, apiTestManifest(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := repository.PutUser(ctx, store.User{Subject: "user-2", DisplayName: "Other User"}); err != nil {
		t.Fatal(err)
	}
	for index, owner := range []string{"user-1", "user-2", "user-2"} {
		jobID := strings.Repeat(string(rune('a'+index)), 32)
		job, _, err := repository.CreateJob(ctx, store.Job{ID: jobID, AppID: app.ID,
			RequestKey: "assistant-notification-" + owner + "-" + jobID, Operation: "start", State: "queued", RequestedBy: owner})
		if err != nil {
			t.Fatal(err)
		}
		if err := repository.TransitionJob(ctx, job.ID, "queued", "failed", "private diagnostic text must not be returned"); err != nil {
			t.Fatal(err)
		}
	}
	toolResult := ""
	server.assistant = apiAssistantFunc(func(ctx context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
		for _, tool := range tools {
			if tool.Name != "summarize_notifications" {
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
			toolResult = string(encoded)
			for _, forbidden := range []string{"user-1", "user-2", "sourceId", `"id"`, "private diagnostic text"} {
				if strings.Contains(toolResult, forbidden) {
					return assistant.Result{}, fmt.Errorf("notification summary exposed %q: %s", forbidden, toolResult)
				}
			}
			if err := repository.RevokeDevice(ctx, "device-1"); err != nil {
				return assistant.Result{}, err
			}
			if _, err := tool.Run(ctx, json.RawMessage(`{}`)); err == nil {
				return assistant.Result{}, errors.New("notification summary remained available after device revocation")
			}
			return assistant.Result{Reply: "Your recent inbox has no notifications.", ToolsUsed: []string{"summarize_notifications"}}, nil
		}
		return assistant.Result{}, errors.New("authorized account was not offered notification summary")
	})
	request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", []byte(`{"prompt":"Summarize my notifications"}`), true,
		"assistant-notification-summary-owner-01")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(toolResult, `"sampled":1`) || !strings.Contains(toolResult, `"unread":1`) ||
		!strings.Contains(toolResult, `"app-job-failed":1`) || !strings.Contains(toolResult, `"hasMore":false`) ||
		strings.Contains(toolResult, strings.Repeat("b", 32)) || strings.Contains(toolResult, strings.Repeat("c", 32)) {
		t.Fatalf("notification summary response=%d tool=%s body=%s", response.Code, toolResult, response.Body.String())
	}
}

func TestAssistantNotificationToolRequiresGlobalRead(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "")
	defer repository.Close()
	offered := false
	server.assistant = apiAssistantFunc(func(_ context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
		for _, tool := range tools {
			offered = offered || tool.Name == "summarize_notifications"
		}
		return assistant.Result{Reply: "No global read access."}, nil
	})
	request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", []byte(`{"prompt":"Summarize notifications"}`), true,
		"assistant-notification-summary-denied-01")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || offered {
		t.Fatalf("notification tool offered without global Read: status=%d offered=%v body=%s", response.Code, offered, response.Body.String())
	}
}

func TestAssistantNotificationCloudScopeIsDedicated(t *testing.T) {
	if !assistantExternalDataScopePattern.MatchString("notifications") {
		t.Fatal("notifications scope was not accepted")
	}
	tools := []assistant.Tool{
		{Name: "summarize_notifications"},
		{Name: "list_apps"},
	}
	selected := filterAssistantCloudTools(tools, map[string]bool{"notifications": true})
	if len(selected) != 1 || selected[0].Name != "summarize_notifications" {
		t.Fatalf("notifications consent exposed unrelated tools: %+v", selected)
	}
	selected = filterAssistantCloudTools(tools, map[string]bool{"app-data": true})
	if len(selected) != 1 || selected[0].Name != "list_apps" {
		t.Fatalf("app-data consent exposed notification summary: %+v", selected)
	}
	if got := assistantCloudAuditTarget(map[string]bool{"notifications": true}); got != "configured-cloud-provider[notifications]" {
		t.Fatalf("notification consent was not named in the audit target: %q", got)
	}
	if got := assistantToolAuditTarget("summarize_notifications", json.RawMessage(`{}`)); got != "notifications" {
		t.Fatalf("unexpected notification audit target: %q", got)
	}
}

func TestAssistantNotificationScopeRejectsDuplicates(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	called := false
	server.assistant = apiAssistantFunc(func(context.Context, string, []assistant.Tool) (assistant.Result, error) {
		called = true
		return assistant.Result{Reply: "unexpected call"}, nil
	})
	request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", []byte(`{"prompt":"summarize","provider":"cloud","externalDataConsent":true,"externalDataScopes":["notifications","notifications"]}`), true,
		"assistant-notification-scope-duplicate-01")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || called {
		t.Fatalf("duplicate notification scope was not rejected before model invocation: status=%d called=%v body=%s", response.Code, called, response.Body.String())
	}
}
