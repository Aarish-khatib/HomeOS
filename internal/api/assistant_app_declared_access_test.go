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
	"homeos/internal/manifest"
	"homeos/internal/store"
)

func TestAssistantDeclaredAppAccessIsPermissionCheckedMinimizedAndRedacted(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "")
	defer repository.Close()
	appManifest := apiTestManifest(t)
	appManifest.Services[0].Networks = []string{"app", "lan", "internet"}
	appManifest.Services[0].Storage = []manifest.StorageMount{{Name: "private-volume-name", ContainerPath: "/srv/private-data"}}
	appManifest.Services[0].Secrets = []string{"private-secret-name"}
	appManifest.DataDeclarations = []manifest.DataDeclaration{{
		ID: "private-declaration", Class: "content", Description: "private declaration text", Purpose: "private purpose text",
		Locations: []manifest.DataLocation{{Kind: "container-ephemeral", Service: "web"}}, Sensitivity: "sensitive",
		Retention: "unspecified", Export: "manual", Deletion: "manual", ExternalProcessors: []string{"private-processor"},
	}}
	app, err := repository.Install(context.Background(), appManifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", DeviceID: "device-1", AppID: app.ID, Role: "viewer"}); err != nil {
		t.Fatal(err)
	}
	secondManifest := apiTestManifest(t)
	secondManifest.AppID = "second-demo"
	secondApp, err := repository.Install(context.Background(), secondManifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", DeviceID: "device-1", AppID: secondApp.ID, Role: "viewer"}); err != nil {
		t.Fatal(err)
	}

	toolJSON := ""
	server.assistant = apiAssistantFunc(func(ctx context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
		seenNames := make(map[string]bool, len(tools))
		for _, tool := range tools {
			if seenNames[tool.Name] {
				return assistant.Result{}, fmt.Errorf("assistant registered duplicate tool %q for multiple readable apps", tool.Name)
			}
			seenNames[tool.Name] = true
		}
		var accessTool *assistant.Tool
		for index := range tools {
			if tools[index].Name == "get_app_declared_access" {
				accessTool = &tools[index]
				break
			}
		}
		if accessTool == nil {
			return assistant.Result{}, errors.New("app reader was not offered declared access summary")
		}
		secondValue, err := accessTool.Run(ctx, json.RawMessage(`{"appId":"`+secondApp.ID+`"}`))
		if err != nil {
			return assistant.Result{}, fmt.Errorf("parameterized declared access tool denied a second readable app: %w", err)
		}
		secondSummary, err := json.Marshal(secondValue)
		if err != nil || !strings.Contains(string(secondSummary), `"appId":"`+secondApp.ID+`"`) {
			return assistant.Result{}, fmt.Errorf("second readable app summary was not returned: %s (error %v)", secondSummary, err)
		}
		value, err := accessTool.Run(ctx, json.RawMessage(`{"appId":"`+app.ID+`"}`))
		if err != nil {
			return assistant.Result{}, err
		}
		encoded, err := json.Marshal(value)
		if err != nil {
			return assistant.Result{}, err
		}
		toolJSON = string(encoded)
		var summary map[string]any
		if err := json.Unmarshal(encoded, &summary); err != nil {
			return assistant.Result{}, err
		}
		if len(summary) != 9 || summary["appId"] != app.ID || summary["version"] != app.Version || summary["serviceCount"] != float64(1) ||
			summary["persistentStorageMountCount"] != float64(1) || summary["sharedStorageMountCount"] != float64(0) ||
			summary["secretReferenceCount"] != float64(1) || summary["dataDeclarationCount"] != float64(1) {
			return assistant.Result{}, fmt.Errorf("unexpected minimized app access summary: %s", toolJSON)
		}
		networks, ok := summary["declaredNetworks"].([]any)
		if !ok || len(networks) != 3 || networks[0] != "app" || networks[1] != "lan" || networks[2] != "internet" {
			return assistant.Result{}, fmt.Errorf("unexpected declared network grants: %s", toolJSON)
		}
		note, ok := summary["evidenceNote"].(string)
		if !ok || !strings.Contains(note, "unverified") || !strings.Contains(note, "do not prove live firewall") {
			return assistant.Result{}, fmt.Errorf("manifest evidence caveat missing: %s", toolJSON)
		}
		for _, forbidden := range []string{"private-volume-name", "/srv/private-data", "private-secret-name", "private-declaration", "private declaration text", "private purpose text", "private-processor", "sha256:", "image"} {
			if strings.Contains(toolJSON, forbidden) {
				return assistant.Result{}, fmt.Errorf("summary exposed %q: %s", forbidden, toolJSON)
			}
		}
		if _, exists := summary["manifest"]; exists {
			return assistant.Result{}, errors.New("app manifest was returned to the model")
		}
		preSendAudits, err := repository.ListAudit(ctx, 20)
		if err != nil {
			return assistant.Result{}, err
		}
		preSendAudited := false
		for _, event := range preSendAudits {
			preSendAudited = preSendAudited || event.Action == "app.declared_access.read" && event.Target == app.ID && event.Result == "success"
		}
		if !preSendAudited {
			return assistant.Result{}, errors.New("app summary was returned before its feature audit")
		}
		for _, invalid := range []json.RawMessage{
			json.RawMessage(`{"appId":"` + app.ID + `","includeManifest":true}`),
			json.RawMessage(`{"appId":"../escape"}`),
			json.RawMessage(`{"appId":"missing-app"}`),
		} {
			if _, err := accessTool.Run(ctx, invalid); err == nil || strings.Contains(err.Error(), "missing-app") || strings.Contains(err.Error(), "escape") {
				return assistant.Result{}, fmt.Errorf("invalid or unauthorized app access request accepted/reflected: %v", err)
			}
		}
		if err := repository.RevokeDevice(ctx, "device-1"); err != nil {
			return assistant.Result{}, err
		}
		if _, err := accessTool.Run(ctx, json.RawMessage(`{"appId":"`+app.ID+`"}`)); err == nil {
			return assistant.Result{}, errors.New("revoked device retained app manifest access")
		}
		return assistant.Result{Reply: "I can summarize the app's declared network and storage access.", ToolsUsed: []string{"get_app_declared_access"}}, nil
	})
	request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", []byte(`{"prompt":"Explain what access this app declares"}`), true,
		"assistant-declared-access-redacted-01")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || toolJSON == "" {
		t.Fatalf("declared app access status=%d tool=%s body=%s", response.Code, toolJSON, response.Body.String())
	}
	events, err := repository.ListAudit(context.Background(), 20)
	if err != nil {
		t.Fatal(err)
	}
	foundReadAudit := false
	foundFeatureAudit := false
	for _, event := range events {
		if event.Action == "assistant.tool.read" && event.Target == app.ID && event.Result == "success" {
			foundReadAudit = true
		}
		if event.Action == "app.declared_access.read" && event.Target == app.ID && event.Result == "success" {
			foundFeatureAudit = true
		}
	}
	if !foundReadAudit || !foundFeatureAudit {
		t.Fatalf("app access summary read was not audited by both contracts: assistant=%v feature=%v events=%#v", foundReadAudit, foundFeatureAudit, events)
	}
}

func TestAssistantDeclaredAppAccessWithholdsSummaryWhenFeatureAuditFails(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	app, err := repository.Install(context.Background(), apiTestManifest(t))
	if err != nil {
		t.Fatal(err)
	}
	server.repo = apiFailAuditRepository{Repository: repository}
	var toolErr string
	var leaked bool
	server.assistant = apiAssistantFunc(func(ctx context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
		for _, tool := range tools {
			if tool.Name == "get_app_declared_access" {
				value, err := tool.Run(ctx, json.RawMessage(`{"appId":"`+app.ID+`"}`))
				if err == nil {
					encoded, _ := json.Marshal(value)
					leaked = len(encoded) > 0
				} else {
					toolErr = err.Error()
				}
				return assistant.Result{Reply: "Declared access is unavailable."}, nil
			}
		}
		return assistant.Result{}, errors.New("owner was not offered declared app access")
	})
	request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", []byte(`{"prompt":"Review app permissions"}`), true,
		"assistant-declared-access-audit-fail1")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable || toolErr != "audit unavailable" || leaked || strings.Contains(response.Body.String(), app.ID) {
		t.Fatalf("feature audit failure did not withhold app summary: status=%d toolError=%q leaked=%v body=%s", response.Code, toolErr, leaked, response.Body.String())
	}
}

func TestAssistantDeclaredAppAccessFailsClosedOnInvalidStoredManifest(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	installed, err := repository.Install(context.Background(), apiTestManifest(t))
	if err != nil {
		t.Fatal(err)
	}
	valid, err := repository.GetApp(context.Background(), installed.ID)
	if err != nil {
		t.Fatal(err)
	}
	for index, test := range []struct {
		name string
		app  store.App
	}{
		{name: "invalid JSON", app: func() store.App {
			app := valid
			app.Manifest = json.RawMessage(`{"secret":"private invalid manifest bytes"}`)
			return app
		}()},
		{name: "manifest digest mismatch", app: func() store.App { app := valid; app.Digest = "sha256:" + strings.Repeat("f", 64); return app }()},
		{name: "stored version mismatch", app: func() store.App { app := valid; app.Version = "private-version-mismatch"; return app }()},
	} {
		t.Run(test.name, func(t *testing.T) {
			server.repo = assistantDeclaredAccessRepository{Repository: repository, app: test.app}
			var toolErr string
			server.assistant = apiAssistantFunc(func(ctx context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
				for _, tool := range tools {
					if tool.Name == "get_app_declared_access" {
						_, err := tool.Run(ctx, json.RawMessage(`{"appId":"`+installed.ID+`"}`))
						if err == nil {
							return assistant.Result{}, errors.New("invalid stored manifest was summarized")
						}
						toolErr = err.Error()
						return assistant.Result{Reply: "Declared access information is unavailable."}, nil
					}
				}
				return assistant.Result{}, errors.New("owner was not offered declared app access")
			})
			request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", []byte(`{"prompt":"Review app permissions"}`), true,
				fmt.Sprintf("assistant-declared-access-invalid-%02d", index))
			response := httptest.NewRecorder()
			server.Handler().ServeHTTP(response, request)
			if response.Code != http.StatusOK || toolErr == "" || strings.Contains(toolErr, "private") || strings.Contains(response.Body.String(), "invalid manifest bytes") {
				t.Fatalf("invalid metadata was not normalized: status=%d error=%q body=%s", response.Code, toolErr, response.Body.String())
			}
		})
	}
}

type assistantDeclaredAccessRepository struct {
	Repository
	app store.App
}

func (r assistantDeclaredAccessRepository) GetApp(_ context.Context, appID string) (store.App, error) {
	if appID != r.app.ID {
		return store.App{}, errors.New("app unavailable")
	}
	return r.app, nil
}

func TestAssistantDeclaredAppAccessUsesOnlyAppDataCloudScope(t *testing.T) {
	if !assistantExternalDataScopePattern.MatchString("app-data") {
		t.Fatal("app-data scope was not accepted")
	}
	tools := []assistant.Tool{{Name: "get_app_declared_access"}, {Name: "get_app_status"}}
	if got := filterAssistantCloudTools(tools, nil); len(got) != 0 {
		t.Fatalf("app access metadata reached cloud without scope: %+v", got)
	}
	if got := filterAssistantCloudTools(tools, map[string]bool{"app-control": true}); len(got) != 0 {
		t.Fatalf("app-control scope exposed app access metadata: %+v", got)
	}
	if got := filterAssistantCloudTools(tools, map[string]bool{"app-data": true}); len(got) != 2 {
		t.Fatalf("app-data scope did not expose both read-only app tools: %+v", got)
	}
	if got := assistantToolAuditTarget("get_app_declared_access", json.RawMessage(`{"appId":"demo"}`)); got != "demo" {
		t.Fatalf("app access read audit target = %q", got)
	}
}
