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

type assistantDataInventoryRepository struct {
	Repository
	apps []store.App
	err  error
}

func (r assistantDataInventoryRepository) ListApps(context.Context) ([]store.App, error) {
	return append([]store.App(nil), r.apps...), r.err
}

func TestAssistantDataInventorySummaryAdminOnlyRedactedAndRechecksAccess(t *testing.T) {
	for _, role := range []string{"viewer", "operator"} {
		t.Run(role+" cannot receive the tool", func(t *testing.T) {
			server, repository, privateKey, codec := newTestServer(t, role)
			defer repository.Close()
			offered := false
			server.assistant = apiAssistantFunc(func(_ context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
				for _, tool := range tools {
					offered = offered || tool.Name == "summarize_data_inventory"
				}
				return assistant.Result{Reply: "No inventory summary access."}, nil
			})
			request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", []byte(`{"prompt":"Summarize the household data inventory"}`), true,
				"assistant-data-inventory-denied-"+role)
			response := httptest.NewRecorder()
			server.Handler().ServeHTTP(response, request)
			if response.Code != http.StatusOK || offered {
				t.Fatalf("inventory tool status=%d offered=%v body=%s", response.Code, offered, response.Body.String())
			}
		})
	}

	for _, role := range []string{"owner", "admin"} {
		t.Run(role+" receives only aggregate counts and loses access after revocation", func(t *testing.T) {
			server, repository, privateKey, codec := newTestServer(t, role)
			defer repository.Close()
			apps := []store.App{
				assistantInventoryApp(t, "ordinary-data", "stopped", "ordinary"),
				assistantInventoryApp(t, "sensitive-data", "running", "sensitive"),
				assistantInventoryApp(t, "secret-data", "failed", "secret"),
				assistantInventoryApp(t, "undeclared-data", "staged", ""),
				{ID: "invalid-data", Publisher: "private-publisher", Source: "https://user:password@example.test/repo?token=secret", Version: "9.9.9", Digest: "sha256:" + strings.Repeat("a", 64), State: "failed", Manifest: json.RawMessage(`{"private":"manifest payload /srv/private"}`)},
				assistantInventoryApp(t, "removed-data", "removed", "secret"),
			}
			server.repo = assistantDataInventoryRepository{Repository: repository, apps: apps}
			var summaryJSON string
			var offeredTool *assistant.Tool
			server.assistant = apiAssistantFunc(func(ctx context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
				for index := range tools {
					if tools[index].Name == "summarize_data_inventory" {
						offeredTool = &tools[index]
						break
					}
				}
				if offeredTool == nil {
					return assistant.Result{}, fmt.Errorf("%s role was not offered data inventory", role)
				}
				value, err := offeredTool.Run(ctx, json.RawMessage(`{}`))
				if err != nil {
					return assistant.Result{}, err
				}
				encoded, err := json.Marshal(value)
				if err != nil {
					return assistant.Result{}, err
				}
				summaryJSON = string(encoded)
				var summary map[string]any
				if err := json.Unmarshal(encoded, &summary); err != nil {
					return assistant.Result{}, err
				}
				if len(summary) != 5 || summary["nonremovedAppCount"] != float64(5) || summary["inventoryRowCount"] != float64(5) {
					return assistant.Result{}, fmt.Errorf("unexpected aggregate summary: %s", summaryJSON)
				}
				statusCounts, ok := summary["declarationStatusCounts"].(map[string]any)
				if !ok || len(statusCounts) != 3 || statusCounts["publisher_declared_unverified"] != float64(3) || statusCounts["not_declared"] != float64(1) || statusCounts["manifest_invalid"] != float64(1) {
					return assistant.Result{}, fmt.Errorf("unexpected declaration counts: %s", summaryJSON)
				}
				sensitivityCounts, ok := summary["sensitivityCounts"].(map[string]any)
				if !ok || len(sensitivityCounts) != 3 || sensitivityCounts["ordinary"] != float64(1) || sensitivityCounts["sensitive"] != float64(1) || sensitivityCounts["secret"] != float64(1) {
					return assistant.Result{}, fmt.Errorf("unexpected sensitivity counts: %s", summaryJSON)
				}
				if note, ok := summary["evidenceNote"].(string); !ok || !strings.Contains(note, "unverified") || !strings.Contains(note, "independently observed") {
					return assistant.Result{}, fmt.Errorf("publisher-evidence qualification missing: %s", summaryJSON)
				}
				for _, forbidden := range []string{"ordinary-data", "sensitive-data", "secret-data", "undeclared-data", "invalid-data", "removed-data", "private-publisher", "password", "token=secret", "manifest payload", "/srv/private", "sha256:", "description", "purpose", "location", "externalProcessor", "appId", "declarationId"} {
					if strings.Contains(summaryJSON, forbidden) {
						return assistant.Result{}, fmt.Errorf("summary exposed %q: %s", forbidden, summaryJSON)
					}
				}
				if _, err := offeredTool.Run(ctx, json.RawMessage(`{"includeDetails":true}`)); err == nil || strings.Contains(err.Error(), "includeDetails") {
					return assistant.Result{}, errors.New("tool accepted or reflected unknown arguments")
				}
				if err := repository.RevokeDevice(ctx, "device-1"); err != nil {
					return assistant.Result{}, err
				}
				if _, err := offeredTool.Run(ctx, json.RawMessage(`{}`)); err == nil {
					return assistant.Result{}, errors.New("revoked administrator retained inventory access")
				}
				return assistant.Result{Reply: "The bounded inventory summary is available.", ToolsUsed: []string{"summarize_data_inventory"}}, nil
			})
			request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", []byte(`{"prompt":"Summarize the household data inventory"}`), true,
				"assistant-data-inventory-admin-"+role)
			response := httptest.NewRecorder()
			server.Handler().ServeHTTP(response, request)
			if response.Code != http.StatusOK || summaryJSON == "" {
				t.Fatalf("inventory summary status=%d summary=%s body=%s", response.Code, summaryJSON, response.Body.String())
			}
			events, err := repository.ListAudit(context.Background(), 30)
			if err != nil {
				t.Fatal(err)
			}
			foundFeatureAudit := false
			foundAssistantAudit := false
			for _, event := range events {
				if event.Action == "data.inventory.read" && event.Target == "household" && event.Result == "success" {
					foundFeatureAudit = true
				}
				if event.Action == "assistant.tool.read" && event.Target == "data-inventory" && event.Result == "success" {
					foundAssistantAudit = true
				}
			}
			if !foundFeatureAudit || !foundAssistantAudit {
				t.Fatalf("inventory read was not recorded by both audit contracts: feature=%v assistant=%v", foundFeatureAudit, foundAssistantAudit)
			}
		})
	}
}

func TestAssistantDataInventorySummaryFailsClosedAndCloudScopeIsolated(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "admin")
	defer repository.Close()
	const errorText = "private database error"
	for _, test := range []struct {
		name string
		repo assistantDataInventoryRepository
	}{
		{name: "list failure", repo: assistantDataInventoryRepository{Repository: repository, err: errors.New(errorText)}},
		{name: "row limit", repo: assistantDataInventoryRepository{Repository: repository, apps: make([]store.App, dataInventoryMaxRows+1)}},
	} {
		t.Run(test.name, func(t *testing.T) {
			server.repo = test.repo
			var toolErr string
			server.assistant = apiAssistantFunc(func(ctx context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
				for _, tool := range tools {
					if tool.Name == "summarize_data_inventory" {
						_, err := tool.Run(ctx, json.RawMessage(`{}`))
						if err == nil {
							return assistant.Result{}, errors.New("unavailable inventory was returned")
						}
						toolErr = err.Error()
						return assistant.Result{Reply: "The inventory summary is unavailable."}, nil
					}
				}
				return assistant.Result{}, errors.New("administrator was not offered data inventory")
			})
			request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", []byte(`{"prompt":"Summarize the household data inventory"}`), true,
				"assistant-data-inventory-failure-"+strings.ReplaceAll(test.name, " ", "-"))
			response := httptest.NewRecorder()
			server.Handler().ServeHTTP(response, request)
			if response.Code != http.StatusOK || toolErr == "" || strings.Contains(toolErr, "private") || strings.Contains(toolErr, "database") {
				t.Fatalf("inventory failure was not normalized: status=%d toolError=%q body=%s", response.Code, toolErr, response.Body.String())
			}
		})
	}

	if !assistantExternalDataScopePattern.MatchString("data-inventory") {
		t.Fatal("data-inventory cloud scope was not accepted")
	}
	tools := []assistant.Tool{{Name: "summarize_data_inventory"}, {Name: "get_install_plan_status"}}
	if got := filterAssistantCloudTools(tools, nil); len(got) != 0 {
		t.Fatalf("inventory summary reached cloud without explicit consent: %+v", got)
	}
	if got := filterAssistantCloudTools(tools, map[string]bool{"catalog-plans": true}); len(got) != 1 || got[0].Name != "get_install_plan_status" {
		t.Fatalf("catalog-plans consent exposed inventory summary: %+v", got)
	}
	if got := filterAssistantCloudTools(tools, map[string]bool{"data-inventory": true}); len(got) != 1 || got[0].Name != "summarize_data_inventory" {
		t.Fatalf("data-inventory consent did not expose only the summary: %+v", got)
	}
	if got := assistantCloudAuditTarget(map[string]bool{"data-inventory": true}); got != "configured-cloud-provider[data-inventory]" {
		t.Fatalf("cloud consent audit target = %q", got)
	}
	if got := assistantToolAuditTarget("summarize_data_inventory", json.RawMessage(`{}`)); got != "data-inventory" {
		t.Fatalf("assistant tool audit target = %q", got)
	}
}

func TestAssistantDataInventorySummaryWithholdsDataWhenFeatureAuditFails(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	server.repo = assistantDataInventoryRepository{Repository: apiFailAuditRepository{Repository: repository}, apps: []store.App{assistantInventoryApp(t, "private-app", "running", "sensitive")}}
	var toolErr string
	var leakedValue bool
	server.assistant = apiAssistantFunc(func(ctx context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
		for _, tool := range tools {
			if tool.Name == "summarize_data_inventory" {
				value, err := tool.Run(ctx, json.RawMessage(`{}`))
				if err == nil {
					encoded, _ := json.Marshal(value)
					leakedValue = len(encoded) > 0
				} else {
					toolErr = err.Error()
				}
				return assistant.Result{Reply: "The summary is unavailable."}, nil
			}
		}
		return assistant.Result{}, errors.New("administrator was not offered data inventory")
	})
	request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", []byte(`{"prompt":"Summarize the household data inventory"}`), true,
		"assistant-data-inventory-audit-failure-1")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable || toolErr == "" || leakedValue || strings.Contains(toolErr, "private-app") {
		t.Fatalf("audit failure did not withhold inventory: status=%d toolError=%q leaked=%v body=%s", response.Code, toolErr, leakedValue, response.Body.String())
	}
}

func assistantInventoryApp(t *testing.T, appID, state, sensitivity string) store.App {
	t.Helper()
	appManifest := apiTestManifest(t)
	appManifest.AppID = appID
	if sensitivity != "" {
		appManifest.DataDeclarations = []manifest.DataDeclaration{{
			ID: "private-data", Class: "content", Description: "Private declaration description", Purpose: "Private declared purpose",
			Locations: []manifest.DataLocation{{Kind: "container-ephemeral", Service: "web"}}, Sensitivity: sensitivity,
			Retention: "unspecified", Export: "manual", Deletion: "manual", ExternalProcessors: []string{"private processor"},
		}}
	}
	encoded, err := json.Marshal(appManifest)
	if err != nil {
		t.Fatal(err)
	}
	return store.App{ID: appID, Publisher: "private publisher", Source: "https://example.test/private-source", Version: appManifest.Version,
		Digest: "sha256:" + strings.Repeat("b", 64), State: state, Manifest: encoded}
}
