package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"homeos/internal/assistant"
)

type assistantProviderTestDouble struct {
	models            []assistant.ModelInfo
	status            assistant.ProviderStatus
	discoverErr       error
	configureErr      error
	statusErr         error
	discoverCalls     int
	discoveryBaseURL  string
	discoveryAPIKey   string
	configureCalls    int
	configured        assistant.ProviderCredentials
	disableCalls      int
	localCalls        int
	providerCalls     int
	selectedProvider  string
	selectedPrompt    string
	selectedToolCount int
	cloudTurnErr      error
}

func (a *assistantProviderTestDouble) Turn(_ context.Context, prompt string, tools []assistant.Tool) (assistant.Result, error) {
	a.localCalls++
	return assistant.Result{Reply: "local reply"}, nil
}

func (a *assistantProviderTestDouble) TurnWithProvider(_ context.Context, provider, prompt string, tools []assistant.Tool) (assistant.Result, error) {
	a.providerCalls++
	a.selectedProvider = provider
	a.selectedPrompt = prompt
	a.selectedToolCount = len(tools)
	if a.cloudTurnErr != nil {
		return assistant.Result{}, a.cloudTurnErr
	}
	return assistant.Result{Reply: provider + " reply"}, nil
}

func (a *assistantProviderTestDouble) Status() (assistant.ProviderStatus, error) {
	if a.statusErr != nil {
		return assistant.ProviderStatus{}, a.statusErr
	}
	return a.status, nil
}

func (a *assistantProviderTestDouble) Discover(_ context.Context, baseURL, apiKey string) ([]assistant.ModelInfo, error) {
	a.discoverCalls++
	a.discoveryBaseURL = baseURL
	a.discoveryAPIKey = apiKey
	if a.discoverErr != nil {
		return nil, a.discoverErr
	}
	return append([]assistant.ModelInfo(nil), a.models...), nil
}

func (a *assistantProviderTestDouble) Configure(credentials assistant.ProviderCredentials) error {
	a.configureCalls++
	a.configured = credentials
	if a.configureErr != nil {
		return a.configureErr
	}
	a.status = assistant.ProviderStatus{
		Configured: true,
		BaseURL:    credentials.BaseURL,
		Model:      credentials.Model,
		APIKeySet:  credentials.APIKey != "",
	}
	return nil
}

func (a *assistantProviderTestDouble) Disable() error {
	a.disableCalls++
	a.status = assistant.ProviderStatus{Configured: false}
	return nil
}

func TestAssistantProviderRoutesRequireAdminAndCSRF(t *testing.T) {
	t.Run("provider status requires authentication", func(t *testing.T) {
		server, repository, _, _ := newTestServer(t, "owner")
		defer repository.Close()
		server.assistant = &assistantProviderTestDouble{}

		request := httptest.NewRequest(http.MethodGet, "/api/v1/assistant/provider", nil)
		result := httptest.NewRecorder()
		server.Handler().ServeHTTP(result, request)
		if result.Code != http.StatusUnauthorized {
			t.Fatalf("unauthenticated status = %d, want %d: %s", result.Code, http.StatusUnauthorized, result.Body.String())
		}
	})

	t.Run("viewer cannot read provider settings", func(t *testing.T) {
		server, repository, privateKey, codec := newTestServer(t, "viewer")
		defer repository.Close()
		server.assistant = &assistantProviderTestDouble{}

		request := signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/assistant/provider", nil, false,
			"assistant-provider-viewer-denied-0001")
		result := httptest.NewRecorder()
		server.Handler().ServeHTTP(result, request)
		if result.Code != http.StatusForbidden {
			t.Fatalf("viewer status = %d, want %d: %s", result.Code, http.StatusForbidden, result.Body.String())
		}
	})

	t.Run("provider mutation requires CSRF", func(t *testing.T) {
		server, repository, privateKey, codec := newTestServer(t, "owner")
		defer repository.Close()
		provider := &assistantProviderTestDouble{models: []assistant.ModelInfo{{ID: "model-one"}}}
		server.assistant = provider
		body := []byte(`{"baseUrl":"https://provider.example/v1","apiKey":"test-key","model":"model-one"}`)

		request := signedAPIRequest(t, codec, privateKey, http.MethodPut, "/api/v1/assistant/provider", body, false,
			"assistant-provider-config-no-csrf-001")
		result := httptest.NewRecorder()
		server.Handler().ServeHTTP(result, request)
		if result.Code != http.StatusForbidden || result.Header().Get("Cache-Control") != "private, no-store" || provider.discoverCalls != 0 || provider.configureCalls != 0 {
			t.Fatalf("status=%d discoveryCalls=%d configureCalls=%d body=%s", result.Code, provider.discoverCalls, provider.configureCalls, result.Body.String())
		}
	})
}

func TestAssistantProviderDiscoveryUsesSubmittedAddressAndRedactsKey(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	apiKey := "test-provider-secret-DO-NOT-RETURN"
	provider := &assistantProviderTestDouble{models: []assistant.ModelInfo{{ID: "model-one"}, {ID: "model-two"}}}
	server.assistant = provider
	body := []byte(`{"baseUrl":"https://provider.example/api/v1","apiKey":"` + apiKey + `"}`)
	request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/provider/models", body, true,
		"assistant-provider-discover-valid-0001")
	result := httptest.NewRecorder()
	server.Handler().ServeHTTP(result, request)

	if result.Code != http.StatusOK || result.Header().Get("Cache-Control") != "private, no-store" || provider.discoverCalls != 1 {
		t.Fatalf("status=%d discoverCalls=%d body=%s", result.Code, provider.discoverCalls, result.Body.String())
	}
	if provider.discoveryBaseURL != "https://provider.example/api/v1" || provider.discoveryAPIKey != apiKey {
		t.Fatalf("provider discovery received address %q and key %q", provider.discoveryBaseURL, provider.discoveryAPIKey)
	}
	if !strings.Contains(result.Body.String(), `"id":"model-one"`) || !strings.Contains(result.Body.String(), `"id":"model-two"`) {
		t.Fatalf("discovery response omitted model IDs: %s", result.Body.String())
	}
	assertAssistantProviderSecretAbsent(t, result.Body.String(), apiKey)
	events, err := repository.ListAudit(context.Background(), 20)
	if err != nil {
		t.Fatal(err)
	}
	encodedEvents, err := json.Marshal(events)
	if err != nil {
		t.Fatal(err)
	}
	assertAssistantProviderSecretAbsent(t, string(encodedEvents), apiKey)
}

func TestAssistantProviderConfigurationChecksModelAndRedactsKey(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	apiKey := "test-provider-secret-NEVER-REFLECT"
	provider := &assistantProviderTestDouble{models: []assistant.ModelInfo{{ID: "model-one"}}}
	server.assistant = provider

	unknownModelBody := []byte(`{"baseUrl":"https://provider.example/v1","model":"not-listed","apiKey":"` + apiKey + `"}`)
	unknownModelRequest := signedAPIRequest(t, codec, privateKey, http.MethodPut, "/api/v1/assistant/provider", unknownModelBody, true,
		"assistant-provider-model-reject-0001")
	unknownModelResult := httptest.NewRecorder()
	server.Handler().ServeHTTP(unknownModelResult, unknownModelRequest)
	if unknownModelResult.Code != http.StatusBadRequest || unknownModelResult.Header().Get("Cache-Control") != "private, no-store" || !strings.Contains(unknownModelResult.Body.String(), "assistant_model_unavailable") || provider.configureCalls != 0 {
		t.Fatalf("unknown model status=%d configureCalls=%d body=%s", unknownModelResult.Code, provider.configureCalls, unknownModelResult.Body.String())
	}
	assertAssistantProviderSecretAbsent(t, unknownModelResult.Body.String(), apiKey)

	validBody := []byte(`{"baseUrl":"https://provider.example/v1","model":"model-one","apiKey":"` + apiKey + `"}`)
	validRequest := signedAPIRequest(t, codec, privateKey, http.MethodPut, "/api/v1/assistant/provider", validBody, true,
		"assistant-provider-model-select-0001")
	validResult := httptest.NewRecorder()
	server.Handler().ServeHTTP(validResult, validRequest)
	if validResult.Code != http.StatusOK || validResult.Header().Get("Cache-Control") != "private, no-store" || provider.configureCalls != 1 || provider.configured.BaseURL != "https://provider.example/v1" ||
		provider.configured.Model != "model-one" || provider.configured.APIKey != apiKey {
		t.Fatalf("status=%d configureCalls=%d configured=%#v body=%s", validResult.Code, provider.configureCalls, provider.configured, validResult.Body.String())
	}
	if !strings.Contains(validResult.Body.String(), `"model":"model-one"`) || !strings.Contains(validResult.Body.String(), `"apiKeySet":true`) {
		t.Fatalf("configuration response omitted selected model or key-present flag: %s", validResult.Body.String())
	}
	assertAssistantProviderSecretAbsent(t, validResult.Body.String(), apiKey)

	statusRequest := signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/assistant/provider", nil, false,
		"assistant-provider-status-redact-0001")
	statusResult := httptest.NewRecorder()
	server.Handler().ServeHTTP(statusResult, statusRequest)
	if statusResult.Code != http.StatusOK || !strings.Contains(statusResult.Body.String(), `"configured":true`) ||
		!strings.Contains(statusResult.Body.String(), `"model":"model-one"`) || !strings.Contains(statusResult.Body.String(), `"apiKeySet":true`) {
		t.Fatalf("provider status = %d %s", statusResult.Code, statusResult.Body.String())
	}
	assertAssistantProviderSecretAbsent(t, statusResult.Body.String(), apiKey)
	events, err := repository.ListAudit(context.Background(), 30)
	if err != nil {
		t.Fatal(err)
	}
	encodedEvents, err := json.Marshal(events)
	if err != nil {
		t.Fatal(err)
	}
	assertAssistantProviderSecretAbsent(t, string(encodedEvents), apiKey)
}

type blockingAssistantProvider struct {
	*assistantProviderTestDouble
	turnStarted   chan struct{}
	releaseTurn   chan struct{}
	turnCompleted chan struct{}
	disabled      chan struct{}
}

func (p *blockingAssistantProvider) Turn(context.Context, string, []assistant.Tool) (assistant.Result, error) {
	return assistant.Result{Reply: "local reply"}, nil
}

func (p *blockingAssistantProvider) TurnWithProvider(ctx context.Context, provider, _ string, _ []assistant.Tool) (assistant.Result, error) {
	close(p.turnStarted)
	select {
	case <-p.releaseTurn:
		close(p.turnCompleted)
		return assistant.Result{Reply: "cloud reply"}, nil
	case <-ctx.Done():
		return assistant.Result{}, ctx.Err()
	}
}

func (p *blockingAssistantProvider) Disable() error {
	select {
	case <-p.turnCompleted:
	default:
		return errors.New("provider disabled while an assistant turn was active")
	}
	close(p.disabled)
	return p.assistantProviderTestDouble.Disable()
}

func TestAssistantProviderDisableWaitsForActiveCloudTurnAndNeverCachesKeyRoutes(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	provider := &blockingAssistantProvider{
		assistantProviderTestDouble: &assistantProviderTestDouble{},
		turnStarted:                 make(chan struct{}), releaseTurn: make(chan struct{}),
		turnCompleted: make(chan struct{}), disabled: make(chan struct{}),
	}
	server.assistant = provider

	turnDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn",
			[]byte(`{"prompt":"Summarize HomeOS","provider":"cloud","externalDataConsent":true}`), true,
			"assistant-disable-active-turn-0001")
		response := httptest.NewRecorder()
		server.Handler().ServeHTTP(response, request)
		turnDone <- response
	}()
	select {
	case <-provider.turnStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("cloud turn did not start")
	}

	deleteDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		request := signedAPIRequest(t, codec, privateKey, http.MethodDelete, "/api/v1/assistant/provider", nil, true,
			"assistant-disable-active-turn-0002")
		response := httptest.NewRecorder()
		server.Handler().ServeHTTP(response, request)
		deleteDone <- response
	}()
	select {
	case <-provider.disabled:
		t.Fatal("provider was disabled before the active cloud turn completed")
	case response := <-deleteDone:
		t.Fatalf("disable returned before the active turn completed: status=%d body=%s", response.Code, response.Body.String())
	case <-time.After(40 * time.Millisecond):
	}

	close(provider.releaseTurn)
	turnResponse := <-turnDone
	if turnResponse.Code != http.StatusOK {
		t.Fatalf("active cloud turn status=%d body=%s", turnResponse.Code, turnResponse.Body.String())
	}
	select {
	case <-provider.disabled:
	case <-time.After(2 * time.Second):
		t.Fatal("provider was not disabled after the active turn completed")
	}
	deleteResponse := <-deleteDone
	if deleteResponse.Code != http.StatusOK || deleteResponse.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("provider disable response=%d cache=%q body=%s", deleteResponse.Code, deleteResponse.Header().Get("Cache-Control"), deleteResponse.Body.String())
	}
}

func TestAssistantCloudTurnRequiresConsentAndExplicitProviderSelection(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	provider := &assistantProviderTestDouble{}
	server.assistant = provider

	withoutConsent := []byte(`{"prompt":"summarize my HomeOS","provider":"cloud","externalDataConsent":false}`)
	deniedRequest := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", withoutConsent, true,
		"assistant-cloud-consent-denied-0001")
	deniedResult := httptest.NewRecorder()
	server.Handler().ServeHTTP(deniedResult, deniedRequest)
	if deniedResult.Code != http.StatusBadRequest || !strings.Contains(deniedResult.Body.String(), "external_data_consent_required") ||
		provider.providerCalls != 0 || provider.localCalls != 0 {
		t.Fatalf("without consent status=%d localCalls=%d cloudCalls=%d body=%s", deniedResult.Code, provider.localCalls, provider.providerCalls, deniedResult.Body.String())
	}

	withConsent := []byte(`{"prompt":"summarize my HomeOS","provider":"cloud","externalDataConsent":true,"externalDataScopes":["app-data"]}`)
	cloudRequest := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", withConsent, true,
		"assistant-cloud-consent-allowed-0001")
	cloudResult := httptest.NewRecorder()
	server.Handler().ServeHTTP(cloudResult, cloudRequest)
	if cloudResult.Code != http.StatusOK || provider.providerCalls != 1 || provider.localCalls != 0 ||
		provider.selectedProvider != "cloud" || provider.selectedPrompt != "summarize my HomeOS" {
		t.Fatalf("status=%d selected=%q prompt=%q localCalls=%d cloudCalls=%d body=%s", cloudResult.Code, provider.selectedProvider,
			provider.selectedPrompt, provider.localCalls, provider.providerCalls, cloudResult.Body.String())
	}
	if !strings.Contains(cloudResult.Body.String(), `"reply":"cloud reply"`) {
		t.Fatalf("cloud reply not returned: %s", cloudResult.Body.String())
	}
	events, err := repository.ListAudit(context.Background(), 30)
	if err != nil {
		t.Fatal(err)
	}
	consentRecorded := false
	for _, event := range events {
		if event.Action == "assistant.external_data.consent" && event.Target == "configured-cloud-provider[app-data]" && event.Result == "success" {
			consentRecorded = true
		}
		if strings.Contains(event.Target, "summarize my HomeOS") {
			t.Fatalf("assistant prompt appeared in audit target: %#v", event)
		}
	}
	if !consentRecorded {
		t.Fatalf("cloud consent was not audited: %#v", events)
	}
}

func TestCloudAssistantToolsAreClassifiedAndFailClosed(t *testing.T) {
	newTool := func(name string) assistant.Tool {
		return assistant.Tool{Name: name, Run: func(context.Context, json.RawMessage) (any, error) { return nil, nil }}
	}
	tools := []assistant.Tool{
		newTool("search_homeos_docs"), newTool("list_apps"), newTool("get_app_status"), newTool("get_app_job_status"),
		newTool("list_app_backups"),
		newTool("minecraft_status"), newTool("get_minecraft_client_job_status"), newTool("list_minecraft_instances"), newTool("list_minecraft_server_backups"),
		newTool("app_resource_usage"), newTool("system_resources"), newTool("system_capacity_forecast"),
		newTool("private_camera_status"), newTool("list_smart_home_entities"), newTool("control_smart_home"),
		newTool("request_app_action"), newTool("list_worker_status"), newTool("get_worker_job_status"),
		newTool("summarize_notifications"), newTool("new_future_tool_without_classification"), newTool("search_catalog"),
	}
	defaultTools := filterAssistantCloudTools(tools, map[string]bool{})
	if len(defaultTools) != 1 || defaultTools[0].Name != "search_homeos_docs" {
		t.Fatalf("default cloud tools = %#v; only public documentation should be unscoped", defaultTools)
	}
	scopedTools := filterAssistantCloudTools(tools, map[string]bool{"app-data": true, "app-backups": true, "catalog": true, "minecraft": true, "minecraft-client": true, "smart-home": true, "workers": true})
	want := []string{"search_homeos_docs", "list_apps", "get_app_status", "get_app_job_status", "list_app_backups", "minecraft_status", "get_minecraft_client_job_status", "list_minecraft_instances", "list_minecraft_server_backups", "app_resource_usage", "list_smart_home_entities", "list_worker_status", "get_worker_job_status", "search_catalog"}
	if len(scopedTools) != len(want) {
		t.Fatalf("scoped cloud tools = %#v; want %#v", scopedTools, want)
	}
	for index, tool := range scopedTools {
		if tool.Name != want[index] {
			t.Fatalf("scoped cloud tool[%d] = %q, want %q", index, tool.Name, want[index])
		}
	}
	backupOnlyTools := filterAssistantCloudTools(tools, map[string]bool{"app-backups": true})
	if len(backupOnlyTools) != 2 || backupOnlyTools[0].Name != "search_homeos_docs" || backupOnlyTools[1].Name != "list_app_backups" {
		t.Fatalf("app-backups scope exposed unrelated tools: %#v", backupOnlyTools)
	}
	workerScopedTools := filterAssistantCloudTools(tools, map[string]bool{"workers": true})
	if len(workerScopedTools) != 3 || workerScopedTools[0].Name != "search_homeos_docs" || workerScopedTools[1].Name != "list_worker_status" || workerScopedTools[2].Name != "get_worker_job_status" {
		t.Fatalf("workers scope exposed unrelated tools: %#v", workerScopedTools)
	}
	notificationScopedTools := filterAssistantCloudTools(tools, map[string]bool{"notifications": true})
	if len(notificationScopedTools) != 2 || notificationScopedTools[0].Name != "search_homeos_docs" || notificationScopedTools[1].Name != "summarize_notifications" {
		t.Fatalf("notifications scope exposed unrelated tools: %#v", notificationScopedTools)
	}
	hostScopedTools := filterAssistantCloudTools(tools, map[string]bool{"host-resources": true})
	for _, tool := range hostScopedTools {
		if tool.Name == "system_capacity_forecast" || tool.Name == "system_resources" {
			continue
		}
		if tool.Name != "search_homeos_docs" {
			t.Fatalf("host resource scope exposed unrelated tool %q", tool.Name)
		}
	}
	if len(hostScopedTools) != 3 {
		t.Fatalf("host resource scope tools = %#v; want docs plus two host summaries", hostScopedTools)
	}
}

func TestAssistantTurnRejectsUnknownCloudDataScopes(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	provider := &assistantProviderTestDouble{}
	server.assistant = provider
	body := []byte(`{"prompt":"status","provider":"cloud","externalDataConsent":true,"externalDataScopes":["everything"]}`)
	request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", body, true,
		"assistant-cloud-invalid-scope-0001")
	result := httptest.NewRecorder()
	server.Handler().ServeHTTP(result, request)
	if result.Code != http.StatusBadRequest || provider.providerCalls != 0 || provider.localCalls != 0 {
		t.Fatalf("unknown scope status=%d local=%d cloud=%d body=%s", result.Code, provider.localCalls, provider.providerCalls, result.Body.String())
	}
}

func TestAssistantCloudTurnDoesNotFallBackToLocalWhenUnavailable(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	provider := &assistantProviderTestDouble{cloudTurnErr: errors.New("private test failure")}
	server.assistant = provider
	body := []byte(`{"prompt":"cloud only","provider":"cloud","externalDataConsent":true}`)
	request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", body, true,
		"assistant-cloud-no-fallback-000001")
	result := httptest.NewRecorder()
	server.Handler().ServeHTTP(result, request)
	if result.Code != http.StatusBadGateway || provider.providerCalls != 1 || provider.localCalls != 0 || provider.selectedProvider != "cloud" {
		t.Fatalf("status=%d selected=%q localCalls=%d cloudCalls=%d body=%s", result.Code, provider.selectedProvider,
			provider.localCalls, provider.providerCalls, result.Body.String())
	}
}

func assertAssistantProviderSecretAbsent(t *testing.T, output, secret string) {
	t.Helper()
	if strings.Contains(output, secret) {
		t.Fatalf("provider secret leaked in output: %s", output)
	}
}

var _ interface {
	Turn(context.Context, string, []assistant.Tool) (assistant.Result, error)
	TurnWithProvider(context.Context, string, string, []assistant.Tool) (assistant.Result, error)
	Status() (assistant.ProviderStatus, error)
	Discover(context.Context, string, string) ([]assistant.ModelInfo, error)
	Configure(assistant.ProviderCredentials) error
	Disable() error
} = (*assistantProviderTestDouble)(nil)
