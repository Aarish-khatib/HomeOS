package api

import (
	"context"
	"net/http"
	"time"
	"unicode/utf8"

	"homeos/internal/assistant"
	"homeos/internal/authz"
)

const maxAssistantProviderRequestBytes = 12 << 10

type assistantProviderController interface {
	Status() (assistant.ProviderStatus, error)
	Discover(context.Context, string, string) ([]assistant.ModelInfo, error)
	Configure(assistant.ProviderCredentials) error
	Disable() error
}

type assistantProviderTurnSelector interface {
	TurnWithProvider(context.Context, string, string, []assistant.Tool) (assistant.Result, error)
}

type assistantProviderModelsRequest struct {
	BaseURL string `json:"baseUrl"`
	APIKey  string `json:"apiKey"`
}

type assistantProviderModelsResponse struct {
	Models []assistant.ModelInfo `json:"models"`
}

type assistantProviderConfigureRequest struct {
	BaseURL string `json:"baseUrl"`
	Model   string `json:"model"`
	APIKey  string `json:"apiKey"`
}

type assistantProviderMutationResponse struct {
	Configured bool   `json:"configured"`
	BaseURL    string `json:"baseUrl,omitempty"`
	Model      string `json:"model,omitempty"`
	APIKeySet  bool   `json:"apiKeySet"`
}

func (s *Server) assistantProvider() assistantProviderController {
	provider, _ := s.assistant.(assistantProviderController)
	return provider
}

func (s *Server) getAssistantProvider(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	session, device, ok := s.authorizeRequest(w, r, "", authz.Admin, false)
	if !ok {
		return
	}
	provider := s.assistantProvider()
	if provider == nil {
		writeError(w, http.StatusServiceUnavailable, "assistant_provider_unavailable", "Assistant provider settings are unavailable")
		return
	}
	if err := s.recordAPIAction(r.Context(), r, session, device, "assistant.provider.read", "provider-settings", "success"); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "Provider settings could not be recorded")
		return
	}
	status, err := provider.Status()
	if err != nil {
		_ = s.recordAPIAction(r.Context(), r, session, device, "assistant.provider.read", "provider-settings", "failure")
		writeError(w, http.StatusServiceUnavailable, "assistant_provider_unavailable", "Assistant provider settings are unavailable")
		return
	}
	w.Header().Set("Cache-Control", "private, no-store")
	writeJSON(w, http.StatusOK, status)
}

func (s *Server) discoverAssistantProviderModels(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	session, device, ok := s.authorizeRequest(w, r, "", authz.Admin, true)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxAssistantProviderRequestBytes)
	var input assistantProviderModelsRequest
	if err := decodeJSONBody(w, r, &input); err != nil || len(input.BaseURL) > assistant.MaxProviderBaseURLBytesForAPI || len(input.APIKey) == 0 || len(input.APIKey) > assistant.MaxProviderAPIKeyBytesForAPI || !utf8.ValidString(input.APIKey) {
		writeError(w, http.StatusBadRequest, "invalid_assistant_provider_request", "A valid HTTPS provider address and API key are required")
		return
	}
	if err := assistant.ValidateProviderEndpointCredentials(input.BaseURL, input.APIKey); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_assistant_provider_request", "A valid HTTPS provider address and API key are required")
		return
	}
	provider := s.assistantProvider()
	if provider == nil {
		writeError(w, http.StatusServiceUnavailable, "assistant_provider_unavailable", "Assistant provider settings are unavailable")
		return
	}
	if err := s.recordAPIAction(r.Context(), r, session, device, "assistant.provider.models.request", "openai-compatible", "success"); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "Model discovery could not be recorded")
		return
	}
	select {
	case s.assistantSlots <- struct{}{}:
		defer func() { <-s.assistantSlots }()
	case <-r.Context().Done():
		return
	default:
		w.Header().Set("Retry-After", "2")
		writeError(w, http.StatusServiceUnavailable, "assistant_busy", "The assistant is handling another request")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 22*time.Second)
	defer cancel()
	models, err := provider.Discover(ctx, input.BaseURL, input.APIKey)
	input.APIKey = ""
	result := "success"
	if err != nil {
		result = "failure"
	}
	if auditErr := s.recordAPIAction(r.Context(), r, session, device, "assistant.provider.models.complete", "openai-compatible", result); auditErr != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "Model discovery could not be recorded")
		return
	}
	if err != nil {
		writeError(w, http.StatusBadGateway, "assistant_provider_unavailable", "The provider could not return a valid model list")
		return
	}
	w.Header().Set("Cache-Control", "private, no-store")
	writeJSON(w, http.StatusOK, assistantProviderModelsResponse{Models: models})
}

func (s *Server) configureAssistantProvider(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	session, device, ok := s.authorizeRequest(w, r, "", authz.Admin, true)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxAssistantProviderRequestBytes)
	var input assistantProviderConfigureRequest
	if err := decodeJSONBody(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_assistant_provider_request", "Provider address, model, and API key are required")
		return
	}
	credentials := assistant.ProviderCredentials{BaseURL: input.BaseURL, Model: input.Model, APIKey: input.APIKey}
	if assistant.ValidateProviderCredentials(credentials) != nil {
		writeError(w, http.StatusBadRequest, "invalid_assistant_provider_request", "Provider address, model, and API key are invalid")
		return
	}
	provider := s.assistantProvider()
	if provider == nil {
		writeError(w, http.StatusServiceUnavailable, "assistant_provider_unavailable", "Assistant provider settings are unavailable")
		return
	}
	if err := s.recordAPIAction(r.Context(), r, session, device, "assistant.provider.configure.request", "openai-compatible", "success"); err != nil {
		credentials.APIKey = ""
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "Provider change could not be recorded")
		return
	}
	select {
	case s.assistantSlots <- struct{}{}:
		defer func() { <-s.assistantSlots }()
	case <-r.Context().Done():
		credentials.APIKey = ""
		return
	default:
		credentials.APIKey = ""
		w.Header().Set("Retry-After", "2")
		writeError(w, http.StatusServiceUnavailable, "assistant_busy", "The assistant is handling another request")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 22*time.Second)
	models, discoverErr := provider.Discover(ctx, credentials.BaseURL, credentials.APIKey)
	input.APIKey = ""
	cancel()
	if discoverErr != nil {
		credentials.APIKey = ""
		_ = s.recordAPIAction(r.Context(), r, session, device, "assistant.provider.configure.complete", "openai-compatible", "failure")
		writeError(w, http.StatusBadGateway, "assistant_provider_unavailable", "The provider could not return a valid model list")
		return
	}
	if !containsAssistantModel(models, credentials.Model) {
		credentials.APIKey = ""
		_ = s.recordAPIAction(r.Context(), r, session, device, "assistant.provider.configure.complete", "openai-compatible", "failure")
		writeError(w, http.StatusBadRequest, "assistant_model_unavailable", "The selected model was not returned by the provider")
		return
	}
	configurer, ok := s.assistant.(interface {
		Configure(assistant.ProviderCredentials) error
	})
	if !ok {
		credentials.APIKey = ""
		_ = s.recordAPIAction(r.Context(), r, session, device, "assistant.provider.configure.complete", "openai-compatible", "failure")
		writeError(w, http.StatusServiceUnavailable, "assistant_provider_unavailable", "Assistant provider settings are unavailable")
		return
	}
	if err := configurer.Configure(credentials); err != nil {
		credentials.APIKey = ""
		_ = s.recordAPIAction(r.Context(), r, session, device, "assistant.provider.configure.complete", "openai-compatible", "failure")
		writeError(w, http.StatusServiceUnavailable, "assistant_provider_update_failed", "Provider settings could not be saved safely")
		return
	}
	credentials.APIKey = ""
	if err := s.recordAPIAction(r.Context(), r, session, device, "assistant.provider.configure.complete", "openai-compatible", "success"); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "Provider settings changed but the result could not be recorded")
		return
	}
	w.Header().Set("Cache-Control", "private, no-store")
	writeJSON(w, http.StatusOK, assistantProviderMutationResponse{Configured: true, BaseURL: input.BaseURL, Model: input.Model, APIKeySet: true})
}

func (s *Server) deleteAssistantProvider(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	session, device, ok := s.authorizeRequest(w, r, "", authz.Admin, true)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1)
	body, err := readBody(r)
	if err != nil || len(body) != 0 {
		writeError(w, http.StatusBadRequest, "invalid_assistant_provider_request", "Delete requests do not accept a body")
		return
	}
	provider := s.assistantProvider()
	if provider == nil {
		writeError(w, http.StatusServiceUnavailable, "assistant_provider_unavailable", "Assistant provider settings are unavailable")
		return
	}
	if err := s.recordAPIAction(r.Context(), r, session, device, "assistant.provider.disable.request", "openai-compatible", "success"); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "Provider change could not be recorded")
		return
	}
	// Wait for any active turn to finish before reporting cloud mode disabled.
	// The shared slot is held for the full provider call, including tool rounds.
	lockCtx, cancel := context.WithTimeout(r.Context(), 50*time.Second)
	defer cancel()
	select {
	case s.assistantSlots <- struct{}{}:
		defer func() { <-s.assistantSlots }()
	case <-lockCtx.Done():
		w.Header().Set("Retry-After", "2")
		writeError(w, http.StatusServiceUnavailable, "assistant_busy", "The assistant is still finishing an active request")
		return
	}
	if err := provider.Disable(); err != nil {
		_ = s.recordAPIAction(r.Context(), r, session, device, "assistant.provider.disable.complete", "openai-compatible", "failure")
		writeError(w, http.StatusServiceUnavailable, "assistant_provider_update_failed", "Provider settings could not be removed safely")
		return
	}
	if err := s.recordAPIAction(r.Context(), r, session, device, "assistant.provider.disable.complete", "openai-compatible", "success"); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "Provider settings were removed but the result could not be recorded")
		return
	}
	w.Header().Set("Cache-Control", "private, no-store")
	writeJSON(w, http.StatusOK, assistantProviderMutationResponse{Configured: false, APIKeySet: false})
}

func containsAssistantModel(models []assistant.ModelInfo, want string) bool {
	for _, model := range models {
		if model.ID == want {
			return true
		}
	}
	return false
}
