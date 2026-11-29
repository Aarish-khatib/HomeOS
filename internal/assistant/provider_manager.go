package assistant

import (
	"context"
	"errors"
	"sync"
)

// TurnClient is implemented by both the existing local Ollama client and the
// OpenAI-compatible remote client.
type TurnClient interface {
	Turn(context.Context, string, []Tool) (Result, error)
}

// ProviderManager retains local inference as the implicit default and exposes
// cloud inference only when a caller explicitly selects it for a turn.
type ProviderManager struct {
	updateMu    sync.Mutex
	mu          sync.RWMutex
	local       TurnClient
	store       *ProviderSettingsStore
	cloud       TurnClient
	credentials ProviderCredentials
}

// NewProviderManager loads a previously saved provider without making any
// network requests. A corrupt or unsafe file fails construction so the caller
// can log a generic configuration error and keep local HomeOS operating.
func NewProviderManager(local TurnClient, store *ProviderSettingsStore) (*ProviderManager, error) {
	manager := &ProviderManager{local: local, store: store}
	if store == nil {
		return manager, nil
	}
	credentials, err := store.Load()
	if err != nil {
		return nil, err
	}
	if credentials.BaseURL == "" {
		return manager, nil
	}
	client, err := NewOpenAIClient(credentials.BaseURL, credentials.APIKey, credentials.Model)
	if err != nil {
		return nil, errors.New("saved assistant provider configuration is invalid")
	}
	manager.credentials = credentials
	manager.cloud = client
	return manager, nil
}

// Turn keeps backwards compatibility with existing local assistant callers.
// It never silently forwards an old client request to a cloud model.
func (m *ProviderManager) Turn(ctx context.Context, prompt string, tools []Tool) (Result, error) {
	if m == nil {
		return Result{}, ErrUnavailable
	}
	m.mu.RLock()
	client := m.local
	m.mu.RUnlock()
	if client == nil {
		return Result{}, ErrUnavailable
	}
	return client.Turn(ctx, prompt, tools)
}

// TurnWithProvider invokes exactly the provider named by the caller. Cloud is
// never selected as an implicit fallback when local inference is absent.
func (m *ProviderManager) TurnWithProvider(ctx context.Context, provider, prompt string, tools []Tool) (Result, error) {
	if m == nil {
		return Result{}, ErrUnavailable
	}
	m.mu.RLock()
	var client TurnClient
	switch provider {
	case "local":
		client = m.local
	case "cloud":
		client = m.cloud
	default:
		m.mu.RUnlock()
		return Result{}, ErrInvalidTurn
	}
	m.mu.RUnlock()
	if client == nil {
		return Result{}, ErrUnavailable
	}
	return client.Turn(ctx, prompt, tools)
}

// Discover returns only validated model identifiers from the supplied
// OpenAI-compatible API. The credential is used for this request only and is
// not persisted.
func (m *ProviderManager) Discover(ctx context.Context, baseURL, apiKey string) ([]ModelInfo, error) {
	if m == nil {
		return nil, ErrUnavailable
	}
	return ListOpenAIModels(ctx, baseURL, apiKey)
}

// Configure validates and builds the client before saving settings. The
// in-memory provider is swapped only after durable storage succeeds, so an
// invalid update never disrupts an already working provider.
func (m *ProviderManager) Configure(credentials ProviderCredentials) error {
	if m == nil || m.store == nil {
		return errors.New("assistant provider storage is unavailable")
	}
	m.updateMu.Lock()
	defer m.updateMu.Unlock()
	client, err := NewOpenAIClient(credentials.BaseURL, credentials.APIKey, credentials.Model)
	if err != nil {
		return err
	}
	if err := m.store.Save(credentials); err != nil {
		return err
	}
	m.mu.Lock()
	previous := m.cloud
	m.credentials = credentials
	m.cloud = client
	m.mu.Unlock()
	if closer, ok := previous.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
	return nil
}

// Disable removes the saved key first and clears the in-memory client only
// after the private settings file has been durably removed.
func (m *ProviderManager) Disable() error {
	if m == nil || m.store == nil {
		return errors.New("assistant provider storage is unavailable")
	}
	m.updateMu.Lock()
	defer m.updateMu.Unlock()
	if err := m.store.Delete(); err != nil {
		return err
	}
	m.mu.Lock()
	previous := m.cloud
	m.credentials = ProviderCredentials{}
	m.cloud = nil
	m.mu.Unlock()
	if closer, ok := previous.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
	return nil
}

// Status exposes configuration metadata without returning the API key.
func (m *ProviderManager) Status() (ProviderStatus, error) {
	if m == nil || m.store == nil {
		return ProviderStatus{}, errors.New("assistant provider storage is unavailable")
	}
	return m.store.Status()
}

// Close releases idle connections held by the local and cloud clients.
func (m *ProviderManager) Close() {
	if m == nil {
		return
	}
	m.mu.RLock()
	local, cloud := m.local, m.cloud
	m.mu.RUnlock()
	if closer, ok := local.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
	if closer, ok := cloud.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}
