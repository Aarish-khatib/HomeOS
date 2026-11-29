package assistant

import (
	"context"
	"errors"
	"os"
	"testing"
)

type providerManagerTestClient struct {
	reply string
	calls int
}

func (c *providerManagerTestClient) Turn(context.Context, string, []Tool) (Result, error) {
	c.calls++
	return Result{Reply: c.reply}, nil
}

func TestProviderManagerKeepsLocalAsDefaultAndCloudExplicit(t *testing.T) {
	store, err := NewProviderSettingsStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	local := &providerManagerTestClient{reply: "local"}
	manager, err := NewProviderManager(local, store)
	if err != nil {
		t.Fatal(err)
	}
	result, err := manager.Turn(context.Background(), "status", nil)
	if err != nil || result.Reply != "local" || local.calls != 1 {
		t.Fatalf("default Turn() = %#v, %v; local calls=%d", result, err, local.calls)
	}
	if _, err := manager.TurnWithProvider(context.Background(), "cloud", "status", nil); !errors.Is(err, ErrUnavailable) || local.calls != 1 {
		t.Fatalf("unconfigured cloud request error=%v; local calls=%d", err, local.calls)
	}
	if _, err := manager.TurnWithProvider(context.Background(), "unknown", "status", nil); !errors.Is(err, ErrInvalidTurn) {
		t.Fatalf("unknown provider error=%v", err)
	}
}

func TestProviderManagerPersistsConfigurationAndDisable(t *testing.T) {
	store, err := NewProviderSettingsStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	local := &providerManagerTestClient{reply: "local"}
	manager, err := NewProviderManager(local, store)
	if err != nil {
		t.Fatal(err)
	}
	credentials := ProviderCredentials{BaseURL: "https://api.example.com/v1", Model: "provider-model", APIKey: "test-key"}
	if err := manager.Configure(credentials); err != nil {
		t.Fatal(err)
	}
	status, err := manager.Status()
	if err != nil || !status.Configured || status.Model != credentials.Model || status.BaseURL != credentials.BaseURL || !status.APIKeySet {
		t.Fatalf("configured Status() = %#v, %v", status, err)
	}
	reloaded, err := NewProviderManager(local, store)
	if err != nil {
		t.Fatalf("reload configured manager: %v", err)
	}
	status, err = reloaded.Status()
	if err != nil || !status.Configured || !status.APIKeySet {
		t.Fatalf("reloaded Status() = %#v, %v", status, err)
	}
	if err := reloaded.Disable(); err != nil {
		t.Fatal(err)
	}
	status, err = reloaded.Status()
	if err != nil || status.Configured || status.APIKeySet || status.BaseURL != "" || status.Model != "" {
		t.Fatalf("disabled Status() = %#v, %v", status, err)
	}
	result, err := reloaded.Turn(context.Background(), "status", nil)
	if err != nil || result.Reply != "local" || local.calls != 1 {
		t.Fatalf("local mode after disable = %#v, %v; local calls=%d", result, err, local.calls)
	}
	if _, err := reloaded.TurnWithProvider(context.Background(), "cloud", "status", nil); !errors.Is(err, ErrUnavailable) || local.calls != 1 {
		t.Fatalf("cloud after disable error=%v; local calls=%d", err, local.calls)
	}
}

func TestProviderManagerRejectsUnsafeSavedSettings(t *testing.T) {
	store, err := NewProviderSettingsStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Save(ProviderCredentials{BaseURL: "https://api.example.com/v1", Model: "provider-model", APIKey: "test-key"}); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(store.Path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := NewProviderManager(&providerManagerTestClient{reply: "local"}, store); err == nil {
		t.Fatal("manager accepted a group-readable credential file")
	}
}
