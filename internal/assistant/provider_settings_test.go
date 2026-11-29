package assistant

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProviderSettingsStoreRoundTripKeepsKeyOutOfStatus(t *testing.T) {
	stateDir := t.TempDir()
	store, err := NewProviderSettingsStore(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	credentials := ProviderCredentials{BaseURL: "https://logfare.ai/v1", Model: "logfare/auto", APIKey: "test-key"}
	if err := store.Save(credentials); err != nil {
		t.Fatal(err)
	}
	loaded, err := store.Load()
	if err != nil || loaded != credentials {
		t.Fatalf("Load() = %#v, %v; want %#v", loaded, err, credentials)
	}
	status, err := store.Status()
	if err != nil || !status.Configured || !status.APIKeySet || status.BaseURL != credentials.BaseURL || status.Model != credentials.Model {
		t.Fatalf("Status() = %#v, %v", status, err)
	}
	encoded, err := json.Marshal(status)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), credentials.APIKey) || strings.Contains(string(encoded), "apiKey\":\"") {
		t.Fatalf("status exposed a provider secret: %s", encoded)
	}
	info, err := os.Lstat(store.Path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || info.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("provider file info = %#v, %v", info, err)
	}
	directoryInfo, err := os.Lstat(filepath.Dir(store.Path))
	if err != nil || !directoryInfo.IsDir() || directoryInfo.Mode().Perm() != 0o700 || directoryInfo.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("provider directory info = %#v, %v", directoryInfo, err)
	}
}

func TestProviderSettingsStoreStartsEmptyAndDeletesIdempotently(t *testing.T) {
	store, err := NewProviderSettingsStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	status, err := store.Status()
	if err != nil || status.Configured || status.APIKeySet {
		t.Fatalf("initial Status() = %#v, %v", status, err)
	}
	if err := store.Delete(); err != nil {
		t.Fatalf("Delete() before settings exists: %v", err)
	}
	if err := store.Save(ProviderCredentials{BaseURL: "https://coarena.ai/api/v1", Model: "gpt-6-luna", APIKey: "test-key"}); err != nil {
		t.Fatal(err)
	}
	if err := store.Delete(); err != nil {
		t.Fatal(err)
	}
	if err := store.Delete(); err != nil {
		t.Fatalf("repeated Delete(): %v", err)
	}
	if _, err := os.Lstat(store.Path); !os.IsNotExist(err) {
		t.Fatalf("settings file remains after Delete(): %v", err)
	}
}

func TestValidateProviderCredentials(t *testing.T) {
	valid := ProviderCredentials{BaseURL: "https://api.example.com/v1", Model: "provider/model:latest", APIKey: "test-key"}
	if err := ValidateProviderCredentials(valid); err != nil {
		t.Fatalf("valid credentials rejected: %v", err)
	}
	for _, test := range []struct {
		name        string
		credentials ProviderCredentials
	}{
		{"http", ProviderCredentials{BaseURL: "http://api.example.com/v1", Model: "model", APIKey: "test-key"}},
		{"missing api path", ProviderCredentials{BaseURL: "https://api.example.com", Model: "model", APIKey: "test-key"}},
		{"path traversal", ProviderCredentials{BaseURL: "https://api.example.com/v1/../internal", Model: "model", APIKey: "test-key"}},
		{"encoded traversal", ProviderCredentials{BaseURL: "https://api.example.com/v1/%2e%2e/internal", Model: "model", APIKey: "test-key"}},
		{"user information", ProviderCredentials{BaseURL: "https://name:secret@api.example.com/v1", Model: "model", APIKey: "test-key"}},
		{"query", ProviderCredentials{BaseURL: "https://api.example.com/v1?debug=1", Model: "model", APIKey: "test-key"}},
		{"fragment", ProviderCredentials{BaseURL: "https://api.example.com/v1#fragment", Model: "model", APIKey: "test-key"}},
		{"trailing slash", ProviderCredentials{BaseURL: "https://api.example.com/v1/", Model: "model", APIKey: "test-key"}},
		{"loopback literal", ProviderCredentials{BaseURL: "https://127.0.0.1/v1", Model: "model", APIKey: "test-key"}},
		{"private literal", ProviderCredentials{BaseURL: "https://10.0.0.2/v1", Model: "model", APIKey: "test-key"}},
		{"link local literal", ProviderCredentials{BaseURL: "https://169.254.169.254/v1", Model: "model", APIKey: "test-key"}},
		{"invalid model", ProviderCredentials{BaseURL: "https://api.example.com/v1", Model: "../model", APIKey: "test-key"}},
		{"empty key", ProviderCredentials{BaseURL: "https://api.example.com/v1", Model: "model", APIKey: "test-key"}},
		{"space in key", ProviderCredentials{BaseURL: "https://api.example.com/v1", Model: "model", APIKey: "test-key"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := ValidateProviderCredentials(test.credentials); err == nil {
				t.Fatal("invalid provider settings were accepted")
			}
		})
	}
}

func TestProviderSettingsStoreRejectsInsecureFileAndStateDirectory(t *testing.T) {
	stateDir := t.TempDir()
	store, err := NewProviderSettingsStore(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	credentials := ProviderCredentials{BaseURL: "https://api.example.com/v1", Model: "model", APIKey: "test-key"}
	if err := store.Save(credentials); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(store.Path, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(); err == nil {
		t.Fatal("Load() accepted a group-readable provider file")
	}
	if err := os.Chmod(store.Path, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(stateDir, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(); err == nil {
		t.Fatal("Load() accepted a group/other-writable state directory")
	}
}

func TestProviderSettingsLoadRejectsDuplicateAndUnknownFields(t *testing.T) {
	for _, test := range []struct {
		name string
		data string
	}{
		{"duplicate", `{"version":1,"baseUrl":"https://api.example.com/v1","baseUrl":"https://other.example/v1","model":"model","apiKey":"key"}`},
		{"unknown", `{"version":1,"baseUrl":"https://api.example.com/v1","model":"model","apiKey":"key","extra":true}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			store, err := NewProviderSettingsStore(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			if err := store.prepareDirectory(); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(store.Path, []byte(test.data), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := store.Load(); err == nil {
				t.Fatal("Load() accepted malformed provider settings")
			}
		})
	}
}

func TestPublicProviderAddressRejectsSpecialRanges(t *testing.T) {
	for _, address := range []string{
		"0.1.2.3", "10.1.2.3", "100.64.1.2", "127.0.0.1", "169.254.1.1", "172.16.0.1",
		"192.0.2.1", "192.168.1.1", "198.18.0.1", "198.51.100.1", "203.0.113.1", "224.0.0.1", "240.0.0.1",
		"::", "::1", "::ffff:127.0.0.1", "64:ff9b::a00:1", "100::1", "2001:db8::1", "fc00::1", "fe80::1", "ff02::1",
	} {
		if publicProviderAddress(netParseIP(t, address)) {
			t.Errorf("publicProviderAddress(%s) = true", address)
		}
	}
	for _, address := range []string{"1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"} {
		if !publicProviderAddress(netParseIP(t, address)) {
			t.Errorf("publicProviderAddress(%s) = false", address)
		}
	}
}

func netParseIP(t *testing.T, raw string) net.IP {
	t.Helper()
	parsed := net.ParseIP(raw)
	if parsed == nil {
		t.Fatalf("invalid test IP %q", raw)
	}
	return parsed
}
