package assistant

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"

	"homeos/internal/manifest"
)

const (
	providerSettingsVersion       = 1
	maxProviderSettingsBytes      = 16 << 10
	maxProviderAPIKeyBytes        = 4096
	maxProviderBaseURLBytes       = 2048
	maxProviderModelBytes         = 256
	MaxProviderAPIKeyBytesForAPI  = maxProviderAPIKeyBytes
	MaxProviderBaseURLBytesForAPI = maxProviderBaseURLBytes
)

var (
	providerModelIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$`)
	providerSettingsName   = "provider.json"
)

// ProviderCredentials is held only in the HomeOS process. API responses must
// use ProviderStatus so that APIKey can never be serialized to a caller.
type ProviderCredentials struct {
	BaseURL string
	Model   string
	APIKey  string
}

// ProviderStatus reports the selected public endpoint and whether a key is
// configured. It deliberately has no field capable of containing the key.
type ProviderStatus struct {
	Configured bool   `json:"configured"`
	BaseURL    string `json:"baseUrl,omitempty"`
	Model      string `json:"model,omitempty"`
	APIKeySet  bool   `json:"apiKeySet"`
}

type providerSettingsDocument struct {
	Version int    `json:"version"`
	BaseURL string `json:"baseUrl"`
	Model   string `json:"model"`
	APIKey  string `json:"apiKey"`
}

// ProviderSettingsStore keeps the remote provider credential outside SQLite,
// catalog manifests, audit records, and normal HomeOS API responses. The
// parent state directory must be a private real directory owned by the
// HomeOS service account.
type ProviderSettingsStore struct {
	Path string
}

// NewProviderSettingsStore binds the store to one normalized path beneath the
// HomeOS state directory. The settings filename itself is fixed.
func NewProviderSettingsStore(stateDir string) (*ProviderSettingsStore, error) {
	if !filepath.IsAbs(stateDir) || filepath.Clean(stateDir) != stateDir || stateDir == string(filepath.Separator) {
		return nil, errors.New("assistant provider state directory must be absolute and normalized")
	}
	return &ProviderSettingsStore{Path: filepath.Join(stateDir, "assistant", providerSettingsName)}, nil
}

// Load reads and validates the private provider file. A missing file means no
// cloud provider is configured.
func (s *ProviderSettingsStore) Load() (ProviderCredentials, error) {
	if err := s.validatePath(); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ProviderCredentials{}, nil
		}
		return ProviderCredentials{}, err
	}
	info, err := os.Lstat(s.Path)
	if errors.Is(err, os.ErrNotExist) {
		return ProviderCredentials{}, nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0o600 || !providerPathOwnedByService(info) || info.Size() < 1 || info.Size() > maxProviderSettingsBytes {
		return ProviderCredentials{}, errors.New("assistant provider settings file is unsafe")
	}
	file, err := os.Open(s.Path)
	if err != nil {
		return ProviderCredentials{}, errors.New("assistant provider settings cannot be opened")
	}
	data, readErr := io.ReadAll(io.LimitReader(file, maxProviderSettingsBytes+1))
	defer clear(data)
	closeErr := file.Close()
	if readErr != nil || closeErr != nil || len(data) > maxProviderSettingsBytes || manifest.ValidateJSON(data) != nil {
		return ProviderCredentials{}, errors.New("assistant provider settings are malformed")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var document providerSettingsDocument
	if decoder.Decode(&document) != nil || decoder.Decode(new(any)) != io.EOF || document.Version != providerSettingsVersion {
		return ProviderCredentials{}, errors.New("assistant provider settings are malformed")
	}
	credentials := ProviderCredentials{BaseURL: document.BaseURL, Model: document.Model, APIKey: document.APIKey}
	if err := ValidateProviderCredentials(credentials); err != nil {
		return ProviderCredentials{}, errors.New("assistant provider settings are invalid")
	}
	return credentials, nil
}

// Save validates and atomically replaces provider configuration. The key is
// stored only in this mode-0600 file and is never returned in ProviderStatus.
func (s *ProviderSettingsStore) Save(credentials ProviderCredentials) error {
	if err := ValidateProviderCredentials(credentials); err != nil {
		return err
	}
	if err := s.prepareDirectory(); err != nil {
		return err
	}
	if err := s.validatePath(); err != nil {
		return err
	}
	if info, err := os.Lstat(s.Path); err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0o600 || !providerPathOwnedByService(info) {
			return errors.New("existing assistant provider settings file is unsafe")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return errors.New("assistant provider settings cannot be inspected")
	}
	document := providerSettingsDocument{Version: providerSettingsVersion, BaseURL: credentials.BaseURL, Model: credentials.Model, APIKey: credentials.APIKey}
	data, err := json.Marshal(document)
	if err != nil || len(data) > maxProviderSettingsBytes {
		return errors.New("assistant provider settings exceed the supported size")
	}
	defer clear(data)
	temporary, err := os.CreateTemp(filepath.Dir(s.Path), ".provider-*.tmp")
	if err != nil {
		return errors.New("assistant provider settings cannot be staged")
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if err = temporary.Chmod(0o600); err == nil {
		_, err = temporary.Write(data)
	}
	if err == nil {
		err = temporary.Sync()
	}
	if closeErr := temporary.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return errors.New("assistant provider settings cannot be written")
	}
	if err := os.Rename(temporaryPath, s.Path); err != nil {
		return errors.New("assistant provider settings cannot be activated")
	}
	if err := os.Chmod(s.Path, 0o600); err != nil {
		return errors.New("assistant provider settings permissions could not be verified")
	}
	return syncDirectory(filepath.Dir(s.Path))
}

// Delete removes the configured key and selection. Missing configuration is a
// successful no-op so callers can safely repeat a disable request.
func (s *ProviderSettingsStore) Delete() error {
	if err := s.validatePath(); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	info, err := os.Lstat(s.Path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0o600 || !providerPathOwnedByService(info) {
		return errors.New("assistant provider settings file is unsafe")
	}
	if err := os.Remove(s.Path); err != nil {
		return errors.New("assistant provider settings cannot be removed")
	}
	return syncDirectory(filepath.Dir(s.Path))
}

// Status returns only non-secret settings and a key-present flag.
func (s *ProviderSettingsStore) Status() (ProviderStatus, error) {
	credentials, err := s.Load()
	if err != nil {
		return ProviderStatus{}, err
	}
	if credentials.BaseURL == "" {
		return ProviderStatus{Configured: false}, nil
	}
	return ProviderStatus{Configured: true, BaseURL: credentials.BaseURL, Model: credentials.Model, APIKeySet: credentials.APIKey != ""}, nil
}

// ValidateProviderCredentials accepts only HTTPS remote OpenAI-compatible
// endpoints, a bounded model identifier, and a printable bearer key.
func ValidateProviderCredentials(credentials ProviderCredentials) error {
	baseURL := strings.TrimSpace(credentials.BaseURL)
	model := strings.TrimSpace(credentials.Model)
	if len(baseURL) == 0 || len(baseURL) > maxProviderBaseURLBytes || baseURL != credentials.BaseURL ||
		len(model) == 0 || len(model) > maxProviderModelBytes || model != credentials.Model || !providerModelIDPattern.MatchString(model) ||
		len(credentials.APIKey) == 0 || len(credentials.APIKey) > maxProviderAPIKeyBytes || !utf8.ValidString(credentials.APIKey) {
		return errors.New("assistant provider settings are incomplete or exceed size limits")
	}
	for _, character := range credentials.APIKey {
		if character < 0x21 || character > 0x7e {
			return errors.New("assistant provider key must contain printable non-space characters only")
		}
	}
	parsed, err := url.Parse(baseURL)
	if err != nil || parsed == nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Opaque != "" {
		return errors.New("assistant provider URL must be an HTTPS base URL without credentials, query, or fragment")
	}
	if strings.Contains(parsed.Host, "%") || strings.Contains(parsed.Host, "\\") || strings.HasSuffix(parsed.Host, ".") {
		return errors.New("assistant provider host is invalid")
	}
	if len(parsed.Path) == 0 || parsed.Path == "/" || strings.HasSuffix(parsed.Path, "/") || strings.Contains(parsed.Path, "//") {
		return errors.New("assistant provider URL must include a versioned API path")
	}
	for _, component := range strings.Split(strings.Trim(parsed.Path, "/"), "/") {
		if component == "" || component == "." || component == ".." {
			return errors.New("assistant provider URL path is invalid")
		}
	}
	if host := parsed.Hostname(); host == "" || strings.ContainsAny(host, " \t\r\n") {
		return errors.New("assistant provider host is invalid")
	} else if address := net.ParseIP(host); address != nil && !publicProviderAddress(address) {
		return errors.New("assistant provider must use a public unicast address")
	}
	return nil
}

// ValidateProviderEndpointCredentials validates the provider address and key
// before model discovery, without requiring a selected model identifier.
func ValidateProviderEndpointCredentials(baseURL, apiKey string) error {
	return ValidateProviderCredentials(ProviderCredentials{BaseURL: baseURL, Model: "model-discovery", APIKey: apiKey})
}

func (s *ProviderSettingsStore) prepareDirectory() error {
	if s == nil || !filepath.IsAbs(s.Path) || filepath.Clean(s.Path) != s.Path || filepath.Base(s.Path) != providerSettingsName {
		return errors.New("assistant provider settings path is invalid")
	}
	dir := filepath.Dir(s.Path)
	stateDir := filepath.Dir(dir)
	stateInfo, err := os.Lstat(stateDir)
	if err != nil || !stateInfo.IsDir() || stateInfo.Mode()&os.ModeSymlink != 0 || stateInfo.Mode().Perm()&0o022 != 0 || !providerPathOwnedByService(stateInfo) {
		return errors.New("HomeOS state directory is unsafe for assistant provider settings")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return errors.New("assistant provider settings directory cannot be created")
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("assistant provider settings directory is unsafe")
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return errors.New("assistant provider settings directory permissions cannot be restricted")
	}
	return nil
}

func (s *ProviderSettingsStore) validatePath() error {
	if s == nil || !filepath.IsAbs(s.Path) || filepath.Clean(s.Path) != s.Path || filepath.Base(s.Path) != providerSettingsName {
		return errors.New("assistant provider settings path is invalid")
	}
	dir := filepath.Dir(s.Path)
	stateInfo, err := os.Lstat(filepath.Dir(dir))
	if err != nil {
		return err
	}
	if !stateInfo.IsDir() || stateInfo.Mode()&os.ModeSymlink != 0 || stateInfo.Mode().Perm()&0o022 != 0 {
		return errors.New("HomeOS state directory is unsafe for assistant provider settings")
	}
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return os.ErrNotExist
	}
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0o700 || !providerPathOwnedByService(info) {
		return errors.New("assistant provider settings directory must be a private real directory")
	}
	return nil
}

func syncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return errors.New("assistant provider settings directory cannot be opened for sync")
	}
	syncErr := directory.Sync()
	closeErr := directory.Close()
	if syncErr != nil || closeErr != nil {
		return errors.New("assistant provider settings directory could not be synced")
	}
	return nil
}

func publicProviderAddress(address net.IP) bool {
	if address == nil || !address.IsGlobalUnicast() || address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() || address.IsLinkLocalMulticast() || address.IsMulticast() || address.IsUnspecified() {
		return false
	}
	if ipv4 := address.To4(); ipv4 != nil {
		blocked := []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4"}
		for _, subnet := range blocked {
			_, network, _ := net.ParseCIDR(subnet)
			if network.Contains(ipv4) {
				return false
			}
		}
		return true
	}
	blocked := []string{"::/128", "::1/128", "::ffff:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32", "2002::/16", "fc00::/7", "fe80::/10", "ff00::/8"}
	for _, subnet := range blocked {
		_, network, _ := net.ParseCIDR(subnet)
		if network.Contains(address) {
			return false
		}
	}
	return true
}
