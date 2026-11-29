package config

import (
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"homeos/internal/atlas/firms"
	"homeos/internal/homeassistant"
)

const (
	DefaultStateDir                = "/var/lib/homeos"
	DefaultSocketPath              = "/run/homeos/host.sock"
	DefaultProjectRoot             = "/var/lib/homeos-projects"
	DefaultAppSecretRoot           = "/var/lib/homeos-app-secrets"
	DefaultComposeBin              = "/usr/bin/docker"
	DefaultAPIBind                 = "127.0.0.1:8780"
	DefaultSessionKey              = "/etc/homeos/session.key"
	DefaultCatalogKeysDir          = "/etc/homeos/catalog-keys"
	DefaultCatalogCacheDir         = "/var/lib/homeos/catalog"
	DefaultMinecraftInstancesDir   = "/var/lib/homeos/minecraft/instances"
	DefaultMinecraftPackUploadsDir = "/var/lib/homeos/minecraft/pack-uploads"
)

var ollamaModelPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`)

type Config struct {
	StateDir                     string
	SocketPath                   string
	ProjectRoot                  string
	AppSecretRoot                string
	ComposeBinary                string
	DatabasePath                 string
	APIBind                      string
	Authentication               bool
	AllowedClientUID             uint32
	LANBindAddress               string
	OIDCIssuer                   string
	OIDCClientID                 string
	OIDCClientSecret             string
	OIDCRedirectURL              string
	PublicOrigin                 string
	AppDomain                    string
	SessionKeyPath               string
	CatalogKeysDir               string
	CatalogCacheDir              string
	MinecraftInstancesDir        string
	MinecraftPackUploadsDir      string
	AtlasAircraftLatitude        *float64
	AtlasAircraftLongitude       *float64
	AtlasAircraftRadiusNM        int
	AtlasGDACSEnabled            bool
	AtlasFIRMSMapKey             string
	AtlasFIRMSArea               *firms.Area
	FrigateURL                   string
	FrigateUsername              string
	FrigatePassword              string
	HomeAssistantURL             string
	HomeAssistantToken           string
	HomeAssistantEntities        []string
	HomeAssistantControlToken    string
	HomeAssistantControlEntities []string
	OllamaURL                    string
	OllamaModel                  string
	WyomingSTTAddress            string
	MaxMemoryBytes               int64
	MaxDiskBytes                 int64
	LogLevel                     slog.Level
}

func Load(getenv func(string) string) (Config, error) {
	if getenv == nil {
		return Config{}, errors.New("environment lookup is required")
	}

	stateDir := valueOr(getenv("HOMEOS_STATE_DIR"), DefaultStateDir)
	cfg := Config{
		StateDir:                  stateDir,
		SocketPath:                valueOr(getenv("HOMEOS_SOCKET_PATH"), DefaultSocketPath),
		ProjectRoot:               valueOr(getenv("HOMEOS_PROJECT_ROOT"), DefaultProjectRoot),
		AppSecretRoot:             valueOr(getenv("HOMEOS_APP_SECRET_ROOT"), DefaultAppSecretRoot),
		ComposeBinary:             valueOr(getenv("HOMEOS_COMPOSE_BINARY"), DefaultComposeBin),
		APIBind:                   valueOr(getenv("HOMEOS_API_BIND"), DefaultAPIBind),
		LANBindAddress:            strings.TrimSpace(getenv("HOMEOS_LAN_BIND_ADDRESS")),
		OIDCIssuer:                strings.TrimSpace(getenv("HOMEOS_OIDC_ISSUER")),
		OIDCClientID:              strings.TrimSpace(getenv("HOMEOS_OIDC_CLIENT_ID")),
		OIDCClientSecret:          strings.TrimSpace(getenv("HOMEOS_OIDC_CLIENT_SECRET")),
		OIDCRedirectURL:           strings.TrimSpace(getenv("HOMEOS_OIDC_REDIRECT_URL")),
		PublicOrigin:              strings.TrimRight(strings.TrimSpace(getenv("HOMEOS_PUBLIC_ORIGIN")), "/"),
		AppDomain:                 strings.TrimSpace(getenv("HOMEOS_APP_DOMAIN")),
		SessionKeyPath:            valueOr(getenv("HOMEOS_SESSION_KEY_PATH"), DefaultSessionKey),
		CatalogKeysDir:            valueOr(getenv("HOMEOS_CATALOG_KEYS_DIR"), DefaultCatalogKeysDir),
		CatalogCacheDir:           valueOr(getenv("HOMEOS_CATALOG_CACHE_DIR"), filepath.Join(stateDir, "catalog")),
		MinecraftInstancesDir:     valueOr(getenv("HOMEOS_MINECRAFT_INSTANCES_DIR"), filepath.Join(stateDir, "minecraft", "instances")),
		MinecraftPackUploadsDir:   valueOr(getenv("HOMEOS_MINECRAFT_PACK_UPLOADS_DIR"), filepath.Join(stateDir, "minecraft", "pack-uploads")),
		AtlasAircraftRadiusNM:     0,
		AtlasGDACSEnabled:         false,
		AtlasFIRMSMapKey:          strings.TrimSpace(getenv("HOMEOS_ATLAS_FIRMS_MAP_KEY")),
		FrigateURL:                strings.TrimRight(strings.TrimSpace(getenv("HOMEOS_FRIGATE_URL")), "/"),
		FrigateUsername:           strings.TrimSpace(getenv("HOMEOS_FRIGATE_USERNAME")),
		FrigatePassword:           getenv("HOMEOS_FRIGATE_PASSWORD"),
		HomeAssistantURL:          strings.TrimRight(strings.TrimSpace(getenv("HOMEOS_HOME_ASSISTANT_URL")), "/"),
		HomeAssistantToken:        getenv("HOMEOS_HOME_ASSISTANT_TOKEN"),
		HomeAssistantControlToken: getenv("HOMEOS_HOME_ASSISTANT_CONTROL_TOKEN"),
		OllamaURL:                 strings.TrimRight(strings.TrimSpace(getenv("HOMEOS_OLLAMA_URL")), "/"),
		OllamaModel:               strings.TrimSpace(getenv("HOMEOS_OLLAMA_MODEL")),
		WyomingSTTAddress:         strings.TrimSpace(getenv("HOMEOS_WYOMING_STT_ADDRESS")),
		DatabasePath:              strings.TrimSpace(getenv("HOMEOS_DATABASE_PATH")),
		Authentication:            strings.EqualFold(strings.TrimSpace(getenv("HOMEOS_AUTHENTICATION")), "enabled"),
		MaxMemoryBytes:            4 << 30,
		MaxDiskBytes:              100 << 30,
		LogLevel:                  slog.LevelInfo,
	}
	if rawGDACS := getenv("HOMEOS_ATLAS_GDACS_ENABLED"); rawGDACS != "" {
		if rawGDACS != "true" && rawGDACS != "false" {
			return Config{}, errors.New("HOMEOS_ATLAS_GDACS_ENABLED must be exactly true or false")
		}
		cfg.AtlasGDACSEnabled = rawGDACS == "true"
	}
	if rawEntities := strings.TrimSpace(getenv("HOMEOS_HOME_ASSISTANT_ENTITY_IDS")); rawEntities != "" {
		if len(rawEntities) > homeassistant.MaxEntities*130 {
			return Config{}, errors.New("HOMEOS_HOME_ASSISTANT_ENTITY_IDS exceeds its size limit")
		}
		for _, entityID := range strings.Split(rawEntities, ",") {
			entityID = strings.TrimSpace(entityID)
			if entityID == "" {
				return Config{}, errors.New("HOMEOS_HOME_ASSISTANT_ENTITY_IDS contains an empty entity ID")
			}
			cfg.HomeAssistantEntities = append(cfg.HomeAssistantEntities, entityID)
		}
	}
	if rawEntities := strings.TrimSpace(getenv("HOMEOS_HOME_ASSISTANT_CONTROL_ENTITY_IDS")); rawEntities != "" {
		if len(rawEntities) > homeassistant.MaxEntities*130 {
			return Config{}, errors.New("HOMEOS_HOME_ASSISTANT_CONTROL_ENTITY_IDS exceeds its size limit")
		}
		for _, entityID := range strings.Split(rawEntities, ",") {
			entityID = strings.TrimSpace(entityID)
			if entityID == "" {
				return Config{}, errors.New("HOMEOS_HOME_ASSISTANT_CONTROL_ENTITY_IDS contains an empty entity ID")
			}
			cfg.HomeAssistantControlEntities = append(cfg.HomeAssistantControlEntities, entityID)
		}
	}
	if cfg.DatabasePath == "" {
		cfg.DatabasePath = filepath.Join(cfg.StateDir, "homeos.db")
	}
	if lat := strings.TrimSpace(getenv("HOMEOS_ATLAS_AIRCRAFT_LAT")); lat != "" {
		parsed, err := strconv.ParseFloat(lat, 64)
		if err != nil {
			return Config{}, errors.New("HOMEOS_ATLAS_AIRCRAFT_LAT must be a finite WGS84 latitude")
		}
		cfg.AtlasAircraftLatitude = &parsed
	}
	if lon := strings.TrimSpace(getenv("HOMEOS_ATLAS_AIRCRAFT_LON")); lon != "" {
		parsed, err := strconv.ParseFloat(lon, 64)
		if err != nil {
			return Config{}, errors.New("HOMEOS_ATLAS_AIRCRAFT_LON must be a finite WGS84 longitude")
		}
		cfg.AtlasAircraftLongitude = &parsed
	}
	if radius := strings.TrimSpace(getenv("HOMEOS_ATLAS_AIRCRAFT_RADIUS_NM")); radius != "" {
		parsed, err := strconv.Atoi(radius)
		if err != nil {
			return Config{}, errors.New("HOMEOS_ATLAS_AIRCRAFT_RADIUS_NM must be an integer from 1 to 250")
		}
		cfg.AtlasAircraftRadiusNM = parsed
	}
	if rawArea := strings.TrimSpace(getenv("HOMEOS_ATLAS_FIRMS_AREA")); rawArea != "" {
		area, err := firms.ParseArea(rawArea)
		if err != nil {
			return Config{}, errors.New("HOMEOS_ATLAS_FIRMS_AREA must be an explicit bounded west,south,east,north WGS84 rectangle")
		}
		cfg.AtlasFIRMSArea = &area
	}

	if value := strings.TrimSpace(getenv("HOMEOS_MAX_MEMORY_BYTES")); value != "" {
		parsed, err := strconv.ParseInt(value, 10, 64)
		if err != nil {
			return Config{}, fmt.Errorf("HOMEOS_MAX_MEMORY_BYTES: %w", err)
		}
		cfg.MaxMemoryBytes = parsed
	}
	if value := strings.TrimSpace(getenv("HOMEOS_MAX_DISK_BYTES")); value != "" {
		parsed, err := strconv.ParseInt(value, 10, 64)
		if err != nil {
			return Config{}, fmt.Errorf("HOMEOS_MAX_DISK_BYTES: %w", err)
		}
		cfg.MaxDiskBytes = parsed
	}
	if value := strings.TrimSpace(getenv("HOMEOS_CLIENT_UID")); value != "" {
		parsed, err := strconv.ParseUint(value, 10, 32)
		if err != nil || parsed == 0 {
			return Config{}, errors.New("HOMEOS_CLIENT_UID must be a non-root numeric UID")
		}
		cfg.AllowedClientUID = uint32(parsed)
	}
	if value := strings.TrimSpace(getenv("HOMEOS_LOG_LEVEL")); value != "" {
		level, err := parseLogLevel(value)
		if err != nil {
			return Config{}, fmt.Errorf("HOMEOS_LOG_LEVEL: %w", err)
		}
		cfg.LogLevel = level
	}

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func (c Config) Validate() error {
	haFields := 0
	for _, value := range []string{c.HomeAssistantURL, c.HomeAssistantToken} {
		if value != "" {
			haFields++
		}
	}
	if len(c.HomeAssistantEntities) > 0 {
		haFields++
	}
	if haFields != 0 && haFields != 3 {
		return errors.New("Home Assistant URL, token, and explicit entity allowlist must be configured together")
	}
	if haFields == 3 {
		controlFields := 0
		if c.HomeAssistantControlToken != "" {
			controlFields++
		}
		if len(c.HomeAssistantControlEntities) > 0 {
			controlFields++
		}
		if controlFields != 0 && controlFields != 2 {
			return errors.New("Home Assistant control token and explicit control entity allowlist must be configured together")
		}
		control := homeassistant.ControlConfig{Token: c.HomeAssistantControlToken, EntityIDs: c.HomeAssistantControlEntities}
		if _, err := homeassistant.NewClientWithControl(c.HomeAssistantURL, c.HomeAssistantToken, c.HomeAssistantEntities, control); err != nil {
			return errors.New("Home Assistant configuration is invalid")
		}
	} else if c.HomeAssistantControlToken != "" || len(c.HomeAssistantControlEntities) > 0 {
		return errors.New("Home Assistant controls require the base URL, read token, and read entity allowlist")
	}
	if (c.OllamaURL == "") != (c.OllamaModel == "") {
		return errors.New("Ollama URL and model must be configured together")
	}
	if c.OllamaURL != "" {
		parsed, err := url.Parse(c.OllamaURL)
		if err != nil || parsed == nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") ||
			(parsed.Scheme != "http" && parsed.Scheme != "https") {
			return errors.New("HOMEOS_OLLAMA_URL must be an HTTP(S) origin on a literal loopback IP address")
		}
		address := net.ParseIP(parsed.Hostname())
		if address == nil || !address.IsLoopback() {
			return errors.New("HOMEOS_OLLAMA_URL must be an HTTP(S) origin on a literal loopback IP address")
		}
		if !ollamaModelPattern.MatchString(c.OllamaModel) || strings.Contains(strings.ToLower(c.OllamaModel), "cloud") {
			return errors.New("HOMEOS_OLLAMA_MODEL must be an explicit local model name")
		}
	}
	if c.WyomingSTTAddress != "" {
		host, port, err := net.SplitHostPort(c.WyomingSTTAddress)
		address := net.ParseIP(host)
		portNumber, portErr := strconv.Atoi(port)
		if err != nil || address == nil || !address.IsLoopback() || portErr != nil || portNumber < 1 || portNumber > 65535 {
			return errors.New("HOMEOS_WYOMING_STT_ADDRESS must be a literal loopback IP and explicit valid port")
		}
	}
	frigateConfigured := 0
	for _, value := range []string{c.FrigateURL, c.FrigateUsername, c.FrigatePassword} {
		if value != "" {
			frigateConfigured++
		}
	}
	if frigateConfigured != 0 && frigateConfigured != 3 {
		return errors.New("Frigate URL, username, and password must be configured together")
	}
	if c.FrigateURL != "" {
		parsed, err := url.Parse(c.FrigateURL)
		if err != nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") ||
			(parsed.Scheme != "https" && !(parsed.Scheme == "http" && (strings.EqualFold(parsed.Hostname(), "localhost") || net.ParseIP(parsed.Hostname()) != nil && net.ParseIP(parsed.Hostname()).IsLoopback()))) {
			return errors.New("HOMEOS_FRIGATE_URL must be an HTTPS origin or loopback HTTP origin")
		}
	}
	if (c.AtlasFIRMSMapKey == "") != (c.AtlasFIRMSArea == nil) {
		return errors.New("Atlas FIRMS MAP_KEY and area must be configured together")
	}
	if c.AtlasFIRMSMapKey != "" {
		if err := firms.ValidateMapKey(c.AtlasFIRMSMapKey); err != nil {
			return errors.New("Atlas FIRMS MAP_KEY is invalid")
		}
	}
	if c.AtlasFIRMSArea != nil {
		if err := c.AtlasFIRMSArea.Validate(); err != nil {
			return errors.New("Atlas FIRMS area is invalid")
		}
	}
	configuredAircraftFields := 0
	if c.AtlasAircraftLatitude != nil {
		configuredAircraftFields++
	}
	if c.AtlasAircraftLongitude != nil {
		configuredAircraftFields++
	}
	if c.AtlasAircraftRadiusNM != 0 {
		configuredAircraftFields++
	}
	if configuredAircraftFields != 0 && configuredAircraftFields != 3 {
		return errors.New("Atlas aircraft area requires latitude, longitude, and radius together")
	}
	if configuredAircraftFields == 3 && (math.IsNaN(*c.AtlasAircraftLatitude) || math.IsInf(*c.AtlasAircraftLatitude, 0) || *c.AtlasAircraftLatitude < -90 || *c.AtlasAircraftLatitude > 90 ||
		math.IsNaN(*c.AtlasAircraftLongitude) || math.IsInf(*c.AtlasAircraftLongitude, 0) || *c.AtlasAircraftLongitude < -180 || *c.AtlasAircraftLongitude > 180 ||
		c.AtlasAircraftRadiusNM < 1 || c.AtlasAircraftRadiusNM > 250) {
		return errors.New("Atlas aircraft area must use finite WGS84 coordinates and a 1–250 NM radius")
	}
	paths := []struct {
		name string
		path string
	}{
		{name: "state directory", path: c.StateDir},
		{name: "socket path", path: c.SocketPath},
		{name: "project root", path: c.ProjectRoot},
		{name: "app secret root", path: c.AppSecretRoot},
		{name: "compose binary", path: c.ComposeBinary},
		{name: "database path", path: c.DatabasePath},
		{name: "catalog trust directory", path: c.CatalogKeysDir},
		{name: "catalog cache directory", path: c.CatalogCacheDir},
		{name: "Minecraft instances directory", path: c.MinecraftInstancesDir},
		{name: "Minecraft pack uploads directory", path: c.MinecraftPackUploadsDir},
	}
	for _, item := range paths {
		if !filepath.IsAbs(item.path) {
			return fmt.Errorf("%s must be an absolute path", item.name)
		}
		if filepath.Clean(item.path) != item.path {
			return fmt.Errorf("%s must be clean and normalized", item.name)
		}
	}
	if !isWithin(c.StateDir, c.DatabasePath) || filepath.Clean(c.StateDir) == filepath.Clean(c.DatabasePath) {
		return errors.New("database path must stay inside the state directory")
	}
	if !isWithin(c.StateDir, c.MinecraftInstancesDir) {
		return errors.New("Minecraft instances directory must stay inside the state directory")
	}
	if !isWithin(c.StateDir, c.MinecraftPackUploadsDir) {
		return errors.New("Minecraft pack uploads directory must stay inside the state directory")
	}
	if c.MaxMemoryBytes < 256<<20 {
		return errors.New("maximum memory must be at least 256 MiB")
	}
	if c.MaxDiskBytes < 1<<30 {
		return errors.New("maximum disk must be at least 1 GiB")
	}
	if c.LANBindAddress != "" {
		ip := net.ParseIP(c.LANBindAddress)
		if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || !ip.IsPrivate() {
			return errors.New("LAN bind address must be an explicit private IP address")
		}
	}
	if !filepath.IsAbs(c.SessionKeyPath) || filepath.Clean(c.SessionKeyPath) != c.SessionKeyPath {
		return errors.New("session key path must be absolute and normalized")
	}
	if err := c.validateAppDomain(); err != nil {
		return err
	}
	if err := c.validateOIDCConfiguration(); err != nil {
		return err
	}
	if _, _, err := net.SplitHostPort(c.APIBind); err != nil {
		return fmt.Errorf("API bind must be a host:port pair: %w", err)
	}
	if c.APIBind != DefaultAPIBind {
		return errors.New("API network binding is disabled until a complete authenticated private-access configuration is available")
	}
	return nil
}

// validateAppDomain keeps app web content on hostnames that are isolated from
// the exact HomeOS origin. A separate host is required because cookies are
// host-scoped and untrusted app JavaScript must not share HomeOS's origin.
func (c Config) validateAppDomain() error {
	if c.AppDomain == "" {
		return nil
	}
	if strings.TrimSpace(c.AppDomain) != c.AppDomain || c.AppDomain != strings.ToLower(c.AppDomain) || strings.HasSuffix(c.AppDomain, ".") {
		return errors.New("HOMEOS_APP_DOMAIN must be a lowercase DNS name without a trailing dot")
	}
	origin, err := url.Parse(c.PublicOrigin)
	if err != nil || origin.Scheme != "https" || origin.Host == "" || origin.User != nil || origin.RawQuery != "" || origin.Fragment != "" || origin.Path != "" {
		return errors.New("HOMEOS_APP_DOMAIN requires an HTTPS HomeOS public origin without a path")
	}
	homeHost := origin.Hostname()
	if homeHost == "" || net.ParseIP(homeHost) != nil || strings.EqualFold(homeHost, "localhost") || !validDNSName(homeHost) {
		return errors.New("HOMEOS_APP_DOMAIN requires a non-local DNS hostname in HOMEOS_PUBLIC_ORIGIN")
	}
	if c.AppDomain != "apps."+homeHost || !validDNSName(c.AppDomain) || c.AppDomain == homeHost {
		return errors.New("HOMEOS_APP_DOMAIN must be exactly apps.<HOMEOS_PUBLIC_ORIGIN hostname>")
	}
	return nil
}

func validDNSName(value string) bool {
	if value == "" || len(value) > 253 {
		return false
	}
	for _, label := range strings.Split(value, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' {
				return false
			}
		}
	}
	return true
}

func (c Config) AuthConfigured() bool {
	return c.OIDCIssuer != "" && c.OIDCClientID != "" && c.OIDCClientSecret != "" &&
		c.OIDCRedirectURL != "" && c.PublicOrigin != ""
}

func (c Config) validateOIDCConfiguration() error {
	values := []string{c.OIDCIssuer, c.OIDCClientID, c.OIDCClientSecret, c.OIDCRedirectURL, c.PublicOrigin}
	configured := 0
	for _, value := range values {
		if value != "" {
			configured++
		}
	}
	if configured == 0 {
		return nil
	}
	if configured != len(values) {
		return errors.New("OIDC configuration requires issuer, client ID, client secret, redirect URL, and public origin")
	}
	issuer, err := url.Parse(c.OIDCIssuer)
	if err != nil || issuer.Scheme != "https" || issuer.Host == "" || issuer.User != nil {
		return errors.New("OIDC issuer must be an HTTPS URL")
	}
	origin, err := url.Parse(c.PublicOrigin)
	if err != nil || origin.Host == "" || origin.User != nil || origin.RawQuery != "" || origin.Fragment != "" || origin.Path != "" ||
		(origin.Scheme != "https" && !(origin.Scheme == "http" && (strings.EqualFold(origin.Hostname(), "localhost") || net.ParseIP(origin.Hostname()) != nil && net.ParseIP(origin.Hostname()).IsLoopback()))) {
		return errors.New("public origin must be HTTPS or loopback HTTP without a path")
	}
	redirect, err := url.Parse(c.OIDCRedirectURL)
	if err != nil || redirect.Scheme != origin.Scheme || !strings.EqualFold(redirect.Host, origin.Host) ||
		redirect.Path != "/api/v1/auth/callback" || redirect.User != nil || redirect.RawQuery != "" || redirect.Fragment != "" {
		return errors.New("OIDC redirect URL must be the configured origin's HomeOS callback URL")
	}
	if len(c.OIDCClientSecret) < 32 {
		return errors.New("OIDC client secret must contain at least 32 characters")
	}
	return nil
}

func valueOr(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return strings.TrimSpace(value)
}

func parseLogLevel(value string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "debug":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return 0, fmt.Errorf("unsupported level %q", value)
	}
}

func isWithin(root, path string) bool {
	root = filepath.Clean(root)
	path = filepath.Clean(path)
	rel, err := filepath.Rel(root, path)
	if err != nil || rel == "." {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
