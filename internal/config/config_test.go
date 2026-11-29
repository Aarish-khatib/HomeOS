package config

import (
	"log/slog"
	"strings"
	"testing"

	"homeos/internal/homeassistant"
)

func TestLoadDefaultsToLoopbackAndAuthenticationOff(t *testing.T) {
	cfg, err := Load(func(string) string { return "" })
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.APIBind != "127.0.0.1:8780" {
		t.Fatalf("APIBind = %q, want loopback default", cfg.APIBind)
	}
	if cfg.Authentication {
		t.Fatal("Authentication = true, want false by default")
	}
	if cfg.AtlasGDACSEnabled {
		t.Fatal("GDACS polling = enabled without explicit opt-in")
	}
	if cfg.LogLevel != slog.LevelInfo {
		t.Fatalf("LogLevel = %v, want info", cfg.LogLevel)
	}
	if cfg.MinecraftInstancesDir != DefaultMinecraftInstancesDir {
		t.Fatalf("MinecraftInstancesDir = %q, want %q", cfg.MinecraftInstancesDir, DefaultMinecraftInstancesDir)
	}
	if cfg.MinecraftPackUploadsDir != DefaultMinecraftPackUploadsDir {
		t.Fatalf("MinecraftPackUploadsDir = %q, want %q", cfg.MinecraftPackUploadsDir, DefaultMinecraftPackUploadsDir)
	}
	if cfg.ProjectRoot != "/var/lib/homeos-projects" {
		t.Fatalf("ProjectRoot = %q, want root-owned project root", cfg.ProjectRoot)
	}
	if cfg.AtlasAircraftLatitude != nil || cfg.AtlasAircraftLongitude != nil || cfg.AtlasAircraftRadiusNM != 0 {
		t.Fatalf("aircraft query area is enabled without explicit configuration: %#v", cfg)
	}
}

func TestLoadAtlasGDACSRequiresExactOptInBoolean(t *testing.T) {
	for value, want := range map[string]bool{"true": true, "false": false} {
		cfg, err := Load(envLookup(map[string]string{"HOMEOS_ATLAS_GDACS_ENABLED": value}))
		if err != nil {
			t.Fatalf("Load(%q) error = %v", value, err)
		}
		if cfg.AtlasGDACSEnabled != want {
			t.Fatalf("GDACS enabled = %v for %q, want %v", cfg.AtlasGDACSEnabled, value, want)
		}
	}
	for _, value := range []string{"TRUE", "True", "1", "yes", " true", "true ", "enabled"} {
		if _, err := Load(envLookup(map[string]string{"HOMEOS_ATLAS_GDACS_ENABLED": value})); err == nil {
			t.Errorf("Load accepted non-exact GDACS boolean %q", value)
		}
	}
}

func TestLoadAcceptsExplicitAtlasAircraftArea(t *testing.T) {
	cfg, err := Load(envLookup(map[string]string{
		"HOMEOS_ATLAS_AIRCRAFT_LAT":       "12.9716",
		"HOMEOS_ATLAS_AIRCRAFT_LON":       "77.5946",
		"HOMEOS_ATLAS_AIRCRAFT_RADIUS_NM": "25",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AtlasAircraftLatitude == nil || *cfg.AtlasAircraftLatitude != 12.9716 || cfg.AtlasAircraftLongitude == nil || *cfg.AtlasAircraftLongitude != 77.5946 || cfg.AtlasAircraftRadiusNM != 25 {
		t.Fatalf("aircraft area = (%v, %v, %d), want configured point/radius", cfg.AtlasAircraftLatitude, cfg.AtlasAircraftLongitude, cfg.AtlasAircraftRadiusNM)
	}
}

func TestLoadAcceptsPrivateFrigateOriginAndTokenTogether(t *testing.T) {
	values := map[string]string{}
	values["HOMEOS_FRIGATE_URL"] = "https://frigate.home.lan"
	values["HOMEOS_FRIGATE_USERNAME"] = "homeos-viewer"
	values["HOMEOS_FRIGATE_PASSWORD"] = "frigate-service-password"
	cfg, err := Load(envLookup(values))
	if err != nil || cfg.FrigateURL != values["HOMEOS_FRIGATE_URL"] || cfg.FrigateUsername != values["HOMEOS_FRIGATE_USERNAME"] || cfg.FrigatePassword != values["HOMEOS_FRIGATE_PASSWORD"] {
		t.Fatalf("Frigate configuration = %#v, err=%v", cfg, err)
	}
}

func TestLoadRejectsPartialOrUnsafeFrigateConfiguration(t *testing.T) {
	for _, override := range []map[string]string{
		{"HOMEOS_FRIGATE_URL": "https://frigate.home.lan"},
		{"HOMEOS_FRIGATE_USERNAME": "homeos"},
		{"HOMEOS_FRIGATE_URL": "http://frigate.lan", "HOMEOS_FRIGATE_USERNAME": "homeos", "HOMEOS_FRIGATE_PASSWORD": "secret"},
		{"HOMEOS_FRIGATE_URL": "https://user:pass@frigate.home.lan", "HOMEOS_FRIGATE_USERNAME": "homeos", "HOMEOS_FRIGATE_PASSWORD": "secret"},
		{"HOMEOS_FRIGATE_URL": "https://frigate.home.lan/path", "HOMEOS_FRIGATE_USERNAME": "homeos", "HOMEOS_FRIGATE_PASSWORD": "secret"},
	} {
		values := map[string]string{}
		for key, value := range override {
			values[key] = value
		}
		if _, err := Load(envLookup(values)); err == nil {
			t.Fatalf("accepted Frigate environment override %#v", override)
		}
	}
}

func TestLoadAcceptsOptInHomeAssistantWithExplicitEntities(t *testing.T) {
	values := map[string]string{
		"HOMEOS_HOME_ASSISTANT_URL":        "http://192.168.1.20:8123",
		"HOMEOS_HOME_ASSISTANT_TOKEN":      "homeos-read-token",
		"HOMEOS_HOME_ASSISTANT_ENTITY_IDS": "sensor.kitchen_temperature,light.living_room",
	}
	cfg, err := Load(envLookup(values))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.HomeAssistantURL != values["HOMEOS_HOME_ASSISTANT_URL"] || cfg.HomeAssistantToken != values["HOMEOS_HOME_ASSISTANT_TOKEN"] || len(cfg.HomeAssistantEntities) != 2 || cfg.HomeAssistantEntities[0] != "sensor.kitchen_temperature" || cfg.HomeAssistantEntities[1] != "light.living_room" {
		t.Fatalf("Home Assistant configuration = %#v", cfg)
	}
}

func TestLoadAcceptsSeparateHomeAssistantControlTokenAndEntities(t *testing.T) {
	values := map[string]string{
		"HOMEOS_HOME_ASSISTANT_URL":                "http://192.168.1.20:8123",
		"HOMEOS_HOME_ASSISTANT_TOKEN":              "homeos-read-token",
		"HOMEOS_HOME_ASSISTANT_ENTITY_IDS":         "sensor.kitchen_temperature",
		"HOMEOS_HOME_ASSISTANT_CONTROL_TOKEN":      "homeos-control-token",
		"HOMEOS_HOME_ASSISTANT_CONTROL_ENTITY_IDS": "light.living_room,switch.desk_lamp",
	}
	cfg, err := Load(envLookup(values))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.HomeAssistantControlToken != values["HOMEOS_HOME_ASSISTANT_CONTROL_TOKEN"] || len(cfg.HomeAssistantControlEntities) != 2 || cfg.HomeAssistantControlEntities[0] != "light.living_room" || cfg.HomeAssistantControlEntities[1] != "switch.desk_lamp" {
		t.Fatalf("Home Assistant control configuration = %#v", cfg)
	}
}

func TestLoadRejectsPartialOrUnsafeHomeAssistantConfiguration(t *testing.T) {
	for _, override := range []map[string]string{
		{"HOMEOS_HOME_ASSISTANT_URL": "http://192.168.1.20:8123"},
		{"HOMEOS_HOME_ASSISTANT_TOKEN": "secret"},
		{"HOMEOS_HOME_ASSISTANT_ENTITY_IDS": "sensor.room"},
		{"HOMEOS_HOME_ASSISTANT_URL": "https://8.8.8.8:8123", "HOMEOS_HOME_ASSISTANT_TOKEN": "secret", "HOMEOS_HOME_ASSISTANT_ENTITY_IDS": "sensor.room"},
		{"HOMEOS_HOME_ASSISTANT_URL": "http://192.168.1.20:8123", "HOMEOS_HOME_ASSISTANT_TOKEN": "secret", "HOMEOS_HOME_ASSISTANT_ENTITY_IDS": "sensor.room,,light.room"},
		{"HOMEOS_HOME_ASSISTANT_URL": "http://192.168.1.20:8123", "HOMEOS_HOME_ASSISTANT_TOKEN": "secret", "HOMEOS_HOME_ASSISTANT_ENTITY_IDS": "sensor.room,sensor.room"},
		{"HOMEOS_HOME_ASSISTANT_URL": "http://192.168.1.20:8123", "HOMEOS_HOME_ASSISTANT_TOKEN": "secret", "HOMEOS_HOME_ASSISTANT_ENTITY_IDS": strings.Repeat("a", homeassistant.MaxEntities*130+1)},
		{"HOMEOS_HOME_ASSISTANT_CONTROL_TOKEN": "control"},
		{"HOMEOS_HOME_ASSISTANT_CONTROL_ENTITY_IDS": "light.room"},
		{"HOMEOS_HOME_ASSISTANT_URL": "http://192.168.1.20:8123", "HOMEOS_HOME_ASSISTANT_TOKEN": "read", "HOMEOS_HOME_ASSISTANT_ENTITY_IDS": "sensor.room", "HOMEOS_HOME_ASSISTANT_CONTROL_TOKEN": "control"},
		{"HOMEOS_HOME_ASSISTANT_URL": "http://192.168.1.20:8123", "HOMEOS_HOME_ASSISTANT_TOKEN": "same", "HOMEOS_HOME_ASSISTANT_ENTITY_IDS": "sensor.room", "HOMEOS_HOME_ASSISTANT_CONTROL_TOKEN": "same", "HOMEOS_HOME_ASSISTANT_CONTROL_ENTITY_IDS": "light.room"},
		{"HOMEOS_HOME_ASSISTANT_URL": "http://192.168.1.20:8123", "HOMEOS_HOME_ASSISTANT_TOKEN": "read", "HOMEOS_HOME_ASSISTANT_ENTITY_IDS": "sensor.room", "HOMEOS_HOME_ASSISTANT_CONTROL_TOKEN": "control", "HOMEOS_HOME_ASSISTANT_CONTROL_ENTITY_IDS": "sensor.room"},
		{"HOMEOS_HOME_ASSISTANT_URL": "http://192.168.1.20:8123", "HOMEOS_HOME_ASSISTANT_TOKEN": "read", "HOMEOS_HOME_ASSISTANT_ENTITY_IDS": "sensor.room", "HOMEOS_HOME_ASSISTANT_CONTROL_TOKEN": "control", "HOMEOS_HOME_ASSISTANT_CONTROL_ENTITY_IDS": "light.room,,switch.plug"},
	} {
		if _, err := Load(envLookup(override)); err == nil {
			t.Fatalf("accepted Home Assistant configuration %#v", override)
		}
	}
}

func TestLoadAcceptsOptInLoopbackOllamaAndExplicitLocalModel(t *testing.T) {
	values := map[string]string{
		"HOMEOS_OLLAMA_URL":   "http://127.0.0.1:11434",
		"HOMEOS_OLLAMA_MODEL": "qwen3:1.7b",
	}
	cfg, err := Load(envLookup(values))
	if err != nil || cfg.OllamaURL != values["HOMEOS_OLLAMA_URL"] || cfg.OllamaModel != values["HOMEOS_OLLAMA_MODEL"] {
		t.Fatalf("Ollama configuration = %#v, err=%v", cfg, err)
	}
}

func TestLoadRejectsPartialOrNonlocalOllamaConfiguration(t *testing.T) {
	for _, override := range []map[string]string{
		{"HOMEOS_OLLAMA_URL": "http://127.0.0.1:11434"},
		{"HOMEOS_OLLAMA_MODEL": "qwen3:1.7b"},
		{"HOMEOS_OLLAMA_URL": "http://ollama.lan:11434", "HOMEOS_OLLAMA_MODEL": "qwen3:1.7b"},
		{"HOMEOS_OLLAMA_URL": "http://localhost:11434", "HOMEOS_OLLAMA_MODEL": "qwen3:1.7b"},
		{"HOMEOS_OLLAMA_URL": "http://127.0.0.1:11434/path", "HOMEOS_OLLAMA_MODEL": "qwen3:1.7b"},
		{"HOMEOS_OLLAMA_URL": "http://127.0.0.1:11434", "HOMEOS_OLLAMA_MODEL": "qwen3-cloud"},
	} {
		if _, err := Load(envLookup(override)); err == nil {
			t.Fatalf("accepted Ollama configuration %#v", override)
		}
	}
}

func TestLoadAcceptsOptInLocalWyomingSpeechAddress(t *testing.T) {
	cfg, err := Load(envLookup(map[string]string{"HOMEOS_WYOMING_STT_ADDRESS": "127.0.0.1:10300"}))
	if err != nil || cfg.WyomingSTTAddress != "127.0.0.1:10300" {
		t.Fatalf("Wyoming speech configuration = %#v, err=%v", cfg, err)
	}
	if cfg, err := Load(envLookup(map[string]string{"HOMEOS_WYOMING_STT_ADDRESS": "[::1]:10300"})); err != nil || cfg.WyomingSTTAddress != "[::1]:10300" {
		t.Fatalf("IPv6 loopback Wyoming speech configuration = %#v, err=%v", cfg, err)
	}
}

func TestLoadRejectsNonlocalOrInvalidWyomingSpeechAddress(t *testing.T) {
	for _, address := range []string{"wyoming:10300", "192.0.2.4:10300", "127.0.0.1", "127.0.0.1:0", "127.0.0.1:70000", "127.0.0.1:abc"} {
		if _, err := Load(envLookup(map[string]string{"HOMEOS_WYOMING_STT_ADDRESS": address})); err == nil {
			t.Errorf("accepted Wyoming speech address %q", address)
		}
	}
}

func TestLoadAcceptsOptInAtlasFIRMSConfiguration(t *testing.T) {
	key := strings.Repeat("a", 32)
	cfg, err := Load(envLookup(map[string]string{
		"HOMEOS_ATLAS_FIRMS_MAP_KEY": key,
		"HOMEOS_ATLAS_FIRMS_AREA":    "72.5,8,82.5,28",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AtlasFIRMSMapKey != key || cfg.AtlasFIRMSArea == nil || cfg.AtlasFIRMSArea.West != 72.5 || cfg.AtlasFIRMSArea.East != 82.5 {
		t.Fatalf("FIRMS config = %#v", cfg)
	}
}

func TestLoadRejectsPartialUnsafeAndLeaksNoFIRMSConfiguration(t *testing.T) {
	secret := strings.Repeat("b", 32)
	tests := []map[string]string{
		{"HOMEOS_ATLAS_FIRMS_MAP_KEY": secret},
		{"HOMEOS_ATLAS_FIRMS_AREA": "72,8,82,28"},
		{"HOMEOS_ATLAS_FIRMS_MAP_KEY": strings.Repeat("z", 32), "HOMEOS_ATLAS_FIRMS_AREA": "72,8,82,28"},
		{"HOMEOS_ATLAS_FIRMS_MAP_KEY": secret, "HOMEOS_ATLAS_FIRMS_AREA": "1,2,nan,4"},
	}
	for _, env := range tests {
		_, err := Load(envLookup(env))
		if err == nil {
			t.Fatalf("Load accepted invalid FIRMS environment %#v", env)
		}
		if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "72") || strings.Contains(err.Error(), "82") {
			t.Fatalf("FIRMS configuration error leaked secret or area: %v", err)
		}
	}
}

func TestLoadRejectsPartialOrInvalidAtlasAircraftArea(t *testing.T) {
	tests := []struct {
		name string
		env  map[string]string
	}{
		{name: "partial coordinate", env: map[string]string{"HOMEOS_ATLAS_AIRCRAFT_LAT": "1"}},
		{name: "latitude outside WGS84", env: map[string]string{"HOMEOS_ATLAS_AIRCRAFT_LAT": "91", "HOMEOS_ATLAS_AIRCRAFT_LON": "1", "HOMEOS_ATLAS_AIRCRAFT_RADIUS_NM": "1"}},
		{name: "longitude outside WGS84", env: map[string]string{"HOMEOS_ATLAS_AIRCRAFT_LAT": "1", "HOMEOS_ATLAS_AIRCRAFT_LON": "181", "HOMEOS_ATLAS_AIRCRAFT_RADIUS_NM": "1"}},
		{name: "non-finite coordinate", env: map[string]string{"HOMEOS_ATLAS_AIRCRAFT_LAT": "NaN", "HOMEOS_ATLAS_AIRCRAFT_LON": "1", "HOMEOS_ATLAS_AIRCRAFT_RADIUS_NM": "1"}},
		{name: "radius too large", env: map[string]string{"HOMEOS_ATLAS_AIRCRAFT_LAT": "1", "HOMEOS_ATLAS_AIRCRAFT_LON": "1", "HOMEOS_ATLAS_AIRCRAFT_RADIUS_NM": "251"}},
		{name: "fractional radius", env: map[string]string{"HOMEOS_ATLAS_AIRCRAFT_LAT": "1", "HOMEOS_ATLAS_AIRCRAFT_LON": "1", "HOMEOS_ATLAS_AIRCRAFT_RADIUS_NM": "1.5"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Load(envLookup(tc.env)); err == nil {
				t.Fatal("Load() accepted invalid aircraft area")
			}
		})
	}
}

func TestLoadDatabaseDefaultFollowsConfiguredStateDirectory(t *testing.T) {
	cfg, err := Load(envLookup(map[string]string{"HOMEOS_STATE_DIR": "/srv/homeos"}))
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.DatabasePath != "/srv/homeos/homeos.db" {
		t.Fatalf("DatabasePath = %q, want configured state directory", cfg.DatabasePath)
	}
	if cfg.CatalogCacheDir != "/srv/homeos/catalog" {
		t.Fatalf("CatalogCacheDir = %q, want state-relative default", cfg.CatalogCacheDir)
	}
	if cfg.MinecraftInstancesDir != "/srv/homeos/minecraft/instances" {
		t.Fatalf("MinecraftInstancesDir = %q, want state-relative default", cfg.MinecraftInstancesDir)
	}
}

func TestLoadRejectsInvalidMemoryAndLogLevel(t *testing.T) {
	tests := []struct {
		name string
		env  map[string]string
		want string
	}{
		{name: "invalid memory", env: map[string]string{"HOMEOS_MAX_MEMORY_BYTES": "many"}, want: "HOMEOS_MAX_MEMORY_BYTES"},
		{name: "too little memory", env: map[string]string{"HOMEOS_MAX_MEMORY_BYTES": "10"}, want: "maximum memory"},
		{name: "unknown log level", env: map[string]string{"HOMEOS_LOG_LEVEL": "verbose"}, want: "HOMEOS_LOG_LEVEL"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(envLookup(tc.env))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Load() error = %v, want containing %q", err, tc.want)
			}
		})
	}
}

func TestLoadRejectsRelativeAndEscapingPaths(t *testing.T) {
	tests := []struct {
		name string
		env  map[string]string
		want string
	}{
		{name: "relative state", env: map[string]string{"HOMEOS_STATE_DIR": "state"}, want: "state directory must be an absolute path"},
		{name: "external database", env: map[string]string{"HOMEOS_DATABASE_PATH": "/tmp/outside.db"}, want: "database path must stay inside"},
		{name: "unclean project root", env: map[string]string{"HOMEOS_PROJECT_ROOT": "/var/lib/homeos/apps/../outside"}, want: "project root must be clean"},
		{name: "unclean catalog cache", env: map[string]string{"HOMEOS_CATALOG_CACHE_DIR": "/var/lib/homeos/catalog/../outside"}, want: "catalog cache directory must be clean"},
		{name: "external Minecraft instances", env: map[string]string{"HOMEOS_MINECRAFT_INSTANCES_DIR": "/tmp/instances"}, want: "Minecraft instances directory must stay inside"},
		{name: "external Minecraft pack uploads", env: map[string]string{"HOMEOS_MINECRAFT_PACK_UPLOADS_DIR": "/tmp/pack-uploads"}, want: "Minecraft pack uploads directory must stay inside"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(envLookup(tc.env))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Load() error = %v, want containing %q", err, tc.want)
			}
		})
	}
}

func TestLoadRejectsNonDefaultBindEvenWhenAuthenticationFlagIsSet(t *testing.T) {
	_, err := Load(envLookup(map[string]string{
		"HOMEOS_API_BIND":       "0.0.0.0:8780",
		"HOMEOS_AUTHENTICATION": "enabled",
	}))
	if err == nil || !strings.Contains(err.Error(), "complete authenticated private-access configuration") {
		t.Fatalf("Load() error = %v, want fail-closed network bind rejection", err)
	}
}

func TestLoadParsesHostHelperUIDAndPrivateLANAddress(t *testing.T) {
	cfg, err := Load(envLookup(map[string]string{
		"HOMEOS_CLIENT_UID":       "1001",
		"HOMEOS_LAN_BIND_ADDRESS": "192.168.1.10",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AllowedClientUID != 1001 || cfg.LANBindAddress != "192.168.1.10" {
		t.Fatalf("helper access settings = %#v", cfg)
	}
}

func TestLoadRejectsRootOrPublicHelperSettings(t *testing.T) {
	for _, env := range []map[string]string{
		{"HOMEOS_CLIENT_UID": "0"},
		{"HOMEOS_CLIENT_UID": "not-a-number"},
		{"HOMEOS_LAN_BIND_ADDRESS": "8.8.8.8"},
		{"HOMEOS_LAN_BIND_ADDRESS": "0.0.0.0"},
	} {
		if _, err := Load(envLookup(env)); err == nil {
			t.Fatalf("Load() accepted unsafe environment: %#v", env)
		}
	}
}

func TestLoadAcceptsCompleteHTTPSOIDCConfiguration(t *testing.T) {
	cfg, err := Load(envLookup(map[string]string{
		"HOMEOS_OIDC_ISSUER":        "https://id.home.lan",
		"HOMEOS_OIDC_CLIENT_ID":     "homeos",
		"HOMEOS_OIDC_CLIENT_SECRET": strings.Repeat("s", 40),
		"HOMEOS_OIDC_REDIRECT_URL":  "https://home.home.lan/api/v1/auth/callback",
		"HOMEOS_PUBLIC_ORIGIN":      "https://home.home.lan",
		"HOMEOS_SESSION_KEY_PATH":   "/etc/homeos/session.key",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.AuthConfigured() {
		t.Fatal("AuthConfigured() = false for complete provider settings")
	}
}

func TestLoadAcceptsIsolatedAppDomain(t *testing.T) {
	env := completeOIDCEnv("https://home.home.lan")
	env["HOMEOS_APP_DOMAIN"] = "apps.home.home.lan"
	cfg, err := Load(envLookup(env))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AppDomain != "apps.home.home.lan" {
		t.Fatalf("AppDomain = %q, want configured isolated suffix", cfg.AppDomain)
	}
}

func TestLoadRejectsUnsafeAppDomain(t *testing.T) {
	tests := []struct {
		name      string
		origin    string
		appDomain string
	}{
		{name: "missing HomeOS origin", appDomain: "apps.home.home.lan"},
		{name: "HTTP origin", origin: "http://home.home.lan", appDomain: "apps.home.home.lan"},
		{name: "loopback address", origin: "https://127.0.0.1", appDomain: "apps.127.0.0.1"},
		{name: "localhost", origin: "https://localhost", appDomain: "apps.localhost"},
		{name: "wildcard", origin: "https://home.home.lan", appDomain: "*.apps.home.home.lan"},
		{name: "wrong suffix", origin: "https://home.home.lan", appDomain: "apps.other.lan"},
		{name: "same host", origin: "https://home.home.lan", appDomain: "home.home.lan"},
		{name: "port", origin: "https://home.home.lan", appDomain: "apps.home.home.lan:443"},
		{name: "path", origin: "https://home.home.lan", appDomain: "apps.home.home.lan/path"},
		{name: "uppercase", origin: "https://home.home.lan", appDomain: "Apps.home.home.lan"},
		{name: "trailing dot", origin: "https://home.home.lan", appDomain: "apps.home.home.lan."},
		{name: "invalid DNS label", origin: "https://home.home.lan", appDomain: "apps.-home.home.lan"},
		{name: "credentials", origin: "https://user@home.home.lan", appDomain: "apps.home.home.lan"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			env := completeOIDCEnv(test.origin)
			if test.appDomain != "" {
				env["HOMEOS_APP_DOMAIN"] = test.appDomain
			}
			if _, err := Load(envLookup(env)); err == nil {
				t.Fatalf("Load accepted unsafe app domain %q for origin %q", test.appDomain, test.origin)
			}
		})
	}
}

func TestLoadRejectsPartialOrUnsafeOIDCConfiguration(t *testing.T) {
	tests := []map[string]string{
		{"HOMEOS_OIDC_ISSUER": "https://id.home.lan"},
		{
			"HOMEOS_OIDC_ISSUER":        "http://id.home.lan",
			"HOMEOS_OIDC_CLIENT_ID":     "homeos",
			"HOMEOS_OIDC_CLIENT_SECRET": strings.Repeat("s", 40),
			"HOMEOS_OIDC_REDIRECT_URL":  "http://home.home.lan/api/v1/auth/callback",
			"HOMEOS_PUBLIC_ORIGIN":      "http://home.home.lan",
		},
		{
			"HOMEOS_OIDC_ISSUER":        "https://id.home.lan",
			"HOMEOS_OIDC_CLIENT_ID":     "homeos",
			"HOMEOS_OIDC_CLIENT_SECRET": strings.Repeat("s", 40),
			"HOMEOS_OIDC_REDIRECT_URL":  "https://evil.home.lan/api/v1/auth/callback",
			"HOMEOS_PUBLIC_ORIGIN":      "https://home.home.lan",
		},
	}
	for _, env := range tests {
		if _, err := Load(envLookup(env)); err == nil {
			t.Fatalf("Load() accepted unsafe OIDC settings: %#v", env)
		}
	}
}

func TestLoadRejectsNilEnvironmentLookup(t *testing.T) {
	if _, err := Load(nil); err == nil {
		t.Fatal("Load(nil) error = nil, want error")
	}
}

func envLookup(values map[string]string) func(string) string {
	return func(key string) string { return values[key] }
}

func completeOIDCEnv(origin string) map[string]string {
	return map[string]string{
		"HOMEOS_OIDC_ISSUER":        "https://id.home.lan",
		"HOMEOS_OIDC_CLIENT_ID":     "homeos",
		"HOMEOS_OIDC_CLIENT_SECRET": strings.Repeat("s", 40),
		"HOMEOS_OIDC_REDIRECT_URL":  origin + "/api/v1/auth/callback",
		"HOMEOS_PUBLIC_ORIGIN":      origin,
	}
}
