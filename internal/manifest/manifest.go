package manifest

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const MaxManifestBytes = 1 << 20

const mealieStartupEntrypoint = `cd /app && . /opt/mealie/bin/activate && chown 911:911 /app/data && exec setpriv --reuid=911 --regid=911 --clear-groups --inh-caps=-all --ambient-caps=-all -- mealie`
const freshRSSStartupEntrypoint = `chown 33:33 /data && mkdir -p /tmp/apache2 && chown 33:33 /tmp/apache2 && exec setpriv --reuid=33 --regid=33 --clear-groups --inh-caps=+net_bind_service --ambient-caps=+net_bind_service -- /bin/bash -ec '. /etc/apache2/envvars; export APACHE_RUN_DIR=/tmp/apache2 APACHE_PID_FILE=/tmp/apache2/apache2.pid APACHE_LOCK_DIR=/tmp/apache2 APACHE_LOG_DIR=/tmp; php -f ./cli/prepare.php >/dev/null; exec apache2 -D FOREGROUND -c "ErrorLog /tmp/apache-error.log"'`
const audiobookshelfImage = "ghcr.io/advplyr/audiobookshelf@sha256:b897c33f05972fb1bf484f7487bc878fa91ec8691335c1db6e2929c3a7658efa"
const kavitaImage = "docker.io/jvmilazz0/kavita@sha256:31181a32f0dda73cae68721867028a7253d57881b58bea5754cd9e578e75421a"

var (
	appIDPattern      = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
	namePattern       = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}$`)
	secretNamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)
	envNamePattern    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
)

const (
	MaxEnvironmentVariables  = 64
	MaxEnvironmentValueBytes = 4096
	MaxConfigFilesPerService = 8
	MaxConfigFileBytes       = 32 << 10
	MaxAppConfigBytes        = 128 << 10
	MaxDataDeclarations      = 32
	MaxDataLocations         = 8
	MaxExternalProcessors    = 8
	MaxVolumeExports         = 16
	MaxSharedStorageMounts   = 16
)

type Manifest struct {
	SchemaVersion    int               `json:"schemaVersion"`
	AppID            string            `json:"appId"`
	Publisher        string            `json:"publisher"`
	Source           string            `json:"source"`
	Version          string            `json:"version"`
	License          string            `json:"license"`
	Architectures    []string          `json:"architectures"`
	Services         []Service         `json:"services"`
	Dependencies     []string          `json:"dependencies,omitempty"`
	Resources        Resources         `json:"resources"`
	UpdatePolicy     string            `json:"updatePolicy"`
	RemovalPolicy    string            `json:"removalPolicy"`
	DataDeclarations []DataDeclaration `json:"dataDeclarations,omitempty"`
	VolumeExports    []VolumeExport    `json:"volumeExports,omitempty"`
}

// VolumeExport grants dependent signed apps read-only access to one
// publisher-declared subdirectory of a managed volume.
type VolumeExport struct {
	Name    string `json:"name"`
	Volume  string `json:"volume"`
	Subpath string `json:"subpath"`
}

// DataDeclaration is a publisher-supplied description of one logical dataset.
// It is an informational claim and does not prove runtime storage behavior.
type DataDeclaration struct {
	ID                 string         `json:"id"`
	Class              string         `json:"class"`
	Description        string         `json:"description"`
	Purpose            string         `json:"purpose"`
	Locations          []DataLocation `json:"locations"`
	Sensitivity        string         `json:"sensitivity"`
	Retention          string         `json:"retention"`
	Export             string         `json:"export"`
	Deletion           string         `json:"deletion"`
	ExternalProcessors []string       `json:"externalProcessors,omitempty"`
}

// DataLocation contains only logical references from the signed manifest.
// It never represents or accepts host or container filesystem paths.
type DataLocation struct {
	Kind     string `json:"kind"`
	Service  string `json:"service,omitempty"`
	Volume   string `json:"volume,omitempty"`
	Secret   string `json:"secret,omitempty"`
	Provider string `json:"provider,omitempty"`
}

type Service struct {
	Name           string                `json:"name"`
	Image          string                `json:"image"`
	Entrypoint     []string              `json:"entrypoint,omitempty"`
	Command        []string              `json:"command,omitempty"`
	User           string                `json:"user,omitempty"`
	StartupUser    string                `json:"startupUser,omitempty"`
	NoInit         bool                  `json:"noInit,omitempty"`
	Capabilities   []string              `json:"capabilities,omitempty"`
	HealthCheck    *HealthCheck          `json:"healthCheck,omitempty"`
	Ports          []Port                `json:"ports,omitempty"`
	Storage        []StorageMount        `json:"storage,omitempty"`
	SharedStorage  []SharedStorageMount  `json:"sharedStorage,omitempty"`
	DependsOn      []ServiceDependency   `json:"dependsOn,omitempty"`
	Networks       []string              `json:"networks,omitempty"`
	Secrets        []string              `json:"secrets,omitempty"`
	Environment    []EnvironmentVariable `json:"environment,omitempty"`
	TmpfsProfiles  []string              `json:"tmpfsProfiles,omitempty"`
	ConfigFiles    []ConfigFile          `json:"configFiles,omitempty"`
	HomeOSIdentity bool                  `json:"homeOSIdentity,omitempty"`
	Resources      Resources             `json:"resources"`
}

// SharedStorageMount references an exact export from a declared app
// dependency. Compose always mounts it read-only.
type SharedStorageMount struct {
	Name          string `json:"name"`
	ContainerPath string `json:"containerPath"`
	SourceApp     string `json:"sourceApp"`
	SourceExport  string `json:"sourceExport"`
	SourceVolume  string `json:"sourceVolume"`
	SourceSubpath string `json:"sourceSubpath"`
}

// EnvironmentVariable is public, signed app configuration. Secret material
// must use the separate file-backed secret mechanism.
type EnvironmentVariable struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// ConfigFile is public signed package configuration mounted read-only into
// exactly one service. It must never contain credential material.
type ConfigFile struct {
	Name          string `json:"name"`
	ContainerPath string `json:"containerPath"`
	Content       string `json:"content"`
}

type HealthCheck struct {
	Command        []string `json:"command"`
	IntervalSec    int      `json:"intervalSeconds"`
	TimeoutSec     int      `json:"timeoutSeconds"`
	Retries        int      `json:"retries"`
	StartPeriodSec int      `json:"startPeriodSeconds"`
}

type Port struct {
	ContainerPort int    `json:"containerPort"`
	HostPort      int    `json:"hostPort,omitempty"`
	Protocol      string `json:"protocol"`
	Exposure      string `json:"exposure"`
	Web           bool   `json:"web,omitempty"`
}

type StorageMount struct {
	Name          string `json:"name"`
	ContainerPath string `json:"containerPath"`
	Subpath       string `json:"subpath,omitempty"`
	ReadOnly      bool   `json:"readOnly,omitempty"`
}

type ServiceDependency struct {
	Service   string `json:"service"`
	Condition string `json:"condition"`
}

type Resources struct {
	IdleMemoryMiB     int64   `json:"idleMemoryMiB"`
	ExpectedMemoryMiB int64   `json:"expectedMemoryMiB"`
	MaxMemoryMiB      int64   `json:"maxMemoryMiB"`
	ExpectedDiskMiB   int64   `json:"expectedDiskMiB"`
	MaxDiskMiB        int64   `json:"maxDiskMiB"`
	CPUCores          float64 `json:"cpuCores"`
}

func Parse(raw []byte) (Manifest, error) {
	if len(raw) == 0 {
		return Manifest{}, errors.New("manifest is empty")
	}
	if len(raw) > MaxManifestBytes {
		return Manifest{}, fmt.Errorf("manifest exceeds %d bytes", MaxManifestBytes)
	}
	if err := ValidateJSON(raw); err != nil {
		return Manifest{}, fmt.Errorf("invalid manifest JSON: %w", err)
	}

	var instance any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&instance); err != nil {
		return Manifest{}, fmt.Errorf("decode manifest JSON: %w", err)
	}
	if err := ensureSingleJSONValue(decoder); err != nil {
		return Manifest{}, err
	}

	schema, err := appSchema()
	if err != nil {
		return Manifest{}, err
	}
	if err := schema.Validate(instance); err != nil {
		return Manifest{}, fmt.Errorf("manifest does not match schema: %w", err)
	}

	var result Manifest
	strictDecoder := json.NewDecoder(bytes.NewReader(raw))
	strictDecoder.DisallowUnknownFields()
	if err := strictDecoder.Decode(&result); err != nil {
		return Manifest{}, fmt.Errorf("decode manifest fields: %w", err)
	}
	if err := result.Validate(); err != nil {
		return Manifest{}, err
	}
	return result, nil
}

// ValidateJSON rejects duplicate object keys and trailing values before a
// signed document is interpreted by multiple decoders.
func ValidateJSON(data []byte) error {
	if !utf8.Valid(data) {
		return errors.New("JSON is not valid UTF-8")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var parseValue func() error
	parseValue = func() error {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		delimiter, isDelimiter := token.(json.Delim)
		if !isDelimiter {
			return nil
		}
		switch delimiter {
		case '{':
			seen := make(map[string]struct{})
			for decoder.More() {
				keyToken, err := decoder.Token()
				if err != nil {
					return err
				}
				key, ok := keyToken.(string)
				if !ok {
					return errors.New("JSON object key is not a string")
				}
				if _, exists := seen[key]; exists {
					return fmt.Errorf("duplicate JSON object key %q", key)
				}
				seen[key] = struct{}{}
				if err := parseValue(); err != nil {
					return err
				}
			}
			end, err := decoder.Token()
			if err != nil || end != json.Delim('}') {
				return errors.New("JSON object is not closed")
			}
		case '[':
			for decoder.More() {
				if err := parseValue(); err != nil {
					return err
				}
			}
			end, err := decoder.Token()
			if err != nil || end != json.Delim(']') {
				return errors.New("JSON array is not closed")
			}
		default:
			return errors.New("unexpected JSON closing delimiter")
		}
		return nil
	}
	if err := parseValue(); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("JSON contains multiple values")
		}
		return fmt.Errorf("decode trailing JSON data: %w", err)
	}
	return nil
}

func (m Manifest) Validate() error {
	if m.SchemaVersion != 1 {
		return fmt.Errorf("unsupported schema version %d", m.SchemaVersion)
	}
	if !appIDPattern.MatchString(m.AppID) {
		return errors.New("appId must be a lowercase identifier")
	}
	if strings.TrimSpace(m.Publisher) == "" {
		return errors.New("publisher is required")
	}
	parsedSource, err := url.ParseRequestURI(m.Source)
	if err != nil || parsedSource.Scheme != "https" || parsedSource.Host == "" {
		return errors.New("source must be an HTTPS URL")
	}
	if strings.TrimSpace(m.License) == "" {
		return errors.New("license is required")
	}
	if len(m.Services) == 0 {
		return errors.New("at least one service is required")
	}
	if err := validateResources("app", m.Resources); err != nil {
		return err
	}

	serviceNames := make(map[string]struct{}, len(m.Services))
	hostPorts := make(map[string]struct{})
	webPortCount := 0
	var totalMemoryMiB int64
	var totalDiskMiB int64
	var totalCPUCores float64
	for serviceIndex, service := range m.Services {
		if !namePattern.MatchString(service.Name) {
			return fmt.Errorf("services[%d].name is invalid", serviceIndex)
		}
		if _, exists := serviceNames[service.Name]; exists {
			return fmt.Errorf("duplicate service name %q", service.Name)
		}
		serviceNames[service.Name] = struct{}{}
		if err := validateResources("services["+service.Name+"]", service.Resources); err != nil {
			return err
		}
		if service.Resources.MaxMemoryMiB > m.Resources.MaxMemoryMiB {
			return fmt.Errorf("service %q exceeds app memory limit", service.Name)
		}
		if service.Resources.MaxDiskMiB > m.Resources.MaxDiskMiB {
			return fmt.Errorf("service %q exceeds app disk limit", service.Name)
		}
		var ok bool
		totalMemoryMiB, ok = addResourceMiB(totalMemoryMiB, service.Resources.MaxMemoryMiB)
		if !ok {
			return errors.New("combined service memory limits overflow")
		}
		totalDiskMiB, ok = addResourceMiB(totalDiskMiB, service.Resources.MaxDiskMiB)
		if !ok {
			return errors.New("combined service disk limits overflow")
		}
		totalCPUCores += service.Resources.CPUCores
		if math.IsInf(totalCPUCores, 0) || math.IsNaN(totalCPUCores) {
			return errors.New("combined service CPU limits overflow")
		}
		if err := validateService(m.AppID, service, hostPorts); err != nil {
			return fmt.Errorf("service %q: %w", service.Name, err)
		}
		if service.HomeOSIdentity && !serviceHasWebPort(service) {
			return fmt.Errorf("service %q may request HomeOS identity only when it owns the web port", service.Name)
		}
		for _, port := range service.Ports {
			if port.Web {
				webPortCount++
			}
		}
	}
	if err := validateServiceDependencies(m.Services); err != nil {
		return err
	}
	if webPortCount > 1 {
		return errors.New("app may declare at most one web port")
	}
	if totalMemoryMiB > m.Resources.MaxMemoryMiB {
		return errors.New("combined service memory limits exceed app maximum")
	}
	if totalDiskMiB > m.Resources.MaxDiskMiB {
		return errors.New("combined service disk limits exceed app maximum")
	}
	if totalCPUCores > m.Resources.CPUCores {
		return errors.New("combined service CPU limits exceed app maximum")
	}
	if totalAppConfigBytes(m.Services) > MaxAppConfigBytes {
		return fmt.Errorf("app config files exceed %d bytes total", MaxAppConfigBytes)
	}
	if err := validateDataDeclarations(m.DataDeclarations, m.Services); err != nil {
		return err
	}
	if err := validateVolumeExports(m.VolumeExports, m.Services); err != nil {
		return err
	}
	dependencySet := make(map[string]struct{}, len(m.Dependencies))
	for _, dependency := range m.Dependencies {
		if !appIDPattern.MatchString(dependency) {
			return fmt.Errorf("dependency %q is an invalid appId", dependency)
		}
		if dependency == m.AppID {
			return errors.New("app cannot depend on itself")
		}
		if _, exists := dependencySet[dependency]; exists {
			return fmt.Errorf("dependency %q is duplicated", dependency)
		}
		dependencySet[dependency] = struct{}{}
	}
	if m.AppID == "navidrome" {
		if len(m.Services) != 2 || len(m.Dependencies) != 1 || m.Dependencies[0] != "syncthing-files" {
			return errors.New("Navidrome requires exactly its data-setup service and the syncthing-files dependency")
		}
		if _, ok := serviceNames["data-setup"]; !ok {
			return errors.New("Navidrome requires its fixed data-setup service")
		}
		if _, ok := serviceNames["navidrome"]; !ok {
			return errors.New("Navidrome requires its fixed server service")
		}
	}
	if m.AppID == "audiobookshelf" {
		if err := validateAudiobookshelfContract(m); err != nil {
			return err
		}
	}
	if m.AppID == "kavita" {
		if err := validateKavitaContract(m); err != nil {
			return err
		}
	}
	if m.AppID == "paperless-ngx" {
		if err := validatePaperlessContract(m); err != nil {
			return err
		}
	}
	if m.AppID == "calendar" {
		if err := validateRadicaleContract(m); err != nil {
			return err
		}
	}
	for _, service := range m.Services {
		if m.AppID != "paperless-ngx" && service.NoInit {
			return fmt.Errorf("service %q: disabling the container init process is reserved for the fixed Paperless contract", service.Name)
		}
		if m.AppID != "paperless-ngx" && m.AppID != "kavita" && len(service.TmpfsProfiles) != 0 {
			return fmt.Errorf("service %q: tmpfs profiles are reserved for fixed app contracts", service.Name)
		}
		if err := validateSharedStorage(service.SharedStorage, m.AppID, dependencySet, service.Storage, service.ConfigFiles, service.Secrets); err != nil {
			return fmt.Errorf("service %q: %w", service.Name, err)
		}
	}
	return nil
}

const radicaleImage = "ghcr.io/kozea/radicale@sha256:c74545ef669a3166646ec13438a31b5d0bfff198d8ba7ecd214c0a5f40f03fb4"
const radicaleConfig = "[server]\nhosts = 0.0.0.0:5232,[::]:5232\nscript_name = /dav\nmax_connections = 16\nmax_content_length = 12500000\nmax_resource_size = 10000000\ntimeout = 30\n\n[auth]\ntype = http_remote_user\ndelay = 1\n\n[storage]\nfilesystem_folder = /var/lib/radicale/collections\nfolder_umask = 0077\n\n[web]\ntype = none\n\n[rights]\ntype = authenticated\n\n[logging]\nlevel = critical\nbacktrace_on_debug = False\nrequest_header_on_debug = False\nrequest_content_on_debug = False\nresponse_content_on_debug = False\n"

func validateRadicaleContract(m Manifest) error {
	resources := Resources{IdleMemoryMiB: 32, ExpectedMemoryMiB: 64, MaxMemoryMiB: 256, ExpectedDiskMiB: 32, MaxDiskMiB: 8192, CPUCores: 0.5}
	if m.Publisher != "Radicale Project" || m.Source != "https://github.com/Kozea/Radicale" || m.Version != "3.9.2" || m.License != "GPL-3.0-or-later" || !exactStrings(m.Architectures, "amd64", "arm64") || m.Resources != resources || m.UpdatePolicy != "manual" || m.RemovalPolicy != "keep-data" || len(m.Services) != 1 || len(m.Dependencies) != 0 || len(m.VolumeExports) != 0 {
		return errors.New("Radicale requires the fixed 3.9.2 single-service private calendar contract")
	}
	s := m.Services[0]
	if s.Name != "radicale" || s.Image != radicaleImage || s.User != "1000:1000" || s.StartupUser != "" || s.NoInit || s.HomeOSIdentity || s.Resources != resources || len(s.Entrypoint) != 0 || !exactStrings(s.Command, "--config", "/etc/homeos/radicale/config", "--hosts", "0.0.0.0:5232,[::]:5232") || len(s.Capabilities) != 0 || len(s.Secrets) != 0 || len(s.Environment) != 0 || len(s.DependsOn) != 0 || len(s.TmpfsProfiles) != 0 || len(s.SharedStorage) != 0 || !exactStrings(s.Networks, "app") || len(s.ConfigFiles) != 1 || s.ConfigFiles[0] != (ConfigFile{Name: "radicale-config", ContainerPath: "/etc/homeos/radicale/config", Content: radicaleConfig}) || len(s.Storage) != 1 || s.Storage[0] != (StorageMount{Name: "calendar-data", ContainerPath: "/var/lib/radicale"}) || len(s.Ports) != 1 || s.Ports[0] != (Port{ContainerPort: 5232, Protocol: "tcp", Exposure: "loopback", Web: true}) || !exactHealth(s.HealthCheck, []string{"/app/bin/python", "-c", "import http.client; c=http.client.HTTPConnection('127.0.0.1',5232,timeout=3); c.request('GET','/'); r=c.getresponse(); raise SystemExit(0 if r.status < 500 else 1)"}, 30, 5, 3, 60) {
		return errors.New("Radicale service violates the pinned rootless, isolated, private-endpoint contract")
	}
	d := m.DataDeclarations
	if len(d) != 1 || d[0].ID != "calendar-and-contact-data" || d[0].Class != "content" || d[0].Description != "Calendar events, address books, synchronization metadata, and account-owned collection data." || d[0].Purpose != "Provide private CalDAV and CardDAV synchronization for household accounts." || d[0].Sensitivity != "sensitive" || d[0].Retention != "unspecified" || d[0].Export != "manual" || d[0].Deletion != "manual" || len(d[0].Locations) != 1 || d[0].Locations[0] != (DataLocation{Kind: "managed-volume", Service: "radicale", Volume: "calendar-data"}) {
		return errors.New("Radicale requires a sensitive calendar/contact data declaration")
	}
	return nil
}

func validatePaperlessContract(m Manifest) error {
	const paperlessImage = "ghcr.io/paperless-ngx/paperless-ngx@sha256:8c1e2c4e0abb50576c7a09f062ed581e2d955e298a302e1e196a35338639005e"
	const postgresImage = "postgres@sha256:e754b839f447639b7004895f4d8a4bfcb4e9dbe3a1bc035f27f646562a16fd61"
	const valkeyImage = "valkey/valkey@sha256:c8e2d17498838af5d91e12eb7c11220b3434a7b7131a333e3af52ad5e0b80882"
	if len(m.Services) != 3 || len(m.Dependencies) != 0 {
		return errors.New("Paperless requires exactly webserver, db, and broker services")
	}
	services := make(map[string]Service, len(m.Services))
	for _, service := range m.Services {
		services[service.Name] = service
	}
	web, webOK := services["webserver"]
	db, dbOK := services["db"]
	broker, brokerOK := services["broker"]
	if !webOK || !dbOK || !brokerOK {
		return errors.New("Paperless requires exactly webserver, db, and broker services")
	}
	if web.Image != paperlessImage || web.User != "1000:1000" || web.StartupUser != "" || !web.NoInit || web.HomeOSIdentity || len(web.Entrypoint) != 0 || len(web.Command) != 0 || len(web.ConfigFiles) != 0 || len(web.Capabilities) != 0 || len(web.SharedStorage) != 0 || !exactStrings(web.Networks, "app") || !exactStrings(web.Secrets, "database-password", "secret-key") || !exactStrings(web.TmpfsProfiles, "paperless-s6-run") ||
		!exactResources(web.Resources, Resources{IdleMemoryMiB: 128, ExpectedMemoryMiB: 768, MaxMemoryMiB: 3072, ExpectedDiskMiB: 256, MaxDiskMiB: 32768, CPUCores: 2}) ||
		len(web.Ports) != 1 || web.Ports[0] != (Port{ContainerPort: 8000, Protocol: "tcp", Exposure: "loopback", Web: true}) || len(web.Storage) != 4 ||
		!hasStorage(web.Storage, "data", "/usr/src/paperless/data") || !hasStorage(web.Storage, "media", "/usr/src/paperless/media") || !hasStorage(web.Storage, "consume", "/usr/src/paperless/consume") || !hasStorage(web.Storage, "export", "/usr/src/paperless/export") ||
		!hasEnvironment(web.Environment, map[string]string{"PAPERLESS_DBENGINE": "postgresql", "PAPERLESS_DBHOST": "db", "PAPERLESS_DBNAME": "paperless", "PAPERLESS_DBUSER": "paperless", "PAPERLESS_DBPASS_FILE": "/run/secrets/database-password", "PAPERLESS_SECRET_KEY_FILE": "/run/secrets/secret-key", "PAPERLESS_REDIS": "redis://broker:6379", "PAPERLESS_SCRATCH_DIR": "/usr/src/paperless/data/scratch", "S6_READ_ONLY_ROOT": "1"}) || len(web.Environment) != 9 ||
		!hasDependencies(web.DependsOn, "db", "broker") || !exactHealth(web.HealthCheck, []string{"curl", "-fs", "-S", "-L", "--max-time", "2", "http://localhost:8000"}, 10, 5, 10, 0) {
		return errors.New("Paperless webserver must use the fixed rootless, secret, storage, network, tmpfs, and dependency contract")
	}
	if db.Image != postgresImage || db.User != "999:999" || db.StartupUser != "" || db.NoInit || db.HomeOSIdentity || len(db.Entrypoint) != 0 || len(db.Command) != 0 || len(db.ConfigFiles) != 0 || len(db.Capabilities) != 0 || len(db.SharedStorage) != 0 || !exactStrings(db.Networks, "app") || !exactStrings(db.Secrets, "database-password") || !exactStrings(db.TmpfsProfiles, "postgresql-socket") || len(db.Storage) != 1 || !hasStorage(db.Storage, "database", "/var/lib/postgresql") || len(db.Ports) != 0 || !exactHealth(db.HealthCheck, []string{"pg_isready", "-h", "127.0.0.1", "-U", "paperless", "-d", "paperless"}, 5, 5, 10, 0) ||
		!exactResources(db.Resources, Resources{IdleMemoryMiB: 64, ExpectedMemoryMiB: 256, MaxMemoryMiB: 1024, ExpectedDiskMiB: 256, MaxDiskMiB: 32768, CPUCores: 1}) ||
		!hasEnvironment(db.Environment, map[string]string{"POSTGRES_DB": "paperless", "POSTGRES_USER": "paperless", "POSTGRES_PASSWORD_FILE": "/run/secrets/database-password", "PGDATA": "/var/lib/postgresql/18/docker"}) || len(db.Environment) != 4 {
		return errors.New("Paperless db must use the fixed rootless PostgreSQL, secret, storage, network, and tmpfs contract")
	}
	if broker.Image != valkeyImage || broker.User != "999:1000" || broker.StartupUser != "" || broker.NoInit || broker.HomeOSIdentity || len(broker.Entrypoint) != 0 || len(broker.Command) != 0 || len(broker.ConfigFiles) != 0 || len(broker.Capabilities) != 0 || len(broker.SharedStorage) != 0 || !exactStrings(broker.Networks, "app") || len(broker.Secrets) != 0 || len(broker.TmpfsProfiles) != 0 || len(broker.Storage) != 1 || !hasStorage(broker.Storage, "broker-data", "/data") || len(broker.Ports) != 0 || !exactHealth(broker.HealthCheck, []string{"valkey-cli", "ping"}, 5, 3, 10, 0) || len(broker.Environment) != 0 {
		return errors.New("Paperless broker must use the fixed rootless Valkey, storage, network, and health contract")
	}
	if !exactResources(broker.Resources, Resources{IdleMemoryMiB: 32, ExpectedMemoryMiB: 64, MaxMemoryMiB: 256, ExpectedDiskMiB: 16, MaxDiskMiB: 1024, CPUCores: 0.25}) || !exactResources(m.Resources, Resources{IdleMemoryMiB: 224, ExpectedMemoryMiB: 1088, MaxMemoryMiB: 4352, ExpectedDiskMiB: 528, MaxDiskMiB: 66560, CPUCores: 3.25}) {
		return errors.New("Paperless resource profile differs from the bounded candidate limits")
	}
	if !hasExactDependency(web.DependsOn, "db", "service_healthy") || !hasExactDependency(web.DependsOn, "broker", "service_healthy") || len(web.DependsOn) != 2 || len(db.DependsOn) != 0 || len(broker.DependsOn) != 0 {
		return errors.New("Paperless webserver must wait for healthy db and broker services")
	}
	return nil
}

func hasStorage(mounts []StorageMount, name, target string) bool {
	for _, mount := range mounts {
		if mount.Name == name && mount.ContainerPath == target && !mount.ReadOnly && mount.Subpath == "" {
			return true
		}
	}
	return false
}

func hasEnvironment(values []EnvironmentVariable, expected map[string]string) bool {
	if len(values) != len(expected) {
		return false
	}
	for _, value := range values {
		if expected[value.Name] != value.Value {
			return false
		}
		if _, ok := expected[value.Name]; !ok {
			return false
		}
	}
	return true
}

func hasDependencies(values []ServiceDependency, names ...string) bool {
	if len(values) != len(names) {
		return false
	}
	seen := map[string]bool{}
	for _, value := range values {
		if value.Condition != "service_healthy" {
			return false
		}
		seen[value.Service] = true
	}
	for _, name := range names {
		if !seen[name] {
			return false
		}
	}
	return true
}

func hasExactDependency(values []ServiceDependency, service, condition string) bool {
	for _, value := range values {
		if value.Service == service && value.Condition == condition {
			return true
		}
	}
	return false
}

func exactHealth(value *HealthCheck, command []string, interval, timeout, retries, startPeriod int) bool {
	return value != nil && exactStrings(value.Command, command...) && value.IntervalSec == interval && value.TimeoutSec == timeout && value.Retries == retries && value.StartPeriodSec == startPeriod
}

func exactResources(value, expected Resources) bool { return value == expected }

func validateVolumeExports(exports []VolumeExport, services []Service) error {
	if len(exports) > MaxVolumeExports {
		return fmt.Errorf("volumeExports exceeds %d entries", MaxVolumeExports)
	}
	volumes := make(map[string]struct{})
	for _, service := range services {
		for _, storage := range service.Storage {
			volumes[storage.Name] = struct{}{}
		}
	}
	seen := make(map[string]struct{}, len(exports))
	for index, export := range exports {
		if !namePattern.MatchString(export.Name) {
			return fmt.Errorf("volumeExports[%d].name is invalid", index)
		}
		if _, exists := seen[export.Name]; exists {
			return fmt.Errorf("volume export %q is duplicated", export.Name)
		}
		seen[export.Name] = struct{}{}
		if !namePattern.MatchString(export.Volume) {
			return fmt.Errorf("volume export %q references an invalid volume name", export.Name)
		}
		if _, exists := volumes[export.Volume]; !exists {
			return fmt.Errorf("volume export %q references an undeclared managed volume", export.Name)
		}
		if !safeVolumeSubpath(export.Subpath) {
			return fmt.Errorf("volume export %q requires a safe non-empty relative subpath", export.Name)
		}
	}
	return nil
}

func validateSharedStorage(mounts []SharedStorageMount, appID string, dependencies map[string]struct{}, storage []StorageMount, configs []ConfigFile, secrets []string) error {
	if len(mounts) > MaxSharedStorageMounts {
		return fmt.Errorf("sharedStorage exceeds %d entries", MaxSharedStorageMounts)
	}
	localNames := make(map[string]struct{}, len(storage))
	for _, item := range storage {
		localNames[item.Name] = struct{}{}
	}
	seenNames := make(map[string]struct{}, len(mounts))
	seenTargets := make(map[string]struct{}, len(mounts))
	for index, mount := range mounts {
		if !namePattern.MatchString(mount.Name) {
			return fmt.Errorf("sharedStorage[%d].name is invalid", index)
		}
		if _, exists := seenNames[mount.Name]; exists {
			return fmt.Errorf("shared storage name %q is duplicated", mount.Name)
		}
		if _, exists := localNames[mount.Name]; exists {
			return fmt.Errorf("shared storage name %q conflicts with local storage", mount.Name)
		}
		seenNames[mount.Name] = struct{}{}
		if !safeContainerPath(mount.ContainerPath) {
			return fmt.Errorf("shared storage path %q is not an allowed container data path", mount.ContainerPath)
		}
		if _, exists := seenTargets[mount.ContainerPath]; exists {
			return fmt.Errorf("shared storage path %q is duplicated", mount.ContainerPath)
		}
		for existing := range seenTargets {
			if pathWithin(mount.ContainerPath, existing) || pathWithin(existing, mount.ContainerPath) {
				return fmt.Errorf("shared storage path %q overlaps another shared storage path %q", mount.ContainerPath, existing)
			}
		}
		seenTargets[mount.ContainerPath] = struct{}{}
		for _, item := range storage {
			if pathWithin(mount.ContainerPath, item.ContainerPath) || pathWithin(item.ContainerPath, mount.ContainerPath) {
				return fmt.Errorf("shared storage path %q conflicts with local storage path %q", mount.ContainerPath, item.ContainerPath)
			}
		}
		for _, config := range configs {
			if pathWithin(mount.ContainerPath, config.ContainerPath) || pathWithin(config.ContainerPath, mount.ContainerPath) {
				return fmt.Errorf("shared storage path %q conflicts with config file path %q", mount.ContainerPath, config.ContainerPath)
			}
		}
		for _, secret := range secrets {
			secretPath := "/run/secrets/" + secret
			if pathWithin(mount.ContainerPath, secretPath) || pathWithin(secretPath, mount.ContainerPath) {
				return fmt.Errorf("shared storage path %q conflicts with a secret target", mount.ContainerPath)
			}
		}
		if !appIDPattern.MatchString(mount.SourceApp) || mount.SourceApp == appID {
			return fmt.Errorf("shared storage %q has an invalid source app", mount.Name)
		}
		if _, exists := dependencies[mount.SourceApp]; !exists {
			return fmt.Errorf("shared storage %q source app is not a declared dependency", mount.Name)
		}
		if !namePattern.MatchString(mount.SourceExport) || !namePattern.MatchString(mount.SourceVolume) || !safeVolumeSubpath(mount.SourceSubpath) {
			return fmt.Errorf("shared storage %q has invalid source coordinates", mount.Name)
		}
	}
	return nil
}

// ValidateVolumeShareClosure verifies each consumer reference against the
// exact source export in a package set (normally the selected install closure).
func ValidateVolumeShareClosure(packages []Manifest) error {
	byID := make(map[string]Manifest, len(packages))
	for _, app := range packages {
		if err := app.Validate(); err != nil {
			return fmt.Errorf("invalid package manifest %q: %w", app.AppID, err)
		}
		if _, exists := byID[app.AppID]; exists {
			return fmt.Errorf("package closure contains duplicate app %q", app.AppID)
		}
		byID[app.AppID] = app
	}
	for _, consumer := range packages {
		for _, service := range consumer.Services {
			for _, mount := range service.SharedStorage {
				source, exists := byID[mount.SourceApp]
				if !exists {
					return fmt.Errorf("shared storage %q requires source package %q in the verified package closure", mount.Name, mount.SourceApp)
				}
				var matched *VolumeExport
				for index := range source.VolumeExports {
					if source.VolumeExports[index].Name == mount.SourceExport {
						matched = &source.VolumeExports[index]
						break
					}
				}
				if matched == nil || matched.Volume != mount.SourceVolume || matched.Subpath != mount.SourceSubpath {
					return fmt.Errorf("shared storage %q does not match source app %q export %q", mount.Name, mount.SourceApp, mount.SourceExport)
				}
			}
		}
	}
	return nil
}

func validateDataDeclarations(declarations []DataDeclaration, services []Service) error {
	if len(declarations) > MaxDataDeclarations {
		return fmt.Errorf("dataDeclarations exceeds %d entries", MaxDataDeclarations)
	}
	serviceByName := make(map[string]Service, len(services))
	for _, service := range services {
		serviceByName[service.Name] = service
	}
	seenIDs := make(map[string]struct{}, len(declarations))
	for index, declaration := range declarations {
		prefix := fmt.Sprintf("dataDeclarations[%d]", index)
		if !namePattern.MatchString(declaration.ID) {
			return fmt.Errorf("%s.id is invalid", prefix)
		}
		if _, exists := seenIDs[declaration.ID]; exists {
			return fmt.Errorf("duplicate data declaration id %q", declaration.ID)
		}
		seenIDs[declaration.ID] = struct{}{}
		if !oneOf(declaration.Class, "account", "configuration", "content", "operational", "derived") {
			return fmt.Errorf("%s.class is invalid", prefix)
		}
		if !safeDeclarationText(declaration.Description, 512) || !safeDeclarationText(declaration.Purpose, 512) {
			return fmt.Errorf("%s description and purpose must be non-empty and at most 512 bytes", prefix)
		}
		if !oneOf(declaration.Sensitivity, "ordinary", "sensitive", "secret") {
			return fmt.Errorf("%s.sensitivity is invalid", prefix)
		}
		if !oneOf(declaration.Retention, "unspecified", "service-managed", "owner-configurable") {
			return fmt.Errorf("%s.retention is invalid", prefix)
		}
		if !oneOf(declaration.Export, "unspecified", "manual", "automated", "unsupported") || !oneOf(declaration.Deletion, "unspecified", "manual", "automated", "unsupported") {
			return fmt.Errorf("%s export or deletion policy is invalid", prefix)
		}
		if len(declaration.Locations) == 0 || len(declaration.Locations) > MaxDataLocations {
			return fmt.Errorf("%s.locations must contain 1 to %d entries", prefix, MaxDataLocations)
		}
		for locationIndex, location := range declaration.Locations {
			if err := validateDataLocation(location, serviceByName); err != nil {
				return fmt.Errorf("%s.locations[%d]: %w", prefix, locationIndex, err)
			}
			for previous := 0; previous < locationIndex; previous++ {
				if declaration.Locations[previous] == location {
					return fmt.Errorf("%s.locations contains a duplicate reference", prefix)
				}
			}
		}
		if len(declaration.ExternalProcessors) > MaxExternalProcessors {
			return fmt.Errorf("%s.externalProcessors exceeds %d entries", prefix, MaxExternalProcessors)
		}
		seenProcessors := make(map[string]struct{}, len(declaration.ExternalProcessors))
		for _, processor := range declaration.ExternalProcessors {
			if !safeProviderLabel(processor) {
				return fmt.Errorf("%s.externalProcessors contains an invalid bounded label", prefix)
			}
			if _, exists := seenProcessors[processor]; exists {
				return fmt.Errorf("%s.externalProcessors contains a duplicate identifier", prefix)
			}
			seenProcessors[processor] = struct{}{}
		}
	}
	return nil
}

func validateDataLocation(location DataLocation, services map[string]Service) error {
	switch location.Kind {
	case "managed-volume":
		service, ok := services[location.Service]
		if !ok || !namePattern.MatchString(location.Volume) || location.Secret != "" || location.Provider != "" {
			return errors.New("managed-volume requires a declared service and logical volume name")
		}
		for _, storage := range service.Storage {
			if storage.Name == location.Volume {
				return nil
			}
		}
		return errors.New("managed-volume reference does not exist")
	case "app-secret":
		service, ok := services[location.Service]
		if !ok || !secretNamePattern.MatchString(location.Secret) || location.Volume != "" || location.Provider != "" {
			return errors.New("app-secret requires a declared service and logical secret name")
		}
		for _, secret := range service.Secrets {
			if secret == location.Secret {
				return nil
			}
		}
		return errors.New("app-secret reference does not exist")
	case "container-ephemeral":
		if _, ok := services[location.Service]; !ok || location.Volume != "" || location.Secret != "" || location.Provider != "" {
			return errors.New("container-ephemeral requires only a declared service")
		}
		return nil
	case "external-provider":
		if location.Service != "" || location.Volume != "" || location.Secret != "" || !safeProviderLabel(location.Provider) {
			return errors.New("external-provider requires only a logical provider identifier")
		}
		return nil
	default:
		return errors.New("location type is invalid")
	}
}

func safeDeclarationText(value string, maxBytes int) bool {
	if strings.TrimSpace(value) == "" || len(value) > maxBytes || !utf8.ValidString(value) {
		return false
	}
	for _, character := range value {
		if unicode.IsControl(character) || strings.ContainsRune("/\\\\:$;&|<>", character) || character == 96 {
			return false
		}
	}
	return true
}

func safeProviderLabel(value string) bool {
	if strings.TrimSpace(value) == "" || len(value) > 128 {
		return false
	}
	for _, character := range value {
		if unicode.IsControl(character) || character == '/' || character == '\\' || character == ':' {
			return false
		}
	}
	return true
}

func oneOf(value string, choices ...string) bool {
	for _, choice := range choices {
		if value == choice {
			return true
		}
	}
	return false
}

// WebPort returns the one TCP container port marked as the app's browser
// interface. The HomeOS gateway reaches it on the private app network.
func (m Manifest) WebPort() (int, bool) {
	var selected int
	for _, service := range m.Services {
		for _, port := range service.Ports {
			if !port.Web {
				continue
			}
			if selected != 0 || port.Protocol != "tcp" || port.Exposure != "loopback" || port.ContainerPort < 1 || port.ContainerPort > 65535 {
				return 0, false
			}
			selected = port.ContainerPort
		}
	}
	return selected, selected != 0
}

// WebService returns the service that owns the app's one private web port.
// Callers should validate the manifest before using it.
func (m Manifest) WebService() (Service, bool) {
	var selected *Service
	for index := range m.Services {
		service := &m.Services[index]
		for _, port := range service.Ports {
			if !port.Web {
				continue
			}
			if selected != nil || port.Protocol != "tcp" || port.Exposure != "loopback" || port.ContainerPort < 1 || port.ContainerPort > 65535 || port.HostPort < 0 || port.HostPort > 65535 {
				return Service{}, false
			}
			selected = service
		}
	}
	if selected == nil {
		return Service{}, false
	}
	return *selected, true
}

func validateResources(scope string, resources Resources) error {
	if resources.IdleMemoryMiB < 0 || resources.IdleMemoryMiB > 262144 ||
		resources.ExpectedMemoryMiB < 1 || resources.ExpectedMemoryMiB > 262144 || resources.MaxMemoryMiB < 1 || resources.MaxMemoryMiB > 262144 ||
		resources.ExpectedDiskMiB < 0 || resources.ExpectedDiskMiB > 1048576 || resources.MaxDiskMiB < 1 || resources.MaxDiskMiB > 1048576 {
		return fmt.Errorf("%s memory or disk declaration is outside supported limits", scope)
	}
	if resources.IdleMemoryMiB > resources.ExpectedMemoryMiB {
		return fmt.Errorf("%s idle memory exceeds expected memory", scope)
	}
	if resources.ExpectedMemoryMiB > resources.MaxMemoryMiB {
		return fmt.Errorf("%s expected memory exceeds maximum", scope)
	}
	if resources.ExpectedDiskMiB > resources.MaxDiskMiB {
		return fmt.Errorf("%s expected disk exceeds maximum", scope)
	}
	if resources.CPUCores <= 0 || resources.CPUCores > 256 || math.IsInf(resources.CPUCores, 0) || math.IsNaN(resources.CPUCores) {
		return fmt.Errorf("%s CPU cores are outside supported limits", scope)
	}
	return nil
}

func addResourceMiB(current, additional int64) (int64, bool) {
	if current < 0 || additional < 0 || additional > int64(^uint64(0)>>1)-current {
		return 0, false
	}
	return current + additional, true
}

func validateService(appID string, service Service, hostPorts map[string]struct{}) error {
	if len(service.Entrypoint) > 128 || len(service.Command) > 128 || (len(service.Entrypoint) > 0 && strings.TrimSpace(service.Entrypoint[0]) == "") {
		return errors.New("entrypoint or command has an invalid argument count")
	}
	for _, arg := range append(append([]string(nil), service.Entrypoint...), service.Command...) {
		if strings.ContainsRune(arg, '\x00') {
			return errors.New("command argument contains a NUL byte")
		}
		if len(arg) > 4096 {
			return errors.New("entrypoint or command argument is too long")
		}
	}
	if len(service.Entrypoint) > 0 && service.User == "" {
		return errors.New("custom entrypoint requires an explicit non-root container user")
	}
	if len(service.Environment) > MaxEnvironmentVariables {
		return fmt.Errorf("environment has more than %d entries", MaxEnvironmentVariables)
	}
	environmentNames := make(map[string]struct{}, len(service.Environment))
	for _, entry := range service.Environment {
		if !envNamePattern.MatchString(entry.Name) {
			return fmt.Errorf("environment variable name %q is invalid", entry.Name)
		}
		if _, exists := environmentNames[entry.Name]; exists {
			return fmt.Errorf("environment variable %q is declared more than once", entry.Name)
		}
		environmentNames[entry.Name] = struct{}{}
		if !utf8.ValidString(entry.Value) || len(entry.Value) > MaxEnvironmentValueBytes {
			return fmt.Errorf("environment variable %q value is invalid or exceeds %d bytes", entry.Name, MaxEnvironmentValueBytes)
		}
		for _, character := range entry.Value {
			if unicode.IsControl(character) {
				return fmt.Errorf("environment variable %q value contains a control character", entry.Name)
			}
		}
	}
	if len(service.ConfigFiles) > MaxConfigFilesPerService {
		return fmt.Errorf("configFiles has more than %d entries", MaxConfigFilesPerService)
	}
	configNames := make(map[string]struct{}, len(service.ConfigFiles))
	configPaths := make(map[string]struct{}, len(service.ConfigFiles))
	for _, config := range service.ConfigFiles {
		if !namePattern.MatchString(config.Name) {
			return fmt.Errorf("config file name %q is invalid", config.Name)
		}
		if _, exists := configNames[config.Name]; exists {
			return fmt.Errorf("config file name %q is duplicated", config.Name)
		}
		configNames[config.Name] = struct{}{}
		if !safeConfigContainerPath(config.ContainerPath) {
			return fmt.Errorf("config file path %q is not an allowed canonical config path", config.ContainerPath)
		}
		if _, exists := configPaths[config.ContainerPath]; exists {
			return fmt.Errorf("config file path %q is duplicated", config.ContainerPath)
		}
		configPaths[config.ContainerPath] = struct{}{}
		if len(config.Content) == 0 || len(config.Content) > MaxConfigFileBytes || !utf8.ValidString(config.Content) {
			return fmt.Errorf("config file %q content must be valid UTF-8 and at most %d bytes", config.Name, MaxConfigFileBytes)
		}
		for _, character := range config.Content {
			if character == 0 || (unicode.IsControl(character) && character != '\n' && character != '\r' && character != '\t') {
				return fmt.Errorf("config file %q contains a disallowed control character", config.Name)
			}
		}
	}
	rootBootstrap := (appID == "navidrome" && service.Name == "data-setup") || ((appID == "audiobookshelf" || appID == "kavita") && service.Name == "storage-init")
	if rootBootstrap && service.User == "0:0" {
		if service.StartupUser != "" {
			return errors.New("fixed volume bootstrap service may not request a second startup identity")
		}
	} else if err := validateServiceUser(service.User); err != nil {
		return err
	}
	capabilities := make(map[string]struct{}, len(service.Capabilities))
	for _, capability := range service.Capabilities {
		switch capability {
		case "CHOWN", "KILL", "SETGID", "SETUID", "NET_BIND_SERVICE":
		default:
			return fmt.Errorf("service capability %q is not allowed", capability)
		}
		if _, exists := capabilities[capability]; exists {
			return fmt.Errorf("service capability %q is duplicated", capability)
		}
		capabilities[capability] = struct{}{}
	}
	if service.HealthCheck != nil {
		check := service.HealthCheck
		if len(check.Command) == 0 || len(check.Command) > 32 || strings.TrimSpace(check.Command[0]) == "" {
			return errors.New("health check requires between 1 and 32 command arguments")
		}
		for _, arg := range check.Command {
			if strings.ContainsRune(arg, '\x00') || len(arg) > 4096 {
				return errors.New("health check command contains an invalid argument")
			}
		}
		if check.IntervalSec < 1 || check.IntervalSec > 300 || check.TimeoutSec < 1 || check.TimeoutSec > 120 ||
			check.Retries < 1 || check.Retries > 10 || check.StartPeriodSec < 0 || check.StartPeriodSec > 600 {
			return errors.New("health check timing values are outside the supported range")
		}
	}
	storageNames := make(map[string]struct{}, len(service.Storage))
	storagePaths := make(map[string]struct{}, len(service.Storage))
	for _, storage := range service.Storage {
		if !namePattern.MatchString(storage.Name) {
			return fmt.Errorf("storage name %q is invalid", storage.Name)
		}
		if _, exists := storageNames[storage.Name]; exists {
			return fmt.Errorf("storage name %q is declared more than once", storage.Name)
		}
		storageNames[storage.Name] = struct{}{}
		if !safeContainerPath(storage.ContainerPath) {
			return fmt.Errorf("storage path %q is not an allowed container data path", storage.ContainerPath)
		}
		if _, exists := storagePaths[storage.ContainerPath]; exists {
			return fmt.Errorf("storage path %q is declared more than once", storage.ContainerPath)
		}
		storagePaths[storage.ContainerPath] = struct{}{}
		if storage.Subpath != "" && !safeVolumeSubpath(storage.Subpath) {
			return fmt.Errorf("storage subpath %q is not a safe relative volume path", storage.Subpath)
		}
		for _, config := range service.ConfigFiles {
			if pathWithin(config.ContainerPath, storage.ContainerPath) || pathWithin(storage.ContainerPath, config.ContainerPath) {
				return fmt.Errorf("config file path %q conflicts with storage path %q", config.ContainerPath, storage.ContainerPath)
			}
		}
	}
	if _, requestsNetBind := capabilities["NET_BIND_SERVICE"]; requestsNetBind && service.StartupUser == "" {
		return errors.New("NET_BIND_SERVICE is allowed only by a fixed startupUser contract")
	}
	if service.StartupUser != "" {
		if service.StartupUser != "0:0" || len(service.Entrypoint) != 3 || (service.Entrypoint[0] != "/bin/bash" && service.Entrypoint[0] != "/bin/sh") || service.Entrypoint[1] != "-ec" || len(service.Command) != 0 {
			return errors.New("startupUser is allowed only for a fixed bash privilege-drop entrypoint")
		}
		entrypoint := service.Entrypoint[2]
		switch service.User {
		case "911:911":
			if len(service.Capabilities) != 3 || len(service.Storage) != 1 || service.Storage[0].Name != "data" || service.Storage[0].ContainerPath != "/app/data" || service.Storage[0].ReadOnly || len(service.SharedStorage) != 0 || len(service.Ports) != 1 || service.Ports[0].ContainerPort != 9000 || service.Ports[0].Protocol != "tcp" || service.Ports[0].Exposure != "loopback" || service.Ports[0].HostPort != 0 || !service.Ports[0].Web || !exactStrings(service.Networks, "app", "internet") || len(service.Secrets) != 0 || len(service.ConfigFiles) != 0 || service.HealthCheck == nil {
				return errors.New("UID/GID 911 startup requires exactly CHOWN, SETGID, and SETUID capabilities")
			}
			for _, capability := range []string{"CHOWN", "SETGID", "SETUID"} {
				if _, ok := capabilities[capability]; !ok {
					return errors.New("UID/GID 911 startup requires exactly CHOWN, SETGID, and SETUID capabilities")
				}
			}
			if entrypoint != mealieStartupEntrypoint || !exactStrings(service.HealthCheck.Command, "setpriv", "--reuid=911", "--regid=911", "--clear-groups", "--inh-caps=-all", "--ambient-caps=-all", "--", "/app/healthcheck.sh") || service.HealthCheck.IntervalSec != 30 || service.HealthCheck.TimeoutSec != 10 || service.HealthCheck.Retries != 3 || service.HealthCheck.StartPeriodSec != 120 {
				return errors.New("UID/GID 911 startup requires the exact Mealie privilege-drop and health-check commands")
			}
		case "33:33":
			if len(service.Capabilities) != 4 || service.Name != "freshrss" || len(service.Storage) != 1 || service.Storage[0].Name != "data" || service.Storage[0].ContainerPath != "/data" || service.Storage[0].ReadOnly || len(service.SharedStorage) != 0 || len(service.Ports) != 1 || service.Ports[0].ContainerPort != 80 || service.Ports[0].Protocol != "tcp" || service.Ports[0].Exposure != "loopback" || service.Ports[0].HostPort != 0 || !service.Ports[0].Web || !exactStrings(service.Networks, "app", "internet") || len(service.Secrets) != 0 || len(service.ConfigFiles) != 0 || len(service.Command) != 0 || len(service.Environment) != 2 || service.Environment[0].Name != "DATA_PATH" || service.Environment[0].Value != "/data" || service.Environment[1].Name != "TZ" || service.Environment[1].Value != "UTC" || service.HealthCheck == nil || entrypoint != freshRSSStartupEntrypoint {
				return errors.New("UID/GID 33 startup requires the exact FreshRSS data-volume bootstrap")
			}
			for _, capability := range []string{"CHOWN", "SETGID", "SETUID", "NET_BIND_SERVICE"} {
				if _, ok := capabilities[capability]; !ok {
					return errors.New("UID/GID 33 startup requires exactly CHOWN, SETGID, SETUID, and NET_BIND_SERVICE capabilities")
				}
			}
			if !exactStrings(service.HealthCheck.Command, "setpriv", "--reuid=33", "--regid=33", "--clear-groups", "--inh-caps=-all", "--ambient-caps=-all", "--", "php", "-r", "exit(@file_get_contents('http://127.0.0.1/') === false ? 1 : 0);") || service.HealthCheck.IntervalSec != 30 || service.HealthCheck.TimeoutSec != 10 || service.HealthCheck.Retries != 5 || service.HealthCheck.StartPeriodSec != 30 {
				return errors.New("UID/GID 33 startup requires the exact FreshRSS unprivileged health check")
			}
		default:
			return errors.New("startupUser target identity is not supported")
		}
	}
	for _, config := range service.ConfigFiles {
		for _, secret := range service.Secrets {
			if config.ContainerPath == "/run/secrets/"+secret || pathWithin(config.ContainerPath, "/run/secrets") {
				return fmt.Errorf("config file path %q conflicts with secret target", config.ContainerPath)
			}
		}
	}
	for _, network := range service.Networks {
		if network != "app" && network != "lan" && network != "internet" {
			return fmt.Errorf("network %q is not supported", network)
		}
	}
	containerPorts := make(map[string]struct{}, len(service.Ports))
	for _, port := range service.Ports {
		containerKey := fmt.Sprintf("%d/%s", port.ContainerPort, port.Protocol)
		if _, exists := containerPorts[containerKey]; exists {
			return fmt.Errorf("container port %s is declared more than once", containerKey)
		}
		containerPorts[containerKey] = struct{}{}
		if port.Web && (port.Protocol != "tcp" || port.Exposure != "loopback") {
			return errors.New("web port must be a loopback TCP container port")
		}
		if port.Web && len(service.Networks) > 0 && !contains(service.Networks, "app") {
			return errors.New("web service must join the internal app network")
		}
		if port.Exposure == "lan" && !contains(service.Networks, "lan") {
			return fmt.Errorf("LAN-exposed port %d requires the lan network grant", port.ContainerPort)
		}
		if port.HostPort != 0 {
			key := fmt.Sprintf("%d/%s", port.HostPort, port.Protocol)
			if _, exists := hostPorts[key]; exists {
				return fmt.Errorf("host port %s is declared more than once", key)
			}
			hostPorts[key] = struct{}{}
		}
	}
	if appID == "navidrome" && (service.Name == "navidrome" || service.Name == "data-setup") {
		if err := validateNavidromeService(service); err != nil {
			return err
		}
	}
	if appID == "audiobookshelf" && (service.Name == "audiobookshelf" || service.Name == "storage-init") {
		if err := validateAudiobookshelfService(service); err != nil {
			return err
		}
	}
	if appID == "kavita" && (service.Name == "kavita" || service.Name == "storage-init") {
		if err := validateKavitaService(service); err != nil {
			return err
		}
	}
	return nil
}

func validateNavidromeService(service Service) error {
	const image = "ghcr.io/navidrome/navidrome@sha256:38dc2727bfcfd5ede290f8ada114fc90368146f265ae4701ddddbcbe2a44ee52"
	if service.Image != image || len(service.Secrets) != 0 || len(service.ConfigFiles) != 0 {
		return errors.New("Navidrome services require the pinned image and may not declare secrets or config files")
	}
	switch service.Name {
	case "data-setup":
		if service.User != "0:0" || service.StartupUser != "" || !exactStrings(service.Entrypoint, "/bin/sh", "-ec") || !exactStrings(service.Command, "chown 1000:1000 /data && exec sleep 2147483647") ||
			!exactStrings(service.Capabilities, "CHOWN") || len(service.Storage) != 1 || service.Storage[0].Name != "data" || service.Storage[0].ContainerPath != "/data" || service.Storage[0].ReadOnly || len(service.SharedStorage) != 0 || len(service.Ports) != 0 ||
			!exactStrings(service.Networks, "app") || len(service.Environment) != 0 || len(service.DependsOn) != 0 || service.HealthCheck == nil ||
			!exactStrings(service.HealthCheck.Command, "sh", "-ec", "test \"$(stat -c '%u:%g' /data)\" = '1000:1000'") || service.HealthCheck.IntervalSec != 5 || service.HealthCheck.TimeoutSec != 3 || service.HealthCheck.Retries != 3 || service.HealthCheck.StartPeriodSec != 0 {
			return errors.New("Navidrome data-setup must use the exact single-volume CHOWN and ownership health-check contract")
		}
	case "navidrome":
		if service.User != "1000:1000" || service.StartupUser != "" || len(service.Entrypoint) != 0 || len(service.Command) != 0 || len(service.Capabilities) != 0 ||
			len(service.Storage) != 1 || service.Storage[0].Name != "data" || service.Storage[0].ContainerPath != "/data" || service.Storage[0].ReadOnly ||
			len(service.SharedStorage) != 1 || service.SharedStorage[0] != (SharedStorageMount{Name: "media", ContainerPath: "/music", SourceApp: service.SharedStorage[0].SourceApp, SourceExport: "media", SourceVolume: "data", SourceSubpath: "Sync"}) ||
			len(service.Ports) != 1 || service.Ports[0].ContainerPort != 4533 || service.Ports[0].Protocol != "tcp" || service.Ports[0].Exposure != "loopback" || service.Ports[0].HostPort != 0 || !service.Ports[0].Web ||
			!exactStrings(service.Networks, "app") || len(service.Environment) != 1 || service.Environment[0].Name != "ND_ENABLEINSIGHTCOLLECTOR" || service.Environment[0].Value != "false" || len(service.DependsOn) != 1 || service.DependsOn[0] != (ServiceDependency{Service: "data-setup", Condition: "service_healthy"}) || service.HealthCheck == nil ||
			!exactStrings(service.HealthCheck.Command, "wget", "-q", "-O", "/dev/null", "http://127.0.0.1:4533/ping") || service.HealthCheck.IntervalSec != 30 || service.HealthCheck.TimeoutSec != 5 || service.HealthCheck.Retries != 3 || service.HealthCheck.StartPeriodSec != 30 {
			return errors.New("Navidrome server requires the exact unprivileged read-only-library runtime contract")
		}
	default:
		return fmt.Errorf("Navidrome service %q is not part of the fixed two-service package", service.Name)
	}
	return nil
}

func validateAudiobookshelfContract(m Manifest) error {
	if m.Version != "2.37.2" || m.License != "GPL-3.0" || !exactStrings(m.Architectures, "amd64", "arm64") ||
		len(m.Services) != 2 || !exactStrings(m.Dependencies, "syncthing-files") ||
		!exactResources(m.Resources, Resources{IdleMemoryMiB: 128, ExpectedMemoryMiB: 400, MaxMemoryMiB: 1088, ExpectedDiskMiB: 256, MaxDiskMiB: 8193, CPUCores: 1.1}) ||
		m.UpdatePolicy != "manual" || m.RemovalPolicy != "keep-data" || len(m.DataDeclarations) != 2 {
		return errors.New("Audiobookshelf requires the pinned two-service, read-only-library catalog contract")
	}
	services := make(map[string]Service, len(m.Services))
	for _, service := range m.Services {
		services[service.Name] = service
	}
	initializer, initOK := services["storage-init"]
	server, serverOK := services["audiobookshelf"]
	if !initOK || !serverOK {
		return errors.New("Audiobookshelf requires exactly storage-init and audiobookshelf services")
	}
	if err := validateAudiobookshelfService(initializer); err != nil {
		return err
	}
	if err := validateAudiobookshelfService(server); err != nil {
		return err
	}
	return nil
}

func validateAudiobookshelfService(service Service) error {
	if service.Image != audiobookshelfImage || len(service.Secrets) != 0 || len(service.ConfigFiles) != 0 || service.HomeOSIdentity || service.NoInit || len(service.TmpfsProfiles) != 0 {
		return errors.New("Audiobookshelf services require the pinned image and may not add secrets, configs, identity, init, or tmpfs overrides")
	}
	switch service.Name {
	case "storage-init":
		if service.User != "0:0" || service.StartupUser != "" || !exactStrings(service.Entrypoint, "/bin/sh", "-ec") || !exactStrings(service.Command, "chown 1000:1000 /config /metadata && exec sleep 2147483647") ||
			!exactStrings(service.Capabilities, "CHOWN") || len(service.Storage) != 2 || !hasStorage(service.Storage, "config", "/config") || !hasStorage(service.Storage, "metadata", "/metadata") ||
			len(service.SharedStorage) != 0 || len(service.Ports) != 0 || !exactStrings(service.Networks, "app") || len(service.Environment) != 0 || len(service.DependsOn) != 0 ||
			!exactHealth(service.HealthCheck, []string{"sh", "-ec", "test \"$(stat -c '%u:%g' /config)\" = '1000:1000' && test \"$(stat -c '%u:%g' /metadata)\" = '1000:1000'"}, 5, 3, 3, 0) ||
			!exactResources(service.Resources, Resources{IdleMemoryMiB: 0, ExpectedMemoryMiB: 16, MaxMemoryMiB: 64, ExpectedDiskMiB: 0, MaxDiskMiB: 1, CPUCores: 0.1}) {
			return errors.New("Audiobookshelf storage-init must use the exact two-volume CHOWN and ownership-check contract")
		}
	case "audiobookshelf":
		if service.User != "1000:1000" || service.StartupUser != "" || len(service.Entrypoint) != 0 || len(service.Command) != 0 || len(service.Capabilities) != 0 ||
			len(service.Storage) != 2 || !hasStorage(service.Storage, "config", "/config") || !hasStorage(service.Storage, "metadata", "/metadata") ||
			len(service.SharedStorage) != 1 || service.SharedStorage[0] != (SharedStorageMount{Name: "media", ContainerPath: "/data/library", SourceApp: "syncthing-files", SourceExport: "media", SourceVolume: "data", SourceSubpath: "Sync"}) ||
			len(service.Ports) != 1 || service.Ports[0] != (Port{ContainerPort: 80, Protocol: "tcp", Exposure: "loopback", Web: true}) || !exactStrings(service.Networks, "app") ||
			!hasEnvironment(service.Environment, map[string]string{"TZ": "UTC"}) || !hasDependencies(service.DependsOn, "storage-init") ||
			!exactHealth(service.HealthCheck, []string{"wget", "-q", "-O", "/dev/null", "http://127.0.0.1/ping"}, 30, 5, 3, 30) ||
			!exactResources(service.Resources, Resources{IdleMemoryMiB: 128, ExpectedMemoryMiB: 384, MaxMemoryMiB: 1024, ExpectedDiskMiB: 256, MaxDiskMiB: 8192, CPUCores: 1}) {
			return errors.New("Audiobookshelf server requires the exact unprivileged app-only, read-only-library contract")
		}
	default:
		return fmt.Errorf("Audiobookshelf service %q is not part of the fixed two-service package", service.Name)
	}
	return nil
}

func validateKavitaContract(m Manifest) error {
	if m.Publisher != "Kavita Project community integration" || m.Source != "https://github.com/Kareadita/Kavita" || m.Version != "0.9.1.4" || m.License != "GPL-3.0" || !exactStrings(m.Architectures, "amd64", "arm64") ||
		len(m.Services) != 2 || !exactStrings(m.Dependencies, "syncthing-files") ||
		!exactResources(m.Resources, Resources{IdleMemoryMiB: 128, ExpectedMemoryMiB: 528, MaxMemoryMiB: 1088, ExpectedDiskMiB: 256, MaxDiskMiB: 8193, CPUCores: 1.1}) ||
		m.UpdatePolicy != "manual" || m.RemovalPolicy != "keep-data" || len(m.DataDeclarations) != 1 {
		return errors.New("Kavita requires the pinned two-service, offline read-only-library catalog contract")
	}
	services := make(map[string]Service, len(m.Services))
	for _, service := range m.Services {
		services[service.Name] = service
	}
	initializer, initOK := services["storage-init"]
	server, serverOK := services["kavita"]
	if !initOK || !serverOK {
		return errors.New("Kavita requires exactly storage-init and kavita services")
	}
	if err := validateKavitaService(initializer); err != nil {
		return err
	}
	if err := validateKavitaService(server); err != nil {
		return err
	}
	declaration := m.DataDeclarations[0]
	if declaration.ID != "reader-library-state" || declaration.Class != "account" ||
		declaration.Description != "Kavita's database, household reader accounts, library definitions, settings, and reading-progress state in the config volume." ||
		declaration.Purpose != "Manage authenticated household reading and the local index of shared books and comics." ||
		len(declaration.Locations) != 1 || declaration.Locations[0] != (DataLocation{Kind: "managed-volume", Service: "kavita", Volume: "config"}) ||
		declaration.Sensitivity != "secret" || declaration.Retention != "unspecified" || declaration.Export != "manual" || declaration.Deletion != "manual" || len(declaration.ExternalProcessors) != 0 {
		return errors.New("Kavita data declaration must exactly cover the private config volume")
	}
	return nil
}

func validateKavitaService(service Service) error {
	if service.Image != kavitaImage || len(service.Secrets) != 0 || len(service.ConfigFiles) != 0 || service.HomeOSIdentity || service.NoInit || service.StartupUser != "" {
		return errors.New("Kavita services require the pinned image and may not add secrets, configs, identity, or init overrides")
	}
	switch service.Name {
	case "storage-init":
		if service.User != "0:0" || !exactStrings(service.Entrypoint, "/bin/sh", "-ec") || !exactStrings(service.Command, "chown 1000:1000 /kavita/config && exec sleep 2147483647") ||
			!exactStrings(service.Capabilities, "CHOWN") || len(service.Storage) != 1 || !hasStorage(service.Storage, "config", "/kavita/config") ||
			len(service.SharedStorage) != 0 || len(service.Ports) != 0 || !exactStrings(service.Networks, "app") || len(service.Environment) != 0 || len(service.DependsOn) != 0 || len(service.TmpfsProfiles) != 0 ||
			!exactHealth(service.HealthCheck, []string{"sh", "-ec", "test \"$(stat -c '%u:%g' /kavita/config)\" = '1000:1000'"}, 5, 3, 3, 0) ||
			!exactResources(service.Resources, Resources{IdleMemoryMiB: 0, ExpectedMemoryMiB: 16, MaxMemoryMiB: 64, ExpectedDiskMiB: 0, MaxDiskMiB: 1, CPUCores: 0.1}) {
			return errors.New("Kavita storage-init must use the exact one-volume CHOWN and ownership-check contract")
		}
	case "kavita":
		if service.User != "1000:1000" || len(service.Entrypoint) != 0 || len(service.Command) != 0 || len(service.Capabilities) != 0 ||
			len(service.Storage) != 1 || !hasStorage(service.Storage, "config", "/kavita/config") ||
			len(service.SharedStorage) != 1 || service.SharedStorage[0] != (SharedStorageMount{Name: "media", ContainerPath: "/library", SourceApp: "syncthing-files", SourceExport: "media", SourceVolume: "data", SourceSubpath: "Sync"}) ||
			len(service.Ports) != 1 || service.Ports[0] != (Port{ContainerPort: 5000, Protocol: "tcp", Exposure: "loopback", Web: true}) || !exactStrings(service.Networks, "app") || len(service.Environment) != 1 || service.Environment[0] != (EnvironmentVariable{Name: "TMPDIR", Value: "/tmp/kavita-tmp"}) ||
			!exactStrings(service.TmpfsProfiles, "kavita-preserve-tmp") || !hasDependencies(service.DependsOn, "storage-init") ||
			!exactHealth(service.HealthCheck, []string{"curl", "-fsS", "http://127.0.0.1:5000/api/health"}, 30, 5, 3, 60) ||
			!exactResources(service.Resources, Resources{IdleMemoryMiB: 128, ExpectedMemoryMiB: 512, MaxMemoryMiB: 1024, ExpectedDiskMiB: 256, MaxDiskMiB: 8192, CPUCores: 1}) {
			return errors.New("Kavita server requires the exact unprivileged app-only, read-only-library and private SQLite scratch contract")
		}
	default:
		return fmt.Errorf("Kavita service %q is not part of the fixed two-service package", service.Name)
	}
	return nil
}

func validateServiceDependencies(services []Service) error {
	serviceByName := make(map[string]Service, len(services))
	for _, service := range services {
		serviceByName[service.Name] = service
	}
	graph := make(map[string][]string, len(services))
	for _, service := range services {
		seen := make(map[string]struct{}, len(service.DependsOn))
		for _, dependency := range service.DependsOn {
			target, exists := serviceByName[dependency.Service]
			if !exists {
				return fmt.Errorf("service %q depends on unknown service %q", service.Name, dependency.Service)
			}
			if dependency.Service == service.Name {
				return fmt.Errorf("service %q cannot depend on itself", service.Name)
			}
			if _, exists := seen[dependency.Service]; exists {
				return fmt.Errorf("service %q declares dependency %q more than once", service.Name, dependency.Service)
			}
			seen[dependency.Service] = struct{}{}
			switch dependency.Condition {
			case "service_started", "service_healthy":
			default:
				return fmt.Errorf("service %q dependency condition %q is not supported", service.Name, dependency.Condition)
			}
			if dependency.Condition == "service_healthy" && target.HealthCheck == nil {
				return fmt.Errorf("service %q requires health dependency %q to declare a health check", service.Name, dependency.Service)
			}
			graph[service.Name] = append(graph[service.Name], dependency.Service)
		}
	}
	state := make(map[string]uint8, len(services))
	var visit func(string) error
	visit = func(name string) error {
		switch state[name] {
		case 1:
			return fmt.Errorf("service dependency graph contains a cycle at %q", name)
		case 2:
			return nil
		}
		state[name] = 1
		for _, dependency := range graph[name] {
			if err := visit(dependency); err != nil {
				return err
			}
		}
		state[name] = 2
		return nil
	}
	for _, service := range services {
		if err := visit(service.Name); err != nil {
			return err
		}
	}
	return nil
}

func safeVolumeSubpath(value string) bool {
	if len(value) > 256 || strings.Contains(value, `\`) || strings.Contains(value, "//") || strings.HasPrefix(value, "/") || path.Clean(value) != value {
		return false
	}
	for _, part := range strings.Split(value, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

func serviceHasWebPort(service Service) bool {
	for _, port := range service.Ports {
		if port.Web && port.Protocol == "tcp" && port.Exposure == "loopback" && port.ContainerPort > 0 {
			return true
		}
	}
	return false
}

func totalAppConfigBytes(services []Service) int {
	total := 0
	for _, service := range services {
		for _, config := range service.ConfigFiles {
			total += len(config.Content)
		}
	}
	return total
}

func safeConfigContainerPath(value string) bool {
	if !strings.HasPrefix(value, "/") || path.Clean(value) != value {
		return false
	}
	if strings.HasPrefix(value, "/etc/homeos/") {
		return true
	}
	if strings.HasPrefix(value, "/home/") {
		parts := strings.Split(strings.TrimPrefix(value, "/home/"), "/")
		return len(parts) == 2 && parts[0] != "" && parts[1] == "config.yaml"
	}
	return false
}

func pathWithin(candidate, parent string) bool {
	return candidate == parent || strings.HasPrefix(candidate, parent+"/")
}

// ComposeEnvironmentValue prevents Compose from substituting host-side
// variables while preserving literal dollar signs in the container value.
func ComposeEnvironmentValue(value string) string {
	return strings.ReplaceAll(value, "$", "$$")
}

func validateServiceUser(value string) error {
	if value == "" {
		return nil
	}
	parts := strings.Split(value, ":")
	if len(parts) > 2 {
		return errors.New("container user must be a non-root numeric UID with an optional non-root numeric GID")
	}
	for _, part := range parts {
		id, err := strconv.ParseUint(part, 10, 32)
		if err != nil || id == 0 || strconv.FormatUint(id, 10) != part {
			return errors.New("container user must be a non-root numeric UID with an optional non-root numeric GID")
		}
	}
	return nil
}

func safeContainerPath(value string) bool {
	if !strings.HasPrefix(value, "/") || path.Clean(value) != value {
		return false
	}
	for _, base := range []string{"/cache", "/config", "/data", "/workspace", "/app/data", "/metadata", "/var/syncthing", "/srv", "/music", "/library", "/kavita/config"} {
		if value == base || strings.HasPrefix(value, base+"/") {
			return true
		}
	}
	for _, base := range []string{"/usr/src/paperless/data", "/usr/src/paperless/media", "/usr/src/paperless/consume", "/usr/src/paperless/export"} {
		if value == base || strings.HasPrefix(value, base+"/") {
			return true
		}
	}
	if strings.HasPrefix(value, "/var/lib/") || strings.HasPrefix(value, "/var/opt/") || strings.HasPrefix(value, "/home/") {
		return true
	}
	return false
}

func contains(values []string, expected string) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}
	return false
}

func exactStrings(values []string, expected ...string) bool {
	if len(values) != len(expected) {
		return false
	}
	for index := range expected {
		if values[index] != expected[index] {
			return false
		}
	}
	return true
}

func (m Manifest) Digest() (string, error) {
	canonical, err := json.Marshal(m)
	if err != nil {
		return "", fmt.Errorf("marshal canonical manifest: %w", err)
	}
	digest := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(digest[:]), nil
}

func ensureSingleJSONValue(decoder *json.Decoder) error {
	var extra any
	if err := decoder.Decode(&extra); err == nil {
		return errors.New("manifest contains multiple JSON values")
	} else if !errors.Is(err, io.EOF) {
		return fmt.Errorf("decode trailing manifest data: %w", err)
	}
	return nil
}

func SortedServiceNames(m Manifest) []string {
	names := make([]string, 0, len(m.Services))
	for _, service := range m.Services {
		names = append(names, service.Name)
	}
	sort.Strings(names)
	return names
}
