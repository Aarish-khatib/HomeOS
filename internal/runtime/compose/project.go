package compose

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"homeos/internal/manifest"
)

type Policy struct {
	LANBindAddress            string
	HostArchitecture          string
	SecretRoot                string
	AllowMissingSecrets       bool
	MaxMemoryMiB              int64
	MaxDiskMiB                int64
	MaxCPUCores               float64
	NetworkAssignments        map[string]NetworkAssignment
	RequireNetworkAssignments bool
}

type NetworkAssignment struct {
	IPv4     string
	IPv6     string
	Imported bool
}

type projectFile struct {
	Services map[string]serviceFile `json:"services"`
	Networks map[string]networkFile `json:"networks,omitempty"`
	Volumes  map[string]volumeFile  `json:"volumes,omitempty"`
	Secrets  map[string]secretFile  `json:"secrets,omitempty"`
	Configs  map[string]configFile  `json:"configs,omitempty"`
}

type serviceFile struct {
	Image       string                   `json:"image"`
	Entrypoint  []string                 `json:"entrypoint,omitempty"`
	Command     []string                 `json:"command,omitempty"`
	User        string                   `json:"user,omitempty"`
	Environment map[string]string        `json:"environment,omitempty"`
	HealthCheck *healthCheckFile         `json:"healthcheck,omitempty"`
	Ports       []string                 `json:"ports,omitempty"`
	Expose      []string                 `json:"expose,omitempty"`
	Volumes     []any                    `json:"volumes,omitempty"`
	DependsOn   map[string]dependsOnFile `json:"depends_on,omitempty"`
	Secrets     []serviceSecretFile      `json:"secrets,omitempty"`
	Configs     []serviceConfigFile      `json:"configs,omitempty"`
	Networks    []string                 `json:"networks"`
	ReadOnly    bool                     `json:"read_only"`
	Init        bool                     `json:"init"`
	CapDrop     []string                 `json:"cap_drop"`
	SecurityOpt []string                 `json:"security_opt"`
	CapAdd      []string                 `json:"cap_add,omitempty"`
	MemoryLimit string                   `json:"mem_limit"`
	CPULimit    string                   `json:"cpus"`
	PIDsLimit   int                      `json:"pids_limit"`
	Restart     string                   `json:"restart"`
	StopGrace   string                   `json:"stop_grace_period"`
	Tmpfs       []string                 `json:"tmpfs,omitempty"`
	Labels      map[string]string        `json:"labels"`
	Logging     loggingFile              `json:"logging"`
}

type healthCheckFile struct {
	Test        []string `json:"test"`
	Interval    string   `json:"interval"`
	Timeout     string   `json:"timeout"`
	Retries     int      `json:"retries"`
	StartPeriod string   `json:"start_period"`
}

type networkFile struct {
	Name       string    `json:"name"`
	Driver     string    `json:"driver"`
	Internal   bool      `json:"internal,omitempty"`
	EnableIPv6 bool      `json:"enable_ipv6,omitempty"`
	IPAM       *ipamFile `json:"ipam,omitempty"`
}

type ipamFile struct {
	Config []ipamConfigFile `json:"config"`
}

type ipamConfigFile struct {
	Subnet string `json:"subnet"`
}

type volumeFile struct {
	Name     string            `json:"name"`
	External bool              `json:"external,omitempty"`
	Labels   map[string]string `json:"labels,omitempty"`
}

type secretFile struct {
	File string `json:"file"`
}

type configFile struct {
	File string `json:"file"`
}

type serviceSecretFile struct {
	Source string `json:"source"`
	Target string `json:"target"`
}

type serviceConfigFile struct {
	Source string `json:"source"`
	Target string `json:"target"`
}

type volumeMountFile struct {
	Type     string             `json:"type"`
	Source   string             `json:"source"`
	Target   string             `json:"target"`
	ReadOnly bool               `json:"read_only,omitempty"`
	Volume   *volumeSubpathFile `json:"volume,omitempty"`
}

type volumeSubpathFile struct {
	Subpath string `json:"subpath"`
}

type dependsOnFile struct {
	Condition string `json:"condition"`
}

type loggingFile struct {
	Driver  string            `json:"driver"`
	Options map[string]string `json:"options"`
}

var errSecretUnset = errors.New("required app secret is unset")

func Build(app manifest.Manifest, policy Policy) ([]byte, error) {
	if err := app.Validate(); err != nil {
		return nil, fmt.Errorf("invalid app manifest: %w", err)
	}
	if err := validateAppID(app.AppID); err != nil {
		return nil, err
	}
	if policy.HostArchitecture != "" && !containsString(app.Architectures, policy.HostArchitecture) {
		return nil, fmt.Errorf("app does not support host architecture %s", policy.HostArchitecture)
	}
	if policy.MaxMemoryMiB > 0 && app.Resources.MaxMemoryMiB > policy.MaxMemoryMiB {
		return nil, errors.New("app memory limit exceeds HomeOS host policy")
	}
	if policy.MaxDiskMiB > 0 && app.Resources.MaxDiskMiB > policy.MaxDiskMiB {
		return nil, errors.New("app disk limit exceeds HomeOS host policy")
	}
	if policy.MaxCPUCores > 0 && app.Resources.CPUCores > policy.MaxCPUCores {
		return nil, errors.New("app CPU limit exceeds HomeOS host policy")
	}
	project := projectFile{
		Services: make(map[string]serviceFile, len(app.Services)),
		Networks: make(map[string]networkFile),
		Volumes:  make(map[string]volumeFile),
		Secrets:  make(map[string]secretFile),
		Configs:  make(map[string]configFile),
	}
	for _, service := range app.Services {
		networks := service.Networks
		if len(networks) == 0 {
			networks = []string{"app"}
		}
		if serviceHasWebPort(service) {
			hasAppNetwork := false
			for _, network := range networks {
				if network == "app" {
					hasAppNetwork = true
					break
				}
			}
			if !hasAppNetwork {
				networks = append(append([]string(nil), networks...), "app")
			}
		}
		runtimeUser := service.User
		if service.StartupUser != "" {
			runtimeUser = service.StartupUser
		}
		serviceConfig := serviceFile{
			Image: service.Image, Entrypoint: composeArguments(service.Entrypoint), Command: composeArguments(service.Command), User: runtimeUser,
			Networks: make([]string, 0, len(networks)), ReadOnly: true, Init: !service.NoInit,
			CapDrop: []string{"ALL"}, SecurityOpt: []string{"no-new-privileges:true"},
			MemoryLimit: fmt.Sprintf("%dm", service.Resources.MaxMemoryMiB),
			CPULimit:    fmt.Sprintf("%.3f", service.Resources.CPUCores), PIDsLimit: 256,
			Restart: "unless-stopped", StopGrace: "30s",
			Tmpfs: []string{"/tmp:rw,noexec,nosuid,size=64m"},
			Labels: map[string]string{
				"io.homeos.managed":      "true",
				"io.homeos.app-id":       app.AppID,
				"io.homeos.service-name": service.Name,
			},
			Logging: loggingFile{Driver: "json-file", Options: map[string]string{"max-size": "10m", "max-file": "3"}},
		}
		for _, profile := range service.TmpfsProfiles {
			switch profile {
			case "kavita-preserve-tmp":
				serviceConfig.Tmpfs = []string{"/tmp/kavita-tmp:rw,noexec,nosuid,nodev,size=64m"}
			case "paperless-s6-run":
				serviceConfig.Tmpfs = append(serviceConfig.Tmpfs, "/run:rw,exec,nosuid,nodev,size=16m")
			case "postgresql-socket":
				serviceConfig.Tmpfs = append(serviceConfig.Tmpfs, "/run/postgresql:rw,noexec,nosuid,nodev,size=16m,uid=999,gid=999,mode=3775")
			default:
				return nil, fmt.Errorf("unsupported tmpfs profile %q", profile)
			}
		}
		if len(service.Capabilities) > 0 {
			serviceConfig.CapAdd = append([]string(nil), service.Capabilities...)
		}
		if len(service.DependsOn) > 0 {
			serviceConfig.DependsOn = make(map[string]dependsOnFile, len(service.DependsOn))
			for _, dependency := range service.DependsOn {
				serviceConfig.DependsOn[dependency.Service] = dependsOnFile{Condition: dependency.Condition}
			}
		}
		if len(service.Environment) > 0 {
			serviceConfig.Environment = make(map[string]string, len(service.Environment))
			for _, entry := range service.Environment {
				serviceConfig.Environment[entry.Name] = manifest.ComposeEnvironmentValue(entry.Value)
			}
		}
		if service.HealthCheck != nil {
			check := service.HealthCheck
			test := append([]string{"CMD"}, composeArguments(check.Command)...)
			serviceConfig.HealthCheck = &healthCheckFile{
				Test: test, Interval: fmt.Sprintf("%ds", check.IntervalSec), Timeout: fmt.Sprintf("%ds", check.TimeoutSec),
				Retries: check.Retries, StartPeriod: fmt.Sprintf("%ds", check.StartPeriodSec),
			}
		}
		for _, network := range networks {
			networkKey := networkKey(network)
			serviceConfig.Networks = append(serviceConfig.Networks, networkKey)
			if _, exists := project.Networks[networkKey]; !exists {
				networkConfig := networkFile{
					Name:   "homeos_" + app.AppID + "_" + network,
					Driver: "bridge", Internal: network == "app",
				}
				if assignment, ok := policy.NetworkAssignments[network]; ok {
					ipv4, err := parseNetworkPrefix(assignment.IPv4, true, assignment.Imported)
					if err != nil {
						return nil, fmt.Errorf("invalid IPv4 assignment for %s network", network)
					}
					networkConfig.IPAM = &ipamFile{Config: []ipamConfigFile{{Subnet: ipv4.String()}}}
					if assignment.IPv6 != "" {
						ipv6, err := parseNetworkPrefix(assignment.IPv6, false, assignment.Imported)
						if err != nil {
							return nil, fmt.Errorf("invalid IPv6 assignment for %s network", network)
						}
						networkConfig.EnableIPv6 = true
						networkConfig.IPAM.Config = append(networkConfig.IPAM.Config, ipamConfigFile{Subnet: ipv6.String()})
					}
				} else if policy.RequireNetworkAssignments {
					return nil, fmt.Errorf("network %s has no reserved egress assignment", network)
				}
				project.Networks[networkKey] = networkConfig
			}
		}
		for _, port := range service.Ports {
			mapping := fmt.Sprintf("%d/%s", port.ContainerPort, port.Protocol)
			if port.HostPort == 0 || port.Web {
				serviceConfig.Expose = append(serviceConfig.Expose, mapping)
				continue
			}
			bindAddress := "127.0.0.1"
			if port.Exposure == "lan" {
				ip := net.ParseIP(strings.TrimSpace(policy.LANBindAddress))
				if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || !ip.IsPrivate() {
					return nil, fmt.Errorf("LAN port %d requires an explicitly configured private LAN bind address", port.HostPort)
				}
				bindAddress = ip.String()
			}
			serviceConfig.Ports = append(serviceConfig.Ports, fmt.Sprintf("%s:%d:%s", bindHost(bindAddress), port.HostPort, mapping))
		}
		for _, mount := range service.Storage {
			volumeKey := "data_" + mount.Name
			volumeName := "homeos_" + app.AppID + "_" + mount.Name
			project.Volumes[volumeKey] = volumeFile{
				Name: volumeName,
				Labels: map[string]string{
					"io.homeos.managed":   "true",
					"io.homeos.app-id":    app.AppID,
					"io.homeos.data-name": mount.Name,
				},
			}
			if mount.Subpath == "" && !mount.ReadOnly {
				serviceConfig.Volumes = append(serviceConfig.Volumes, volumeKey+":"+mount.ContainerPath)
			} else {
				volumeMount := volumeMountFile{Type: "volume", Source: volumeKey, Target: mount.ContainerPath, ReadOnly: mount.ReadOnly}
				if mount.Subpath != "" {
					volumeMount.Volume = &volumeSubpathFile{Subpath: mount.Subpath}
				}
				serviceConfig.Volumes = append(serviceConfig.Volumes, volumeMount)
			}
		}
		for _, mount := range service.SharedStorage {
			volumeKey := "shared_" + mount.Name
			volumeName := "homeos_" + mount.SourceApp + "_" + mount.SourceVolume
			if existing, ok := project.Volumes[volumeKey]; ok && (existing.Name != volumeName || !existing.External) {
				return nil, fmt.Errorf("shared storage volume key %q conflicts with another volume", volumeKey)
			}
			project.Volumes[volumeKey] = volumeFile{Name: volumeName, External: true}
			serviceConfig.Volumes = append(serviceConfig.Volumes, volumeMountFile{
				Type: "volume", Source: volumeKey, Target: mount.ContainerPath, ReadOnly: true,
				Volume: &volumeSubpathFile{Subpath: mount.SourceSubpath},
			})
		}
		for _, config := range service.ConfigFiles {
			key, relativePath := configArtifact(app.AppID, service.Name, config)
			project.Configs[key] = configFile{File: filepath.ToSlash(relativePath)}
			serviceConfig.Configs = append(serviceConfig.Configs, serviceConfigFile{Source: key, Target: config.ContainerPath})
		}
		for _, name := range service.Secrets {
			if !validSecretRoot(policy.SecretRoot) {
				return nil, errors.New("app secret storage is not configured")
			}
			secretPath := filepath.Join(policy.SecretRoot, app.AppID, name)
			if err := validateSecretPath(policy.SecretRoot, app.AppID, name); err != nil {
				if policy.AllowMissingSecrets && errors.Is(err, errSecretUnset) {
					continue
				}
				return nil, err
			}
			if _, exists := project.Secrets[name]; !exists {
				project.Secrets[name] = secretFile{File: secretPath}
			}
			serviceConfig.Secrets = append(serviceConfig.Secrets, serviceSecretFile{Source: name, Target: "/run/secrets/" + name})
		}
		project.Services[service.Name] = serviceConfig
	}
	encoded, err := json.MarshalIndent(project, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode Compose project: %w", err)
	}
	return append(encoded, '\n'), nil
}

func parseNetworkPrefix(value string, ipv4, imported bool) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(value)
	if err != nil || prefix.String() != value || prefix != prefix.Masked() {
		return netip.Prefix{}, errors.New("network prefix is not canonical")
	}
	if ipv4 {
		if !prefix.Addr().Is4() || imported && (!prefix.Addr().IsPrivate() || !lastPrefixAddr(prefix).IsPrivate()) || !imported && prefix.Bits() != 24 {
			return netip.Prefix{}, errors.New("IPv4 network prefix must be a /24")
		}
	} else if !prefix.Addr().Is6() || prefix.Addr().Is4In6() || prefix.Bits() != 64 || !prefix.Addr().IsPrivate() || prefix.Addr().As16()[0]&0xfe != 0xfc {
		return netip.Prefix{}, errors.New("IPv6 network prefix must be a ULA /64")
	}
	return prefix, nil
}

func lastPrefixAddr(prefix netip.Prefix) netip.Addr {
	addr := prefix.Masked().Addr()
	if addr.Is4() {
		value := addr.As4()
		for bit := prefix.Bits(); bit < 32; bit++ {
			value[bit/8] |= 1 << (7 - bit%8)
		}
		return netip.AddrFrom4(value)
	}
	value := addr.As16()
	for bit := prefix.Bits(); bit < 128; bit++ {
		value[bit/8] |= 1 << (7 - bit%8)
	}
	return netip.AddrFrom16(value)
}

func composeArguments(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	result := make([]string, len(values))
	for index, value := range values {
		result[index] = strings.ReplaceAll(value, "$", "$$")
	}
	return result
}

func validSecretRoot(root string) bool { return filepath.IsAbs(root) && filepath.Clean(root) == root }

func validateSecretPath(root, appID, name string) error {
	for _, dir := range []string{root, filepath.Join(root, appID)} {
		info, err := os.Lstat(dir)
		if errors.Is(err, os.ErrNotExist) {
			return errSecretUnset
		}
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return errors.New("required app secret is unset or its storage is unsafe")
		}
	}
	path := filepath.Join(root, appID, name)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return errSecretUnset
	}
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm() != 0444 {
		return errors.New("required app secret is unset or its storage is unsafe")
	}
	return nil
}

func WriteProject(root string, app manifest.Manifest, policy Policy) (string, error) {
	return WriteProjectWithPolicy(root, app, policy)
}

func WriteProjectWithPolicy(root string, app manifest.Manifest, policy Policy) (string, error) {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return "", errors.New("project root must be absolute and normalized")
	}
	if err := validateAppID(app.AppID); err != nil {
		return "", err
	}
	data, err := Build(app, policy)
	if err != nil {
		return "", err
	}
	if err := validateDirectoryPath(root, "project root"); err != nil {
		return "", err
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return "", fmt.Errorf("create project root: %w", err)
	}
	if err := validateDirectoryPath(root, "project root"); err != nil {
		return "", err
	}
	projectDir := filepath.Join(root, app.AppID)
	if err := validateDirectoryPath(projectDir, "app project directory"); err != nil {
		return "", err
	}
	if err := os.MkdirAll(projectDir, 0o700); err != nil {
		return "", fmt.Errorf("create app project directory: %w", err)
	}
	if err := validateDirectoryPath(projectDir, "app project directory"); err != nil {
		return "", err
	}
	createdConfigs, err := writeConfigArtifacts(projectDir, app)
	if err != nil {
		return "", err
	}
	projectPublished := false
	defer func() {
		if !projectPublished {
			removeConfigArtifacts(createdConfigs)
		}
	}()
	filePath := filepath.Join(projectDir, "compose.json")
	temp, err := os.CreateTemp(projectDir, ".compose-*.tmp")
	if err != nil {
		return "", fmt.Errorf("create temporary Compose file: %w", err)
	}
	defer os.Remove(temp.Name())
	if err := temp.Chmod(0o600); err != nil {
		temp.Close()
		return "", fmt.Errorf("restrict Compose file permissions: %w", err)
	}
	if _, err := temp.Write(data); err != nil {
		temp.Close()
		return "", fmt.Errorf("write Compose file: %w", err)
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		return "", fmt.Errorf("sync Compose file: %w", err)
	}
	if err := temp.Close(); err != nil {
		return "", fmt.Errorf("close Compose file: %w", err)
	}
	if err := os.Rename(temp.Name(), filePath); err != nil {
		return "", fmt.Errorf("activate Compose file: %w", err)
	}
	projectPublished = true
	return projectDir, nil
}

func configArtifact(appID, serviceName string, config manifest.ConfigFile) (key, relativePath string) {
	identity := sha256.New()
	for _, value := range []string{appID, serviceName, config.Name, config.Content} {
		_, _ = fmt.Fprintf(identity, "%d:", len(value))
		_, _ = identity.Write([]byte(value))
	}
	digest := identity.Sum(nil)
	encodedDigest := hex.EncodeToString(digest[:])
	key = "homeos_config_" + encodedDigest
	relativePath = filepath.Join("config", serviceName, config.Name+"-"+encodedDigest+".cfg")
	return key, relativePath
}

func writeConfigArtifacts(projectDir string, app manifest.Manifest) ([]string, error) {
	var created []string
	for _, service := range app.Services {
		for _, config := range service.ConfigFiles {
			_, relativePath := configArtifact(app.AppID, service.Name, config)
			filePath := filepath.Join(projectDir, relativePath)
			if err := ensureConfigDirectory(projectDir, filepath.Dir(filePath)); err != nil {
				removeConfigArtifacts(created)
				return nil, err
			}
			wasCreated, err := writeImmutableConfig(filePath, []byte(config.Content))
			if wasCreated {
				created = append(created, filePath)
			}
			if err != nil {
				removeConfigArtifacts(created)
				return nil, err
			}
		}
	}
	return created, nil
}

func ensureConfigDirectory(projectDir, directory string) error {
	relative, err := filepath.Rel(projectDir, directory)
	if err != nil || relative == "." || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) || filepath.IsAbs(relative) {
		return errors.New("generated app config directory escaped its project")
	}
	current := projectDir
	for _, part := range strings.Split(relative, string(filepath.Separator)) {
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if errors.Is(err, os.ErrNotExist) {
			if err := os.Mkdir(current, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
				return errors.New("create generated app config directory")
			}
			info, err = os.Lstat(current)
		}
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
			return errors.New("generated app config directory is unsafe")
		}
	}
	return nil
}

func writeImmutableConfig(filePath string, content []byte) (bool, error) {
	info, err := os.Lstat(filePath)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm() != 0o444 {
			return false, errors.New("existing generated app config artifact is unsafe")
		}
		data, err := os.ReadFile(filePath)
		if err != nil || string(data) != string(content) {
			return false, errors.New("existing generated app config artifact does not match its digest")
		}
		return false, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return false, errors.New("inspect generated app config artifact")
	}
	temp, err := os.CreateTemp(filepath.Dir(filePath), ".config-*.tmp")
	if err != nil {
		return false, errors.New("create generated app config temporary file")
	}
	tempPath := temp.Name()
	defer os.Remove(tempPath)
	if err := temp.Chmod(0o444); err != nil {
		_ = temp.Close()
		return false, errors.New("restrict generated app config permissions")
	}
	if _, err := temp.Write(content); err != nil {
		_ = temp.Close()
		return false, errors.New("write generated app config")
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return false, errors.New("sync generated app config")
	}
	if err := temp.Close(); err != nil {
		return false, errors.New("close generated app config")
	}
	if err := os.Rename(tempPath, filePath); err != nil {
		return false, errors.New("publish generated app config")
	}
	directory, err := os.Open(filepath.Dir(filePath))
	if err != nil {
		return true, errors.New("open generated app config directory")
	}
	defer directory.Close()
	if err := directory.Sync(); err != nil {
		return true, errors.New("sync generated app config directory")
	}
	return true, nil
}

func removeConfigArtifacts(paths []string) {
	for _, path := range paths {
		_ = os.Remove(path)
	}
}

func validateDirectoryPath(path, label string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect %s: %w", label, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s cannot be a symlink", label)
	}
	if !info.IsDir() {
		return fmt.Errorf("%s must be a directory", label)
	}
	return nil
}

func validateAppID(id string) error {
	if id == "" || strings.ContainsAny(id, `/\\`) || id == "." || id == ".." {
		return errors.New("invalid app ID for Compose project")
	}
	for _, char := range id {
		if !((char >= 'a' && char <= 'z') || (char >= '0' && char <= '9') || char == '.' || char == '_' || char == '-') {
			return errors.New("invalid app ID for Compose project")
		}
	}
	return nil
}

func networkKey(network string) string {
	if network == "app" {
		return "private"
	}
	return network
}

func serviceHasWebPort(service manifest.Service) bool {
	for _, port := range service.Ports {
		if port.Web {
			return true
		}
	}
	return false
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func bindHost(host string) string {
	if strings.Contains(host, ":") {
		return "[" + host + "]"
	}
	return host
}
