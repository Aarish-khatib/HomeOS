package compose

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"homeos/internal/appegress"
	"homeos/internal/manifest"
)

func TestBuildCreatesRestrictedComposeProject(t *testing.T) {
	app := composeManifest(t)
	app.Services[0].HealthCheck = &manifest.HealthCheck{Command: []string{"/app/health", "--ready"}, IntervalSec: 10, TimeoutSec: 2, Retries: 3, StartPeriodSec: 5}
	app.Services[0].Environment = []manifest.EnvironmentVariable{
		{Name: "APP_MODE", Value: "local"},
		{Name: "LITERAL", Value: "$HOME/${HOST_VALUE}"},
	}
	app.Services[0].Entrypoint = []string{"/bin/sh", "-ec"}
	app.Services[0].Command = []string{"printf %s", "$HOME"}
	app.Services[0].HealthCheck.Command = []string{"sh", "-ec", "test -n \"$HOME\""}
	app.Services[0].Ports = []manifest.Port{
		{ContainerPort: 8080, HostPort: 18080, Protocol: "tcp", Exposure: "loopback"},
		{ContainerPort: 9090, HostPort: 19090, Protocol: "tcp", Exposure: "lan"},
	}
	app.Services[0].Networks = []string{"app", "lan"}
	app.Services[0].Storage = []manifest.StorageMount{{Name: "config", ContainerPath: "/config"}}
	app.Services[0].User = "1001:1001"
	data, err := Build(app, Policy{LANBindAddress: "192.168.1.20"})
	if err != nil {
		t.Fatalf("Build() error = %v", err)
	}
	var document map[string]any
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatalf("generated document is not JSON: %v", err)
	}
	service := document["services"].(map[string]any)["web"].(map[string]any)
	capDrop := service["cap_drop"].([]any)
	if len(capDrop) != 1 || capDrop[0] != "ALL" {
		t.Fatalf("default capability drop = %#v, want [ALL]", capDrop)
	}
	if _, exists := service["cap_add"]; exists {
		t.Fatalf("ordinary service unexpectedly receives capabilities: %#v", service["cap_add"])
	}
	environment := service["environment"].(map[string]any)
	if environment["APP_MODE"] != "local" || environment["LITERAL"] != "$$HOME/$${HOST_VALUE}" {
		t.Fatalf("generated environment mapping = %#v", environment)
	}
	volume := document["volumes"].(map[string]any)["data_config"].(map[string]any)
	volumeLabels := volume["labels"].(map[string]any)
	if volume["name"] != "homeos_demo_config" || volumeLabels["io.homeos.managed"] != "true" || volumeLabels["io.homeos.app-id"] != "demo" || volumeLabels["io.homeos.data-name"] != "config" {
		t.Fatalf("generated named volume is missing stable ownership labels: %#v", volume)
	}
	healthCheck := service["healthcheck"].(map[string]any)
	if healthCheck["test"].([]any)[0] != "CMD" || healthCheck["test"].([]any)[1] != "sh" || healthCheck["retries"] != float64(3) {
		t.Fatalf("generated health check is incorrect: %#v", healthCheck)
	}
	if service["read_only"] != true || service["pids_limit"] != float64(256) {
		t.Fatalf("service has missing safety defaults: %#v", service)
	}
	if service["mem_limit"] != "512m" || service["cpus"] != "1.000" {
		t.Fatalf("generated Compose resource ceilings = memory %v CPU %v, want 512m and 1.000", service["mem_limit"], service["cpus"])
	}
	if service["user"] != "1001:1001" {
		t.Fatalf("generated Compose service user = %#v, want the validated non-root identity", service["user"])
	}
	if got := service["entrypoint"].([]any); len(got) != 2 || got[0] != "/bin/sh" {
		t.Fatalf("generated custom entrypoint = %#v", got)
	}
	if got := service["command"].([]any); len(got) != 2 || got[1] != "$$HOME" {
		t.Fatalf("Compose command interpolation was not escaped: %#v", got)
	}
	if got := service["healthcheck"].(map[string]any)["test"].([]any); got[3] != "test -n \"$$HOME\"" {
		t.Fatalf("Compose health-check interpolation was not escaped: %#v", got)
	}
	if strings.Contains(string(data), "0.0.0.0") || !strings.Contains(string(data), "127.0.0.1:18080") || !strings.Contains(string(data), "192.168.1.20:19090") {
		t.Fatalf("published ports do not use explicit bind addresses: %s", data)
	}
	if !strings.Contains(string(data), "no-new-privileges:true") || strings.Contains(string(data), "privileged") {
		t.Fatalf("generated project missing security defaults or contains privilege: %s", data)
	}
}

func TestBuildKavitaPreservesTheImageBakedTmpConfig(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "catalog", "starter", "manifests", "kavita.json"))
	if err != nil {
		t.Fatal(err)
	}
	app, err := manifest.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	data, err := Build(app, Policy{})
	if err != nil {
		t.Fatalf("Build(Kavita) error = %v", err)
	}
	var project map[string]any
	if err := json.Unmarshal(data, &project); err != nil {
		t.Fatal(err)
	}
	services := project["services"].(map[string]any)
	kavita := services["kavita"].(map[string]any)
	if got := kavita["tmpfs"].([]any); len(got) != 1 || got[0] != "/tmp/kavita-tmp:rw,noexec,nosuid,nodev,size=64m" {
		t.Fatalf("Kavita must use only its bounded SQLite scratch tmpfs without masking /tmp/config: %#v", kavita["tmpfs"])
	}
	if kavita["environment"].(map[string]any)["TMPDIR"] != "/tmp/kavita-tmp" {
		t.Fatalf("Kavita temporary directory does not target the isolated scratch tmpfs: %#v", kavita["environment"])
	}
	if kavita["read_only"] != true || kavita["user"] != "1000:1000" || kavita["security_opt"].([]any)[0] != "no-new-privileges:true" {
		t.Fatalf("Kavita runtime lost the rootless/read-only contract: %#v", kavita)
	}
	if _, exists := kavita["ports"]; exists {
		t.Fatalf("Kavita must not publish a host port: %#v", kavita["ports"])
	}
	if got := kavita["expose"].([]any); len(got) != 1 || got[0] != "5000/tcp" {
		t.Fatalf("Kavita private exposed ports = %#v", got)
	}
	if got := kavita["networks"].([]any); len(got) != 1 || got[0] != "private" {
		t.Fatalf("Kavita must stay on the private app network: %#v", got)
	}
	if got := kavita["cap_drop"].([]any); len(got) != 1 || got[0] != "ALL" {
		t.Fatalf("Kavita capability drop = %#v", got)
	}
}

func TestBuildSharesOnlyNamedAppVolumeAndMountsConfigReadOnly(t *testing.T) {
	app := composeManifest(t)
	app.AppID = "syncthing-files"
	app.Services[0].Name = "syncthing"
	app.Services[0].HealthCheck = &manifest.HealthCheck{Command: []string{"/app/health"}, IntervalSec: 30, TimeoutSec: 3, Retries: 3, StartPeriodSec: 5}
	app.Services[0].Storage = []manifest.StorageMount{{Name: "data", ContainerPath: "/var/syncthing"}}
	app.Services[0].Networks = []string{"lan", "internet"}
	app.Services[0].Ports = []manifest.Port{{ContainerPort: 22000, HostPort: 22000, Protocol: "tcp", Exposure: "lan"}}
	app.Services[0].Resources.MaxMemoryMiB = 256
	app.Services[0].Resources.MaxDiskMiB = 512
	app.Services[0].Resources.CPUCores = 0.5
	fileBrowser := app.Services[0]
	fileBrowser.Name = "filebrowser"
	fileBrowser.Storage = []manifest.StorageMount{
		{Name: "data", ContainerPath: "/srv"},
		{Name: "state", ContainerPath: "/home/filebrowser/data"},
	}
	fileBrowser.Networks = []string{"app"}
	fileBrowser.Ports = []manifest.Port{{ContainerPort: 80, HostPort: 18088, Protocol: "tcp", Exposure: "loopback", Web: true}}
	fileBrowser.HomeOSIdentity = true
	fileBrowser.ConfigFiles = []manifest.ConfigFile{{Name: "config", ContainerPath: "/home/filebrowser/config.yaml", Content: "auth:\n  methods:\n    password:\n      enabled: false\n"}}
	app.Services = append(app.Services, fileBrowser)
	app.Resources.MaxMemoryMiB = 1024
	app.Resources.MaxDiskMiB = 2048
	app.Resources.CPUCores = 2

	data, err := Build(app, Policy{LANBindAddress: "192.168.1.20"})
	if err != nil {
		t.Fatalf("Build() error = %v", err)
	}
	var project map[string]any
	if err := json.Unmarshal(data, &project); err != nil {
		t.Fatal(err)
	}
	volumes := project["volumes"].(map[string]any)
	if volumes["data_data"].(map[string]any)["name"] != "homeos_syncthing-files_data" || volumes["data_state"].(map[string]any)["name"] != "homeos_syncthing-files_state" {
		t.Fatalf("managed app volumes = %#v", volumes)
	}
	services := project["services"].(map[string]any)
	syncthingVolumes := services["syncthing"].(map[string]any)["volumes"].([]any)
	fileBrowserVolumes := services["filebrowser"].(map[string]any)["volumes"].([]any)
	if len(syncthingVolumes) != 1 || syncthingVolumes[0] != "data_data:/var/syncthing" || len(fileBrowserVolumes) != 2 || fileBrowserVolumes[0] != "data_data:/srv" || fileBrowserVolumes[1] != "data_state:/home/filebrowser/data" {
		t.Fatalf("service managed-volume attachments = syncthing %#v, filebrowser %#v", syncthingVolumes, fileBrowserVolumes)
	}
	configs := project["configs"].(map[string]any)
	fileBrowserConfig := services["filebrowser"].(map[string]any)
	mounts := fileBrowserConfig["configs"].([]any)
	if len(configs) != 1 || len(mounts) != 1 {
		t.Fatalf("Compose config declarations = %#v; service mounts = %#v", configs, mounts)
	}
	configMount := mounts[0].(map[string]any)
	if configMount["target"] != "/home/filebrowser/config.yaml" || configMount["source"] == "" {
		t.Fatalf("config mount = %#v", configMount)
	}
	filePath := configs[configMount["source"].(string)].(map[string]any)["file"].(string)
	if !strings.HasPrefix(filePath, "config/filebrowser/") || filepath.IsAbs(filePath) || strings.Contains(filePath, "..") {
		t.Fatalf("generated config host source = %q, want project-relative path", filePath)
	}
	if len(fileBrowserConfig["cap_drop"].([]any)) != 1 || fileBrowserConfig["cap_drop"].([]any)[0] != "ALL" || fileBrowserConfig["read_only"] != true {
		t.Fatalf("File Browser lost restricted container defaults: %#v", fileBrowserConfig)
	}
}

func TestBuildRendersManagedVolumeSubpathsAndOrderedDependencies(t *testing.T) {
	app := composeManifest(t)
	app.AppID = "syncthing-files"
	app.Resources.MaxMemoryMiB = 1024
	app.Resources.MaxDiskMiB = 2048
	app.Resources.CPUCores = 2
	app.Services[0].Name = "syncthing"
	app.Services[0].HealthCheck = &manifest.HealthCheck{Command: []string{"/app/health"}, IntervalSec: 30, TimeoutSec: 3, Retries: 3, StartPeriodSec: 5}
	app.Services[0].Storage = []manifest.StorageMount{{Name: "data", ContainerPath: "/var/syncthing"}}
	app.Services[0].Resources.MaxMemoryMiB = 256
	app.Services[0].Resources.MaxDiskMiB = 512
	app.Services[0].Resources.CPUCores = 0.5

	setup := app.Services[0]
	setup.Name = "setup"
	setup.HealthCheck = &manifest.HealthCheck{Command: []string{"/app/setup-health"}, IntervalSec: 30, TimeoutSec: 3, Retries: 3, StartPeriodSec: 5}
	setup.User = "1000:1000"
	setup.Command = []string{"sh", "-ec", "setup"}
	setup.Storage = []manifest.StorageMount{{Name: "data", ContainerPath: "/var/syncthing", ReadOnly: true}}
	setup.Networks = []string{"app"}
	setup.Ports = nil
	setup.DependsOn = []manifest.ServiceDependency{{Service: "syncthing", Condition: "service_healthy"}}
	setup.Resources.MaxMemoryMiB = 128
	setup.Resources.ExpectedMemoryMiB = 64
	setup.Resources.IdleMemoryMiB = 32
	setup.Resources.MaxDiskMiB = 256
	setup.Resources.ExpectedDiskMiB = 64
	setup.Resources.CPUCores = 0.25

	fileBrowser := app.Services[0]
	fileBrowser.Name = "filebrowser"
	fileBrowser.Storage = []manifest.StorageMount{
		{Name: "data", ContainerPath: "/srv", Subpath: "Sync"},
		{Name: "state", ContainerPath: "/home/filebrowser/data"},
	}
	fileBrowser.DependsOn = []manifest.ServiceDependency{{Service: "setup", Condition: "service_healthy"}}
	fileBrowser.Resources.MaxMemoryMiB = 256
	fileBrowser.Resources.MaxDiskMiB = 512
	app.Services = append(app.Services, setup, fileBrowser)

	data, err := Build(app, Policy{})
	if err != nil {
		t.Fatalf("Build() error = %v", err)
	}
	var project map[string]any
	if err := json.Unmarshal(data, &project); err != nil {
		t.Fatal(err)
	}
	services := project["services"].(map[string]any)
	setupFile := services["setup"].(map[string]any)
	if got := setupFile["depends_on"].(map[string]any)["syncthing"].(map[string]any)["condition"]; got != "service_healthy" {
		t.Fatalf("setup dependency condition = %#v", got)
	}
	setupMount := setupFile["volumes"].([]any)[0].(map[string]any)
	if setupMount["type"] != "volume" || setupMount["source"] != "data_data" || setupMount["target"] != "/var/syncthing" || setupMount["read_only"] != true {
		t.Fatalf("setup read-only managed mount = %#v", setupMount)
	}
	fileBrowserFile := services["filebrowser"].(map[string]any)
	fileBrowserMount := fileBrowserFile["volumes"].([]any)[0].(map[string]any)
	volumeOptions := fileBrowserMount["volume"].(map[string]any)
	if fileBrowserMount["type"] != "volume" || fileBrowserMount["source"] != "data_data" || fileBrowserMount["target"] != "/srv" || volumeOptions["subpath"] != "Sync" {
		t.Fatalf("file-manager subpath mount = %#v", fileBrowserMount)
	}
	if got := fileBrowserFile["depends_on"].(map[string]any)["setup"].(map[string]any)["condition"]; got != "service_healthy" {
		t.Fatalf("file-manager dependency condition = %#v", got)
	}
	if fileBrowserFile["read_only"] != true || len(fileBrowserFile["cap_drop"].([]any)) != 1 || fileBrowserFile["cap_drop"].([]any)[0] != "ALL" {
		t.Fatalf("ordered file-manager service lost runtime isolation: %#v", fileBrowserFile)
	}
}

func TestBuildRendersReadOnlyExternalSharedVolumeWithoutOwningIt(t *testing.T) {
	app := composeManifest(t)
	app.AppID = "jellyfin"
	app.Dependencies = []string{"syncthing-files"}
	app.Services[0].SharedStorage = []manifest.SharedStorageMount{{
		Name: "library", ContainerPath: "/data/movies", SourceApp: "syncthing-files", SourceExport: "movies",
		SourceVolume: "data", SourceSubpath: "Sync/Movies",
	}}
	data, err := Build(app, Policy{})
	if err != nil {
		t.Fatalf("Build() error = %v", err)
	}
	var project map[string]any
	if err := json.Unmarshal(data, &project); err != nil {
		t.Fatal(err)
	}
	volumes := project["volumes"].(map[string]any)
	external := volumes["shared_library"].(map[string]any)
	if external["name"] != "homeos_syncthing-files_data" || external["external"] != true {
		t.Fatalf("shared volume declaration = %#v", external)
	}
	if _, hasLabels := external["labels"]; hasLabels {
		t.Fatalf("consumer incorrectly claims source volume ownership: %#v", external)
	}
	mounts := project["services"].(map[string]any)["web"].(map[string]any)["volumes"].([]any)
	if len(mounts) != 1 {
		t.Fatalf("shared mount list = %#v", mounts)
	}
	mount := mounts[0].(map[string]any)
	volumeOptions := mount["volume"].(map[string]any)
	if mount["type"] != "volume" || mount["source"] != "shared_library" || mount["target"] != "/data/movies" || mount["read_only"] != true || volumeOptions["subpath"] != "Sync/Movies" {
		t.Fatalf("shared read-only subpath mount = %#v", mount)
	}
}

func TestBuildAddsOnlyFixedManifestCapabilities(t *testing.T) {
	app := composeManifest(t)
	app.Services[0].Capabilities = []string{"CHOWN", "KILL", "SETGID", "SETUID"}
	data, err := Build(app, Policy{})
	if err != nil {
		t.Fatalf("Build() with the fixed startup capabilities failed: %v", err)
	}
	var document map[string]any
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatal(err)
	}
	service := document["services"].(map[string]any)["web"].(map[string]any)
	capAdd := service["cap_add"].([]any)
	if len(capAdd) != 4 || capAdd[0] != "CHOWN" || capAdd[1] != "KILL" || capAdd[2] != "SETGID" || capAdd[3] != "SETUID" {
		t.Fatalf("cap_add = %#v, want only CHOWN, KILL, SETGID, SETUID", capAdd)
	}
	if got := service["cap_drop"].([]any); len(got) != 1 || got[0] != "ALL" {
		t.Fatalf("cap_drop = %#v, want [ALL]", got)
	}
	if got := service["security_opt"].([]any); len(got) != 1 || got[0] != "no-new-privileges:true" {
		t.Fatalf("security_opt = %#v, no-new-privileges was not retained", got)
	}

	app.Services[0].Capabilities = []string{"SYS_ADMIN"}
	if _, err := Build(app, Policy{}); err == nil {
		t.Fatal("Build() accepted an unsupported container capability")
	}
}

func TestBuildOmitsEmptyEnvironmentMap(t *testing.T) {
	app := composeManifest(t)
	data, err := Build(app, Policy{})
	if err != nil {
		t.Fatalf("Build() error = %v", err)
	}
	var document map[string]any
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatal(err)
	}
	service := document["services"].(map[string]any)["web"].(map[string]any)
	if _, exists := service["environment"]; exists {
		t.Fatalf("empty environment unexpectedly rendered: %#v", service["environment"])
	}
}

func TestBuildRejectsLANAndMapsOnlyDeclaredSecrets(t *testing.T) {
	app := composeManifest(t)
	app.Services[0].Ports = []manifest.Port{{ContainerPort: 25565, HostPort: 25565, Protocol: "tcp", Exposure: "lan"}}
	app.Services[0].Networks = []string{"lan"}
	if _, err := Build(app, Policy{}); err == nil || !strings.Contains(err.Error(), "explicitly configured private LAN bind address") {
		t.Fatalf("Build() error = %v, want fail-closed LAN binding", err)
	}
	app.Services[0].Secrets = []string{"minecraft-token"}
	app.Services[0].Ports = nil
	app.Services[0].Networks = nil
	secretRoot := filepath.Join(t.TempDir(), "secrets")
	if _, err := Build(app, Policy{SecretRoot: secretRoot}); err == nil || !strings.Contains(err.Error(), "required app secret is unset") {
		t.Fatalf("Build() error = %v, want missing secret rejection", err)
	}
	if err := os.MkdirAll(filepath.Join(secretRoot, app.AppID), 0o700); err != nil {
		t.Fatal(err)
	}
	secretPath := filepath.Join(secretRoot, app.AppID, "minecraft-token")
	if err := os.WriteFile(secretPath, []byte("never-inline-this"), 0o444); err != nil {
		t.Fatal(err)
	}
	addWorkerService(&app)
	data, err := Build(app, Policy{SecretRoot: secretRoot})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "never-inline-this") {
		t.Fatal("Compose config contains secret bytes")
	}
	var project map[string]any
	if err := json.Unmarshal(data, &project); err != nil {
		t.Fatal(err)
	}
	services := project["services"].(map[string]any)
	if got := services["web"].(map[string]any)["secrets"].([]any); len(got) != 1 || got[0].(map[string]any)["source"] != "minecraft-token" || got[0].(map[string]any)["target"] != "/run/secrets/minecraft-token" {
		t.Fatalf("declaring service secrets = %#v", got)
	}
	if _, ok := services["worker"].(map[string]any)["secrets"]; ok {
		t.Fatal("secret was mounted in undeclared service")
	}
	secret := project["secrets"].(map[string]any)["minecraft-token"].(map[string]any)
	if secret["file"] != secretPath {
		t.Fatalf("secret file path = %#v", secret["file"])
	}
}

func TestBuildEnforcesHostArchitectureAndResourceCeilings(t *testing.T) {
	app := composeManifest(t)
	if _, err := Build(app, Policy{HostArchitecture: "arm64"}); err == nil || !strings.Contains(err.Error(), "does not support host architecture") {
		t.Fatalf("Build() error = %v, want architecture rejection", err)
	}
	if _, err := Build(app, Policy{MaxMemoryMiB: 256}); err == nil || !strings.Contains(err.Error(), "memory limit exceeds HomeOS host policy") {
		t.Fatalf("Build() error = %v, want resource policy rejection", err)
	}
}

func TestWriteProjectRestrictsGeneratedFile(t *testing.T) {
	root := filepath.Join(t.TempDir(), "projects")
	directory, err := WriteProject(root, composeManifest(t), Policy{})
	if err != nil {
		t.Fatalf("WriteProject() error = %v", err)
	}
	info, err := os.Stat(filepath.Join(directory, "compose.json"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("Compose file permissions = %o, want 600", info.Mode().Perm())
	}
}

func TestWriteProjectPublishesImmutableConfigBeforeCompose(t *testing.T) {
	app := composeManifest(t)
	app.Services[0].ConfigFiles = []manifest.ConfigFile{{Name: "config", ContainerPath: "/home/app/config.yaml", Content: "version: one\n"}}
	root := filepath.Join(t.TempDir(), "projects")
	directory, err := WriteProject(root, app, Policy{})
	if err != nil {
		t.Fatalf("WriteProject() error = %v", err)
	}
	composePath := filepath.Join(directory, "compose.json")
	firstCompose, err := os.ReadFile(composePath)
	if err != nil {
		t.Fatal(err)
	}
	var project map[string]any
	if err := json.Unmarshal(firstCompose, &project); err != nil {
		t.Fatal(err)
	}
	configSource := project["services"].(map[string]any)["web"].(map[string]any)["configs"].([]any)[0].(map[string]any)["source"].(string)
	configRelative := project["configs"].(map[string]any)[configSource].(map[string]any)["file"].(string)
	configPath := filepath.Join(directory, filepath.FromSlash(configRelative))
	configInfo, err := os.Lstat(configPath)
	if err != nil {
		t.Fatal(err)
	}
	configBytes, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(configBytes) != "version: one\n" || configInfo.Mode().Perm() != 0o444 {
		t.Fatalf("generated config content/mode = %q/%o", configBytes, configInfo.Mode().Perm())
	}
	app.Services[0].ConfigFiles[0].Content = "version: two\n"
	if _, err := WriteProject(root, app, Policy{}); err != nil {
		t.Fatalf("WriteProject() update error = %v", err)
	}
	if bytes, err := os.ReadFile(configPath); err != nil || string(bytes) != "version: one\n" {
		t.Fatalf("prior content-addressed config changed: %q, %v", bytes, err)
	}
}

func TestWriteProjectRejectsSymlinkedRootAndAppDirectory(t *testing.T) {
	app := composeManifest(t)
	base := t.TempDir()
	target := filepath.Join(base, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	linkedRoot := filepath.Join(base, "linked-root")
	if err := os.Symlink(target, linkedRoot); err != nil {
		t.Skipf("symlink creation is unavailable: %v", err)
	}
	if _, err := WriteProject(linkedRoot, app, Policy{}); err == nil || !strings.Contains(err.Error(), "project root cannot be a symlink") {
		t.Fatalf("WriteProject() accepted symlinked root: %v", err)
	}

	root := filepath.Join(base, "projects")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	linkedApp := filepath.Join(root, app.AppID)
	if err := os.Symlink(target, linkedApp); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteProject(root, app, Policy{}); err == nil || !strings.Contains(err.Error(), "app project directory cannot be a symlink") {
		t.Fatalf("WriteProject() accepted symlinked app directory: %v", err)
	}
	if _, err := os.Stat(filepath.Join(target, "compose.json")); !os.IsNotExist(err) {
		t.Fatalf("symlink target was modified: %v", err)
	}
}

func TestComposeArgsAreFixedAndNeverRemoveVolumes(t *testing.T) {
	args, err := ComposeArgs("demo", "/var/lib/homeos-projects/demo", "down")
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	if strings.Contains(joined, "-v") || strings.Contains(joined, "--volumes") || !strings.Contains(joined, "--timeout 30") {
		t.Fatalf("unsafe Compose arguments: %q", args)
	}
	if _, err := ComposeArgs("../other", "/var/lib/homeos-projects/demo", "up"); err == nil {
		t.Fatal("ComposeArgs() accepted path-like app ID")
	}
	statusArgs, err := ComposeArgs("demo", "/var/lib/homeos-projects/demo", "ps")
	if err != nil || !containsArg(statusArgs, "--all") {
		t.Fatalf("Compose ps args = %q, %v; want stopped containers included", statusArgs, err)
	}
	statsArgs, err := ComposeArgs("demo", "/var/lib/homeos-projects/demo", "stats")
	if err != nil || !containsArg(statsArgs, "--no-stream") || !containsArg(statsArgs, "json") {
		t.Fatalf("Compose stats args = %q, %v; want a bounded one-shot JSON snapshot", statsArgs, err)
	}
}

func containsArg(args []string, target string) bool {
	for _, arg := range args {
		if arg == target {
			return true
		}
	}
	return false
}

func TestRunnerValidatesGeneratedProjectBeforeUp(t *testing.T) {
	app := composeManifest(t)
	fake := &recordingExecutor{}
	runner := Runner{Binary: "/usr/bin/docker", ProjectRoot: filepath.Join(t.TempDir(), "apps"), Executor: fake}
	if _, err := runner.Up(context.Background(), app); err != nil {
		t.Fatalf("Up() error = %v", err)
	}
	if len(fake.calls) != 2 || fake.calls[0][len(fake.calls[0])-1] != "--quiet" || fake.calls[1][len(fake.calls[1])-1] != "--remove-orphans" {
		t.Fatalf("calls = %#v, want config validation before up", fake.calls)
	}
}

func TestRunnerReservesPolicyBeforeComposeAndWritesDualStackIPAM(t *testing.T) {
	app := composeManifest(t)
	app.Services[0].Networks = []string{"app", "internet"}
	root := filepath.Join(t.TempDir(), "apps")
	executor := &recordingExecutor{}
	egress := &recordingEgress{assignment: appegress.AppAssignment{AppID: app.AppID, Grants: appegress.Grants{Internet: true}, Assignments: []appegress.NetworkAssignment{
		{Name: "app", IPv4: "10.240.0.0/24", IPv6: "fd12:3456:789a::/64"},
		{Name: "internet", IPv4: "10.240.1.0/24", IPv6: "fd12:3456:789a:1::/64"},
	}}}
	runner := Runner{Binary: "/usr/bin/docker", ProjectRoot: root, Executor: executor, Egress: egress}
	if _, err := runner.Up(context.Background(), app); err != nil {
		t.Fatal(err)
	}
	if egress.calls != 1 || len(executor.calls) != 2 {
		t.Fatalf("egress calls=%d Compose calls=%d", egress.calls, len(executor.calls))
	}
	data, err := os.ReadFile(filepath.Join(root, app.AppID, "compose.json"))
	if err != nil {
		t.Fatal(err)
	}
	var project projectFile
	if err := json.Unmarshal(data, &project); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"app", "internet"} {
		network := project.Networks[networkKey(name)]
		if network.IPAM == nil || len(network.IPAM.Config) != 2 || !network.EnableIPv6 {
			t.Fatalf("network %s is missing dual-stack IPAM: %#v", name, network)
		}
	}
	if !project.Networks["private"].Internal {
		t.Fatal("app network is not internal")
	}
}

func TestRunnerPreservesImportedIPv4OnlyNetworkIPAM(t *testing.T) {
	app := composeManifest(t)
	app.Services[0].Networks = []string{"app", "internet"}
	root := filepath.Join(t.TempDir(), "apps")
	executor := &recordingExecutor{}
	egress := &recordingEgress{assignment: appegress.AppAssignment{AppID: app.AppID, Grants: appegress.Grants{Internet: true}, Assignments: []appegress.NetworkAssignment{
		{Name: "app", IPv4: "172.18.0.0/16", Imported: true},
		{Name: "internet", IPv4: "172.19.0.0/16", Imported: true},
	}}}
	runner := Runner{Binary: "/usr/bin/docker", ProjectRoot: root, Executor: executor, Egress: egress}
	if _, err := runner.Up(context.Background(), app); err != nil {
		t.Fatalf("Up() failed for imported IPv4-only networks: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(root, app.AppID, "compose.json"))
	if err != nil {
		t.Fatal(err)
	}
	var project projectFile
	if err := json.Unmarshal(data, &project); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"app": "172.18.0.0/16", "internet": "172.19.0.0/16"} {
		network := project.Networks[networkKey(name)]
		if network.EnableIPv6 || network.IPAM == nil || len(network.IPAM.Config) != 1 || network.IPAM.Config[0].Subnet != want {
			t.Fatalf("network %s changed imported IPv4-only IPAM: %#v", name, network)
		}
	}
}

func TestRunnerDoesNotInvokeComposeWhenEgressPolicyFails(t *testing.T) {
	app := composeManifest(t)
	app.Services[0].Networks = []string{"app", "internet"}
	root := filepath.Join(t.TempDir(), "apps")
	executor := &recordingExecutor{}
	egress := &recordingEgress{err: errors.New("policy unavailable")}
	runner := Runner{Binary: "/usr/bin/docker", ProjectRoot: root, Executor: executor, Egress: egress}
	if _, err := runner.Up(context.Background(), app); err == nil {
		t.Fatal("expected failed egress setup to reject Compose up")
	}
	if egress.calls != 1 || len(executor.calls) != 0 {
		t.Fatalf("egress calls=%d Compose calls=%d", egress.calls, len(executor.calls))
	}
	if _, err := os.Stat(root); !os.IsNotExist(err) {
		t.Fatalf("Compose project was written before policy approval: %v", err)
	}
}

func TestRunnerCanValidateAnIsolatedStagedProjectWithoutStartingIt(t *testing.T) {
	app := composeManifest(t)
	activeRoot := filepath.Join(t.TempDir(), "active-apps")
	stagedRoot := filepath.Join(t.TempDir(), "update-stage")
	fake := &recordingExecutor{}
	runner := Runner{Binary: "/usr/bin/docker", ProjectRoot: stagedRoot, Executor: fake}
	if err := runner.Validate(context.Background(), app); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
	if len(fake.calls) != 1 || fake.calls[0][len(fake.calls[0])-1] != "--quiet" {
		t.Fatalf("validation calls = %#v, want only Compose config", fake.calls)
	}
	if _, err := os.Stat(filepath.Join(activeRoot, app.AppID, "compose.json")); !os.IsNotExist(err) {
		t.Fatalf("validation touched an unrelated active project path: %v", err)
	}
	if _, err := os.Stat(filepath.Join(stagedRoot, app.AppID, "compose.json")); err != nil {
		t.Fatalf("staged Compose project was not written: %v", err)
	}
}

type recordingExecutor struct{ calls [][]string }

func (e *recordingExecutor) Run(_ context.Context, _ string, _ string, args ...string) ([]byte, error) {
	e.calls = append(e.calls, append([]string(nil), args...))
	return []byte("ok"), nil
}

type recordingEgress struct {
	assignment appegress.AppAssignment
	calls      int
	err        error
}

func (e *recordingEgress) Ensure(_ context.Context, _ string, _ appegress.Grants) (appegress.AppAssignment, error) {
	e.calls++
	return e.assignment, e.err
}

func TestApplySecretChangeRecreatesOnlyDeclaringService(t *testing.T) {
	app := composeManifest(t)
	app.Services[0].Secrets = []string{"token"}
	addWorkerService(&app)
	secretRoot := filepath.Join(t.TempDir(), "secrets")
	if err := os.MkdirAll(filepath.Join(secretRoot, app.AppID), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(secretRoot, app.AppID, "token"), []byte("not-an-argument"), 0444); err != nil {
		t.Fatal(err)
	}
	executor := &recordingExecutor{}
	runner := Runner{Binary: "/usr/bin/docker", ProjectRoot: filepath.Join(t.TempDir(), "projects"), Policy: Policy{SecretRoot: secretRoot}, Executor: executor}
	if err := runner.ApplySecretChange(context.Background(), app, "token", false, true); err != nil {
		t.Fatal(err)
	}
	if len(executor.calls) != 1 {
		t.Fatalf("runtime calls = %#v", executor.calls)
	}
	call := strings.Join(executor.calls[0], " ")
	if !strings.Contains(call, "--force-recreate --no-deps web") || strings.Contains(call, "worker") || strings.Contains(call, "not-an-argument") {
		t.Fatalf("unsafe or overly broad runtime call: %s", call)
	}
	executor.calls = nil
	if err := runner.ApplySecretChange(context.Background(), app, "token", true, true); err != nil {
		t.Fatal(err)
	}
	deleteCall := ""
	if len(executor.calls) == 1 {
		deleteCall = strings.Join(executor.calls[0], " ")
	}
	if len(executor.calls) != 1 || !strings.Contains(deleteCall, " stop ") || !strings.HasSuffix(deleteCall, " web") || strings.Contains(deleteCall, "worker") {
		t.Fatalf("delete did not stop only the declaring service: %#v", executor.calls)
	}
}

func TestReadOnlyRuntimeOperationsWorkAfterSecretRemovalButStartFails(t *testing.T) {
	app := composeManifest(t)
	app.Services[0].Secrets = []string{"token"}
	secretRoot := filepath.Join(t.TempDir(), "secrets")
	secretDir := filepath.Join(secretRoot, app.AppID)
	if err := os.MkdirAll(secretDir, 0700); err != nil {
		t.Fatal(err)
	}
	secretPath := filepath.Join(secretDir, "token")
	if err := os.WriteFile(secretPath, []byte("secret"), 0444); err != nil {
		t.Fatal(err)
	}
	projectRoot := filepath.Join(t.TempDir(), "projects")
	if _, err := WriteProject(projectRoot, app, Policy{SecretRoot: secretRoot}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(secretPath); err != nil {
		t.Fatal(err)
	}
	executor := &recordingExecutor{}
	runner := Runner{Binary: "/usr/bin/docker", ProjectRoot: projectRoot, Policy: Policy{SecretRoot: secretRoot}, Executor: executor}
	if _, err := runner.Status(context.Background(), app); err != nil {
		t.Fatalf("Status() failed after secret removal: %v", err)
	}
	if _, err := runner.Logs(context.Background(), app); err != nil {
		t.Fatalf("Logs() failed after secret removal: %v", err)
	}
	if _, err := runner.Start(context.Background(), app); err == nil || !strings.Contains(err.Error(), "required app secret is unset") {
		t.Fatalf("Start() error = %v, want fail closed", err)
	}
}

func addWorkerService(app *manifest.Manifest) {
	app.Services[0].Resources.MaxMemoryMiB = 256
	app.Services[0].Resources.MaxDiskMiB = 512
	app.Services[0].Resources.CPUCores = 0.5
	other := app.Services[0]
	other.Name, other.Secrets = "worker", nil
	app.Services = append(app.Services, other)
}

func composeManifest(t *testing.T) manifest.Manifest {
	t.Helper()
	raw := `{"schemaVersion":1,"appId":"demo","publisher":"test","source":"https://github.com/example/demo","version":"1.2.3","license":"MIT","architectures":["amd64"],"services":[{"name":"web","image":"ghcr.io/example/demo@sha256:` + strings.Repeat("a", 64) + `","resources":{"idleMemoryMiB":64,"expectedMemoryMiB":128,"maxMemoryMiB":512,"expectedDiskMiB":64,"maxDiskMiB":1024,"cpuCores":1}}],"resources":{"idleMemoryMiB":64,"expectedMemoryMiB":128,"maxMemoryMiB":512,"expectedDiskMiB":64,"maxDiskMiB":1024,"cpuCores":1},"updatePolicy":"manual","removalPolicy":"keep-data"}`
	app, err := manifest.Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	return app
}
