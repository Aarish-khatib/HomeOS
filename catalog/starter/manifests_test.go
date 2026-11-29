package starter_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"homeos/internal/manifest"
	"homeos/internal/runtime/compose"
)

func TestStarterManifestDataDeclarationsCoverEveryManagedVolumeAndSecret(t *testing.T) {
	entries, err := os.ReadDir("manifests")
	if err != nil {
		t.Fatal(err)
	}
	manifestCount, declarationCount, volumeCount := 0, 0, 0
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		manifestCount++
		raw, err := os.ReadFile(filepath.Join("manifests", entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		app, err := manifest.Parse(raw)
		if err != nil {
			t.Fatalf("parse %s: %v", entry.Name(), err)
		}
		volumes, secrets := map[string]struct{}{}, map[string]struct{}{}
		for _, service := range app.Services {
			for _, volume := range service.Storage {
				volumes[volume.Name] = struct{}{}
			}
			for _, secret := range service.Secrets {
				secrets[service.Name+"\x00"+secret] = struct{}{}
			}
		}
		volumeCount += len(volumes)
		coveredVolumes, coveredSecrets := map[string]struct{}{}, map[string]struct{}{}
		for _, declaration := range app.DataDeclarations {
			declarationCount++
			for _, location := range declaration.Locations {
				switch location.Kind {
				case "managed-volume":
					if _, exists := volumes[location.Volume]; !exists {
						t.Errorf("%s declaration %s references undeclared volume %s", app.AppID, declaration.ID, location.Volume)
					}
					coveredVolumes[location.Volume] = struct{}{}
				case "app-secret":
					key := location.Service + "\x00" + location.Secret
					if _, exists := secrets[key]; !exists {
						t.Errorf("%s declaration %s references undeclared secret %s", app.AppID, declaration.ID, location.Secret)
					}
					coveredSecrets[key] = struct{}{}
				}
			}
		}
		if len(volumes) > 0 && len(app.DataDeclarations) == 0 {
			t.Errorf("%s has managed storage but no data declarations", app.AppID)
		}
		for name := range volumes {
			if _, covered := coveredVolumes[name]; !covered {
				t.Errorf("%s managed volume %s has no data declaration", app.AppID, name)
			}
		}
		for name := range secrets {
			if _, covered := coveredSecrets[name]; !covered {
				t.Errorf("%s secret %s has no data declaration", app.AppID, strings.ReplaceAll(name, "\x00", "/"))
			}
		}
	}
	if manifestCount != 14 || volumeCount != 22 || declarationCount != 25 {
		t.Fatalf("starter inventory counts = manifests:%d volumes:%d declarations:%d, want 14/22/25", manifestCount, volumeCount, declarationCount)
	}
}

func TestKavitaManifestUsesThePinnedOfflineReadOnlyMediaContract(t *testing.T) {
	readManifest := func(name string) manifest.Manifest {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join("manifests", name+".json"))
		if err != nil {
			t.Fatal(err)
		}
		app, err := manifest.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		return app
	}
	source, app := readManifest("syncthing-files"), readManifest("kavita")
	if err := manifest.ValidateVolumeShareClosure([]manifest.Manifest{source, app}); err != nil {
		t.Fatalf("validate Kavita dependency export closure: %v", err)
	}
	if app.AppID != "kavita" || app.Version != "0.9.1.4" || app.License != "GPL-3.0" || len(app.Services) != 2 || len(app.Dependencies) != 1 || app.Dependencies[0] != "syncthing-files" {
		t.Fatalf("Kavita identity/services/dependencies are invalid: %#v", app)
	}
	image := "docker.io/jvmilazz0/kavita@sha256:31181a32f0dda73cae68721867028a7253d57881b58bea5754cd9e578e75421a"
	setup, server := app.Services[0], app.Services[1]
	if setup.Name != "storage-init" || setup.Image != image || setup.User != "0:0" || !equalStringSlices(setup.Capabilities, []string{"CHOWN"}) || len(setup.Storage) != 1 || setup.Storage[0] != (manifest.StorageMount{Name: "config", ContainerPath: "/kavita/config"}) || len(setup.Ports) != 0 || len(setup.SharedStorage) != 0 || !exactServiceNetworks(setup.Networks, "app") ||
		!hasStarterDependency(server.DependsOn, "storage-init", "service_healthy") || server.Name != "kavita" || server.Image != image || server.User != "1000:1000" || len(server.Capabilities) != 0 || !exactServiceNetworks(server.Networks, "app") || !equalStringSlices(server.TmpfsProfiles, []string{"kavita-preserve-tmp"}) {
		t.Fatalf("Kavita service identity or privilege contract is invalid: setup=%#v server=%#v", setup, server)
	}
	if server.HealthCheck == nil || !equalStringSlices(server.HealthCheck.Command, []string{"curl", "-fsS", "http://127.0.0.1:5000/api/health"}) || server.HealthCheck.IntervalSec != 30 || server.HealthCheck.TimeoutSec != 5 || server.HealthCheck.Retries != 3 || server.HealthCheck.StartPeriodSec != 60 || len(server.Ports) != 1 || server.Ports[0] != (manifest.Port{ContainerPort: 5000, Protocol: "tcp", Exposure: "loopback", Web: true}) || len(server.Storage) != 1 || server.Storage[0] != (manifest.StorageMount{Name: "config", ContainerPath: "/kavita/config"}) {
		t.Fatalf("Kavita health, web port, or writable storage contract is invalid: %#v", server)
	}
	if len(server.SharedStorage) != 1 || server.SharedStorage[0] != (manifest.SharedStorageMount{Name: "media", ContainerPath: "/library", SourceApp: "syncthing-files", SourceExport: "media", SourceVolume: "data", SourceSubpath: "Sync"}) || len(server.Environment) != 1 || server.Environment[0] != (manifest.EnvironmentVariable{Name: "TMPDIR", Value: "/tmp/kavita-tmp"}) || len(server.Secrets) != 0 {
		t.Fatalf("Kavita media/offline/scratch contract is invalid: %#v", server)
	}
	mutations := []struct {
		name   string
		mutate func(*manifest.Manifest)
	}{
		{name: "version", mutate: func(value *manifest.Manifest) { value.Version = "0.9.1.3" }},
		{name: "image", mutate: func(value *manifest.Manifest) { value.Services[1].Image = "docker.io/jvmilazz0/kavita:latest" }},
		{name: "root server", mutate: func(value *manifest.Manifest) { value.Services[1].User = "0:0" }},
		{name: "server capability", mutate: func(value *manifest.Manifest) { value.Services[1].Capabilities = []string{"CHOWN"} }},
		{name: "internet grant", mutate: func(value *manifest.Manifest) { value.Services[1].Networks = []string{"app", "internet"} }},
		{name: "wrong temporary directory", mutate: func(value *manifest.Manifest) { value.Services[1].Environment[0].Value = "/tmp" }},
		{name: "extra environment variable", mutate: func(value *manifest.Manifest) {
			value.Services[1].Environment = append(value.Services[1].Environment, manifest.EnvironmentVariable{Name: "HOME", Value: "/tmp"})
		}},
		{name: "writable shared media", mutate: func(value *manifest.Manifest) {
			value.Services[1].SharedStorage[0].ContainerPath = "/kavita/config/Sync"
		}},
		{name: "wrong export", mutate: func(value *manifest.Manifest) { value.Services[1].SharedStorage[0].SourceSubpath = "Private" }},
		{name: "host port", mutate: func(value *manifest.Manifest) { value.Services[1].Ports[0].HostPort = 5000 }},
		{name: "tmpfs profile removed", mutate: func(value *manifest.Manifest) { value.Services[1].TmpfsProfiles = nil }},
		{name: "tmpfs profile on setup", mutate: func(value *manifest.Manifest) { value.Services[0].TmpfsProfiles = []string{"kavita-preserve-tmp"} }},
		{name: "broad setup command", mutate: func(value *manifest.Manifest) { value.Services[0].Command[0] = "chown -R 1000:1000 /" }},
		{name: "extra setup capability", mutate: func(value *manifest.Manifest) { value.Services[0].Capabilities = []string{"CHOWN", "DAC_OVERRIDE"} }},
		{name: "automatic update", mutate: func(value *manifest.Manifest) { value.UpdatePolicy = "automatic" }},
		{name: "delete data", mutate: func(value *manifest.Manifest) { value.RemovalPolicy = "delete-data" }},
		{name: "wrong data location", mutate: func(value *manifest.Manifest) { value.DataDeclarations[0].Locations[0].Volume = "other" }},
	}
	for _, mutation := range mutations {
		t.Run("reject_"+strings.ReplaceAll(mutation.name, " ", "_"), func(t *testing.T) {
			encoded, err := json.Marshal(app)
			if err != nil {
				t.Fatal(err)
			}
			changed, err := manifest.Parse(encoded)
			if err != nil {
				t.Fatal(err)
			}
			mutation.mutate(&changed)
			if err := changed.Validate(); err == nil {
				t.Fatalf("Kavita validation accepted unsafe mutation %q", mutation.name)
			}
		})
	}
}

func TestAudiobookshelfManifestUsesRootlessPrivateReadOnlyMediaContract(t *testing.T) {
	readManifest := func(name string) manifest.Manifest {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join("manifests", name+".json"))
		if err != nil {
			t.Fatal(err)
		}
		app, err := manifest.Parse(raw)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		return app
	}
	source, app := readManifest("syncthing-files"), readManifest("audiobookshelf")
	if err := manifest.ValidateVolumeShareClosure([]manifest.Manifest{source, app}); err != nil {
		t.Fatalf("validate Audiobookshelf dependency export closure: %v", err)
	}
	if app.AppID != "audiobookshelf" || app.Version != "2.37.2" || app.License != "GPL-3.0" || len(app.Services) != 2 || len(app.Dependencies) != 1 || app.Dependencies[0] != "syncthing-files" {
		t.Fatalf("Audiobookshelf identity/services/dependencies are invalid: %#v", app)
	}
	image := "ghcr.io/advplyr/audiobookshelf@sha256:b897c33f05972fb1bf484f7487bc878fa91ec8691335c1db6e2929c3a7658efa"
	setup, server := app.Services[0], app.Services[1]
	if setup.Name != "storage-init" || setup.Image != image || setup.User != "0:0" || len(setup.Capabilities) != 1 || setup.Capabilities[0] != "CHOWN" || len(setup.Ports) != 0 || len(setup.SharedStorage) != 0 || !exactServiceNetworks(setup.Networks, "app") ||
		!hasStarterDependency(server.DependsOn, "storage-init", "service_healthy") || server.Name != "audiobookshelf" || server.Image != image || server.User != "1000:1000" || len(server.Capabilities) != 0 || !exactServiceNetworks(server.Networks, "app") {
		t.Fatalf("Audiobookshelf service identity or privilege contract is invalid: setup=%#v server=%#v", setup, server)
	}
	if server.HealthCheck == nil || !equalStringSlices(server.HealthCheck.Command, []string{"wget", "-q", "-O", "/dev/null", "http://127.0.0.1/ping"}) || server.HealthCheck.IntervalSec != 30 || server.HealthCheck.TimeoutSec != 5 || server.HealthCheck.Retries != 3 || server.HealthCheck.StartPeriodSec != 30 || len(server.Ports) != 1 || server.Ports[0] != (manifest.Port{ContainerPort: 80, Protocol: "tcp", Exposure: "loopback", Web: true}) || len(server.Storage) != 2 ||
		server.Storage[0] != (manifest.StorageMount{Name: "config", ContainerPath: "/config"}) || server.Storage[1] != (manifest.StorageMount{Name: "metadata", ContainerPath: "/metadata"}) {
		t.Fatalf("Audiobookshelf health, web port, or writable storage contract is invalid: %#v", server)
	}
	if len(server.SharedStorage) != 1 || server.SharedStorage[0] != (manifest.SharedStorageMount{Name: "media", ContainerPath: "/data/library", SourceApp: "syncthing-files", SourceExport: "media", SourceVolume: "data", SourceSubpath: "Sync"}) {
		t.Fatalf("Audiobookshelf media export is not the exact Sync share: %#v", server.SharedStorage)
	}
	if len(app.DataDeclarations) != 2 || app.DataDeclarations[0].Sensitivity != "secret" || app.DataDeclarations[1].Sensitivity != "sensitive" || app.Resources.MaxMemoryMiB != 1088 || app.Resources.CPUCores != 1.1 || app.UpdatePolicy != "manual" || app.RemovalPolicy != "keep-data" {
		t.Fatalf("Audiobookshelf resource or data contract is invalid: %#v", app)
	}
	mutations := []struct {
		name   string
		mutate func(*manifest.Manifest)
	}{
		{name: "version", mutate: func(value *manifest.Manifest) { value.Version = "2.37.3" }},
		{name: "server image", mutate: func(value *manifest.Manifest) { value.Services[1].Image = "ghcr.io/advplyr/audiobookshelf:latest" }},
		{name: "server runs as root", mutate: func(value *manifest.Manifest) { value.Services[1].User = "0:0" }},
		{name: "extra server capability", mutate: func(value *manifest.Manifest) { value.Services[1].Capabilities = []string{"CHOWN"} }},
		{name: "public network grant", mutate: func(value *manifest.Manifest) { value.Services[1].Networks = []string{"app", "internet"} }},
		{name: "host port binding", mutate: func(value *manifest.Manifest) { value.Services[1].Ports[0].HostPort = 8080 }},
		{name: "extra writable mount", mutate: func(value *manifest.Manifest) {
			value.Services[1].Storage = append(value.Services[1].Storage, manifest.StorageMount{Name: "extra", ContainerPath: "/tmp/extra"})
		}},
		{name: "different library source", mutate: func(value *manifest.Manifest) { value.Services[1].SharedStorage[0].SourceSubpath = "Private" }},
		{name: "root helper gains capabilities", mutate: func(value *manifest.Manifest) { value.Services[0].Capabilities = []string{"CHOWN", "DAC_OVERRIDE"} }},
		{name: "root helper broadens chown command", mutate: func(value *manifest.Manifest) { value.Services[0].Command[0] = "chown -R 1000:1000 /" }},
		{name: "automatic updates", mutate: func(value *manifest.Manifest) { value.UpdatePolicy = "automatic" }},
		{name: "delete data on removal", mutate: func(value *manifest.Manifest) { value.RemovalPolicy = "delete-data" }},
		{name: "dependency changes", mutate: func(value *manifest.Manifest) { value.Dependencies = []string{"other-app"} }},
	}
	for _, mutation := range mutations {
		t.Run("reject_"+strings.ReplaceAll(mutation.name, " ", "_"), func(t *testing.T) {
			encoded, err := json.Marshal(app)
			if err != nil {
				t.Fatal(err)
			}
			changed, err := manifest.Parse(encoded)
			if err != nil {
				t.Fatal(err)
			}
			mutation.mutate(&changed)
			if err := changed.Validate(); err == nil {
				t.Fatalf("unsafe mutation %q was accepted", mutation.name)
			}
		})
	}
	composeBytes, err := compose.Build(app, compose.Policy{})
	if err != nil {
		t.Fatalf("build Audiobookshelf Compose project: %v", err)
	}
	var project map[string]any
	if err := json.Unmarshal(composeBytes, &project); err != nil {
		t.Fatal(err)
	}
	services := project["services"].(map[string]any)
	serverConfig := services["audiobookshelf"].(map[string]any)
	if serverConfig["read_only"] != true || len(serverConfig["cap_drop"].([]any)) != 1 || serverConfig["cap_drop"].([]any)[0] != "ALL" {
		t.Fatalf("Audiobookshelf lost read-only root or dropped capabilities: %#v", serverConfig)
	}
	mounts := serverConfig["volumes"].([]any)
	if len(mounts) != 3 || mounts[2].(map[string]any)["target"] != "/data/library" || mounts[2].(map[string]any)["read_only"] != true {
		t.Fatalf("Audiobookshelf shared media mount is not read-only: %#v", mounts)
	}
}

func exactServiceNetworks(values []string, expected ...string) bool {
	if len(values) != len(expected) {
		return false
	}
	for index := range values {
		if values[index] != expected[index] {
			return false
		}
	}
	return true
}

func hasStarterDependency(values []manifest.ServiceDependency, service, condition string) bool {
	for _, value := range values {
		if value.Service == service && value.Condition == condition {
			return true
		}
	}
	return false
}

func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for index := range a {
		if a[index] != b[index] {
			return false
		}
	}
	return true
}

func TestJellyfinManifestUsesExactReadOnlySyncthingExport(t *testing.T) {
	sourceBytes, err := os.ReadFile("manifests/syncthing-files.json")
	if err != nil {
		t.Fatal(err)
	}
	source, err := manifest.Parse(sourceBytes)
	if err != nil {
		t.Fatalf("parse syncthing-files manifest: %v", err)
	}
	jellyfinBytes, err := os.ReadFile("manifests/jellyfin.json")
	if err != nil {
		t.Fatal(err)
	}
	jellyfin, err := manifest.Parse(jellyfinBytes)
	if err != nil {
		t.Fatalf("parse Jellyfin manifest: %v", err)
	}
	if err := manifest.ValidateVolumeShareClosure([]manifest.Manifest{source, jellyfin}); err != nil {
		t.Fatalf("validate Jellyfin dependency export closure: %v", err)
	}
	if len(source.VolumeExports) != 1 || source.VolumeExports[0] != (manifest.VolumeExport{Name: "media", Volume: "data", Subpath: "Sync"}) {
		t.Fatalf("Syncthing media exports = %#v", source.VolumeExports)
	}
	if jellyfin.AppID != "jellyfin" || len(jellyfin.Dependencies) != 1 || jellyfin.Dependencies[0] != "syncthing-files" || len(jellyfin.Services) != 1 {
		t.Fatalf("Jellyfin identity/dependency/services are invalid: %#v", jellyfin)
	}
	service := jellyfin.Services[0]
	if service.Image != "jellyfin/jellyfin@sha256:fea863d0cd9ec445985d9c75fc6ed64e38a1d2766cf0c250a33d553f4fc1b771" ||
		len(service.Storage) != 2 || service.Storage[0].Name != "config" || service.Storage[0].ContainerPath != "/config" ||
		service.Storage[1].Name != "cache" || service.Storage[1].ContainerPath != "/cache" || len(service.SharedStorage) != 1 {
		t.Fatalf("Jellyfin image or storage declarations are invalid: %#v", service)
	}
	shared := service.SharedStorage[0]
	if shared.SourceApp != source.AppID || shared.SourceExport != "media" || shared.SourceVolume != "data" || shared.SourceSubpath != "Sync" || shared.ContainerPath != "/data/media" {
		t.Fatalf("Jellyfin shared-storage reference = %#v", shared)
	}
	if len(service.Ports) != 1 || service.Ports[0].ContainerPort != 8096 || service.Ports[0].HostPort != 0 || service.Ports[0].Exposure != "loopback" || !service.Ports[0].Web {
		t.Fatalf("Jellyfin port contract = %#v", service.Ports)
	}

	composeBytes, err := compose.Build(jellyfin, compose.Policy{})
	if err != nil {
		t.Fatalf("build Jellyfin Compose project: %v", err)
	}
	var project map[string]any
	if err := json.Unmarshal(composeBytes, &project); err != nil {
		t.Fatal(err)
	}
	volumes := project["volumes"].(map[string]any)
	if len(volumes) != 3 || volumes["data_config"].(map[string]any)["name"] != "homeos_jellyfin_config" || volumes["data_cache"].(map[string]any)["name"] != "homeos_jellyfin_cache" {
		t.Fatalf("Jellyfin Compose volume ownership = %#v", volumes)
	}
	external := volumes["shared_media"].(map[string]any)
	if external["name"] != "homeos_syncthing-files_data" || external["external"] != true {
		t.Fatalf("Jellyfin external source volume = %#v", external)
	}
	jellyfinService := project["services"].(map[string]any)["jellyfin"].(map[string]any)
	if jellyfinService["read_only"] != true || len(jellyfinService["cap_drop"].([]any)) != 1 || jellyfinService["cap_drop"].([]any)[0] != "ALL" {
		t.Fatalf("Jellyfin lost HomeOS container restrictions: %#v", jellyfinService)
	}
	if _, exists := jellyfinService["devices"]; exists {
		t.Fatalf("Jellyfin unexpectedly received host devices: %#v", jellyfinService["devices"])
	}
	mounts := jellyfinService["volumes"].([]any)
	if len(mounts) != 3 {
		t.Fatalf("Jellyfin service mounts = %#v", mounts)
	}
	mediaMount := mounts[2].(map[string]any)
	volumeOptions := mediaMount["volume"].(map[string]any)
	if mediaMount["source"] != "shared_media" || mediaMount["target"] != "/data/media" || mediaMount["read_only"] != true || volumeOptions["subpath"] != "Sync" {
		t.Fatalf("Jellyfin media mount is not a read-only exact export: %#v", mediaMount)
	}
}

func TestPaperlessManifestUsesFixedPrivateThreeServiceContract(t *testing.T) {
	raw, err := os.ReadFile("manifests/paperless-ngx.json")
	if err != nil {
		t.Fatal(err)
	}
	app, err := manifest.Parse(raw)
	if err != nil {
		t.Fatalf("parse Paperless manifest: %v", err)
	}
	if app.AppID != "paperless-ngx" || app.Version != "3.5.0" || app.License != "GPL-3.0-only" || len(app.Services) != 3 {
		t.Fatalf("Paperless identity/services invalid: %#v", app)
	}
	declarations := make(map[string]manifest.DataDeclaration, len(app.DataDeclarations))
	for _, declaration := range app.DataDeclarations {
		declarations[declaration.ID] = declaration
	}
	if len(declarations) != 4 || declarations["documents"].Sensitivity != "sensitive" || len(declarations["documents"].Locations) != 4 || declarations["database"].Sensitivity != "sensitive" || len(declarations["database"].Locations) != 1 || declarations["broker-state"].Sensitivity != "sensitive" || len(declarations["broker-state"].Locations) != 1 || declarations["credentials"].Sensitivity != "secret" || len(declarations["credentials"].Locations) != 3 {
		t.Fatalf("Paperless data declarations do not cover six volumes, broker state, and three secrets: %#v", declarations)
	}

	mutations := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"service count", func(v map[string]any) { v["services"] = v["services"].([]any)[:2] }},
		{"web image digest", func(v map[string]any) {
			v["services"].([]any)[2].(map[string]any)["image"] = "ghcr.io/paperless-ngx/paperless-ngx@sha256:" + strings.Repeat("0", 64)
		}},
		{"web network expansion", func(v map[string]any) {
			v["services"].([]any)[2].(map[string]any)["networks"] = []any{"app", "internet"}
		}},
		{"web user identity", func(v map[string]any) { v["services"].([]any)[2].(map[string]any)["user"] = "1001:1001" }},
		{"s6 process manager must remain PID 1", func(v map[string]any) { v["services"].([]any)[2].(map[string]any)["noInit"] = false }},
		{"no-init exception confined to webserver", func(v map[string]any) { v["services"].([]any)[0].(map[string]any)["noInit"] = true }},
		{"web entrypoint override", func(v map[string]any) { v["services"].([]any)[2].(map[string]any)["entrypoint"] = []any{"/bin/sh"} }},
		{"health command override", func(v map[string]any) {
			v["services"].([]any)[2].(map[string]any)["healthCheck"].(map[string]any)["command"] = []any{"true"}
		}},
		{"web port change", func(v map[string]any) {
			v["services"].([]any)[2].(map[string]any)["ports"].([]any)[0].(map[string]any)["containerPort"] = float64(8001)
		}},
		{"secret contract change", func(v map[string]any) { v["services"].([]any)[2].(map[string]any)["secrets"] = []any{"secret-key"} }},
		{"dependency condition change", func(v map[string]any) {
			v["services"].([]any)[2].(map[string]any)["dependsOn"].([]any)[0].(map[string]any)["condition"] = "service_started"
		}},
		{"capability request", func(v map[string]any) { v["services"].([]any)[2].(map[string]any)["capabilities"] = []any{"CHOWN"} }},
		{"writable host path", func(v map[string]any) {
			v["services"].([]any)[2].(map[string]any)["storage"].([]any)[0].(map[string]any)["containerPath"] = "/usr/src/paperless/private"
		}},
		{"unexpected tmpfs profile", func(v map[string]any) {
			v["services"].([]any)[2].(map[string]any)["tmpfsProfiles"] = []any{"postgresql-socket"}
		}},
		{"memory ceiling change", func(v map[string]any) {
			v["services"].([]any)[2].(map[string]any)["resources"].(map[string]any)["maxMemoryMiB"] = float64(8192)
		}},
		{"inline credential", func(v map[string]any) {
			v["services"].([]any)[2].(map[string]any)["environment"].([]any)[3].(map[string]any)["value"] = "plaintext"
		}},
	}
	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			var value map[string]any
			if err := json.Unmarshal(raw, &value); err != nil {
				t.Fatal(err)
			}
			tc.mutate(value)
			mutated, err := json.Marshal(value)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := manifest.Parse(mutated); err == nil {
				t.Fatal("manifest.Parse() accepted altered Paperless contract")
			}
		})
	}

	secretRoot := t.TempDir()
	secretDir := filepath.Join(secretRoot, app.AppID)
	if err := os.Mkdir(secretDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"database-password", "secret-key"} {
		secretPath := filepath.Join(secretDir, name)
		if err := os.WriteFile(secretPath, []byte("disposable-secret-material"), 0o400); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(secretPath, 0o444); err != nil {
			t.Fatal(err)
		}
	}
	composeBytes, err := compose.Build(app, compose.Policy{SecretRoot: secretRoot})
	if err != nil {
		t.Fatalf("build Paperless Compose project: %v", err)
	}
	var project map[string]any
	if err := json.Unmarshal(composeBytes, &project); err != nil {
		t.Fatal(err)
	}
	services := project["services"].(map[string]any)
	web := services["webserver"].(map[string]any)
	db := services["db"].(map[string]any)
	broker := services["broker"].(map[string]any)
	volumes := project["volumes"].(map[string]any)
	if len(volumes) != 6 || len(web["volumes"].([]any)) != 4 || len(db["volumes"].([]any)) != 1 || len(broker["volumes"].([]any)) != 1 {
		t.Fatalf("Paperless managed volume ownership = volumes:%d web:%v db:%v broker:%v", len(volumes), web["volumes"], db["volumes"], broker["volumes"])
	}
	if len(web["secrets"].([]any)) != 2 || len(db["secrets"].([]any)) != 1 || broker["secrets"] != nil || len(project["secrets"].(map[string]any)) != 2 {
		t.Fatalf("Paperless secret ownership = web:%v db:%v broker:%v", web["secrets"], db["secrets"], broker["secrets"])
	}
	if strings.Contains(string(composeBytes), "disposable-secret-material") {
		t.Fatal("Paperless Compose project contains a secret value")
	}
	if web["user"] != "1000:1000" || db["user"] != "999:999" || broker["user"] != "999:1000" {
		t.Fatalf("container users = %v / %v / %v", web["user"], db["user"], broker["user"])
	}
	if web["init"] != false || db["init"] != true || broker["init"] != true {
		t.Fatalf("Paperless PID 1 supervision = web:%v db:%v broker:%v", web["init"], db["init"], broker["init"])
	}
	if web["ports"] != nil || len(web["expose"].([]any)) != 1 || web["expose"].([]any)[0] != "8000/tcp" || db["ports"] != nil || broker["ports"] != nil {
		t.Fatalf("unexpected host port or gateway boundary: %#v", services)
	}
	if !containsString(web["tmpfs"].([]any), "/run:rw,exec,nosuid,nodev,size=16m") || !containsString(db["tmpfs"].([]any), "/run/postgresql:rw,noexec,nosuid,nodev,size=16m,uid=999,gid=999,mode=3775") {
		t.Fatalf("Paperless tmpfs profiles missing: web=%v db=%v", web["tmpfs"], db["tmpfs"])
	}
}

func containsString(values []any, expected string) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}
	return false
}

func TestNavidromeManifestUsesUnprivilegedReadOnlySyncthingLibrary(t *testing.T) {
	read := func(path string) manifest.Manifest {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		app, err := manifest.Parse(data)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		return app
	}
	source := read("manifests/syncthing-files.json")
	app := read("manifests/navidrome.json")
	if err := manifest.ValidateVolumeShareClosure([]manifest.Manifest{source, app}); err != nil {
		t.Fatalf("validate Navidrome dependency closure: %v", err)
	}
	navidromeRaw, err := os.ReadFile("manifests/navidrome.json")
	if err != nil {
		t.Fatal(err)
	}
	mutations := []struct {
		name   string
		mutate func([]any)
	}{
		{name: "setup command can only chown data", mutate: func(services []any) { services[0].(map[string]any)["command"] = []any{"chown -R 1000:1000 /"} }},
		{name: "setup capability is exact", mutate: func(services []any) { services[0].(map[string]any)["capabilities"] = []any{"CHOWN", "KILL"} }},
		{name: "setup cannot mount media", mutate: func(services []any) {
			services[0].(map[string]any)["sharedStorage"] = []any{map[string]any{"name": "media", "containerPath": "/music", "sourceApp": "syncthing-files", "sourceExport": "media", "sourceVolume": "data", "sourceSubpath": "Sync"}}
		}},
		{name: "server runs non-root", mutate: func(services []any) { services[1].(map[string]any)["user"] = "0:0" }},
		{name: "media export remains exact", mutate: func(services []any) {
			services[1].(map[string]any)["sharedStorage"].([]any)[0].(map[string]any)["sourceSubpath"] = "Other"
		}},
		{name: "server has no internet grant", mutate: func(services []any) { services[1].(map[string]any)["networks"] = []any{"app", "internet"} }},
		{name: "server insight collector stays disabled", mutate: func(services []any) {
			services[1].(map[string]any)["environment"].([]any)[0].(map[string]any)["value"] = "true"
		}},
		{name: "web port is fixed", mutate: func(services []any) {
			services[1].(map[string]any)["ports"].([]any)[0].(map[string]any)["containerPort"] = float64(4534)
		}},
		{name: "setup health ownership is fixed", mutate: func(services []any) {
			services[0].(map[string]any)["healthCheck"].(map[string]any)["command"] = []any{"true"}
		}},
	}
	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			var value map[string]any
			if err := json.Unmarshal(navidromeRaw, &value); err != nil {
				t.Fatal(err)
			}
			tc.mutate(value["services"].([]any))
			mutated, err := json.Marshal(value)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := manifest.Parse(mutated); err == nil {
				t.Fatal("manifest.Parse() accepted an altered Navidrome privilege boundary")
			}
		})
	}
	if app.AppID != "navidrome" || app.Version != "0.64.2" || app.License != "GPL-3.0" || len(app.Dependencies) != 1 || app.Dependencies[0] != "syncthing-files" || len(app.Services) != 2 {
		t.Fatalf("Navidrome identity, dependency or service count is invalid: %#v", app)
	}
	setup, service := app.Services[0], app.Services[1]
	if setup.Name != "data-setup" || setup.Image != service.Image || setup.User != "0:0" || setup.StartupUser != "" || len(setup.Capabilities) != 1 || setup.Capabilities[0] != "CHOWN" ||
		len(setup.Storage) != 1 || setup.Storage[0].Name != "data" || setup.Storage[0].ContainerPath != "/data" || len(setup.Ports) != 0 ||
		service.Name != "navidrome" || service.Image != "ghcr.io/navidrome/navidrome@sha256:38dc2727bfcfd5ede290f8ada114fc90368146f265ae4701ddddbcbe2a44ee52" || service.User != "1000:1000" || service.StartupUser != "" || len(service.Capabilities) != 0 ||
		len(service.Storage) != 1 || service.Storage[0].Name != "data" || service.Storage[0].ContainerPath != "/data" || len(service.SharedStorage) != 1 || len(service.DependsOn) != 1 || service.DependsOn[0].Service != "data-setup" || service.DependsOn[0].Condition != "service_healthy" {
		t.Fatalf("Navidrome image, privilege drop or storage declaration is invalid: %#v", service)
	}
	shared := service.SharedStorage[0]
	if shared != (manifest.SharedStorageMount{Name: "media", ContainerPath: "/music", SourceApp: "syncthing-files", SourceExport: "media", SourceVolume: "data", SourceSubpath: "Sync"}) {
		t.Fatalf("Navidrome shared-storage boundary = %#v", shared)
	}
	if len(service.Ports) != 1 || service.Ports[0].ContainerPort != 4533 || service.Ports[0].HostPort != 0 || service.Ports[0].Exposure != "loopback" || !service.Ports[0].Web || len(service.Networks) != 1 || service.Networks[0] != "app" {
		t.Fatalf("Navidrome web/network boundary is invalid: %#v", service)
	}

	composeBytes, err := compose.Build(app, compose.Policy{})
	if err != nil {
		t.Fatalf("build Navidrome Compose project: %v", err)
	}
	var project map[string]any
	if err := json.Unmarshal(composeBytes, &project); err != nil {
		t.Fatal(err)
	}
	volumes := project["volumes"].(map[string]any)
	if len(volumes) != 2 || volumes["data_data"].(map[string]any)["name"] != "homeos_navidrome_data" {
		t.Fatalf("Navidrome managed/external volume set = %#v", volumes)
	}
	external := volumes["shared_media"].(map[string]any)
	if external["name"] != "homeos_syncthing-files_data" || external["external"] != true {
		t.Fatalf("Navidrome source media volume = %#v", external)
	}
	services := project["services"].(map[string]any)
	container := services["navidrome"].(map[string]any)
	setupContainer := services["data-setup"].(map[string]any)
	if container["user"] != "1000:1000" || container["read_only"] != true || len(container["cap_drop"].([]any)) != 1 || container["cap_drop"].([]any)[0] != "ALL" ||
		container["cap_add"] != nil || len(container["expose"].([]any)) != 1 || container["expose"].([]any)[0] != "4533/tcp" {
		t.Fatalf("Navidrome Compose restrictions or gateway-only port are invalid: %#v", container)
	}
	if _, exists := container["ports"]; exists {
		t.Fatalf("Navidrome unexpectedly publishes a host port: %#v", container["ports"])
	}
	if setupContainer["user"] != "0:0" || setupContainer["read_only"] != true || len(setupContainer["cap_add"].([]any)) != 1 || setupContainer["cap_add"].([]any)[0] != "CHOWN" || setupContainer["expose"] != nil {
		t.Fatalf("Navidrome volume owner setup is not isolated to CHOWN: %#v", setupContainer)
	}
	mounts := container["volumes"].([]any)
	if len(mounts) != 2 {
		t.Fatalf("Navidrome Compose mounts = %#v", mounts)
	}
	mediaMount := mounts[1].(map[string]any)
	if mediaMount["source"] != "shared_media" || mediaMount["target"] != "/music" || mediaMount["read_only"] != true || mediaMount["volume"].(map[string]any)["subpath"] != "Sync" {
		t.Fatalf("Navidrome music library is not an exact read-only subpath: %#v", mediaMount)
	}
}

func TestHomeboxManifestUsesRootlessPrivateSecretAndManagedData(t *testing.T) {
	data, err := os.ReadFile("manifests/homebox.json")
	if err != nil {
		t.Fatal(err)
	}
	app, err := manifest.Parse(data)
	if err != nil {
		t.Fatalf("parse Homebox manifest: %v", err)
	}
	if app.AppID != "homebox" || app.Version != "0.27.1" || app.License != "AGPL-3.0-only" || len(app.Dependencies) != 0 || len(app.Services) != 1 {
		t.Fatalf("Homebox identity, source metadata, or service count is invalid: %#v", app)
	}
	service := app.Services[0]
	if service.Image != "ghcr.io/sysadminsmedia/homebox@sha256:6bb4472e91d3084d292ce654772e26df765d01aa0d38aa7077a7bb07b7d44ac7" ||
		service.User != "65532:65532" ||
		len(service.Secrets) != 1 || service.Secrets[0] != "api-key-pepper" ||
		len(service.Storage) != 1 || service.Storage[0].Name != "data" || service.Storage[0].ContainerPath != "/data" ||
		len(service.Networks) != 1 || service.Networks[0] != "app" || len(service.Ports) != 1 ||
		service.Ports[0].ContainerPort != 7745 || service.Ports[0].HostPort != 0 || service.Ports[0].Exposure != "loopback" || !service.Ports[0].Web {
		t.Fatalf("Homebox runtime boundary is invalid: %#v", service)
	}
	if len(service.Environment) != 1 || service.Environment[0].Name != "HBOX_OPTIONS_ALLOW_ANALYTICS" || service.Environment[0].Value != "false" {
		t.Fatalf("Homebox public environment settings = %#v", service.Environment)
	}
	if service.HealthCheck == nil || len(service.HealthCheck.Command) == 0 || service.HealthCheck.Command[len(service.HealthCheck.Command)-1] != "http://localhost:7745/api/v1/status" {
		t.Fatalf("Homebox health check = %#v", service.HealthCheck)
	}

	secretRoot := t.TempDir()
	secretDir := filepath.Join(secretRoot, app.AppID)
	if err := os.Mkdir(secretDir, 0o700); err != nil {
		t.Fatal(err)
	}
	secretPath := filepath.Join(secretDir, "api-key-pepper")
	const secretValue = "must-not-appear-in-compose-or-manifest-0123456789"
	if err := os.WriteFile(secretPath, []byte(secretValue), 0o444); err != nil {
		t.Fatal(err)
	}
	composeBytes, err := compose.Build(app, compose.Policy{SecretRoot: secretRoot, HostArchitecture: "amd64"})
	if err != nil {
		t.Fatalf("build Homebox Compose project: %v", err)
	}
	if strings.Contains(string(composeBytes), secretValue) {
		t.Fatal("Homebox secret value appeared in generated Compose config")
	}
	var project map[string]any
	if err := json.Unmarshal(composeBytes, &project); err != nil {
		t.Fatal(err)
	}
	volumes := project["volumes"].(map[string]any)
	if volumes["data_data"].(map[string]any)["name"] != "homeos_homebox_data" {
		t.Fatalf("Homebox managed data volume = %#v", volumes)
	}
	network := project["networks"].(map[string]any)["private"].(map[string]any)
	if network["internal"] != true {
		t.Fatalf("Homebox app network can reach outside the app boundary: %#v", network)
	}
	homeboxService := project["services"].(map[string]any)["homebox"].(map[string]any)
	if homeboxService["read_only"] != true || homeboxService["cap_drop"].([]any)[0] != "ALL" {
		t.Fatalf("Homebox lost default container restrictions: %#v", homeboxService)
	}
	if _, exists := homeboxService["ports"]; exists {
		t.Fatalf("gateway-only Homebox port was published on the host: %#v", homeboxService["ports"])
	}
	if len(homeboxService["expose"].([]any)) != 1 || homeboxService["expose"].([]any)[0] != "7745/tcp" {
		t.Fatalf("Homebox internal web port = %#v", homeboxService["expose"])
	}
	secretMounts := homeboxService["secrets"].([]any)
	if len(secretMounts) != 1 || secretMounts[0].(map[string]any)["source"] != "api-key-pepper" || secretMounts[0].(map[string]any)["target"] != "/run/secrets/api-key-pepper" {
		t.Fatalf("Homebox secret mount = %#v", secretMounts)
	}
	environment := homeboxService["environment"].(map[string]any)
	if _, exists := environment["HBOX_AUTH_API_KEY_PEPPER"]; exists || !strings.Contains(string(composeBytes), "/app/api /data/config.yml") {
		t.Fatal("Homebox pepper was placed in public Compose environment or its fixed entrypoint is missing")
	}
}

func TestActualBudgetManifestWaitsForUpstreamHealth(t *testing.T) {
	data, err := os.ReadFile("manifests/actual-budget.json")
	if err != nil {
		t.Fatal(err)
	}
	app, err := manifest.Parse(data)
	if err != nil {
		t.Fatalf("parse Actual Budget manifest: %v", err)
	}
	if app.AppID != "actual-budget" || app.Version != "26.11.0" || len(app.Services) != 1 {
		t.Fatalf("Actual Budget identity or service count is invalid: %#v", app)
	}
	service := app.Services[0]
	if service.Image != "actualbudget/actual-server@sha256:06cf186569cf58d93e12659ff1a517b65b5b0ebee7050a3991d4bd8a1d398da6" ||
		service.User != "1001:1001" || service.HealthCheck == nil ||
		len(service.HealthCheck.Command) != 2 || service.HealthCheck.Command[0] != "node" || service.HealthCheck.Command[1] != "src/scripts/health-check.js" {
		t.Fatalf("Actual Budget image/user/health contract is invalid: %#v", service)
	}
	if len(service.Storage) != 1 || service.Storage[0].Name != "data" || service.Storage[0].ContainerPath != "/data" || len(service.Ports) != 1 ||
		service.Ports[0].ContainerPort != 5006 || service.Ports[0].HostPort != 0 || !service.Ports[0].Web {
		t.Fatalf("Actual Budget data/port contract is invalid: %#v", service)
	}
	composeBytes, err := compose.Build(app, compose.Policy{HostArchitecture: "amd64"})
	if err != nil {
		t.Fatalf("build Actual Budget Compose project: %v", err)
	}
	var project map[string]any
	if err := json.Unmarshal(composeBytes, &project); err != nil {
		t.Fatal(err)
	}
	actualService := project["services"].(map[string]any)["actual"].(map[string]any)
	health := actualService["healthcheck"].(map[string]any)
	command := health["test"].([]any)
	if len(command) != 3 || command[0] != "CMD" || command[1] != "node" || command[2] != "src/scripts/health-check.js" {
		t.Fatalf("Actual Budget Compose health check = %#v", health)
	}
}

func TestMemosManifestPinsCurrentReleaseAndWaitsForHealth(t *testing.T) {
	data, err := os.ReadFile("manifests/memos.json")
	if err != nil {
		t.Fatal(err)
	}
	app, err := manifest.Parse(data)
	if err != nil {
		t.Fatalf("parse Memos manifest: %v", err)
	}
	if app.AppID != "memos" || app.Version != "26.11.1" || len(app.Architectures) != 2 || len(app.Services) != 1 {
		t.Fatalf("Memos version, architecture, or service contract is invalid: %#v", app)
	}
	service := app.Services[0]
	if service.Image != "ghcr.io/usememos/memos@sha256:5dcd6e6b973a55b964f2fe2ccdaa33319463ab448a23404ebb5d2acbd19299ba" || service.User != "10001:10001" ||
		service.HealthCheck == nil || len(service.HealthCheck.Command) != 6 || service.HealthCheck.Command[0] != "wget" || service.HealthCheck.Command[5] != "http://localhost:5230/healthz" {
		t.Fatalf("Memos pinned image, user, or health check is invalid: %#v", service)
	}
	if len(service.Storage) != 1 || service.Storage[0].Name != "data" || service.Storage[0].ContainerPath != "/var/opt/memos" || len(service.Ports) != 1 ||
		service.Ports[0].ContainerPort != 5230 || service.Ports[0].HostPort != 0 || !service.Ports[0].Web {
		t.Fatalf("Memos data/port contract is invalid: %#v", service)
	}
	composeBytes, err := compose.Build(app, compose.Policy{HostArchitecture: "amd64"})
	if err != nil {
		t.Fatalf("build Memos Compose project: %v", err)
	}
	var project map[string]any
	if err := json.Unmarshal(composeBytes, &project); err != nil {
		t.Fatal(err)
	}
	memosService := project["services"].(map[string]any)["memos"].(map[string]any)
	health := memosService["healthcheck"].(map[string]any)
	command := health["test"].([]any)
	if len(command) != 7 || command[0] != "CMD" || command[1] != "wget" || command[6] != "http://localhost:5230/healthz" {
		t.Fatalf("Memos Compose health check = %#v", health)
	}
}

func TestUptimeKumaManifestPinsRootlessCurrentReleaseAndHealth(t *testing.T) {
	data, err := os.ReadFile("manifests/uptime-kuma.json")
	if err != nil {
		t.Fatal(err)
	}
	app, err := manifest.Parse(data)
	if err != nil {
		t.Fatalf("parse Uptime Kuma manifest: %v", err)
	}
	if app.AppID != "uptime-kuma" || app.Version != "2.5.11" || app.License != "MIT" || len(app.Architectures) != 2 || len(app.Services) != 1 {
		t.Fatalf("Uptime Kuma identity, release, architecture, or service count is invalid: %#v", app)
	}
	service := app.Services[0]
	if service.Image != "louislam/uptime-kuma@sha256:d213a1d2b6a7d7c00afbcb936b53f585afea3e1620432b3a161b68bfffa13dac" || service.User != "1000:1000" ||
		service.HealthCheck == nil || len(service.HealthCheck.Command) != 1 || service.HealthCheck.Command[0] != "extra/healthcheck" ||
		service.HealthCheck.IntervalSec != 60 || service.HealthCheck.TimeoutSec != 30 || service.HealthCheck.Retries != 5 || service.HealthCheck.StartPeriodSec != 180 {
		t.Fatalf("Uptime Kuma image/user/upstream health contract is invalid: %#v", service)
	}
	if len(service.Storage) != 1 || service.Storage[0].Name != "data" || service.Storage[0].ContainerPath != "/app/data" ||
		len(service.Ports) != 1 || service.Ports[0].ContainerPort != 3001 || service.Ports[0].HostPort != 0 || service.Ports[0].Exposure != "loopback" || !service.Ports[0].Web ||
		len(service.Networks) != 2 || service.Networks[0] != "app" || service.Networks[1] != "internet" {
		t.Fatalf("Uptime Kuma managed data, private web port, or monitor egress contract is invalid: %#v", service)
	}
	composeBytes, err := compose.Build(app, compose.Policy{HostArchitecture: "amd64"})
	if err != nil {
		t.Fatalf("build Uptime Kuma Compose project: %v", err)
	}
	var project map[string]any
	if err := json.Unmarshal(composeBytes, &project); err != nil {
		t.Fatal(err)
	}
	uptimeService := project["services"].(map[string]any)["uptime-kuma"].(map[string]any)
	if uptimeService["user"] != "1000:1000" || uptimeService["read_only"] != true || uptimeService["cap_drop"].([]any)[0] != "ALL" {
		t.Fatalf("Uptime Kuma lost its rootless HomeOS runtime restrictions: %#v", uptimeService)
	}
	health := uptimeService["healthcheck"].(map[string]any)
	command := health["test"].([]any)
	if len(command) != 2 || command[0] != "CMD" || command[1] != "extra/healthcheck" || health["interval"] != "60s" || health["timeout"] != "30s" || health["retries"] != float64(5) || health["start_period"] != "180s" {
		t.Fatalf("Uptime Kuma Compose health check = %#v", health)
	}
	if _, exists := uptimeService["ports"]; exists {
		t.Fatalf("gateway-only Uptime Kuma port was published on the host: %#v", uptimeService["ports"])
	}
	if len(uptimeService["expose"].([]any)) != 1 || uptimeService["expose"].([]any)[0] != "3001/tcp" {
		t.Fatalf("Uptime Kuma internal web port = %#v", uptimeService["expose"])
	}
}

func TestMealieManifestPinsSecurityFixedReleaseAndDropsStartupPrivileges(t *testing.T) {
	data, err := os.ReadFile("manifests/mealie.json")
	if err != nil {
		t.Fatal(err)
	}
	app, err := manifest.Parse(data)
	if err != nil {
		t.Fatalf("parse Mealie manifest: %v", err)
	}
	if app.AppID != "mealie" || app.Version != "3.31.0" || app.License != "AGPL-3.0-or-later" || len(app.Architectures) != 2 || len(app.Services) != 1 {
		t.Fatalf("Mealie identity, release, license, architecture, or service count is invalid: %#v", app)
	}
	service := app.Services[0]
	const entrypoint = "cd /app && . /opt/mealie/bin/activate && chown 911:911 /app/data && exec setpriv --reuid=911 --regid=911 --clear-groups --inh-caps=-all --ambient-caps=-all -- mealie"
	if service.Image != "ghcr.io/mealie-recipes/mealie@sha256:97e21ac96e9a8d1ee15aaf558ba3f14998936b9d6f334e40ebb4c6c2127dc12f" ||
		service.User != "911:911" || service.StartupUser != "0:0" || len(service.Entrypoint) != 3 || service.Entrypoint[0] != "/bin/bash" || service.Entrypoint[1] != "-ec" || service.Entrypoint[2] != entrypoint ||
		len(service.Capabilities) != 3 || service.Capabilities[0] != "CHOWN" || service.Capabilities[1] != "SETGID" || service.Capabilities[2] != "SETUID" {
		t.Fatalf("Mealie image, non-root entrypoint, or capability policy is invalid: %#v", service)
	}
	if len(service.Storage) != 1 || service.Storage[0].Name != "data" || service.Storage[0].ContainerPath != "/app/data" ||
		len(service.Ports) != 1 || service.Ports[0].ContainerPort != 9000 || service.Ports[0].HostPort != 0 || service.Ports[0].Exposure != "loopback" || !service.Ports[0].Web ||
		len(service.Networks) != 2 || service.Networks[0] != "app" || service.Networks[1] != "internet" || service.HealthCheck == nil {
		t.Fatalf("Mealie managed data, private port, network, or health contract is invalid: %#v", service)
	}
	if len(service.HealthCheck.Command) != 8 || service.HealthCheck.Command[0] != "setpriv" || service.HealthCheck.Command[1] != "--reuid=911" || service.HealthCheck.Command[2] != "--regid=911" || service.HealthCheck.Command[3] != "--clear-groups" || service.HealthCheck.Command[4] != "--inh-caps=-all" || service.HealthCheck.Command[5] != "--ambient-caps=-all" || service.HealthCheck.Command[6] != "--" || service.HealthCheck.Command[7] != "/app/healthcheck.sh" ||
		service.HealthCheck.IntervalSec != 30 || service.HealthCheck.TimeoutSec != 10 || service.HealthCheck.Retries != 3 || service.HealthCheck.StartPeriodSec != 120 {
		t.Fatalf("Mealie upstream health script is not run under the app identity: %#v", service.HealthCheck)
	}
	composeBytes, err := compose.Build(app, compose.Policy{HostArchitecture: "amd64"})
	if err != nil {
		t.Fatalf("build Mealie Compose project: %v", err)
	}
	var project map[string]any
	if err := json.Unmarshal(composeBytes, &project); err != nil {
		t.Fatal(err)
	}
	mealieService := project["services"].(map[string]any)["mealie"].(map[string]any)
	if mealieService["user"] != "0:0" || mealieService["read_only"] != true || mealieService["security_opt"].([]any)[0] != "no-new-privileges:true" {
		t.Fatalf("Mealie lost its constrained startup identity, read-only root, or no-new-privileges: %#v", mealieService)
	}
	capabilities := mealieService["cap_add"].([]any)
	if len(capabilities) != 3 || capabilities[0] != "CHOWN" || capabilities[1] != "SETGID" || capabilities[2] != "SETUID" {
		t.Fatalf("Mealie startup capabilities are not the exact allowlist: %#v", capabilities)
	}
	health := mealieService["healthcheck"].(map[string]any)
	command := health["test"].([]any)
	if len(command) != 9 || command[0] != "CMD" || command[1] != "setpriv" || command[2] != "--reuid=911" || command[3] != "--regid=911" || command[4] != "--clear-groups" || command[5] != "--inh-caps=-all" || command[6] != "--ambient-caps=-all" || command[7] != "--" || command[8] != "/app/healthcheck.sh" {
		t.Fatalf("Mealie Compose health check is invalid: %#v", health)
	}
	if _, exists := mealieService["ports"]; exists || len(mealieService["expose"].([]any)) != 1 || mealieService["expose"].([]any)[0] != "9000/tcp" {
		t.Fatalf("Mealie gateway-only port is published on the host or missing from app network: %#v", mealieService)
	}
}

func TestFreshRSSManifestUsesFixedStartupAndRefreshBoundaries(t *testing.T) {
	data, err := os.ReadFile("manifests/freshrss.json")
	if err != nil {
		t.Fatal(err)
	}
	app, err := manifest.Parse(data)
	if err != nil {
		t.Fatalf("parse FreshRSS manifest: %v", err)
	}
	if app.AppID != "freshrss" || app.Version != "1.30.4" || app.License != "AGPL-3.0" || len(app.Architectures) != 2 || len(app.Services) != 2 {
		t.Fatalf("FreshRSS identity, license, architecture, or service count is invalid: %#v", app)
	}
	if len(app.DataDeclarations) != 2 {
		t.Fatalf("FreshRSS must declare its feed-content and account-settings data classes: %#v", app.DataDeclarations)
	}
	feedData, accountData := app.DataDeclarations[0], app.DataDeclarations[1]
	if feedData.ID != "feed-content" || feedData.Class != "content" || feedData.Sensitivity != "sensitive" || feedData.Retention != "owner-configurable" || feedData.Export != "manual" || feedData.Deletion != "manual" ||
		len(feedData.Locations) != 2 || feedData.Locations[0] != (manifest.DataLocation{Kind: "managed-volume", Service: "freshrss", Volume: "data"}) || feedData.Locations[1] != (manifest.DataLocation{Kind: "managed-volume", Service: "refresh", Volume: "data"}) {
		t.Fatalf("FreshRSS feed-content declaration is not bound to both declared data-volume consumers: %#v", feedData)
	}
	if accountData.ID != "account-settings" || accountData.Class != "account" || accountData.Sensitivity != "secret" || accountData.Retention != "unspecified" || accountData.Export != "manual" || accountData.Deletion != "manual" ||
		len(accountData.Locations) != 1 || accountData.Locations[0] != (manifest.DataLocation{Kind: "managed-volume", Service: "freshrss", Volume: "data"}) {
		t.Fatalf("FreshRSS account-settings declaration is not bound to its declared data volume: %#v", accountData)
	}
	web, refresh := app.Services[0], app.Services[1]
	if web.Name != "freshrss" || web.Image != "ghcr.io/freshrss/freshrss@sha256:af44385229541bee24aa9148d0ff8f3b40e095373c63a2c0f74e09a27d3c59df" ||
		web.User != "33:33" || web.StartupUser != "0:0" || len(web.Entrypoint) != 3 || web.Entrypoint[0] != "/bin/bash" || web.Entrypoint[1] != "-ec" ||
		!strings.Contains(web.Entrypoint[2], "chown 33:33 /data") || !strings.Contains(web.Entrypoint[2], "--ambient-caps=+net_bind_service") || !strings.Contains(web.Entrypoint[2], "exec apache2 -D FOREGROUND") ||
		len(web.Capabilities) != 4 || web.Capabilities[0] != "CHOWN" || web.Capabilities[1] != "SETGID" || web.Capabilities[2] != "SETUID" || web.Capabilities[3] != "NET_BIND_SERVICE" {
		t.Fatalf("FreshRSS image or fixed startup contract is invalid: %#v", web)
	}
	if len(web.Storage) != 1 || web.Storage[0].Name != "data" || web.Storage[0].ContainerPath != "/data" ||
		len(web.Ports) != 1 || web.Ports[0].ContainerPort != 80 || web.Ports[0].HostPort != 0 || web.Ports[0].Exposure != "loopback" || !web.Ports[0].Web ||
		len(web.Networks) != 2 || web.Networks[0] != "app" || web.Networks[1] != "internet" || web.HealthCheck == nil {
		t.Fatalf("FreshRSS data, web port, network, or health contract is invalid: %#v", web)
	}
	if refresh.Name != "refresh" || refresh.Image != web.Image || refresh.User != "33:33" || refresh.StartupUser != "" || len(refresh.Capabilities) != 0 ||
		len(refresh.Storage) != 1 || refresh.Storage[0].Name != "data" || refresh.Storage[0].ContainerPath != "/data" ||
		len(refresh.Environment) != 1 || refresh.Environment[0].Name != "DATA_PATH" || refresh.Environment[0].Value != "/data" ||
		len(refresh.DependsOn) != 1 || refresh.DependsOn[0].Service != "freshrss" || refresh.DependsOn[0].Condition != "service_healthy" ||
		len(refresh.Command) != 1 || !strings.Contains(refresh.Command[0], "sleep 1800") || !strings.Contains(refresh.Command[0], "actualize_script.php") || refresh.HealthCheck == nil {
		t.Fatalf("FreshRSS refresh-worker boundary is invalid: %#v", refresh)
	}
	projectBytes, err := compose.Build(app, compose.Policy{HostArchitecture: "amd64"})
	if err != nil {
		t.Fatalf("build FreshRSS Compose project: %v", err)
	}
	var project map[string]any
	if err := json.Unmarshal(projectBytes, &project); err != nil {
		t.Fatal(err)
	}
	services := project["services"].(map[string]any)
	webCompose := services["freshrss"].(map[string]any)
	refreshCompose := services["refresh"].(map[string]any)
	_, webHasHostPorts := webCompose["ports"]
	_, refreshHasAddedCapabilities := refreshCompose["cap_add"]
	if webCompose["user"] != "0:0" || webCompose["read_only"] != true || webCompose["security_opt"].([]any)[0] != "no-new-privileges:true" ||
		len(webCompose["cap_add"].([]any)) != 4 || webHasHostPorts || len(webCompose["expose"].([]any)) != 1 || webCompose["expose"].([]any)[0] != "80/tcp" {
		t.Fatalf("FreshRSS web service lost its constrained runtime: %#v", webCompose)
	}
	if refreshCompose["user"] != "33:33" || refreshHasAddedCapabilities || refreshCompose["read_only"] != true {
		t.Fatalf("FreshRSS refresh worker is not rootless and read-only: %#v", refreshCompose)
	}
	refreshEnvironment := refreshCompose["environment"].(map[string]any)
	if refreshEnvironment["DATA_PATH"] != "/data" {
		t.Fatalf("FreshRSS refresh worker does not use the managed data volume: %#v", refreshEnvironment)
	}
	webVolumes := webCompose["volumes"].([]any)
	refreshVolumes := refreshCompose["volumes"].([]any)
	if len(webVolumes) != 1 || len(refreshVolumes) != 1 || webVolumes[0] != refreshVolumes[0] {
		t.Fatalf("FreshRSS services do not share the same declared data volume: web=%#v refresh=%#v", webVolumes, refreshVolumes)
	}
}
