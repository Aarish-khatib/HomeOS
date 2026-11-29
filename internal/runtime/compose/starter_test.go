package compose

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"homeos/internal/manifest"
)

func TestSyncthingStarterManifest(t *testing.T) {
	path := filepath.Join("..", "..", "..", "catalog", "starter", "manifests", "syncthing.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read starter manifest: %v", err)
	}
	app, err := manifest.Parse(raw)
	if err != nil {
		t.Fatalf("parse starter manifest: %v", err)
	}
	if app.AppID != "syncthing" || app.Version != "2.1.7" || len(app.Services) != 1 {
		t.Fatalf("unexpected Syncthing manifest identity: %#v", app)
	}
	service := app.Services[0]
	if service.Image != "syncthing/syncthing@sha256:2b71da7c0d0a91a6ae5285ad079226fecc0a365d08b27720e1f7037b018f7546" {
		t.Fatalf("Syncthing image is not pinned to the expected multi-architecture digest: %q", service.Image)
	}
	if len(service.Capabilities) != 4 || service.Capabilities[0] != "CHOWN" || service.Capabilities[1] != "KILL" || service.Capabilities[2] != "SETGID" || service.Capabilities[3] != "SETUID" {
		t.Fatalf("Syncthing startup capabilities = %#v", service.Capabilities)
	}
	if len(service.Storage) != 1 || service.Storage[0] != (manifest.StorageMount{Name: "data", ContainerPath: "/var/syncthing"}) {
		t.Fatalf("Syncthing storage = %#v", service.Storage)
	}
	if len(service.Ports) != 3 || service.Ports[0] != (manifest.Port{ContainerPort: 8384, Protocol: "tcp", Exposure: "loopback", Web: true}) ||
		service.Ports[1] != (manifest.Port{ContainerPort: 22000, HostPort: 22000, Protocol: "tcp", Exposure: "lan"}) ||
		service.Ports[2] != (manifest.Port{ContainerPort: 22000, HostPort: 22000, Protocol: "udp", Exposure: "lan"}) {
		t.Fatalf("Syncthing port declarations = %#v", service.Ports)
	}
	if service.HealthCheck == nil || len(service.HealthCheck.Command) == 0 || service.HealthCheck.Command[0] != "curl" {
		t.Fatalf("Syncthing health check is missing or invalid: %#v", service.HealthCheck)
	}

	data, err := Build(app, Policy{LANBindAddress: "192.168.1.20"})
	if err != nil {
		t.Fatalf("build Syncthing Compose project: %v", err)
	}
	var project map[string]any
	if err := json.Unmarshal(data, &project); err != nil {
		t.Fatalf("generated Compose is not JSON: %v", err)
	}
	services := project["services"].(map[string]any)
	composeService := services["syncthing"].(map[string]any)
	if got := composeService["ports"].([]any); len(got) != 2 || got[0] != "192.168.1.20:22000:22000/tcp" || got[1] != "192.168.1.20:22000:22000/udp" {
		t.Fatalf("generated Syncthing host ports = %#v", got)
	}
	if got := composeService["expose"].([]any); len(got) != 1 || got[0] != "8384/tcp" {
		t.Fatalf("generated Syncthing GUI private port = %#v", got)
	}
	if got := composeService["cap_add"].([]any); len(got) != 4 || got[0] != "CHOWN" || got[1] != "KILL" || got[2] != "SETGID" || got[3] != "SETUID" {
		t.Fatalf("generated Syncthing cap_add = %#v", got)
	}
	if got := composeService["cap_drop"].([]any); len(got) != 1 || got[0] != "ALL" || composeService["read_only"] != true {
		t.Fatalf("Syncthing Compose safety settings are incomplete: %#v", composeService)
	}
	if got := composeService["security_opt"].([]any); len(got) != 1 || got[0] != "no-new-privileges:true" {
		t.Fatalf("Syncthing Compose security_opt = %#v", got)
	}
	volumes := project["volumes"].(map[string]any)
	if volumes["data_data"].(map[string]any)["name"] != "homeos_syncthing_data" {
		t.Fatalf("Syncthing data volume is not HomeOS-managed: %#v", volumes)
	}
}

func TestCalendarRadicaleComposeKeepsServicePrivateAndHardened(t *testing.T) {
	path := filepath.Join("..", "..", "..", "catalog", "starter", "manifests", "calendar.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read calendar starter manifest: %v", err)
	}
	app, err := manifest.Parse(raw)
	if err != nil {
		t.Fatalf("parse calendar starter manifest: %v", err)
	}
	if app.AppID != "calendar" || len(app.Services) != 1 {
		t.Fatalf("unexpected calendar manifest identity: %#v", app)
	}
	service := app.Services[0]
	if service.Name != "radicale" || service.User != "1000:1000" || len(service.Ports) != 1 ||
		service.Ports[0] != (manifest.Port{ContainerPort: 5232, Protocol: "tcp", Exposure: "loopback", Web: true}) ||
		len(service.Networks) != 1 || service.Networks[0] != "app" || len(service.Storage) != 1 ||
		service.Storage[0] != (manifest.StorageMount{Name: "calendar-data", ContainerPath: "/var/lib/radicale"}) {
		t.Fatalf("calendar candidate must use one private endpoint and one managed data volume: %#v", service)
	}

	data, err := Build(app, Policy{HostArchitecture: "amd64"})
	if err != nil {
		t.Fatalf("build calendar Compose project: %v", err)
	}
	var project map[string]any
	if err := json.Unmarshal(data, &project); err != nil {
		t.Fatalf("generated calendar Compose is not JSON: %v", err)
	}
	services := project["services"].(map[string]any)
	radicale := services["radicale"].(map[string]any)
	if _, exists := radicale["ports"]; exists {
		t.Fatalf("Radicale must not publish a host port: %#v", radicale["ports"])
	}
	if got := radicale["expose"].([]any); len(got) != 1 || got[0] != "5232/tcp" {
		t.Fatalf("Radicale private endpoint = %#v", radicale["expose"])
	}
	if radicale["user"] != "1000:1000" || radicale["read_only"] != true {
		t.Fatalf("Radicale must run as its unprivileged UID with a read-only root: %#v", radicale)
	}
	if got := radicale["cap_drop"].([]any); len(got) != 1 || got[0] != "ALL" {
		t.Fatalf("Radicale capabilities are not dropped: %#v", radicale["cap_drop"])
	}
	if got := radicale["security_opt"].([]any); len(got) != 1 || got[0] != "no-new-privileges:true" {
		t.Fatalf("Radicale security options = %#v", radicale["security_opt"])
	}
	if got := radicale["networks"].([]any); len(got) != 1 || got[0] != "private" {
		t.Fatalf("Radicale network access = %#v", radicale["networks"])
	}
	if got := project["networks"].(map[string]any)["private"].(map[string]any)["internal"]; got != true {
		t.Fatalf("Radicale app network must be internal: %#v", project["networks"])
	}
	if got := radicale["volumes"].([]any); len(got) != 1 || got[0] != "data_calendar-data:/var/lib/radicale" {
		t.Fatalf("Radicale managed data volume = %#v", radicale["volumes"])
	}
}

func TestSyncthingFilesStarterManifest(t *testing.T) {
	path := filepath.Join("..", "..", "..", "catalog", "starter", "manifests", "syncthing-files.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read starter manifest: %v", err)
	}
	app, err := manifest.Parse(raw)
	if err != nil {
		t.Fatalf("parse starter manifest: %v", err)
	}
	if app.AppID != "syncthing-files" || app.Version != "1.0.0" || len(app.Services) != 3 {
		t.Fatalf("unexpected integrated files manifest identity: %#v", app)
	}
	if app.Services[0].Image != "syncthing/syncthing@sha256:2b71da7c0d0a91a6ae5285ad079226fecc0a365d08b27720e1f7037b018f7546" {
		t.Fatalf("Syncthing image is not pinned: %q", app.Services[0].Image)
	}
	if len(app.Services[0].Capabilities) != 4 || app.Services[0].Capabilities[0] != "CHOWN" || app.Services[0].Capabilities[1] != "KILL" || app.Services[0].Capabilities[2] != "SETGID" || app.Services[0].Capabilities[3] != "SETUID" {
		t.Fatalf("Syncthing capabilities = %#v", app.Services[0].Capabilities)
	}
	if len(app.Services[0].Storage) != 1 || app.Services[0].Storage[0] != (manifest.StorageMount{Name: "data", ContainerPath: "/var/syncthing"}) {
		t.Fatalf("Syncthing data volume = %#v", app.Services[0].Storage)
	}
	setup := app.Services[1]
	if setup.Name != "folder-setup" || setup.Image != app.Services[0].Image || setup.User != "1000:1000" || len(setup.Ports) != 0 || len(setup.Capabilities) != 0 ||
		len(setup.Networks) != 1 || setup.Networks[0] != "app" || len(setup.Storage) != 1 || setup.Storage[0] != (manifest.StorageMount{Name: "data", ContainerPath: "/var/syncthing", ReadOnly: true}) ||
		len(setup.DependsOn) != 1 || setup.DependsOn[0] != (manifest.ServiceDependency{Service: "syncthing", Condition: "service_healthy"}) || setup.HealthCheck == nil {
		t.Fatalf("folder setup must be a read-only internal and ordered service: %#v", setup)
	}
	if len(app.Services[2].Storage) != 2 || app.Services[2].Storage[0] != (manifest.StorageMount{Name: "data", ContainerPath: "/srv", Subpath: "Sync"}) ||
		app.Services[2].Storage[1] != (manifest.StorageMount{Name: "filebrowser-state", ContainerPath: "/home/filebrowser/data"}) {
		t.Fatalf("file browser data and private state volumes = %#v", app.Services[2].Storage)
	}
	fileBrowser := app.Services[2]
	if fileBrowser.Image != "gtstef/filebrowser@sha256:de2b4c4d18485ea202ab2cdada5bd25d8f0b8ed071712c8216a67194c31285ae" || !fileBrowser.HomeOSIdentity || len(fileBrowser.ConfigFiles) != 1 {
		t.Fatalf("file browser image, identity opt-in, or config is missing: %#v", fileBrowser)
	}
	config := fileBrowser.ConfigFiles[0]
	for _, expected := range []string{"path: /srv\n", "cacheDir: /home/filebrowser/data/cache", "signup: false", "password:", "enabled: false", "header: X-HomeOS-User", "private: true"} {
		if !strings.Contains(config.Content, expected) {
			t.Fatalf("file browser config lacks %q", expected)
		}
	}
	if len(fileBrowser.Ports) != 1 || fileBrowser.Ports[0] != (manifest.Port{ContainerPort: 80, Protocol: "tcp", Exposure: "loopback", Web: true}) || len(fileBrowser.Networks) != 1 || fileBrowser.Networks[0] != "app" {
		t.Fatalf("file browser must be gateway-only: ports=%#v networks=%#v", fileBrowser.Ports, fileBrowser.Networks)
	}
	if len(fileBrowser.DependsOn) != 1 || fileBrowser.DependsOn[0] != (manifest.ServiceDependency{Service: "folder-setup", Condition: "service_healthy"}) {
		t.Fatalf("file browser startup dependency = %#v", fileBrowser.DependsOn)
	}

	data, err := Build(app, Policy{LANBindAddress: "192.168.1.20"})
	if err != nil {
		t.Fatalf("build integrated files Compose project: %v", err)
	}
	var project map[string]any
	if err := json.Unmarshal(data, &project); err != nil {
		t.Fatalf("generated Compose is not JSON: %v", err)
	}
	services := project["services"].(map[string]any)
	syncthing := services["syncthing"].(map[string]any)
	quantum := services["filebrowser"].(map[string]any)
	if got := syncthing["volumes"].([]any); len(got) != 1 || got[0] != "data_data:/var/syncthing" {
		t.Fatalf("Syncthing volume mounts = %#v", got)
	}
	setupCompose := services["folder-setup"].(map[string]any)
	if got := setupCompose["volumes"].([]any); len(got) != 1 || got[0].(map[string]any)["read_only"] != true || got[0].(map[string]any)["source"] != "data_data" {
		t.Fatalf("folder setup mount is not read-only: %#v", got)
	}
	quantumMounts := quantum["volumes"].([]any)
	if len(quantumMounts) != 2 || quantumMounts[0].(map[string]any)["source"] != "data_data" || quantumMounts[0].(map[string]any)["target"] != "/srv" ||
		quantumMounts[0].(map[string]any)["volume"].(map[string]any)["subpath"] != "Sync" || quantumMounts[1] != "data_filebrowser-state:/home/filebrowser/data" {
		t.Fatalf("file browser volume mounts = %#v", quantumMounts)
	}
	if _, exists := quantum["ports"]; exists {
		t.Fatalf("file browser must not publish a host port: %#v", quantum["ports"])
	}
	if got := quantum["expose"].([]any); len(got) != 1 || got[0] != "80/tcp" {
		t.Fatalf("file browser private exposed ports = %#v", got)
	}
	if got := quantum["networks"].([]any); len(got) != 1 || got[0] != "private" {
		t.Fatalf("file browser networks = %#v", got)
	}
	if _, exists := syncthing["environment"]; exists {
		t.Fatalf("Syncthing must keep its pinned image defaults: %#v", syncthing["environment"])
	}
	if got := setupCompose["depends_on"].(map[string]any)["syncthing"].(map[string]any)["condition"]; got != "service_healthy" {
		t.Fatalf("folder setup does not wait for Syncthing health: %#v", setupCompose["depends_on"])
	}
	if got := quantum["depends_on"].(map[string]any)["folder-setup"].(map[string]any)["condition"]; got != "service_healthy" {
		t.Fatalf("file manager does not wait for folder setup: %#v", quantum["depends_on"])
	}
}
