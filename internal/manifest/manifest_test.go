package manifest

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
)

func TestParseValidManifestAndStableDigest(t *testing.T) {
	raw := mustJSON(t, validManifest())
	parsed, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	digest1, err := parsed.Digest()
	if err != nil {
		t.Fatalf("Digest() error = %v", err)
	}
	digest2, err := parsed.Digest()
	if err != nil {
		t.Fatalf("second Digest() error = %v", err)
	}
	if digest1 != digest2 || !strings.HasPrefix(digest1, "sha256:") {
		t.Fatalf("digest = %q and %q, want stable sha256 digest", digest1, digest2)
	}
	if parsed.AppID != "demo" || len(parsed.Services) != 1 {
		t.Fatalf("parsed manifest has unexpected identity or services: %#v", parsed)
	}
}

func TestParseRejectsUnknownAndPrivilegedFields(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{
			name: "host privilege field",
			mutate: func(value map[string]any) {
				value["privileged"] = true
			},
		},
		{
			name: "host path mount",
			mutate: func(value map[string]any) {
				services := value["services"].([]any)
				services[0].(map[string]any)["hostPath"] = "/"
			},
		},
		{
			name: "mutable image tag",
			mutate: func(value map[string]any) {
				services := value["services"].([]any)
				services[0].(map[string]any)["image"] = "ghcr.io/example/demo:latest"
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			value := validManifest()
			tc.mutate(value)
			if _, err := Parse(mustJSON(t, value)); err == nil {
				t.Fatal("Parse() error = nil, want rejection")
			}
		})
	}
}

func TestParseRejectsUnsafeSourceAndStoragePath(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(map[string]any)
		want   string
	}{
		{
			name: "non HTTPS source",
			mutate: func(value map[string]any) {
				value["source"] = "http://example.com/app"
			},
			want: "source must be an HTTPS URL",
		},
		{
			name: "container system path",
			mutate: func(value map[string]any) {
				services := value["services"].([]any)
				service := services[0].(map[string]any)
				service["storage"] = []any{map[string]any{"name": "config", "containerPath": "/etc"}}
			},
			want: "does not match pattern",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			value := validManifest()
			tc.mutate(value)
			_, err := Parse(mustJSON(t, value))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Parse() error = %v, want containing %q", err, tc.want)
			}
		})
	}
}

func TestParseValidatesVolumeSubpathsAndServiceDependencies(t *testing.T) {
	value := validManifest()
	services := value["services"].([]any)
	web := services[0].(map[string]any)
	web["storage"] = []any{map[string]any{"name": "data", "containerPath": "/srv", "subpath": "Sync/Household", "readOnly": true}}
	value["resources"] = map[string]any{"idleMemoryMiB": 64, "expectedMemoryMiB": 256, "maxMemoryMiB": 512, "expectedDiskMiB": 128, "maxDiskMiB": 1024, "cpuCores": 1.0}
	web["resources"] = map[string]any{"idleMemoryMiB": 64, "expectedMemoryMiB": 128, "maxMemoryMiB": 256, "expectedDiskMiB": 64, "maxDiskMiB": 512, "cpuCores": 0.5}
	worker := map[string]any{
		"name": "worker", "image": "ghcr.io/example/worker@sha256:" + strings.Repeat("b", 64),
		"healthCheck": map[string]any{"command": []any{"/app/health"}, "intervalSeconds": 30, "timeoutSeconds": 3, "retries": 3, "startPeriodSeconds": 5},
		"resources":   map[string]any{"idleMemoryMiB": 64, "expectedMemoryMiB": 128, "maxMemoryMiB": 256, "expectedDiskMiB": 64, "maxDiskMiB": 512, "cpuCores": 0.5},
	}
	web["resources"].(map[string]any)["maxMemoryMiB"] = 256
	web["resources"].(map[string]any)["maxDiskMiB"] = 512
	web["resources"].(map[string]any)["cpuCores"] = 0.5
	web["dependsOn"] = []any{map[string]any{"service": "worker", "condition": "service_healthy"}}
	services = append(services, worker)
	value["services"] = services
	parsed, err := Parse(mustJSON(t, value))
	if err != nil {
		t.Fatalf("Parse() rejected a safe subpath and declared dependency: %v", err)
	}
	if parsed.Services[0].Storage[0].Subpath != "Sync/Household" || !parsed.Services[0].Storage[0].ReadOnly || parsed.Services[0].DependsOn[0].Condition != "service_healthy" {
		t.Fatalf("parsed subpath/dependency = %#v / %#v", parsed.Services[0].Storage, parsed.Services[0].DependsOn)
	}

	for _, subpath := range []string{"/Sync", "", ".", "..", "Sync/../config", "Sync//data", `Sync\\data`, "./Sync"} {
		bad := validManifest()
		bad["services"].([]any)[0].(map[string]any)["storage"] = []any{map[string]any{"name": "data", "containerPath": "/srv", "subpath": subpath}}
		if _, err := Parse(mustJSON(t, bad)); err == nil {
			t.Errorf("Parse() accepted unsafe subpath %q", subpath)
		}
	}

	for name, dependency := range map[string]any{
		"unknown service":   map[string]any{"service": "missing", "condition": "service_started"},
		"self dependency":   map[string]any{"service": "web", "condition": "service_started"},
		"unknown condition": map[string]any{"service": "web", "condition": "service_completed_successfully"},
	} {
		bad := validManifest()
		bad["services"].([]any)[0].(map[string]any)["dependsOn"] = []any{dependency}
		if _, err := Parse(mustJSON(t, bad)); err == nil {
			t.Errorf("Parse() accepted %s", name)
		}
	}

	cycle := validManifest()
	first := cycle["services"].([]any)[0].(map[string]any)
	second := map[string]any{
		"name": "worker", "image": "ghcr.io/example/worker@sha256:" + strings.Repeat("b", 64),
		"resources": map[string]any{"idleMemoryMiB": 64, "expectedMemoryMiB": 128, "maxMemoryMiB": 256, "expectedDiskMiB": 64, "maxDiskMiB": 512, "cpuCores": 0.5},
		"dependsOn": []any{map[string]any{"service": "web", "condition": "service_started"}},
	}
	first["resources"].(map[string]any)["maxMemoryMiB"] = 256
	first["resources"].(map[string]any)["maxDiskMiB"] = 512
	first["resources"].(map[string]any)["cpuCores"] = 0.5
	first["dependsOn"] = []any{map[string]any{"service": "worker", "condition": "service_started"}}
	cycle["services"] = append(cycle["services"].([]any), second)
	cycle["resources"].(map[string]any)["cpuCores"] = 1.0
	if _, err := Parse(mustJSON(t, cycle)); err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Fatalf("Parse() error = %v, want dependency-cycle rejection", err)
	}
}

func TestParseAllowsCommonApplicationDataDirectories(t *testing.T) {
	for _, containerPath := range []string{"/app/data", "/metadata", "/metadata/cache", "/var/opt/memos", "/var/lib/actual"} {
		t.Run(containerPath, func(t *testing.T) {
			value := validManifest()
			services := value["services"].([]any)
			service := services[0].(map[string]any)
			service["storage"] = []any{map[string]any{"name": "data", "containerPath": containerPath}}
			if _, err := Parse(mustJSON(t, value)); err != nil {
				t.Fatalf("Parse(%q) error = %v", containerPath, err)
			}
		})
	}
}

func TestParseDataDeclarationsCompatibilityAndRoundTrip(t *testing.T) {
	legacy, err := Parse(mustJSON(t, validManifest()))
	if err != nil {
		t.Fatalf("legacy manifest without dataDeclarations rejected: %v", err)
	}
	if len(legacy.DataDeclarations) != 0 {
		t.Fatalf("legacy declarations = %#v, want empty", legacy.DataDeclarations)
	}

	value := validManifest()
	service := value["services"].([]any)[0].(map[string]any)
	service["storage"] = []any{map[string]any{"name": "data", "containerPath": "/data"}}
	service["secrets"] = []any{"API_TOKEN.oauth.token"}
	value["dataDeclarations"] = []any{map[string]any{
		"id": "household-data", "class": "content", "description": "Household documents", "purpose": "Store files provided by household members",
		"locations": []any{
			map[string]any{"kind": "managed-volume", "service": "web", "volume": "data"},
			map[string]any{"kind": "app-secret", "service": "web", "secret": "API_TOKEN.oauth.token"},
			map[string]any{"kind": "external-provider", "provider": "Example Storage"},
		},
		"sensitivity": "sensitive", "retention": "service-managed", "export": "manual", "deletion": "unspecified",
		"externalProcessors": []any{"example-processor"},
	}}
	parsed, err := Parse(mustJSON(t, value))
	if err != nil {
		t.Fatalf("Parse() rejected valid declarations: %v", err)
	}
	declaration := parsed.DataDeclarations[0]
	if declaration.ID != "household-data" || declaration.Locations[0].Kind != "managed-volume" || declaration.Locations[0].Volume != "data" || declaration.Locations[1].Secret != "API_TOKEN.oauth.token" || declaration.Locations[2].Provider != "Example Storage" {
		t.Fatalf("declaration failed typed round-trip: %#v", declaration)
	}
}

func TestParseRejectsInvalidDataDeclarations(t *testing.T) {
	base := func() map[string]any {
		value := validManifest()
		service := value["services"].([]any)[0].(map[string]any)
		service["storage"] = []any{map[string]any{"name": "data", "containerPath": "/data"}}
		service["secrets"] = []any{"api-token"}
		value["dataDeclarations"] = []any{map[string]any{
			"id": "household-data", "class": "content", "description": "Household documents", "purpose": "Store household files",
			"locations":   []any{map[string]any{"kind": "managed-volume", "service": "web", "volume": "data"}},
			"sensitivity": "sensitive", "retention": "unspecified", "export": "manual", "deletion": "manual",
		}}
		return value
	}
	mutations := map[string]func(map[string]any){
		"duplicate IDs": func(value map[string]any) {
			declarations := value["dataDeclarations"].([]any)
			declarations = append(declarations, declarations[0])
			value["dataDeclarations"] = declarations
		},
		"unknown class": func(value map[string]any) {
			value["dataDeclarations"].([]any)[0].(map[string]any)["class"] = "filesystem"
		},
		"unknown location kind": func(value map[string]any) {
			value["dataDeclarations"].([]any)[0].(map[string]any)["locations"].([]any)[0].(map[string]any)["kind"] = "host-path"
		},
		"unknown service": func(value map[string]any) {
			value["dataDeclarations"].([]any)[0].(map[string]any)["locations"].([]any)[0].(map[string]any)["service"] = "missing"
		},
		"unknown volume": func(value map[string]any) {
			value["dataDeclarations"].([]any)[0].(map[string]any)["locations"].([]any)[0].(map[string]any)["volume"] = "missing"
		},
		"unknown secret": func(value map[string]any) {
			value["dataDeclarations"].([]any)[0].(map[string]any)["locations"] = []any{map[string]any{"kind": "app-secret", "service": "web", "secret": "missing"}}
		},
		"mismatched fields": func(value map[string]any) {
			value["dataDeclarations"].([]any)[0].(map[string]any)["locations"].([]any)[0].(map[string]any)["provider"] = "outside"
		},
		"host path": func(value map[string]any) {
			value["dataDeclarations"].([]any)[0].(map[string]any)["locations"] = []any{map[string]any{"kind": "external-provider", "provider": "C:/private"}}
		},
		"unknown declaration field": func(value map[string]any) {
			value["dataDeclarations"].([]any)[0].(map[string]any)["secretValue"] = "must-never-appear"
		},
		"control character": func(value map[string]any) {
			value["dataDeclarations"].([]any)[0].(map[string]any)["purpose"] = "bad\ntext"
		},
		"path-like description": func(value map[string]any) {
			value["dataDeclarations"].([]any)[0].(map[string]any)["description"] = "stored under /var/lib/app"
		},
		"oversized description": func(value map[string]any) {
			value["dataDeclarations"].([]any)[0].(map[string]any)["description"] = strings.Repeat("x", 513)
		},
		"too many locations": func(value map[string]any) {
			value["dataDeclarations"].([]any)[0].(map[string]any)["locations"] = make([]any, 9)
		},
		"too many processors": func(value map[string]any) {
			processors := make([]any, 9)
			for index := range processors {
				processors[index] = "processor " + strconv.Itoa(index)
			}
			value["dataDeclarations"].([]any)[0].(map[string]any)["externalProcessors"] = processors
		},
		"too many declarations": func(value map[string]any) {
			values := make([]any, 33)
			for i := range values {
				item := map[string]any{}
				for k, v := range value["dataDeclarations"].([]any)[0].(map[string]any) {
					item[k] = v
				}
				item["id"] = "dataset-" + strconv.Itoa(i)
				values[i] = item
			}
			value["dataDeclarations"] = values
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			value := base()
			mutate(value)
			if _, err := Parse(mustJSON(t, value)); err == nil {
				t.Fatal("Parse() accepted invalid data declaration")
			}
		})
	}
}

func TestVolumeExportAndSharedStorageValidation(t *testing.T) {
	sourceValue := validManifest()
	sourceValue["volumeExports"] = []any{map[string]any{"name": "media", "volume": "library", "subpath": "Movies"}}
	sourceValue["services"].([]any)[0].(map[string]any)["storage"] = []any{map[string]any{"name": "library", "containerPath": "/data"}}
	source, err := Parse(mustJSON(t, sourceValue))
	if err != nil {
		t.Fatalf("parse source with volume export: %v", err)
	}

	consumerValue := validManifest()
	consumerValue["appId"] = "media-server"
	consumerValue["dependencies"] = []any{"demo"}
	consumerValue["services"].([]any)[0].(map[string]any)["sharedStorage"] = []any{map[string]any{
		"name": "movies", "containerPath": "/data/movies", "sourceApp": "demo", "sourceExport": "media",
		"sourceVolume": "library", "sourceSubpath": "Movies",
	}}
	consumer, err := Parse(mustJSON(t, consumerValue))
	if err != nil {
		t.Fatalf("parse dependent shared-storage consumer: %v", err)
	}
	if err := ValidateVolumeShareClosure([]Manifest{source, consumer}); err != nil {
		t.Fatalf("validate exact source export closure: %v", err)
	}

	consumer.Services[0].SharedStorage[0].SourceSubpath = "Other"
	if err := ValidateVolumeShareClosure([]Manifest{source, consumer}); err == nil {
		t.Fatal("closure accepted a consumer subpath different from its source export")
	}
	if err := ValidateVolumeShareClosure([]Manifest{consumer}); err == nil {
		t.Fatal("closure accepted a missing source package")
	}

	invalidSourceCases := []struct {
		name    string
		volume  string
		subpath string
	}{
		{name: "undeclared volume", volume: "missing", subpath: "Movies"},
		{name: "volume root", volume: "library", subpath: ""},
		{name: "traversal", volume: "library", subpath: "Movies/../private"},
		{name: "absolute", volume: "library", subpath: "/Movies"},
	}
	for _, tc := range invalidSourceCases {
		t.Run(tc.name, func(t *testing.T) {
			value := validManifest()
			value["volumeExports"] = []any{map[string]any{"name": "media", "volume": tc.volume, "subpath": tc.subpath}}
			value["services"].([]any)[0].(map[string]any)["storage"] = []any{map[string]any{"name": "library", "containerPath": "/data"}}
			if _, err := Parse(mustJSON(t, value)); err == nil {
				t.Fatal("Parse() accepted an invalid volume export")
			}
		})
	}

	missingDependency := validManifest()
	missingDependency["appId"] = "media-server"
	missingDependency["services"].([]any)[0].(map[string]any)["sharedStorage"] = []any{map[string]any{
		"name": "movies", "containerPath": "/data/movies", "sourceApp": "demo", "sourceExport": "media",
		"sourceVolume": "library", "sourceSubpath": "Movies",
	}}
	if _, err := Parse(mustJSON(t, missingDependency)); err == nil || !strings.Contains(err.Error(), "declared dependency") {
		t.Fatalf("Parse() missing dependency error = %v", err)
	}
}

func TestParseAllowsNonRootNumericContainerUserAndRejectsRootOrNames(t *testing.T) {
	for _, user := range []string{"1001", "10001:10001"} {
		t.Run(user, func(t *testing.T) {
			value := validManifest()
			services := value["services"].([]any)
			services[0].(map[string]any)["user"] = user
			if _, err := Parse(mustJSON(t, value)); err != nil {
				t.Fatalf("Parse(user %q) error = %v", user, err)
			}
		})
	}
	for _, user := range []string{"0", "0:1001", "1001:0", "root", "1001:1001:1001", "4294967296"} {
		t.Run("reject-"+user, func(t *testing.T) {
			value := validManifest()
			services := value["services"].([]any)
			services[0].(map[string]any)["user"] = user
			if _, err := Parse(mustJSON(t, value)); err == nil {
				t.Fatalf("Parse(user %q) succeeded; want rejection", user)
			}
		})
	}
}

func TestParseAllowsOnlyUniqueFixedCapabilities(t *testing.T) {
	for _, capabilities := range [][]any{{"CHOWN"}, {"KILL"}, {"SETGID"}, {"SETUID"}, {"CHOWN", "KILL", "SETGID", "SETUID"}} {
		value := validManifest()
		service := value["services"].([]any)[0].(map[string]any)
		service["capabilities"] = capabilities
		parsed, err := Parse(mustJSON(t, value))
		if err != nil {
			t.Fatalf("Parse(capabilities %v) error = %v", capabilities, err)
		}
		if len(parsed.Services[0].Capabilities) != len(capabilities) {
			t.Fatalf("parsed capabilities = %#v, want %v", parsed.Services[0].Capabilities, capabilities)
		}
	}
	for _, capabilities := range [][]any{{"SYS_ADMIN"}, {"chown"}, {"CHOWN", "CHOWN"}, {"CHOWN", 7}} {
		value := validManifest()
		value["services"].([]any)[0].(map[string]any)["capabilities"] = capabilities
		if _, err := Parse(mustJSON(t, value)); err == nil {
			t.Errorf("Parse(capabilities %v) succeeded", capabilities)
		}
	}
}

func TestParseAllowsOnlySafeSyncthingStoragePaths(t *testing.T) {
	for _, containerPath := range []string{"/var/syncthing", "/var/syncthing/config"} {
		value := validManifest()
		value["services"].([]any)[0].(map[string]any)["storage"] = []any{
			map[string]any{"name": "data", "containerPath": containerPath},
		}
		if _, err := Parse(mustJSON(t, value)); err != nil {
			t.Errorf("Parse(storage path %q) error = %v", containerPath, err)
		}
	}
	for _, containerPath := range []string{"/var/syncthing/../etc", "/var/syncthingevil"} {
		value := validManifest()
		value["services"].([]any)[0].(map[string]any)["storage"] = []any{
			map[string]any{"name": "data", "containerPath": containerPath},
		}
		if _, err := Parse(mustJSON(t, value)); err == nil {
			t.Errorf("Parse(storage path %q) succeeded", containerPath)
		}
	}
}

func TestParseAllowsOnlyExactPaperlessDataRoots(t *testing.T) {
	for _, containerPath := range []string{"/usr/src/paperless/data", "/usr/src/paperless/data/scratch", "/usr/src/paperless/media", "/usr/src/paperless/consume/inbox", "/usr/src/paperless/export"} {
		value := validManifest()
		value["services"].([]any)[0].(map[string]any)["storage"] = []any{map[string]any{"name": "data", "containerPath": containerPath}}
		if _, err := Parse(mustJSON(t, value)); err != nil {
			t.Errorf("Parse(storage path %q) error = %v", containerPath, err)
		}
	}
	for _, containerPath := range []string{"/usr/src/paperless", "/usr/src/paperless/private", "/usr/src/paperless/../etc", "/usr/src/other/data", "/usr/src/paperless/media/../../etc"} {
		value := validManifest()
		value["services"].([]any)[0].(map[string]any)["storage"] = []any{map[string]any{"name": "data", "containerPath": containerPath}}
		if _, err := Parse(mustJSON(t, value)); err == nil {
			t.Errorf("Parse(storage path %q) succeeded", containerPath)
		}
	}
}

func TestParseRejectsTmpfsProfilesOutsidePaperless(t *testing.T) {
	value := validManifest()
	value["services"].([]any)[0].(map[string]any)["tmpfsProfiles"] = []any{"paperless-s6-run"}
	if _, err := Parse(mustJSON(t, value)); err == nil {
		t.Fatal("Parse() accepted a Paperless tmpfs profile on an unrelated app")
	}
}

func TestParseRejectsKavitaTmpfsProfileOutsideItsFixedService(t *testing.T) {
	value := validManifest()
	value["services"].([]any)[0].(map[string]any)["tmpfsProfiles"] = []any{"kavita-preserve-tmp"}
	if _, err := Parse(mustJSON(t, value)); err == nil {
		t.Fatal("Parse() accepted Kavita's tmpfs profile on an unrelated app")
	}
}

func TestParseRejectsUnknownAndDuplicateTmpfsProfiles(t *testing.T) {
	for _, profiles := range [][]any{{"unsupported-profile"}, {"kavita-preserve-tmp", "kavita-preserve-tmp"}} {
		value := validManifest()
		value["services"].([]any)[0].(map[string]any)["tmpfsProfiles"] = profiles
		if _, err := Parse(mustJSON(t, value)); err == nil {
			t.Errorf("Parse() accepted unsupported tmpfs profile list %#v", profiles)
		}
	}
}

func TestParseRejectsNoInitOutsideFixedPaperlessContract(t *testing.T) {
	value := validManifest()
	value["services"].([]any)[0].(map[string]any)["noInit"] = true
	if _, err := Parse(mustJSON(t, value)); err == nil {
		t.Fatal("Parse() accepted disabling the container init process for an unrelated app")
	}
}

func TestParseRequiresLanNetworkForLanPort(t *testing.T) {
	value := validManifest()
	services := value["services"].([]any)
	service := services[0].(map[string]any)
	service["ports"] = []any{map[string]any{
		"containerPort": 8080,
		"hostPort":      18080,
		"protocol":      "tcp",
		"exposure":      "lan",
	}}
	_, err := Parse(mustJSON(t, value))
	if err == nil || !strings.Contains(err.Error(), "requires the lan network grant") {
		t.Fatalf("Parse() error = %v, want LAN network permission rejection", err)
	}
}

func TestParseRejectsCombinedResourceOversubscription(t *testing.T) {
	value := validManifest()
	services := value["services"].([]any)
	second := validManifest()["services"].([]any)[0].(map[string]any)
	second["name"] = "worker"
	services = append(services, second)
	value["services"] = services
	_, err := Parse(mustJSON(t, value))
	if err == nil || !strings.Contains(err.Error(), "combined service memory limits exceed app maximum") {
		t.Fatalf("Parse() error = %v, want aggregate resource rejection", err)
	}
}

func TestParseRejectsCombinedCPUBudgetOversubscription(t *testing.T) {
	value := validManifest()
	value["resources"] = map[string]any{
		"idleMemoryMiB": 64, "expectedMemoryMiB": 128, "maxMemoryMiB": 1024,
		"expectedDiskMiB": 64, "maxDiskMiB": 2048, "cpuCores": 1.5,
	}
	services := value["services"].([]any)
	services[0].(map[string]any)["resources"].(map[string]any)["cpuCores"] = 0.8
	second := validManifest()["services"].([]any)[0].(map[string]any)
	second["name"] = "worker"
	second["resources"].(map[string]any)["cpuCores"] = 0.8
	second["resources"].(map[string]any)["maxMemoryMiB"] = 512
	second["resources"].(map[string]any)["maxDiskMiB"] = 1024
	services = append(services, second)
	value["services"] = services
	_, err := Parse(mustJSON(t, value))
	if err == nil || !strings.Contains(err.Error(), "combined service CPU limits exceed app maximum") {
		t.Fatalf("Parse() error = %v, want aggregate CPU rejection", err)
	}
}

func TestParseRejectsNegativeResources(t *testing.T) {
	for _, field := range []string{"idleMemoryMiB", "expectedMemoryMiB", "maxMemoryMiB", "expectedDiskMiB", "maxDiskMiB"} {
		value := validManifest()
		resources := value["resources"].(map[string]any)
		resources[field] = -1
		services := value["services"].([]any)
		services[0].(map[string]any)["resources"] = resources
		if _, err := Parse(mustJSON(t, value)); err == nil {
			t.Errorf("Parse() accepted negative resource %s", field)
		}
	}
}

func TestAddResourceMiBRejectsIntegerOverflow(t *testing.T) {
	maxInt := int64(^uint64(0) >> 1)
	if _, ok := addResourceMiB(maxInt, 1); ok {
		t.Fatal("addResourceMiB() accepted integer overflow")
	}
	if got, ok := addResourceMiB(10, 20); !ok || got != 30 {
		t.Fatalf("addResourceMiB(10, 20) = (%d, %v), want (30, true)", got, ok)
	}
}

func TestParseAllowsSamePortForTCPAndUDP(t *testing.T) {
	value := validManifest()
	services := value["services"].([]any)
	service := services[0].(map[string]any)
	service["ports"] = []any{
		map[string]any{"containerPort": 19132, "hostPort": 19132, "protocol": "tcp", "exposure": "loopback"},
		map[string]any{"containerPort": 19132, "hostPort": 19132, "protocol": "udp", "exposure": "loopback"},
	}
	if _, err := Parse(mustJSON(t, value)); err != nil {
		t.Fatalf("Parse() error = %v, want TCP/UDP port pair to be allowed: %v", err, err)
	}
}

func TestManifestWebPortResolvesOneFixedLoopbackTCPPort(t *testing.T) {
	value := validManifest()
	service := value["services"].([]any)[0].(map[string]any)
	service["ports"] = []any{map[string]any{
		"containerPort": 8080, "hostPort": 18080, "protocol": "tcp", "exposure": "loopback", "web": true,
	}}
	parsed, err := Parse(mustJSON(t, value))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if port, ok := parsed.WebPort(); !ok || port != 8080 {
		t.Fatalf("WebPort() = (%d, %v), want container port (8080, true)", port, ok)
	}
}

func TestManifestWithoutWebPortIsNotProxyable(t *testing.T) {
	parsed, err := Parse(mustJSON(t, validManifest()))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if port, ok := parsed.WebPort(); ok || port != 0 {
		t.Fatalf("WebPort() = (%d, %v), want (0, false)", port, ok)
	}
}

func TestParseRejectsUnsafeWebPorts(t *testing.T) {
	tests := []struct {
		name string
		port map[string]any
	}{
		{name: "udp", port: map[string]any{"containerPort": 8080, "hostPort": 18080, "protocol": "udp", "exposure": "loopback", "web": true}},
		{name: "lan", port: map[string]any{"containerPort": 8080, "hostPort": 18080, "protocol": "tcp", "exposure": "lan", "web": true}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			value := validManifest()
			service := value["services"].([]any)[0].(map[string]any)
			service["ports"] = []any{tc.port}
			if _, err := Parse(mustJSON(t, value)); err == nil || !strings.Contains(err.Error(), "web port must be a loopback TCP container port") {
				t.Fatalf("Parse() error = %v, want unsafe web-port rejection", err)
			}
		})
	}
}

func TestWebPortMayBeGatewayOnlyWithoutHostPublication(t *testing.T) {
	value := validManifest()
	service := value["services"].([]any)[0].(map[string]any)
	service["ports"] = []any{map[string]any{"containerPort": 8080, "protocol": "tcp", "exposure": "loopback", "web": true}}
	parsed, err := Parse(mustJSON(t, value))
	if err != nil {
		t.Fatalf("Parse() rejected gateway-only web port: %v", err)
	}
	if port, ok := parsed.WebPort(); !ok || port != 8080 {
		t.Fatalf("WebPort() = (%d, %v), want (8080, true)", port, ok)
	}
}

func TestParseRejectsMultipleWebPorts(t *testing.T) {
	value := validManifest()
	service := value["services"].([]any)[0].(map[string]any)
	service["ports"] = []any{
		map[string]any{"containerPort": 8080, "hostPort": 18080, "protocol": "tcp", "exposure": "loopback", "web": true},
		map[string]any{"containerPort": 8081, "hostPort": 18081, "protocol": "tcp", "exposure": "loopback", "web": true},
	}
	if _, err := Parse(mustJSON(t, value)); err == nil || !strings.Contains(err.Error(), "at most one web port") {
		t.Fatalf("Parse() error = %v, want duplicate web-port rejection", err)
	}
}

func TestParseRejectsMalformedAndOversizedInput(t *testing.T) {
	if _, err := Parse([]byte("{")); err == nil {
		t.Fatal("Parse() error = nil for malformed JSON")
	}
	if _, err := Parse([]byte(`{} {}`)); err == nil {
		t.Fatal("Parse() error = nil for multiple JSON values")
	}
	if _, err := Parse(make([]byte, MaxManifestBytes+1)); err == nil {
		t.Fatal("Parse() error = nil for oversized manifest")
	}
}

func TestParseRejectsDuplicateKeysAtEveryObjectDepth(t *testing.T) {
	raw := string(mustJSON(t, validManifest()))
	duplicateTop := strings.Replace(raw, `"appId":"demo"`, `"appId":"demo","appId":"demo"`, 1)
	if _, err := Parse([]byte(duplicateTop)); err == nil || !strings.Contains(err.Error(), "duplicate JSON object key") {
		t.Fatalf("Parse(top-level duplicate) error = %v, want duplicate-key rejection", err)
	}
	duplicateNested := strings.Replace(raw, `"name":"web"`, `"name":"web","name":"web"`, 1)
	if _, err := Parse([]byte(duplicateNested)); err == nil || !strings.Contains(err.Error(), "duplicate JSON object key") {
		t.Fatalf("Parse(nested duplicate) error = %v, want duplicate-key rejection", err)
	}
}

func TestParseValidatesPublicEnvironmentSettings(t *testing.T) {
	value := validManifest()
	service := value["services"].([]any)[0].(map[string]any)
	service["environment"] = []any{
		map[string]any{"name": "APP_MODE", "value": "local"},
		map[string]any{"name": "LITERAL", "value": "$HOME/${HOST_VALUE}"},
	}
	parsed, err := Parse(mustJSON(t, value))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if len(parsed.Services[0].Environment) != 2 || parsed.Services[0].Environment[1].Value != "$HOME/${HOST_VALUE}" {
		t.Fatalf("parsed environment = %#v", parsed.Services[0].Environment)
	}
	if got := ComposeEnvironmentValue(parsed.Services[0].Environment[1].Value); got != "$$HOME/$${HOST_VALUE}" {
		t.Fatalf("ComposeEnvironmentValue() = %q", got)
	}
}

func TestParseRejectsInvalidPublicEnvironmentSettings(t *testing.T) {
	tests := []struct {
		name    string
		entries []any
	}{
		{name: "invalid name", entries: []any{map[string]any{"name": "bad-name", "value": "x"}}},
		{name: "empty name", entries: []any{map[string]any{"name": "", "value": "x"}}},
		{name: "duplicate name", entries: []any{
			map[string]any{"name": "APP_MODE", "value": "one"},
			map[string]any{"name": "APP_MODE", "value": "two"},
		}},
		{name: "control character", entries: []any{map[string]any{"name": "APP_MODE", "value": "line1\nline2"}}},
		{name: "too many entries", entries: makeEnvironmentEntries(MaxEnvironmentVariables + 1)},
		{name: "too many bytes", entries: []any{map[string]any{"name": "APP_MODE", "value": strings.Repeat("a", MaxEnvironmentValueBytes+1)}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			value := validManifest()
			service := value["services"].([]any)[0].(map[string]any)
			service["environment"] = tc.entries
			if _, err := Parse(mustJSON(t, value)); err == nil {
				t.Fatal("Parse() succeeded; want environment validation rejection")
			}
		})
	}

	parsed, err := Parse(mustJSON(t, validManifest()))
	if err != nil {
		t.Fatal(err)
	}
	parsed.Services[0].Environment = []EnvironmentVariable{{Name: "APP_MODE", Value: string([]byte{0xff})}}
	if err := parsed.Validate(); err == nil || !strings.Contains(err.Error(), "value is invalid") {
		t.Fatalf("Manifest.Validate() error = %v, want invalid UTF-8 rejection", err)
	}
}

func makeEnvironmentEntries(count int) []any {
	entries := make([]any, count)
	for index := range entries {
		entries[index] = map[string]any{"name": "VALUE_" + strconv.Itoa(index), "value": "x"}
	}
	return entries
}

func TestValidateJSONRejectsInvalidUTF8(t *testing.T) {
	if err := ValidateJSON([]byte{'{', '"', 'x', '"', ':', '"', 0xff, '"', '}'}); err == nil || !strings.Contains(err.Error(), "not valid UTF-8") {
		t.Fatalf("ValidateJSON() error = %v, want invalid UTF-8 rejection", err)
	}
}

func TestParseRejectsCommandNUL(t *testing.T) {
	value := validManifest()
	services := value["services"].([]any)
	services[0].(map[string]any)["command"] = []any{"run\x00now"}
	_, err := Parse(mustJSON(t, value))
	if err == nil || !strings.Contains(err.Error(), "NUL byte") {
		t.Fatalf("Parse() error = %v, want NUL rejection", err)
	}
}

func TestCustomEntrypointRequiresExplicitNonRootUser(t *testing.T) {
	value := validManifest()
	service := value["services"].([]any)[0].(map[string]any)
	service["entrypoint"] = []any{"/bin/sh", "-ec"}
	if _, err := Parse(mustJSON(t, value)); err == nil || !strings.Contains(err.Error(), "explicit non-root") {
		t.Fatalf("Parse() error = %v, want an explicit non-root user for entrypoint override", err)
	}
	service["user"] = "1000:1000"
	if _, err := Parse(mustJSON(t, value)); err != nil {
		t.Fatalf("Parse() rejected non-root entrypoint override: %v", err)
	}
}

func TestStartupUserRequiresFixedMealiePrivilegeDrop(t *testing.T) {
	valid := validManifest()
	service := valid["services"].([]any)[0].(map[string]any)
	configureMealieStartupFixture(service)
	if _, err := Parse(mustJSON(t, valid)); err != nil {
		t.Fatalf("Parse(fixed startup privilege drop) error = %v", err)
	}

	mutations := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{name: "missing entrypoint", mutate: func(s map[string]any) { delete(s, "entrypoint") }},
		{name: "wrong app identity", mutate: func(s map[string]any) { s["user"] = "1000:1000" }},
		{name: "missing capability", mutate: func(s map[string]any) { s["capabilities"] = []any{"CHOWN", "SETUID"} }},
		{name: "unsafe capability", mutate: func(s map[string]any) { s["capabilities"] = []any{"CHOWN", "SETGID", "SETUID", "KILL"} }},
		{name: "does not drop capabilities", mutate: func(s map[string]any) {
			s["entrypoint"].([]any)[2] = "chown 911:911 /app/data && exec gosu 911:911 mealie"
		}},
		{name: "chowns outside managed data", mutate: func(s map[string]any) {
			s["entrypoint"].([]any)[2] = "chown 911:911 /app && exec setpriv --reuid=911 --regid=911 --clear-groups --inh-caps=-all --ambient-caps=-all -- mealie"
		}},
		{name: "no managed storage", mutate: func(s map[string]any) { delete(s, "storage") }},
	}
	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			value := validManifest()
			candidate := value["services"].([]any)[0].(map[string]any)
			configureMealieStartupFixture(candidate)
			tc.mutate(candidate)
			if _, err := Parse(mustJSON(t, value)); err == nil {
				t.Fatal("Parse() succeeded; want rejection of unsafe startup privilege contract")
			}
		})
	}
}

func TestStartupUserRequiresExactFreshRSSLowPortBootstrap(t *testing.T) {
	valid := validManifest()
	service := valid["services"].([]any)[0].(map[string]any)
	configureFreshRSSStartupFixture(service)
	if _, err := Parse(mustJSON(t, valid)); err != nil {
		t.Fatalf("Parse(exact FreshRSS startup contract) error = %v", err)
	}

	mutations := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{name: "capability without startup contract", mutate: func(s map[string]any) { delete(s, "startupUser") }},
		{name: "different process identity", mutate: func(s map[string]any) { s["user"] = "1000:1000" }},
		{name: "changed chown or privilege-drop command", mutate: func(s map[string]any) {
			s["entrypoint"].([]any)[2] = strings.Replace(freshRSSStartupEntrypoint, "chown 33:33 /data", "chown 33:33 /", 1)
		}},
		{name: "missing net-bind capability", mutate: func(s map[string]any) { s["capabilities"] = []any{"CHOWN", "SETGID", "SETUID", "KILL"} }},
		{name: "extra capability", mutate: func(s map[string]any) {
			s["capabilities"] = []any{"CHOWN", "KILL", "SETGID", "SETUID", "NET_BIND_SERVICE"}
		}},
		{name: "wrong data path", mutate: func(s map[string]any) { s["storage"].([]any)[0].(map[string]any)["containerPath"] = "/config" }},
		{name: "read-only data volume", mutate: func(s map[string]any) { s["storage"].([]any)[0].(map[string]any)["readOnly"] = true }},
		{name: "command override", mutate: func(s map[string]any) { s["command"] = []any{"/bin/sh"} }},
	}
	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			candidate := validManifest()
			service := candidate["services"].([]any)[0].(map[string]any)
			configureFreshRSSStartupFixture(service)
			tc.mutate(service)
			if _, err := Parse(mustJSON(t, candidate)); err == nil {
				t.Fatal("Parse() succeeded; want rejection of altered FreshRSS startup contract")
			}
		})
	}
}

func configureMealieStartupFixture(service map[string]any) {
	service["user"] = "911:911"
	service["startupUser"] = "0:0"
	service["entrypoint"] = []any{"/bin/bash", "-ec", mealieStartupEntrypoint}
	service["capabilities"] = []any{"CHOWN", "SETGID", "SETUID"}
	service["storage"] = []any{map[string]any{"name": "data", "containerPath": "/app/data"}}
	service["ports"] = []any{map[string]any{"containerPort": 9000, "protocol": "tcp", "exposure": "loopback", "web": true}}
	service["networks"] = []any{"app", "internet"}
	service["healthCheck"] = map[string]any{
		"command":         []any{"setpriv", "--reuid=911", "--regid=911", "--clear-groups", "--inh-caps=-all", "--ambient-caps=-all", "--", "/app/healthcheck.sh"},
		"intervalSeconds": 30, "timeoutSeconds": 10, "retries": 3, "startPeriodSeconds": 120,
	}
}

func configureFreshRSSStartupFixture(service map[string]any) {
	service["name"] = "freshrss"
	service["user"] = "33:33"
	service["startupUser"] = "0:0"
	service["entrypoint"] = []any{"/bin/bash", "-ec", freshRSSStartupEntrypoint}
	service["capabilities"] = []any{"CHOWN", "SETGID", "SETUID", "NET_BIND_SERVICE"}
	service["storage"] = []any{map[string]any{"name": "data", "containerPath": "/data"}}
	service["ports"] = []any{map[string]any{"containerPort": 80, "protocol": "tcp", "exposure": "loopback", "web": true}}
	service["networks"] = []any{"app", "internet"}
	service["environment"] = []any{map[string]any{"name": "DATA_PATH", "value": "/data"}, map[string]any{"name": "TZ", "value": "UTC"}}
	service["healthCheck"] = map[string]any{
		"command":         []any{"setpriv", "--reuid=33", "--regid=33", "--clear-groups", "--inh-caps=-all", "--ambient-caps=-all", "--", "php", "-r", "exit(@file_get_contents('http://127.0.0.1/') === false ? 1 : 0);"},
		"intervalSeconds": 30, "timeoutSeconds": 10, "retries": 5, "startPeriodSeconds": 30,
	}
}

func TestParseHealthCheckRequiresBoundedExecCheck(t *testing.T) {
	value := validManifest()
	services := value["services"].([]any)
	services[0].(map[string]any)["healthCheck"] = map[string]any{
		"command": []any{"/bin/check", "ready"}, "intervalSeconds": 10,
		"timeoutSeconds": 2, "retries": 3, "startPeriodSeconds": 5,
	}
	if _, err := Parse(mustJSON(t, value)); err != nil {
		t.Fatalf("Parse() rejected valid health check: %v", err)
	}
	services[0].(map[string]any)["healthCheck"].(map[string]any)["retries"] = 11
	if _, err := Parse(mustJSON(t, value)); err == nil || !strings.Contains(err.Error(), "maximum") {
		t.Fatalf("Parse() error = %v, want health check retry limit", err)
	}
}

func TestParseAllowsBoundedServiceConfigAndHomeOSIdentity(t *testing.T) {
	value := validManifest()
	service := value["services"].([]any)[0].(map[string]any)
	service["ports"] = []any{map[string]any{"containerPort": 80, "hostPort": 18080, "protocol": "tcp", "exposure": "loopback", "web": true}}
	service["homeOSIdentity"] = true
	service["configFiles"] = []any{map[string]any{
		"name": "config", "containerPath": "/home/filebrowser/config.yaml", "content": "server:\n  port: 80\n",
	}}
	parsed, err := Parse(mustJSON(t, value))
	if err != nil {
		t.Fatalf("Parse() rejected valid app config and identity opt-in: %v", err)
	}
	if !parsed.Services[0].HomeOSIdentity || len(parsed.Services[0].ConfigFiles) != 1 || parsed.Services[0].ConfigFiles[0].ContainerPath != "/home/filebrowser/config.yaml" {
		t.Fatalf("parsed service options = %#v", parsed.Services[0])
	}
}

func TestParseRejectsInvalidServiceConfigDeclarations(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(map[string]any)
		want   string
	}{
		{name: "host path target", mutate: func(value map[string]any) {
			value["services"].([]any)[0].(map[string]any)["configFiles"] = []any{map[string]any{"name": "config", "containerPath": "/etc/passwd", "content": "x"}}
		}, want: "does not match pattern"},
		{name: "storage target collision", mutate: func(value map[string]any) {
			service := value["services"].([]any)[0].(map[string]any)
			service["storage"] = []any{map[string]any{"name": "data", "containerPath": "/home/filebrowser"}}
			service["configFiles"] = []any{map[string]any{"name": "config", "containerPath": "/home/filebrowser/config.yaml", "content": "x"}}
		}, want: "conflicts with storage path"},
		{name: "duplicate config name", mutate: func(value map[string]any) {
			service := value["services"].([]any)[0].(map[string]any)
			service["configFiles"] = []any{
				map[string]any{"name": "config", "containerPath": "/home/filebrowser/config.yaml", "content": "x"},
				map[string]any{"name": "config", "containerPath": "/etc/homeos/second.yaml", "content": "y"},
			}
		}, want: "is duplicated"},
		{name: "oversized file", mutate: func(value map[string]any) {
			value["services"].([]any)[0].(map[string]any)["configFiles"] = []any{map[string]any{"name": "config", "containerPath": "/home/filebrowser/config.yaml", "content": strings.Repeat("x", MaxConfigFileBytes+1)}}
		}, want: "maxLength"},
		{name: "too many config files", mutate: func(value map[string]any) {
			files := make([]any, MaxConfigFilesPerService+1)
			for index := range files {
				files[index] = map[string]any{"name": "config-" + strconv.Itoa(index), "containerPath": "/etc/homeos/config-" + strconv.Itoa(index), "content": "x"}
			}
			value["services"].([]any)[0].(map[string]any)["configFiles"] = files
		}, want: "maxItems"},
		{name: "aggregate config size", mutate: func(value map[string]any) {
			files := make([]any, MaxConfigFilesPerService)
			for index := range files {
				files[index] = map[string]any{"name": "config-" + strconv.Itoa(index), "containerPath": "/etc/homeos/config-" + strconv.Itoa(index), "content": strings.Repeat("x", MaxConfigFileBytes)}
			}
			value["services"].([]any)[0].(map[string]any)["configFiles"] = files
		}, want: "config files exceed"},
		{name: "identity without web port", mutate: func(value map[string]any) {
			value["services"].([]any)[0].(map[string]any)["homeOSIdentity"] = true
		}, want: "only when it owns the web port"},
		{name: "disallowed control byte", mutate: func(value map[string]any) {
			value["services"].([]any)[0].(map[string]any)["configFiles"] = []any{map[string]any{"name": "config", "containerPath": "/home/filebrowser/config.yaml", "content": "x\x01"}}
		}, want: "disallowed control character"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			value := validManifest()
			tc.mutate(value)
			if _, err := Parse(mustJSON(t, value)); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Parse() error = %v, want error containing %q", err, tc.want)
			}
		})
	}
}

func validManifest() map[string]any {
	resources := map[string]any{
		"idleMemoryMiB":     64,
		"expectedMemoryMiB": 128,
		"maxMemoryMiB":      512,
		"expectedDiskMiB":   64,
		"maxDiskMiB":        1024,
		"cpuCores":          1.0,
	}
	return map[string]any{
		"schemaVersion": 1,
		"appId":         "demo",
		"publisher":     "HomeOS test fixture",
		"source":        "https://github.com/example/demo",
		"version":       "1.2.3",
		"license":       "MIT",
		"architectures": []any{"amd64"},
		"services": []any{map[string]any{
			"name":      "web",
			"image":     "ghcr.io/example/demo@sha256:" + strings.Repeat("a", 64),
			"resources": resources,
		}},
		"resources":     resources,
		"updatePolicy":  "manual",
		"removalPolicy": "keep-data",
	}
}

func mustJSON(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	return data
}
