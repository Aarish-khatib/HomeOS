//go:build linux

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// parseUnitFile is a strict reader for the flat unit files HomeOS packages:
// one [section] header at a time, Key=Value lines, no duplicate keys.
func parseUnitFile(t *testing.T, path string) map[string]map[string]string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// Repeatable unit keys: first occurrence wins for assertions; a
	// duplicate of any other key is a malformed unit and fails the test.
	repeatable := map[string]bool{"Environment": true, "EnvironmentFile": true, "ExecStartPre": true, "ExecStartPost": true, "ExecStopPost": true}
	sections := map[string]map[string]string{}
	section := ""
	for lineNumber, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = line[1 : len(line)-1]
			if _, exists := sections[section]; exists {
				t.Fatalf("%s: duplicate section [%s] at line %d", path, section, lineNumber+1)
			}
			sections[section] = map[string]string{}
			continue
		}
		if section == "" {
			t.Fatalf("%s: content before a section header at line %d", path, lineNumber+1)
		}
		key, value, found := strings.Cut(line, "=")
		if !found {
			t.Fatalf("%s: unparsable line %d: %q", path, lineNumber+1, line)
		}
		key = strings.TrimSpace(key)
		if key == "" {
			t.Fatalf("%s: empty key at line %d", path, lineNumber+1)
		}
		if _, exists := sections[section][key]; exists && !repeatable[key] {
			t.Fatalf("%s: duplicate key %s in [%s] at line %d", path, key, section, lineNumber+1)
		}
		if repeatable[key] {
			if previous, exists := sections[section][key]; exists {
				sections[section][key] = previous + "\n" + strings.TrimSpace(value)
				continue
			}
		}
		sections[section][key] = strings.TrimSpace(value)
	}
	return sections
}

func unitFile(t *testing.T, name string) map[string]map[string]string {
	t.Helper()
	return parseUnitFile(t, filepath.Join("..", "..", "deploy", "systemd", name))
}

func TestEgressServiceUnitInstallsPolicyBeforeDocker(t *testing.T) {
	unit := unitFile(t, "homeos-app-egress.service")
	service := unit["Service"]
	if unit["Unit"]["Description"] == "" {
		t.Fatal("egress unit has no description")
	}
	unitSection := unit["Unit"]
	if unitSection["Before"] != "docker.service" {
		t.Fatalf("egress unit must declare Before=docker.service, got %q", unitSection["Before"])
	}
	if unitSection["After"] == "" || strings.Contains(unitSection["After"], "docker.service") {
		t.Fatalf("egress unit must not be ordered after docker.service, got %q", unitSection["After"])
	}
	if service["User"] != "root" {
		t.Fatalf("egress service must run as root, got %q", service["User"])
	}
	if service["CapabilityBoundingSet"] != "CAP_NET_ADMIN" || service["AmbientCapabilities"] != "CAP_NET_ADMIN" {
		t.Fatalf("egress service capability set must be exactly CAP_NET_ADMIN, got %q / %q",
			service["CapabilityBoundingSet"], service["AmbientCapabilities"])
	}
	if service["ExecStart"] != "/usr/lib/homeos/homeos-app-egress" {
		t.Fatalf("egress ExecStart must be the packaged binary, got %q", service["ExecStart"])
	}
	if service["Restart"] != "on-failure" {
		t.Fatalf("egress service must restart on failure so the Docker guard stays armed, got %q", service["Restart"])
	}
	if service["StateDirectory"] != "homeos-app-egress" || service["StateDirectoryMode"] != "0700" {
		t.Fatalf("egress state directory must be root-owned mode 0700 homeos-app-egress, got %q / %q",
			service["StateDirectory"], service["StateDirectoryMode"])
	}
	if service["RuntimeDirectory"] != "homeos-app-egress" || service["RuntimeDirectoryMode"] != "0750" {
		t.Fatalf("egress socket directory must be mode 0750 homeos-app-egress, got %q / %q",
			service["RuntimeDirectory"], service["RuntimeDirectoryMode"])
	}
	for _, key := range []string{"NoNewPrivileges", "ProtectSystem", "ProtectHome", "PrivateTmp", "PrivateDevices"} {
		value := service[key]
		want := "true"
		if key == "ProtectSystem" {
			want = "strict"
		}
		if value != want {
			t.Fatalf("egress service hardening %s = %q, want %q", key, value, want)
		}
	}
	if service["ReadWritePaths"] == "" || strings.Contains(service["ReadWritePaths"], "/var/run/docker") ||
		strings.Contains(service["ReadWritePaths"], "/run/docker") {
		t.Fatalf("egress service must not be able to reach the Docker socket, ReadWritePaths=%q", service["ReadWritePaths"])
	}
	if _, exists := service["ExecStartPre"]; exists {
		t.Fatal("egress unit must not run privileged pre-start commands")
	}
	if unit["Install"]["WantedBy"] != "multi-user.target" {
		t.Fatalf("egress unit must be wanted by multi-user.target, got %q", unit["Install"]["WantedBy"])
	}
}

func TestDockerDropInOrdersDockerAfterEgressPolicy(t *testing.T) {
	unit := unitFile(t, filepath.Join("docker.service.d", "homeos-app-egress.conf"))
	if len(unit) != 1 {
		t.Fatalf("Docker drop-in must contain only [Unit], got sections %v", sectionNames(unit))
	}
	if _, exists := unit["Service"]; exists {
		t.Fatal("Docker drop-in must not modify the [Service] section of docker.service")
	}
	unitSection := unit["Unit"]
	if unitSection["Requires"] != "homeos-app-egress.service" {
		t.Fatalf("Docker must require the egress policy service, got %q", unitSection["Requires"])
	}
	if unitSection["After"] != "homeos-app-egress.service" {
		t.Fatalf("Docker must start only after the egress policy service, got %q", unitSection["After"])
	}
}

func TestHostServiceRequiresEgressPolicyAndKeepsEmptyCapabilities(t *testing.T) {
	unit := unitFile(t, "homeos-host.service")
	unitSection := unit["Unit"]
	for _, required := range []string{"docker.service", "homeos-app-egress.service"} {
		if !containsUnit(unitSection["Requires"], required) {
			t.Fatalf("homeos-host must require %s, Requires=%q", required, unitSection["Requires"])
		}
		if !containsUnit(unitSection["After"], required) {
			t.Fatalf("homeos-host must start after %s, After=%q", required, unitSection["After"])
		}
	}
	service := unit["Service"]
	if service["CapabilityBoundingSet"] != "" {
		t.Fatalf("host helper must keep an empty capability bounding set, got %q", service["CapabilityBoundingSet"])
	}
	if !strings.Contains(service["SupplementaryGroups"], "homeos-app-egress-control") {
		t.Fatalf("host helper must join the egress control group to reach its socket, SupplementaryGroups=%q",
			service["SupplementaryGroups"])
	}
}

func TestDebPackageIntegratesEgressUnitAndMigrationGuard(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "deploy", "build-deb.sh"))
	if err != nil {
		t.Fatal(err)
	}
	script := string(data)
	for _, want := range []string{
		`go build -trimpath -buildvcs=false -o "$root/usr/lib/homeos/homeos-app-egress" ./cmd/homeos-app-egress`,
		`install -m 0644 "$script_dir/systemd/homeos-app-egress.service" "$root/usr/lib/systemd/system/homeos-app-egress.service"`,
		`install -m 0644 "$script_dir/systemd/docker.service.d/homeos-app-egress.conf" "$root/usr/lib/systemd/system/docker.service.d/homeos-app-egress.conf"`,
		"Depends: adduser, nftables, python3-minimal, systemd, docker.io | docker-ce, docker-compose-v2 | docker-compose-plugin",
		"/usr/lib/systemd/system/homeos-app-egress.service",
		"/usr/lib/systemd/system/docker.service.d/homeos-app-egress.conf",
		"addgroup --system homeos-app-egress-control",
		"install -d -o root -g root -m 0700 /var/lib/homeos-app-egress",
		"registry=/var/lib/homeos-app-egress/registry.json",
		`cat "$script_dir/egress_preflight.py" >> "$root/DEBIAN/preinst"`,
		"egress_preflight.py",
		"python3 - \"$registry\"",
		"systemctl is-active --quiet docker.service",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("build-deb.sh is missing required egress wiring:\n%s", want)
		}
	}
	if !strings.Contains(script, "homeos-app-egress.service 2>/dev/null") &&
		!strings.Contains(script, "homeos-worker.service homeos-app-egress.service") {
		t.Error("prerm must stop homeos-app-egress.service on remove")
	}
	for _, forbidden := range []string{
		"systemctl restart docker",
		"systemctl start docker",
		"systemctl enable docker",
		"docker network rm",
		"docker volume rm",
	} {
		if strings.Contains(script, forbidden) {
			t.Errorf("build-deb.sh must not alter Docker state during packaging: %q", forbidden)
		}
	}
	if !strings.Contains(script, "not enabled. Configure /etc/homeos/homeos.env") {
		t.Error("postinst must still leave units disabled and administrator-reviewed")
	}
}

func TestEgressUnitSocketPathMatchesServiceDefaults(t *testing.T) {
	unit := unitFile(t, "homeos-app-egress.service")
	unitSocket := unit["Service"]["Environment"]
	mainSource, err := os.ReadFile("main_linux.go")
	if err != nil {
		t.Fatal(err)
	}
	contents := string(mainSource)
	const socketDefault = `/run/homeos-app-egress/control.sock`
	const registryDefault = `/var/lib/homeos-app-egress/registry.json`
	for _, line := range []string{
		`defaultSocketPath   = "/run/homeos-app-egress/control.sock"`,
		`defaultRegistryPath = "/var/lib/homeos-app-egress/registry.json"`,
	} {
		if !strings.Contains(contents, line) {
			t.Fatalf("egress service defaults drifted from main_linux.go: %q", line)
		}
	}
	if !strings.Contains(unitSocket, "HOMEOS_APP_EGRESS_SOCKET="+socketDefault) {
		t.Fatalf("unit socket environment must match the service default %s, got %q", socketDefault, unitSocket)
	}
	if !strings.Contains(unitSocket, "HOMEOS_APP_EGRESS_REGISTRY="+registryDefault) {
		t.Fatalf("unit registry environment must match the service default %s, got %q", registryDefault, unitSocket)
	}
}

func sectionNames(sections map[string]map[string]string) []string {
	names := make([]string, 0, len(sections))
	for name := range sections {
		names = append(names, name)
	}
	return names
}

func containsUnit(line, unitName string) bool {
	for _, candidate := range strings.Fields(line) {
		if candidate == unitName {
			return true
		}
	}
	return false
}
