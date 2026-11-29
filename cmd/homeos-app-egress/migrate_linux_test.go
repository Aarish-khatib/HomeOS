//go:build linux

package main

import (
	"bytes"
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"homeos/internal/appegress"
)

func migratedTestNetwork(appID, role, subnet, ipv6 string) dockerNetworkInspect {
	alias := role
	internal := false
	if role == "app" {
		alias = "private"
		internal = true
	}
	network := dockerNetworkInspect{Name: "homeos_" + appID + "_" + role, Driver: "bridge", Scope: "local",
		EnableIPv4: true, EnableIPv6: ipv6 != "", Internal: internal,
		Labels: map[string]string{"com.docker.compose.project": appID, "com.docker.compose.network": alias},
		IPAM: struct {
			Driver  string              `json:"Driver"`
			Options map[string]string   `json:"Options"`
			Config  []dockerNetworkIPAM `json:"Config"`
		}{Driver: "default"}}
	for _, subnet := range []string{subnet, ipv6} {
		if subnet == "" {
			continue
		}
		prefix := netip.MustParsePrefix(subnet)
		ipam := dockerNetworkIPAM{Subnet: subnet}
		if prefix.Addr().Is4() || prefix.Bits() < prefix.Addr().BitLen() {
			ipam.Gateway = prefix.Addr().Next().String()
		}
		network.IPAM.Config = append(network.IPAM.Config, ipam)
	}
	return network
}

func TestBuildMigrationPlanMapsExactHomeOSComposeNetworks(t *testing.T) {
	networks := []dockerNetworkInspect{
		migratedTestNetwork("reader", "internet", "172.19.0.0/16", ""),
		migratedTestNetwork("reader", "app", "172.18.0.0/16", ""),
		migratedTestNetwork("reader", "lan", "172.20.0.0/16", ""),
		migratedTestNetwork("media", "app", "10.50.0.0/24", "fd20:1234:5678:1::/64"),
	}
	plan, err := buildMigrationPlan(networks)
	if err != nil {
		t.Fatalf("build observed network plan: %v", err)
	}
	if len(plan) != 2 || plan[0].AppID != "media" || plan[1].AppID != "reader" {
		t.Fatalf("migration apps are not deterministically sorted: %#v", plan)
	}
	if plan[0].Grants != (appegress.Grants{}) || len(plan[0].Assignments) != 1 || plan[0].Assignments[0].IPv6 != "fd20:1234:5678:1::/64" {
		t.Fatalf("IPv4/IPv6-only media assignment = %#v", plan[0])
	}
	if plan[1].Grants != (appegress.Grants{LAN: true, Internet: true}) || len(plan[1].Assignments) != 3 {
		t.Fatalf("network names did not reconstruct grants: %#v", plan[1])
	}
}

func TestDecodeDockerNetworkInspectAcceptsFormattedSingleObject(t *testing.T) {
	input := `{"Name":"homeos_reader_app","Driver":"bridge","Scope":"local"}`
	got, err := decodeDockerNetworkInspect("homeos_reader_app", []byte(input))
	if err != nil || got.Name != "homeos_reader_app" || got.Driver != "bridge" {
		t.Fatalf("decode Docker's formatted single-object response = %#v, error=%v", got, err)
	}
	if _, err := decodeDockerNetworkInspect("homeos_reader_app", []byte(`[{}]`)); err == nil {
		t.Fatal("array-shaped or mismatched Docker response was accepted")
	}
	if _, err := decodeDockerNetworkInspect("homeos_reader_app", []byte(`not json`)); err == nil {
		t.Fatal("malformed Docker JSON was accepted")
	}
}

func TestDockerCLIInspectorRefusesUnavailableDaemonAndMalformedInspect(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "docker")
	writeDockerStub := func(script string) {
		t.Helper()
		if err := os.WriteFile(binary, []byte("#!/bin/sh\n"+script), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(binary, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	writeDockerStub("exit 1\n")
	if _, err := (dockerCLIInspector{Binary: binary}).ListHomeOSNetworks(context.Background()); err == nil {
		t.Fatal("unavailable Docker daemon was accepted")
	}
	writeDockerStub("if [ \"$1\" = network ] && [ \"$2\" = ls ]; then printf 'homeos_reader_app\\n'; exit 0; fi\nprintf 'not-json\\n'\n")
	if _, err := (dockerCLIInspector{Binary: binary}).ListHomeOSNetworks(context.Background()); err == nil {
		t.Fatal("malformed Docker inspect output was accepted")
	}
}

func TestBuildMigrationPlanRefusesUnknownOrUnpreservableNetworks(t *testing.T) {
	valid := []dockerNetworkInspect{migratedTestNetwork("reader", "app", "172.18.0.0/16", "")}
	cases := []struct {
		name     string
		networks []dockerNetworkInspect
	}{
		{name: "unrecognized role suffix", networks: []dockerNetworkInspect{{Name: "homeos_reader_debug"}}},
		{name: "mismatched Compose project label", networks: []dockerNetworkInspect{{Name: "homeos_reader_app", Driver: "bridge", Scope: "local", Internal: true, EnableIPv4: true, IPAM: valid[0].IPAM, Labels: map[string]string{"com.docker.compose.project": "other", "com.docker.compose.network": "private"}}}},
		{name: "missing app network", networks: []dockerNetworkInspect{migratedTestNetwork("reader", "internet", "172.19.0.0/16", "")}},
		{name: "non-internal app network", networks: []dockerNetworkInspect{{Name: valid[0].Name, Driver: "bridge", Scope: "local", EnableIPv4: true, IPAM: valid[0].IPAM, Labels: valid[0].Labels}}},
		{name: "IP range cannot be preserved", networks: []dockerNetworkInspect{{Name: valid[0].Name, Driver: "bridge", Scope: "local", Internal: true, EnableIPv4: true, IPAM: struct {
			Driver  string              `json:"Driver"`
			Options map[string]string   `json:"Options"`
			Config  []dockerNetworkIPAM `json:"Config"`
		}{Driver: "default", Config: []dockerNetworkIPAM{{Subnet: "172.18.0.0/16", IPRange: "172.18.10.0/24"}}}, Labels: valid[0].Labels}}},
		{name: "public subnet", networks: []dockerNetworkInspect{migratedTestNetwork("reader", "app", "8.8.8.0/24", "")}},
		{name: "overlapping app networks", networks: []dockerNetworkInspect{migratedTestNetwork("reader", "app", "172.18.0.0/16", ""), migratedTestNetwork("reader", "internet", "172.18.1.0/24", "")}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := buildMigrationPlan(tc.networks); err == nil {
				t.Fatal("unsafe network inventory was accepted")
			}
		})
	}
}

func TestMigrationPreviewIsReadOnlyAndApplyRequiresManager(t *testing.T) {
	networks := []dockerNetworkInspect{
		migratedTestNetwork("reader", "app", "172.18.0.0/16", ""),
		migratedTestNetwork("reader", "internet", "172.19.0.0/16", ""),
	}
	path := filepath.Join(t.TempDir(), "state", "registry.json")
	applier := &migrationTestApplier{}
	manager := &appegress.Manager{RegistryPath: path, Applier: applier}
	var output bytes.Buffer
	if err := executeMigration(context.Background(), false, networks, manager, &output); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "2 existing networks") || applier.calls != 0 {
		t.Fatalf("preview output or firewall calls = %q / %d", output.String(), applier.calls)
	}
	if _, err := filepath.Abs(path); err != nil {
		t.Fatal(err)
	}
	if _, err := appegress.Load(path); err == nil {
		t.Fatal("read-only preview created a registry")
	}
	if err := executeMigration(context.Background(), true, networks, nil, &output); err == nil {
		t.Fatal("apply was allowed without a policy manager")
	}
}

type migrationTestApplier struct{ calls int }

func (a *migrationTestApplier) Apply(context.Context, []byte) error {
	a.calls++
	return nil
}
