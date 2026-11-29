package appegress

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEnsureAllocatesStableDualStackAssignments(t *testing.T) {
	registry, err := NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	blocked := []netip.Prefix{netip.MustParsePrefix("172.16.0.0/16"), netip.MustParsePrefix("fe80::/10")}
	first, err := registry.Ensure("reader", Grants{LAN: true, Internet: true}, blocked)
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Assignments) != 3 {
		t.Fatalf("assignments = %#v, want app, lan, internet", first.Assignments)
	}
	for _, assignment := range first.Assignments {
		v4 := netip.MustParsePrefix(assignment.IPv4)
		v6 := netip.MustParsePrefix(assignment.IPv6)
		if v4.Bits() != 24 || v6.Bits() != 64 || !v4.Addr().Is4() || !v6.Addr().Is6() || v4.Overlaps(blocked[0]) || v6.Overlaps(blocked[1]) {
			t.Fatalf("assignment overlaps a blocked prefix or has wrong shape: %#v", assignment)
		}
	}
	second, err := registry.Ensure("reader", Grants{LAN: true, Internet: true}, blocked)
	if err != nil {
		t.Fatal(err)
	}
	if !equalAssignments(first.Assignments, second.Assignments) {
		t.Fatalf("assignment changed across ensure: first=%#v second=%#v", first, second)
	}
	if err := registry.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestEnsureRejectsHostRouteCollisionAndExhaustion(t *testing.T) {
	registry, err := NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.Ensure("reader", Grants{}, []netip.Prefix{DefaultIPv4Pool}); err == nil {
		t.Fatal("expected complete IPv4 pool collision to fail")
	}
	registry.IPv4Pool = "172.16.0.0/24"
	if _, err := registry.Ensure("one", Grants{}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.Ensure("two", Grants{}, nil); err == nil {
		t.Fatal("expected exhausted /24 pool to fail")
	}
}

func TestValidateRejectsOverlapAndGrantAssignmentMismatch(t *testing.T) {
	registry, err := NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	assignment, err := registry.Ensure("reader", Grants{Internet: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	second, err := registry.Ensure("writer", Grants{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	registry.Apps[1].Assignments[0].IPv4 = assignment.Assignments[0].IPv4
	if err := registry.Validate(); err == nil {
		t.Fatal("expected duplicate IPv4 assignment to be rejected")
	}
	registry.Apps[1] = second
	registry.Apps[1].Grants.Internet = true
	if err := registry.Validate(); err == nil {
		t.Fatal("expected grant and assignment mismatch to be rejected")
	}
}

func TestValidateRejectsNonPrivateAndNonCanonicalPools(t *testing.T) {
	registry, err := NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	registry.IPv4Pool = "8.8.8.0/24"
	if err := registry.Validate(); err == nil {
		t.Fatal("expected public allocation pool to be rejected")
	}
	registry.IPv4Pool = "172.16.1.1/24"
	if err := registry.Validate(); err == nil {
		t.Fatal("expected noncanonical allocation pool to be rejected")
	}
}

func TestRegistryPreservesImportedPrivateIPv4OnlyNetworks(t *testing.T) {
	registry, err := NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	registry.Apps = []AppAssignment{{AppID: "reader", Grants: Grants{Internet: true}, Assignments: []NetworkAssignment{
		{Name: "app", IPv4: "172.18.0.0/16", Imported: true},
		{Name: "internet", IPv4: "192.168.42.0/24", Imported: true},
	}}}
	if err := registry.Validate(); err != nil {
		t.Fatalf("validate imported private IPv4-only ranges: %v", err)
	}
	got, err := registry.Ensure("reader", Grants{Internet: true}, []netip.Prefix{netip.MustParsePrefix("172.16.0.0/12")})
	if err != nil {
		t.Fatalf("preserve imported ranges that overlap Docker's address pool: %v", err)
	}
	if !got.Assignments[0].Imported || got.Assignments[0].IPv4 != "172.18.0.0/16" || got.Assignments[0].IPv6 != "" {
		t.Fatalf("imported range changed: %#v", got.Assignments)
	}
}

func TestRegistryRejectsUnsafeImportedRanges(t *testing.T) {
	for _, tc := range []struct {
		name       string
		assignment NetworkAssignment
	}{
		{name: "public IPv4", assignment: NetworkAssignment{Name: "app", IPv4: "8.8.8.0/24", Imported: true}},
		{name: "range escapes private IPv4", assignment: NetworkAssignment{Name: "app", IPv4: "10.0.0.0/7", Imported: true}},
		{name: "non-ULA IPv6", assignment: NetworkAssignment{Name: "app", IPv4: "172.18.0.0/16", IPv6: "2001:db8::/64", Imported: true}},
		{name: "missing IPv6 without import marker", assignment: NetworkAssignment{Name: "app", IPv4: "10.240.0.0/24"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			registry, err := NewRegistry()
			if err != nil {
				t.Fatal(err)
			}
			registry.Apps = []AppAssignment{{AppID: "reader", Assignments: []NetworkAssignment{tc.assignment}}}
			if err := registry.Validate(); err == nil {
				t.Fatal("unsafe imported network was accepted")
			}
		})
	}
}

func TestSaveLoadAndRejectUnsafeRegistryFiles(t *testing.T) {
	registry, err := NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.Ensure("reader", Grants{Internet: true}, nil); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "registry.json")
	if err := Save(path, registry); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := loaded.Validate(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("registry mode = %v, error=%v; want 0600", info.Mode(), err)
	}

	data, err := json.Marshal(registry)
	if err != nil {
		t.Fatal(err)
	}
	duplicate := strings.Replace(string(data), `"version":1`, `"version":1,"version":1`, 1)
	if err := os.WriteFile(path, []byte(duplicate), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("duplicate key error = %v", err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("expected group/world-accessible registry directory to be rejected")
	}
}

func equalAssignments(a, b []NetworkAssignment) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
