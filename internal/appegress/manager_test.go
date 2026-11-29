package appegress

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestManagerInitializesAppliesAndEnsuresStableAssignment(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state", "registry.json")
	applier := &recordingRulesetApplier{}
	routes := []netip.Prefix{netip.MustParsePrefix("10.240.0.0/20")}
	manager := &Manager{
		RegistryPath: path,
		Applier:      applier,
		HostRoutes:   func() ([]netip.Prefix, error) { return routes, nil },
		DockerPools:  func() ([]netip.Prefix, error) { return []netip.Prefix{netip.MustParsePrefix("10.241.0.0/16")}, nil },
	}
	if err := manager.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	first, err := manager.Ensure(context.Background(), "media", Grants{Internet: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, assignment := range first.Assignments {
		prefix := netip.MustParsePrefix(assignment.IPv4)
		if prefix.Overlaps(netip.MustParsePrefix("10.240.0.0/20")) || prefix.Overlaps(netip.MustParsePrefix("10.241.0.0/16")) {
			t.Fatalf("assignment overlaps a host route or Docker pool: %#v", assignment)
		}
		if assignment.Name == "app" {
			routes = append(routes, prefix, netip.PrefixFrom(prefix.Addr().Next(), 32))
		}
	}
	second, err := manager.Ensure(context.Background(), "media", Grants{Internet: true})
	if err != nil {
		t.Fatal(err)
	}
	if !equalAssignments(first.Assignments, second.Assignments) {
		t.Fatalf("assignment changed on repeat: %#v != %#v", first, second)
	}
	before, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	after := cloneRegistry(before)
	if _, err := after.Ensure("media", Grants{Internet: true}, nil); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("repeat Ensure changed registry: before=%#v after=%#v", before, after)
	}
	if len(applier.rules) != 2 {
		t.Fatalf("ruleset applications = %d, want initial plus one changed ensure", len(applier.rules))
	}
	if _, err := Load(path); err != nil {
		t.Fatal(err)
	}
}

func TestManagerInspectIsReadOnlyAndReturnsExactAssignment(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "registry.json")
	applier := &recordingRulesetApplier{}
	manager := &Manager{RegistryPath: path, Applier: applier}
	if err := manager.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	want, err := manager.Ensure(context.Background(), "media", Grants{LAN: true})
	if err != nil {
		t.Fatal(err)
	}
	beforeData, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	beforeInfo, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	applyCount := len(applier.rules)

	got, err := manager.Inspect(context.Background(), "media")
	if err != nil {
		t.Fatalf("Inspect() error = %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Inspect() = %#v, want exact persisted assignment %#v", got, want)
	}
	afterData, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	afterInfo, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(afterData, beforeData) || !os.SameFile(beforeInfo, afterInfo) || !beforeInfo.ModTime().Equal(afterInfo.ModTime()) {
		t.Fatal("Inspect() changed the durable registry")
	}
	if len(applier.rules) != applyCount {
		t.Fatalf("Inspect() applied firewall rules: before=%d after=%d", applyCount, len(applier.rules))
	}
}

func TestManagerInspectFailsClosedForMissingOrMalformedAssignment(t *testing.T) {
	t.Run("missing registry does not create it", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "absent", "registry.json")
		applier := &recordingRulesetApplier{}
		manager := &Manager{RegistryPath: path, Applier: applier}
		if _, err := manager.Inspect(context.Background(), "media"); !errors.Is(err, ErrAssignmentNotFound) {
			t.Fatalf("Inspect() error = %v, want ErrAssignmentNotFound", err)
		}
		if _, err := os.Stat(filepath.Dir(path)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("Inspect() created a missing registry directory: %v", err)
		}
		if len(applier.rules) != 0 {
			t.Fatalf("Inspect() applied %d firewall rulesets", len(applier.rules))
		}
	})

	t.Run("missing app assignment", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "state", "registry.json")
		manager := &Manager{RegistryPath: path, Applier: &recordingRulesetApplier{}}
		if err := manager.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		if _, err := manager.Inspect(context.Background(), "media"); !errors.Is(err, ErrAssignmentNotFound) {
			t.Fatalf("Inspect() error = %v, want ErrAssignmentNotFound", err)
		}
	})

	t.Run("malformed registry is not reported as missing", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "registry.json")
		if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
		manager := &Manager{RegistryPath: path, Applier: &recordingRulesetApplier{}}
		if _, err := manager.Inspect(context.Background(), "media"); err == nil || errors.Is(err, ErrAssignmentNotFound) {
			t.Fatalf("Inspect() error = %v, want malformed-registry error", err)
		}
	})
}

func TestManagerDoesNotPublishAssignmentWhenRulesetApplyFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "registry.json")
	applier := &recordingRulesetApplier{}
	manager := &Manager{RegistryPath: path, Applier: applier}
	if err := manager.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	applier.err = errors.New("injected nft failure")
	if _, err := manager.Ensure(context.Background(), "media", Grants{Internet: true}); err == nil {
		t.Fatal("expected ruleset failure")
	}
	registry, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(registry.Apps) != 0 {
		t.Fatalf("failed ensure persisted app assignments: %#v", registry.Apps)
	}
}

func TestManagerReleaseRemovesReservationAndIsIdempotent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "registry.json")
	applier := &recordingRulesetApplier{}
	manager := &Manager{RegistryPath: path, Applier: applier}
	if err := manager.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Ensure(context.Background(), "media", Grants{Internet: true}); err != nil {
		t.Fatal(err)
	}
	if err := manager.Release(context.Background(), "media"); err != nil {
		t.Fatal(err)
	}
	registry, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(registry.Apps) != 0 || len(applier.rules) != 3 {
		t.Fatalf("release left reservations or skipped full ruleset apply: apps=%#v applies=%d", registry.Apps, len(applier.rules))
	}
	if err := manager.Release(context.Background(), "media"); err != nil {
		t.Fatalf("release of an already absent reservation should be idempotent: %v", err)
	}
	if len(applier.rules) != 3 {
		t.Fatalf("idempotent release unnecessarily reapplied policy: %d applies", len(applier.rules))
	}
}

func TestManagerReleaseRestoresReservationWhenRulesetApplyFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "registry.json")
	applier := &recordingRulesetApplier{}
	manager := &Manager{RegistryPath: path, Applier: applier}
	if err := manager.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	want, err := manager.Ensure(context.Background(), "media", Grants{Internet: true})
	if err != nil {
		t.Fatal(err)
	}
	applier.err = errors.New("injected nft failure")
	if err := manager.Release(context.Background(), "media"); err == nil {
		t.Fatal("release succeeded despite failed policy replacement")
	}
	registry, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(registry.Apps) != 1 || registry.Apps[0].AppID != "media" || !equalAssignments(registry.Apps[0].Assignments, want.Assignments) {
		t.Fatalf("failed release did not restore the previous reservation: %#v", registry.Apps)
	}
}

func TestManagerEnsureAndReleaseSerialize(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "registry.json")
	manager := &Manager{RegistryPath: path, Applier: &recordingRulesetApplier{}}
	if err := manager.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Ensure(context.Background(), "media", Grants{Internet: true}); err != nil {
		t.Fatal(err)
	}
	blocking := &blockingRulesetApplier{entered: make(chan struct{}), unblock: make(chan struct{})}
	manager.Applier = blocking

	releaseDone := make(chan error, 1)
	go func() { releaseDone <- manager.Release(context.Background(), "media") }()
	select {
	case <-blocking.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("release did not reach the serialized policy apply")
	}

	ensureStarted := make(chan struct{})
	ensureDone := make(chan error, 1)
	go func() {
		close(ensureStarted)
		_, err := manager.Ensure(context.Background(), "media", Grants{Internet: true})
		ensureDone <- err
	}()
	<-ensureStarted
	select {
	case err := <-ensureDone:
		t.Fatalf("Ensure passed an in-flight Release: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(blocking.unblock)
	if err := <-releaseDone; err != nil {
		t.Fatal(err)
	}
	if err := <-ensureDone; err != nil {
		t.Fatal(err)
	}
	registry, err := Load(path)
	if err != nil || len(registry.Apps) != 1 || registry.Apps[0].AppID != "media" {
		t.Fatalf("serialized release/ensure left unexpected registry: %#v, %v", registry, err)
	}
}

func TestManagerAcceptsImportedRangeInsideDockerAllocationPool(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "registry.json")
	registry, err := NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	registry.Apps = []AppAssignment{{AppID: "reader", Grants: Grants{Internet: true}, Assignments: []NetworkAssignment{
		{Name: "app", IPv4: "172.18.0.0/16", Imported: true},
		{Name: "internet", IPv4: "172.19.0.0/16", Imported: true},
	}}}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Save(path, registry); err != nil {
		t.Fatal(err)
	}
	applier := &recordingRulesetApplier{}
	manager := &Manager{RegistryPath: path, Applier: applier,
		DockerPools: func() ([]netip.Prefix, error) { return []netip.Prefix{netip.MustParsePrefix("172.16.0.0/12")}, nil }}
	if err := manager.Start(context.Background()); err != nil {
		t.Fatalf("start policy for imported Docker-assigned ranges: %v", err)
	}
	assignment, err := manager.Ensure(context.Background(), "reader", Grants{Internet: true})
	if err != nil {
		t.Fatalf("repeat ensure on imported Docker-assigned ranges: %v", err)
	}
	if assignment.Assignments[0].IPv4 != "172.18.0.0/16" || len(applier.rules) != 1 {
		t.Fatalf("imported assignment or ruleset changed: %#v; applies=%d", assignment, len(applier.rules))
	}
}

func TestManagerAdoptsExistingPrivateNetworkRangesAtomically(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "registry.json")
	routes := []netip.Prefix{netip.MustParsePrefix("172.18.0.0/16"), netip.MustParsePrefix("172.19.0.0/16")}
	applier := &recordingRulesetApplier{}
	manager := &Manager{RegistryPath: path, Applier: applier,
		HostRoutes:  func() ([]netip.Prefix, error) { return routes, nil },
		DockerPools: func() ([]netip.Prefix, error) { return []netip.Prefix{netip.MustParsePrefix("172.16.0.0/12")}, nil }}
	assignments := []NetworkAssignment{{Name: "app", IPv4: "172.18.0.0/16", Imported: true},
		{Name: "internet", IPv4: "172.19.0.0/16", Imported: true}}
	got, err := manager.Adopt(context.Background(), "reader", Grants{Internet: true}, assignments)
	if err != nil {
		t.Fatalf("adopt existing network IPAM: %v", err)
	}
	if len(got.Assignments) != 2 || got.Assignments[0].Name != "app" || got.Assignments[1].Name != "internet" {
		t.Fatalf("adopted network assignments = %#v", got.Assignments)
	}
	if _, err := manager.Adopt(context.Background(), "reader", Grants{Internet: true}, assignments); err != nil {
		t.Fatalf("repeat adoption should be idempotent: %v", err)
	}
	if len(applier.rules) != 2 {
		t.Fatalf("repeat adoption must reapply the complete policy while the service is inactive, got %d applies", len(applier.rules))
	}
	registry, err := Load(path)
	if err != nil || len(registry.Apps) != 1 {
		t.Fatalf("adopted registry = %#v, error=%v", registry, err)
	}
}

func TestManagerAdoptionRejectsMismatchAndRollsBackFailedFirstApply(t *testing.T) {
	assignments := []NetworkAssignment{{Name: "app", IPv4: "172.18.0.0/16", Imported: true},
		{Name: "internet", IPv4: "172.19.0.0/16", Imported: true}}
	path := filepath.Join(t.TempDir(), "state", "registry.json")
	applier := &recordingRulesetApplier{err: errors.New("injected nft failure")}
	manager := &Manager{RegistryPath: path, Applier: applier}
	if _, err := manager.Adopt(context.Background(), "reader", Grants{Internet: true}, assignments); err == nil {
		t.Fatal("expected failed policy application to reject adoption")
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("failed first migration left a registry file: %v", err)
	}

	applier.err = nil
	if _, err := manager.Adopt(context.Background(), "reader", Grants{Internet: true}, assignments); err != nil {
		t.Fatal(err)
	}
	changed := append([]NetworkAssignment(nil), assignments...)
	changed[1].IPv4 = "192.168.42.0/24"
	if _, err := manager.Adopt(context.Background(), "reader", Grants{Internet: true}, changed); err == nil {
		t.Fatal("changed observed IPAM was allowed to replace a durable assignment")
	}
	changedGrant := []NetworkAssignment{{Name: "app", IPv4: "172.18.0.0/16", Imported: true},
		{Name: "lan", IPv4: "172.19.0.0/16", Imported: true}}
	if _, err := manager.Adopt(context.Background(), "reader", Grants{LAN: true}, changedGrant); err == nil {
		t.Fatal("changed network grant was allowed to replace a durable assignment")
	}
	registry, err := Load(path)
	if err != nil || registry.Apps[0].Grants != (Grants{Internet: true}) || registry.Apps[0].Assignments[1].Name != "internet" || registry.Apps[0].Assignments[1].IPv4 != "172.19.0.0/16" {
		t.Fatalf("refused changed adoption modified registry: %#v error=%v", registry, err)
	}
}

func TestManagerAdoptionRejectsInvalidInventoryWithoutPersisting(t *testing.T) {
	valid := AppAssignment{AppID: "reader", Grants: Grants{Internet: true}, Assignments: []NetworkAssignment{
		{Name: "app", IPv4: "172.18.0.0/16", Imported: true},
		{Name: "internet", IPv4: "172.19.0.0/16", Imported: true},
	}}
	cases := []struct {
		name     string
		observed []AppAssignment
	}{
		{name: "invalid app ID", observed: []AppAssignment{{AppID: "../reader", Grants: Grants{}, Assignments: []NetworkAssignment{{Name: "app", IPv4: "172.18.0.0/16", Imported: true}}}}},
		{name: "duplicate app IDs", observed: []AppAssignment{valid, valid}},
		{name: "missing granted network", observed: []AppAssignment{{AppID: "reader", Grants: Grants{Internet: true}, Assignments: []NetworkAssignment{{Name: "app", IPv4: "172.18.0.0/16", Imported: true}}}}},
		{name: "extra network without grant", observed: []AppAssignment{{AppID: "reader", Grants: Grants{}, Assignments: valid.Assignments}}},
		{name: "duplicate network role", observed: []AppAssignment{{AppID: "reader", Grants: Grants{Internet: true}, Assignments: []NetworkAssignment{{Name: "app", IPv4: "172.18.0.0/16", Imported: true}, {Name: "app", IPv4: "172.19.0.0/16", Imported: true}}}}},
		{name: "overlap between apps", observed: []AppAssignment{valid, {AppID: "media", Grants: Grants{}, Assignments: []NetworkAssignment{{Name: "app", IPv4: "172.18.0.0/16", Imported: true}}}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "state", "registry.json")
			applier := &recordingRulesetApplier{}
			manager := &Manager{RegistryPath: path, Applier: applier}
			if _, err := manager.AdoptMany(context.Background(), tc.observed); err == nil {
				t.Fatal("invalid observed network inventory was accepted")
			}
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				t.Fatalf("rejected inventory left a registry behind: %v", err)
			}
			if len(applier.rules) != 0 {
				t.Fatalf("rejected inventory applied %d firewall rulesets", len(applier.rules))
			}
		})
	}
}

func TestManagerAdoptionRejectsUnownedOverlappingHostRoute(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "registry.json")
	manager := &Manager{RegistryPath: path, Applier: &recordingRulesetApplier{},
		HostRoutes: func() ([]netip.Prefix, error) { return []netip.Prefix{netip.MustParsePrefix("172.18.0.0/15")}, nil }}
	assignments := []NetworkAssignment{{Name: "app", IPv4: "172.18.0.0/16", Imported: true}}
	if _, err := manager.Adopt(context.Background(), "reader", Grants{}, assignments); err == nil {
		t.Fatal("imported app network overlapping an unowned host route was accepted")
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("host-route collision left a registry behind: %v", err)
	}
}

func TestDockerConfigPrefixesReadsOnlyAllocationSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "daemon.json")
	data := `{"log-driver":"json-file","bip":"172.30.0.1/16","fixed-cidr-v6":"fd01::/64","default-address-pools":[{"base":"10.0.0.0/8","size":24}]}`
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	prefixes, err := DockerConfigPrefixes(path)
	if err != nil {
		t.Fatal(err)
	}
	wants := []string{"172.30.0.0/16", "fd01::/64", "10.0.0.0/8"}
	for _, want := range wants {
		if !hasPrefix(prefixes, want) {
			t.Errorf("Docker prefixes %v do not contain %s", prefixes, want)
		}
	}
}

func TestDockerConfigPrefixesRejectsDuplicateAndInvalidPools(t *testing.T) {
	path := filepath.Join(t.TempDir(), "daemon.json")
	for _, data := range []string{
		`{"bip":"172.17.0.1/16","bip":"172.18.0.1/16"}`,
		`{"default-address-pools":[{"base":"10.0.0.0/8","size":7}]}`,
	} {
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := DockerConfigPrefixes(path); err == nil {
			t.Fatalf("expected invalid Docker configuration to fail: %s", data)
		}
	}
	if strings.Contains(filepath.Clean(path), "..") {
		t.Fatal("test path unexpectedly traverses a parent")
	}
}

type recordingRulesetApplier struct {
	rules [][]byte
	err   error
}

type blockingRulesetApplier struct {
	entered chan struct{}
	unblock chan struct{}
	once    sync.Once
}

func (a *blockingRulesetApplier) Apply(_ context.Context, _ []byte) error {
	a.once.Do(func() {
		close(a.entered)
		<-a.unblock
	})
	return nil
}

func (f *recordingRulesetApplier) Apply(_ context.Context, rules []byte) error {
	f.rules = append(f.rules, append([]byte(nil), rules...))
	return f.err
}

func hasPrefix(prefixes []netip.Prefix, value string) bool {
	want := netip.MustParsePrefix(value)
	for _, prefix := range prefixes {
		if prefix == want {
			return true
		}
	}
	return false
}
