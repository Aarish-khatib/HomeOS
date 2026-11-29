package appegress

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"sync"
)

type RulesetApplier interface {
	Apply(context.Context, []byte) error
}

type PrefixReader func() ([]netip.Prefix, error)

var ErrAssignmentNotFound = errors.New("app egress assignment not found")

type Manager struct {
	RegistryPath string
	Applier      RulesetApplier
	HostRoutes   PrefixReader
	DockerPools  PrefixReader
	mu           sync.Mutex
}

func (m *Manager) Start(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Applier == nil {
		return errors.New("app egress ruleset applier is required")
	}
	if err := m.ensureRegistryDirectory(); err != nil {
		return err
	}
	registry, err := m.loadOrCreateRegistry()
	if err != nil {
		return err
	}
	hostRoutes, err := m.hostRoutePrefixes(registry)
	if err != nil {
		return err
	}
	dockerPools, err := m.dockerPoolPrefixes()
	if err != nil {
		return err
	}
	for _, app := range registry.Apps {
		for _, assignment := range app.Assignments {
			p4 := netip.MustParsePrefix(assignment.IPv4)
			if overlapsAny(p4, hostRoutes) || !assignment.Imported && overlapsAny(p4, dockerPools) {
				return errors.New("existing HomeOS network assignment overlaps an unowned host route or Docker pool")
			}
			if assignment.IPv6 != "" {
				p6 := netip.MustParsePrefix(assignment.IPv6)
				if overlapsAny(p6, hostRoutes) || !assignment.Imported && overlapsAny(p6, dockerPools) {
					return errors.New("existing HomeOS network assignment overlaps an unowned host route or Docker pool")
				}
			}
		}
	}
	rules, err := BuildRuleset(registry)
	if err != nil {
		return err
	}
	if err := m.Applier.Apply(ctx, rules); err != nil {
		return err
	}
	return nil
}

func (m *Manager) Ensure(ctx context.Context, appID string, grants Grants) (AppAssignment, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Applier == nil {
		return AppAssignment{}, errors.New("app egress ruleset applier is required")
	}
	registry, err := m.loadOrCreateRegistry()
	if err != nil {
		return AppAssignment{}, err
	}
	previous := cloneRegistry(registry)
	hostRoutes, err := m.hostRoutePrefixes(registry)
	if err != nil {
		return AppAssignment{}, err
	}
	dockerPools, err := m.dockerPoolPrefixes()
	if err != nil {
		return AppAssignment{}, err
	}
	for _, app := range registry.Apps {
		for _, existing := range app.Assignments {
			if !existing.Imported {
				continue
			}
			p4, _ := netip.ParsePrefix(existing.IPv4)
			if overlapsAny(p4, hostRoutes) {
				return AppAssignment{}, errors.New("existing imported app network overlaps an unowned host route")
			}
			if existing.IPv6 != "" {
				p6, _ := netip.ParsePrefix(existing.IPv6)
				if overlapsAny(p6, hostRoutes) {
					return AppAssignment{}, errors.New("existing imported app network overlaps an unowned host route")
				}
			}
		}
	}
	blocked := append(append([]netip.Prefix(nil), hostRoutes...), dockerPools...)
	assignment, err := registry.Ensure(appID, grants, blocked)
	if err != nil {
		return AppAssignment{}, err
	}
	if reflect.DeepEqual(previous, registry) {
		return assignment, nil
	}
	rules, err := BuildRuleset(registry)
	if err != nil {
		return AppAssignment{}, err
	}
	if err := Save(m.RegistryPath, registry); err != nil {
		return AppAssignment{}, err
	}
	if err := m.Applier.Apply(ctx, rules); err != nil {
		// No Compose operation may follow a policy failure. Restore durable
		// metadata where possible; the prior nftables transaction remains live.
		_ = Save(m.RegistryPath, previous)
		return AppAssignment{}, err
	}
	return assignment, nil
}

// Inspect returns an existing durable assignment without allocating a subnet,
// changing registry state, or applying firewall rules. It is used by explicit
// app removal to build the exact Compose project that was previously installed.
func (m *Manager) Inspect(ctx context.Context, appID string) (AppAssignment, error) {
	if !validAppID(appID) {
		return AppAssignment{}, errors.New("invalid app ID")
	}
	if err := ctx.Err(); err != nil {
		return AppAssignment{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return AppAssignment{}, err
	}
	registry, err := Load(m.RegistryPath)
	if errors.Is(err, os.ErrNotExist) {
		return AppAssignment{}, ErrAssignmentNotFound
	}
	if err != nil {
		return AppAssignment{}, err
	}
	for _, assignment := range registry.Apps {
		if assignment.AppID != appID {
			continue
		}
		assignment.Assignments = append([]NetworkAssignment(nil), assignment.Assignments...)
		return assignment, nil
	}
	return AppAssignment{}, ErrAssignmentNotFound
}

// Release removes a reservation only when the trusted host helper has already
// verified that the app's exact Docker networks and endpoints are absent.
// The service itself has no Docker socket and accepts only this typed app ID.
func (m *Manager) Release(ctx context.Context, appID string) error {
	if !validAppID(appID) {
		return errors.New("invalid app ID")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Applier == nil {
		return errors.New("app egress ruleset applier is required")
	}
	registry, err := Load(m.RegistryPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	previous := cloneRegistry(registry)
	found := false
	apps := make([]AppAssignment, 0, len(registry.Apps))
	for _, app := range registry.Apps {
		if app.AppID == appID {
			found = true
			continue
		}
		apps = append(apps, app)
	}
	if !found {
		return nil
	}
	registry.Apps = apps
	if err := registry.Validate(); err != nil {
		return err
	}
	rules, err := BuildRuleset(registry)
	if err != nil {
		return err
	}
	if err := Save(m.RegistryPath, registry); err != nil {
		return err
	}
	if err := m.Applier.Apply(ctx, rules); err != nil {
		if restoreErr := Save(m.RegistryPath, previous); restoreErr != nil {
			return errors.New("egress release failed and its reservation could not be restored")
		}
		return err
	}
	return nil
}

// Adopt records the observed IPAM of an existing HomeOS app's exact network
// set and installs policy before a caller may reconcile that app with Compose.
// Imported ranges are accepted only after registry validation and the host
// route check; they are never allocated or inferred by the registry itself.
func (m *Manager) Adopt(ctx context.Context, appID string, grants Grants, assignments []NetworkAssignment) (AppAssignment, error) {
	adopted, err := m.AdoptMany(ctx, []AppAssignment{{AppID: appID, Grants: grants, Assignments: assignments}})
	if err != nil {
		return AppAssignment{}, err
	}
	return adopted[0], nil
}

// AdoptMany installs one complete registry transaction for the observed
// existing HomeOS network inventory. It is used by the pre-upgrade migration
// command so a failed policy apply cannot leave only some apps protected.
func (m *Manager) AdoptMany(ctx context.Context, observed []AppAssignment) ([]AppAssignment, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Applier == nil || len(observed) == 0 || len(observed) > MaxApps {
		return nil, errors.New("app egress migration request is invalid")
	}
	if err := m.ensureRegistryDirectory(); err != nil {
		return nil, err
	}
	registry, err := Load(m.RegistryPath)
	registryExists := err == nil
	if errors.Is(err, os.ErrNotExist) {
		registry, err = NewRegistry()
	}
	if err != nil {
		return nil, err
	}
	previous := cloneRegistry(registry)
	byApp := make(map[string]AppAssignment, len(registry.Apps))
	for _, app := range registry.Apps {
		byApp[app.AppID] = app
	}
	requestedIDs := make(map[string]bool, len(observed))
	for _, app := range observed {
		if !validAppID(app.AppID) || requestedIDs[app.AppID] {
			return nil, errors.New("existing app migration contains a duplicate or invalid app ID")
		}
		requestedIDs[app.AppID] = true
		wanted := requiredNetworks(app.Grants)
		wantedSet := make(map[string]struct{}, len(wanted))
		for _, name := range wanted {
			wantedSet[name] = struct{}{}
		}
		if len(app.Assignments) != len(wanted) {
			return nil, errors.New("existing app network set does not match its grants")
		}
		seen := make(map[string]bool, len(app.Assignments))
		for _, assignment := range app.Assignments {
			if _, expected := wantedSet[assignment.Name]; !assignment.Imported || !expected || seen[assignment.Name] {
				return nil, errors.New("existing app network assignment is invalid or duplicated")
			}
			seen[assignment.Name] = true
		}
		for _, name := range wanted {
			if !seen[name] {
				return nil, errors.New("existing app network assignment is missing")
			}
		}
		sort.Slice(app.Assignments, func(i, j int) bool { return app.Assignments[i].Name < app.Assignments[j].Name })
		if current, exists := byApp[app.AppID]; exists {
			if !reflect.DeepEqual(current, app) {
				return nil, errors.New("existing app registry assignment differs from observed network IPAM")
			}
			continue
		}
		registry.Apps = append(registry.Apps, app)
		byApp[app.AppID] = app
	}
	sort.Slice(registry.Apps, func(i, j int) bool { return registry.Apps[i].AppID < registry.Apps[j].AppID })
	if err := registry.Validate(); err != nil {
		return nil, err
	}
	hostRoutes, err := m.hostRoutePrefixes(registry)
	if err != nil {
		return nil, err
	}
	dockerPools, err := m.dockerPoolPrefixes()
	if err != nil {
		return nil, err
	}
	for _, app := range registry.Apps {
		for _, assignment := range app.Assignments {
			p4, _ := netip.ParsePrefix(assignment.IPv4)
			if overlapsAny(p4, hostRoutes) || !assignment.Imported && overlapsAny(p4, dockerPools) {
				return nil, errors.New("existing app network overlaps an unowned host route or Docker pool")
			}
			if assignment.IPv6 != "" {
				p6, _ := netip.ParsePrefix(assignment.IPv6)
				if overlapsAny(p6, hostRoutes) || !assignment.Imported && overlapsAny(p6, dockerPools) {
					return nil, errors.New("existing app network overlaps an unowned host route or Docker pool")
				}
			}
		}
	}
	rules, err := BuildRuleset(registry)
	if err != nil {
		return nil, err
	}
	changed := !reflect.DeepEqual(previous, registry)
	if changed {
		if err := Save(m.RegistryPath, registry); err != nil {
			return nil, err
		}
	}
	if err := m.Applier.Apply(ctx, rules); err != nil {
		if changed {
			if registryExists {
				if restoreErr := Save(m.RegistryPath, previous); restoreErr != nil {
					return nil, errors.New("egress migration failed and registry rollback failed")
				}
			} else if removeErr := removeRegistryAndSync(filepath.Dir(m.RegistryPath), m.RegistryPath); removeErr != nil {
				return nil, errors.New("egress migration failed and new registry cleanup failed")
			}
		}
		return nil, errors.New("egress migration policy could not be applied")
	}
	result := make([]AppAssignment, 0, len(observed))
	for _, app := range observed {
		result = append(result, byApp[app.AppID])
	}
	return result, nil
}

func removeRegistryAndSync(directory, path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	dir, err := os.Open(directory)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func (m *Manager) loadOrCreateRegistry() (Registry, error) {
	registry, err := Load(m.RegistryPath)
	if err == nil {
		return registry, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return Registry{}, err
	}
	registry, err = NewRegistry()
	if err != nil {
		return Registry{}, err
	}
	if err := Save(m.RegistryPath, registry); err != nil {
		return Registry{}, err
	}
	return registry, nil
}

func (m *Manager) ensureRegistryDirectory() error {
	if !filepath.IsAbs(m.RegistryPath) || filepath.Clean(m.RegistryPath) != m.RegistryPath {
		return errors.New("app egress registry path is invalid")
	}
	path := filepath.Dir(m.RegistryPath)
	if err := os.MkdirAll(path, 0o700); err != nil {
		return err
	}
	return validateRegistryDirectory(path)
}

func (m *Manager) blockedPrefixes(registry Registry) ([]netip.Prefix, error) {
	hostRoutes, err := m.hostRoutePrefixes(registry)
	if err != nil {
		return nil, err
	}
	dockerPools, err := m.dockerPoolPrefixes()
	if err != nil {
		return nil, err
	}
	return append(hostRoutes, dockerPools...), nil
}

func (m *Manager) hostRoutePrefixes(registry Registry) ([]netip.Prefix, error) {
	var result []netip.Prefix
	if m.HostRoutes != nil {
		routes, err := m.HostRoutes()
		if err != nil {
			return nil, fmt.Errorf("inspect host routes: %w", err)
		}
		for _, route := range routes {
			managed := false
			for _, app := range registry.Apps {
				for _, assignment := range app.Assignments {
					for _, value := range []string{assignment.IPv4, assignment.IPv6} {
						owned, parseErr := netip.ParsePrefix(value)
						if parseErr == nil && owned.Addr().Is4() == route.Addr().Is4() && owned.Contains(route.Addr()) && route.Bits() >= owned.Bits() {
							managed = true
							break
						}
					}
					if managed {
						break
					}
				}
				if managed {
					break
				}
			}
			if !managed {
				result = appendUniquePrefix(result, route)
			}
		}
	}
	return result, nil
}

func (m *Manager) dockerPoolPrefixes() ([]netip.Prefix, error) {
	var result []netip.Prefix
	if m.DockerPools != nil {
		pools, err := m.DockerPools()
		if err != nil {
			return nil, fmt.Errorf("inspect Docker address pools: %w", err)
		}
		result = append(result, pools...)
	}
	return result, nil
}

func cloneRegistry(value Registry) Registry {
	copyValue := value
	if value.ManagementCIDRs != nil {
		copyValue.ManagementCIDRs = append([]string{}, value.ManagementCIDRs...)
	}
	copyValue.Apps = make([]AppAssignment, len(value.Apps))
	for i, app := range value.Apps {
		copyValue.Apps[i] = app
		copyValue.Apps[i].Assignments = append([]NetworkAssignment(nil), app.Assignments...)
	}
	return copyValue
}

// DockerConfigPrefixes reads only Docker's address-allocation settings. It
// does not connect to the Docker socket or execute a Docker command.
func DockerConfigPrefixes(path string) ([]netip.Prefix, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("Docker configuration path is invalid")
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(data) > 1<<20 {
		return nil, errors.New("Docker configuration exceeds the supported size")
	}
	if err := rejectDuplicateJSONKeys(data); err != nil {
		return nil, err
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, errors.New("Docker configuration is not valid JSON")
	}
	var prefixes []netip.Prefix
	for _, key := range []string{"bip", "fixed-cidr", "fixed-cidr-v6"} {
		value, ok := raw[key]
		if !ok {
			continue
		}
		var text string
		if err := json.Unmarshal(value, &text); err != nil {
			return nil, fmt.Errorf("Docker %s setting is invalid", key)
		}
		prefix, err := netip.ParsePrefix(text)
		if err != nil {
			return nil, fmt.Errorf("Docker %s prefix is invalid", key)
		}
		prefixes = appendUniquePrefix(prefixes, prefix.Masked())
	}
	if value, ok := raw["default-address-pools"]; ok {
		var pools []struct {
			Base string `json:"base"`
			Size int    `json:"size"`
		}
		if err := json.Unmarshal(value, &pools); err != nil || len(pools) > 64 {
			return nil, errors.New("Docker default-address-pools setting is invalid")
		}
		for _, pool := range pools {
			base, err := netip.ParsePrefix(pool.Base)
			if err != nil || base != base.Masked() || pool.Size < base.Bits() || pool.Size > base.Addr().BitLen() {
				return nil, errors.New("Docker default-address-pools entry is invalid")
			}
			prefixes = appendUniquePrefix(prefixes, base)
		}
	}
	return prefixes, nil
}
