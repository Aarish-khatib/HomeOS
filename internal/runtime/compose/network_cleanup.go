package compose

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

type dockerNetworkInspection struct {
	Name string `json:"Name"`
	IPAM struct {
		Config []struct {
			Subnet string `json:"Subnet"`
		} `json:"Config"`
	} `json:"IPAM"`
	Containers map[string]json.RawMessage `json:"Containers"`
}

// removeAndVerifyManagedNetworks removes only expected HomeOS app networks
// whose inspected name and IPAM exactly match the durable assignment and whose
// endpoint map is empty. It then checks Docker's live inventory again.
func removeAndVerifyManagedNetworks(ctx context.Context, executor Executor, binary, appID string, assignments map[string]NetworkAssignment) error {
	if validateAppID(appID) != nil || !strings.HasPrefix(binary, "/") || len(assignments) == 0 || len(assignments) > 3 {
		return errors.New("managed app network cleanup request is invalid")
	}
	if executor == nil {
		executor = ExecRunner{}
	}
	expected := make(map[string][]string, len(assignments))
	for role, assignment := range assignments {
		if role != "app" && role != "lan" && role != "internet" {
			return errors.New("managed app network assignment has an unknown role")
		}
		name := "homeos_" + appID + "_" + role
		prefixes := make([]string, 0, 2)
		for _, raw := range []string{assignment.IPv4, assignment.IPv6} {
			if raw == "" {
				continue
			}
			prefix, err := netip.ParsePrefix(raw)
			if err != nil || prefix.String() != raw || prefix != prefix.Masked() {
				return errors.New("managed app network assignment contains an invalid prefix")
			}
			prefixes = append(prefixes, prefix.String())
		}
		if len(prefixes) == 0 || len(prefixes) > 2 {
			return errors.New("managed app network assignment contains no prefixes")
		}
		sort.Strings(prefixes)
		expected[name] = prefixes
	}
	prefix := "homeos_" + appID + "_"
	initial, err := dockerNetworkNames(ctx, executor, binary)
	if err != nil {
		return err
	}
	for _, name := range initial {
		if strings.HasPrefix(name, prefix) {
			if _, ok := expected[name]; !ok {
				return fmt.Errorf("unexpected HomeOS network remains for app %q", appID)
			}
		}
	}
	for name, wantPrefixes := range expected {
		if !containsString(initial, name) {
			continue
		}
		output, err := executor.Run(ctx, binary, "/", "network", "inspect", name)
		if err != nil {
			return fmt.Errorf("inspect managed Docker network %s: %w", name, err)
		}
		var inspected []dockerNetworkInspection
		if err := json.Unmarshal(output, &inspected); err != nil || len(inspected) != 1 || inspected[0].Name != name {
			return fmt.Errorf("Docker returned ambiguous inspection data for managed network %s", name)
		}
		actualPrefixes := make([]string, 0, len(inspected[0].IPAM.Config))
		for _, config := range inspected[0].IPAM.Config {
			parsed, err := netip.ParsePrefix(config.Subnet)
			if err != nil || parsed.String() != config.Subnet || parsed != parsed.Masked() {
				return fmt.Errorf("managed Docker network %s has invalid IPAM", name)
			}
			actualPrefixes = append(actualPrefixes, parsed.String())
		}
		sort.Strings(actualPrefixes)
		if !equalStringSlices(actualPrefixes, wantPrefixes) {
			return fmt.Errorf("managed Docker network %s does not match its reserved IPAM", name)
		}
		if len(inspected[0].Containers) != 0 {
			return fmt.Errorf("managed Docker network %s still has attached endpoints", name)
		}
		if _, err := executor.Run(ctx, binary, "/", "network", "rm", name); err != nil {
			return fmt.Errorf("remove empty managed Docker network %s: %w", name, err)
		}
	}
	remaining, err := dockerNetworkNames(ctx, executor, binary)
	if err != nil {
		return err
	}
	for _, name := range remaining {
		if strings.HasPrefix(name, prefix) {
			return fmt.Errorf("managed Docker network %s remains after cleanup", name)
		}
	}
	return nil
}

func dockerNetworkNames(ctx context.Context, executor Executor, binary string) ([]string, error) {
	output, err := executor.Run(ctx, binary, "/", "network", "ls", "--format", "{{.Name}}")
	if err != nil {
		return nil, fmt.Errorf("inspect Docker network inventory: %w", err)
	}
	names := strings.Fields(string(output))
	seen := make(map[string]struct{}, len(names))
	for _, name := range names {
		if strings.ContainsAny(name, "\x00\r\n") {
			return nil, errors.New("Docker returned invalid network inventory")
		}
		if _, exists := seen[name]; exists {
			return nil, errors.New("Docker returned duplicate network names")
		}
		seen[name] = struct{}{}
	}
	return names, nil
}

func equalStringSlices(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}
