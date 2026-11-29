//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"

	"homeos/internal/appegress"
)

const (
	defaultDockerBinary  = "/usr/bin/docker"
	maxMigrationList     = 1 << 20
	maxMigrationInspect  = 256 << 10
	maxMigrationNetworks = appegress.MaxApps * 3
)

type dockerNetworkIPAM struct {
	Subnet  string `json:"Subnet"`
	IPRange string `json:"IPRange"`
	Gateway string `json:"Gateway"`
}

type dockerNetworkInspect struct {
	Name       string            `json:"Name"`
	Driver     string            `json:"Driver"`
	Scope      string            `json:"Scope"`
	EnableIPv4 bool              `json:"EnableIPv4"`
	EnableIPv6 bool              `json:"EnableIPv6"`
	Internal   bool              `json:"Internal"`
	Attachable bool              `json:"Attachable"`
	Ingress    bool              `json:"Ingress"`
	ConfigOnly bool              `json:"ConfigOnly"`
	Labels     map[string]string `json:"Labels"`
	Options    map[string]string `json:"Options"`
	IPAM       struct {
		Driver  string              `json:"Driver"`
		Options map[string]string   `json:"Options"`
		Config  []dockerNetworkIPAM `json:"Config"`
	} `json:"IPAM"`
}

type networkInspector interface {
	ListHomeOSNetworks(context.Context) ([]dockerNetworkInspect, error)
}

type dockerCLIInspector struct{ Binary string }

func (d dockerCLIInspector) ListHomeOSNetworks(ctx context.Context) ([]dockerNetworkInspect, error) {
	if d.Binary == "" {
		return nil, errors.New("Docker binary is not configured")
	}
	namesOutput, err := runMigrationCommand(ctx, d.Binary, maxMigrationList, "network", "ls", "--format", "{{.Name}}")
	if err != nil {
		return nil, errors.New("Docker network inventory could not be read")
	}
	var names []string
	for _, line := range strings.Split(string(namesOutput), "\n") {
		name := strings.TrimSpace(line)
		if strings.HasPrefix(name, "homeos_") {
			if name == "homeos_" || len(name) > 255 {
				return nil, errors.New("Docker contains an invalid HomeOS network name")
			}
			names = append(names, name)
		}
	}
	if len(names) > maxMigrationNetworks {
		return nil, errors.New("Docker contains too many HomeOS networks to migrate")
	}
	sort.Strings(names)
	networks := make([]dockerNetworkInspect, 0, len(names))
	for _, name := range names {
		if _, _, err := parseManagedNetworkName(name); err != nil {
			return nil, err
		}
		output, err := runMigrationCommand(ctx, d.Binary, maxMigrationInspect, "network", "inspect", "--format", "{{json .}}", name)
		if err != nil {
			return nil, errors.New("a HomeOS Docker network could not be inspected")
		}
		decoded, err := decodeDockerNetworkInspect(name, output)
		if err != nil {
			return nil, errors.New("Docker returned an invalid HomeOS network inspection")
		}
		networks = append(networks, decoded)
	}
	return networks, nil
}

func decodeDockerNetworkInspect(name string, data []byte) (dockerNetworkInspect, error) {
	var decoded dockerNetworkInspect
	if err := json.Unmarshal(data, &decoded); err != nil || decoded.Name != name {
		return dockerNetworkInspect{}, errors.New("Docker returned an invalid HomeOS network inspection")
	}
	return decoded, nil
}

func runMigrationCommand(parent context.Context, binary string, maxOutput int, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(parent, 15*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, binary, args...)
	stdout := &migrationOutput{limit: maxOutput}
	stderr := &migrationOutput{limit: 16 << 10}
	command.Stdout = stdout
	command.Stderr = stderr
	if err := command.Run(); err != nil || stdout.exceeded || stderr.exceeded {
		return nil, errors.New("fixed Docker inspection command failed or exceeded its output bound")
	}
	return append([]byte(nil), stdout.Bytes()...), nil
}

type migrationOutput struct {
	bytes.Buffer
	limit    int
	exceeded bool
}

func (b *migrationOutput) Write(value []byte) (int, error) {
	remaining := b.limit - b.Len()
	if len(value) > remaining {
		if remaining > 0 {
			_, _ = b.Buffer.Write(value[:remaining])
		}
		b.exceeded = true
		return len(value), nil
	}
	return b.Buffer.Write(value)
}

func parseManagedNetworkName(name string) (string, string, error) {
	if !strings.HasPrefix(name, "homeos_") {
		return "", "", errors.New("Docker contains an unexpected network in the HomeOS namespace")
	}
	rest := strings.TrimPrefix(name, "homeos_")
	separator := strings.LastIndexByte(rest, '_')
	if separator <= 0 {
		return "", "", errors.New("Docker contains an unrecognized HomeOS network name")
	}
	appID, role := rest[:separator], rest[separator+1:]
	if !migrationValidAppID(appID) || role != "app" && role != "lan" && role != "internet" || name != "homeos_"+appID+"_"+role {
		return "", "", errors.New("Docker contains an unrecognized HomeOS network name")
	}
	return appID, role, nil
}

func migrationValidAppID(value string) bool {
	if len(value) == 0 || len(value) > 63 || !((value[0] >= 'a' && value[0] <= 'z') || value[0] >= '0' && value[0] <= '9') {
		return false
	}
	for _, char := range value {
		if !(char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || char == '.' || char == '_' || char == '-') {
			return false
		}
	}
	return true
}

func buildMigrationPlan(networks []dockerNetworkInspect) ([]appegress.AppAssignment, error) {
	byApp := make(map[string]map[string]appegress.NetworkAssignment)
	for _, network := range networks {
		appID, role, err := parseManagedNetworkName(network.Name)
		if err != nil {
			return nil, err
		}
		composeNetwork := role
		if role == "app" {
			composeNetwork = "private"
		}
		if network.Driver != "bridge" || network.Scope != "local" || network.Internal != (role == "app") ||
			network.Attachable || network.Ingress || network.ConfigOnly || len(network.Options) != 0 ||
			network.Labels["com.docker.compose.project"] != appID || network.Labels["com.docker.compose.network"] != composeNetwork ||
			!network.EnableIPv4 || network.IPAM.Driver != "default" || len(network.IPAM.Options) != 0 {
			return nil, fmt.Errorf("HomeOS network %s does not match the expected Compose-owned bridge contract", network.Name)
		}
		if len(network.IPAM.Config) < 1 || len(network.IPAM.Config) > 2 {
			return nil, fmt.Errorf("HomeOS network %s has an unsupported IPAM configuration", network.Name)
		}
		assignment := appegress.NetworkAssignment{Name: role, Imported: true}
		for _, ipam := range network.IPAM.Config {
			if ipam.IPRange != "" {
				return nil, fmt.Errorf("HomeOS network %s uses an IP range that Compose cannot preserve", network.Name)
			}
			prefix, parseErr := netip.ParsePrefix(ipam.Subnet)
			if parseErr != nil || prefix.String() != ipam.Subnet || prefix != prefix.Masked() {
				return nil, fmt.Errorf("HomeOS network %s has a malformed IPAM subnet", network.Name)
			}
			if ipam.Gateway != "" {
				gateway, gatewayErr := netip.ParseAddr(ipam.Gateway)
				if gatewayErr != nil || !prefix.Contains(gateway) || gateway != prefix.Addr().Next() {
					return nil, fmt.Errorf("HomeOS network %s has a gateway that Compose cannot preserve", network.Name)
				}
			}
			if prefix.Addr().Is4() {
				if assignment.IPv4 != "" {
					return nil, fmt.Errorf("HomeOS network %s has multiple IPv4 ranges", network.Name)
				}
				assignment.IPv4 = prefix.String()
			} else {
				if assignment.IPv6 != "" {
					return nil, fmt.Errorf("HomeOS network %s has multiple IPv6 ranges", network.Name)
				}
				assignment.IPv6 = prefix.String()
			}
		}
		if assignment.IPv4 == "" || network.EnableIPv6 != (assignment.IPv6 != "") {
			return nil, fmt.Errorf("HomeOS network %s has inconsistent IPv4 or IPv6 configuration", network.Name)
		}
		if byApp[appID] == nil {
			byApp[appID] = make(map[string]appegress.NetworkAssignment)
		}
		if _, exists := byApp[appID][role]; exists {
			return nil, fmt.Errorf("HomeOS app %s has a duplicate %s network", appID, role)
		}
		byApp[appID][role] = assignment
	}
	appIDs := make([]string, 0, len(byApp))
	for appID := range byApp {
		appIDs = append(appIDs, appID)
	}
	sort.Strings(appIDs)
	plan := make([]appegress.AppAssignment, 0, len(appIDs))
	for _, appID := range appIDs {
		networks := byApp[appID]
		if _, ok := networks["app"]; !ok {
			return nil, fmt.Errorf("HomeOS app %s is missing its internal app network", appID)
		}
		grants := appegress.Grants{LAN: networks["lan"].Name != "", Internet: networks["internet"].Name != ""}
		assignments := make([]appegress.NetworkAssignment, 0, len(networks))
		for _, role := range []string{"app", "lan", "internet"} {
			if assignment, ok := networks[role]; ok {
				assignments = append(assignments, assignment)
			}
		}
		plan = append(plan, appegress.AppAssignment{AppID: appID, Grants: grants, Assignments: assignments})
	}
	registry, err := appegress.NewRegistry()
	if err != nil {
		return nil, errors.New("could not validate the HomeOS network inventory")
	}
	registry.Apps = append(registry.Apps, plan...)
	if err := registry.Validate(); err != nil {
		return nil, errors.New("HomeOS network inventory contains unsafe, overlapping, or unsupported IPAM ranges")
	}
	return plan, nil
}

func runExistingNetworkMigration(args []string) error {
	flags := flag.NewFlagSet("migrate-existing", flag.ContinueOnError)
	flags.SetOutput(new(bytes.Buffer))
	apply := flags.Bool("apply", false, "adopt the validated inventory and install the HomeOS firewall policy")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return errors.New("usage: homeos-app-egress migrate-existing [--apply]")
	}
	if *apply && os.Geteuid() != 0 {
		return errors.New("app-egress migration apply requires root")
	}
	dockerBinary := os.Getenv("HOMEOS_APP_EGRESS_DOCKER")
	if dockerBinary == "" {
		dockerBinary = defaultDockerBinary
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	networks, err := (dockerCLIInspector{Binary: dockerBinary}).ListHomeOSNetworks(ctx)
	if err != nil {
		return err
	}
	if len(networks) == 0 {
		return executeMigration(ctx, *apply, networks, nil, os.Stdout)
	}
	var manager *appegress.Manager
	if *apply {
		if err := refuseActiveEgressService(ctx); err != nil {
			return err
		}
		manager = &appegress.Manager{RegistryPath: envPath("HOMEOS_APP_EGRESS_REGISTRY", defaultRegistryPath),
			Applier:    appegress.Applier{Binary: envPath("HOMEOS_APP_EGRESS_NFT", defaultNFTBinary)},
			HostRoutes: appegress.HostRoutePrefixes,
			DockerPools: func() ([]netip.Prefix, error) {
				return appegress.DockerConfigPrefixes(envPath("HOMEOS_APP_EGRESS_DOCKER_CONFIG", defaultDockerConfig))
			}}
	}
	return executeMigration(ctx, *apply, networks, manager, os.Stdout)
}

func executeMigration(ctx context.Context, apply bool, networks []dockerNetworkInspect, manager *appegress.Manager, output io.Writer) error {
	if len(networks) == 0 {
		_, err := fmt.Fprintln(output, "No existing HomeOS Docker networks were found; no registry or firewall state was changed.")
		return err
	}
	plan, err := buildMigrationPlan(networks)
	if err != nil {
		return err
	}
	networkCount := 0
	for _, app := range plan {
		networkCount += len(app.Assignments)
	}
	if !apply {
		if _, err := fmt.Fprintf(output, "Read-only app-egress migration preview: %d apps, %d existing networks.\n", len(plan), networkCount); err != nil {
			return err
		}
		for _, app := range plan {
			if _, err := fmt.Fprintf(output, "%s: ", app.AppID); err != nil {
				return err
			}
			for index, assignment := range app.Assignments {
				if index != 0 {
					if _, err := fmt.Fprint(output, ", "); err != nil {
						return err
					}
				}
				if _, err := fmt.Fprintf(output, "%s=%s", assignment.Name, assignment.IPv4); err != nil {
					return err
				}
				if assignment.IPv6 != "" {
					if _, err := fmt.Fprintf(output, " + %s", assignment.IPv6); err != nil {
						return err
					}
				}
			}
			if _, err := fmt.Fprintln(output); err != nil {
				return err
			}
		}
		_, err := fmt.Fprintln(output, "No containers, Docker networks, volumes, registry files, or firewall rules were changed. Review this inventory, then rerun with --apply to adopt it.")
		return err
	}
	if manager == nil {
		return errors.New("app-egress migration manager is unavailable")
	}
	if _, err := manager.AdoptMany(ctx, plan); err != nil {
		return err
	}
	_, err = fmt.Fprintf(output, "App-egress migration applied to %d existing app networks across %d apps. Docker networks, containers, volumes, and services were not stopped or changed.\n", networkCount, len(plan))
	return err
}

func refuseActiveEgressService(ctx context.Context) error {
	command := exec.CommandContext(ctx, "/usr/bin/systemctl", "is-active", "--quiet", "homeos-app-egress.service")
	if err := command.Run(); err == nil {
		return errors.New("stop the app-egress service before running the one-time migration")
	} else {
		var exitError *exec.ExitError
		if !errors.As(err, &exitError) || exitError.ExitCode() != 3 && exitError.ExitCode() != 4 {
			return errors.New("app-egress service state could not be checked")
		}
	}
	return nil
}
