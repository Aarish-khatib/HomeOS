package compose

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"homeos/internal/appegress"
)

type cleanupEgress struct {
	assignment  appegress.AppAssignment
	events      *[]string
	releases    int
	ensureCalls int
	inspectErr  error
}

func (e *cleanupEgress) Ensure(_ context.Context, _ string, _ appegress.Grants) (appegress.AppAssignment, error) {
	e.ensureCalls++
	*e.events = append(*e.events, "egress-ensure")
	return e.assignment, nil
}

func (e *cleanupEgress) Inspect(_ context.Context, _ string) (appegress.AppAssignment, error) {
	*e.events = append(*e.events, "egress-inspect")
	return e.assignment, e.inspectErr
}

func (e *cleanupEgress) Release(_ context.Context, _ string) error {
	e.releases++
	*e.events = append(*e.events, "egress-release")
	return nil
}

type cleanupDockerExecutor struct {
	events       *[]string
	networkName  string
	ipv4         string
	ipv6         string
	attached     bool
	wrongIPAM    bool
	networkAlive bool
	duplicate    bool
}

func (e *cleanupDockerExecutor) Run(_ context.Context, _ string, _ string, args ...string) ([]byte, error) {
	if len(args) > 0 && args[0] == "compose" {
		isDown := false
		for _, argument := range args {
			if argument == "down" {
				isDown = true
			}
		}
		if isDown {
			*e.events = append(*e.events, "compose-down")
		} else {
			*e.events = append(*e.events, "compose-config")
		}
		return []byte("ok"), nil
	}
	if len(args) < 2 || args[0] != "network" {
		return nil, fmt.Errorf("unexpected Docker arguments: %q", args)
	}
	switch args[1] {
	case "ls":
		*e.events = append(*e.events, "network-ls")
		if e.networkAlive {
			if e.duplicate {
				return []byte(e.networkName + "\n" + e.networkName + "\n"), nil
			}
			return []byte(e.networkName + "\n"), nil
		}
		return nil, nil
	case "inspect":
		*e.events = append(*e.events, "network-inspect")
		if !e.networkAlive || len(args) != 3 || args[2] != e.networkName {
			return nil, errors.New("network not found")
		}
		ipv4 := e.ipv4
		if e.wrongIPAM {
			ipv4 = "10.250.0.0/24"
		}
		containers := "{}"
		if e.attached {
			containers = `{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa":{"Name":"stale"}}`
		}
		result := fmt.Sprintf(`[{
"Name":%q,
"IPAM":{"Config":[{"Subnet":%q},{"Subnet":%q}]},
"Containers":%s
}]`, e.networkName, ipv4, e.ipv6, containers)
		return []byte(result), nil
	case "rm":
		*e.events = append(*e.events, "network-rm")
		if e.attached {
			return nil, errors.New("network has active endpoints")
		}
		e.networkAlive = false
		return []byte(e.networkName), nil
	default:
		return nil, fmt.Errorf("unexpected Docker network command %q", args[1])
	}
}

func TestRunnerRemoveAndReleaseWaitsForVerifiedDockerAbsence(t *testing.T) {
	app := composeManifest(t)
	app.Services[0].Networks = []string{"app"}
	var events []string
	networkName := "homeos_" + app.AppID + "_app"
	egress := &cleanupEgress{assignment: appegress.AppAssignment{AppID: app.AppID, Assignments: []appegress.NetworkAssignment{
		{Name: "app", IPv4: "10.240.0.0/24", IPv6: "fd12:3456:789a::/64"},
	}}, events: &events}
	executor := &cleanupDockerExecutor{events: &events, networkName: networkName, ipv4: "10.240.0.0/24", ipv6: "fd12:3456:789a::/64", networkAlive: true}
	runner := Runner{Binary: "/usr/bin/docker", ProjectRoot: t.TempDir(), Executor: executor, Egress: egress}
	if _, err := runner.RemoveAndRelease(context.Background(), app); err != nil {
		t.Fatalf("RemoveAndRelease() error = %v; events=%v", err, events)
	}
	if egress.releases != 1 || egress.ensureCalls != 0 || executor.networkAlive {
		t.Fatalf("network alive=%v release calls=%d ensure calls=%d events=%v", executor.networkAlive, egress.releases, egress.ensureCalls, events)
	}
	index := func(want string) int {
		for i, event := range events {
			if event == want {
				return i
			}
		}
		return -1
	}
	if index("egress-inspect") != 0 || index("egress-ensure") >= 0 || index("compose-config") < index("egress-inspect") || index("compose-down") < index("compose-config") || index("compose-down") > index("network-inspect") || index("network-inspect") > index("network-rm") || index("network-rm") > index("egress-release") || index("network-ls") < 0 || events[len(events)-1] != "egress-release" {
		t.Fatalf("unsafe cleanup order: %v", events)
	}
}

func TestRunnerRemoveAndReleaseFailsClosedBeforeComposeForInspectionErrors(t *testing.T) {
	for _, tc := range []struct {
		name       string
		assignment func(string) appegress.AppAssignment
		inspectErr error
	}{
		{name: "inspection failure", inspectErr: errors.New("registry unavailable")},
		{name: "wrong app ID", assignment: func(_ string) appegress.AppAssignment { return appegress.AppAssignment{AppID: "other"} }},
		{name: "wrong grants", assignment: func(appID string) appegress.AppAssignment {
			return appegress.AppAssignment{AppID: appID, Grants: appegress.Grants{Internet: true}, Assignments: []appegress.NetworkAssignment{{Name: "app", IPv4: "10.240.0.0/24", IPv6: "fd12:3456:789a::/64"}}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app := composeManifest(t)
			app.Services[0].Networks = []string{"app"}
			var events []string
			assignment := appegress.AppAssignment{AppID: app.AppID, Assignments: []appegress.NetworkAssignment{
				{Name: "app", IPv4: "10.240.0.0/24", IPv6: "fd12:3456:789a::/64"},
			}}
			if tc.assignment != nil {
				assignment = tc.assignment(app.AppID)
			}
			egress := &cleanupEgress{assignment: assignment, events: &events, inspectErr: tc.inspectErr}
			executor := &cleanupDockerExecutor{events: &events}
			runner := Runner{Binary: "/usr/bin/docker", ProjectRoot: t.TempDir(), Executor: executor, Egress: egress}
			if _, err := runner.RemoveAndRelease(context.Background(), app); err == nil {
				t.Fatal("RemoveAndRelease succeeded without an exact inspected assignment")
			}
			if egress.ensureCalls != 0 || egress.releases != 0 || len(events) != 1 || events[0] != "egress-inspect" {
				t.Fatalf("inspection failure mutated runtime or released reservation: ensure=%d releases=%d events=%v", egress.ensureCalls, egress.releases, events)
			}
		})
	}
}

func TestRunnerRemoveAndReleaseRetainsReservationForAmbiguousNetworks(t *testing.T) {
	for _, tc := range []struct {
		name      string
		attached  bool
		wrongIPAM bool
		duplicate bool
	}{
		{name: "stale endpoint", attached: true},
		{name: "different IPAM", wrongIPAM: true},
		{name: "duplicate Docker inventory", duplicate: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app := composeManifest(t)
			app.Services[0].Networks = []string{"app"}
			var events []string
			networkName := "homeos_" + app.AppID + "_app"
			egress := &cleanupEgress{assignment: appegress.AppAssignment{AppID: app.AppID, Assignments: []appegress.NetworkAssignment{
				{Name: "app", IPv4: "10.240.0.0/24", IPv6: "fd12:3456:789a::/64"},
			}}, events: &events}
			executor := &cleanupDockerExecutor{events: &events, networkName: networkName, ipv4: "10.240.0.0/24", ipv6: "fd12:3456:789a::/64", networkAlive: true, attached: tc.attached, wrongIPAM: tc.wrongIPAM, duplicate: tc.duplicate}
			runner := Runner{Binary: "/usr/bin/docker", ProjectRoot: t.TempDir(), Executor: executor, Egress: egress}
			if _, err := runner.RemoveAndRelease(context.Background(), app); err == nil {
				t.Fatal("ambiguous or active Docker network was released")
			}
			if egress.releases != 0 || egress.ensureCalls != 0 || !executor.networkAlive || strings.Contains(strings.Join(events, ","), "network-rm") {
				t.Fatalf("unsafe cleanup state: alive=%v releases=%d events=%v", executor.networkAlive, egress.releases, events)
			}
		})
	}
}
