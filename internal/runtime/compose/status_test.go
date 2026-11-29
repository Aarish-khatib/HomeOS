package compose

import (
	"strings"
	"testing"
)

func TestAllServicesRunningAcceptsArrayAndJSONLines(t *testing.T) {
	for _, output := range []string{
		`[{"Service":"web","State":"running","Health":"healthy"},{"Service":"db","State":"running"}]`,
		"{\"Service\":\"web\",\"State\":\"running\"}\n{\"Service\":\"db\",\"State\":\"running\"}\n",
	} {
		if err := AllServicesRunning([]byte(output), []string{"web", "db"}); err != nil {
			t.Fatalf("AllServicesRunning(%s) error = %v", output, err)
		}
	}
}

func TestAllServicesRunningRejectsMissingStoppedAndUnhealthy(t *testing.T) {
	tests := []struct {
		output string
		want   string
	}{
		{output: `[]`, want: "missing"},
		{output: `[{"Service":"web","State":"exited"}]`, want: "not running"},
		{output: `[{"Service":"web","State":"running","Health":"unhealthy"}]`, want: "unhealthy"},
		{output: "", want: "empty"},
	}
	for _, test := range tests {
		err := AllServicesRunning([]byte(test.output), []string{"web"})
		if err == nil || !strings.Contains(err.Error(), test.want) {
			t.Fatalf("AllServicesRunning(%q) error = %v, want %q", test.output, err, test.want)
		}
	}
}

func TestAllServicesReadyWaitsForConfiguredHealthAndRejectsUnhealthy(t *testing.T) {
	required := map[string]bool{"web": true, "worker": false}
	ready, err := AllServicesReady([]byte(`[ {"Service":"web","State":"running","Health":"starting"}, {"Service":"worker","State":"running"} ]`), []string{"web", "worker"}, required)
	if err != nil || ready {
		t.Fatalf("AllServicesReady(starting) = (%v, %v), want (false, nil)", ready, err)
	}
	ready, err = AllServicesReady([]byte(`[ {"Service":"web","State":"running","Health":"healthy"}, {"Service":"worker","State":"running"} ]`), []string{"web", "worker"}, required)
	if err != nil || !ready {
		t.Fatalf("AllServicesReady(healthy) = (%v, %v), want (true, nil)", ready, err)
	}
	if _, err := AllServicesReady([]byte(`[ {"Service":"web","State":"running","Health":"unhealthy"} ]`), []string{"web"}, required); err == nil {
		t.Fatal("AllServicesReady(unhealthy) error = nil, want failure")
	}
}

func TestAllServicesReadyWaitsForContainersThatAreStartingOrRestarting(t *testing.T) {
	for _, state := range []string{"created", "restarting"} {
		output := []byte(`[ {"Service":"web","State":"running","Health":"healthy"}, {"Service":"db","State":"` + state + `"} ]`)
		ready, err := AllServicesReady(output, []string{"web", "db"}, map[string]bool{"web": true, "db": true})
		if err != nil || ready {
			t.Errorf("AllServicesReady(%s) = (%v, %v), want (false, nil)", state, ready, err)
		}
	}
	for _, state := range []string{"exited", "dead", "paused"} {
		output := []byte(`[ {"Service":"db","State":"` + state + `"} ]`)
		if ready, err := AllServicesReady(output, []string{"db"}, nil); err == nil || ready {
			t.Errorf("AllServicesReady(%s) = (%v, %v), want a terminal-state error", state, ready, err)
		}
	}
}

func TestConfirmTargetStateRequiresCompleteStableRuntimeSnapshot(t *testing.T) {
	app := composeManifest(t)
	tests := []struct {
		name    string
		output  string
		target  string
		wantErr bool
	}{
		{name: "running", output: `[{"Service":"web","State":"running"}]`, target: "running"},
		{name: "stopped", output: `[{"Service":"web","State":"exited"}]`, target: "stopped"},
		{name: "removed empty output", output: "", target: "removed"},
		{name: "removed empty array", output: `[]`, target: "removed"},
		{name: "partial services", output: `[]`, target: "running", wantErr: true},
		{name: "running but health starting", output: `[{"Service":"web","State":"running","Health":"starting"}]`, target: "running", wantErr: true},
		{name: "stop still running", output: `[{"Service":"web","State":"running"}]`, target: "stopped", wantErr: true},
		{name: "remove still present", output: `[{"Service":"web","State":"exited"}]`, target: "removed", wantErr: true},
		{name: "unknown service", output: `[{"Service":"other","State":"running"}]`, target: "running", wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := ConfirmTargetState([]byte(test.output), app, test.target)
			if (err != nil) != test.wantErr {
				t.Fatalf("ConfirmTargetState() error = %v, wantErr %v", err, test.wantErr)
			}
		})
	}
}
