package compose

import (
	"strings"
	"testing"
)

func TestParseStatsAcceptsDockerJSONFormats(t *testing.T) {
	for _, output := range []string{
		`[{"ID":"abc123","Name":"homeos-web-1","CPUPerc":"1.25%","MemUsage":"16MiB / 1GiB","MemPerc":"1.56%","NetIO":"5kB / 2kB","BlockIO":"0B / 1kB","PIDs":"3"}]`,
		"{\"Container\":\"abc123\",\"Name\":\"homeos-web-1\",\"CPUPerc\":\"1.25%\",\"MemUsage\":\"16MiB / 1GiB\",\"MemPerc\":\"1.56%\",\"NetIO\":\"5kB / 2kB\",\"BlockIO\":\"0B / 1kB\",\"PIDs\":\"3\"}\n",
	} {
		stats, err := ParseStats([]byte(output))
		if err != nil || len(stats) != 1 || stats[0].ContainerID != "abc123" || stats[0].Name != "homeos-web-1" || stats[0].CPUPercent != "1.25%" {
			t.Fatalf("ParseStats(%q) = (%+v, %v)", output, stats, err)
		}
	}
}

func TestParseStatsFailsClosedAndAllowsStoppedApp(t *testing.T) {
	if stats, err := ParseStats(nil); err != nil || len(stats) != 0 {
		t.Fatalf("ParseStats(empty) = (%v, %v), want empty result", stats, err)
	}
	for _, output := range []string{
		`[{"Name":"missing-id"}]`,
		`[{"ID":"same","Name":"one"},{"ID":"same","Name":"two"}]`,
		`[{"ID":"one","Name":"bad\nname"}]`,
		`invalid`,
	} {
		if _, err := ParseStats([]byte(output)); err == nil {
			t.Fatalf("ParseStats(%q) unexpectedly succeeded", output)
		}
	}
	if _, err := ParseStats([]byte(strings.Repeat("x", MaxCommandOutputBytes+1))); err == nil {
		t.Fatal("ParseStats accepted output over the command limit")
	}
}
