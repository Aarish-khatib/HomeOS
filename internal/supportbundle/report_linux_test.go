//go:build linux

package supportbundle

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestParseJournalUsesOnlyFixedUnitsAndRedactsPersonalValues(t *testing.T) {
	rows := []map[string]any{
		{"_SYSTEMD_UNIT": "homeos.service", "MESSAGE": "failed for person@example.com at 192.0.2.44 host server.example.net /home/alice/config token=secretvalue", "PRIORITY": "3", "__REALTIME_TIMESTAMP": "1795000000000000"},
		{"_SYSTEMD_UNIT": "other.service", "MESSAGE": "NEVER_INCLUDE_THIS", "PRIORITY": "3", "__REALTIME_TIMESTAMP": "1795000000000001"},
		{"_SYSTEMD_UNIT": "homeos-host.service", "MESSAGE": "second event", "PRIORITY": "6", "__REALTIME_TIMESTAMP": "1794999999000000"},
	}
	var input bytes.Buffer
	for _, row := range rows {
		encoded, err := json.Marshal(row)
		if err != nil {
			t.Fatal(err)
		}
		input.Write(encoded)
		input.WriteByte('\n')
	}
	entries, err := parseJournal(input.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 || entries[0].Unit != "homeos-host.service" || entries[1].Unit != "homeos.service" {
		t.Fatalf("journal order/filter = %#v", entries)
	}
	message := entries[1].Message
	for _, secret := range []string{"person@example.com", "192.0.2.44", "server.example.net", "/home/alice/config", "secretvalue", "NEVER_INCLUDE_THIS"} {
		if strings.Contains(message, secret) || strings.Contains(input.String(), secret) && secret == "NEVER_INCLUDE_THIS" {
			if secret == "NEVER_INCLUDE_THIS" && len(entries) == 2 {
				continue
			}
			t.Fatalf("journal preview leaked %q: %s", secret, message)
		}
	}
	if entries[1].Priority != "err" || !strings.Contains(message, "[REDACTED") {
		t.Fatalf("journal classification/redaction = %#v", entries[1])
	}
}

func TestParseContainersIsBoundedValidatedAndCanonical(t *testing.T) {
	items, err := parseContainers([]byte("beta|web|exited|Exited (0) 2 minutes ago\nalpha|api|running|Up 2 minutes (healthy)\n"))
	if err != nil || len(items) != 2 || items[0].AppID != "alpha" || items[0].Health != "healthy" || items[1].Health != "none" {
		t.Fatalf("parseContainers() = %#v, %v", items, err)
	}
	for _, invalid := range []string{
		"bad app|web|running|healthy\n",
		"alpha|web|mystery|Up 2 minutes\n",
		"alpha|web|running|healthy|extra\n",
		"alpha|web|running|Up 2 minutes\nalpha|web|exited|Exited (0)\n",
		"alpha|web|running|" + strings.Repeat("x", 129) + "\n",
	} {
		if _, err := parseContainers([]byte(invalid)); err == nil {
			t.Fatalf("parseContainers accepted %q", invalid)
		}
	}
}

func TestLinuxCollectorUsesFixedAllowlistedCommands(t *testing.T) {
	journalRow, _ := json.Marshal(map[string]any{
		"_SYSTEMD_UNIT": "homeos.service", "MESSAGE": "online", "PRIORITY": "6", "__REALTIME_TIMESTAMP": "1795000000000000",
	})
	runner := &fixtureRunner{outputs: map[string][]byte{
		"uname -r":                           []byte("6.8.0\n"),
		"dpkg-query -W -f=${Version} homeos": []byte("0.1.150\n"),
		"systemctl show --property=ActiveState --property=UnitFileState --value": []byte("active\nenabled\n"),
		"docker version --format {{.Server.Version}}":                            []byte("29.1.3\n"),
		"docker compose version --short":                                         []byte("v2.40.3\n"),
		"docker ps --all --filter label=io.homeos.managed=true":                  []byte("demo|web|running|Up 2 minutes (healthy) 192.168.1.50\n"),
		"journalctl": append(journalRow, '\n'),
	}}
	collector := LinuxCollector{
		Runner: runner,
		Now:    func() time.Time { return time.Date(2026, 11, 19, 2, 3, 4, 0, time.UTC) },
		ReadFile: func(path string) ([]byte, error) {
			if path != "/etc/os-release" {
				t.Fatalf("collector read unexpected path %q", path)
			}
			return []byte("ID=ubuntu\nVERSION_ID=24.04\nNAME=do-not-export\n"), nil
		},
	}
	report, err := collector.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := CanonicalJSON(report)
	if err != nil {
		t.Fatalf("CanonicalJSON() error: %v; services=%#v; calls=%#v", err, report.Services, runner.calls)
	}
	if !strings.Contains(string(encoded), `"osId":"ubuntu"`) || !strings.Contains(string(encoded), `"homeosVersion":"0.1.150"`) || strings.Contains(string(encoded), "do-not-export") || strings.Contains(string(encoded), "192.168.1.50") || strings.Contains(string(encoded), "2 minutes") {
		t.Fatalf("report field projection is invalid: %s", encoded)
	}
	for _, call := range runner.calls {
		if strings.Contains(call, "/var/lib/homeos") || strings.Contains(call, "config.yaml") || strings.Contains(call, "logs") {
			t.Fatalf("collector executed an out-of-scope command: %s", call)
		}
	}
	foundStatusFormat := false
	for _, call := range runner.calls {
		if strings.Contains(call, `{{.Status}}`) && !strings.Contains(call, `{{.Health}}`) {
			foundStatusFormat = true
		}
	}
	if !foundStatusFormat {
		t.Fatal("collector did not use Docker's supported status field")
	}
	if len(runner.calls) < 10 || report.JournalStatus != "available" || len(report.Containers) != 1 {
		t.Fatalf("collector coverage is incomplete: calls=%d report=%#v", len(runner.calls), report)
	}
}

type fixtureRunner struct {
	outputs map[string][]byte
	calls   []string
}

func (f *fixtureRunner) Run(_ context.Context, binary string, directory string, args ...string) ([]byte, error) {
	key := binary + " " + strings.Join(args, " ")
	f.calls = append(f.calls, key)
	if directory != "/" {
		return nil, context.Canceled
	}
	for prefix, output := range f.outputs {
		if key == prefix || strings.HasPrefix(key, prefix+" ") {
			return output, nil
		}
	}
	return nil, context.DeadlineExceeded
}
