//go:build linux

// Package supportbundle collects a bounded, allowlisted HomeOS diagnostic
// report. It does not read the HomeOS database or application data.
package supportbundle

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"homeos/internal/logredact"
)

const (
	maxJournalBytes = 1 << 20
	maxJournalRows  = 500
	maxContainers   = 256
	maxReportBytes  = 8 << 20
	maxLogLineBytes = 16 << 10
)

var (
	allowedUnits = []string{
		"homeos.service",
		"homeos-host.service",
		"homeos-worker.service",
		"homeos-app-backup-scheduled.service",
		"homeos-app-backup.timer",
	}
	appIDPattern       = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
	serviceNamePattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
	emailPattern       = regexp.MustCompile(`(?i)[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}`)
	ipv4Pattern        = regexp.MustCompile(`\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b`)
	ipv6Pattern        = regexp.MustCompile(`(?i)\b(?:[0-9a-f]{0,4}:){2,}[0-9a-f:]{0,4}\b`)
	macPattern         = regexp.MustCompile(`(?i)\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b`)
	hostnamePattern    = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\b`)
	unixPathPattern    = regexp.MustCompile(`(?:^|[ \t=:'"(])/(?:[^\s,;:'"<>|]+/)*[^\s,;:'"<>|]*`)
	windowsPathPattern = regexp.MustCompile(`(?i)\b[A-Z]:\\(?:[^\s,;:'"<>|]+\\)*[^\s,;:'"<>|]*`)
	osReleaseValue     = regexp.MustCompile(`^[A-Za-z0-9._+-]*$`)
)

type Runner interface {
	Run(context.Context, string, string, ...string) ([]byte, error)
}

type Report struct {
	Format        string           `json:"format"`
	SchemaVersion int              `json:"schemaVersion"`
	GeneratedAt   time.Time        `json:"generatedAt"`
	System        System           `json:"system"`
	Services      []Service        `json:"services"`
	Runtime       Runtime          `json:"runtime"`
	Containers    []Container      `json:"containers"`
	JournalStatus string           `json:"journalStatus"`
	Journal       []JournalEntry   `json:"journal"`
	Limits        map[string]int64 `json:"limits"`
}

type System struct {
	OSID             string `json:"osId"`
	OSVersion        string `json:"osVersion"`
	Kernel           string `json:"kernel"`
	Architecture     string `json:"architecture"`
	HomeOSVersion    string `json:"homeosVersion"`
	HomeOSVersionSet bool   `json:"homeosVersionSet"`
}

type Service struct {
	Name      string `json:"name"`
	Active    string `json:"active"`
	FileState string `json:"fileState"`
	Available bool   `json:"available"`
}

type Runtime struct {
	DockerVersion string `json:"dockerVersion"`
	Compose       string `json:"composeVersion"`
	Available     bool   `json:"available"`
}

type Container struct {
	AppID   string `json:"appId"`
	Service string `json:"service"`
	State   string `json:"state"`
	Health  string `json:"health,omitempty"`
}

type JournalEntry struct {
	At       time.Time `json:"at"`
	Unit     string    `json:"unit"`
	Priority string    `json:"priority"`
	Message  string    `json:"message"`
}

type Collector interface {
	Collect(context.Context) (Report, error)
}

type LinuxCollector struct {
	Runner   Runner
	Now      func() time.Time
	ReadFile func(string) ([]byte, error)
}

func (c LinuxCollector) Collect(ctx context.Context) (Report, error) {
	if c.Runner == nil {
		return Report{}, errors.New("support bundle collector is unavailable")
	}
	now := time.Now
	if c.Now != nil {
		now = c.Now
	}
	readFile := os.ReadFile
	if c.ReadFile != nil {
		readFile = c.ReadFile
	}
	fields := readOSRelease(readFile)
	report := Report{
		Format: "homeos-support-bundle", SchemaVersion: 1, GeneratedAt: now().UTC(),
		System:   System{OSID: fields["ID"], OSVersion: fields["VERSION_ID"], Architecture: runtime.GOARCH},
		Services: make([]Service, 0, len(allowedUnits)), Containers: []Container{}, Journal: []JournalEntry{},
		JournalStatus: "unavailable", Limits: map[string]int64{
			"journalBytes": maxJournalBytes, "journalRecords": maxJournalRows,
			"containers": maxContainers, "reportBytes": maxReportBytes,
		},
	}
	if output, err := runBounded(ctx, c.Runner, 2*time.Second, 4096, "uname", "-r"); err == nil {
		report.System.Kernel = safeToken(string(output), 128)
	}
	if output, err := runBounded(ctx, c.Runner, 2*time.Second, 4096, "dpkg-query", "-W", "-f=${Version}", "homeos"); err == nil {
		report.System.HomeOSVersion = safeToken(string(output), 128)
		report.System.HomeOSVersionSet = report.System.HomeOSVersion != ""
	}
	for _, unit := range allowedUnits {
		service := Service{Name: unit, Active: "unavailable", FileState: "unavailable"}
		output, err := runBounded(ctx, c.Runner, 2*time.Second, 1024, "systemctl", "show", "--property=ActiveState", "--property=UnitFileState", "--value", unit)
		if err == nil {
			values := strings.Split(strings.TrimSpace(string(output)), "\n")
			if len(values) == 2 && allowedActiveState(values[0]) && allowedFileState(values[1]) {
				service.Active, service.FileState, service.Available = values[0], values[1], true
			}
		}
		report.Services = append(report.Services, service)
	}
	docker, dockerErr := runBounded(ctx, c.Runner, 4*time.Second, 1024, "docker", "version", "--format", "{{.Server.Version}}")
	composeVersion, composeErr := runBounded(ctx, c.Runner, 4*time.Second, 1024, "docker", "compose", "version", "--short")
	if dockerErr == nil && composeErr == nil {
		report.Runtime = Runtime{DockerVersion: safeToken(string(docker), 128), Compose: safeToken(string(composeVersion), 128), Available: true}
	} else {
		report.Runtime = Runtime{}
	}
	containers, err := runBounded(ctx, c.Runner, 5*time.Second, 64<<10, "docker", "ps", "--all", "--filter", "label=io.homeos.managed=true", "--format", `{{.Label "io.homeos.app-id"}}|{{.Label "io.homeos.service-name"}}|{{.State}}|{{.Status}}`)
	if err == nil {
		parsed, parseErr := parseContainers(containers)
		if parseErr == nil {
			report.Containers = parsed
		}
	}
	journalArgs := []string{"--no-pager", "--output=json", "--since=24 hours ago", "--lines=500"}
	for _, unit := range allowedUnits {
		journalArgs = append(journalArgs, "--unit="+unit)
	}
	journal, err := runBounded(ctx, c.Runner, 8*time.Second, maxJournalBytes, "journalctl", journalArgs...)
	if err == nil {
		entries, parseErr := parseJournal(journal)
		if parseErr == nil {
			report.Journal, report.JournalStatus = entries, "available"
		}
	}
	return report, nil
}

func CanonicalJSON(report Report) ([]byte, error) {
	for index := range report.Journal {
		if !utf8Valid(report.Journal[index].Message) || len(report.Journal[index].Message) > maxLogLineBytes {
			return nil, errors.New("support report contains invalid journal text")
		}
		report.Journal[index].Message = redactMessage(report.Journal[index].Message)
	}
	if err := validateReport(report); err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(report)
	if err != nil || len(encoded) > maxReportBytes {
		return nil, errors.New("support report exceeds its size limit")
	}
	return encoded, nil
}

func parseContainers(raw []byte) ([]Container, error) {
	if len(raw) > 64<<10 {
		return nil, errors.New("container inventory exceeds its limit")
	}
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	if len(lines) == 1 && lines[0] == "" {
		return []Container{}, nil
	}
	if len(lines) > maxContainers {
		return nil, errors.New("container inventory exceeds its record limit")
	}
	items := make([]Container, 0, len(lines))
	seen := make(map[string]struct{}, len(lines))
	for _, line := range lines {
		parts := strings.Split(line, "|")
		if len(parts) != 4 || !appIDPattern.MatchString(parts[0]) || !serviceNamePattern.MatchString(parts[1]) ||
			!allowedContainerState(parts[2]) || len(parts[3]) > 128 || strings.ContainsAny(parts[3], "\r\n\x00") {
			return nil, errors.New("container inventory contains invalid fields")
		}
		key := parts[0] + "/" + parts[1]
		if _, exists := seen[key]; exists {
			return nil, errors.New("container inventory contains duplicates")
		}
		seen[key] = struct{}{}
		items = append(items, Container{AppID: parts[0], Service: parts[1], State: parts[2], Health: healthFromDockerStatus(parts[3])})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].AppID != items[j].AppID {
			return items[i].AppID < items[j].AppID
		}
		return items[i].Service < items[j].Service
	})
	return items, nil
}

func parseJournal(raw []byte) ([]JournalEntry, error) {
	if len(raw) > maxJournalBytes {
		return nil, errors.New("journal output exceeds its byte limit")
	}
	entries := make([]JournalEntry, 0, maxJournalRows)
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 4096), maxLogLineBytes)
	for scanner.Scan() {
		if len(entries) >= maxJournalRows {
			return nil, errors.New("journal output exceeds its record limit")
		}
		var record map[string]json.RawMessage
		if err := json.Unmarshal(scanner.Bytes(), &record); err != nil {
			return nil, errors.New("journal record is invalid")
		}
		var unit, message, priorityText, timestamp string
		if json.Unmarshal(record["_SYSTEMD_UNIT"], &unit) != nil || json.Unmarshal(record["MESSAGE"], &message) != nil ||
			json.Unmarshal(record["PRIORITY"], &priorityText) != nil || json.Unmarshal(record["__REALTIME_TIMESTAMP"], &timestamp) != nil {
			continue
		}
		if !containsUnit(unit) || !utf8Valid(message) || len(message) > maxLogLineBytes {
			continue
		}
		priority, err := strconv.Atoi(priorityText)
		if err != nil || priority < 0 || priority > 7 {
			continue
		}
		micros, err := strconv.ParseInt(timestamp, 10, 64)
		if err != nil || micros < 0 {
			continue
		}
		at := time.UnixMicro(micros).UTC()
		entries = append(entries, JournalEntry{At: at, Unit: unit, Priority: priorityName(priority), Message: redactMessage(message)})
	}
	if err := scanner.Err(); err != nil {
		return nil, errors.New("journal record exceeds its line limit")
	}
	sort.SliceStable(entries, func(i, j int) bool {
		if entries[i].At.Equal(entries[j].At) {
			return entries[i].Unit < entries[j].Unit
		}
		return entries[i].At.Before(entries[j].At)
	})
	return entries, nil
}

func redactMessage(message string) string {
	redacted := string(logredact.Redact([]byte(message)))
	redacted = emailPattern.ReplaceAllString(redacted, "[REDACTED EMAIL]")
	redacted = macPattern.ReplaceAllString(redacted, "[REDACTED MAC]")
	redacted = ipv4Pattern.ReplaceAllString(redacted, "[REDACTED IP]")
	redacted = ipv6Pattern.ReplaceAllString(redacted, "[REDACTED IP]")
	redacted = hostnamePattern.ReplaceAllString(redacted, "[REDACTED HOST]")
	redacted = windowsPathPattern.ReplaceAllString(redacted, "[REDACTED PATH]")
	redacted = unixPathPattern.ReplaceAllString(redacted, "[REDACTED PATH]")
	return strings.TrimSpace(redacted)
}

func readOSRelease(readFile func(string) ([]byte, error)) map[string]string {
	data, err := readFile("/etc/os-release")
	if err != nil || len(data) > 16<<10 {
		return map[string]string{}
	}
	allowed := map[string]bool{"ID": true, "VERSION_ID": true}
	values := make(map[string]string, 2)
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := scanner.Text()
		key, value, ok := strings.Cut(line, "=")
		if !ok || !allowed[key] {
			continue
		}
		value = strings.Trim(value, `"'`)
		if len(value) <= 128 && osReleaseValue.MatchString(value) {
			values[key] = value
		}
	}
	return values
}

func readStringField(record map[string]json.RawMessage, field string) (string, bool) {
	var value string
	if err := json.Unmarshal(record[field], &value); err != nil {
		return "", false
	}
	return value, true
}

func validateReport(report Report) error {
	if report.Format != "homeos-support-bundle" || report.SchemaVersion != 1 || report.GeneratedAt.IsZero() || len(report.Services) != len(allowedUnits) ||
		len(report.Containers) > maxContainers || len(report.Journal) > maxJournalRows ||
		(report.JournalStatus != "available" && report.JournalStatus != "unavailable") {
		return errors.New("support report is invalid")
	}
	if !tokenValid(report.System.OSID, 128) || !tokenValid(report.System.OSVersion, 128) || !tokenValid(report.System.Kernel, 128) ||
		!tokenValid(report.System.Architecture, 128) || !tokenValid(report.System.HomeOSVersion, 128) ||
		!tokenValid(report.Runtime.DockerVersion, 128) || !tokenValid(report.Runtime.Compose, 128) {
		return errors.New("support report contains invalid system fields")
	}
	for index, unit := range allowedUnits {
		service := report.Services[index]
		if service.Name != unit || !allowedActiveState(service.Active) || !allowedFileState(service.FileState) {
			return errors.New("support report contains invalid service fields")
		}
	}
	for _, container := range report.Containers {
		if !appIDPattern.MatchString(container.AppID) || !serviceNamePattern.MatchString(container.Service) || !allowedContainerState(container.State) || !allowedHealth(container.Health) {
			return errors.New("support report contains invalid container fields")
		}
	}
	for _, entry := range report.Journal {
		if !containsUnit(entry.Unit) || !allowedPriority(entry.Priority) || entry.At.IsZero() || len(entry.Message) > maxLogLineBytes {
			return errors.New("support report contains invalid journal fields")
		}
	}
	return nil
}

func runBounded(ctx context.Context, runner Runner, timeout time.Duration, limit int, binary string, args ...string) ([]byte, error) {
	commandContext, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	output, err := runner.Run(commandContext, binary, "/", args...)
	if err != nil || len(output) > limit {
		return nil, errors.New("support collector is unavailable")
	}
	return output, nil
}

func allowedActiveState(value string) bool {
	switch value {
	case "active", "inactive", "failed", "activating", "deactivating", "reloading", "maintenance":
		return true
	default:
		return false
	}
}

func allowedFileState(value string) bool {
	switch value {
	case "enabled", "enabled-runtime", "linked", "linked-runtime", "masked", "masked-runtime", "static", "indirect", "disabled", "generated", "transient", "bad", "not-found":
		return true
	default:
		return false
	}
}

func allowedContainerState(value string) bool {
	switch value {
	case "created", "restarting", "running", "removing", "paused", "exited", "dead":
		return true
	default:
		return false
	}
}

func allowedHealth(value string) bool {
	switch value {
	case "", "healthy", "unhealthy", "starting", "none":
		return true
	default:
		return false
	}
}

func healthFromDockerStatus(value string) string {
	switch {
	case strings.Contains(value, "(unhealthy)"):
		return "unhealthy"
	case strings.Contains(value, "(healthy)"):
		return "healthy"
	case strings.Contains(value, "(health: starting)"):
		return "starting"
	default:
		return "none"
	}
}

func containsUnit(unit string) bool {
	for _, allowed := range allowedUnits {
		if unit == allowed {
			return true
		}
	}
	return false
}

func priorityName(value int) string {
	return [...]string{"emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"}[value]
}

func allowedPriority(value string) bool {
	switch value {
	case "emerg", "alert", "crit", "err", "warning", "notice", "info", "debug":
		return true
	default:
		return false
	}
}

func safeToken(input string, max int) string {
	value := strings.TrimSpace(input)
	if len(value) > max || strings.ContainsAny(value, "\r\n\x00") {
		return ""
	}
	for _, char := range value {
		if !(char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' || strings.ContainsRune("._+-", char)) {
			return ""
		}
	}
	return value
}

func tokenValid(value string, max int) bool {
	return value == "" || safeToken(value, max) == value
}

func utf8Valid(value string) bool {
	return utf8.ValidString(value)
}
