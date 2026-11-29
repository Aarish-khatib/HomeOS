//go:build linux

// Package runnernode collects bounded, read-only facts for an enrolled
// Hearthside Minecraft runner. It does not expose process control, files, or
// arbitrary commands to HomeOS.
package runnernode

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"homeos/internal/hostrpc"
	"homeos/internal/manifest"
	minecraftremote "homeos/internal/minecraft/remote"
	"homeos/internal/minecraft/runnerclient"
)

const (
	serverUnit         = "minecraft-server-kit.service"
	systemctlPath      = "/usr/bin/systemctl"
	javaPath           = "/usr/bin/java"
	hearthsideManifest = "/opt/minecraft-server-kit/manifest/base.json"
	// Hearthside's supported install creates its server data under
	// /srv/minecraft-server-kit, so /srv reports the backing volume without
	// requiring the node account to traverse or list the private 0750 kit dir.
	serverStoragePath    = "/srv"
	procMeminfoPath      = "/proc/meminfo"
	maxSystemdOutput     = 8 << 10
	maxJavaOutput        = 4 << 10
	maxMemoryInfoBytes   = 32 << 10
	maxManifestBytes     = 16 << 10
	maxPreflightMiB      = uint64(1 << 20)
	maxPreflightDiskSize = uint64(1 << 40)
)

var (
	ErrInvalidCollectorConfiguration = errors.New("Minecraft runner collector configuration is invalid")
	ErrUnsupportedDiagnosticJob      = errors.New("Minecraft runner job is not supported by the diagnostic collector")
	ErrDiagnosticUnavailable         = errors.New("Minecraft runner diagnostic is unavailable")
	profileIDPattern                 = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{2,31}$`)
	runnerNodeIDPattern              = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
	hearthsideVersionPattern         = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+()-]{0,63}$`)
	javaVersionPattern               = regexp.MustCompile(`(?m)^(?:openjdk|java)(?: version)?\s+"?([0-9]+)(?:\.([0-9]+))?`)
)

// runnerBuildVersion is injected into packaged builds. A missing value means
// the binary cannot truthfully identify itself and must not report online.
var runnerBuildVersion string

var systemdProperties = []string{"LoadState", "ActiveState", "SubState", "Result", "ExecMainStatus", "MemoryCurrent"}

// Operations is the narrow local observation surface used by Collector.
// LocalOperations rejects every executable or path beyond its fixed allowlist.
// Test implementations can supply deterministic observations without touching
// the host.
type Operations interface {
	RunCommand(ctx context.Context, executable string, args ...string) (stdout, stderr []byte, err error)
	ReadBoundedFile(path string, maxBytes int64) ([]byte, error)
	AvailableBytes(path string) (uint64, error)
}

// Collector executes only diagnostic jobs for one explicitly configured
// profile. The profile binding prevents a node that owns multiple server
// profiles from misreporting its single fixed systemd unit for another world.
type Collector struct {
	profileID                  string
	operations                 Operations
	now                        func() time.Time
	remoteStopControl          RemoteStopControl
	remoteStopTargetID         string
	remoteStopSigningKeyID     string
	remoteStopSigningPublicKey ed25519.PublicKey
}

// RemoteStopControl is the runner's fixed target-side socket. It has no
// general process, filesystem, or host-control operations.
type RemoteStopControl interface {
	ReadPlacement(context.Context, string) (hostrpc.MinecraftPlacementGateState, error)
	StopSelected(context.Context, minecraftremote.RemoteStopPermit, string) error
	Available(string, ed25519.PublicKey) bool
}

// RemoteStatusControl is Hearthside's read-only observation for one exact
// remote-stop workflow. It deliberately has no fallback through Operations or
// systemctl.
type RemoteStatusControl interface {
	StatusSelected(context.Context, string, string, uint64) (hostrpc.MinecraftRunnerStatusObservation, error)
}

var (
	_ runnerclient.JobExecutor                        = (*Collector)(nil)
	_ runnerclient.HeartbeatSource                    = (*Collector)(nil)
	_ runnerclient.RemoteReconciliationStatusExecutor = (*Collector)(nil)
)

// NewCollector creates a collector pinned to one profile. Pass exactly one
// configured profile ID; the node refuses jobs for every other profile.
func NewCollector(profileID string, now func() time.Time) (*Collector, error) {
	if !profileIDPattern.MatchString(profileID) {
		return nil, ErrInvalidCollectorConfiguration
	}
	if now == nil {
		now = time.Now
	}
	return &Collector{profileID: profileID, operations: LocalOperations{}, now: now}, nil
}

// EnableRemoteStop installs the optional trusted local stop socket and the
// separately pinned HomeOS placement verification key. Missing socket
// availability suppresses the stop capability without disabling diagnostics.
func (collector *Collector) EnableRemoteStop(targetID, keyID string, publicKey ed25519.PublicKey, control RemoteStopControl) error {
	if collector == nil || !runnerNodeIDPattern.MatchString(targetID) || targetID == "local" ||
		len(publicKey) != ed25519.PublicKeySize || keyID != minecraftremote.Ed25519KeyID(publicKey) || control == nil {
		return ErrInvalidCollectorConfiguration
	}
	collector.remoteStopTargetID = targetID
	collector.remoteStopSigningKeyID = keyID
	collector.remoteStopSigningPublicKey = append(ed25519.PublicKey(nil), publicKey...)
	collector.remoteStopControl = control
	return nil
}

// Execute returns a strict HomeOS result for a status or preflight job. All
// command arguments and local paths are constants; remote job data is used
// only for the exact configured profile and the server-issued workload epoch.
func (collector *Collector) Execute(ctx context.Context, job runnerclient.RemoteJob) (runnerclient.RemoteJobResult, error) {
	if collector == nil || collector.operations == nil || ctx == nil ||
		!profileIDPattern.MatchString(collector.profileID) || job.ProfileID != collector.profileID {
		return runnerclient.RemoteJobResult{}, ErrDiagnosticUnavailable
	}
	if err := ctx.Err(); err != nil {
		return runnerclient.RemoteJobResult{}, ErrDiagnosticUnavailable
	}
	switch job.Kind {
	case "stop":
		return runnerclient.RemoteJobResult{}, ErrUnsupportedDiagnosticJob
	case "status":
		if hasPlacementJobFields(job) {
			return runnerclient.RemoteJobResult{}, ErrUnsupportedDiagnosticJob
		}
		return collector.status(ctx, job)
	case "preflight":
		return collector.preflight(ctx, job)
	default:
		return runnerclient.RemoteJobResult{}, ErrUnsupportedDiagnosticJob
	}
}

// ExecuteRemoteReconciliationStatus obtains one target-side, read-only
// observation for the exact unresolved remote-stop workflow. It never falls
// back to the ordinary systemd collector because systemd state alone cannot
// prove the remote Java process or Minecraft readiness.
func (collector *Collector) ExecuteRemoteReconciliationStatus(ctx context.Context,
	job runnerclient.RemoteJob) (runnerclient.RemoteJobResult, error) {
	if ctx == nil || ctx.Err() != nil || collector == nil || collector.remoteStopControl == nil || collector.now == nil {
		return runnerclient.RemoteJobResult{}, ErrDiagnosticUnavailable
	}
	now := collector.now().UTC()
	if now.IsZero() || !runnerclient.IsPlacementBoundReconciliationStatusJob(job) ||
		job.RunnerID != collector.remoteStopTargetID || job.ProfileID != collector.profileID ||
		job.State != "running" || job.Phase != "checking" || job.Progress < 0 || job.Progress >= 100 ||
		!validRunnerNodeJobID(job.JobID) || !validRunnerNodeJobID(job.LeaseID) ||
		job.UpdatedAt.IsZero() || job.UpdatedAt.After(now.Add(2*time.Minute)) ||
		job.LeaseExpiresAt.IsZero() || !job.LeaseExpiresAt.After(now) || !job.LeaseExpiresAt.After(job.UpdatedAt) ||
		job.LeaseExpiresAt.Sub(job.UpdatedAt) > 90*time.Second ||
		!collector.remoteStopControl.Available(collector.remoteStopSigningKeyID, collector.remoteStopSigningPublicKey) {
		return runnerclient.RemoteJobResult{}, ErrDiagnosticUnavailable
	}
	statusControl, ok := collector.remoteStopControl.(RemoteStatusControl)
	if !ok {
		return runnerclient.RemoteJobResult{}, ErrDiagnosticUnavailable
	}
	observation, err := statusControl.StatusSelected(ctx, job.ProfileID, job.PlacementJobID, job.WorkloadEpoch)
	completedAt := collector.now().UTC()
	if err != nil || ctx.Err() != nil || completedAt.IsZero() || !job.LeaseExpiresAt.After(completedAt) ||
		!validRemoteStatusObservation(observation, job) {
		return runnerclient.RemoteJobResult{}, ErrDiagnosticUnavailable
	}
	return runnerclient.RemoteJobResult{
		Code: "ok", RuntimeState: observation.RuntimeState, HealthState: observation.HealthState,
		WorkloadEpoch: job.WorkloadEpoch, ProfileID: job.ProfileID, ObservedAt: observation.ObservedAt,
	}, nil
}

func validRemoteStatusObservation(observation hostrpc.MinecraftRunnerStatusObservation, job runnerclient.RemoteJob) bool {
	if observation.ProfileID != job.ProfileID || observation.TargetID != job.RunnerID ||
		observation.WorkflowID != job.PlacementJobID || observation.Epoch != job.WorkloadEpoch ||
		observation.ObservedAt.IsZero() || observation.ObservedAt.Year() < 2020 || observation.ObservedAt.Year() > 2200 {
		return false
	}
	switch observation.RuntimeState {
	case "stopped":
		return observation.HealthState == "unready"
	case "running":
		return observation.HealthState == "ready"
	case "unknown":
		return observation.HealthState == "unknown" || observation.HealthState == "unready"
	default:
		return false
	}
}

func hasPlacementJobFields(job runnerclient.RemoteJob) bool {
	// A diagnostic status result may carry its ordinary workload epoch. The
	// reconciliation-only fields start at PlacementRevision and must never
	// reach the systemd-only path.
	return job.PlacementRevision != 0 || job.PlacementJobID != "" ||
		job.PlacementJobKind != "" || job.PlacementPhase != "" || job.BackupID != "" ||
		job.BackupSHA256 != "" || job.BackupBytes != 0 || job.Permit != nil ||
		job.PermitSignature != "" || job.StopPermit != nil || job.StopPermitSignature != ""
}

func validRunnerNodeJobID(value string) bool {
	if len(value) != 32 {
		return false
	}
	for _, character := range value {
		if !(character >= '0' && character <= '9' || character >= 'a' && character <= 'f') {
			return false
		}
	}
	return true
}

// ExecuteRemoteStop invokes the fixed target socket with the original signed
// permit. It retries that exact permit once only while it remains valid and
// treats the stable remote/stopped gate at the permit epoch as proof that an
// earlier response was lost after the side effect completed.
func (collector *Collector) ExecuteRemoteStop(ctx context.Context, job runnerclient.RemoteJob) error {
	if ctx == nil || ctx.Err() != nil {
		return ErrDiagnosticUnavailable
	}
	if err := collector.validateRemoteStopJob(job); err != nil {
		return err
	}
	observation, err := collector.remoteStopControl.ReadPlacement(ctx, collector.profileID)
	if err != nil {
		return ErrDiagnosticUnavailable
	}
	if placementProvesStopped(observation, collector, job) {
		return nil
	}
	if !placementAuthorizesStop(observation, job) || !validLocalStopPermit(job, collector.now()) {
		return ErrDiagnosticUnavailable
	}
	for attempt := 0; attempt < 2; attempt++ {
		if ctx.Err() != nil || !validLocalStopPermit(job, collector.now()) {
			return ErrDiagnosticUnavailable
		}
		err = collector.remoteStopControl.StopSelected(ctx, *job.StopPermit, job.StopPermitSignature)
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return ErrDiagnosticUnavailable
		}
		observation, readErr := collector.remoteStopControl.ReadPlacement(ctx, collector.profileID)
		if readErr == nil && placementProvesStopped(observation, collector, job) {
			return nil
		}
		if attempt == 1 || !validLocalStopPermit(job, collector.now()) {
			break
		}
	}
	return ErrDiagnosticUnavailable
}

func (collector *Collector) validateRemoteStopJob(job runnerclient.RemoteJob) error {
	if collector == nil || collector.remoteStopControl == nil || len(collector.remoteStopSigningPublicKey) != ed25519.PublicKeySize ||
		job.StopPermit == nil || job.StopPermitSignature == "" || job.ProfileID != collector.profileID ||
		(job.PlacementJobKind != minecraftremote.JobRemoteStop && job.PlacementJobKind != minecraftremote.JobReturn) ||
		job.PlacementPhase != minecraftremote.PhaseStoppingTarget ||
		job.WorkloadEpoch == 0 || job.StopPermit.TargetID != collector.remoteStopTargetID ||
		job.StopPermit.ProfileID != collector.profileID || job.StopPermit.JobID != job.PlacementJobID ||
		job.StopPermit.Epoch != job.WorkloadEpoch || job.StopPermit.SigningKeyID != collector.remoteStopSigningKeyID ||
		!collector.remoteStopControl.Available(collector.remoteStopSigningKeyID, collector.remoteStopSigningPublicKey) {
		return ErrDiagnosticUnavailable
	}
	return nil
}

func placementAuthorizesStop(state hostrpc.MinecraftPlacementGateState, job runnerclient.RemoteJob) bool {
	return state.ProfileID == job.ProfileID && state.TargetID == job.RunnerID && state.ActiveLocation == minecraftremote.LocationRemote &&
		state.RuntimeState == minecraftremote.RuntimeUnknown && state.Phase == minecraftremote.PhaseStoppingTarget &&
		state.JobKind == job.PlacementJobKind && (state.JobKind == minecraftremote.JobRemoteStop || state.JobKind == minecraftremote.JobReturn) &&
		state.JobID == job.PlacementJobID &&
		state.Epoch == job.WorkloadEpoch && state.PermitID == job.StopPermit.PermitID &&
		state.PermitExpiresAtUnix == job.StopPermit.ExpiresAtUnix
}

func placementProvesStopped(state hostrpc.MinecraftPlacementGateState, collector *Collector, job runnerclient.RemoteJob) bool {
	return collector != nil && state.ProfileID == job.ProfileID && state.TargetID == collector.remoteStopTargetID &&
		state.ActiveLocation == minecraftremote.LocationRemote && state.RuntimeState == minecraftremote.RuntimeStopped &&
		((job.PlacementJobKind == minecraftremote.JobRemoteStop && state.Phase == minecraftremote.PhaseIdle && state.JobKind == "" && state.JobID == "") ||
			(job.PlacementJobKind == minecraftremote.JobReturn && state.Phase == minecraftremote.PhaseStagingReturn &&
				state.JobKind == minecraftremote.JobReturn && state.JobID == job.PlacementJobID)) &&
		state.PermitID == "" && state.PermitExpiresAtUnix == 0 && state.Epoch == job.WorkloadEpoch
}

func validLocalStopPermit(job runnerclient.RemoteJob, now time.Time) bool {
	if job.StopPermit == nil || minecraftremote.ValidateRemoteStopPermit(*job.StopPermit) != nil || now.IsZero() {
		return false
	}
	permit := job.StopPermit
	return now.UTC().Unix() >= permit.IssuedAtUnix-int64(minecraftremote.MaxRemoteStopPermitFutureSkew/time.Second) &&
		now.UTC().Unix() < permit.ExpiresAtUnix
}

// ReadHeartbeat implements runnerclient.HeartbeatSource. The heartbeat reports
// only the fixed local service state, configured profile, supported diagnostic
// capabilities, and installed versions. It never claims gameplay readiness or
// a HomeOS placement epoch from local systemd data alone.
func (collector *Collector) ReadHeartbeat(ctx context.Context) (runnerclient.RunnerHeartbeat, error) {
	if collector == nil || collector.operations == nil || ctx == nil ||
		!profileIDPattern.MatchString(collector.profileID) || !hearthsideVersionPattern.MatchString(runnerBuildVersion) {
		return runnerclient.RunnerHeartbeat{}, ErrDiagnosticUnavailable
	}
	if err := ctx.Err(); err != nil {
		return runnerclient.RunnerHeartbeat{}, ErrDiagnosticUnavailable
	}
	platform, ok := runnerPlatform()
	if !ok {
		return runnerclient.RunnerHeartbeat{}, ErrDiagnosticUnavailable
	}
	status, err := collector.observeStatus(ctx)
	if err != nil {
		return runnerclient.RunnerHeartbeat{}, err
	}
	observedAt, err := collector.observedAt()
	if err != nil {
		return runnerclient.RunnerHeartbeat{}, err
	}
	hearthsideVersion, err := collector.hearthsideVersion()
	if err != nil {
		return runnerclient.RunnerHeartbeat{}, err
	}
	runtimeState, healthState := diagnosticServiceStates(status)
	heartbeat := runnerclient.RunnerHeartbeat{
		RunnerVersion: runnerBuildVersion, HearthsideVersion: hearthsideVersion,
		Platform: platform, Capabilities: []string{"preflight", "status"},
		ProfileID: collector.profileID, RuntimeState: runtimeState,
		HealthState: healthState, ObservedAt: observedAt,
	}
	if runtimeState == "running" && collector.remoteStopControl != nil &&
		collector.remoteStopControl.Available(collector.remoteStopSigningKeyID, collector.remoteStopSigningPublicKey) {
		placement, placementErr := collector.remoteStopControl.ReadPlacement(ctx, collector.profileID)
		if placementErr == nil && placement.ProfileID == collector.profileID &&
			placement.TargetID == collector.remoteStopTargetID && placement.ActiveLocation == minecraftremote.LocationRemote &&
			placement.RuntimeState == minecraftremote.RuntimeRunning && placement.Phase == minecraftremote.PhaseIdle &&
			placement.Epoch > 0 && placement.Epoch <= math.MaxInt64 {
			heartbeat.Capabilities = append(heartbeat.Capabilities, "stop")
			heartbeat.WorkloadEpoch = placement.Epoch
		}
	}
	return heartbeat, nil
}

func (collector *Collector) status(ctx context.Context, job runnerclient.RemoteJob) (runnerclient.RemoteJobResult, error) {
	if hasPlacementJobFields(job) || job.WorkloadEpoch == 0 || job.WorkloadEpoch > math.MaxInt64 {
		return runnerclient.RemoteJobResult{}, ErrDiagnosticUnavailable
	}
	status, err := collector.observeStatus(ctx)
	if err != nil {
		return runnerclient.RemoteJobResult{}, err
	}
	observedAt, err := collector.observedAt()
	if err != nil {
		return runnerclient.RemoteJobResult{}, err
	}
	runtimeState, healthState := diagnosticServiceStates(status)
	return runnerclient.RemoteJobResult{
		Code: "ok", RuntimeState: runtimeState, HealthState: healthState,
		WorkloadEpoch: job.WorkloadEpoch, ProfileID: collector.profileID, ObservedAt: observedAt,
	}, nil
}

func (collector *Collector) observeStatus(ctx context.Context) (systemdStatus, error) {
	stdout, _, err := collector.operations.RunCommand(ctx, systemctlPath,
		"show", serverUnit, "--no-pager", "--property="+strings.Join(systemdProperties, ","))
	if err != nil {
		return systemdStatus{}, ErrDiagnosticUnavailable
	}
	status, err := parseSystemdStatus(stdout)
	if err != nil {
		return systemdStatus{}, ErrDiagnosticUnavailable
	}
	return status, nil
}

func diagnosticServiceStates(status systemdStatus) (runtimeState, healthState string) {
	runtimeState = "unknown"
	healthState = "unknown"
	switch {
	case status.loadState == "not-found":
		healthState = "unready"
	case status.activeState == "active":
		runtimeState = "running"
		// A systemd active state proves that a process is running; it does not
		// prove the Minecraft protocol or world is ready.
	case status.activeState == "inactive":
		runtimeState = "stopped"
		healthState = "unready"
	case status.activeState == "failed":
		healthState = "unready"
	}
	return runtimeState, healthState
}

func (collector *Collector) preflight(ctx context.Context, job runnerclient.RemoteJob) (runnerclient.RemoteJobResult, error) {
	observedAt, err := collector.observedAt()
	if err != nil {
		return runnerclient.RemoteJobResult{}, err
	}
	platform, ok := runnerPlatform()
	if !ok {
		return runnerclient.RemoteJobResult{}, ErrDiagnosticUnavailable
	}
	memory, err := collector.availableMemoryMiB()
	if err != nil {
		return runnerclient.RemoteJobResult{}, err
	}
	disk, err := collector.availableDiskBytes()
	if err != nil {
		return runnerclient.RemoteJobResult{}, err
	}
	javaMajor, err := collector.javaMajor(ctx)
	if err != nil {
		return runnerclient.RemoteJobResult{}, err
	}
	hearthsideVersion, err := collector.hearthsideVersion()
	if err != nil {
		return runnerclient.RemoteJobResult{}, err
	}
	return runnerclient.RemoteJobResult{
		Code: "ok", ProfileID: collector.profileID, ObservedAt: observedAt,
		Platform: platform, SupportedJavaMajor: javaMajor, AvailableMemoryMiB: memory,
		AvailableDiskBytes: disk, HearthsideVersion: hearthsideVersion,
	}, nil
}

func (collector *Collector) observedAt() (time.Time, error) {
	now := collector.now()
	if now.IsZero() || now.Year() < 2020 || now.Year() > 2200 {
		return time.Time{}, ErrDiagnosticUnavailable
	}
	return now.UTC(), nil
}

func (collector *Collector) availableMemoryMiB() (uint64, error) {
	data, err := collector.operations.ReadBoundedFile(procMeminfoPath, maxMemoryInfoBytes)
	if err != nil {
		return 0, ErrDiagnosticUnavailable
	}
	defer clear(data)
	value, err := parseMemAvailableMiB(data)
	if err != nil {
		return 0, ErrDiagnosticUnavailable
	}
	return value, nil
}

func (collector *Collector) availableDiskBytes() (uint64, error) {
	value, err := collector.operations.AvailableBytes(serverStoragePath)
	if err != nil || value == 0 {
		return 0, ErrDiagnosticUnavailable
	}
	if value > maxPreflightDiskSize {
		value = maxPreflightDiskSize
	}
	return value, nil
}

func (collector *Collector) javaMajor(ctx context.Context) (int, error) {
	stdout, stderr, err := collector.operations.RunCommand(ctx, javaPath, "--version")
	if err != nil {
		return 0, ErrDiagnosticUnavailable
	}
	combined := make([]byte, 0, len(stdout)+len(stderr))
	combined = append(combined, stdout...)
	combined = append(combined, stderr...)
	defer clear(combined)
	if len(combined) == 0 || len(combined) > maxJavaOutput {
		return 0, ErrDiagnosticUnavailable
	}
	major, err := parseJavaMajor(combined)
	if err != nil {
		return 0, ErrDiagnosticUnavailable
	}
	return major, nil
}

func (collector *Collector) hearthsideVersion() (string, error) {
	data, err := collector.operations.ReadBoundedFile(hearthsideManifest, maxManifestBytes)
	if err != nil {
		return "", ErrDiagnosticUnavailable
	}
	defer clear(data)
	if err := manifest.ValidateJSON(data); err != nil {
		return "", ErrDiagnosticUnavailable
	}
	var value struct {
		KitVersion string `json:"kit_version"`
	}
	if err := json.Unmarshal(data, &value); err != nil || !hearthsideVersionPattern.MatchString(value.KitVersion) {
		return "", ErrDiagnosticUnavailable
	}
	return value.KitVersion, nil
}

type systemdStatus struct {
	loadState   string
	activeState string
}

func parseSystemdStatus(data []byte) (systemdStatus, error) {
	if len(data) == 0 || len(data) > maxSystemdOutput {
		return systemdStatus{}, ErrDiagnosticUnavailable
	}
	allowed := make(map[string]struct{}, len(systemdProperties))
	for _, property := range systemdProperties {
		allowed[property] = struct{}{}
	}
	values := make(map[string]string, len(systemdProperties))
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSuffix(line, "\r")
		if line == "" {
			continue
		}
		key, value, found := strings.Cut(line, "=")
		if !found {
			return systemdStatus{}, ErrDiagnosticUnavailable
		}
		if _, ok := allowed[key]; !ok {
			return systemdStatus{}, ErrDiagnosticUnavailable
		}
		if _, exists := values[key]; exists || len(value) > 64 {
			return systemdStatus{}, ErrDiagnosticUnavailable
		}
		for _, character := range value {
			if character < 0x20 || character == 0x7f {
				return systemdStatus{}, ErrDiagnosticUnavailable
			}
		}
		values[key] = value
	}
	loadState, loadPresent := values["LoadState"]
	activeState, activePresent := values["ActiveState"]
	if !loadPresent || !activePresent || loadState == "" || activeState == "" {
		return systemdStatus{}, ErrDiagnosticUnavailable
	}
	return systemdStatus{loadState: loadState, activeState: activeState}, nil
}

func parseMemAvailableMiB(data []byte) (uint64, error) {
	if len(data) == 0 || len(data) > maxMemoryInfoBytes {
		return 0, ErrDiagnosticUnavailable
	}
	var available uint64
	found := false
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "MemAvailable:" {
			continue
		}
		if found || len(fields) != 3 || fields[2] != "kB" {
			return 0, ErrDiagnosticUnavailable
		}
		kibibytes, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil || kibibytes < 1024 {
			return 0, ErrDiagnosticUnavailable
		}
		available = kibibytes / 1024
		found = true
	}
	if !found {
		return 0, ErrDiagnosticUnavailable
	}
	if available > maxPreflightMiB {
		available = maxPreflightMiB
	}
	return available, nil
}

func parseJavaMajor(data []byte) (int, error) {
	match := javaVersionPattern.FindSubmatch(data)
	if len(match) != 3 {
		return 0, ErrDiagnosticUnavailable
	}
	major, err := strconv.Atoi(string(match[1]))
	if err != nil {
		return 0, ErrDiagnosticUnavailable
	}
	if major == 1 {
		major, err = strconv.Atoi(string(match[2]))
		if err != nil {
			return 0, ErrDiagnosticUnavailable
		}
	}
	switch major {
	case 8, 11, 16, 17, 21, 25, 26:
		return major, nil
	default:
		return 0, ErrDiagnosticUnavailable
	}
}

func runnerPlatform() (string, bool) {
	if runtime.GOOS != "linux" {
		return "", false
	}
	switch runtime.GOARCH {
	case "amd64":
		return "linux-amd64", true
	case "arm64":
		return "linux-arm64", true
	default:
		return "", false
	}
}

// LocalOperations allows only the single fixed systemd status command and one
// fixed Java-version probe. Paths are fixed constants at call sites.
type LocalOperations struct{}

func (LocalOperations) RunCommand(ctx context.Context, executable string, args ...string) ([]byte, []byte, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, nil, ErrDiagnosticUnavailable
	}
	if !validFixedCommand(executable, args) {
		return nil, nil, ErrDiagnosticUnavailable
	}
	commandCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	command := exec.CommandContext(commandCtx, executable, args...)
	command.Dir = "/"
	command.Env = []string{"PATH=/usr/bin:/bin", "LANG=C.UTF-8"}
	command.Stdin = nil
	stdout := &limitedBuffer{limit: maxSystemdOutput}
	stderr := &limitedBuffer{limit: maxJavaOutput}
	command.Stdout = stdout
	command.Stderr = stderr
	err := command.Run()
	if commandCtx.Err() != nil || stdout.exceeded || stderr.exceeded || err != nil {
		clear(stdout.Bytes())
		clear(stderr.Bytes())
		return nil, nil, ErrDiagnosticUnavailable
	}
	return bytes.Clone(stdout.Bytes()), bytes.Clone(stderr.Bytes()), nil
}

func validFixedCommand(executable string, args []string) bool {
	if executable == systemctlPath {
		want := []string{"show", serverUnit, "--no-pager", "--property=" + strings.Join(systemdProperties, ",")}
		return equalStrings(args, want)
	}
	return executable == javaPath && equalStrings(args, []string{"--version"})
}

func equalStrings(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func (LocalOperations) ReadBoundedFile(path string, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 || !validFixedFile(path, maxBytes) {
		return nil, ErrDiagnosticUnavailable
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, ErrDiagnosticUnavailable
	}
	file := os.NewFile(uintptr(fd), "runner-diagnostic")
	if file == nil {
		unix.Close(fd)
		return nil, ErrDiagnosticUnavailable
	}
	defer file.Close()
	var stat unix.Stat_t
	if unix.Fstat(fd, &stat) != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Size < 0 || stat.Size > maxBytes {
		return nil, ErrDiagnosticUnavailable
	}
	data, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil || len(data) == 0 || int64(len(data)) > maxBytes {
		clear(data)
		return nil, ErrDiagnosticUnavailable
	}
	return data, nil
}

func validFixedFile(path string, maxBytes int64) bool {
	return path == procMeminfoPath && maxBytes == maxMemoryInfoBytes || path == hearthsideManifest && maxBytes == maxManifestBytes
}

func (LocalOperations) AvailableBytes(path string) (uint64, error) {
	if path != serverStoragePath {
		return 0, ErrDiagnosticUnavailable
	}
	var stat unix.Statfs_t
	if err := unix.Statfs(path, &stat); err != nil || stat.Bavail == 0 || stat.Bsize <= 0 {
		return 0, ErrDiagnosticUnavailable
	}
	available := uint64(stat.Bavail)
	blockSize := uint64(stat.Bsize)
	if available > math.MaxUint64/blockSize {
		return maxPreflightDiskSize, nil
	}
	return available * blockSize, nil
}

type limitedBuffer struct {
	bytes.Buffer
	limit    int
	exceeded bool
}

func (buffer *limitedBuffer) Write(value []byte) (int, error) {
	if len(value) > buffer.limit-buffer.Len() {
		buffer.exceeded = true
		return 0, io.ErrShortWrite
	}
	return buffer.Buffer.Write(value)
}
