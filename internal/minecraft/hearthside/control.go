package hearthside

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net"
	"os/exec"
	"path/filepath"
	"regexp"
	"time"

	"homeos/internal/hostrpc"
	"homeos/internal/manifest"
	minecraftremote "homeos/internal/minecraft/remote"
)

const (
	backupUnit            = "minecraft-server-kit-manual-backup.service"
	profileControlTimeout = 410 * time.Second
	backupTimeout         = 31 * time.Minute
	placementGateTimeout  = 15 * time.Second
	placementGateScript   = "/opt/minecraft-server-kit/homeos_adapter/placement_gate.py"
	runnerControlSocket   = "/run/minecraft-server-kit-runner-control/control.sock"
	runnerStopTimeout     = 45 * time.Second
	runnerStatusTimeout   = 10 * time.Second
	maxRunnerStopRequest  = 1024
	maxRunnerStopResponse = 1024
	sourceStopTimeout     = 270 * time.Second
	sourceGateTimeout     = 45 * time.Second
	maxSourceStopOutput   = 128
)

type commandRunner func(context.Context, []string) error
type placementGateRunner func(context.Context, string, []byte) ([]byte, error)
type profileControlRunner func(context.Context, string, string) error
type sourceStopRunner func(context.Context, hostrpc.MinecraftOffloadSourceRequest) ([]byte, error)
type minecraftPlacementBackupOwnerUIDResolver func() (uint32, error)

var (
	minecraftProfileIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{2,31}$`)
	runnerTargetIDPattern     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
)

// SystemdController exposes only three fixed actions against Hearthside's one
// known service. It accepts no unit name, arguments, or command text from RPC.
type SystemdController struct {
	run                     commandRunner
	runPlacementGate        placementGateRunner
	runProfileControl       profileControlRunner
	runSourceStop           sourceStopRunner
	placementBackupOwnerUID minecraftPlacementBackupOwnerUIDResolver
	socketPath              string
	dialSocket              socketDialer
}

func NewSystemdController() *SystemdController {
	return &SystemdController{run: runSystemctl, runPlacementGate: runMinecraftPlacementGate,
		runProfileControl: runMinecraftProfileControl, runSourceStop: runMinecraftOffloadSourceStop,
		socketPath: controlSocketPath}
}

// This method's byte result is the helper's normalized gate snapshot. HostRPC
// compares every field with the requested authoritative HomeOS projection.
// ProvisionMinecraftPlacementGate returns the helper's normalized state; the
// HostRPC layer compares it field-for-field with the requested projection.
func (c *SystemdController) ProvisionMinecraftPlacementGate(ctx context.Context, projection []byte) ([]byte, error) {
	return c.callMinecraftPlacementGate(ctx, "provision", projection)
}

func (c *SystemdController) WriteMinecraftPlacementGate(ctx context.Context, projection []byte) ([]byte, error) {
	return c.callMinecraftPlacementGate(ctx, "write-state", projection)
}

// InstallMinecraftSourceStopGate compare-and-swaps only the exact local
// running projection into the matching offload source-stop fence.
func (c *SystemdController) InstallMinecraftSourceStopGate(ctx context.Context, transition hostrpc.MinecraftSourceStopGateTransition) (hostrpc.MinecraftPlacementGateState, error) {
	if c == nil || c.runPlacementGate == nil || hostrpc.ValidateMinecraftSourceStopGateTransition(transition) != nil {
		return hostrpc.MinecraftPlacementGateState{}, errors.New("Minecraft source-stop gate transition is invalid")
	}
	encoded, err := json.Marshal(struct {
		ExpectedState hostrpc.MinecraftPlacementGateState `json:"expectedState"`
		NextState     hostrpc.MinecraftPlacementGateState `json:"nextState"`
	}{ExpectedState: transition.ExpectedState, NextState: transition.NextState})
	if err != nil || len(encoded) == 0 || len(encoded) > 8192 {
		return hostrpc.MinecraftPlacementGateState{}, errors.New("Minecraft source-stop gate request is invalid")
	}
	defer clear(encoded)
	callCtx, cancel := context.WithTimeout(ctx, sourceGateTimeout)
	defer cancel()
	output, err := c.runPlacementGate(callCtx, "install-source-stop", encoded)
	if err != nil || hostrpc.ValidateMinecraftPlacementGateProjection(output) != nil {
		return hostrpc.MinecraftPlacementGateState{}, errors.New("Minecraft source-stop gate operation failed")
	}
	var actual hostrpc.MinecraftPlacementGateState
	if json.Unmarshal(output, &actual) != nil || actual != transition.NextState {
		return hostrpc.MinecraftPlacementGateState{}, errors.New("Minecraft source-stop gate result does not match its transition")
	}
	return actual, nil
}

// StopMinecraftOffloadSource delegates to one fixed root-owned transient unit.
// The operation can only stop Hearthside's fixed Minecraft service and returns
// no command or process details.
func (c *SystemdController) StopMinecraftOffloadSource(ctx context.Context, source hostrpc.MinecraftOffloadSourceRequest) error {
	if c == nil || c.runSourceStop == nil || hostrpc.ValidateMinecraftOffloadSourceRequest(source) != nil {
		return errors.New("Minecraft offload source request is invalid")
	}
	callCtx, cancel := context.WithTimeout(ctx, sourceStopTimeout)
	defer cancel()
	output, err := c.runSourceStop(callCtx, source)
	if err != nil {
		return errors.New("Minecraft offload source stop failed")
	}
	result, err := hostrpc.DecodeMinecraftOffloadSourceStopResult(output)
	if err != nil || !result.Stopped {
		return errors.New("Minecraft offload source stop result is invalid")
	}
	return nil
}

// ReadMinecraftPlacementGate returns only the normalized Hearthside gate
// snapshot to the root runner verifier, which uses it for stop-capability
// heartbeat evidence.
func (c *SystemdController) ReadMinecraftPlacementGate(ctx context.Context) (hostrpc.MinecraftPlacementGateState, error) {
	output, err := c.callMinecraftPlacementGate(ctx, "read-state", nil)
	if err != nil {
		return hostrpc.MinecraftPlacementGateState{}, err
	}
	var state hostrpc.MinecraftPlacementGateState
	if err := json.Unmarshal(output, &state); err != nil {
		return hostrpc.MinecraftPlacementGateState{}, errors.New("Minecraft placement gate response is invalid")
	}
	return state, nil
}

// InstallMinecraftRemoteStopGate writes only the stopping-target projection
// for a permit that the caller has already verified against its root-owned
// authority pin.
func (c *SystemdController) InstallMinecraftRemoteStopGate(ctx context.Context, permit minecraftremote.RemoteStopPermit) error {
	encoded, err := json.Marshal(permit)
	if err != nil || len(encoded) == 0 || len(encoded) > 4096 {
		return errors.New("Minecraft remote-stop gate request is invalid")
	}
	defer clear(encoded)
	output, err := c.callMinecraftPlacementGate(ctx, "install-remote-stop", encoded)
	if err != nil {
		return err
	}
	if hostrpc.ValidateMinecraftPlacementGateProjection(output) != nil {
		return errors.New("Minecraft remote-stop gate response is invalid")
	}
	var state hostrpc.MinecraftPlacementGateState
	if json.Unmarshal(output, &state) != nil || state.ProfileID != permit.ProfileID || state.TargetID != permit.TargetID ||
		state.Epoch != permit.Epoch || state.Phase != minecraftremote.PhaseStoppingTarget ||
		(state.JobKind != minecraftremote.JobRemoteStop && state.JobKind != minecraftremote.JobReturn) ||
		state.JobID != permit.JobID || state.PermitID != permit.PermitID || state.PermitExpiresAtUnix != permit.ExpiresAtUnix {
		return errors.New("Minecraft remote-stop gate response does not match its permit")
	}
	return nil
}

// CompleteMinecraftRemoteStopGate records stable remote/stopped state only
// after the target stop socket confirmed inactivity and the root gate helper
// independently rechecked systemd and the service cgroup under its lock.
func (c *SystemdController) CompleteMinecraftRemoteStopGate(ctx context.Context, permit minecraftremote.RemoteStopPermit) error {
	encoded, err := json.Marshal(permit)
	if err != nil || len(encoded) == 0 || len(encoded) > 4096 {
		return errors.New("Minecraft completed remote-stop binding is invalid")
	}
	defer clear(encoded)
	output, err := c.callMinecraftPlacementGate(ctx, "complete-remote-stop", encoded)
	if err != nil {
		return err
	}
	if hostrpc.ValidateMinecraftPlacementGateProjection(output) != nil {
		return errors.New("Minecraft completed remote-stop gate response is invalid")
	}
	var state hostrpc.MinecraftPlacementGateState
	if json.Unmarshal(output, &state) != nil || state.ProfileID != permit.ProfileID || state.TargetID != permit.TargetID ||
		state.ActiveLocation != minecraftremote.LocationRemote || state.RuntimeState != minecraftremote.RuntimeStopped ||
		state.Epoch != permit.Epoch ||
		!((state.Phase == minecraftremote.PhaseIdle && state.JobKind == "" && state.JobID == "") ||
			(state.Phase == minecraftremote.PhaseStagingReturn && state.JobKind == minecraftremote.JobReturn && state.JobID == permit.JobID)) ||
		state.PermitID != "" || state.PermitExpiresAtUnix != 0 {
		return errors.New("Minecraft completed remote-stop gate does not match its permit")
	}
	return nil
}

// StopSelected invokes only Hearthside's existing stop-selected operation
// after InstallMinecraftRemoteStopGate has atomically installed this permit.
func (c *SystemdController) StopSelected(ctx context.Context, profileID, targetID, jobID string, epoch uint64, permitID string) error {
	if !minecraftProfileIDPattern.MatchString(profileID) || !runnerTargetIDPattern.MatchString(targetID) || targetID == "local" ||
		!backupIDPattern.MatchString(jobID) || epoch == 0 || !backupIDPattern.MatchString(permitID) {
		return errors.New("Minecraft selected stop binding is invalid")
	}
	requestID, err := newControlRequestID()
	if err != nil {
		return errors.New("Minecraft selected stop request ID is unavailable")
	}
	request, err := json.Marshal(struct {
		Version   int    `json:"version"`
		RequestID string `json:"requestId"`
		Operation string `json:"operation"`
		ProfileID string `json:"profileId"`
		TargetID  string `json:"targetId"`
		JobID     string `json:"jobId"`
		Epoch     uint64 `json:"epoch"`
		PermitID  string `json:"permitId"`
	}{1, requestID, "stop-selected", profileID, targetID, jobID, epoch, permitID})
	if err != nil || len(request) == 0 || len(request) > maxRunnerStopRequest {
		return errors.New("Minecraft selected stop request is invalid")
	}
	defer clear(request)
	callCtx, cancel := context.WithTimeout(ctx, runnerStopTimeout)
	defer cancel()
	dial := c.dialSocket
	if dial == nil {
		dial = func(callCtx context.Context, socketPath string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(callCtx, "unix", socketPath)
		}
	}
	if !filepath.IsAbs(runnerControlSocket) || filepath.Clean(runnerControlSocket) != runnerControlSocket {
		return errors.New("Minecraft runner-control socket path is invalid")
	}
	connection, err := dial(callCtx, runnerControlSocket)
	if err != nil {
		return errors.New("Hearthside selected stop socket is unavailable")
	}
	defer connection.Close()
	if deadline, ok := callCtx.Deadline(); ok {
		if err := connection.SetDeadline(deadline); err != nil {
			return errors.New("Hearthside selected stop deadline is unavailable")
		}
	}
	if _, err := connection.Write(request); err != nil {
		return errors.New("Hearthside selected stop request could not be sent")
	}
	unixConnection, ok := connection.(*net.UnixConn)
	if !ok || unixConnection.CloseWrite() != nil {
		return errors.New("Hearthside selected stop request could not be completed")
	}
	response, err := io.ReadAll(io.LimitReader(connection, maxRunnerStopResponse+1))
	if err != nil || len(response) == 0 || len(response) > maxRunnerStopResponse || manifest.ValidateJSON(response) != nil {
		return errors.New("Hearthside selected stop response is invalid")
	}
	defer clear(response)
	var reply struct {
		Version   int    `json:"version"`
		RequestID string `json:"requestId"`
		OK        bool   `json:"ok"`
		State     string `json:"state,omitempty"`
		ErrorCode string `json:"errorCode,omitempty"`
	}
	decoder := json.NewDecoder(bytes.NewReader(response))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&reply) != nil || decoder.Decode(new(any)) != io.EOF || reply.Version != 1 || reply.RequestID != requestID ||
		!reply.OK || reply.State != "stopped" || reply.ErrorCode != "" {
		return errors.New("Hearthside did not confirm the selected server stop")
	}
	return nil
}

// StatusSelected asks Hearthside for one read-only observation bound to a
// remote-stop workflow. This path never calls systemd control or changes the
// placement gate.
func (c *SystemdController) StatusSelected(ctx context.Context, profileID, targetID, workflowID string,
	epoch uint64) (hostrpc.MinecraftRunnerStatusObservation, error) {
	if c == nil || ctx == nil || !minecraftProfileIDPattern.MatchString(profileID) ||
		!runnerTargetIDPattern.MatchString(targetID) || targetID == "local" ||
		!backupIDPattern.MatchString(workflowID) || epoch == 0 || epoch > math.MaxInt64 {
		return hostrpc.MinecraftRunnerStatusObservation{}, errors.New("Minecraft selected status binding is invalid")
	}
	requestID, err := newControlRequestID()
	if err != nil {
		return hostrpc.MinecraftRunnerStatusObservation{}, errors.New("Minecraft selected status request ID is unavailable")
	}
	request, err := json.Marshal(struct {
		Version   int    `json:"version"`
		RequestID string `json:"requestId"`
		Operation string `json:"operation"`
		ProfileID string `json:"profileId"`
		TargetID  string `json:"targetId"`
		JobID     string `json:"jobId"`
		Epoch     uint64 `json:"epoch"`
	}{1, requestID, "status-selected", profileID, targetID, workflowID, epoch})
	if err != nil || len(request) == 0 || len(request) > maxRunnerStopRequest {
		return hostrpc.MinecraftRunnerStatusObservation{}, errors.New("Minecraft selected status request is invalid")
	}
	defer clear(request)
	callCtx, cancel := context.WithTimeout(ctx, runnerStatusTimeout)
	defer cancel()
	dial := c.dialSocket
	if dial == nil {
		dial = func(callCtx context.Context, socketPath string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(callCtx, "unix", socketPath)
		}
	}
	socketPath := c.socketPath
	if socketPath == "" {
		socketPath = runnerControlSocket
	}
	if !filepath.IsAbs(socketPath) || filepath.Clean(socketPath) != socketPath {
		return hostrpc.MinecraftRunnerStatusObservation{}, errors.New("Minecraft runner-control socket path is invalid")
	}
	connection, err := dial(callCtx, socketPath)
	if err != nil {
		return hostrpc.MinecraftRunnerStatusObservation{}, errors.New("Hearthside selected status socket is unavailable")
	}
	defer connection.Close()
	if deadline, ok := callCtx.Deadline(); ok {
		if err := connection.SetDeadline(deadline); err != nil {
			return hostrpc.MinecraftRunnerStatusObservation{}, errors.New("Hearthside selected status deadline is unavailable")
		}
	}
	if _, err := connection.Write(request); err != nil {
		return hostrpc.MinecraftRunnerStatusObservation{}, errors.New("Hearthside selected status request could not be sent")
	}
	unixConnection, ok := connection.(*net.UnixConn)
	if !ok || unixConnection.CloseWrite() != nil {
		return hostrpc.MinecraftRunnerStatusObservation{}, errors.New("Hearthside selected status request could not be completed")
	}
	response, err := io.ReadAll(io.LimitReader(connection, maxRunnerStopResponse+1))
	if err != nil || len(response) == 0 || len(response) > maxRunnerStopResponse || manifest.ValidateJSON(response) != nil {
		return hostrpc.MinecraftRunnerStatusObservation{}, errors.New("Hearthside selected status response is invalid")
	}
	defer clear(response)
	var reply struct {
		Version      int       `json:"version"`
		RequestID    string    `json:"requestId"`
		OK           bool      `json:"ok"`
		State        string    `json:"state,omitempty"`
		ErrorCode    string    `json:"errorCode,omitempty"`
		ProfileID    string    `json:"profileId,omitempty"`
		TargetID     string    `json:"targetId,omitempty"`
		JobID        string    `json:"jobId,omitempty"`
		Epoch        uint64    `json:"epoch,omitempty"`
		ObservedAt   time.Time `json:"observedAt,omitempty"`
		RuntimeState string    `json:"runtimeState,omitempty"`
		HealthState  string    `json:"healthState,omitempty"`
	}
	decoder := json.NewDecoder(bytes.NewReader(response))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&reply) != nil || decoder.Decode(new(any)) != io.EOF || reply.Version != 1 ||
		reply.RequestID != requestID || !reply.OK || reply.State != "" || reply.ErrorCode != "" ||
		reply.ProfileID != profileID || reply.TargetID != targetID || reply.JobID != workflowID || reply.Epoch != epoch ||
		!validRunnerStatusTime(reply.ObservedAt) ||
		(reply.RuntimeState != "running" && reply.RuntimeState != "stopped" && reply.RuntimeState != "unknown") ||
		(reply.HealthState != "ready" && reply.HealthState != "unready" && reply.HealthState != "unknown") ||
		(reply.RuntimeState == "running" && reply.HealthState != "ready") {
		return hostrpc.MinecraftRunnerStatusObservation{}, errors.New("Hearthside selected status response does not match its request")
	}
	return hostrpc.MinecraftRunnerStatusObservation{ProfileID: reply.ProfileID, TargetID: reply.TargetID,
		WorkflowID: reply.JobID, Epoch: reply.Epoch, ObservedAt: reply.ObservedAt.UTC(),
		RuntimeState: reply.RuntimeState, HealthState: reply.HealthState}, nil
}

func validRunnerStatusTime(observedAt time.Time) bool {
	return !observedAt.IsZero() && observedAt.Year() >= 2020 && observedAt.Year() <= 2200
}

func (c *SystemdController) callMinecraftPlacementGate(ctx context.Context, operation string, projection []byte) ([]byte, error) {
	if c == nil || c.runPlacementGate == nil ||
		(operation != "provision" && operation != "write-state" && operation != "install-remote-stop" && operation != "complete-remote-stop" && operation != "read-state") ||
		(operation == "read-state" && len(projection) != 0) || (operation != "read-state" && (len(projection) == 0 || len(projection) > 4096)) {
		return nil, errors.New("Minecraft placement gate request is invalid")
	}
	callCtx, cancel := context.WithTimeout(ctx, placementGateTimeout)
	defer cancel()
	output, err := c.runPlacementGate(callCtx, operation, append([]byte(nil), projection...))
	if err != nil {
		return nil, errors.New("Minecraft placement gate operation failed")
	}
	if hostrpc.ValidateMinecraftPlacementGateProjection(output) != nil {
		return nil, errors.New("Minecraft placement gate response is invalid")
	}
	return append([]byte(nil), output...), nil
}

func runMinecraftPlacementGate(ctx context.Context, operation string, projection []byte) ([]byte, error) {
	if (operation != "provision" && operation != "write-state" && operation != "install-source-stop" && operation != "install-remote-stop" && operation != "complete-remote-stop" && operation != "read-state") ||
		(operation == "read-state" && len(projection) != 0) || (operation != "read-state" &&
		(operation == "install-source-stop" && (len(projection) == 0 || len(projection) > 8192) ||
			operation != "install-source-stop" && (len(projection) == 0 || len(projection) > 4096))) {
		return nil, errors.New("Minecraft placement gate request is invalid")
	}
	command := exec.CommandContext(ctx, "/usr/bin/python3", placementGateScript, operation)
	command.Dir = "/"
	command.Env = []string{"PATH=/usr/bin:/bin", "LANG=C.UTF-8", "PYTHONNOUSERSITE=1", "PYTHONSAFEPATH=1"}
	command.Stdin = bytes.NewReader(projection)
	stdout := &placementGateOutputBuffer{limit: 4096}
	command.Stdout = stdout
	command.Stderr = io.Discard
	command.WaitDelay = 2 * time.Second
	if err := command.Run(); err != nil {
		return nil, errors.New("Minecraft placement gate operation failed")
	}
	if stdout.overflow || stdout.Len() == 0 {
		return nil, errors.New("Minecraft placement gate response is invalid")
	}
	return append([]byte(nil), stdout.Bytes()...), nil
}

func runMinecraftOffloadSourceStop(ctx context.Context, source hostrpc.MinecraftOffloadSourceRequest) ([]byte, error) {
	if hostrpc.ValidateMinecraftOffloadSourceRequest(source) != nil {
		return nil, errors.New("Minecraft offload source request is invalid")
	}
	request, err := json.Marshal(struct {
		ProfileID    string `json:"profileId"`
		TargetID     string `json:"targetId"`
		JobID        string `json:"jobId"`
		Epoch        uint64 `json:"epoch"`
		Confirmation string `json:"confirmation"`
	}{ProfileID: source.ProfileID, TargetID: source.TargetID, JobID: source.JobID, Epoch: source.Epoch,
		Confirmation: "OFFLOAD " + source.ProfileID + " TO " + source.TargetID})
	if err != nil || len(request) == 0 || len(request) > 512 {
		return nil, errors.New("Minecraft offload source-stop request is invalid")
	}
	defer clear(request)
	command := exec.CommandContext(ctx, "/usr/bin/systemd-run", minecraftOffloadSourceStopSystemdRunArgs()...)
	command.Dir = "/"
	command.Env = []string{"PATH=/usr/bin:/bin", "LANG=C.UTF-8", "PYTHONNOUSERSITE=1", "PYTHONSAFEPATH=1"}
	command.Stdin = bytes.NewReader(request)
	stdout := &placementGateOutputBuffer{limit: maxSourceStopOutput}
	command.Stdout = stdout
	command.Stderr = io.Discard
	command.WaitDelay = 2 * time.Second
	if err := command.Run(); err != nil {
		return nil, errors.New("Minecraft source-stop transient unit failed")
	}
	if stdout.overflow || stdout.Len() == 0 {
		return nil, errors.New("Minecraft source-stop transient unit returned invalid output")
	}
	if _, err := hostrpc.DecodeMinecraftOffloadSourceStopResult(stdout.Bytes()); err != nil {
		return nil, err
	}
	return append([]byte(nil), stdout.Bytes()...), nil
}

func minecraftOffloadSourceStopSystemdRunArgs() []string {
	return []string{
		"--quiet", "--wait", "--pipe", "--collect",
		"--unit=homeos-minecraft-source-stop.service",
		"--property=Type=oneshot", "--property=User=root", "--property=TimeoutStartSec=240s", "--",
		"/usr/bin/python3", placementGateScript, "stop-source-for-offload",
	}
}

type placementGateOutputBuffer struct {
	bytes.Buffer
	limit    int
	overflow bool
}

func (b *placementGateOutputBuffer) Write(data []byte) (int, error) {
	remaining := b.limit - b.Len()
	if remaining <= 0 {
		b.overflow = true
		return len(data), nil
	}
	if len(data) > remaining {
		b.overflow = true
		_, _ = b.Buffer.Write(data[:remaining])
		return len(data), nil
	}
	return b.Buffer.Write(data)
}

func (c *SystemdController) ControlMinecraft(ctx context.Context, operation hostrpc.Operation) error {
	if c == nil || c.run == nil {
		return errors.New("Minecraft systemd controller is not configured")
	}
	if operation != hostrpc.BackupMinecraft {
		return errors.New("unsupported Minecraft control operation")
	}
	callCtx, cancel := context.WithTimeout(ctx, backupTimeout)
	defer cancel()
	return c.run(callCtx, []string{"start", backupUnit})
}

// ControlMinecraftProfile sends only the selected profile ID and one fixed
// lifecycle action to an isolated transient systemd unit. That unit owns the
// placement lock through the action, even if this host-helper process exits.
func (c *SystemdController) ControlMinecraftProfile(ctx context.Context, profileID, action string) error {
	if c == nil || c.runProfileControl == nil || !minecraftProfileIDPattern.MatchString(profileID) ||
		(action != "start" && action != "stop" && action != "restart") {
		return errors.New("Minecraft profile control request is invalid")
	}
	callCtx, cancel := context.WithTimeout(ctx, profileControlTimeout)
	defer cancel()
	if err := c.runProfileControl(callCtx, profileID, action); err != nil {
		return errors.New("profile-bound Minecraft systemd action failed")
	}
	return nil
}

func runMinecraftProfileControl(ctx context.Context, profileID, action string) error {
	if !minecraftProfileIDPattern.MatchString(profileID) || (action != "start" && action != "stop" && action != "restart") {
		return errors.New("Minecraft profile control request is invalid")
	}
	request, err := json.Marshal(struct {
		ProfileID string `json:"profileId"`
		Action    string `json:"action"`
	}{ProfileID: profileID, Action: action})
	if err != nil || len(request) > 512 {
		return errors.New("Minecraft profile control request is invalid")
	}
	command := exec.CommandContext(ctx, "/usr/bin/systemd-run", minecraftProfileControlSystemdRunArgs()...)
	command.Dir = "/"
	command.Env = []string{"PATH=/usr/bin:/bin", "LANG=C.UTF-8", "PYTHONNOUSERSITE=1", "PYTHONSAFEPATH=1"}
	command.Stdin = bytes.NewReader(request)
	command.Stdout = io.Discard
	command.Stderr = io.Discard
	command.WaitDelay = 2 * time.Second
	if err := command.Run(); err != nil {
		return errors.New("Minecraft profile control operation failed")
	}
	return nil
}

func minecraftProfileControlSystemdRunArgs() []string {
	return []string{
		"--quiet", "--wait", "--pipe", "--collect",
		"--unit=homeos-minecraft-profile-control.service",
		"--property=Type=oneshot", "--property=TimeoutStartSec=420s", "--",
		"/usr/bin/python3", placementGateScript, "control-profile",
	}
}

func runSystemctl(ctx context.Context, args []string) error {
	command := exec.CommandContext(ctx, "/usr/bin/systemctl", args...)
	command.Dir = "/"
	command.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8"}
	command.Stdout = io.Discard
	command.Stderr = io.Discard
	command.Stdin = nil
	command.WaitDelay = 2 * time.Second
	return command.Run()
}
