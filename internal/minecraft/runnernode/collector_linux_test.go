//go:build linux

package runnernode

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"homeos/internal/hostrpc"
	minecraftremote "homeos/internal/minecraft/remote"
	"homeos/internal/minecraft/runnerclient"
)

type fakeOperations struct {
	stdout     []byte
	stderr     []byte
	commandErr error
	files      map[string][]byte
	fileErr    error
	disk       uint64
	diskErr    error
	commands   []fakeCommand
	paths      []string
}

type fakeCommand struct {
	executable string
	args       []string
}

func (operations *fakeOperations) RunCommand(_ context.Context, executable string, args ...string) ([]byte, []byte, error) {
	operations.commands = append(operations.commands, fakeCommand{executable: executable, args: append([]string(nil), args...)})
	return append([]byte(nil), operations.stdout...), append([]byte(nil), operations.stderr...), operations.commandErr
}

func (operations *fakeOperations) ReadBoundedFile(path string, _ int64) ([]byte, error) {
	operations.paths = append(operations.paths, path)
	if operations.fileErr != nil {
		return nil, operations.fileErr
	}
	data, ok := operations.files[path]
	if !ok {
		return nil, errors.New("missing fixture")
	}
	return append([]byte(nil), data...), nil
}

func (operations *fakeOperations) AvailableBytes(path string) (uint64, error) {
	operations.paths = append(operations.paths, path)
	return operations.disk, operations.diskErr
}

func newTestCollector(t *testing.T, operations Operations) *Collector {
	t.Helper()
	collector, err := NewCollector("survival-world", func() time.Time {
		return time.Date(2026, 11, 26, 12, 0, 0, 0, time.FixedZone("UTC+5:30", 5*60*60+30*60))
	})
	if err != nil {
		t.Fatal(err)
	}
	collector.operations = operations
	return collector
}

func TestCollectorStatusReturnsOnlyBoundedSystemdFacts(t *testing.T) {
	operations := &fakeOperations{stdout: []byte("LoadState=loaded\nActiveState=active\nSubState=running\nResult=success\nExecMainStatus=0\nMemoryCurrent=1048576\n")}
	collector := newTestCollector(t, operations)
	result, err := collector.Execute(context.Background(), runnerclient.RemoteJob{
		ProfileID: "survival-world", Kind: "status", WorkloadEpoch: 7,
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Code != "ok" || result.RuntimeState != "running" || result.HealthState != "unknown" || result.ProfileID != "survival-world" ||
		result.WorkloadEpoch != 7 || !result.ObservedAt.Equal(time.Date(2026, 11, 26, 6, 30, 0, 0, time.UTC)) ||
		result.Platform != "" || result.AvailableDiskBytes != 0 || result.HearthsideVersion != "" {
		t.Fatalf("status returned an invalid or overbroad result: %#v", result)
	}
	want := fakeCommand{executable: systemctlPath, args: []string{"show", serverUnit, "--no-pager", "--property=" + strings.Join(systemdProperties, ",")}}
	if len(operations.commands) != 1 || operations.commands[0].executable != want.executable || !sameStrings(operations.commands[0].args, want.args) {
		t.Fatalf("systemd command=%#v; want one fixed read-only command", operations.commands)
	}
}

func TestCollectorStatusMapsStoppedAndDoesNotClaimReadiness(t *testing.T) {
	operations := &fakeOperations{stdout: []byte("LoadState=loaded\nActiveState=inactive\nSubState=dead\nResult=success\n")}
	result, err := newTestCollector(t, operations).Execute(context.Background(), runnerclient.RemoteJob{
		ProfileID: "survival-world", Kind: "status", WorkloadEpoch: 2,
	})
	if err != nil || result.RuntimeState != "stopped" || result.HealthState != "unready" {
		t.Fatalf("stopped status result=%#v err=%v", result, err)
	}
}

func TestCollectorReadHeartbeatUsesBuildAndInstalledVersionAndPinnedProfile(t *testing.T) {
	oldVersion := runnerBuildVersion
	runnerBuildVersion = "1.2.3"
	defer func() { runnerBuildVersion = oldVersion }()
	operations := &fakeOperations{
		stdout: []byte("LoadState=loaded\nActiveState=active\nSubState=running\nResult=success\n"),
		files:  map[string][]byte{hearthsideManifest: []byte(`{"kit_version":"1.0.0-rc.24"}`)},
	}
	heartbeat, err := newTestCollector(t, operations).ReadHeartbeat(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	wantPlatform, ok := runnerPlatform()
	if !ok {
		t.Fatal("tests require Linux amd64 or arm64")
	}
	if heartbeat.RunnerVersion != "1.2.3" || heartbeat.HearthsideVersion != "1.0.0-rc.24" || heartbeat.Platform != wantPlatform ||
		heartbeat.ProfileID != "survival-world" || heartbeat.RuntimeState != "running" || heartbeat.HealthState != "unknown" ||
		heartbeat.WorkloadEpoch != 0 || !heartbeat.ObservedAt.Equal(time.Date(2026, 11, 26, 6, 30, 0, 0, time.UTC)) ||
		strings.Join(heartbeat.Capabilities, ",") != "preflight,status" {
		t.Fatalf("heartbeat reported unexpected facts: %#v", heartbeat)
	}
}

func TestCollectorReadHeartbeatFailsClosedWithoutVersionEvidence(t *testing.T) {
	oldVersion := runnerBuildVersion
	runnerBuildVersion = ""
	defer func() { runnerBuildVersion = oldVersion }()
	operations := &fakeOperations{}
	if _, err := newTestCollector(t, operations).ReadHeartbeat(context.Background()); !errors.Is(err, ErrDiagnosticUnavailable) {
		t.Fatalf("missing binary version error=%v", err)
	}
	if len(operations.commands) != 0 || len(operations.paths) != 0 {
		t.Fatalf("missing binary version triggered host observations: commands=%#v paths=%#v", operations.commands, operations.paths)
	}

	runnerBuildVersion = "1.2.3"
	operations.stdout = []byte("LoadState=loaded\nActiveState=active\n")
	if _, err := newTestCollector(t, operations).ReadHeartbeat(context.Background()); !errors.Is(err, ErrDiagnosticUnavailable) {
		t.Fatalf("missing installed version error=%v", err)
	}
}

func TestCollectorAdvertisesStopOnlyForFreshMatchingRemoteRunningGate(t *testing.T) {
	oldVersion := runnerBuildVersion
	runnerBuildVersion = "1.2.3"
	defer func() { runnerBuildVersion = oldVersion }()
	operations := &fakeOperations{stdout: []byte("LoadState=loaded\nActiveState=active\n"),
		files: map[string][]byte{hearthsideManifest: []byte(`{"kit_version":"1.0.0-rc.24"}`)}}
	collector := newTestCollector(t, operations)
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	control := &fakeRemoteStopControl{available: true, state: hostrpc.MinecraftPlacementGateState{
		Schema: 1, ProfileID: "survival-world", TargetID: "runner-node-1", ActiveLocation: minecraftremote.LocationRemote,
		RuntimeState: minecraftremote.RuntimeRunning, Phase: minecraftremote.PhaseIdle, Epoch: 9, Revision: 13,
	}}
	keyID := minecraftremote.Ed25519KeyID(publicKey)
	if err := collector.EnableRemoteStop("runner-node-1", keyID, publicKey, control); err != nil {
		t.Fatal(err)
	}
	heartbeat, err := collector.ReadHeartbeat(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(heartbeat.Capabilities, ",") != "preflight,status,stop" || heartbeat.WorkloadEpoch != 9 {
		t.Fatalf("matching remote gate did not enable stop heartbeat: %#v", heartbeat)
	}
	control.state.RuntimeState = minecraftremote.RuntimeStopped
	heartbeat, err = collector.ReadHeartbeat(context.Background())
	if err != nil || strings.Join(heartbeat.Capabilities, ",") != "preflight,status" || heartbeat.WorkloadEpoch != 0 {
		t.Fatalf("stopped remote gate retained stop capability: heartbeat=%#v err=%v", heartbeat, err)
	}
}

func TestCollectorRetriesOnlyExactPermitAndReconcilesStableStoppedGate(t *testing.T) {
	collector := newTestCollector(t, &fakeOperations{})
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.FixedZone("UTC+5:30", 5*60*60+30*60))
	collector.now = func() time.Time { return now }
	permit := minecraftremote.RemoteStopPermit{Version: minecraftremote.RemoteStopPermitVersion, Purpose: minecraftremote.RemoteStopPermitPurpose,
		PermitID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", OwnerID: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", TargetID: "runner-node-1",
		ProfileID: "survival-world", JobID: "cccccccccccccccccccccccccccccccc", Epoch: 9, IssuedAtUnix: now.Unix(),
		ExpiresAtUnix: now.Add(time.Minute).Unix(), SigningKeyID: minecraftremote.Ed25519KeyID(publicKey)}
	control := &fakeRemoteStopControl{available: true, state: hostrpc.MinecraftPlacementGateState{
		Schema: 1, ProfileID: "survival-world", TargetID: "runner-node-1", ActiveLocation: minecraftremote.LocationRemote,
		RuntimeState: minecraftremote.RuntimeUnknown, Phase: minecraftremote.PhaseStoppingTarget, Epoch: 9, Revision: 14,
		JobKind: minecraftremote.JobRemoteStop, JobID: permit.JobID, PermitID: permit.PermitID, PermitExpiresAtUnix: permit.ExpiresAtUnix,
	}}
	if err := collector.EnableRemoteStop("runner-node-1", permit.SigningKeyID, publicKey, control); err != nil {
		t.Fatal(err)
	}
	control.stop = func(received minecraftremote.RemoteStopPermit, signature string, call int) error {
		if received != permit || signature != "signed-permit" {
			t.Fatalf("retry changed the original permit: %#v %q", received, signature)
		}
		if call == 1 {
			control.state.RuntimeState = minecraftremote.RuntimeStopped
			control.state.Phase = minecraftremote.PhaseIdle
			control.state.JobKind, control.state.JobID, control.state.PermitID = "", "", ""
			control.state.PermitExpiresAtUnix = 0
			return errors.New("socket response lost after stop")
		}
		return nil
	}
	job := runnerclient.RemoteJob{RunnerID: "runner-node-1", ProfileID: "survival-world", Kind: "stop",
		WorkloadEpoch: 9, PlacementJobID: permit.JobID, PlacementJobKind: minecraftremote.JobRemoteStop,
		PlacementPhase: minecraftremote.PhaseStoppingTarget, StopPermit: &permit, StopPermitSignature: "signed-permit"}
	if err := collector.ExecuteRemoteStop(context.Background(), job); err != nil {
		t.Fatalf("stable stopped gate did not reconcile the lost socket response: %v", err)
	}
	if control.stopCalls != 1 || len(control.reads) != 2 {
		t.Fatalf("lost response reconciliation calls stop=%d reads=%d", control.stopCalls, len(control.reads))
	}
}

func TestCollectorDoesNotStopWithCancelledContextOrExpiredPermit(t *testing.T) {
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	baseNow := time.Date(2026, 11, 26, 12, 0, 0, 0, time.FixedZone("UTC+5:30", 5*60*60+30*60))
	permit := minecraftremote.RemoteStopPermit{Version: minecraftremote.RemoteStopPermitVersion, Purpose: minecraftremote.RemoteStopPermitPurpose,
		PermitID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", OwnerID: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", TargetID: "runner-node-1",
		ProfileID: "survival-world", JobID: "cccccccccccccccccccccccccccccccc", Epoch: 9, IssuedAtUnix: baseNow.Unix(),
		ExpiresAtUnix: baseNow.Add(time.Minute).Unix(), SigningKeyID: minecraftremote.Ed25519KeyID(publicKey)}
	job := runnerclient.RemoteJob{RunnerID: "runner-node-1", ProfileID: "survival-world", Kind: "stop",
		WorkloadEpoch: 9, PlacementJobID: permit.JobID, PlacementJobKind: minecraftremote.JobRemoteStop,
		PlacementPhase: minecraftremote.PhaseStoppingTarget, StopPermit: &permit, StopPermitSignature: "signed-permit"}
	makeCollector := func(now time.Time, control *fakeRemoteStopControl) *Collector {
		collector := newTestCollector(t, &fakeOperations{})
		collector.now = func() time.Time { return now }
		if err := collector.EnableRemoteStop("runner-node-1", permit.SigningKeyID, publicKey, control); err != nil {
			t.Fatal(err)
		}
		return collector
	}
	state := hostrpc.MinecraftPlacementGateState{Schema: 1, ProfileID: job.ProfileID, TargetID: job.RunnerID,
		ActiveLocation: minecraftremote.LocationRemote, RuntimeState: minecraftremote.RuntimeUnknown,
		Phase: minecraftremote.PhaseStoppingTarget, Epoch: job.WorkloadEpoch, Revision: 14,
		JobKind: minecraftremote.JobRemoteStop, JobID: job.PlacementJobID, PermitID: permit.PermitID,
		PermitExpiresAtUnix: permit.ExpiresAtUnix}
	control := &fakeRemoteStopControl{available: true, state: state}
	collector := makeCollector(baseNow, control)
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := collector.ExecuteRemoteStop(cancelled, job); err == nil || control.stopCalls != 0 {
		t.Fatalf("cancelled stop reached target: err=%v calls=%d", err, control.stopCalls)
	}
	control = &fakeRemoteStopControl{available: true, state: state}
	collector = makeCollector(time.Unix(permit.ExpiresAtUnix, 0), control)
	if err := collector.ExecuteRemoteStop(context.Background(), job); err == nil || control.stopCalls != 0 {
		t.Fatalf("expired signed permit was retried: err=%v calls=%d", err, control.stopCalls)
	}
}

type fakeRemoteStopControl struct {
	available          bool
	state              hostrpc.MinecraftPlacementGateState
	reads              []string
	stopCalls          int
	statusCalls        int
	lastStatusProfile  string
	lastStatusWorkflow string
	lastStatusEpoch    uint64
	statusObservation  hostrpc.MinecraftRunnerStatusObservation
	statusErr          error
	statusBeforeReturn func(context.Context)
	stop               func(minecraftremote.RemoteStopPermit, string, int) error
}

func (control *fakeRemoteStopControl) ReadPlacement(_ context.Context, profileID string) (hostrpc.MinecraftPlacementGateState, error) {
	control.reads = append(control.reads, profileID)
	return control.state, nil
}

func (control *fakeRemoteStopControl) StopSelected(_ context.Context, permit minecraftremote.RemoteStopPermit, signature string) error {
	control.stopCalls++
	if control.stop != nil {
		return control.stop(permit, signature, control.stopCalls)
	}
	return nil
}

func (control *fakeRemoteStopControl) StatusSelected(ctx context.Context, profileID, workflowID string,
	epoch uint64) (hostrpc.MinecraftRunnerStatusObservation, error) {
	control.statusCalls++
	control.lastStatusProfile, control.lastStatusWorkflow, control.lastStatusEpoch = profileID, workflowID, epoch
	if control.statusBeforeReturn != nil {
		control.statusBeforeReturn(ctx)
	}
	if control.statusErr != nil {
		return hostrpc.MinecraftRunnerStatusObservation{}, control.statusErr
	}
	return control.statusObservation, nil
}

func (control *fakeRemoteStopControl) Available(_ string, publicKey ed25519.PublicKey) bool {
	return control.available && len(publicKey) == ed25519.PublicKeySize
}

func TestCollectorRejectsOtherProfilesUnsupportedJobsAndMissingEpoch(t *testing.T) {
	operations := &fakeOperations{}
	collector := newTestCollector(t, operations)
	if _, err := collector.Execute(context.Background(), runnerclient.RemoteJob{ProfileID: "other-world", Kind: "status", WorkloadEpoch: 1}); !errors.Is(err, ErrDiagnosticUnavailable) {
		t.Fatalf("other profile error=%v", err)
	}
	if _, err := collector.Execute(context.Background(), runnerclient.RemoteJob{ProfileID: "survival-world", Kind: "start", WorkloadEpoch: 1}); !errors.Is(err, ErrUnsupportedDiagnosticJob) {
		t.Fatalf("mutating job error=%v", err)
	}
	if _, err := collector.Execute(context.Background(), runnerclient.RemoteJob{ProfileID: "survival-world", Kind: "status"}); !errors.Is(err, ErrDiagnosticUnavailable) {
		t.Fatalf("missing epoch error=%v", err)
	}
	if len(operations.commands) != 0 || len(operations.paths) != 0 {
		t.Fatalf("rejected jobs caused local observation: commands=%#v paths=%#v", operations.commands, operations.paths)
	}
}

func TestCollectorUsesOnlyBoundTargetStatusForReconciliationJobs(t *testing.T) {
	operations := &fakeOperations{}
	collector := newTestCollector(t, operations)
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := collector.now().UTC()
	control := &fakeRemoteStopControl{available: true, statusObservation: hostrpc.MinecraftRunnerStatusObservation{
		ProfileID: "survival-world", TargetID: "runner-node-1", WorkflowID: "cccccccccccccccccccccccccccccccc",
		Epoch: 9, ObservedAt: now, RuntimeState: "stopped", HealthState: "unready",
	}}
	if err := collector.EnableRemoteStop("runner-node-1", minecraftremote.Ed25519KeyID(publicKey), publicKey, control); err != nil {
		t.Fatal(err)
	}
	job := reconciliationTestJob(now)
	result, err := collector.ExecuteRemoteReconciliationStatus(context.Background(), job)
	if err != nil || result.Code != "ok" || result.RuntimeState != "stopped" || result.HealthState != "unready" ||
		result.ProfileID != job.ProfileID || result.WorkloadEpoch != job.WorkloadEpoch || !result.ObservedAt.Equal(now) {
		t.Fatalf("target reconciliation status=%#v err=%v", result, err)
	}
	if control.statusCalls != 1 || control.lastStatusProfile != job.ProfileID ||
		control.lastStatusWorkflow != job.PlacementJobID || control.lastStatusEpoch != job.WorkloadEpoch {
		t.Fatalf("target status request was not exactly bound: control=%#v", control)
	}
	if len(operations.commands) != 0 || len(operations.paths) != 0 {
		t.Fatalf("reconciliation status fell back to host observations: commands=%#v paths=%#v", operations.commands, operations.paths)
	}
	if _, err := collector.Execute(context.Background(), job); !errors.Is(err, ErrUnsupportedDiagnosticJob) {
		t.Fatalf("ordinary diagnostic path accepted a reconciliation job: %v", err)
	}
}

func TestCollectorRejectsMismatchedTargetStatusBindingsWithoutFallback(t *testing.T) {
	baseNow := time.Date(2026, 11, 26, 6, 30, 0, 0, time.UTC)
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		mutate func(*hostrpc.MinecraftRunnerStatusObservation)
	}{
		{name: "profile", mutate: func(value *hostrpc.MinecraftRunnerStatusObservation) { value.ProfileID = "other-world" }},
		{name: "target", mutate: func(value *hostrpc.MinecraftRunnerStatusObservation) { value.TargetID = "runner-other" }},
		{name: "workflow", mutate: func(value *hostrpc.MinecraftRunnerStatusObservation) {
			value.WorkflowID = "dddddddddddddddddddddddddddddddd"
		}},
		{name: "epoch", mutate: func(value *hostrpc.MinecraftRunnerStatusObservation) { value.Epoch++ }},
		{name: "timestamp", mutate: func(value *hostrpc.MinecraftRunnerStatusObservation) { value.ObservedAt = time.Time{} }},
		{name: "invalid runtime vocabulary", mutate: func(value *hostrpc.MinecraftRunnerStatusObservation) { value.RuntimeState = "crashed" }},
		{name: "invalid health vocabulary", mutate: func(value *hostrpc.MinecraftRunnerStatusObservation) { value.HealthState = "healthy" }},
		{name: "contradictory stopped ready", mutate: func(value *hostrpc.MinecraftRunnerStatusObservation) { value.HealthState = "ready" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			operations := &fakeOperations{}
			collector := newTestCollector(t, operations)
			observation := hostrpc.MinecraftRunnerStatusObservation{ProfileID: "survival-world", TargetID: "runner-node-1",
				WorkflowID: "cccccccccccccccccccccccccccccccc", Epoch: 9, ObservedAt: baseNow,
				RuntimeState: "stopped", HealthState: "unready"}
			test.mutate(&observation)
			control := &fakeRemoteStopControl{available: true, statusObservation: observation}
			if err := collector.EnableRemoteStop("runner-node-1", minecraftremote.Ed25519KeyID(publicKey), publicKey, control); err != nil {
				t.Fatal(err)
			}
			if _, err := collector.ExecuteRemoteReconciliationStatus(context.Background(), reconciliationTestJob(baseNow)); !errors.Is(err, ErrDiagnosticUnavailable) {
				t.Fatalf("mismatched status error=%v", err)
			}
			if len(operations.commands) != 0 || len(operations.paths) != 0 {
				t.Fatalf("mismatched target evidence fell back locally: commands=%#v paths=%#v", operations.commands, operations.paths)
			}
		})
	}
}

func TestCollectorRejectsReconciliationJobForWrongRunnerOrExpiredLease(t *testing.T) {
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 26, 6, 30, 0, 0, time.UTC)
	control := &fakeRemoteStopControl{available: true, statusObservation: hostrpc.MinecraftRunnerStatusObservation{
		ProfileID: "survival-world", TargetID: "runner-node-1", WorkflowID: "cccccccccccccccccccccccccccccccc",
		Epoch: 9, ObservedAt: now, RuntimeState: "running", HealthState: "ready",
	}}
	makeCollector := func() *Collector {
		collector := newTestCollector(t, &fakeOperations{})
		collector.now = func() time.Time { return now }
		if err := collector.EnableRemoteStop("runner-node-1", minecraftremote.Ed25519KeyID(publicKey), publicKey, control); err != nil {
			t.Fatal(err)
		}
		return collector
	}
	wrongRunner := reconciliationTestJob(now)
	wrongRunner.RunnerID = "runner-other"
	if _, err := makeCollector().ExecuteRemoteReconciliationStatus(context.Background(), wrongRunner); !errors.Is(err, ErrDiagnosticUnavailable) || control.statusCalls != 0 {
		t.Fatalf("wrong-runner job reached target status: err=%v calls=%d", err, control.statusCalls)
	}
	wrongProfile := reconciliationTestJob(now)
	wrongProfile.ProfileID = "other-world"
	if _, err := makeCollector().ExecuteRemoteReconciliationStatus(context.Background(), wrongProfile); !errors.Is(err, ErrDiagnosticUnavailable) || control.statusCalls != 0 {
		t.Fatalf("wrong-profile job reached target status: err=%v calls=%d", err, control.statusCalls)
	}
	expired := reconciliationTestJob(now)
	expired.LeaseExpiresAt = now
	if _, err := makeCollector().ExecuteRemoteReconciliationStatus(context.Background(), expired); !errors.Is(err, ErrDiagnosticUnavailable) || control.statusCalls != 0 {
		t.Fatalf("expired lease reached target status: err=%v calls=%d", err, control.statusCalls)
	}
}

func TestCollectorHonorsCancellationAndNeverFallsBackForReconciliation(t *testing.T) {
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 26, 6, 30, 0, 0, time.UTC)
	job := reconciliationTestJob(now)
	observation := hostrpc.MinecraftRunnerStatusObservation{ProfileID: job.ProfileID, TargetID: job.RunnerID,
		WorkflowID: job.PlacementJobID, Epoch: job.WorkloadEpoch, ObservedAt: now,
		RuntimeState: "stopped", HealthState: "unready"}

	makeCollector := func(operations *fakeOperations, control *fakeRemoteStopControl) *Collector {
		collector := newTestCollector(t, operations)
		collector.now = func() time.Time { return now }
		if err := collector.EnableRemoteStop(job.RunnerID, minecraftremote.Ed25519KeyID(publicKey), publicKey, control); err != nil {
			t.Fatal(err)
		}
		return collector
	}

	operations := &fakeOperations{}
	control := &fakeRemoteStopControl{available: true, statusObservation: observation}
	collector := makeCollector(operations, control)
	cancelledContext, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := collector.ExecuteRemoteReconciliationStatus(cancelledContext, job); !errors.Is(err, ErrDiagnosticUnavailable) || control.statusCalls != 0 {
		t.Fatalf("cancelled job reached target status: err=%v calls=%d", err, control.statusCalls)
	}

	contextDuringCall, cancelDuringCall := context.WithCancel(context.Background())
	control.statusBeforeReturn = func(context.Context) { cancelDuringCall() }
	if _, err := collector.ExecuteRemoteReconciliationStatus(contextDuringCall, job); !errors.Is(err, ErrDiagnosticUnavailable) || control.statusCalls != 1 {
		t.Fatalf("cancelled target response was accepted: err=%v calls=%d", err, control.statusCalls)
	}
	if len(operations.commands) != 0 || len(operations.paths) != 0 {
		t.Fatalf("cancelled target request fell back to local observations: commands=%#v paths=%#v", operations.commands, operations.paths)
	}
}

func TestCollectorRejectsLeaseExpiredDuringTargetObservation(t *testing.T) {
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 26, 6, 30, 0, 0, time.UTC)
	job := reconciliationTestJob(now)
	operations := &fakeOperations{}
	control := &fakeRemoteStopControl{available: true, statusObservation: hostrpc.MinecraftRunnerStatusObservation{
		ProfileID: job.ProfileID, TargetID: job.RunnerID, WorkflowID: job.PlacementJobID, Epoch: job.WorkloadEpoch,
		ObservedAt: now, RuntimeState: "stopped", HealthState: "unready",
	}}
	collector := newTestCollector(t, operations)
	collector.now = func() time.Time { return now }
	if err := collector.EnableRemoteStop(job.RunnerID, minecraftremote.Ed25519KeyID(publicKey), publicKey, control); err != nil {
		t.Fatal(err)
	}
	control.statusBeforeReturn = func(context.Context) { now = now.Add(2 * time.Minute) }
	if _, err := collector.ExecuteRemoteReconciliationStatus(context.Background(), job); !errors.Is(err, ErrDiagnosticUnavailable) || control.statusCalls != 1 {
		t.Fatalf("expired lease response was accepted: err=%v calls=%d", err, control.statusCalls)
	}
	if len(operations.commands) != 0 || len(operations.paths) != 0 {
		t.Fatalf("expired target response fell back to local observations: commands=%#v paths=%#v", operations.commands, operations.paths)
	}
}

func reconciliationTestJob(now time.Time) runnerclient.RemoteJob {
	return runnerclient.RemoteJob{JobID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", RunnerID: "runner-node-1", ProfileID: "survival-world",
		Kind: "status", State: "running", Phase: "checking", Progress: 25, LeaseID: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		LeaseExpiresAt: now.Add(time.Minute), UpdatedAt: now, PlacementRevision: 14, WorkloadEpoch: 9,
		PlacementJobID: "cccccccccccccccccccccccccccccccc", PlacementJobKind: minecraftremote.JobRemoteStop,
		PlacementPhase: minecraftremote.PhaseUncertain}
}

func TestCollectorRejectsMalformedOrFailedStatusProbe(t *testing.T) {
	for _, fixture := range []struct {
		name       string
		stdout     []byte
		commandErr error
	}{
		{name: "missing active state", stdout: []byte("LoadState=loaded\n")},
		{name: "duplicate property", stdout: []byte("LoadState=loaded\nLoadState=loaded\nActiveState=active\n")},
		{name: "unexpected property", stdout: []byte("LoadState=loaded\nActiveState=active\nFragmentPath=/secret/path\n")},
		{name: "control character", stdout: []byte("LoadState=loaded\nActiveState=active\nResult=bad\u0001value\n")},
		{name: "command failure", stdout: []byte("LoadState=loaded\nActiveState=active\n"), commandErr: errors.New("private command output")},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			operations := &fakeOperations{stdout: fixture.stdout, commandErr: fixture.commandErr}
			result, err := newTestCollector(t, operations).Execute(context.Background(), runnerclient.RemoteJob{
				ProfileID: "survival-world", Kind: "status", WorkloadEpoch: 1,
			})
			if !errors.Is(err, ErrDiagnosticUnavailable) || result != (runnerclient.RemoteJobResult{}) {
				t.Fatalf("result=%#v err=%v; expected safe failure", result, err)
			}
		})
	}
}

func TestCollectorPreflightReturnsInstalledVersionsAndBoundedResources(t *testing.T) {
	operations := &fakeOperations{
		stderr: []byte("openjdk 21.0.8 2025-07-15\n"),
		files: map[string][]byte{
			procMeminfoPath:    []byte("MemTotal:       16384000 kB\nMemAvailable:    4096000 kB\n"),
			hearthsideManifest: []byte(`{"kit_version":"1.0.0-rc.24"}`),
		},
		disk: 20 * 1024 * 1024 * 1024,
	}
	result, err := newTestCollector(t, operations).Execute(context.Background(), runnerclient.RemoteJob{
		ProfileID: "survival-world", Kind: "preflight",
	})
	if err != nil {
		t.Fatal(err)
	}
	expectedPlatform, ok := runnerPlatform()
	if !ok {
		t.Fatal("tests require Linux amd64 or arm64")
	}
	if result.Code != "ok" || result.ProfileID != "survival-world" || result.Platform != expectedPlatform ||
		result.SupportedJavaMajor != 21 || result.AvailableMemoryMiB != 4000 || result.AvailableDiskBytes != operations.disk ||
		result.HearthsideVersion != "1.0.0-rc.24" || result.RuntimeState != "" || result.HealthState != "" || result.WorkloadEpoch != 0 {
		t.Fatalf("preflight returned unexpected facts: %#v", result)
	}
	if len(operations.commands) != 1 || operations.commands[0].executable != javaPath || !sameStrings(operations.commands[0].args, []string{"--version"}) {
		t.Fatalf("preflight commands=%#v; expected only fixed Java version probe", operations.commands)
	}
	if !sameStrings(operations.paths, []string{procMeminfoPath, serverStoragePath, hearthsideManifest}) {
		t.Fatalf("preflight inspected unexpected paths: %#v", operations.paths)
	}
}

func TestCollectorPreflightRejectsIncompleteUntrustedFacts(t *testing.T) {
	validFiles := func() map[string][]byte {
		return map[string][]byte{
			procMeminfoPath:    []byte("MemAvailable: 2048000 kB\n"),
			hearthsideManifest: []byte(`{"kit_version":"1.0.0-rc.24"}`),
		}
	}
	tests := []struct {
		name       string
		operations *fakeOperations
	}{
		{name: "no available memory", operations: &fakeOperations{stderr: []byte("openjdk 21.0.8\n"), files: map[string][]byte{procMeminfoPath: []byte("MemTotal: 4096 kB\n"), hearthsideManifest: validFiles()[hearthsideManifest]}, disk: 1024}},
		{name: "unsupported Java", operations: &fakeOperations{stdout: []byte("openjdk 22.0.1\n"), files: validFiles(), disk: 1024}},
		{name: "missing Java", operations: &fakeOperations{commandErr: errors.New("sensitive output"), files: validFiles(), disk: 1024}},
		{name: "no disk space", operations: &fakeOperations{stderr: []byte("openjdk 21.0.8\n"), files: validFiles()}},
		{name: "invalid manifest version", operations: &fakeOperations{stderr: []byte("openjdk 21.0.8\n"), files: map[string][]byte{procMeminfoPath: validFiles()[procMeminfoPath], hearthsideManifest: []byte(`{"kit_version":"../attacker"}`)}, disk: 1024}},
		{name: "duplicate manifest key", operations: &fakeOperations{stderr: []byte("openjdk 21.0.8\n"), files: map[string][]byte{procMeminfoPath: validFiles()[procMeminfoPath], hearthsideManifest: []byte(`{"kit_version":"1.0.0","kit_version":"1.0.1"}`)}, disk: 1024}},
		{name: "cancelled context", operations: &fakeOperations{stderr: []byte("openjdk 21.0.8\n"), files: validFiles(), disk: 1024}},
	}
	for _, fixture := range tests {
		t.Run(fixture.name, func(t *testing.T) {
			ctx := context.Background()
			if fixture.name == "cancelled context" {
				cancelled, cancel := context.WithCancel(ctx)
				cancel()
				ctx = cancelled
			}
			result, err := newTestCollector(t, fixture.operations).Execute(ctx, runnerclient.RemoteJob{ProfileID: "survival-world", Kind: "preflight"})
			if !errors.Is(err, ErrDiagnosticUnavailable) || result != (runnerclient.RemoteJobResult{}) {
				t.Fatalf("result=%#v err=%v; expected safe failure", result, err)
			}
		})
	}
}

func TestCollectorBoundsResourceReportsAndRequiresPinnedConfiguration(t *testing.T) {
	operations := &fakeOperations{
		stderr: []byte("java version \"1.8.0_412\"\n"),
		files: map[string][]byte{
			procMeminfoPath:    []byte(fmt.Sprintf("MemAvailable: %d kB\n", uint64(maxPreflightMiB+1)*1024)),
			hearthsideManifest: []byte(`{"kit_version":"1.0.0-rc.24"}`),
		},
		disk: maxPreflightDiskSize + 1,
	}
	result, err := newTestCollector(t, operations).Execute(context.Background(), runnerclient.RemoteJob{ProfileID: "survival-world", Kind: "preflight"})
	if err != nil {
		t.Fatal(err)
	}
	if result.SupportedJavaMajor != 8 || result.AvailableMemoryMiB != maxPreflightMiB || result.AvailableDiskBytes != maxPreflightDiskSize {
		t.Fatalf("preflight failed to honor accepted protocol bounds: %#v", result)
	}
	if _, err := NewCollector("../other", nil); !errors.Is(err, ErrInvalidCollectorConfiguration) {
		t.Fatalf("unsafe profile configuration error=%v", err)
	}
}

func TestProductionOperationsAllowOnlyFixedCommandsAndPaths(t *testing.T) {
	operations := LocalOperations{}
	if _, _, err := operations.RunCommand(context.Background(), "/bin/sh", "-c", "id"); !errors.Is(err, ErrDiagnosticUnavailable) {
		t.Fatalf("arbitrary command accepted: %v", err)
	}
	if _, _, err := operations.RunCommand(context.Background(), systemctlPath, "start", serverUnit); !errors.Is(err, ErrDiagnosticUnavailable) {
		t.Fatalf("mutating systemd command accepted: %v", err)
	}
	if _, err := operations.ReadBoundedFile("/etc/shadow", maxManifestBytes); !errors.Is(err, ErrDiagnosticUnavailable) {
		t.Fatalf("unapproved path accepted: %v", err)
	}
	if _, err := operations.AvailableBytes("/"); !errors.Is(err, ErrDiagnosticUnavailable) {
		t.Fatalf("unapproved filesystem path accepted: %v", err)
	}
}

func sameStrings(left, right []string) bool {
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
