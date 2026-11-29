package hearthside

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	"homeos/internal/hostrpc"
	minecraftremote "homeos/internal/minecraft/remote"
)

func TestSystemdControllerUsesOnlyFixedMinecraftActions(t *testing.T) {
	var got []string
	controller := &SystemdController{run: func(_ context.Context, args []string) error {
		got = append([]string(nil), args...)
		return nil
	}}
	if err := controller.ControlMinecraft(context.Background(), hostrpc.BackupMinecraft); err != nil {
		t.Fatalf("ControlMinecraft(backup): %v", err)
	}
	if want := []string{"start", backupUnit}; !reflect.DeepEqual(got, want) {
		t.Fatalf("command args = %v, want %v", got, want)
	}
	for _, operation := range []hostrpc.Operation{hostrpc.StartMinecraft, hostrpc.StopMinecraft, hostrpc.RestartMinecraft, hostrpc.RemoveApp} {
		if err := controller.ControlMinecraft(context.Background(), operation); err == nil {
			t.Fatalf("profile-agnostic or unexpected operation %s was accepted", operation)
		}
	}
}

func TestSystemdControllerUsesExpectedProfileFixedActionAndBoundedRunner(t *testing.T) {
	var calls int
	var gotProfile, gotAction string
	var gotDeadline time.Time
	controller := &SystemdController{runProfileControl: func(ctx context.Context, profileID, action string) error {
		calls++
		gotProfile, gotAction = profileID, action
		gotDeadline, _ = ctx.Deadline()
		return nil
	}}
	for _, action := range []string{"start", "stop", "restart"} {
		if err := controller.ControlMinecraftProfile(context.Background(), "paper-main", action); err != nil {
			t.Fatalf("ControlMinecraftProfile(%q): %v", action, err)
		}
		if gotProfile != "paper-main" || gotAction != action {
			t.Fatalf("profile action binding = %q/%q, want paper-main/%q", gotProfile, gotAction, action)
		}
		remaining := time.Until(gotDeadline)
		if remaining <= 0 || remaining > profileControlTimeout {
			t.Fatalf("profile-control deadline is not bounded: %s", remaining)
		}
	}
	if calls != 3 {
		t.Fatalf("fixed profile-control runner called %d times, want 3", calls)
	}
	for _, invalid := range []struct{ profile, action string }{{"../other", "start"}, {"paper-main", "shell"}, {"", "restart"}} {
		if err := controller.ControlMinecraftProfile(context.Background(), invalid.profile, invalid.action); err == nil {
			t.Fatalf("invalid profile binding %q/%q was accepted", invalid.profile, invalid.action)
		}
	}
	if calls != 3 {
		t.Fatalf("invalid input reached the fixed runner: calls=%d", calls)
	}
	controller.runProfileControl = func(context.Context, string, string) error { return errors.New("private runner detail") }
	if err := controller.ControlMinecraftProfile(context.Background(), "paper-main", "start"); err == nil || err.Error() == "private runner detail" {
		t.Fatalf("profile-control failure leaked or ignored runner error: %v", err)
	}
}

func TestProfileControlRunsThroughFixedCollectedTransientSystemdUnit(t *testing.T) {
	want := []string{
		"--quiet", "--wait", "--pipe", "--collect",
		"--unit=homeos-minecraft-profile-control.service",
		"--property=Type=oneshot", "--property=TimeoutStartSec=420s", "--",
		"/usr/bin/python3", placementGateScript, "control-profile",
	}
	if got := minecraftProfileControlSystemdRunArgs(); !reflect.DeepEqual(got, want) {
		t.Fatalf("profile-control systemd-run args = %v, want fixed transient unit %v", got, want)
	}
	if profileControlTimeout <= 395*time.Second {
		t.Fatalf("host-helper timeout %s must exceed the 5s lock wait plus 390s two-command restart budget", profileControlTimeout)
	}
}

func TestSystemdControllerBoundsOperationTime(t *testing.T) {
	var gotDeadline time.Time
	controller := &SystemdController{runProfileControl: func(ctx context.Context, _, _ string) error {
		gotDeadline, _ = ctx.Deadline()
		return nil
	}}
	start := time.Now()
	if err := controller.ControlMinecraftProfile(context.Background(), "paper-main", "stop"); err != nil {
		t.Fatal(err)
	}
	remaining := time.Until(gotDeadline)
	if remaining <= 0 || remaining > profileControlTimeout || time.Since(start) > time.Second {
		t.Fatalf("control context was not bounded: remaining=%s", remaining)
	}
}

func TestSystemdControllerGivesManualBackupItsSeparateBound(t *testing.T) {
	var gotDeadline time.Time
	controller := &SystemdController{run: func(ctx context.Context, args []string) error {
		gotDeadline, _ = ctx.Deadline()
		if want := []string{"start", backupUnit}; !reflect.DeepEqual(args, want) {
			t.Fatalf("backup command args = %v, want %v", args, want)
		}
		return nil
	}}
	if err := controller.ControlMinecraft(context.Background(), hostrpc.BackupMinecraft); err != nil {
		t.Fatal(err)
	}
	remaining := time.Until(gotDeadline)
	if remaining <= 0 || remaining > backupTimeout {
		t.Fatalf("backup context was not bounded: remaining=%s", remaining)
	}
}

func TestSystemdControllerRunsFixedPlacementGateOperationsWithBoundedProjection(t *testing.T) {
	projection := []byte(`{"schema":1,"profileId":"paper-main","activeLocation":"local","runtimeState":"stopped","phase":"idle","epoch":1,"revision":1,"pendingLocation":"","targetId":"","backupId":"","backupSha256":"","backupBytes":0,"jobKind":"","jobId":"","permitId":"","permitExpiresAtUnix":0}`)
	var gotOperation string
	var gotProjection []byte
	var gotDeadline time.Time
	controller := &SystemdController{runPlacementGate: func(ctx context.Context, operation string, input []byte) ([]byte, error) {
		gotOperation = operation
		gotProjection = append([]byte(nil), input...)
		gotDeadline, _ = ctx.Deadline()
		return append([]byte(nil), projection...), nil
	}}
	for _, operation := range []struct {
		name string
		call func(context.Context, []byte) ([]byte, error)
	}{
		{name: "provision", call: controller.ProvisionMinecraftPlacementGate},
		{name: "write-state", call: controller.WriteMinecraftPlacementGate},
	} {
		output, err := operation.call(context.Background(), projection)
		if err != nil || !reflect.DeepEqual(output, projection) || gotOperation != operation.name || !reflect.DeepEqual(gotProjection, projection) {
			t.Fatalf("placement gate %s output=%s input=%s err=%v", operation.name, output, gotProjection, err)
		}
		remaining := time.Until(gotDeadline)
		if remaining <= 0 || remaining > placementGateTimeout {
			t.Fatalf("placement gate timeout is not bounded: %s", remaining)
		}
	}
	if _, err := controller.callMinecraftPlacementGate(context.Background(), "arbitrary-command", projection); err == nil {
		t.Fatal("placement gate accepted an arbitrary operation")
	}
	controller.runPlacementGate = func(context.Context, string, []byte) ([]byte, error) {
		return nil, errors.New("private subprocess detail")
	}
	if _, err := controller.WriteMinecraftPlacementGate(context.Background(), projection); err == nil || err.Error() == "private subprocess detail" {
		t.Fatalf("placement gate leaked or ignored subprocess error: %v", err)
	}
}

func TestSystemdControllerCompletesOnlyStableRemoteStoppedGate(t *testing.T) {
	permit := minecraftremote.RemoteStopPermit{Version: minecraftremote.RemoteStopPermitVersion, Purpose: minecraftremote.RemoteStopPermitPurpose,
		PermitID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", OwnerID: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", TargetID: "runner-east",
		ProfileID: "paper-main", JobID: "cccccccccccccccccccccccccccccccc", Epoch: 9, IssuedAtUnix: 1_800_000_000,
		ExpiresAtUnix: 1_800_000_060, SigningKeyID: "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"}
	projection, err := json.Marshal(hostrpc.MinecraftPlacementGateProjection(minecraftremote.Placement{
		ProfileID: permit.ProfileID, ActiveLocation: minecraftremote.LocationRemote, TargetID: permit.TargetID,
		RuntimeState: minecraftremote.RuntimeStopped, Phase: minecraftremote.PhaseIdle, Epoch: permit.Epoch, Revision: 14,
	}))
	if err != nil {
		t.Fatal(err)
	}
	var gotOperation string
	var gotInput []byte
	controller := &SystemdController{runPlacementGate: func(_ context.Context, operation string, input []byte) ([]byte, error) {
		gotOperation, gotInput = operation, append([]byte(nil), input...)
		return projection, nil
	}}
	if err := controller.CompleteMinecraftRemoteStopGate(context.Background(), permit); err != nil {
		t.Fatalf("complete remote-stop gate: %v", err)
	}
	wantInput, _ := json.Marshal(permit)
	if gotOperation != "complete-remote-stop" || !reflect.DeepEqual(gotInput, wantInput) {
		t.Fatalf("completion operation=%q input=%s; want exact permit %s", gotOperation, gotInput, wantInput)
	}
	controller.runPlacementGate = func(context.Context, string, []byte) ([]byte, error) {
		invalid, marshalErr := json.Marshal(hostrpc.MinecraftPlacementGateProjection(minecraftremote.Placement{
			ProfileID: permit.ProfileID, ActiveLocation: minecraftremote.LocationRemote, TargetID: permit.TargetID,
			RuntimeState: minecraftremote.RuntimeUnknown, Phase: minecraftremote.PhaseUncertain, Epoch: permit.Epoch, Revision: 14,
			JobKind: minecraftremote.JobRemoteStop, JobID: permit.JobID, PermitID: permit.PermitID, PermitExpiresAt: permit.ExpiresAtUnix,
		}))
		return invalid, marshalErr
	}
	if err := controller.CompleteMinecraftRemoteStopGate(context.Background(), permit); err == nil {
		t.Fatal("completion accepted an unresolved gate")
	}
	returnProjection, err := json.Marshal(hostrpc.MinecraftPlacementGateProjection(minecraftremote.Placement{
		ProfileID: permit.ProfileID, ActiveLocation: minecraftremote.LocationRemote, TargetID: permit.TargetID,
		RuntimeState: minecraftremote.RuntimeStopped, Phase: minecraftremote.PhaseStagingReturn,
		Epoch: permit.Epoch, Revision: 15, JobKind: minecraftremote.JobReturn, JobID: permit.JobID,
	}))
	if err != nil {
		t.Fatal(err)
	}
	controller.runPlacementGate = func(context.Context, string, []byte) ([]byte, error) { return returnProjection, nil }
	if err := controller.CompleteMinecraftRemoteStopGate(context.Background(), permit); err != nil {
		t.Fatalf("return stop completion did not preserve staging-return gate: %v", err)
	}
}

func TestSystemdControllerAcceptsPermitBoundReturnStopGate(t *testing.T) {
	permit := minecraftremote.RemoteStopPermit{ProfileID: "paper-main", TargetID: "runner-east", JobID: "cccccccccccccccccccccccccccccccc",
		Epoch: 9, PermitID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", ExpiresAtUnix: 1_800_000_060}
	projection, err := json.Marshal(hostrpc.MinecraftPlacementGateProjection(minecraftremote.Placement{
		ProfileID: permit.ProfileID, ActiveLocation: minecraftremote.LocationRemote, TargetID: permit.TargetID,
		RuntimeState: minecraftremote.RuntimeUnknown, Phase: minecraftremote.PhaseStoppingTarget, Epoch: permit.Epoch,
		Revision: 14, JobKind: minecraftremote.JobReturn, JobID: permit.JobID,
		PermitID: permit.PermitID, PermitExpiresAt: permit.ExpiresAtUnix,
	}))
	if err != nil {
		t.Fatal(err)
	}
	controller := &SystemdController{runPlacementGate: func(context.Context, string, []byte) ([]byte, error) { return projection, nil }}
	if err := controller.InstallMinecraftRemoteStopGate(context.Background(), permit); err != nil {
		t.Fatalf("return permit was rejected by the local gate controller: %v", err)
	}
}

func TestSystemdControllerInstallsOnlyExactSourceStopGateTransition(t *testing.T) {
	placement, err := minecraftremote.NewLocalPlacement("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "paper-main", true)
	if err != nil {
		t.Fatal(err)
	}
	expected := hostrpc.MinecraftPlacementGateProjection(placement)
	next := expected
	next.TargetID = "runner-east"
	next.RuntimeState = minecraftremote.RuntimeUnknown
	next.Phase = minecraftremote.PhaseStoppingSource
	next.Revision++
	next.JobKind = minecraftremote.JobOffload
	next.JobID = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	transition := hostrpc.MinecraftSourceStopGateTransition{ExpectedState: expected, NextState: next}
	encodedNext, err := json.Marshal(next)
	if err != nil {
		t.Fatal(err)
	}
	var gotOperation string
	var gotRequest struct {
		ExpectedState hostrpc.MinecraftPlacementGateState `json:"expectedState"`
		NextState     hostrpc.MinecraftPlacementGateState `json:"nextState"`
	}
	var gotDeadline time.Time
	controller := &SystemdController{runPlacementGate: func(ctx context.Context, operation string, request []byte) ([]byte, error) {
		gotOperation = operation
		gotDeadline, _ = ctx.Deadline()
		if err := json.Unmarshal(request, &gotRequest); err != nil {
			return nil, err
		}
		return encodedNext, nil
	}}
	result, err := controller.InstallMinecraftSourceStopGate(context.Background(), transition)
	if err != nil || result != next || gotOperation != "install-source-stop" ||
		gotRequest.ExpectedState != expected || gotRequest.NextState != next {
		t.Fatalf("source-stop gate result=%#v operation=%q request=%#v err=%v", result, gotOperation, gotRequest, err)
	}
	remaining := time.Until(gotDeadline)
	if remaining <= 0 || remaining > sourceGateTimeout || sourceGateTimeout <= 30*time.Second {
		t.Fatalf("source gate deadline=%s, configured=%s", remaining, sourceGateTimeout)
	}
	controller.runPlacementGate = func(context.Context, string, []byte) ([]byte, error) { return encodedNext, nil }
	invalid := transition
	invalid.NextState.Revision += 2
	if _, err := controller.InstallMinecraftSourceStopGate(context.Background(), invalid); err == nil {
		t.Fatal("controller accepted a nonconsecutive source-stop transition")
	}
	controller.runPlacementGate = func(context.Context, string, []byte) ([]byte, error) {
		wrong := next
		wrong.TargetID = "runner-west"
		encoded, marshalErr := json.Marshal(wrong)
		return encoded, marshalErr
	}
	if _, err := controller.InstallMinecraftSourceStopGate(context.Background(), transition); err == nil {
		t.Fatal("controller accepted a mismatched installed source gate")
	}
}

func TestSystemdControllerStopsExactOffloadSourceThroughBoundedRootUnit(t *testing.T) {
	source := hostrpc.MinecraftOffloadSourceRequest{ProfileID: "paper-main", TargetID: "runner-east",
		JobID: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", Epoch: 1}
	var got hostrpc.MinecraftOffloadSourceRequest
	var gotDeadline time.Time
	controller := &SystemdController{runSourceStop: func(ctx context.Context, request hostrpc.MinecraftOffloadSourceRequest) ([]byte, error) {
		got = request
		gotDeadline, _ = ctx.Deadline()
		return []byte(`{"stopped":true}`), nil
	}}
	if err := controller.StopMinecraftOffloadSource(context.Background(), source); err != nil || got != source {
		t.Fatalf("source stop binding=%#v err=%v", got, err)
	}
	remaining := time.Until(gotDeadline)
	if remaining <= 0 || remaining > sourceStopTimeout || sourceStopTimeout <= 240*time.Second {
		t.Fatalf("source-stop deadline=%s, configured=%s", remaining, sourceStopTimeout)
	}
	for _, invalid := range []hostrpc.MinecraftOffloadSourceRequest{
		{ProfileID: "../world", TargetID: source.TargetID, JobID: source.JobID, Epoch: source.Epoch},
		{ProfileID: source.ProfileID, TargetID: "local", JobID: source.JobID, Epoch: source.Epoch},
		{ProfileID: source.ProfileID, TargetID: source.TargetID, JobID: source.JobID, Epoch: 0},
	} {
		if err := controller.StopMinecraftOffloadSource(context.Background(), invalid); err == nil {
			t.Fatalf("invalid source binding was accepted: %#v", invalid)
		}
	}
	controller.runSourceStop = func(context.Context, hostrpc.MinecraftOffloadSourceRequest) ([]byte, error) {
		return []byte(`{"stopped":true,"path":"/srv/world"}`), nil
	}
	if err := controller.StopMinecraftOffloadSource(context.Background(), source); err == nil {
		t.Fatal("controller accepted source-stop output with unrelated path data")
	}
	controller.runSourceStop = func(context.Context, hostrpc.MinecraftOffloadSourceRequest) ([]byte, error) {
		return nil, errors.New("private systemd detail")
	}
	if err := controller.StopMinecraftOffloadSource(context.Background(), source); err == nil || err.Error() == "private systemd detail" {
		t.Fatalf("source-stop failure leaked or ignored runner detail: %v", err)
	}
}

func TestOffloadSourceStopUsesOneFixedRootTransientUnit(t *testing.T) {
	want := []string{
		"--quiet", "--wait", "--pipe", "--collect",
		"--unit=homeos-minecraft-source-stop.service",
		"--property=Type=oneshot", "--property=User=root", "--property=TimeoutStartSec=240s", "--",
		"/usr/bin/python3", placementGateScript, "stop-source-for-offload",
	}
	if got := minecraftOffloadSourceStopSystemdRunArgs(); !reflect.DeepEqual(got, want) {
		t.Fatalf("source-stop systemd-run args = %v, want fixed root-owned operation %v", got, want)
	}
	if sourceStopTimeout <= 240*time.Second {
		t.Fatalf("caller deadline %s must exceed the transient unit's 240s budget", sourceStopTimeout)
	}
}
