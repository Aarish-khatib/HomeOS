package hostrpc

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	minecraftremote "homeos/internal/minecraft/remote"
)

func validSourceStopTransition(t *testing.T) MinecraftSourceStopGateTransition {
	t.Helper()
	placement, err := minecraftremote.NewLocalPlacement(strings.Repeat("a", 32), "paper-main", true)
	if err != nil {
		t.Fatal(err)
	}
	expected := MinecraftPlacementGateProjection(placement)
	next := expected
	next.TargetID = "runner-east"
	next.RuntimeState = minecraftremote.RuntimeUnknown
	next.Phase = minecraftremote.PhaseStoppingSource
	next.Revision++
	next.JobKind = minecraftremote.JobOffload
	next.JobID = strings.Repeat("b", 32)
	return MinecraftSourceStopGateTransition{ExpectedState: expected, NextState: next}
}

func TestMinecraftSourceStopRequestValidation(t *testing.T) {
	now := time.Now().UTC()
	transition := validSourceStopTransition(t)
	request := Request{Version: ProtocolVersion, RequestID: "source-stop-req-001", IssuedAt: now,
		Operation: InstallMinecraftSourceStopGate, MinecraftSourceStopGateTransition: &transition}
	if err := request.Validate(now); err != nil {
		t.Fatalf("valid source-stop CAS rejected: %v", err)
	}
	encodedRequest, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	unknownNested := strings.Replace(string(encodedRequest), `"nextState":{`, `"nextState":{"unit":"arbitrary.service",`, 1)
	if unknownNested == string(encodedRequest) {
		t.Fatal("test did not inject a nested unrecognized field")
	}
	if _, err := DecodeRequest([]byte(unknownNested)); err == nil {
		t.Fatal("HostRPC decoder accepted an arbitrary nested source-stop unit")
	}
	mutations := []struct {
		name string
		edit func(*MinecraftSourceStopGateTransition)
	}{
		{"target", func(v *MinecraftSourceStopGateTransition) { v.NextState.TargetID = "local" }},
		{"phase", func(v *MinecraftSourceStopGateTransition) { v.NextState.Phase = minecraftremote.PhaseSnapshotting }},
		{"runtime", func(v *MinecraftSourceStopGateTransition) { v.NextState.RuntimeState = minecraftremote.RuntimeStopped }},
		{"epoch", func(v *MinecraftSourceStopGateTransition) { v.NextState.Epoch++ }},
		{"revision jump", func(v *MinecraftSourceStopGateTransition) { v.NextState.Revision += 2 }},
		{"permit", func(v *MinecraftSourceStopGateTransition) {
			v.NextState.PermitID = strings.Repeat("c", 32)
			v.NextState.PermitExpiresAtUnix = now.Add(time.Minute).Unix()
		}},
		{"backup", func(v *MinecraftSourceStopGateTransition) {
			v.NextState.BackupID = strings.Repeat("c", 32)
			v.NextState.BackupSHA256 = strings.Repeat("d", 64)
			v.NextState.BackupBytes = 1
		}},
	}
	for _, test := range mutations {
		t.Run(test.name, func(t *testing.T) {
			changed := transition
			test.edit(&changed)
			candidate := request
			candidate.MinecraftSourceStopGateTransition = &changed
			if err := candidate.Validate(now); err == nil {
				t.Fatal("invalid source-stop transition was accepted")
			}
		})
	}
	withUnrelated := request
	withUnrelated.MinecraftPlacementGateState = []byte(`{}`)
	if err := withUnrelated.Validate(now); err == nil {
		t.Fatal("source-stop gate request accepted an unrelated gate projection")
	}
	if err := ValidateMinecraftOffloadSourceRequest(MinecraftOffloadSourceRequest{
		ProfileID: "paper-main", TargetID: "runner-east", JobID: strings.Repeat("b", 32), Epoch: 1}); err != nil {
		t.Fatalf("valid source stop binding rejected: %v", err)
	}
	invalid := MinecraftOffloadSourceRequest{ProfileID: "paper-main", TargetID: "runner-east", JobID: strings.Repeat("b", 32)}
	if err := ValidateMinecraftOffloadSourceRequest(invalid); err == nil {
		t.Fatal("zero-epoch source binding was accepted")
	}
	if _, err := DecodeMinecraftOffloadSourceStopResult([]byte(`{"stopped":true,"path":"/srv/world"}`)); err == nil {
		t.Fatal("source-stop result accepted an unrelated path")
	}
	if _, err := DecodeMinecraftOffloadSourceStopResult([]byte(`{"stopped":false}`)); err == nil {
		t.Fatal("negative source-stop result was accepted")
	}
}

type sourceStopControllerFake struct {
	*placementBackupServerFake
	transition MinecraftSourceStopGateTransition
	source     MinecraftOffloadSourceRequest
	gateErr    error
	stopErr    error
	gateCalls  int
	stopCalls  int
}

func (f *sourceStopControllerFake) InstallMinecraftSourceStopGate(_ context.Context, transition MinecraftSourceStopGateTransition) (MinecraftPlacementGateState, error) {
	f.gateCalls++
	f.transition = transition
	return transition.NextState, f.gateErr
}

func (f *sourceStopControllerFake) StopMinecraftOffloadSource(_ context.Context, source MinecraftOffloadSourceRequest) error {
	f.stopCalls++
	f.source = source
	return f.stopErr
}

func TestHostRPCDispatchesSourceGateAndStopOnlyThroughTypedController(t *testing.T) {
	transition := validSourceStopTransition(t)
	fake := &sourceStopControllerFake{placementBackupServerFake: &placementBackupServerFake{}}
	server := Server{Minecraft: fake}
	if err := transitionExpectedServerDispatch(t, server, fake, transition); err != nil {
		t.Fatal(err)
	}
	if fake.gateCalls != 1 || fake.transition != transition {
		t.Fatalf("source gate controller call = %d, %#v", fake.gateCalls, fake.transition)
	}
	if fake.stopCalls != 1 || fake.source != (MinecraftOffloadSourceRequest{
		ProfileID: "paper-main", TargetID: "runner-east", JobID: strings.Repeat("b", 32), Epoch: 1}) {
		t.Fatalf("source stop controller call = %d, %#v", fake.stopCalls, fake.source)
	}
}

func transitionExpectedServerDispatch(t *testing.T, server Server, fake *sourceStopControllerFake,
	transition MinecraftSourceStopGateTransition) error {
	t.Helper()
	socketPath := filepath.Join(t.TempDir(), "host.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		return err
	}
	defer listener.Close()
	server.AllowedUID = uint32(os.Geteuid())
	done := make(chan struct{})
	go func() {
		defer close(done)
		connection, acceptErr := listener.Accept()
		if acceptErr == nil {
			defer connection.Close()
			server.handle(context.Background(), connection)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	client := Client{SocketPath: socketPath}
	if err := client.CallMinecraftSourceStopGate(ctx, transition, strings.Repeat("c", 32)); err != nil {
		return err
	}
	<-done
	// A second one-request socket verifies the stop operation's typed affirmative
	// result without permitting textual command output.
	if err := listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		return err
	}
	listener, err = net.Listen("unix", socketPath)
	if err != nil {
		return err
	}
	defer listener.Close()
	done = make(chan struct{})
	go func() {
		defer close(done)
		connection, acceptErr := listener.Accept()
		if acceptErr == nil {
			defer connection.Close()
			server.handle(context.Background(), connection)
		}
	}()
	result, err := client.CallMinecraftOffloadSourceStop(ctx, MinecraftOffloadSourceRequest{
		ProfileID: "paper-main", TargetID: "runner-east", JobID: strings.Repeat("b", 32), Epoch: 1,
	}, strings.Repeat("d", 32))
	if err != nil || result != (MinecraftOffloadSourceStopResult{Stopped: true}) {
		return errors.New("source-stop HostRPC dispatch returned an invalid result")
	}
	<-done
	return nil
}

func TestHostRPCSourceStopFailsClosedOnControllerError(t *testing.T) {
	transition := validSourceStopTransition(t)
	fake := &sourceStopControllerFake{placementBackupServerFake: &placementBackupServerFake{}, stopErr: errors.New("private cgroup path")}
	response := (Server{Minecraft: fake}).stopMinecraftOffloadSource(context.Background(),
		Response{Version: ProtocolVersion, RequestID: strings.Repeat("a", 32)},
		MinecraftOffloadSourceRequest{ProfileID: transition.NextState.ProfileID, TargetID: transition.NextState.TargetID,
			JobID: transition.NextState.JobID, Epoch: transition.NextState.Epoch})
	if response.OK || response.ErrorCode != "minecraft_source_stop_failed" || response.MinecraftOffloadSourceStop != nil ||
		strings.Contains(response.Message, "private cgroup path") {
		t.Fatalf("source-stop failure response leaked detail: %#v", response)
	}
}
