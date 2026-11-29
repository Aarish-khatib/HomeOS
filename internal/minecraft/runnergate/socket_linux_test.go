//go:build linux

package runnergate

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"homeos/internal/hostrpc"
	"homeos/internal/manifest"
	minecraftremote "homeos/internal/minecraft/remote"
	"homeos/internal/minecraft/runnertrust"
)

func TestRootVerifierRejectsWrongSignatureAndExpiredPermitWithoutEffects(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned target trust pin requires root")
	}
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(privateKey)
	permit, err := minecraftremote.NewRemoteStopPermit("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "runner-east", "paper-main",
		"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", 8, now, now.Add(90*time.Second), "cccccccccccccccccccccccccccccccc", publicKey)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := minecraftremote.SignRemoteStopPermit(permit, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	trustPath := filepath.Join(t.TempDir(), runnertrust.FileName)
	if err := runnertrust.Install(trustPath, permit.TargetID, permit.SigningKeyID, publicKey); err != nil {
		t.Fatalf("install test pin: %v", err)
	}
	controller := &fakeGateController{}
	server := Server{TrustPath: trustPath, AllowedUID: 1, AllowedGID: 1, Controller: controller, Now: func() time.Time { return now }}
	if err := server.stop(request{Permit: &permit, Signature: "invalid"}); err == nil {
		t.Fatal("root verifier accepted an invalid permit signature")
	}
	expired := server
	expired.Now = func() time.Time { return now.Add(2 * time.Minute) }
	if err := expired.stop(request{Permit: &permit, Signature: signature}); err == nil {
		t.Fatal("root verifier accepted an expired permit")
	}
	if controller.installCalls != 0 || controller.stopCalls != 0 || controller.completeCalls != 0 {
		t.Fatalf("invalid permits reached target operations: %#v", controller)
	}
}

func TestRootVerifierRetriesOnlyTheExactSignedPermit(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned target trust pin requires root")
	}
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(privateKey)
	permit, err := minecraftremote.NewRemoteStopPermit("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "runner-east", "paper-main",
		"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", 8, now, now.Add(90*time.Second), "cccccccccccccccccccccccccccccccc", publicKey)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := minecraftremote.SignRemoteStopPermit(permit, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	trustPath := filepath.Join(t.TempDir(), runnertrust.FileName)
	if err := runnertrust.Install(trustPath, permit.TargetID, permit.SigningKeyID, publicKey); err != nil {
		t.Fatalf("install test pin: %v", err)
	}
	controller := &fakeGateController{}
	server := Server{TrustPath: trustPath, AllowedUID: 1, AllowedGID: 1, Controller: controller, Now: func() time.Time { return now }}
	input := request{Permit: &permit, Signature: signature}
	for attempt := 0; attempt < 2; attempt++ {
		if err := server.stop(input); err != nil {
			t.Fatalf("exact permit retry %d failed: %v", attempt+1, err)
		}
	}
	if controller.installCalls != 2 || controller.stopCalls != 2 || controller.completeCalls != 2 ||
		controller.lastPermit != permit || controller.lastTarget != permit.TargetID || controller.lastJob != permit.JobID ||
		controller.lastPermitID != permit.PermitID {
		t.Fatalf("retry changed target binding or skipped exact-operation stages: %#v", controller)
	}
}

func TestRootSocketPeerRequiresExactUIDAndPrimaryGroup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "peer.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	accepted, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer accepted.Close()
	peer, ok := accepted.(*net.UnixConn)
	if !ok {
		t.Fatal("accepted peer is not Unix socket")
	}
	server := Server{AllowedUID: uint32(os.Geteuid()), AllowedGID: uint32(os.Getgid())}
	if !server.peerAllowed(peer) {
		t.Fatal("socket rejected the exact runner UID and primary group")
	}
	server.AllowedUID++
	if server.peerAllowed(peer) {
		t.Fatal("socket accepted a different runner UID")
	}
}

func TestRootStatusRequiresPinnedTargetAndExactReadOnlyObservation(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned target trust pin requires root")
	}
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(privateKey)
	targetID, profileID, workflowID := "runner-east", "paper-main", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	trustPath := filepath.Join(t.TempDir(), runnertrust.FileName)
	if err := runnertrust.Install(trustPath, targetID, minecraftremote.Ed25519KeyID(publicKey), publicKey); err != nil {
		t.Fatalf("install status target pin: %v", err)
	}
	controller := &fakeGateController{statusObservation: hostrpc.MinecraftRunnerStatusObservation{
		ProfileID: profileID, TargetID: targetID, WorkflowID: workflowID, Epoch: 9,
		ObservedAt: now, RuntimeState: "stopped", HealthState: "unready",
	}}
	server := Server{TrustPath: trustPath, AllowedUID: 1, AllowedGID: 1, Controller: controller}
	input := request{Version: 1, RequestID: "11111111111111111111111111111111", Operation: "status-selected",
		ProfileID: profileID, TargetID: targetID, JobID: workflowID, Epoch: 9}
	observed, err := server.statusSelected(context.Background(), input)
	if err != nil || observed.ProfileID != profileID || observed.TargetID != targetID || observed.WorkflowID != workflowID ||
		observed.Epoch != 9 || !observed.ObservedAt.Equal(now) || observed.RuntimeState != "stopped" || observed.HealthState != "unready" {
		t.Fatalf("status observation=%#v err=%v", observed, err)
	}
	if controller.statusCalls != 1 || controller.installCalls != 0 || controller.stopCalls != 0 || controller.completeCalls != 0 {
		t.Fatalf("read-only status reached a mutation: %#v", controller)
	}
	controller.statusObservation.WorkflowID = "cccccccccccccccccccccccccccccccc"
	if _, err := server.statusSelected(context.Background(), input); err == nil {
		t.Fatal("root verifier accepted a workflow-mismatched target status")
	}
	wrongTarget := input
	wrongTarget.TargetID = "different-node"
	if _, err := server.statusSelected(context.Background(), wrongTarget); err == nil {
		t.Fatal("root verifier accepted a target without the matching root trust pin")
	}
	if controller.installCalls != 0 || controller.stopCalls != 0 || controller.completeCalls != 0 {
		t.Fatalf("failed status validation reached a mutation: %#v", controller)
	}
}

func TestStatusClientSignsOnlyAnExactBoundTargetObservation(t *testing.T) {
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	client, seen, err := roundTripRunnerStatusClient(t, now, nil)
	if err != nil || client.ProfileID != "paper-main" || client.TargetID != "runner-east" ||
		client.WorkflowID != "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" || client.Epoch != 9 ||
		!client.ObservedAt.Equal(now) || client.RuntimeState != "stopped" || client.HealthState != "unready" {
		t.Fatalf("status client result=%#v err=%v", client, err)
	}
	if len(seen) != 7 || seen["operation"] != "status-selected" || seen["profileId"] != "paper-main" ||
		seen["targetId"] != "runner-east" || seen["jobId"] != "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" || seen["epoch"] != float64(9) || seen["version"] != float64(1) {
		t.Fatalf("status client request=%#v", seen)
	}
	if exactObjectFields([]byte(`{"version":1,"requestId":"11111111111111111111111111111111","operation":"status-selected","profileId":"paper-main","targetId":"runner-east","jobId":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","epoch":9,"permit":null}`),
		"version", "requestId", "operation", "profileId", "targetId", "jobId", "epoch") {
		t.Fatal("status request field validator accepted an explicit null permit")
	}
}

func TestStatusClientRejectsWrongTupleAndUnknownResponseField(t *testing.T) {
	for name, mutate := range map[string]func(map[string]any){
		"wrong target":    func(reply map[string]any) { reply["targetId"] = "other-node" },
		"wrong workflow":  func(reply map[string]any) { reply["jobId"] = "cccccccccccccccccccccccccccccccc" },
		"wrong epoch":     func(reply map[string]any) { reply["epoch"] = 10 },
		"unknown field":   func(reply map[string]any) { reply["detail"] = "secret" },
		"running unready": func(reply map[string]any) { reply["runtimeState"], reply["healthState"] = "running", "unready" },
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := roundTripRunnerStatusClient(t, time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC), mutate); err == nil {
				t.Fatal("status client accepted a wrong or overbroad target reply")
			}
		})
	}
}

func TestStatusServerRequestFieldsAreExactAndRejectDuplicateKeys(t *testing.T) {
	valid := []byte(`{"version":1,"requestId":"11111111111111111111111111111111","operation":"status-selected","profileId":"paper-main","targetId":"runner-east","jobId":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","epoch":9}`)
	fields := []string{"version", "requestId", "operation", "profileId", "targetId", "jobId", "epoch"}
	if !exactObjectFields(valid, fields...) || manifest.ValidateJSON(valid) != nil {
		t.Fatal("exact status request was rejected")
	}
	for _, invalid := range [][]byte{
		[]byte(`{"version":1,"requestId":"11111111111111111111111111111111","operation":"status-selected","profileId":"paper-main","targetId":"runner-east","jobId":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","epoch":9,"permit":null}`),
		[]byte(`{"version":1,"requestId":"11111111111111111111111111111111","operation":"status-selected","profileId":"paper-main","targetId":"runner-east","jobId":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}`),
		[]byte(`{"version":1,"version":1,"requestId":"11111111111111111111111111111111","operation":"status-selected","profileId":"paper-main","targetId":"runner-east","jobId":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","epoch":9}`),
	} {
		if exactObjectFields(invalid, fields...) && manifest.ValidateJSON(invalid) == nil {
			t.Fatalf("invalid status request was accepted: %s", invalid)
		}
	}
}

func roundTripRunnerStatusClient(t *testing.T, observedAt time.Time, mutate func(map[string]any)) (
	observation hostrpc.MinecraftRunnerStatusObservation, seen map[string]any, resultErr error,
) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "status.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	serverErr := make(chan error, 1)
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			serverErr <- acceptErr
			return
		}
		defer connection.Close()
		requestBytes, readErr := io.ReadAll(connection)
		if readErr != nil {
			serverErr <- readErr
			return
		}
		if json.Unmarshal(requestBytes, &seen) != nil {
			serverErr <- os.ErrInvalid
			return
		}
		requestID, _ := seen["requestId"].(string)
		reply := map[string]any{
			"version": 1, "requestId": requestID, "ok": true, "profileId": "paper-main",
			"targetId": "runner-east", "jobId": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "epoch": 9,
			"observedAt": observedAt, "runtimeState": "stopped", "healthState": "unready",
		}
		if mutate != nil {
			mutate(reply)
		}
		encoded, writeErr := json.Marshal(reply)
		if writeErr == nil {
			_, writeErr = connection.Write(encoded)
		}
		serverErr <- writeErr
	}()
	client := Client{SocketPath: path, TargetID: "runner-east"}
	observation, resultErr = client.StatusSelected(context.Background(), "paper-main", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", 9)
	if serverErr != nil {
		if err := <-serverErr; err != nil {
			t.Fatal(err)
		}
	}
	return observation, seen, resultErr
}

type fakeGateController struct {
	installCalls      int
	stopCalls         int
	completeCalls     int
	lastPermit        minecraftremote.RemoteStopPermit
	lastTarget        string
	lastJob           string
	lastPermitID      string
	statusCalls       int
	statusObservation hostrpc.MinecraftRunnerStatusObservation
}

func (controller *fakeGateController) StatusSelected(_ context.Context, profileID, targetID, workflowID string,
	epoch uint64) (hostrpc.MinecraftRunnerStatusObservation, error) {
	controller.statusCalls++
	if controller.statusObservation.ProfileID != profileID || controller.statusObservation.TargetID != targetID ||
		controller.statusObservation.WorkflowID != workflowID || controller.statusObservation.Epoch != epoch {
		return controller.statusObservation, ErrUnavailable
	}
	return controller.statusObservation, nil
}

func (controller *fakeGateController) ReadMinecraftPlacementGate(context.Context) (hostrpc.MinecraftPlacementGateState, error) {
	return hostrpc.MinecraftPlacementGateState{}, nil
}

func (controller *fakeGateController) InstallMinecraftRemoteStopGate(_ context.Context, permit minecraftremote.RemoteStopPermit) error {
	controller.installCalls++
	controller.lastPermit = permit
	return nil
}

func (controller *fakeGateController) StopSelected(_ context.Context, profileID, targetID, jobID string, epoch uint64, permitID string) error {
	controller.stopCalls++
	controller.lastTarget, controller.lastJob, controller.lastPermitID = targetID, jobID, permitID
	if profileID != controller.lastPermit.ProfileID || epoch != controller.lastPermit.Epoch {
		return ErrUnavailable
	}
	return nil
}

func (controller *fakeGateController) CompleteMinecraftRemoteStopGate(_ context.Context, permit minecraftremote.RemoteStopPermit) error {
	controller.completeCalls++
	if permit != controller.lastPermit {
		return ErrUnavailable
	}
	return nil
}
