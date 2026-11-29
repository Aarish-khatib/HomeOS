package hearthside

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"homeos/internal/hostrpc"
)

func TestStatusSelectedUsesExactReadOnlyRequestAndTypedReply(t *testing.T) {
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	observation, request, err := roundTripRunnerStatus(t, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	wantRequest := map[string]any{
		"version": float64(1), "operation": "status-selected", "profileId": "paper-main",
		"targetId": "runner-east", "jobId": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "epoch": float64(9),
	}
	if request["requestId"] == "" {
		t.Fatal("status request omitted its request identifier")
	}
	delete(request, "requestId")
	if len(request) != len(wantRequest) {
		t.Fatalf("status request fields=%#v", request)
	}
	for key, want := range wantRequest {
		if request[key] != want {
			t.Fatalf("status request %q=%#v, want %#v", key, request[key], want)
		}
	}
	if observation.ProfileID != "paper-main" || observation.TargetID != "runner-east" ||
		observation.WorkflowID != "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" || observation.Epoch != 9 ||
		!observation.ObservedAt.Equal(now) || observation.RuntimeState != "running" || observation.HealthState != "ready" {
		t.Fatalf("status observation=%#v", observation)
	}
}

func TestStatusSelectedRejectsMismatchedOrOverbroadReply(t *testing.T) {
	for name, mutate := range map[string]func(map[string]any){
		"wrong profile":   func(reply map[string]any) { reply["profileId"] = "other-world" },
		"wrong target":    func(reply map[string]any) { reply["targetId"] = "other-node" },
		"wrong workflow":  func(reply map[string]any) { reply["jobId"] = "cccccccccccccccccccccccccccccccc" },
		"wrong epoch":     func(reply map[string]any) { reply["epoch"] = float64(10) },
		"running unready": func(reply map[string]any) { reply["healthState"] = "unready" },
		"unknown field":   func(reply map[string]any) { reply["debug"] = "secret" },
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := roundTripRunnerStatus(t, time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC), mutate)
			if err == nil {
				t.Fatal("status client accepted a mismatched or overbroad reply")
			}
		})
	}
}

func TestStatusSelectedRejectsInvalidRequestBindingsBeforeDial(t *testing.T) {
	controller := &SystemdController{dialSocket: func(context.Context, string) (net.Conn, error) {
		t.Fatal("invalid binding reached the target socket")
		return nil, os.ErrInvalid
	}}
	for _, test := range []struct {
		profile string
		target  string
		job     string
		epoch   uint64
	}{
		{profile: "../paper", target: "runner-east", job: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", epoch: 9},
		{profile: "paper-main", target: "local", job: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", epoch: 9},
		{profile: "paper-main", target: "runner-east", job: "short", epoch: 9},
		{profile: "paper-main", target: "runner-east", job: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", epoch: 0},
	} {
		if _, err := controller.StatusSelected(context.Background(), test.profile, test.target, test.job, test.epoch); err == nil {
			t.Fatalf("invalid status binding accepted: %#v", test)
		}
	}
}

func roundTripRunnerStatus(t *testing.T, observedAt time.Time, mutate func(map[string]any)) (
	observation hostrpc.MinecraftRunnerStatusObservation, seenRequest map[string]any, resultErr error,
) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "runner.sock")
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
		if json.Unmarshal(requestBytes, &seenRequest) != nil {
			serverErr <- os.ErrInvalid
			return
		}
		requestID, _ := seenRequest["requestId"].(string)
		reply := map[string]any{
			"version": 1, "requestId": requestID, "ok": true, "profileId": "paper-main",
			"targetId": "runner-east", "jobId": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "epoch": 9,
			"observedAt": observedAt, "runtimeState": "running", "healthState": "ready",
		}
		if mutate != nil {
			mutate(reply)
		}
		encoded, marshalErr := json.Marshal(reply)
		if marshalErr == nil {
			_, marshalErr = connection.Write(encoded)
		}
		serverErr <- marshalErr
	}()
	controller := &SystemdController{socketPath: path}
	observation, resultErr = controller.StatusSelected(context.Background(), "paper-main", "runner-east",
		"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", 9)
	if serverErr != nil {
		if err := <-serverErr; err != nil {
			t.Fatal(err)
		}
	}
	return observation, seenRequest, resultErr
}
