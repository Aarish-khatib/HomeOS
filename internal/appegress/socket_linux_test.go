//go:build linux

package appegress

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"
	"time"
)

func TestSocketClientEnsuresOnlyTypedGrants(t *testing.T) {
	root, err := os.MkdirTemp("/tmp", "homeos-egress-peer-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(root)
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	runDir := filepath.Join(root, "run")
	if err := os.Mkdir(runDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(runDir, 0o750); err != nil {
		t.Fatal(err)
	}
	manager := &Manager{RegistryPath: filepath.Join(root, "state", "registry.json"), Applier: &recordingRulesetApplier{}}
	if err := manager.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	server := &SocketServer{Path: filepath.Join(runDir, "control.sock"), GroupID: os.Getgid(), Manager: manager}
	finished := make(chan error, 1)
	go func() { finished <- server.Serve(ctx) }()
	waitForPath(t, server.Path)
	assignment, err := (Client{SocketPath: server.Path}).Ensure(context.Background(), "reader", Grants{LAN: true, Internet: true})
	if err != nil {
		t.Fatal(err)
	}
	if assignment.AppID != "reader" || assignment.Grants != (Grants{LAN: true, Internet: true}) || len(assignment.Assignments) != 3 {
		t.Fatalf("typed control response = %#v", assignment)
	}
	inspected, err := (Client{SocketPath: server.Path}).Inspect(context.Background(), "reader")
	if err != nil || !reflect.DeepEqual(inspected, assignment) {
		t.Fatalf("read-only inspection = %#v, error=%v; want exact assignment %#v", inspected, err, assignment)
	}
	if err := sendInvalidSocketInspect(server.Path); err != nil {
		t.Fatal(err)
	}
	if err := (Client{SocketPath: server.Path}).Release(context.Background(), "reader"); err != nil {
		t.Fatalf("typed reservation release failed: %v", err)
	}
	if _, err := (Client{SocketPath: server.Path}).Inspect(context.Background(), "reader"); !errors.Is(err, ErrAssignmentNotFound) {
		t.Fatalf("missing assignment inspection error = %v, want ErrAssignmentNotFound", err)
	}
	registry, err := Load(manager.RegistryPath)
	if err != nil || len(registry.Apps) != 0 {
		t.Fatalf("release registry = %#v, error=%v", registry.Apps, err)
	}
	applyCount := len(manager.Applier.(*recordingRulesetApplier).rules)
	if err := os.WriteFile(manager.RegistryPath, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := (Client{SocketPath: server.Path}).Inspect(context.Background(), "reader"); err == nil || errors.Is(err, ErrAssignmentNotFound) {
		t.Fatalf("malformed registry inspection error = %v, want fail-closed registry error", err)
	}
	if len(manager.Applier.(*recordingRulesetApplier).rules) != applyCount {
		t.Fatal("malformed read-only inspection applied firewall rules")
	}
	if err := sendInvalidSocketRequest(server.Path); err != nil {
		t.Fatal(err)
	}
	if err := sendInvalidSocketRelease(server.Path); err != nil {
		t.Fatal(err)
	}
	if err := sendOversizedSocketAdoption(server.Path); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-finished:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("socket service did not stop after cancellation")
	}
}

func sendInvalidSocketInspect(path string) error {
	for _, request := range []map[string]any{
		{"version": 1, "operation": "inspect", "appId": "reader", "grants": Grants{}},
		{"version": 1, "operation": "inspect", "appId": "reader", "assignments": []NetworkAssignment{}},
		{"version": 1, "operation": "inspect", "appId": "reader", "grants": Grants{Internet: true}},
		{"version": 1, "operation": "inspect", "appId": "reader", "assignments": []NetworkAssignment{{Name: "app", IPv4: "172.18.0.0/16"}}},
		{"version": 1, "operation": "inspect", "appId": "reader", "unexpected": true},
	} {
		connection, err := net.DialTimeout("unix", path, time.Second)
		if err != nil {
			return err
		}
		encoded, _ := json.Marshal(request)
		if _, err := connection.Write(append(encoded, '\n')); err != nil {
			_ = connection.Close()
			return err
		}
		response, err := bufio.NewReader(connection).ReadBytes('\n')
		_ = connection.Close()
		if err != nil {
			return err
		}
		var value ControlResponse
		if err := json.Unmarshal(response, &value); err != nil {
			return err
		}
		if value.OK || value.ErrorCode != "invalid_request" || value.Assignment != nil {
			return errors.New("egress control accepted a nonempty inspect request or returned an assignment")
		}
	}
	return nil
}

func TestSocketClientAdoptsObservedImportedRanges(t *testing.T) {
	root := t.TempDir()
	runDir := filepath.Join(root, "run")
	if err := os.Mkdir(runDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(runDir, 0o750); err != nil {
		t.Fatal(err)
	}
	manager := &Manager{RegistryPath: filepath.Join(root, "state", "registry.json"), Applier: &recordingRulesetApplier{}}
	if err := manager.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	server := &SocketServer{Path: filepath.Join(runDir, "control.sock"), GroupID: os.Getgid(), Manager: manager}
	finished := make(chan error, 1)
	go func() { finished <- server.Serve(ctx) }()
	waitForPath(t, server.Path)
	got, err := (Client{SocketPath: server.Path}).Adopt(context.Background(), "reader", Grants{Internet: true}, []NetworkAssignment{
		{Name: "app", IPv4: "172.18.0.0/16", Imported: true},
		{Name: "internet", IPv4: "172.19.0.0/16", Imported: true},
	})
	if err != nil {
		t.Fatalf("typed adoption request failed: %v", err)
	}
	if got.AppID != "reader" || len(got.Assignments) != 2 || got.Assignments[1].IPv4 != "172.19.0.0/16" {
		t.Fatalf("typed adoption response = %#v", got)
	}
	cancel()
	select {
	case err := <-finished:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("socket service did not stop after cancellation")
	}
}

func TestSocketRejectsUnprivilegedPeer(t *testing.T) {
	if socketPath := os.Getenv("HOMEOS_EGRESS_UNPRIVILEGED_SOCKET"); socketPath != "" {
		connection, err := net.DialTimeout("unix", socketPath, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer connection.Close()
		response, err := bufio.NewReader(connection).ReadBytes('\n')
		if err != nil {
			t.Fatal(err)
		}
		var value ControlResponse
		if err := json.Unmarshal(response, &value); err != nil {
			t.Fatal(err)
		}
		if value.OK || value.ErrorCode != "unauthorized" {
			t.Fatalf("unprivileged peer response = %#v", value)
		}
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("peer-credential test requires root to launch a nobody subprocess")
	}
	root, err := os.MkdirTemp("/tmp", "homeos-egress-peer-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(root)
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	runDir := filepath.Join(root, "run")
	if err := os.Mkdir(runDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(runDir, 0o750); err != nil {
		t.Fatal(err)
	}
	manager := &Manager{RegistryPath: filepath.Join(root, "state", "registry.json"), Applier: &recordingRulesetApplier{}}
	if err := manager.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	server := &SocketServer{Path: filepath.Join(runDir, "control.sock"), GroupID: os.Getgid(), Manager: manager}
	finished := make(chan error, 1)
	go func() { finished <- server.Serve(ctx) }()
	waitForPath(t, server.Path)
	if err := os.Chmod(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(server.Path, 0o666); err != nil {
		t.Fatal(err)
	}
	childBinary := filepath.Join(root, "appegress.test")
	binary, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(childBinary, binary, 0o755); err != nil {
		t.Fatal(err)
	}
	child := exec.Command(childBinary, "-test.run=^TestSocketRejectsUnprivilegedPeer$")
	child.Env = append(os.Environ(), "HOMEOS_EGRESS_UNPRIVILEGED_SOCKET="+server.Path)
	child.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	if output, err := child.CombinedOutput(); err != nil {
		t.Fatalf("unprivileged socket probe failed: %v: %s", err, output)
	}
	cancel()
	select {
	case err := <-finished:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("socket service did not stop after cancellation")
	}
}

func TestSocketClientRejectsInvalidAppIDWithoutConnecting(t *testing.T) {
	if _, err := (Client{SocketPath: "/tmp/homeos-no-such-egress.sock"}).Ensure(context.Background(), "../escape", Grants{}); err == nil {
		t.Fatal("expected invalid app ID to be rejected")
	}
}

func TestSocketClientRejectsMalformedInspectResponse(t *testing.T) {
	path := filepath.Join(t.TempDir(), "control.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	serverDone := make(chan error, 1)
	go func() {
		connection, err := listener.AcceptUnix()
		if err != nil {
			serverDone <- err
			return
		}
		defer connection.Close()
		request, err := bufio.NewReader(connection).ReadBytes('\n')
		if err != nil {
			serverDone <- err
			return
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(request, &fields); err != nil || len(fields) != 3 {
			serverDone <- errors.New("inspect client request did not contain exactly version, operation, and appId")
			return
		}
		for _, name := range []string{"version", "operation", "appId"} {
			if _, ok := fields[name]; !ok {
				serverDone <- errors.New("inspect client request omitted a required field")
				return
			}
		}
		_, err = connection.Write([]byte(`{"version":1,"ok":true,"assignment":{"appId":"reader","grants":{"lan":false,"internet":false},"assignments":[],"unexpected":true}}` + "\n"))
		serverDone <- err
	}()
	if _, err := (Client{SocketPath: path}).Inspect(context.Background(), "reader"); err == nil {
		t.Fatal("client accepted an inspect response with an unknown assignment field")
	}
	if err := <-serverDone; err != nil {
		t.Fatal(err)
	}
}

func waitForPath(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Lstat(path); err == nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("socket %s was not created", path)
}

func sendInvalidSocketRequest(path string) error {
	connection, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		return err
	}
	defer connection.Close()
	request := map[string]any{"version": 1, "operation": "ensure", "appId": "reader", "grants": Grants{}, "cidrs": []string{"0.0.0.0/0"}}
	encoded, _ := json.Marshal(request)
	_, _ = connection.Write(append(encoded, '\n'))
	response, err := bufio.NewReader(connection).ReadBytes('\n')
	if err != nil {
		return err
	}
	var value ControlResponse
	if err := json.Unmarshal(response, &value); err != nil {
		return err
	}
	if value.OK || value.ErrorCode != "invalid_request" {
		return errors.New("egress control accepted an unknown CIDR request field")
	}
	return nil
}

func sendOversizedSocketAdoption(path string) error {
	connection, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		return err
	}
	defer connection.Close()
	request := ControlRequest{Version: controlProtocolVersion, Operation: "adopt", AppID: "reader", Assignments: []NetworkAssignment{
		{Name: "app", IPv4: "172.18.0.0/16", Imported: true},
		{Name: "lan", IPv4: "172.19.0.0/16", Imported: true},
		{Name: "internet", IPv4: "172.20.0.0/16", Imported: true},
		{Name: "app", IPv4: "172.21.0.0/16", Imported: true},
	}}
	encoded, _ := json.Marshal(request)
	if _, err := connection.Write(append(encoded, '\n')); err != nil {
		return err
	}
	response, err := bufio.NewReader(connection).ReadBytes('\n')
	if err != nil {
		return err
	}
	var value ControlResponse
	if err := json.Unmarshal(response, &value); err != nil {
		return err
	}
	if value.OK || value.ErrorCode != "invalid_request" {
		return errors.New("egress control accepted more than three network assignments")
	}
	return nil
}

func sendInvalidSocketRelease(path string) error {
	connection, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		return err
	}
	defer connection.Close()
	request := map[string]any{"version": 1, "operation": "release", "appId": "reader", "grants": Grants{Internet: true}}
	encoded, _ := json.Marshal(request)
	_, _ = connection.Write(append(encoded, '\n'))
	response, err := bufio.NewReader(connection).ReadBytes('\n')
	if err != nil {
		return err
	}
	var value ControlResponse
	if err := json.Unmarshal(response, &value); err != nil {
		return err
	}
	if value.OK || value.ErrorCode != "invalid_request" {
		return errors.New("egress control accepted grants on a release request")
	}
	return nil
}
