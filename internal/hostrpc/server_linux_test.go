package hostrpc

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"homeos/internal/appbackup"
	"homeos/internal/manifest"
)

func TestServerEnforcesPeerUIDAndPartialFrameDeadline(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("live peer-UID integration test requires root to launch a distinct test client UID")
	}
	const clientUID = uint32(65534)
	directory, err := os.MkdirTemp("/tmp", "homeos-hostrpc-integration-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	if err := os.Chmod(directory, 0o750); err != nil {
		t.Fatal(err)
	}
	socketPath := filepath.Join(directory, "host.sock")
	runtime := &socketIntegrationRuntime{}
	minecraft := &socketIntegrationMinecraft{}
	server := Server{SocketPath: socketPath, AllowedUID: clientUID, Runtime: runtime, Minecraft: minecraft,
		AppBackup: &socketIntegrationBackup{}, frameTimeout: 60 * time.Millisecond}
	serverContext, cancelServer := context.WithCancel(context.Background())
	defer cancelServer()
	serveResult := make(chan error, 1)
	go func() { serveResult <- server.Serve(serverContext) }()
	waitForUnixSocket(t, socketPath)

	childPath := filepath.Join(directory, "hostrpc-child.test")
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(childPath, contents, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(childPath, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := (Client{SocketPath: socketPath, Timeout: time.Second}).Call(context.Background(), ValidateRuntime, nil, "socket-wrong-uid"); err == nil {
		t.Fatal("server accepted a peer whose UID did not match the configured client")
	}
	if got := runtime.validations.Load(); got != 0 {
		t.Fatalf("wrong-UID peer reached runtime: validation calls = %d, want 0", got)
	}

	runChild := func(mode string) (time.Duration, error, []byte) {
		t.Helper()
		childContext, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		command := exec.CommandContext(childContext, childPath, "-test.run=^TestHostRPCServerChildProcess$")
		command.Env = append(os.Environ(), "HOMEOS_HOSTRPC_TEST_SOCKET="+socketPath, "HOMEOS_HOSTRPC_TEST_MODE="+mode)
		command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: clientUID, Gid: 0, Groups: []uint32{0}}}
		started := time.Now()
		output, runErr := command.CombinedOutput()
		return time.Since(started), runErr, output
	}
	if _, err, output := runChild("valid"); err != nil {
		t.Fatalf("authorized non-root socket client failed: %v\n%s", err, output)
	}
	if got := runtime.validations.Load(); got != 1 {
		t.Fatalf("runtime validation calls = %d, want 1", got)
	}
	if _, err, output := runChild("storage"); err != nil {
		t.Fatalf("read-only storage observation failed: %v\n%s", err, output)
	}
	_, err, output := runChild("partial")
	if err != nil {
		t.Fatalf("partial-frame client failed: %v\n%s", err, output)
	}
	if got := runtime.validations.Load(); got != 1 {
		t.Fatalf("partial frame reached runtime: validation calls = %d, want 1", got)
	}
	runChild("minecraft-port-cleanup")
	if got := minecraft.cleanupCalls.Load(); got != 1 {
		t.Fatalf("Minecraft port cleanup calls = %d, want 1", got)
	}
	runChild("minecraft-profile-control")
	if got := minecraft.profileControlCalls.Load(); got != 1 || minecraft.lastProfileID.Load() != "paper-main" || minecraft.lastProfileAction.Load() != "restart" {
		t.Fatalf("profile-bound Minecraft control dispatch = %d, profile=%v action=%v", got, minecraft.lastProfileID.Load(), minecraft.lastProfileAction.Load())
	}
	runChild("minecraft-placement-port-cleanup")
	if got := minecraft.placementCleanupCalls.Load(); got != 1 {
		t.Fatalf("placement-bound Minecraft cleanup dispatches = %d, want 1", got)
	}

	cancelServer()
	if err := <-serveResult; err != nil {
		t.Fatalf("Server.Serve() after cancellation: %v", err)
	}
}

func TestExplicitRemoveReleasesEgressButCleanupRetainsIt(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("host-helper socket integration requires root-owned socket setup")
	}
	directory, err := os.MkdirTemp("/tmp", "homeos-host-remove-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	if err := os.Chmod(directory, 0o750); err != nil {
		t.Fatal(err)
	}
	runtime := &socketIntegrationRuntime{}
	socketPath := filepath.Join(directory, "host.sock")
	server := Server{SocketPath: socketPath, AllowedUID: 65534, Runtime: runtime}
	serverContext, cancelServer := context.WithCancel(context.Background())
	defer cancelServer()
	serveResult := make(chan error, 1)
	go func() { serveResult <- server.Serve(serverContext) }()
	waitForUnixSocket(t, socketPath)
	childPath := filepath.Join(directory, "hostrpc-remove-child.test")
	binary, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(childPath, binary, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(childPath, 0o755); err != nil {
		t.Fatal(err)
	}
	runChild := func(mode string) {
		t.Helper()
		command := exec.Command(childPath, "-test.run=^TestHostRPCServerChildProcess$")
		command.Env = append(os.Environ(), "HOMEOS_HOSTRPC_TEST_SOCKET="+socketPath, "HOMEOS_HOSTRPC_TEST_MODE="+mode)
		command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534, Groups: []uint32{0}}}
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("host-helper %s child failed: %v: %s", mode, err, output)
		}
	}
	runChild("remove-cleanup")
	if runtime.cleanupRemovals.Load() != 1 || runtime.releases.Load() != 0 {
		t.Fatalf("rollback cleanup did not preserve the reservation: cleanup=%d releases=%d", runtime.cleanupRemovals.Load(), runtime.releases.Load())
	}
	runChild("remove-explicit")
	if runtime.releases.Load() != 1 || runtime.cleanupRemovals.Load() != 1 {
		t.Fatalf("explicit removal dispatch mismatch: cleanup=%d releases=%d", runtime.cleanupRemovals.Load(), runtime.releases.Load())
	}
	cancelServer()
	if err := <-serveResult; err != nil {
		t.Fatal(err)
	}
}

func TestMaintenanceLockBlocksRuntimeAndAppBackupHostRPC(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("maintenance lock ownership policy requires root")
	}
	lockDirectory, err := os.MkdirTemp("/root", "homeos-host-maintenance-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(lockDirectory)
	if err := os.Chmod(lockDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	lockPath := filepath.Join(lockDirectory, "scheduler.lock")

	socketDirectory, err := os.MkdirTemp("/tmp", "homeos-host-maintenance-socket-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(socketDirectory)
	if err := os.Chmod(socketDirectory, 0o750); err != nil {
		t.Fatal(err)
	}
	socketPath := filepath.Join(socketDirectory, "host.sock")
	runtime := &socketIntegrationRuntime{}
	backups := &socketIntegrationBackup{}
	server := Server{SocketPath: socketPath, AllowedUID: 65534, Runtime: runtime, AppBackup: backups, MaintenanceLockPath: lockPath}
	serverContext, cancelServer := context.WithCancel(context.Background())
	defer cancelServer()
	serveResult := make(chan error, 1)
	go func() { serveResult <- server.Serve(serverContext) }()
	waitForUnixSocket(t, socketPath)

	childPath := filepath.Join(socketDirectory, "hostrpc-maintenance-child.test")
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(childPath, contents, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(childPath, 0o755); err != nil {
		t.Fatal(err)
	}
	runChild := func(mode string) {
		t.Helper()
		childContext, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		command := exec.CommandContext(childContext, childPath, "-test.run=^TestHostRPCServerChildProcess$")
		command.Env = append(os.Environ(), "HOMEOS_HOSTRPC_TEST_SOCKET="+socketPath, "HOMEOS_HOSTRPC_TEST_MODE="+mode)
		command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 0, Groups: []uint32{0}}}
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("host RPC child mode %q failed: %v\n%s", mode, err, output)
		}
	}

	unlock, err := appbackup.AcquireMaintenanceLock(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	runChild("storage")
	runChild("maintenance-start-blocked")
	runChild("maintenance-backup-blocked")
	if got := runtime.starts.Load(); got != 0 {
		t.Fatalf("runtime start calls while maintenance lock held = %d, want 0", got)
	}
	if got := backups.calls.Load(); got != 0 {
		t.Fatalf("app backup calls while maintenance lock held = %d, want 0", got)
	}
	unlock()

	runChild("maintenance-start-allowed")
	runChild("maintenance-backup-allowed")
	if got := runtime.starts.Load(); got != 1 {
		t.Fatalf("runtime start calls after lock release = %d, want 1", got)
	}
	if got := backups.calls.Load(); got != 1 {
		t.Fatalf("app backup calls after lock release = %d, want 1", got)
	}

	cancelServer()
	if err := <-serveResult; err != nil {
		t.Fatalf("Server.Serve() after cancellation: %v", err)
	}
}

func TestHostRPCServerChildProcess(t *testing.T) {
	socketPath := os.Getenv("HOMEOS_HOSTRPC_TEST_SOCKET")
	if socketPath == "" {
		return
	}
	mode := os.Getenv("HOMEOS_HOSTRPC_TEST_MODE")
	if mode == "minecraft-port-cleanup" {
		response, err := (Client{SocketPath: socketPath, Timeout: time.Second}).CallMinecraftPortCleanup(context.Background(), "")
		if err != nil || !response.OK {
			t.Fatalf("Minecraft port cleanup HostRPC = %#v, %v", response, err)
		}
		return
	}
	if mode == "minecraft-placement-port-cleanup" {
		request := MinecraftPlacementPortCleanupRequest{OwnerID: "owner-stable-123", ProfileID: "paper-main",
			TargetID: "oracle-free", TargetProfileID: "target-111111111111111111111111",
			PlacementJobID: strings.Repeat("a", 32), PlacementEpoch: 7}
		result, err := (Client{SocketPath: socketPath, Timeout: time.Second}).CallMinecraftPlacementPortCleanup(
			context.Background(), "placement-cleanup-request", request)
		if err != nil || result.TargetProfileID != request.TargetProfileID || !result.RouterVerified || !result.UFWVerified {
			t.Fatalf("Minecraft placement port cleanup HostRPC = %#v, %v", result, err)
		}
		return
	}
	if mode == "minecraft-profile-control" {
		response, err := (Client{SocketPath: socketPath, Timeout: time.Second}).CallMinecraftProfileControl(context.Background(), "paper-main", "restart", "profile-control-test-1")
		if err != nil || !response.OK {
			t.Fatalf("profile-bound Minecraft control HostRPC = %#v, %v", response, err)
		}
		return
	}
	if mode == "remove-cleanup" || mode == "remove-explicit" {
		app, err := manifest.Parse([]byte(`{"schemaVersion":1,"appId":"demo","publisher":"test","source":"https://github.com/example/demo","version":"1.2.3","license":"MIT","architectures":["amd64"],"services":[{"name":"web","image":"ghcr.io/example/demo@sha256:` + strings.Repeat("a", 64) + `","resources":{"idleMemoryMiB":64,"expectedMemoryMiB":128,"maxMemoryMiB":512,"expectedDiskMiB":64,"maxDiskMiB":1024,"cpuCores":1}}],"resources":{"idleMemoryMiB":64,"expectedMemoryMiB":128,"maxMemoryMiB":512,"expectedDiskMiB":64,"maxDiskMiB":1024,"cpuCores":1},"updatePolicy":"manual","removalPolicy":"keep-data"}`))
		if err != nil {
			t.Fatal(err)
		}
		operation := CleanupApp
		requestID := "cleanup-retains-egress"
		if mode == "remove-explicit" {
			operation = RemoveApp
			requestID = "explicit-remove-releases"
		}
		response, err := (Client{SocketPath: socketPath, Timeout: time.Second}).Call(context.Background(), operation, &app, requestID)
		if err != nil || !response.OK {
			t.Fatalf("remove helper call = %#v, %v", response, err)
		}
		return
	}
	if mode == "storage" {
		app, err := manifest.Parse([]byte(`{"schemaVersion":1,"appId":"demo","publisher":"test","source":"https://github.com/example/demo","version":"1.2.3","license":"MIT","architectures":["amd64"],"services":[{"name":"web","image":"ghcr.io/example/demo@sha256:` + strings.Repeat("a", 64) + `","resources":{"idleMemoryMiB":64,"expectedMemoryMiB":128,"maxMemoryMiB":512,"expectedDiskMiB":64,"maxDiskMiB":1024,"cpuCores":1}}],"resources":{"idleMemoryMiB":64,"expectedMemoryMiB":128,"maxMemoryMiB":512,"expectedDiskMiB":64,"maxDiskMiB":1024,"cpuCores":1},"updatePolicy":"manual","removalPolicy":"keep-data"}`))
		if err != nil {
			t.Fatal(err)
		}
		response, err := (Client{SocketPath: socketPath, Timeout: time.Second}).CallAppStorage(context.Background(), &app, "storage-read-request")
		if err != nil || !response.OK {
			t.Fatalf("CallAppStorage() = %#v, %v", response, err)
		}
		if _, err := DecodeAppStorageInventory(response.Output); err != nil {
			t.Fatalf("DecodeAppStorageInventory() = %v", err)
		}
		return
	}
	if mode == "valid" {
		response, err := (Client{SocketPath: socketPath, Timeout: time.Second}).Call(context.Background(), ValidateRuntime, nil, "socket-valid-client")
		if err != nil || !response.OK {
			t.Fatalf("Client.Call() = %#v, %v", response, err)
		}
		return
	}
	if strings.HasPrefix(mode, "maintenance-") {
		app, err := manifest.Parse([]byte(`{"schemaVersion":1,"appId":"demo","publisher":"test","source":"https://github.com/example/demo","version":"1.2.3","license":"MIT","architectures":["amd64"],"services":[{"name":"web","image":"ghcr.io/example/demo@sha256:` + strings.Repeat("a", 64) + `","resources":{"idleMemoryMiB":64,"expectedMemoryMiB":128,"maxMemoryMiB":512,"expectedDiskMiB":64,"maxDiskMiB":1024,"cpuCores":1}}],"resources":{"idleMemoryMiB":64,"expectedMemoryMiB":128,"maxMemoryMiB":512,"expectedDiskMiB":64,"maxDiskMiB":1024,"cpuCores":1},"updatePolicy":"manual","removalPolicy":"keep-data"}`))
		if err != nil {
			t.Fatal(err)
		}
		var response Response
		if strings.HasPrefix(mode, "maintenance-start-") {
			response, err = (Client{SocketPath: socketPath, Timeout: time.Second}).Call(context.Background(), StartApp, &app, "maintenance-start-request")
		} else {
			response, err = (Client{SocketPath: socketPath, Timeout: time.Second}).CallAppBackup(context.Background(), CreateAppBackup, &app, "abcdef0123456789abcdef0123456789")
		}
		blocked := strings.HasSuffix(mode, "-blocked")
		if blocked && (err == nil || response.ErrorCode != "maintenance_busy") {
			t.Fatalf("blocked maintenance request response = %#v, err = %v", response, err)
		}
		if !blocked && (err != nil || !response.OK) {
			t.Fatalf("maintenance request after release response = %#v, err = %v", response, err)
		}
		return
	}
	if mode != "partial" {
		t.Fatalf("unknown helper test mode %q", mode)
	}
	partialStarted := time.Now()
	connection, err := net.DialTimeout("unix", socketPath, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	if _, err := connection.Write([]byte(`{"version":1,"operation":`)); err != nil {
		t.Fatal(err)
	}
	responseBytes, err := io.ReadAll(connection)
	if err != nil {
		t.Fatalf("read bounded partial-frame response: %v", err)
	}
	var response Response
	if err := json.Unmarshal(responseBytes, &response); err != nil {
		t.Fatalf("decode partial-frame response %q: %v", responseBytes, err)
	}
	if response.OK || response.ErrorCode != "request_timeout" {
		t.Fatalf("partial-frame response = %#v, want request_timeout", response)
	}
	if elapsed := time.Since(partialStarted); elapsed > 500*time.Millisecond {
		t.Fatalf("partial-frame socket exchange took %s after child startup; want it comfortably within the 60ms server deadline", elapsed)
	}
}

func waitForUnixSocket(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		info, err := os.Lstat(path)
		if err == nil && info.Mode()&os.ModeSocket != 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("host helper did not create its Unix socket")
}

type socketIntegrationRuntime struct {
	validations     atomic.Int32
	starts          atomic.Int32
	cleanupRemovals atomic.Int32
	releases        atomic.Int32
}

func (r *socketIntegrationRuntime) ValidateRuntime(context.Context) error {
	r.validations.Add(1)
	return nil
}

func (*socketIntegrationRuntime) Install(context.Context, manifest.Manifest) ([]byte, error) {
	return nil, nil
}
func (r *socketIntegrationRuntime) Start(context.Context, manifest.Manifest) ([]byte, error) {
	r.starts.Add(1)
	return nil, nil
}
func (*socketIntegrationRuntime) Stop(context.Context, manifest.Manifest) ([]byte, error) {
	return nil, nil
}
func (*socketIntegrationRuntime) Restart(context.Context, manifest.Manifest) ([]byte, error) {
	return nil, nil
}
func (*socketIntegrationRuntime) Status(context.Context, manifest.Manifest) ([]byte, error) {
	return nil, nil
}
func (*socketIntegrationRuntime) Stats(context.Context, manifest.Manifest) ([]byte, error) {
	return nil, nil
}
func (*socketIntegrationRuntime) Logs(context.Context, manifest.Manifest) ([]byte, error) {
	return nil, nil
}
func (*socketIntegrationRuntime) HostResources(context.Context) ([]byte, error) {
	return nil, nil
}
func (runtime *socketIntegrationRuntime) Remove(context.Context, manifest.Manifest) ([]byte, error) {
	runtime.cleanupRemovals.Add(1)
	return nil, nil
}
func (runtime *socketIntegrationRuntime) RemoveAndRelease(context.Context, manifest.Manifest) ([]byte, error) {
	runtime.releases.Add(1)
	return nil, nil
}

type socketIntegrationMinecraft struct {
	cleanupCalls          atomic.Int32
	placementCleanupCalls atomic.Int32
	profileControlCalls   atomic.Int32
	lastProfileID         atomic.Value
	lastProfileAction     atomic.Value
}

func (m *socketIntegrationMinecraft) ControlMinecraft(context.Context, Operation) error {
	return errors.New("unexpected Minecraft control operation")
}

func (m *socketIntegrationMinecraft) ControlMinecraftProfile(_ context.Context, profileID, action string) error {
	m.lastProfileID.Store(profileID)
	m.lastProfileAction.Store(action)
	m.profileControlCalls.Add(1)
	return nil
}

func (m *socketIntegrationMinecraft) ListMinecraftBackups(context.Context) ([]byte, error) {
	return nil, errors.New("unexpected Minecraft backup listing")
}

func (m *socketIntegrationMinecraft) ListMinecraftProfiles(context.Context) ([]byte, error) {
	return nil, errors.New("unexpected Minecraft profile listing")
}

func (m *socketIntegrationMinecraft) SelectMinecraftProfile(context.Context, string, string) ([]byte, error) {
	return nil, errors.New("unexpected Minecraft profile selection")
}

func (m *socketIntegrationMinecraft) RestoreMinecraftBackup(context.Context, string, string) ([]byte, error) {
	return nil, errors.New("unexpected Minecraft backup restore")
}

func (m *socketIntegrationMinecraft) PreviewMinecraftProfileUpdate(context.Context, string) ([]byte, error) {
	return nil, errors.New("unexpected Minecraft profile update preview")
}

func (m *socketIntegrationMinecraft) ApplyMinecraftProfileUpdate(context.Context, string, string, string, string, string, string) ([]byte, error) {
	return nil, errors.New("unexpected Minecraft profile update")
}

func (m *socketIntegrationMinecraft) UnpublishMinecraftPorts(context.Context) error {
	m.cleanupCalls.Add(1)
	return nil
}

func (m *socketIntegrationMinecraft) UnpublishMinecraftPlacementPorts(_ context.Context, request MinecraftPlacementPortCleanupRequest) (MinecraftPlacementPortCleanupResult, error) {
	m.placementCleanupCalls.Add(1)
	return MinecraftPlacementPortCleanupResult{
		OwnerID: request.OwnerID, ProfileID: request.ProfileID, TargetID: request.TargetID,
		TargetProfileID: request.TargetProfileID, PlacementJobID: request.PlacementJobID,
		PlacementEpoch: request.PlacementEpoch, SelectedProfileID: request.ProfileID,
		RemovedMappingCount: 0, RemainingMappingCount: 0, RouterVerified: true, UFWVerified: true,
	}, nil
}

type socketIntegrationBackup struct {
	calls atomic.Int32
}

func (b *socketIntegrationBackup) CreateAppBackup(context.Context, manifest.Manifest, string) (AppBackupResult, error) {
	b.calls.Add(1)
	return AppBackupResult{BackupID: "abcdefabcdefabcdefabcdefabcdefab", SigningKeyID: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}, nil
}

func (*socketIntegrationBackup) ReadAppBackupJournal(context.Context, manifest.Manifest, string) (AppBackupJournalResult, error) {
	return AppBackupJournalResult{}, nil
}

func (*socketIntegrationBackup) ReadAppStorage(_ context.Context, app manifest.Manifest) (AppStorageInventory, error) {
	digest, err := app.Digest()
	if err != nil {
		return AppStorageInventory{}, err
	}
	return AppStorageInventory{AppID: app.AppID, ManifestDigest: digest, ObservedAt: time.Now().UTC(), Volumes: []AppStorageObservation{}, Secrets: []AppSecretObservation{}}, nil
}

func (*socketIntegrationBackup) ResolveAppWebEndpoint(_ context.Context, app manifest.Manifest) (AppWebEndpoint, error) {
	digest, err := app.Digest()
	if err != nil {
		return AppWebEndpoint{}, err
	}
	port, ok := app.WebPort()
	if !ok {
		return AppWebEndpoint{}, errors.New("no web port")
	}
	return AppWebEndpoint{AppID: app.AppID, ManifestDigest: digest, Address: "172.20.0.2", Port: port}, nil
}
