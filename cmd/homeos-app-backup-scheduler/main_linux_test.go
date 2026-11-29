//go:build linux

package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"homeos/internal/appbackup"
	"homeos/internal/hostrpc"
	"homeos/internal/manifest"
)

func TestSystemdUnitsOnlyAcceptFixedHomeOSUnitsAndActions(t *testing.T) {
	if !validHomeOSUnit("homeos.service") || !validHomeOSUnit("homeos-host.service") {
		t.Fatal("fixed HomeOS units were rejected")
	}
	for _, unit := range []string{"docker.service", "homeos.service;id", "", "homeos-backup.timer"} {
		if validHomeOSUnit(unit) {
			t.Errorf("unexpected unit accepted: %q", unit)
		}
	}
	controller := SystemdUnits{Binary: "/does/not/run"}
	if err := controller.change(context.Background(), "restart", "homeos.service"); err == nil {
		t.Fatal("unapproved systemd action was accepted")
	}
	if err := controller.change(context.Background(), "stop", "docker.service"); err == nil {
		t.Fatal("unapproved systemd unit was accepted")
	}
}

func TestScheduledCommandRequiresRootAndNoArguments(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("command gate test requires root")
	}
	previous := os.Args
	defer func() { os.Args = previous }()
	os.Args = []string{"homeos-app-backup-scheduler", "--force"}
	if err := run(); err == nil {
		t.Fatal("scheduled command accepted caller-controlled arguments")
	}
}

func TestCommandBackupRunnerRequiresPreflight(t *testing.T) {
	runner := &commandBackupRunner{}
	if _, err := runner.Create(context.Background(), "minecraft", "/mnt/homeos-backups"); err == nil {
		t.Fatal("backup command ran before protected preflight")
	}
	if err := runWith(context.Background(), "/nonexistent/config", "/nonexistent/state", nil, runner); err == nil {
		t.Fatal("missing schedule configuration was accepted")
	}
}

func TestCommandBackupRunnerUsesDatabaseBackupExecutable(t *testing.T) {
	root, err := os.MkdirTemp("/root", "homeos-scheduler-db-command-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	outputDir := filepath.Join(root, "backups")
	if err := os.Mkdir(outputDir, 0o700); err != nil {
		t.Fatal(err)
	}
	backupPath := filepath.Join(outputDir, "homeos-db-20261118T120000Z-0123456789abcdef")
	argsPath := filepath.Join(root, "args.txt")
	commandPath := filepath.Join(root, "fake-homeos-db-backup")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + argsPath + "\nprintf 'Created encrypted, signed HomeOS database backup at %s\\n' '" + backupPath + "'\n"
	if err := os.WriteFile(commandPath, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	previousCommand := databaseBackupCommand
	databaseBackupCommand = commandPath
	t.Cleanup(func() { databaseBackupCommand = previousCommand })
	runner := &commandBackupRunner{checkedConfig: appbackup.ScheduleConfig{BackupRoot: outputDir,
		RecipientFile: "/etc/homeos/backup-recipients.txt", MetadataRetain: 4}, preflighted: true}
	got, err := runner.CreateMetadata(context.Background(), outputDir)
	if err != nil || got != backupPath {
		t.Fatalf("metadata command result = %q, %v", got, err)
	}
	args, err := os.ReadFile(argsPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"--mode\ncreate", "--output-dir\n" + outputDir, "--recipient-file\n/etc/homeos/backup-recipients.txt"} {
		if !strings.Contains(string(args), want) {
			t.Errorf("database backup command arguments %q omitted %q", args, want)
		}
	}
}

func TestScheduleLockSerializesRunsAndRecovery(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("protected scheduler lock requires root")
	}
	dir, err := os.MkdirTemp("/root", "homeos-scheduler-lock-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(dir, "schedule-state.json")
	unlock, err := acquireScheduleLock(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if secondUnlock, err := acquireScheduleLock(statePath); err == nil {
		secondUnlock()
		t.Fatal("concurrent scheduler lock acquisition succeeded")
	}
	unlock()
	thirdUnlock, err := acquireScheduleLock(statePath)
	if err != nil {
		t.Fatalf("scheduler lock was not released: %v", err)
	}
	thirdUnlock()
}

func TestScheduleLockBlocksHostRuntimeAndBackupOperations(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("protected scheduler lock and peer-UID integration test require root")
	}
	root, err := os.MkdirTemp("/root", "homeos-scheduler-hostrpc-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(root, "schedule-state.json")
	lockPath := filepath.Join(filepath.Dir(statePath), "scheduler.lock")
	socketDir, err := os.MkdirTemp("/tmp", "homeos-scheduler-hostrpc-socket-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(socketDir) })
	if err := os.Chmod(socketDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(socketDir, 0, 0); err != nil {
		t.Fatal(err)
	}
	socketPath := filepath.Join(socketDir, "host.sock")
	runtime := &schedulerTestRuntime{}
	backups := &schedulerTestBackups{}
	server := hostrpc.Server{SocketPath: socketPath, AllowedUID: 65534, Runtime: runtime, AppBackup: backups, MaintenanceLockPath: lockPath}
	serverCtx, cancelServer := context.WithCancel(context.Background())
	defer cancelServer()
	serveResult := make(chan error, 1)
	go func() { serveResult <- server.Serve(serverCtx) }()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if info, err := os.Lstat(socketPath); err == nil && info.Mode()&os.ModeSocket != 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if info, err := os.Lstat(socketPath); err != nil || info.Mode()&os.ModeSocket == 0 {
		t.Fatal("host helper did not create its Unix socket")
	}
	childPath := filepath.Join(socketDir, "scheduler-hostrpc-child.test")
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
		childCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		command := exec.CommandContext(childCtx, childPath, "-test.run=^TestSchedulerHostRPCChild$")
		command.Env = append(os.Environ(), "HOMEOS_SCHEDULER_HOSTRPC_SOCKET="+socketPath, "HOMEOS_SCHEDULER_HOSTRPC_MODE="+mode)
		command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 0, Groups: []uint32{0}}}
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("host RPC child mode %q failed: %v\n%s", mode, err, output)
		}
	}

	unlock, err := acquireScheduleLock(statePath)
	if err != nil {
		t.Fatal(err)
	}
	runChild("start-blocked")
	runChild("backup-blocked")
	if runtime.starts.Load() != 0 || backups.calls.Load() != 0 {
		t.Fatalf("operations ran during scheduled maintenance: starts=%d backups=%d", runtime.starts.Load(), backups.calls.Load())
	}
	unlock()
	runChild("start-allowed")
	runChild("backup-allowed")
	if runtime.starts.Load() != 1 || backups.calls.Load() != 1 {
		t.Fatalf("operations did not run after scheduled maintenance: starts=%d backups=%d", runtime.starts.Load(), backups.calls.Load())
	}

	cancelServer()
	if err := <-serveResult; err != nil {
		t.Fatalf("HostRPC server shutdown: %v", err)
	}
}

func TestSchedulerHostRPCChild(t *testing.T) {
	socket := os.Getenv("HOMEOS_SCHEDULER_HOSTRPC_SOCKET")
	if socket == "" {
		return
	}
	mode := os.Getenv("HOMEOS_SCHEDULER_HOSTRPC_MODE")
	app, err := manifest.Parse([]byte(`{"schemaVersion":1,"appId":"demo","publisher":"test","source":"https://github.com/example/demo","version":"1.2.3","license":"MIT","architectures":["amd64"],"services":[{"name":"web","image":"ghcr.io/example/demo@sha256:` + strings.Repeat("a", 64) + `","resources":{"idleMemoryMiB":64,"expectedMemoryMiB":128,"maxMemoryMiB":512,"expectedDiskMiB":64,"maxDiskMiB":1024,"cpuCores":1}}],"resources":{"idleMemoryMiB":64,"expectedMemoryMiB":128,"maxMemoryMiB":512,"expectedDiskMiB":64,"maxDiskMiB":1024,"cpuCores":1},"updatePolicy":"manual","removalPolicy":"keep-data"}`))
	if err != nil {
		t.Fatal(err)
	}
	var response hostrpc.Response
	if strings.HasPrefix(mode, "start-") {
		response, err = (hostrpc.Client{SocketPath: socket, Timeout: time.Second}).Call(context.Background(), hostrpc.StartApp, &app, "scheduled-lock-start")
	} else if strings.HasPrefix(mode, "backup-") {
		response, err = (hostrpc.Client{SocketPath: socket, Timeout: time.Second}).CallAppBackup(context.Background(), hostrpc.CreateAppBackup, &app, "abcdef0123456789abcdef0123456789")
	} else {
		t.Fatalf("unexpected scheduler test mode %q", mode)
	}
	if strings.HasSuffix(mode, "-blocked") {
		if err == nil || response.ErrorCode != "maintenance_busy" {
			t.Fatalf("operation during scheduled maintenance response=%#v err=%v", response, err)
		}
	} else if err != nil || !response.OK {
		t.Fatalf("operation after scheduled maintenance response=%#v err=%v", response, err)
	}
}

type schedulerTestRuntime struct{ starts atomic.Int32 }

func (*schedulerTestRuntime) ValidateRuntime(context.Context) error { return nil }
func (*schedulerTestRuntime) Install(context.Context, manifest.Manifest) ([]byte, error) {
	return nil, nil
}
func (r *schedulerTestRuntime) Start(context.Context, manifest.Manifest) ([]byte, error) {
	r.starts.Add(1)
	return nil, nil
}
func (*schedulerTestRuntime) Stop(context.Context, manifest.Manifest) ([]byte, error) {
	return nil, nil
}
func (*schedulerTestRuntime) Restart(context.Context, manifest.Manifest) ([]byte, error) {
	return nil, nil
}
func (*schedulerTestRuntime) Status(context.Context, manifest.Manifest) ([]byte, error) {
	return nil, nil
}
func (*schedulerTestRuntime) Stats(context.Context, manifest.Manifest) ([]byte, error) {
	return nil, nil
}
func (*schedulerTestRuntime) Logs(context.Context, manifest.Manifest) ([]byte, error) {
	return nil, nil
}
func (*schedulerTestRuntime) HostResources(context.Context) ([]byte, error) { return nil, nil }
func (*schedulerTestRuntime) Remove(context.Context, manifest.Manifest) ([]byte, error) {
	return nil, nil
}

type schedulerTestBackups struct{ calls atomic.Int32 }

func (b *schedulerTestBackups) CreateAppBackup(context.Context, manifest.Manifest, string) (hostrpc.AppBackupResult, error) {
	b.calls.Add(1)
	return hostrpc.AppBackupResult{BackupID: "abcdefabcdefabcdefabcdefabcdefab", SigningKeyID: strings.Repeat("b", 64)}, nil
}
func (*schedulerTestBackups) ReadAppBackupJournal(context.Context, manifest.Manifest, string) (hostrpc.AppBackupJournalResult, error) {
	return hostrpc.AppBackupJournalResult{}, nil
}

func (*schedulerTestBackups) ReadAppStorage(context.Context, manifest.Manifest) (hostrpc.AppStorageInventory, error) {
	return hostrpc.AppStorageInventory{}, nil
}

func (*schedulerTestBackups) ResolveAppWebEndpoint(context.Context, manifest.Manifest) (hostrpc.AppWebEndpoint, error) {
	return hostrpc.AppWebEndpoint{}, nil
}
