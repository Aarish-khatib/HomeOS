//go:build linux

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"homeos/internal/appbackup"
	"homeos/internal/manifest"
	"homeos/internal/runtime/compose"
	"homeos/internal/store"
)

func TestRestoreCLIExecutesDisposableDockerRestore(t *testing.T) {
	if os.Getenv("HOMEOS_TEST_DOCKER_RESTORE") != "1" || os.Geteuid() != 0 {
		t.Skip("set HOMEOS_TEST_DOCKER_RESTORE=1 and run as root to exercise disposable Docker resources")
	}
	if _, err := exec.Command("docker", "info").CombinedOutput(); err != nil {
		t.Skipf("local Docker engine is unavailable: %v", err)
	}
	image := "busybox@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662"
	if _, err := exec.Command("docker", "image", "inspect", image).CombinedOutput(); err != nil {
		t.Skipf("cached busybox image is unavailable: %v", err)
	}
	randomID := make([]byte, 5)
	if _, err := rand.Read(randomID); err != nil {
		t.Fatal(err)
	}
	appID := "restorecli" + hex.EncodeToString(randomID)
	root, err := os.MkdirTemp("/root", "homeos-cli-docker-restore-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	rawManifest := []byte(`{"schemaVersion":1,"appId":"` + appID + `","publisher":"test","source":"https://github.com/example/restore-cli","version":"1.2.3","license":"MIT","architectures":["amd64"],"services":[{"name":"web","image":"` + image + `","command":["sh","-c","sleep 600"],"storage":[{"name":"config","containerPath":"/config"},{"name":"data","containerPath":"/data"}],"resources":{"idleMemoryMiB":64,"expectedMemoryMiB":128,"maxMemoryMiB":512,"expectedDiskMiB":64,"maxDiskMiB":1024,"cpuCores":1}}],"resources":{"idleMemoryMiB":64,"expectedMemoryMiB":128,"maxMemoryMiB":512,"expectedDiskMiB":64,"maxDiskMiB":1024,"cpuCores":1},"updatePolicy":"manual","removalPolicy":"keep-data"}`)
	parsed, err := manifest.Parse(rawManifest)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := parsed.Digest()
	if err != nil {
		t.Fatal(err)
	}
	app := store.App{ID: parsed.AppID, State: "stopped", Version: parsed.Version, Digest: digest, Manifest: rawManifest}
	projectRoot := filepath.Join(root, "projects")
	runner := compose.Runner{Binary: "/usr/bin/docker", ProjectRoot: projectRoot, Executor: compose.ExecRunner{}}
	if _, err := runner.Up(context.Background(), parsed); err != nil {
		t.Fatalf("start disposable Compose app: %v", err)
	}
	volumeName := "homeos_" + appID + "_config"
	dataVolumeName := "homeos_" + appID + "_data"
	t.Cleanup(func() {
		_, _ = runner.Remove(context.Background(), parsed)
		_, _ = exec.Command("docker", "volume", "rm", "--force", volumeName).CombinedOutput()
		_, _ = exec.Command("docker", "volume", "rm", "--force", dataVolumeName).CombinedOutput()
	})
	if _, err := runner.Stop(context.Background(), parsed); err != nil {
		t.Fatalf("stop disposable Compose app: %v", err)
	}
	volumeOutput, err := exec.Command("docker", "volume", "inspect", "--format", "{{.Mountpoint}}", volumeName).CombinedOutput()
	if err != nil {
		t.Fatalf("inspect disposable volume: %v: %s", err, volumeOutput)
	}
	volumeData := strings.TrimSpace(string(volumeOutput))
	dataVolumeOutput, err := exec.Command("docker", "volume", "inspect", "--format", "{{.Mountpoint}}", dataVolumeName).CombinedOutput()
	if err != nil {
		t.Fatalf("inspect disposable data volume: %v: %s", err, dataVolumeOutput)
	}
	dataVolumeData := strings.TrimSpace(string(dataVolumeOutput))
	if err := os.WriteFile(filepath.Join(volumeData, "restore-marker"), []byte("before"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataVolumeData, "restore-marker"), []byte("before-data"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyRoot := filepath.Join(root, "keys")
	if err := os.Mkdir(keyRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	trustDir := filepath.Join(keyRoot, "trust")
	if err := os.Mkdir(trustDir, 0o700); err != nil {
		t.Fatal(err)
	}
	signingKey := filepath.Join(keyRoot, "signing.key")
	if _, err := appbackup.WriteSigningKeyPair(signingKey, trustDir, privateKey, -1); err != nil {
		t.Fatal(err)
	}
	backupDir, err := os.MkdirTemp("/dev/shm", "homeos-cli-docker-backup-")
	if err != nil {
		t.Skipf("separate backup filesystem is unavailable: %v", err)
	}
	if err := os.Chmod(backupDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(backupDir) })
	manager := appbackup.Manager{Apps: cliAppReader{app: app}, Executor: compose.ExecRunner{}, ComposeBin: "/usr/bin/docker",
		ProjectRoot: projectRoot, OutputFS: cliBackupOutputFilesystem{}, Plaintext: true, SigningKey: privateKey}
	backupPath, err := manager.Create(context.Background(), appID, backupDir)
	if err != nil {
		t.Fatalf("create CLI restore fixture: %v", err)
	}
	if err := os.WriteFile(filepath.Join(volumeData, "restore-marker"), []byte("after"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataVolumeData, "restore-marker"), []byte("after-data"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldManagerFactory := newRunManager
	newRunManager = func() (appbackup.Manager, func(), error) { return manager, func() {}, nil }
	t.Cleanup(func() { newRunManager = oldManagerFactory })
	oldCommandLine, oldArgs, oldStdout := flag.CommandLine, os.Args, os.Stdout
	t.Cleanup(func() { flag.CommandLine, os.Args, os.Stdout = oldCommandLine, oldArgs, oldStdout })
	commandLine := flag.NewFlagSet("homeos-app-backup", flag.ContinueOnError)
	commandLine.SetOutput(io.Discard)
	flag.CommandLine = commandLine
	os.Args = []string{"homeos-app-backup", "--restore", backupPath, "--confirm", appID, "--trust-dir", trustDir}
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = writer
	runErr := run()
	_ = writer.Close()
	os.Stdout = oldStdout
	output, err := io.ReadAll(reader)
	_ = reader.Close()
	if err != nil {
		t.Fatal(err)
	}
	if runErr != nil || !strings.Contains(string(output), "Restored app "+appID) {
		t.Fatalf("restore CLI output=%q error=%v", output, runErr)
	}
	containerStates, err := exec.Command("docker", "ps", "--all", "--filter", "label=com.docker.compose.project="+appID, "--format", "{{.State}}").CombinedOutput()
	if err != nil || strings.TrimSpace(string(containerStates)) != "exited" {
		t.Fatalf("restore CLI changed or failed to preserve the stopped container state: states=%q err=%v", containerStates, err)
	}
	if data, err := os.ReadFile(filepath.Join(volumeData, "restore-marker")); err != nil || string(data) != "before" {
		t.Fatalf("CLI restore marker=%q error=%v", data, err)
	}
	if data, err := os.ReadFile(filepath.Join(dataVolumeData, "restore-marker")); err != nil || string(data) != "before-data" {
		t.Fatalf("CLI restore data-volume marker=%q error=%v", data, err)
	}
	dockerRootOutput, err := exec.Command("docker", "info", "--format", "{{.DockerRootDir}}").CombinedOutput()
	if err != nil {
		t.Fatalf("read Docker root for recovery fixture: %v: %s", err, dockerRootOutput)
	}
	dockerRoot := strings.TrimSpace(string(dockerRootOutput))
	transactionIDBytes := make([]byte, 16)
	if _, err := rand.Read(transactionIDBytes); err != nil {
		t.Fatal(err)
	}
	transactionID := hex.EncodeToString(transactionIDBytes)
	transactionName := ".homeos-apprestore-" + transactionID
	transactionPath := filepath.Join(dockerRoot, "volumes", transactionName)
	if err := os.Mkdir(transactionPath, 0o700); err != nil {
		t.Fatalf("create disposable interrupted restore transaction: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(transactionPath) })
	volumeCases := []struct {
		name       string
		dataName   string
		mountpoint string
		oldMarker  string
	}{
		{name: volumeName, dataName: "config", mountpoint: volumeData, oldMarker: "before"},
		{name: dataVolumeName, dataName: "data", mountpoint: dataVolumeData, oldMarker: "before-data"},
	}
	journalVolumes := make([]any, 0, len(volumeCases))
	for _, volume := range volumeCases {
		oldPath := filepath.Join(transactionPath, "old-"+volume.dataName)
		if err := os.Rename(volume.mountpoint, oldPath); err != nil {
			t.Fatalf("stage original %s volume for interrupted-restore fixture: %v", volume.dataName, err)
		}
		if err := os.Mkdir(volume.mountpoint, 0o700); err != nil {
			t.Fatalf("create uncommitted %s volume tree: %v", volume.dataName, err)
		}
		if err := os.WriteFile(filepath.Join(volume.mountpoint, "restore-marker"), []byte("uncommitted-"+volume.dataName), 0o600); err != nil {
			t.Fatalf("write uncommitted %s marker: %v", volume.dataName, err)
		}
		var oldStat, stagedStat unix.Stat_t
		if err := unix.Stat(oldPath, &oldStat); err != nil {
			t.Fatal(err)
		}
		if err := unix.Stat(volume.mountpoint, &stagedStat); err != nil {
			t.Fatal(err)
		}
		journalVolumes = append(journalVolumes, map[string]any{
			"name": volume.name, "dataName": volume.dataName, "containerPaths": []string{map[string]string{"config": "/config", "data": "/data"}[volume.dataName]},
			"archive": "volume-" + volume.dataName + ".tar", "archiveSha256": strings.Repeat("d", 64), "phase": "new-moved",
			"oldDevice": uint64(oldStat.Dev), "oldInode": oldStat.Ino, "stageDevice": uint64(stagedStat.Dev), "stageInode": stagedStat.Ino,
			"rootUid": oldStat.Uid, "rootGid": oldStat.Gid, "rootMode": oldStat.Mode & 0o777,
		})
	}
	recoveryJournal := map[string]any{
		"schemaVersion": 1, "id": transactionID, "appId": appID, "appDigest": digest,
		"backupDigest": strings.Repeat("e", 64), "state": "swapping", "createdAt": time.Now().UTC(), "volumes": journalVolumes,
	}
	recoveryJournalBytes, err := json.Marshal(recoveryJournal)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(transactionPath, "journal.json"), recoveryJournalBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	recoveryFlags := flag.NewFlagSet("homeos-app-backup", flag.ContinueOnError)
	recoveryFlags.SetOutput(io.Discard)
	flag.CommandLine = recoveryFlags
	os.Args = []string{"homeos-app-backup", "--recover-restore", "--trust-dir", trustDir}
	recoveryReader, recoveryWriter, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = recoveryWriter
	recoveryErr := run()
	_ = recoveryWriter.Close()
	os.Stdout = oldStdout
	recoveryOutput, err := io.ReadAll(recoveryReader)
	_ = recoveryReader.Close()
	if err != nil {
		t.Fatal(err)
	}
	if recoveryErr != nil || !strings.Contains(string(recoveryOutput), "Interrupted app volume restore transactions recovered.") {
		t.Fatalf("Docker-backed recovery CLI output=%q error=%v", recoveryOutput, recoveryErr)
	}
	for _, volume := range volumeCases {
		marker, err := os.ReadFile(filepath.Join(volume.mountpoint, "restore-marker"))
		if err != nil || string(marker) != volume.oldMarker {
			t.Fatalf("Docker-backed recovery did not restore %s data: marker=%q error=%v", volume.dataName, marker, err)
		}
	}
	if _, err := os.Lstat(transactionPath); !os.IsNotExist(err) {
		t.Fatalf("Docker-backed recovery transaction remains: err=%v", err)
	}
	containerStates, err = exec.Command("docker", "ps", "--all", "--filter", "label=com.docker.compose.project="+appID, "--format", "{{.State}}").CombinedOutput()
	if err != nil || strings.TrimSpace(string(containerStates)) != "exited" {
		t.Fatalf("recovery changed or failed to preserve the stopped container state: states=%q err=%v", containerStates, err)
	}
}

func TestRecoverRestoreCLIRecoversInterruptedVolumeSwap(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("protected Docker-root recovery fixtures require root")
	}
	t.Setenv("DOCKER_HOST", "")
	root, err := os.MkdirTemp("/root", "homeos-cli-restore-recovery-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	dockerRoot := filepath.Join(root, "docker")
	volumesRoot := filepath.Join(dockerRoot, "volumes")
	volumeName := "homeos_demo_config"
	volumeParent := filepath.Join(volumesRoot, volumeName)
	transactionID := strings.Repeat("a", 32)
	transactionName := ".homeos-apprestore-" + transactionID
	transactionPath := filepath.Join(volumesRoot, transactionName)
	for _, directory := range []string{dockerRoot, volumesRoot, volumeParent, transactionPath} {
		if err := os.Mkdir(directory, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(transactionPath, 0o700); err != nil {
		t.Fatal(err)
	}
	oldPath := filepath.Join(transactionPath, "old-config")
	currentPath := filepath.Join(volumeParent, "_data")
	if err := os.Mkdir(oldPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(currentPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(oldPath, "marker"), []byte("original-data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(currentPath, "marker"), []byte("uncommitted-restored-data"), 0o600); err != nil {
		t.Fatal(err)
	}
	var oldStat, currentStat unix.Stat_t
	if err := unix.Stat(oldPath, &oldStat); err != nil {
		t.Fatal(err)
	}
	if err := unix.Stat(currentPath, &currentStat); err != nil {
		t.Fatal(err)
	}
	rawManifest := []byte(`{"schemaVersion":1,"appId":"demo","publisher":"test","source":"https://github.com/example/demo","version":"1.2.3","license":"MIT","architectures":["amd64"],"services":[{"name":"web","image":"ghcr.io/example/demo@sha256:` + strings.Repeat("a", 64) + `","storage":[{"name":"config","containerPath":"/config"}],"resources":{"idleMemoryMiB":64,"expectedMemoryMiB":128,"maxMemoryMiB":512,"expectedDiskMiB":64,"maxDiskMiB":1024,"cpuCores":1}}],"resources":{"idleMemoryMiB":64,"expectedMemoryMiB":128,"maxMemoryMiB":512,"expectedDiskMiB":64,"maxDiskMiB":1024,"cpuCores":1},"updatePolicy":"manual","removalPolicy":"keep-data"}`)
	parsed, err := manifest.Parse(rawManifest)
	if err != nil {
		t.Fatal(err)
	}
	appDigest, err := parsed.Digest()
	if err != nil {
		t.Fatal(err)
	}
	journal := map[string]any{
		"schemaVersion": 1, "id": transactionID, "appId": "demo", "appDigest": appDigest,
		"backupDigest": strings.Repeat("b", 64), "state": "swapping", "createdAt": time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC),
		"volumes": []any{map[string]any{
			"name": volumeName, "dataName": "config", "containerPaths": []string{"/config"},
			"archive": "volume-config.tar", "archiveSha256": strings.Repeat("c", 64), "phase": "new-moved",
			"oldDevice": uint64(oldStat.Dev), "oldInode": oldStat.Ino,
			"stageDevice": uint64(currentStat.Dev), "stageInode": currentStat.Ino,
			"rootUid": 0, "rootGid": 0, "rootMode": 0o700,
		}},
	}
	journalBytes, err := json.Marshal(journal)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(transactionPath, "journal.json"), journalBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	trustDirectory := filepath.Join(root, "trust")
	if err := os.Mkdir(trustDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := appbackup.WriteSigningKeyPair(filepath.Join(root, "backup-signing.key"), trustDirectory, privateKey, -1); err != nil {
		t.Fatal(err)
	}
	manager := appbackup.Manager{
		Apps:     cliAppReader{app: store.App{ID: parsed.AppID, State: "stopped", Version: parsed.Version, Digest: appDigest, Manifest: rawManifest}},
		Executor: cliBackupExecutor{dockerRoot: dockerRoot}, ComposeBin: "/usr/bin/docker", ProjectRoot: filepath.Join(root, "projects"),
	}
	oldFactory := newRunManager
	newRunManager = func() (appbackup.Manager, func(), error) { return manager, func() {}, nil }
	t.Cleanup(func() { newRunManager = oldFactory })
	oldCommandLine, oldArgs, oldStdout := flag.CommandLine, os.Args, os.Stdout
	t.Cleanup(func() { flag.CommandLine, os.Args, os.Stdout = oldCommandLine, oldArgs, oldStdout })
	commandLine := flag.NewFlagSet("homeos-app-backup", flag.ContinueOnError)
	commandLine.SetOutput(io.Discard)
	flag.CommandLine = commandLine
	os.Args = []string{"homeos-app-backup", "--recover-restore", "--trust-dir", trustDirectory}
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = writer
	runErr := run()
	_ = writer.Close()
	os.Stdout = oldStdout
	output, err := io.ReadAll(reader)
	_ = reader.Close()
	if err != nil {
		t.Fatal(err)
	}
	if runErr != nil || !strings.Contains(string(output), "Interrupted app volume restore transactions recovered.") {
		t.Fatalf("recovery CLI output=%q error=%v", output, runErr)
	}
	marker, err := os.ReadFile(filepath.Join(currentPath, "marker"))
	if err != nil || string(marker) != "original-data" {
		t.Fatalf("recovery did not restore the original volume tree: marker=%q error=%v", marker, err)
	}
	if _, err := os.Lstat(transactionPath); !os.IsNotExist(err) {
		t.Fatalf("recovery transaction remains: err=%v", err)
	}
}

func TestPortableExportCLIRequiresExactModeAndRecipient(t *testing.T) {
	oldFactory := newRunManager
	called := false
	newRunManager = func() (appbackup.Manager, func(), error) {
		called = true
		return appbackup.Manager{}, func() {}, nil
	}
	t.Cleanup(func() { newRunManager = oldFactory })
	invoke := func(args ...string) error {
		oldCommandLine, oldArgs := flag.CommandLine, os.Args
		defer func() { flag.CommandLine, os.Args = oldCommandLine, oldArgs }()
		commandLine := flag.NewFlagSet("homeos-app-backup", flag.ContinueOnError)
		commandLine.SetOutput(io.Discard)
		flag.CommandLine = commandLine
		os.Args = append([]string{"homeos-app-backup"}, args...)
		return run()
	}

	validExport := []string{"--export", "sync", "--output", "/mnt/exports/sync.tar.age", "--recipient-file", "/etc/homeos/recipients", "demo"}
	cases := []struct {
		name string
		args []string
	}{
		{name: "missing output", args: []string{"--export", "sync", "--recipient-file", "/etc/homeos/recipients", "demo"}},
		{name: "missing recipient", args: []string{"--export", "sync", "--output", "/mnt/exports/sync.tar.age", "demo"}},
		{name: "missing app ID", args: validExport[:len(validExport)-1]},
		{name: "extra app ID", args: append(append([]string(nil), validExport...), "other")},
		{name: "restore conflict", args: append(append([]string(nil), validExport[:6]...), "--restore", "/backup", "--confirm", "demo", "demo")},
		{name: "verify conflict", args: append(append([]string(nil), validExport[:6]...), "--verify", "/backup", "demo")},
		{name: "recovery conflict", args: append(append([]string(nil), validExport[:6]...), "--recover-restore", "demo")},
		{name: "backup output directory conflict", args: append(append([]string(nil), validExport[:6]...), "--output-dir", "/backups", "demo")},
		{name: "plaintext conflict", args: append(append(append([]string(nil), validExport[:6]...), "--plaintext"), "demo")},
		{name: "legacy restore conflict", args: append(append(append([]string(nil), validExport[:6]...), "--allow-unsigned-legacy"), "demo")},
		{name: "identity conflict", args: append(append(append([]string(nil), validExport[:6]...), "--identity-file", "/etc/homeos/identity"), "demo")},
		{name: "custom signing key conflict", args: append(append(append([]string(nil), validExport[:6]...), "--signing-key", "/etc/homeos/key"), "demo")},
		{name: "custom trust directory conflict", args: append(append(append([]string(nil), validExport[:6]...), "--trust-dir", "/etc/homeos/trust"), "demo")},
		{name: "output without export", args: []string{"--output", "/mnt/exports/sync.tar.age", "demo"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			called = false
			if err := invoke(tc.args...); err == nil || called {
				t.Fatalf("invalid export CLI arguments should fail before manager creation; err=%v called=%t", err, called)
			}
		})
	}
}

func TestPortableImportCLIRequiresExactModeAndIdentity(t *testing.T) {
	oldFactory := newRunManager
	called := false
	newRunManager = func() (appbackup.Manager, func(), error) {
		called = true
		return appbackup.Manager{}, func() {}, nil
	}
	t.Cleanup(func() { newRunManager = oldFactory })
	invoke := func(args ...string) error {
		oldCommandLine, oldArgs := flag.CommandLine, os.Args
		defer func() { flag.CommandLine, os.Args = oldCommandLine, oldArgs }()
		commandLine := flag.NewFlagSet("homeos-app-backup", flag.ContinueOnError)
		commandLine.SetOutput(io.Discard)
		flag.CommandLine = commandLine
		os.Args = append([]string{"homeos-app-backup"}, args...)
		return run()
	}
	valid := []string{"--import", "media", "--input", "/mnt/exports/home-files.tar.age", "--identity-file", "/root/identity.txt", "syncthing-files"}
	cases := []struct {
		name string
		args []string
	}{
		{name: "missing input", args: []string{"--import", "media", "--identity-file", "/root/identity.txt", "syncthing-files"}},
		{name: "missing identity", args: []string{"--import", "media", "--input", "/mnt/exports/home-files.tar.age", "syncthing-files"}},
		{name: "missing app ID", args: valid[:len(valid)-1]},
		{name: "extra app ID", args: append(append([]string(nil), valid...), "other")},
		{name: "export conflict", args: append(append([]string(nil), valid[:6]...), "--export", "media", "--output", "/tmp/out.tar.age", "--recipient-file", "/root/recipients", "syncthing-files")},
		{name: "plaintext conflict", args: append(append([]string(nil), valid[:6]...), "--plaintext", "syncthing-files")},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			called = false
			if err := invoke(test.args...); err == nil || called {
				t.Fatalf("invalid import CLI arguments should fail before manager creation; err=%v called=%t", err, called)
			}
		})
	}
}

func TestRecoverPortableImportCLIRejectsConflictingOptionsBeforeManagerCreation(t *testing.T) {
	oldFactory := newRunManager
	called := false
	newRunManager = func() (appbackup.Manager, func(), error) {
		called = true
		return appbackup.Manager{}, func() {}, nil
	}
	t.Cleanup(func() { newRunManager = oldFactory })
	invoke := func(args ...string) error {
		oldCommandLine, oldArgs := flag.CommandLine, os.Args
		defer func() { flag.CommandLine, os.Args = oldCommandLine, oldArgs }()
		commandLine := flag.NewFlagSet("homeos-app-backup", flag.ContinueOnError)
		commandLine.SetOutput(io.Discard)
		flag.CommandLine = commandLine
		os.Args = append([]string{"homeos-app-backup"}, args...)
		return run()
	}
	for _, args := range [][]string{
		{"--recover-import", "--recover-restore"},
		{"--recover-import", "--output-dir", "/mnt/backups"},
		{"--recover-import", "unexpected"},
	} {
		called = false
		if err := invoke(args...); err == nil || called {
			t.Fatalf("conflicting recovery CLI arguments should fail before manager creation: args=%v err=%v called=%t", args, err, called)
		}
	}
}

func TestRecoverPortableImportCLIExecutesDisposableRecovery(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("protected Docker-volume recovery fixture requires root")
	}
	root, err := os.MkdirTemp("/root", "homeos-import-recovery-cli-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	dockerRoot := filepath.Join(root, "docker")
	volumesRoot := filepath.Join(dockerRoot, "volumes")
	volumeName := "homeos_demo_config"
	volumeRoot := filepath.Join(volumesRoot, volumeName)
	targetParent := filepath.Join(volumeRoot, "_data", "UserFiles")
	for _, directory := range []string{dockerRoot, volumesRoot, volumeRoot, filepath.Join(volumeRoot, "_data"), targetParent} {
		if err := os.Mkdir(directory, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	target := filepath.Join(targetParent, "Sync")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	transactionID := strings.Repeat("d", 32)
	transactionName := ".homeos-appimport-" + transactionID
	transactionPath := filepath.Join(volumesRoot, transactionName)
	if err := os.Mkdir(transactionPath, 0o700); err != nil {
		t.Fatal(err)
	}
	payloadPath := filepath.Join(transactionPath, "payload")
	if err := os.Mkdir(payloadPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(payloadPath, "partial-import-marker"), []byte("uncommitted"), 0o600); err != nil {
		t.Fatal(err)
	}
	var targetStat, payloadStat unix.Stat_t
	if err := unix.Lstat(target, &targetStat); err != nil {
		t.Fatal(err)
	}
	if err := unix.Lstat(payloadPath, &payloadStat); err != nil {
		t.Fatal(err)
	}
	rawManifest := []byte(`{"schemaVersion":1,"appId":"demo","publisher":"test","source":"https://github.com/example/demo","version":"1.2.3","license":"MIT","architectures":["amd64"],"services":[{"name":"web","image":"ghcr.io/example/demo@sha256:` + strings.Repeat("a", 64) + `","command":["sh","-c","sleep 600"],"storage":[{"name":"config","containerPath":"/config"}],"resources":{"idleMemoryMiB":64,"expectedMemoryMiB":128,"maxMemoryMiB":512,"expectedDiskMiB":64,"maxDiskMiB":1024,"cpuCores":1}}],"resources":{"idleMemoryMiB":64,"expectedMemoryMiB":128,"maxMemoryMiB":512,"expectedDiskMiB":64,"maxDiskMiB":1024,"cpuCores":1},"volumeExports":[{"name":"sync","volume":"config","subpath":"UserFiles/Sync"}],"updatePolicy":"manual","removalPolicy":"keep-data"}`)
	parsed, err := manifest.Parse(rawManifest)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := parsed.Digest()
	if err != nil {
		t.Fatal(err)
	}
	journal := map[string]any{
		"schemaVersion": 1, "id": transactionID, "appId": parsed.AppID, "appDigest": digest,
		"exportName": "sync", "volumeName": volumeName, "dataName": "config", "subpath": "UserFiles/Sync",
		"state": "ready", "createdAt": time.Now().UTC(), "targetDevice": uint64(targetStat.Dev), "targetInode": targetStat.Ino,
		"payloadDevice": uint64(payloadStat.Dev), "payloadInode": payloadStat.Ino,
		"targetUid": int(targetStat.Uid), "targetGid": int(targetStat.Gid), "targetMode": targetStat.Mode & 0o777,
	}
	journalBytes, err := json.Marshal(journal)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(transactionPath, "journal.json"), journalBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	manager := appbackup.Manager{
		Apps:     cliAppReader{app: store.App{ID: parsed.AppID, State: "stopped", Version: parsed.Version, Digest: digest, Manifest: rawManifest}},
		Executor: cliBackupExecutor{dockerRoot: dockerRoot}, ComposeBin: "/usr/bin/docker", ProjectRoot: filepath.Join(root, "projects"),
	}
	oldFactory := newRunManager
	newRunManager = func() (appbackup.Manager, func(), error) { return manager, func() {}, nil }
	t.Cleanup(func() { newRunManager = oldFactory })
	oldCommandLine, oldArgs, oldStdout := flag.CommandLine, os.Args, os.Stdout
	t.Cleanup(func() { flag.CommandLine, os.Args, os.Stdout = oldCommandLine, oldArgs, oldStdout })
	commandLine := flag.NewFlagSet("homeos-app-backup", flag.ContinueOnError)
	commandLine.SetOutput(io.Discard)
	flag.CommandLine = commandLine
	os.Args = []string{"homeos-app-backup", "--recover-import"}
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = writer
	runErr := run()
	_ = writer.Close()
	os.Stdout = oldStdout
	output, readErr := io.ReadAll(reader)
	_ = reader.Close()
	if readErr != nil {
		t.Fatal(readErr)
	}
	if runErr != nil || !strings.Contains(string(output), "Interrupted portable app-data import transactions recovered.") {
		t.Fatalf("portable import recovery CLI output=%q error=%v", output, runErr)
	}
	if _, err := os.Lstat(transactionPath); !os.IsNotExist(err) {
		t.Fatalf("CLI left the uncommitted import transaction in place: %v", err)
	}
	if entries, err := os.ReadDir(target); err != nil || len(entries) != 0 {
		t.Fatalf("CLI recovery did not preserve the original empty target: entries=%v error=%v", entries, err)
	}
}

func TestVerifyCLIAuthenticatesSignedBackupAndRejectsTamperedArchive(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("protected signing fixtures require root")
	}
	backupPath, trustDirectory := createCLISignedBackup(t)
	invoke := func(args ...string) (string, error) {
		oldCommandLine, oldArgs, oldStdout := flag.CommandLine, os.Args, os.Stdout
		defer func() { flag.CommandLine, os.Args, os.Stdout = oldCommandLine, oldArgs, oldStdout }()
		commandLine := flag.NewFlagSet("homeos-app-backup", flag.ContinueOnError)
		commandLine.SetOutput(io.Discard)
		flag.CommandLine = commandLine
		os.Args = append([]string{"homeos-app-backup"}, args...)
		reader, writer, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		os.Stdout = writer
		runErr := run()
		_ = writer.Close()
		os.Stdout = oldStdout
		output, readErr := io.ReadAll(reader)
		_ = reader.Close()
		if readErr != nil {
			t.Fatal(readErr)
		}
		return string(output), runErr
	}

	output, err := invoke("--verify", backupPath, "--trust-dir", trustDirectory)
	if err != nil || !strings.Contains(output, "Backup contents verified for app demo") || !strings.Contains(output, "Creator authenticated: true") {
		t.Fatalf("verify CLI output=%q error=%v", output, err)
	}

	entries, err := os.ReadDir(backupPath)
	if err != nil {
		t.Fatal(err)
	}
	var archivePath string
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "volume-") && strings.HasSuffix(entry.Name(), ".tar") {
			archivePath = filepath.Join(backupPath, entry.Name())
			break
		}
	}
	if archivePath == "" {
		t.Fatal("signed CLI fixture has no volume archive")
	}
	if err := os.WriteFile(archivePath, []byte("tampered archive"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := invoke("--verify", backupPath, "--trust-dir", trustDirectory); err == nil {
		t.Fatal("verify CLI accepted a tampered signed archive")
	}
}

func createCLISignedBackup(t *testing.T) (string, string) {
	t.Helper()
	dockerRoot := t.TempDir()
	dataPath := filepath.Join(dockerRoot, "volumes", "homeos_demo_config", "_data")
	if err := os.MkdirAll(dataPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataPath, "settings.txt"), []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	projectRoot := filepath.Join(t.TempDir(), "projects")
	rawManifest := []byte(`{"schemaVersion":1,"appId":"demo","publisher":"test","source":"https://github.com/example/demo","version":"1.2.3","license":"MIT","architectures":["amd64"],"services":[{"name":"web","image":"ghcr.io/example/demo@sha256:` + strings.Repeat("a", 64) + `","storage":[{"name":"config","containerPath":"/config"}],"resources":{"idleMemoryMiB":64,"expectedMemoryMiB":128,"maxMemoryMiB":512,"expectedDiskMiB":64,"maxDiskMiB":1024,"cpuCores":1}}],"resources":{"idleMemoryMiB":64,"expectedMemoryMiB":128,"maxMemoryMiB":512,"expectedDiskMiB":64,"maxDiskMiB":1024,"cpuCores":1},"updatePolicy":"manual","removalPolicy":"keep-data"}`)
	parsed, err := manifest.Parse(rawManifest)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := parsed.Digest()
	if err != nil {
		t.Fatal(err)
	}
	app := store.App{ID: parsed.AppID, State: "stopped", Version: parsed.Version, Digest: digest, Manifest: rawManifest}
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyDirectory, err := os.MkdirTemp("/root", "homeos-app-backup-cli-keys-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(keyDirectory) })
	privatePath := filepath.Join(keyDirectory, "signing.key")
	trustDirectory := filepath.Join(keyDirectory, "trust")
	if err := os.Mkdir(trustDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := appbackup.WriteSigningKeyPair(privatePath, trustDirectory, privateKey, -1); err != nil {
		t.Fatal(err)
	}
	outputDirectory, err := os.MkdirTemp("/dev/shm", "homeos-app-backup-cli-")
	if err != nil {
		t.Skipf("separate protected backup filesystem is unavailable: %v", err)
	}
	if err := os.Chmod(outputDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(outputDirectory) })
	manager := appbackup.Manager{
		Apps: cliAppReader{app: app}, Executor: cliBackupExecutor{dockerRoot: dockerRoot},
		ComposeBin: "/usr/bin/docker", ProjectRoot: projectRoot, OutputFS: cliBackupOutputFilesystem{},
		Plaintext: true, SigningKey: privateKey, Now: func() time.Time { return time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC) },
	}
	backupPath, err := manager.Create(context.Background(), parsed.AppID, outputDirectory)
	if err != nil {
		t.Fatalf("create signed CLI fixture: %v", err)
	}
	return backupPath, trustDirectory
}

type cliAppReader struct{ app store.App }

func (reader cliAppReader) GetApp(context.Context, string) (store.App, error) { return reader.app, nil }

type cliBackupOutputFilesystem struct{}

func (cliBackupOutputFilesystem) ValidateDirectory(fd int) (uint64, error) { return 2 << 30, nil }

type cliBackupExecutor struct{ dockerRoot string }

func (executor cliBackupExecutor) Run(_ context.Context, _ string, _ string, args ...string) ([]byte, error) {
	joined := strings.Join(args, " ")
	switch {
	case strings.HasPrefix(joined, "show --property=ActiveState --value "):
		return []byte("inactive\n"), nil
	case strings.Contains(joined, " config --quiet"):
		return nil, nil
	case strings.Contains(joined, " ps --all --format json"):
		return []byte(`[{"Service":"web","State":"exited"}]`), nil
	case joined == "context show":
		return []byte("default\n"), nil
	case strings.HasPrefix(joined, "context inspect --format {{json .Endpoints.docker}} "):
		return []byte(`{"Host":"unix:///var/run/docker.sock"}`), nil
	case joined == "info --format {{.DockerRootDir}}":
		return []byte(executor.dockerRoot + "\n"), nil
	case strings.HasPrefix(joined, "volume inspect --format {{json .}} "):
		name := strings.TrimPrefix(joined, "volume inspect --format {{json .}} ")
		dataName := strings.TrimPrefix(name, "homeos_demo_")
		volume, err := json.Marshal(map[string]any{
			"Name": name, "Driver": "local", "Mountpoint": filepath.Join(executor.dockerRoot, "volumes", name, "_data"),
			"Labels": map[string]string{"io.homeos.managed": "true", "io.homeos.app-id": "demo", "io.homeos.data-name": dataName, "com.docker.compose.project": "demo"},
		})
		return volume, err
	case strings.HasPrefix(joined, "ps --filter volume="):
		return nil, nil
	default:
		return nil, nil
	}
}

func TestRunRejectsConflictingOrIncompleteRestoreOperations(t *testing.T) {
	cases := []struct {
		name string
		args []string
	}{
		{name: "restore without confirmation", args: []string{"--restore", "/tmp/backup"}},
		{name: "confirm without restore", args: []string{"--confirm", "photos"}},
		{name: "restore and recovery together", args: []string{"--restore", "/tmp/backup", "--confirm", "photos", "--recover-restore"}},
		{name: "recovery with identity", args: []string{"--recover-restore", "--identity-file", "/root/identity"}},
		{name: "verification with create mode", args: []string{"--verify", "/tmp/backup", "--output-dir", "/tmp/output"}},
		{name: "verification with positional argument", args: []string{"--verify", "/tmp/backup", "photos"}},
		{name: "restore with positional argument", args: []string{"--restore", "/tmp/backup", "--confirm", "photos", "extra"}},
		{name: "multiple create apps", args: []string{"--output-dir", "/tmp/output", "photos", "music"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			oldCommandLine, oldArgs := flag.CommandLine, os.Args
			t.Cleanup(func() {
				flag.CommandLine, os.Args = oldCommandLine, oldArgs
			})
			commandLine := flag.NewFlagSet("homeos-app-backup", flag.ContinueOnError)
			commandLine.SetOutput(io.Discard)
			flag.CommandLine = commandLine
			os.Args = append([]string{"homeos-app-backup"}, tc.args...)
			if err := run(); err == nil {
				t.Fatal("unsafe or incomplete operation was accepted")
			}
		})
	}
}

func TestValidateDatabasePathAcceptsOnlyDedicatedReadBoundary(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("ownership and group permission fixtures require root")
	}
	root, err := os.MkdirTemp("/root", "homeos-app-backup-boundary-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	directory := filepath.Join(root, "state")
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	database := filepath.Join(directory, "homeos.db")
	writeDatabase := func() {
		t.Helper()
		if err := os.WriteFile(database, []byte("fixture"), 0o640); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(database, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(directory, 0o750|os.ModeSetgid); err != nil {
		t.Fatal(err)
	}
	writeDatabase()
	if err := validateDatabasePath(database); err != nil {
		t.Fatalf("valid database boundary rejected: %v", err)
	}

	if err := os.Chmod(database, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := validateDatabasePath(database); err == nil {
		t.Fatal("private-mode database was accepted")
	}
	writeDatabase()
	if err := os.Chmod(directory, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := validateDatabasePath(database); err == nil {
		t.Fatal("directory without the exact setgid boundary was accepted")
	}
	if err := os.Chmod(directory, 0o750|os.ModeSetgid); err != nil {
		t.Fatal(err)
	}
	writeDatabase()
	sidecar := database + "-wal"
	if err := os.WriteFile(sidecar, []byte("wal"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sidecar, 0o660); err != nil {
		t.Fatal(err)
	}
	if err := validateDatabasePath(database); err == nil {
		t.Fatal("group-writable WAL sidecar was accepted")
	}
	if err := os.Remove(sidecar); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(database, sidecar); err != nil {
		t.Fatal(err)
	}
	if err := validateDatabasePath(database); err == nil {
		t.Fatal("symlinked WAL sidecar was accepted")
	}
}
