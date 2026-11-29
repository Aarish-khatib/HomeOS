//go:build linux

package appbackup

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"golang.org/x/sys/unix"

	"homeos/internal/appegress"
	"homeos/internal/manifest"
	"homeos/internal/runtime/compose"
	"homeos/internal/store"
	"homeos/internal/volumearchive"
)

// TestSyncthingFilesAppBackupRestoreDisposableDocker exercises the actual
// Syncthing+Quantum manifest and all of its persistent volumes. It is
// opt-in because it creates disposable containers, a Compose network, and
// named Docker volumes on the local engine.
func TestSyncthingFilesAppBackupRestoreDisposableDocker(t *testing.T) {
	if os.Getenv("HOMEOS_TEST_DOCKER_RESTORE") != "1" {
		t.Skip("set HOMEOS_TEST_DOCKER_RESTORE=1 to qualify Syncthing+Quantum backup/restore with disposable Docker volumes")
	}
	if os.Geteuid() != 0 {
		t.Skip("disposable app backup/restore qualification requires root")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skipf("Docker CLI is unavailable: %v", err)
	}
	packagedBackupCommand := disposableHelperBinary(t, "HOMEOS_TEST_HOMEOS_APP_BACKUP_BINARY", "/usr/lib/homeos/homeos-app-backup")
	databaseBackupCommand := disposableHelperBinary(t, "HOMEOS_TEST_HOMEOS_DB_BACKUP_BINARY", "/usr/lib/homeos/homeos-db-backup")
	if output, err := exec.Command("docker", "info", "--format", "{{.ServerVersion}}").CombinedOutput(); err != nil {
		t.Skipf("local Docker engine is unavailable: %v: %s", err, output)
	}
	for _, service := range []string{"homeos.service", "homeos-host.service"} {
		output, err := exec.Command("/usr/bin/systemctl", "show", "--property=ActiveState", "--value", service).CombinedOutput()
		if err != nil || strings.TrimSpace(string(output)) != "inactive" {
			t.Skipf("HomeOS services must be inactive for disposable backup qualification: %s state=%q error=%v", service, strings.TrimSpace(string(output)), err)
		}
	}

	identifier, err := randomToken(6)
	if err != nil {
		t.Fatal(err)
	}
	appID := "filesqa" + identifier
	manifestBytes, err := os.ReadFile(filepath.Join("..", "..", "catalog", "starter", "manifests", "syncthing-files.json"))
	if err != nil {
		t.Fatal(err)
	}
	appManifest, err := manifest.Parse(manifestBytes)
	if err != nil {
		t.Fatalf("parse candidate Syncthing+Quantum manifest: %v", err)
	}
	appManifest.AppID = appID
	// Exercise the exact candidate images, setup ordering, named volumes,
	// generated Quantum config, and data subpath while keeping this test's
	// containers private and independent of a user's LAN or public ports.
	appManifest.Services[0].Networks = []string{"app"}
	for index := range appManifest.Services[0].Ports {
		appManifest.Services[0].Ports[index].HostPort = 0
		appManifest.Services[0].Ports[index].Exposure = "loopback"
	}
	storedManifest, err := json.Marshal(appManifest)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := appManifest.Digest()
	if err != nil {
		t.Fatal(err)
	}
	storedApp := store.App{ID: appID, State: "stopped", Version: appManifest.Version, Digest: digest, Manifest: storedManifest}
	volumeNames := []string{"homeos_" + appID + "_data", "homeos_" + appID + "_filebrowser-state"}
	for _, volumeName := range volumeNames {
		if _, err := dockerRestoreCommand("volume", "inspect", volumeName); err == nil {
			t.Fatalf("random disposable volume name already exists: %s", volumeName)
		}
	}

	workRoot, err := os.MkdirTemp("/root", "homeos-syncthing-backup-restore-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(workRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	projectRoot := filepath.Join(workRoot, "projects")
	runner := compose.Runner{Binary: "/usr/bin/docker", ProjectRoot: projectRoot, Executor: compose.ExecRunner{}}
	projectDir, err := compose.WriteProject(projectRoot, appManifest, compose.Policy{})
	if err != nil {
		_ = os.RemoveAll(workRoot)
		t.Fatal(err)
	}
	composeArgs, err := compose.ComposeArgs(appID, projectDir, "config")
	if err != nil {
		_ = os.RemoveAll(workRoot)
		t.Fatal(err)
	}
	composeArgs[0] = "compose"
	if output, err := dockerRestoreCommand(composeArgs...); err != nil {
		_ = os.RemoveAll(workRoot)
		t.Fatalf("validate generated candidate Compose project: %v: %s", err, output)
	}
	t.Cleanup(func() {
		_, _ = runner.Remove(context.Background(), appManifest)
		removeVolumeArgs := append([]string{"volume", "rm", "--force"}, volumeNames...)
		_, _ = dockerRestoreCommand(removeVolumeArgs...)
		_ = os.RemoveAll(workRoot)
	})
	upArgs, err := compose.ComposeArgs(appID, projectDir, "up")
	if err != nil {
		t.Fatal(err)
	}
	upArgs = append(upArgs, "--wait", "--wait-timeout", "120")
	if output, err := dockerRestoreCommand(upArgs...); err != nil {
		t.Fatalf("start actual Syncthing+Quantum candidate and wait for health: %v: %s", err, output)
	}
	if _, err := runner.Stop(context.Background(), appManifest); err != nil {
		t.Fatalf("stop Syncthing+Quantum candidate before backup: %v", err)
	}

	dockerRootBytes, err := dockerRestoreCommand("info", "--format", "{{.DockerRootDir}}")
	if err != nil {
		t.Fatal(err)
	}
	dockerRoot := strings.TrimSpace(string(dockerRootBytes))
	volumeData := filepath.Join(dockerRoot, "volumes", volumeNames[0], "_data")
	stateData := filepath.Join(dockerRoot, "volumes", volumeNames[1], "_data")
	markers := []struct{ path, data string }{
		{filepath.Join(volumeData, "Sync", "backup-marker"), "shared-home-files-before"},
		{filepath.Join(stateData, "backup-marker"), "quantum-state-before"},
		{filepath.Join(volumeData, "private-config-marker"), "must-not-be-exported"},
	}
	for _, marker := range markers {
		if err := os.WriteFile(marker.path, []byte(marker.data), 0o600); err != nil {
			t.Fatalf("seed disposable marker %s: %v", filepath.Base(marker.path), err)
		}
	}

	backupRoot, err := os.MkdirTemp("/dev/shm", "homeos-syncthing-backup-")
	if err != nil {
		t.Skipf("separate disposable backup filesystem is unavailable: %v", err)
	}
	if err := os.Chmod(backupRoot, 0o700); err != nil {
		_ = os.RemoveAll(backupRoot)
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(backupRoot) })
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	identityPath := filepath.Join(workRoot, "offline-restore-identity.txt")
	if err := os.WriteFile(identityPath, []byte(identity.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(workRoot, "installed-manifest.json")
	if err := os.WriteFile(manifestPath, storedManifest, 0o600); err != nil {
		t.Fatal(err)
	}
	manager := Manager{Apps: appReader{app: storedApp}, Executor: compose.ExecRunner{}, ComposeBin: "/usr/bin/docker",
		ProjectRoot: projectRoot, IdentityFile: identityPath, Recipients: []string{identity.Recipient().String()}}
	portablePath := filepath.Join(backupRoot, "shared-files.tar.age")
	portable, err := manager.Export(context.Background(), appID, "media", portablePath)
	if err != nil {
		t.Fatalf("create encrypted portable export from actual candidate volume: %v", err)
	}
	portableBytes, err := os.ReadFile(portablePath)
	if err != nil {
		t.Fatal(err)
	}
	decrypted, err := age.Decrypt(bytes.NewReader(portableBytes), identity)
	if err != nil {
		t.Fatalf("decrypt portable candidate export: %v", err)
	}
	reader := tar.NewReader(decrypted)
	var exportMembers []string
	var exportMetadata portableExportManifest
	for {
		header, nextErr := reader.Next()
		if nextErr == io.EOF {
			break
		}
		if nextErr != nil {
			t.Fatalf("read portable candidate tar: %v", nextErr)
		}
		exportMembers = append(exportMembers, header.Name)
		if strings.Contains(header.Name, "Sync/") || filepath.IsAbs(header.Name) {
			t.Fatalf("portable candidate entry is not relative to the declared export root: %q", header.Name)
		}
		if header.Name == "homeos-export.json" {
			data, readErr := io.ReadAll(reader)
			if readErr != nil || json.Unmarshal(data, &exportMetadata) != nil {
				t.Fatalf("decode portable candidate metadata: %v", readErr)
			}
		}
	}
	if exportMetadata.Format != "homeos-app-data-export" || exportMetadata.AppID != appID || exportMetadata.ExportName != "media" || exportMetadata.Subpath != "Sync" || len(exportMembers) < 2 {
		t.Fatalf("portable candidate metadata/members = %#v / %v", exportMetadata, exportMembers)
	}
	if strings.Contains(strings.Join(exportMembers, "\n"), "private-config-marker") || strings.Contains(strings.Join(exportMembers, "\n"), "filebrowser-state") {
		t.Fatalf("portable export included data outside the signed media subtree: %v", exportMembers)
	}
	if portable.OutputName != filepath.Base(portablePath) || portable.CipherBytes != int64(len(portableBytes)) {
		t.Fatalf("portable export result = %#v; encrypted size=%d", portable, len(portableBytes))
	}
	backupPath, err := manager.Create(context.Background(), appID, backupRoot)
	if err != nil {
		t.Fatalf("create encrypted backup from actual candidate volumes: %v", err)
	}
	if _, err := VerifyWithIdentity(backupPath, identityPath); err != nil {
		t.Fatalf("verify encrypted candidate backup: %v", err)
	}
	for index := range markers {
		markers[index].data += "-changed"
		if err := os.WriteFile(markers[index].path, []byte(markers[index].data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := manager.Restore(context.Background(), backupPath, appID); err != nil {
		t.Fatalf("restore encrypted backup to actual candidate volumes: %v", err)
	}
	for _, marker := range []struct{ path, want string }{
		{filepath.Join(volumeData, "Sync", "backup-marker"), "shared-home-files-before"},
		{filepath.Join(stateData, "backup-marker"), "quantum-state-before"},
	} {
		data, err := os.ReadFile(marker.path)
		if err != nil || string(data) != marker.want {
			t.Fatalf("restored candidate marker %s = %q, error = %v", filepath.Base(marker.path), data, err)
		}
	}
	// Exercise the separate declared-subtree importer against the real managed
	// Docker volume after removing only its exact, signed export target.
	if err := os.RemoveAll(filepath.Join(volumeData, "Sync")); err != nil {
		t.Fatalf("clear disposable exported subtree: %v", err)
	}
	if err := os.Mkdir(filepath.Join(volumeData, "Sync"), 0o700); err != nil {
		t.Fatalf("recreate empty declared import target: %v", err)
	}
	cliStateDir, err := os.MkdirTemp("/root", "homeos-portable-import-cli-state-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(cliStateDir) })
	cliDatabasePath := filepath.Join(cliStateDir, "homeos.db")
	database, err := store.Open(context.Background(), cliDatabasePath)
	if err != nil {
		t.Fatalf("create disposable CLI metadata database: %v", err)
	}
	if _, err := database.Install(context.Background(), appManifest); err != nil {
		_ = database.Close()
		t.Fatalf("install disposable app metadata for packaged CLI: %v", err)
	}
	if err := database.SetAppState(context.Background(), appID, "stopped", "disposable import recovery test"); err != nil {
		_ = database.Close()
		t.Fatalf("mark disposable app stopped in CLI metadata: %v", err)
	}
	seededApp, err := database.GetApp(context.Background(), appID)
	if err != nil || seededApp.State != "stopped" || seededApp.Digest != digest {
		_ = database.Close()
		t.Fatalf("disposable CLI metadata app = id:%q state:%q digest:%q, error=%v", seededApp.ID, seededApp.State, seededApp.Digest, err)
	}
	if err := database.Close(); err != nil {
		t.Fatalf("close disposable CLI metadata database: %v", err)
	}
	if err := unix.Chmod(cliStateDir, 0o2750); err != nil {
		t.Fatal(err)
	}
	var cliStateStat unix.Stat_t
	if err := unix.Stat(cliStateDir, &cliStateStat); err != nil || cliStateStat.Mode&0o7777 != 0o2750 {
		t.Fatalf("disposable CLI state directory mode=%#o, error=%v", cliStateStat.Mode&0o7777, err)
	}
	for _, path := range []string{cliDatabasePath, cliDatabasePath + "-wal", cliDatabasePath + "-shm"} {
		if _, err := os.Lstat(path); err == nil {
			if err := os.Chmod(path, 0o640); err != nil {
				t.Fatalf("protect disposable CLI database file %s: %v", filepath.Base(path), err)
			}
		} else if !os.IsNotExist(err) {
			t.Fatalf("inspect disposable CLI database file %s: %v", filepath.Base(path), err)
		}
	}
	snapshotDir, err := os.MkdirTemp("/run", "homeos-portable-import-cli-db-check-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(snapshotDir) })
	snapshotPath := filepath.Join(snapshotDir, "metadata.db")
	snapshotCommand := exec.Command(databaseBackupCommand, "--database", cliDatabasePath, "--output", snapshotPath)
	if output, err := snapshotCommand.CombinedOutput(); err != nil {
		t.Fatalf("packaged database helper could not snapshot disposable CLI metadata: %v: %s", err, output)
	}
	snapshotStore, err := store.Open(context.Background(), snapshotPath)
	if err != nil {
		t.Fatalf("open disposable CLI metadata snapshot: %v", err)
	}
	snapshotApp, err := snapshotStore.GetApp(context.Background(), appID)
	closeSnapshotErr := snapshotStore.Close()
	if err != nil || closeSnapshotErr != nil || snapshotApp.State != "stopped" || snapshotApp.Digest != digest {
		t.Fatalf("packaged database snapshot app = state:%q digest:%q, read error=%v close error=%v", snapshotApp.State, snapshotApp.Digest, err, closeSnapshotErr)
	}
	cliEnv := make([]string, 0, len(os.Environ())+5)
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		switch key {
		case "DOCKER_HOST", "HOMEOS_STATE_DIR", "HOMEOS_DATABASE_PATH", "HOMEOS_PROJECT_ROOT", "HOMEOS_COMPOSE_BINARY", "HOMEOS_APP_SECRET_ROOT",
			"HOMEOS_TEST_EGRESS_SOCKET", "HOMEOS_TEST_HOMEOS_APP_BACKUP_BINARY", "HOMEOS_TEST_HOMEOS_DB_BACKUP_BINARY":
			continue
		}
		cliEnv = append(cliEnv, entry)
	}
	cliEnv = append(cliEnv,
		"HOMEOS_STATE_DIR="+cliStateDir,
		"HOMEOS_DATABASE_PATH="+cliDatabasePath,
		"HOMEOS_PROJECT_ROOT="+projectRoot,
		"HOMEOS_COMPOSE_BINARY=/usr/bin/docker",
		"HOMEOS_APP_SECRET_ROOT="+filepath.Join(cliStateDir, "secrets"),
	)
	if os.Getenv("HOMEOS_TEST_HOMEOS_APP_BACKUP_BINARY") != "" {
		egressSocketPath := startDisposableAppEgressSocket(t)
		cliEnv = append(cliEnv, "HOMEOS_TEST_EGRESS_SOCKET="+egressSocketPath)
	}
	runPackagedImportRecovery := func(crashAt string) {
		t.Helper()
		command := exec.Command(packagedBackupCommand, "--recover-import")
		command.Env = cliEnv
		output, commandErr := command.CombinedOutput()
		if commandErr != nil || !strings.Contains(string(output), "Interrupted portable app-data import transactions recovered.") {
			t.Fatalf("packaged --recover-import after %s returned %v: %s", crashAt, commandErr, output)
		}
	}
	runCrashChild := func(crashAt string, expectedExit int) {
		t.Helper()
		child := exec.Command(os.Args[0], "-test.run=^TestPortableImportCrashChild$")
		child.Env = append(os.Environ(),
			"HOMEOS_IMPORT_CRASH_CHILD=1",
			"HOMEOS_IMPORT_CRASH_AT="+crashAt,
			"HOMEOS_IMPORT_CRASH_APP_ID="+appID,
			"HOMEOS_IMPORT_CRASH_APP_DIGEST="+digest,
			"HOMEOS_IMPORT_CRASH_MANIFEST="+manifestPath,
			"HOMEOS_IMPORT_CRASH_IDENTITY="+identityPath,
			"HOMEOS_IMPORT_CRASH_ARCHIVE="+portablePath,
			"HOMEOS_IMPORT_CRASH_PROJECT_ROOT="+projectRoot,
			"HOMEOS_IMPORT_CRASH_TARGET_PARENT="+filepath.Dir(filepath.Join(volumeData, "Sync")),
		)
		childOutput, childErr := child.CombinedOutput()
		var childExit *exec.ExitError
		if !errors.As(childErr, &childExit) || childExit.ExitCode() != expectedExit {
			t.Fatalf("portable import child exit=%v, expected injected code %d; output=%s", childErr, expectedExit, childOutput)
		}
	}
	recoverCrashChild := func(crashAt string, expectedExit int, keepImport bool) {
		t.Helper()
		runCrashChild(crashAt, expectedExit)
		runPackagedImportRecovery(crashAt)
		if keepImport {
			if data, err := os.ReadFile(filepath.Join(volumeData, "Sync", "backup-marker")); err != nil || string(data) != "shared-home-files-before" {
				t.Fatalf("recovered committed import marker=%q error=%v", data, err)
			}
		} else if entries, err := os.ReadDir(filepath.Join(volumeData, "Sync")); err != nil || len(entries) != 0 {
			t.Fatalf("recovered uncommitted import target entries=%v error=%v", entries, err)
		}
	}
	for _, crash := range []struct {
		point string
		code  int
	}{{"staging", 71}, {"partial-extraction", 79}, {"post-extraction", 80}, {"ready", 72}, {"swapping", 75}, {"exchange", 73}, {"target-sync", 77}, {"transaction-sync", 78}} {
		recoverCrashChild(crash.point, crash.code, false)
	}
	recoverCrashChild("committed", 74, true)
	if data, err := os.ReadFile(filepath.Join(volumeData, "Sync", "backup-marker")); err != nil || string(data) != "shared-home-files-before" {
		t.Fatalf("portable import marker=%q err=%v", data, err)
	}
	if data, err := os.ReadFile(filepath.Join(volumeData, "private-config-marker")); err != nil || string(data) != "must-not-be-exported" {
		t.Fatalf("portable import changed sibling config marker=%q err=%v", data, err)
	}
	if err := os.RemoveAll(filepath.Join(volumeData, "Sync")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(volumeData, "Sync"), 0o700); err != nil {
		t.Fatal(err)
	}
	recoverCrashChild("payload-cleanup", 76, true)
	// Exercise committed-import recovery through the real Docker volume tree.
	// This fixture models a crash after the durable commit and before cleanup.
	var importedTarget, emptyTarget unix.Stat_t
	if err := unix.Lstat(filepath.Join(volumeData, "Sync"), &importedTarget); err != nil {
		t.Fatal(err)
	}
	recoveryID, err := randomToken(16)
	if err != nil {
		t.Fatal(err)
	}
	transactionName := portableImportTransactionPrefix + recoveryID
	transactionPath := filepath.Join(dockerRoot, "volumes", transactionName)
	if err := os.Mkdir(transactionPath, 0o700); err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(transactionPath)
	oldTargetPath := filepath.Join(transactionPath, "payload")
	if err := os.Mkdir(oldTargetPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := unix.Lstat(oldTargetPath, &emptyTarget); err != nil {
		t.Fatal(err)
	}
	recoveryJournal := portableImportJournal{
		SchemaVersion: 1, ID: recoveryID, AppID: appID, AppDigest: digest, ExportName: "media",
		VolumeName: volumeNames[0], DataName: "data", Subpath: "Sync", State: "committed", CreatedAt: time.Now().UTC(),
		TargetDevice: uint64(emptyTarget.Dev), TargetInode: emptyTarget.Ino, TargetUID: int(emptyTarget.Uid), TargetGID: int(emptyTarget.Gid),
		TargetMode: emptyTarget.Mode & 0o777, PayloadDevice: uint64(importedTarget.Dev), PayloadInode: importedTarget.Ino,
	}
	transactionFD, err := unix.Open(transactionPath, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := writePortableImportJournal(transactionFD, recoveryJournal); err != nil {
		_ = unix.Close(transactionFD)
		t.Fatal(err)
	}
	if err := unix.Close(transactionFD); err != nil {
		t.Fatal(err)
	}
	runPackagedImportRecovery("committed-layout")
	if _, err := os.Lstat(transactionPath); !os.IsNotExist(err) {
		t.Fatalf("committed recovery transaction remains: %v", err)
	}
	if data, err := os.ReadFile(filepath.Join(volumeData, "Sync", "backup-marker")); err != nil || string(data) != "shared-home-files-before" {
		t.Fatalf("committed recovery changed imported marker=%q error=%v", data, err)
	}
	containerStates, err := dockerRestoreCommand("ps", "--all", "--filter", "label=com.docker.compose.project="+appID, "--format", "{{.State}}")
	if err != nil || strings.TrimSpace(string(containerStates)) == "" || strings.Contains(string(containerStates), "running") {
		t.Fatalf("backup/restore changed the stopped candidate state: states=%q err=%v", containerStates, err)
	}
}

func disposableHelperBinary(t *testing.T, environmentName, installedPath string) string {
	t.Helper()

	path := os.Getenv(environmentName)
	if path == "" {
		path = installedPath
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		t.Fatalf("disposable helper path from %s must be absolute and normalized", environmentName)
	}
	info, err := os.Lstat(path)
	if err != nil {
		if os.Getenv(environmentName) == "" {
			t.Skipf("packaged helper %s is unavailable: %v", path, err)
		}
		t.Fatalf("test helper from %s is unavailable: %v", environmentName, err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		t.Fatalf("disposable helper %s must be a regular executable file", path)
	}
	return path
}

type disposableAppEgressRulesetApplier struct{}

func (disposableAppEgressRulesetApplier) Apply(context.Context, []byte) error {
	return nil
}

func startDisposableAppEgressSocket(t *testing.T) string {
	t.Helper()

	root := t.TempDir()
	runDirectory := filepath.Join(root, "run")
	if err := os.Mkdir(runDirectory, 0o750); err != nil {
		t.Fatalf("create disposable app-egress socket directory: %v", err)
	}
	if err := os.Chmod(runDirectory, 0o750); err != nil {
		t.Fatalf("set disposable app-egress socket directory mode: %v", err)
	}
	stateDirectory := filepath.Join(root, "state")
	if err := os.Mkdir(stateDirectory, 0o700); err != nil {
		t.Fatalf("create disposable app-egress registry directory: %v", err)
	}
	if err := os.Chmod(stateDirectory, 0o700); err != nil {
		t.Fatalf("set disposable app-egress registry directory mode: %v", err)
	}
	manager := &appegress.Manager{
		RegistryPath: filepath.Join(stateDirectory, "registry.json"),
		Applier:      disposableAppEgressRulesetApplier{},
		HostRoutes:   appegress.HostRoutePrefixes,
		DockerPools: func() ([]netip.Prefix, error) {
			return appegress.DockerConfigPrefixes("/etc/docker/daemon.json")
		},
	}
	if err := manager.Start(context.Background()); err != nil {
		t.Fatalf("initialize disposable app-egress registry: %v", err)
	}

	socketPath := filepath.Join(runDirectory, "control.sock")
	server := &appegress.SocketServer{Path: socketPath, GroupID: 0, Manager: manager}
	serverContext, cancelServer := context.WithCancel(context.Background())
	serverFinished := make(chan error, 1)
	go func() { serverFinished <- server.Serve(serverContext) }()
	t.Cleanup(func() {
		cancelServer()
		select {
		case err := <-serverFinished:
			if err != nil {
				t.Errorf("stop disposable app-egress socket server: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Error("disposable app-egress socket server did not stop")
		}
	})

	deadline := time.Now().Add(3 * time.Second)
	for {
		info, err := os.Lstat(socketPath)
		if err == nil {
			if info.Mode()&os.ModeSocket == 0 {
				t.Fatalf("disposable app-egress endpoint is not a Unix socket: %s", socketPath)
			}
			return socketPath
		}
		if !os.IsNotExist(err) {
			t.Fatalf("inspect disposable app-egress socket: %v", err)
		}
		select {
		case serverErr := <-serverFinished:
			t.Fatalf("disposable app-egress socket server exited before listening: %v", serverErr)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("disposable app-egress socket did not appear: %s", socketPath)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestPortableImportCrashChild(t *testing.T) {
	if os.Getenv("HOMEOS_IMPORT_CRASH_CHILD") != "1" {
		return
	}
	appID := os.Getenv("HOMEOS_IMPORT_CRASH_APP_ID")
	manifestBytes, err := os.ReadFile(os.Getenv("HOMEOS_IMPORT_CRASH_MANIFEST"))
	if err != nil {
		t.Fatal(err)
	}
	appManifest, err := manifest.Parse(manifestBytes)
	if err != nil {
		t.Fatal(err)
	}
	manager := Manager{
		Apps:     appReader{app: store.App{ID: appID, State: "stopped", Version: appManifest.Version, Digest: os.Getenv("HOMEOS_IMPORT_CRASH_APP_DIGEST"), Manifest: manifestBytes}},
		Executor: compose.ExecRunner{}, ComposeBin: "/usr/bin/docker", ProjectRoot: os.Getenv("HOMEOS_IMPORT_CRASH_PROJECT_ROOT"),
		IdentityFile: os.Getenv("HOMEOS_IMPORT_CRASH_IDENTITY"),
	}
	crashAt := os.Getenv("HOMEOS_IMPORT_CRASH_AT")
	manager.importOps.writeJournal = func(transactionFD int, journal portableImportJournal) error {
		if err := writePortableImportJournal(transactionFD, journal); err != nil {
			return err
		}
		switch {
		case crashAt == "staging" && journal.State == "staging":
			os.Exit(71)
		case crashAt == "ready" && journal.State == "ready":
			os.Exit(72)
		case crashAt == "swapping" && journal.State == "swapping":
			os.Exit(75)
		case crashAt == "committed" && journal.State == "committed":
			os.Exit(74)
		}
		return nil
	}
	if crashAt == "partial-extraction" {
		manager.importOps.extractArchive = func(_ int, rootFD int, _ volumearchive.RootMetadata, _ volumearchive.Limits) (volumearchive.Report, error) {
			fileFD, err := unix.Openat(rootFD, "partial.txt", unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := unix.Write(fileFD, []byte("partially extracted content")); err != nil {
				_ = unix.Close(fileFD)
				t.Fatal(err)
			}
			if err := unix.Close(fileFD); err != nil {
				t.Fatal(err)
			}
			os.Exit(79)
			return volumearchive.Report{}, nil
		}
	}
	if crashAt == "post-extraction" {
		manager.importOps.extractArchive = func(archiveFD, rootFD int, metadata volumearchive.RootMetadata, limits volumearchive.Limits) (volumearchive.Report, error) {
			report, err := volumearchive.Extract(archiveFD, rootFD, metadata, limits)
			if err == nil {
				os.Exit(80)
			}
			return report, err
		}
	}
	manager.importOps.renameAt = func(oldDirFD int, oldName string, newDirFD int, newName string, flags uint) error {
		if err := unix.Renameat2(oldDirFD, oldName, newDirFD, newName, flags); err != nil {
			return err
		}
		if os.Getenv("HOMEOS_IMPORT_CRASH_AT") == "exchange" {
			os.Exit(73)
		}
		return nil
	}
	syncCount := 0
	manager.importOps.syncDirectory = func(directoryFD int) error {
		if err := unix.Fsync(directoryFD); err != nil {
			return err
		}
		syncCount++
		if crashAt == "transaction-sync" && syncCount == 5 {
			os.Exit(78)
		}
		if crashAt == "target-sync" {
			var directoryStat, targetParentStat unix.Stat_t
			if err := unix.Fstat(directoryFD, &directoryStat); err != nil {
				return err
			}
			if err := unix.Stat(os.Getenv("HOMEOS_IMPORT_CRASH_TARGET_PARENT"), &targetParentStat); err != nil {
				return err
			}
			if directoryStat.Dev == targetParentStat.Dev && directoryStat.Ino == targetParentStat.Ino {
				os.Exit(77)
			}
		}
		return nil
	}
	manager.importOps.removeTree = func(parentFD int, name string, device, inode uint64) error {
		if err := removeTreeAtExpected(parentFD, name, device, inode); err != nil {
			return err
		}
		if crashAt == "payload-cleanup" && name == "payload" {
			os.Exit(76)
		}
		return nil
	}
	if _, err := manager.Import(context.Background(), appID, "media", os.Getenv("HOMEOS_IMPORT_CRASH_ARCHIVE")); err != nil {
		t.Fatalf("child import failed before injected process exit: %v", err)
	}
	t.Fatal("child import returned without the injected process exit")
}
