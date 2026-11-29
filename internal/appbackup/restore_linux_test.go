//go:build linux

package appbackup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"golang.org/x/sys/unix"

	"homeos/internal/manifest"
	"homeos/internal/runtime/compose"
	"homeos/internal/volumearchive"
)

func TestManagerRestoreDisposableDockerVolume(t *testing.T) {
	if os.Getenv("HOMEOS_TEST_DOCKER_RESTORE") != "1" {
		t.Skip("set HOMEOS_TEST_DOCKER_RESTORE=1 to exercise a disposable local Docker volume")
	}
	if os.Geteuid() != 0 {
		t.Skip("disposable Docker volume qualification requires root")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skipf("Docker CLI is unavailable: %v", err)
	}
	if output, err := exec.Command("docker", "info", "--format", "{{.ServerVersion}}").CombinedOutput(); err != nil {
		t.Skipf("local Docker engine is unavailable: %v: %s", err, output)
	}
	identifier, err := randomToken(6)
	if err != nil {
		t.Fatal(err)
	}
	appID := "restoretest" + identifier
	_, stored := backupApp(t, "stopped")
	rawManifest := strings.Replace(string(stored.Manifest), `"appId":"demo"`, `"appId":"`+appID+`"`, 1)
	rawManifest = strings.Replace(rawManifest, "ghcr.io/example/demo@sha256:"+strings.Repeat("a", 64),
		"busybox@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662", 1)
	rawManifest = strings.Replace(rawManifest, `"storage":[`, `"command":["sh","-c","sleep 600"],"storage":[`, 1)
	rawManifest = strings.Replace(rawManifest, `"storage":[{"name":"config","containerPath":"/config"}]`, `"storage":[{"name":"config","containerPath":"/config"},{"name":"data","containerPath":"/data"}]`, 1)
	appManifest, err := manifest.Parse([]byte(rawManifest))
	if err != nil {
		t.Fatal(err)
	}
	appDigest, err := appManifest.Digest()
	if err != nil {
		t.Fatal(err)
	}
	stored.ID, stored.Version, stored.Digest, stored.Manifest = appID, appManifest.Version, appDigest, []byte(rawManifest)
	volumeName := "homeos_" + appID + "_config"
	dataVolumeName := "homeos_" + appID + "_data"
	if _, err := dockerRestoreCommand("volume", "inspect", volumeName); err == nil {
		t.Fatalf("random disposable volume name already exists: %s", volumeName)
	}
	if _, err := dockerRestoreCommand("volume", "inspect", dataVolumeName); err == nil {
		t.Fatalf("random disposable volume name already exists: %s", dataVolumeName)
	}
	workRoot, err := os.MkdirTemp("/root", "homeos-disposable-docker-restore-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(workRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(workRoot) })
	dockerRootBytes, err := dockerRestoreCommand("info", "--format", "{{.DockerRootDir}}")
	if err != nil {
		t.Fatal(err)
	}
	dockerRoot := strings.TrimSpace(string(dockerRootBytes))
	volumeData := filepath.Join(dockerRoot, "volumes", volumeName, "_data")
	dataVolumeData := filepath.Join(dockerRoot, "volumes", dataVolumeName, "_data")
	runner := compose.Runner{Binary: "/usr/bin/docker", ProjectRoot: filepath.Join(workRoot, "projects"), Executor: compose.ExecRunner{}}
	if _, err := runner.Up(context.Background(), appManifest); err != nil {
		t.Fatalf("start disposable HomeOS Compose project: %v", err)
	}
	if _, err := runner.Stop(context.Background(), appManifest); err != nil {
		t.Fatalf("stop disposable HomeOS Compose project: %v", err)
	}
	t.Cleanup(func() {
		_, _ = runner.Remove(context.Background(), appManifest)
		_, _ = dockerRestoreCommand("volume", "rm", "--force", volumeName)
		_, _ = dockerRestoreCommand("volume", "rm", "--force", dataVolumeName)
	})
	if err := os.WriteFile(filepath.Join(volumeData, "restore-marker"), []byte("original-config"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataVolumeData, "restore-marker"), []byte("original-data"), 0o600); err != nil {
		t.Fatal(err)
	}
	backupOutput, err := os.MkdirTemp("/dev/shm", "homeos-disposable-docker-backup-")
	if err != nil {
		t.Skipf("separate backup filesystem is unavailable: %v", err)
	}
	if err := os.Chmod(backupOutput, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(backupOutput) })
	manager := Manager{Apps: appReader{app: stored}, Executor: compose.ExecRunner{}, ComposeBin: "/usr/bin/docker",
		ProjectRoot: filepath.Join(workRoot, "projects"), Plaintext: true}
	backupPath, err := manager.Create(context.Background(), appID, backupOutput)
	if err != nil {
		t.Fatalf("create disposable Docker volume backup: %v", err)
	}
	if err := os.WriteFile(filepath.Join(volumeData, "restore-marker"), []byte("changed"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataVolumeData, "restore-marker"), []byte("changed"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := manager.Restore(context.Background(), backupPath, appID); err != nil {
		t.Fatalf("restore through real Docker preflight and Linux volume transaction: %v", err)
	}
	containerStates, err := dockerRestoreCommand("ps", "--all", "--filter", "label=com.docker.compose.project="+appID, "--format", "{{.State}}")
	if err != nil || strings.TrimSpace(string(containerStates)) != "exited" {
		t.Fatalf("restore changed or failed to preserve the stopped container state: states=%q err=%v", containerStates, err)
	}
	if data, err := os.ReadFile(filepath.Join(volumeData, "restore-marker")); err != nil || string(data) != "original-config" {
		t.Fatalf("restored config volume marker = %q, error = %v", data, err)
	}
	if data, err := os.ReadFile(filepath.Join(dataVolumeData, "restore-marker")); err != nil || string(data) != "original-data" {
		t.Fatalf("restored data volume marker = %q, error = %v", data, err)
	}
	volumeEntries, err := os.ReadDir(filepath.Join(dockerRoot, "volumes"))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range volumeEntries {
		if strings.HasPrefix(entry.Name(), ".homeos-apprestore-") {
			t.Fatalf("restore left transaction artifact %q", entry.Name())
		}
	}
}

func dockerRestoreCommand(args ...string) ([]byte, error) {
	output, err := exec.Command("docker", args...).CombinedOutput()
	if err != nil {
		return output, errors.Join(err, errors.New(strings.TrimSpace(string(output))))
	}
	return output, nil
}

func TestRollbackRestoreRecoversBothRenameCrashWindows(t *testing.T) {
	for _, crashPoint := range []string{"old-moved", "new-published"} {
		t.Run(crashPoint, func(t *testing.T) {
			volumesFD, transactionFD, parentFD, transactionName, journal, targets := makeRestoreFixture(t, crashPoint == "new-published")
			defer unix.Close(parentFD)
			defer unix.Close(transactionFD)
			defer unix.Close(volumesFD)

			if err := rollbackRestore(transactionFD, volumesFD, transactionName, &journal, targets); err != nil {
				t.Fatalf("rollback: %v", err)
			}
			markerPath := filepath.Join(fixtureVolumesPath(t, volumesFD), "homeos_test_data", "_data", "original")
			if data, err := os.ReadFile(markerPath); err != nil || string(data) != "original" {
				t.Fatalf("original data was not restored: data=%q err=%v", data, err)
			}
			if _, err := os.Stat(filepath.Join(fixtureVolumesPath(t, volumesFD), transactionName)); !os.IsNotExist(err) {
				t.Fatalf("transaction directory was not removed: %v", err)
			}
		})
	}
}

func TestRollbackRestoreProcessExitAfterOriginalRenameCanBeRecovered(t *testing.T) {
	volumesFD, transactionFD, parentFD, transactionName, journal, targets := makeRestoreFixture(t, false)
	defer unix.Close(parentFD)
	defer unix.Close(transactionFD)
	defer unix.Close(volumesFD)
	childFiles := make([]*os.File, 0, 3)
	for _, fd := range []int{volumesFD, transactionFD, parentFD} {
		duplicate, err := unix.Dup(fd)
		if err != nil {
			t.Fatal(err)
		}
		childFiles = append(childFiles, os.NewFile(uintptr(duplicate), "restore-crash-fd"))
	}
	defer func() {
		for _, file := range childFiles {
			_ = file.Close()
		}
	}()
	command := exec.Command(os.Args[0], "-test.run=^TestRollbackRestoreCrashChildProcess$")
	command.Env = append(os.Environ(), "HOMEOS_RESTORE_CRASH_TRANSACTION="+transactionName)
	command.ExtraFiles = childFiles
	output, childErr := command.CombinedOutput()
	var exitErr *exec.ExitError
	if !errors.As(childErr, &exitErr) || exitErr.ExitCode() != 81 {
		t.Fatalf("restore rollback crash child exit = %v, output=%s", childErr, output)
	}
	originalPath := filepath.Join(fixtureVolumesPath(t, volumesFD), "homeos_test_data", "_data", "original")
	if contents, err := os.ReadFile(originalPath); err != nil || string(contents) != "original" {
		t.Fatalf("original tree after post-rename process exit = %q, %v", contents, err)
	}
	if err := rollbackRestore(transactionFD, volumesFD, transactionName, &journal, targets); err != nil {
		t.Fatalf("resume rollback after process exit: %v", err)
	}
	if _, err := os.Stat(filepath.Join(fixtureVolumesPath(t, volumesFD), transactionName)); !os.IsNotExist(err) {
		t.Fatalf("recovered restore transaction remains: %v", err)
	}
}

func TestManagerRestoreProcessExitAfterFirstVolumePublicationCanBeRecovered(t *testing.T) {
	boundaries := []struct {
		name  string
		syncs int
	}{
		{name: "first original rename", syncs: 1},
		{name: "first staged publication", syncs: 2},
		{name: "second original rename", syncs: 3},
		{name: "second staged publication", syncs: 4},
	}
	for _, boundary := range boundaries {
		t.Run(boundary.name, func(t *testing.T) {
			manager, backupPath, volumesRoot, original := newEndToEndMultiVolumeRestore(t)
			command := exec.Command(os.Args[0], "-test.run=^TestManagerRestoreCrashChildProcess$")
			command.Env = append(os.Environ(),
				"HOMEOS_MANAGER_RESTORE_CRASH_BACKUP="+backupPath,
				"HOMEOS_MANAGER_RESTORE_CRASH_DOCKER_ROOT="+filepath.Dir(volumesRoot),
				"HOMEOS_MANAGER_RESTORE_CRASH_SYNC_BOUNDARY="+strconv.Itoa(boundary.syncs),
			)
			output, childErr := command.CombinedOutput()
			var exitErr *exec.ExitError
			if !errors.As(childErr, &exitErr) || exitErr.ExitCode() != 82 {
				t.Fatalf("manager restore crash child exit = %v, output=%s", childErr, output)
			}
			assertRestoreTransactionPresent(t, volumesRoot)
			if err := manager.RecoverRestores(context.Background()); err != nil {
				t.Fatalf("recover manager restore after process exit: %v", err)
			}
			for _, volume := range original {
				dataPath := filepath.Join(volumesRoot, "homeos_demo_"+volume.name, "_data")
				var stat unix.Stat_t
				if err := unix.Stat(dataPath, &stat); err != nil || uint64(stat.Dev) != volume.dev || stat.Ino != volume.ino {
					t.Fatalf("%s original tree after recovery has identity %d:%d (expected %d:%d), err=%v", volume.name, stat.Dev, stat.Ino, volume.dev, volume.ino, err)
				}
				data, err := os.ReadFile(filepath.Join(dataPath, "marker"))
				if err != nil || string(data) != volume.name+"-after" {
					t.Fatalf("%s original marker after recovery = %q, err=%v", volume.name, data, err)
				}
			}
			assertNoRestoreTransaction(t, volumesRoot)
		})
	}
}

func TestManagerRestoreCrashChildProcess(t *testing.T) {
	backupPath := os.Getenv("HOMEOS_MANAGER_RESTORE_CRASH_BACKUP")
	dockerRoot := os.Getenv("HOMEOS_MANAGER_RESTORE_CRASH_DOCKER_ROOT")
	if backupPath == "" || dockerRoot == "" {
		return
	}
	crashSyncBoundary, err := strconv.Atoi(os.Getenv("HOMEOS_MANAGER_RESTORE_CRASH_SYNC_BOUNDARY"))
	if err != nil || crashSyncBoundary < 1 || crashSyncBoundary > 4 {
		t.Fatalf("invalid manager restore crash sync boundary %q", os.Getenv("HOMEOS_MANAGER_RESTORE_CRASH_SYNC_BOUNDARY"))
	}
	_, app := backupAppWithTwoVolumes(t, "stopped")
	manager := testManager(t, app, &fakeExecutor{dockerRoot: dockerRoot}, &fakeOutputFilesystem{available: 2 << 30})
	syncs := 0
	manager.restoreOps = restoreFilesystemOperations{syncParents: func(int, int) error {
		syncs++
		if syncs == crashSyncBoundary {
			os.Exit(82)
		}
		return nil
	}}
	if err := manager.Restore(context.Background(), backupPath, "demo"); err != nil {
		t.Fatalf("child manager restore before injected process exit: %v", err)
	}
	t.Fatal("child manager restore returned before injected process exit")
}

func TestRollbackRestoreCrashChildProcess(t *testing.T) {
	transactionName := os.Getenv("HOMEOS_RESTORE_CRASH_TRANSACTION")
	if transactionName == "" {
		return
	}
	const volumesFD, transactionFD, parentFD = 3, 4, 5
	journal, err := readRestoreJournal(transactionFD, transactionName)
	if err != nil {
		t.Fatalf("read child rollback journal: %v", err)
	}
	volume := journal.Volumes[0]
	target := restoreTarget{journal: volume, parent: parentFD, oldStat: unix.Stat_t{Dev: volume.OldDevice, Ino: volume.OldInode}}
	operations := restoreFilesystemOperations{syncParents: func(int, int) error {
		os.Exit(81)
		return nil
	}}
	if err := rollbackRestore(transactionFD, volumesFD, transactionName, &journal, []restoreTarget{target}, operations); err != nil {
		t.Fatalf("child rollback before simulated process exit: %v", err)
	}
	t.Fatal("child rollback returned instead of exiting after original rename")
}

func TestRollbackRestoreBeforeFirstRenamePreservesOriginalAndRemovesStage(t *testing.T) {
	volumesFD, transactionFD, parentFD, transactionName, journal, targets := makeRestoreFixture(t, false)
	defer unix.Close(parentFD)
	defer unix.Close(transactionFD)
	defer unix.Close(volumesFD)

	journal.State = "staging"
	journal.Volumes[0].Phase = "staged"
	if err := writeRestoreJournal(transactionFD, journal); err != nil {
		t.Fatal(err)
	}
	if err := rollbackRestore(transactionFD, volumesFD, transactionName, &journal, targets); err != nil {
		t.Fatalf("rollback before first volume rename: %v", err)
	}
	original := filepath.Join(fixtureVolumesPath(t, volumesFD), "homeos_test_data", "_data", "original")
	if data, err := os.ReadFile(original); err != nil || string(data) != "original" {
		t.Fatalf("original volume changed before first rename: data=%q err=%v", data, err)
	}
	if _, err := os.Stat(filepath.Join(fixtureVolumesPath(t, volumesFD), "homeos_test_data", "_data", "new")); !os.IsNotExist(err) {
		t.Fatalf("staged data was not removed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(fixtureVolumesPath(t, volumesFD), transactionName)); !os.IsNotExist(err) {
		t.Fatalf("pre-swap transaction was not removed: %v", err)
	}
}

func TestRecoverInterruptedEncryptedStagingRemovesPrivateArchiveAndStage(t *testing.T) {
	volumesFD, transactionFD, parentFD, transactionName, journal, targets := makeRestoreFixture(t, false)
	defer unix.Close(parentFD)
	defer unix.Close(transactionFD)
	defer unix.Close(volumesFD)

	journal.State = "staging"
	journal.Volumes[0].Archive = "volume-000.tar.age"
	journal.Volumes[0].Phase = "staging"
	archiveName := restoreArchiveCopyName(journal.Volumes[0].DataName)
	archiveFD, err := unix.Openat(transactionFD, archiveName, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := unix.Write(archiveFD, []byte("decrypted temporary archive")); err != nil {
		unix.Close(archiveFD)
		t.Fatal(err)
	}
	if err := unix.Fsync(archiveFD); err != nil {
		unix.Close(archiveFD)
		t.Fatal(err)
	}
	if err := unix.Close(archiveFD); err != nil {
		t.Fatal(err)
	}
	if err := writeRestoreJournal(transactionFD, journal); err != nil {
		t.Fatal(err)
	}
	if err := rollbackRestore(transactionFD, volumesFD, transactionName, &journal, targets); err != nil {
		t.Fatalf("recover encrypted staging transaction: %v", err)
	}
	original := filepath.Join(fixtureVolumesPath(t, volumesFD), "homeos_test_data", "_data", "original")
	if data, err := os.ReadFile(original); err != nil || string(data) != "original" {
		t.Fatalf("encrypted staging recovery changed original volume: %q, %v", data, err)
	}
	if _, err := os.Stat(filepath.Join(fixtureVolumesPath(t, volumesFD), transactionName)); !os.IsNotExist(err) {
		t.Fatalf("recovered encrypted staging transaction remains: %v", err)
	}
}

func TestInterruptedJournalTemporaryIsDiscardedWithoutChangingDurableJournal(t *testing.T) {
	volumesFD, transactionFD, parentFD, transactionName, journal, targets := makeRestoreFixture(t, false)
	defer unix.Close(parentFD)
	defer unix.Close(transactionFD)
	defer unix.Close(volumesFD)

	if err := unix.Symlinkat("journal.json", transactionFD, "journal.next"); err != nil {
		t.Fatal(err)
	}
	if err := removeJournalTempIfPresent(transactionFD); err == nil {
		t.Fatal("journal cleanup accepted a symlinked temporary path")
	}
	var temporaryStat unix.Stat_t
	if err := unix.Fstatat(transactionFD, "journal.next", &temporaryStat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		t.Fatalf("unsafe temporary path was not preserved: %v", err)
	}
	if err := unix.Unlinkat(transactionFD, "journal.next", 0); err != nil {
		t.Fatal(err)
	}

	partial := []byte(`{"schemaVersion":1,"state":"swapp`)
	if err := writePrivateFixtureFile(transactionFD, "journal.next", partial); err != nil {
		t.Fatal(err)
	}
	if err := removeJournalTempIfPresent(transactionFD); err != nil {
		t.Fatalf("discard interrupted journal temporary: %v", err)
	}
	durable, err := readRestoreJournal(transactionFD, transactionName)
	if err != nil {
		t.Fatalf("read durable journal after interrupted temporary write: %v", err)
	}
	if durable.State != journal.State || durable.Volumes[0].Phase != journal.Volumes[0].Phase {
		t.Fatalf("interrupted temporary changed the durable journal: got %#v want %#v", durable, journal)
	}
	if err := rollbackRestore(transactionFD, volumesFD, transactionName, &durable, targets); err != nil {
		t.Fatalf("recover from interrupted journal write before first rename: %v", err)
	}
	original := filepath.Join(fixtureVolumesPath(t, volumesFD), "homeos_test_data", "_data", "original")
	if data, err := os.ReadFile(original); err != nil || string(data) != "original" {
		t.Fatalf("interrupted journal write changed original data: data=%q err=%v", data, err)
	}
}

func TestWriteRestoreJournalFailureBoundariesKeepRecognizableState(t *testing.T) {
	cases := []struct {
		name          string
		operations    restoreJournalOperations
		wantState     string
		wantTempAfter bool
	}{
		{
			name: "short write",
			operations: restoreJournalOperations{writeFile: func(file *os.File, data []byte) (int, error) {
				return file.Write(data[:len(data)/2])
			}},
			wantState: "swapping",
		},
		{
			name: "file sync failure",
			operations: restoreJournalOperations{syncFile: func(file *os.File) error {
				if err := file.Sync(); err != nil {
					return err
				}
				return unix.EIO
			}},
			wantState: "swapping",
		},
		{
			name: "close failure",
			operations: restoreJournalOperations{closeFile: func(file *os.File) error {
				if err := file.Close(); err != nil {
					return err
				}
				return unix.EIO
			}},
			wantState: "swapping",
		},
		{
			name:       "atomic rename failure",
			operations: restoreJournalOperations{rename: func(int, string, int, string) error { return unix.EIO }},
			wantState:  "swapping", wantTempAfter: true,
		},
		{
			name:       "directory sync failure after rename",
			operations: restoreJournalOperations{syncDir: func(int) error { return unix.EIO }},
			wantState:  "rolling-back",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, transactionFD, parentFD, _, journal, _ := makeRestoreFixture(t, false)
			defer unix.Close(parentFD)
			defer unix.Close(transactionFD)

			next := journal
			next.State = "rolling-back"
			if err := writeRestoreJournalWithOperations(transactionFD, next, tc.operations); err == nil {
				t.Fatal("injected journal failure was not returned")
			}
			current, err := readRestoreJournal(transactionFD, ".homeos-apprestore-"+journal.ID)
			if err != nil || current.State != tc.wantState {
				t.Fatalf("durable journal state = %q, %v; want %q", current.State, err, tc.wantState)
			}
			var tempStat unix.Stat_t
			tempErr := unix.Fstatat(transactionFD, "journal.next", &tempStat, unix.AT_SYMLINK_NOFOLLOW)
			if tc.wantTempAfter {
				if tempErr != nil || tempStat.Mode&unix.S_IFMT != unix.S_IFREG || tempStat.Mode&0o7777 != 0o600 {
					t.Fatalf("failed rename did not leave a private recoverable temporary file: stat=%#v err=%v", tempStat, tempErr)
				}
				if err := removeJournalTempIfPresent(transactionFD); err != nil {
					t.Fatalf("remove the uncommitted journal temporary: %v", err)
				}
			} else if !errors.Is(tempErr, unix.ENOENT) {
				t.Fatalf("journal temporary remains after failed write boundary: %v", tempErr)
			}
		})
	}
}

func writePrivateFixtureFile(directoryFD int, name string, data []byte) error {
	fd, err := unix.Openat(directoryFD, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), name)
	_, writeErr := file.Write(data)
	syncErr := file.Sync()
	closeErr := file.Close()
	return errors.Join(writeErr, syncErr, closeErr)
}

func TestRollbackRestoreRecoversMultiVolumeJournalAndRenameBoundaries(t *testing.T) {
	const volumeCount = 3
	for completedEvents := 0; completedEvents <= volumeCount*6; completedEvents++ {
		t.Run(strconv.Itoa(completedEvents), func(t *testing.T) {
			volumesFD, transactionFD, parents, transactionName, journal, targets := makeMultiRestoreFixture(t, volumeCount, completedEvents)
			defer unix.Close(transactionFD)
			defer unix.Close(volumesFD)
			for _, parentFD := range parents {
				defer unix.Close(parentFD)
			}

			if err := rollbackRestore(transactionFD, volumesFD, transactionName, &journal, targets); err != nil {
				t.Fatalf("rollback after %d journal/rename events: %v", completedEvents, err)
			}
			for index := 0; index < volumeCount; index++ {
				marker := filepath.Join(fixtureVolumesPath(t, volumesFD), "homeos_test_data_"+strconv.Itoa(index), "_data", "original")
				data, err := os.ReadFile(marker)
				if err != nil || string(data) != "original-"+strconv.Itoa(index) {
					t.Fatalf("volume %d original data was not restored: data=%q err=%v", index, data, err)
				}
				if _, err := os.Stat(filepath.Join(fixtureVolumesPath(t, volumesFD), "homeos_test_data_"+strconv.Itoa(index), "_data", "new")); !os.IsNotExist(err) {
					t.Fatalf("volume %d still contains staged data: %v", index, err)
				}
			}
			if _, err := os.Stat(filepath.Join(fixtureVolumesPath(t, volumesFD), transactionName)); !os.IsNotExist(err) {
				t.Fatalf("transaction directory was not removed: %v", err)
			}
		})
	}
}

func TestManagerRestoreInjectsRealRenameAndParentSyncFailures(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		name := "plaintext"
		if encrypted {
			name = "encrypted"
		}
		t.Run(name+" partial archive-copy write failure removes staging before live mutation", func(t *testing.T) {
			manager, backupPath, volumesRoot, original := newEndToEndMultiVolumeRestore(t, encrypted)
			copyCalls, renameCalls := 0, 0
			manager.restoreOps = restoreFilesystemOperations{
				copyStream: func(destination io.Writer, source io.Reader) (int64, error) {
					copyCalls++
					written, err := io.CopyN(destination, source, 32)
					if err != nil {
						return written, err
					}
					return written, unix.EIO
				},
				renameAt: func(oldDirFD int, oldPath string, newDirFD int, newPath string, flags uint) error {
					renameCalls++
					return unix.Renameat2(oldDirFD, oldPath, newDirFD, newPath, flags)
				},
			}
			if err := manager.Restore(context.Background(), backupPath, "demo"); err == nil {
				t.Fatal("injected partial archive-copy failure was not returned")
			}
			if copyCalls != 1 || renameCalls != 0 {
				t.Fatalf("unexpected failure path: archive copy calls=%d live renames=%d", copyCalls, renameCalls)
			}
			assertOriginalRestoreVolumes(t, volumesRoot, original)
			assertNoRestoreTransaction(t, volumesRoot)
		})
	}

	t.Run("private archive snapshot file-sync failure cleans staging before live mutation", func(t *testing.T) {
		manager, backupPath, volumesRoot, original := newEndToEndMultiVolumeRestore(t)
		fileSyncCalls, renameCalls := 0, 0
		manager.restoreOps = restoreFilesystemOperations{
			syncFile: func(*os.File) error {
				fileSyncCalls++
				return unix.EIO
			},
			renameAt: func(oldDirFD int, oldPath string, newDirFD int, newPath string, flags uint) error {
				renameCalls++
				return unix.Renameat2(oldDirFD, oldPath, newDirFD, newPath, flags)
			},
		}
		if err := manager.Restore(context.Background(), backupPath, "demo"); err == nil {
			t.Fatal("injected private archive file-sync failure was not returned")
		}
		if fileSyncCalls != 1 || renameCalls != 0 {
			t.Fatalf("unexpected failure path: archive file sync calls=%d live renames=%d", fileSyncCalls, renameCalls)
		}
		assertOriginalRestoreVolumes(t, volumesRoot, original)
		assertNoRestoreTransaction(t, volumesRoot)
	})
	t.Run("decrypted archive snapshot file-sync failure cleans staging before live mutation", func(t *testing.T) {
		manager, backupPath, volumesRoot, original := newEndToEndMultiVolumeRestore(t, true)
		fileSyncCalls, renameCalls := 0, 0
		manager.restoreOps = restoreFilesystemOperations{
			syncFile: func(*os.File) error {
				fileSyncCalls++
				return unix.EIO
			},
			renameAt: func(oldDirFD int, oldPath string, newDirFD int, newPath string, flags uint) error {
				renameCalls++
				return unix.Renameat2(oldDirFD, oldPath, newDirFD, newPath, flags)
			},
		}
		if err := manager.Restore(context.Background(), backupPath, "demo"); err == nil {
			t.Fatal("injected decrypted archive file-sync failure was not returned")
		}
		if fileSyncCalls != 1 || renameCalls != 0 {
			t.Fatalf("unexpected failure path: decrypted archive file sync calls=%d live renames=%d", fileSyncCalls, renameCalls)
		}
		assertOriginalRestoreVolumes(t, volumesRoot, original)
		assertNoRestoreTransaction(t, volumesRoot)
	})

	for _, encrypted := range []bool{false, true} {
		backupKind := "plaintext"
		if encrypted {
			backupKind = "encrypted"
		}
		t.Run(backupKind+" transaction and staging directory sync failures preserve live volumes", func(t *testing.T) {
			for failAt := 1; failAt <= 4; failAt++ {
				t.Run(strconv.Itoa(failAt), func(t *testing.T) {
					manager, backupPath, volumesRoot, original := newEndToEndMultiVolumeRestore(t, encrypted)
					syncCalls, renameCalls := 0, 0
					injected := false
					manager.restoreOps = restoreFilesystemOperations{
						syncDirectory: func(directoryFD int) error {
							syncCalls++
							if syncCalls == failAt {
								injected = true
								return unix.EIO
							}
							return unix.Fsync(directoryFD)
						},
						renameAt: func(oldDirFD int, oldPath string, newDirFD int, newPath string, flags uint) error {
							renameCalls++
							return unix.Renameat2(oldDirFD, oldPath, newDirFD, newPath, flags)
						},
					}
					if err := manager.Restore(context.Background(), backupPath, "demo"); err == nil {
						t.Fatal("injected directory-sync failure was not returned")
					}
					if !injected || syncCalls < failAt || renameCalls != 0 {
						t.Fatalf("unexpected failure path: sync calls=%d fail point=%d injected=%v live renames=%d", syncCalls, failAt, injected, renameCalls)
					}
					assertOriginalRestoreVolumes(t, volumesRoot, original)
					assertNoRestoreTransaction(t, volumesRoot)
				})
			}
		})
	}

	for _, encrypted := range []bool{false, true} {
		backupKind := "plaintext"
		if encrypted {
			backupKind = "encrypted"
		}
		t.Run(backupKind+" pre-commit journal publication failures restore original volumes", func(t *testing.T) {
			// Two volumes produce five staging writes, one swap-state write,
			// four journal boundaries per volume, and then the commit write.
			for failAt := 1; failAt <= 15; failAt++ {
				t.Run(strconv.Itoa(failAt), func(t *testing.T) {
					manager, backupPath, volumesRoot, original := newEndToEndMultiVolumeRestore(t, encrypted)
					journalCalls := 0
					injected := false
					manager.restoreOps = restoreFilesystemOperations{
						writeJournal: func(transactionFD int, journal restoreJournal) error {
							journalCalls++
							if journalCalls == failAt {
								injected = true
								return unix.EIO
							}
							return writeRestoreJournal(transactionFD, journal)
						},
					}
					if err := manager.Restore(context.Background(), backupPath, "demo"); err == nil {
						t.Fatal("injected journal publication failure was not returned")
					}
					if !injected {
						t.Fatalf("journal failure point %d was not reached; writes=%d", failAt, journalCalls)
					}
					assertOriginalRestoreVolumes(t, volumesRoot, original)
					assertNoRestoreTransaction(t, volumesRoot)
				})
			}
		})
	}

	for _, encrypted := range []bool{false, true} {
		backupKind := "plaintext"
		if encrypted {
			backupKind = "encrypted"
		}
		t.Run(backupKind+" staged journal write failure rolls back before live mutation", func(t *testing.T) {
			manager, backupPath, volumesRoot, original := newEndToEndMultiVolumeRestore(t, encrypted)
			journalCalls, renameCalls := 0, 0
			manager.restoreOps = restoreFilesystemOperations{
				renameAt: func(oldDirFD int, oldPath string, newDirFD int, newPath string, flags uint) error {
					renameCalls++
					return unix.Renameat2(oldDirFD, oldPath, newDirFD, newPath, flags)
				},
				writeJournal: func(transactionFD int, journal restoreJournal) error {
					journalCalls++
					if journalCalls == 3 {
						return unix.EIO
					}
					return writeRestoreJournal(transactionFD, journal)
				},
			}
			if err := manager.Restore(context.Background(), backupPath, "demo"); err == nil {
				t.Fatal("injected staged-journal failure was not returned")
			}
			if journalCalls < 3 || renameCalls != 0 {
				t.Fatalf("unexpected failure path: journal writes=%d live renames=%d", journalCalls, renameCalls)
			}
			assertOriginalRestoreVolumes(t, volumesRoot, original)
			assertNoRestoreTransaction(t, volumesRoot)
		})
	}

	for _, encrypted := range []bool{false, true} {
		backupKind := "plaintext"
		if encrypted {
			backupKind = "encrypted"
		}
		t.Run(backupKind+" archive extraction failure rolls back before moving live volumes", func(t *testing.T) {
			manager, backupPath, volumesRoot, original := newEndToEndMultiVolumeRestore(t, encrypted)
			renameCalls := 0
			manager.restoreOps = restoreFilesystemOperations{
				renameAt: func(oldDirFD int, oldPath string, newDirFD int, newPath string, flags uint) error {
					renameCalls++
					return unix.Renameat2(oldDirFD, oldPath, newDirFD, newPath, flags)
				},
				extractArchive: func(int, int, volumearchive.RootMetadata, volumearchive.Limits) (volumearchive.Report, error) {
					return volumearchive.Report{}, unix.EIO
				},
			}
			if err := manager.Restore(context.Background(), backupPath, "demo"); err == nil {
				t.Fatal("injected archive extraction failure was not returned")
			}
			if renameCalls != 0 {
				t.Fatalf("restore performed %d live rename operations before all staging completed", renameCalls)
			}
			assertOriginalRestoreVolumes(t, volumesRoot, original)
			assertNoRestoreTransaction(t, volumesRoot)
		})
	}

	for _, encrypted := range []bool{false, true} {
		backupKind := "plaintext"
		if encrypted {
			backupKind = "encrypted"
		}
		t.Run(backupKind+" pre-first-rename failure", func(t *testing.T) {
			manager, backupPath, volumesRoot, original := newEndToEndMultiVolumeRestore(t, encrypted)
			renameCalls := 0
			manager.restoreOps = restoreFilesystemOperations{renameAt: func(oldDirFD int, oldPath string, newDirFD int, newPath string, flags uint) error {
				renameCalls++
				if renameCalls == 1 {
					return unix.EIO
				}
				return unix.Renameat2(oldDirFD, oldPath, newDirFD, newPath, flags)
			}}
			if err := manager.Restore(context.Background(), backupPath, "demo"); err == nil {
				t.Fatal("injected pre-first-rename failure was not returned")
			}
			assertOriginalRestoreVolumes(t, volumesRoot, original)
			assertNoRestoreTransaction(t, volumesRoot)
		})
	}

	for _, testCase := range []struct {
		name          string
		failSyncCalls []int
		wantRecovery  bool
	}{
		{name: "original move parent sync", failSyncCalls: []int{1}},
		{name: "first staged publication parent sync", failSyncCalls: []int{2}},
		{name: "later volume original move parent sync", failSyncCalls: []int{3}},
		{name: "rollback parent sync retained for recovery", failSyncCalls: []int{2, 3}, wantRecovery: true},
		{name: "last staged publication parent sync", failSyncCalls: []int{4}},
		{name: "rollback after last staged publication sync failure retained for recovery", failSyncCalls: []int{4, 5}, wantRecovery: true},
	} {
		for _, encrypted := range []bool{false, true} {
			backupKind := "plaintext"
			if encrypted {
				backupKind = "encrypted"
			}
			t.Run(backupKind+" "+testCase.name, func(t *testing.T) {
				manager, backupPath, volumesRoot, original := newEndToEndMultiVolumeRestore(t, encrypted)
				failures := make(map[int]bool, len(testCase.failSyncCalls))
				for _, call := range testCase.failSyncCalls {
					failures[call] = true
				}
				syncCalls := 0
				manager.restoreOps = restoreFilesystemOperations{syncParents: func(sourceFD, destinationFD int) error {
					syncCalls++
					if failures[syncCalls] {
						return unix.EIO
					}
					return syncRenameParents(sourceFD, destinationFD)
				}}
				if err := manager.Restore(context.Background(), backupPath, "demo"); err == nil {
					t.Fatal("injected parent-directory sync failure was not returned")
				}
				if testCase.wantRecovery {
					assertRestoreTransactionPresent(t, volumesRoot)
					manager.restoreOps = restoreFilesystemOperations{}
					if err := manager.RecoverRestores(context.Background()); err != nil {
						t.Fatalf("recover retained transaction after rollback sync failure: %v", err)
					}
				} else {
					assertNoRestoreTransaction(t, volumesRoot)
				}
				assertOriginalRestoreVolumes(t, volumesRoot, original)
			})
		}
	}
}

func TestManagerRestorePreflightFailuresLeaveEveryVolumeUntouched(t *testing.T) {
	tests := []struct {
		name  string
		setup func(*Manager, *fakeExecutor)
	}{
		{name: "active HomeOS service", setup: func(_ *Manager, executor *fakeExecutor) { executor.activeService = true }},
		{name: "running Compose service", setup: func(_ *Manager, executor *fakeExecutor) {
			executor.composeStatus = `[{"Service":"web","State":"running"}]`
		}},
		{name: "malformed Compose status", setup: func(_ *Manager, executor *fakeExecutor) { executor.composeStatus = `not-json` }},
		{name: "remote Docker context", setup: func(_ *Manager, executor *fakeExecutor) { executor.remoteContext = true }},
		{name: "mismatched volume ownership labels", setup: func(_ *Manager, executor *fakeExecutor) { executor.wrongLabels = true }},
		{name: "attached volume", setup: func(_ *Manager, executor *fakeExecutor) { executor.attached = true }},
		{name: "app no longer stopped", setup: func(manager *Manager, _ *fakeExecutor) {
			stored := manager.Apps.(appReader).app
			stored.State = "running"
			manager.Apps = appReader{app: stored}
		}},
		{name: "installed app digest changed", setup: func(manager *Manager, _ *fakeExecutor) {
			stored := manager.Apps.(appReader).app
			stored.Digest = strings.Repeat("b", 64)
			manager.Apps = appReader{app: stored}
		}},
		{name: "stored app manifest invalid", setup: func(manager *Manager, _ *fakeExecutor) {
			stored := manager.Apps.(appReader).app
			stored.Manifest = []byte(`{"schemaVersion":`)
			manager.Apps = appReader{app: stored}
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			manager, backupPath, volumesRoot, original := newEndToEndMultiVolumeRestore(t)
			executor, ok := manager.Executor.(*fakeExecutor)
			if !ok {
				t.Fatal("test fixture executor has unexpected type")
			}
			test.setup(&manager, executor)
			if err := manager.Restore(context.Background(), backupPath, "demo"); err == nil {
				t.Fatal("unsafe restore preflight state was accepted")
			}
			assertOriginalRestoreVolumes(t, volumesRoot, original)
			assertNoRestoreTransaction(t, volumesRoot)
		})
	}
}

type endToEndRestoreIdentity struct {
	name string
	dev  uint64
	ino  uint64
}

func newEndToEndMultiVolumeRestore(t *testing.T, encrypted ...bool) (Manager, string, string, []endToEndRestoreIdentity) {
	t.Helper()
	_, app := backupAppWithTwoVolumes(t, "stopped")
	dockerRoot, err := os.MkdirTemp("/root", "homeos-apprestore-fault-injection-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dockerRoot) })
	volumesRoot := filepath.Join(dockerRoot, "volumes")
	original := make([]endToEndRestoreIdentity, 0, 2)
	for _, volume := range []struct{ name, marker string }{{"config", "config-before"}, {"media", "media-before"}} {
		dataPath := filepath.Join(volumesRoot, "homeos_demo_"+volume.name, "_data")
		if err := os.MkdirAll(dataPath, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dataPath, "marker"), []byte(volume.marker), 0o600); err != nil {
			t.Fatal(err)
		}
		var stat unix.Stat_t
		if err := unix.Stat(dataPath, &stat); err != nil {
			t.Fatal(err)
		}
		original = append(original, endToEndRestoreIdentity{name: volume.name, dev: uint64(stat.Dev), ino: stat.Ino})
	}
	manager := testManager(t, app, &fakeExecutor{dockerRoot: dockerRoot}, &fakeOutputFilesystem{available: 2 << 30})
	if len(encrypted) > 0 && encrypted[0] {
		identity, err := age.GenerateX25519Identity()
		if err != nil {
			t.Fatal(err)
		}
		identityPath := filepath.Join(dockerRoot, "restore-identity.txt")
		if err := os.WriteFile(identityPath, []byte(identity.String()+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		manager.Plaintext = false
		manager.Recipients = []string{identity.Recipient().String()}
		manager.IdentityFile = identityPath
	}
	backupPath, err := manager.Create(context.Background(), app.ID, t.TempDir())
	if err != nil {
		t.Fatalf("create test backup: %v", err)
	}
	for _, volume := range []struct{ name, marker string }{{"config", "config-after"}, {"media", "media-after"}} {
		if err := os.WriteFile(filepath.Join(volumesRoot, "homeos_demo_"+volume.name, "_data", "marker"), []byte(volume.marker), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return manager, backupPath, volumesRoot, original
}

func assertOriginalRestoreVolumes(t *testing.T, volumesRoot string, expected []endToEndRestoreIdentity) {
	t.Helper()
	for _, volume := range expected {
		dataPath := filepath.Join(volumesRoot, "homeos_demo_"+volume.name, "_data")
		var stat unix.Stat_t
		if err := unix.Stat(dataPath, &stat); err != nil {
			t.Fatalf("stat restored original %s tree: %v", volume.name, err)
		}
		if uint64(stat.Dev) != volume.dev || stat.Ino != volume.ino {
			t.Fatalf("%s original tree identity changed: got %d:%d, want %d:%d", volume.name, stat.Dev, stat.Ino, volume.dev, volume.ino)
		}
		data, err := os.ReadFile(filepath.Join(dataPath, "marker"))
		if err != nil || string(data) != volume.name+"-after" {
			t.Fatalf("%s original data = %q, err=%v", volume.name, data, err)
		}
	}
}

func assertNoRestoreTransaction(t *testing.T, volumesRoot string) {
	t.Helper()
	entries, err := os.ReadDir(volumesRoot)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".homeos-apprestore-") {
			t.Fatalf("completed rollback left transaction %q", entry.Name())
		}
	}
}

func assertRestoreTransactionPresent(t *testing.T, volumesRoot string) {
	t.Helper()
	entries, err := os.ReadDir(volumesRoot)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".homeos-apprestore-") {
			return
		}
	}
	t.Fatal("failed rollback did not preserve its transaction for recovery")
}

func TestRollbackRestorePreservesAmbiguousLaterVolumeBeforeChangingEarlierVolumes(t *testing.T) {
	volumesFD, transactionFD, parents, transactionName, journal, targets := makeMultiRestoreFixture(t, 2, 12)
	defer unix.Close(transactionFD)
	defer unix.Close(volumesFD)
	for _, parentFD := range parents {
		defer unix.Close(parentFD)
	}

	lastTarget := filepath.Join(fixtureVolumesPath(t, volumesFD), "homeos_test_data_1", "_data")
	movedStage := filepath.Join(fixtureVolumesPath(t, volumesFD), "homeos_test_data_1", "unexpected-stage-location")
	if err := os.Rename(lastTarget, movedStage); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(lastTarget, 0o700); err != nil {
		t.Fatal(err)
	}
	foreignSentinel := filepath.Join(lastTarget, "unexpected")
	if err := os.WriteFile(foreignSentinel, []byte("preserve"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := rollbackRestore(transactionFD, volumesFD, transactionName, &journal, targets); err == nil {
		t.Fatal("rollback accepted an unrecognized later volume")
	}
	if data, err := os.ReadFile(foreignSentinel); err != nil || string(data) != "preserve" {
		t.Fatalf("ambiguous current volume was not preserved: data=%q err=%v", data, err)
	}
	if data, err := os.ReadFile(filepath.Join(movedStage, "new")); err != nil || string(data) != "new-1" {
		t.Fatalf("displaced staged tree was not preserved: data=%q err=%v", data, err)
	}
	if _, err := os.Stat(filepath.Join(fixtureVolumesPath(t, volumesFD), "homeos_test_data_0", "_data", "new")); err != nil {
		t.Fatalf("earlier transaction-owned staged tree changed before ambiguity was found: %v", err)
	}
	if _, err := os.Stat(filepath.Join(fixtureVolumesPath(t, volumesFD), transactionName)); err != nil {
		t.Fatalf("ambiguous transaction was not retained: %v", err)
	}
}

func TestRollbackRestorePreservesUnexpectedCurrentDirectory(t *testing.T) {
	volumesFD, transactionFD, parentFD, transactionName, journal, targets := makeRestoreFixture(t, true)
	defer unix.Close(parentFD)
	defer unix.Close(transactionFD)
	defer unix.Close(volumesFD)

	foreignPath := filepath.Join(fixtureVolumesPath(t, volumesFD), "foreign")
	if err := os.Mkdir(foreignPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(foreignPath, "unrecognized"), []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(fixtureVolumesPath(t, volumesFD), "homeos_test_data", "_data")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(foreignPath, filepath.Join(fixtureVolumesPath(t, volumesFD), "homeos_test_data", "_data")); err != nil {
		t.Fatal(err)
	}
	if err := rollbackRestore(transactionFD, volumesFD, transactionName, &journal, targets); err == nil {
		t.Fatal("rollback unexpectedly accepted an unknown current directory")
	}
	if data, err := os.ReadFile(filepath.Join(fixtureVolumesPath(t, volumesFD), "homeos_test_data", "_data", "unrecognized")); err != nil || string(data) != "keep" {
		t.Fatalf("unexpected directory was not preserved: data=%q err=%v", data, err)
	}
}

func TestCommittedCleanupCanResumeAfterAnOldTreeWasAlreadyRemoved(t *testing.T) {
	volumesFD, transactionFD, parentFD, transactionName, journal, targets := makeRestoreFixture(t, true)
	defer unix.Close(parentFD)
	defer unix.Close(transactionFD)
	defer unix.Close(volumesFD)
	journal.State = "committed"
	oldPath := filepath.Join(fixtureVolumesPath(t, volumesFD), transactionName, "old-data")
	if err := removeTreeAt(transactionFD, "old-data"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(oldPath); !os.IsNotExist(err) {
		t.Fatalf("original tree cleanup did not complete: %v", err)
	}
	if err := cleanupCommittedRestore(transactionFD, volumesFD, transactionName, journal, targets); err != nil {
		t.Fatalf("cleanup committed restore after prior cleanup progress: %v", err)
	}
	if _, err := os.Stat(filepath.Join(fixtureVolumesPath(t, volumesFD), transactionName)); !os.IsNotExist(err) {
		t.Fatalf("committed transaction directory was not removed: %v", err)
	}
}

func TestJournalLessTransactionCleanupOnlyRemovesEmptyPreMutationState(t *testing.T) {
	root := t.TempDir()
	volumesPath := filepath.Join(root, "volumes")
	transactionName := ".homeos-apprestore-0123456789abcdef0123456789abcdef"
	transactionPath := filepath.Join(volumesPath, transactionName)
	if err := os.Mkdir(volumesPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(transactionPath, 0o700); err != nil {
		t.Fatal(err)
	}
	volumesFD, transactionFD := mustOpenDir(t, volumesPath), mustOpenDir(t, transactionPath)
	if err := cleanupJournalLessTransaction(transactionFD, volumesFD, transactionName, nil); err != nil {
		t.Fatalf("cleanup empty transaction: %v", err)
	}
	unix.Close(transactionFD)
	if _, err := os.Stat(transactionPath); !os.IsNotExist(err) {
		t.Fatalf("empty transaction directory remains: %v", err)
	}

	if err := os.Mkdir(transactionPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(transactionPath, "old-data"), 0o700); err != nil {
		t.Fatal(err)
	}
	transactionFD = mustOpenDir(t, transactionPath)
	if err := cleanupJournalLessTransaction(transactionFD, volumesFD, transactionName, []string{"old-data"}); err == nil {
		t.Fatal("journal-less transaction containing volume data was removed")
	}
	if _, err := os.Stat(filepath.Join(transactionPath, "old-data")); err != nil {
		t.Fatalf("ambiguous volume data was not preserved: %v", err)
	}
	unix.Close(transactionFD)
	unix.Close(volumesFD)
}

func TestCommitSyncFailureRequiresDurableRollbackIntentBeforeRollback(t *testing.T) {
	journal := restoreJournal{State: "swapping"}
	calls := 0
	rollbackIntentDurable, err := persistCommitOrRollbackIntent(&journal, func() error {
		calls++
		if calls == 1 {
			return unix.EIO
		}
		return nil
	})
	if err == nil || !rollbackIntentDurable || journal.State != "rolling-back" || calls != 2 {
		t.Fatalf("commit failure did not establish rollback intent: journal=%#v durable=%v err=%v calls=%d", journal, rollbackIntentDurable, err, calls)
	}

	journal.State, calls = "swapping", 0
	rollbackIntentDurable, err = persistCommitOrRollbackIntent(&journal, func() error {
		calls++
		return unix.EIO
	})
	if err == nil || rollbackIntentDurable || calls != 2 {
		t.Fatalf("uncertain commit incorrectly allowed rollback: journal=%#v durable=%v err=%v calls=%d", journal, rollbackIntentDurable, err, calls)
	}
}

func TestRemoveTreeAtRefusesAnUnexpectedMountIdentity(t *testing.T) {
	root := t.TempDir()
	child := filepath.Join(root, "child")
	if err := os.Mkdir(child, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(child, "keep"), []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	rootFD := mustOpenDir(t, root)
	defer unix.Close(rootFD)
	parentMount, err := mountIDAt(rootFD, ".")
	if err != nil {
		t.Fatal(err)
	}
	childStat := mustStatAt(t, rootFD, "child")
	if err := removeTreeAtMount(rootFD, "child", parentMount+1, uint64(childStat.Dev), childStat.Ino); err == nil {
		t.Fatal("recursive cleanup accepted an unexpected mount identity")
	}
	if data, err := os.ReadFile(filepath.Join(child, "keep")); err != nil || string(data) != "data" {
		t.Fatalf("mount-boundary refusal did not preserve contents: data=%q err=%v", data, err)
	}
}

func TestRecoverRestoresPreservesMalformedTransactionJournal(t *testing.T) {
	root := scheduleTestDir(t)
	dockerRoot := filepath.Join(root, "docker")
	volumesPath := filepath.Join(dockerRoot, "volumes")
	if err := os.Mkdir(dockerRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(volumesPath, 0o700); err != nil {
		t.Fatal(err)
	}
	transactionName := ".homeos-apprestore-" + strings.Repeat("a", 32)
	transactionPath := filepath.Join(volumesPath, transactionName)
	if err := os.Mkdir(transactionPath, 0o700); err != nil {
		t.Fatal(err)
	}
	journal := []byte(`{"schemaVersion":1,"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","state":"committed","state":"swapping"}`)
	if err := os.WriteFile(filepath.Join(transactionPath, "journal.json"), journal, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(transactionPath, "old-data"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(transactionPath, "old-data", "important"), []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	manager := Manager{Executor: &fakeExecutor{dockerRoot: dockerRoot}, ComposeBin: "/usr/bin/docker", EffectiveUID: func() int { return 0 }}
	if err := manager.RecoverRestores(context.Background()); err == nil {
		t.Fatal("recovery accepted a duplicate-field journal")
	}
	if data, err := os.ReadFile(filepath.Join(transactionPath, "old-data", "important")); err != nil || string(data) != "keep" {
		t.Fatalf("ambiguous transaction data was not preserved: %q, %v", data, err)
	}
	if data, err := os.ReadFile(filepath.Join(transactionPath, "journal.json")); err != nil || string(data) != string(journal) {
		t.Fatalf("malformed journal was changed: %q, %v", data, err)
	}
}

func TestRecoverRestoresPreservesSymlinkedTransactionPath(t *testing.T) {
	root := scheduleTestDir(t)
	dockerRoot := filepath.Join(root, "docker")
	volumesPath := filepath.Join(dockerRoot, "volumes")
	if err := os.Mkdir(dockerRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(volumesPath, 0o700); err != nil {
		t.Fatal(err)
	}
	transactionName := ".homeos-apprestore-" + strings.Repeat("b", 32)
	targetPath := filepath.Join(root, "outside-transaction")
	if err := os.Mkdir(targetPath, 0o700); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(targetPath, "important")
	if err := os.WriteFile(sentinel, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(targetPath, filepath.Join(volumesPath, transactionName)); err != nil {
		t.Fatal(err)
	}
	manager := Manager{Executor: &fakeExecutor{dockerRoot: dockerRoot}, ComposeBin: "/usr/bin/docker", EffectiveUID: func() int { return 0 }}
	if err := manager.RecoverRestores(context.Background()); err == nil {
		t.Fatal("recovery followed a symlinked transaction path")
	}
	if data, err := os.ReadFile(sentinel); err != nil || string(data) != "keep" {
		t.Fatalf("symlink target was not preserved: %q, %v", data, err)
	}
	info, err := os.Lstat(filepath.Join(volumesPath, transactionName))
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("transaction symlink was changed: %v, %v", info, err)
	}
}

func TestRollbackRemovesOnlyEmptyUnjournaledStageFromMkdirCrashWindow(t *testing.T) {
	volumesFD, transactionFD, parentFD, transactionName, journal, targets := makeRestoreFixture(t, false)
	defer unix.Close(parentFD)
	defer unix.Close(transactionFD)
	defer unix.Close(volumesFD)
	if err := os.Remove(filepath.Join(fixtureVolumesPath(t, volumesFD), transactionName, "stage-data", "new")); err != nil {
		t.Fatal(err)
	}
	journal.Volumes[0].StageDevice, journal.Volumes[0].StageInode = 0, 0
	journal.Volumes[0].Phase = "planned"
	journal.State = "staging"
	if err := writeRestoreJournal(transactionFD, journal); err != nil {
		t.Fatal(err)
	}
	if err := validateTransactionEntries(transactionFD, journal); err != nil {
		t.Fatalf("empty unjournaled stage was rejected: %v", err)
	}
	if err := rollbackRestore(transactionFD, volumesFD, transactionName, &journal, targets); err != nil {
		t.Fatalf("recover mkdir crash window: %v", err)
	}
	if data, err := os.ReadFile(filepath.Join(fixtureVolumesPath(t, volumesFD), "homeos_test_data", "_data", "original")); err != nil || string(data) != "original" {
		t.Fatalf("original data was not restored: data=%q err=%v", data, err)
	}
}

func TestCopyVerifiedArchiveUsesPrivateBytesAndRejectsSourceMutation(t *testing.T) {
	root := t.TempDir()
	transactionPath := filepath.Join(root, "transaction")
	if err := os.Mkdir(transactionPath, 0o700); err != nil {
		t.Fatal(err)
	}
	sourcePath := filepath.Join(root, "source.tar")
	original := []byte("verified archive bytes")
	if err := os.WriteFile(sourcePath, original, 0o600); err != nil {
		t.Fatal(err)
	}
	sourceFD := mustOpenFile(t, sourcePath)
	defer unix.Close(sourceFD)
	var sourceStat unix.Stat_t
	if err := unix.Fstat(sourceFD, &sourceStat); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(original)
	volume := volumeRecord{DataName: "data", ArchiveBytes: int64(len(original)), SHA256: hex.EncodeToString(digest[:])}
	transactionFD := mustOpenDir(t, transactionPath)
	defer unix.Close(transactionFD)
	snapshotFD, snapshotStat, err := copyVerifiedArchive(transactionFD, sourceFD, sourceStat, volume)
	if err != nil {
		t.Fatalf("copy verified archive: %v", err)
	}
	defer unix.Close(snapshotFD)
	if err := os.WriteFile(sourcePath, []byte("changed after snapshot"), 0o600); err != nil {
		t.Fatal(err)
	}
	snapshot, err := os.ReadFile(filepath.Join(transactionPath, restoreArchiveCopyName(volume.DataName)))
	if err != nil || string(snapshot) != string(original) {
		t.Fatalf("private snapshot changed with its source: data=%q err=%v", snapshot, err)
	}
	if err := recheckVerifiedArchive(snapshotFD, snapshotStat, volume); err != nil {
		t.Fatalf("recheck private snapshot: %v", err)
	}
	if _, _, err := copyVerifiedArchive(transactionFD, sourceFD, sourceStat, volume); err == nil {
		t.Fatal("copy accepted a source modified after verification")
	}
}

func makeRestoreFixture(t *testing.T, publishStage bool) (int, int, int, string, restoreJournal, []restoreTarget) {
	t.Helper()
	root := t.TempDir()
	volumesPath := filepath.Join(root, "volumes")
	parentPath := filepath.Join(volumesPath, "homeos_test_data")
	transactionName := ".homeos-apprestore-0123456789abcdef0123456789abcdef"
	transactionPath := filepath.Join(volumesPath, transactionName)
	for _, path := range []string{volumesPath, parentPath, filepath.Join(parentPath, "_data"), transactionPath, filepath.Join(transactionPath, "stage-data")} {
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(parentPath, "_data", "original"), []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(transactionPath, "stage-data", "new"), []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	volumesFD := mustOpenDir(t, volumesPath)
	transactionFD := mustOpenDir(t, transactionPath)
	parentFD := mustOpenDir(t, parentPath)
	oldStat := mustStatAt(t, parentFD, "_data")
	stageStat := mustStatAt(t, transactionFD, "stage-data")
	volume := restoreJournalVolume{Name: "homeos_test_data", DataName: "data", ContainerPath: []string{"/data"}, Archive: "volume-data.tar", ArchiveSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Phase: "old-moved", OldDevice: uint64(oldStat.Dev), OldInode: oldStat.Ino, StageDevice: uint64(stageStat.Dev), StageInode: stageStat.Ino}
	journal := restoreJournal{SchemaVersion: 1, ID: "0123456789abcdef0123456789abcdef", AppID: "test", AppDigest: "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", BackupDigest: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc", State: "swapping", CreatedAt: time.Now().UTC(), Volumes: []restoreJournalVolume{volume}}
	if err := writeRestoreJournal(transactionFD, journal); err != nil {
		t.Fatal(err)
	}
	if err := unix.Renameat2(parentFD, "_data", transactionFD, "old-data", unix.RENAME_NOREPLACE); err != nil {
		t.Fatal(err)
	}
	if publishStage {
		if err := unix.Renameat2(transactionFD, "stage-data", parentFD, "_data", unix.RENAME_NOREPLACE); err != nil {
			t.Fatal(err)
		}
	}
	target := restoreTarget{journal: volume, parent: parentFD, oldStat: oldStat}
	return volumesFD, transactionFD, parentFD, transactionName, journal, []restoreTarget{target}
}

func makeMultiRestoreFixture(t *testing.T, volumeCount, completedEvents int) (int, int, []int, string, restoreJournal, []restoreTarget) {
	t.Helper()
	root := t.TempDir()
	volumesPath := filepath.Join(root, "volumes")
	transactionName := ".homeos-apprestore-0123456789abcdef0123456789abcdef"
	transactionPath := filepath.Join(volumesPath, transactionName)
	if err := os.Mkdir(volumesPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(transactionPath, 0o700); err != nil {
		t.Fatal(err)
	}
	volumesFD := mustOpenDir(t, volumesPath)
	transactionFD := mustOpenDir(t, transactionPath)
	parents := make([]int, volumeCount)
	targets := make([]restoreTarget, volumeCount)
	journal := restoreJournal{SchemaVersion: 1, ID: "0123456789abcdef0123456789abcdef", AppID: "test", AppDigest: "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", BackupDigest: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc", State: "swapping", CreatedAt: time.Now().UTC(), Volumes: make([]restoreJournalVolume, volumeCount)}
	for index := 0; index < volumeCount; index++ {
		dataName := "data_" + strconv.Itoa(index)
		parentPath := filepath.Join(volumesPath, "homeos_test_"+dataName)
		if err := os.Mkdir(parentPath, 0o700); err != nil {
			t.Fatal(err)
		}
		parents[index] = mustOpenDir(t, parentPath)
		if err := os.Mkdir(filepath.Join(parentPath, "_data"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(parentPath, "_data", "original"), []byte("original-"+strconv.Itoa(index)), 0o600); err != nil {
			t.Fatal(err)
		}
		stageName := restoreStageName(dataName)
		if err := os.Mkdir(filepath.Join(transactionPath, stageName), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(transactionPath, stageName, "new"), []byte("new-"+strconv.Itoa(index)), 0o600); err != nil {
			t.Fatal(err)
		}
		oldStat := mustStatAt(t, parents[index], "_data")
		stageStat := mustStatAt(t, transactionFD, stageName)
		volume := restoreJournalVolume{Name: "homeos_test_" + dataName, DataName: dataName, ContainerPath: []string{"/data"}, Archive: "volume-" + dataName + ".tar", ArchiveSHA256: strings.Repeat("a", 64), Phase: "staged", OldDevice: uint64(oldStat.Dev), OldInode: oldStat.Ino, StageDevice: uint64(stageStat.Dev), StageInode: stageStat.Ino}
		journal.Volumes[index] = volume
		targets[index] = restoreTarget{journal: volume, parent: parents[index], oldStat: oldStat}
	}
	if err := writeRestoreJournal(transactionFD, journal); err != nil {
		t.Fatal(err)
	}

	if completedEvents < 0 || completedEvents > volumeCount*6 {
		t.Fatalf("fixture requested %d events past available boundary count", completedEvents)
	}
	events := 0
	runEvent := func(action func() error) bool {
		if events >= completedEvents {
			return false
		}
		if err := action(); err != nil {
			t.Fatal(err)
		}
		events++
		return true
	}
	for index := 0; index < volumeCount && events < completedEvents; index++ {
		if !runEvent(func() error {
			journal.Volumes[index].Phase = "moving-old"
			return writeRestoreJournal(transactionFD, journal)
		}) {
			break
		}
		if !runEvent(func() error {
			if err := unix.Renameat2(parents[index], "_data", transactionFD, restoreOldName(journal.Volumes[index].DataName), unix.RENAME_NOREPLACE); err != nil {
				return err
			}
			return syncRenameParents(parents[index], transactionFD)
		}) {
			break
		}
		if !runEvent(func() error {
			journal.Volumes[index].Phase = "old-moved"
			return writeRestoreJournal(transactionFD, journal)
		}) {
			break
		}
		if !runEvent(func() error {
			journal.Volumes[index].Phase = "moving-new"
			return writeRestoreJournal(transactionFD, journal)
		}) {
			break
		}
		if !runEvent(func() error {
			if err := unix.Renameat2(transactionFD, restoreStageName(journal.Volumes[index].DataName), parents[index], "_data", unix.RENAME_NOREPLACE); err != nil {
				return err
			}
			return syncRenameParents(transactionFD, parents[index])
		}) {
			break
		}
		if !runEvent(func() error {
			journal.Volumes[index].Phase = "new-moved"
			return writeRestoreJournal(transactionFD, journal)
		}) {
			break
		}
	}
	if events != completedEvents {
		t.Fatalf("fixture executed %d of %d requested journal/rename events", events, completedEvents)
	}
	return volumesFD, transactionFD, parents, transactionName, journal, targets
}

func fixtureVolumesPath(t *testing.T, volumesFD int) string {
	t.Helper()
	path, err := os.Readlink(filepath.Join("/proc/self/fd", strconv.Itoa(volumesFD)))
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func mustOpenDir(t *testing.T, path string) int {
	t.Helper()
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		t.Fatal(err)
	}
	return fd
}

func mustOpenFile(t *testing.T, path string) int {
	t.Helper()
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		t.Fatal(err)
	}
	return fd
}

func mustStatAt(t *testing.T, fd int, name string) unix.Stat_t {
	t.Helper()
	var stat unix.Stat_t
	if err := unix.Fstatat(fd, name, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		t.Fatal(err)
	}
	return stat
}
