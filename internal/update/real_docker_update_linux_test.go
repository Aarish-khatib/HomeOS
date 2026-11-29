//go:build linux

package update

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"homeos/internal/appbackup"
	"homeos/internal/catalog"
	"homeos/internal/manifest"
	"homeos/internal/runtime/compose"
	"homeos/internal/store"
)

// TestRealDockerUpdateHealthRollback uses only a random disposable HomeOS
// project, database, backup, and volume. It exercises the actual signed
// candidate, encrypted backup, Compose replacement, failed health check, and
// data restore path. It never touches a non-test app or the installed DB.
func TestRealDockerUpdateHealthRollback(t *testing.T) {
	runRealDockerUpdateQualification(t, false)
}

func TestRealDockerUpdateProcessCrashRollback(t *testing.T) {
	if os.Getenv("HOMEOS_TEST_DOCKER_UPDATE_CRASH") != "1" {
		t.Skip("set HOMEOS_TEST_DOCKER_UPDATE_CRASH=1 to qualify real-Docker update process-crash recovery")
	}
	runRealDockerUpdateQualification(t, true)
}

func runRealDockerUpdateQualification(t *testing.T, processCrash bool) {
	if os.Getenv("HOMEOS_TEST_DOCKER_UPDATE") != "1" && !processCrash {
		t.Skip("set HOMEOS_TEST_DOCKER_UPDATE=1 to qualify a disposable real-Docker update and rollback")
	}
	if os.Geteuid() != 0 {
		t.Skip("real-Docker update qualification requires root-owned transaction and backup paths")
	}
	if _, err := exec.LookPath("/usr/bin/docker"); err != nil {
		t.Skipf("Docker CLI is unavailable: %v", err)
	}
	if output, err := exec.Command("/usr/bin/docker", "info", "--format", "{{.ServerVersion}}").CombinedOutput(); err != nil {
		t.Skipf("local Docker engine is unavailable: %v: %s", err, output)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	identifier, err := NewTransactionID()
	if err != nil {
		t.Fatal(err)
	}
	appID := "upd" + identifier[:12]
	workRoot, err := os.MkdirTemp("/root", "homeos-real-update-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(workRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(workRoot) })
	backupRoot, err := os.MkdirTemp("/dev/shm", "homeos-real-update-backup-")
	if err != nil {
		t.Skipf("separate protected backup filesystem is unavailable: %v", err)
	}
	if err := os.Chmod(backupRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(backupRoot) })

	docker := compose.ExecRunner{}
	projectRoot := filepath.Join(workRoot, "projects")
	oldRunner := compose.Runner{Binary: "/usr/bin/docker", ProjectRoot: projectRoot, Executor: docker}
	if _, err := docker.Run(ctx, "/usr/bin/docker", "/", "volume", "inspect", "homeos_"+appID+"_data"); err == nil {
		t.Fatalf("random disposable volume already exists: homeos_%s_data", appID)
	}
	db, err := store.Open(ctx, filepath.Join(workRoot, "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	oldManifest, err := manifest.Parse(realUpdateManifest(appID, "1.0.0", "/data/healthy", "sleep 600"))
	if err != nil {
		t.Fatal(err)
	}
	oldApp, err := db.Install(ctx, oldManifest)
	if err != nil {
		t.Fatal(err)
	}
	cleanup := func() {
		target := realUpdateManifestValue(t, appID, "1.1.0", "/data/target-healthy", "echo changed > /data/state; sleep 600")
		targetRunner := oldRunner
		targetRunner.ProjectRoot = filepath.Join(workRoot, "cleanup-target")
		_, _ = targetRunner.Remove(context.Background(), target)
		_, _ = oldRunner.Remove(context.Background(), oldManifest)
		_, _ = docker.Run(context.Background(), "/usr/bin/docker", "/", "volume", "rm", "--force", "homeos_"+appID+"_data")
	}
	t.Cleanup(cleanup)

	if _, err := oldRunner.Up(ctx, oldManifest); err != nil {
		t.Fatalf("start disposable old app: %v", err)
	}
	dockerRootBytes, err := docker.Run(ctx, "/usr/bin/docker", "/", "info", "--format", "{{.DockerRootDir}}")
	if err != nil {
		t.Fatal(err)
	}
	volumeRoot := filepath.Join(strings.TrimSpace(string(dockerRootBytes)), "volumes", "homeos_"+appID+"_data", "_data")
	if err := os.WriteFile(filepath.Join(volumeRoot, "healthy"), []byte("ready\n"), 0o600); err != nil {
		t.Fatalf("write disposable health marker: %v", err)
	}
	waitForRealUpdateHealth(t, ctx, oldRunner, oldManifest, true)
	if _, err := oldRunner.Stop(ctx, oldManifest); err != nil {
		t.Fatalf("stop disposable old app before update: %v", err)
	}
	if err := db.SetAppState(ctx, appID, "stopped", "real Docker update test setup"); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(volumeRoot, "state")
	if err := os.WriteFile(marker, []byte("original\n"), 0o600); err != nil {
		t.Fatalf("write disposable volume marker: %v", err)
	}

	generatedAt := time.Now().UTC().Truncate(time.Second)
	publicKey, signingKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	packageBytes, err := catalog.SignPackage(realUpdateManifest(appID, "1.1.0", "/data/target-healthy", "echo changed > /data/state; sleep 600"), "homeos-update-test", signingKey, generatedAt, generatedAt.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	entry := catalog.IndexEntry{AppID: appID, Version: "1.1.0", PackageDigest: updateDigest(packageBytes)}
	indexBytes, err := catalog.SignIndex([]catalog.IndexEntry{entry}, "homeos-update-test", 1, signingKey, generatedAt, generatedAt.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	bundle := writeUpdateBundle(t, entry, packageBytes, indexBytes)
	cacheRoot := filepath.Join(workRoot, "catalog")
	verifier, err := catalog.NewVerifier([]catalog.TrustedKey{{SourceID: "homeos-update-test", Public: publicKey}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := catalog.ImportBundle(ctx, bundle, cacheRoot, verifier, db, generatedAt); err != nil {
		t.Fatalf("import disposable signed update candidate: %v", err)
	}
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	identityPath := filepath.Join(workRoot, "backup-identity.txt")
	if err := os.WriteFile(identityPath, []byte(identity.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, backupSigningKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	backupPublicKey := backupSigningKey.Public().(ed25519.PublicKey)
	journalRoot := filepath.Join(workRoot, "journals")
	if err := os.Mkdir(journalRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	backupManager := appbackup.Manager{
		Apps: db, Executor: docker, ComposeBin: "/usr/bin/docker", ProjectRoot: projectRoot,
		Recipients: []string{identity.Recipient().String()}, IdentityFile: identityPath,
		SigningKey:           backupSigningKey,
		TrustedKeys:          map[string]ed25519.PublicKey{appbackup.SigningKeyID(backupPublicKey): backupPublicKey},
		RequireSignedBackups: true, EffectiveUID: func() int { return 0 },
	}
	composeManager := compose.Runner{Binary: "/usr/bin/docker", ProjectRoot: projectRoot, Executor: docker}
	manager := Manager{
		Repository: db, Backups: LocalBackupManager{Manager: backupManager},
		TrustedKeys:     []catalog.TrustedKey{{SourceID: "homeos-update-test", Public: publicKey}},
		CatalogCacheDir: cacheRoot, BackupDirectory: backupRoot, JournalRoot: journalRoot,
		RequireInactive: func(ctx context.Context) error {
			for _, unit := range []string{"homeos.service", "homeos-host.service"} {
				out, err := docker.Run(ctx, "/usr/bin/systemctl", "/", "show", "--property=ActiveState", "--value", unit)
				if err != nil || strings.TrimSpace(string(out)) != "inactive" {
					return fmt.Errorf("HomeOS unit %s is not verified inactive: %w", unit, err)
				}
			}
			return nil
		},
		Compose: composeManager, ReadyTimeout: 5 * time.Second, PollInterval: 250 * time.Millisecond,
		EffectiveUID: func() int { return 0 }, Now: func() time.Time { return generatedAt.Add(time.Minute) },
	}
	transaction, err := manager.Prepare(ctx, CandidateInput{SourceID: "homeos-update-test", AppID: appID, Version: "1.1.0"})
	if err != nil {
		t.Fatalf("prepare real-Docker update and encrypted snapshot: %v", err)
	}
	if processCrash {
		command := exec.Command(os.Args[0], "-test.run=^TestRealDockerUpdateCrashChildProcess$")
		command.Env = append(os.Environ(),
			"HOMEOS_REAL_CRASH_DATABASE="+filepath.Join(workRoot, "homeos.db"),
			"HOMEOS_REAL_CRASH_CACHE="+cacheRoot,
			"HOMEOS_REAL_CRASH_JOURNAL="+journalRoot,
			"HOMEOS_REAL_CRASH_PROJECT="+projectRoot,
			"HOMEOS_REAL_CRASH_TRANSACTION="+transaction.ID,
			"HOMEOS_REAL_CRASH_IDENTITY="+identityPath,
			"HOMEOS_REAL_CRASH_PUBLIC_KEY="+base64.RawStdEncoding.EncodeToString(publicKey),
			"HOMEOS_REAL_CRASH_BACKUP_PUBLIC_KEY="+base64.RawStdEncoding.EncodeToString(backupPublicKey))
		output, childErr := command.CombinedOutput()
		var exitErr *exec.ExitError
		if !errors.As(childErr, &exitErr) || exitErr.ExitCode() != 77 {
			t.Fatalf("real Compose-up crash child exit = %v, output=%s", childErr, output)
		}
		interrupted, err := db.GetAppUpdateTransaction(ctx, transaction.ID)
		if err != nil || interrupted.Phase != "applying" {
			t.Fatalf("real-Docker transaction after child crash = %#v, %v", interrupted, err)
		}
		journal, err := ReadJournal(journalRoot, transaction.ID)
		if err != nil || journal.Phase != "applying" {
			t.Fatalf("real-Docker journal after child crash = %#v, %v", journal, err)
		}
		waitForRealMarker(t, ctx, marker, "changed\n")
		if changed, err := db.MarkInterruptedAppUpdatesForReconciliation(ctx, 100); err != nil || changed != 1 {
			t.Fatalf("real-Docker startup recovery changed=%d err=%v", changed, err)
		}
		if err := manager.ReconcileRollback(ctx, transaction.ID, store.AuditEvent{ActorSubject: "local-root", Action: "app.update", Target: appID}); err != nil {
			t.Fatalf("real-Docker explicit rollback after process exit: %v", err)
		}
	} else {
		mutationSeen := make(chan struct{})
		watchDone := make(chan struct{})
		watchCtx, stopWatch := context.WithCancel(context.Background())
		go func() {
			defer close(watchDone)
			ticker := time.NewTicker(25 * time.Millisecond)
			defer ticker.Stop()
			for {
				if state, readErr := os.ReadFile(marker); readErr == nil && string(state) == "changed\n" {
					close(mutationSeen)
					return
				}
				select {
				case <-watchCtx.Done():
					return
				case <-ticker.C:
				}
			}
		}()
		err = manager.Apply(ctx, transaction.ID, store.AuditEvent{ActorSubject: "local-root", Action: "app.update", Target: appID})
		stopWatch()
		<-watchDone
		select {
		case <-mutationSeen:
		default:
			t.Fatal("updated disposable app never changed its data marker before rollback")
		}
		if err == nil || !strings.Contains(err.Error(), "previous app and data were restored") {
			t.Fatalf("Apply() error = %v, want health-triggered rollback confirmation", err)
		}
	}
	rolledBack, err := db.GetAppUpdateTransaction(ctx, transaction.ID)
	if err != nil || rolledBack.Phase != "rolled-back" {
		t.Fatalf("update transaction = %#v, error=%v", rolledBack, err)
	}
	current, err := db.GetApp(ctx, appID)
	if err != nil || current.Version != "1.0.0" || current.Digest != oldApp.Digest || current.State != "stopped" {
		t.Fatalf("installed app after rollback = %#v, error=%v", current, err)
	}
	if state, err := os.ReadFile(marker); err != nil || string(state) != "original\n" {
		t.Fatalf("volume state after rollback = %q, error=%v", state, err)
	}
	journal, err := ReadJournal(manager.JournalRoot, transaction.ID)
	if err != nil || journal.Phase != "rolled-back" {
		t.Fatalf("durable update journal after rollback = %#v, error=%v", journal, err)
	}
	status, err := composeManager.Status(ctx, oldManifest)
	if err != nil || compose.ConfirmTargetState(status, oldManifest, "stopped") != nil {
		t.Fatalf("old app was not left fully stopped after rollback: status=%s error=%v", status, err)
	}
	backupCheck, err := (LocalBackupManager{Manager: backupManager}).Verify(transaction.BackupPath)
	if err != nil || !backupCheck.CreatorAuthenticated || backupCheck.BackupDigest != transaction.BackupDigest {
		t.Fatalf("rollback snapshot did not remain verifiable: %#v, error=%v", backupCheck, err)
	}
}

func TestRealDockerUpdateCrashChildProcess(t *testing.T) {
	databasePath := os.Getenv("HOMEOS_REAL_CRASH_DATABASE")
	if databasePath == "" {
		return
	}
	ctx := context.Background()
	db, err := store.Open(ctx, databasePath)
	if err != nil {
		t.Fatalf("open real-Docker crash database: %v", err)
	}
	defer db.Close()
	tx, err := db.GetAppUpdateTransaction(ctx, os.Getenv("HOMEOS_REAL_CRASH_TRANSACTION"))
	if err != nil {
		t.Fatalf("load real-Docker crash transaction: %v", err)
	}
	publicKey, err := base64.RawStdEncoding.DecodeString(os.Getenv("HOMEOS_REAL_CRASH_PUBLIC_KEY"))
	if err != nil || len(publicKey) != ed25519.PublicKeySize {
		t.Fatalf("decode real-Docker catalog public key: %v", err)
	}
	backupPublicKey, err := base64.RawStdEncoding.DecodeString(os.Getenv("HOMEOS_REAL_CRASH_BACKUP_PUBLIC_KEY"))
	if err != nil || len(backupPublicKey) != ed25519.PublicKeySize {
		t.Fatalf("decode real-Docker backup public key: %v", err)
	}
	docker := compose.ExecRunner{}
	backupManager := appbackup.Manager{Apps: db, Executor: docker, ComposeBin: "/usr/bin/docker",
		ProjectRoot: os.Getenv("HOMEOS_REAL_CRASH_PROJECT"), IdentityFile: os.Getenv("HOMEOS_REAL_CRASH_IDENTITY"),
		TrustedKeys:          map[string]ed25519.PublicKey{appbackup.SigningKeyID(ed25519.PublicKey(backupPublicKey)): ed25519.PublicKey(backupPublicKey)},
		RequireSignedBackups: true, EffectiveUID: func() int { return 0 }}
	manager := Manager{Repository: db, Backups: LocalBackupManager{Manager: backupManager},
		TrustedKeys:     []catalog.TrustedKey{{SourceID: tx.SourceID, Public: ed25519.PublicKey(publicKey)}},
		CatalogCacheDir: os.Getenv("HOMEOS_REAL_CRASH_CACHE"), JournalRoot: os.Getenv("HOMEOS_REAL_CRASH_JOURNAL"),
		RequireInactive: requireRealHomeOSInactive, EffectiveUID: func() int { return 0 },
		Compose:      compose.Runner{Binary: "/usr/bin/docker", ProjectRoot: os.Getenv("HOMEOS_REAL_CRASH_PROJECT"), Executor: exitAfterRealComposeUpExecutor{}},
		ReadyTimeout: 5 * time.Second, PollInterval: 250 * time.Millisecond}
	_ = manager.Apply(ctx, tx.ID, store.AuditEvent{ActorSubject: "local-root", Action: "app.update", Target: tx.AppID})
	t.Fatal("real-Docker child Apply returned instead of exiting after Compose up")
}

type exitAfterRealComposeUpExecutor struct{}

func (exitAfterRealComposeUpExecutor) Run(ctx context.Context, binary, dir string, args ...string) ([]byte, error) {
	output, err := (compose.ExecRunner{}).Run(ctx, binary, dir, args...)
	if err != nil {
		return output, err
	}
	for _, arg := range args {
		if arg == "up" {
			os.Exit(77)
		}
	}
	return output, nil
}

func requireRealHomeOSInactive(ctx context.Context) error {
	for _, unit := range []string{"homeos.service", "homeos-host.service"} {
		output, err := exec.CommandContext(ctx, "/usr/bin/systemctl", "show", "--property=ActiveState", "--value", unit).Output()
		if err != nil || strings.TrimSpace(string(output)) != "inactive" {
			return fmt.Errorf("HomeOS unit %s is not verified inactive", unit)
		}
	}
	return nil
}

func waitForRealMarker(t *testing.T, ctx context.Context, path, expected string) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if marker, err := os.ReadFile(path); err == nil && string(marker) == expected {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("real-Docker marker wait ended: %v", ctx.Err())
		case <-time.After(100 * time.Millisecond):
		}
	}
	marker, err := os.ReadFile(path)
	t.Fatalf("real-Docker marker %q = %q, %v; want %q", path, marker, err, expected)
}

func realUpdateManifest(appID, version, healthPath, command string) []byte {
	return []byte(fmt.Sprintf(`{"schemaVersion":1,"appId":%q,"publisher":"HomeOS disposable update test","source":"https://example.invalid/homeos-update-test","version":%q,"license":"MIT","architectures":["amd64"],"services":[{"name":"web","image":"busybox@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662","command":["sh","-c",%q],"healthCheck":{"command":["test","-f",%q],"intervalSeconds":1,"timeoutSeconds":1,"retries":2,"startPeriodSeconds":0},"storage":[{"name":"data","containerPath":"/data"}],"resources":{"idleMemoryMiB":8,"expectedMemoryMiB":16,"maxMemoryMiB":64,"expectedDiskMiB":8,"maxDiskMiB":128,"cpuCores":0.25}}],"resources":{"idleMemoryMiB":8,"expectedMemoryMiB":16,"maxMemoryMiB":64,"expectedDiskMiB":8,"maxDiskMiB":128,"cpuCores":0.25},"updatePolicy":"manual","removalPolicy":"keep-data"}`, appID, version, command, healthPath))
}

func realUpdateManifestValue(t *testing.T, appID, version, healthPath, command string) manifest.Manifest {
	t.Helper()
	app, err := manifest.Parse(realUpdateManifest(appID, version, healthPath, command))
	if err != nil {
		t.Fatal(err)
	}
	return app
}

func waitForRealUpdateHealth(t *testing.T, ctx context.Context, runner compose.Runner, app manifest.Manifest, healthy bool) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	var lastStatus string
	var lastStatusError error
	for time.Now().Before(deadline) {
		output, err := runner.Status(ctx, app)
		lastStatus, lastStatusError = string(output), err
		if err == nil {
			ready, statusErr := compose.AllServicesReady(output, manifest.SortedServiceNames(app), map[string]bool{"web": true})
			if statusErr == nil && ready == healthy {
				return
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	logs, _ := runner.Logs(context.Background(), app)
	if healthy {
		t.Fatalf("disposable app %s did not become healthy: status=%q statusError=%v logs=%q", app.Version, lastStatus, lastStatusError, logs)
	}
	t.Fatalf("disposable app %s unexpectedly became healthy: status=%q statusError=%v logs=%q", app.Version, lastStatus, lastStatusError, logs)
}
