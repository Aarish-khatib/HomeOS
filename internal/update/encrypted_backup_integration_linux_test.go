//go:build linux

package update

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
	"homeos/internal/appbackup"
	"homeos/internal/manifest"
	"homeos/internal/store"
)

func TestLocalUpdateBackupManagerCreatesAndVerifiesEncryptedSnapshot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("encrypted update backup integration requires root-owned protected paths")
	}
	ctx := context.Background()
	database, err := store.Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	appBytes := []byte(`{"schemaVersion":1,"appId":"demo","publisher":"test-publisher","source":"https://github.com/example/demo","version":"1.2.3","license":"MIT","architectures":["amd64"],"services":[{"name":"web","image":"ghcr.io/example/demo@sha256:` + strings.Repeat("a", 64) + `","storage":[{"name":"config","containerPath":"/config"}],"resources":{"idleMemoryMiB":32,"expectedMemoryMiB":64,"maxMemoryMiB":128,"expectedDiskMiB":128,"maxDiskMiB":1024,"cpuCores":1}}],"resources":{"idleMemoryMiB":32,"expectedMemoryMiB":64,"maxMemoryMiB":128,"expectedDiskMiB":128,"maxDiskMiB":1024,"cpuCores":1},"updatePolicy":"manual","removalPolicy":"keep-data"}`)
	app, err := manifest.Parse(appBytes)
	if err != nil {
		t.Fatal(err)
	}
	installed, err := database.Install(ctx, app)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.SetAppState(ctx, installed.ID, "stopped", "test setup"); err != nil {
		t.Fatal(err)
	}
	installed, err = database.GetApp(ctx, installed.ID)
	if err != nil {
		t.Fatal(err)
	}
	dockerRoot, err := os.MkdirTemp("/root", "homeos-update-encrypted-backup-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dockerRoot) })
	dataRoot := filepath.Join(dockerRoot, "volumes", "homeos_demo_config", "_data")
	if err := os.MkdirAll(dataRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataRoot, "state.txt"), []byte("state before update"), 0o600); err != nil {
		t.Fatal(err)
	}
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	identityPath := filepath.Join(dockerRoot, "update-backup-identity.txt")
	if err := os.WriteFile(identityPath, []byte(identity.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	backupOutput := filepath.Join(dockerRoot, "backups")
	if err := os.Mkdir(backupOutput, 0o700); err != nil {
		t.Fatal(err)
	}
	manager := appbackup.Manager{
		Apps: updateAppReader{app: installed}, Executor: updateBackupExecutor{dockerRoot: dockerRoot},
		ComposeBin: "/usr/bin/docker", ProjectRoot: filepath.Join(t.TempDir(), "apps"),
		Recipients: []string{identity.Recipient().String()}, IdentityFile: identityPath,
		OutputFS: updateBackupFilesystem{available: 2 << 30}, EffectiveUID: func() int { return 0 },
	}
	_, signingKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicKey := signingKey.Public().(ed25519.PublicKey)
	manager.SigningKey = signingKey
	manager.TrustedKeys = map[string]ed25519.PublicKey{appbackup.SigningKeyID(publicKey): publicKey}
	manager.RequireSignedBackups = true
	local := LocalBackupManager{Manager: manager}
	backupPath, err := local.Create(ctx, installed.ID, backupOutput)
	if err != nil {
		t.Fatalf("Create() encrypted pre-update snapshot error = %v", err)
	}
	verification, err := local.Verify(backupPath)
	if err != nil || verification.AppID != installed.ID || verification.AppDigest != installed.Digest || verification.Volumes != 1 || !verification.CreatorAuthenticated {
		t.Fatalf("Verify() = %#v, error = %v", verification, err)
	}
	legacyManager := manager
	legacyManager.SigningKey = nil
	legacyPath, err := legacyManager.Create(ctx, installed.ID, backupOutput)
	if err != nil {
		t.Fatalf("create unsigned migration fixture: %v", err)
	}
	if _, err := local.Verify(legacyPath); err == nil {
		t.Fatal("app update verifier accepted an unsigned legacy snapshot")
	}
	legacyVerifier := LocalBackupManager{Manager: manager, AllowUnsignedLegacy: true}
	legacyVerification, err := legacyVerifier.Verify(legacyPath)
	if err != nil || legacyVerification.CreatorAuthenticated {
		t.Fatalf("explicit legacy snapshot verification = %#v, error=%v", legacyVerification, err)
	}
	manager.IdentityFile = filepath.Join(dockerRoot, "wrong-identity.txt")
	wrongIdentity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manager.IdentityFile, []byte(wrongIdentity.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := (LocalBackupManager{Manager: manager}).Verify(backupPath); err == nil {
		t.Fatal("update backup verifier accepted an unrelated identity")
	}
}

type updateAppReader struct{ app store.App }

func (r updateAppReader) GetApp(context.Context, string) (store.App, error) { return r.app, nil }

type updateBackupFilesystem struct{ available uint64 }

func (f updateBackupFilesystem) ValidateDirectory(int) (uint64, error) { return f.available, nil }

type updateBackupExecutor struct{ dockerRoot string }

func (e updateBackupExecutor) Run(_ context.Context, _ string, _ string, args ...string) ([]byte, error) {
	joined := strings.Join(args, " ")
	switch {
	case strings.HasPrefix(joined, "show --property=ActiveState --value "):
		return []byte("inactive\n"), nil
	case strings.Contains(joined, "ps --all --format json"):
		return []byte(`[{"Service":"web","State":"exited"}]`), nil
	case strings.Contains(joined, " config --quiet"):
		return nil, nil
	case joined == "context show":
		return []byte("default\n"), nil
	case strings.HasPrefix(joined, "context inspect --format {{json .Endpoints.docker}} "):
		return []byte(`{"Host":"unix:///var/run/docker.sock","SkipTLSVerify":false}`), nil
	case joined == "info --format {{.DockerRootDir}}":
		return []byte(e.dockerRoot + "\n"), nil
	case strings.HasPrefix(joined, "volume inspect --format {{json .}} "):
		volume := map[string]any{
			"Name": "homeos_demo_config", "Driver": "local",
			"Mountpoint": filepath.Join(e.dockerRoot, "volumes", "homeos_demo_config", "_data"),
			"Labels":     map[string]string{"io.homeos.managed": "true", "io.homeos.app-id": "demo", "io.homeos.data-name": "config"},
			"Options":    map[string]string{},
		}
		data, err := json.Marshal(volume)
		return data, err
	case strings.HasPrefix(joined, "ps --filter volume="):
		return nil, nil
	default:
		return nil, errors.New("unexpected Docker operation in encrypted update-backup test")
	}
}
