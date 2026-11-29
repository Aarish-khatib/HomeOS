package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"homeos/internal/appbackup"
	"homeos/internal/appsecrets"
	"homeos/internal/manifest"
	"homeos/internal/runtime/compose"
	"homeos/internal/store"
)

type storageAppReader struct{ app store.App }

func (r storageAppReader) GetApp(_ context.Context, appID string) (store.App, error) {
	if appID != r.app.ID {
		return store.App{}, os.ErrNotExist
	}
	return r.app, nil
}

type storageUnusedExecutor struct{}

func (storageUnusedExecutor) Run(context.Context, string, string, ...string) ([]byte, error) {
	return nil, nil
}

func TestReadAppStorageReportsOnlyManifestSecretPresence(t *testing.T) {
	resources := manifest.Resources{IdleMemoryMiB: 64, ExpectedMemoryMiB: 128, MaxMemoryMiB: 512, ExpectedDiskMiB: 64, MaxDiskMiB: 1024, CPUCores: 1}
	app := manifest.Manifest{
		SchemaVersion: 1, AppID: "demo", Publisher: "Test Publisher", Source: "https://github.com/example/demo",
		Version: "1.0.0", License: "MIT", Architectures: []string{"amd64"},
		Services:  []manifest.Service{{Name: "web", Image: "ghcr.io/example/demo@sha256:" + strings.Repeat("a", 64), Secrets: []string{"token", "missing"}, Resources: resources}},
		Resources: resources, UpdatePolicy: "manual", RemovalPolicy: "keep-data",
	}
	raw, err := json.Marshal(app)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := manifest.Parse(raw)
	if err != nil {
		t.Fatalf("manifest.Parse() = %v", err)
	}
	digest, err := parsed.Digest()
	if err != nil {
		t.Fatal(err)
	}
	storeRecord := store.App{ID: app.AppID, Digest: digest, State: "installed", Manifest: raw}
	secretStore := appsecrets.Store{Root: filepath.Join(t.TempDir(), "app-secrets")}
	if err := secretStore.Set(app.AppID, "token", []byte("private-value")); err != nil {
		t.Fatal(err)
	}
	controller := appBackupController{
		secrets: secretStore,
		api: appbackup.AppBackupAPI{Manager: appbackup.Manager{
			Apps: storageAppReader{app: storeRecord}, Executor: storageUnusedExecutor{}, ComposeBin: "docker", ProjectRoot: t.TempDir(),
		}},
	}
	inventory, err := controller.ReadAppStorage(context.Background(), parsed)
	if err != nil {
		t.Fatalf("ReadAppStorage() = %v", err)
	}
	if len(inventory.Volumes) != 0 || len(inventory.Secrets) != 2 || inventory.Secrets[0].Secret != "missing" || inventory.Secrets[0].Status != "unset" || inventory.Secrets[1].Secret != "token" || inventory.Secrets[1].Status != "set" {
		t.Fatalf("unexpected inventory: %#v", inventory)
	}
	encoded, err := json.Marshal(inventory)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "private-value") || strings.Contains(string(encoded), secretStore.Root) {
		t.Fatalf("inventory contains secret content or a path: %s", encoded)
	}
}

func TestReadAppStorageFailsClosedOnUnsafeSecretDirectory(t *testing.T) {
	resources := manifest.Resources{IdleMemoryMiB: 64, ExpectedMemoryMiB: 128, MaxMemoryMiB: 512, ExpectedDiskMiB: 64, MaxDiskMiB: 1024, CPUCores: 1}
	app := manifest.Manifest{
		SchemaVersion: 1, AppID: "demo", Publisher: "Test Publisher", Source: "https://github.com/example/demo",
		Version: "1.0.0", License: "MIT", Architectures: []string{"amd64"},
		Services:  []manifest.Service{{Name: "web", Image: "ghcr.io/example/demo@sha256:" + strings.Repeat("a", 64), Secrets: []string{"token"}, Resources: resources}},
		Resources: resources, UpdatePolicy: "manual", RemovalPolicy: "keep-data",
	}
	raw, err := json.Marshal(app)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := manifest.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := parsed.Digest()
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(t.TempDir(), "app-secrets")
	secretStore := appsecrets.Store{Root: root}
	if err := secretStore.Set(app.AppID, "token", []byte("private-value")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(root, app.AppID), 0755); err != nil {
		t.Fatal(err)
	}
	controller := appBackupController{
		secrets: secretStore,
		api: appbackup.AppBackupAPI{Manager: appbackup.Manager{
			Apps:     storageAppReader{app: store.App{ID: app.AppID, Digest: digest, State: "installed", Manifest: raw}},
			Executor: storageUnusedExecutor{}, ComposeBin: "docker", ProjectRoot: t.TempDir(),
		}},
	}
	if _, err := controller.ReadAppStorage(context.Background(), parsed); err == nil {
		t.Fatal("ReadAppStorage() accepted an unsafe secret directory")
	}
}

var _ compose.Executor = storageUnusedExecutor{}
