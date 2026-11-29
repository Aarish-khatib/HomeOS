package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"homeos/internal/store"
)

func TestPublishRecoveryCodeIsPrivateAtomicAndNoReplace(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("output directories are required to be root-owned")
	}
	directory, err := os.MkdirTemp("/root", "homeos-owner-recovery-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(directory)
	path := filepath.Join(directory, "recovery-code")
	if err := publishRecoveryCode(path, "first-code"); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 || !info.Mode().IsRegular() {
		t.Fatalf("published file mode/type = %v, want regular 0600", info.Mode())
	}
	contents, err := os.ReadFile(path)
	if err != nil || string(contents) != "first-code\n" {
		t.Fatalf("published contents = %q, %v", contents, err)
	}
	if err := publishRecoveryCode(path, "second-code"); err == nil {
		t.Fatal("publication replaced an existing recovery file")
	}
	contents, err = os.ReadFile(path)
	if err != nil || string(contents) != "first-code\n" {
		t.Fatalf("existing file changed after rejected replacement: %q, %v", contents, err)
	}
}

func TestOpenDatabasePathPinsProtectedRegularFile(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the recovery command requires root-owned protected state")
	}
	directory, err := os.MkdirTemp("/root", "homeos-owner-recovery-db-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(directory)
	database := filepath.Join(directory, "homeos.db")
	if err := os.WriteFile(database, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	directoryHandle, pinnedPath, err := openDatabasePath(database)
	if err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(context.Background(), pinnedPath)
	if err != nil {
		directoryHandle.Close()
		t.Fatalf("open database through pinned directory: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := directoryHandle.Close(); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(directory, "database-link")
	if err := os.Symlink(database, link); err != nil {
		t.Fatal(err)
	}
	if handle, _, err := openDatabasePath(link); err == nil {
		handle.Close()
		t.Fatal("symlink database path was accepted")
	}
}

func TestMarshalDeviceListOmitsPublicKeysAndActivityMetadata(t *testing.T) {
	lastSeen := time.Now()
	encoded, err := marshalDeviceList([]store.Device{{
		ID: "lost-device", UserSubject: "owner", PublicKey: "public-key-must-not-be-shown", Label: "Lost phone", LastSeenAt: &lastSeen,
	}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "public-key-must-not-be-shown") || strings.Contains(string(encoded), "lastSeen") {
		t.Fatalf("device listing exposed unnecessary data: %s", encoded)
	}
	var rows []map[string]any
	if err := json.Unmarshal(encoded, &rows); err != nil || len(rows) != 1 || rows[0]["deviceId"] != "lost-device" || rows[0]["label"] != "Lost phone" {
		t.Fatalf("device summary = %s, err=%v", encoded, err)
	}
}

func TestOpenProtectedDirectoryRejectsSymlinkComponents(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("output directories are required to be root-owned")
	}
	root, err := os.MkdirTemp("/root", "homeos-owner-recovery-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(root)
	target := filepath.Join(root, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if directory, err := openProtectedDirectory(link); err == nil {
		directory.Close()
		t.Fatal("symlinked directory was accepted")
	}
}
