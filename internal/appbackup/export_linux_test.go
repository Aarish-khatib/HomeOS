//go:build linux

package appbackup

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
	"golang.org/x/sys/unix"

	"homeos/internal/manifest"
	"homeos/internal/store"
)

func TestExportCreatesEncryptedDeclaredSubpathOnly(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("portable app export tests require root-owned encrypted output")
	}
	_, stored := backupAppWithExport(t, "stopped")
	dockerRoot := t.TempDir()
	volumeRoot := filepath.Join(dockerRoot, "volumes", "homeos_demo_config", "_data")
	selected := filepath.Join(volumeRoot, "UserFiles", "Sync")
	if err := os.MkdirAll(filepath.Join(selected, "Documents"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(selected, "Documents", "note.txt"), []byte("portable content"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(volumeRoot, "ServiceConfig"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(volumeRoot, "ServiceConfig", "secret"), []byte("must not leave the app"), 0o600); err != nil {
		t.Fatal(err)
	}
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	outputDir := t.TempDir()
	outputPath := filepath.Join(outputDir, "sync-files.tar.age")
	manager := testManager(t, stored, &fakeExecutor{dockerRoot: dockerRoot}, &fakeOutputFilesystem{available: 2 << 30})
	manager.Recipients = []string{identity.Recipient().String()}
	result, err := manager.Export(context.Background(), "demo", "sync", outputPath)
	if err != nil {
		t.Fatalf("Export() error = %v", err)
	}
	if result.OutputName != filepath.Base(outputPath) || result.AppID != "demo" || result.ExportName != "sync" || result.Entries != 2 || result.DataBytes != int64(len("portable content")) || result.ArchiveBytes == 0 || result.CipherBytes == 0 {
		t.Fatalf("Export() result = %#v", result)
	}
	info, err := os.Stat(outputPath)
	if err != nil || info.Mode().Perm() != 0o600 || info.Size() != result.CipherBytes {
		t.Fatalf("encrypted output info=%v err=%v", info, err)
	}
	ciphertext, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	decrypted, err := age.Decrypt(bytes.NewReader(ciphertext), identity)
	if err != nil {
		t.Fatal(err)
	}
	reader := tar.NewReader(decrypted)
	var members []string
	var exportManifest portableExportManifest
	for {
		header, nextErr := reader.Next()
		if nextErr == io.EOF {
			break
		}
		if nextErr != nil {
			t.Fatal(nextErr)
		}
		members = append(members, header.Name)
		if header.Name == "homeos-export.json" {
			data, readErr := io.ReadAll(reader)
			if readErr != nil || json.Unmarshal(data, &exportManifest) != nil {
				t.Fatalf("portable manifest decode failed: %v", readErr)
			}
		}
	}
	if strings.Join(members, ",") != "homeos-export.json,Documents,Documents/note.txt" {
		t.Fatalf("portable export members = %v", members)
	}
	if exportManifest.Format != "homeos-app-data-export" || exportManifest.SchemaVersion != 1 || exportManifest.AppID != "demo" || exportManifest.ExportName != "sync" || exportManifest.Volume != "config" || exportManifest.Subpath != "UserFiles/Sync" || exportManifest.AppDigest != stored.Digest {
		t.Fatalf("portable export manifest = %#v", exportManifest)
	}
	if strings.Contains(string(ciphertext), "portable content") || strings.Contains(string(ciphertext), "must not leave the app") {
		t.Fatal("export ciphertext exposed app file contents")
	}
	if _, err := manager.Export(context.Background(), "demo", "not-declared", filepath.Join(outputDir, "other.tar.age")); err == nil {
		t.Fatal("Export() accepted an undeclared logical export")
	}
	if _, err := manager.Export(context.Background(), "demo", "sync", outputPath); err == nil {
		t.Fatal("Export() overwrote an existing portable export")
	}
}

func TestExportFilesystemFailuresRemovePartialOutput(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("portable app export tests require root-owned encrypted output")
	}
	tests := []struct {
		name           string
		configure      func(*Manager)
		expectedOutput string
	}{
		{name: "partial encrypted write", configure: func(manager *Manager) {
			manager.exportOps.encrypted.fileWriter = func(file *os.File) io.Writer {
				return &partialFailureWriter{writer: file, remaining: 24}
			}
		}},
		{name: "encrypted file sync", configure: func(manager *Manager) {
			manager.exportOps.encrypted.syncFile = func(*os.File) error { return unix.EIO }
		}},
		{name: "staging directory sync", configure: func(manager *Manager) {
			calls := 0
			manager.exportOps.encrypted.syncDirectory = func(fd int) error {
				calls++
				if calls == 1 {
					return unix.EIO
				}
				return unix.Fsync(fd)
			}
		}},
		{name: "published directory sync", configure: func(manager *Manager) {
			calls := 0
			manager.exportOps.syncDirectory = func(fd int) error {
				calls++
				if calls == 1 {
					return unix.EIO
				}
				return unix.Fsync(fd)
			}
		}},
		{name: "no-replace rename", configure: func(manager *Manager) {
			manager.exportOps.renameNoReplace = func(int, string, int, string) error { return unix.EIO }
		}},
		{name: "replacement inode remains untouched", expectedOutput: "foreign replacement", configure: func(manager *Manager) {
			manager.exportOps.renameNoReplace = func(oldFD int, oldPath string, newFD int, newPath string) error {
				if err := unix.Renameat2(oldFD, oldPath, newFD, newPath, unix.RENAME_NOREPLACE); err != nil {
					return err
				}
				if err := unix.Unlinkat(newFD, newPath, 0); err != nil {
					return err
				}
				fd, err := unix.Openat(newFD, newPath, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
				if err != nil {
					return err
				}
				file := os.NewFile(uintptr(fd), newPath)
				_, writeErr := file.WriteString("foreign replacement")
				closeErr := file.Close()
				return errors.Join(writeErr, closeErr)
			}
			manager.exportOps.syncDirectory = func(int) error { return unix.EIO }
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, stored := backupAppWithExport(t, "stopped")
			dockerRoot := t.TempDir()
			volumeRoot := filepath.Join(dockerRoot, "volumes", "homeos_demo_config", "_data")
			selected := filepath.Join(volumeRoot, "UserFiles", "Sync")
			if err := os.MkdirAll(selected, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(selected, "payload.txt"), []byte("private app data"), 0o600); err != nil {
				t.Fatal(err)
			}
			identity, err := age.GenerateX25519Identity()
			if err != nil {
				t.Fatal(err)
			}
			outputDir := t.TempDir()
			manager := testManager(t, stored, &fakeExecutor{dockerRoot: dockerRoot}, &fakeOutputFilesystem{available: 2 << 30})
			manager.Recipients = []string{identity.Recipient().String()}
			test.configure(&manager)
			_, exportErr := manager.Export(context.Background(), "demo", "sync", filepath.Join(outputDir, "sync-files.tar.age"))
			if exportErr == nil {
				t.Fatal("Export() accepted an injected filesystem failure")
			}
			if strings.Contains(exportErr.Error(), unix.EIO.Error()) {
				t.Fatalf("Export() leaked low-level filesystem error details: %v", exportErr)
			}
			entries, err := os.ReadDir(outputDir)
			if err != nil {
				t.Fatalf("read failed export output directory: %v", err)
			}
			if test.expectedOutput == "" {
				if len(entries) != 0 {
					t.Fatalf("failed export left filesystem entries=%v", entries)
				}
				return
			}
			if len(entries) != 1 || entries[0].Name() != "sync-files.tar.age" {
				t.Fatalf("failed export changed unrelated output entries=%v", entries)
			}
			contents, err := os.ReadFile(filepath.Join(outputDir, entries[0].Name()))
			if err != nil || string(contents) != test.expectedOutput {
				t.Fatalf("replacement file contents=%q err=%v", contents, err)
			}
		})
	}
}

type partialFailureWriter struct {
	writer    io.Writer
	remaining int
}

func (writer *partialFailureWriter) Write(data []byte) (int, error) {
	if writer.remaining <= 0 {
		return 0, unix.EIO
	}
	if len(data) > writer.remaining {
		n, err := writer.writer.Write(data[:writer.remaining])
		writer.remaining -= n
		if err != nil {
			return n, err
		}
		return n, unix.EIO
	}
	n, err := writer.writer.Write(data)
	writer.remaining -= n
	return n, err
}

func TestExportRequiresStoppedAppAndAgeRecipient(t *testing.T) {
	_, stored := backupAppWithExport(t, "running")
	dockerRoot := t.TempDir()
	outputDir := t.TempDir()
	manager := testManager(t, stored, &fakeExecutor{dockerRoot: dockerRoot}, &fakeOutputFilesystem{available: 2 << 30})
	if _, err := manager.Export(context.Background(), "demo", "sync", filepath.Join(outputDir, "sync.tar.age")); err == nil {
		t.Fatal("Export() accepted an app not marked stopped")
	}
	stored.State = "stopped"
	manager.Apps = appReader{app: stored}
	if _, err := manager.Export(context.Background(), "demo", "sync", filepath.Join(outputDir, "sync.tar.age")); err == nil {
		t.Fatal("Export() accepted missing age recipients")
	}
}

func TestExportRejectsRunningServicesAndVolumeAttachment(t *testing.T) {
	cases := []struct {
		name      string
		configure func(*fakeExecutor)
	}{
		{name: "HomeOS active", configure: func(executor *fakeExecutor) { executor.activeService = true }},
		{name: "Compose running", configure: func(executor *fakeExecutor) { executor.composeStatus = `[{"Service":"web","State":"running"}]` }},
		{name: "volume attached", configure: func(executor *fakeExecutor) { executor.attached = true }},
		{name: "Compose changed after archive", configure: func(executor *fakeExecutor) { executor.statusAfterFirstCheck = `[{"Service":"web","State":"running"}]` }},
		{name: "attachment appeared after archive", configure: func(executor *fakeExecutor) { executor.attachAfterFirstCheck = true }},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if os.Geteuid() != 0 {
				t.Skip("portable app export tests require root-owned encrypted output")
			}
			_, stored := backupAppWithExport(t, "stopped")
			dockerRoot := t.TempDir()
			volumeRoot := filepath.Join(dockerRoot, "volumes", "homeos_demo_config", "_data")
			if err := os.MkdirAll(filepath.Join(volumeRoot, "UserFiles", "Sync"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(volumeRoot, "UserFiles", "Sync", "file.txt"), []byte("data"), 0o600); err != nil {
				t.Fatal(err)
			}
			executor := &fakeExecutor{dockerRoot: dockerRoot}
			test.configure(executor)
			identity, err := age.GenerateX25519Identity()
			if err != nil {
				t.Fatal(err)
			}
			outputDir := t.TempDir()
			manager := testManager(t, stored, executor, &fakeOutputFilesystem{available: 2 << 30})
			manager.Recipients = []string{identity.Recipient().String()}
			if _, err := manager.Export(context.Background(), "demo", "sync", filepath.Join(outputDir, "sync.tar.age")); err == nil {
				t.Fatal("Export() accepted a live or changing runtime boundary")
			}
			entries, err := os.ReadDir(outputDir)
			if err != nil || len(entries) != 0 {
				t.Fatalf("failed export left output entries=%v err=%v", entries, err)
			}
		})
	}
}

func backupAppWithExport(t *testing.T, state string) (manifest.Manifest, store.App) {
	t.Helper()
	appManifest, stored := backupApp(t, state)
	raw := strings.Replace(string(stored.Manifest), `"updatePolicy":"manual"`, `"volumeExports":[{"name":"sync","volume":"config","subpath":"UserFiles/Sync"}],"updatePolicy":"manual"`, 1)
	if raw == string(stored.Manifest) {
		t.Fatal("could not add test volume export")
	}
	appManifest, err := manifest.Parse([]byte(raw))
	if err != nil {
		t.Fatalf("parse exported app manifest: %v", err)
	}
	digest, err := appManifest.Digest()
	if err != nil {
		t.Fatal(err)
	}
	stored.Manifest, stored.Digest = []byte(raw), digest
	return appManifest, stored
}
