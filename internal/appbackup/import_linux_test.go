//go:build linux

package appbackup

import (
	"archive/tar"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
	"golang.org/x/sys/unix"
	"homeos/internal/volumearchive"
)

func TestPortableImportRoundTripIntoEmptyDeclaredSubtree(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("portable import requires root-owned Docker fixtures and identity files")
	}
	_, stored := backupAppWithExport(t, "stopped")
	dockerRoot, err := os.MkdirTemp("/run", "homeos-test-import-docker-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dockerRoot)
	if err := os.Mkdir(filepath.Join(dockerRoot, "volumes"), 0o700); err != nil {
		t.Fatal(err)
	}
	volumeRoot := filepath.Join(dockerRoot, "volumes", "homeos_demo_config", "_data")
	target := filepath.Join(volumeRoot, "UserFiles", "Sync")
	if err := os.MkdirAll(target, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(volumeRoot, "ServiceConfig"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "note.txt"), []byte("round-trip payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(volumeRoot, "ServiceConfig", "keep"), []byte("sibling stays"), 0o600); err != nil {
		t.Fatal(err)
	}
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	identityDir, err := os.MkdirTemp("/run", "homeos-test-identity-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(identityDir)
	identityFile := filepath.Join(identityDir, "identity.txt")
	if err := os.WriteFile(identityFile, []byte(identity.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	outputDir := t.TempDir()
	archive := filepath.Join(outputDir, "sync.tar.age")
	executor := &fakeExecutor{dockerRoot: dockerRoot}
	manager := testManager(t, stored, executor, &fakeOutputFilesystem{available: 2 << 30})
	manager.Recipients = []string{identity.Recipient().String()}
	if _, err := manager.Export(context.Background(), "demo", "sync", archive); err != nil {
		t.Fatalf("Export() error: %v", err)
	}
	if err := os.Remove(filepath.Join(target, "note.txt")); err != nil {
		t.Fatal(err)
	}
	manager.IdentityFile = identityFile
	result, err := manager.Import(context.Background(), "demo", "sync", archive)
	if err != nil {
		t.Fatalf("Import() error: %v", err)
	}
	if result.AppID != "demo" || result.ExportName != "sync" || result.Entries != 1 || result.DataBytes != int64(len("round-trip payload")) {
		t.Fatalf("Import() result = %#v", result)
	}
	if got, err := os.ReadFile(filepath.Join(target, "note.txt")); err != nil || string(got) != "round-trip payload" {
		t.Fatalf("imported payload=%q err=%v", got, err)
	}
	if got, err := os.ReadFile(filepath.Join(volumeRoot, "ServiceConfig", "keep")); err != nil || string(got) != "sibling stays" {
		t.Fatalf("sibling payload=%q err=%v", got, err)
	}
	if got, err := os.ReadFile(archive); err != nil || len(got) == 0 {
		t.Fatalf("source archive changed or disappeared: %v", err)
	}
}

func TestPortableImportRejectsNonEmptyTargetAndWrongIdentity(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("portable import requires root-owned fixtures")
	}
	_, stored := backupAppWithExport(t, "stopped")
	dockerRoot, err := os.MkdirTemp("/run", "homeos-test-import-docker-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dockerRoot)
	if err := os.Mkdir(filepath.Join(dockerRoot, "volumes"), 0o700); err != nil {
		t.Fatal(err)
	}
	volumeRoot := filepath.Join(dockerRoot, "volumes", "homeos_demo_config", "_data")
	target := filepath.Join(volumeRoot, "UserFiles", "Sync")
	if err := os.MkdirAll(target, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "existing"), []byte("preserve"), 0o600); err != nil {
		t.Fatal(err)
	}
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	wrong, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	identityDir, err := os.MkdirTemp("/run", "homeos-test-identity-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(identityDir)
	identityFile := filepath.Join(identityDir, "identity.txt")
	if err := os.WriteFile(identityFile, []byte(identity.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(t.TempDir(), "sync.tar.age")
	manager := testManager(t, stored, &fakeExecutor{dockerRoot: dockerRoot}, &fakeOutputFilesystem{available: 2 << 30})
	manager.Recipients = []string{identity.Recipient().String()}
	if _, err := manager.Export(context.Background(), "demo", "sync", archive); err != nil {
		t.Fatalf("Export() error: %v", err)
	}
	manager.IdentityFile = identityFile
	if _, err := manager.Import(context.Background(), "demo", "sync", archive); err == nil || !strings.Contains(err.Error(), "to be empty") {
		t.Fatalf("Import() non-empty target error = %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(target, "existing")); err != nil || string(got) != "preserve" {
		t.Fatalf("existing payload=%q err=%v", got, err)
	}
	if err := os.Remove(filepath.Join(target, "existing")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(identityFile, []byte(wrong.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Import(context.Background(), "demo", "sync", archive); err == nil {
		t.Fatal("Import() accepted the wrong age identity")
	}
	if entries, err := os.ReadDir(target); err != nil || len(entries) != 0 {
		t.Fatalf("wrong-identity import changed target: %v err=%v", entries, err)
	}
}

func TestPortableImportFailureBoundariesRecoverSafely(t *testing.T) {
	cases := []struct {
		name      string
		committed bool
		configure func(*Manager)
	}{
		{
			name: "initial journal",
			configure: func(manager *Manager) {
				manager.importOps.writeJournal = func(int, portableImportJournal) error { return unix.EIO }
			},
		},
		{
			name: "payload identity journal",
			configure: func(manager *Manager) {
				manager.importOps.writeJournal = func(fd int, journal portableImportJournal) error {
					if journal.PayloadInode != 0 {
						return unix.EIO
					}
					return writePortableImportJournal(fd, journal)
				}
			},
		},
		{
			name: "archive extraction",
			configure: func(manager *Manager) {
				manager.importOps.extractArchive = func(int, int, volumearchive.RootMetadata, volumearchive.Limits) (volumearchive.Report, error) {
					return volumearchive.Report{}, unix.EIO
				}
			},
		},
		{
			name: "ready journal",
			configure: func(manager *Manager) {
				manager.importOps.writeJournal = func(fd int, journal portableImportJournal) error {
					if journal.State == "ready" {
						return unix.EIO
					}
					return writePortableImportJournal(fd, journal)
				}
			},
		},
		{
			name: "swapping journal",
			configure: func(manager *Manager) {
				manager.importOps.writeJournal = func(fd int, journal portableImportJournal) error {
					if journal.State == "swapping" {
						return unix.EIO
					}
					return writePortableImportJournal(fd, journal)
				}
			},
		},
		{
			name: "atomic exchange",
			configure: func(manager *Manager) {
				manager.importOps.renameAt = func(int, string, int, string, uint) error { return unix.EIO }
			},
		},
		{
			name: "parent sync after exchange",
			configure: func(manager *Manager) {
				exchanged, injected := false, false
				manager.importOps.renameAt = func(oldFD int, oldName string, newFD int, newName string, flags uint) error {
					if err := unix.Renameat2(oldFD, oldName, newFD, newName, flags); err != nil {
						return err
					}
					if flags == unix.RENAME_EXCHANGE {
						exchanged = true
					}
					return nil
				}
				manager.importOps.syncDirectory = func(fd int) error {
					if exchanged && !injected {
						exchanged = false
						injected = true
						return unix.EIO
					}
					return unix.Fsync(fd)
				}
			},
		},
		{
			name: "commit journal",
			configure: func(manager *Manager) {
				manager.importOps.writeJournal = func(fd int, journal portableImportJournal) error {
					if journal.State == "committed" {
						return unix.EIO
					}
					return writePortableImportJournal(fd, journal)
				}
			},
		},
		{
			name:      "committed old-target cleanup",
			committed: true,
			configure: func(manager *Manager) {
				committed, failed := false, false
				manager.importOps.writeJournal = func(fd int, journal portableImportJournal) error {
					if err := writePortableImportJournal(fd, journal); err != nil {
						return err
					}
					committed = journal.State == "committed"
					return nil
				}
				manager.importOps.removeTree = func(parentFD int, name string, device, inode uint64) error {
					if committed && name == "payload" && !failed {
						failed = true
						return unix.EIO
					}
					return removeTreeAtExpected(parentFD, name, device, inode)
				}
			},
		},
		{
			name:      "committed cleanup directory sync",
			committed: true,
			configure: func(manager *Manager) {
				committed, oldTargetRemoved, failed := false, false, false
				manager.importOps.writeJournal = func(fd int, journal portableImportJournal) error {
					if err := writePortableImportJournal(fd, journal); err != nil {
						return err
					}
					committed = journal.State == "committed"
					return nil
				}
				manager.importOps.removeTree = func(parentFD int, name string, device, inode uint64) error {
					if err := removeTreeAtExpected(parentFD, name, device, inode); err != nil {
						return err
					}
					if committed && name == "payload" {
						oldTargetRemoved = true
					}
					return nil
				}
				manager.importOps.syncDirectory = func(fd int) error {
					if committed && oldTargetRemoved && !failed {
						failed = true
						return unix.EIO
					}
					return unix.Fsync(fd)
				}
			},
		},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			manager, archive, target, sibling, volumesRoot := newPortableImportTestFixture(t)
			test.configure(manager)
			if _, err := manager.Import(context.Background(), "demo", "sync", archive); err == nil {
				t.Fatal("injected import failure was ignored")
			}
			if err := manager.RecoverImports(context.Background()); err != nil {
				t.Fatalf("RecoverImports() after injected failure: %v", err)
			}
			if test.committed {
				if got, err := os.ReadFile(filepath.Join(target, "note.txt")); err != nil || string(got) != "round-trip payload" {
					t.Fatalf("committed import data=%q error=%v", got, err)
				}
			} else if entries, err := os.ReadDir(target); err != nil || len(entries) != 0 {
				t.Fatalf("uncommitted target entries=%v error=%v", entries, err)
			}
			if got, err := os.ReadFile(sibling); err != nil || string(got) != "sibling stays" {
				t.Fatalf("sibling data=%q error=%v", got, err)
			}
			entries, err := os.ReadDir(volumesRoot)
			if err != nil {
				t.Fatal(err)
			}
			for _, entry := range entries {
				if strings.HasPrefix(entry.Name(), portableImportTransactionPrefix) {
					t.Fatalf("import transaction remains after recovery: %q", entry.Name())
				}
			}
		})
	}
}

func newPortableImportTestFixture(t *testing.T) (*Manager, string, string, string, string) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("portable import requires root-owned Docker fixtures and identity files")
	}
	_, stored := backupAppWithExport(t, "stopped")
	dockerRoot, err := os.MkdirTemp("/run", "homeos-test-import-failures-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dockerRoot) })
	volumesRoot := filepath.Join(dockerRoot, "volumes")
	if err := os.Mkdir(volumesRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	volumeRoot := filepath.Join(volumesRoot, "homeos_demo_config", "_data")
	target := filepath.Join(volumeRoot, "UserFiles", "Sync")
	sibling := filepath.Join(volumeRoot, "ServiceConfig", "keep")
	if err := os.MkdirAll(target, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(sibling), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "note.txt"), []byte("round-trip payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sibling, []byte("sibling stays"), 0o600); err != nil {
		t.Fatal(err)
	}
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	identityDir, err := os.MkdirTemp("/run", "homeos-test-import-identity-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(identityDir) })
	identityFile := filepath.Join(identityDir, "identity.txt")
	if err := os.WriteFile(identityFile, []byte(identity.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(t.TempDir(), "sync.tar.age")
	manager := testManager(t, stored, &fakeExecutor{dockerRoot: dockerRoot}, &fakeOutputFilesystem{available: 2 << 30})
	manager.Recipients = []string{identity.Recipient().String()}
	if _, err := manager.Export(context.Background(), "demo", "sync", archive); err != nil {
		t.Fatalf("Export() error: %v", err)
	}
	if err := os.Remove(filepath.Join(target, "note.txt")); err != nil {
		t.Fatal(err)
	}
	manager.IdentityFile = identityFile
	return &manager, archive, target, sibling, volumesRoot
}

func TestNormalizePortableArchiveRequiresStrictMetadata(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("portable archive normalization uses private /run staging")
	}
	// An invalid first-member archive must be rejected before any destination is opened.
	path := filepath.Join(t.TempDir(), "invalid.tar")
	if err := os.WriteFile(path, []byte("not a tar archive"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := normalizePortableArchive(path, DefaultMaxArchiveBytes); err == nil {
		t.Fatal("normalizer accepted an archive without the fixed metadata member")
	}
	for _, test := range []struct {
		name     string
		metadata string
		link     string
	}{
		{name: "unknown metadata field", metadata: `{"format":"homeos-app-data-export","unknown":true}`},
		{name: "duplicate metadata field", metadata: `{"format":"homeos-app-data-export","format":"homeos-app-data-export"}`},
		{name: "trailing JSON", metadata: `{"format":"homeos-app-data-export"}{}`},
		{name: "escaping symlink", metadata: `{}`, link: "../../etc/passwd"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var content bytes.Buffer
			writer := tar.NewWriter(&content)
			if err := writer.WriteHeader(&tar.Header{Name: "homeos-export.json", Typeflag: tar.TypeReg, Mode: 0o600, Uid: 0, Gid: 0, Size: int64(len(test.metadata))}); err != nil {
				t.Fatal(err)
			}
			if _, err := writer.Write([]byte(test.metadata)); err != nil {
				t.Fatal(err)
			}
			if test.link != "" {
				if err := writer.WriteHeader(&tar.Header{Name: "link", Typeflag: tar.TypeSymlink, Mode: 0o600, Uid: 0, Gid: 0, Linkname: test.link}); err != nil {
					t.Fatal(err)
				}
			}
			if err := writer.Close(); err != nil {
				t.Fatal(err)
			}
			archivePath := filepath.Join(t.TempDir(), "candidate.tar")
			if err := os.WriteFile(archivePath, content.Bytes(), 0o600); err != nil {
				t.Fatal(err)
			}
			if fd, _, err := normalizePortableArchive(archivePath, DefaultMaxArchiveBytes); err == nil {
				unix.Close(fd)
				t.Fatal("normalizer accepted unsafe portable archive")
			}
		})
	}
}
