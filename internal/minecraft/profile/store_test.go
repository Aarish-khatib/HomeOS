package profile

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testStore(t *testing.T) *Store {
	t.Helper()
	store, err := Open(filepath.Join(t.TempDir(), "profiles"))
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func TestOpenRejectsFilesystemRootWithoutChangingPermissions(t *testing.T) {
	before, err := os.Stat(string(filepath.Separator))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(string(filepath.Separator)); err == nil {
		t.Fatal("accepted the filesystem root as a profile root")
	}
	after, err := os.Stat(string(filepath.Separator))
	if err != nil {
		t.Fatal(err)
	}
	if before.Mode().Perm() != after.Mode().Perm() {
		t.Fatalf("filesystem root permissions changed from %o to %o", before.Mode().Perm(), after.Mode().Perm())
	}
}

func TestOpenRejectsSharedDirectoriesWithoutChangingThem(t *testing.T) {
	parent := t.TempDir()
	sharedRoot := filepath.Join(parent, "shared-profile-root")
	if err := os.Mkdir(sharedRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(sharedRoot); err == nil {
		t.Fatal("accepted an existing shared profile root")
	}
	rootInfo, err := os.Stat(sharedRoot)
	if err != nil || rootInfo.Mode().Perm() != 0o755 {
		t.Fatalf("shared profile root was changed: mode=%v err=%v", rootInfo.Mode().Perm(), err)
	}

}

func TestOpenRejectsSymlinkRoot(t *testing.T) {
	target := filepath.Join(t.TempDir(), "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "profile-link")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks are unavailable: %v", err)
	}
	if _, err := Open(link); err == nil {
		t.Fatal("accepted a symlinked profile root")
	}
	if _, err := os.Stat(filepath.Join(target, "instances")); !os.IsNotExist(err) {
		t.Fatalf("opening symlink root modified its target: %v", err)
	}
}

func testJava() Java {
	return Java{MajorVersion: 21, Source: RuntimeManaged, HomePath: "runtime/java-21"}
}

func TestCreateGetAndResolvePortableProfilePaths(t *testing.T) {
	store := testStore(t)
	instance, err := store.Create("Survival with Friends", "1.21.1", Loader{Kind: LoaderFabric, Version: "0.16.9"}, testJava(), Memory{MinimumMiB: 1024, MaximumMiB: 4096}, &Migration{
		Source: MigrationPrism, SourceID: "instance-1", ImportedAt: time.Now().UTC(), SourceFormat: "prism-v1",
	})
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := store.Get(instance.ID)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Name != instance.Name || loaded.Loader != instance.Loader || loaded.Migration == nil || loaded.Migration.Source != MigrationPrism {
		t.Fatalf("unexpected loaded profile: %#v", loaded)
	}
	resolved, err := store.ResolvePath(instance.ID, "worlds")
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(store.instanceRoot(instance.ID), "game", "saves")
	if resolved != want || !strings.HasPrefix(resolved, store.instanceRoot(instance.ID)+string(filepath.Separator)) {
		t.Fatalf("resolved path %q, want canonical path below %q", resolved, want)
	}
	listed, err := store.List()
	if err != nil || len(listed) != 1 || listed[0].ID != instance.ID {
		t.Fatalf("unexpected profile listing %#v, %v", listed, err)
	}
}

func TestHistoricalMinecraftVersionIDWithSpacesIsPathSafe(t *testing.T) {
	store := testStore(t)
	instance, err := store.Create("Historical", "1.14.2 Pre-Release 4", Loader{Kind: LoaderVanilla}, Java{MajorVersion: 8, Source: RuntimeSystem}, Memory{MinimumMiB: 1024, MaximumMiB: 4096}, nil)
	if err != nil {
		t.Fatalf("rejected an official historical version ID: %v", err)
	}
	if instance.GameVersion != "1.14.2 Pre-Release 4" {
		t.Fatalf("stored version ID %q", instance.GameVersion)
	}
	for _, unsafe := range []string{"1.14/escape", "1.14\\escape", "1.14:escape", " 1.14", "1.14 "} {
		if _, err := store.Create("Unsafe", unsafe, Loader{Kind: LoaderVanilla}, Java{MajorVersion: 8, Source: RuntimeSystem}, Memory{MinimumMiB: 1024, MaximumMiB: 4096}, nil); err == nil {
			t.Errorf("accepted unsafe version ID %q", unsafe)
		}
	}
}

func TestUpdateIsAtomicAndRejectsStaleMetadata(t *testing.T) {
	store := testStore(t)
	instance, err := store.Create("Vanilla", "1.21.1", Loader{Kind: LoaderVanilla}, Java{MajorVersion: 21, Source: RuntimeSystem}, Memory{MinimumMiB: 1024, MaximumMiB: 4096}, nil)
	if err != nil {
		t.Fatal(err)
	}
	changes := Changes{Name: "Fabric profile", GameVersion: "1.21.1", Loader: Loader{Kind: LoaderFabric, Version: "0.16.9"}, Java: testJava(), Memory: Memory{MinimumMiB: 2048, MaximumMiB: 6144}}
	updated, err := store.Update(instance.ID, instance.UpdatedAt, changes)
	if err != nil {
		t.Fatal(err)
	}
	if updated.UpdatedAt.Equal(instance.UpdatedAt) || updated.Paths.Runtime != "runtime/java-21" {
		t.Fatalf("update did not publish new metadata: %#v", updated)
	}
	if replayed, err := store.Update(instance.ID, instance.UpdatedAt, changes); err != nil || replayed.UpdatedAt != updated.UpdatedAt {
		t.Fatalf("identical stale update replay was not idempotent: %#v %v", replayed, err)
	}
	changed := changes
	changed.Name = "Conflicting stale update"
	if _, err := store.Update(instance.ID, instance.UpdatedAt, changed); err == nil {
		t.Fatal("accepted a different update based on stale profile metadata")
	}
	loaded, err := store.Get(instance.ID)
	if err != nil || loaded.Name != changes.Name || loaded.Memory != changes.Memory {
		t.Fatalf("failed update replaced current metadata: %#v, %v", loaded, err)
	}
}

func TestMetadataPublicationIsPrivateAndNoOverwrite(t *testing.T) {
	store := testStore(t)
	instance, err := store.Create("Private", "1.21.1", Loader{Kind: LoaderVanilla}, Java{MajorVersion: 21, Source: RuntimeSystem}, Memory{MinimumMiB: 1024, MaximumMiB: 4096}, nil)
	if err != nil {
		t.Fatal(err)
	}
	metadata := store.recordPath(instance.ID)
	info, err := os.Stat(metadata)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("metadata mode is %o, want 0600", info.Mode().Perm())
	}
	if err := writeRecord(metadata, instance, false); err == nil {
		t.Fatal("no-overwrite metadata publication replaced an existing record")
	}
	loaded, err := store.Get(instance.ID)
	if err != nil || loaded.Name != instance.Name {
		t.Fatalf("existing metadata was changed: %#v, %v", loaded, err)
	}
}

func TestExportRecordIsPortableAndContainsNoAbsolutePaths(t *testing.T) {
	store := testStore(t)
	instance, err := store.Create("Offline", "25w14a", Loader{Kind: LoaderVanilla}, Java{MajorVersion: 21, Source: RuntimeSystem}, Memory{MinimumMiB: 1024, MaximumMiB: 4096}, nil)
	if err != nil {
		t.Fatal(err)
	}
	record, err := store.ExportRecord(instance.ID)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(record), store.root) || strings.Contains(string(record), "token") || strings.Contains(string(record), "executable") {
		t.Fatalf("export contains host-only or credential-like data: %s", record)
	}
	var roundTrip Instance
	if err := json.Unmarshal(record, &roundTrip); err != nil {
		t.Fatal(err)
	}
	if err := roundTrip.Validate(); err != nil {
		t.Fatalf("exported record is not portable metadata: %v", err)
	}
}

func TestRejectsUnsafeNamesPathsLoadersAndJavaMetadata(t *testing.T) {
	for _, name := range []string{"", " name", "name/escape", "name\\escape", "bad\x00name", strings.Repeat("x", 81)} {
		if err := ValidateName(name); err == nil {
			t.Errorf("accepted unsafe name %q", name)
		}
	}
	for _, path := range []string{"", "/etc/passwd", "../outside", "game/../../outside", `game\\outside`, "C:/outside", "game//saves", "game/./saves"} {
		if err := ValidateRelativePath(path); err == nil {
			t.Errorf("accepted unsafe path %q", path)
		}
	}
	if err := (Loader{Kind: LoaderFabric, Version: "../../escape"}).Validate(); err == nil {
		t.Fatal("accepted loader version as a path")
	}
	if err := (Java{MajorVersion: 21, Source: RuntimeSystem, HomePath: "/usr/bin/java"}).Validate(); err == nil {
		t.Fatal("accepted an absolute host Java path")
	}
}

func TestResolvePathRejectsSymlinkTraversal(t *testing.T) {
	store := testStore(t)
	instance, err := store.Create("Symlink test", "1.21.1", Loader{Kind: LoaderVanilla}, Java{MajorVersion: 21, Source: RuntimeSystem}, Memory{MinimumMiB: 1024, MaximumMiB: 4096}, nil)
	if err != nil {
		t.Fatal(err)
	}
	worlds := filepath.Join(store.instanceRoot(instance.ID), "game", "saves")
	if err := os.Remove(worlds); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	if err := os.Symlink(outside, worlds); err != nil {
		t.Skipf("symlinks are unavailable: %v", err)
	}
	if _, err := store.ResolvePath(instance.ID, "worlds"); err == nil {
		t.Fatal("resolved a symlink outside the instance root")
	}
}

func TestOpenManagedDirAndFileRejectSymlinkComponents(t *testing.T) {
	store := testStore(t)
	instance, err := store.Create("No symlinks", "1.21.1", Loader{Kind: LoaderVanilla}, Java{MajorVersion: 21, Source: RuntimeSystem}, Memory{MinimumMiB: 1024, MaximumMiB: 4096}, nil)
	if err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	configPath := filepath.Join(store.instanceRoot(instance.ID), "game", "config")
	if err := os.RemoveAll(configPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, configPath); err != nil {
		t.Skipf("symlinks are unavailable: %v", err)
	}
	if _, err := store.OpenManagedDir(instance.ID, "config"); err == nil {
		t.Fatal("opened a managed directory through a symlink")
	}
	if _, err := store.OpenManagedFile(instance.ID, "game", "config/escaped.txt", ManagedCreateNewFile); err == nil {
		t.Fatal("opened a managed file through a symlinked parent")
	}
	if _, err := os.Stat(filepath.Join(outside, "escaped.txt")); !os.IsNotExist(err) {
		t.Fatalf("symlink traversal created a file outside the instance: %v", err)
	}
}

func TestOpenFileAtRemainsAnchoredAfterPathSwap(t *testing.T) {
	store := testStore(t)
	instance, err := store.Create("Anchored handle", "1.21.1", Loader{Kind: LoaderVanilla}, Java{MajorVersion: 21, Source: RuntimeSystem}, Memory{MinimumMiB: 1024, MaximumMiB: 4096}, nil)
	if err != nil {
		t.Fatal(err)
	}
	directory, err := store.OpenManagedDir(instance.ID, "config")
	if err != nil {
		t.Fatal(err)
	}
	defer directory.Close()
	originalPath := filepath.Join(store.instanceRoot(instance.ID), "game", "config")
	anchoredPath := originalPath + "-held"
	if err := os.Rename(originalPath, anchoredPath); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	if err := os.Symlink(outside, originalPath); err != nil {
		t.Skipf("symlinks are unavailable: %v", err)
	}
	file, err := directory.OpenFile("created-after-swap.txt", ManagedCreateNewFile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteString("confined"); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(anchoredPath, "created-after-swap.txt")); err != nil {
		t.Fatalf("descriptor did not remain attached to the original directory: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outside, "created-after-swap.txt")); !os.IsNotExist(err) {
		t.Fatalf("descriptor operation escaped after path swap: %v", err)
	}
}

func TestGetRejectsMetadataSymlink(t *testing.T) {
	store := testStore(t)
	instance, err := store.Create("Symlink metadata", "1.21.1", Loader{Kind: LoaderVanilla}, Java{MajorVersion: 21, Source: RuntimeSystem}, Memory{MinimumMiB: 1024, MaximumMiB: 4096}, nil)
	if err != nil {
		t.Fatal(err)
	}
	metadata := store.recordPath(instance.ID)
	if err := os.Remove(metadata); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside.json")
	if err := os.WriteFile(outside, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, metadata); err != nil {
		t.Skipf("symlinks are unavailable: %v", err)
	}
	if _, err := store.Get(instance.ID); err == nil {
		t.Fatal("read metadata through a symlink")
	}
}
