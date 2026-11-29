package main

import (
	"archive/zip"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"homeos/internal/minecraft/mrpack"
)

func TestSelectPlanFilesSupportsOptionalSelectionAndRequiredOnly(t *testing.T) {
	plan := mrpack.Pack{Files: []mrpack.File{
		{Path: "mods/required.jar"},
		{Path: "mods/optional.jar", Optional: true},
	}}

	required, err := selectPlanFiles(plan, true, nil)
	if err != nil || len(required.Files) != 1 || required.Files[0].Path != "mods/required.jar" {
		t.Fatalf("required-only plan = %#v, %v", required, err)
	}
	chosen, err := selectPlanFiles(plan, false, []string{"mods/optional.jar"})
	if err != nil || len(chosen.Files) != 2 || chosen.Files[1].Path != "mods/optional.jar" {
		t.Fatalf("selected plan = %#v, %v", chosen, err)
	}
	if _, err := selectPlanFiles(plan, true, []string{"mods/optional.jar"}); err == nil {
		t.Fatal("accepted conflicting optional selection flags")
	}
}

func TestExtractPackOverridesSafelyPublishesNewPrivateDirectoryOnce(t *testing.T) {
	archive := testPackArchive(t)
	base, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.MkdirTemp(base, "homeos-mrpack-cli-output-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(root)
	archiveFile, err := os.CreateTemp(root, "source-*.mrpack")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(archiveFile.Name())
	if _, err := archiveFile.Write(archive); err != nil {
		t.Fatal(err)
	}
	if err := archiveFile.Sync(); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "new-profile")
	published, err := extractPackOverridesSafely(archiveFile, int64(len(archive)), mrpack.Client, target)
	if err != nil || published != target {
		t.Fatalf("published target = %q, %v", published, err)
	}
	contents, err := os.ReadFile(filepath.Join(target, "config", "settings.txt"))
	if err != nil || string(contents) != "safe settings" {
		t.Fatalf("extracted override = %q, %v", contents, err)
	}
	info, err := os.Stat(target)
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("published directory mode = %v, %v", info, err)
	}
	if _, err := extractPackOverridesSafely(archiveFile, int64(len(archive)), mrpack.Client, target); err == nil {
		t.Fatal("replaced an existing target directory")
	}
	contents, err = os.ReadFile(filepath.Join(target, "config", "settings.txt"))
	if err != nil || string(contents) != "safe settings" {
		t.Fatalf("existing target changed after rejected replacement: %q, %v", contents, err)
	}
}

func TestExtractPackOverridesSafelyRejectsSymlinkParent(t *testing.T) {
	archive := testPackArchive(t)
	base, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.MkdirTemp(base, "homeos-mrpack-cli-link-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(root)
	archiveFile, err := os.CreateTemp(root, "source-*.mrpack")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(archiveFile.Name())
	if _, err := archiveFile.Write(archive); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(root, "outside")
	if err := os.Mkdir(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	if _, err := extractPackOverridesSafely(archiveFile, int64(len(archive)), mrpack.Client, filepath.Join(link, "new-profile")); err == nil {
		t.Fatal("followed a symlink in the target path")
	}
	if entries, err := os.ReadDir(outside); err != nil || len(entries) != 0 {
		t.Fatalf("symlink target was modified: %#v, %v", entries, err)
	}
}

func testPackArchive(t *testing.T) []byte {
	t.Helper()
	var output bytes.Buffer
	writer := zip.NewWriter(&output)
	entries := map[string]string{
		"modrinth.index.json":           `{"formatVersion":1,"game":"minecraft","versionId":"1.21.1","name":"Test pack","files":[],"dependencies":{"minecraft":"1.21.1"}}`,
		"overrides/config/settings.txt": "safe settings",
	}
	for name, content := range entries {
		file, err := writer.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(file, strings.NewReader(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return output.Bytes()
}
