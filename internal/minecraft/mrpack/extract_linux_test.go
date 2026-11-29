//go:build linux

package mrpack

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestExtractOverridesIntoPrivateStageLayersSideFilesOverCommon(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("staging tests require a protected root-owned parent")
	}
	archive := testArchive(t, []archiveEntry{
		{name: "modrinth.index.json", contents: strings.Replace(validIndex(""), `"files":[{}]`, `"files":[]`, 1)},
		{name: "overrides/config/settings.txt", contents: "common"},
		{name: "overrides/resourcepacks/household.zip", contents: "resource-pack"},
		{name: "client-overrides/config/settings.txt", contents: "client"},
		{name: "server-overrides/config/settings.txt", contents: "server"},
	})
	root, err := os.MkdirTemp("/root", "homeos-mrpack-stage-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(root)
	rootFD, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(rootFD)
	pack, err := ExtractOverridesIntoStage(bytes.NewReader(archive), int64(len(archive)), Client, rootFD)
	if err != nil {
		t.Fatal(err)
	}
	if len(pack.Overrides) != 3 {
		t.Fatalf("selected override plan = %#v", pack.Overrides)
	}
	settings, err := os.ReadFile(root + "/config/settings.txt")
	if err != nil || string(settings) != "client" {
		t.Fatalf("side override contents = %q, %v", settings, err)
	}
	resourcePack, err := os.ReadFile(root + "/resourcepacks/household.zip")
	if err != nil || string(resourcePack) != "resource-pack" {
		t.Fatalf("common override contents = %q, %v", resourcePack, err)
	}
	if _, err := os.Stat(root + "/server-overrides"); !os.IsNotExist(err) {
		t.Fatalf("opposite-side override was extracted: %v", err)
	}
}

func TestExtractOverridesIntoStageRejectsSymlinkParentAndExistingFile(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("staging tests require protected root-owned paths")
	}
	archive := testArchive(t, []archiveEntry{
		{name: "modrinth.index.json", contents: strings.Replace(validIndex(""), `"files":[{}]`, `"files":[]`, 1)},
		{name: "overrides/config/settings.txt", contents: "attacker"},
	})
	for _, setup := range []string{"symlink parent", "existing file"} {
		t.Run(setup, func(t *testing.T) {
			root, err := os.MkdirTemp("/root", "homeos-mrpack-reject-test-")
			if err != nil {
				t.Fatal(err)
			}
			defer os.RemoveAll(root)
			outside := root + "-outside"
			if err := os.Mkdir(outside, 0o700); err != nil {
				t.Fatal(err)
			}
			defer os.RemoveAll(outside)
			if setup == "symlink parent" {
				if err := os.Symlink(outside, root+"/config"); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.Mkdir(root+"/config", 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(root+"/config/settings.txt", []byte("preserve"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			rootFD, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(rootFD)
			if _, err := ExtractOverridesIntoStage(bytes.NewReader(archive), int64(len(archive)), Client, rootFD); err == nil {
				t.Fatal("accepted an unsafe or conflicting destination")
			}
			if setup == "symlink parent" {
				if _, err := os.Stat(outside + "/settings.txt"); !os.IsNotExist(err) {
					t.Fatalf("symlink target was modified: %v", err)
				}
			} else {
				contents, err := os.ReadFile(root + "/config/settings.txt")
				if err != nil || string(contents) != "preserve" {
					t.Fatalf("existing staged file changed: %q, %v", contents, err)
				}
			}
		})
	}
}
