package mrpack

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
)

func TestInspectModrinthArchiveReturnsTypedClientPlan(t *testing.T) {
	archive := testArchive(t, []archiveEntry{
		{name: "modrinth.index.json", contents: validIndex(`"path":"mods/client.jar","hashes":{"sha1":"` + strings.Repeat("a", 40) + `","sha512":"` + strings.Repeat("b", 128) + `"},"downloads":["https://cdn.modrinth.com/data/project/version/client.jar"],"fileSize":123,"env":{"client":"required","server":"unsupported"}`)},
		{name: "overrides/config/common.txt", contents: "common"},
		{name: "client-overrides/config/client.txt", contents: "client"},
		{name: "server-overrides/config/server.txt", contents: "server"},
	})
	pack, err := Inspect(bytes.NewReader(archive), int64(len(archive)), Client)
	if err != nil {
		t.Fatal(err)
	}
	if pack.Name != "Example Pack" || pack.Game != "minecraft" || pack.Dependencies["minecraft"] != "1.21.1" || len(pack.Files) != 1 {
		t.Fatalf("unexpected pack plan: %#v", pack)
	}
	if len(pack.Overrides) != 2 || pack.Overrides[0].Layer != "common" || pack.Overrides[1].Layer != "client" {
		t.Fatalf("unexpected client overrides: %#v", pack.Overrides)
	}
	commonDigest := sha256.Sum256([]byte("common"))
	if pack.Overrides[0].SHA256 != hex.EncodeToString(commonDigest[:]) {
		t.Fatalf("common override digest = %q", pack.Overrides[0].SHA256)
	}
}

func TestSelectFilesKeepsRequiredAndOnlyChosenOptionalFiles(t *testing.T) {
	pack := Pack{Files: []File{
		{Path: "mods/required.jar"},
		{Path: "mods/optional.jar", Optional: true},
		{Path: "mods/also-optional.jar", Optional: true},
	}}
	selected, err := SelectFiles(pack, []string{"mods/optional.jar"})
	if err != nil {
		t.Fatal(err)
	}
	if len(selected) != 2 || selected[0].Path != "mods/required.jar" || selected[1].Path != "mods/optional.jar" {
		t.Fatalf("selected files = %#v", selected)
	}
}

func TestSelectFilesRejectsRequiredUnknownDuplicateAndNonportableSelections(t *testing.T) {
	pack := Pack{Files: []File{{Path: "mods/required.jar"}, {Path: "mods/optional.jar", Optional: true}}}
	for name, paths := range map[string][]string{
		"required file": {"mods/required.jar"},
		"unknown file":  {"mods/missing.jar"},
		"duplicate":     {"mods/optional.jar", "mods/optional.jar"},
		"case alias":    {"mods/Optional.jar"},
		"traversal":     {"../optional.jar"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := SelectFiles(pack, paths); err == nil {
				t.Fatalf("accepted invalid optional selection %q", paths)
			}
		})
	}
}

func TestInspectModrinthArchiveRejectsTraversalAndSymlinks(t *testing.T) {
	valid := validIndex(`"path":"mods/client.jar","hashes":{"sha1":"` + strings.Repeat("a", 40) + `","sha512":"` + strings.Repeat("b", 128) + `"},"downloads":["https://cdn.modrinth.com/data/project/version/client.jar"],"fileSize":123`)
	traversal := testArchive(t, []archiveEntry{
		{name: "modrinth.index.json", contents: strings.Replace(valid, `"path":"mods/client.jar"`, `"path":"../escape.jar"`, 1)},
	})
	if _, err := Inspect(bytes.NewReader(traversal), int64(len(traversal)), Client); err == nil {
		t.Fatal("accepted a path traversal in the index")
	}
	symlink := testArchive(t, []archiveEntry{
		{name: "modrinth.index.json", contents: valid},
		{name: "overrides/config/link", contents: "target", mode: os.ModeSymlink | 0o777},
	})
	if _, err := Inspect(bytes.NewReader(symlink), int64(len(symlink)), Client); err == nil {
		t.Fatal("accepted a symlink archive entry")
	}
}

func TestInspectModrinthArchiveRejectsUnsafeURLsDuplicateDestinationsAndJSON(t *testing.T) {
	baseFile := `"path":"mods/client.jar","hashes":{"sha1":"` + strings.Repeat("a", 40) + `","sha512":"` + strings.Repeat("b", 128) + `"},"downloads":["https://cdn.modrinth.com/data/project/version/client.jar"],"fileSize":123`
	unsafeURL := strings.Replace(baseFile, "cdn.modrinth.com", "attacker.example", 1)
	index := validIndex(baseFile)
	duplicatePath := strings.Replace(index, `"files":[{`+baseFile+`}]`, `"files":[{`+baseFile+`},{`+baseFile+`}]`, 1)
	duplicateJSON := strings.Replace(index, `"game":"minecraft"`, `"game":"minecraft","game":"minecraft"`, 1)
	for name, contents := range map[string]string{
		"unsafe URL":         validIndex(unsafeURL),
		"duplicate path":     duplicatePath,
		"duplicate JSON key": duplicateJSON,
	} {
		t.Run(name, func(t *testing.T) {
			archive := testArchive(t, []archiveEntry{{name: "modrinth.index.json", contents: contents}})
			if _, err := Inspect(bytes.NewReader(archive), int64(len(archive)), Client); err == nil {
				t.Fatal("accepted unsafe Modrinth metadata")
			}
		})
	}
}

func TestInspectRejectsOutOfRangeArchiveAndSide(t *testing.T) {
	if _, err := Inspect(bytes.NewReader(nil), MaxArchiveBytes+1, Client); err == nil {
		t.Fatal("accepted an oversized archive")
	}
	archive := testArchive(t, []archiveEntry{{name: "modrinth.index.json", contents: validIndex(``)}})
	if _, err := Inspect(bytes.NewReader(archive), int64(len(archive)), Side("server-ish")); err == nil {
		t.Fatal("accepted an invalid target side")
	}
}

func TestInspectRejectsNonportableOverridePaths(t *testing.T) {
	for _, path := range []string{"overrides/config/CON.txt", "overrides/config/ends.", "overrides/config/bad:name", "overrides/config/has space "} {
		t.Run(strings.ReplaceAll(path, "/", "_"), func(t *testing.T) {
			archive := testArchive(t, []archiveEntry{
				{name: "modrinth.index.json", contents: validIndex("")},
				{name: path, contents: "one"},
			})
			if _, err := Inspect(bytes.NewReader(archive), int64(len(archive)), Client); err == nil {
				t.Fatalf("accepted nonportable path %q", path)
			}
		})
	}
}

func TestInspectRejectsFileDirectoryNamespaceConflicts(t *testing.T) {
	for _, entries := range [][]archiveEntry{
		{{name: "modrinth.index.json", contents: validIndex("")}, {name: "overrides/config", contents: "file"}, {name: "overrides/config/file", contents: "child"}},
		{{name: "modrinth.index.json", contents: validIndex("")}, {name: "overrides/Config", contents: "file"}, {name: "overrides/config/file", contents: "child"}},
		{{name: "modrinth.index.json", contents: validIndex("")}, {name: "overrides/Case/file", contents: "one"}, {name: "overrides/case/FILE", contents: "two"}},
	} {
		archive := testArchive(t, entries)
		if _, err := Inspect(bytes.NewReader(archive), int64(len(archive)), Client); err == nil {
			t.Fatal("accepted case-insensitive or file/directory path conflict")
		}
	}
}

func TestInspectAllowsSideOverrideToReplaceCommonOverride(t *testing.T) {
	archive := testArchive(t, []archiveEntry{
		{name: "modrinth.index.json", contents: strings.Replace(validIndex(""), `"files":[{}]`, `"files":[]`, 1)},
		{name: "overrides/config/example.conf", contents: "common"},
		{name: "client-overrides/config/example.conf", contents: "client"},
	})
	pack, err := Inspect(bytes.NewReader(archive), int64(len(archive)), Client)
	if err != nil {
		t.Fatal(err)
	}
	if len(pack.Overrides) != 2 {
		t.Fatalf("expected common and client overlay entries, got %#v", pack.Overrides)
	}
}

type archiveEntry struct {
	name     string
	contents string
	mode     os.FileMode
}

func testArchive(t *testing.T, entries []archiveEntry) []byte {
	t.Helper()
	var output bytes.Buffer
	writer := zip.NewWriter(&output)
	for _, entry := range entries {
		header := &zip.FileHeader{Name: entry.name, Method: zip.Deflate}
		header.SetMode(entry.mode)
		file, err := writer.CreateHeader(header)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(file, entry.contents); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return output.Bytes()
}

func validIndex(file string) string {
	return fmt.Sprintf(`{"formatVersion":1,"game":"minecraft","versionId":"version-1","name":"Example Pack","summary":"safe test","files":[{%s}],"dependencies":{"minecraft":"1.21.1","fabric-loader":"0.16.9"}}`, file)
}
