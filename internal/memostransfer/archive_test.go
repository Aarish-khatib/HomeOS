package memostransfer

import (
	"archive/zip"
	"bytes"
	"os"
	"testing"
)

func zipFixture(t *testing.T, members map[string][]byte) []byte {
	t.Helper()
	var output bytes.Buffer
	writer := zip.NewWriter(&output)
	for name, content := range members {
		entry, err := writer.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := entry.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return output.Bytes()
}

func TestValidateArchive(t *testing.T) {
	valid := zipFixture(t, map[string][]byte{"memos.json": []byte(`{"memos":[]}`), "assets/image.png": {1, 2, 3}})
	if err := ValidateArchive(valid); err != nil {
		t.Fatalf("valid archive rejected: %v", err)
	}
	for _, name := range []string{"../outside", "/absolute", "a/../../outside", `folder\\file`, "C:/drive", "./dot"} {
		t.Run(name, func(t *testing.T) {
			if err := ValidateArchive(zipFixture(t, map[string][]byte{name: []byte("x")})); err == nil {
				t.Fatalf("unsafe archive path %q was accepted", name)
			}
		})
	}
	if err := ValidateArchive(nil); err == nil {
		t.Fatal("empty archive accepted")
	}
	if err := ValidateArchive(bytes.Repeat([]byte{'x'}, MaxArchiveBytes+1)); err == nil {
		t.Fatal("oversized archive accepted")
	}
}

func TestValidateArchiveRejectsCompressionBomb(t *testing.T) {
	var output bytes.Buffer
	writer := zip.NewWriter(&output)
	entry, err := writer.Create("large.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := entry.Write(bytes.Repeat([]byte{'a'}, 16<<20)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := ValidateArchive(output.Bytes()); err == nil {
		t.Fatal("high-ratio compressed archive accepted")
	}
}

func TestValidateArchiveRejectsFileDirectoryConflicts(t *testing.T) {
	var output bytes.Buffer
	writer := zip.NewWriter(&output)
	for _, name := range []string{"node", "node/child.txt"} {
		entry, err := writer.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := entry.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := ValidateArchive(output.Bytes()); err == nil {
		t.Fatal("file/directory path conflict accepted")
	}
}

func TestValidateArchiveRejectsDuplicateNamesAndSymlinks(t *testing.T) {
	t.Run("duplicate", func(t *testing.T) {
		var output bytes.Buffer
		writer := zip.NewWriter(&output)
		for _, content := range []string{"first", "second"} {
			entry, err := writer.Create("same.txt")
			if err != nil {
				t.Fatal(err)
			}
			_, _ = entry.Write([]byte(content))
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		if err := ValidateArchive(output.Bytes()); err == nil {
			t.Fatal("duplicate ZIP names accepted")
		}
	})
	t.Run("symlink", func(t *testing.T) {
		var output bytes.Buffer
		writer := zip.NewWriter(&output)
		header := &zip.FileHeader{Name: "link", Method: zip.Store}
		header.SetMode(os.ModeSymlink | 0o777)
		entry, err := writer.CreateHeader(header)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = entry.Write([]byte("target"))
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		if err := ValidateArchive(output.Bytes()); err == nil {
			t.Fatal("symbolic link ZIP member accepted")
		}
	})
}

func TestValidateArchiveRejectsCorruptAndMalformedArchives(t *testing.T) {
	valid := zipFixture(t, map[string][]byte{"file.txt": []byte("integrity-check")})
	central := bytes.Index(valid, []byte("PK\x01\x02"))
	if central < 0 {
		t.Fatal("fixture central directory not found")
	}
	nameLength := int(valid[26]) | int(valid[27])<<8
	dataOffset := 30 + nameLength
	corrupt := append([]byte(nil), valid...)
	corrupt[dataOffset] ^= 0xff
	if err := ValidateArchive(corrupt); err == nil {
		t.Fatal("CRC/corrupt member accepted")
	}
	malformed := append([]byte(nil), valid...)
	malformed[central] = 'X'
	if err := ValidateArchive(malformed); err == nil {
		t.Fatal("malformed central directory accepted")
	}
}
