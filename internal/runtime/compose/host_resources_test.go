package compose

import (
	"strings"
	"testing"
)

func TestParseHostResourcesValidatesBoundsAndTrailingData(t *testing.T) {
	valid := `{"observedAt":"2026-11-14T00:00:00Z","loadAverage1m":0.5,"loadAverage5m":0.4,"loadAverage15m":0.3,"memoryTotalBytes":4096,"memoryAvailableBytes":2048,"rootTotalBytes":8192,"rootAvailableBytes":4096}`
	if _, err := ParseHostResources([]byte(valid)); err != nil {
		t.Fatalf("ParseHostResources(valid) error = %v", err)
	}
	for _, invalid := range []string{
		"null",
		strings.Replace(valid, `"memoryAvailableBytes":2048`, `"memoryAvailableBytes":4097`, 1),
		strings.Replace(valid, `"loadAverage1m":0.5`, `"loadAverage1m":-1`, 1),
		valid + `{}`,
		strings.Replace(valid, `"rootAvailableBytes":4096`, `"unknown":1,"rootAvailableBytes":4096`, 1),
		strings.Replace(valid, `"rootAvailableBytes":4096`, `"rootInodesAvailable":2,"rootAvailableBytes":4096`, 1),
		strings.Replace(valid, `"rootAvailableBytes":4096`, `"rootInodesTotal":1,"rootInodesAvailable":2,"rootAvailableBytes":4096`, 1),
	} {
		if _, err := ParseHostResources([]byte(invalid)); err == nil {
			t.Fatalf("ParseHostResources(%s) accepted invalid data", invalid)
		}
	}
	if _, err := ParseHostResources([]byte(strings.Repeat(" ", (16<<10)+1))); err == nil {
		t.Fatal("ParseHostResources accepted an oversized report")
	}
}

func TestParseHostResourcesOptionalInodeCapacity(t *testing.T) {
	legacy := `{"observedAt":"2026-11-14T00:00:00Z","loadAverage1m":0.5,"loadAverage5m":0.4,"loadAverage15m":0.3,"memoryTotalBytes":4096,"memoryAvailableBytes":2048,"rootTotalBytes":8192,"rootAvailableBytes":4096}`
	if _, err := ParseHostResources([]byte(legacy)); err != nil {
		t.Fatalf("legacy snapshot without inode fields rejected: %v", err)
	}
	withInodes := strings.TrimSuffix(legacy, "}") + `,"rootInodesTotal":100,"rootInodesAvailable":25}`
	parsed, err := ParseHostResources([]byte(withInodes))
	if err != nil {
		t.Fatalf("snapshot with inode fields rejected: %v", err)
	}
	if parsed.RootInodesTotal != 100 || parsed.RootInodesAvailable != 25 {
		t.Fatalf("inode capacity = %d/%d, want 25 available of 100", parsed.RootInodesAvailable, parsed.RootInodesTotal)
	}
	zeroInodes := strings.TrimSuffix(legacy, "}") + `,"rootInodesTotal":0,"rootInodesAvailable":0}`
	if _, err := ParseHostResources([]byte(zeroInodes)); err != nil {
		t.Fatalf("filesystem without fixed inode capacity rejected: %v", err)
	}
}
