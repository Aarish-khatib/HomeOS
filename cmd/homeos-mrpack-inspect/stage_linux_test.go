//go:build linux

package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"homeos/internal/minecraft/mrpack"
)

type stageRoundTripFunc func(*http.Request) (*http.Response, error)

func (f stageRoundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

func TestStagePackContentSafelyPublishesOverridesAndVerifiedModsTogether(t *testing.T) {
	modBytes := []byte("signed-by-index mod bytes")
	optionalBytes := []byte("signed optional mod bytes")
	archive := testPackArchiveWithOptionalMod(t, modBytes, optionalBytes)
	archiveFile := writePackTestFile(t, archive)
	base := protectedOutputTestDir(t)
	target := filepath.Join(base, "profile")
	plan, err := mrpack.Inspect(bytes.NewReader(archive), int64(len(archive)), mrpack.Client)
	if err != nil {
		t.Fatal(err)
	}
	selectedOptional := []string{"mods/optional.jar"}
	stagePlan, err := selectPlanFiles(plan, false, selectedOptional)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: stageRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.Host != "cdn.modrinth.com" {
			t.Fatalf("unexpected host: %s", request.URL.Host)
		}
		content := modBytes
		if strings.HasSuffix(request.URL.Path, "optional.jar") {
			content = optionalBytes
		}
		return &http.Response{
			StatusCode:    http.StatusOK,
			Header:        make(http.Header),
			Body:          io.NopCloser(strings.NewReader(string(content))),
			ContentLength: int64(len(content)),
			Request:       request,
		}, nil
	})}
	published, report, err := stagePackContentSafely(context.Background(), archiveFile, int64(len(archive)), mrpack.Client, target, stagePlan, selectedOptional, true, mrpack.DownloadOptions{Client: client})
	if err != nil || published != target || report.Files != 2 || report.Bytes != int64(len(modBytes)+len(optionalBytes)) {
		t.Fatalf("staging result = %q, %#v, %v", published, report, err)
	}
	for path, expected := range map[string]string{
		"config/settings.txt": "safe settings",
		"mods/example.jar":    string(modBytes),
		"mods/optional.jar":   string(optionalBytes),
	} {
		contents, err := os.ReadFile(filepath.Join(target, filepath.FromSlash(path)))
		if err != nil || string(contents) != expected {
			t.Fatalf("staged %s = %q, %v", path, contents, err)
		}
	}
}

func TestStagePackContentSafelyRemovesFailedPartialStage(t *testing.T) {
	expected := []byte("trusted mod bytes")
	actual := []byte("substituted mod bytes")
	archive := testPackArchiveWithMod(t, expected)
	archiveFile := writePackTestFile(t, archive)
	base := protectedOutputTestDir(t)
	target := filepath.Join(base, "profile")
	plan, err := mrpack.Inspect(bytes.NewReader(archive), int64(len(archive)), mrpack.Client)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: stageRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(actual))), ContentLength: int64(len(actual)), Request: request}, nil
	})}
	if _, _, err := stagePackContentSafely(context.Background(), archiveFile, int64(len(archive)), mrpack.Client, target, plan, nil, true, mrpack.DownloadOptions{Client: client}); err == nil {
		t.Fatal("published a pack whose downloaded mod failed integrity verification")
	}
	if _, err := os.Lstat(target); !os.IsNotExist(err) {
		t.Fatalf("published target exists after failed download: %v", err)
	}
	entries, err := os.ReadDir(base)
	if err != nil || len(entries) != 0 {
		t.Fatalf("failed staging directory remains: %#v, %v", entries, err)
	}
}

func testPackArchiveWithMod(t *testing.T, modBytes []byte) []byte {
	t.Helper()
	sha1Digest := sha1.Sum(modBytes)
	sha512Digest := sha512.Sum512(modBytes)
	index := fmt.Sprintf(`{"formatVersion":1,"game":"minecraft","versionId":"1.21.1","name":"Test pack","files":[{"path":"mods/example.jar","hashes":{"sha1":"%s","sha512":"%s"},"downloads":["https://cdn.modrinth.com/data/example.jar"],"fileSize":%d}],"dependencies":{"minecraft":"1.21.1"}}`, hex.EncodeToString(sha1Digest[:]), hex.EncodeToString(sha512Digest[:]), len(modBytes))
	var output bytes.Buffer
	writer := zip.NewWriter(&output)
	for name, content := range map[string]string{
		"modrinth.index.json":           index,
		"overrides/config/settings.txt": "safe settings",
	} {
		entry, err := writer.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(entry, strings.NewReader(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return output.Bytes()
}

func testPackArchiveWithOptionalMod(t *testing.T, requiredBytes, optionalBytes []byte) []byte {
	t.Helper()
	makeIndexFile := func(path, source string, content []byte, optional bool) string {
		sha1Digest := sha1.Sum(content)
		sha512Digest := sha512.Sum512(content)
		environment := `,"env":{"client":"required","server":"unsupported"}`
		if optional {
			environment = `,"env":{"client":"optional","server":"unsupported"}`
		}
		return fmt.Sprintf(`{"path":%q,"hashes":{"sha1":"%s","sha512":"%s"},"downloads":[%q],"fileSize":%d%s}`, path, hex.EncodeToString(sha1Digest[:]), hex.EncodeToString(sha512Digest[:]), source, len(content), environment)
	}
	index := fmt.Sprintf(`{"formatVersion":1,"game":"minecraft","versionId":"1.21.1","name":"Test pack","files":[%s,%s],"dependencies":{"minecraft":"1.21.1"}}`,
		makeIndexFile("mods/example.jar", "https://cdn.modrinth.com/data/example.jar", requiredBytes, false),
		makeIndexFile("mods/optional.jar", "https://cdn.modrinth.com/data/optional.jar", optionalBytes, true))
	var output bytes.Buffer
	writer := zip.NewWriter(&output)
	for name, content := range map[string]string{
		"modrinth.index.json":           index,
		"overrides/config/settings.txt": "safe settings",
	} {
		entry, err := writer.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(entry, strings.NewReader(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return output.Bytes()
}

func writePackTestFile(t *testing.T, archive []byte) *os.File {
	t.Helper()
	file, err := os.CreateTemp(protectedOutputTestDir(t), "source-*.mrpack")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write(archive); err != nil {
		t.Fatal(err)
	}
	if err := file.Sync(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(file.Name()) })
	return file
}

func protectedOutputTestDir(t *testing.T) string {
	t.Helper()
	base, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	directory, err := os.MkdirTemp(base, "homeos-mrpack-stage-test-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	return directory
}
