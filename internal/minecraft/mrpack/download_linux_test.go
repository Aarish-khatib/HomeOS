//go:build linux

package mrpack

import (
	"context"
	"crypto/sha1"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

func TestDownloadSelectedFilesVerifiesAndWritesRequiredContent(t *testing.T) {
	content := []byte("verified mod bytes")
	file := downloadTestFile("mods/example.jar", content, "https://cdn.modrinth.com/data/example.jar")
	stagePath := t.TempDir()
	stageFD := openDownloadTestStageAt(t, stagePath)
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.Host != "cdn.modrinth.com" || request.Header.Get("Accept-Encoding") != "identity" {
			t.Fatalf("unexpected download request: %#v", request)
		}
		return downloadTestResponse(request, http.StatusOK, content, nil), nil
	})}
	report, err := DownloadSelectedFiles(context.Background(), Pack{Files: []File{file}}, nil, stageFD, DownloadOptions{Client: client})
	if err != nil {
		t.Fatal(err)
	}
	if report.Files != 1 || report.Bytes != int64(len(content)) {
		t.Fatalf("unexpected report: %#v", report)
	}
	got, err := os.ReadFile(filepath.Join(stagePath, "mods", "example.jar"))
	if err != nil || string(got) != string(content) {
		t.Fatalf("downloaded content = %q, err = %v", got, err)
	}
}

func TestDownloadSelectedFilesRejectsBadDigestAndLeavesNoPartialFile(t *testing.T) {
	content := []byte("tampered mod bytes")
	file := downloadTestFile("mods/example.jar", []byte("expected bytes"), "https://cdn.modrinth.com/data/example.jar")
	stagePath := t.TempDir()
	stageFD := openDownloadTestStageAt(t, stagePath)
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		return downloadTestResponse(request, http.StatusOK, content, nil), nil
	})}
	if _, err := DownloadSelectedFiles(context.Background(), Pack{Files: []File{file}}, nil, stageFD, DownloadOptions{Client: client}); err == nil {
		t.Fatal("accepted a file with incorrect hashes")
	}
	if _, err := os.Lstat(filepath.Join(stagePath, "mods", "example.jar")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("partial output remains after digest failure: %v", err)
	}
}

func TestDownloadSelectedFilesRejectsUnapprovedRedirectHost(t *testing.T) {
	file := downloadTestFile("mods/example.jar", []byte("content"), "https://cdn.modrinth.com/start")
	stageFD := openDownloadTestStageAt(t, t.TempDir())
	var requested []string
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		requested = append(requested, request.URL.Host)
		if request.URL.Host == "cdn.modrinth.com" {
			return downloadTestResponse(request, http.StatusFound, nil, http.Header{"Location": []string{"https://attacker.example/file"}}), nil
		}
		return downloadTestResponse(request, http.StatusOK, []byte("content"), nil), nil
	})}
	if _, err := DownloadSelectedFiles(context.Background(), Pack{Files: []File{file}}, nil, stageFD, DownloadOptions{Client: client}); err == nil {
		t.Fatal("followed a redirect to an unapproved host")
	}
	if len(requested) != 1 || requested[0] != "cdn.modrinth.com" {
		t.Fatalf("unexpected hosts requested: %v", requested)
	}
}

func TestDownloadSelectedFilesHonorsOptionalSelectionAndCancellation(t *testing.T) {
	requiredBytes := []byte("required")
	optionalBytes := []byte("optional")
	required := downloadTestFile("mods/required.jar", requiredBytes, "https://cdn.modrinth.com/required")
	optional := downloadTestFile("mods/optional.jar", optionalBytes, "https://cdn.modrinth.com/optional")
	optional.Optional = true
	stageFD := openDownloadTestStageAt(t, t.TempDir())
	var requests int
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		requests++
		if request.URL.Path == "/optional" {
			return downloadTestResponse(request, http.StatusOK, optionalBytes, nil), nil
		}
		return downloadTestResponse(request, http.StatusOK, requiredBytes, nil), nil
	})}
	if _, err := DownloadSelectedFiles(context.Background(), Pack{Files: []File{required, optional}}, nil, stageFD, DownloadOptions{Client: client}); err != nil {
		t.Fatal(err)
	}
	if requests != 1 {
		t.Fatalf("optional content downloaded without selection: %d requests", requests)
	}
	selectedStage := openDownloadTestStageAt(t, t.TempDir())
	selectedReport, err := DownloadSelectedFiles(context.Background(), Pack{Files: []File{required, optional}}, []string{optional.Path}, selectedStage, DownloadOptions{Client: client})
	if err != nil || selectedReport.Files != 2 || selectedReport.Bytes != int64(len(requiredBytes)+len(optionalBytes)) {
		t.Fatalf("selected optional download = %#v, %v", selectedReport, err)
	}
	if requests != 3 {
		t.Fatalf("explicit optional selection made %d total requests", requests)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := DownloadSelectedFiles(canceled, Pack{Files: []File{required}}, nil, stageFD, DownloadOptions{Client: client}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled import error = %v", err)
	}
}

func downloadTestFile(path string, content []byte, source string) File {
	sha1Digest := sha1.Sum(content)
	sha512Digest := sha512.Sum512(content)
	return File{
		Path:      path,
		Hashes:    map[string]string{"sha1": hex.EncodeToString(sha1Digest[:]), "sha512": hex.EncodeToString(sha512Digest[:])},
		Downloads: []string{source},
		FileSize:  int64(len(content)),
	}
}

func downloadTestResponse(request *http.Request, status int, body []byte, header http.Header) *http.Response {
	if header == nil {
		header = make(http.Header)
	}
	return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(string(body))), ContentLength: int64(len(body)), Request: request}
}

func openDownloadTestStageAt(t *testing.T, path string) int {
	t.Helper()
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	return fd
}
