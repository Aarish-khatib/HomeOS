//go:build linux

package mrpack

import (
	"context"
	"crypto/sha1"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const (
	MaxDownloadConcurrency = 8
	DefaultDownloadTimeout = 10 * time.Minute
)

var modrinthDownloadHosts = map[string]struct{}{
	"cdn.modrinth.com":                     {},
	"github.com":                           {},
	"raw.githubusercontent.com":            {},
	"gitlab.com":                           {},
	"objects.githubusercontent.com":        {},
	"release-assets.githubusercontent.com": {},
	"githubusercontent.com":                {},
}

type DownloadOptions struct {
	Client      *http.Client
	Concurrency int
	Timeout     time.Duration
	OnProgress  func(completedFiles int, completedBytes int64, totalFiles int, totalBytes int64)
}

type DownloadReport struct {
	Files int   `json:"files"`
	Bytes int64 `json:"bytes"`
}

// DownloadSelectedFiles fetches required files and only the optional paths
// explicitly selected by the caller. Output is descriptor-relative and
// create-exclusive; the caller must discard the entire private stage on error.
func DownloadSelectedFiles(ctx context.Context, pack Pack, selectedOptional []string, stageFD int, options DownloadOptions) (DownloadReport, error) {
	var report DownloadReport
	if ctx == nil {
		return report, errors.New("Modrinth download requires a context")
	}
	files, err := SelectFiles(pack, selectedOptional)
	if err != nil {
		return report, err
	}
	if len(files) > MaxPackFiles {
		return report, errors.New("Modrinth download file count exceeds the supported limit")
	}
	var stageStat unix.Stat_t
	if stageFD < 0 || unix.Fstat(stageFD, &stageStat) != nil || stageStat.Mode&unix.S_IFMT != unix.S_IFDIR ||
		stageStat.Uid != uint32(os.Geteuid()) || stageStat.Mode&0o022 != 0 {
		return report, errors.New("Modrinth download destination must be a private directory owned by the current user")
	}
	concurrency := options.Concurrency
	if concurrency == 0 {
		concurrency = 4
	}
	if concurrency < 1 || concurrency > MaxDownloadConcurrency {
		return report, errors.New("Modrinth download concurrency is outside the supported range")
	}
	timeout := options.Timeout
	if timeout == 0 {
		timeout = DefaultDownloadTimeout
	}
	if timeout < time.Second || timeout > 30*time.Minute {
		return report, errors.New("Modrinth download timeout is outside the supported range")
	}
	baseClient := options.Client
	if baseClient == nil {
		baseClient = http.DefaultClient
	}
	client := *baseClient
	client.Timeout = timeout
	client.CheckRedirect = func(request *http.Request, via []*http.Request) error {
		if len(via) >= 4 {
			return errors.New("Modrinth file exceeded the three-redirect limit")
		}
		return validateRuntimeDownloadURL(request.URL.String())
	}
	for _, file := range files {
		if err := validateDownloadFile(file); err != nil {
			return report, err
		}
		if report.Bytes > MaxExpandedBytes-file.FileSize {
			return report, errors.New("selected Modrinth downloads exceed the total size limit")
		}
		report.Bytes += file.FileSize
	}
	report.Files = len(files)
	totalBytes := report.Bytes
	report.Bytes = 0
	if len(files) == 0 {
		return report, nil
	}
	workCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var next int
	var completedFiles int
	var completedBytes int64
	var firstErr error
	var mu sync.Mutex
	worker := func() {
		for {
			mu.Lock()
			if firstErr != nil || next >= len(files) {
				mu.Unlock()
				return
			}
			index := next
			next++
			mu.Unlock()
			file := files[index]
			if err := downloadModrinthFile(workCtx, client, stageFD, file); err != nil {
				mu.Lock()
				if firstErr == nil {
					firstErr = fmt.Errorf("download Modrinth file %q: %w", file.Path, err)
					cancel()
				}
				mu.Unlock()
				return
			}
			mu.Lock()
			completedFiles++
			completedBytes += file.FileSize
			if options.OnProgress != nil {
				options.OnProgress(completedFiles, completedBytes, len(files), totalBytes)
			}
			mu.Unlock()
		}
	}
	var workers sync.WaitGroup
	for index := 0; index < concurrency && index < len(files); index++ {
		workers.Add(1)
		go func() { defer workers.Done(); worker() }()
	}
	workers.Wait()
	if firstErr != nil {
		return DownloadReport{Files: completedFiles, Bytes: completedBytes}, firstErr
	}
	if err := ctx.Err(); err != nil {
		return DownloadReport{Files: completedFiles, Bytes: completedBytes}, err
	}
	if err := unix.Fsync(stageFD); err != nil {
		return DownloadReport{Files: completedFiles, Bytes: completedBytes}, fmt.Errorf("sync Modrinth staging directory: %w", err)
	}
	return DownloadReport{Files: completedFiles, Bytes: completedBytes}, nil
}

func validateDownloadFile(file File) error {
	clean, err := validateRelativePath(file.Path)
	if err != nil || clean != file.Path || file.FileSize <= 0 || file.FileSize > MaxEntryBytes || len(file.Downloads) == 0 || len(file.Downloads) > MaxDownloadURLs {
		return fmt.Errorf("Modrinth download entry %q is invalid", file.Path)
	}
	for _, algorithm := range []struct {
		name  string
		bytes int
	}{{"sha1", sha1.Size}, {"sha512", sha512.Size}} {
		encoded := file.Hashes[algorithm.name]
		decoded, err := hex.DecodeString(encoded)
		if err != nil || len(decoded) != algorithm.bytes {
			return fmt.Errorf("Modrinth download %q lacks a valid %s digest", file.Path, algorithm.name)
		}
	}
	for _, raw := range file.Downloads {
		if err := validateRuntimeDownloadURL(raw); err != nil {
			return fmt.Errorf("Modrinth download %q has an invalid source: %w", file.Path, err)
		}
	}
	return nil
}

func validateRuntimeDownloadURL(raw string) error {
	parsed, err := url.ParseRequestURI(raw)
	if err != nil || parsed.Scheme != "https" || parsed.User != nil || parsed.Fragment != "" || parsed.Host == "" {
		return errors.New("download URL must be a valid HTTPS URL without credentials or fragments")
	}
	if parsed.Port() != "" && parsed.Port() != "443" {
		return errors.New("download URL must use the standard HTTPS port")
	}
	host := strings.ToLower(parsed.Hostname())
	if net.ParseIP(host) != nil {
		return errors.New("download URL must use an approved named host")
	}
	if _, allowed := modrinthDownloadHosts[host]; !allowed {
		return fmt.Errorf("download host %q is not approved", host)
	}
	return nil
}

func downloadModrinthFile(ctx context.Context, client http.Client, stageFD int, file File) error {
	var lastErr error
	for _, rawURL := range file.Downloads {
		if err := ctx.Err(); err != nil {
			return err
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			lastErr = err
			continue
		}
		request.Header.Set("Accept-Encoding", "identity")
		request.Header.Set("User-Agent", "HomeOS-Minecraft/0.1")
		response, err := client.Do(request)
		if err != nil {
			lastErr = err
			continue
		}
		if response.StatusCode != http.StatusOK {
			response.Body.Close()
			lastErr = fmt.Errorf("file server returned HTTP %d", response.StatusCode)
			continue
		}
		if response.ContentLength >= 0 && response.ContentLength != file.FileSize {
			response.Body.Close()
			lastErr = errors.New("file server declared an unexpected content length")
			continue
		}
		if err := writeVerifiedModrinthFile(stageFD, file, response.Body); err != nil {
			response.Body.Close()
			return err
		}
		if err := response.Body.Close(); err != nil {
			_ = removeRelative(stageFD, file.Path)
			lastErr = fmt.Errorf("close downloaded file response: %w", err)
			continue
		}
		return nil
	}
	return lastErr
}

func writeVerifiedModrinthFile(rootFD int, file File, body io.Reader) error {
	parts := strings.Split(file.Path, "/")
	parentFD, err := unix.Dup(rootFD)
	if err != nil {
		return err
	}
	for _, component := range parts[:len(parts)-1] {
		mkdirErr := unix.Mkdirat(parentFD, component, 0o700)
		if mkdirErr != nil && mkdirErr != unix.EEXIST {
			unix.Close(parentFD)
			return mkdirErr
		}
		if mkdirErr == nil {
			if err := unix.Fsync(parentFD); err != nil {
				unix.Close(parentFD)
				return err
			}
		}
		next, openErr := unix.Openat(parentFD, component, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		unix.Close(parentFD)
		if openErr != nil {
			return fmt.Errorf("open download parent without following links: %w", openErr)
		}
		parentFD = next
	}
	outputFD, err := unix.Openat(parentFD, parts[len(parts)-1], unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		unix.Close(parentFD)
		return fmt.Errorf("create download destination without replacement: %w", err)
	}
	output := os.NewFile(uintptr(outputFD), file.Path)
	sha1Hash, sha512Hash := sha1.New(), sha512.New()
	written, copyErr := io.Copy(io.MultiWriter(output, sha1Hash, sha512Hash), io.LimitReader(body, file.FileSize+1))
	if copyErr == nil && written != file.FileSize {
		copyErr = fmt.Errorf("download length %d does not match declared length %d", written, file.FileSize)
	}
	if copyErr == nil && (!equalDigest(sha1Hash, file.Hashes["sha1"]) || !equalDigest(sha512Hash, file.Hashes["sha512"])) {
		copyErr = errors.New("downloaded file did not match its SHA-1 and SHA-512 digests")
	}
	syncErr := output.Sync()
	closeErr := output.Close()
	if err := errors.Join(copyErr, syncErr, closeErr); err != nil {
		_ = unix.Unlinkat(parentFD, parts[len(parts)-1], 0)
		unix.Close(parentFD)
		return err
	}
	if err := unix.Fsync(parentFD); err != nil {
		_ = unix.Unlinkat(parentFD, parts[len(parts)-1], 0)
		_ = unix.Fsync(parentFD)
		unix.Close(parentFD)
		return err
	}
	return unix.Close(parentFD)
}

func equalDigest(digest hash.Hash, expected string) bool {
	return strings.EqualFold(hex.EncodeToString(digest.Sum(nil)), expected)
}

func removeRelative(rootFD int, relativePath string) error {
	parts := strings.Split(relativePath, "/")
	parentFD, err := unix.Dup(rootFD)
	if err != nil {
		return err
	}
	for _, component := range parts[:len(parts)-1] {
		next, openErr := unix.Openat(parentFD, component, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		unix.Close(parentFD)
		if openErr != nil {
			return openErr
		}
		parentFD = next
	}
	err = unix.Unlinkat(parentFD, parts[len(parts)-1], 0)
	if err == unix.ENOENT {
		err = nil
	}
	if err == nil {
		err = unix.Fsync(parentFD)
	}
	return errors.Join(err, unix.Close(parentFD))
}
