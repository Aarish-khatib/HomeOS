//go:build linux

package hearthside

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"homeos/internal/hostrpc"
)

type placementBackupOpenTestOptions struct {
	fileMode       os.FileMode
	fileLink       bool
	fileAccess     int
	ownerUIDOffset uint32
	metadataSize   int
	fds            int
	noFD           bool
	response       func(string, hostrpc.MinecraftPlacementBackupResult) []byte
}

func TestOpenMinecraftPlacementBackupFDReceivesExactReadOnlyArchive(t *testing.T) {
	archiveBytes := []byte("private placement backup bytes")
	result, archive, request := roundTripPlacementBackupOpen(t, placementBackupOpenTestOptions{}, archiveBytes)
	defer archive.Close()
	if result.ProfileID != "paper-main" || result.BackupID != strings.Repeat("c", 32) || result.SHA256 != hex.EncodeToString(sha256Sum(archiveBytes)) ||
		result.SizeBytes != uint64(len(archiveBytes)) || result.HearthsideBuild != "1.0.0-rc.43" || result.Family != "paper" ||
		result.JavaMajor != 21 || result.LaunchKind != "jar" || result.Entrypoint != "server.jar" || result.EntrypointSHA256 != strings.Repeat("a", 64) {
		t.Fatalf("opened backup metadata = %#v", result)
	}
	if request.Operation != "open-placement-backup" || request.ProfileID != "paper-main" || request.TargetID != "runner-east" ||
		request.PlacementJobID != strings.Repeat("b", 32) || request.PlacementEpoch != 17 || request.BackupID != strings.Repeat("c", 32) ||
		request.SHA256 != result.SHA256 || request.SizeBytes != result.SizeBytes || request.ConfirmPlacement != "EXPORT paper-main TO runner-east" {
		t.Fatalf("open request bindings = %#v", request)
	}
	openedBytes, err := io.ReadAll(archive)
	if err != nil || string(openedBytes) != string(archiveBytes) {
		t.Fatalf("received file contents = %q, %v", openedBytes, err)
	}
}

func TestOpenMinecraftPlacementBackupFDRejectsInvalidDescriptorOrResponse(t *testing.T) {
	for _, test := range []struct {
		name    string
		options placementBackupOpenTestOptions
	}{
		{name: "missing descriptor", options: placementBackupOpenTestOptions{noFD: true}},
		{name: "multiple descriptors", options: placementBackupOpenTestOptions{fds: 2}},
		{name: "writable descriptor", options: placementBackupOpenTestOptions{fileAccess: unix.O_WRONLY}},
		{name: "wrong file mode", options: placementBackupOpenTestOptions{fileMode: 0o640}},
		{name: "hard linked file", options: placementBackupOpenTestOptions{fileLink: true}},
		{name: "wrong owner", options: placementBackupOpenTestOptions{ownerUIDOffset: 1}},
		{name: "wrong size", options: placementBackupOpenTestOptions{metadataSize: 1}},
		{name: "mismatched request ID", options: placementBackupOpenTestOptions{response: func(_ string, result hostrpc.MinecraftPlacementBackupResult) []byte {
			return placementBackupOpenJSON(strings.Repeat("0", 32), result, false)
		}}},
		{name: "unknown response field", options: placementBackupOpenTestOptions{response: func(id string, result hostrpc.MinecraftPlacementBackupResult) []byte {
			return append(placementBackupOpenJSON(id, result, false)[:len(placementBackupOpenJSON(id, result, false))-1], []byte(`,"path":"/srv/private"}`)...)
		}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, archive, _ := roundTripPlacementBackupOpen(t, test.options, []byte("private placement backup bytes"))
			if archive != nil {
				t.Fatal("invalid descriptor or response returned an archive")
			}
		})
	}
}

func TestOpenMinecraftPlacementBackupFDHonorsContextDeadline(t *testing.T) {
	client, server := newPlacementBackupOpenSocketPair(t)
	requestRead := make(chan error, 1)
	allowClose := make(chan struct{})
	peerClosed := make(chan struct{})
	go func() {
		request, err := io.ReadAll(server)
		if err == nil {
			var decoded controlRequest
			err = decodeStrictJSON(request, &decoded)
		}
		requestRead <- err
		<-allowClose
		_ = server.Close()
		close(peerClosed)
	}()
	defer func() {
		select {
		case <-allowClose:
		default:
			close(allowClose)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	controller := placementBackupOpenTestController(client, uint32(os.Geteuid()))
	started := time.Now()
	_, archive, err := controller.OpenMinecraftPlacementBackupFD(ctx, "paper-main", "runner-east", strings.Repeat("b", 32), 17,
		strings.Repeat("c", 32), strings.Repeat("d", 64), 512)
	if archive != nil || err == nil {
		t.Fatalf("deadline returned archive=%v, error=%v", archive != nil, err)
	}
	requestErr := <-requestRead
	close(allowClose)
	<-peerClosed
	if requestErr != nil {
		t.Fatalf("socket peer could not read the request: %v", requestErr)
	}
	if elapsed := time.Since(started); elapsed < 75*time.Millisecond || elapsed > time.Second {
		t.Fatalf("socket response did not honor the caller deadline: elapsed=%v", elapsed)
	}
}

func TestOpenMinecraftPlacementBackupFDRejectsInvalidBindingsBeforeDial(t *testing.T) {
	dials := 0
	controller := &SystemdController{dialSocket: func(context.Context, string) (net.Conn, error) {
		dials++
		return nil, errors.New("unexpected dial")
	}}
	for _, test := range []struct {
		name                                 string
		profile, target, job, backup, digest string
		epoch, size                          uint64
	}{
		{name: "profile path", profile: "../world", target: "runner-east", job: strings.Repeat("b", 32), backup: strings.Repeat("c", 32), digest: strings.Repeat("d", 64), epoch: 1, size: 512},
		{name: "local target", profile: "paper-main", target: "local", job: strings.Repeat("b", 32), backup: strings.Repeat("c", 32), digest: strings.Repeat("d", 64), epoch: 1, size: 512},
		{name: "invalid job", profile: "paper-main", target: "runner-east", job: "short", backup: strings.Repeat("c", 32), digest: strings.Repeat("d", 64), epoch: 1, size: 512},
		{name: "zero epoch", profile: "paper-main", target: "runner-east", job: strings.Repeat("b", 32), backup: strings.Repeat("c", 32), digest: strings.Repeat("d", 64), epoch: 0, size: 512},
		{name: "invalid digest", profile: "paper-main", target: "runner-east", job: strings.Repeat("b", 32), backup: strings.Repeat("c", 32), digest: "short", epoch: 1, size: 512},
		{name: "zero size", profile: "paper-main", target: "runner-east", job: strings.Repeat("b", 32), backup: strings.Repeat("c", 32), digest: strings.Repeat("d", 64), epoch: 1, size: 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, file, err := controller.OpenMinecraftPlacementBackupFD(context.Background(), test.profile, test.target, test.job,
				test.epoch, test.backup, test.digest, test.size); err == nil || file != nil {
				t.Fatalf("invalid binding returned file=%v, error=%v", file != nil, err)
			}
		})
	}
	if dials != 0 {
		t.Fatalf("invalid bindings reached the Hearthside socket %d times", dials)
	}
}

func TestOpenMinecraftPlacementBackupFDClosesDescriptorOnRejectedReply(t *testing.T) {
	client, server := newPlacementBackupOpenSocketPair(t)
	_ = client.Close()
	_ = server.Close()
	before := placementBackupOpenFDCount(t)
	_, archive, _ := roundTripPlacementBackupOpen(t, placementBackupOpenTestOptions{response: func(_ string, result hostrpc.MinecraftPlacementBackupResult) []byte {
		return placementBackupOpenJSON(strings.Repeat("0", 32), result, false)
	}}, []byte("private placement backup bytes"))
	if archive != nil {
		t.Fatal("mismatched response request ID returned an archive")
	}
	if after := placementBackupOpenFDCount(t); after != before {
		t.Fatalf("rejected reply leaked a received descriptor: open FDs before=%d after=%d", before, after)
	}
}

func roundTripPlacementBackupOpen(t *testing.T, options placementBackupOpenTestOptions, archiveBytes []byte) (
	result hostrpc.MinecraftPlacementBackupResult, archive *os.File, seen controlRequest,
) {
	t.Helper()
	client, server := newPlacementBackupOpenSocketPair(t)
	archivePath := filepath.Join(t.TempDir(), "placement-backup.tar.gz")
	mode := options.fileMode
	if mode == 0 {
		mode = 0o600
	}
	if err := os.WriteFile(archivePath, archiveBytes, mode); err != nil {
		t.Fatal(err)
	}
	if options.fileLink {
		if err := os.Link(archivePath, archivePath+".link"); err != nil {
			t.Fatal(err)
		}
	}
	access := options.fileAccess
	if access == 0 {
		access = unix.O_RDONLY
	}
	sourceFD, err := unix.Open(archivePath, access|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(sourceFD)
	baseSize := len(archiveBytes)
	if options.metadataSize != 0 {
		baseSize += options.metadataSize
	}
	digest := sha256.Sum256(archiveBytes)
	backup := hostrpc.MinecraftPlacementBackupResult{BackupID: strings.Repeat("c", 32), SHA256: hex.EncodeToString(digest[:]),
		SizeBytes: uint64(baseSize), ProfileID: "paper-main", HearthsideBuild: "1.0.0-rc.43", Family: "paper",
		GameVersion: "1.21.4", SoftwareVersion: "paper-build-1", JavaMajor: 21, LaunchKind: "jar",
		Entrypoint: "server.jar", EntrypointSHA256: strings.Repeat("a", 64)}
	done := make(chan error, 1)
	go func() {
		requestBytes, readErr := io.ReadAll(server)
		if readErr != nil {
			_ = server.Close()
			done <- readErr
			return
		}
		var request controlRequest
		if decodeStrictJSON(requestBytes, &request) != nil || request.Version != 1 || request.Operation != "open-placement-backup" ||
			request.ProfileID != "paper-main" || request.TargetID != "runner-east" || request.PlacementJobID != strings.Repeat("b", 32) ||
			request.PlacementEpoch != 17 || request.BackupID != strings.Repeat("c", 32) || request.SHA256 != backup.SHA256 ||
			request.SizeBytes != backup.SizeBytes || request.ConfirmPlacement != "EXPORT paper-main TO runner-east" {
			_ = server.Close()
			done <- errors.New("adapter sent unexpected open-placement-backup bindings")
			return
		}
		seen = request
		requestID := request.RequestID
		body := placementBackupOpenJSON(requestID, backup, false)
		if options.response != nil {
			body = options.response(requestID, backup)
		}
		var received []int
		if !options.noFD {
			count := options.fds
			if count == 0 {
				count = 1
			}
			received = make([]int, count)
			for index := range received {
				received[index] = sourceFD
			}
		}
		var oob []byte
		if len(received) > 0 {
			oob = unix.UnixRights(received...)
		}
		written, _, writeErr := server.WriteMsgUnix(body, oob, nil)
		for writeErr == nil && written < len(body) {
			var n int
			n, writeErr = server.Write(body[written:])
			written += n
		}
		_ = server.Close()
		done <- writeErr
	}()
	ownerUID := uint32(os.Geteuid()) + options.ownerUIDOffset
	controller := placementBackupOpenTestController(client, ownerUID)
	result, archive, err = controller.OpenMinecraftPlacementBackupFD(context.Background(), "paper-main", "runner-east", strings.Repeat("b", 32), 17,
		strings.Repeat("c", 32), backup.SHA256, backup.SizeBytes)
	if peerErr := <-done; peerErr != nil {
		t.Fatalf("socket peer: %v", peerErr)
	}
	if err != nil {
		return hostrpc.MinecraftPlacementBackupResult{}, nil, seen
	}
	return result, archive, seen
}

func placementBackupOpenTestController(client *net.UnixConn, ownerUID uint32) *SystemdController {
	return &SystemdController{socketPath: "/run/minecraft-server-kit-control/control.sock", dialSocket: func(context.Context, string) (net.Conn, error) {
		return client, nil
	}, placementBackupOwnerUID: func() (uint32, error) { return ownerUID, nil }}
}

func newPlacementBackupOpenSocketPair(t *testing.T) (*net.UnixConn, *net.UnixConn) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	leftFile := os.NewFile(uintptr(fds[0]), "left-test-socket")
	rightFile := os.NewFile(uintptr(fds[1]), "right-test-socket")
	left, err := net.FileConn(leftFile)
	_ = leftFile.Close()
	if err != nil {
		_ = rightFile.Close()
		t.Fatal(err)
	}
	right, err := net.FileConn(rightFile)
	_ = rightFile.Close()
	if err != nil {
		_ = left.Close()
		t.Fatal(err)
	}
	leftUnix, leftOK := left.(*net.UnixConn)
	rightUnix, rightOK := right.(*net.UnixConn)
	if !leftOK || !rightOK {
		_ = left.Close()
		_ = right.Close()
		t.Fatal("socketpair did not produce UnixConn values")
	}
	t.Cleanup(func() { _ = leftUnix.Close(); _ = rightUnix.Close() })
	return leftUnix, rightUnix
}

func placementBackupOpenJSON(requestID string, result hostrpc.MinecraftPlacementBackupResult, pathField bool) []byte {
	encoded, _ := json.Marshal(result)
	var response map[string]any
	_ = json.Unmarshal([]byte(`{"version":1,"requestId":"`+requestID+`","ok":true,"backup":`+string(encoded)+`}`), &response)
	if pathField {
		response["path"] = "/srv/private"
	}
	data, _ := json.Marshal(response)
	return data
}

func sha256Sum(data []byte) []byte {
	digest := sha256.Sum256(data)
	return digest[:]
}

func placementBackupOpenFDCount(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skipf("descriptor leak count unavailable: %v", err)
	}
	return len(entries)
}
