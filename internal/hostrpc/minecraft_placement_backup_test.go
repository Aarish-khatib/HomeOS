package hostrpc

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	minecraftremote "homeos/internal/minecraft/remote"
)

type placementBackupServerFake struct {
	result       MinecraftPlacementBackupResult
	err          error
	profileID    string
	confirmation string
	jobID        string
	epoch        uint64
	calls        int
}

func (f *placementBackupServerFake) ControlMinecraft(context.Context, Operation) error { return nil }
func (f *placementBackupServerFake) ListMinecraftBackups(context.Context) ([]byte, error) {
	return nil, nil
}
func (f *placementBackupServerFake) ListMinecraftProfiles(context.Context) ([]byte, error) {
	return nil, nil
}
func (f *placementBackupServerFake) SelectMinecraftProfile(context.Context, string, string) ([]byte, error) {
	return nil, nil
}
func (f *placementBackupServerFake) RestoreMinecraftBackup(context.Context, string, string) ([]byte, error) {
	return nil, nil
}
func (f *placementBackupServerFake) PreviewMinecraftProfileUpdate(context.Context, string) ([]byte, error) {
	return nil, nil
}
func (f *placementBackupServerFake) ApplyMinecraftProfileUpdate(context.Context, string, string, string, string, string, string) ([]byte, error) {
	return nil, nil
}
func (f *placementBackupServerFake) CreateMinecraftPlacementBackup(_ context.Context, profileID, confirmation, jobID string, epoch uint64) (MinecraftPlacementBackupResult, error) {
	f.calls++
	f.profileID, f.confirmation, f.jobID, f.epoch = profileID, confirmation, jobID, epoch
	return f.result, f.err
}

func TestServerCreatesPlacementBackupThroughNarrowControllerAndReturnsOnlyValidatedMetadata(t *testing.T) {
	const profileID = "paper-main"
	request := Request{RequestID: strings.Repeat("a", 32), MinecraftProfileID: profileID,
		MinecraftProfileConfirmation: "CREATE BACKUP FOR paper-main", MinecraftPlacementJobID: strings.Repeat("b", 32), MinecraftPlacementEpoch: 9}
	fake := &placementBackupServerFake{result: MinecraftPlacementBackupResult{BackupID: strings.Repeat("c", 32),
		SHA256: strings.Repeat("d", 64), SizeBytes: 8192, ProfileID: profileID, Family: "paper",
		HearthsideBuild: "1.0.0-rc.43", GameVersion: "1.21.4", SoftwareVersion: "paper-build-1"}}
	server := Server{Minecraft: fake}
	response := server.createMinecraftPlacementBackup(context.Background(), Response{Version: ProtocolVersion, RequestID: request.RequestID}, request)
	if !response.OK || response.ErrorCode != "" || response.Message != "" || response.MinecraftPlacementBackup == nil ||
		*response.MinecraftPlacementBackup != fake.result || len(response.Output) != 0 || fake.calls != 1 {
		t.Fatalf("placement backup response/controller calls = %#v/%d", response, fake.calls)
	}
	if fake.profileID != profileID || fake.confirmation != request.MinecraftProfileConfirmation || fake.jobID != request.MinecraftPlacementJobID || fake.epoch != request.MinecraftPlacementEpoch {
		t.Fatalf("controller received profile=%q confirmation=%q job=%q epoch=%d", fake.profileID, fake.confirmation, fake.jobID, fake.epoch)
	}
}

func TestHostRPCServerDispatchesMinecraftPlacementBackupOverUnixSocket(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "host.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	fake := &placementBackupServerFake{result: MinecraftPlacementBackupResult{BackupID: strings.Repeat("c", 32),
		SHA256: strings.Repeat("d", 64), SizeBytes: 8192, ProfileID: "paper-main", Family: "paper",
		HearthsideBuild: "1.0.0-rc.43", GameVersion: "1.21.4", SoftwareVersion: "paper-build-1"}}
	server := Server{AllowedUID: uint32(os.Geteuid()), Minecraft: fake}
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		defer connection.Close()
		server.handle(context.Background(), connection)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	result, err := (Client{SocketPath: socketPath}).CallMinecraftPlacementBackup(ctx, "paper-main",
		"CREATE BACKUP FOR paper-main", strings.Repeat("b", 32), 9, strings.Repeat("a", 32))
	if err != nil || result != fake.result {
		t.Fatalf("HostRPC placement backup result = %#v, %v", result, err)
	}
	<-serverDone
	if fake.calls != 1 || fake.profileID != "paper-main" || fake.confirmation != "CREATE BACKUP FOR paper-main" ||
		fake.jobID != strings.Repeat("b", 32) || fake.epoch != 9 {
		t.Fatalf("HostRPC dispatched unexpected binding: %#v", fake)
	}
}

func TestServerFailsClosedForUnavailableFailedAndInvalidPlacementBackupResults(t *testing.T) {
	request := Request{RequestID: strings.Repeat("a", 32), MinecraftProfileID: "paper-main",
		MinecraftProfileConfirmation: "CREATE BACKUP FOR paper-main", MinecraftPlacementJobID: strings.Repeat("b", 32), MinecraftPlacementEpoch: 2}
	valid := MinecraftPlacementBackupResult{BackupID: strings.Repeat("c", 32), SHA256: strings.Repeat("d", 64), SizeBytes: 2048,
		ProfileID: "paper-main", HearthsideBuild: "1.0.0-rc.43", Family: "paper", GameVersion: "1.21.4", SoftwareVersion: "paper-build-1"}
	tests := []struct {
		name          string
		controller    *placementBackupServerFake
		wantErrorCode string
	}{
		{"controller unavailable", nil, "minecraft_placement_backup_unavailable"},
		{"controller failure", &placementBackupServerFake{err: errors.New("private path must not leak")}, "minecraft_placement_backup_failed"},
		{"mismatched profile", &placementBackupServerFake{result: func() MinecraftPlacementBackupResult { v := valid; v.ProfileID = "fabric-main"; return v }()}, "minecraft_placement_backup_result_invalid"},
		{"missing Hearthside build", &placementBackupServerFake{result: func() MinecraftPlacementBackupResult { v := valid; v.HearthsideBuild = ""; return v }()}, "minecraft_placement_backup_result_invalid"},
		{"oversized archive", &placementBackupServerFake{result: func() MinecraftPlacementBackupResult {
			v := valid
			v.SizeBytes = uint64(minecraftremote.MaxTransferArchiveBytes) + 1
			return v
		}()}, "minecraft_placement_backup_result_invalid"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			response := (Server{Minecraft: test.controller}).createMinecraftPlacementBackup(context.Background(),
				Response{Version: ProtocolVersion, RequestID: request.RequestID}, request)
			if response.OK || response.ErrorCode != test.wantErrorCode || response.MinecraftPlacementBackup != nil || response.Output != nil ||
				strings.Contains(response.Message, "private path") {
				t.Fatalf("unexpected failure response: %#v", response)
			}
		})
	}
}

func TestPlacementBackupRequestCarriesPositiveEpochAndRequestTimestamp(t *testing.T) {
	request := Request{Version: ProtocolVersion, RequestID: strings.Repeat("a", 32), IssuedAt: time.Now().UTC(),
		Operation: CreateMinecraftPlacementBackup, MinecraftProfileID: "paper-main",
		MinecraftProfileConfirmation: "CREATE BACKUP FOR paper-main", MinecraftPlacementJobID: strings.Repeat("b", 32), MinecraftPlacementEpoch: 1}
	if err := request.Validate(time.Now()); err != nil {
		t.Fatal(err)
	}
}
