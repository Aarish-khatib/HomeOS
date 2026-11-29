package hearthside

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"homeos/internal/hostrpc"
)

func TestSystemdControllerListsSanitizedBackupsOverFixedUnixSocket(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "control.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	serverErr := make(chan error, 1)
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer connection.Close()
		requestBytes, err := io.ReadAll(connection)
		if err != nil {
			serverErr <- err
			return
		}
		var request controlRequest
		if err := json.Unmarshal(requestBytes, &request); err != nil || request.Operation != "list-backups" || request.BackupID != "" {
			serverErr <- err
			return
		}
		_, err = io.WriteString(connection, `{"version":1,"requestId":"`+request.RequestID+`","ok":true,"backups":[{"backupId":"`+strings.Repeat("a", 32)+`","name":"server-20261116T010203Z-a1b2c3d4.tar.gz","location":"Travel disk","sizeBytes":4096,"modified":"2026-11-16T01:02:03Z"}]}`)
		serverErr <- err
	}()
	controller := &SystemdController{socketPath: socketPath}
	output, err := controller.ListMinecraftBackups(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	backups, err := DecodeMinecraftBackupList(output)
	if err != nil || len(backups) != 1 || backups[0].Name != "server-20261116T010203Z-a1b2c3d4.tar.gz" || backups[0].Location != "Travel disk" {
		t.Fatalf("decoded backups = %#v, %v", backups, err)
	}
	if strings.Contains(string(output), "storage_id") || strings.Contains(string(output), "/mnt/") {
		t.Fatalf("backup API output contains private storage details: %s", output)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func TestSystemdControllerListsSanitizedServerProfilesOverFixedUnixSocket(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "control.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	serverErr := make(chan error, 1)
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer connection.Close()
		requestBytes, err := io.ReadAll(connection)
		if err != nil {
			serverErr <- err
			return
		}
		var request controlRequest
		if err := json.Unmarshal(requestBytes, &request); err != nil || request.Operation != "list-profiles" || request.BackupID != "" {
			serverErr <- errors.New("unexpected control request")
			return
		}
		_, err = io.WriteString(connection, `{"version":1,"requestId":"`+request.RequestID+`","ok":true,"profiles":[{"profileId":"fabric-default","name":"Main Fabric","family":"fabric","minecraftVersion":"26.3","softwareVersion":"fabric-loader-0.20.1","javaMajorVersion":25,"memoryMiB":3072,"installState":"ready","active":true,"available":true}]}`)
		serverErr <- err
	}()
	controller := &SystemdController{socketPath: socketPath}
	output, err := controller.ListMinecraftProfiles(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	profiles, err := DecodeMinecraftServerProfiles(output)
	if err != nil || len(profiles) != 1 || profiles[0].ProfileID != "fabric-default" || profiles[0].MemoryMiB != 3072 || !profiles[0].Active {
		t.Fatalf("decoded server profiles = %#v, %v", profiles, err)
	}
	if strings.Contains(string(output), "directory") || strings.Contains(string(output), "entrypoint") || strings.Contains(string(output), "java_args") || strings.Contains(string(output), "server.jar") {
		t.Fatalf("server profile API output contains private launch details: %s", output)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func TestSystemdControllerUnpublishesAndRequiresExplicitVerifiedAbsence(t *testing.T) {
	tests := []struct {
		name     string
		response string
		wantErr  bool
	}{
		{name: "verified", response: `{"version":1,"requestId":"%s","ok":true,"unpublished":true}`},
		{name: "false", response: `{"version":1,"requestId":"%s","ok":true,"unpublished":false}`, wantErr: true},
		{name: "missing", response: `{"version":1,"requestId":"%s","ok":true}`, wantErr: true},
		{name: "unrelated-data", response: `{"version":1,"requestId":"%s","ok":true,"unpublished":true,"profiles":[]}`, wantErr: true},
		{name: "failure", response: `{"version":1,"requestId":"%s","ok":false,"errorCode":"operation_failed"}`, wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			socketPath := filepath.Join(t.TempDir(), "control.sock")
			listener, err := net.Listen("unix", socketPath)
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			serverErr := make(chan error, 1)
			go func() {
				connection, err := listener.Accept()
				if err != nil {
					serverErr <- err
					return
				}
				defer connection.Close()
				requestBytes, err := io.ReadAll(connection)
				if err != nil {
					serverErr <- err
					return
				}
				var request controlRequest
				if err := json.Unmarshal(requestBytes, &request); err != nil || request.Version != 1 || request.Operation != "unpublish-ports" ||
					request.BackupID != "" || request.ProfileID != "" || request.ConfirmTarget != "" {
					serverErr <- errors.New("unexpected Hearthside port cleanup request")
					return
				}
				_, err = fmt.Fprintf(connection, test.response, request.RequestID)
				serverErr <- err
				if err != nil {
					return
				}
			}()
			controller := &SystemdController{socketPath: socketPath}
			err = controller.UnpublishMinecraftPorts(context.Background())
			if (err != nil) != test.wantErr {
				t.Fatalf("UnpublishMinecraftPorts() error = %v, want error %t", err, test.wantErr)
			}
			if err := <-serverErr; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestSystemdControllerPlacementPortCleanupBindsExactTargetCandidate(t *testing.T) {
	cleanup := hostrpc.MinecraftPlacementPortCleanupRequest{
		OwnerID: "owner-stable-123", ProfileID: "paper-main", TargetID: "oracle-free",
		TargetProfileID: "target-111111111111111111111111", PlacementJobID: strings.Repeat("a", 32),
		PlacementEpoch: 7,
	}
	baseResult := hostrpc.MinecraftPlacementPortCleanupResult{
		OwnerID: cleanup.OwnerID, ProfileID: cleanup.ProfileID, TargetID: cleanup.TargetID,
		TargetProfileID: cleanup.TargetProfileID, PlacementJobID: cleanup.PlacementJobID,
		PlacementEpoch: cleanup.PlacementEpoch, SelectedProfileID: cleanup.ProfileID,
		RemovedMappingCount: 1, RemainingMappingCount: 0, RouterVerified: true, UFWVerified: true,
	}
	for _, test := range []struct {
		name      string
		mutate    func(*hostrpc.MinecraftPlacementPortCleanupResult)
		wantError bool
	}{
		{name: "exact result"},
		{name: "wrong target profile", mutate: func(result *hostrpc.MinecraftPlacementPortCleanupResult) {
			result.TargetProfileID = "target-222222222222222222222222"
		}, wantError: true},
		{name: "router still mapped", mutate: func(result *hostrpc.MinecraftPlacementPortCleanupResult) {
			result.RemainingMappingCount = 1
		}, wantError: true},
		{name: "no UFW proof", mutate: func(result *hostrpc.MinecraftPlacementPortCleanupResult) {
			result.UFWVerified = false
		}, wantError: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			socketPath := filepath.Join(t.TempDir(), "control.sock")
			listener, err := net.Listen("unix", socketPath)
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			serverErr := make(chan error, 1)
			go func() {
				connection, err := listener.Accept()
				if err != nil {
					serverErr <- err
					return
				}
				defer connection.Close()
				requestBytes, err := io.ReadAll(connection)
				if err != nil {
					serverErr <- err
					return
				}
				var request controlRequest
				if err := json.Unmarshal(requestBytes, &request); err != nil || request.Version != 1 ||
					request.Operation != "unpublish-placement-ports" || request.OwnerID != cleanup.OwnerID ||
					request.ProfileID != cleanup.ProfileID || request.TargetID != cleanup.TargetID ||
					request.TargetProfileID != cleanup.TargetProfileID || request.PlacementJobID != cleanup.PlacementJobID ||
					request.PlacementEpoch != cleanup.PlacementEpoch || request.BackupID != "" {
					serverErr <- errors.New("unexpected exact placement port cleanup request")
					return
				}
				result := baseResult
				if test.mutate != nil {
					test.mutate(&result)
				}
				response := controlEnvelope{Version: 1, RequestID: request.RequestID, OK: true}
				response.PlacementPortCleanup, err = json.Marshal(result)
				if err == nil {
					err = json.NewEncoder(connection).Encode(response)
				}
				serverErr <- err
			}()
			controller := &SystemdController{socketPath: socketPath}
			result, callErr := controller.UnpublishMinecraftPlacementPorts(context.Background(), cleanup)
			if (callErr != nil) != test.wantError {
				t.Fatalf("UnpublishMinecraftPlacementPorts() error = %v, want error %t", callErr, test.wantError)
			}
			if !test.wantError && result != baseResult {
				t.Fatalf("placement cleanup result = %#v, want %#v", result, baseResult)
			}
			if err := <-serverErr; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestSystemdControllerSelectsOnlyConfirmedSanitizedProfile(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "control.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	serverErr := make(chan error, 1)
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer connection.Close()
		requestBytes, err := io.ReadAll(connection)
		if err != nil {
			serverErr <- err
			return
		}
		var request controlRequest
		if err := json.Unmarshal(requestBytes, &request); err != nil || request.Operation != "select-profile" ||
			request.ProfileID != "paper-main" || request.ConfirmProfileID != request.ProfileID || request.BackupID != "" {
			serverErr <- errors.New("unexpected Hearthside profile selection request")
			return
		}
		_, err = io.WriteString(connection, `{"version":1,"requestId":"`+request.RequestID+`","ok":true,"profiles":[{"profileId":"fabric-default","name":"Fabric","family":"fabric","minecraftVersion":"26.3","softwareVersion":"fabric-loader-0.20.1","javaMajorVersion":25,"memoryMiB":3072,"installState":"ready","active":false,"available":true},{"profileId":"paper-main","name":"Paper Main","family":"paper","minecraftVersion":"26.3","softwareVersion":"paper-build-1","javaMajorVersion":25,"memoryMiB":3072,"installState":"ready","active":true,"available":true}]}`)
		serverErr <- err
	}()
	controller := &SystemdController{socketPath: socketPath}
	output, err := controller.SelectMinecraftProfile(context.Background(), "paper-main", "paper-main")
	if err != nil {
		t.Fatal(err)
	}
	selected, err := DecodeMinecraftProfileSelection(output, "paper-main")
	if err != nil || !selected.Active || selected.Family != "paper" {
		t.Fatalf("decoded selected profile = %#v, %v", selected, err)
	}
	if strings.Contains(string(output), "directory") || strings.Contains(string(output), "entrypoint") || strings.Contains(string(output), "java_args") {
		t.Fatalf("selected profile response contains private data: %s", output)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func TestSystemdControllerRejectsProfileSelectionMismatchBeforeDial(t *testing.T) {
	dials := 0
	controller := &SystemdController{dialSocket: func(context.Context, string) (net.Conn, error) {
		dials++
		return nil, errors.New("unexpected dial")
	}}
	if _, err := controller.SelectMinecraftProfile(context.Background(), "paper-main", "fabric-default"); err == nil {
		t.Fatal("selection with mismatched confirmation was accepted")
	}
	if _, err := controller.SelectMinecraftProfile(context.Background(), "../server", "../server"); err == nil {
		t.Fatal("selection with unsafe profile ID was accepted")
	}
	if dials != 0 {
		t.Fatalf("invalid selection attempted %d socket dials", dials)
	}
}

func TestDecodeMinecraftProfileSelectionRequiresRequestedUniqueActiveProfile(t *testing.T) {
	base := `{"profileId":"paper-main","name":"Paper Main","family":"paper","minecraftVersion":"26.3","softwareVersion":"paper-build-1","javaMajorVersion":25,"memoryMiB":3072,"installState":"ready","active":true,"available":true}`
	if _, err := DecodeMinecraftProfileSelection([]byte(base), "paper-main"); err != nil {
		t.Fatalf("valid profile selection was rejected: %v", err)
	}
	for _, invalid := range []struct{ body, target string }{
		{base, "fabric-default"},
		{strings.Replace(base, `"active":true`, `"active":false`, 1), "paper-main"},
		{strings.Replace(base, `"available":true`, `"available":true,"directory":"/srv/minecraft"`, 1), "paper-main"},
		{base + `{}`, "paper-main"},
	} {
		if _, err := DecodeMinecraftProfileSelection([]byte(invalid.body), invalid.target); err == nil {
			t.Fatalf("DecodeMinecraftProfileSelection accepted %s", invalid.body)
		}
	}
}

func TestDecodeMinecraftServerProfilesRejectsUnsafeOrUnexpectedMetadata(t *testing.T) {
	good := `{"version":1,"profiles":[{"profileId":"fabric-default","name":"Main Fabric","family":"fabric","minecraftVersion":"26.3","softwareVersion":"fabric-loader-0.20.1","javaMajorVersion":25,"memoryMiB":3072,"installState":"ready","active":true,"available":true}]}`
	if _, err := DecodeMinecraftServerProfiles([]byte(good)); err != nil {
		t.Fatalf("DecodeMinecraftServerProfiles() rejected valid response: %v", err)
	}
	for _, invalid := range []string{
		strings.Replace(good, `"memoryMiB":3072`, `"memoryMiB":true`, 1),
		strings.Replace(good, `"profileId":"fabric-default"`, `"profileId":"../server"`, 1),
		strings.Replace(good, `"installState":"ready"`, `"installState":"running"`, 1),
		strings.Replace(good, `"available":true`, `"available":true,"directory":"/srv/minecraft"`, 1),
		good + `{}`,
	} {
		if _, err := DecodeMinecraftServerProfiles([]byte(invalid)); err == nil {
			t.Fatalf("DecodeMinecraftServerProfiles() accepted %s", invalid)
		}
	}
}

func TestProfileUpdatePreviewAndCandidateDecodersAreStrictAndBound(t *testing.T) {
	preview := `{"profileId":"paper-main","sourceManifestDigest":"` + strings.Repeat("a", 64) + `","family":"paper","gameVersion":"1.21.4","currentSoftwareVersion":"paper-100","targetSoftwareVersion":"paper-101","provider":"PaperMC","artifactChecksumAlgorithm":"sha1","artifactChecksum":"` + strings.Repeat("b", 40) + `","requiredBytes":4096,"worldMayMigrate":true}`
	if _, err := DecodeMinecraftProfileUpdatePreview([]byte(preview), "paper-main"); err != nil {
		t.Fatalf("valid preview rejected: %v", err)
	}
	for _, invalid := range []string{
		strings.Replace(preview, strings.Repeat("a", 64), "stale", 1),
		strings.Replace(preview, `"artifactChecksumAlgorithm":"sha1"`, `"artifactChecksumAlgorithm":"sha512"`, 1),
		strings.Replace(preview, `"requiredBytes":4096`, `"requiredBytes":-1`, 1),
		strings.Replace(preview, `"worldMayMigrate":true`, `"worldMayMigrate":1`, 1),
		strings.Replace(preview, `,"worldMayMigrate":true`, ``, 1),
		strings.Replace(preview, `,"requiredBytes":4096`, ``, 1),
		strings.Replace(preview, `"profileId":"paper-main"`, `"profileId":"paper-main","profileId":"paper-main"`, 1),
		strings.TrimSuffix(preview, "}") + `,"path":"/srv/minecraft"}`,
	} {
		if _, err := DecodeMinecraftProfileUpdatePreview([]byte(invalid), "paper-main"); err == nil {
			t.Errorf("invalid preview accepted: %s", invalid)
		}
	}
	candidate := `{"profileId":"paper-successor","name":"Paper successor","family":"paper","gameVersion":"1.21.4","softwareVersion":"paper-101","sourceProfileId":"paper-main","backupId":"` + strings.Repeat("c", 32) + `","artifactSha256":"` + strings.Repeat("d", 64) + `","selected":false}`
	if _, err := DecodeMinecraftProfileUpdateCandidate([]byte(candidate), "paper-main", "paper-101"); err != nil {
		t.Fatalf("valid candidate rejected: %v", err)
	}
	for _, invalid := range []string{
		strings.Replace(candidate, `"selected":false`, `"selected":true`, 1),
		strings.Replace(candidate, `,"selected":false`, ``, 1),
		strings.Replace(candidate, `"softwareVersion":"paper-101"`, `"softwareVersion":"paper-100"`, 1),
		strings.TrimSuffix(candidate, "}") + `,"javaArgs":"secret"}`,
	} {
		if _, err := DecodeMinecraftProfileUpdateCandidate([]byte(invalid), "paper-main", "paper-101"); err == nil {
			t.Errorf("invalid candidate accepted: %s", invalid)
		}
	}
}

func TestSystemdControllerSendsOnlyPinnedProfileUpdateFields(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "control.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	serverErr := make(chan error, 1)
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer connection.Close()
		data, err := io.ReadAll(connection)
		if err != nil {
			serverErr <- err
			return
		}
		var request controlRequest
		if err := decodeStrictJSON(data, &request); err != nil || request.Operation != "apply-profile-update" || request.ProfileID != "paper-main" ||
			request.SourceManifestDigest != strings.Repeat("a", 64) || request.TargetSoftwareVersion != "paper-101" ||
			request.ArtifactChecksumAlgorithm != "sha1" || request.ArtifactChecksum != strings.Repeat("b", 40) || request.ConfirmTarget != "UPDATE paper-main TO paper-101" {
			serverErr <- errors.New("unexpected profile update request")
			return
		}
		candidate := `{"profileId":"paper-successor","name":"Paper successor","family":"paper","gameVersion":"1.21.4","softwareVersion":"paper-101","sourceProfileId":"paper-main","backupId":"` + strings.Repeat("c", 32) + `","artifactSha256":"` + strings.Repeat("d", 64) + `","selected":false}`
		_, err = io.WriteString(connection, `{"version":1,"requestId":"`+request.RequestID+`","ok":true,"candidate":`+candidate+`}`)
		serverErr <- err
	}()
	controller := &SystemdController{socketPath: socketPath}
	out, err := controller.ApplyMinecraftProfileUpdate(context.Background(), "paper-main", strings.Repeat("a", 64), "paper-101", "sha1", strings.Repeat("b", 40), "UPDATE paper-main TO paper-101")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeMinecraftProfileUpdateCandidate(out, "paper-main", "paper-101"); err != nil {
		t.Fatal(err)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func TestSystemdControllerPreviewsOnlyTheRequestedProfile(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "preview.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	serverErr := make(chan error, 1)
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer connection.Close()
		data, err := io.ReadAll(connection)
		if err != nil {
			serverErr <- err
			return
		}
		var request controlRequest
		if err := decodeStrictJSON(data, &request); err != nil || request.Operation != "preview-profile-update" || request.ProfileID != "paper-main" ||
			request.SourceManifestDigest != "" || request.TargetSoftwareVersion != "" || request.ArtifactChecksum != "" || request.ConfirmTarget != "" {
			serverErr <- errors.New("unexpected profile update preview request")
			return
		}
		preview := `{"profileId":"paper-main","sourceManifestDigest":"` + strings.Repeat("a", 64) + `","family":"paper","gameVersion":"1.21.4","currentSoftwareVersion":"paper-100","targetSoftwareVersion":"paper-101","provider":"PaperMC","artifactChecksumAlgorithm":"sha1","artifactChecksum":"` + strings.Repeat("b", 40) + `","requiredBytes":4096,"worldMayMigrate":true}`
		_, err = io.WriteString(connection, `{"version":1,"requestId":"`+request.RequestID+`","ok":true,"preview":`+preview+`}`)
		serverErr <- err
	}()
	controller := &SystemdController{socketPath: socketPath}
	out, err := controller.PreviewMinecraftProfileUpdate(context.Background(), "paper-main")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeMinecraftProfileUpdatePreview(out, "paper-main"); err != nil {
		t.Fatal(err)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func TestSystemdControllerRestoresOnlyConfirmedOpaqueBackupID(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "control.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	serverErr := make(chan error, 1)
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer connection.Close()
		data, err := io.ReadAll(connection)
		if err != nil {
			serverErr <- err
			return
		}
		var request controlRequest
		if err := json.Unmarshal(data, &request); err != nil || request.Operation != "restore-backup" || request.BackupID != strings.Repeat("b", 32) || request.ConfirmBackupID != request.BackupID {
			serverErr <- err
			return
		}
		_, err = io.WriteString(connection, `{"version":1,"requestId":"`+request.RequestID+`","ok":true,"privateTunnelTokensExcluded":true}`)
		serverErr <- err
	}()
	controller := &SystemdController{socketPath: socketPath}
	output, err := controller.RestoreMinecraftBackup(context.Background(), strings.Repeat("b", 32), strings.Repeat("b", 32))
	if err != nil {
		t.Fatal(err)
	}
	result, err := DecodeMinecraftRestoreResult(output)
	if err != nil || !result.PrivateTunnelTokensExcluded {
		t.Fatalf("restore result = %#v, %v", result, err)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
	if _, err := controller.RestoreMinecraftBackup(context.Background(), "../world.tar.gz", "../world.tar.gz"); err == nil {
		t.Fatal("controller accepted a path instead of an opaque backup ID")
	}
	if _, err := controller.RestoreMinecraftBackup(context.Background(), strings.Repeat("b", 32), strings.Repeat("c", 32)); err == nil {
		t.Fatal("controller accepted a mismatched confirmation")
	}
}

func TestSystemdControllerCreatesPlacementBackupWithExactWorkflowBinding(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "control.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	serverErr := make(chan error, 1)
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer connection.Close()
		requestBytes, err := io.ReadAll(connection)
		if err != nil {
			serverErr <- err
			return
		}
		var request controlRequest
		if err := decodeStrictJSON(requestBytes, &request); err != nil || request.Version != 1 || request.Operation != "create-placement-backup" ||
			request.ProfileID != "paper-main" || request.ConfirmPlacement != "CREATE BACKUP FOR paper-main" ||
			request.PlacementJobID != strings.Repeat("b", 32) || request.PlacementEpoch != 17 ||
			request.BackupID != "" || request.ConfirmBackupID != "" || request.ConfirmProfileID != "" || request.SourceManifestDigest != "" {
			serverErr <- errors.New("unexpected Hearthside placement backup request")
			return
		}
		_, err = io.WriteString(connection, `{"version":1,"requestId":"`+request.RequestID+`","ok":true,"backup":{"backupId":"`+strings.Repeat("c", 32)+`","sha256":"`+strings.Repeat("d", 64)+`","sizeBytes":8192,"profileId":"paper-main","hearthsideBuild":"1.0.0-rc.43","family":"paper","gameVersion":"1.21.4","softwareVersion":"paper-build-1"}}`)
		serverErr <- err
	}()
	controller := &SystemdController{socketPath: socketPath}
	result, err := controller.CreateMinecraftPlacementBackup(context.Background(), "paper-main", "CREATE BACKUP FOR paper-main", strings.Repeat("b", 32), 17)
	if err != nil || result.BackupID != strings.Repeat("c", 32) || result.SizeBytes != 8192 || result.ProfileID != "paper-main" || result.Family != "paper" {
		t.Fatalf("placement backup result = %#v, %v", result, err)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func TestSystemdControllerRejectsInvalidPlacementBackupInputBeforeDial(t *testing.T) {
	dials := 0
	controller := &SystemdController{dialSocket: func(context.Context, string) (net.Conn, error) {
		dials++
		return nil, errors.New("unexpected dial")
	}}
	for _, test := range []struct {
		profileID, confirmation, jobID string
		epoch                          uint64
	}{
		{"../world", "CREATE BACKUP FOR ../world", strings.Repeat("b", 32), 1},
		{"paper-main", "paper-main", strings.Repeat("b", 32), 1},
		{"paper-main", "CREATE BACKUP FOR paper-main", strings.Repeat("B", 32), 1},
		{"paper-main", "CREATE BACKUP FOR paper-main", strings.Repeat("b", 32), 0},
	} {
		if _, err := controller.CreateMinecraftPlacementBackup(context.Background(), test.profileID, test.confirmation, test.jobID, test.epoch); err == nil {
			t.Fatalf("invalid placement backup input accepted: %#v", test)
		}
	}
	if dials != 0 {
		t.Fatalf("invalid requests opened the Hearthside socket %d times", dials)
	}
}

func TestSystemdControllerRejectsMalformedPlacementBackupEnvelopeAndResult(t *testing.T) {
	backup := `"backupId":"` + strings.Repeat("c", 32) + `","sha256":"` + strings.Repeat("d", 64) + `","sizeBytes":8192,"profileId":"paper-main","hearthsideBuild":"1.0.0-rc.43","family":"paper","gameVersion":"1.21.4","softwareVersion":"paper-build-1"`
	tests := []struct {
		name string
		body func(string) string
	}{
		{"mismatched request ID", func(_ string) string {
			return `{"version":1,"requestId":"` + strings.Repeat("0", 32) + `","ok":true,"backup":{` + backup + `}}`
		}},
		{"unknown outer path field", func(id string) string {
			return `{"version":1,"requestId":"` + id + `","ok":true,"path":"/srv","backup":{` + backup + `}}`
		}},
		{"unknown backup path field", func(id string) string {
			return `{"version":1,"requestId":"` + id + `","ok":true,"backup":{` + backup + `,"path":"/srv"}}`
		}},
		{"wrong profile", func(id string) string {
			return strings.Replace(`{"version":1,"requestId":"`+id+`","ok":true,"backup":{`+backup+`}}`, `"profileId":"paper-main"`, `"profileId":"fabric-main"`, 1)
		}},
		{"over transfer cap", func(id string) string {
			return strings.Replace(`{"version":1,"requestId":"`+id+`","ok":true,"backup":{`+backup+`}}`, `"sizeBytes":8192`, `"sizeBytes":17179869185`, 1)
		}},
		{"missing backup", func(id string) string { return `{"version":1,"requestId":"` + id + `","ok":true}` }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			socketPath := filepath.Join(t.TempDir(), "control.sock")
			listener, err := net.Listen("unix", socketPath)
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			go func() {
				connection, err := listener.Accept()
				if err != nil {
					return
				}
				defer connection.Close()
				data, _ := io.ReadAll(connection)
				var request controlRequest
				if decodeStrictJSON(data, &request) == nil {
					_, _ = io.WriteString(connection, test.body(request.RequestID))
				}
			}()
			controller := &SystemdController{socketPath: socketPath}
			if _, err := controller.CreateMinecraftPlacementBackup(context.Background(), "paper-main", "CREATE BACKUP FOR paper-main", strings.Repeat("b", 32), 7); err == nil {
				t.Fatal("malformed placement backup response was accepted")
			}
		})
	}
}

func TestControlSocketClientRejectsMalformedAndOversizedResponses(t *testing.T) {
	for _, test := range []struct {
		name string
		body func(string) string
	}{
		{"mismatched request ID", func(_ string) string {
			return `{"version":1,"requestId":"` + strings.Repeat("0", 32) + `","ok":true,"backups":[]}`
		}},
		{"unknown response field", func(id string) string {
			return `{"version":1,"requestId":"` + id + `","ok":true,"backups":[],"path":"/private"}`
		}},
		{"unrelated placement backup result", func(id string) string {
			return `{"version":1,"requestId":"` + id + `","ok":true,"backups":[],"backup":{"backupId":"` + strings.Repeat("c", 32) + `","sha256":"` + strings.Repeat("d", 64) + `","sizeBytes":512,"profileId":"paper-main","hearthsideBuild":"1.0.0-rc.43","family":"paper","gameVersion":"1.21.4","softwareVersion":"paper-build-1"}}`
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			socketPath := filepath.Join(t.TempDir(), "control.sock")
			listener, err := net.Listen("unix", socketPath)
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			go func() {
				connection, err := listener.Accept()
				if err != nil {
					return
				}
				defer connection.Close()
				data, _ := io.ReadAll(connection)
				var request controlRequest
				_ = json.Unmarshal(data, &request)
				_, _ = io.WriteString(connection, test.body(request.RequestID))
			}()
			controller := &SystemdController{socketPath: socketPath}
			if _, err := controller.ListMinecraftBackups(context.Background()); err == nil {
				t.Fatal("controller accepted invalid response")
			}
		})
	}

	socketPath := filepath.Join(t.TempDir(), "control.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		defer connection.Close()
		data, _ := io.ReadAll(connection)
		var request controlRequest
		_ = json.Unmarshal(data, &request)
		_, _ = io.WriteString(connection, `{"version":1,"requestId":"`+request.RequestID+`","ok":true,"backups":[]}`+strings.Repeat(" ", maxControlResponse))
	}()
	controller := &SystemdController{socketPath: socketPath}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := controller.ListMinecraftBackups(ctx); err == nil {
		t.Fatal("controller accepted oversized response")
	}
	if _, err := os.Stat(socketPath); err != nil {
		t.Fatal(err)
	}
}
