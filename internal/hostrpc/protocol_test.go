package hostrpc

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

	"homeos/internal/manifest"
	minecraftremote "homeos/internal/minecraft/remote"
)

func TestRequestValidationEnforcesVersionOperationAndTime(t *testing.T) {
	now := time.Now().UTC()
	base := Request{Version: ProtocolVersion, RequestID: "req-1", IssuedAt: now, Operation: ValidateRuntime}
	if err := base.Validate(now); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
	hostResources := base
	hostResources.Operation = ReadHostResources
	if err := hostResources.Validate(now); err != nil {
		t.Fatalf("read-host-resources validation error = %v", err)
	}
	for _, operation := range []Operation{BackupMinecraft} {
		control := base
		control.Operation = operation
		if err := control.Validate(now); err != nil {
			t.Fatalf("%s validation error = %v", operation, err)
		}
		control.Manifest = json.RawMessage(`{}`)
		if err := control.Validate(now); err == nil {
			t.Fatalf("%s accepted an app manifest", operation)
		}
	}
	for _, operation := range []Operation{StartMinecraft, StopMinecraft, RestartMinecraft} {
		legacy := base
		legacy.Operation = operation
		if err := legacy.Validate(now); err == nil {
			t.Fatalf("legacy profile-agnostic operation %s was accepted", operation)
		}
	}
	profileControl := Request{Version: ProtocolVersion, RequestID: "profile-control-1", IssuedAt: now,
		Operation: ControlMinecraftProfile, MinecraftProfileID: "paper-main", MinecraftProfileControlAction: "restart"}
	if err := profileControl.Validate(now); err != nil {
		t.Fatalf("valid profile-bound control rejected: %v", err)
	}
	for name, mutate := range map[string]func(*Request){
		"invalid profile":      func(r *Request) { r.MinecraftProfileID = "../server" },
		"invalid action":       func(r *Request) { r.MinecraftProfileControlAction = "systemctl restart" },
		"caller selected unit": func(r *Request) { r.MinecraftBackupID = "attacker-selected-unit" },
		"arbitrary manifest":   func(r *Request) { r.Manifest = json.RawMessage(`{}`) },
	} {
		t.Run(name, func(t *testing.T) {
			invalid := profileControl
			mutate(&invalid)
			if err := invalid.Validate(now); err == nil {
				t.Fatal("profile-bound control accepted an invalid or unrelated field")
			}
		})
	}
	listBackups := base
	listBackups.Operation = ListMinecraftBackups
	if err := listBackups.Validate(now); err != nil {
		t.Fatalf("list Minecraft backups validation error = %v", err)
	}
	listProfiles := base
	listProfiles.Operation = ListMinecraftProfiles
	if err := listProfiles.Validate(now); err != nil {
		t.Fatalf("list Minecraft server profiles validation error = %v", err)
	}
	unpublishPorts := base
	unpublishPorts.Operation = UnpublishMinecraftPorts
	if err := unpublishPorts.Validate(now); err != nil {
		t.Fatalf("unpublish Minecraft ports validation error = %v", err)
	}
	for _, mutate := range []func(*Request){
		func(r *Request) { r.MinecraftBackupID = strings.Repeat("a", 32) },
		func(r *Request) { r.MinecraftProfileID = "paper-main" },
		func(r *Request) { r.MinecraftPlacementGateState = json.RawMessage(`{}`) },
		func(r *Request) { r.Manifest = json.RawMessage(`{}`) },
	} {
		invalid := unpublishPorts
		mutate(&invalid)
		if err := invalid.Validate(now); err == nil {
			t.Fatal("unpublish Minecraft ports accepted fields outside its fixed no-argument contract")
		}
	}
	placementCleanup := base
	placementCleanup.Operation = UnpublishMinecraftPlacementPorts
	cleanupRequest := MinecraftPlacementPortCleanupRequest{
		OwnerID: "owner-stable-123", ProfileID: "paper-main", TargetID: "oracle-free",
		TargetProfileID: "target-111111111111111111111111", PlacementJobID: strings.Repeat("a", 32), PlacementEpoch: 7,
	}
	placementCleanup.MinecraftPlacementPortCleanup = &cleanupRequest
	if err := placementCleanup.Validate(now); err != nil {
		t.Fatalf("valid profile-bound placement cleanup rejected: %v", err)
	}
	for name, mutate := range map[string]func(*Request){
		"missing request":    func(r *Request) { r.MinecraftPlacementPortCleanup = nil },
		"unrelated profile":  func(r *Request) { r.MinecraftProfileID = "paper-main" },
		"legacy generic job": func(r *Request) { r.MinecraftPlacementJobID = strings.Repeat("b", 32) },
		"extra manifest":     func(r *Request) { r.Manifest = json.RawMessage(`{}`) },
		"wrong operation":    func(r *Request) { r.Operation = UnpublishMinecraftPorts },
	} {
		invalid := placementCleanup
		mutate(&invalid)
		if err := invalid.Validate(now); err == nil {
			t.Errorf("placement port cleanup accepted %s", name)
		}
	}
	validResult := MinecraftPlacementPortCleanupResult{
		OwnerID: cleanupRequest.OwnerID, ProfileID: cleanupRequest.ProfileID, TargetID: cleanupRequest.TargetID,
		TargetProfileID: cleanupRequest.TargetProfileID, PlacementJobID: cleanupRequest.PlacementJobID,
		PlacementEpoch: cleanupRequest.PlacementEpoch, SelectedProfileID: cleanupRequest.ProfileID,
		RemovedMappingCount: 1, RemainingMappingCount: 0, RouterVerified: true, UFWVerified: true,
	}
	if err := ValidateMinecraftPlacementPortCleanupResult(cleanupRequest, validResult); err != nil {
		t.Fatalf("valid exact cleanup result rejected: %v", err)
	}
	for name, mutate := range map[string]func(*MinecraftPlacementPortCleanupResult){
		"candidate echo":       func(r *MinecraftPlacementPortCleanupResult) { r.TargetProfileID = "target-222222222222222222222222" },
		"selected profile":     func(r *MinecraftPlacementPortCleanupResult) { r.SelectedProfileID = "other-profile" },
		"remaining router map": func(r *MinecraftPlacementPortCleanupResult) { r.RemainingMappingCount = 1 },
		"missing router proof": func(r *MinecraftPlacementPortCleanupResult) { r.RouterVerified = false },
		"missing UFW proof":    func(r *MinecraftPlacementPortCleanupResult) { r.UFWVerified = false },
	} {
		invalid := validResult
		mutate(&invalid)
		if err := ValidateMinecraftPlacementPortCleanupResult(cleanupRequest, invalid); err == nil {
			t.Errorf("cleanup result accepted %s mismatch", name)
		}
	}
	selectProfile := base
	selectProfile.Operation = SelectMinecraftProfile
	selectProfile.MinecraftProfileID = "paper-main"
	selectProfile.MinecraftProfileConfirmation = selectProfile.MinecraftProfileID
	if err := selectProfile.Validate(now); err != nil {
		t.Fatalf("select Minecraft server profile validation error = %v", err)
	}
	selectProfile.MinecraftProfileConfirmation = "other-profile"
	if err := selectProfile.Validate(now); err == nil {
		t.Fatal("profile selection accepted a mismatched confirmation")
	}
	selectProfile.MinecraftProfileConfirmation = selectProfile.MinecraftProfileID
	selectProfile.MinecraftProfileID = "../server"
	if err := selectProfile.Validate(now); err == nil {
		t.Fatal("profile selection accepted an unsafe ID")
	}
	listProfiles.MinecraftBackupID = strings.Repeat("a", 32)
	if err := listProfiles.Validate(now); err == nil {
		t.Fatal("list server profiles accepted backup-only fields")
	}
	listBackups.MinecraftBackupID = strings.Repeat("a", 32)
	if err := listBackups.Validate(now); err == nil {
		t.Fatal("list backups accepted restore-only fields")
	}
	restoreBackup := base
	restoreBackup.Operation = RestoreMinecraftBackup
	restoreBackup.MinecraftBackupID = strings.Repeat("b", 32)
	restoreBackup.MinecraftRestoreConfirmation = restoreBackup.MinecraftBackupID
	if err := restoreBackup.Validate(now); err != nil {
		t.Fatalf("restore Minecraft backup validation error = %v", err)
	}
	restoreBackup.MinecraftRestoreConfirmation = strings.Repeat("c", 32)
	if err := restoreBackup.Validate(now); err == nil {
		t.Fatal("restore operation accepted a mismatched confirmation")
	}
	restoreBackup.MinecraftRestoreConfirmation = restoreBackup.MinecraftBackupID
	restoreBackup.MinecraftBackupID = "../archive"
	if err := restoreBackup.Validate(now); err == nil {
		t.Fatal("restore operation accepted a non-opaque backup ID")
	}
	appOperation := base
	appOperation.Operation = StartApp
	appOperation.Manifest = json.RawMessage(`{}`)
	appOperation.ManifestDigest = "sha256:example"
	appOperation.MinecraftBackupID = strings.Repeat("d", 32)
	if err := appOperation.Validate(now); err == nil {
		t.Fatal("app operation accepted Minecraft backup fields")
	}
	appOperation.MinecraftBackupID = ""
	appOperation.MinecraftProfileID = "paper-main"
	appOperation.MinecraftProfileConfirmation = "paper-main"
	if err := appOperation.Validate(now); err == nil {
		t.Fatal("app operation accepted Minecraft profile fields")
	}
	cleanupOperation := base
	cleanupOperation.Operation = CleanupApp
	cleanupOperation.Manifest = json.RawMessage(`{}`)
	cleanupOperation.ManifestDigest = "sha256:example"
	if err := cleanupOperation.Validate(now); err != nil {
		t.Fatalf("remove-cleanup validation error = %v", err)
	}
	hostResources.Manifest = json.RawMessage(`{}`)
	if err := hostResources.Validate(now); err == nil {
		t.Fatal("read-host-resources accepted an app manifest")
	}
	tests := []struct {
		name string
		edit func(*Request)
	}{
		{"wrong version", func(r *Request) { r.Version++ }},
		{"invalid request id", func(r *Request) { r.RequestID = "../../bad" }},
		{"stale timestamp", func(r *Request) { r.IssuedAt = now.Add(-3 * time.Minute) }},
		{"unknown operation", func(r *Request) { r.Operation = "shell" }},
		{"manifest on runtime check", func(r *Request) { r.Manifest = json.RawMessage(`{}`) }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			request := base
			tc.edit(&request)
			if err := request.Validate(now); err == nil {
				t.Fatal("Validate() accepted invalid request")
			}
		})
	}
}

func TestMinecraftPlacementBackupRequestAndResultAreStrictlyBounded(t *testing.T) {
	now := time.Now().UTC()
	base := Request{Version: ProtocolVersion, RequestID: strings.Repeat("a", 32), IssuedAt: now,
		Operation: CreateMinecraftPlacementBackup, MinecraftProfileID: "paper-main",
		MinecraftProfileConfirmation: "CREATE BACKUP FOR paper-main", MinecraftPlacementJobID: strings.Repeat("b", 32),
		MinecraftPlacementEpoch: 7}
	if err := base.Validate(now); err != nil {
		t.Fatalf("valid placement backup request rejected: %v", err)
	}
	for name, mutate := range map[string]func(*Request){
		"unsafe profile":        func(r *Request) { r.MinecraftProfileID = "../world" },
		"confirmation mismatch": func(r *Request) { r.MinecraftProfileConfirmation = "paper-main" },
		"uppercase job ID":      func(r *Request) { r.MinecraftPlacementJobID = strings.Repeat("B", 32) },
		"short job ID":          func(r *Request) { r.MinecraftPlacementJobID = "abc" },
		"zero epoch":            func(r *Request) { r.MinecraftPlacementEpoch = 0 },
		"unrelated manifest":    func(r *Request) { r.Manifest = json.RawMessage(`{}`) },
		"unrelated backup ID":   func(r *Request) { r.MinecraftBackupID = strings.Repeat("c", 32) },
		"unrelated gate state":  func(r *Request) { r.MinecraftPlacementGateState = json.RawMessage(`{}`) },
		"unrelated secret":      func(r *Request) { r.SecretName = "token" },
	} {
		t.Run(name, func(t *testing.T) {
			invalid := base
			mutate(&invalid)
			if err := invalid.Validate(now); err == nil {
				t.Fatal("invalid placement backup request was accepted")
			}
		})
	}
	unrelated := Request{Version: ProtocolVersion, RequestID: strings.Repeat("a", 32), IssuedAt: now,
		Operation: ValidateRuntime, MinecraftPlacementJobID: strings.Repeat("b", 32)}
	if err := unrelated.Validate(now); err == nil {
		t.Fatal("unrelated operation accepted placement job fields")
	}

	valid := MinecraftPlacementBackupResult{BackupID: strings.Repeat("c", 32), SHA256: strings.Repeat("d", 64), SizeBytes: 4096,
		ProfileID: "paper-main", HearthsideBuild: "1.0.0-rc.43", Family: "paper", GameVersion: "1.21.4", SoftwareVersion: "paper-build-1"}
	encoded, err := json.Marshal(valid)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := DecodeMinecraftPlacementBackupResult(encoded, "paper-main"); err != nil || got != valid {
		t.Fatalf("valid placement backup result = %#v, %v", got, err)
	}
	invalidResults := []string{
		strings.Replace(string(encoded), `"sizeBytes":4096`, `"sizeBytes":0`, 1),
		strings.Replace(string(encoded), `"profileId":"paper-main"`, `"profileId":"fabric-main"`, 1),
		strings.Replace(string(encoded), `"family":"paper"`, `"family":"unknown"`, 1),
		strings.Replace(string(encoded), `"gameVersion":"1.21.4"`, `"gameVersion":"../../world"`, 1),
		strings.Replace(string(encoded), `"softwareVersion":"paper-build-1"`, `"softwareVersion":"../secret"`, 1),
		strings.Replace(string(encoded), `"hearthsideBuild":"1.0.0-rc.43"`, `"hearthsideBuild":"../private"`, 1),
		strings.TrimSuffix(string(encoded), "}") + `,"path":"/srv/minecraft"}`,
		strings.Replace(string(encoded), `"sizeBytes":4096`, fmt.Sprintf(`"sizeBytes":%d`, minecraftremote.MaxTransferArchiveBytes+1), 1),
	}
	for _, body := range invalidResults {
		if _, err := DecodeMinecraftPlacementBackupResult([]byte(body), "paper-main"); err == nil {
			t.Errorf("invalid placement backup result accepted: %s", body)
		}
	}
}

func TestMinecraftProfileUpdateRequestsAreStrictAndBindPinnedInputs(t *testing.T) {
	now := time.Now().UTC()
	base := Request{Version: ProtocolVersion, RequestID: "profile-update-1", IssuedAt: now, Operation: PreviewMinecraftProfileUpdate, MinecraftProfileID: "paper-main"}
	if err := base.Validate(now); err != nil {
		t.Fatalf("valid preview request rejected: %v", err)
	}
	previewWithFields := base
	previewWithFields.MinecraftUpdateTargetSoftwareVersion = "1.2.3"
	if err := previewWithFields.Validate(now); err == nil {
		t.Fatal("preview accepted mutation fields")
	}
	apply := Request{Version: ProtocolVersion, RequestID: "profile-update-2", IssuedAt: now, Operation: ApplyMinecraftProfileUpdate,
		MinecraftProfileID: "paper-main", MinecraftUpdateSourceManifestDigest: strings.Repeat("a", 64),
		MinecraftUpdateTargetSoftwareVersion: "paper-123", MinecraftUpdateChecksumAlgorithm: "sha1",
		MinecraftUpdateChecksum: strings.Repeat("b", 40), MinecraftUpdateConfirmation: "UPDATE paper-main TO paper-123"}
	if err := apply.Validate(now); err != nil {
		t.Fatalf("valid apply request rejected: %v", err)
	}
	for name, edit := range map[string]func(*Request){
		"stale source digest":            func(r *Request) { r.MinecraftUpdateSourceManifestDigest = "stale" },
		"wrong confirmation":             func(r *Request) { r.MinecraftUpdateConfirmation = "UPDATE paper-main TO paper-124" },
		"wrong checksum length":          func(r *Request) { r.MinecraftUpdateChecksum = strings.Repeat("c", 64) },
		"unknown checksum algorithm":     func(r *Request) { r.MinecraftUpdateChecksumAlgorithm = "sha512" },
		"unrelated profile confirmation": func(r *Request) { r.MinecraftProfileConfirmation = "paper-main" },
	} {
		invalid := apply
		edit(&invalid)
		if err := invalid.Validate(now); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	wire, err := json.Marshal(apply)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeRequest(wire)
	if err != nil || decoded.MinecraftUpdateChecksum != apply.MinecraftUpdateChecksum || decoded.MinecraftProfileID != apply.MinecraftProfileID {
		t.Fatalf("typed request did not round trip: %#v %v", decoded, err)
	}
	withExtra := strings.TrimSuffix(string(wire), "}") + `,"url":"https://example.invalid"}`
	if _, err := DecodeRequest([]byte(withExtra)); err == nil {
		t.Fatal("profile update request accepted an unknown URL field")
	}
}

func TestAppSecretRequestsAllowOnlyDeclaredBoundedValues(t *testing.T) {
	raw := []byte(`{"schemaVersion":1,"appId":"demo","publisher":"test","source":"https://github.com/example/demo","version":"1.2.3","license":"MIT","architectures":["amd64"],"services":[{"name":"web","image":"ghcr.io/example/demo@sha256:` + strings.Repeat("a", 64) + `","secrets":["token"],"resources":{"idleMemoryMiB":64,"expectedMemoryMiB":128,"maxMemoryMiB":512,"expectedDiskMiB":64,"maxDiskMiB":1024,"cpuCores":1}}],"resources":{"idleMemoryMiB":64,"expectedMemoryMiB":128,"maxMemoryMiB":512,"expectedDiskMiB":64,"maxDiskMiB":1024,"cpuCores":1},"updatePolicy":"manual","removalPolicy":"keep-data"}`)
	app, err := manifest.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := app.Digest()
	if err != nil {
		t.Fatal(err)
	}
	base := Request{Version: ProtocolVersion, RequestID: "secret-test", IssuedAt: time.Now(), Operation: WriteAppSecret, Manifest: raw, ManifestDigest: digest, SecretName: "token", SecretValue: []byte("api-key")}
	if err := base.Validate(time.Now()); err != nil {
		t.Fatalf("valid app secret request rejected: %v", err)
	}
	remove := base
	remove.SecretDelete = true
	remove.SecretValue = nil
	if err := remove.Validate(time.Now()); err != nil {
		t.Fatalf("valid delete request rejected: %v", err)
	}
	for _, mutate := range []func(*Request){
		func(r *Request) { r.SecretName = "undeclared" },
		func(r *Request) { r.SecretValue = []byte("a\x00b") },
		func(r *Request) { r.SecretValue = []byte{0xff} },
		func(r *Request) { r.SecretValue = []byte(strings.Repeat("x", (16<<10)+1)) },
		func(r *Request) { r.SecretDelete = true },
	} {
		invalid := base
		mutate(&invalid)
		if err := invalid.Validate(time.Now()); err == nil {
			t.Fatal("invalid app secret operation was accepted")
		}
	}
	ordinary := base
	ordinary.Operation = StartApp
	ordinary.SecretName = ""
	ordinary.SecretValue = nil
	if err := ordinary.Validate(time.Now()); err != nil {
		t.Fatalf("ordinary app operation unexpectedly rejected: %v", err)
	}
}

func TestClientClosesRequestWriteSideAndMatchesResponse(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "host.sock")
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
		request, err := DecodeRequest(requestBytes)
		if err != nil {
			serverErr <- err
			return
		}
		serverErr <- json.NewEncoder(connection).Encode(Response{Version: ProtocolVersion, RequestID: request.RequestID, OK: true})
	}()
	response, err := (Client{SocketPath: socketPath, Timeout: time.Second}).Call(context.Background(), ValidateRuntime, nil, "request-1")
	if err != nil || !response.OK {
		t.Fatalf("Client.Call() = %#v, %v", response, err)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(socketPath); err != nil {
		t.Fatalf("fake server socket disappeared: %v", err)
	}
}

func TestClientCallsMinecraftPortCleanupWithNoParameters(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "host.sock")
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
		request, err := DecodeRequest(data)
		if err == nil && (request.Operation != UnpublishMinecraftPorts || request.MinecraftBackupID != "" ||
			request.MinecraftProfileID != "" || len(request.MinecraftPlacementGateState) != 0 || len(request.Manifest) != 0) {
			err = errors.New("unexpected Minecraft port cleanup request")
		}
		if err == nil {
			_, err = io.WriteString(connection, `{"version":1,"requestId":"`+request.RequestID+`","ok":true}`)
		}
		serverErr <- err
	}()
	response, err := (Client{SocketPath: socketPath, Timeout: time.Second}).CallMinecraftPortCleanup(context.Background(), "")
	if err != nil || !response.OK || response.ErrorCode != "" {
		t.Fatalf("CallMinecraftPortCleanup() = %#v, %v", response, err)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func TestClientCallMinecraftSendsOnlyTypedBackupIDs(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "host.sock")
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
		request, err := DecodeRequest(data)
		if err == nil && (request.Operation != RestoreMinecraftBackup || request.Manifest != nil || request.MinecraftBackupID != strings.Repeat("a", 32) || request.MinecraftRestoreConfirmation != request.MinecraftBackupID) {
			err = errors.New("unexpected typed Minecraft restore request")
		}
		if err == nil {
			_, err = io.WriteString(connection, `{"version":1,"requestId":"`+request.RequestID+`","ok":true}`)
		}
		serverErr <- err
	}()
	response, err := (Client{SocketPath: socketPath, Timeout: time.Second}).CallMinecraft(context.Background(), RestoreMinecraftBackup,
		strings.Repeat("a", 32), strings.Repeat("a", 32), "restore-request-1")
	if err != nil || !response.OK {
		t.Fatalf("CallMinecraft() = %#v, %v", response, err)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
	if _, err := (Client{SocketPath: socketPath}).CallMinecraft(context.Background(), StartMinecraft, "", "", "request-2"); err == nil {
		t.Fatal("CallMinecraft accepted an unrelated Minecraft operation")
	}
}

func TestClientCallMinecraftProfileSelectionBindsExactConfirmedID(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "host.sock")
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
		request, err := DecodeRequest(data)
		if err == nil && (request.Operation != SelectMinecraftProfile || request.MinecraftProfileID != "paper-main" ||
			request.MinecraftProfileConfirmation != request.MinecraftProfileID || request.MinecraftBackupID != "") {
			err = errors.New("unexpected typed Minecraft profile selection request")
		}
		if err == nil {
			_, err = io.WriteString(connection, `{"version":1,"requestId":"`+request.RequestID+`","ok":true}`)
		}
		serverErr <- err
	}()
	response, err := (Client{SocketPath: socketPath, Timeout: time.Second}).CallMinecraft(context.Background(), SelectMinecraftProfile,
		"paper-main", "paper-main", "profile-select-request-1")
	if err != nil || !response.OK {
		t.Fatalf("CallMinecraft(profile selection) = %#v, %v", response, err)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
	if _, err := (Client{SocketPath: socketPath}).CallMinecraft(context.Background(), SelectMinecraftProfile,
		"paper-main", "fabric-default", "profile-select-request-2"); err == nil {
		t.Fatal("CallMinecraft accepted a mismatched profile confirmation")
	}
}

func TestClientCallMinecraftProfileUpdateBindsChecksumAndExactConfirmation(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "host-update.sock")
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
		request, err := DecodeRequest(data)
		if err == nil && (request.Operation != ApplyMinecraftProfileUpdate || request.MinecraftProfileID != "paper-main" ||
			request.MinecraftUpdateSourceManifestDigest != strings.Repeat("a", 64) || request.MinecraftUpdateTargetSoftwareVersion != "paper-101" ||
			request.MinecraftUpdateChecksumAlgorithm != "sha1" || request.MinecraftUpdateChecksum != strings.Repeat("b", 40) ||
			request.MinecraftUpdateConfirmation != "UPDATE paper-main TO paper-101") {
			err = errors.New("unexpected typed profile update request")
		}
		if err == nil {
			_, err = io.WriteString(connection, `{"version":1,"requestId":"`+request.RequestID+`","ok":true}`)
		}
		serverErr <- err
	}()
	response, err := (Client{SocketPath: socketPath, Timeout: time.Second}).CallMinecraftProfileUpdate(context.Background(), ApplyMinecraftProfileUpdate,
		"paper-main", strings.Repeat("a", 64), "paper-101", "sha1", strings.Repeat("b", 40), "UPDATE paper-main TO paper-101", "profile-update-request-1")
	if err != nil || !response.OK {
		t.Fatalf("CallMinecraftProfileUpdate() = %#v, %v", response, err)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
	if _, err := (Client{SocketPath: socketPath}).CallMinecraftProfileUpdate(context.Background(), ApplyMinecraftProfileUpdate,
		"paper-main", strings.Repeat("a", 64), "paper-101", "sha1", strings.Repeat("b", 40), "paper-101", "profile-update-request-2"); err == nil {
		t.Fatal("client accepted wrong confirmation phrase")
	}
}

func TestDecodeRequestRejectsUnknownAndTrailingFields(t *testing.T) {
	for _, raw := range []string{
		`{"version":1,"requestId":"r","issuedAt":"2026-11-13T00:00:00Z","operation":"validate-runtime","shell":"id"}`,
		`{"version":1,"requestId":"r","issuedAt":"2026-11-13T00:00:00Z","operation":"validate-runtime"} {}`,
	} {
		if _, err := DecodeRequest([]byte(raw)); err == nil {
			t.Fatalf("DecodeRequest() accepted invalid input: %s", raw)
		}
	}
	if _, err := DecodeRequest([]byte(strings.Repeat("x", MaxRequestBytes+1))); err == nil {
		t.Fatal("DecodeRequest() accepted oversized input")
	}
}

func TestAppBackupResultDecodersRejectUnknownFieldsAndInvalidStates(t *testing.T) {
	goodResult := `{"backupId":"` + strings.Repeat("a", 32) + `","signingKeyId":"` + strings.Repeat("b", 64) + `"}`
	if _, err := DecodeAppBackupResult([]byte(goodResult)); err != nil {
		t.Fatalf("DecodeAppBackupResult() rejected valid output: %v", err)
	}
	for _, raw := range []string{
		`{"backupId":"` + strings.Repeat("a", 32) + `","signingKeyId":"` + strings.Repeat("b", 64) + `","path":"/secret"}`,
		`{"backupId":"../escape","signingKeyId":"` + strings.Repeat("b", 64) + `"}`,
		goodResult + `{}`,
	} {
		if _, err := DecodeAppBackupResult([]byte(raw)); err == nil {
			t.Fatalf("DecodeAppBackupResult() accepted %s", raw)
		}
	}
	for _, raw := range []string{
		`{"state":"reserved","path":"/secret"}`,
		`{"state":"reserved","result":{"backupId":"` + strings.Repeat("a", 32) + `","signingKeyId":"` + strings.Repeat("b", 64) + `"}}`,
		`{"state":"complete"}`,
		`{"state":"unknown"}`,
	} {
		if _, err := DecodeAppBackupJournalResult([]byte(raw)); err == nil {
			t.Fatalf("DecodeAppBackupJournalResult() accepted %s", raw)
		}
	}
}

func TestAppStorageInventoryDecoderIsBoundedAndStrict(t *testing.T) {
	valid := `{"appId":"demo","manifestDigest":"sha256:` + strings.Repeat("a", 64) + `","observedAt":"2026-11-19T00:00:00Z","volumes":[{"volume":"config","status":"verified"}],"secrets":[{"secret":"token","status":"set"}]}`
	if _, err := DecodeAppStorageInventory([]byte(valid)); err != nil {
		t.Fatalf("DecodeAppStorageInventory() rejected valid output: %v", err)
	}
	for _, raw := range []string{
		strings.Replace(valid, `"status":"verified"`, `"status":"present"`, 1),
		strings.Replace(valid, `"volume":"config"`, `"volume":"../host"`, 1),
		strings.Replace(valid, `"status":"set"`, `"status":"present"`, 1),
		strings.Replace(valid, `"secret":"token"`, `"secret":"../token"`, 1),
		strings.Replace(valid, `"secrets":[`, `"secrets":[{"secret":"token","status":"unset"},`, 1),
		strings.Replace(valid, `,"secrets":[{"secret":"token","status":"set"}]`, ``, 1),
		strings.Replace(valid, `"volumes":[`, `"volumes":[{"volume":"config","status":"missing"},`, 1),
		strings.TrimSuffix(valid, "}") + `,"hostPath":"/var/lib/docker"}`,
		valid + ` {}`,
	} {
		if _, err := DecodeAppStorageInventory([]byte(raw)); err == nil {
			t.Fatalf("DecodeAppStorageInventory() accepted invalid output %s", raw)
		}
	}
}
