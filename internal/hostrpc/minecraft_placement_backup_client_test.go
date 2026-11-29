package hostrpc

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestClientCallsMinecraftPlacementBackupWithExactBinding(t *testing.T) {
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
		if err != nil || request.Operation != CreateMinecraftPlacementBackup || request.MinecraftProfileID != "paper-main" ||
			request.MinecraftProfileConfirmation != "CREATE BACKUP FOR paper-main" || request.MinecraftPlacementJobID != strings.Repeat("b", 32) ||
			request.MinecraftPlacementEpoch != 41 || len(request.Manifest) != 0 || request.MinecraftBackupID != "" {
			serverErr <- errors.New("unexpected placement backup request")
			return
		}
		backup := MinecraftPlacementBackupResult{BackupID: strings.Repeat("c", 32), SHA256: strings.Repeat("d", 64), SizeBytes: 5120,
			ProfileID: "paper-main", HearthsideBuild: "1.0.0-rc.43", Family: "paper", GameVersion: "1.21.4", SoftwareVersion: "paper-build-1"}
		response := Response{Version: ProtocolVersion, RequestID: request.RequestID, OK: true, MinecraftPlacementBackup: &backup}
		serverErr <- json.NewEncoder(connection).Encode(response)
	}()
	client := Client{SocketPath: socketPath}
	result, err := client.CallMinecraftPlacementBackup(context.Background(), "paper-main", "CREATE BACKUP FOR paper-main", strings.Repeat("b", 32), 41, "")
	if err != nil || result.BackupID != strings.Repeat("c", 32) || result.SizeBytes != 5120 || result.ProfileID != "paper-main" {
		t.Fatalf("placement backup result = %#v, %v", result, err)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func TestClientRejectsInvalidMinecraftPlacementBackupInputsBeforeDial(t *testing.T) {
	client := Client{SocketPath: filepath.Join(t.TempDir(), "missing.sock")}
	for _, test := range []struct {
		profileID, confirmation, jobID string
		epoch                          uint64
	}{
		{"../world", "CREATE BACKUP FOR ../world", strings.Repeat("b", 32), 1},
		{"paper-main", "paper-main", strings.Repeat("b", 32), 1},
		{"paper-main", "CREATE BACKUP FOR paper-main", strings.Repeat("B", 32), 1},
		{"paper-main", "CREATE BACKUP FOR paper-main", strings.Repeat("b", 32), 0},
	} {
		_, err := client.CallMinecraftPlacementBackup(context.Background(), test.profileID, test.confirmation, test.jobID, test.epoch, "")
		if err == nil || strings.Contains(err.Error(), "connect to HomeOS host helper") {
			t.Fatalf("invalid input was not rejected before socket call: %#v, error=%v", test, err)
		}
	}
}

func TestClientRejectsMalformedPlacementBackupResponses(t *testing.T) {
	tests := []struct {
		name string
		body func(string) string
	}{
		{"missing result", func(id string) string { return `{"version":1,"requestId":"` + id + `","ok":true}` }},
		{"mismatched profile", func(id string) string {
			return `{"version":1,"requestId":"` + id + `","ok":true,"minecraftPlacementBackup":{"backupId":"` + strings.Repeat("c", 32) + `","sha256":"` + strings.Repeat("d", 64) + `","sizeBytes":512,"profileId":"fabric-main","family":"paper","gameVersion":"1.21.4","softwareVersion":"paper-build-1"}}`
		}},
		{"path field", func(id string) string {
			return `{"version":1,"requestId":"` + id + `","ok":true,"minecraftPlacementBackup":{"backupId":"` + strings.Repeat("c", 32) + `","sha256":"` + strings.Repeat("d", 64) + `","sizeBytes":512,"profileId":"paper-main","family":"paper","gameVersion":"1.21.4","softwareVersion":"paper-build-1","path":"/srv/minecraft"}}`
		}},
		{"top-level path field", func(id string) string {
			return `{"version":1,"requestId":"` + id + `","ok":true,"path":"/srv/minecraft"}`
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			socketPath := filepath.Join(t.TempDir(), "host.sock")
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
				request, decodeErr := DecodeRequest(data)
				if decodeErr == nil {
					_, _ = io.WriteString(connection, test.body(request.RequestID))
				}
			}()
			client := Client{SocketPath: socketPath}
			if _, err := client.CallMinecraftPlacementBackup(context.Background(), "paper-main", "CREATE BACKUP FOR paper-main", strings.Repeat("b", 32), 3, ""); err == nil {
				t.Fatal("malformed placement backup response accepted")
			}
		})
	}
}

func TestClientRejectsMismatchedPlacementBackupResponseRequestID(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "host.sock")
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
		_, decodeErr := DecodeRequest(data)
		if decodeErr == nil {
			_, _ = io.WriteString(connection, `{"version":1,"requestId":"`+strings.Repeat("0", 32)+`","ok":true,"minecraftPlacementBackup":{"backupId":"`+strings.Repeat("c", 32)+`","sha256":"`+strings.Repeat("d", 64)+`","sizeBytes":512,"profileId":"paper-main","family":"paper","gameVersion":"1.21.4","softwareVersion":"paper-build-1"}}`)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := (Client{SocketPath: socketPath}).CallMinecraftPlacementBackup(ctx, "paper-main", "CREATE BACKUP FOR paper-main", strings.Repeat("b", 32), 3, ""); err == nil {
		t.Fatal("mismatched response request ID accepted")
	}
}
