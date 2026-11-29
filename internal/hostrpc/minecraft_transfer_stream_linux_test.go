//go:build linux

package hostrpc

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	minecraftremote "homeos/internal/minecraft/remote"
)

type streamExportMinecraftController struct {
	MinecraftController
	backup MinecraftPlacementBackupResult
	path   string
}

func (f streamExportMinecraftController) OpenMinecraftPlacementBackupFD(_ context.Context, _, _, _ string,
	_ uint64, _, _ string, _ uint64) (MinecraftPlacementBackupResult, *os.File, error) {
	file, err := os.Open(f.path)
	return f.backup, file, err
}

func TestClientStreamsMinecraftPlacementBackupOverHostRPC(t *testing.T) {
	archive := []byte("hostrpc end-to-end source archive")
	archiveDigest := sha256.Sum256(archive)
	agePair, err := minecraftremote.GenerateAgeKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	defer agePair.Clear()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(privateKey)
	recipientPublicKey, recipientPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(recipientPrivateKey)
	manifestID, err := minecraftremote.NewTransferManifestID()
	if err != nil {
		t.Fatal(err)
	}
	jobID, err := minecraftremote.NewStartPermitID()
	if err != nil {
		t.Fatal(err)
	}
	backupID, err := minecraftremote.NewStartPermitID()
	if err != nil {
		t.Fatal(err)
	}
	transfer := minecraftremote.TransferManifest{Version: minecraftremote.TransferManifestVersion, ManifestID: manifestID,
		OwnerID: "owner-test", ProfileID: "paper-main", SourceID: "local", DestinationID: "runner-east",
		Direction: "local-to-remote", Epoch: 8, HearthsideBuild: "1.0.0-rc.43", SoftwareFamily: "paper",
		GameVersion: "1.21.11", SoftwareVersion: "1.21.11", JavaMajor: 25, LaunchKind: "jar",
		Entrypoint: "server.jar", EntrypointSHA256: strings.Repeat("a", 64), JobID: jobID, BackupID: backupID,
		ArchiveBytes: uint64(len(archive)), ArchiveSHA256: hex.EncodeToString(archiveDigest[:]),
		RecipientKeyID: agePair.KeyID(), Recipient: agePair.Recipient(),
		TransferSigningKeyID: minecraftremote.Ed25519KeyID(publicKey), CreatedAtUnix: time.Now().Unix()}
	manifestSignature, err := minecraftremote.SignTransferManifest(transfer, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := minecraftremote.NewAgeRecipientBinding(transfer.DestinationID, transfer.RecipientKeyID, transfer.Recipient, recipientPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	bindingSignature, err := minecraftremote.SignAgeRecipientBinding(binding, recipientPrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	archivePath := filepath.Join(t.TempDir(), "backup.tar")
	if err := os.WriteFile(archivePath, archive, 0o600); err != nil {
		t.Fatal(err)
	}
	backup := MinecraftPlacementBackupResult{BackupID: backupID, SHA256: transfer.ArchiveSHA256, SizeBytes: transfer.ArchiveBytes,
		ProfileID: transfer.ProfileID, HearthsideBuild: transfer.HearthsideBuild, Family: transfer.SoftwareFamily,
		GameVersion: transfer.GameVersion, SoftwareVersion: transfer.SoftwareVersion, JavaMajor: transfer.JavaMajor,
		LaunchKind: transfer.LaunchKind, Entrypoint: transfer.Entrypoint, EntrypointSHA256: transfer.EntrypointSHA256}
	controller := streamExportMinecraftController{backup: backup, path: archivePath}
	server := Server{AllowedUID: uint32(os.Geteuid()), Minecraft: controller, MinecraftTransferSigningPublicKey: publicKey}
	socketPath := filepath.Join(t.TempDir(), "host.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		defer connection.Close()
		server.handle(context.Background(), connection)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	metadata, ciphertextReader, err := (Client{SocketPath: socketPath, Timeout: 15 * time.Second}).StreamMinecraftPlacementBackup(
		ctx, transfer, manifestSignature, binding, bindingSignature, publicKey, recipientPublicKey, "")
	if err != nil {
		t.Fatalf("stream placement backup: %v", err)
	}
	if metadata != backup {
		t.Fatalf("stream metadata=%#v, want %#v", metadata, backup)
	}
	ciphertext, err := io.ReadAll(ciphertextReader)
	if err != nil {
		t.Fatalf("read placement ciphertext: %v", err)
	}
	if err := ciphertextReader.Close(); err != nil {
		t.Fatalf("close placement ciphertext stream: %v", err)
	}
	<-serverDone
	var plaintext bytes.Buffer
	if err := minecraftremote.DecryptArchive(&plaintext, bytes.NewReader(ciphertext), agePair.SecretIdentity(), transfer.ArchiveBytes,
		transfer.ArchiveSHA256, minecraftremote.MaxTransferArchiveBytes); err != nil {
		t.Fatalf("verify encrypted placement backup: %v", err)
	}
	if !bytes.Equal(plaintext.Bytes(), archive) {
		t.Fatal("streamed ciphertext did not decrypt to the exact source archive")
	}
}
