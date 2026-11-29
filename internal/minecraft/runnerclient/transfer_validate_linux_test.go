//go:build linux

package runnerclient

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	minecraftremote "homeos/internal/minecraft/remote"
)

func TestValidateMinecraftTransferArchiveDecryptsAcknowledgedTransferWithoutPublishingPlaintext(t *testing.T) {
	fixture := newTransferDownloadFixture(t)
	archive := writeValidHearthsideArchive(t, fixture.manifest.ProfileID, fixture.manifest.SoftwareFamily, fixture.manifest.GameVersion)
	archiveDigest := sha256.Sum256(archive)
	fixture.manifest.ArchiveBytes = uint64(len(archive))
	fixture.manifest.ArchiveSHA256 = hex.EncodeToString(archiveDigest[:])
	fixture.signature = mustSignTransferManifest(t, fixture.manifest, fixture.transferPrivate)

	var encrypted bytes.Buffer
	if _, _, err := minecraftremote.EncryptArchive(&encrypted, bytes.NewReader(archive), fixture.manifest.Recipient,
		minecraftremote.MaxTransferArchiveBytes); err != nil {
		t.Fatalf("EncryptArchive() error = %v", err)
	}
	ciphertextDigest := sha256.Sum256(encrypted.Bytes())
	result := MinecraftTransferDownloadResult{
		TransferID: fixture.transferID, Manifest: fixture.manifest, Signature: fixture.signature,
		CiphertextBytes: uint64(encrypted.Len()), CiphertextSHA256: hex.EncodeToString(ciphertextDigest[:]),
		ChunkCount: (uint64(encrypted.Len()) + minecraftremote.TransferChunkSize - 1) / minecraftremote.TransferChunkSize,
	}

	store, stateDir := newTransferStageTestStore(t)
	stage, err := store.Begin(context.Background(), fixture.transferID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stage.File.Write(encrypted.Bytes()); err != nil {
		t.Fatal(err)
	}
	record, err := stage.Publish(result, time.Now().UTC().Truncate(time.Second))
	if err != nil {
		t.Fatalf("Publish() error = %v", err)
	}
	if err := stage.MarkAcknowledged(record, time.Now().UTC().Truncate(time.Second)); err != nil {
		t.Fatalf("MarkAcknowledged() error = %v", err)
	}
	if err := stage.Close(); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	writePairedTransferIdentity(t, stateDir, fixture)

	resultValidation, err := ValidateMinecraftTransferArchive(stateDir, fixture.transferID)
	if err != nil {
		t.Fatalf("ValidateMinecraftTransferArchive() error = %v", err)
	}
	if resultValidation.TransferID != fixture.transferID || resultValidation.State != "archive-validated" ||
		resultValidation.ProfileID != fixture.manifest.ProfileID || resultValidation.ArchiveBytes != uint64(len(archive)) ||
		resultValidation.ArchiveSHA256 != fixture.manifest.ArchiveSHA256 {
		t.Fatalf("validation result = %#v", resultValidation)
	}
	transferDir := filepath.Join(stateDir, transferStageDirectoryName, fixture.transferID)
	entries, err := os.ReadDir(transferDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.Name() != transferStageCiphertext && entry.Name() != transferStageRecordName && entry.Name() != transferStageTransferLock {
			t.Fatalf("validation published unexpected plaintext/staging object %q", entry.Name())
		}
	}
	if state, err := readIdentity(stateDir); err != nil || state.Status != "paired" {
		t.Fatalf("validation changed identity state: state=%#v err=%v", state, err)
	}
}

func TestValidateMinecraftTransferArchiveRejectsUnacknowledgedTransfer(t *testing.T) {
	fixture := newTransferDownloadFixture(t)
	archive := writeValidHearthsideArchive(t, fixture.manifest.ProfileID, fixture.manifest.SoftwareFamily, fixture.manifest.GameVersion)
	archiveDigest := sha256.Sum256(archive)
	fixture.manifest.ArchiveBytes = uint64(len(archive))
	fixture.manifest.ArchiveSHA256 = hex.EncodeToString(archiveDigest[:])
	fixture.signature = mustSignTransferManifest(t, fixture.manifest, fixture.transferPrivate)
	var encrypted bytes.Buffer
	_, _, err := minecraftremote.EncryptArchive(&encrypted, bytes.NewReader(archive), fixture.manifest.Recipient,
		minecraftremote.MaxTransferArchiveBytes)
	if err != nil {
		t.Fatal(err)
	}
	ciphertextDigest := sha256.Sum256(encrypted.Bytes())
	result := MinecraftTransferDownloadResult{TransferID: fixture.transferID, Manifest: fixture.manifest,
		Signature: fixture.signature, CiphertextBytes: uint64(encrypted.Len()), CiphertextSHA256: hex.EncodeToString(ciphertextDigest[:]),
		ChunkCount: (uint64(encrypted.Len()) + minecraftremote.TransferChunkSize - 1) / minecraftremote.TransferChunkSize}
	store, stateDir := newTransferStageTestStore(t)
	stage, err := store.Begin(context.Background(), fixture.transferID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stage.File.Write(encrypted.Bytes()); err != nil {
		t.Fatal(err)
	}
	if _, err := stage.Publish(result, time.Now().UTC().Truncate(time.Second)); err != nil {
		t.Fatal(err)
	}
	_ = stage.Close()
	_ = store.Close()
	writePairedTransferIdentity(t, stateDir, fixture)

	if _, err := ValidateMinecraftTransferArchive(stateDir, fixture.transferID); err == nil {
		t.Fatal("unacknowledged transfer was validated")
	}
}

func writeValidHearthsideArchive(t *testing.T, profileID, family, gameVersion string) []byte {
	t.Helper()
	var output bytes.Buffer
	compressed := gzip.NewWriter(&output)
	archive := tar.NewWriter(compressed)
	metadata, err := json.Marshal(map[string]string{
		"profile_id": profileID, "family": family, "game_version": gameVersion,
		"private_tunnel_tokens_excluded": "true",
	})
	if err != nil {
		t.Fatal(err)
	}
	entries := []struct {
		name string
		mode byte
		data []byte
	}{
		{name: "profile.json", mode: tar.TypeReg, data: metadata},
		{name: "server", mode: tar.TypeDir},
		{name: "server/level.dat", mode: tar.TypeReg, data: []byte("world")},
		{name: "server/server.jar", mode: tar.TypeReg, data: []byte("verified server entrypoint")},
	}
	for _, entry := range entries {
		header := &tar.Header{Name: entry.name, Typeflag: entry.mode, Mode: 0600, Size: int64(len(entry.data))}
		if entry.mode == tar.TypeDir {
			header.Mode = 0700
			header.Size = 0
		}
		if err := archive.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if len(entry.data) != 0 {
			if _, err := io.Copy(archive, bytes.NewReader(entry.data)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	if err := compressed.Close(); err != nil {
		t.Fatal(err)
	}
	return append([]byte(nil), output.Bytes()...)
}

func writePairedTransferIdentity(t *testing.T, stateDir string, fixture *transferDownloadFixture) {
	t.Helper()
	identity, stored, err := newIdentity("https://homeos.example", fixture.identity.RunnerID, "paired",
		fixture.runnerPublic, fixture.runnerPrivate, fixture.identity.AgePrivateIdentity(),
		fixture.identity.AgeBinding, fixture.identity.AgeBindingSignature)
	if err != nil {
		t.Fatal(err)
	}
	identity.Clear()
	stored.TransferSigningKeyID = fixture.identity.TransferSigningKeyID()
	stored.TransferSigningPublicKey = base64.RawURLEncoding.EncodeToString(fixture.identity.TransferSigningPublicKey())
	if err := writeIdentity(stateDir, stored, false); err != nil {
		t.Fatalf("writeIdentity() error = %v", err)
	}
}

func mustSignTransferManifest(t *testing.T, manifest minecraftremote.TransferManifest, privateKey ed25519.PrivateKey) string {
	t.Helper()
	signature, err := minecraftremote.SignTransferManifest(manifest, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	return signature
}
