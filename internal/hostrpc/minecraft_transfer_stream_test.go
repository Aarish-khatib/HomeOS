package hostrpc

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	minecraftremote "homeos/internal/minecraft/remote"
)

type placementBackupExportControllerFixture struct {
	MinecraftController
	backup MinecraftPlacementBackupResult
	path   string
}

func (f placementBackupExportControllerFixture) OpenMinecraftPlacementBackupFD(_ context.Context, _, _, _ string,
	_ uint64, _, _ string, _ uint64) (MinecraftPlacementBackupResult, *os.File, error) {
	file, err := os.Open(f.path)
	return f.backup, file, err
}

func TestMinecraftPlacementBackupMetadataRequestIsStrict(t *testing.T) {
	transfer, publicKey, privateKey := newTransferManifestFixture(t)
	defer clear(privateKey)
	binding, err := minecraftremote.NewAgeRecipientBinding(transfer.DestinationID, transfer.RecipientKeyID, transfer.Recipient, publicKey)
	if err != nil {
		t.Fatal(err)
	}
	encodedKey := base64.RawURLEncoding.EncodeToString(publicKey)
	now := time.Now().UTC()
	base := Request{Version: ProtocolVersion, RequestID: "metadata-read-0001", IssuedAt: now,
		Operation: ReadMinecraftPlacementBackupMetadata, MinecraftPlacementBackupOpen: &MinecraftPlacementBackupOpen{
			ProfileID: transfer.ProfileID, TargetID: transfer.DestinationID, PlacementJobID: transfer.JobID, PlacementEpoch: transfer.Epoch,
			BackupID: transfer.BackupID, SHA256: transfer.ArchiveSHA256, SizeBytes: transfer.ArchiveBytes}}
	if err := base.Validate(now); err != nil {
		t.Fatalf("valid metadata request rejected: %v", err)
	}
	_ = binding
	tests := map[string]func(*Request){
		"missing binding": func(r *Request) { r.MinecraftPlacementBackupOpen = nil },
		"local destination": func(r *Request) {
			value := *r.MinecraftPlacementBackupOpen
			value.TargetID = "local"
			r.MinecraftPlacementBackupOpen = &value
		},
		"unrelated field": func(r *Request) { r.MinecraftProfileID = "paper-main" },
		"other operation": func(r *Request) { r.Operation = ValidateRuntime },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			request := base
			mutate(&request)
			if err := request.Validate(now); err == nil {
				t.Fatal("invalid metadata request was accepted")
			}
		})
	}
	export := base
	export.Operation = StreamMinecraftPlacementBackup
	export.MinecraftPlacementBackupOpen = nil
	export.MinecraftPlacementBackupExport = &MinecraftPlacementBackupExport{Manifest: transfer,
		ManifestSignature: "signature", RecipientBinding: binding, RecipientBindingSignature: "binding-signature",
		RecipientSigningPublicKey: encodedKey}
	if err := export.Validate(now); err != nil {
		t.Fatalf("valid export request structure rejected: %v", err)
	}
	badKey := export
	badExport := *export.MinecraftPlacementBackupExport
	badExport.RecipientSigningPublicKey = base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.PublicKeySize))
	badKey.MinecraftPlacementBackupExport = &badExport
	if err := badKey.Validate(now); err == nil {
		t.Fatal("export with a recipient-key ID mismatch was accepted")
	}
}

func TestServerReadsOnlyValidatedMinecraftPlacementBackupMetadata(t *testing.T) {
	archive := []byte("verified archive")
	digest := sha256.Sum256(archive)
	archivePath := t.TempDir() + "/backup.tar"
	if err := os.WriteFile(archivePath, archive, 0o600); err != nil {
		t.Fatal(err)
	}
	backup := MinecraftPlacementBackupResult{BackupID: strings.Repeat("a", 32), SHA256: hex.EncodeToString(digest[:]),
		SizeBytes: uint64(len(archive)), ProfileID: "paper-main", HearthsideBuild: "1.0.0-rc.43", Family: "paper",
		GameVersion: "1.21.11", SoftwareVersion: "1.21.11", JavaMajor: 25, LaunchKind: "jar",
		Entrypoint: "server.jar", EntrypointSHA256: strings.Repeat("a", 64)}
	server := Server{Minecraft: placementBackupExportControllerFixture{backup: backup, path: archivePath}}
	response := server.readMinecraftPlacementBackupMetadata(context.Background(), Response{Version: ProtocolVersion, RequestID: "read-metadata"},
		MinecraftPlacementBackupOpen{ProfileID: backup.ProfileID, TargetID: "runner-east", PlacementJobID: strings.Repeat("b", 32),
			PlacementEpoch: 2, BackupID: backup.BackupID, SHA256: backup.SHA256, SizeBytes: backup.SizeBytes})
	if !response.OK || response.ErrorCode != "" || response.Message != "" || response.MinecraftPlacementBackup == nil ||
		*response.MinecraftPlacementBackup != backup || len(response.Output) != 0 || response.MinecraftTransferManifest != nil {
		t.Fatalf("validated metadata response = %#v", response)
	}
	wrong := backup
	wrong.SHA256 = strings.Repeat("0", 64)
	server.Minecraft = placementBackupExportControllerFixture{backup: wrong, path: archivePath}
	response = server.readMinecraftPlacementBackupMetadata(context.Background(), Response{Version: ProtocolVersion, RequestID: "bad-metadata"},
		MinecraftPlacementBackupOpen{ProfileID: backup.ProfileID, TargetID: "runner-east", PlacementJobID: strings.Repeat("b", 32),
			PlacementEpoch: 2, BackupID: backup.BackupID, SHA256: backup.SHA256, SizeBytes: backup.SizeBytes})
	if response.OK || response.ErrorCode != "minecraft_placement_backup_metadata_invalid" || response.MinecraftPlacementBackup != nil {
		t.Fatalf("mismatched backup metadata was returned: %#v", response)
	}
}

func TestMinecraftPlacementBackupStreamEncryptsAndVerifiesSource(t *testing.T) {
	archiveBytes := []byte("exact stopped Minecraft placement archive")
	archiveDigest := sha256.Sum256(archiveBytes)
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
		Direction: "local-to-remote", Epoch: 4, HearthsideBuild: "1.0.0-rc.43", SoftwareFamily: "paper",
		GameVersion: "1.21.11", SoftwareVersion: "1.21.11", JavaMajor: 25, LaunchKind: "jar",
		Entrypoint: "server.jar", EntrypointSHA256: strings.Repeat("a", 64), JobID: jobID, BackupID: backupID,
		ArchiveBytes: uint64(len(archiveBytes)), ArchiveSHA256: hex.EncodeToString(archiveDigest[:]),
		RecipientKeyID: agePair.KeyID(), Recipient: agePair.Recipient(),
		TransferSigningKeyID: minecraftremote.Ed25519KeyID(publicKey), CreatedAtUnix: time.Now().Unix()}
	manifestSignature, err := minecraftremote.SignTransferManifest(transfer, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := minecraftremote.NewAgeRecipientBinding(transfer.DestinationID, transfer.RecipientKeyID, transfer.Recipient, publicKey)
	if err != nil {
		t.Fatal(err)
	}
	bindingSignature, err := minecraftremote.SignAgeRecipientBinding(binding, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	archivePath := t.TempDir() + "/backup.tar"
	if err := os.WriteFile(archivePath, archiveBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	backup := MinecraftPlacementBackupResult{BackupID: backupID, SHA256: transfer.ArchiveSHA256, SizeBytes: transfer.ArchiveBytes,
		ProfileID: transfer.ProfileID, HearthsideBuild: transfer.HearthsideBuild, Family: transfer.SoftwareFamily,
		GameVersion: transfer.GameVersion, SoftwareVersion: transfer.SoftwareVersion, JavaMajor: transfer.JavaMajor,
		LaunchKind: transfer.LaunchKind, Entrypoint: transfer.Entrypoint, EntrypointSHA256: transfer.EntrypointSHA256}
	controller := placementBackupExportControllerFixture{backup: backup, path: archivePath}
	server := Server{Minecraft: controller, MinecraftTransferSigningPublicKey: publicKey}
	left, right := net.Pipe()
	defer left.Close()
	go func() {
		server.streamMinecraftPlacementBackup(context.Background(), right, Response{Version: ProtocolVersion, RequestID: "stream-test"},
			MinecraftPlacementBackupExport{Manifest: transfer, ManifestSignature: manifestSignature,
				RecipientBinding: binding, RecipientBindingSignature: bindingSignature,
				RecipientSigningPublicKey: base64.RawURLEncoding.EncodeToString(publicKey)})
		_ = right.Close()
	}()
	header, err := readMinecraftTransferStreamHeader(left, "stream-test")
	if err != nil || !header.OK || header.MinecraftTransferManifest == nil || *header.MinecraftTransferManifest != transfer ||
		header.MinecraftTransferManifestSignature != manifestSignature || header.MinecraftPlacementBackup == nil {
		t.Fatalf("invalid placement export stream header: %#v err=%v", header, err)
	}
	stream := newMinecraftTransferFrameReader(left, transfer, backup)
	var ciphertext strings.Builder
	if _, err := io.Copy(&ciphertext, stream); err != nil {
		t.Fatalf("read encrypted placement export: %v", err)
	}
	if err := stream.Close(); err != nil {
		t.Fatalf("close encrypted placement export: %v", err)
	}
	var plaintext strings.Builder
	if err := minecraftremote.DecryptArchive(&plaintext, strings.NewReader(ciphertext.String()), agePair.SecretIdentity(),
		transfer.ArchiveBytes, transfer.ArchiveSHA256, minecraftremote.MaxTransferArchiveBytes); err != nil {
		t.Fatalf("decrypt and verify exported archive: %v", err)
	}
	if plaintext.String() != string(archiveBytes) {
		t.Fatal("exported ciphertext did not decrypt to the exact source archive")
	}
}

func TestMinecraftTransferFramedStreamCompletesOnlyAfterVerifiedFooter(t *testing.T) {
	transfer, _, privateKey := newTransferManifestFixture(t)
	defer clear(privateKey)
	backup := MinecraftPlacementBackupResult{BackupID: transfer.BackupID, SHA256: transfer.ArchiveSHA256,
		SizeBytes: transfer.ArchiveBytes, ProfileID: transfer.ProfileID, HearthsideBuild: transfer.HearthsideBuild,
		Family: transfer.SoftwareFamily, GameVersion: "1.21.11", SoftwareVersion: transfer.SoftwareVersion,
		JavaMajor: transfer.JavaMajor, LaunchKind: transfer.LaunchKind, Entrypoint: transfer.Entrypoint, EntrypointSHA256: transfer.EntrypointSHA256}
	left, right := net.Pipe()
	defer left.Close()
	reader := newMinecraftTransferFrameReader(left, transfer, backup)
	archiveDigest := sha256.Sum256([]byte("verified transfer fixture"))
	go func() {
		writer := newMinecraftTransferFrameWriter(right)
		_, _ = writer.Write([]byte("age ciphertext bytes"))
		_, _, _ = writer.finish(transfer.ArchiveBytes, hex.EncodeToString(archiveDigest[:]), transfer.ArchiveBytes, transfer.ArchiveSHA256)
		_ = right.Close()
	}()
	data, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("read verified framed stream: %v", err)
	}
	if string(data) != "age ciphertext bytes" {
		t.Fatalf("unexpected ciphertext payload %q", data)
	}
	if err := reader.Close(); err != nil {
		t.Fatalf("close verified framed stream: %v", err)
	}
}

func TestMinecraftTransferFramedStreamRejectsMissingFooter(t *testing.T) {
	transfer, _, privateKey := newTransferManifestFixture(t)
	defer clear(privateKey)
	backup := MinecraftPlacementBackupResult{BackupID: transfer.BackupID, SHA256: transfer.ArchiveSHA256,
		SizeBytes: transfer.ArchiveBytes, ProfileID: transfer.ProfileID, HearthsideBuild: transfer.HearthsideBuild,
		Family: transfer.SoftwareFamily, GameVersion: "1.21.11", SoftwareVersion: transfer.SoftwareVersion,
		JavaMajor: transfer.JavaMajor, LaunchKind: transfer.LaunchKind, Entrypoint: transfer.Entrypoint, EntrypointSHA256: transfer.EntrypointSHA256}
	left, right := net.Pipe()
	defer left.Close()
	reader := newMinecraftTransferFrameReader(left, transfer, backup)
	go func() {
		_ = writeMinecraftTransferFrame(right, minecraftTransferFrameCiphertext, []byte("partial ciphertext"))
		_ = right.Close()
	}()
	data, err := io.ReadAll(reader)
	if err == nil || string(data) != "partial ciphertext" {
		t.Fatalf("stream without success footer returned data=%q err=%v", data, err)
	}
	_ = reader.Close()
}

func TestMinecraftTransferFramedStreamRejectsFooterDigestMismatch(t *testing.T) {
	transfer, _, privateKey := newTransferManifestFixture(t)
	defer clear(privateKey)
	backup := MinecraftPlacementBackupResult{BackupID: transfer.BackupID, SHA256: transfer.ArchiveSHA256,
		SizeBytes: transfer.ArchiveBytes, ProfileID: transfer.ProfileID, HearthsideBuild: transfer.HearthsideBuild,
		Family: transfer.SoftwareFamily, GameVersion: "1.21.11", SoftwareVersion: transfer.SoftwareVersion,
		JavaMajor: transfer.JavaMajor, LaunchKind: transfer.LaunchKind, Entrypoint: transfer.Entrypoint, EntrypointSHA256: transfer.EntrypointSHA256}
	left, right := net.Pipe()
	defer left.Close()
	reader := newMinecraftTransferFrameReader(left, transfer, backup)
	go func() {
		ciphertext := []byte("ciphertext")
		ciphertextDigest := sha256.Sum256(ciphertext)
		footerBytes, _ := json.Marshal(minecraftTransferStreamFooter{OK: true, ArchiveBytes: transfer.ArchiveBytes,
			ArchiveSHA256: strings.Repeat("0", 64), CiphertextBytes: uint64(len(ciphertext)),
			CiphertextSHA256: hex.EncodeToString(ciphertextDigest[:])})
		_ = writeMinecraftTransferFrame(right, minecraftTransferFrameCiphertext, ciphertext)
		_ = writeMinecraftTransferFrame(right, minecraftTransferFrameFooter, footerBytes)
		_ = right.Close()
	}()
	_, err := io.ReadAll(reader)
	if err == nil {
		t.Fatal("framed stream with an incorrect plaintext hash was accepted")
	}
	_ = reader.Close()
}

func TestMinecraftTransferFramedStreamRejectsTrailingBytes(t *testing.T) {
	transfer, _, privateKey := newTransferManifestFixture(t)
	defer clear(privateKey)
	backup := MinecraftPlacementBackupResult{BackupID: transfer.BackupID, SHA256: transfer.ArchiveSHA256,
		SizeBytes: transfer.ArchiveBytes, ProfileID: transfer.ProfileID, HearthsideBuild: transfer.HearthsideBuild,
		Family: transfer.SoftwareFamily, GameVersion: "1.21.11", SoftwareVersion: transfer.SoftwareVersion,
		JavaMajor: transfer.JavaMajor, LaunchKind: transfer.LaunchKind, Entrypoint: transfer.Entrypoint, EntrypointSHA256: transfer.EntrypointSHA256}
	left, right := net.Pipe()
	defer left.Close()
	reader := newMinecraftTransferFrameReader(left, transfer, backup)
	go func() {
		writer := newMinecraftTransferFrameWriter(right)
		_, _ = writer.Write([]byte("ciphertext"))
		_, _, _ = writer.finish(transfer.ArchiveBytes, transfer.ArchiveSHA256, transfer.ArchiveBytes, transfer.ArchiveSHA256)
		_, _ = right.Write([]byte{0xff})
		_ = right.Close()
	}()
	_, err := io.ReadAll(reader)
	if err == nil {
		t.Fatal("framed stream with bytes after its success footer was accepted")
	}
	_ = reader.Close()
}

func TestMinecraftTransferFramedBodyLimitIncludesFrameOverhead(t *testing.T) {
	if minecraftTransferFramedBodyLimit() <= minecraftremote.MaxEncryptedTransferBytes {
		t.Fatal("framed stream body limit does not account for frame overhead")
	}
}
