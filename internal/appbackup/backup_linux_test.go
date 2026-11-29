//go:build linux

package appbackup

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"golang.org/x/sys/unix"

	"homeos/internal/manifest"
	"homeos/internal/runtime/compose"
	"homeos/internal/store"
)

func TestCreatePublishesVerifiedBackupWithoutOverwriting(t *testing.T) {
	app, stored := backupApp(t, "stopped")
	dockerRoot := t.TempDir()
	volumeRoot := filepath.Join(dockerRoot, "volumes", "homeos_demo_config", "_data")
	if err := os.MkdirAll(volumeRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(volumeRoot, "settings.txt"), []byte("safe data"), 0o600); err != nil {
		t.Fatal(err)
	}
	outputDir := t.TempDir()
	filesystem := &fakeOutputFilesystem{available: 2 << 30}
	executor := &fakeExecutor{dockerRoot: dockerRoot}
	manager := testManager(t, stored, executor, filesystem)
	manager.Now = func() time.Time { return time.Date(2026, 11, 14, 1, 2, 3, 0, time.UTC) }
	result, err := manager.Create(context.Background(), "demo", outputDir)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if !strings.HasPrefix(filepath.Base(result), "demo-20261114T010203Z-") {
		t.Fatalf("backup name = %q, want timestamped app backup", result)
	}
	manifestBytes, err := os.ReadFile(filepath.Join(result, "backup.json"))
	if err != nil {
		t.Fatal(err)
	}
	var backup backupManifest
	if err := json.Unmarshal(manifestBytes, &backup); err != nil {
		t.Fatal(err)
	}
	if backup.SchemaVersion != 2 || backup.AppID != "demo" || backup.AppVersion != app.Version || backup.AppDigest != stored.Digest || len(backup.Volumes) != 1 {
		t.Fatalf("backup metadata = %#v", backup)
	}
	record := backup.Volumes[0]
	archivePath := filepath.Join(result, record.Archive)
	info, err := os.Stat(archivePath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("archive mode = %v, error = %v; want mode 0600", info, err)
	}
	archiveBytes, err := os.ReadFile(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(archiveBytes)
	if record.SHA256 != hex.EncodeToString(hash[:]) {
		t.Fatalf("archive digest = %s, want %x", record.SHA256, hash)
	}
	verification, err := Verify(result)
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	if verification.AppID != "demo" || verification.AppDigest != stored.Digest || !strings.HasPrefix(verification.BackupDigest, "sha256:") || verification.Volumes != 1 || verification.Entries != record.Entries ||
		verification.DataBytes != record.DataBytes || verification.ArchiveBytes != record.ArchiveBytes {
		t.Fatalf("verification report = %#v, record = %#v", verification, record)
	}
	reader := tar.NewReader(strings.NewReader(string(archiveBytes)))
	found := false
	for {
		header, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if header.Name == "settings.txt" {
			data, err := io.ReadAll(reader)
			if err != nil || string(data) != "safe data" {
				t.Fatalf("archived content = %q, error = %v", data, err)
			}
			found = true
		}
	}
	if !found {
		t.Fatal("archive does not contain volume file")
	}
	if _, err := manager.Create(context.Background(), "demo", outputDir); err != nil {
		t.Fatalf("second backup should receive a distinct no-overwrite path: %v", err)
	}
	manager.RequestBackupID = "0123456789abcdef0123456789abcdef"
	fixedPath, err := manager.Create(context.Background(), "demo", outputDir)
	if err != nil {
		t.Fatalf("Create() with a fixed test backup ID: %v", err)
	}
	protectedManifest, err := os.ReadFile(filepath.Join(fixedPath, "backup.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Create(context.Background(), "demo", outputDir); err == nil {
		t.Fatal("Create() overwrote an existing backup with a colliding publication ID")
	}
	afterCollision, err := os.ReadFile(filepath.Join(fixedPath, "backup.json"))
	if err != nil || string(afterCollision) != string(protectedManifest) {
		t.Fatalf("backup manifest changed after publication collision: err=%v", err)
	}
}

func TestEncryptedBackupVerifiesAndRestoresWithOfflineIdentity(t *testing.T) {
	_, stored := backupApp(t, "stopped")
	dockerRoot, err := os.MkdirTemp("/root", "homeos-appbackup-encrypted-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dockerRoot) })
	volumeRoot := filepath.Join(dockerRoot, "volumes", "homeos_demo_config", "_data")
	if err := os.MkdirAll(volumeRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	filePath := filepath.Join(volumeRoot, "settings.txt")
	if err := os.WriteFile(filePath, []byte("private config"), 0o600); err != nil {
		t.Fatal(err)
	}
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	identityPath := filepath.Join(dockerRoot, "backup-identity.txt")
	if err := os.WriteFile(identityPath, []byte(identity.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	manager := testManager(t, stored, &fakeExecutor{dockerRoot: dockerRoot}, &fakeOutputFilesystem{available: 2 << 30})
	_, signingKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicKey := signingKey.Public().(ed25519.PublicKey)
	trustedKeys := map[string]ed25519.PublicKey{SigningKeyID(publicKey): publicKey}
	manager.SigningKey = signingKey
	manager.TrustedKeys = trustedKeys
	manager.RequireSignedBackups = true
	manager.Plaintext = false
	manager.Recipients = []string{identity.Recipient().String()}
	manager.IdentityFile = identityPath
	backupPath, err := manager.Create(context.Background(), stored.ID, t.TempDir())
	if err != nil {
		t.Fatalf("Create() encrypted error = %v", err)
	}
	if _, err := os.Stat(filepath.Join(backupPath, "backup.json")); !os.IsNotExist(err) {
		t.Fatalf("plaintext manifest is present or could not be checked: %v", err)
	}
	if _, err := Verify(backupPath); err == nil {
		t.Fatal("Verify() unexpectedly accepted an encrypted backup without an identity")
	}
	verification, err := VerifyWithIdentityAndTrustedKeys(backupPath, identityPath, trustedKeys)
	if err != nil || verification.Volumes != 1 || verification.Entries == 0 || !verification.CreatorAuthenticated || verification.SigningKeyID != SigningKeyID(publicKey) {
		t.Fatalf("VerifyWithIdentityAndTrustedKeys() = %#v, error = %v", verification, err)
	}
	wrongIdentity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	wrongIdentityPath := filepath.Join(dockerRoot, "wrong-identity.txt")
	if err := os.WriteFile(wrongIdentityPath, []byte(wrongIdentity.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyWithIdentity(backupPath, wrongIdentityPath); err == nil {
		t.Fatal("VerifyWithIdentity() unexpectedly accepted the wrong offline identity")
	}
	manifestPath := filepath.Join(backupPath, "backup.json.age")
	manifestCiphertext, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	changedManifest := append([]byte(nil), manifestCiphertext...)
	changedManifest[len(changedManifest)-1] ^= 1
	if err := os.WriteFile(manifestPath, changedManifest, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyWithIdentityAndTrustedKeys(backupPath, identityPath, trustedKeys); err == nil {
		t.Fatal("verification unexpectedly accepted a modified encrypted manifest")
	}
	if err := os.WriteFile(manifestPath, manifestCiphertext, 0o600); err != nil {
		t.Fatal(err)
	}
	archivePath := filepath.Join(backupPath, "volume-000.tar.age")
	ciphertext, err := os.ReadFile(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	changedArchive := append([]byte(nil), ciphertext...)
	changedArchive[len(changedArchive)/2] ^= 1
	if err := os.WriteFile(archivePath, changedArchive, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyWithIdentityAndTrustedKeys(backupPath, identityPath, trustedKeys); err == nil {
		t.Fatal("verification unexpectedly accepted a modified encrypted volume archive")
	}
	if err := os.WriteFile(archivePath, ciphertext, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(backupPath, "unexpected"), []byte("extra"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyWithIdentityAndTrustedKeys(backupPath, identityPath, trustedKeys); err == nil {
		t.Fatal("verification unexpectedly accepted an unlisted encrypted backup entry")
	}
	if err := os.Remove(filepath.Join(backupPath, "unexpected")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filePath, []byte("changed"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := manager.Restore(context.Background(), backupPath, stored.ID); err != nil {
		t.Fatalf("Restore() encrypted error = %v", err)
	}
	data, err := os.ReadFile(filePath)
	if err != nil || string(data) != "private config" {
		t.Fatalf("restored encrypted data = %q, error = %v", data, err)
	}
}

func TestEncryptedBackupRejectsCumulativeCiphertextLimit(t *testing.T) {
	manager, backupPath, _, _ := newEndToEndMultiVolumeRestore(t, true)
	identityPath := manager.IdentityFile
	manifestPath := filepath.Join(backupPath, "backup.json.age")
	ciphertext, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	identities, err := loadIdentitiesFile(identityPath)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := age.Decrypt(bytes.NewReader(ciphertext), identities...)
	if err != nil {
		t.Fatalf("decrypt fixture manifest: %v", err)
	}
	manifestBytes, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("read fixture manifest: %v", err)
	}
	var backup backupManifest
	if err := json.Unmarshal(manifestBytes, &backup); err != nil {
		t.Fatalf("decode fixture manifest: %v", err)
	}
	if backup.SchemaVersion != 3 || len(backup.Volumes) != 2 {
		t.Fatalf("fixture manifest = schema %d with %d volumes; want encrypted schema 3 with two volumes", backup.SchemaVersion, len(backup.Volumes))
	}
	for i := range backup.Volumes {
		backup.Volumes[i].CiphertextBytes = DefaultMaxArchiveBytes + (1 << 20)
	}
	manifestBytes, err = json.Marshal(backup)
	if err != nil {
		t.Fatalf("encode oversized fixture manifest: %v", err)
	}
	recipient, err := age.ParseX25519Recipient(manager.Recipients[0])
	if err != nil {
		t.Fatalf("parse fixture recipient: %v", err)
	}
	var rewritten bytes.Buffer
	writer, err := age.Encrypt(&rewritten, recipient)
	if err != nil {
		t.Fatalf("encrypt oversized fixture manifest: %v", err)
	}
	if _, err := writer.Write(manifestBytes); err != nil {
		t.Fatalf("write oversized fixture manifest: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("finalize oversized fixture manifest: %v", err)
	}
	if err := os.WriteFile(manifestPath, rewritten.Bytes(), 0o600); err != nil {
		t.Fatalf("replace fixture manifest: %v", err)
	}
	if _, err := VerifyWithIdentity(backupPath, identityPath); err == nil || !strings.Contains(err.Error(), "cumulative ciphertext limit") {
		t.Fatalf("VerifyWithIdentity() error = %v; want cumulative ciphertext limit rejection", err)
	}
}

func TestObserveStorageReportsOnlyVerifiedMissingOrUnverifiedVolumes(t *testing.T) {
	manager, _, _, _ := newEndToEndMultiVolumeRestore(t, true)
	stored, err := manager.Apps.GetApp(context.Background(), "demo")
	if err != nil {
		t.Fatal(err)
	}
	app, err := manifest.Parse(stored.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	observations, err := manager.ObserveStorage(context.Background(), app)
	if err != nil {
		t.Fatalf("ObserveStorage() initial: %v", err)
	}
	if len(observations) != 2 || observations[0] != (StorageObservation{Volume: "config", Status: "verified"}) || observations[1] != (StorageObservation{Volume: "media", Status: "verified"}) {
		t.Fatalf("initial observations = %#v", observations)
	}
	executor, ok := manager.Executor.(*fakeExecutor)
	if !ok {
		t.Fatal("test manager does not use fake executor")
	}
	if err := os.RemoveAll(filepath.Join(executor.dockerRoot, "volumes", "homeos_demo_media")); err != nil {
		t.Fatal(err)
	}
	executor.wrongLabels = true
	observations, err = manager.ObserveStorage(context.Background(), app)
	if err != nil {
		t.Fatalf("ObserveStorage() with changed runtime volumes: %v", err)
	}
	if len(observations) != 2 || observations[0] != (StorageObservation{Volume: "config", Status: "unverified"}) || observations[1] != (StorageObservation{Volume: "media", Status: "missing"}) {
		t.Fatalf("changed-runtime observations = %#v", observations)
	}
}

func TestObserveStorageReturnsEmptyArrayWithoutDockerForAppsWithoutPersistentVolumes(t *testing.T) {
	_, stored := backupApp(t, "stopped")
	app, err := manifest.Parse(stored.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	app.Services[0].Storage = nil
	raw, err := json.Marshal(app)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := app.Digest()
	if err != nil {
		t.Fatal(err)
	}
	stored.Manifest, stored.Digest = raw, digest
	executor := &fakeExecutor{dockerRoot: t.TempDir()}
	manager := testManager(t, stored, executor, &fakeOutputFilesystem{available: 1 << 20})
	observations, err := manager.ObserveStorage(context.Background(), app)
	if err != nil || observations == nil || len(observations) != 0 {
		t.Fatalf("ObserveStorage() for an app without volumes = %#v, %v", observations, err)
	}
	if executor.calls != 0 {
		t.Fatalf("storage observation issued %d Docker calls for an app with no persistent volumes", executor.calls)
	}
}

func TestSignedPlaintextBackupAuthenticatesBeforeDockerAndRejectsLegacyByDefault(t *testing.T) {
	_, stored := backupApp(t, "stopped")
	dockerRoot, err := os.MkdirTemp("/root", "homeos-appbackup-signed-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dockerRoot) })
	volumeRoot := filepath.Join(dockerRoot, "volumes", "homeos_demo_config", "_data")
	if err := os.MkdirAll(volumeRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	dataPath := filepath.Join(volumeRoot, "settings.txt")
	if err := os.WriteFile(dataPath, []byte("signed data"), 0o600); err != nil {
		t.Fatal(err)
	}
	executor := &fakeExecutor{dockerRoot: dockerRoot}
	manager := testManager(t, stored, executor, &fakeOutputFilesystem{available: 2 << 30})
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicKey := privateKey.Public().(ed25519.PublicKey)
	keyID := SigningKeyID(publicKey)
	manager.SigningKey = privateKey
	manager.TrustedKeys = map[string]ed25519.PublicKey{keyID: publicKey}
	manager.RequireSignedBackups = true
	manager.Plaintext = true
	backupPath, err := manager.Create(context.Background(), stored.ID, t.TempDir())
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	verification, err := VerifyWithTrustedKeys(backupPath, manager.TrustedKeys)
	if err != nil || !verification.CreatorAuthenticated || verification.SigningKeyID != keyID {
		t.Fatalf("VerifyWithTrustedKeys() = %#v, error=%v", verification, err)
	}
	manifestBytes, err := os.ReadFile(filepath.Join(backupPath, "backup.json"))
	if err != nil {
		t.Fatal(err)
	}
	var backup backupManifest
	if err := json.Unmarshal(manifestBytes, &backup); err != nil || backup.SchemaVersion != 4 || backup.Encrypted {
		t.Fatalf("signed plaintext manifest = %#v, error=%v", backup, err)
	}
	signaturePath := filepath.Join(backupPath, "backup.sig")
	signatureBytes, err := os.ReadFile(signaturePath)
	if err != nil {
		t.Fatal(err)
	}
	changedSignature := append([]byte(nil), signatureBytes...)
	changedSignature[len(changedSignature)/2] ^= 1
	if err := os.WriteFile(signaturePath, changedSignature, 0o600); err != nil {
		t.Fatal(err)
	}
	executor.calls = 0
	if err := manager.Restore(context.Background(), backupPath, stored.ID); err == nil {
		t.Fatal("restored a backup with an invalid signature")
	}
	if executor.calls != 0 {
		t.Fatalf("invalid signature reached Docker/runtime calls: %d", executor.calls)
	}
	if err := os.WriteFile(signaturePath, signatureBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	legacyManager := testManager(t, stored, executor, &fakeOutputFilesystem{available: 2 << 30})
	legacyPath, err := legacyManager.Create(context.Background(), stored.ID, t.TempDir())
	if err != nil {
		t.Fatalf("create legacy backup: %v", err)
	}
	strictRestore := legacyManager
	strictRestore.RequireSignedBackups = true
	executor.calls = 0
	if err := strictRestore.Restore(context.Background(), legacyPath, stored.ID); err == nil {
		t.Fatal("restored unsigned legacy backup without explicit opt-in")
	}
	if executor.calls != 0 {
		t.Fatalf("legacy signature rejection reached Docker/runtime calls: %d", executor.calls)
	}
	strictRestore.AllowUnsignedLegacy = true
	if err := strictRestore.Restore(context.Background(), legacyPath, stored.ID); err != nil {
		t.Fatalf("explicit legacy restore opt-in failed: %v", err)
	}
}

func TestRestoreRestoresVerifiedVolumeAndLeavesAppStopped(t *testing.T) {
	_, stored := backupApp(t, "stopped")
	dockerRoot, err := os.MkdirTemp("/root", "homeos-apprestore-docker-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dockerRoot) })
	volumeRoot := filepath.Join(dockerRoot, "volumes", "homeos_demo_config", "_data")
	if err := os.MkdirAll(volumeRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	filePath := filepath.Join(volumeRoot, "settings.txt")
	if err := os.WriteFile(filePath, []byte("before"), 0o640); err != nil {
		t.Fatal(err)
	}
	outputDir := t.TempDir()
	manager := testManager(t, stored, &fakeExecutor{dockerRoot: dockerRoot}, &fakeOutputFilesystem{available: 2 << 30})
	backupPath, err := manager.Create(context.Background(), stored.ID, outputDir)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if err := os.WriteFile(filePath, []byte("after"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := manager.Restore(context.Background(), backupPath, stored.ID); err != nil {
		t.Fatalf("Restore() error = %v", err)
	}
	data, err := os.ReadFile(filepath.Join(volumeRoot, "settings.txt"))
	if err != nil || string(data) != "before" {
		t.Fatalf("restored contents = %q, err=%v", data, err)
	}
	var fileStat unix.Stat_t
	fileFD, err := unix.Open(filepath.Join(volumeRoot, "settings.txt"), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		t.Fatal(err)
	}
	statErr := unix.Fstat(fileFD, &fileStat)
	unix.Close(fileFD)
	if statErr != nil || fileStat.Mode&0o777 != 0o640 || fileStat.Uid != 0 || fileStat.Gid != 0 {
		t.Fatalf("restored metadata = uid:%d gid:%d mode:%o err=%v", fileStat.Uid, fileStat.Gid, fileStat.Mode&0o777, statErr)
	}
	if _, err := os.Stat(filepath.Join(dockerRoot, "volumes", ".homeos-apprestore.lock")); err != nil {
		t.Fatalf("restore lock file was not retained safely: %v", err)
	}
}

func TestRestoreMultiVolumeCommitRestoresEveryVolume(t *testing.T) {
	_, stored := backupAppWithTwoVolumes(t, "stopped")
	dockerRoot, err := os.MkdirTemp("/root", "homeos-apprestore-multivolume-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dockerRoot) })
	for _, volume := range []struct{ name, original string }{{"config", "settings-before"}, {"media", "media-before"}} {
		dataPath := filepath.Join(dockerRoot, "volumes", "homeos_demo_"+volume.name, "_data")
		if err := os.MkdirAll(dataPath, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dataPath, "marker"), []byte(volume.original), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	manager := testManager(t, stored, &fakeExecutor{dockerRoot: dockerRoot}, &fakeOutputFilesystem{available: 2 << 30})
	backupPath, err := manager.Create(context.Background(), stored.ID, t.TempDir())
	if err != nil {
		t.Fatalf("Create() multi-volume backup: %v", err)
	}
	for _, volume := range []struct{ name, changed string }{{"config", "settings-after"}, {"media", "media-after"}} {
		path := filepath.Join(dockerRoot, "volumes", "homeos_demo_"+volume.name, "_data", "marker")
		if err := os.WriteFile(path, []byte(volume.changed), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := manager.Restore(context.Background(), backupPath, stored.ID); err != nil {
		t.Fatalf("Restore() multi-volume backup: %v", err)
	}
	for _, volume := range []struct{ name, original string }{{"config", "settings-before"}, {"media", "media-before"}} {
		path := filepath.Join(dockerRoot, "volumes", "homeos_demo_"+volume.name, "_data", "marker")
		data, err := os.ReadFile(path)
		if err != nil || string(data) != volume.original {
			t.Errorf("restored %s volume = %q, err=%v; want %q", volume.name, data, err, volume.original)
		}
	}
}

func TestEncryptedMultiVolumeRestoreRejectsWrongIdentityBeforeDockerOrMutation(t *testing.T) {
	_, stored := backupAppWithTwoVolumes(t, "stopped")
	dockerRoot, err := os.MkdirTemp("/root", "homeos-apprestore-encrypted-multi-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dockerRoot) })
	for _, volume := range []struct{ name, original string }{{"config", "config-before"}, {"media", "media-before"}} {
		dataPath := filepath.Join(dockerRoot, "volumes", "homeos_demo_"+volume.name, "_data")
		if err := os.MkdirAll(dataPath, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dataPath, "marker"), []byte(volume.original), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	identityPath := filepath.Join(dockerRoot, "backup-identity.txt")
	if err := os.WriteFile(identityPath, []byte(identity.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	backupExecutor := &fakeExecutor{dockerRoot: dockerRoot}
	manager := testManager(t, stored, backupExecutor, &fakeOutputFilesystem{available: 2 << 30})
	manager.Plaintext = false
	manager.Recipients = []string{identity.Recipient().String()}
	manager.IdentityFile = identityPath
	backupPath, err := manager.Create(context.Background(), stored.ID, t.TempDir())
	if err != nil {
		t.Fatalf("Create() encrypted multi-volume backup: %v", err)
	}
	verification, err := VerifyWithIdentity(backupPath, identityPath)
	if err != nil || verification.Volumes != 2 {
		t.Fatalf("VerifyWithIdentity() = %#v, %v; want two verified volumes", verification, err)
	}
	for _, volume := range []struct{ name, changed string }{{"config", "config-after"}, {"media", "media-after"}} {
		marker := filepath.Join(dockerRoot, "volumes", "homeos_demo_"+volume.name, "_data", "marker")
		if err := os.WriteFile(marker, []byte(volume.changed), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	wrongIdentity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	wrongIdentityPath := filepath.Join(dockerRoot, "wrong-identity.txt")
	if err := os.WriteFile(wrongIdentityPath, []byte(wrongIdentity.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wrongExecutor := &fakeExecutor{dockerRoot: dockerRoot}
	wrongManager := testManager(t, stored, wrongExecutor, &fakeOutputFilesystem{available: 2 << 30})
	wrongManager.IdentityFile = wrongIdentityPath
	if err := wrongManager.Restore(context.Background(), backupPath, stored.ID); err == nil {
		t.Fatal("Restore() accepted an encrypted backup with the wrong identity")
	}
	if wrongExecutor.calls != 0 {
		t.Fatalf("wrong identity reached Docker %d times; want zero", wrongExecutor.calls)
	}
	for _, volume := range []struct{ name, changed string }{{"config", "config-after"}, {"media", "media-after"}} {
		marker := filepath.Join(dockerRoot, "volumes", "homeos_demo_"+volume.name, "_data", "marker")
		if data, err := os.ReadFile(marker); err != nil || string(data) != volume.changed {
			t.Fatalf("wrong identity changed %s volume: %q, %v", volume.name, data, err)
		}
	}
	if err := manager.Restore(context.Background(), backupPath, stored.ID); err != nil {
		t.Fatalf("Restore() encrypted multi-volume backup: %v", err)
	}
	for _, volume := range []struct{ name, original string }{{"config", "config-before"}, {"media", "media-before"}} {
		marker := filepath.Join(dockerRoot, "volumes", "homeos_demo_"+volume.name, "_data", "marker")
		if data, err := os.ReadFile(marker); err != nil || string(data) != volume.original {
			t.Errorf("restored %s volume = %q, %v; want %q", volume.name, data, err, volume.original)
		}
	}
}

func TestRestorePreflightFailureLeavesAllVolumeTreesUntouched(t *testing.T) {
	_, stored := backupAppWithTwoVolumes(t, "stopped")
	dockerRoot, err := os.MkdirTemp("/root", "homeos-apprestore-preflight-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dockerRoot) })
	for _, name := range []string{"config", "media"} {
		dataPath := filepath.Join(dockerRoot, "volumes", "homeos_demo_"+name, "_data")
		if err := os.MkdirAll(dataPath, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dataPath, "marker"), []byte("before-"+name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	manager := testManager(t, stored, &fakeExecutor{dockerRoot: dockerRoot}, &fakeOutputFilesystem{available: 2 << 30})
	backupPath, err := manager.Create(context.Background(), stored.ID, t.TempDir())
	if err != nil {
		t.Fatalf("Create() multi-volume backup: %v", err)
	}
	configMarker := filepath.Join(dockerRoot, "volumes", "homeos_demo_config", "_data", "marker")
	if err := os.WriteFile(configMarker, []byte("must-remain"), 0o600); err != nil {
		t.Fatal(err)
	}
	mediaRoot := filepath.Join(dockerRoot, "volumes", "homeos_demo_media", "_data")
	if err := os.RemoveAll(mediaRoot); err != nil {
		t.Fatal(err)
	}
	if err := manager.Restore(context.Background(), backupPath, stored.ID); err == nil {
		t.Fatal("Restore() accepted a missing second volume")
	}
	if data, err := os.ReadFile(configMarker); err != nil || string(data) != "must-remain" {
		t.Fatalf("preflight failure changed first volume: %q, %v", data, err)
	}
	if _, err := os.Stat(mediaRoot); !os.IsNotExist(err) {
		t.Fatalf("preflight failure recreated the missing volume: %v", err)
	}
	volumesPath := filepath.Join(dockerRoot, "volumes")
	entries, err := os.ReadDir(volumesPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".homeos-apprestore-") {
			t.Fatalf("preflight failure created a restore transaction: %s", entry.Name())
		}
	}
}

func TestVerifyRejectsArchiveTamperingAndUnlistedFiles(t *testing.T) {
	_, stored := backupApp(t, "stopped")
	dockerRoot := makeVolumeTree(t)
	volumeRoot := filepath.Join(dockerRoot, "volumes", "homeos_demo_config", "_data")
	if err := os.WriteFile(filepath.Join(volumeRoot, "settings.txt"), []byte("safe data"), 0o600); err != nil {
		t.Fatal(err)
	}
	executor := &fakeExecutor{dockerRoot: dockerRoot}
	manager := testManager(t, stored, executor, &fakeOutputFilesystem{available: 2 << 30})
	backupPath, err := manager.Create(context.Background(), "demo", t.TempDir())
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	archivePath := filepath.Join(backupPath, "volume-config.tar")
	original, err := os.ReadFile(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	damaged := append([]byte(nil), original...)
	damaged[0] ^= 0xff
	if err := os.WriteFile(archivePath, damaged, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(backupPath); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("Verify() tampered archive error = %v, want digest mismatch", err)
	}
	if err := os.WriteFile(archivePath, original, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(backupPath, "unlisted.txt"), []byte("extra"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(backupPath); err == nil || !strings.Contains(err.Error(), "missing or unlisted entries") {
		t.Fatalf("Verify() unlisted file error = %v, want directory-set rejection", err)
	}
}

func TestVerifyRejectsTarEntriesNestedBeneathNonDirectories(t *testing.T) {
	tests := []struct {
		name    string
		entries []*tar.Header
	}{
		{name: "file parent first", entries: []*tar.Header{
			{Name: "parent", Typeflag: tar.TypeReg, Mode: 0o600, Size: 1},
			{Name: "parent/child", Typeflag: tar.TypeReg, Mode: 0o600},
		}},
		{name: "child before missing parent", entries: []*tar.Header{
			{Name: "parent/child", Typeflag: tar.TypeReg, Mode: 0o600},
			{Name: "parent", Typeflag: tar.TypeReg, Mode: 0o600},
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			backupPath := writeVerifierFixture(t, test.entries)
			if _, err := Verify(backupPath); err == nil || !strings.Contains(err.Error(), "missing or non-directory path") {
				t.Fatalf("Verify() error = %v, want nested-path rejection", err)
			}
		})
	}
}

func TestVerifyContinuesToAcceptSchemaOneArchives(t *testing.T) {
	backupPath := writeVerifierFixture(t, []*tar.Header{{Name: "legacy-file", Typeflag: tar.TypeReg, Mode: 0o600, Size: 1}})
	result, err := Verify(backupPath)
	if err != nil {
		t.Fatalf("Verify() schema 1 error = %v", err)
	}
	if result.AppID != "demo" || result.Volumes != 1 || result.DataBytes != 1 {
		t.Fatalf("Verify() schema 1 result = %#v", result)
	}
}

func TestValidateBackupManifestRejectsInvalidSchemaTwoOwnership(t *testing.T) {
	base := backupManifest{SchemaVersion: 2, CreatedAt: time.Now().UTC(), AppID: "demo", AppVersion: "1.0.0", AppDigest: "sha256:" + strings.Repeat("a", 64), Volumes: []volumeRecord{{
		Name: "homeos_demo_config", DataName: "config", ContainerPath: []string{"/config"}, RootUID: 1000, RootGID: 1000, RootMode: 0o750,
		Archive: "volume-config.tar", Entries: 1, DataBytes: 0, ArchiveBytes: 1024, SHA256: strings.Repeat("b", 64),
	}}}
	if err := validateBackupManifest(base); err != nil {
		t.Fatalf("valid schema-2 ownership was rejected: %v", err)
	}
	for name, mutate := range map[string]func(*backupManifest){
		"uid overflow": func(backup *backupManifest) { backup.Volumes[0].RootUID = int(^uint32(0)) + 1 },
		"gid negative": func(backup *backupManifest) { backup.Volumes[0].RootGID = -1 },
		"special mode": func(backup *backupManifest) { backup.Volumes[0].RootMode = 0o4755 },
	} {
		t.Run(name, func(t *testing.T) {
			invalid := base
			invalid.Volumes = append([]volumeRecord(nil), base.Volumes...)
			mutate(&invalid)
			if err := validateBackupManifest(invalid); err == nil {
				t.Fatal("invalid volume-root ownership metadata was accepted")
			}
		})
	}
}

func TestValidateBackupManifestRejectsEncryptionOnLegacySchema(t *testing.T) {
	backup := backupManifest{SchemaVersion: 2, Encrypted: true, CreatedAt: time.Now().UTC(), AppID: "demo", AppVersion: "1.0.0", AppDigest: "sha256:" + strings.Repeat("a", 64), Volumes: []volumeRecord{{
		Name: "homeos_demo_config", DataName: "config", ContainerPath: []string{"/config"}, Archive: "volume-config.tar", Entries: 1, ArchiveBytes: 1024, SHA256: strings.Repeat("b", 64),
	}}}
	if err := validateBackupManifest(backup); err == nil {
		t.Fatal("schema-2 backup with encrypted metadata was accepted")
	}
}

func writeVerifierFixture(t *testing.T, entries []*tar.Header) string {
	t.Helper()
	backupPath := t.TempDir()
	archiveName := "volume-config.tar"
	archivePath := filepath.Join(backupPath, archiveName)
	archiveFile, err := os.OpenFile(archivePath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	writer := tar.NewWriter(archiveFile)
	var dataBytes int64
	for _, header := range entries {
		if err := writer.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if header.Typeflag == tar.TypeReg || header.Typeflag == tar.TypeRegA {
			payload := strings.Repeat("x", int(header.Size))
			if _, err := io.WriteString(writer, payload); err != nil {
				t.Fatal(err)
			}
			dataBytes += header.Size
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := archiveFile.Close(); err != nil {
		t.Fatal(err)
	}
	archiveBytes, err := os.ReadFile(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(archiveBytes)
	backup := backupManifest{SchemaVersion: 1, CreatedAt: time.Date(2026, 11, 14, 1, 2, 3, 0, time.UTC),
		AppID: "demo", AppVersion: "1.0.0", AppDigest: "sha256:" + strings.Repeat("a", 64),
		Volumes: []volumeRecord{{Name: "homeos_demo_config", DataName: "config", ContainerPath: []string{"/config"},
			Archive: archiveName, Entries: len(entries), DataBytes: dataBytes, ArchiveBytes: int64(len(archiveBytes)), SHA256: hex.EncodeToString(hash[:])}}}
	manifestBytes, err := json.Marshal(backup)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(backupPath, "backup.json"), manifestBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	return backupPath
}

func TestCreateFailsClosedForRuntimeAndVolumeAmbiguity(t *testing.T) {
	_, stored := backupApp(t, "stopped")
	for _, test := range []struct {
		name       string
		mutate     func(*fakeExecutor)
		state      string
		wantString string
	}{
		{name: "active service", mutate: func(e *fakeExecutor) { e.activeService = true }, wantString: "must be inactive"},
		{name: "app not stopped", state: "running", wantString: "marked stopped"},
		{name: "running compose service", mutate: func(e *fakeExecutor) { e.composeStatus = `[{"Service":"web","State":"running"}]` }, wantString: "stopped"},
		{name: "partial compose set", mutate: func(e *fakeExecutor) { e.composeStatus = `[]` }, wantString: "stopped"},
		{name: "wrong volume ownership", mutate: func(e *fakeExecutor) { e.wrongLabels = true }, wantString: "ownership labels"},
		{name: "running attachment", mutate: func(e *fakeExecutor) { e.attached = true }, wantString: "running containers are attached"},
		{name: "remote Docker context", mutate: func(e *fakeExecutor) { e.remoteContext = true }, wantString: "local Unix socket"},
		{name: "attachment starts during archive", mutate: func(e *fakeExecutor) { e.attachAfterFirstCheck = true }, wantString: "running containers are attached"},
		{name: "service starts during archive", mutate: func(e *fakeExecutor) { e.statusAfterFirstCheck = `[{"Service":"web","State":"running"}]` }, wantString: "Compose state changed during backup"},
	} {
		t.Run(test.name, func(t *testing.T) {
			state := test.state
			if state == "" {
				state = "stopped"
			}
			_, app := backupApp(t, state)
			executor := &fakeExecutor{dockerRoot: makeVolumeTree(t)}
			if test.mutate != nil {
				test.mutate(executor)
			}
			manager := testManager(t, app, executor, &fakeOutputFilesystem{available: 2 << 30})
			_, err := manager.Create(context.Background(), "demo", t.TempDir())
			if err == nil || !strings.Contains(err.Error(), test.wantString) {
				t.Fatalf("Create() error = %v, want substring %q", err, test.wantString)
			}
		})
	}
	_ = stored
}

func TestVolumeSpecsRejectsMissingVolumes(t *testing.T) {
	app, _ := backupApp(t, "stopped")
	app.Services[0].Storage = nil
	if _, err := volumeSpecs(app, 32); err == nil || !strings.Contains(err.Error(), "no declared") {
		t.Fatalf("volumeSpecs() error = %v, want missing volume rejection", err)
	}
}

func TestPaperlessCandidateBackupIncludesAllSixManagedVolumes(t *testing.T) {
	manifestBytes, err := os.ReadFile(filepath.Join("..", "..", "catalog", "starter", "manifests", "paperless-ngx.json"))
	if err != nil {
		t.Fatal(err)
	}
	appManifest, err := manifest.Parse(manifestBytes)
	if err != nil {
		t.Fatalf("parse Paperless candidate: %v", err)
	}
	digest, err := appManifest.Digest()
	if err != nil {
		t.Fatal(err)
	}
	stored := store.App{ID: appManifest.AppID, State: "stopped", Version: appManifest.Version, Digest: digest, Manifest: manifestBytes}
	volumes, err := volumeSpecs(appManifest, 128)
	if err != nil {
		t.Fatalf("derive Paperless managed volumes: %v", err)
	}
	want := map[string]string{
		"database":    "homeos_paperless-ngx_database",
		"broker-data": "homeos_paperless-ngx_broker-data",
		"data":        "homeos_paperless-ngx_data",
		"media":       "homeos_paperless-ngx_media",
		"consume":     "homeos_paperless-ngx_consume",
		"export":      "homeos_paperless-ngx_export",
	}
	if len(volumes) != len(want) {
		t.Fatalf("Paperless backup volume count = %d, want %d: %#v", len(volumes), len(want), volumes)
	}
	for _, volume := range volumes {
		if expected, ok := want[volume.dataName]; !ok || expected != volume.name {
			t.Errorf("unexpected Paperless backup volume = %#v", volume)
		}
		delete(want, volume.dataName)
	}
	if len(want) != 0 {
		t.Fatalf("Paperless candidate volumes omitted from backup: %#v", want)
	}
	dockerRoot := t.TempDir()
	for _, volume := range volumes {
		dataDir := filepath.Join(dockerRoot, "volumes", volume.name, "_data")
		if err := os.MkdirAll(dataDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dataDir, "qualification.txt"), []byte("disposable backup fixture: "+volume.dataName), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	executor := &fakeExecutor{dockerRoot: dockerRoot, appID: appManifest.AppID,
		composeStatus: `[{"Service":"db","State":"exited"},{"Service":"broker","State":"exited"},{"Service":"webserver","State":"exited"}]`}
	manager := testManager(t, stored, executor, &fakeOutputFilesystem{available: 4 << 30})
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	manager.SigningKey = privateKey
	manager.RequireSignedBackups = true
	backupDir := t.TempDir()
	backupPath, err := manager.Create(context.Background(), appManifest.AppID, backupDir)
	if err != nil {
		t.Fatalf("create signed Paperless disposable backup: %v", err)
	}
	verified, err := VerifyWithTrustedKeys(backupPath, map[string]ed25519.PublicKey{SigningKeyID(publicKey): publicKey})
	if err != nil {
		t.Fatalf("verify signed Paperless disposable backup: %v", err)
	}
	if verified.AppID != appManifest.AppID || verified.Volumes != 6 {
		t.Fatalf("verified Paperless backup identity or volume count = %#v", verified)
	}
}

func TestVolumeSpecsExcludeReadOnlySharedSourceVolumes(t *testing.T) {
	app, _ := backupApp(t, "stopped")
	app.Services[0].Storage = []manifest.StorageMount{{Name: "config", ContainerPath: "/config"}}
	app.Services[0].SharedStorage = []manifest.SharedStorageMount{{Name: "library", ContainerPath: "/data/movies", SourceApp: "media-source",
		SourceExport: "movies", SourceVolume: "library", SourceSubpath: "Movies"}}
	volumes, err := volumeSpecs(app, 32)
	if err != nil {
		t.Fatalf("volumeSpecs() error = %v", err)
	}
	if len(volumes) != 1 || volumes[0].name != "homeos_demo_config" {
		t.Fatalf("backup volume specs = %#v; shared source volume must remain externally owned", volumes)
	}
}

func TestVerifyVolumeRejectsMountpointAndFilesystemPathSubstitution(t *testing.T) {
	dockerRoot := t.TempDir()
	volumeName := "homeos_demo_config"
	expected := filepath.Join(dockerRoot, "volumes", volumeName, "_data")
	if err := os.MkdirAll(expected, 0o700); err != nil {
		t.Fatal(err)
	}
	spec := volumeSpec{name: volumeName, dataName: "config"}
	valid := inspectedVolume{Name: volumeName, Driver: "local", Mountpoint: expected,
		Labels: map[string]string{"io.homeos.managed": "true", "io.homeos.app-id": "demo", "io.homeos.data-name": "config"}}
	if actual, err := verifyVolume(dockerRoot, "demo", spec, valid); err != nil || actual != expected {
		t.Fatalf("canonical HomeOS volume rejected: path=%q err=%v", actual, err)
	}

	t.Run("docker reports a different mountpoint", func(t *testing.T) {
		wrong := valid
		wrong.Mountpoint = filepath.Join(dockerRoot, "foreign", "data")
		if _, err := verifyVolume(dockerRoot, "demo", spec, wrong); err == nil || !strings.Contains(err.Error(), "canonical Docker local-volume path") {
			t.Fatalf("verifyVolume() accepted a substituted mountpoint: %v", err)
		}
	})
	t.Run("data directory is replaced by a symlink", func(t *testing.T) {
		if err := os.Remove(expected); err != nil {
			t.Fatal(err)
		}
		foreign := filepath.Join(dockerRoot, "foreign-data")
		if err := os.Mkdir(foreign, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(foreign, expected); err != nil {
			t.Skipf("symlinks are unavailable on this test filesystem: %v", err)
		}
		if _, err := verifyVolume(dockerRoot, "demo", spec, valid); err == nil || !strings.Contains(err.Error(), "data path is missing or unsafe") {
			t.Fatalf("verifyVolume() followed a substituted data symlink: %v", err)
		}
	})
}

func TestCreateReservesManifestAndFilesystemSpace(t *testing.T) {
	_, stored := backupApp(t, "stopped")
	executor := &fakeExecutor{dockerRoot: makeVolumeTree(t)}
	manager := testManager(t, stored, executor, &fakeOutputFilesystem{available: uint64(MaxManifestBytes + 128*4096 + (64 << 10))})
	if _, err := manager.Create(context.Background(), "demo", t.TempDir()); err == nil || !strings.Contains(err.Error(), "insufficient free space") {
		t.Fatalf("Create() error = %v, want manifest-reserve space rejection", err)
	}
}

func TestResolveWebEndpointBindsInstalledContainerAndPrivateAddress(t *testing.T) {
	app, stored := backupApp(t, "running")
	raw := strings.Replace(string(stored.Manifest), `"storage":[{"name":"config","containerPath":"/config"}]`,
		`"ports":[{"containerPort":8080,"protocol":"tcp","exposure":"loopback","web":true}],"networks":["app"],"storage":[{"name":"config","containerPath":"/config"}]`, 1)
	if raw == string(stored.Manifest) {
		t.Fatal("could not add web endpoint declaration to fixture")
	}
	app, err := manifest.Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	digest, err := app.Digest()
	if err != nil {
		t.Fatal(err)
	}
	stored.Manifest, stored.Digest = []byte(raw), digest
	executor := &webEndpointExecutor{output: "true|demo|web|172.24.0.2\n"}
	manager := Manager{Apps: appReader{app: stored}, Executor: executor, ComposeBin: "/usr/bin/docker", ProjectRoot: "/var/lib/homeos/apps"}
	address, err := manager.ResolveWebEndpoint(context.Background(), app)
	if err != nil || address != "172.24.0.2" {
		t.Fatalf("ResolveWebEndpoint() = (%q, %v), want private app address", address, err)
	}
	if executor.binary != "/usr/bin/docker" || executor.directory != "/" || strings.Join(executor.args, " ") != strings.Join([]string{
		"inspect", "--type", "container", "--format",
		`{{printf "%t|%s|%s|%s" .State.Running (index .Config.Labels "io.homeos.app-id") (index .Config.Labels "io.homeos.service-name") (index .NetworkSettings.Networks "homeos_demo_app").IPAddress}}`,
		"demo-web-1",
	}, " ") {
		t.Fatalf("ResolveWebEndpoint() used unexpected inspect request: binary=%q dir=%q args=%q", executor.binary, executor.directory, executor.args)
	}
}

func TestResolveWebEndpointRejectsUntrustedRuntimeResults(t *testing.T) {
	outputs := []string{
		"false|demo|web|172.24.0.2\n",
		"true|other|web|172.24.0.2\n",
		"true|demo|other|172.24.0.2\n",
		"true|demo|web|127.0.0.1\n",
		"true|demo|web|8.8.8.8\n",
		"true|demo|web|172.24.0.2|extra\n",
	}
	for _, output := range outputs {
		t.Run(strings.TrimSpace(strings.ReplaceAll(output, "|", "_")), func(t *testing.T) {
			app, stored := webEndpointFixture(t)
			manager := Manager{Apps: appReader{app: stored}, Executor: &webEndpointExecutor{output: output}, ComposeBin: "/usr/bin/docker", ProjectRoot: "/var/lib/homeos/apps"}
			if address, err := manager.ResolveWebEndpoint(context.Background(), app); err == nil || address != "" {
				t.Fatalf("ResolveWebEndpoint() = (%q, %v), want failure", address, err)
			}
		})
	}
}

func TestResolveWebEndpointRequiresRunningDigestBoundApp(t *testing.T) {
	app, stored := webEndpointFixture(t)
	t.Run("stopped", func(t *testing.T) {
		stopped := stored
		stopped.State = "stopped"
		executor := &webEndpointExecutor{output: "true|demo|web|172.24.0.2\n"}
		manager := Manager{Apps: appReader{app: stopped}, Executor: executor, ComposeBin: "/usr/bin/docker", ProjectRoot: "/var/lib/homeos/apps"}
		if _, err := manager.ResolveWebEndpoint(context.Background(), app); err == nil || executor.calls != 0 {
			t.Fatalf("stopped app endpoint = %v, calls=%d; want preflight rejection", err, executor.calls)
		}
	})
	t.Run("digest-mismatch", func(t *testing.T) {
		mismatched := stored
		mismatched.Digest = strings.Repeat("0", 64)
		executor := &webEndpointExecutor{output: "true|demo|web|172.24.0.2\n"}
		manager := Manager{Apps: appReader{app: mismatched}, Executor: executor, ComposeBin: "/usr/bin/docker", ProjectRoot: "/var/lib/homeos/apps"}
		if _, err := manager.ResolveWebEndpoint(context.Background(), app); err == nil || executor.calls != 0 {
			t.Fatalf("digest-mismatched endpoint = %v, calls=%d; want preflight rejection", err, executor.calls)
		}
	})
}

func webEndpointFixture(t *testing.T) (manifest.Manifest, store.App) {
	t.Helper()
	_, stored := backupApp(t, "running")
	raw := strings.Replace(string(stored.Manifest), `"storage":[{"name":"config","containerPath":"/config"}]`,
		`"ports":[{"containerPort":8080,"protocol":"tcp","exposure":"loopback","web":true}],"networks":["app"],"storage":[{"name":"config","containerPath":"/config"}]`, 1)
	app, err := manifest.Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	digest, err := app.Digest()
	if err != nil {
		t.Fatal(err)
	}
	stored.Manifest, stored.Digest = []byte(raw), digest
	return app, stored
}

type webEndpointExecutor struct {
	calls     int
	binary    string
	directory string
	args      []string
	output    string
}

func (e *webEndpointExecutor) Run(_ context.Context, binary, directory string, args ...string) ([]byte, error) {
	e.calls++
	e.binary, e.directory, e.args = binary, directory, append([]string(nil), args...)
	return []byte(e.output), nil
}

type fakeOutputFilesystem struct{ available uint64 }

func (f *fakeOutputFilesystem) ValidateDirectory(int) (uint64, error) { return f.available, nil }

type fakeExecutor struct {
	calls                 int
	dockerRoot            string
	appID                 string
	activeService         bool
	composeStatus         string
	wrongLabels           bool
	attached              bool
	attachAfterFirstCheck bool
	attachmentChecks      int
	statusAfterFirstCheck string
	statusChecks          int
	remoteContext         bool
}

func (e *fakeExecutor) Run(_ context.Context, _ string, _ string, args ...string) ([]byte, error) {
	e.calls++
	joined := strings.Join(args, " ")
	switch {
	case strings.HasPrefix(joined, "show --property=ActiveState --value "):
		if e.activeService {
			return []byte("active\n"), nil
		}
		return []byte("inactive\n"), nil
	case strings.Contains(joined, " config --quiet"):
		return []byte(""), nil
	case strings.Contains(joined, " ps --all --format json"):
		e.statusChecks++
		if e.statusAfterFirstCheck != "" && e.statusChecks > 1 {
			return []byte(e.statusAfterFirstCheck), nil
		}
		if e.composeStatus != "" {
			return []byte(e.composeStatus), nil
		}
		return []byte(`[{"Service":"web","State":"exited"}]`), nil
	case joined == "context show":
		return []byte("default\n"), nil
	case strings.HasPrefix(joined, "context inspect --format {{json .Endpoints.docker}} "):
		host := "unix:///var/run/docker.sock"
		if e.remoteContext {
			host = "tcp://docker.example:2376"
		}
		data, _ := json.Marshal(map[string]any{"Host": host, "SkipTLSVerify": false})
		return data, nil
	case joined == "info --format {{.DockerRootDir}}":
		return []byte(e.dockerRoot + "\n"), nil
	case joined == "volume ls --format {{.Name}}":
		entries, err := os.ReadDir(filepath.Join(e.dockerRoot, "volumes"))
		if err != nil {
			return nil, err
		}
		var names []string
		for _, entry := range entries {
			if entry.IsDir() {
				names = append(names, entry.Name())
			}
		}
		if len(names) == 0 {
			return nil, nil
		}
		return []byte(strings.Join(names, "\n") + "\n"), nil
	case strings.HasPrefix(joined, "volume inspect --format {{json .}} "):
		volumeName := strings.TrimPrefix(joined, "volume inspect --format {{json .}} ")
		appID := e.appID
		if appID == "" {
			appID = "demo"
		}
		dataName := strings.TrimPrefix(volumeName, "homeos_"+appID+"_")
		labels := map[string]string{"io.homeos.managed": "true", "io.homeos.app-id": appID, "io.homeos.data-name": dataName, "com.docker.compose.project": appID}
		if e.wrongLabels {
			labels["io.homeos.app-id"] = "other"
		}
		volume := inspectedVolume{Name: volumeName, Driver: "local", Mountpoint: filepath.Join(e.dockerRoot, "volumes", volumeName, "_data"), Labels: labels}
		data, _ := json.Marshal(volume)
		return data, nil
	case strings.HasPrefix(joined, "ps --filter volume="):
		e.attachmentChecks++
		if e.attached || e.attachAfterFirstCheck && e.attachmentChecks > 1 {
			return []byte("container-id\n"), nil
		}
		return nil, nil
	default:
		return nil, nil
	}
}

func testManager(t *testing.T, app store.App, executor *fakeExecutor, outputFS OutputFilesystem) Manager {
	t.Helper()
	return Manager{
		Apps: appReader{app: app}, Executor: executor, ComposeBin: "/usr/bin/docker",
		ProjectRoot: filepath.Join(t.TempDir(), "apps"), ComposePolicy: manifestTestComposePolicy(t), OutputFS: outputFS,
		Plaintext:    true,
		EffectiveUID: func() int { return 0 },
		Now:          func() time.Time { return time.Date(2026, 11, 14, 1, 2, 3, 0, time.UTC) },
	}
}

func manifestTestComposePolicy(t *testing.T) compose.Policy {
	t.Helper()
	secretRoot := filepath.Join(t.TempDir(), "app-secrets")
	if err := os.Mkdir(secretRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	return compose.Policy{HostArchitecture: "amd64", SecretRoot: secretRoot}
}

type appReader struct{ app store.App }

func (r appReader) GetApp(context.Context, string) (store.App, error) { return r.app, nil }

func backupApp(t *testing.T, state string) (manifest.Manifest, store.App) {
	t.Helper()
	raw := `{"schemaVersion":1,"appId":"demo","publisher":"test","source":"https://github.com/example/demo","version":"1.2.3","license":"MIT","architectures":["amd64"],"services":[{"name":"web","image":"ghcr.io/example/demo@sha256:` + strings.Repeat("a", 64) + `","storage":[{"name":"config","containerPath":"/config"}],"resources":{"idleMemoryMiB":64,"expectedMemoryMiB":128,"maxMemoryMiB":512,"expectedDiskMiB":64,"maxDiskMiB":1024,"cpuCores":1}}],"resources":{"idleMemoryMiB":64,"expectedMemoryMiB":128,"maxMemoryMiB":512,"expectedDiskMiB":64,"maxDiskMiB":1024,"cpuCores":1},"updatePolicy":"manual","removalPolicy":"keep-data"}`
	app, err := manifest.Parse([]byte(raw))
	if err != nil {
		t.Fatalf("parse test app: %v", err)
	}
	digest, err := app.Digest()
	if err != nil {
		t.Fatal(err)
	}
	return app, store.App{ID: app.AppID, State: state, Version: app.Version, Digest: digest, Manifest: []byte(raw)}
}

func backupAppWithTwoVolumes(t *testing.T, state string) (manifest.Manifest, store.App) {
	t.Helper()
	appManifest, app := backupApp(t, state)
	raw := strings.Replace(string(app.Manifest), `"storage":[{"name":"config","containerPath":"/config"}]`, `"storage":[{"name":"config","containerPath":"/config"},{"name":"media","containerPath":"/data"}]`, 1)
	if raw == string(app.Manifest) {
		t.Fatal("could not add second storage volume to test manifest")
	}
	appManifest, err := manifest.Parse([]byte(raw))
	if err != nil {
		t.Fatalf("parse multi-volume manifest: %v", err)
	}
	digest, err := appManifest.Digest()
	if err != nil {
		t.Fatal(err)
	}
	app.Manifest, app.Digest = []byte(raw), digest
	return appManifest, app
}

func makeVolumeTree(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	data := filepath.Join(root, "volumes", "homeos_demo_config", "_data")
	if err := os.MkdirAll(data, 0o700); err != nil {
		t.Fatal(err)
	}
	return root
}
