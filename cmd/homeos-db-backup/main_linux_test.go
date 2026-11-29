//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"

	"filippo.io/age"
	"golang.org/x/sys/unix"
	"homeos/internal/appbackup"
	"homeos/internal/config"

	_ "modernc.org/sqlite"
)

func TestEncryptedDatabaseBackupVerifiesAndRestoresOnlyToNewPath(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("encrypted HomeOS database fixtures require root-owned key files")
	}
	root, err := os.MkdirTemp("/root", "homeos-db-backup-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(root)
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	keys := filepath.Join(root, "keys")
	trust := filepath.Join(root, "trust")
	output := filepath.Join(root, "backups")
	sourceDir := filepath.Join(root, "source")
	for _, path := range []string{keys, trust, output, sourceDir} {
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	recipientFile, identityFile, signingKey, trustDirectory := databaseBackupKeys(t, keys, trust)
	databasePath := filepath.Join(sourceDir, "homeos.db")
	database, err := sql.Open("sqlite", databasePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec(`PRAGMA journal_mode=WAL; CREATE TABLE fixture(value TEXT); INSERT INTO fixture(value) VALUES ('committed-row');`); err != nil {
		database.Close()
		t.Fatal(err)
	}
	var journalMode string
	if err := database.QueryRow("PRAGMA journal_mode").Scan(&journalMode); err != nil || journalMode != "wal" {
		database.Close()
		t.Fatalf("fixture journal mode = %q, err = %v", journalMode, err)
	}
	walFound := false
	for _, suffix := range []string{"-wal", "-shm"} {
		if err := os.Chmod(databasePath+suffix, 0o640); err != nil && !os.IsNotExist(err) {
			database.Close()
			t.Fatalf("set SQLite %s permissions: %v", suffix, err)
		}
		if suffix == "-wal" {
			if _, err := os.Stat(databasePath + suffix); err == nil {
				walFound = true
			}
		}
	}
	if !walFound {
		database.Close()
		t.Fatal("WAL fixture did not leave a WAL sidecar present")
	}
	if err := os.Chmod(databasePath, 0o640); err != nil {
		database.Close()
		t.Fatal(err)
	}
	if err := os.Chmod(sourceDir, 0o750|os.ModeSetgid); err != nil {
		database.Close()
		t.Fatal(err)
	}
	if info, err := os.Stat(sourceDir); err != nil || uint32(info.Mode().Perm()) != 0o750 || !info.Mode().IsDir() || info.Mode()&os.ModeSetgid == 0 {
		database.Close()
		t.Fatalf("source directory mode after setup = %v, err = %v", info.Mode(), err)
	}
	bundle, err := createEncryptedDatabaseBackup(context.Background(), databasePath, output, recipientFile, signingKey)
	if err != nil {
		database.Close()
		t.Fatalf("create encrypted database backup: %v", err)
	}
	if !databaseBackupName.MatchString(filepath.Base(bundle)) {
		t.Fatalf("unexpected bundle path %q", bundle)
	}
	entries, err := os.ReadDir(bundle)
	if err != nil || len(entries) != 3 {
		t.Fatalf("bundle contents = %v, err = %v", entries, err)
	}
	if _, err := os.Stat(filepath.Join(bundle, "snapshot.db")); !os.IsNotExist(err) {
		t.Fatalf("plaintext snapshot remains in bundle: %v", err)
	}
	if err := verifyEncryptedDatabaseBackupToTemp(context.Background(), bundle, identityFile, trustDirectory); err != nil {
		database.Close()
		t.Fatalf("verify encrypted database backup: %v", err)
	}

	wrongIdentity := filepath.Join(keys, "wrong-identity.txt")
	wrong, err := age.GenerateX25519Identity()
	if err != nil {
		database.Close()
		t.Fatal(err)
	}
	if err := os.WriteFile(wrongIdentity, []byte(wrong.String()+"\n"), 0o600); err != nil {
		database.Close()
		t.Fatal(err)
	}
	if err := verifyEncryptedDatabaseBackupToTemp(context.Background(), bundle, wrongIdentity, trustDirectory); err == nil {
		database.Close()
		t.Fatal("backup verified with an unrelated age identity")
	}
	emptyTrust := filepath.Join(root, "empty-trust")
	if err := os.Mkdir(emptyTrust, 0o700); err != nil {
		database.Close()
		t.Fatal(err)
	}
	if err := verifyEncryptedDatabaseBackupToTemp(context.Background(), bundle, identityFile, emptyTrust); err == nil {
		database.Close()
		t.Fatal("backup verified without its creator key in the trust store")
	}
	extraPath := filepath.Join(bundle, "unexpected")
	if err := os.WriteFile(extraPath, []byte("extra"), 0o600); err != nil {
		database.Close()
		t.Fatal(err)
	}
	if err := verifyEncryptedDatabaseBackupToTemp(context.Background(), bundle, identityFile, trustDirectory); err == nil {
		database.Close()
		t.Fatal("bundle with an unlisted entry verified")
	}
	if err := os.Remove(extraPath); err != nil {
		database.Close()
		t.Fatal(err)
	}
	manifestPath := filepath.Join(bundle, "manifest.json")
	manifestBytes, err := os.ReadFile(manifestPath)
	if err != nil {
		database.Close()
		t.Fatal(err)
	}
	modifiedManifest := bytes.Replace(manifestBytes, []byte(`"version":1`), []byte(`"version":2`), 1)
	if bytes.Equal(modifiedManifest, manifestBytes) {
		database.Close()
		t.Fatal("database backup manifest did not contain the expected version")
	}
	if err := os.WriteFile(manifestPath, modifiedManifest, 0o600); err != nil {
		database.Close()
		t.Fatal(err)
	}
	if err := verifyEncryptedDatabaseBackupToTemp(context.Background(), bundle, identityFile, trustDirectory); err == nil {
		database.Close()
		t.Fatal("modified database backup manifest verified")
	}
	if err := os.WriteFile(manifestPath, manifestBytes, 0o600); err != nil {
		database.Close()
		t.Fatal(err)
	}

	restoreDir := filepath.Join(root, "restored")
	if err := os.Mkdir(restoreDir, 0o700); err != nil {
		database.Close()
		t.Fatal(err)
	}
	restoredPath := filepath.Join(restoreDir, "recovered.db")
	if err := restoreEncryptedDatabaseBackup(context.Background(), bundle, identityFile, trustDirectory, filepath.Join(bundle, "recovered.db")); err == nil {
		database.Close()
		t.Fatal("restore wrote a new member into its source bundle")
	}
	if err := restoreEncryptedDatabaseBackup(context.Background(), bundle, identityFile, trustDirectory, restoredPath); err != nil {
		database.Close()
		t.Fatalf("restore to staging path: %v", err)
	}
	if err := restoreEncryptedDatabaseBackup(context.Background(), bundle, identityFile, trustDirectory, restoredPath); err == nil {
		database.Close()
		t.Fatal("restore replaced an existing destination")
	}
	if err := restoreEncryptedDatabaseBackup(context.Background(), bundle, identityFile, trustDirectory, filepath.Join(config.DefaultStateDir, "homeos.db")); err == nil {
		database.Close()
		t.Fatal("restore accepted the live database path")
	}
	var restoredValue string
	restoredDB, err := sql.Open("sqlite", sqliteURI(restoredPath))
	if err != nil {
		database.Close()
		t.Fatal(err)
	}
	if err := restoredDB.QueryRow("SELECT value FROM fixture").Scan(&restoredValue); err != nil || restoredValue != "committed-row" {
		restoredDB.Close()
		database.Close()
		t.Fatalf("restored database value = %q, err = %v", restoredValue, err)
	}
	if err := restoredDB.Close(); err != nil {
		database.Close()
		t.Fatal(err)
	}
	info, err := os.Stat(restoredPath)
	if err != nil {
		database.Close()
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		database.Close()
		t.Fatalf("restored database mode = %v", info.Mode())
	}
	cipherPath := filepath.Join(bundle, databaseBackupPayloadName)
	ciphertext, err := os.ReadFile(cipherPath)
	if err != nil || len(ciphertext) < 1 {
		database.Close()
		t.Fatalf("read encrypted payload: bytes=%d err=%v", len(ciphertext), err)
	}
	ciphertext[len(ciphertext)-1] ^= 0x01
	if err := os.WriteFile(cipherPath, ciphertext, 0o600); err != nil {
		database.Close()
		t.Fatal(err)
	}
	if err := verifyEncryptedDatabaseBackupToTemp(context.Background(), bundle, identityFile, trustDirectory); err == nil {
		database.Close()
		t.Fatal("modified encrypted payload verified")
	}
	badRestore := filepath.Join(restoreDir, "tampered.db")
	if err := restoreEncryptedDatabaseBackup(context.Background(), bundle, identityFile, trustDirectory, badRestore); err == nil {
		database.Close()
		t.Fatal("tampered encrypted payload restored")
	}
	if _, err := os.Lstat(badRestore); !os.IsNotExist(err) {
		database.Close()
		t.Fatalf("failed restore left an output file: %v", err)
	}

	// Keep the source connection open through VACUUM INTO so WAL sidecars are
	// present and the read-only snapshot path exercises the approved boundary.
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
}

func databaseBackupKeys(t *testing.T, keyDirectory, trustDirectory string) (recipientFile, identityFile, signingKeyPath, trustedDirectory string) {
	t.Helper()
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	recipientFile = filepath.Join(keyDirectory, "recipients.txt")
	identityFile = filepath.Join(keyDirectory, "identity.txt")
	if err := os.WriteFile(recipientFile, []byte(identity.Recipient().String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(identityFile, []byte(identity.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signingKeyPath = filepath.Join(keyDirectory, "backup-signing.key")
	if err := os.WriteFile(signingKeyPath, privateKey, 0o600); err != nil {
		t.Fatal(err)
	}
	keyID := appbackup.SigningKeyID(publicKey)
	publicPath := filepath.Join(trustDirectory, keyID+".pub")
	if err := os.WriteFile(publicPath, []byte(base64.RawURLEncoding.EncodeToString(publicKey)+"\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	return recipientFile, identityFile, signingKeyPath, trustDirectory
}

func TestValidateSourceDatabaseRequiresExactDirectoryDatabaseAndSidecarModes(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("ownership and group permission fixtures require root")
	}
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o750|os.ModeSetgid); err != nil {
		t.Fatal(err)
	}
	databasePath := filepath.Join(directory, "homeos.db")
	if err := os.WriteFile(databasePath, []byte("fixture"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(databasePath, 0o640); err != nil {
		t.Fatal(err)
	}
	dirFile, directoryStat, err := openDirectory(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer dirFile.Close()
	readDatabaseStat := func() unix.Stat_t {
		t.Helper()
		fd, openErr := unix.Openat(int(dirFile.Fd()), "homeos.db", unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if openErr != nil {
			t.Fatal(openErr)
		}
		defer unix.Close(fd)
		var stat unix.Stat_t
		if statErr := unix.Fstat(fd, &stat); statErr != nil {
			t.Fatal(statErr)
		}
		return stat
	}
	if err := validateSourceDatabase(int(dirFile.Fd()), "homeos.db", directoryStat, readDatabaseStat()); err != nil {
		t.Fatalf("valid database boundary rejected: %v", err)
	}

	if err := os.Chmod(databasePath, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := validateSourceDatabase(int(dirFile.Fd()), "homeos.db", directoryStat, readDatabaseStat()); err == nil {
		t.Fatal("mode-0600 database was accepted")
	}
	if err := os.Chmod(databasePath, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(directory, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := unix.Fstat(int(dirFile.Fd()), &directoryStat); err != nil {
		t.Fatal(err)
	}
	if err := validateSourceDatabase(int(dirFile.Fd()), "homeos.db", directoryStat, readDatabaseStat()); err == nil {
		t.Fatal("directory without setgid mode was accepted")
	}
	if err := os.Chmod(directory, 0o750|os.ModeSetgid); err != nil {
		t.Fatal(err)
	}
	if err := unix.Fstat(int(dirFile.Fd()), &directoryStat); err != nil {
		t.Fatal(err)
	}
	sidecar := filepath.Join(directory, "homeos.db-shm")
	if err := os.WriteFile(sidecar, []byte("shm"), 0o660); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sidecar, 0o660); err != nil {
		t.Fatal(err)
	}
	if err := validateSourceDatabase(int(dirFile.Fd()), "homeos.db", directoryStat, readDatabaseStat()); err == nil {
		t.Fatal("group-writable SHM sidecar was accepted")
	}
}
