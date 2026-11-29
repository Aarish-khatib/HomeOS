//go:build linux

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"filippo.io/age"
	"golang.org/x/sys/unix"
	"homeos/internal/appbackup"
	"homeos/internal/config"
	"homeos/internal/manifest"
)

const (
	maxDatabaseBackupManifestBytes = 16 << 10
	maxDatabaseBackupCipherBytes   = 4 << 30
	maxDatabaseBackupPlainBytes    = 4 << 30
	databaseBackupPayloadName      = "metadata.db.age"
	databaseBackupDomain           = "HomeOS-Database-Backup-v1\n"
)

var databaseBackupName = regexp.MustCompile(`^homeos-db-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{16}$`)

type databaseBackupManifest struct {
	Version      int    `json:"version"`
	CreatedAt    string `json:"createdAt"`
	Payload      string `json:"payload"`
	CipherBytes  int64  `json:"cipherBytes"`
	CipherSHA256 string `json:"cipherSha256"`
}

type databaseBackupSignature struct {
	KeyID     string `json:"keyId"`
	Signature string `json:"signature"`
}

func createEncryptedDatabaseBackup(ctx context.Context, databasePath, outputRoot, recipientFile, signingKeyPath string) (publishedPath string, returnErr error) {
	if os.Geteuid() != 0 {
		return "", errors.New("encrypted database backup creation requires root")
	}
	for name, path := range map[string]string{"database": databasePath, "output root": outputRoot} {
		if err := validateAbsolutePath(name, path); err != nil {
			return "", err
		}
	}
	recipients, err := appbackup.LoadAgeRecipients(recipientFile)
	if err != nil {
		return "", errors.New("database backup recipient file is unavailable or invalid")
	}
	signingKey, err := appbackup.LoadSigningPrivateKey(signingKeyPath)
	if err != nil {
		return "", errors.New("database backup signing key is unavailable or invalid")
	}
	rootFD, err := appbackup.OpenProtectedDirectory(outputRoot)
	if err != nil {
		return "", errors.New("database backup output root is unavailable or unprotected")
	}
	defer unix.Close(rootFD)
	if err := requirePrivateRootDirectory(rootFD); err != nil {
		return "", fmt.Errorf("database backup output root: %w", err)
	}
	stagePath, err := os.MkdirTemp(outputRoot, ".homeos-db-backup-")
	if err != nil {
		return "", fmt.Errorf("create private database backup staging directory: %w", err)
	}
	defer func() {
		if cleanupErr := os.RemoveAll(stagePath); cleanupErr != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("remove private database backup staging directory: %w", cleanupErr))
		}
	}()
	if err := os.Chmod(stagePath, 0o700); err != nil {
		return "", fmt.Errorf("protect database backup staging directory: %w", err)
	}
	stageFD, err := appbackup.OpenProtectedDirectory(stagePath)
	if err != nil {
		return "", errors.New("database backup staging directory is unavailable or unsafe")
	}
	defer unix.Close(stageFD)
	if err := requirePrivateRootDirectory(stageFD); err != nil {
		return "", err
	}
	plainPath, err := os.MkdirTemp("/run", "homeos-db-create-")
	if err != nil {
		return "", fmt.Errorf("create volatile plaintext snapshot directory: %w", err)
	}
	defer func() {
		if cleanupErr := os.RemoveAll(plainPath); cleanupErr != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("remove volatile plaintext database snapshot directory: %w", cleanupErr))
		}
	}()
	if err := os.Chmod(plainPath, 0o700); err != nil {
		return "", fmt.Errorf("protect volatile plaintext snapshot directory: %w", err)
	}
	plainDirFD, err := appbackup.OpenProtectedDirectory(plainPath)
	if err != nil {
		return "", errors.New("volatile plaintext snapshot directory is unavailable or unsafe")
	}
	defer unix.Close(plainDirFD)
	if err := requirePrivateRootDirectory(plainDirFD); err != nil {
		return "", err
	}
	var plainFilesystem unix.Statfs_t
	if err := unix.Fstatfs(plainDirFD, &plainFilesystem); err != nil || uint64(plainFilesystem.Type) != 0x01021994 {
		return "", errors.New("plaintext database snapshots require a volatile /run tmpfs")
	}
	snapshotPath := filepath.Join(plainPath, "snapshot.db")
	if err := backup(ctx, databasePath, snapshotPath); err != nil {
		return "", fmt.Errorf("create verified SQLite snapshot: %w", err)
	}
	snapshotFD, err := unix.Openat(plainDirFD, "snapshot.db", unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return "", errors.New("open private database snapshot")
	}
	var snapshotStat unix.Stat_t
	if err := unix.Fstat(snapshotFD, &snapshotStat); err != nil || snapshotStat.Mode&unix.S_IFMT != unix.S_IFREG || snapshotStat.Uid != 0 || snapshotStat.Mode&0o7777 != 0o600 || snapshotStat.Size < 1 || snapshotStat.Size > maxDatabaseBackupPlainBytes {
		_ = unix.Close(snapshotFD)
		return "", errors.New("database snapshot is not a bounded private root-owned file")
	}
	cipherFD, err := unix.Openat(stageFD, databaseBackupPayloadName, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		_ = unix.Close(snapshotFD)
		return "", fmt.Errorf("create encrypted database payload: %w", err)
	}
	if err := unix.Fchmod(cipherFD, 0o600); err != nil {
		_ = unix.Close(cipherFD)
		_ = unix.Close(snapshotFD)
		_ = unix.Unlinkat(stageFD, databaseBackupPayloadName, 0)
		return "", fmt.Errorf("protect encrypted database payload: %w", err)
	}
	cipherFile := os.NewFile(uintptr(cipherFD), databaseBackupPayloadName)
	hasher := sha256.New()
	limited := &sizeLimitWriter{writer: io.MultiWriter(cipherFile, hasher), limit: maxDatabaseBackupCipherBytes}
	snapshotFile := os.NewFile(uintptr(snapshotFD), "snapshot.db")
	encrypted, encryptErr := age.Encrypt(limited, recipients...)
	if encryptErr == nil {
		var copied int64
		copied, encryptErr = io.Copy(encrypted, io.LimitReader(snapshotFile, snapshotStat.Size))
		if encryptErr == nil && copied != snapshotStat.Size {
			encryptErr = errors.New("database snapshot changed size while being encrypted")
		}
	}
	var snapshotAfter unix.Stat_t
	snapshotStatErr := unix.Fstat(snapshotFD, &snapshotAfter)
	if snapshotStatErr == nil && !sameDatabaseFile(&snapshotStat, &snapshotAfter) {
		snapshotStatErr = errors.New("database snapshot changed while being encrypted")
	}
	snapshotCloseErr := snapshotFile.Close()
	closeAgeErr := closeEncryptedWriter(encrypted)
	var cipherStat unix.Stat_t
	statErr := unix.Fstat(cipherFD, &cipherStat)
	syncErr := cipherFile.Sync()
	closeCipherErr := cipherFile.Close()
	if err := errors.Join(encryptErr, snapshotStatErr, snapshotCloseErr, closeAgeErr, statErr, syncErr, closeCipherErr); err != nil {
		_ = unix.Unlinkat(stageFD, databaseBackupPayloadName, 0)
		return "", fmt.Errorf("encrypt database snapshot: %w", err)
	}
	if cipherStat.Mode&unix.S_IFMT != unix.S_IFREG || cipherStat.Uid != 0 || cipherStat.Mode&0o7777 != 0o600 || cipherStat.Nlink != 1 || cipherStat.Size < 1 || cipherStat.Size > maxDatabaseBackupCipherBytes {
		return "", errors.New("encrypted database payload failed its private size check")
	}
	if err := os.Remove(snapshotPath); err != nil {
		return "", fmt.Errorf("remove plaintext database snapshot: %w", err)
	}
	if err := unix.Fsync(plainDirFD); err != nil {
		return "", fmt.Errorf("sync volatile snapshot directory after plaintext removal: %w", err)
	}
	manifestValue := databaseBackupManifest{Version: 1, CreatedAt: time.Now().UTC().Format(time.RFC3339Nano), Payload: databaseBackupPayloadName,
		CipherBytes: cipherStat.Size, CipherSHA256: hex.EncodeToString(hasher.Sum(nil))}
	manifestBytes, err := json.Marshal(manifestValue)
	if err != nil || len(manifestBytes) > maxDatabaseBackupManifestBytes {
		return "", errors.New("database backup manifest is invalid")
	}
	signature := databaseBackupSignature{KeyID: appbackup.SigningKeyID(signingKey.Public().(ed25519.PublicKey)),
		Signature: encodeDatabaseBackupSignature(signingKey, manifestBytes)}
	signatureBytes, err := json.Marshal(signature)
	if err != nil {
		return "", errors.New("database backup signature is invalid")
	}
	if err := writeDatabaseBackupFile(stageFD, "manifest.json", manifestBytes); err != nil {
		return "", fmt.Errorf("write database backup manifest: %w", err)
	}
	if err := writeDatabaseBackupFile(stageFD, "backup.sig", signatureBytes); err != nil {
		return "", fmt.Errorf("write database backup signature: %w", err)
	}
	if err := unix.Fsync(stageFD); err != nil {
		return "", fmt.Errorf("sync database backup bundle: %w", err)
	}
	if err := unix.Fsync(rootFD); err != nil {
		return "", fmt.Errorf("sync backup root before publication: %w", err)
	}
	leaf := "homeos-db-" + time.Now().UTC().Format("20060102T150405Z") + "-"
	token, err := randomDatabaseBackupToken()
	if err != nil {
		return "", err
	}
	leaf += token
	if err := unix.Renameat2(rootFD, filepath.Base(stagePath), rootFD, leaf, unix.RENAME_NOREPLACE); err != nil {
		return "", fmt.Errorf("publish database backup without replacement: %w", err)
	}
	if err := unix.Fsync(rootFD); err != nil {
		return filepath.Join(outputRoot, leaf), fmt.Errorf("database backup published at %s but output directory sync failed: %w", filepath.Join(outputRoot, leaf), err)
	}
	return filepath.Join(outputRoot, leaf), nil
}

func verifyEncryptedDatabaseBackup(ctx context.Context, bundlePath, identityPath, trustDirectory string, stageFD int) (databaseBackupManifest, error) {
	if os.Geteuid() != 0 {
		return databaseBackupManifest{}, errors.New("database backup verification requires root")
	}
	if err := validateAbsolutePath("backup bundle", bundlePath); err != nil {
		return databaseBackupManifest{}, err
	}
	if !databaseBackupName.MatchString(filepath.Base(bundlePath)) {
		return databaseBackupManifest{}, errors.New("database backup directory name is invalid")
	}
	bundleFD, err := appbackup.OpenProtectedDirectory(bundlePath)
	if err != nil {
		return databaseBackupManifest{}, errors.New("database backup directory is unavailable or unprotected")
	}
	defer unix.Close(bundleFD)
	if err := requirePrivateRootDirectory(bundleFD); err != nil {
		return databaseBackupManifest{}, err
	}
	if err := requireDatabaseBackupMembers(bundleFD); err != nil {
		return databaseBackupManifest{}, err
	}
	manifestBytes, err := readDatabaseBackupFile(bundleFD, "manifest.json", maxDatabaseBackupManifestBytes)
	if err != nil || len(manifestBytes) == 0 || manifest.ValidateJSON(manifestBytes) != nil {
		return databaseBackupManifest{}, errors.New("database backup manifest is missing or invalid")
	}
	decoder := json.NewDecoder(strings.NewReader(string(manifestBytes)))
	decoder.DisallowUnknownFields()
	var record databaseBackupManifest
	if err := decoder.Decode(&record); err != nil || decoder.Decode(new(any)) != io.EOF || record.Version != 1 || record.Payload != databaseBackupPayloadName || record.CipherBytes < 1 || record.CipherBytes > maxDatabaseBackupCipherBytes || !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(record.CipherSHA256) {
		return databaseBackupManifest{}, errors.New("database backup manifest fields are invalid")
	}
	createdAt, err := time.Parse(time.RFC3339Nano, record.CreatedAt)
	if err != nil || createdAt.Location() != time.UTC || !strings.HasSuffix(record.CreatedAt, "Z") || createdAt.IsZero() {
		return databaseBackupManifest{}, errors.New("database backup timestamp is invalid")
	}
	signatureBytes, err := readDatabaseBackupFile(bundleFD, "backup.sig", 4096)
	if err != nil {
		return databaseBackupManifest{}, errors.New("database backup signature is missing or unreadable")
	}
	if err := verifyDatabaseBackupSignature(manifestBytes, signatureBytes, trustDirectory); err != nil {
		return databaseBackupManifest{}, err
	}
	identities, err := appbackup.LoadAgeIdentities(identityPath)
	if err != nil {
		return databaseBackupManifest{}, errors.New("database backup identity is unavailable or invalid")
	}
	cipherFD, err := openDatabaseBackupFile(bundleFD, databaseBackupPayloadName, maxDatabaseBackupCipherBytes)
	if err != nil {
		return databaseBackupManifest{}, errors.New("encrypted database payload is missing or unsafe")
	}
	cipherFile := os.NewFile(uintptr(cipherFD), databaseBackupPayloadName)
	defer cipherFile.Close()
	var before unix.Stat_t
	if err := unix.Fstat(cipherFD, &before); err != nil || before.Size != record.CipherBytes {
		return databaseBackupManifest{}, errors.New("encrypted database payload size does not match its manifest")
	}
	hasher := sha256.New()
	if _, err := io.CopyN(hasher, cipherFile, record.CipherBytes); err != nil || hex.EncodeToString(hasher.Sum(nil)) != record.CipherSHA256 {
		return databaseBackupManifest{}, errors.New("encrypted database payload digest does not match its signed manifest")
	}
	var afterHash unix.Stat_t
	if err := unix.Fstat(cipherFD, &afterHash); err != nil || !sameDatabaseFile(&before, &afterHash) {
		return databaseBackupManifest{}, errors.New("encrypted database payload changed during verification")
	}
	if _, err := cipherFile.Seek(0, io.SeekStart); err != nil {
		return databaseBackupManifest{}, errors.New("rewind encrypted database payload")
	}
	plainFD, err := unix.Openat(stageFD, "snapshot.db", unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return databaseBackupManifest{}, fmt.Errorf("create private database verification snapshot: %w", err)
	}
	plainFile := os.NewFile(uintptr(plainFD), "snapshot.db")
	if err := unix.Fchmod(plainFD, 0o600); err != nil {
		_ = plainFile.Close()
		_ = unix.Unlinkat(stageFD, "snapshot.db", 0)
		return databaseBackupManifest{}, errors.New("protect temporary database snapshot")
	}
	reader, err := age.Decrypt(cipherFile, identities...)
	if err == nil {
		_, err = io.Copy(&sizeLimitWriter{writer: plainFile, limit: maxDatabaseBackupPlainBytes}, reader)
	}
	closePlainErr := plainFile.Sync()
	closeFileErr := plainFile.Close()
	if err != nil || closePlainErr != nil || closeFileErr != nil {
		_ = unix.Unlinkat(stageFD, "snapshot.db", 0)
		return databaseBackupManifest{}, errors.Join(errors.New("decrypt database backup"), err, closePlainErr, closeFileErr)
	}
	if err := verifyDatabase(ctx, stageFD); err != nil {
		_ = unix.Unlinkat(stageFD, "snapshot.db", 0)
		return databaseBackupManifest{}, fmt.Errorf("restored database integrity check failed: %w", err)
	}
	var plainStat unix.Stat_t
	plainFD, err = unix.Openat(stageFD, "snapshot.db", unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return databaseBackupManifest{}, errors.New("reopen verified database snapshot")
	}
	statErr := unix.Fstat(plainFD, &plainStat)
	closeErr := unix.Close(plainFD)
	if statErr != nil || closeErr != nil || plainStat.Mode&unix.S_IFMT != unix.S_IFREG || plainStat.Uid != 0 || plainStat.Mode&0o7777 != 0o600 || plainStat.Size < 1 || plainStat.Size > maxDatabaseBackupPlainBytes {
		return databaseBackupManifest{}, errors.New("verified database snapshot failed its private-file check")
	}
	return record, nil
}

func restoreEncryptedDatabaseBackup(ctx context.Context, bundlePath, identityPath, trustDirectory, outputPath string) (returnErr error) {
	if err := validateAbsolutePath("backup bundle", bundlePath); err != nil {
		return err
	}
	if err := validateAbsolutePath("restore output", outputPath); err != nil {
		return err
	}
	if outputPath == bundlePath || strings.HasPrefix(outputPath, bundlePath+string(os.PathSeparator)) {
		return errors.New("database restore output cannot be inside the source backup bundle")
	}
	if outputPath == filepath.Join(config.DefaultStateDir, "homeos.db") {
		return errors.New("database backup restore cannot write directly to the live HomeOS database")
	}
	parentPath, outputName := filepath.Dir(outputPath), filepath.Base(outputPath)
	if outputName == "." || outputName == ".." || strings.ContainsAny(outputName, `/\\`) {
		return errors.New("database restore output filename is invalid")
	}
	parentFD, err := appbackup.OpenProtectedDirectory(parentPath)
	if err != nil {
		return errors.New("database restore output parent is unavailable or unprotected")
	}
	defer unix.Close(parentFD)
	if err := ensureAbsentAt(parentFD, outputName); err != nil {
		return err
	}
	tempName, tempFD, err := createTemporaryDirectory(parentFD)
	if err != nil {
		return fmt.Errorf("create database restore staging directory: %w", err)
	}
	defer func() {
		if cleanupErr := cleanupDatabaseBackupStage(parentFD, tempName, &tempFD); cleanupErr != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("clean database restore staging directory: %w", cleanupErr))
		}
	}()
	if _, err := verifyEncryptedDatabaseBackup(ctx, bundlePath, identityPath, trustDirectory, tempFD); err != nil {
		return err
	}
	if err := unix.Renameat2(tempFD, "snapshot.db", parentFD, outputName, unix.RENAME_NOREPLACE); err != nil {
		return fmt.Errorf("publish verified database restore without replacing an existing file: %w", err)
	}
	if err := unix.Fsync(tempFD); err != nil {
		return fmt.Errorf("restore was published at %s but staging sync failed: %w", outputPath, err)
	}
	if err := unix.Fsync(parentFD); err != nil {
		return fmt.Errorf("restore was published at %s but destination sync failed: %w", outputPath, err)
	}
	return nil
}

func verifyEncryptedDatabaseBackupToTemp(ctx context.Context, bundlePath, identityPath, trustDirectory string) (returnErr error) {
	directory, err := os.MkdirTemp("/run", "homeos-db-verify-")
	if err != nil {
		return fmt.Errorf("create private verification directory: %w", err)
	}
	defer func() {
		if cleanupErr := os.RemoveAll(directory); cleanupErr != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("remove private database verification directory: %w", cleanupErr))
		}
	}()
	if err := os.Chmod(directory, 0o700); err != nil {
		return fmt.Errorf("protect verification directory: %w", err)
	}
	fd, err := appbackup.OpenProtectedDirectory(directory)
	if err != nil {
		return errors.New("verification directory is unavailable or unsafe")
	}
	defer unix.Close(fd)
	_, err = verifyEncryptedDatabaseBackup(ctx, bundlePath, identityPath, trustDirectory, fd)
	if err != nil {
		return err
	}
	return nil
}

func requirePrivateRootDirectory(fd int) error {
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil || stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Uid != 0 || stat.Mode&0o7777 != 0o700 {
		return errors.New("directory must be root-owned mode 0700")
	}
	return nil
}

func requireDatabaseBackupMembers(fd int) error {
	duplicate, err := unix.Dup(fd)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(duplicate), "database-backup-bundle")
	entries, readErr := file.ReadDir(4)
	closeErr := file.Close()
	if readErr != nil || closeErr != nil || len(entries) != 3 {
		return errors.New("database backup bundle must contain exactly three files")
	}
	seen := map[string]bool{}
	for _, entry := range entries {
		name := entry.Name()
		if name != "manifest.json" && name != "backup.sig" && name != databaseBackupPayloadName {
			return errors.New("database backup bundle contains an unexpected entry")
		}
		seen[name] = true
	}
	if !seen["manifest.json"] || !seen["backup.sig"] || !seen[databaseBackupPayloadName] {
		return errors.New("database backup bundle is incomplete")
	}
	return nil
}

func readDatabaseBackupFile(directoryFD int, name string, limit int64) ([]byte, error) {
	fd, err := openDatabaseBackupFile(directoryFD, name, limit)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), name)
	defer file.Close()
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(data)) != stat.Size || int64(len(data)) > limit {
		return nil, errors.New("database backup file has an invalid size")
	}
	var after unix.Stat_t
	if err := unix.Fstat(fd, &after); err != nil || !sameDatabaseFile(&stat, &after) {
		return nil, errors.New("database backup file changed while being read")
	}
	return data, nil
}

func openDatabaseBackupFile(directoryFD int, name string, limit int64) (int, error) {
	fd, err := unix.Openat(directoryFD, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return -1, err
	}
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Uid != 0 || stat.Mode&0o7777 != 0o600 || stat.Nlink != 1 || stat.Size < 1 || stat.Size > limit {
		_ = unix.Close(fd)
		return -1, errors.New("database backup file is not a bounded root-owned mode-0600 regular file")
	}
	return fd, nil
}

func writeDatabaseBackupFile(directoryFD int, name string, data []byte) error {
	fd, err := unix.Openat(directoryFD, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	if err := unix.Fchmod(fd, 0o600); err != nil {
		_ = unix.Close(fd)
		_ = unix.Unlinkat(directoryFD, name, 0)
		return err
	}
	file := os.NewFile(uintptr(fd), name)
	_, writeErr := file.Write(data)
	syncErr := file.Sync()
	closeErr := file.Close()
	return errors.Join(writeErr, syncErr, closeErr)
}

func encodeDatabaseBackupSignature(key ed25519.PrivateKey, manifestBytes []byte) string {
	return base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, append([]byte(databaseBackupDomain), manifestBytes...)))
}

func verifyDatabaseBackupSignature(manifestBytes, signatureBytes []byte, trustDirectory string) error {
	if manifest.ValidateJSON(signatureBytes) != nil {
		return errors.New("database backup signature envelope is invalid")
	}
	decoder := json.NewDecoder(strings.NewReader(string(signatureBytes)))
	decoder.DisallowUnknownFields()
	var envelope databaseBackupSignature
	if err := decoder.Decode(&envelope); err != nil || decoder.Decode(new(any)) != io.EOF || !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(envelope.KeyID) {
		return errors.New("database backup signature envelope is malformed")
	}
	trusted, err := appbackup.LoadTrustedSigningKeys(trustDirectory)
	if err != nil {
		return errors.New("database backup trust directory is unavailable or invalid")
	}
	key, ok := trusted[envelope.KeyID]
	if !ok {
		return errors.New("database backup was signed by an untrusted key")
	}
	signature, err := base64.RawURLEncoding.Strict().DecodeString(envelope.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize || !ed25519.Verify(key, append([]byte(databaseBackupDomain), manifestBytes...), signature) {
		return errors.New("database backup creator signature is invalid")
	}
	return nil
}

func sameDatabaseFile(before, after *unix.Stat_t) bool {
	return before.Dev == after.Dev && before.Ino == after.Ino && before.Mode == after.Mode && before.Uid == after.Uid && before.Gid == after.Gid && before.Nlink == after.Nlink && before.Size == after.Size && before.Mtim == after.Mtim && before.Ctim == after.Ctim
}

type sizeLimitWriter struct {
	writer io.Writer
	limit  int64
	used   int64
}

func (w *sizeLimitWriter) Write(data []byte) (int, error) {
	if int64(len(data)) > w.limit-w.used {
		return 0, errors.New("database backup exceeds its size limit")
	}
	n, err := w.writer.Write(data)
	w.used += int64(n)
	return n, err
}

func closeEncryptedWriter(writer io.WriteCloser) error {
	if writer == nil {
		return nil
	}
	return writer.Close()
}

func randomDatabaseBackupToken() (string, error) {
	var token [8]byte
	if _, err := rand.Read(token[:]); err != nil {
		return "", fmt.Errorf("generate database backup name: %w", err)
	}
	return hex.EncodeToString(token[:]), nil
}

func cleanupDatabaseBackupStage(parentFD int, name string, directoryFD *int) error {
	var cleanupErr error
	if *directoryFD >= 0 {
		if err := unix.Unlinkat(*directoryFD, "snapshot.db", 0); err != nil && !errors.Is(err, unix.ENOENT) {
			cleanupErr = errors.Join(cleanupErr, err)
		}
		if err := unix.Close(*directoryFD); err != nil {
			cleanupErr = errors.Join(cleanupErr, err)
		}
		*directoryFD = -1
	}
	if err := unix.Unlinkat(parentFD, name, unix.AT_REMOVEDIR); err != nil && !errors.Is(err, unix.ENOENT) {
		cleanupErr = errors.Join(cleanupErr, err)
	} else if err == nil {
		cleanupErr = errors.Join(cleanupErr, unix.Fsync(parentFD))
	}
	return cleanupErr
}
