//go:build linux

package appbackup

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"filippo.io/age"
	"golang.org/x/sys/unix"
)

const maxAgeKeyFileBytes = 1 << 20

func parseRecipients(lines []string) ([]age.Recipient, error) {
	recipients := make([]age.Recipient, 0, len(lines))
	seen := make(map[string]bool, len(lines))
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if seen[line] {
			continue
		}
		recipient, err := age.ParseX25519Recipient(line)
		if err != nil {
			return nil, errors.New("recipient file contains an invalid age X25519 recipient")
		}
		seen[line] = true
		recipients = append(recipients, recipient)
	}
	if len(recipients) == 0 {
		return nil, errors.New("at least one age X25519 recipient is required")
	}
	return recipients, nil
}

func loadRecipientsFile(path string) ([]age.Recipient, error) {
	data, err := readProtectedKeyFile(path, 0o022)
	if err != nil {
		return nil, fmt.Errorf("read protected backup recipient file: %w", err)
	}
	if len(data) == 0 || len(data) > maxAgeKeyFileBytes {
		return nil, errors.New("backup recipient file is empty or too large")
	}
	return parseRecipients(strings.Split(string(data), "\n"))
}

// LoadAgeRecipients reads a protected root-managed age recipient file.
func LoadAgeRecipients(path string) ([]age.Recipient, error) {
	return loadRecipientsFile(path)
}

// LoadRecipientStrings reads and validates a protected age recipient file.
func LoadRecipientStrings(path string) ([]string, error) {
	data, err := readProtectedKeyFile(path, 0o022)
	if err != nil {
		return nil, fmt.Errorf("read protected backup recipient file: %w", err)
	}
	if len(data) == 0 || len(data) > maxAgeKeyFileBytes {
		return nil, errors.New("backup recipient file is empty or too large")
	}
	lines := strings.Split(string(data), "\n")
	if _, err := parseRecipients(lines); err != nil {
		return nil, err
	}
	return lines, nil
}

func loadIdentitiesFile(path string) ([]age.Identity, error) {
	data, err := readProtectedKeyFile(path, 0o077)
	if err != nil {
		return nil, fmt.Errorf("read protected backup identity file: %w", err)
	}
	if len(data) == 0 || len(data) > maxAgeKeyFileBytes {
		return nil, errors.New("backup identity file is empty or too large")
	}
	identities, err := age.ParseIdentities(strings.NewReader(string(data)))
	if err != nil || len(identities) == 0 {
		return nil, errors.New("backup identity file contains no valid age identities")
	}
	return identities, nil
}

// LoadAgeIdentities reads a protected age identity file for offline restore.
func LoadAgeIdentities(path string) ([]age.Identity, error) {
	return loadIdentitiesFile(path)
}

// ValidateEncryptedDatabaseBackupTargets checks every key and filesystem
// boundary before a caller pauses HomeOS services for scheduled creation.
func ValidateEncryptedDatabaseBackupTargets(outputRoot, recipientPath string) error {
	if unix.Geteuid() != 0 {
		return errors.New("encrypted database backup preflight requires root")
	}
	if err := validateAbsolutePath(outputRoot); err != nil {
		return errors.New("database backup output root path is invalid")
	}
	if _, err := loadRecipientsFile(recipientPath); err != nil {
		return errors.New("database backup recipient file is unavailable or invalid")
	}
	if _, err := LoadSigningPrivateKey(DefaultSigningKeyPath); err != nil {
		return errors.New("database backup signing key is unavailable or invalid")
	}
	rootFD, err := OpenProtectedDirectory(outputRoot)
	if err != nil {
		return errors.New("database backup output root is unavailable or unprotected")
	}
	defer unix.Close(rootFD)
	var rootStat unix.Stat_t
	if err := unix.Fstat(rootFD, &rootStat); err != nil || rootStat.Mode&unix.S_IFMT != unix.S_IFDIR || rootStat.Uid != 0 || rootStat.Mode&0o7777 != 0o700 {
		return errors.New("database backup output root must be root-owned mode 0700")
	}
	runFD, err := OpenProtectedDirectory("/run")
	if err != nil {
		return errors.New("volatile /run directory is unavailable or unprotected")
	}
	defer unix.Close(runFD)
	var filesystem unix.Statfs_t
	if err := unix.Fstatfs(runFD, &filesystem); err != nil || uint64(filesystem.Type) != 0x01021994 {
		return errors.New("encrypted metadata backups require /run to be volatile tmpfs")
	}
	return nil
}

// ValidateIdentityFile checks that a protected identity file can be parsed.
func ValidateIdentityFile(path string) error {
	_, err := loadIdentitiesFile(path)
	return err
}

func readProtectedKeyFile(path string, forbiddenMode uint32) ([]byte, error) {
	if err := validateAbsolutePath(path); err != nil {
		return nil, errors.New("backup key path must be absolute and normalized")
	}
	directoryFD, err := OpenProtectedDirectory(filepath.Dir(path))
	if err != nil {
		return nil, errors.New("backup key parent must be protected and contain no symlinks")
	}
	defer unix.Close(directoryFD)
	fd, err := unix.Openat(directoryFD, filepath.Base(path), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Uid != 0 || stat.Mode&forbiddenMode != 0 || stat.Nlink != 1 || stat.Size < 0 || stat.Size > maxAgeKeyFileBytes {
		return nil, errors.New("backup key must be a bounded root-owned regular file with protected permissions")
	}
	data := make([]byte, int(stat.Size))
	if _, err := io.ReadFull(unixFileReader{fd: fd}, data); err != nil {
		return nil, err
	}
	var after unix.Stat_t
	if err := unix.Fstat(fd, &after); err != nil || !sameObjectStat(&stat, &after) {
		return nil, errors.New("backup key file changed while being read")
	}
	return data, nil
}

func encryptFileAt(directoryFD int, name string, recipients []age.Recipient, limit int64, write func(io.Writer) error) (int64, string, error) {
	return encryptFileAtWithOperations(directoryFD, name, recipients, limit, write, encryptedFileOperations{})
}

// encryptedFileOperations exposes only low-level failure boundaries to
// package-local tests. Production callers use the Linux defaults.
type encryptedFileOperations struct {
	fileWriter    func(*os.File) io.Writer
	syncFile      func(*os.File) error
	syncDirectory func(int) error
	unlinkAt      func(int, string, int) error
}

func (operations encryptedFileOperations) withDefaults() encryptedFileOperations {
	if operations.fileWriter == nil {
		operations.fileWriter = func(file *os.File) io.Writer { return file }
	}
	if operations.syncFile == nil {
		operations.syncFile = (*os.File).Sync
	}
	if operations.syncDirectory == nil {
		operations.syncDirectory = unix.Fsync
	}
	if operations.unlinkAt == nil {
		operations.unlinkAt = unix.Unlinkat
	}
	return operations
}

func encryptFileAtWithOperations(directoryFD int, name string, recipients []age.Recipient, limit int64, write func(io.Writer) error, injected encryptedFileOperations) (int64, string, error) {
	operations := injected.withDefaults()
	if len(recipients) == 0 || limit < 1 {
		return 0, "", errors.New("encrypted backup output requires recipients and a positive size limit")
	}
	fd, err := unix.Openat(directoryFD, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return 0, "", fmt.Errorf("create encrypted backup file: %w", err)
	}
	file := os.NewFile(uintptr(fd), name)
	hasher := sha256.New()
	bounded := &boundedHashWriter{writer: io.MultiWriter(operations.fileWriter(file), hasher), remaining: limit}
	encrypted, err := age.Encrypt(bounded, recipients...)
	if err == nil {
		err = write(encrypted)
	}
	closeAgeErr := encryptedClose(encrypted)
	var stat unix.Stat_t
	statErr := unix.Fstat(fd, &stat)
	syncErr := operations.syncFile(file)
	closeErr := file.Close()
	if err != nil || closeAgeErr != nil || statErr != nil || syncErr != nil || closeErr != nil {
		_ = operations.unlinkAt(directoryFD, name, 0)
		_ = operations.syncDirectory(directoryFD)
		return 0, "", errors.Join(errors.New("encrypt backup file"), err, closeAgeErr, statErr, syncErr, closeErr)
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Uid != 0 || stat.Mode&0o7777 != 0o600 || stat.Nlink != 1 || stat.Size < 1 || stat.Size > limit {
		_ = operations.unlinkAt(directoryFD, name, 0)
		_ = operations.syncDirectory(directoryFD)
		return 0, "", errors.New("encrypted backup file failed its private bounded-file check")
	}
	if err := operations.syncDirectory(directoryFD); err != nil {
		_ = operations.unlinkAt(directoryFD, name, 0)
		_ = operations.syncDirectory(directoryFD)
		return 0, "", fmt.Errorf("sync encrypted backup file directory: %w", err)
	}
	return stat.Size, hex.EncodeToString(hasher.Sum(nil)), nil
}

func encryptedClose(writer io.WriteCloser) error {
	if writer == nil {
		return nil
	}
	return writer.Close()
}

type boundedHashWriter struct {
	writer    io.Writer
	remaining int64
}

func (w *boundedHashWriter) Write(data []byte) (int, error) {
	if int64(len(data)) > w.remaining {
		return 0, errors.New("encrypted backup file exceeds its size limit")
	}
	n, err := w.writer.Write(data)
	w.remaining -= int64(n)
	return n, err
}

func encryptBytesAt(directoryFD int, name string, recipients []age.Recipient, data []byte, limit int64) (int64, string, error) {
	return encryptFileAt(directoryFD, name, recipients, limit, func(writer io.Writer) error {
		_, err := writer.Write(data)
		return err
	})
}
