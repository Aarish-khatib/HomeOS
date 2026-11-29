//go:build linux

package appbackup

import (
	"archive/tar"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"

	"filippo.io/age"
	"golang.org/x/sys/unix"
)

// Verification reports the structure and contents checked without extracting
// or restoring any archive data.
type Verification struct {
	SchemaVersion        int
	AppID                string
	AppDigest            string
	BackupDigest         string
	CreatorAuthenticated bool
	SigningKeyID         string
	Volumes              int
	Entries              int
	DataBytes            int64
	ArchiveBytes         int64
}

// Verify checks a published legacy app backup. Signed schema-4 backups require
// VerifyWithTrustedKeys or VerifyWithIdentityAndTrust.
func Verify(directory string) (Verification, error) {
	return verifyDirectory(directory, nil, nil)
}

// VerifyWithIdentity validates an encrypted schema-version-3 backup using an
// offline age identity. Legacy plaintext formats remain verifiable by Verify.
func VerifyWithIdentity(directory, identityPath string) (Verification, error) {
	identities, err := loadIdentitiesFile(identityPath)
	if err != nil {
		return Verification{}, err
	}
	return verifyDirectory(directory, identities, nil)
}

// VerifyWithTrustedKeys validates an unencrypted backup and its creator signature.
func VerifyWithTrustedKeys(directory string, trusted map[string]ed25519.PublicKey) (Verification, error) {
	return verifyDirectory(directory, nil, trusted)
}

// VerifyWithIdentityAndTrust validates encrypted backup contents and signature.
func VerifyWithIdentityAndTrust(directory, identityPath, trustDirectory string) (Verification, error) {
	identities, err := loadIdentitiesFile(identityPath)
	if err != nil {
		return Verification{}, err
	}
	trusted, err := LoadTrustedSigningKeys(trustDirectory)
	if err != nil {
		return Verification{}, err
	}
	return verifyDirectory(directory, identities, trusted)
}

func VerifyWithIdentityAndTrustedKeys(directory, identityPath string, trusted map[string]ed25519.PublicKey) (Verification, error) {
	identities, err := loadIdentitiesFile(identityPath)
	if err != nil {
		return Verification{}, err
	}
	return verifyDirectory(directory, identities, trusted)
}

func verifyDirectory(directory string, identities []age.Identity, trusted map[string]ed25519.PublicKey) (Verification, error) {
	fd, err := OpenDirectory(directory)
	if err != nil {
		return Verification{}, fmt.Errorf("open backup directory without following symlinks: %w", err)
	}
	defer unix.Close(fd)
	result, _, archives, err := verifyBackupDirectoryFD(fd, identities, trusted)
	closeVerifiedArchives(archives)
	return result, err
}

type verifiedArchive struct {
	fd   int
	stat unix.Stat_t
}

func verifyBackupDirectoryFD(fd int, identities []age.Identity, trusted map[string]ed25519.PublicKey) (Verification, backupManifest, map[string]verifiedArchive, error) {
	var result Verification
	archives := make(map[string]verifiedArchive)
	fail := func(err error) (Verification, backupManifest, map[string]verifiedArchive, error) {
		closeVerifiedArchives(archives)
		return Verification{}, backupManifest{}, nil, err
	}

	manifestName := "backup.json"
	manifestLimit := MaxManifestBytes
	if encryptedEntryExists(fd, "backup.json.age") {
		manifestName = "backup.json.age"
		manifestLimit += 1 << 20
	}
	manifestFileBytes, err := readBoundedRegularFileAt(fd, manifestName, manifestLimit)
	if err != nil {
		return fail(fmt.Errorf("read backup manifest: %w", err))
	}
	manifestBytes := manifestFileBytes
	if manifestName == "backup.json.age" {
		if len(identities) == 0 {
			return fail(errors.New("encrypted backup verification requires an age identity"))
		}
		reader, decryptErr := age.Decrypt(bytes.NewReader(manifestFileBytes), identities...)
		if decryptErr != nil {
			return fail(errors.New("decrypt backup manifest with the supplied age identity"))
		}
		manifestBytes, err = io.ReadAll(io.LimitReader(reader, MaxManifestBytes+1))
		if err != nil || len(manifestBytes) > MaxManifestBytes {
			return fail(errors.New("decrypted backup manifest is invalid or exceeds its size limit"))
		}
		if _, err := io.Copy(io.Discard, reader); err != nil {
			return fail(errors.New("authenticate encrypted backup manifest"))
		}
	}
	var backup backupManifest
	decoder := json.NewDecoder(strings.NewReader(string(manifestBytes)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&backup); err != nil {
		return fail(fmt.Errorf("decode backup manifest: %w", err))
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return fail(errors.New("backup manifest contains trailing JSON data"))
	}
	if backup.SchemaVersion == 4 {
		keyID, err := verifyBackupSignature(fd, manifestBytes, trusted)
		if err != nil {
			return fail(err)
		}
		result.CreatorAuthenticated = true
		result.SigningKeyID = keyID
	} else if len(trusted) > 0 {
		result.CreatorAuthenticated = false
	}
	if err := validateBackupManifest(backup); err != nil {
		return fail(err)
	}
	result.SchemaVersion = backup.SchemaVersion
	if backup.SchemaVersion == 4 && backup.Encrypted != (manifestName == "backup.json.age") {
		return fail(errors.New("backup encryption metadata does not match the manifest file"))
	}
	if err := validateBackupDirectoryEntries(fd, backup); err != nil {
		return fail(err)
	}
	result.AppID = backup.AppID
	result.AppDigest = backup.AppDigest
	manifestDigest := sha256.Sum256(manifestFileBytes)
	result.BackupDigest = "sha256:" + hex.EncodeToString(manifestDigest[:])
	result.Volumes = len(backup.Volumes)
	remainingEntries := DefaultMaxEntries
	remainingData := DefaultMaxArchiveBytes
	remainingArchive := DefaultMaxArchiveBytes
	if backupIsEncrypted(backup) {
		maxCiphertext := DefaultMaxArchiveBytes + int64(len(backup.Volumes))*(1<<20)
		var totalCiphertext int64
		for _, volume := range backup.Volumes {
			if volume.CiphertextBytes > maxCiphertext-totalCiphertext {
				return fail(errors.New("encrypted archives exceed the cumulative ciphertext limit"))
			}
			totalCiphertext += volume.CiphertextBytes
		}
	}
	for _, volume := range backup.Volumes {
		archiveFD, openErr := unix.Openat(fd, volume.Archive, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
		if openErr != nil {
			return fail(fmt.Errorf("open volume archive %q without following symlinks: %w", volume.Archive, openErr))
		}
		var archiveStat unix.Stat_t
		if statErr := unix.Fstat(archiveFD, &archiveStat); statErr != nil || archiveStat.Mode&unix.S_IFMT != unix.S_IFREG {
			unix.Close(archiveFD)
			return fail(fmt.Errorf("volume archive %q is not a regular file", volume.Archive))
		}
		report, err := verifyVolumeArchive(archiveFD, volume, backup.SchemaVersion, backupIsEncrypted(backup), remainingEntries, remainingData, remainingArchive, identities)
		if err != nil {
			unix.Close(archiveFD)
			return fail(fmt.Errorf("verify volume %q: %w", volume.Name, err))
		}
		if report.Entries != volume.Entries || report.DataBytes != volume.DataBytes || report.ArchiveBytes != volume.ArchiveBytes {
			unix.Close(archiveFD)
			return fail(fmt.Errorf("volume %q counts do not match the backup manifest", volume.Name))
		}
		archives[volume.Archive] = verifiedArchive{fd: archiveFD, stat: archiveStat}
		remainingEntries -= report.Entries
		remainingData -= report.DataBytes
		remainingArchive -= report.ArchiveBytes
		result.Entries += report.Entries
		result.DataBytes += report.DataBytes
		result.ArchiveBytes += report.ArchiveBytes
	}
	return result, backup, archives, nil
}

func closeVerifiedArchives(archives map[string]verifiedArchive) {
	for _, archive := range archives {
		_ = unix.Close(archive.fd)
	}
}

func validateBackupDirectoryEntries(directoryFD int, backup backupManifest) error {
	duplicate, err := unix.Dup(directoryFD)
	if err != nil {
		return fmt.Errorf("read backup directory entries: %w", err)
	}
	directory := os.NewFile(uintptr(duplicate), "app-backup-directory")
	entries, readErr := directory.ReadDir(130)
	closeErr := directory.Close()
	if readErr != nil || closeErr != nil {
		return errors.New("read backup directory entries")
	}
	if len(entries) > 129 {
		return errors.New("backup directory contains more entries than its manifest can describe")
	}
	expected := make(map[string]bool, len(backup.Volumes)+2)
	manifestName := "backup.json"
	if backupIsEncrypted(backup) {
		manifestName = "backup.json.age"
	}
	expected[manifestName] = true
	if backup.SchemaVersion == 4 {
		expected["backup.sig"] = true
	}
	for _, volume := range backup.Volumes {
		expected[volume.Archive] = true
	}
	if len(entries) != len(expected) {
		return errors.New("backup directory has missing or unlisted entries")
	}
	for _, entry := range entries {
		if !expected[entry.Name()] {
			return errors.New("backup directory contains an unlisted entry")
		}
		var stat unix.Stat_t
		if err := unix.Fstatat(directoryFD, entry.Name(), &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG {
			return errors.New("backup directory contains a non-regular entry")
		}
	}
	return nil
}

func validateBackupManifest(backup backupManifest) error {
	if (backup.SchemaVersion < 1 || backup.SchemaVersion > 4) || backup.CreatedAt.IsZero() || !safeBackupComponent(backup.AppID) || backup.AppVersion == "" || !validAppDigest(backup.AppDigest) ||
		(backup.SchemaVersion < 4 && backup.Encrypted) {
		return errors.New("backup manifest identity or schema is invalid")
	}
	if len(backup.Volumes) == 0 || len(backup.Volumes) > 128 {
		return errors.New("backup manifest volume count is invalid")
	}
	seenNames := make(map[string]bool, len(backup.Volumes))
	seenArchives := make(map[string]bool, len(backup.Volumes))
	for index, volume := range backup.Volumes {
		archiveName := "volume-" + volume.DataName + ".tar"
		encrypted := backupIsEncrypted(backup)
		if encrypted {
			archiveName = fmt.Sprintf("volume-%03d.tar.age", index)
		}
		if !safeBackupComponent(volume.DataName) || volume.Name != "homeos_"+backup.AppID+"_"+volume.DataName || volume.Archive != archiveName {
			return errors.New("backup manifest contains an invalid volume or archive name")
		}
		if seenNames[volume.Name] || seenArchives[volume.Archive] {
			return errors.New("backup manifest contains duplicate volumes or archive names")
		}
		seenNames[volume.Name], seenArchives[volume.Archive] = true, true
		if !validSHA256(volume.SHA256) || volume.Entries < 0 || volume.Entries > DefaultMaxEntries || volume.DataBytes < 0 || volume.ArchiveBytes < 1024 || volume.ArchiveBytes > DefaultMaxArchiveBytes ||
			(encrypted && (volume.CiphertextBytes < volume.ArchiveBytes || volume.CiphertextBytes > DefaultMaxArchiveBytes+(1<<20))) ||
			(!encrypted && volume.CiphertextBytes != 0) {
			return errors.New("backup manifest contains invalid volume digests or counts")
		}
		if len(volume.ContainerPath) == 0 {
			return errors.New("backup manifest volume has no container mount path")
		}
		if backup.SchemaVersion == 1 && (volume.RootUID != 0 || volume.RootGID != 0 || volume.RootMode != 0) {
			return errors.New("schema-version-1 backup contains unsupported root directory metadata")
		}
		if (backup.SchemaVersion == 2 || backup.SchemaVersion == 4 && !backup.Encrypted) &&
			(volume.RootUID < 0 || volume.RootGID < 0 || uint64(volume.RootUID) > uint64(^uint32(0)) || uint64(volume.RootGID) > uint64(^uint32(0)) || volume.RootMode&^uint32(0o777) != 0) {
			return errors.New("backup contains invalid root directory ownership or mode")
		}
		for _, mount := range volume.ContainerPath {
			if !strings.HasPrefix(mount, "/") || path.Clean(mount) != mount || len(mount) > DefaultMaxPathBytes || strings.ContainsRune(mount, '\x00') {
				return errors.New("backup manifest contains an invalid container mount path")
			}
		}
	}
	return nil
}

func backupIsEncrypted(backup backupManifest) bool {
	return backup.SchemaVersion == 3 || backup.SchemaVersion == 4 && backup.Encrypted
}

func verifyVolumeArchive(fd int, volume volumeRecord, schemaVersion int, encrypted bool, maxEntries int, maxDataBytes, maxArchiveBytes int64, identities []age.Identity) (volumearchiveReport, error) {
	var report volumearchiveReport
	if volume.ArchiveBytes > maxArchiveBytes || volume.DataBytes > maxDataBytes || volume.Entries > maxEntries {
		return report, errors.New("volume exceeds aggregate verification limits")
	}
	var stat unix.Stat_t
	expectedBytes := volume.ArchiveBytes
	if encrypted {
		expectedBytes = volume.CiphertextBytes
	}
	if err := unix.Fstat(fd, &stat); err != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Size != expectedBytes || stat.Size > maxArchiveBytes+(1<<20) {
		return report, errors.New("archive is not a regular file of its declared bounded size")
	}
	hasher := sha256.New()
	n, err := io.CopyN(hasher, unixFileReader{fd: fd}, stat.Size)
	if err != nil || n != stat.Size || hex.EncodeToString(hasher.Sum(nil)) != volume.SHA256 {
		return report, errors.New("archive SHA-256 does not match the manifest")
	}
	if _, err := unix.Seek(fd, 0, io.SeekStart); err != nil {
		return report, fmt.Errorf("rewind archive: %w", err)
	}
	var archiveReader io.Reader = unixFileReader{fd: fd}
	if encrypted {
		if len(identities) == 0 {
			return report, errors.New("encrypted volume verification requires an age identity")
		}
		archiveReader, err = age.Decrypt(unixFileReader{fd: fd}, identities...)
		if err != nil {
			return report, errors.New("decrypt volume archive with the supplied age identity")
		}
	}
	counted := &countingReader{reader: io.LimitReader(archiveReader, maxArchiveBytes+1)}
	reader := tar.NewReader(counted)
	seen := make(map[string]byte, minInt(volume.Entries, 4096))
	for {
		header, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return report, fmt.Errorf("read tar stream: %w", err)
		}
		if report.Entries >= maxEntries {
			return report, errors.New("archive entry count exceeds verification limit")
		}
		_, duplicate := seen[header.Name]
		invalidOwner := header.Uid < 0 || header.Gid < 0 || uint64(header.Uid) > uint64(^uint32(0)) || uint64(header.Gid) > uint64(^uint32(0))
		if schemaVersion == 1 && (header.Uid != 0 || header.Gid != 0) {
			invalidOwner = true
		}
		if !safeArchivePath(header.Name) || duplicate || invalidOwner || header.Mode < 0 || header.Mode&^int64(0o777) != 0 {
			return report, errors.New("archive contains a duplicate path or unsafe metadata")
		}
		for parent := path.Dir(header.Name); parent != "."; parent = path.Dir(parent) {
			if kind, exists := seen[parent]; !exists || kind != tar.TypeDir {
				return report, errors.New("archive entry is nested beneath a missing or non-directory path")
			}
		}
		switch header.Typeflag {
		case tar.TypeDir:
			if header.Size != 0 {
				return report, errors.New("archive directory has a nonzero size")
			}
		case tar.TypeReg, tar.TypeRegA:
			if header.Size < 0 || header.Size > maxDataBytes-report.DataBytes {
				return report, errors.New("archive file exceeds verification data limit")
			}
			copied, err := io.Copy(io.Discard, reader)
			if err != nil || copied != header.Size {
				return report, errors.New("archive file content is truncated or unreadable")
			}
			report.DataBytes += copied
		case tar.TypeSymlink:
			if header.Size != 0 || len(header.Linkname) > DefaultMaxPathBytes || strings.ContainsRune(header.Linkname, '\x00') {
				return report, errors.New("archive symlink metadata is invalid")
			}
		default:
			return report, errors.New("archive contains an unsupported tar entry type")
		}
		seen[header.Name] = header.Typeflag
		report.Entries++
	}
	if _, err := io.Copy(zeroValidator{}, counted); err != nil {
		return report, errors.New("authenticate encrypted archive or read trailing archive data")
	}
	if counted.count != volume.ArchiveBytes || counted.count > maxArchiveBytes {
		return report, errors.New("decrypted archive size does not match its manifest or supported limit")
	}
	if !encrypted {
		position, err := unix.Seek(fd, 0, io.SeekCurrent)
		if err != nil || position != stat.Size {
			return report, errors.New("archive contains trailing bytes after the tar end marker")
		}
	}
	var after unix.Stat_t
	if err := unix.Fstat(fd, &after); err != nil || after.Dev != stat.Dev || after.Ino != stat.Ino || after.Size != stat.Size || after.Mtim != stat.Mtim || after.Ctim != stat.Ctim {
		return report, errors.New("archive changed during verification")
	}
	report.ArchiveBytes = counted.count
	return report, nil
}

type countingReader struct {
	reader io.Reader
	count  int64
}

type zeroValidator struct{}

func (zeroValidator) Write(data []byte) (int, error) {
	for _, value := range data {
		if value != 0 {
			return 0, errors.New("nonzero data follows tar end markers")
		}
	}
	return len(data), nil
}

func (r *countingReader) Read(data []byte) (int, error) {
	n, err := r.reader.Read(data)
	r.count += int64(n)
	return n, err
}

func encryptedEntryExists(directoryFD int, name string) bool {
	var stat unix.Stat_t
	return unix.Fstatat(directoryFD, name, &stat, unix.AT_SYMLINK_NOFOLLOW) == nil && stat.Mode&unix.S_IFMT == unix.S_IFREG
}

type volumearchiveReport struct {
	Entries      int
	DataBytes    int64
	ArchiveBytes int64
}

type unixFileReader struct{ fd int }

func (r unixFileReader) Read(data []byte) (int, error) {
	n, err := unix.Read(r.fd, data)
	if err == nil && n == 0 {
		return 0, io.EOF
	}
	return n, err
}

func safeArchivePath(name string) bool {
	if name == "" || len(name) > DefaultMaxPathBytes || strings.ContainsAny(name, "\\\x00") || path.IsAbs(name) || path.Clean(name) != name {
		return false
	}
	for _, component := range strings.Split(name, "/") {
		if !safeBackupComponent(component) {
			return false
		}
	}
	return true
}

func validSHA256(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == sha256.Size && strings.ToLower(value) == value
}

func validAppDigest(value string) bool {
	return strings.HasPrefix(value, "sha256:") && validSHA256(strings.TrimPrefix(value, "sha256:"))
}

func safeBackupComponent(name string) bool {
	return name != "" && name != "." && name != ".." && !strings.ContainsAny(name, "/\\\x00")
}

func readBoundedRegularFileAt(directoryFD int, name string, limit int) ([]byte, error) {
	fd, err := unix.Openat(directoryFD, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Size < 0 || stat.Size > int64(limit) {
		return nil, errors.New("file is not a bounded regular file")
	}
	data := make([]byte, int(stat.Size))
	if _, err := io.ReadFull(unixFileReader{fd: fd}, data); err != nil {
		return nil, err
	}
	return data, nil
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
