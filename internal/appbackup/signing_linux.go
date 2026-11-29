//go:build linux

package appbackup

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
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

	"golang.org/x/sys/unix"
)

const (
	DefaultSigningKeyPath = "/etc/homeos/backup-signing.key"
	DefaultSigningKeysDir = "/etc/homeos/backup-signing-keys"
	maxSignatureFileBytes = 4096
)

var signingKeyIDPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

type signatureEnvelope struct {
	KeyID     string `json:"keyId"`
	Signature string `json:"signature"`
}

// SigningKeyID returns the full SHA-256 identifier used for a public key file.
func SigningKeyID(publicKey ed25519.PublicKey) string {
	digest := sha256.Sum256(publicKey)
	return hex.EncodeToString(digest[:])
}

// LoadSigningPrivateKey reads a root-owned protected raw Ed25519 private key.
func LoadSigningPrivateKey(path string) (ed25519.PrivateKey, error) {
	data, err := readProtectedKeyFile(path, 0o077)
	if err != nil || len(data) != ed25519.PrivateKeySize {
		return nil, errors.New("backup signing key must be a protected raw Ed25519 private key")
	}
	key := ed25519.PrivateKey(append([]byte(nil), data...))
	if !validSigningPrivateKey(key) {
		return nil, errors.New("backup signing key is invalid")
	}
	return key, nil
}

// LoadTrustedSigningKeys loads every key-ID-named public key from a protected
// root-managed directory, allowing an explicit overlap during key rotation.
func LoadTrustedSigningKeys(directory string) (map[string]ed25519.PublicKey, error) {
	if err := validateAbsolutePath(directory); err != nil {
		return nil, errors.New("backup trust directory path is invalid")
	}
	directoryFD, err := OpenProtectedDirectory(directory)
	if err != nil {
		return nil, errors.New("backup trust directory is missing or unprotected")
	}
	defer unix.Close(directoryFD)
	var directoryStat unix.Stat_t
	if err := unix.Fstat(directoryFD, &directoryStat); err != nil || directoryStat.Mode&unix.S_IFMT != unix.S_IFDIR || directoryStat.Uid != 0 {
		return nil, errors.New("backup trust directory must be root-owned")
	}
	duplicate, err := unix.Dup(directoryFD)
	if err != nil {
		return nil, errors.New("read backup trust directory")
	}
	listing := os.NewFile(uintptr(duplicate), "backup-trust-directory")
	entries, readErr := listing.ReadDir(1025)
	closeErr := listing.Close()
	if readErr != nil || closeErr != nil || len(entries) > 1024 {
		return nil, errors.New("backup trust directory could not be read or is oversized")
	}
	trusted := make(map[string]ed25519.PublicKey, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".pub") {
			return nil, errors.New("backup trust directory contains an unexpected entry")
		}
		keyID := strings.TrimSuffix(name, ".pub")
		if !signingKeyIDPattern.MatchString(keyID) {
			return nil, errors.New("backup public-key filename has an invalid key ID")
		}
		data, err := readProtectedKeyFile(filepath.Join(directory, name), 0o022)
		if err != nil {
			return nil, errors.New("backup public key is not a protected root-owned file")
		}
		publicBytes, err := base64.RawURLEncoding.Strict().DecodeString(strings.TrimSpace(string(data)))
		if err != nil || len(publicBytes) != ed25519.PublicKeySize {
			return nil, errors.New("backup public key has an invalid encoding")
		}
		publicKey := ed25519.PublicKey(publicBytes)
		if SigningKeyID(publicKey) != keyID {
			return nil, errors.New("backup public-key filename does not match its contents")
		}
		trusted[keyID] = publicKey
	}
	return trusted, nil
}

func backupSignaturePayload(manifest []byte) []byte {
	return append([]byte("HomeOS-App-Backup-Manifest-v1\n"), manifest...)
}

func encodeBackupSignature(manifest []byte, key ed25519.PrivateKey) ([]byte, error) {
	if !validSigningPrivateKey(key) {
		return nil, errors.New("backup signing private key is invalid")
	}
	publicKey := key.Public().(ed25519.PublicKey)
	envelope := signatureEnvelope{KeyID: SigningKeyID(publicKey),
		Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, backupSignaturePayload(manifest)))}
	encoded, err := json.Marshal(envelope)
	if err != nil || len(encoded) > maxSignatureFileBytes {
		return nil, errors.New("backup signature envelope is invalid")
	}
	return append(encoded, '\n'), nil
}

func verifyBackupSignature(directoryFD int, manifest []byte, trusted map[string]ed25519.PublicKey) (string, error) {
	if len(trusted) == 0 {
		return "", errors.New("no trusted backup signing keys are configured")
	}
	encoded, err := readBoundedRegularFileAt(directoryFD, "backup.sig", maxSignatureFileBytes)
	if err != nil {
		return "", errors.New("signed backup signature file is missing or unreadable")
	}
	decoder := json.NewDecoder(strings.NewReader(string(encoded)))
	decoder.DisallowUnknownFields()
	var envelope signatureEnvelope
	if err := decoder.Decode(&envelope); err != nil || decoder.Decode(new(any)) != io.EOF || !signingKeyIDPattern.MatchString(envelope.KeyID) {
		return "", errors.New("backup signature envelope is malformed")
	}
	publicKey, ok := trusted[envelope.KeyID]
	if !ok || len(publicKey) != ed25519.PublicKeySize {
		return "", errors.New("backup signature uses an unknown signing key")
	}
	signature, err := base64.RawURLEncoding.Strict().DecodeString(envelope.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize ||
		!ed25519.Verify(publicKey, backupSignaturePayload(manifest), signature) {
		return "", errors.New("backup creator signature is invalid")
	}
	return envelope.KeyID, nil
}

// WriteSigningKeyPair writes a new raw private key and its public trust file.
// The trust directory must already be protected and the output files must not exist.
func WriteSigningKeyPair(privatePath, trustDirectory string, privateKey ed25519.PrivateKey, publicGroup int) (string, error) {
	if !validSigningPrivateKey(privateKey) || validateAbsolutePath(privatePath) != nil || validateAbsolutePath(trustDirectory) != nil {
		return "", errors.New("backup signing key paths or key are invalid")
	}
	trustFD, err := OpenProtectedDirectory(trustDirectory)
	if err != nil {
		return "", errors.New("backup trust directory is missing or unprotected")
	}
	defer unix.Close(trustFD)
	var trustStat unix.Stat_t
	if err := unix.Fstat(trustFD, &trustStat); err != nil || trustStat.Mode&unix.S_IFMT != unix.S_IFDIR || trustStat.Uid != 0 {
		return "", errors.New("backup trust directory must be root-owned")
	}
	publicKey := privateKey.Public().(ed25519.PublicKey)
	keyID := SigningKeyID(publicKey)
	privateFD, err := OpenProtectedDirectory(filepath.Dir(privatePath))
	if err != nil {
		return "", errors.New("backup private-key parent directory is missing or unprotected")
	}
	defer unix.Close(privateFD)
	var privateParentStat unix.Stat_t
	if err := unix.Fstat(privateFD, &privateParentStat); err != nil || privateParentStat.Mode&unix.S_IFMT != unix.S_IFDIR || privateParentStat.Uid != 0 {
		return "", errors.New("backup private-key parent must be root-owned")
	}
	privateName := filepath.Base(privatePath)
	publicName := keyID + ".pub"
	if err := writeNewRootFileAt(privateFD, privateName, privateKey, 0o600, 0, 0); err != nil {
		return "", fmt.Errorf("write private signing key: %w", err)
	}
	publicData := []byte(base64.RawURLEncoding.EncodeToString(publicKey) + "\n")
	if err := writeNewRootFileAt(trustFD, publicName, publicData, 0o640, 0, publicGroup); err != nil {
		_ = unix.Unlinkat(privateFD, privateName, 0)
		_ = unix.Fsync(privateFD)
		return "", fmt.Errorf("write public signing key: %w", err)
	}
	return keyID, nil
}

func validSigningPrivateKey(key ed25519.PrivateKey) bool {
	if len(key) != ed25519.PrivateKeySize {
		return false
	}
	derived := ed25519.NewKeyFromSeed(key[:ed25519.SeedSize])
	return subtle.ConstantTimeCompare(derived, key) == 1
}

func writeNewRootFileAt(directoryFD int, name string, data []byte, mode uint32, owner, group int) error {
	fd, err := unix.Openat(directoryFD, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, mode)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), name)
	if file == nil {
		_ = unix.Close(fd)
		return errors.New("open key output")
	}
	if err := unix.Fchown(fd, owner, group); err != nil {
		_ = file.Close()
		_ = unix.Unlinkat(directoryFD, name, 0)
		return err
	}
	if err := unix.Fchmod(fd, mode); err != nil {
		_ = file.Close()
		_ = unix.Unlinkat(directoryFD, name, 0)
		return err
	}
	remaining := data
	for len(remaining) > 0 {
		count, writeErr := file.Write(remaining)
		if writeErr != nil {
			_ = file.Close()
			_ = unix.Unlinkat(directoryFD, name, 0)
			return writeErr
		}
		if count == 0 {
			_ = file.Close()
			_ = unix.Unlinkat(directoryFD, name, 0)
			return io.ErrShortWrite
		}
		remaining = remaining[count:]
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = unix.Unlinkat(directoryFD, name, 0)
		return err
	}
	if err := file.Close(); err != nil {
		_ = unix.Unlinkat(directoryFD, name, 0)
		return err
	}
	if err := unix.Fsync(directoryFD); err != nil {
		_ = unix.Unlinkat(directoryFD, name, 0)
		_ = unix.Fsync(directoryFD)
		return err
	}
	return nil
}
