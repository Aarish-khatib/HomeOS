//go:build linux

package remote

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	DefaultMinecraftPlacementSigningPrivateKey = "/etc/homeos/minecraft-placement-signing.key"
	DefaultMinecraftPlacementSigningPublicKey  = "/etc/homeos/minecraft-placement-signing.pub"
	MinecraftPlacementSigningGroup             = "homeos-mc-place-sign"
)

// LoadMinecraftPlacementSigningKey loads the dedicated HomeOS Minecraft
// placement key. The file must be root-owned, owned by the configured signing
// group, mode 0640, and contain one raw Ed25519 private key. It is intentionally
// separate from application-backup and catalog signing keys.
func LoadMinecraftPlacementSigningKey(path string, expectedGroupID int) (ed25519.PrivateKey, error) {
	if expectedGroupID <= 0 || uint64(expectedGroupID) > uint64(^uint32(0)) || validatePlacementKeyPath(path) != nil {
		return nil, errors.New("Minecraft placement signing key path or group is invalid")
	}
	directoryFD, err := openPlacementKeyParent(path)
	if err != nil {
		return nil, errors.New("Minecraft placement signing key parent is missing or unprotected")
	}
	defer unix.Close(directoryFD)
	keyBytes, err := readPlacementKeyAt(directoryFD, filepath.Base(path), expectedGroupID)
	if err != nil {
		return nil, errors.New("Minecraft placement signing key is unavailable or unprotected")
	}
	key := ed25519.PrivateKey(keyBytes)
	if !validPlacementPrivateKey(key) {
		clear(keyBytes)
		return nil, errors.New("Minecraft placement signing key is invalid")
	}
	return key, nil
}

// LoadMinecraftPlacementSigningKeyPair reads both protected key files and
// refuses a split or stale pair. Callers that need to issue permits should
// load the pair together, rather than loading either path independently.
func LoadMinecraftPlacementSigningKeyPair(privatePath, publicPath string, expectedGroupID int) (ed25519.PrivateKey, ed25519.PublicKey, error) {
	privateKey, err := LoadMinecraftPlacementSigningKey(privatePath, expectedGroupID)
	if err != nil {
		return nil, nil, err
	}
	publicKey, err := LoadMinecraftPlacementSigningPublicKey(publicPath)
	if err != nil {
		clear(privateKey)
		return nil, nil, err
	}
	if !privateKey.Public().(ed25519.PublicKey).Equal(publicKey) {
		clear(privateKey)
		clear(publicKey)
		return nil, nil, errors.New("Minecraft placement signing key pair does not match")
	}
	return privateKey, publicKey, nil
}

// CreateMinecraftPlacementSigningKeyPair writes a raw private key and an
// encoded public key exactly once. Both files are created with O_EXCL, synced,
// and removed on a partial pair failure. The caller must run as root and pass
// the dedicated service-group numeric ID for the private-key group.
func CreateMinecraftPlacementSigningKeyPair(privatePath, publicPath string, groupID int, privateKey ed25519.PrivateKey) (string, error) {
	if os.Geteuid() != 0 || groupID <= 0 || uint64(groupID) > uint64(^uint32(0)) || !validPlacementPrivateKey(privateKey) ||
		validatePlacementKeyPath(privatePath) != nil || validatePlacementKeyPath(publicPath) != nil ||
		privatePath == publicPath || filepath.Dir(privatePath) != filepath.Dir(publicPath) {
		return "", errors.New("Minecraft placement signing key paths, identity, or key are invalid")
	}
	directoryFD, err := openPlacementKeyParent(privatePath)
	if err != nil {
		return "", errors.New("Minecraft placement signing key directory is missing or unprotected")
	}
	defer unix.Close(directoryFD)
	var directoryStat unix.Stat_t
	if err := unix.Fstat(directoryFD, &directoryStat); err != nil || directoryStat.Mode&unix.S_IFMT != unix.S_IFDIR || directoryStat.Uid != 0 || directoryStat.Mode&0o022 != 0 {
		return "", errors.New("Minecraft placement signing key directory must be protected and root-owned")
	}
	privateName, publicName := filepath.Base(privatePath), filepath.Base(publicPath)
	if privateName == publicName {
		return "", errors.New("Minecraft placement key filenames must be distinct")
	}
	publicKey := privateKey.Public().(ed25519.PublicKey)
	keyID := Ed25519KeyID(publicKey)
	publicData := []byte(base64.RawURLEncoding.EncodeToString(publicKey) + "\n")
	if err := writePlacementKeyAt(directoryFD, privateName, privateKey, 0o640, groupID); err != nil {
		return "", fmt.Errorf("create private placement key: %w", err)
	}
	if err := writePlacementKeyAt(directoryFD, publicName, publicData, 0o644, 0); err != nil {
		return "", fmt.Errorf("create public placement key: %w", errors.Join(err, cleanupPlacementKeyPaths(directoryFD, privateName)))
	}
	return keyID, nil
}

// LoadMinecraftPlacementSigningPublicKey reads the public counterpart with
// exact root ownership and mode 0644 and confirms its filename is not a link.
func LoadMinecraftPlacementSigningPublicKey(path string) (ed25519.PublicKey, error) {
	if validatePlacementKeyPath(path) != nil {
		return nil, errors.New("Minecraft placement public-key path is invalid")
	}
	directoryFD, err := openPlacementKeyParent(path)
	if err != nil {
		return nil, errors.New("Minecraft placement public-key parent is missing or unprotected")
	}
	defer unix.Close(directoryFD)
	data, err := readPlacementPublicKeyAt(directoryFD, filepath.Base(path))
	if err != nil {
		return nil, errors.New("Minecraft placement public key is unavailable or unprotected")
	}
	encoded := strings.TrimSuffix(string(data), "\n")
	publicBytes, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil || len(data) != len(encoded)+1 || len(publicBytes) != ed25519.PublicKeySize ||
		base64.RawURLEncoding.EncodeToString(publicBytes)+"\n" != string(data) {
		clear(data)
		clear(publicBytes)
		return nil, errors.New("Minecraft placement public key has an invalid encoding")
	}
	clear(data)
	return ed25519.PublicKey(publicBytes), nil
}

func validatePlacementKeyPath(path string) error {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path || filepath.Base(path) == "." || filepath.Base(path) == string(filepath.Separator) {
		return errors.New("path must be absolute and normalized")
	}
	return nil
}

func openPlacementKeyParent(path string) (int, error) {
	if err := validatePlacementKeyPath(path); err != nil {
		return -1, err
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return -1, err
	}
	parent := filepath.Dir(path)
	if parent == "/" {
		return fd, nil
	}
	for _, component := range strings.Split(strings.TrimPrefix(parent, "/"), "/") {
		if component == "" || component == "." || component == ".." {
			_ = unix.Close(fd)
			return -1, errors.New("invalid key path component")
		}
		next, openErr := unix.Openat(fd, component, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		_ = unix.Close(fd)
		if openErr != nil {
			return -1, openErr
		}
		fd = next
		var metadata unix.Stat_t
		if err := unix.Fstat(fd, &metadata); err != nil || metadata.Mode&unix.S_IFMT != unix.S_IFDIR || metadata.Uid != 0 || metadata.Mode&0o022 != 0 {
			_ = unix.Close(fd)
			return -1, errors.New("key path contains an unprotected directory")
		}
	}
	return fd, nil
}

func readPlacementKeyAt(directoryFD int, name string, expectedGroupID int) ([]byte, error) {
	fd, err := unix.Openat(directoryFD, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	var before unix.Stat_t
	if err := unix.Fstat(fd, &before); err != nil || before.Mode&unix.S_IFMT != unix.S_IFREG || before.Uid != 0 || before.Gid != uint32(expectedGroupID) || before.Mode&0o7777 != 0o640 || before.Nlink != 1 || before.Size != ed25519.PrivateKeySize {
		return nil, errors.New("private key file ownership, mode, or length is invalid")
	}
	data := make([]byte, ed25519.PrivateKeySize)
	if _, err := io.ReadFull(placementFDReader{fd: fd}, data); err != nil {
		clear(data)
		return nil, err
	}
	var after unix.Stat_t
	if err := unix.Fstat(fd, &after); err != nil || !samePlacementKeyStat(&before, &after) {
		clear(data)
		return nil, errors.New("private key changed while being read")
	}
	return data, nil
}

func readPlacementPublicKeyAt(directoryFD int, name string) ([]byte, error) {
	fd, err := unix.Openat(directoryFD, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	var before unix.Stat_t
	if err := unix.Fstat(fd, &before); err != nil || before.Mode&unix.S_IFMT != unix.S_IFREG || before.Uid != 0 || before.Gid != 0 || before.Mode&0o7777 != 0o644 || before.Nlink != 1 || before.Size < 2 || before.Size > 128 {
		return nil, errors.New("public key file ownership, mode, or length is invalid")
	}
	data := make([]byte, int(before.Size))
	if _, err := io.ReadFull(placementFDReader{fd: fd}, data); err != nil {
		clear(data)
		return nil, err
	}
	var after unix.Stat_t
	if err := unix.Fstat(fd, &after); err != nil || !samePlacementKeyStat(&before, &after) {
		clear(data)
		return nil, errors.New("public key changed while being read")
	}
	return data, nil
}

func writePlacementKeyAt(directoryFD int, name string, data []byte, mode uint32, groupID int) (returnErr error) {
	temporaryBytes := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, temporaryBytes); err != nil {
		return errors.New("could not generate a temporary key filename")
	}
	temporaryName := ".homeos-placement-key-" + hex.EncodeToString(temporaryBytes) + ".tmp"
	clear(temporaryBytes)
	fd, err := unix.Openat(directoryFD, temporaryName, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), name)
	if file == nil {
		_ = unix.Close(fd)
		return errors.Join(errors.New("key output file could not be created"), cleanupPlacementKeyPaths(directoryFD, temporaryName))
	}
	fileClosed := false
	temporaryExists := true
	finalPublished := false
	committed := false
	defer func() {
		if !fileClosed {
			returnErr = errors.Join(returnErr, file.Close())
			fileClosed = true
		}
		if committed {
			return
		}
		paths := make([]string, 0, 2)
		if temporaryExists {
			paths = append(paths, temporaryName)
		}
		if finalPublished {
			paths = append(paths, name)
		}
		returnErr = errors.Join(returnErr, cleanupPlacementKeyPaths(directoryFD, paths...))
	}()
	remaining := data
	for len(remaining) > 0 {
		written, writeErr := file.Write(remaining)
		if writeErr != nil {
			return writeErr
		}
		if written == 0 {
			return io.ErrShortWrite
		}
		remaining = remaining[written:]
	}
	if err := file.Sync(); err != nil {
		return err
	}
	// Keep the temporary inode root-only until its complete contents are
	// atomically linked into the final namespace. A crash before linkat leaves
	// only an unreadable 0600 temporary file.
	if err := unix.Fchown(fd, 0, 0); err != nil {
		return err
	}
	if err := unix.Fchmod(fd, 0o600); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := unix.Linkat(directoryFD, temporaryName, directoryFD, name, 0); err != nil {
		return err
	}
	finalPublished = true
	if err := unix.Unlinkat(directoryFD, temporaryName, 0); err != nil {
		return errors.New("temporary placement key link could not be removed")
	}
	temporaryExists = false
	if err := unix.Fchown(fd, 0, groupID); err != nil {
		return err
	}
	if err := unix.Fchmod(fd, mode); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := unix.Fsync(directoryFD); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		fileClosed = true
		return err
	}
	fileClosed = true
	var metadata unix.Stat_t
	if err := unix.Fstatat(directoryFD, name, &metadata, unix.AT_SYMLINK_NOFOLLOW); err != nil || metadata.Mode&unix.S_IFMT != unix.S_IFREG || metadata.Uid != 0 || metadata.Gid != uint32(groupID) || metadata.Mode&0o7777 != mode || metadata.Nlink != 1 || metadata.Size != int64(len(data)) {
		return errors.New("key output failed its ownership and mode check")
	}
	committed = true
	return nil
}

func cleanupPlacementKeyPaths(directoryFD int, names ...string) error {
	var cleanupErrors []error
	for _, name := range names {
		if err := unix.Unlinkat(directoryFD, name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
			cleanupErrors = append(cleanupErrors, err)
		}
	}
	if len(names) > 0 {
		if err := unix.Fsync(directoryFD); err != nil {
			cleanupErrors = append(cleanupErrors, err)
		}
	}
	return errors.Join(cleanupErrors...)
}

func validPlacementPrivateKey(key ed25519.PrivateKey) bool {
	if len(key) != ed25519.PrivateKeySize {
		return false
	}
	derived := ed25519.NewKeyFromSeed(key[:ed25519.SeedSize])
	return subtle.ConstantTimeCompare(derived, key) == 1
}

type placementFDReader struct{ fd int }

func (reader placementFDReader) Read(data []byte) (int, error) {
	for {
		count, err := unix.Read(reader.fd, data)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		return count, err
	}
}

func samePlacementKeyStat(left, right *unix.Stat_t) bool {
	return left.Dev == right.Dev && left.Ino == right.Ino && left.Mode == right.Mode && left.Uid == right.Uid && left.Gid == right.Gid && left.Nlink == right.Nlink && left.Size == right.Size && left.Mtim == right.Mtim && left.Ctim == right.Ctim
}

// MinecraftPlacementSigningKeyID returns the stable SHA-256 key identifier
// used when pinning the public key on a remote runner.
func MinecraftPlacementSigningKeyID(publicKey ed25519.PublicKey) string {
	return Ed25519KeyID(publicKey)
}
