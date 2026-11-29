//go:build linux

package remote

import (
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	DefaultMinecraftTransferSigningPrivateKey = "/etc/homeos/minecraft-transfer-signing.key"
	DefaultMinecraftTransferSigningPublicKey  = "/etc/homeos/minecraft-transfer-signing.pub"
)

// LoadMinecraftTransferSigningKeyPair reads the root-only transfer-manifest
// Ed25519 private key and its public pin. The private file must be root:root
// mode 0600; the public file must be root:root mode 0644.
func LoadMinecraftTransferSigningKeyPair(privatePath, publicPath string) (ed25519.PrivateKey, ed25519.PublicKey, error) {
	if validatePlacementKeyPath(privatePath) != nil || validatePlacementKeyPath(publicPath) != nil || privatePath == publicPath ||
		filepath.Dir(privatePath) != filepath.Dir(publicPath) {
		return nil, nil, errors.New("Minecraft transfer signing key paths are invalid")
	}
	directoryFD, err := openPlacementKeyParent(privatePath)
	if err != nil {
		return nil, nil, errors.New("Minecraft transfer signing key directory is unavailable or unprotected")
	}
	defer unix.Close(directoryFD)
	privateBytes, err := readRootTransferSigningKeyAt(directoryFD, filepath.Base(privatePath))
	if err != nil {
		return nil, nil, errors.New("Minecraft transfer signing private key is unavailable or unprotected")
	}
	privateKey := ed25519.PrivateKey(privateBytes)
	if !validPlacementPrivateKey(privateKey) {
		clear(privateBytes)
		return nil, nil, errors.New("Minecraft transfer signing private key is invalid")
	}
	publicBytes, err := readPlacementPublicKeyAt(directoryFD, filepath.Base(publicPath))
	if err != nil {
		clear(privateKey)
		return nil, nil, errors.New("Minecraft transfer signing public key is unavailable or unprotected")
	}
	encoded := strings.TrimSuffix(string(publicBytes), "\n")
	decoded, decodeErr := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if decodeErr != nil || len(publicBytes) != len(encoded)+1 || len(decoded) != ed25519.PublicKeySize ||
		base64.RawURLEncoding.EncodeToString(decoded)+"\n" != string(publicBytes) {
		clear(publicBytes)
		clear(decoded)
		clear(privateKey)
		return nil, nil, errors.New("Minecraft transfer signing public key encoding is invalid")
	}
	clear(publicBytes)
	publicKey := ed25519.PublicKey(decoded)
	if subtle.ConstantTimeCompare(privateKey.Public().(ed25519.PublicKey), publicKey) != 1 {
		clear(privateKey)
		clear(publicKey)
		return nil, nil, errors.New("Minecraft transfer signing key pair does not match")
	}
	return privateKey, publicKey, nil
}

// CreateMinecraftTransferSigningKeyPair publishes a root-only private key and
// readable public key exactly once. It requires root, a protected existing
// parent directory, and two distinct files in the same directory.
func CreateMinecraftTransferSigningKeyPair(privatePath, publicPath string, privateKey ed25519.PrivateKey) (string, error) {
	if os.Geteuid() != 0 || !validPlacementPrivateKey(privateKey) || validatePlacementKeyPath(privatePath) != nil ||
		validatePlacementKeyPath(publicPath) != nil || privatePath == publicPath || filepath.Dir(privatePath) != filepath.Dir(publicPath) {
		return "", errors.New("Minecraft transfer signing key paths, identity, or key are invalid")
	}
	directoryFD, err := openPlacementKeyParent(privatePath)
	if err != nil {
		return "", errors.New("Minecraft transfer signing key directory is unavailable or unprotected")
	}
	defer unix.Close(directoryFD)
	var directoryStat unix.Stat_t
	if err := unix.Fstat(directoryFD, &directoryStat); err != nil || directoryStat.Mode&unix.S_IFMT != unix.S_IFDIR ||
		directoryStat.Uid != 0 || directoryStat.Mode&0o022 != 0 {
		return "", errors.New("Minecraft transfer signing key directory must be protected and root-owned")
	}
	privateName, publicName := filepath.Base(privatePath), filepath.Base(publicPath)
	if privateName == publicName {
		return "", errors.New("Minecraft transfer signing key filenames must be distinct")
	}
	publicKey := privateKey.Public().(ed25519.PublicKey)
	publicData := []byte(base64.RawURLEncoding.EncodeToString(publicKey) + "\n")
	if err := writePlacementKeyAt(directoryFD, privateName, privateKey, 0o600, 0); err != nil {
		return "", fmt.Errorf("create Minecraft transfer signing private key: %w", err)
	}
	if err := writePlacementKeyAt(directoryFD, publicName, publicData, 0o644, 0); err != nil {
		return "", fmt.Errorf("create Minecraft transfer signing public key: %w", errors.Join(err, cleanupPlacementKeyPaths(directoryFD, privateName)))
	}
	return Ed25519KeyID(publicKey), nil
}

func readRootTransferSigningKeyAt(directoryFD int, name string) ([]byte, error) {
	fd, err := unix.Openat(directoryFD, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	var before unix.Stat_t
	if err := unix.Fstat(fd, &before); err != nil || before.Mode&unix.S_IFMT != unix.S_IFREG || before.Uid != 0 || before.Gid != 0 ||
		before.Mode&0o7777 != 0o600 || before.Nlink != 1 || before.Size != ed25519.PrivateKeySize {
		return nil, errors.New("private key ownership, mode, or length is invalid")
	}
	privateKey := make([]byte, ed25519.PrivateKeySize)
	if _, err := io.ReadFull(placementFDReader{fd: fd}, privateKey); err != nil {
		clear(privateKey)
		return nil, err
	}
	var after unix.Stat_t
	if err := unix.Fstat(fd, &after); err != nil || !samePlacementKeyStat(&before, &after) {
		clear(privateKey)
		return nil, errors.New("private key changed while being read")
	}
	return privateKey, nil
}
