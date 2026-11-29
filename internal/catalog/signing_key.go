package catalog

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// LoadSigningKey reads a local release key from a private regular file. It
// checks the opened file against the path before and after reading so a path
// swap cannot silently substitute a symlink or a different key file.
func LoadSigningKey(path string) (ed25519.PrivateKey, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("signing key path is empty")
	}
	pathInfo, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("inspect signing key: %w", err)
	}
	if !pathInfo.Mode().IsRegular() || pathInfo.Mode()&os.ModeSymlink != 0 || pathInfo.Mode().Perm() != 0o600 {
		return nil, errors.New("signing key must be a regular, non-symlink file with mode 0600")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open signing key: %w", err)
	}
	defer file.Close()
	openedInfo, err := file.Stat()
	if err != nil || !openedInfo.Mode().IsRegular() || !os.SameFile(pathInfo, openedInfo) {
		return nil, errors.New("opened signing key does not match the inspected regular file")
	}
	currentInfo, err := os.Lstat(path)
	if err != nil || !currentInfo.Mode().IsRegular() || currentInfo.Mode()&os.ModeSymlink != 0 ||
		currentInfo.Mode().Perm() != 0o600 || !os.SameFile(openedInfo, currentInfo) {
		return nil, errors.New("signing key path changed while it was opened")
	}
	encoded, err := io.ReadAll(io.LimitReader(file, 257))
	if err != nil {
		return nil, fmt.Errorf("read signing key: %w", err)
	}
	if len(encoded) > 256 {
		return nil, errors.New("signing key file is too large")
	}
	privateBytes, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(string(encoded)))
	clear(encoded)
	if err != nil || len(privateBytes) != ed25519.PrivateKeySize ||
		!bytes.Equal(privateBytes, ed25519.NewKeyFromSeed(privateBytes[:ed25519.SeedSize])) {
		clear(privateBytes)
		return nil, errors.New("signing key must contain a valid raw Ed25519 private key encoded as unpadded base64url")
	}
	return ed25519.PrivateKey(privateBytes), nil
}
