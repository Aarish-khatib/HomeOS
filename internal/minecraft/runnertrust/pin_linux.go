//go:build linux

// Package runnertrust stores the independent, root-owned HomeOS placement
// authority pin used by a Minecraft target before it accepts remote stop.
package runnertrust

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"golang.org/x/sys/unix"

	"homeos/internal/manifest"
	minecraftremote "homeos/internal/minecraft/remote"
)

const (
	DefaultPinPath = "/etc/homeos/minecraft-runner-placement-trust.json"
	FileName       = "minecraft-runner-placement-trust.json"
	maxPinBytes    = 4096
)

var (
	ErrPinUnavailable = errors.New("Minecraft runner placement trust is unavailable")
	targetPattern     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
	keyIDPattern      = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Pin binds one target ID to the exact public HomeOS signing key advertised
// during authenticated runner pairing. It contains no private key material.
type Pin struct {
	Version   uint32 `json:"version"`
	TargetID  string `json:"targetId"`
	KeyID     string `json:"keyId"`
	PublicKey string `json:"publicKey"`
}

// Install writes a first-use root-owned pin. Repeating the same pairing is
// idempotent; an existing different target or key is never replaced.
func Install(path, targetID, keyID string, publicKey ed25519.PublicKey) error {
	if unix.Geteuid() != 0 {
		return ErrPinUnavailable
	}
	pin, err := newPin(targetID, keyID, publicKey)
	if err != nil {
		return ErrPinUnavailable
	}
	directoryFD, name, err := openPinParent(path)
	if err != nil {
		return ErrPinUnavailable
	}
	defer unix.Close(directoryFD)
	if existing, readErr := readAt(directoryFD, name); readErr == nil {
		if existing == pin {
			return nil
		}
		return ErrPinUnavailable
	} else if !errors.Is(readErr, unix.ENOENT) {
		return ErrPinUnavailable
	}
	encoded, err := encodePin(pin)
	if err != nil {
		return ErrPinUnavailable
	}
	defer clear(encoded)
	var raw [16]byte
	if _, err := io.ReadFull(rand.Reader, raw[:]); err != nil {
		return ErrPinUnavailable
	}
	temporary := ".runner-trust-" + base64.RawURLEncoding.EncodeToString(raw[:]) + ".tmp"
	clear(raw[:])
	fd, err := unix.Openat(directoryFD, temporary, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return ErrPinUnavailable
	}
	removeTemporary := true
	defer func() {
		if removeTemporary {
			_ = unix.Unlinkat(directoryFD, temporary, 0)
		}
	}()
	if unix.Fchown(fd, 0, 0) != nil || unix.Fchmod(fd, 0644) != nil {
		unix.Close(fd)
		return ErrPinUnavailable
	}
	for remaining := encoded; len(remaining) > 0; {
		written, writeErr := unix.Write(fd, remaining)
		if writeErr != nil || written <= 0 {
			unix.Close(fd)
			return ErrPinUnavailable
		}
		remaining = remaining[written:]
	}
	syncErr := unix.Fsync(fd)
	closeErr := unix.Close(fd)
	if syncErr != nil || closeErr != nil {
		return ErrPinUnavailable
	}
	if err := unix.Renameat2(directoryFD, temporary, directoryFD, name, unix.RENAME_NOREPLACE); err != nil {
		if errors.Is(err, unix.EEXIST) {
			installed, readErr := readAt(directoryFD, name)
			if readErr == nil && installed == pin {
				return nil
			}
		}
		return ErrPinUnavailable
	}
	removeTemporary = false
	if unix.Fsync(directoryFD) != nil {
		return ErrPinUnavailable
	}
	return nil
}

// Load validates the root-owned pin file and, when expectedTarget is nonempty,
// requires that it belongs to the runner identity making the request.
func Load(path, expectedTarget string) (Pin, ed25519.PublicKey, error) {
	directoryFD, name, err := openPinParent(path)
	if err != nil {
		return Pin{}, nil, ErrPinUnavailable
	}
	defer unix.Close(directoryFD)
	pin, err := readAt(directoryFD, name)
	if err != nil || expectedTarget != "" && pin.TargetID != expectedTarget {
		return Pin{}, nil, ErrPinUnavailable
	}
	publicKey, err := base64.RawURLEncoding.Strict().DecodeString(pin.PublicKey)
	if err != nil || len(publicKey) != ed25519.PublicKeySize || minecraftremote.Ed25519KeyID(ed25519.PublicKey(publicKey)) != pin.KeyID {
		clear(publicKey)
		return Pin{}, nil, ErrPinUnavailable
	}
	return pin, ed25519.PublicKey(publicKey), nil
}

func newPin(targetID, keyID string, publicKey ed25519.PublicKey) (Pin, error) {
	if !targetPattern.MatchString(targetID) || targetID == "local" || len(publicKey) != ed25519.PublicKeySize ||
		!keyIDPattern.MatchString(keyID) || keyID != minecraftremote.Ed25519KeyID(publicKey) {
		return Pin{}, ErrPinUnavailable
	}
	return Pin{Version: 1, TargetID: targetID, KeyID: keyID,
		PublicKey: base64.RawURLEncoding.EncodeToString(publicKey)}, nil
}

func openPinParent(path string) (int, string, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return -1, "", ErrPinUnavailable
	}
	name := filepath.Base(path)
	if name == "." || name == "/" || name == "" || strings.ContainsAny(name, "/\\") {
		return -1, "", ErrPinUnavailable
	}
	parent := filepath.Dir(path)
	components := strings.Split(strings.TrimPrefix(parent, "/"), "/")
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return -1, "", ErrPinUnavailable
	}
	for _, component := range components {
		if component == "" || component == "." || component == ".." {
			unix.Close(fd)
			return -1, "", ErrPinUnavailable
		}
		next, openErr := unix.Openat(fd, component, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if openErr != nil {
			unix.Close(fd)
			return -1, "", ErrPinUnavailable
		}
		var stat unix.Stat_t
		if unix.Fstat(next, &stat) != nil || stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Uid != 0 ||
			(stat.Mode&0022 != 0 && stat.Mode&unix.S_ISVTX == 0) {
			unix.Close(next)
			unix.Close(fd)
			return -1, "", ErrPinUnavailable
		}
		unix.Close(fd)
		fd = next
	}
	return fd, name, nil
}

func readAt(directoryFD int, name string) (Pin, error) {
	fd, err := unix.Openat(directoryFD, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return Pin{}, err
	}
	file := os.NewFile(uintptr(fd), name)
	if file == nil {
		unix.Close(fd)
		return Pin{}, ErrPinUnavailable
	}
	defer file.Close()
	var stat unix.Stat_t
	if unix.Fstat(fd, &stat) != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Uid != 0 || stat.Gid != 0 ||
		stat.Mode&07777 != 0644 || stat.Nlink != 1 || stat.Size <= 0 || stat.Size > maxPinBytes {
		return Pin{}, ErrPinUnavailable
	}
	encoded, err := io.ReadAll(io.LimitReader(file, maxPinBytes+1))
	if err != nil || len(encoded) == 0 || len(encoded) > maxPinBytes || manifest.ValidateJSON(encoded) != nil {
		clear(encoded)
		return Pin{}, ErrPinUnavailable
	}
	defer clear(encoded)
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	var pin Pin
	if decoder.Decode(&pin) != nil || decoder.Decode(new(any)) != io.EOF || !validPin(pin) {
		return Pin{}, ErrPinUnavailable
	}
	return pin, nil
}

func encodePin(pin Pin) ([]byte, error) {
	if !validPin(pin) {
		return nil, ErrPinUnavailable
	}
	encoded, err := json.Marshal(pin)
	if err != nil || len(encoded) == 0 || len(encoded) > maxPinBytes {
		clear(encoded)
		return nil, ErrPinUnavailable
	}
	return encoded, nil
}

func validPin(pin Pin) bool {
	if pin.Version != 1 || !targetPattern.MatchString(pin.TargetID) || pin.TargetID == "local" || !keyIDPattern.MatchString(pin.KeyID) {
		return false
	}
	publicKey, err := base64.RawURLEncoding.Strict().DecodeString(pin.PublicKey)
	if err != nil || len(publicKey) != ed25519.PublicKeySize || base64.RawURLEncoding.EncodeToString(publicKey) != pin.PublicKey ||
		minecraftremote.Ed25519KeyID(ed25519.PublicKey(publicKey)) != pin.KeyID {
		clear(publicKey)
		return false
	}
	clear(publicKey)
	return true
}
