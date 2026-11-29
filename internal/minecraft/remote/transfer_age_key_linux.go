//go:build linux

package remote

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	DefaultMinecraftTransferAgeIdentity = "/etc/homeos/minecraft-transfer-age.key"
	transferAgeIdentityHeader           = "HOMEOS-MINECRAFT-AGE-RECIPIENT-V1"
	maxTransferAgeIdentityFileBytes     = 256
)

var ErrMinecraftTransferAgeKeyUnsupported = errors.New("Minecraft transfer age identity storage is supported only on Linux")

// MinecraftTransferAgeRecipient contains only the public age-recipient pin.
type MinecraftTransferAgeRecipient struct {
	KeyID     string
	Recipient string
}

// LoadMinecraftTransferAgeRecipient validates the root-only age identity file,
// derives its public recipient, and returns no private identity material.
func LoadMinecraftTransferAgeRecipient(path string) (MinecraftTransferAgeRecipient, error) {
	if validatePlacementKeyPath(path) != nil {
		return MinecraftTransferAgeRecipient{}, errors.New("Minecraft transfer age identity path is invalid")
	}
	directoryFD, err := openPlacementKeyParent(path)
	if err != nil {
		return MinecraftTransferAgeRecipient{}, errors.New("Minecraft transfer age identity directory is unavailable or unprotected")
	}
	defer unix.Close(directoryFD)
	data, err := readRootMinecraftTransferAgeIdentityAt(directoryFD, filepath.Base(path))
	if err != nil {
		return MinecraftTransferAgeRecipient{}, errors.New("Minecraft transfer age identity is unavailable or unprotected")
	}
	defer clear(data)
	lines := strings.Split(string(data), "\n")
	if len(lines) != 4 || lines[0] != transferAgeIdentityHeader || lines[3] != "" {
		return MinecraftTransferAgeRecipient{}, errors.New("Minecraft transfer age identity format is invalid")
	}
	pair, err := ParseAgeKeyPair(lines[1], lines[2])
	if err != nil {
		return MinecraftTransferAgeRecipient{}, errors.New("Minecraft transfer age identity is invalid")
	}
	defer pair.Clear()
	return MinecraftTransferAgeRecipient{KeyID: pair.KeyID(), Recipient: pair.Recipient()}, nil
}

// CreateMinecraftTransferAgeIdentity writes one root-only age identity using
// exclusive synced publication. It never replaces or repairs an existing file.
func CreateMinecraftTransferAgeIdentity(path, keyID, secretIdentity string) error {
	if os.Geteuid() != 0 || validatePlacementKeyPath(path) != nil {
		return errors.New("Minecraft transfer age identity path or caller is invalid")
	}
	pair, err := ParseAgeKeyPair(keyID, secretIdentity)
	if err != nil {
		return errors.New("Minecraft transfer age identity is invalid")
	}
	defer pair.Clear()
	directoryFD, err := openPlacementKeyParent(path)
	if err != nil {
		return errors.New("Minecraft transfer age identity directory is unavailable or unprotected")
	}
	defer unix.Close(directoryFD)
	var directoryStat unix.Stat_t
	if err := unix.Fstat(directoryFD, &directoryStat); err != nil || directoryStat.Mode&unix.S_IFMT != unix.S_IFDIR || directoryStat.Uid != 0 || directoryStat.Mode&0o022 != 0 {
		return errors.New("Minecraft transfer age identity directory must be protected and root-owned")
	}
	secret := []byte(secretIdentity)
	defer clear(secret)
	data := make([]byte, 0, len(transferAgeIdentityHeader)+len(keyID)+len(secret)+3)
	data = append(data, transferAgeIdentityHeader...)
	data = append(data, '\n')
	data = append(data, keyID...)
	data = append(data, '\n')
	data = append(data, secret...)
	data = append(data, '\n')
	defer clear(data)
	if len(data) > maxTransferAgeIdentityFileBytes {
		return errors.New("Minecraft transfer age identity exceeds its size limit")
	}
	if err := writePlacementKeyAt(directoryFD, filepath.Base(path), data, 0o600, 0); err != nil {
		return fmt.Errorf("create Minecraft transfer age identity: %w", err)
	}
	return nil
}

func readRootMinecraftTransferAgeIdentityAt(directoryFD int, name string) ([]byte, error) {
	fd, err := unix.Openat(directoryFD, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	var before unix.Stat_t
	if err := unix.Fstat(fd, &before); err != nil || before.Mode&unix.S_IFMT != unix.S_IFREG || before.Uid != 0 || before.Gid != 0 ||
		before.Mode&0o7777 != 0o600 || before.Nlink != 1 || before.Size == 0 || before.Size > maxTransferAgeIdentityFileBytes {
		return nil, errors.New("age identity ownership, mode, link count, type, or length is invalid")
	}
	data := make([]byte, int(before.Size))
	if _, err := io.ReadFull(placementFDReader{fd: fd}, data); err != nil {
		clear(data)
		return nil, err
	}
	var after unix.Stat_t
	if err := unix.Fstat(fd, &after); err != nil || !samePlacementKeyStat(&before, &after) {
		clear(data)
		return nil, errors.New("age identity changed while being read")
	}
	return data, nil
}
