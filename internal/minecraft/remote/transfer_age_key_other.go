//go:build !linux

package remote

import (
	"errors"
)

const DefaultMinecraftTransferAgeIdentity = "/etc/homeos/minecraft-transfer-age.key"

var ErrMinecraftTransferAgeKeyUnsupported = errors.New("Minecraft transfer age identity storage is supported only on Linux")

type MinecraftTransferAgeRecipient struct {
	KeyID     string
	Recipient string
}

func LoadMinecraftTransferAgeRecipient(string) (MinecraftTransferAgeRecipient, error) {
	return MinecraftTransferAgeRecipient{}, ErrMinecraftTransferAgeKeyUnsupported
}

func CreateMinecraftTransferAgeIdentity(string, string, string) error {
	return ErrMinecraftTransferAgeKeyUnsupported
}
