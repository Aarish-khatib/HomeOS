//go:build !linux

package remote

import (
	"crypto/ed25519"
	"errors"
)

var ErrTransferSigningKeyUnsupported = errors.New("Minecraft transfer signing key storage is supported only on Linux")

func LoadMinecraftTransferSigningKeyPair(_, _ string) (ed25519.PrivateKey, ed25519.PublicKey, error) {
	return nil, nil, ErrTransferSigningKeyUnsupported
}

func CreateMinecraftTransferSigningKeyPair(_, _ string, _ ed25519.PrivateKey) (string, error) {
	return "", ErrTransferSigningKeyUnsupported
}
