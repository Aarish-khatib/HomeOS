//go:build linux

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"os"

	"homeos/internal/minecraft/remote"
)

func main() {
	if err := run(os.Args[1:], os.Geteuid() == 0); err != nil {
		fmt.Fprintf(os.Stderr, "homeos-minecraft-transfer-keygen: %v\n", err)
		os.Exit(2)
	}
}

func run(args []string, isRoot bool) error {
	flags := flag.NewFlagSet("homeos-minecraft-transfer-keygen", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	privatePath := flags.String("private-key", remote.DefaultMinecraftTransferSigningPrivateKey, "new root-only transfer signing key")
	publicPath := flags.String("public-key", remote.DefaultMinecraftTransferSigningPublicKey, "public transfer signing key")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return errors.New("provide no positional arguments")
	}
	if !isRoot {
		return errors.New("run as root")
	}
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return errors.New("could not generate the transfer signing key")
	}
	defer clear(privateKey)
	keyID, err := remote.CreateMinecraftTransferSigningKeyPair(*privatePath, *publicPath, privateKey)
	if err != nil {
		return errors.New("could not create the root-only transfer signing key pair")
	}
	fmt.Printf("Created HomeOS Minecraft transfer signing key %s. Keep its private key on this host and distribute the public key only through a trusted pairing channel. This key does not enable transfers by itself.\n", keyID)
	return nil
}
