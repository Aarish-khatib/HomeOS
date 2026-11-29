//go:build linux

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/user"
	"strconv"

	"homeos/internal/minecraft/remote"
)

func main() {
	if err := run(os.Args[1:], lookupSigningGroupID); err != nil {
		fmt.Fprintf(os.Stderr, "homeos-minecraft-placement-keygen: %v\n", err)
		os.Exit(2)
	}
}

func run(args []string, lookupGroupID func() (int, error)) error {
	flags := flag.NewFlagSet("homeos-minecraft-placement-keygen", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	privatePath := flags.String("private-key", remote.DefaultMinecraftPlacementSigningPrivateKey, "new private signing-key file")
	publicPath := flags.String("public-key", remote.DefaultMinecraftPlacementSigningPublicKey, "new public trust-key file")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return errors.New("provide no positional arguments")
	}
	if os.Geteuid() != 0 {
		return errors.New("run as root")
	}
	if lookupGroupID == nil {
		return errors.New("dedicated signing group lookup is unavailable")
	}
	groupID, err := lookupGroupID()
	if err != nil || groupID <= 0 {
		return errors.New("dedicated HomeOS Minecraft signing group is unavailable")
	}
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return errors.New("could not generate the placement signing key")
	}
	defer clear(privateKey)
	keyID, err := remote.CreateMinecraftPlacementSigningKeyPair(*privatePath, *publicPath, groupID, privateKey)
	if err != nil {
		return fmt.Errorf("could not create the placement signing-key pair: %w", err)
	}
	fmt.Printf("Created HomeOS Minecraft placement signing key %s. The private key is limited to the homeos service group; distribute the public key to paired targets through a trusted channel. The key is not used until remote-stop integration is enabled.\n", keyID)
	return nil
}

func lookupSigningGroupID() (int, error) {
	group, err := user.LookupGroup(remote.MinecraftPlacementSigningGroup)
	if err != nil {
		return 0, err
	}
	groupID, err := strconv.Atoi(group.Gid)
	if err != nil {
		return 0, err
	}
	return groupID, nil
}
