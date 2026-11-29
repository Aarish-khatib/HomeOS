//go:build linux

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"homeos/internal/minecraft/remote"
)

func main() {
	if err := run(os.Args[1:], os.Geteuid() == 0, os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "homeos-minecraft-transfer-age-keygen: %v\n", err)
		os.Exit(2)
	}
}

func run(args []string, isRoot bool, output io.Writer) error {
	flags := flag.NewFlagSet("homeos-minecraft-transfer-age-keygen", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	identityPath := flags.String("identity", remote.DefaultMinecraftTransferAgeIdentity, "new root-only HomeOS age identity")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return errors.New("provide only --identity PATH")
	}
	if !isRoot {
		return errors.New("run as root")
	}
	pair, err := remote.GenerateAgeKeyPair()
	if err != nil {
		return errors.New("could not generate the HomeOS transfer age identity")
	}
	defer pair.Clear()
	if err := remote.CreateMinecraftTransferAgeIdentity(*identityPath, pair.KeyID(), pair.SecretIdentity()); err != nil {
		return errors.New("could not create the root-only HomeOS transfer age identity")
	}
	if _, err := fmt.Fprintf(output, "Created HomeOS transfer recipient %s (%s). Keep its private key on this HomeOS host and make a protected offline recovery copy.\n", pair.KeyID(), pair.Recipient()); err != nil {
		return errors.New("could not write safe key-generation confirmation")
	}
	return nil
}
