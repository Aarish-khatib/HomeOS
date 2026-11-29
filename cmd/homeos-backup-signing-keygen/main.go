//go:build linux

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"flag"
	"fmt"
	"os"
	"os/user"
	"strconv"

	"homeos/internal/appbackup"
)

func main() {
	privatePath := flag.String("private-key", appbackup.DefaultSigningKeyPath, "new root-only backup signing key")
	trustDirectory := flag.String("trust-dir", appbackup.DefaultSigningKeysDir, "existing root-managed public-key trust directory")
	flag.Parse()
	if flag.NArg() != 0 || os.Geteuid() != 0 {
		fail("run as root and provide no positional arguments")
	}
	homeosGroup, err := user.LookupGroup("homeos")
	if err != nil {
		fail("look up HomeOS service group: %v", err)
	}
	groupID, err := strconv.Atoi(homeosGroup.Gid)
	if err != nil || groupID < 1 {
		fail("HomeOS service group ID is invalid")
	}
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		fail("generate backup signing key: %v", err)
	}
	keyID, err := appbackup.WriteSigningKeyPair(*privatePath, *trustDirectory, privateKey, groupID)
	if err != nil {
		fail("create backup signing key: %v", err)
	}
	fmt.Printf("Created root-only backup signing key (key ID %s) and trust file in %s. Export the public key through a trusted channel.\n", keyID, *trustDirectory)
}

func fail(format string, values ...any) {
	fmt.Fprintf(os.Stderr, "homeos-backup-signing-keygen: "+format+"\n", values...)
	os.Exit(2)
}
