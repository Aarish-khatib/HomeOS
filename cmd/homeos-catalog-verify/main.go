package main

import (
	"context"
	"crypto/ed25519"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"homeos/internal/catalog"
)

func main() {
	bundle := flag.String("bundle", "", "directory containing index.json and packages/<sha256>.hospkg")
	sourceID := flag.String("source-id", "", "expected catalog source ID")
	keyPath := flag.String("signing-key", "", "mode-0600 base64url Ed25519 private key used to sign this snapshot")
	flag.Parse()
	if *bundle == "" || *sourceID == "" || *keyPath == "" {
		fail("--bundle, --source-id, and --signing-key are required")
	}
	if !filepath.IsAbs(*bundle) || filepath.Clean(*bundle) != *bundle || !filepath.IsAbs(*keyPath) || filepath.Clean(*keyPath) != *keyPath {
		fail("bundle and signing-key paths must be absolute and normalized")
	}
	privateKey, err := catalog.LoadSigningKey(*keyPath)
	if err != nil {
		fail("load signing key: %v", err)
	}
	verifier, err := catalog.NewVerifier([]catalog.TrustedKey{{SourceID: *sourceID, Public: privateKey.Public().(ed25519.PublicKey)}})
	if err != nil {
		fail("configure local catalog verifier: %v", err)
	}
	verified, err := catalog.VerifyBundle(context.Background(), *bundle, verifier, time.Now().UTC())
	if err != nil {
		fail("verify catalog bundle: %v", err)
	}
	fmt.Printf("Verified catalog source %s generation %d (%d packages, %d bytes, %s).\n",
		verified.Index.SourceID, verified.Index.Generation, verified.PackageCount, verified.TotalBytes, verified.IndexDigest)
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(2)
}
