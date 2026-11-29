package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"flag"
	"fmt"
	"os"
	"strings"

	"homeos/internal/catalog"
)

func main() {
	sourceID := flag.String("source-id", "", "catalog source ID")
	privatePath := flag.String("private-key", "", "new private signing-key file path")
	publicPath := flag.String("public-key", "", "new public trust-key file path")
	flag.Parse()
	if *sourceID == "" || *privatePath == "" || *publicPath == "" || *privatePath == *publicPath {
		fail("source-id, distinct private-key, and public-key paths are required")
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		fail("generate Ed25519 key pair: %v", err)
	}
	privateData := []byte(base64.RawURLEncoding.EncodeToString(private) + "\n")
	publicData := []byte(base64.RawURLEncoding.EncodeToString(public) + "\n")
	if err := createExclusive(*privatePath, privateData, 0o600); err != nil {
		fail("write private key: %v", err)
	}
	if err := createExclusive(*publicPath, publicData, 0o644); err != nil {
		_ = os.Remove(*privatePath)
		fail("write public key: %v", err)
	}
	if _, err := catalog.NewVerifier([]catalog.TrustedKey{{SourceID: *sourceID, Public: public}}); err != nil {
		_ = os.Remove(*privatePath)
		_ = os.Remove(*publicPath)
		fail("validate source ID: %v", err)
	}
	fmt.Printf("Generated catalog key pair for %s (key ID %s). Keep the private key off HomeOS.\n", *sourceID, catalog.KeyID(public))
}

func createExclusive(path string, data []byte, mode os.FileMode) error {
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("path is empty")
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		os.Remove(path)
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		os.Remove(path)
		return err
	}
	return file.Close()
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(2)
}
