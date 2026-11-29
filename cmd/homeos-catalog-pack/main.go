package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"homeos/internal/catalog"
)

func main() {
	manifestPath := flag.String("manifest", "", "path to the HomeOS app manifest JSON")
	sourceID := flag.String("source-id", "", "trusted catalog source ID")
	keyPath := flag.String("signing-key", "", "path to the private Ed25519 key file (base64url raw 64 bytes)")
	outputPath := flag.String("output", "", "path for the signed package output")
	ttl := flag.Duration("ttl", 7*24*time.Hour, "package validity duration (maximum 30 days)")
	flag.Parse()
	if *manifestPath == "" || *sourceID == "" || *keyPath == "" || *outputPath == "" {
		fail("manifest, source-id, signing-key, and output are required")
	}
	manifestBytes, err := readBounded(*manifestPath, catalog.MaxPackageBytes)
	if err != nil {
		fail("read manifest: %v", err)
	}
	privateKey, err := catalog.LoadSigningKey(*keyPath)
	if err != nil {
		fail("load signing key: %v", err)
	}
	if *ttl <= 0 || *ttl > catalog.MaxPackageLifetime {
		fail("package TTL must be positive and no longer than 30 days")
	}
	now := time.Now().UTC()
	packageBytes, err := catalog.SignPackage(manifestBytes, *sourceID, privateKey, now, now.Add(*ttl))
	if err != nil {
		fail("sign package: %v", err)
	}
	output, err := os.OpenFile(*outputPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		fail("create signed package without overwriting an existing file: %v", err)
	}
	if _, err := output.Write(packageBytes); err != nil {
		output.Close()
		os.Remove(*outputPath)
		fail("write signed package: %v", err)
	}
	if err := output.Sync(); err != nil {
		output.Close()
		os.Remove(*outputPath)
		fail("sync signed package: %v", err)
	}
	if err := output.Close(); err != nil {
		os.Remove(*outputPath)
		fail("close signed package: %v", err)
	}
	fmt.Println("Signed HomeOS catalog package written.")
}

func readBounded(path string, maximum int64) ([]byte, error) {
	input, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer input.Close()
	data, err := io.ReadAll(io.LimitReader(input, maximum+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maximum {
		return nil, fmt.Errorf("file exceeds %d bytes", maximum)
	}
	return data, nil
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(2)
}
