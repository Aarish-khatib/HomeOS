package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"

	"homeos/internal/catalog"
	"homeos/internal/store"
)

func main() {
	unix.Umask(0o027)
	bundle := flag.String("bundle", "", "directory containing index.json and packages/<sha256>.hospkg")
	cacheDirectory := flag.String("cache-dir", "/var/lib/homeos/catalog", "private HomeOS catalog cache directory")
	databasePath := flag.String("database", "/var/lib/homeos/homeos.db", "HomeOS state database path")
	trustedKeysDirectory := flag.String("trusted-keys-dir", "/etc/homeos/catalog-keys", "root-managed catalog public keys directory")
	flag.Parse()
	if *bundle == "" {
		fail("--bundle directory is required")
	}
	for name, path := range map[string]string{"bundle": *bundle, "cache directory": *cacheDirectory,
		"database": *databasePath, "trusted keys directory": *trustedKeysDirectory} {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			fail("%s path must be absolute and normalized", name)
		}
	}
	trustedKeys, err := catalog.LoadTrustedKeys(*trustedKeysDirectory)
	if err != nil {
		fail("load trusted catalog keys: %v", err)
	}
	verifier, err := catalog.NewVerifier(trustedKeys)
	if err != nil {
		fail("configure catalog verifier: %v", err)
	}
	ctx := context.Background()
	database, err := store.OpenHomeOS(ctx, *databasePath)
	if err != nil {
		fail("open HomeOS state database: %v", err)
	}
	defer database.Close()
	result, err := catalog.ImportBundle(ctx, *bundle, *cacheDirectory, verifier, database, time.Now())
	if err != nil {
		fail("import catalog bundle: %v", err)
	}
	fmt.Printf("Imported catalog source %s generation %d (%d packages, %d bytes, %s).\n",
		result.Index.SourceID, result.Index.Generation, result.PackageCount, result.TotalBytes, result.IndexDigest)
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(2)
}
