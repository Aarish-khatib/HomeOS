package catalog

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"homeos/internal/store"
)

func TestImportBundleVerifiesCachesAndPersistsMonotonicGeneration(t *testing.T) {
	ctx := context.Background()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewVerifier([]TrustedKey{{SourceID: "homeos-default", Public: public}})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	packageBytes, err := SignPackage(indexManifest("demo", "1.0.0", nil), "homeos-default", private, now, now.Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	entry := IndexEntry{AppID: "demo", Version: "1.0.0", PackageDigest: digestPackage(packageBytes)}
	bundle := filepath.Join(t.TempDir(), "bundle")
	if err := os.Mkdir(bundle, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(bundle, "packages"), 0o700); err != nil {
		t.Fatal(err)
	}
	packagePath := filepath.Join(bundle, "packages", strings.TrimPrefix(entry.PackageDigest, "sha256:")+".hospkg")
	if err := os.WriteFile(packagePath, packageBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	writeIndex := func(generation uint64, expires time.Time) []byte {
		t.Helper()
		indexBytes, err := SignIndex([]IndexEntry{entry}, "homeos-default", generation, private, now, expires)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(bundle, "index.json"), indexBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		return indexBytes
	}
	index1 := writeIndex(1, now.Add(12*time.Hour))
	database, err := store.Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	cache := filepath.Join(t.TempDir(), "catalog-cache")
	result, err := ImportBundle(ctx, bundle, cache, verifier, database, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("ImportBundle() error = %v", err)
	}
	if result.Index.Generation != 1 || result.PackageCount != 1 || result.IndexDigest != contentDigest(index1) {
		t.Fatalf("import result = %#v", result)
	}
	cachedPackage := filepath.Join(cache, "homeos-default", "packages", strings.TrimPrefix(entry.PackageDigest, "sha256:")+".hospkg")
	cachedBytes, err := os.ReadFile(cachedPackage)
	if err != nil || contentDigest(cachedBytes) != entry.PackageDigest {
		t.Fatalf("cached package digest = %q, err=%v", contentDigest(cachedBytes), err)
	}
	if info, err := os.Stat(cachedPackage); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("cached package mode = %v, err=%v; want 0600", info, err)
	}
	cachedPackageDir := filepath.Dir(cachedPackage)
	if err := os.Chmod(cachedPackageDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadCachedPackage(cache, "homeos-default", entry.PackageDigest); err == nil || !strings.Contains(err.Error(), "permissions") {
		t.Fatalf("ReadCachedPackage() accepted a cache directory accessible to other users: %v", err)
	}
	if err := os.Chmod(cachedPackageDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := ImportBundle(ctx, bundle, cache, verifier, database, now.Add(time.Minute)); err != nil {
		t.Fatalf("idempotent import error = %v", err)
	}
	index2 := writeIndex(2, now.Add(6*time.Hour))
	if _, err := ImportBundle(ctx, bundle, cache, verifier, database, now.Add(time.Minute)); err != nil {
		t.Fatalf("newer generation import error = %v", err)
	}
	indexes, err := LoadAcceptedIndexes(ctx, cache, []TrustedKey{{SourceID: "homeos-default", Public: public}}, database, now.Add(time.Minute))
	if err != nil || len(indexes) != 1 || indexes["homeos-default"].Generation != 2 || !indexes["homeos-default"].ValidAt(now.Add(time.Minute)) {
		t.Fatalf("LoadAcceptedIndexes() = %#v, %v", indexes, err)
	}
	writeIndex(1, now.Add(12*time.Hour))
	if _, err := ImportBundle(ctx, bundle, cache, verifier, database, now.Add(time.Minute)); err == nil || !strings.Contains(err.Error(), "rollback") {
		t.Fatalf("older snapshot import error = %v, want rollback rejection", err)
	}
	writeIndex(2, now.Add(3*time.Hour))
	if _, err := ImportBundle(ctx, bundle, cache, verifier, database, now.Add(time.Minute)); err == nil || !strings.Contains(err.Error(), "same-generation substitution") {
		t.Fatalf("same-generation substitution error = %v, want rejection", err)
	}
	accepted, digest, exists, err := database.GetCatalogGeneration(ctx, "homeos-default")
	if err != nil || !exists || accepted != 2 || digest != contentDigest(index2) {
		t.Fatalf("accepted generation = (%d,%q,%v,%v)", accepted, digest, exists, err)
	}
}

func TestVerifyBundleRejectsMismatchedSharedVolumeExport(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewVerifier([]TrustedKey{{SourceID: "homeos-default", Public: public}})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	sourceValue := map[string]any{}
	if err := json.Unmarshal(indexManifest("source-app", "1.0.0", nil), &sourceValue); err != nil {
		t.Fatal(err)
	}
	sourceValue["services"].([]any)[0].(map[string]any)["storage"] = []any{map[string]any{"name": "library", "containerPath": "/data"}}
	sourceValue["volumeExports"] = []any{map[string]any{"name": "movies", "volume": "library", "subpath": "Movies"}}
	sourceBytes, err := json.Marshal(sourceValue)
	if err != nil {
		t.Fatal(err)
	}
	consumerValue := map[string]any{}
	if err := json.Unmarshal(indexManifest("consumer-app", "1.0.0", []string{"source-app"}), &consumerValue); err != nil {
		t.Fatal(err)
	}
	consumerValue["services"].([]any)[0].(map[string]any)["sharedStorage"] = []any{map[string]any{
		"name": "movies", "containerPath": "/data/movies", "sourceApp": "source-app", "sourceExport": "movies",
		"sourceVolume": "library", "sourceSubpath": "Other",
	}}
	consumerBytes, err := json.Marshal(consumerValue)
	if err != nil {
		t.Fatal(err)
	}
	sourcePackage, err := SignPackage(sourceBytes, "homeos-default", private, now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	consumerPackage, err := SignPackage(consumerBytes, "homeos-default", private, now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	entries := []IndexEntry{
		{AppID: "source-app", Version: "1.0.0", PackageDigest: digestPackage(sourcePackage)},
		{AppID: "consumer-app", Version: "1.0.0", PackageDigest: digestPackage(consumerPackage), Dependencies: []IndexDependency{{AppID: "source-app", Version: "1.0.0"}}},
	}
	bundle := filepath.Join(t.TempDir(), "bundle")
	packages := filepath.Join(bundle, "packages")
	if err := os.MkdirAll(packages, 0o700); err != nil {
		t.Fatal(err)
	}
	for index, packageBytes := range [][]byte{sourcePackage, consumerPackage} {
		path := filepath.Join(packages, strings.TrimPrefix(entries[index].PackageDigest, "sha256:")+".hospkg")
		if err := os.WriteFile(path, packageBytes, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	indexBytes, err := SignIndex(entries, "homeos-default", 1, private, now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundle, "index.json"), indexBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyBundle(context.Background(), bundle, verifier, now.Add(time.Minute)); err == nil || !strings.Contains(err.Error(), "shared-volume dependency closure") {
		t.Fatalf("VerifyBundle() error = %v, want mismatched export rejection", err)
	}

	consumerValue["services"].([]any)[0].(map[string]any)["sharedStorage"].([]any)[0].(map[string]any)["sourceSubpath"] = "Movies"
	consumerBytes, err = json.Marshal(consumerValue)
	if err != nil {
		t.Fatal(err)
	}
	consumerPackage, err = SignPackage(consumerBytes, "homeos-default", private, now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	oldPackagePath := filepath.Join(packages, strings.TrimPrefix(entries[1].PackageDigest, "sha256:")+".hospkg")
	entries[1].PackageDigest = digestPackage(consumerPackage)
	newPackagePath := filepath.Join(packages, strings.TrimPrefix(entries[1].PackageDigest, "sha256:")+".hospkg")
	if err := os.WriteFile(newPackagePath, consumerPackage, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(oldPackagePath); err != nil {
		t.Fatal(err)
	}
	indexBytes, err = SignIndex(entries, "homeos-default", 1, private, now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundle, "index.json"), indexBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if verified, err := VerifyBundle(context.Background(), bundle, verifier, now.Add(time.Minute)); err != nil || verified.PackageCount != 2 {
		t.Fatalf("VerifyBundle() rejected the exact signed export closure: %#v, %v", verified, err)
	}
}

func TestVerifyBundleIsReadOnlyAndRejectsTamperedPackages(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewVerifier([]TrustedKey{{SourceID: "homeos-default", Public: public}})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	packageBytes, err := SignPackage(indexManifest("demo", "1.0.0", nil), "homeos-default", private, now, now.Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	entry := IndexEntry{AppID: "demo", Version: "1.0.0", PackageDigest: digestPackage(packageBytes)}
	bundle := filepath.Join(t.TempDir(), "bundle")
	if err := os.Mkdir(bundle, 0o700); err != nil {
		t.Fatal(err)
	}
	packages := filepath.Join(bundle, "packages")
	if err := os.Mkdir(packages, 0o700); err != nil {
		t.Fatal(err)
	}
	packagePath := filepath.Join(packages, strings.TrimPrefix(entry.PackageDigest, "sha256:")+".hospkg")
	if err := os.WriteFile(packagePath, packageBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	indexBytes, err := SignIndex([]IndexEntry{entry}, "homeos-default", 1, private, now, now.Add(12*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	indexPath := filepath.Join(bundle, "index.json")
	if err := os.WriteFile(indexPath, indexBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	verified, err := VerifyBundle(context.Background(), bundle, verifier, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("VerifyBundle() error = %v", err)
	}
	if verified.Index.SourceID != "homeos-default" || verified.Index.Generation != 1 || verified.PackageCount != 1 || verified.TotalBytes != int64(len(indexBytes)+len(packageBytes)) || verified.IndexDigest != contentDigest(indexBytes) {
		t.Fatalf("verified result = %#v", verified)
	}
	entries, err := os.ReadDir(bundle)
	if err != nil || len(entries) != 2 || entries[0].Name() != "index.json" || entries[1].Name() != "packages" {
		t.Fatalf("verification changed bundle entries: %#v, err=%v", entries, err)
	}
	if err := os.WriteFile(packagePath, []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyBundle(context.Background(), bundle, verifier, now.Add(time.Minute)); err == nil || !strings.Contains(err.Error(), "digest") {
		t.Fatalf("VerifyBundle() accepted a tampered package: %v", err)
	}
}

func TestImportBundleRejectsSymlinkedArtifactWithoutAdvancingGeneration(t *testing.T) {
	ctx := context.Background()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewVerifier([]TrustedKey{{SourceID: "homeos-default", Public: public}})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	packageBytes, err := SignPackage(indexManifest("demo", "1.0.0", nil), "homeos-default", private, now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	entry := IndexEntry{AppID: "demo", Version: "1.0.0", PackageDigest: digestPackage(packageBytes)}
	bundle := filepath.Join(t.TempDir(), "bundle")
	if err := os.Mkdir(bundle, 0o700); err != nil {
		t.Fatal(err)
	}
	packages := filepath.Join(bundle, "packages")
	if err := os.Mkdir(packages, 0o700); err != nil {
		t.Fatal(err)
	}
	indexBytes, err := SignIndex([]IndexEntry{entry}, "homeos-default", 1, private, now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundle, "index.json"), indexBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	external := filepath.Join(t.TempDir(), "outside.hospkg")
	if err := os.WriteFile(external, packageBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(packages, strings.TrimPrefix(entry.PackageDigest, "sha256:")+".hospkg")
	if err := os.Symlink(external, linkPath); err != nil {
		t.Skipf("symlink creation is unavailable: %v", err)
	}
	database, err := store.Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if _, err := ImportBundle(ctx, bundle, filepath.Join(t.TempDir(), "cache"), verifier, database, now.Add(time.Minute)); err == nil {
		t.Fatal("ImportBundle() followed a symlinked package artifact")
	}
	if generation, _, exists, err := database.GetCatalogGeneration(ctx, "homeos-default"); err != nil || exists || generation != 0 {
		t.Fatalf("symlink import advanced accepted generation: %d %v %v", generation, exists, err)
	}
}
