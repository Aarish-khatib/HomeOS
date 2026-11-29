//go:build linux

package update

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"homeos/internal/catalog"
	"homeos/internal/manifest"
	"homeos/internal/store"
)

func TestLoadCandidateReverifiesAcceptedIndexAndSignedPackage(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	packageBytes, err := catalog.SignPackage(updateManifest("1.3.0"), "homeos-default", privateKey, now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	packageDigest := updateDigest(packageBytes)
	entry := catalog.IndexEntry{AppID: "demo", Version: "1.3.0", PackageDigest: packageDigest}
	indexBytes, err := catalog.SignIndex([]catalog.IndexEntry{entry}, "homeos-default", 1, privateKey, now, now.Add(30*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	bundle := writeUpdateBundle(t, entry, packageBytes, indexBytes)
	database, err := store.Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	cache := filepath.Join(t.TempDir(), "cache")
	verifier, err := catalog.NewVerifier([]catalog.TrustedKey{{SourceID: "homeos-default", Public: publicKey}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := catalog.ImportBundle(ctx, bundle, cache, verifier, database, now); err != nil {
		t.Fatal(err)
	}
	keys := []catalog.TrustedKey{{SourceID: "homeos-default", Public: publicKey}}
	candidate, err := LoadCandidate(ctx, cache, keys, database, CandidateInput{SourceID: "homeos-default", AppID: "demo", Version: "1.3.0"}, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if candidate.Index.Generation != 1 || candidate.Package.Manifest.Version != "1.3.0" || candidate.PackageDigest != packageDigest {
		t.Fatalf("verified candidate = %#v", candidate)
	}
	if _, err := LoadCandidate(ctx, cache, keys, database, CandidateInput{SourceID: "other-source", AppID: "demo", Version: "1.3.0"}, now.Add(time.Minute)); err == nil {
		t.Fatal("candidate was loaded from a different catalog source")
	}
	if _, err := LoadCandidate(ctx, cache, keys, database, CandidateInput{SourceID: "homeos-default", AppID: "demo", Version: "1.2.0"}, now.Add(time.Minute)); err == nil {
		t.Fatal("candidate accepted a version absent from the accepted index")
	}

	wrongKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCandidate(ctx, cache, []catalog.TrustedKey{{SourceID: "homeos-default", Public: wrongKey}}, database,
		CandidateInput{SourceID: "homeos-default", AppID: "demo", Version: "1.3.0"}, now.Add(time.Minute)); err == nil {
		t.Fatal("candidate was accepted after its catalog signing key was replaced")
	}
}

func TestLoadCandidateRejectsTamperedCachedPackageAndExpiredIndex(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	packageBytes, err := catalog.SignPackage(updateManifest("2.0.0"), "homeos-default", privateKey, now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	entry := catalog.IndexEntry{AppID: "demo", Version: "2.0.0", PackageDigest: updateDigest(packageBytes)}
	indexBytes, err := catalog.SignIndex([]catalog.IndexEntry{entry}, "homeos-default", 2, privateKey, now, now.Add(5*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	bundle := writeUpdateBundle(t, entry, packageBytes, indexBytes)
	database, err := store.Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	cache := filepath.Join(t.TempDir(), "cache")
	verifier, err := catalog.NewVerifier([]catalog.TrustedKey{{SourceID: "homeos-default", Public: publicKey}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := catalog.ImportBundle(ctx, bundle, cache, verifier, database, now); err != nil {
		t.Fatal(err)
	}
	packagePath := filepath.Join(cache, "homeos-default", "packages", strings.TrimPrefix(entry.PackageDigest, "sha256:")+".hospkg")
	if err := os.WriteFile(packagePath, []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	keys := []catalog.TrustedKey{{SourceID: "homeos-default", Public: publicKey}}
	if _, err := LoadCandidate(ctx, cache, keys, database, CandidateInput{SourceID: "homeos-default", AppID: "demo", Version: "2.0.0"}, now.Add(time.Minute)); err == nil {
		t.Fatal("tampered cached package was accepted")
	}
	if err := os.WriteFile(packagePath, packageBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCandidate(ctx, cache, keys, database, CandidateInput{SourceID: "homeos-default", AppID: "demo", Version: "2.0.0"}, now.Add(6*time.Minute)); err == nil {
		t.Fatal("expired accepted index was used to update an app")
	}
	if err := database.AcceptCatalogGeneration(ctx, "homeos-default", 3, "sha256:"+strings.Repeat("9", 64)); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCandidate(ctx, cache, keys, database, CandidateInput{SourceID: "homeos-default", AppID: "demo", Version: "2.0.0"}, now.Add(time.Minute)); err == nil {
		t.Fatal("stale cached index was used after a newer generation was accepted")
	}
}

func TestLoadCandidateRechecksPublisherSignatureAgainstAcceptedIndex(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	trustedPublic, trustedPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, untrustedPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	packageBytes, err := catalog.SignPackage(updateManifest("1.3.0"), "homeos-default", untrustedPrivate, now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	entry := catalog.IndexEntry{AppID: "demo", Version: "1.3.0", PackageDigest: updateDigest(packageBytes)}
	indexBytes, err := catalog.SignIndex([]catalog.IndexEntry{entry}, "homeos-default", 1, trustedPrivate, now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	indexDigest := updateDigest(indexBytes)
	cache := t.TempDir()
	if err := os.Chmod(cache, 0o700); err != nil {
		t.Fatal(err)
	}
	packageDirectory := filepath.Join(cache, "homeos-default", "packages")
	indexDirectory := filepath.Join(cache, "homeos-default", "indexes")
	if err := os.MkdirAll(packageDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(indexDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(packageDirectory, strings.TrimPrefix(entry.PackageDigest, "sha256:")+".hospkg"), packageBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(indexDirectory, strings.TrimPrefix(indexDigest, "sha256:")+".json"), indexBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	database, err := store.Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.AcceptCatalogGeneration(ctx, "homeos-default", 1, indexDigest); err != nil {
		t.Fatal(err)
	}
	_, err = LoadCandidate(ctx, cache, []catalog.TrustedKey{{SourceID: "homeos-default", Public: trustedPublic}}, database,
		CandidateInput{SourceID: "homeos-default", AppID: "demo", Version: "1.3.0"}, now.Add(time.Minute))
	if err == nil || !strings.Contains(err.Error(), "reverify indexed update package") {
		t.Fatalf("candidate accepted a package signed by an untrusted publisher key: %v", err)
	}
}

func TestCompareSemanticVersionsFollowsPrereleaseAndBuildOrdering(t *testing.T) {
	for _, test := range []struct {
		left, right string
		want        int
	}{
		{"1.2.3-alpha.1", "1.2.3-alpha.2", -1},
		{"1.2.3-alpha.2", "1.2.3-alpha.beta", -1},
		{"1.2.3-rc.1", "1.2.3", -1},
		{"1.2.3", "1.2.4-rc.1", -1},
		{"1.2.3+one", "1.2.3+two", 0},
		{"1.2.3", "2.0.0", -1},
	} {
		got, err := compareSemanticVersions(test.left, test.right)
		if err != nil || got != test.want {
			t.Errorf("compareSemanticVersions(%q,%q) = %d, %v; want %d", test.left, test.right, got, err, test.want)
		}
	}
	for _, invalid := range []string{"01.2.3", "1.2", "1.2.3-alpha..1", "1.2.3-01", " 1.2.3"} {
		if _, err := compareSemanticVersions("1.2.3", invalid); err == nil {
			t.Errorf("compareSemanticVersions accepted invalid target %q", invalid)
		}
	}
}

func TestValidateUpdateRequiresStoppedSameIdentityAndStorageLayout(t *testing.T) {
	oldManifest, err := manifest.Parse(updateManifest("1.2.3"))
	if err != nil {
		t.Fatal(err)
	}
	oldManifest.Services[0].Storage = []manifest.StorageMount{{Name: "data", ContainerPath: "/var/lib/demo"}}
	oldBytes, _ := json.Marshal(oldManifest)
	oldDigest, _ := oldManifest.Digest()
	current := store.App{ID: oldManifest.AppID, Version: oldManifest.Version, Digest: oldDigest, State: "stopped", Manifest: oldBytes}
	target := oldManifest
	target.Services = append([]manifest.Service(nil), oldManifest.Services...)
	target.Services[0].Storage = append([]manifest.StorageMount(nil), oldManifest.Services[0].Storage...)
	target.Version = "1.3.0"
	target.Services[0].Image = "ghcr.io/example/demo@sha256:" + strings.Repeat("b", 64)
	targetDigest, _ := target.Digest()
	if err := ValidateUpdate(current, target, targetDigest); err != nil {
		t.Fatalf("valid update was rejected: %v", err)
	}

	cases := []struct {
		name   string
		app    store.App
		target manifest.Manifest
		digest string
	}{
		{name: "not stopped", app: withAppState(current, "running"), target: target, digest: targetDigest},
		{name: "different app", app: current, target: withTarget(target, func(value *manifest.Manifest) { value.AppID = "other-app" }), digest: targetDigest},
		{name: "publisher change", app: current, target: withTarget(target, func(value *manifest.Manifest) { value.Publisher = "another-publisher" }), digest: targetDigest},
		{name: "source change", app: current, target: withTarget(target, func(value *manifest.Manifest) { value.Source = "https://github.com/other/demo" }), digest: targetDigest},
		{name: "version rollback", app: current, target: withTarget(target, func(value *manifest.Manifest) { value.Version = "1.2.2" }), digest: ""},
		{name: "version equality with build metadata", app: current, target: withTarget(target, func(value *manifest.Manifest) { value.Version = "1.2.3+repacked" }), digest: ""},
		{name: "added storage", app: current, target: withTarget(target, func(value *manifest.Manifest) {
			value.Services[0].Storage = append(value.Services[0].Storage, manifest.StorageMount{Name: "cache", ContainerPath: "/cache"})
		}), digest: ""},
		{name: "changed mount path", app: current, target: withTarget(target, func(value *manifest.Manifest) { value.Services[0].Storage[0].ContainerPath = "/data" }), digest: ""},
		{name: "digest mismatch", app: current, target: target, digest: "sha256:" + strings.Repeat("f", 64)},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			digest := test.digest
			if digest == "" {
				digest, _ = test.target.Digest()
			}
			if err := ValidateUpdate(test.app, test.target, digest); err == nil {
				t.Fatal("unsafe update was accepted")
			}
		})
	}
}

func withAppState(app store.App, state string) store.App {
	app.State = state
	return app
}

func withTarget(app manifest.Manifest, update func(*manifest.Manifest)) manifest.Manifest {
	encoded, _ := json.Marshal(app)
	copyOf, _ := manifest.Parse(encoded)
	update(&copyOf)
	return copyOf
}

func writeUpdateBundle(t *testing.T, entry catalog.IndexEntry, packageBytes, indexBytes []byte) string {
	t.Helper()
	bundle := filepath.Join(t.TempDir(), "bundle")
	if err := os.Mkdir(bundle, 0o700); err != nil {
		t.Fatal(err)
	}
	packages := filepath.Join(bundle, "packages")
	if err := os.Mkdir(packages, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundle, "index.json"), indexBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	packagePath := filepath.Join(packages, strings.TrimPrefix(entry.PackageDigest, "sha256:")+".hospkg")
	if err := os.WriteFile(packagePath, packageBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	return bundle
}

func updateDigest(data []byte) string {
	digest := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(digest[:])
}

func updateManifest(version string) []byte {
	return []byte(`{"schemaVersion":1,"appId":"demo","publisher":"test-publisher","source":"https://github.com/example/demo","version":"` + version + `","license":"MIT","architectures":["amd64"],"services":[{"name":"web","image":"ghcr.io/example/demo@sha256:` + strings.Repeat("a", 64) + `","resources":{"idleMemoryMiB":32,"expectedMemoryMiB":64,"maxMemoryMiB":128,"expectedDiskMiB":128,"maxDiskMiB":1024,"cpuCores":1}}],"resources":{"idleMemoryMiB":32,"expectedMemoryMiB":64,"maxMemoryMiB":128,"expectedDiskMiB":128,"maxDiskMiB":1024,"cpuCores":1},"updatePolicy":"manual","removalPolicy":"keep-data"}`)
}
