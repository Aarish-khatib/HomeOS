package catalog

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestSignedOfflineIndexVerifiesPackageAndResolvesDependencies(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	expires := now.Add(24 * time.Hour)
	dependencyPackage, err := SignPackage(indexManifest("database", "1.4.0", nil), "homeos-default", private, now, expires)
	if err != nil {
		t.Fatal(err)
	}
	appPackage, err := SignPackage(indexManifest("photos", "2.1.0", []string{"database"}), "homeos-default", private, now, expires)
	if err != nil {
		t.Fatal(err)
	}
	entries := []IndexEntry{
		{AppID: "photos", Version: "2.1.0", PackageDigest: digestPackage(appPackage), Dependencies: []IndexDependency{{AppID: "database", Version: "1.4.0"}}},
		{AppID: "database", Version: "1.4.0", PackageDigest: digestPackage(dependencyPackage)},
	}
	indexBytes, err := SignIndex(entries, "homeos-default", 1, private, now, expires)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewVerifier([]TrustedKey{{SourceID: "homeos-default", Public: public}})
	if err != nil {
		t.Fatal(err)
	}
	index, err := verifier.VerifyIndex(indexBytes, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("VerifyIndex() error = %v", err)
	}
	duplicateEnvelope := strings.Replace(string(indexBytes), `"generation": 1,`, `"generation": 1, "generation": 1,`, 1)
	if _, err := verifier.VerifyIndex([]byte(duplicateEnvelope), now.Add(time.Minute)); err == nil || !strings.Contains(err.Error(), "duplicate JSON object key") {
		t.Fatal("VerifyIndex() accepted an index envelope with duplicate keys")
	}
	resolved, err := index.Resolve("photos", "2.1.0")
	if err != nil || len(resolved) != 2 || resolved[0].AppID != "database" || resolved[1].AppID != "photos" {
		t.Fatalf("Resolve() = %#v, %v; want dependency-first database, photos", resolved, err)
	}
	tamperedIndex := index
	tamperedIndex.Packages = append([]IndexEntry(nil), index.Packages...)
	tamperedIndex.Packages[0].PackageDigest = fakeDigest('f')
	if _, err := tamperedIndex.Resolve("photos", "2.1.0"); err == nil {
		t.Fatal("Resolve() accepted an index changed after signature verification")
	}
	verified, err := verifier.VerifyIndexedPackage(index, resolved[1], appPackage, now.Add(time.Minute))
	if err != nil || verified.Manifest.AppID != "photos" {
		t.Fatalf("VerifyIndexedPackage() = %#v, %v", verified, err)
	}
	if _, err := verifier.VerifyIndexedPackage(index, resolved[1], append(appPackage, ' '), now.Add(time.Minute)); err == nil {
		t.Fatal("VerifyIndexedPackage() accepted bytes that do not match the index digest")
	}
	if _, err := verifier.VerifyIndex(indexBytes, expires); err == nil {
		t.Fatal("VerifyIndex() accepted an expired snapshot")
	}
}

func TestOfflineIndexResolutionRejectsCyclesMissingPackagesAndVersionConflicts(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	verifier, err := NewVerifier([]TrustedKey{{SourceID: "homeos-default", Public: public}})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		entries []IndexEntry
		want    string
	}{
		{
			name: "cycle",
			entries: []IndexEntry{
				{AppID: "alpha", Version: "1.0.0", PackageDigest: fakeDigest('a'), Dependencies: []IndexDependency{{AppID: "beta", Version: "1.0.0"}}},
				{AppID: "beta", Version: "1.0.0", PackageDigest: fakeDigest('b'), Dependencies: []IndexDependency{{AppID: "alpha", Version: "1.0.0"}}},
			},
			want: "cycle",
		},
		{
			name: "missing target",
			entries: []IndexEntry{
				{AppID: "alpha", Version: "1.0.0", PackageDigest: fakeDigest('a'), Dependencies: []IndexDependency{{AppID: "beta", Version: "1.0.0"}}},
			},
			want: "not present",
		},
		{
			name: "two versions of one dependency",
			entries: []IndexEntry{
				{AppID: "app", Version: "1.0.0", PackageDigest: fakeDigest('a'), Dependencies: []IndexDependency{{AppID: "lib", Version: "1.0.0"}, {AppID: "plug", Version: "1.0.0"}}},
				{AppID: "lib", Version: "1.0.0", PackageDigest: fakeDigest('b')},
				{AppID: "lib", Version: "2.0.0", PackageDigest: fakeDigest('c')},
				{AppID: "plug", Version: "1.0.0", PackageDigest: fakeDigest('d'), Dependencies: []IndexDependency{{AppID: "lib", Version: "2.0.0"}}},
			},
			want: "required at both",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if test.want == "not present" {
				if _, err := canonicalIndexEntries(test.entries); err == nil || !strings.Contains(err.Error(), test.want) {
					t.Fatalf("canonicalIndexEntries() error = %v, want %q", err, test.want)
				}
				return
			}
			indexBytes, err := SignIndex(test.entries, "homeos-default", 1, private, now, now.Add(time.Hour))
			if err != nil {
				t.Fatalf("SignIndex() error = %v", err)
			}
			index, err := verifier.VerifyIndex(indexBytes, now)
			if err != nil {
				t.Fatalf("VerifyIndex() error = %v", err)
			}
			if _, err := index.Resolve("alpha", "1.0.0"); test.name == "cycle" && (err == nil || !strings.Contains(err.Error(), test.want)) {
				t.Fatalf("Resolve(cycle) error = %v, want %q", err, test.want)
			} else if test.name != "cycle" {
				_, err = index.Resolve("app", "1.0.0")
				if err == nil || !strings.Contains(err.Error(), test.want) {
					t.Fatalf("Resolve(conflict) error = %v, want %q", err, test.want)
				}
			}
		})
	}
}

func TestSignIndexRejectsInvalidAndDuplicateEntries(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	entry := IndexEntry{AppID: "demo", Version: "1.0.0", PackageDigest: fakeDigest('a')}
	if _, err := SignIndex([]IndexEntry{entry, entry}, "source", 1, private, now, now.Add(time.Hour)); err == nil {
		t.Fatal("SignIndex() accepted duplicate package versions")
	}
	entry.AppID = "../outside"
	if _, err := SignIndex([]IndexEntry{entry}, "source", 1, private, now, now.Add(time.Hour)); err == nil {
		t.Fatal("SignIndex() accepted path-like app identity")
	}
	entry.AppID = "demo"
	if _, err := SignIndex([]IndexEntry{entry}, "source", 0, private, now, now.Add(time.Hour)); err == nil {
		t.Fatal("SignIndex() accepted a zero generation")
	}
}

func TestSignedIndexAcceptsFourComponentUpstreamReleaseVersions(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	entries := []IndexEntry{
		{AppID: "kavita", Version: "0.9.1.4", PackageDigest: fakeDigest('a'), Dependencies: []IndexDependency{{AppID: "syncthing-files", Version: "1.2.3"}}},
		{AppID: "syncthing-files", Version: "1.2.3", PackageDigest: fakeDigest('b')},
	}
	indexBytes, err := SignIndex(entries, "homeos-default", 1, private, now, now.Add(time.Hour))
	if err != nil {
		t.Fatalf("SignIndex() rejected a four-component upstream release: %v", err)
	}
	verifier, err := NewVerifier([]TrustedKey{{SourceID: "homeos-default", Public: public}})
	if err != nil {
		t.Fatal(err)
	}
	index, err := verifier.VerifyIndex(indexBytes, now)
	if err != nil {
		t.Fatalf("VerifyIndex() rejected a four-component upstream release: %v", err)
	}
	if _, err := index.Resolve("kavita", "0.9.1.4"); err != nil {
		t.Fatalf("Resolve() rejected the exact Kavita release and dependency closure: %v", err)
	}
	entries[0].Version = "0.9.1.4.5"
	if _, err := SignIndex(entries, "homeos-default", 2, private, now, now.Add(time.Hour)); err == nil {
		t.Fatal("SignIndex() accepted an unsupported five-component version")
	}
}

func indexManifest(appID, version string, dependencies []string) []byte {
	quotedDependencies := ""
	if len(dependencies) > 0 {
		quotedDependencies = `,"dependencies":["` + strings.Join(dependencies, `","`) + `"]`
	}
	return []byte(fmt.Sprintf(`{"schemaVersion":1,"appId":%q,"publisher":"test","source":"https://github.com/example/%s","version":%q,"license":"MIT","architectures":["amd64"],"services":[{"name":"web","image":"ghcr.io/example/%s@sha256:%s","resources":{"idleMemoryMiB":64,"expectedMemoryMiB":128,"maxMemoryMiB":512,"expectedDiskMiB":64,"maxDiskMiB":1024,"cpuCores":1}}],"resources":{"idleMemoryMiB":64,"expectedMemoryMiB":128,"maxMemoryMiB":512,"expectedDiskMiB":64,"maxDiskMiB":1024,"cpuCores":1}%s,"updatePolicy":"manual","removalPolicy":"keep-data"}`, appID, appID, version, appID, strings.Repeat("a", 64), quotedDependencies))
}

func digestPackage(data []byte) string {
	digest := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(digest[:])
}

func fakeDigest(value byte) string { return "sha256:" + strings.Repeat(string(value), 64) }
