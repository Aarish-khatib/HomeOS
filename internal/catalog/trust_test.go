package catalog

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"homeos/internal/manifest"
)

func TestVerifierAcceptsPinnedOfflinePackageAndRejectsTampering(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuedAt := time.Now().UTC().Truncate(time.Second)
	expiresAt := issuedAt.Add(7 * 24 * time.Hour)
	app := `{"schemaVersion":1,"appId":"demo","publisher":"test","source":"https://github.com/example/demo","version":"1.2.3","license":"MIT","architectures":["amd64"],"services":[{"name":"web","image":"ghcr.io/example/demo@sha256:` + strings.Repeat("a", 64) + `","environment":[{"name":"PUBLIC_MODE","value":"local"}],"resources":{"idleMemoryMiB":64,"expectedMemoryMiB":128,"maxMemoryMiB":512,"expectedDiskMiB":64,"maxDiskMiB":1024,"cpuCores":1}}],"resources":{"idleMemoryMiB":64,"expectedMemoryMiB":128,"maxMemoryMiB":512,"expectedDiskMiB":64,"maxDiskMiB":1024,"cpuCores":1},"updatePolicy":"manual","removalPolicy":"keep-data"}`
	parsed := json.RawMessage(app)
	appManifest, err := manifest.Parse(parsed)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := appManifest.Digest()
	if err != nil {
		t.Fatal(err)
	}
	keyID := KeyID(public)
	payload, err := signingPayload("homeos-default", keyID, issuedAt, expiresAt, digest)
	if err != nil {
		t.Fatal(err)
	}
	envelope := Package{SchemaVersion: SchemaVersion, SourceID: "homeos-default", KeyID: keyID,
		IssuedAt: issuedAt, ExpiresAt: expiresAt, Manifest: parsed,
		Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, payload))}
	raw, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewVerifier([]TrustedKey{{SourceID: "homeos-default", Public: public}})
	if err != nil {
		t.Fatal(err)
	}
	verified, err := verifier.Verify(raw, issuedAt.Add(time.Hour))
	if err != nil || verified.Manifest.AppID != "demo" || verified.Digest != digest {
		t.Fatalf("Verify() = %#v, %v", verified, err)
	}
	if len(verified.Manifest.Services[0].Environment) != 1 || verified.Manifest.Services[0].Environment[0].Name != "PUBLIC_MODE" || verified.Manifest.Services[0].Environment[0].Value != "local" {
		t.Fatalf("verified public environment = %#v", verified.Manifest.Services[0].Environment)
	}
	tampered := strings.Replace(string(raw), `"version":"1.2.3"`, `"version":"1.2.4"`, 1)
	if _, err := verifier.Verify([]byte(tampered), issuedAt.Add(time.Hour)); err == nil {
		t.Fatal("Verify() accepted a package whose manifest changed after signing")
	}
	tamperedSetting := strings.Replace(string(raw), `"value":"local"`, `"value":"attacker-controlled"`, 1)
	if _, err := verifier.Verify([]byte(tamperedSetting), issuedAt.Add(time.Hour)); err == nil {
		t.Fatal("Verify() accepted a package whose public environment setting changed after signing")
	}
	if _, err := verifier.Verify(raw, expiresAt); err == nil {
		t.Fatal("Verify() accepted an expired catalog package")
	}
	wrongPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	wrongVerifier, err := NewVerifier([]TrustedKey{{SourceID: "homeos-default", Public: wrongPublic}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrongVerifier.Verify(raw, issuedAt.Add(time.Hour)); err == nil {
		t.Fatal("Verify() accepted an untrusted signing key")
	}
	signedPackage, err := SignPackage(parsed, "homeos-default", private, issuedAt, expiresAt)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.Verify(signedPackage, issuedAt.Add(time.Hour)); err != nil {
		t.Fatalf("SignPackage() output failed verification: %v", err)
	}
	duplicateEnvelope := strings.Replace(string(signedPackage), `"sourceId": "homeos-default",`, `"sourceId": "homeos-default", "sourceId": "homeos-default",`, 1)
	if _, err := verifier.Verify([]byte(duplicateEnvelope), issuedAt.Add(time.Hour)); err == nil || !strings.Contains(err.Error(), "duplicate JSON object key") {
		t.Fatal("Verify() accepted a signed package envelope with duplicate keys")
	}
	packageText := string(signedPackage)
	fieldStart := strings.Index(packageText, `"appId"`)
	if fieldStart < 0 {
		t.Fatal("signed package does not contain the manifest appId field")
	}
	fieldEndRelative := strings.Index(packageText[fieldStart:], ",")
	if fieldEndRelative < 0 {
		t.Fatal("signed package does not contain the manifest appId field")
	}
	fieldEnd := fieldStart + fieldEndRelative
	field := packageText[fieldStart:fieldEnd]
	duplicateManifest := packageText[:fieldEnd] + "," + field + packageText[fieldEnd:]
	if _, err := verifier.Verify([]byte(duplicateManifest), issuedAt.Add(time.Hour)); err == nil || !strings.Contains(err.Error(), "duplicate JSON object key") {
		t.Fatal("Verify() accepted a signed package manifest with duplicate keys")
	}
}

func TestLoadTrustedKeysRejectsWritableDirectoryAndAcceptsPrivateKeyFile(t *testing.T) {
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	path := filepath.Join(directory, "homeos-default.pub")
	if err := os.WriteFile(path, []byte(base64.RawURLEncoding.EncodeToString(public)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	keys, err := LoadTrustedKeys(directory)
	if err != nil || len(keys) != 1 || keys[0].KeyID != KeyID(public) {
		t.Fatalf("LoadTrustedKeys() = %#v, %v", keys, err)
	}
	if _, err := LoadTrustedKeys(filepath.Join(directory, "missing")); err != nil {
		t.Fatalf("LoadTrustedKeys(missing directory) = %v, want empty trust set", err)
	}
	if err := os.Chmod(directory, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTrustedKeys(directory); err == nil {
		t.Fatal("LoadTrustedKeys() accepted a group/world-writable trust directory")
	}
}

func TestCatalogTrustAllowsOverlappingKeyRotationAndExplicitRetirement(t *testing.T) {
	oldPublic, oldPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	newPublic, newPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	expires := now.Add(24 * time.Hour)
	manifestBytes := []byte(`{"schemaVersion":1,"appId":"demo","publisher":"test","source":"https://github.com/example/demo","version":"1.2.3","license":"MIT","architectures":["amd64"],"services":[{"name":"web","image":"ghcr.io/example/demo@sha256:` + strings.Repeat("a", 64) + `","resources":{"idleMemoryMiB":64,"expectedMemoryMiB":128,"maxMemoryMiB":512,"expectedDiskMiB":64,"maxDiskMiB":1024,"cpuCores":1}}],"resources":{"idleMemoryMiB":64,"expectedMemoryMiB":128,"maxMemoryMiB":512,"expectedDiskMiB":64,"maxDiskMiB":1024,"cpuCores":1},"updatePolicy":"manual","removalPolicy":"keep-data"}`)
	oldPackage, err := SignPackage(manifestBytes, "homeos-default", oldPrivate, now, expires)
	if err != nil {
		t.Fatal(err)
	}
	newPackage, err := SignPackage(manifestBytes, "homeos-default", newPrivate, now, expires)
	if err != nil {
		t.Fatal(err)
	}
	entries := []IndexEntry{{AppID: "demo", Version: "1.2.3", PackageDigest: digestPackage(newPackage)}}
	oldIndex, err := SignIndex(entries, "homeos-default", 1, oldPrivate, now, expires)
	if err != nil {
		t.Fatal(err)
	}
	newIndex, err := SignIndex(entries, "homeos-default", 2, newPrivate, now, expires)
	if err != nil {
		t.Fatal(err)
	}

	trustDir := t.TempDir()
	writePublic := func(path string, public ed25519.PublicKey) {
		t.Helper()
		if err := os.WriteFile(path, []byte(base64.RawURLEncoding.EncodeToString(public)+"\n"), 0o640); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	writePublic(filepath.Join(trustDir, "homeos-default.pub"), oldPublic)
	keyDir := filepath.Join(trustDir, "homeos-default")
	if err := os.Mkdir(keyDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(keyDir, 0o750); err != nil {
		t.Fatal(err)
	}
	writePublic(filepath.Join(keyDir, KeyID(newPublic)+".pub"), newPublic)
	keys, err := LoadTrustedKeys(trustDir)
	if err != nil || len(keys) != 2 {
		t.Fatalf("LoadTrustedKeys() = %#v, %v; want overlapping old and new keys", keys, err)
	}
	verifier, err := NewVerifier(keys)
	if err != nil {
		t.Fatalf("NewVerifier() rejected overlapping keys: %v", err)
	}
	for name, signed := range map[string][]byte{"old package": oldPackage, "new package": newPackage} {
		if _, err := verifier.Verify(signed, now.Add(time.Minute)); err != nil {
			t.Errorf("overlap verifier rejected %s: %v", name, err)
		}
	}
	for name, signed := range map[string][]byte{"old index": oldIndex, "new index": newIndex} {
		if _, err := verifier.VerifyIndex(signed, now.Add(time.Minute)); err != nil {
			t.Errorf("overlap verifier rejected %s: %v", name, err)
		}
	}

	wrongKeyIDPackage := strings.Replace(string(newPackage), `"keyId": "`+KeyID(newPublic)+`"`, `"keyId": "`+KeyID(oldPublic)+`"`, 1)
	if _, err := verifier.Verify([]byte(wrongKeyIDPackage), now.Add(time.Minute)); err == nil {
		t.Fatal("package with a substituted key ID was accepted")
	}
	wrongSourceIndex, err := SignIndex(entries, "other-source", 1, newPrivate, now, expires)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.VerifyIndex(wrongSourceIndex, now.Add(time.Minute)); err == nil {
		t.Fatal("key was accepted for a source it was not enrolled for")
	}
	if _, err := NewVerifier([]TrustedKey{{SourceID: "homeos-default", Public: oldPublic}, {SourceID: "homeos-default", Public: oldPublic}}); err == nil {
		t.Fatal("duplicate source/key pair was accepted")
	}

	if err := os.Remove(filepath.Join(trustDir, "homeos-default.pub")); err != nil {
		t.Fatal(err)
	}
	newKeys, err := LoadTrustedKeys(trustDir)
	if err != nil || len(newKeys) != 1 || newKeys[0].KeyID != KeyID(newPublic) {
		t.Fatalf("LoadTrustedKeys() after retiring old key = %#v, %v", newKeys, err)
	}
	newOnly, err := NewVerifier(newKeys)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newOnly.Verify(newPackage, now.Add(time.Minute)); err != nil {
		t.Fatalf("new key failed after old-key retirement: %v", err)
	}
	if _, err := newOnly.Verify(oldPackage, now.Add(time.Minute)); err == nil {
		t.Fatal("old package remained trusted after explicit key retirement")
	}
	if _, err := newOnly.VerifyIndex(newIndex, now.Add(time.Minute)); err != nil {
		t.Fatalf("new index failed after old-key retirement: %v", err)
	}
	if _, err := newOnly.VerifyIndex(oldIndex, now.Add(time.Minute)); err == nil {
		t.Fatal("old index remained trusted after explicit key retirement")
	}
}

func TestLoadTrustedKeysRejectsMismatchedRotatedKeyFilename(t *testing.T) {
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	keyDir := filepath.Join(directory, "homeos-default")
	if err := os.Mkdir(keyDir, 0o750); err != nil {
		t.Fatal(err)
	}
	wrongID := "0000000000000000"
	path := filepath.Join(keyDir, wrongID+".pub")
	if err := os.WriteFile(path, []byte(base64.RawURLEncoding.EncodeToString(public)), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTrustedKeys(directory); err == nil {
		t.Fatal("rotated key filename not bound to its public key was accepted")
	}
}
