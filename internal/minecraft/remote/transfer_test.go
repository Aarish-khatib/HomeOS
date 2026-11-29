package remote

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestAgeRecipientBindingSignsTheExactIdentityAssociation(t *testing.T) {
	pair, err := GenerateAgeKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if !keyIDPattern.MatchString(pair.KeyID()) || pair.Recipient() == "" || pair.SecretIdentity() == "" {
		t.Fatal("generated age identity is incomplete")
	}
	parsed, err := ParseAgeKeyPair(pair.KeyID(), pair.SecretIdentity())
	if err != nil || parsed.Recipient() != pair.Recipient() {
		t.Fatalf("persisted age identity did not round-trip: %v", err)
	}
	if _, err := ParseAgeKeyPair(pair.KeyID(), "AGE-SECRET-KEY-INVALID"); !errors.Is(err, ErrInvalidRecipientBinding) {
		t.Fatalf("invalid age identity was accepted: %v", err)
	}
	serialized, err := json.Marshal(pair)
	if err != nil || string(serialized) != `{}` {
		t.Fatalf("age private identity must not serialize implicitly: %s (%v)", serialized, err)
	}

	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := NewAgeRecipientBinding(testTarget, pair.KeyID(), pair.Recipient(), publicKey)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := SignAgeRecipientBinding(binding, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	if err = VerifyAgeRecipientBinding(binding, signature, publicKey); err != nil {
		t.Fatalf("valid signed recipient binding rejected: %v", err)
	}
	changed := binding
	changed.Recipient = mustAgePair(t).Recipient()
	if err = VerifyAgeRecipientBinding(changed, signature, publicKey); !errors.Is(err, ErrInvalidRecipientBinding) {
		t.Fatalf("recipient substitution was accepted: %v", err)
	}
	otherPublicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err = VerifyAgeRecipientBinding(binding, signature, otherPublicKey); !errors.Is(err, ErrInvalidRecipientBinding) {
		t.Fatalf("binding verified under a different Ed25519 key: %v", err)
	}
}

func TestTransferManifestSignatureBindsDestinationAndArchive(t *testing.T) {
	identity, err := GenerateAgeKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	manifestID, err := NewTransferManifestID()
	if err != nil {
		t.Fatal(err)
	}
	archive := []byte("small world archive")
	archiveDigest := sha256.Sum256(archive)
	jobID, err := NewStartPermitID()
	if err != nil {
		t.Fatal(err)
	}
	manifest := TransferManifest{
		Version: TransferManifestVersion, ManifestID: manifestID, OwnerID: "owner-123", ProfileID: testProfile,
		SourceID: "local", DestinationID: testTarget, Direction: "local-to-remote", Epoch: 7,
		HearthsideBuild: "rc.31", SoftwareFamily: "paper", GameVersion: "1.21.11", SoftwareVersion: "1.21.11-42",
		JavaMajor: 25, LaunchKind: "jar", Entrypoint: "server.jar", EntrypointSHA256: strings.Repeat("a", 64),
		JobID: jobID, BackupID: testBackup, ArchiveBytes: uint64(len(archive)), ArchiveSHA256: hex.EncodeToString(archiveDigest[:]),
		RecipientKeyID: identity.KeyID(), Recipient: identity.Recipient(),
		TransferSigningKeyID: Ed25519KeyID(publicKey), CreatedAtUnix: 1_795_000_000,
	}
	signature, err := SignTransferManifest(manifest, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	if err = VerifyTransferManifest(manifest, signature, publicKey, manifest); err != nil {
		t.Fatalf("valid transfer manifest rejected: %v", err)
	}
	changed := manifest
	changed.Recipient = mustAgePair(t).Recipient()
	if err = VerifyTransferManifest(changed, signature, publicKey, manifest); !errors.Is(err, ErrInvalidTransferManifest) {
		t.Fatalf("valid signer with substituted recipient was accepted: %v", err)
	}
	changed = manifest
	changed.DestinationID = "oracle-node-02"
	if err = VerifyTransferManifest(changed, signature, publicKey, manifest); !errors.Is(err, ErrInvalidTransferManifest) {
		t.Fatalf("manifest field substitution was accepted: %v", err)
	}
	changed = manifest
	changed.ArchiveSHA256 = strings.Repeat("0", 64)
	if err = VerifyTransferManifest(changed, signature, publicKey, manifest); !errors.Is(err, ErrInvalidTransferManifest) {
		t.Fatalf("archive digest substitution was accepted: %v", err)
	}
	wrongProfile := manifest
	wrongProfile.ProfileID = "another-server-profile"
	wrongSignature, err := SignTransferManifest(wrongProfile, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	if err = VerifyTransferManifest(wrongProfile, wrongSignature, publicKey, manifest); !errors.Is(err, ErrInvalidTransferManifest) {
		t.Fatalf("validly signed replay for another profile was accepted: %v", err)
	}
	wrongEpoch := manifest
	wrongEpoch.Epoch--
	wrongEpochSignature, err := SignTransferManifest(wrongEpoch, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	if err = VerifyTransferManifest(wrongEpoch, wrongEpochSignature, publicKey, manifest); !errors.Is(err, ErrInvalidTransferManifest) {
		t.Fatalf("validly signed old-epoch replay for the same target was accepted: %v", err)
	}
	wrongJob := manifest
	wrongJob.JobID = "11111111111111111111111111111111"
	wrongJobSignature, err := SignTransferManifest(wrongJob, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	if err = VerifyTransferManifest(wrongJob, wrongJobSignature, publicKey, manifest); !errors.Is(err, ErrInvalidTransferManifest) {
		t.Fatalf("validly signed replay for another job was accepted: %v", err)
	}
	changed = manifest
	changed.Direction = "remote-to-local"
	if _, err = SignTransferManifest(changed, privateKey); !errors.Is(err, ErrInvalidTransferManifest) {
		t.Fatalf("inconsistent direction was signed: %v", err)
	}
	if err = VerifyTransferManifest(manifest, signature+"x", publicKey, manifest); !errors.Is(err, ErrInvalidTransferSignature) {
		t.Fatalf("tampered signature was accepted: %v", err)
	}
	for name, mutate := range map[string]func(*TransferManifest){
		"java major":        func(value *TransferManifest) { value.JavaMajor = 21 },
		"launch kind":       func(value *TransferManifest) { value.LaunchKind = "argfile" },
		"entrypoint":        func(value *TransferManifest) { value.Entrypoint = "libraries/net/example/args.txt" },
		"entrypoint digest": func(value *TransferManifest) { value.EntrypointSHA256 = strings.Repeat("b", 64) },
	} {
		t.Run(name, func(t *testing.T) {
			changedRuntime := manifest
			mutate(&changedRuntime)
			if err := VerifyTransferManifest(changedRuntime, signature, publicKey, changedRuntime); !errors.Is(err, ErrInvalidTransferSignature) {
				t.Fatalf("old signature verified after changing signed runtime field: %v", err)
			}
		})
	}
}

func TestLegacyTransferManifestRemainsReadableButCannotDeclareRuntime(t *testing.T) {
	manifest := validTransferManifestForTest(t)
	manifest.Version = TransferManifestLegacyVersion
	manifest.JavaMajor, manifest.LaunchKind, manifest.Entrypoint, manifest.EntrypointSHA256 = 0, "", "", ""
	if err := ValidateTransferManifest(manifest); err != nil {
		t.Fatalf("valid legacy transfer manifest rejected: %v", err)
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	manifest.TransferSigningKeyID = Ed25519KeyID(publicKey)
	if _, err := SignTransferManifest(manifest, privateKey); !errors.Is(err, ErrInvalidTransferManifest) {
		t.Fatalf("legacy transfer manifest received a new signature: %v", err)
	}
	manifest.JavaMajor = 25
	if err := ValidateTransferManifest(manifest); !errors.Is(err, ErrInvalidTransferManifest) {
		t.Fatalf("legacy manifest accepted an unsigned runtime contract: %v", err)
	}
}

func TestTransferRuntimeContractRejectsUnsafeFields(t *testing.T) {
	valid := validTransferManifestForTest(t)
	if err := ValidateTransferManifest(valid); err != nil {
		t.Fatalf("valid runtime contract rejected: %v", err)
	}
	mutations := []func(*TransferManifest){
		func(m *TransferManifest) { m.JavaMajor = 0 },
		func(m *TransferManifest) { m.JavaMajor = 24 },
		func(m *TransferManifest) { m.LaunchKind = "shell" },
		func(m *TransferManifest) { m.Entrypoint = "../server.jar" },
		func(m *TransferManifest) { m.Entrypoint = "/srv/server.jar" },
		func(m *TransferManifest) { m.Entrypoint = "C:/server.jar" },
		func(m *TransferManifest) { m.Entrypoint = `libraries\\evil.jar` },
		func(m *TransferManifest) { m.Entrypoint = "libraries//server.jar" },
		func(m *TransferManifest) { m.EntrypointSHA256 = "not-a-digest" },
	}
	for index, mutate := range mutations {
		candidate := valid
		mutate(&candidate)
		if err := ValidateTransferManifest(candidate); !errors.Is(err, ErrInvalidTransferManifest) {
			t.Fatalf("unsafe runtime contract mutation %d accepted: %v", index, err)
		}
	}
}

func validTransferManifestForTest(t *testing.T) TransferManifest {
	t.Helper()
	identity, err := GenerateAgeKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jobID, err := NewStartPermitID()
	if err != nil {
		t.Fatal(err)
	}
	return TransferManifest{
		Version: TransferManifestVersion, ManifestID: strings.Repeat("1", 32), OwnerID: "owner-123", ProfileID: testProfile,
		SourceID: "local", DestinationID: testTarget, Direction: "local-to-remote", Epoch: 7,
		HearthsideBuild: "rc.31", SoftwareFamily: "paper", GameVersion: "1.21.11", SoftwareVersion: "1.21.11-42",
		JavaMajor: 25, LaunchKind: "jar", Entrypoint: "server.jar", EntrypointSHA256: strings.Repeat("a", 64),
		JobID: jobID, BackupID: testBackup, ArchiveBytes: 2048, ArchiveSHA256: strings.Repeat("b", 64),
		RecipientKeyID: identity.KeyID(), Recipient: identity.Recipient(), TransferSigningKeyID: Ed25519KeyID(publicKey),
		CreatedAtUnix: 1_795_000_000,
	}
}

func TestEncryptAndDecryptArchiveStreamAndVerifyFacts(t *testing.T) {
	identity, err := GenerateAgeKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	plain := []byte(strings.Repeat("world-data-", 512))
	var encrypted bytes.Buffer
	archiveBytes, digest, err := EncryptArchive(&encrypted, bytes.NewReader(plain), identity.Recipient(), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if archiveBytes != uint64(len(plain)) || digest != sha256Hex(plain) {
		t.Fatalf("wrong plaintext facts: bytes=%d digest=%s", archiveBytes, digest)
	}
	maxCiphertextBytes, err := MaxEncryptedArchiveSize(archiveBytes)
	if err != nil || uint64(encrypted.Len()) > maxCiphertextBytes {
		t.Fatalf("age ciphertext exceeded its calculated bound: size=%d bound=%d err=%v", encrypted.Len(), maxCiphertextBytes, err)
	}
	var decrypted bytes.Buffer
	if err = DecryptArchive(&decrypted, bytes.NewReader(encrypted.Bytes()), identity.SecretIdentity(), archiveBytes, digest, 1<<20); err != nil {
		t.Fatalf("valid archive failed to decrypt: %v", err)
	}
	if !bytes.Equal(decrypted.Bytes(), plain) {
		t.Fatal("decrypted bytes differ from source")
	}

	wrongIdentity, err := GenerateAgeKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	var wrongDestination bytes.Buffer
	if err = DecryptArchive(&wrongDestination, bytes.NewReader(encrypted.Bytes()), wrongIdentity.SecretIdentity(), archiveBytes, digest, 1<<20); !errors.Is(err, ErrInvalidTransferArchive) {
		t.Fatalf("wrong recipient identity decrypted archive: %v", err)
	}
	if err = DecryptArchive(ioDiscard{}, bytes.NewReader(encrypted.Bytes()), identity.SecretIdentity(), archiveBytes-1, digest, 1<<20); !errors.Is(err, ErrInvalidTransferArchive) {
		t.Fatalf("wrong declared archive size was accepted: %v", err)
	}
	if err = DecryptArchive(ioDiscard{}, bytes.NewReader(encrypted.Bytes()), identity.SecretIdentity(), archiveBytes, strings.Repeat("0", 64), 1<<20); !errors.Is(err, ErrInvalidTransferArchive) {
		t.Fatalf("wrong declared archive digest was accepted: %v", err)
	}

	tampered := append([]byte(nil), encrypted.Bytes()...)
	tampered[len(tampered)/2] ^= 1
	if err = DecryptArchive(ioDiscard{}, bytes.NewReader(tampered), identity.SecretIdentity(), archiveBytes, digest, 1<<20); !errors.Is(err, ErrInvalidTransferArchive) {
		t.Fatalf("tampered ciphertext was accepted: %v", err)
	}
}

func TestArchiveTransferBoundsAndInvalidRecipients(t *testing.T) {
	identity, err := GenerateAgeKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if _, _, err = EncryptArchive(&output, strings.NewReader("12345"), identity.Recipient(), 4); !errors.Is(err, ErrTransferTooLarge) {
		t.Fatalf("archive larger than its cap was accepted: %v", err)
	}
	if _, _, err = EncryptArchive(&output, strings.NewReader("data"), "age1invalid", 128); !errors.Is(err, ErrInvalidRecipientBinding) {
		t.Fatalf("invalid recipient accepted: %v", err)
	}
	if _, _, err = EncryptArchive(&output, strings.NewReader("data"), identity.Recipient(), MaxTransferArchiveBytes+1); !errors.Is(err, ErrInvalidTransferArchive) {
		t.Fatalf("caller-configured limit above the hard cap was accepted: %v", err)
	}
	if _, _, err = EncryptArchive(&output, strings.NewReader(""), identity.Recipient(), 128); !errors.Is(err, ErrInvalidTransferArchive) {
		t.Fatalf("empty archive was accepted: %v", err)
	}
	if err = DecryptArchive(ioDiscard{}, strings.NewReader("not age"), identity.SecretIdentity(), 0, strings.Repeat("0", 64), 128); !errors.Is(err, ErrInvalidTransferArchive) {
		t.Fatalf("empty declared archive was accepted: %v", err)
	}
}

type ioDiscard struct{}

func (ioDiscard) Write(data []byte) (int, error) { return len(data), nil }

func mustAgePair(t *testing.T) AgeKeyPair {
	t.Helper()
	pair, err := GenerateAgeKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return pair
}

func sha256Hex(data []byte) string {
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}
