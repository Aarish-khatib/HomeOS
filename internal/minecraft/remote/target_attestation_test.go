package remote

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

const pythonTargetStageReceiptJSON = `{"candidateId":"target-0123456789abcdef01234567","candidateState":"installing","candidateTreeSha256":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","issuedAtUnix":1795867200,"keyId":"56475aa75463474c0285df5dbf2bcab73da651358839e9b77481b2eab107708c","manifestDigest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","manifestId":"22222222222222222222222222222222","minecraftServiceActive":false,"ownerId":"owner-stable-123","placementEpoch":7,"placementJobId":"11111111111111111111111111111111","profileId":"paper-main","purpose":"homeos-target-stage","sourceBackupBytes":12345,"sourceBackupId":"33333333333333333333333333333333","sourceBackupSha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","targetId":"oracle-free-a","transferId":"22222222222222222222222222222222","version":1}`

const pythonTargetStageReceiptSignature = "UXblOSEa31Xa-mT1ouGL7RMzird8cb7TuboE0NXGWY28rCe1PACHDJbsnZLNVq2TxiXgR74D-v4ihP7ztE0IAg"

const pythonTargetStageReceiptV2JSON = `{"candidateId":"target-111111111111111111111111","candidateState":"installing","candidateTreeSha256":"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff","entrypoint":"server.jar","entrypointSha256":"57349f9ed7930c46c6bf04a29301d339eee298707b34af42168e8f7be0ee1808","gameVersion":"1.21.4","issuedAtUnix":1795867200,"javaMajor":21,"keyId":"56475aa75463474c0285df5dbf2bcab73da651358839e9b77481b2eab107708c","launchKind":"jar","manifestDigest":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","manifestId":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","minecraftServiceActive":false,"ownerId":"owner-stable-123","placementEpoch":7,"placementJobId":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","profileId":"paper-main","purpose":"homeos-target-stage","softwareFamily":"paper","softwareVersion":"paper-build-1","sourceBackupBytes":4096,"sourceBackupId":"dddddddddddddddddddddddddddddddd","sourceBackupSha256":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee","targetId":"oracle-free-a","transferId":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","version":2}`

const pythonTargetStageReceiptV2Signature = "EIA3AexHy3oJ2o6SLH3bHlmgRWytJOBq_GqZeENLplpW3i1LVm1nAVs4AxCIgVEeDbr14AxfnU-dPOE9O_UjCg"

const pythonTargetStageReceiptV3JSON = `{"candidateId":"target-111111111111111111111111","candidateState":"ready","candidateTreeSha256":"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff","entrypoint":"server.jar","entrypointSha256":"57349f9ed7930c46c6bf04a29301d339eee298707b34af42168e8f7be0ee1808","gameVersion":"1.21.4","issuedAtUnix":1795867200,"javaMajor":25,"keyId":"56475aa75463474c0285df5dbf2bcab73da651358839e9b77481b2eab107708c","launchKind":"jar","manifestDigest":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","manifestId":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","memoryMiB":2048,"minecraftServiceActive":false,"ownerId":"owner-stable-123","placementEpoch":7,"placementJobId":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","profileId":"paper-main","purpose":"homeos-target-stage","runtimeContractSha256":"c77bec2bc7920f378ea2d94f89398f773b59b2e4e3704885c1a580146d5c18fb","softwareFamily":"paper","softwareVersion":"paper-build-1","sourceBackupBytes":4096,"sourceBackupId":"dddddddddddddddddddddddddddddddd","sourceBackupSha256":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee","targetId":"oracle-free-a","targetProfileId":"target-111111111111111111111111","transferId":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","version":3}`

const pythonTargetStageReceiptV3Signature = "jQSRNoJznBZG2JEePshlXBXFirvdEsRRy-zPfvk_8simcwAY3KyYr4FEwm-bDJp155q9ATP8zW_6LrJGB8HZDg"

func TestMinecraftTargetStageReceiptMatchesPythonSigningVector(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	for index := range seed {
		seed[index] = byte(index)
	}
	privateKey := ed25519.NewKeyFromSeed(seed)
	publicKey := privateKey.Public().(ed25519.PublicKey)
	receipt := pythonTargetStageReceipt()

	canonical, err := CanonicalMinecraftTargetStageReceipt(receipt)
	if err != nil || string(canonical) != pythonTargetStageReceiptJSON {
		t.Fatalf("CanonicalMinecraftTargetStageReceipt() = %s err=%v", canonical, err)
	}
	if got := Ed25519KeyID(publicKey); got != receipt.KeyID {
		t.Fatalf("key ID = %q want %q", got, receipt.KeyID)
	}
	if got := MinecraftTargetAttestationFingerprint(publicKey); got != "SHA256:56475AA75463474C0285DF5DBF2BCAB73DA651358839E9B77481B2EAB107708C" {
		t.Fatalf("fingerprint = %q", got)
	}
	signature, err := base64.RawURLEncoding.Strict().DecodeString(pythonTargetStageReceiptSignature)
	if err != nil || !ed25519.Verify(publicKey, canonical, signature) {
		t.Fatalf("Python-generated Ed25519 signing vector did not verify: %v", err)
	}
	if got := base64.RawURLEncoding.EncodeToString(ed25519.Sign(privateKey, canonical)); got != pythonTargetStageReceiptSignature {
		t.Fatalf("deterministic Go signature = %q", got)
	}

	envelopeJSON := `{"receipt":` + pythonTargetStageReceiptJSON + `,"signature":"` + pythonTargetStageReceiptSignature + `"}`
	envelope, err := ParseMinecraftTargetStageReceiptEnvelope([]byte(envelopeJSON))
	if err != nil {
		t.Fatalf("ParseMinecraftTargetStageReceiptEnvelope() error = %v", err)
	}
	if err := VerifyMinecraftTargetStageReceipt(envelope, publicKey); err != nil {
		t.Fatalf("VerifyMinecraftTargetStageReceipt() error = %v", err)
	}
	verified, canonicalAgain, err := DecodeAndVerifyMinecraftTargetStageReceipt([]byte(envelopeJSON), publicKey)
	if err != nil || verified != receipt || string(canonicalAgain) != pythonTargetStageReceiptJSON {
		t.Fatalf("DecodeAndVerify() = %#v %s err=%v", verified, canonicalAgain, err)
	}
}

func TestMinecraftTargetStageReceiptV2MatchesPythonRuntimeSigningVector(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	for index := range seed {
		seed[index] = byte(index)
	}
	privateKey := ed25519.NewKeyFromSeed(seed)
	publicKey := privateKey.Public().(ed25519.PublicKey)

	var receipt MinecraftTargetStageReceipt
	if err := json.Unmarshal([]byte(pythonTargetStageReceiptV2JSON), &receipt); err != nil {
		t.Fatal(err)
	}
	canonical, err := CanonicalMinecraftTargetStageReceipt(receipt)
	if err != nil || string(canonical) != pythonTargetStageReceiptV2JSON {
		t.Fatalf("CanonicalMinecraftTargetStageReceipt(v2) = %s err=%v", canonical, err)
	}
	if got := Ed25519KeyID(publicKey); got != receipt.KeyID {
		t.Fatalf("key ID = %q want %q", got, receipt.KeyID)
	}
	signature, err := base64.RawURLEncoding.Strict().DecodeString(pythonTargetStageReceiptV2Signature)
	if err != nil || !ed25519.Verify(publicKey, canonical, signature) {
		t.Fatalf("Python-generated v2 Ed25519 signing vector did not verify: %v", err)
	}
	if got := base64.RawURLEncoding.EncodeToString(ed25519.Sign(privateKey, canonical)); got != pythonTargetStageReceiptV2Signature {
		t.Fatalf("deterministic Go v2 signature = %q", got)
	}

	envelopeJSON := `{"receipt":` + pythonTargetStageReceiptV2JSON + `,"signature":"` + pythonTargetStageReceiptV2Signature + `"}`
	envelope, err := ParseMinecraftTargetStageReceiptEnvelope([]byte(envelopeJSON))
	if err != nil {
		t.Fatalf("ParseMinecraftTargetStageReceiptEnvelope(v2) error = %v", err)
	}
	if err := VerifyMinecraftTargetStageReceipt(envelope, publicKey); err != nil {
		t.Fatalf("VerifyMinecraftTargetStageReceipt(v2) error = %v", err)
	}
	verified, canonicalAgain, err := DecodeAndVerifyMinecraftTargetStageReceipt([]byte(envelopeJSON), publicKey)
	if err != nil || verified != receipt || string(canonicalAgain) != pythonTargetStageReceiptV2JSON {
		t.Fatalf("DecodeAndVerify(v2) = %#v %s err=%v", verified, canonicalAgain, err)
	}
}

func TestMinecraftTargetStageReceiptV3MatchesPythonReadySigningVector(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	for index := range seed {
		seed[index] = byte(index)
	}
	privateKey := ed25519.NewKeyFromSeed(seed)
	publicKey := privateKey.Public().(ed25519.PublicKey)
	var receipt MinecraftTargetStageReceipt
	if err := json.Unmarshal([]byte(pythonTargetStageReceiptV3JSON), &receipt); err != nil {
		t.Fatal(err)
	}
	canonical, err := CanonicalMinecraftTargetStageReceipt(receipt)
	if err != nil || string(canonical) != pythonTargetStageReceiptV3JSON {
		t.Fatalf("CanonicalMinecraftTargetStageReceipt(v3) = %s err=%v", canonical, err)
	}
	if got := Ed25519KeyID(publicKey); got != receipt.KeyID {
		t.Fatalf("v3 key ID = %q want %q", got, receipt.KeyID)
	}
	if got, err := MinecraftRuntimeContractSHA256(receipt.SoftwareFamily, receipt.GameVersion, receipt.SoftwareVersion,
		receipt.JavaMajor, receipt.LaunchKind, receipt.Entrypoint, receipt.EntrypointSHA256); err != nil || got != receipt.RuntimeContractSHA256 {
		t.Fatalf("runtime contract digest = %q err=%v", got, err)
	}
	signature := base64.RawURLEncoding.EncodeToString(ed25519.Sign(privateKey, canonical))
	if signature != pythonTargetStageReceiptV3Signature {
		t.Fatalf("deterministic Go v3 signature = %q", signature)
	}
	envelopeJSON := `{"receipt":` + pythonTargetStageReceiptV3JSON + `,"signature":"` + pythonTargetStageReceiptV3Signature + `"}`
	envelope, err := ParseMinecraftTargetStageReceiptEnvelope([]byte(envelopeJSON))
	if err != nil || VerifyMinecraftTargetStageReceipt(envelope, publicKey) != nil {
		t.Fatalf("Python-generated v3 ready vector failed verification: envelope=%#v err=%v", envelope, err)
	}
	verified, canonicalAgain, err := DecodeAndVerifyMinecraftTargetStageReceipt([]byte(envelopeJSON), publicKey)
	if err != nil || verified != receipt || string(canonicalAgain) != pythonTargetStageReceiptV3JSON {
		t.Fatalf("DecodeAndVerify(v3) = %#v %s err=%v", verified, canonicalAgain, err)
	}
}

func TestMinecraftTargetStageReceiptV3RejectsReadyEvidenceTampering(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	for index := range seed {
		seed[index] = byte(index)
	}
	privateKey := ed25519.NewKeyFromSeed(seed)
	publicKey := privateKey.Public().(ed25519.PublicKey)
	receipt := MinecraftTargetStageReceipt{}
	if err := json.Unmarshal([]byte(pythonTargetStageReceiptV3JSON), &receipt); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*MinecraftTargetStageReceipt){
		"profile candidate mismatch": func(value *MinecraftTargetStageReceipt) { value.TargetProfileID = "target-222222222222222222222222" },
		"runtime digest":             func(value *MinecraftTargetStageReceipt) { value.RuntimeContractSHA256 = strings.Repeat("0", 64) },
		"memory below minimum":       func(value *MinecraftTargetStageReceipt) { value.MemoryMiB = 1023 },
		"installing state":           func(value *MinecraftTargetStageReceipt) { value.CandidateState = "installing" },
		"active service":             func(value *MinecraftTargetStageReceipt) { value.MinecraftServiceActive = true },
	} {
		t.Run(name, func(t *testing.T) {
			mutated := receipt
			mutate(&mutated)
			if err := VerifyMinecraftTargetStageReceipt(MinecraftTargetStageReceiptEnvelope{
				Receipt: mutated, Signature: pythonTargetStageReceiptV3Signature,
			}, publicKey); !errors.Is(err, ErrInvalidTargetStageReceipt) {
				t.Fatalf("tampered ready receipt err=%v", err)
			}
		})
	}
}

func TestParseMinecraftTargetStageReceiptRejectsMissingUnknownAndDuplicateFields(t *testing.T) {
	valid := `{"receipt":` + pythonTargetStageReceiptJSON + `,"signature":"` + pythonTargetStageReceiptSignature + `"}`
	missing := strings.Replace(valid, `,"targetId":"oracle-free-a"`, "", 1)
	unknown := strings.Replace(valid, `,"targetId":"oracle-free-a"`, `,"extra":true,"targetId":"oracle-free-a"`, 1)
	duplicate := strings.Replace(valid, `"version":1`, `"version":1,"version":1`, 1)
	for name, raw := range map[string]string{"missing": missing, "unknown": unknown, "duplicate": duplicate} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseMinecraftTargetStageReceiptEnvelope([]byte(raw)); !errors.Is(err, ErrInvalidTargetStageReceipt) {
				t.Fatalf("malformed envelope err=%v", err)
			}
		})
	}
}

func TestVerifyMinecraftTargetStageReceiptRejectsTamperingAndWrongPin(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	for index := range seed {
		seed[index] = byte(index)
	}
	privateKey := ed25519.NewKeyFromSeed(seed)
	publicKey := privateKey.Public().(ed25519.PublicKey)
	wrongKey := ed25519.NewKeyFromSeed(append([]byte(nil), make([]byte, ed25519.SeedSize)...)).Public().(ed25519.PublicKey)
	receipt := pythonTargetStageReceipt()
	canonical, err := CanonicalMinecraftTargetStageReceipt(receipt)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyMinecraftTargetStageReceipt(MinecraftTargetStageReceiptEnvelope{
		Receipt: receipt, Signature: pythonTargetStageReceiptSignature,
	}, wrongKey); !errors.Is(err, ErrInvalidTargetStageReceipt) {
		t.Fatalf("wrong target key err=%v", err)
	}
	receipt.CandidateTreeSHA256 = strings.Repeat("d", 64)
	if err := VerifyMinecraftTargetStageReceipt(MinecraftTargetStageReceiptEnvelope{
		Receipt: receipt, Signature: pythonTargetStageReceiptSignature,
	}, publicKey); !errors.Is(err, ErrInvalidTargetStageReceipt) {
		t.Fatalf("tampered signed field err=%v", err)
	}
	tamperedCanonical, err := CanonicalMinecraftTargetStageReceipt(receipt)
	if err != nil || string(tamperedCanonical) == string(canonical) {
		t.Fatalf("tampered receipt canonicalization = %s err=%v", tamperedCanonical, err)
	}
}

func TestCanonicalMinecraftTargetStageReceiptRejectsUnicodeAndInvalidContract(t *testing.T) {
	receipt := pythonTargetStageReceipt()
	receipt.OwnerID = "owner-😀"
	if _, err := CanonicalMinecraftTargetStageReceipt(receipt); !errors.Is(err, ErrInvalidTargetStageReceipt) {
		t.Fatalf("non-ASCII identity err=%v", err)
	}
	receipt = pythonTargetStageReceipt()
	receipt.MinecraftServiceActive = true
	if _, err := CanonicalMinecraftTargetStageReceipt(receipt); !errors.Is(err, ErrInvalidTargetStageReceipt) {
		t.Fatalf("active service assertion err=%v", err)
	}
	receipt = pythonTargetStageReceipt()
	receipt.ManifestID = strings.Repeat("f", 32)
	if _, err := CanonicalMinecraftTargetStageReceipt(receipt); !errors.Is(err, ErrInvalidTargetStageReceipt) {
		t.Fatalf("mismatched manifest ID err=%v", err)
	}
}

func pythonTargetStageReceipt() MinecraftTargetStageReceipt {
	var receipt MinecraftTargetStageReceipt
	if err := json.Unmarshal([]byte(pythonTargetStageReceiptJSON), &receipt); err != nil {
		panic(err)
	}
	return receipt
}
