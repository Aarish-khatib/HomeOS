package remote

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestAgeRecipientChallengeCarriesOnlyAValidOptionalPlacementAuthorityPin(t *testing.T) {
	agePair, err := GenerateAgeKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	publicKey, signingKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(signingKey)
	binding, err := NewAgeRecipientBinding(testTarget, agePair.KeyID(), agePair.Recipient(), publicKey)
	if err != nil {
		t.Fatal(err)
	}
	challenge, err := NewAgeRecipientChallenge(binding, time.Unix(1_800_000_000, 0).UTC(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	placementPublicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	challenge.PlacementSigningKeyID = Ed25519KeyID(placementPublicKey)
	challenge.PlacementSigningPublicKey = base64.RawURLEncoding.EncodeToString(placementPublicKey)
	if _, err := challenge.PendingRecord(); err != nil {
		t.Fatalf("valid placement public key was rejected: %v", err)
	}
	for _, mutate := range []func(*AgeRecipientChallenge){
		func(value *AgeRecipientChallenge) { value.PlacementSigningKeyID = "" },
		func(value *AgeRecipientChallenge) { value.PlacementSigningKeyID = strings.Repeat("0", 64) },
		func(value *AgeRecipientChallenge) { value.PlacementSigningPublicKey = "not-base64url" },
	} {
		invalid := challenge
		mutate(&invalid)
		if _, err := invalid.PendingRecord(); !errors.Is(err, ErrInvalidRecipientProof) {
			t.Fatalf("invalid placement key pin was accepted: %#v err=%v", invalid, err)
		}
	}
	withoutPlacementPin, err := NewAgeRecipientChallenge(binding, time.Unix(1_800_000_000, 0).UTC(), time.Minute)
	if err != nil || withoutPlacementPin.PlacementSigningKeyID != "" || withoutPlacementPin.PlacementSigningPublicKey != "" {
		t.Fatalf("challenge without an owner placement key was not kept usable: %#v err=%v", withoutPlacementPin, err)
	}
}

func TestAgeRecipientChallengeCarriesOnlyASignedHomeOSTransferRecipient(t *testing.T) {
	runnerAgePair, err := GenerateAgeKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	runnerPublicKey, runnerPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(runnerPrivateKey)
	runnerBinding, err := NewAgeRecipientBinding(testTarget, runnerAgePair.KeyID(), runnerAgePair.Recipient(), runnerPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	transferPublicKey, transferPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(transferPrivateKey)
	homeOSAgePair, err := GenerateAgeKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	defer homeOSAgePair.Clear()
	homeOSBinding, err := NewAgeRecipientBinding("homeos", homeOSAgePair.KeyID(), homeOSAgePair.Recipient(), transferPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	homeOSSignature, err := SignAgeRecipientBinding(homeOSBinding, transferPrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	challenge, err := NewAgeRecipientChallenge(runnerBinding, time.Unix(1_800_000_000, 0).UTC(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	challenge.TransferSigningKeyID = Ed25519KeyID(transferPublicKey)
	challenge.TransferSigningPublicKey = base64.RawURLEncoding.EncodeToString(transferPublicKey)
	challenge.HomeOSTransferRecipientBinding = &homeOSBinding
	challenge.HomeOSTransferRecipientBindingSignature = homeOSSignature
	if _, err := challenge.PendingRecord(); err != nil {
		t.Fatalf("valid signed HomeOS recipient was rejected: %v", err)
	}
	for _, mutate := range []struct {
		name string
		fn   func(*AgeRecipientChallenge)
	}{
		{name: "missing signature", fn: func(value *AgeRecipientChallenge) { value.HomeOSTransferRecipientBindingSignature = "" }},
		{name: "missing transfer public key", fn: func(value *AgeRecipientChallenge) { value.TransferSigningPublicKey = "" }},
		{name: "wrong entity", fn: func(value *AgeRecipientChallenge) { value.HomeOSTransferRecipientBinding.EntityID = testTarget }},
		{name: "changed recipient", fn: func(value *AgeRecipientChallenge) {
			value.HomeOSTransferRecipientBinding.Recipient = runnerAgePair.Recipient()
		}},
		{name: "wrong signing key id", fn: func(value *AgeRecipientChallenge) {
			value.HomeOSTransferRecipientBinding.SigningKeyID = Ed25519KeyID(runnerPublicKey)
		}},
		{name: "malformed signature", fn: func(value *AgeRecipientChallenge) {
			value.HomeOSTransferRecipientBindingSignature = strings.Repeat("A", 86)
		}},
	} {
		t.Run(mutate.name, func(t *testing.T) {
			invalid := challenge
			mutate.fn(&invalid)
			if _, err := invalid.PendingRecord(); !errors.Is(err, ErrInvalidRecipientProof) {
				t.Fatalf("invalid HomeOS recipient binding was accepted: %v", err)
			}
		})
	}
	legacy, err := NewAgeRecipientChallenge(runnerBinding, time.Unix(1_800_000_000, 0).UTC(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := legacy.PendingRecord(); err != nil {
		t.Fatalf("runner pairing without a HomeOS transfer identity was rejected: %v", err)
	}
	legacyJSON, err := json.Marshal(legacy)
	if err != nil || bytes.Contains(legacyJSON, []byte("homeosTransferRecipientBinding")) {
		t.Fatalf("unconfigured HomeOS return recipient was not omitted from pairing JSON: %s err=%v", legacyJSON, err)
	}
}

func TestAgeRecipientChallengeRequiresBothPrivateIdentities(t *testing.T) {
	agePair, err := GenerateAgeKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := NewAgeRecipientBinding(testTarget, agePair.KeyID(), agePair.Recipient(), publicKey)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0).UTC()
	challenge, err := NewAgeRecipientChallenge(binding, now, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := RespondToAgeRecipientChallenge(challenge, binding, agePair.SecretIdentity(), privateKey, now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyAgeRecipientProof(challenge, binding, proof, publicKey, now.Add(2*time.Second)); err != nil {
		t.Fatalf("valid age recipient possession proof rejected: %v", err)
	}

	otherAgePair, err := GenerateAgeKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := RespondToAgeRecipientChallenge(challenge, binding, otherAgePair.SecretIdentity(), privateKey, now.Add(time.Second)); !errors.Is(err, ErrInvalidRecipientProof) {
		t.Fatalf("different age identity proved possession: %v", err)
	}
	otherPublicKey, otherPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := RespondToAgeRecipientChallenge(challenge, binding, agePair.SecretIdentity(), otherPrivateKey, now.Add(time.Second)); !errors.Is(err, ErrInvalidRecipientProof) {
		t.Fatalf("different Ed25519 key proved the binding: %v", err)
	}
	if err := VerifyAgeRecipientProof(challenge, binding, proof, otherPublicKey, now.Add(2*time.Second)); !errors.Is(err, ErrInvalidRecipientProof) {
		t.Fatalf("proof verified with a different Ed25519 public key: %v", err)
	}

	changed := proof
	replacement := "A"
	if proof.Challenge[:1] == replacement {
		replacement = "B"
	}
	changed.Challenge = replacement + proof.Challenge[1:]
	if err := VerifyAgeRecipientProof(challenge, binding, changed, publicKey, now.Add(2*time.Second)); !errors.Is(err, ErrInvalidRecipientProof) {
		t.Fatalf("altered challenge response was accepted: %v", err)
	}
	changed = proof
	changed.RecipientKeyID = "11111111111111111111111111111111"
	if err := VerifyAgeRecipientProof(challenge, binding, changed, publicKey, now.Add(2*time.Second)); !errors.Is(err, ErrInvalidRecipientProof) {
		t.Fatalf("proof for a different recipient key was accepted: %v", err)
	}
	if err := VerifyAgeRecipientProof(challenge, binding, proof, publicKey, now.Add(time.Minute)); !errors.Is(err, ErrInvalidRecipientProof) {
		t.Fatalf("expired proof was accepted: %v", err)
	}
}

func TestAgeRecipientChallengeIsBoundToFreshOneUseMetadata(t *testing.T) {
	agePair, err := GenerateAgeKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := NewAgeRecipientBinding("homeos", agePair.KeyID(), agePair.Recipient(), publicKey)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0).UTC()
	if _, err := NewAgeRecipientChallenge(binding, now, MaxRecipientChallengeLifetime+time.Second); !errors.Is(err, ErrInvalidRecipientProof) {
		t.Fatalf("overlong challenge accepted: %v", err)
	}
	if _, err := NewAgeRecipientChallenge(binding, now, time.Millisecond); !errors.Is(err, ErrInvalidRecipientProof) {
		t.Fatalf("subsecond challenge accepted: %v", err)
	}
	challenge, err := NewAgeRecipientChallenge(binding, now, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := RespondToAgeRecipientChallenge(challenge, binding, agePair.SecretIdentity(), privateKey, now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyAgeRecipientProof(challenge, binding, proof, publicKey, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := VerifyAgeRecipientProof(challenge, binding, proof, publicKey, now.Add(time.Second)); err != nil {
		t.Fatalf("pure verification should succeed until caller atomically consumes challenge ID: %v", err)
	}

	changed := challenge
	changed.ChallengeSHA256 = "0000000000000000000000000000000000000000000000000000000000000000"
	if _, err := RespondToAgeRecipientChallenge(changed, binding, agePair.SecretIdentity(), privateKey, now.Add(time.Second)); !errors.Is(err, ErrInvalidRecipientProof) {
		t.Fatalf("modified challenge digest accepted: %v", err)
	}
	if _, err := RespondToAgeRecipientChallenge(challenge, binding, agePair.SecretIdentity(), privateKey, now.Add(time.Minute)); !errors.Is(err, ErrInvalidRecipientProof) {
		t.Fatalf("expired challenge answered: %v", err)
	}
}

func TestAgeRecipientProofVerifiesAfterDigestOnlyPersistenceRoundTrip(t *testing.T) {
	agePair, err := GenerateAgeKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := NewAgeRecipientBinding(testTarget, agePair.KeyID(), agePair.Recipient(), publicKey)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0).UTC()
	transportChallenge, err := NewAgeRecipientChallenge(binding, now, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := RespondToAgeRecipientChallenge(transportChallenge, binding, agePair.SecretIdentity(), privateKey, now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	record, err := transportChallenge.PendingRecord()
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encoded, []byte(transportChallenge.Ciphertext)) {
		t.Fatal("persisted challenge record unexpectedly contains the transport ciphertext")
	}
	var persisted PendingAgeRecipientChallenge
	if err = json.Unmarshal(encoded, &persisted); err != nil {
		t.Fatal(err)
	}
	if err = VerifyAgeRecipientProofForRecord(persisted, binding, proof, publicKey, now.Add(2*time.Second)); err != nil {
		t.Fatalf("digest-only persisted challenge could not verify the proof: %v", err)
	}
	if err = VerifyAgeRecipientProofForRecord(persisted, binding, proof, publicKey, now.Add(time.Minute)); !errors.Is(err, ErrInvalidRecipientProof) {
		t.Fatalf("expired digest-only challenge was accepted: %v", err)
	}
	if err = VerifyAgeRecipientProofForRecord(PendingAgeRecipientChallenge{
		ChallengeID: persisted.ChallengeID, EntityID: persisted.EntityID, RecipientKeyID: persisted.RecipientKeyID,
		SigningKeyID: persisted.SigningKeyID, ChallengeSHA256: strings.Repeat("0", 64),
		CreatedAtUnix: persisted.CreatedAtUnix, ExpiresAtUnix: persisted.ExpiresAtUnix,
	}, binding, proof, publicKey, now.Add(2*time.Second)); !errors.Is(err, ErrInvalidRecipientProof) {
		t.Fatalf("proof was accepted against a changed persisted digest: %v", err)
	}
}
