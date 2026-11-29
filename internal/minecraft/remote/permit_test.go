package remote

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"
)

func TestStartPermitBindsOwnerProfileTargetLocationJobEpochAndExpiry(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issued := time.Unix(1_800_000_000, 0).UTC()
	permitID, err := NewStartPermitID()
	if err != nil {
		t.Fatal(err)
	}
	jobID, err := NewStartPermitID()
	if err != nil {
		t.Fatal(err)
	}
	targetProfileID := "target-0123456789abcdef01234567"
	permit, err := NewStartPermit(testOwner, testProfile, testTarget, LocationRemote, jobID, 9,
		issued, issued.Add(MaxStartPermitLifetime), permitID, publicKey, targetProfileID)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := SignStartPermit(permit, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	expected := StartPermitExpectation{
		OwnerID: testOwner, ProfileID: testProfile, TargetID: testTarget, StartLocation: string(LocationRemote), JobID: jobID, Epoch: 9,
		TargetProfileID: targetProfileID,
	}
	verified, err := VerifyStartPermit(permit, signature, publicKey, expected, issued.Add(time.Second))
	if err != nil || !verified.ValidAt(issued.Add(time.Second)) || !verified.Matches(testOwner, testProfile, testTarget, LocationRemote, jobID, 9, targetProfileID) {
		t.Fatalf("valid permit failed verification: %v", err)
	}
	if verified.ValidAt(issued.Add(MaxStartPermitLifetime)) {
		t.Fatal("permit remained valid at its exclusive expiry")
	}

	wrongExpectations := []StartPermitExpectation{
		{OwnerID: "other-owner", ProfileID: testProfile, TargetID: testTarget, StartLocation: string(LocationRemote), JobID: jobID, Epoch: 9},
		{OwnerID: testOwner, ProfileID: "other-profile", TargetID: testTarget, StartLocation: string(LocationRemote), JobID: jobID, Epoch: 9},
		{OwnerID: testOwner, ProfileID: testProfile, TargetID: "other-target", StartLocation: string(LocationRemote), JobID: jobID, Epoch: 9},
		{OwnerID: testOwner, ProfileID: testProfile, TargetID: testTarget, StartLocation: string(LocationLocal), JobID: jobID, Epoch: 9},
		{OwnerID: testOwner, ProfileID: testProfile, TargetID: testTarget, StartLocation: string(LocationRemote), JobID: "11111111111111111111111111111111", Epoch: 9},
		{OwnerID: testOwner, ProfileID: testProfile, TargetID: testTarget, StartLocation: string(LocationRemote), JobID: jobID, Epoch: 10},
		{OwnerID: testOwner, ProfileID: testProfile, TargetID: testTarget, StartLocation: string(LocationRemote), JobID: jobID, Epoch: 9, TargetProfileID: "target-999999999999999999999999"},
	}
	for index, wrong := range wrongExpectations {
		if _, err := VerifyStartPermit(permit, signature, publicKey, wrong, issued.Add(time.Second)); !errors.Is(err, ErrInvalidStartPermit) {
			t.Fatalf("wrong expectation %d was accepted: %v", index, err)
		}
	}
	if _, err := VerifyStartPermit(permit, signature, publicKey, expected, issued.Add(MaxStartPermitLifetime)); !errors.Is(err, ErrExpiredStartPermit) {
		t.Fatalf("expired permit was accepted: %v", err)
	}
	if _, err := VerifyStartPermit(permit, signature, publicKey, expected, issued.Add(-MaxStartPermitFutureSkew-time.Second)); !errors.Is(err, ErrExpiredStartPermit) {
		t.Fatalf("future-issued permit was accepted: %v", err)
	}

	changed := permit
	changed.Epoch++
	if _, err := VerifyStartPermit(changed, signature, publicKey, expected, issued.Add(time.Second)); !errors.Is(err, ErrInvalidStartPermit) {
		t.Fatalf("permit field tampering was accepted: %v", err)
	}
	if _, err := SignStartPermit(permit, make(ed25519.PrivateKey, ed25519.PrivateKeySize-1)); !errors.Is(err, ErrInvalidStartPermit) {
		t.Fatalf("invalid signing key was accepted: %v", err)
	}
}

func TestStartPermitRefusesExcessiveLifetimeAndWrongSigner(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issued := time.Unix(1_800_000_000, 0).UTC()
	permitID, err := NewStartPermitID()
	if err != nil {
		t.Fatal(err)
	}
	jobID, err := NewStartPermitID()
	if err != nil {
		t.Fatal(err)
	}
	permit, err := NewStartPermit(testOwner, testProfile, testTarget, LocationLocal, jobID, 2,
		issued, issued.Add(MaxStartPermitLifetime+time.Second), permitID, publicKey)
	if !errors.Is(err, ErrInvalidStartPermit) {
		t.Fatalf("overlong permit accepted: %v", err)
	}
	permit, err = NewStartPermit(testOwner, testProfile, testTarget, LocationLocal, jobID, 2,
		issued, issued.Add(MaxStartPermitLifetime), permitID, publicKey)
	if err != nil {
		t.Fatal(err)
	}
	otherPublicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewStartPermit(testOwner, testProfile, testTarget, LocationLocal, jobID, 2,
		issued, issued.Add(MaxStartPermitLifetime), permitID, otherPublicKey); err != nil {
		t.Fatal(err)
	}
	wrongSignerPermit := permit
	wrongSignerPermit.SigningKeyID = Ed25519KeyID(otherPublicKey)
	if _, err := SignStartPermit(wrongSignerPermit, privateKey); !errors.Is(err, ErrInvalidStartPermit) {
		t.Fatalf("wrong signing key ID accepted: %v", err)
	}
}
