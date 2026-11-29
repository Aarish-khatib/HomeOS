package remote

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"
)

func TestRemoteStopPermitBindsEveryFieldAndPurpose(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issued := time.Unix(1_800_000_000, 0).UTC()
	permitID, err := NewRemoteStopPermitID()
	if err != nil {
		t.Fatal(err)
	}
	jobID, err := NewRemoteStopPermitID()
	if err != nil {
		t.Fatal(err)
	}
	permit, err := NewRemoteStopPermit(testOwner, testTarget, testProfile, jobID, 9,
		issued, issued.Add(MaxRemoteStopPermitLifetime), permitID, publicKey)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := SignRemoteStopPermit(permit, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	expected := RemoteStopPermitExpectation{OwnerID: testOwner, TargetID: testTarget, ProfileID: testProfile, JobID: jobID, Epoch: 9}
	verified, err := VerifyRemoteStopPermit(permit, signature, publicKey, expected, issued.Add(time.Second))
	if err != nil || !verified.ValidAt(issued.Add(time.Second)) || !verified.Matches(testOwner, testTarget, testProfile, jobID, 9) ||
		verified.PermitID() != permitID || verified.JobID() != jobID || verified.Epoch() != 9 || !verified.SignatureMatches(signature) {
		t.Fatalf("valid permit failed verification: %v", err)
	}
	if verified.SignatureMatches(signature+"x") || verified.SignatureMatches("") {
		t.Fatal("verified permit accepted a different or empty signature")
	}
	if verified.ValidAt(issued.Add(MaxRemoteStopPermitLifetime)) {
		t.Fatal("permit remained valid at its exclusive expiry")
	}

	wrongExpectations := []RemoteStopPermitExpectation{
		{OwnerID: "other-owner", TargetID: testTarget, ProfileID: testProfile, JobID: jobID, Epoch: 9},
		{OwnerID: testOwner, TargetID: "other-target", ProfileID: testProfile, JobID: jobID, Epoch: 9},
		{OwnerID: testOwner, TargetID: testTarget, ProfileID: "other-profile", JobID: jobID, Epoch: 9},
		{OwnerID: testOwner, TargetID: testTarget, ProfileID: testProfile, JobID: "11111111111111111111111111111111", Epoch: 9},
		{OwnerID: testOwner, TargetID: testTarget, ProfileID: testProfile, JobID: jobID, Epoch: 10},
	}
	for index, wrong := range wrongExpectations {
		if _, err := VerifyRemoteStopPermit(permit, signature, publicKey, wrong, issued.Add(time.Second)); !errors.Is(err, ErrInvalidRemoteStopPermit) {
			t.Fatalf("wrong expectation %d was accepted: %v", index, err)
		}
	}

	otherPublicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyRemoteStopPermit(permit, signature, otherPublicKey, expected, issued.Add(time.Second)); !errors.Is(err, ErrInvalidRemoteStopPermit) {
		t.Fatalf("wrong verification key was accepted: %v", err)
	}

	mutations := []struct {
		name   string
		change func(*RemoteStopPermit)
	}{
		{name: "version", change: func(value *RemoteStopPermit) { value.Version++ }},
		{name: "purpose", change: func(value *RemoteStopPermit) { value.Purpose = "remote-start" }},
		{name: "permit id", change: func(value *RemoteStopPermit) { value.PermitID = "11111111111111111111111111111111" }},
		{name: "owner", change: func(value *RemoteStopPermit) { value.OwnerID = "other-owner" }},
		{name: "target", change: func(value *RemoteStopPermit) { value.TargetID = "other-target" }},
		{name: "profile", change: func(value *RemoteStopPermit) { value.ProfileID = "other-profile" }},
		{name: "job", change: func(value *RemoteStopPermit) { value.JobID = "11111111111111111111111111111111" }},
		{name: "epoch", change: func(value *RemoteStopPermit) { value.Epoch++ }},
		{name: "issued at", change: func(value *RemoteStopPermit) { value.IssuedAtUnix++ }},
		{name: "expires at", change: func(value *RemoteStopPermit) { value.ExpiresAtUnix-- }},
		{name: "signing key id", change: func(value *RemoteStopPermit) { value.SigningKeyID = Ed25519KeyID(otherPublicKey) }},
	}
	for _, mutation := range mutations {
		t.Run(mutation.name, func(t *testing.T) {
			changed := permit
			mutation.change(&changed)
			if _, err := VerifyRemoteStopPermit(changed, signature, publicKey, expected, issued.Add(time.Second)); !errors.Is(err, ErrInvalidRemoteStopPermit) {
				t.Fatalf("mutated permit field was accepted: %v", err)
			}
		})
	}
}

func TestRemoteStopPermitEnforcesExpiryFutureSkewAndLifetime(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issued := time.Unix(1_800_000_000, 0).UTC()
	permitID, err := NewRemoteStopPermitID()
	if err != nil {
		t.Fatal(err)
	}
	jobID, err := NewRemoteStopPermitID()
	if err != nil {
		t.Fatal(err)
	}
	expected := RemoteStopPermitExpectation{OwnerID: testOwner, TargetID: testTarget, ProfileID: testProfile, JobID: jobID, Epoch: 2}
	newPermit := func(lifetime time.Duration) RemoteStopPermit {
		t.Helper()
		permit, permitErr := NewRemoteStopPermit(testOwner, testTarget, testProfile, jobID, 2,
			issued, issued.Add(lifetime), permitID, publicKey)
		if permitErr != nil {
			t.Fatal(permitErr)
		}
		return permit
	}

	permit := newPermit(MaxRemoteStopPermitLifetime)
	signature, err := SignRemoteStopPermit(permit, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyRemoteStopPermit(permit, signature, publicKey, expected, issued.Add(MaxRemoteStopPermitLifetime)); !errors.Is(err, ErrExpiredRemoteStopPermit) {
		t.Fatalf("permit remained valid at expiry: %v", err)
	}
	futureNow := issued.Add(-MaxRemoteStopPermitFutureSkew - time.Second)
	if _, err := VerifyRemoteStopPermit(permit, signature, publicKey, expected, futureNow); !errors.Is(err, ErrExpiredRemoteStopPermit) {
		t.Fatalf("permit issued over the future-skew limit was accepted: %v", err)
	}
	if _, err := VerifyRemoteStopPermit(permit, signature, publicKey, expected, issued.Add(-MaxRemoteStopPermitFutureSkew+time.Second)); err != nil {
		t.Fatalf("permit one second inside the future-skew boundary was rejected: %v", err)
	}
	if _, err := VerifyRemoteStopPermit(permit, signature, publicKey, expected, issued.Add(-MaxRemoteStopPermitFutureSkew)); err != nil {
		t.Fatalf("permit at future-skew boundary was rejected: %v", err)
	}
	if _, err := VerifyRemoteStopPermit(permit, signature, publicKey, expected, time.Time{}); !errors.Is(err, ErrInvalidRemoteStopPermit) {
		t.Fatalf("zero verifier time was accepted: %v", err)
	}

	tooLong, err := NewRemoteStopPermit(testOwner, testTarget, testProfile, jobID, 2,
		issued, issued.Add(MaxRemoteStopPermitLifetime+time.Second), permitID, publicKey)
	if !errors.Is(err, ErrInvalidRemoteStopPermit) {
		t.Fatalf("overlong permit was accepted: permit=%+v err=%v", tooLong, err)
	}
	if _, err := NewRemoteStopPermit(testOwner, testTarget, testProfile, jobID, 2,
		issued, issued.Add(time.Second), permitID, publicKey); err != nil {
		t.Fatalf("valid short-lived permit was rejected: %v", err)
	}
}

func TestRemoteStopPermitRejectsInvalidPurposeAndSigner(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issued := time.Unix(1_800_000_000, 0).UTC()
	permitID, err := NewRemoteStopPermitID()
	if err != nil {
		t.Fatal(err)
	}
	jobID, err := NewRemoteStopPermitID()
	if err != nil {
		t.Fatal(err)
	}
	permit, err := NewRemoteStopPermit(testOwner, testTarget, testProfile, jobID, 3,
		issued, issued.Add(MaxRemoteStopPermitLifetime), permitID, publicKey)
	if err != nil {
		t.Fatal(err)
	}
	wrongPurpose := permit
	wrongPurpose.Purpose = "remote-start"
	if _, err := SignRemoteStopPermit(wrongPurpose, privateKey); !errors.Is(err, ErrInvalidRemoteStopPermit) {
		t.Fatalf("wrong purpose was signed: %v", err)
	}
	if _, err := SignRemoteStopPermit(permit, make(ed25519.PrivateKey, ed25519.PrivateKeySize-1)); !errors.Is(err, ErrInvalidRemoteStopPermit) {
		t.Fatalf("malformed private key was accepted: %v", err)
	}
	otherPublicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	wrongSignerPermit := permit
	wrongSignerPermit.SigningKeyID = Ed25519KeyID(otherPublicKey)
	if _, err := SignRemoteStopPermit(wrongSignerPermit, privateKey); !errors.Is(err, ErrInvalidRemoteStopPermit) {
		t.Fatalf("permit signing key ID mismatch was accepted: %v", err)
	}
}

func TestRemoteStopPermitCanonicalEncodingIsDeterministicAndUnambiguous(t *testing.T) {
	first := lengthPrefixed([]byte("ab"), []byte("c"))
	second := lengthPrefixed([]byte("a"), []byte("bc"))
	if bytes.Equal(first, second) {
		t.Fatal("length-prefixed field boundaries were ambiguous")
	}

	permit := RemoteStopPermit{
		Version: RemoteStopPermitVersion, Purpose: RemoteStopPermitPurpose, PermitID: "11111111111111111111111111111111",
		OwnerID: testOwner, TargetID: testTarget, ProfileID: testProfile, JobID: "22222222222222222222222222222222", Epoch: 7,
		IssuedAtUnix: 1_800_000_000, ExpiresAtUnix: 1_800_000_120, SigningKeyID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	}
	payload := remoteStopPermitPayload(permit)
	if !bytes.Equal(payload, remoteStopPermitPayload(permit)) {
		t.Fatal("same permit did not produce the same canonical bytes")
	}
	if bytes.Equal(payload, startPermitPayload(StartPermit{
		Version: StartPermitVersion, PermitID: permit.PermitID, OwnerID: permit.OwnerID, ProfileID: permit.ProfileID, TargetID: permit.TargetID,
		StartLocation: string(LocationRemote), JobID: permit.JobID, Epoch: permit.Epoch, IssuedAtUnix: permit.IssuedAtUnix,
		ExpiresAtUnix: permit.ExpiresAtUnix, SigningKeyID: permit.SigningKeyID,
	})) {
		t.Fatal("remote-stop permit shared its signature payload with a start permit")
	}
}
