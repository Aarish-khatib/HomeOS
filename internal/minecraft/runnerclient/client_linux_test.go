package runnerclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	minecraftremote "homeos/internal/minecraft/remote"
)

func TestPairSucceedsOverTrustedTLSAndStoresIdentityAtomically(t *testing.T) {
	requireRoot(t)
	now := time.Now().UTC().Truncate(time.Second)
	code := testPairingCode()
	server, state := newEnrollmentServer(t, code, now, enrollmentServerOptions{})
	defer server.Close()
	stateDir := newSecureStatePath(t)
	options := Options{Origin: server.URL, RunnerID: "runner-test", StateDir: stateDir, TrustedRoots: tlsRoots(t, server), Now: func() time.Time { return now }}
	identity, err := Pair(context.Background(), options, []byte(code))
	if err != nil {
		t.Fatalf("pair failed: %v", err)
	}
	if identity.Status != "paired" || identity.Origin != server.URL || identity.RunnerID != "runner-test" ||
		identity.AgeBinding.EntityID != identity.RunnerID || identity.AgeBinding.SigningKeyID != minecraftremote.Ed25519KeyID(identity.SigningPublicKey()) {
		t.Fatalf("returned identity does not match the paired key binding: %#v", identity)
	}
	if state.challengeCalls.Load() != 1 || state.redeemCalls.Load() != 1 {
		t.Fatalf("challenge/redeem calls = %d/%d", state.challengeCalls.Load(), state.redeemCalls.Load())
	}
	info, err := os.Stat(stateDir)
	if err != nil || info.Mode().Perm() != 0700 || info.Sys().(*syscall.Stat_t).Uid != 0 {
		t.Fatalf("state directory owner/mode = %#v err=%v", info, err)
	}
	identityPath := filepath.Join(stateDir, IdentityFileName)
	info, err = os.Stat(identityPath)
	if err != nil || info.Mode().Perm() != 0600 || info.Sys().(*syscall.Stat_t).Uid != 0 {
		t.Fatalf("identity file owner/mode = %#v err=%v", info, err)
	}
	encoded, err := os.ReadFile(identityPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encoded, []byte(code)) || bytes.Contains(encoded, []byte("pairingCode")) {
		t.Fatal("pairing code was written to runner identity state")
	}
	loaded, err := Load(stateDir)
	if err != nil || loaded.Status != "paired" || loaded.RunnerID != identity.RunnerID ||
		!bytes.Equal(loaded.SigningPublicKey(), identity.SigningPublicKey()) || loaded.AgeBinding != identity.AgeBinding {
		t.Fatalf("loaded identity mismatch: %#v err=%v", loaded, err)
	}
	if err := minecraftremote.VerifyAgeRecipientBinding(loaded.AgeBinding, loaded.AgeBindingSignature, loaded.SigningPublicKey()); err != nil {
		t.Fatalf("stored binding signature is invalid: %v", err)
	}
	privateCopy := loaded.SigningPrivateKey()
	if len(privateCopy) != ed25519.PrivateKeySize || !bytes.Equal(privateCopy.Public().(ed25519.PublicKey), loaded.SigningPublicKey()) {
		t.Fatal("stored signing private key does not match public binding")
	}
	clear(privateCopy)
}

func TestPairPinsOptionalHomeOSPlacementAuthorityKey(t *testing.T) {
	requireRoot(t)
	now := time.Now().UTC().Truncate(time.Second)
	code := testPairingCode()
	placementPublicKey, placementPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(placementPrivateKey)
	server, _ := newEnrollmentServer(t, code, now, enrollmentServerOptions{placementSigningPublicKey: placementPublicKey})
	defer server.Close()
	stateDir := newSecureStatePath(t)
	identity, err := Pair(context.Background(), Options{Origin: server.URL, RunnerID: "runner-test", StateDir: stateDir,
		TrustedRoots: tlsRoots(t, server), Now: func() time.Time { return now }}, []byte(code))
	if err != nil {
		t.Fatalf("pair with optional placement authority failed: %v", err)
	}
	defer identity.Clear()
	publicKey := identity.PlacementSigningPublicKey()
	defer clear(publicKey)
	wantKeyID := minecraftremote.Ed25519KeyID(placementPublicKey)
	if identity.PlacementSigningKeyID() != wantKeyID || !bytes.Equal(publicKey, placementPublicKey) {
		t.Fatalf("paired identity did not pin HomeOS placement authority: keyID=%q key=%x", identity.PlacementSigningKeyID(), publicKey)
	}
	loaded, err := Load(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer loaded.Clear()
	loadedPublicKey := loaded.PlacementSigningPublicKey()
	defer clear(loadedPublicKey)
	if loaded.PlacementSigningKeyID() != wantKeyID || !bytes.Equal(loadedPublicKey, placementPublicKey) {
		t.Fatalf("persisted runner identity lost placement authority pin: keyID=%q key=%x", loaded.PlacementSigningKeyID(), loadedPublicKey)
	}
}

func TestPairPinsOptionalHomeOSTransferAuthorityKey(t *testing.T) {
	requireRoot(t)
	now := time.Now().UTC().Truncate(time.Second)
	code := testPairingCode()
	transferPublicKey, transferPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(transferPrivateKey)
	server, _ := newEnrollmentServer(t, code, now, enrollmentServerOptions{transferSigningPublicKey: transferPublicKey})
	defer server.Close()
	stateDir := newSecureStatePath(t)
	identity, err := Pair(context.Background(), Options{Origin: server.URL, RunnerID: "runner-test", StateDir: stateDir,
		TrustedRoots: tlsRoots(t, server), Now: func() time.Time { return now }}, []byte(code))
	if err != nil {
		t.Fatalf("pair with optional transfer authority failed: %v", err)
	}
	defer identity.Clear()
	wantKeyID := minecraftremote.Ed25519KeyID(transferPublicKey)
	publicKey := identity.TransferSigningPublicKey()
	defer clear(publicKey)
	if identity.TransferSigningKeyID() != wantKeyID || !bytes.Equal(publicKey, transferPublicKey) {
		t.Fatalf("paired identity did not pin HomeOS transfer authority: keyID=%q key=%x", identity.TransferSigningKeyID(), publicKey)
	}
	loaded, err := Load(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer loaded.Clear()
	loadedPublicKey := loaded.TransferSigningPublicKey()
	defer clear(loadedPublicKey)
	if loaded.TransferSigningKeyID() != wantKeyID || !bytes.Equal(loadedPublicKey, transferPublicKey) {
		t.Fatalf("persisted runner identity lost transfer authority pin: keyID=%q key=%x", loaded.TransferSigningKeyID(), loadedPublicKey)
	}
}

func TestPairPersistsSignedHomeOSTransferRecipient(t *testing.T) {
	requireRoot(t)
	now := time.Now().UTC().Truncate(time.Second)
	code := testPairingCode()
	transferPublicKey, transferPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(transferPrivateKey)
	homeOSAgePair, err := minecraftremote.GenerateAgeKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	defer homeOSAgePair.Clear()
	wantBinding, err := minecraftremote.NewAgeRecipientBinding("homeos", homeOSAgePair.KeyID(), homeOSAgePair.Recipient(), transferPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	wantSignature, err := minecraftremote.SignAgeRecipientBinding(wantBinding, transferPrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	server, _ := newEnrollmentServer(t, code, now, enrollmentServerOptions{
		transferSigningPublicKey: transferPublicKey, homeOSTransferAgeBinding: &wantBinding,
		homeOSTransferAgeBindingSignature: wantSignature,
	})
	defer server.Close()
	stateDir := newSecureStatePath(t)
	identity, err := Pair(context.Background(), Options{Origin: server.URL, RunnerID: "runner-test", StateDir: stateDir,
		TrustedRoots: tlsRoots(t, server), Now: func() time.Time { return now }}, []byte(code))
	if err != nil {
		t.Fatalf("pair with HomeOS transfer recipient failed: %v", err)
	}
	defer identity.Clear()
	if got := identity.HomeOSTransferRecipientBinding(); got != wantBinding {
		t.Fatalf("paired identity HomeOS recipient = %#v, want %#v", got, wantBinding)
	}
	loaded, err := Load(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer loaded.Clear()
	if got := loaded.HomeOSTransferRecipientBinding(); got != wantBinding {
		t.Fatalf("stored identity HomeOS recipient = %#v, want %#v", got, wantBinding)
	}
	storedBytes, err := os.ReadFile(filepath.Join(stateDir, IdentityFileName))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(storedBytes, []byte(homeOSAgePair.SecretIdentity())) || !bytes.Contains(storedBytes, []byte(wantSignature)) {
		t.Fatal("runner identity did not preserve only the signed public HomeOS recipient")
	}
}

func TestPairRejectsInvalidHomeOSTransferRecipientBeforeRedemption(t *testing.T) {
	requireRoot(t)
	now := time.Now().UTC().Truncate(time.Second)
	code := testPairingCode()
	transferPublicKey, transferPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(transferPrivateKey)
	agePair, err := minecraftremote.GenerateAgeKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	validBinding, err := minecraftremote.NewAgeRecipientBinding("homeos", agePair.KeyID(), agePair.Recipient(), transferPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	validSignature, err := minecraftremote.SignAgeRecipientBinding(validBinding, transferPrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	wrongEntityBinding := validBinding
	wrongEntityBinding.EntityID = "remote-runner"
	wrongEntitySignature, err := minecraftremote.SignAgeRecipientBinding(wrongEntityBinding, transferPrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name      string
		binding   *minecraftremote.AgeRecipientBinding
		signature string
	}{
		{name: "missing signature", binding: &validBinding},
		{name: "missing binding", signature: validSignature},
		{name: "wrong entity", binding: &wrongEntityBinding, signature: wrongEntitySignature},
		{name: "bad signature", binding: &validBinding, signature: strings.Repeat("A", 86)},
	} {
		t.Run(test.name, func(t *testing.T) {
			server, state := newEnrollmentServer(t, code, now, enrollmentServerOptions{
				transferSigningPublicKey: transferPublicKey, homeOSTransferAgeBinding: test.binding,
				homeOSTransferAgeBindingSignature: test.signature,
			})
			defer server.Close()
			_, pairErr := Pair(context.Background(), Options{Origin: server.URL, RunnerID: "runner-test", StateDir: newSecureStatePath(t),
				TrustedRoots: tlsRoots(t, server), Now: func() time.Time { return now }}, []byte(code))
			if !errors.Is(pairErr, ErrEnrollmentFailed) || state.redeemCalls.Load() != 0 {
				t.Fatalf("invalid HomeOS transfer recipient was accepted or redeemed: err=%v redeems=%d", pairErr, state.redeemCalls.Load())
			}
		})
	}
}

func TestPairRejectsMalformedTransferAuthorityPins(t *testing.T) {
	requireRoot(t)
	now := time.Now().UTC().Truncate(time.Second)
	code := testPairingCode()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(privateKey)
	validID := minecraftremote.Ed25519KeyID(publicKey)
	validKey := base64.RawURLEncoding.EncodeToString(publicKey)
	cases := []struct {
		name   string
		keyID  string
		pubKey string
	}{
		{name: "missing public key", keyID: validID},
		{name: "malformed encoding", keyID: validID, pubKey: "***"},
		{name: "noncanonical encoding", keyID: validID, pubKey: base64.URLEncoding.EncodeToString(publicKey)},
		{name: "mismatched key ID", keyID: strings.Repeat("0", 64), pubKey: validKey},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			server, state := newEnrollmentServer(t, code, now, enrollmentServerOptions{tamperChallenge: func(challenge minecraftremote.AgeRecipientChallenge) minecraftremote.AgeRecipientChallenge {
				challenge.TransferSigningKeyID = test.keyID
				challenge.TransferSigningPublicKey = test.pubKey
				return challenge
			}})
			defer server.Close()
			_, pairErr := Pair(context.Background(), Options{Origin: server.URL, RunnerID: "runner-test", StateDir: newSecureStatePath(t),
				TrustedRoots: tlsRoots(t, server), Now: func() time.Time { return now }}, []byte(code))
			if !errors.Is(pairErr, ErrEnrollmentFailed) || state.redeemCalls.Load() != 0 {
				t.Fatalf("malformed transfer authority pin was accepted or redeemed: err=%v redeems=%d", pairErr, state.redeemCalls.Load())
			}
		})
	}
}

func TestRunnerIdentityGroupReadOnlyServiceAccess(t *testing.T) {
	if stateDir := os.Getenv("HOMEOS_RUNNER_IDENTITY_CHILD_STATE"); stateDir != "" {
		identity, err := Load(stateDir)
		if err != nil || identity.Status != "paired" || identity.RunnerID != "runner-test" {
			t.Fatalf("service account could not load paired identity: status=%q runner=%q err=%v", identity.Status, identity.RunnerID, err)
		}
		identity.Clear()
		return
	}
	requireRoot(t)
	base, err := os.MkdirTemp("/var/tmp", "homeos-runner-state-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(base)
	if err := os.Chmod(base, 0755); err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(base, "state")
	const serviceGroupID = 65534
	if err := os.Mkdir(stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(stateDir, 0, serviceGroupID); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(stateDir, 0750); err != nil {
		t.Fatal(err)
	}
	if err := prepareStateDirectory(stateDir); err != nil {
		t.Fatal(err)
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(privateKey)
	agePair, err := minecraftremote.GenerateAgeKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	binding, err := minecraftremote.NewAgeRecipientBinding("runner-test", agePair.KeyID(), agePair.Recipient(), publicKey)
	if err != nil {
		t.Fatal(err)
	}
	bindingSignature, err := minecraftremote.SignAgeRecipientBinding(binding, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	_, stored, err := newIdentity("https://homeos.example", "runner-test", "paired", publicKey, privateKey,
		agePair.SecretIdentity(), binding, bindingSignature)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeIdentity(stateDir, stored, false); err != nil {
		t.Fatal(err)
	}
	if err := grantStateGroupAccess(stateDir, serviceGroupID); err != nil {
		t.Fatalf("granting restricted group read access failed: %v", err)
	}
	for path, wantMode := range map[string]os.FileMode{stateDir: 0750, filepath.Join(stateDir, IdentityFileName): 0640} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		stat := info.Sys().(*syscall.Stat_t)
		if info.Mode().Perm() != wantMode || stat.Uid != 0 || stat.Gid != serviceGroupID {
			t.Fatalf("service identity state %q owner/group/mode=%d:%d/%04o; want root:%d/%04o", path, stat.Uid, stat.Gid, info.Mode().Perm(), serviceGroupID, wantMode)
		}
	}
	serviceBinary := filepath.Join(base, "runnerclient-test")
	binaryBytes, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(serviceBinary, binaryBytes, 0755); err != nil {
		t.Fatal(err)
	}
	clear(binaryBytes)
	serviceRead := exec.Command(serviceBinary, "-test.run=^TestRunnerIdentityGroupReadOnlyServiceAccess$")
	serviceRead.Env = append(os.Environ(), "HOMEOS_RUNNER_IDENTITY_CHILD_STATE="+stateDir)
	serviceRead.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: serviceGroupID, Gid: serviceGroupID, Groups: []uint32{serviceGroupID}}}
	output, err := serviceRead.CombinedOutput()
	if err != nil {
		t.Fatalf("dedicated service group could not load its read-only identity: %v: %s", err, output)
	}
}

func TestPairRejectsInvalidOriginsBeforeNetworking(t *testing.T) {
	for _, origin := range []string{
		"http://example.test", "https://example.test/path", "https://example.test/", "https://user@example.test",
		"https://example.test?", "https://example.test/?q=1", "https://example.test/#fragment", "https:///missing-host",
	} {
		t.Run(origin, func(t *testing.T) {
			stateDir := filepath.Join(t.TempDir(), "secure-state")
			_, err := Pair(context.Background(), Options{Origin: origin, RunnerID: "runner-test", StateDir: stateDir}, []byte(testPairingCode()))
			if !errors.Is(err, ErrInvalidEnrollment) {
				t.Fatalf("invalid origin error = %v", err)
			}
			if _, err := os.Stat(stateDir); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("invalid origin created state directory: %v", err)
			}
		})
	}
}

func TestPairRejectsUntrustedTLSAndNeverDisablesCertificateValidation(t *testing.T) {
	requireRoot(t)
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()
	stateDir := newSecureStatePath(t)
	_, err := Pair(context.Background(), Options{Origin: server.URL, RunnerID: "runner-test", StateDir: stateDir}, []byte(testPairingCode()))
	if !errors.Is(err, ErrEnrollmentFailed) || calls.Load() != 0 {
		t.Fatalf("untrusted TLS result = %v, server calls=%d", err, calls.Load())
	}
	if _, err := os.Stat(filepath.Join(stateDir, IdentityFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("untrusted server caused identity persistence: %v", err)
	}
}

func TestPairDoesNotFollowRedirects(t *testing.T) {
	requireRoot(t)
	var targetCalls atomic.Int32
	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect-target" {
			targetCalls.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		http.Redirect(w, r, server.URL+"/redirect-target", http.StatusTemporaryRedirect)
	}))
	defer server.Close()
	_, err := Pair(context.Background(), Options{Origin: server.URL, RunnerID: "runner-test", StateDir: newSecureStatePath(t), TrustedRoots: tlsRoots(t, server)}, []byte(testPairingCode()))
	if !errors.Is(err, ErrEnrollmentFailed) || targetCalls.Load() != 0 {
		t.Fatalf("redirect was followed: err=%v target calls=%d", err, targetCalls.Load())
	}
}

func TestPairRejectsOversizedAndNonStrictChallengeResponses(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func([]byte) []byte
	}{
		{name: "oversized", mutate: func([]byte) []byte { return bytes.Repeat([]byte("x"), MaxPairingResponseBytes+1) }},
		{name: "duplicate-key", mutate: func(valid []byte) []byte {
			return append(bytes.TrimSuffix(valid, []byte("}")), []byte(`,"challengeId":"duplicate"}`)...)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			requireRoot(t)
			now := time.Now().UTC().Truncate(time.Second)
			code := testPairingCode()
			server, _ := newEnrollmentServer(t, code, now, enrollmentServerOptions{mutateChallenge: test.mutate})
			defer server.Close()
			_, err := Pair(context.Background(), Options{Origin: server.URL, RunnerID: "runner-test", StateDir: newSecureStatePath(t), TrustedRoots: tlsRoots(t, server), Now: func() time.Time { return now }}, []byte(code))
			if !errors.Is(err, ErrEnrollmentFailed) {
				t.Fatalf("invalid challenge response error = %v", err)
			}
		})
	}
}

func TestPairRejectsMismatchedAgeKeyBindingChallenge(t *testing.T) {
	requireRoot(t)
	now := time.Now().UTC().Truncate(time.Second)
	code := testPairingCode()
	server, _ := newEnrollmentServer(t, code, now, enrollmentServerOptions{tamperChallenge: func(challenge minecraftremote.AgeRecipientChallenge) minecraftremote.AgeRecipientChallenge {
		challenge.RecipientKeyID = strings.Repeat("f", 32)
		return challenge
	}})
	defer server.Close()
	stateDir := newSecureStatePath(t)
	_, err := Pair(context.Background(), Options{Origin: server.URL, RunnerID: "runner-test", StateDir: stateDir, TrustedRoots: tlsRoots(t, server), Now: func() time.Time { return now }}, []byte(code))
	if !errors.Is(err, ErrEnrollmentFailed) {
		t.Fatalf("tampered challenge error = %v", err)
	}
	if _, err := os.Stat(filepath.Join(stateDir, IdentityFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("mismatched challenge created identity state: %v", err)
	}
}

func TestPairRejectsCacheableChallengeResponse(t *testing.T) {
	requireRoot(t)
	now := time.Now().UTC().Truncate(time.Second)
	code := testPairingCode()
	server, _ := newEnrollmentServer(t, code, now, enrollmentServerOptions{omitChallengeNoStore: true})
	defer server.Close()
	_, err := Pair(context.Background(), Options{Origin: server.URL, RunnerID: "runner-test", StateDir: newSecureStatePath(t),
		TrustedRoots: tlsRoots(t, server), Now: func() time.Time { return now }}, []byte(code))
	if !errors.Is(err, ErrEnrollmentFailed) {
		t.Fatalf("cacheable challenge response error = %v", err)
	}
}

func TestPairKeepsPendingKeysAfterAmbiguousOneUseRedeemFailure(t *testing.T) {
	requireRoot(t)
	now := time.Now().UTC().Truncate(time.Second)
	code := testPairingCode()
	server, state := newEnrollmentServer(t, code, now, enrollmentServerOptions{redeemStatus: http.StatusForbidden})
	defer server.Close()
	stateDir := newSecureStatePath(t)
	options := Options{Origin: server.URL, RunnerID: "runner-test", StateDir: stateDir, TrustedRoots: tlsRoots(t, server), Now: func() time.Time { return now }}
	if _, err := Pair(context.Background(), options, []byte(code)); !errors.Is(err, ErrEnrollmentFailed) {
		t.Fatalf("rejected redeem result = %v", err)
	}
	loaded, err := Load(stateDir)
	if err != nil || loaded.Status != "pending" || loaded.RunnerID != options.RunnerID {
		t.Fatalf("ambiguous redeem did not preserve pending private keys: %#v err=%v", loaded, err)
	}
	if state.challengeCalls.Load() != 1 || state.redeemCalls.Load() != 1 {
		t.Fatalf("client retried a one-use request: challenge=%d redeem=%d", state.challengeCalls.Load(), state.redeemCalls.Load())
	}
	if _, err := Pair(context.Background(), options, []byte(code)); !errors.Is(err, ErrStateUnavailable) {
		t.Fatalf("pairing overwrote pending identity on retry: %v", err)
	}
}

func TestSecureStateDirectoryRejectsPermissionsSymlinksAndBrokenKeyBinding(t *testing.T) {
	requireRoot(t)
	wrongMode := filepath.Join(t.TempDir(), "wrong-mode")
	if err := os.Mkdir(wrongMode, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(wrongMode, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(wrongMode); !errors.Is(err, ErrStateUnavailable) {
		t.Fatalf("permissive directory was accepted: %v", err)
	}
	target := t.TempDir()
	link := filepath.Join(t.TempDir(), "linked-state")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(link); !errors.Is(err, ErrStateUnavailable) {
		t.Fatalf("symlink state directory was accepted: %v", err)
	}

	server, state := newEnrollmentServer(t, testPairingCode(), time.Now().UTC().Truncate(time.Second), enrollmentServerOptions{})
	defer server.Close()
	stateDir := newSecureStatePath(t)
	_, err := Pair(context.Background(), Options{Origin: server.URL, RunnerID: "runner-test", StateDir: stateDir,
		TrustedRoots: tlsRoots(t, server), Now: func() time.Time { return state.now }}, []byte(state.code))
	if err != nil {
		t.Fatal(err)
	}
	identityPath := filepath.Join(stateDir, IdentityFileName)
	if err := os.Chmod(identityPath, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(stateDir); !errors.Is(err, ErrStateUnavailable) {
		t.Fatalf("permissive identity file was accepted: %v", err)
	}
	if err := os.Chmod(identityPath, 0600); err != nil {
		t.Fatal(err)
	}
	encoded, err := os.ReadFile(identityPath)
	if err != nil {
		t.Fatal(err)
	}
	var stored storedIdentity
	if err := json.Unmarshal(encoded, &stored); err != nil {
		t.Fatal(err)
	}
	stored.SigningPublicKey = base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.PublicKeySize))
	tampered, err := json.Marshal(stored)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(identityPath, tampered, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(identityPath, 0, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(stateDir); !errors.Is(err, ErrStateUnavailable) {
		t.Fatalf("mismatched private/public key binding was accepted: %v", err)
	}
	backupPath := identityPath + ".original"
	if err := os.Rename(identityPath, backupPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(backupPath, identityPath); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(stateDir); !errors.Is(err, ErrStateUnavailable) {
		t.Fatalf("identity file symlink was accepted: %v", err)
	}
}

func TestStateDirectoryRejectsSymlinkParent(t *testing.T) {
	requireRoot(t)
	root := t.TempDir()
	realParent := filepath.Join(root, "real-parent")
	if err := os.Mkdir(realParent, 0700); err != nil {
		t.Fatal(err)
	}
	linkedParent := filepath.Join(root, "linked-parent")
	if err := os.Symlink(realParent, linkedParent); err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(linkedParent, "runner-state")
	_, err := Pair(context.Background(), Options{Origin: "https://example.test", RunnerID: "runner-test", StateDir: stateDir}, []byte(testPairingCode()))
	if !errors.Is(err, ErrStateUnavailable) {
		t.Fatalf("state under symlink parent returned %v", err)
	}
	if _, err := os.Stat(filepath.Join(realParent, "runner-state")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("symlink parent allowed state directory creation: %v", err)
	}
}

func TestStateDirectoryRejectsWorldWritableNonStickyParent(t *testing.T) {
	requireRoot(t)
	parent := filepath.Join(t.TempDir(), "unsafe-parent")
	if err := os.Mkdir(parent, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(parent, 0777); err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(parent, "runner-state")
	_, err := Pair(context.Background(), Options{Origin: "https://example.test", RunnerID: "runner-test", StateDir: stateDir}, []byte(testPairingCode()))
	if !errors.Is(err, ErrStateUnavailable) {
		t.Fatalf("state under writable parent returned %v", err)
	}
	if _, err := os.Stat(stateDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unsafe parent allowed state directory creation: %v", err)
	}
}

func TestOriginAndPairingCodeCanonicalValidation(t *testing.T) {
	if _, err := validateOrigin("https://example.test"); err != nil {
		t.Fatalf("valid origin rejected: %v", err)
	}
	if !validPairingCode([]byte(testPairingCode())) || validPairingCode([]byte(strings.Repeat("x", 43))) {
		t.Fatal("pairing code canonical validation failed")
	}
}

func TestPairClearsPairingCodeOnEarlyValidationFailure(t *testing.T) {
	code := []byte("not-a-valid-code")
	_, err := Pair(context.Background(), Options{Origin: "http://invalid.test", RunnerID: "runner-test", StateDir: "/tmp/not-used"}, code)
	if !errors.Is(err, ErrInvalidEnrollment) {
		t.Fatalf("invalid enrollment error = %v", err)
	}
	if !bytes.Equal(code, make([]byte, len(code))) {
		t.Fatalf("pairing code input was not cleared: %q", code)
	}
}

type enrollmentServerOptions struct {
	mutateChallenge                   func([]byte) []byte
	tamperChallenge                   func(minecraftremote.AgeRecipientChallenge) minecraftremote.AgeRecipientChallenge
	placementSigningPublicKey         ed25519.PublicKey
	transferSigningPublicKey          ed25519.PublicKey
	homeOSTransferAgeBinding          *minecraftremote.AgeRecipientBinding
	homeOSTransferAgeBindingSignature string
	redeemStatus                      int
	omitChallengeNoStore              bool
}

type enrollmentServerState struct {
	code           string
	now            time.Time
	challenge      minecraftremote.AgeRecipientChallenge
	challengeBody  candidateRequest
	challengeCalls atomic.Int32
	redeemCalls    atomic.Int32
	options        enrollmentServerOptions
}

func newEnrollmentServer(t *testing.T, code string, now time.Time, options enrollmentServerOptions) (*httptest.Server, *enrollmentServerState) {
	t.Helper()
	state := &enrollmentServerState{code: code, now: now, options: options}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/minecraft/runner/{runnerID}/pairing/challenge", func(w http.ResponseWriter, r *http.Request) {
		state.challengeCalls.Add(1)
		body, err := io.ReadAll(io.LimitReader(r.Body, MaxPairingResponseBytes+1))
		if err != nil || len(body) == 0 || len(body) > MaxPairingResponseBytes {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		var candidate candidateRequest
		if err := json.Unmarshal(body, &candidate); err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		publicKeyBytes, err := base64.RawURLEncoding.Strict().DecodeString(candidate.PublicKey)
		if err != nil || len(publicKeyBytes) != ed25519.PublicKeySize || candidate.PairingCode != state.code || candidate.RunnerID != r.PathValue("runnerID") {
			http.Error(w, "invalid request", http.StatusForbidden)
			return
		}
		publicKey := ed25519.PublicKey(publicKeyBytes)
		if verifySignedTestRequest(r, body, publicKey, state.now) != nil ||
			minecraftremote.VerifyAgeRecipientBinding(candidate.AgeBinding, candidate.AgeBindingSignature, publicKey) != nil {
			http.Error(w, "invalid request signature", http.StatusForbidden)
			return
		}
		state.challengeBody = candidate
		challenge, err := minecraftremote.NewAgeRecipientChallenge(candidate.AgeBinding, state.now, 5*time.Minute)
		if err != nil {
			http.Error(w, "invalid challenge", http.StatusBadRequest)
			return
		}
		if len(options.placementSigningPublicKey) != 0 {
			challenge.PlacementSigningKeyID = minecraftremote.Ed25519KeyID(options.placementSigningPublicKey)
			challenge.PlacementSigningPublicKey = base64.RawURLEncoding.EncodeToString(options.placementSigningPublicKey)
		}
		if len(options.transferSigningPublicKey) != 0 {
			challenge.TransferSigningKeyID = minecraftremote.Ed25519KeyID(options.transferSigningPublicKey)
			challenge.TransferSigningPublicKey = base64.RawURLEncoding.EncodeToString(options.transferSigningPublicKey)
		}
		if options.homeOSTransferAgeBinding != nil {
			binding := *options.homeOSTransferAgeBinding
			challenge.HomeOSTransferRecipientBinding = &binding
		}
		if options.homeOSTransferAgeBindingSignature != "" {
			challenge.HomeOSTransferRecipientBindingSignature = options.homeOSTransferAgeBindingSignature
		}
		if options.tamperChallenge != nil {
			challenge = options.tamperChallenge(challenge)
		}
		state.challenge = challenge
		encoded, err := json.Marshal(challenge)
		if err != nil {
			t.Fatal(err)
		}
		if options.mutateChallenge != nil {
			encoded = options.mutateChallenge(encoded)
		}
		w.Header().Set("Content-Type", "application/json")
		if !options.omitChallengeNoStore {
			w.Header().Set("Cache-Control", "private, no-store")
		}
		_, _ = w.Write(encoded)
	})
	mux.HandleFunc("POST /api/v1/minecraft/runner/{runnerID}/pairing/redeem", func(w http.ResponseWriter, r *http.Request) {
		state.redeemCalls.Add(1)
		if options.redeemStatus != 0 {
			w.WriteHeader(options.redeemStatus)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, MaxPairingResponseBytes+1))
		if err != nil || len(body) == 0 || len(body) > MaxPairingResponseBytes {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		var redeem redeemRequest
		if err := json.Unmarshal(body, &redeem); err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		publicKeyBytes, err := base64.RawURLEncoding.Strict().DecodeString(redeem.PublicKey)
		if err != nil || len(publicKeyBytes) != ed25519.PublicKeySize || redeem.PairingCode != state.code || redeem.RunnerID != r.PathValue("runnerID") {
			http.Error(w, "invalid request", http.StatusForbidden)
			return
		}
		publicKey := ed25519.PublicKey(publicKeyBytes)
		if verifySignedTestRequest(r, body, publicKey, state.now) != nil || redeem.AgeBinding != state.challengeBody.AgeBinding ||
			redeem.AgeBindingSignature != state.challengeBody.AgeBindingSignature ||
			minecraftremote.VerifyAgeRecipientProof(state.challenge, redeem.AgeBinding, redeem.Proof, publicKey, state.now) != nil {
			http.Error(w, "invalid proof", http.StatusForbidden)
			return
		}
		pairedAt := state.now.UTC()
		response := runnerResponse{RunnerID: redeem.RunnerID, State: "active", SigningKeyID: redeem.AgeBinding.SigningKeyID,
			AgeBinding: redeem.AgeBinding, PairedAt: pairedAt, UpdatedAt: pairedAt}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(response)
	})
	return httptest.NewTLSServer(mux), state
}

func verifySignedTestRequest(r *http.Request, body []byte, publicKey ed25519.PublicKey, now time.Time) error {
	if len(r.Header.Values("X-HomeOS-Request-ID")) != 1 || len(r.Header.Values("X-HomeOS-Timestamp")) != 1 || len(r.Header.Values("X-HomeOS-Runner-Signature")) != 1 {
		return errors.New("headers invalid")
	}
	timestamp, err := strconv.ParseInt(r.Header.Get("X-HomeOS-Timestamp"), 10, 64)
	if err != nil {
		return err
	}
	request := minecraftremote.Request{Method: r.Method, EscapedPath: r.URL.EscapedPath(), RawQuery: r.URL.RawQuery,
		QueryPresent: r.URL.ForceQuery || r.URL.RawQuery != "", Timestamp: timestamp, RequestID: r.Header.Get("X-HomeOS-Request-ID"), Body: body}
	return minecraftremote.VerifyRequest(request, minecraftremote.Signature(r.Header.Get("X-HomeOS-Runner-Signature")), publicKey, now)
}

func tlsRoots(t *testing.T, server *httptest.Server) *x509.CertPool {
	t.Helper()
	if len(server.TLS.Certificates) == 0 || len(server.TLS.Certificates[0].Certificate) == 0 {
		t.Fatal("test TLS server has no certificate")
	}
	certificate, err := x509.ParseCertificate(server.TLS.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(certificate)
	return roots
}

func testPairingCode() string {
	return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x5a}, 32))
}

func requireRoot(t *testing.T) {
	t.Helper()
	if unix.Geteuid() != 0 {
		t.Skip("secure runner identity state requires root ownership")
	}
}

func TestPairResponseLimitsDoNotDependOnContentLength(t *testing.T) {
	requireRoot(t)
	now := time.Now().UTC().Truncate(time.Second)
	code := testPairingCode()
	server, _ := newEnrollmentServer(t, code, now, enrollmentServerOptions{mutateChallenge: func([]byte) []byte {
		return bytes.Repeat([]byte("{"), MaxPairingResponseBytes+1)
	}})
	defer server.Close()
	_, err := Pair(context.Background(), Options{Origin: server.URL, RunnerID: "runner-test", StateDir: newSecureStatePath(t), TrustedRoots: tlsRoots(t, server), Now: func() time.Time { return now }}, []byte(code))
	if !errors.Is(err, ErrEnrollmentFailed) {
		t.Fatalf("oversized body result = %v", err)
	}
}

func newSecureStatePath(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "runner-state")
}
