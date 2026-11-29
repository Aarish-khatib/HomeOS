//go:build linux

package hostrpc

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	minecraftremote "homeos/internal/minecraft/remote"
)

func TestMinecraftTransferManifestSigningRequestIsStrict(t *testing.T) {
	now := time.Now().UTC()
	transfer, _, privateKey := newTransferManifestFixture(t)
	defer clear(privateKey)
	encoded, err := json.Marshal(transfer)
	if err != nil {
		t.Fatal(err)
	}
	base := Request{Version: ProtocolVersion, RequestID: "transfer-sign-0001", IssuedAt: now,
		Operation: SignMinecraftTransferManifest, MinecraftTransferManifest: encoded}
	if err := base.Validate(now); err != nil {
		t.Fatalf("valid transfer signing request rejected: %v", err)
	}
	tests := map[string]func(*Request){
		"missing manifest": func(r *Request) { r.MinecraftTransferManifest = nil },
		"unknown manifest field": func(r *Request) {
			r.MinecraftTransferManifest = []byte(strings.TrimSuffix(string(encoded), "}") + `,"unexpected":true}`)
		},
		"duplicate manifest field": func(r *Request) {
			r.MinecraftTransferManifest = []byte(strings.Replace(string(encoded), `"profileId":"paper-main"`, `"profileId":"paper-main","profileId":"paper-main"`, 1))
		},
		"trailing manifest data": func(r *Request) {
			r.MinecraftTransferManifest = append(append([]byte(nil), encoded...), []byte(` {}`)...)
		},
		"oversized manifest": func(r *Request) { r.MinecraftTransferManifest = make([]byte, 4097) },
		"invalid transfer fields": func(r *Request) {
			invalid := transfer
			invalid.DestinationID = "local"
			r.MinecraftTransferManifest, _ = json.Marshal(invalid)
		},
		"unrelated profile field": func(r *Request) { r.MinecraftProfileID = "paper-main" },
		"unrelated app manifest":  func(r *Request) { r.Manifest = json.RawMessage(`{}`) },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			request := base
			mutate(&request)
			if err := request.Validate(now); err == nil {
				t.Fatal("invalid request was accepted")
			}
		})
	}
	wrongOperation := base
	wrongOperation.Operation = ValidateRuntime
	if err := wrongOperation.Validate(now); err == nil {
		t.Fatal("another operation accepted a transfer manifest field")
	}
	duplicateEnvelope := []byte(strings.Replace(
		`{"version":1,"requestId":"transfer-sign-0001","issuedAt":"`+now.Format(time.RFC3339Nano)+`","operation":"minecraft-sign-transfer-manifest","minecraftTransferManifest":{}}`,
		`"version":1`, `"version":1,"version":1`, 1))
	if _, err := DecodeRequest(duplicateEnvelope); err == nil {
		t.Fatal("duplicate top-level request key was accepted")
	}
}

func TestMinecraftTransferSigningPinUnavailableWithoutLoadedKeyPair(t *testing.T) {
	response := (Server{}).readMinecraftTransferSigningPin(Response{Version: ProtocolVersion, RequestID: "test-pin-unavailable"})
	if response.OK || response.ErrorCode != "minecraft_transfer_signing_unavailable" || response.Message == "" ||
		response.MinecraftTransferSigningKeyID != "" || response.MinecraftTransferSigningPublicKey != "" {
		t.Fatalf("missing transfer signing pair did not fail closed: %#v", response)
	}
}

func TestMinecraftTransferSigningPinRejectsInvalidHomeOSAgeBinding(t *testing.T) {
	_, publicKey, privateKey := newTransferManifestFixture(t)
	defer clear(privateKey)
	server := Server{MinecraftTransferSigner: transferManifestSignerFixture{privateKey: privateKey}, MinecraftTransferSigningPublicKey: publicKey,
		MinecraftTransferAgeBinding: &minecraftremote.AgeRecipientBinding{EntityID: "homeos"}, MinecraftTransferAgeBindingSignature: "bad"}
	response := server.readMinecraftTransferSigningPin(Response{Version: ProtocolVersion, RequestID: "test-invalid-age-binding"})
	if response.OK || response.ErrorCode != "minecraft_transfer_signing_unavailable" || response.MinecraftTransferSigningPublicKey != "" ||
		response.MinecraftTransferAgeBinding != nil || response.MinecraftTransferAgeBindingSignature != "" {
		t.Fatalf("invalid HomeOS age binding was exposed: %#v", response)
	}
}

func TestMinecraftTransferManifestSignerReturnsOnlyVerifiedSignatures(t *testing.T) {
	transfer, publicKey, privateKey := newTransferManifestFixture(t)
	defer clear(privateKey)
	requestBytes, err := json.Marshal(transfer)
	if err != nil {
		t.Fatal(err)
	}
	request := Request{RequestID: "transfer-sign-0002", MinecraftTransferManifest: requestBytes}
	response := Response{Version: ProtocolVersion, RequestID: request.RequestID}
	server := Server{MinecraftTransferSigningPublicKey: publicKey,
		MinecraftTransferSigner: transferManifestSignerFixture{privateKey: privateKey}}
	got := server.signMinecraftTransferManifest(context.Background(), response, request)
	if !got.OK || got.ErrorCode != "" || got.Message != "" || len(got.Output) != 0 || got.MinecraftTransferManifestSignature == "" {
		t.Fatalf("valid signature response = %#v", got)
	}
	if err := minecraftremote.VerifyTransferManifest(transfer, got.MinecraftTransferManifestSignature, publicKey, transfer); err != nil {
		t.Fatalf("returned signature failed independent verification: %v", err)
	}

	badSigner := Server{MinecraftTransferSigningPublicKey: publicKey, MinecraftTransferSigner: transferManifestSignerFixture{signature: "bad"}}
	bad := badSigner.signMinecraftTransferManifest(context.Background(), response, request)
	if bad.OK || bad.ErrorCode != "minecraft_transfer_signing_failed" || bad.MinecraftTransferManifestSignature != "" || len(bad.Output) != 0 || strings.Contains(bad.Message, "key") {
		t.Fatalf("unverified signature was returned or leaked details: %#v", bad)
	}

	unavailable := Server{}.signMinecraftTransferManifest(context.Background(), response, request)
	if unavailable.OK || unavailable.ErrorCode != "minecraft_transfer_signing_unavailable" || unavailable.MinecraftTransferManifestSignature != "" {
		t.Fatalf("missing signer did not fail closed: %#v", unavailable)
	}

	malformed := request
	malformed.MinecraftTransferManifest = []byte(`{"version":1,"version":1}`)
	invalid := server.signMinecraftTransferManifest(context.Background(), response, malformed)
	if invalid.OK || invalid.ErrorCode != "invalid_request" || invalid.MinecraftTransferManifestSignature != "" {
		t.Fatalf("malformed manifest did not fail closed: %#v", invalid)
	}
}

func TestMinecraftTransferSignatureClientOverUnixSocket(t *testing.T) {
	if os.Getenv("HOMEOS_TRANSFER_SIGN_TEST_SOCKET") != "" {
		runMinecraftTransferSigningClientChild(t)
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("Unix-socket peer credential integration test requires root")
	}
	const clientUID = uint32(65534)
	transfer, publicKey, privateKey := newTransferManifestFixture(t)
	defer clear(privateKey)
	agePair, err := minecraftremote.GenerateAgeKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	defer agePair.Clear()
	ageBinding, err := minecraftremote.NewAgeRecipientBinding("homeos", agePair.KeyID(), agePair.Recipient(), publicKey)
	if err != nil {
		t.Fatal(err)
	}
	ageBindingSignature, err := minecraftremote.SignAgeRecipientBinding(ageBinding, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	directory, err := os.MkdirTemp("/tmp", "homeos-transfer-signing-rpc-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(directory, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	socketPath := filepath.Join(directory, "host.sock")
	server := Server{SocketPath: socketPath, AllowedUID: clientUID, Runtime: &socketIntegrationRuntime{},
		MinecraftTransferSigner: transferManifestSignerFixture{privateKey: privateKey}, MinecraftTransferSigningPublicKey: publicKey,
		MinecraftTransferAgeBinding: &ageBinding, MinecraftTransferAgeBindingSignature: ageBindingSignature}
	serverContext, cancelServer := context.WithCancel(context.Background())
	defer cancelServer()
	serveResult := make(chan error, 1)
	go func() { serveResult <- server.Serve(serverContext) }()
	waitForUnixSocket(t, socketPath)
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	childPath := filepath.Join(directory, "hostrpc-transfer-child.test")
	contents, err := os.ReadFile(executable)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(childPath, contents, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(childPath, 0o755); err != nil {
		t.Fatal(err)
	}
	manifestBytes, err := json.Marshal(transfer)
	if err != nil {
		t.Fatal(err)
	}
	ageBindingBytes, err := json.Marshal(ageBinding)
	if err != nil {
		t.Fatal(err)
	}
	childContext, cancelChild := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelChild()
	command := exec.CommandContext(childContext, childPath, "-test.run=^TestMinecraftTransferSignatureClientOverUnixSocket$")
	command.Env = append(os.Environ(),
		"HOMEOS_TRANSFER_SIGN_TEST_SOCKET="+socketPath,
		"HOMEOS_TRANSFER_SIGN_TEST_MANIFEST="+base64.RawURLEncoding.EncodeToString(manifestBytes),
		"HOMEOS_TRANSFER_SIGN_TEST_PUBLIC="+base64.RawURLEncoding.EncodeToString(publicKey),
		"HOMEOS_TRANSFER_SIGN_TEST_AGE_BINDING="+base64.RawURLEncoding.EncodeToString(ageBindingBytes),
		"HOMEOS_TRANSFER_SIGN_TEST_AGE_BINDING_SIGNATURE="+ageBindingSignature,
	)
	command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: clientUID, Gid: 0, Groups: []uint32{0}}}
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("non-root typed signing client failed: %v\n%s", err, output)
	}
	cancelServer()
	if err := <-serveResult; err != nil {
		t.Fatalf("host RPC server shutdown failed: %v", err)
	}
}

func runMinecraftTransferSigningClientChild(t *testing.T) {
	t.Helper()
	rawManifest, err := base64.RawURLEncoding.Strict().DecodeString(os.Getenv("HOMEOS_TRANSFER_SIGN_TEST_MANIFEST"))
	if err != nil {
		t.Fatal("transfer manifest fixture is invalid")
	}
	var transfer minecraftremote.TransferManifest
	if err := json.Unmarshal(rawManifest, &transfer); err != nil {
		t.Fatal("transfer manifest fixture could not be decoded")
	}
	publicKey, err := base64.RawURLEncoding.Strict().DecodeString(os.Getenv("HOMEOS_TRANSFER_SIGN_TEST_PUBLIC"))
	if err != nil {
		t.Fatal("transfer signing public key fixture is invalid")
	}
	client := Client{SocketPath: os.Getenv("HOMEOS_TRANSFER_SIGN_TEST_SOCKET")}
	trustedKey := ed25519.PublicKey(publicKey)
	keyID, pinnedKey, err := client.CallMinecraftTransferSigningPin(context.Background(), "transfer-pin-client-child")
	if err != nil || keyID != minecraftremote.Ed25519KeyID(trustedKey) || !bytes.Equal(pinnedKey, trustedKey) {
		t.Fatalf("typed transfer pin client returned keyID=%q key=%x err=%v", keyID, pinnedKey, err)
	}
	clear(pinnedKey)
	signature, err := client.CallMinecraftTransferManifestSignature(context.Background(), transfer, trustedKey, "transfer-sign-client-child")
	if err != nil || signature == "" {
		t.Fatalf("typed transfer signing client returned signature=%q err=%v", signature, err)
	}
	replayedSignature, err := client.CallMinecraftTransferManifestSignature(context.Background(), transfer, trustedKey, "transfer-sign-client-child")
	if err != nil || replayedSignature != signature {
		t.Fatalf("exact signing-request retry changed its result: first=%q retry=%q err=%v", signature, replayedSignature, err)
	}
}

type transferManifestSignerFixture struct {
	privateKey ed25519.PrivateKey
	signature  string
}

func (f transferManifestSignerFixture) SignMinecraftTransferManifest(_ context.Context, transfer minecraftremote.TransferManifest) (string, error) {
	if f.signature != "" {
		return f.signature, nil
	}
	return minecraftremote.SignTransferManifest(transfer, f.privateKey)
}

func newTransferManifestFixture(t *testing.T) (minecraftremote.TransferManifest, ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	agePair, err := minecraftremote.GenerateAgeKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	manifestID, err := minecraftremote.NewTransferManifestID()
	if err != nil {
		clear(privateKey)
		t.Fatal(err)
	}
	jobID, err := minecraftremote.NewStartPermitID()
	if err != nil {
		clear(privateKey)
		t.Fatal(err)
	}
	backupID, err := minecraftremote.NewStartPermitID()
	if err != nil {
		clear(privateKey)
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("verified transfer fixture"))
	transfer := minecraftremote.TransferManifest{
		Version: minecraftremote.TransferManifestVersion, ManifestID: manifestID, OwnerID: "owner-test", ProfileID: "paper-main",
		SourceID: "local", DestinationID: "oracle-runner-1", Direction: "local-to-remote", Epoch: 1,
		HearthsideBuild: "1.0.0", SoftwareFamily: "paper", GameVersion: "1.21.11", SoftwareVersion: "1.21.11",
		JavaMajor: 25, LaunchKind: "jar", Entrypoint: "server.jar", EntrypointSHA256: strings.Repeat("a", 64),
		JobID: jobID, BackupID: backupID, ArchiveBytes: uint64(len([]byte("verified transfer fixture"))), ArchiveSHA256: hex.EncodeToString(digest[:]),
		RecipientKeyID: agePair.KeyID(), Recipient: agePair.Recipient(),
		TransferSigningKeyID: minecraftremote.Ed25519KeyID(publicKey), CreatedAtUnix: time.Now().Unix(),
	}
	if err := minecraftremote.ValidateTransferManifest(transfer); err != nil {
		clear(privateKey)
		t.Fatalf("invalid transfer fixture: %v", err)
	}
	return transfer, publicKey, privateKey
}
