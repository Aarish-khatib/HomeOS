//go:build linux

package runnerclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"homeos/internal/manifest"
	minecraftremote "homeos/internal/minecraft/remote"
)

func TestStageMinecraftTransferCandidateValidatesThenStreamsInactiveCandidate(t *testing.T) {
	fixture, stateDir, archive := prepareAcknowledgedImportTransfer(t, true)
	socketPath, received := startTargetImportTestSocket(t, archive, nil)
	result, err := stageMinecraftTransferCandidate(context.Background(), stateDir, fixture.transferID, socketPath)
	if err != nil {
		t.Fatalf("stageMinecraftTransferCandidate() error = %v", err)
	}
	socketResult := <-received
	if socketResult.err != nil {
		t.Fatalf("target test socket failed: %v", socketResult.err)
	}
	header := socketResult.header
	wantDigest := sha256.Sum256(mustJSON(t, fixture.manifest))
	if header.Version != targetImportRecoveryVersion || header.Operation != "stage-candidate" || header.Binding.OwnerID != fixture.manifest.OwnerID ||
		header.Binding.ProfileID != fixture.manifest.ProfileID || header.Binding.TargetID != fixture.manifest.DestinationID ||
		header.Binding.PlacementJobID != fixture.manifest.JobID || header.Binding.PlacementEpoch != fixture.manifest.Epoch ||
		header.Binding.TransferID != fixture.transferID || header.Binding.ManifestDigest != hex.EncodeToString(wantDigest[:]) ||
		header.Binding.SourceBackupID != fixture.manifest.BackupID || header.Binding.SourceBackupSHA256 != fixture.manifest.ArchiveSHA256 ||
		header.Binding.SourceBackupBytes != uint64(len(archive)) || header.Binding.SoftwareFamily != fixture.manifest.SoftwareFamily ||
		header.Binding.GameVersion != fixture.manifest.GameVersion || header.Binding.SoftwareVersion != fixture.manifest.SoftwareVersion ||
		header.Binding.JavaMajor != fixture.manifest.JavaMajor || header.Binding.LaunchKind != fixture.manifest.LaunchKind ||
		header.Binding.Entrypoint != fixture.manifest.Entrypoint || header.Binding.EntrypointSHA256 != fixture.manifest.EntrypointSHA256 {
		t.Fatalf("target import binding mismatch: %#v", header)
	}
	wantCandidateID, err := targetCandidateID(header.Binding)
	if err != nil || result.TransferID != fixture.transferID || result.CandidateID != wantCandidateID ||
		result.State != "installing" || result.PlacementAdvanced || result.TargetReceiptTrusted || len(result.TargetAttestation) == 0 {
		t.Fatalf("staging result = %#v, candidate=%q, err=%v", result, wantCandidateID, err)
	}
	transferDir := filepath.Join(stateDir, transferStageDirectoryName, fixture.transferID)
	entries, err := os.ReadDir(transferDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.Name() != transferStageCiphertext && entry.Name() != transferStageRecordName && entry.Name() != transferStageTransferLock {
			t.Fatalf("target staging created unexpected runner transfer file %q", entry.Name())
		}
		contents, readErr := os.ReadFile(filepath.Join(transferDir, entry.Name()))
		if readErr == nil && bytes.Contains(contents, archive) {
			t.Fatalf("plaintext archive was persisted in runner state as %q", entry.Name())
		}
	}
	if !bytes.Equal(socketResult.archive, archive) {
		t.Fatal("Hearthside did not receive the exact validated archive")
	}
	store, err := OpenMinecraftTransferStageStore(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	stage, err := store.Begin(context.Background(), fixture.transferID)
	if err != nil {
		t.Fatal(err)
	}
	record, ciphertext, err := stage.LoadReady(fixture.transferID)
	if ciphertext != nil {
		_ = ciphertext.Close()
	}
	_ = stage.Close()
	_ = store.Close()
	if err != nil || record.State != "acknowledged" {
		t.Fatalf("candidate staging consumed or changed encrypted transfer: record=%#v err=%v", record, err)
	}
}

func TestStageAndPrepareMinecraftTransferCandidateUsesV4AndRequiresExactReadyReceipt(t *testing.T) {
	t.Run("accepts exact v4 ready evidence", func(t *testing.T) {
		fixture, stateDir, archive := prepareAcknowledgedImportTransfer(t, true)
		socketPath, received := startTargetImportTestSocketVersion(t, archive, targetImportReadyVersion, targetImportReadyVersion, nil)
		result, err := stageMinecraftTransferCandidateWithProtocol(context.Background(), stateDir, fixture.transferID,
			socketPath, targetImportReadyVersion)
		if err != nil {
			t.Fatalf("ready target preparation failed: %v", err)
		}
		socketResult := <-received
		if socketResult.err != nil || socketResult.header.Version != targetImportReadyVersion ||
			!bytes.HasPrefix(socketResult.endFrame, targetImportReadyEndFramePrefix) {
			t.Fatalf("v4 socket exchange=%#v", socketResult)
		}
		envelope, err := minecraftremote.ParseMinecraftTargetStageReceiptEnvelope(result.TargetAttestation)
		if err != nil || envelope.Receipt.Version != minecraftremote.MinecraftTargetStageReceiptVersion ||
			envelope.Receipt.CandidateState != "ready" || envelope.Receipt.TargetProfileID != result.CandidateID ||
			envelope.Receipt.RuntimeContractSHA256 == "" || envelope.Receipt.MemoryMiB < 1024 || result.State != "ready" {
			t.Fatalf("ready stage result=%#v receipt=%#v err=%v", result, envelope.Receipt, err)
		}
	})

	for _, test := range []struct {
		name            string
		responseVersion int
		mutate          func(*targetImportReceipt)
	}{
		{name: "wrong response protocol version", responseVersion: targetImportRecoveryVersion},
		{name: "installing receipt version", mutate: func(receipt *targetImportReceipt) {
			receipt.Version, receipt.CandidateState = minecraftremote.MinecraftTargetStageReceiptRuntimeVersion, "installing"
		}},
		{name: "installing state", mutate: func(receipt *targetImportReceipt) { receipt.CandidateState = "installing" }},
		{name: "wrong candidate profile ID", mutate: func(receipt *targetImportReceipt) { receipt.TargetProfileID = "target-999999999999999999999999" }},
		{name: "wrong runtime digest", mutate: func(receipt *targetImportReceipt) { receipt.RuntimeContractSHA256 = strings.Repeat("0", 64) }},
		{name: "memory below minimum", mutate: func(receipt *targetImportReceipt) { receipt.MemoryMiB = 1023 }},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture, stateDir, archive := prepareAcknowledgedImportTransfer(t, true)
			socketPath, _ := startTargetImportTestSocketVersion(t, archive, targetImportReadyVersion,
				test.responseVersion, test.mutate)
			if _, err := stageMinecraftTransferCandidateWithProtocol(context.Background(), stateDir, fixture.transferID,
				socketPath, targetImportReadyVersion); !errors.Is(err, ErrControlUnavailable) {
				t.Fatalf("invalid v4 target receipt accepted: %v", err)
			}
		})
	}
}

func TestStageMinecraftTransferCandidateRejectsInvalidArchiveBeforeSocketContact(t *testing.T) {
	fixture, stateDir, _ := prepareAcknowledgedImportTransfer(t, false)
	root, err := os.MkdirTemp("/tmp", "himp-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(root)
	parent := filepath.Join(root, "runner-control")
	if err := os.Mkdir(parent, 0750); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(parent, "target-import.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := os.Chmod(path, 0660); err != nil {
		t.Fatal(err)
	}
	if err := listener.SetDeadline(time.Now().Add(150 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, err := stageMinecraftTransferCandidate(context.Background(), stateDir, fixture.transferID, path); err == nil {
		t.Fatal("invalid archive was accepted")
	}
	if connection, err := listener.AcceptUnix(); err == nil {
		_ = connection.Close()
		t.Fatal("invalid archive contacted the target import socket")
	} else if timeout, ok := err.(net.Error); !ok || !timeout.Timeout() {
		t.Fatalf("checking for target socket contact failed unexpectedly: %v", err)
	}
	transferDir := filepath.Join(stateDir, transferStageDirectoryName, fixture.transferID)
	entries, err := os.ReadDir(transferDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		contents, readErr := os.ReadFile(filepath.Join(transferDir, entry.Name()))
		if readErr == nil && bytes.Contains(contents, []byte("invalid archive")) {
			t.Fatalf("invalid archive plaintext was persisted in %q", entry.Name())
		}
	}
}

func TestStageMinecraftTransferCandidateRejectsMismatchedTargetReceiptAndRetainsCiphertext(t *testing.T) {
	fixture, stateDir, archive := prepareAcknowledgedImportTransfer(t, true)
	mutate := func(receipt *targetImportReceipt) { receipt.TransferID = "ffffffffffffffffffffffffffffffff" }
	socketPath, _ := startTargetImportTestSocket(t, archive, mutate)
	if _, err := stageMinecraftTransferCandidate(context.Background(), stateDir, fixture.transferID, socketPath); err == nil {
		t.Fatal("target receipt for another transfer was accepted")
	}
	transferDir := filepath.Join(stateDir, transferStageDirectoryName, fixture.transferID)
	if _, err := os.Stat(filepath.Join(transferDir, transferStageCiphertext)); err != nil {
		t.Fatalf("failed target receipt removed retryable ciphertext: %v", err)
	}
}

func TestCompleteMinecraftTargetStageReceiptRequiresExactHomeOSPlacementResponse(t *testing.T) {
	for _, test := range []struct {
		name               string
		badPhase           bool
		readyReceipt       bool
		wrongTargetProfile bool
		wantResult         bool
	}{
		{name: "accepted exact stage", wantResult: true},
		{name: "accepts v3 ready receipt and exact candidate binding", readyReceipt: true, wantResult: true},
		{name: "rejects placement with a different candidate ID", readyReceipt: true, wrongTargetProfile: true},
		{name: "rejects placement not target-staged", badPhase: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			now := time.Now().UTC().Truncate(time.Second)
			var runnerPublic ed25519.PublicKey
			var envelope minecraftremote.MinecraftTargetStageReceiptEnvelope
			var completionResponse minecraftTargetStageCompletionResponse
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body := readControlTestBody(t, r)
				if r.Method != http.MethodPost || r.URL.Path != "/api/v1/minecraft/runner/runner-test/transfers/"+strings.Repeat("a", 32)+"/stage-receipt" ||
					r.Header.Get("Content-Type") != "application/json" || verifySignedTestRequest(r, body, runnerPublic, now) != nil ||
					!bytes.Equal(body, mustJSON(t, envelope)) {
					http.Error(w, "invalid signed receipt request", http.StatusBadRequest)
					return
				}
				completionResponse.Job.RequestID = r.Header.Get("X-HomeOS-Request-ID")
				responseBody, err := json.Marshal(completionResponse)
				if err != nil {
					http.Error(w, "response encoding failed", http.StatusInternalServerError)
					return
				}
				w.Header().Set("Cache-Control", "private, no-store")
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				w.Header().Set("X-Content-Type-Options", "nosniff")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(responseBody)
			}))
			defer server.Close()
			runnerPublic, runnerPrivate, identity := controlTestIdentity(t, server.URL)
			defer clear(runnerPrivate)
			targetPublic, targetPrivate, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(targetPrivate)
			transferID := strings.Repeat("a", 32)
			receipt := minecraftremote.MinecraftTargetStageReceipt{Version: minecraftremote.MinecraftTargetStageReceiptLegacyVersion, Purpose: minecraftremote.MinecraftTargetStagePurpose,
				KeyID: minecraftremote.Ed25519KeyID(targetPublic), OwnerID: "owner-test", ProfileID: "home-main", TargetID: identity.RunnerID,
				PlacementJobID: strings.Repeat("b", 32), PlacementEpoch: 3, TransferID: transferID, ManifestID: transferID,
				ManifestDigest: strings.Repeat("c", 64), SourceBackupID: strings.Repeat("d", 32),
				SourceBackupSHA256: strings.Repeat("e", 64), SourceBackupBytes: 4096, CandidateID: "target-" + strings.Repeat("1", 24),
				CandidateTreeSHA256: strings.Repeat("f", 64), CandidateState: "installing", IssuedAtUnix: now.Unix()}
			if test.readyReceipt {
				receipt.Version = minecraftremote.MinecraftTargetStageReceiptVersion
				receipt.SoftwareFamily, receipt.GameVersion, receipt.SoftwareVersion = "paper", "1.21.4", "paper-build-1"
				receipt.JavaMajor, receipt.LaunchKind, receipt.Entrypoint = 25, "jar", "server.jar"
				receipt.EntrypointSHA256 = strings.Repeat("1", 64)
				receipt.CandidateState = "ready"
				receipt.TargetProfileID, receipt.MemoryMiB = receipt.CandidateID, 2048
				receipt.RuntimeContractSHA256, err = minecraftremote.MinecraftRuntimeContractSHA256(receipt.SoftwareFamily,
					receipt.GameVersion, receipt.SoftwareVersion, receipt.JavaMajor, receipt.LaunchKind, receipt.Entrypoint,
					receipt.EntrypointSHA256)
				if err != nil {
					t.Fatal(err)
				}
			}
			canonical, err := minecraftremote.CanonicalMinecraftTargetStageReceipt(receipt)
			if err != nil {
				t.Fatalf("canonical target receipt: %v", err)
			}
			envelope = minecraftremote.MinecraftTargetStageReceiptEnvelope{Receipt: receipt,
				Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(targetPrivate, canonical))}
			placement := minecraftremote.Placement{OwnerID: receipt.OwnerID, ProfileID: receipt.ProfileID,
				ActiveLocation: minecraftremote.LocationLocal, TargetID: receipt.TargetID, RuntimeState: minecraftremote.RuntimeStopped,
				Phase: minecraftremote.PhaseTargetStaged, Epoch: receipt.PlacementEpoch, Revision: 4,
				BackupID: receipt.SourceBackupID, BackupSHA256: receipt.SourceBackupSHA256, BackupBytes: receipt.SourceBackupBytes,
				JobKind: minecraftremote.JobOffload, JobID: receipt.PlacementJobID}
			if test.readyReceipt {
				placement.TargetProfileID = receipt.TargetProfileID
				if test.wrongTargetProfile {
					placement.TargetProfileID = "target-222222222222222222222222"
				}
			}
			if test.badPhase {
				placement.Phase = minecraftremote.PhaseStagingTarget
			}
			digest, err := minecraftremote.MinecraftTargetStageReceiptDigestHex(receipt)
			if err != nil {
				t.Fatal(err)
			}
			job := minecraftTargetStageCompletionJob{JobID: strings.Repeat("9", 32), ProfileID: receipt.ProfileID,
				RequestID: strings.Repeat("8", 32), Action: string(minecraftremote.ActionTargetStaged), State: "active",
				PlacementJobID: receipt.PlacementJobID, PlacementJobKind: minecraftremote.JobOffload,
				PriorWorkloadEpoch: receipt.PlacementEpoch, WorkloadEpoch: receipt.PlacementEpoch,
				ResultingRevision: placement.Revision, Placement: placement, ReceiptDigest: digest, CreatedAt: now, UpdatedAt: now}
			completionResponse = minecraftTargetStageCompletionResponse{TransferID: transferID, CandidateID: receipt.CandidateID,
				Placement: placement, Job: job, Replayed: new(bool)}
			client := newTestControlClient(t, identity, runnerPrivate, server, now)
			defer client.Close()
			requestBody := mustJSON(t, envelope)
			parsed, err := minecraftremote.ParseMinecraftTargetStageReceiptEnvelope(requestBody)
			if err != nil {
				t.Fatal(err)
			}
			err = client.completeMinecraftTargetStageReceipt(context.Background(), transferID, requestBody, parsed)
			if test.wantResult && err != nil {
				t.Fatalf("complete receipt error: %v", err)
			}
			if !test.wantResult && !errors.Is(err, ErrControlUnavailable) {
				t.Fatalf("unsafe placement response accepted: %v", err)
			}
		})
	}
}

func TestTargetCandidateIDMatchesHearthsideCanonicalJSON(t *testing.T) {
	binding := targetImportBinding{
		OwnerID: "owner-stable-123", ProfileID: "fabric-default", TargetID: "oracle-free-a",
		PlacementJobID: strings.Repeat("a", 32), PlacementEpoch: 2, TransferID: strings.Repeat("b", 32),
		ManifestDigest: strings.Repeat("c", 64), SourceBackupID: strings.Repeat("d", 32),
		SourceBackupSHA256: strings.Repeat("e", 64), SourceBackupBytes: 4096,
		SoftwareFamily: "paper", GameVersion: "1.21.4", SoftwareVersion: "paper-build-1",
		JavaMajor: 21, LaunchKind: "jar", Entrypoint: "server.jar",
		EntrypointSHA256: "57349f9ed7930c46c6bf04a29301d339eee298707b34af42168e8f7be0ee1808",
	}
	candidateID, err := targetCandidateID(binding)
	if err != nil || candidateID != "target-d293bb31f85a3cec0932527e" {
		t.Fatalf("cross-language target candidate ID = %q err=%v", candidateID, err)
	}
}

func prepareAcknowledgedImportTransfer(t *testing.T, validArchive bool) (*transferDownloadFixture, string, []byte) {
	t.Helper()
	fixture := newTransferDownloadFixture(t)
	archive := []byte("invalid archive")
	if validArchive {
		archive = writeValidHearthsideArchive(t, fixture.manifest.ProfileID, fixture.manifest.SoftwareFamily, fixture.manifest.GameVersion)
	}
	archiveDigest := sha256.Sum256(archive)
	fixture.manifest.ArchiveBytes = uint64(len(archive))
	fixture.manifest.ArchiveSHA256 = hex.EncodeToString(archiveDigest[:])
	fixture.signature = mustSignTransferManifest(t, fixture.manifest, fixture.transferPrivate)
	var encrypted bytes.Buffer
	if _, _, err := minecraftremote.EncryptArchive(&encrypted, bytes.NewReader(archive), fixture.manifest.Recipient,
		minecraftremote.MaxTransferArchiveBytes); err != nil {
		t.Fatalf("EncryptArchive() error = %v", err)
	}
	ciphertextDigest := sha256.Sum256(encrypted.Bytes())
	result := MinecraftTransferDownloadResult{TransferID: fixture.transferID, Manifest: fixture.manifest, Signature: fixture.signature,
		CiphertextBytes: uint64(encrypted.Len()), CiphertextSHA256: hex.EncodeToString(ciphertextDigest[:]),
		ChunkCount: (uint64(encrypted.Len()) + minecraftremote.TransferChunkSize - 1) / minecraftremote.TransferChunkSize}
	store, stateDir := newTransferStageTestStore(t)
	stage, err := store.Begin(context.Background(), fixture.transferID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stage.File.Write(encrypted.Bytes()); err != nil {
		t.Fatal(err)
	}
	record, err := stage.Publish(result, time.Now().UTC().Truncate(time.Second))
	if err != nil {
		t.Fatalf("Publish() error = %v", err)
	}
	if err := stage.MarkAcknowledged(record, time.Now().UTC().Truncate(time.Second)); err != nil {
		t.Fatalf("MarkAcknowledged() error = %v", err)
	}
	if err := stage.Close(); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	writePairedTransferIdentity(t, stateDir, fixture)
	return fixture, stateDir, archive
}

type targetImportSocketResult struct {
	header   targetImportHeader
	archive  []byte
	endFrame []byte
	err      error
}

func startTargetImportTestSocket(t *testing.T, archive []byte, mutateReceipt func(*targetImportReceipt)) (string, chan targetImportSocketResult) {
	return startTargetImportTestSocketVersion(t, archive, targetImportRecoveryVersion, targetImportRecoveryVersion, mutateReceipt)
}

func startTargetImportTestSocketVersion(t *testing.T, archive []byte, protocolVersion, responseVersion int,
	mutateReceipt func(*targetImportReceipt)) (string, chan targetImportSocketResult) {
	t.Helper()
	root, err := os.MkdirTemp("/tmp", "himp-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	parent := filepath.Join(root, "runner-control")
	if err := os.Mkdir(parent, 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(parent, 0750); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(parent, "target-import.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0660); err != nil {
		_ = listener.Close()
		t.Fatal(err)
	}
	resultChannel := make(chan targetImportSocketResult, 1)
	go func() {
		defer listener.Close()
		connection, acceptErr := listener.AcceptUnix()
		if acceptErr != nil {
			resultChannel <- targetImportSocketResult{err: acceptErr}
			return
		}
		defer connection.Close()
		var lengthBytes [4]byte
		if _, acceptErr = io.ReadFull(connection, lengthBytes[:]); acceptErr != nil {
			resultChannel <- targetImportSocketResult{err: acceptErr}
			return
		}
		headerLength := binary.BigEndian.Uint32(lengthBytes[:])
		if headerLength == 0 || headerLength > targetImportMaxHeaderBytes {
			resultChannel <- targetImportSocketResult{err: io.ErrShortBuffer}
			return
		}
		headerBytes := make([]byte, headerLength)
		if _, acceptErr = io.ReadFull(connection, headerBytes); acceptErr != nil || manifest.ValidateJSON(headerBytes) != nil {
			resultChannel <- targetImportSocketResult{err: errors.New("invalid header")}
			return
		}
		var header targetImportHeader
		decoder := json.NewDecoder(bytes.NewReader(headerBytes))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&header) != nil {
			resultChannel <- targetImportSocketResult{err: errors.New("invalid header fields")}
			return
		}
		if header.Version != protocolVersion {
			resultChannel <- targetImportSocketResult{err: errors.New("unexpected target import protocol version")}
			return
		}
		body := make([]byte, int(header.Binding.SourceBackupBytes))
		if _, acceptErr = io.ReadFull(connection, body); acceptErr != nil {
			resultChannel <- targetImportSocketResult{err: acceptErr}
			return
		}
		endFramePrefix := targetImportRecoveryEndFramePrefix
		if header.Version == targetImportReadyVersion {
			endFramePrefix = targetImportReadyEndFramePrefix
		}
		endFrame := make([]byte, len(endFramePrefix)+sha256.Size)
		if _, acceptErr = io.ReadFull(connection, endFrame); acceptErr != nil {
			resultChannel <- targetImportSocketResult{err: acceptErr}
			return
		}
		archiveDigest := sha256.Sum256(body)
		wantEndFrame := append(append([]byte(nil), endFramePrefix...), archiveDigest[:]...)
		if !bytes.Equal(endFrame, wantEndFrame) {
			resultChannel <- targetImportSocketResult{err: errors.New("invalid end frame")}
			return
		}
		trailing, readErr := io.ReadAll(connection)
		if readErr != nil || len(trailing) != 0 {
			resultChannel <- targetImportSocketResult{err: errors.New("client did not half-close")}
			return
		}
		candidateID, idErr := targetCandidateID(header.Binding)
		if idErr != nil {
			resultChannel <- targetImportSocketResult{err: idErr}
			return
		}
		receiptVersion, candidateState := minecraftremote.MinecraftTargetStageReceiptRuntimeVersion, "installing"
		if header.Version == targetImportReadyVersion {
			receiptVersion, candidateState = minecraftremote.MinecraftTargetStageReceiptVersion, "ready"
		}
		receipt := targetImportReceipt{Version: receiptVersion, Purpose: minecraftremote.MinecraftTargetStagePurpose, KeyID: strings.Repeat("a", 64),
			OwnerID: header.Binding.OwnerID, ProfileID: header.Binding.ProfileID, TargetID: header.Binding.TargetID,
			PlacementJobID: header.Binding.PlacementJobID, PlacementEpoch: header.Binding.PlacementEpoch,
			TransferID: header.Binding.TransferID, ManifestID: header.Binding.TransferID,
			ManifestDigest: header.Binding.ManifestDigest, SourceBackupID: header.Binding.SourceBackupID,
			SourceBackupSHA256: header.Binding.SourceBackupSHA256, SourceBackupBytes: header.Binding.SourceBackupBytes,
			SoftwareFamily: header.Binding.SoftwareFamily, GameVersion: header.Binding.GameVersion,
			SoftwareVersion: header.Binding.SoftwareVersion, JavaMajor: header.Binding.JavaMajor,
			LaunchKind: header.Binding.LaunchKind, Entrypoint: header.Binding.Entrypoint,
			EntrypointSHA256: header.Binding.EntrypointSHA256,
			CandidateID:      candidateID, CandidateTreeSHA256: strings.Repeat("b", 64), CandidateState: candidateState,
			MinecraftServiceActive: false, IssuedAtUnix: time.Now().Unix()}
		if header.Version == targetImportReadyVersion {
			receipt.TargetProfileID = candidateID
			receipt.MemoryMiB = 2048
			receipt.RuntimeContractSHA256, _ = minecraftremote.MinecraftRuntimeContractSHA256(
				header.Binding.SoftwareFamily, header.Binding.GameVersion, header.Binding.SoftwareVersion,
				header.Binding.JavaMajor, header.Binding.LaunchKind, header.Binding.Entrypoint, header.Binding.EntrypointSHA256)
		}
		if mutateReceipt != nil {
			mutateReceipt(&receipt)
		}
		receiptJSON := mustJSON(t, targetImportSignedReceipt{Receipt: receipt, Signature: base64.RawURLEncoding.EncodeToString(make([]byte, 64))})
		if responseVersion == 0 {
			responseVersion = protocolVersion
		}
		response, marshalErr := json.Marshal(targetImportResponse{Version: responseVersion, RequestID: header.RequestID, OK: true,
			Receipt: receiptJSON})
		if marshalErr != nil {
			resultChannel <- targetImportSocketResult{err: marshalErr}
			return
		}
		var responseLength [4]byte
		binary.BigEndian.PutUint32(responseLength[:], uint32(len(response)))
		if _, marshalErr = connection.Write(responseLength[:]); marshalErr == nil {
			_, marshalErr = connection.Write(response)
		}
		resultChannel <- targetImportSocketResult{header: header, archive: body, endFrame: endFrame, err: marshalErr}
	}()
	return path, resultChannel
}

func mustJSON(t *testing.T, value any) []byte {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}
