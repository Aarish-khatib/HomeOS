//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"homeos/internal/minecraft/runnerclient"
)

func TestParseEnrollmentArgs(t *testing.T) {
	options, err := parseEnrollmentArgs([]string{"enroll", "--origin", "https://homeos.example", "--runner-id", "runner-east"})
	if err != nil {
		t.Fatalf("valid enrollment arguments rejected: %v", err)
	}
	want := runnerclient.Options{Origin: "https://homeos.example", RunnerID: "runner-east", StateDir: defaultStateDirectory}
	if !reflect.DeepEqual(options, want) {
		t.Fatalf("parsed options = %#v, want %#v", options, want)
	}
	options, err = parseEnrollmentArgs([]string{"enroll", "--state-dir", "/var/lib/homeos-minecraft-runner", "--runner-id", "runner-east", "--origin", "https://homeos.example"})
	if err != nil || !reflect.DeepEqual(options, want) {
		t.Fatalf("explicit state directory options = %#v err=%v", options, err)
	}
}

func TestParseEnrollmentArgsRejectsSecretFlagsAndMalformedOptions(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"run"},
		{"enroll", "--origin", "https://homeos.example"},
		{"enroll", "--runner-id", "runner-east"},
		{"enroll", "--origin", "https://homeos.example", "--runner-id"},
		{"enroll", "--origin", "https://homeos.example", "--runner-id", "runner-east", "--runner-id", "runner-west"},
		{"enroll", "--origin", "https://homeos.example", "--runner-id", "runner-east", "--pairing-code", "secret"},
	} {
		if _, err := parseEnrollmentArgs(args); err == nil {
			t.Fatalf("malformed or secret-bearing arguments accepted: %#v", args)
		}
	}
}

func TestParseRunnerArgs(t *testing.T) {
	stateDir, err := parseRunnerArgs([]string{"run"})
	if err != nil || stateDir != defaultStateDirectory {
		t.Fatalf("default runner state directory=%q err=%v", stateDir, err)
	}
	stateDir, err = parseRunnerArgs([]string{"run", "--state-dir", "/var/lib/homeos-minecraft-runner"})
	if err != nil || stateDir != defaultStateDirectory {
		t.Fatalf("explicit runner state directory=%q err=%v", stateDir, err)
	}
	for _, args := range [][]string{
		{}, {"enroll"}, {"run", "--state-dir"}, {"run", "--state-dir", ""},
		{"run", "--state-dir", "/var/lib/runner", "--origin", "https://homeos.example"},
		{"run", "--state-dir", "--profile-id"},
	} {
		if _, err := parseRunnerArgs(args); err == nil {
			t.Fatalf("malformed runner arguments accepted: %#v", args)
		}
	}
}

func TestParseReceiveTransferArgs(t *testing.T) {
	options, err := parseReceiveTransferArgs([]string{"receive-transfer", "--transfer-id", strings.Repeat("a", 32),
		"--state-dir", "/var/lib/homeos-minecraft-runner"})
	if err != nil || options.transferID != strings.Repeat("a", 32) || options.stateDir != defaultStateDirectory {
		t.Fatalf("valid transfer arguments = %#v err=%v", options, err)
	}
	options, err = parseReceiveTransferArgs([]string{"receive-transfer", "--state-dir", "/tmp/runner-state",
		"--transfer-id", strings.Repeat("f", 32)})
	if err != nil || options.stateDir != "/tmp/runner-state" {
		t.Fatalf("reordered transfer arguments = %#v err=%v", options, err)
	}
}

func TestParseReceiveTransferArgsRejectsMalformedOptions(t *testing.T) {
	for _, args := range [][]string{
		{}, {"receive-transfer"},
		{"receive-transfer", "--transfer-id", strings.Repeat("a", 32)},
		{"receive-transfer", "--state-dir", "/tmp/state"},
		{"receive-transfer", "--transfer-id", strings.Repeat("A", 32), "--state-dir", "/tmp/state"},
		{"receive-transfer", "--transfer-id", strings.Repeat("a", 31), "--state-dir", "/tmp/state"},
		{"receive-transfer", "--transfer-id", strings.Repeat("a", 32), "--state-dir", "relative"},
		{"receive-transfer", "--transfer-id", strings.Repeat("a", 32), "--state-dir", "/tmp/../state"},
		{"receive-transfer", "--transfer-id", strings.Repeat("a", 32), "--state-dir", "/tmp/state", "--state-dir", "/tmp/other"},
		{"receive-transfer", "--transfer-id", strings.Repeat("a", 32), "--transfer-id", strings.Repeat("b", 32), "--state-dir", "/tmp/state"},
		{"receive-transfer", "--transfer-id", strings.Repeat("a", 32), "--state-dir", "/tmp/state", "--origin", "https://homeos.example"},
		{"receive-transfer", "--transfer-id", strings.Repeat("a", 32), "--state-dir"},
	} {
		if _, err := parseReceiveTransferArgs(args); err == nil {
			t.Errorf("malformed transfer arguments accepted: %#v", args)
		}
	}
}

func TestParseValidateTransferArgs(t *testing.T) {
	const transferID = "0123456789abcdef0123456789abcdef"
	options, err := parseValidateTransferArgs([]string{"validate-transfer", "--transfer-id", transferID,
		"--state-dir", "/var/lib/homeos-minecraft-runner"})
	if err != nil || options.transferID != transferID || options.stateDir != defaultStateDirectory {
		t.Fatalf("valid validation arguments = %#v err=%v", options, err)
	}
	for _, args := range [][]string{
		{}, {"validate-transfer"}, {"validate-transfer", "--transfer-id", transferID},
		{"validate-transfer", "--transfer-id", strings.Repeat("a", 31), "--state-dir", "/tmp/state"},
		{"validate-transfer", "--transfer-id", strings.Repeat("A", 32), "--state-dir", "/tmp/state"},
		{"validate-transfer", "--transfer-id", transferID, "--state-dir", "relative"},
		{"validate-transfer", "--transfer-id", transferID, "--state-dir", "/tmp/../state"},
		{"validate-transfer", "--transfer-id", transferID, "--state-dir", "/tmp/state", "--origin", "https://example.test"},
	} {
		if _, err := parseValidateTransferArgs(args); err == nil {
			t.Errorf("malformed validation arguments accepted: %#v", args)
		}
	}
}

func TestParseStageTargetCandidateArgs(t *testing.T) {
	const transferID = "0123456789abcdef0123456789abcdef"
	options, err := parseStageTargetCandidateArgs([]string{"stage-target-candidate", "--transfer-id", transferID,
		"--state-dir", "/var/lib/homeos-minecraft-runner"})
	if err != nil || options.transferID != transferID || options.stateDir != defaultStateDirectory {
		t.Fatalf("valid target candidate arguments = %#v err=%v", options, err)
	}
	for _, args := range [][]string{
		{}, {"stage-target-candidate"}, {"stage-target-candidate", "--transfer-id", transferID},
		{"stage-target-candidate", "--transfer-id", strings.Repeat("A", 32), "--state-dir", "/tmp/state"},
		{"stage-target-candidate", "--transfer-id", transferID, "--state-dir", "relative"},
		{"stage-target-candidate", "--transfer-id", transferID, "--state-dir", "/tmp/state", "--socket", "/tmp/other.sock"},
		{"validate-transfer", "--transfer-id", transferID, "--state-dir", "/tmp/state"},
	} {
		if _, err := parseStageTargetCandidateArgs(args); err == nil {
			t.Errorf("malformed target candidate arguments accepted: %#v", args)
		}
	}
}

type stubTransferStageClient struct {
	result     runnerclient.MinecraftTransferDownloadResult
	reused     bool
	stageErr   error
	stageCalls int
	closeCalls int
	stateDir   string
	transferID string
}

func (client *stubTransferStageClient) StageMinecraftTransfer(_ context.Context, stateDir, transferID string) (runnerclient.MinecraftTransferDownloadResult, bool, error) {
	client.stageCalls++
	client.stateDir = stateDir
	client.transferID = transferID
	return client.result, client.reused, client.stageErr
}

func (client *stubTransferStageClient) Close() { client.closeCalls++ }

func TestReceiveTransferRejectsPendingIdentityBeforeCreatingControlClient(t *testing.T) {
	clientCreations := 0
	stage := &stubTransferStageClient{}
	var output bytes.Buffer
	err := runReceiveTransferWithDependencies(receiveTransferOptions{
		transferID: strings.Repeat("a", 32), stateDir: "/tmp/runner-state",
	}, &output, func(string) (runnerclient.Identity, error) {
		return runnerclient.Identity{Status: "pending"}, nil
	}, func(runnerclient.Identity) (transferStageClient, error) {
		clientCreations++
		return stage, nil
	})
	if !errors.Is(err, runnerclient.ErrStateUnavailable) {
		t.Fatalf("pending identity error = %v", err)
	}
	if clientCreations != 0 || stage.stageCalls != 0 || stage.closeCalls != 0 || output.Len() != 0 {
		t.Fatalf("pending identity crossed the control boundary: created=%d staged=%d closed=%d output=%q",
			clientCreations, stage.stageCalls, stage.closeCalls, output.String())
	}
}

func TestReceiveTransferRejectsUnsafeStatePathsBeforeCreatingControlClient(t *testing.T) {
	base := t.TempDir()
	wrongMode := filepath.Join(base, "wrong-mode")
	if err := os.Mkdir(wrongMode, 0755); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(base, "state-link")
	if err := os.Symlink(wrongMode, linkPath); err != nil {
		t.Fatal(err)
	}
	for _, stateDir := range []string{
		filepath.Join(base, "missing"), wrongMode, linkPath,
	} {
		t.Run(filepath.Base(stateDir), func(t *testing.T) {
			clientCreations := 0
			var output bytes.Buffer
			err := runReceiveTransferWithDependencies(receiveTransferOptions{
				transferID: strings.Repeat("c", 32), stateDir: stateDir,
			}, &output, runnerclient.Load, func(runnerclient.Identity) (transferStageClient, error) {
				clientCreations++
				return &stubTransferStageClient{}, nil
			})
			if !errors.Is(err, runnerclient.ErrStateUnavailable) || clientCreations != 0 || output.Len() != 0 {
				t.Fatalf("unsafe state path=%q err=%v clients=%d output=%q", stateDir, err, clientCreations, output.String())
			}
		})
	}
}

func TestReceiveTransferPrintsOnlySanitizedAcknowledgement(t *testing.T) {
	const transferID = "0123456789abcdef0123456789abcdef"
	client := &stubTransferStageClient{
		result: runnerclient.MinecraftTransferDownloadResult{TransferID: transferID, CiphertextBytes: 4096},
		reused: true,
	}
	var output bytes.Buffer
	err := runReceiveTransferWithDependencies(receiveTransferOptions{transferID: transferID, stateDir: "/tmp/runner-state"},
		&output, func(string) (runnerclient.Identity, error) {
			return runnerclient.Identity{Status: "paired"}, nil
		}, func(runnerclient.Identity) (transferStageClient, error) { return client, nil })
	if err != nil {
		t.Fatalf("successful transfer returned error: %v", err)
	}
	want := fmt.Sprintf("{\"transferId\":%q,\"state\":\"acknowledged\",\"ciphertextBytes\":4096,\"reused\":true}\n", transferID)
	if output.String() != want {
		t.Fatalf("transfer output = %q, want %q", output.String(), want)
	}
	if client.stageCalls != 1 || client.closeCalls != 1 || client.stateDir != "/tmp/runner-state" || client.transferID != transferID {
		t.Fatalf("stage invocation/cleanup mismatch: %#v", client)
	}
	for _, forbidden := range []string{"age1", "AGE-SECRET-KEY-", "identity.json", "/tmp/runner-state", "archive.tar"} {
		if strings.Contains(output.String(), forbidden) {
			t.Errorf("transfer output leaked %q", forbidden)
		}
	}
}

func TestReceiveTransferErrorsAreSanitizedAndKeepNoOutput(t *testing.T) {
	client := &stubTransferStageClient{stageErr: errors.New("secret-response-body /private/path")}
	var output bytes.Buffer
	err := runReceiveTransferWithDependencies(receiveTransferOptions{
		transferID: strings.Repeat("b", 32), stateDir: "/tmp/state",
	}, &output, func(string) (runnerclient.Identity, error) {
		return runnerclient.Identity{Status: "paired"}, nil
	}, func(runnerclient.Identity) (transferStageClient, error) { return client, nil })
	if !errors.Is(err, runnerclient.ErrControlUnavailable) || output.Len() != 0 || client.closeCalls != 1 {
		t.Fatalf("transfer failure err=%v output=%q closeCalls=%d", err, output.String(), client.closeCalls)
	}
	message := userFacingError(err)
	if strings.Contains(message, "secret-response-body") || strings.Contains(message, "/private/path") {
		t.Fatalf("user-facing error leaked control response data: %q", message)
	}
}
