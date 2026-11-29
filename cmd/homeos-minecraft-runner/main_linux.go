package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"homeos/internal/minecraft/runnerclient"
	"homeos/internal/minecraft/runnergate"
	"homeos/internal/minecraft/runnernode"
	"homeos/internal/minecraft/runnertrust"
)

const defaultStateDirectory = "/var/lib/homeos-minecraft-runner"

var receiveTransferIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, userFacingError(err))
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return runnerclient.ErrInvalidEnrollment
	}
	switch args[0] {
	case "enroll":
		options, err := parseEnrollmentArgs(args)
		if err != nil {
			return runnerclient.ErrInvalidEnrollment
		}
		if os.Geteuid() != 0 {
			return runnerclient.ErrStateUnavailable
		}
		pairingCode, err := readPairingCodeFromTerminal()
		if err != nil {
			return runnerclient.ErrInvalidEnrollment
		}
		identity, err := runnerclient.Pair(context.Background(), options, pairingCode)
		if err != nil {
			return err
		}
		defer identity.Clear()
		placementPublicKey := identity.PlacementSigningPublicKey()
		if len(placementPublicKey) != 0 {
			if err := runnertrust.Install(runnertrust.DefaultPinPath, identity.RunnerID,
				identity.PlacementSigningKeyID(), placementPublicKey); err != nil {
				clear(placementPublicKey)
				return runnerclient.ErrStateUnavailable
			}
		}
		clear(placementPublicKey)
		if err := runnerclient.GrantStateToServiceGroup(options.StateDir); err != nil {
			return runnerclient.ErrStateUnavailable
		}
		fmt.Fprintf(os.Stdout, "Runner %q enrolled with HomeOS at %q.\n", identity.RunnerID, identity.Origin)
		if identity.PlacementSigningKeyID() != "" {
			fmt.Fprintln(os.Stdout, "The HomeOS remote-stop public key was pinned in a separate root-owned trust file. Set HOMEOS_MINECRAFT_PROFILE_ID in /etc/homeos/homeos-minecraft-runner.env, then start homeos-minecraft-runner.service to enable status, preflight, and guarded remote-stop jobs.")
		} else {
			fmt.Fprintln(os.Stdout, "No HomeOS remote-stop signing key was configured during pairing, so status and preflight checks remain available while remote stop stays disabled.")
			fmt.Fprintln(os.Stdout, "Set HOMEOS_MINECRAFT_PROFILE_ID in /etc/homeos/homeos-minecraft-runner.env, then start homeos-minecraft-runner.service.")
		}
		return nil
	case "run":
		stateDir, err := parseRunnerArgs(args)
		if err != nil {
			return runnerclient.ErrInvalidEnrollment
		}
		if os.Geteuid() == 0 {
			return runnerclient.ErrStateUnavailable
		}
		return runRunnerService(stateDir)
	case "receive-transfer":
		options, err := parseReceiveTransferArgs(args)
		if err != nil {
			return runnerclient.ErrInvalidEnrollment
		}
		if os.Geteuid() == 0 {
			return runnerclient.ErrStateUnavailable
		}
		return runReceiveTransfer(options, os.Stdout)
	case "validate-transfer":
		options, err := parseValidateTransferArgs(args)
		if err != nil {
			return runnerclient.ErrInvalidEnrollment
		}
		if os.Geteuid() == 0 {
			return runnerclient.ErrStateUnavailable
		}
		result, err := runnerclient.ValidateMinecraftTransferArchive(options.stateDir, options.transferID)
		if err != nil {
			return err
		}
		if err := json.NewEncoder(os.Stdout).Encode(result); err != nil {
			return runnerclient.ErrControlUnavailable
		}
		return nil
	case "stage-target-candidate":
		options, err := parseStageTargetCandidateArgs(args)
		if err != nil {
			return runnerclient.ErrInvalidEnrollment
		}
		if os.Geteuid() == 0 {
			return runnerclient.ErrStateUnavailable
		}
		ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer cancel()
		result, err := runnerclient.StageAndConfirmMinecraftTransferCandidate(ctx, options.stateDir, options.transferID)
		if err != nil {
			return err
		}
		if err := json.NewEncoder(os.Stdout).Encode(result); err != nil {
			return runnerclient.ErrControlUnavailable
		}
		return nil
	default:
		return runnerclient.ErrInvalidEnrollment
	}
}

type receiveTransferOptions struct {
	transferID string
	stateDir   string
}

type receiveTransferOutput struct {
	TransferID      string `json:"transferId"`
	State           string `json:"state"`
	CiphertextBytes uint64 `json:"ciphertextBytes"`
	Reused          bool   `json:"reused"`
}

func parseReceiveTransferArgs(args []string) (receiveTransferOptions, error) {
	var options receiveTransferOptions
	if len(args) == 0 || args[0] != "receive-transfer" {
		return receiveTransferOptions{}, runnerclient.ErrInvalidEnrollment
	}
	seen := map[string]bool{}
	for index := 1; index < len(args); index++ {
		flag := args[index]
		if flag != "--transfer-id" && flag != "--state-dir" {
			return receiveTransferOptions{}, runnerclient.ErrInvalidEnrollment
		}
		if seen[flag] || index+1 >= len(args) || args[index+1] == "" || strings.HasPrefix(args[index+1], "--") {
			return receiveTransferOptions{}, runnerclient.ErrInvalidEnrollment
		}
		seen[flag] = true
		value := args[index+1]
		switch flag {
		case "--transfer-id":
			options.transferID = value
		case "--state-dir":
			options.stateDir = value
		}
		index++
	}
	if !seen["--transfer-id"] || !seen["--state-dir"] || !receiveTransferIDPattern.MatchString(options.transferID) ||
		!filepath.IsAbs(options.stateDir) || filepath.Clean(options.stateDir) != options.stateDir || options.stateDir == string(filepath.Separator) {
		return receiveTransferOptions{}, runnerclient.ErrInvalidEnrollment
	}
	return options, nil
}

func parseValidateTransferArgs(args []string) (receiveTransferOptions, error) {
	if len(args) != 5 || args[0] != "validate-transfer" || args[1] != "--transfer-id" ||
		args[2] == "" || args[3] != "--state-dir" || args[4] == "" {
		return receiveTransferOptions{}, runnerclient.ErrInvalidEnrollment
	}
	options := receiveTransferOptions{transferID: args[2], stateDir: args[4]}
	if !receiveTransferIDPattern.MatchString(options.transferID) || !filepath.IsAbs(options.stateDir) ||
		filepath.Clean(options.stateDir) != options.stateDir || options.stateDir == string(filepath.Separator) {
		return receiveTransferOptions{}, runnerclient.ErrInvalidEnrollment
	}
	return options, nil
}

func parseStageTargetCandidateArgs(args []string) (receiveTransferOptions, error) {
	if len(args) == 0 || args[0] != "stage-target-candidate" {
		return receiveTransferOptions{}, runnerclient.ErrInvalidEnrollment
	}
	options, err := parseReceiveTransferArgs(append([]string{"receive-transfer"}, args[1:]...))
	if err != nil {
		return receiveTransferOptions{}, runnerclient.ErrInvalidEnrollment
	}
	return options, nil
}

func runReceiveTransfer(options receiveTransferOptions, output io.Writer) error {
	return runReceiveTransferWithDependencies(options, output, runnerclient.Load, func(identity runnerclient.Identity) (transferStageClient, error) {
		return runnerclient.NewControlClient(identity, runnerclient.ControlOptions{})
	})
}

type transferStageClient interface {
	StageMinecraftTransfer(context.Context, string, string) (runnerclient.MinecraftTransferDownloadResult, bool, error)
	Close()
}

func runReceiveTransferWithDependencies(options receiveTransferOptions, output io.Writer,
	loadIdentity func(string) (runnerclient.Identity, error),
	newClient func(runnerclient.Identity) (transferStageClient, error)) error {
	if output == nil || !receiveTransferIDPattern.MatchString(options.transferID) ||
		!filepath.IsAbs(options.stateDir) || filepath.Clean(options.stateDir) != options.stateDir ||
		loadIdentity == nil || newClient == nil {
		return runnerclient.ErrInvalidEnrollment
	}
	identity, err := loadIdentity(options.stateDir)
	if err != nil || identity.Status != "paired" {
		identity.Clear()
		return runnerclient.ErrStateUnavailable
	}
	defer identity.Clear()
	control, err := newClient(identity)
	if err != nil {
		if control != nil {
			control.Close()
		}
		return runnerclient.ErrControlUnavailable
	}
	if control == nil {
		return runnerclient.ErrControlUnavailable
	}
	defer control.Close()
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	result, reused, err := control.StageMinecraftTransfer(ctx, options.stateDir, options.transferID)
	if err != nil || result.TransferID != options.transferID || result.CiphertextBytes == 0 {
		return runnerclient.ErrControlUnavailable
	}
	response := receiveTransferOutput{
		TransferID: options.transferID, State: "acknowledged",
		CiphertextBytes: result.CiphertextBytes, Reused: reused,
	}
	if err := json.NewEncoder(output).Encode(response); err != nil {
		return runnerclient.ErrControlUnavailable
	}
	return nil
}

func runRunnerService(stateDir string) error {
	identity, err := runnerclient.Load(stateDir)
	if err != nil || identity.Status != "paired" {
		identity.Clear()
		return runnerclient.ErrStateUnavailable
	}
	defer identity.Clear()
	control, err := runnerclient.NewControlClient(identity, runnerclient.ControlOptions{})
	if err != nil {
		return err
	}
	defer control.Close()
	collector, err := runnernode.NewCollector(os.Getenv("HOMEOS_MINECRAFT_PROFILE_ID"), nil)
	if err != nil {
		return runnernode.ErrInvalidCollectorConfiguration
	}
	placementPublicKey := identity.PlacementSigningPublicKey()
	if len(placementPublicKey) != 0 {
		defer clear(placementPublicKey)
		gate := runnergate.Client{SocketPath: runnergate.DefaultSocketPath, TargetID: identity.RunnerID}
		if err := collector.EnableRemoteStop(identity.RunnerID, identity.PlacementSigningKeyID(), placementPublicKey, gate); err != nil {
			return runnernode.ErrInvalidCollectorConfiguration
		}
	}
	service, err := runnerclient.NewService(control, collector, collector)
	if err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	return service.Run(ctx)
}

func parseRunnerArgs(args []string) (string, error) {
	if len(args) == 1 && args[0] == "run" {
		return defaultStateDirectory, nil
	}
	if len(args) != 3 || args[0] != "run" || args[1] != "--state-dir" || args[2] == "" || strings.HasPrefix(args[2], "--") {
		return "", runnerclient.ErrInvalidEnrollment
	}
	return args[2], nil
}

func parseEnrollmentArgs(args []string) (runnerclient.Options, error) {
	if len(args) == 0 || args[0] != "enroll" {
		return runnerclient.Options{}, runnerclient.ErrInvalidEnrollment
	}
	options := runnerclient.Options{StateDir: defaultStateDirectory}
	seen := map[string]bool{}
	for index := 1; index < len(args); index++ {
		flag := args[index]
		if flag != "--origin" && flag != "--runner-id" && flag != "--state-dir" {
			return runnerclient.Options{}, runnerclient.ErrInvalidEnrollment
		}
		if seen[flag] || index+1 >= len(args) || args[index+1] == "" || strings.HasPrefix(args[index+1], "--") {
			return runnerclient.Options{}, runnerclient.ErrInvalidEnrollment
		}
		seen[flag] = true
		value := args[index+1]
		switch flag {
		case "--origin":
			options.Origin = value
		case "--runner-id":
			options.RunnerID = value
		case "--state-dir":
			options.StateDir = value
		}
		index++
	}
	if !seen["--origin"] || !seen["--runner-id"] || options.Origin == "" || options.RunnerID == "" || options.StateDir == "" {
		return runnerclient.Options{}, runnerclient.ErrInvalidEnrollment
	}
	return options, nil
}

func readPairingCodeFromTerminal() ([]byte, error) {
	terminal, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, runnerclient.ErrInvalidEnrollment
	}
	defer terminal.Close()
	fd := int(terminal.Fd())
	original, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return nil, runnerclient.ErrInvalidEnrollment
	}
	noEcho := *original
	noEcho.Lflag &^= unix.ECHO
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, &noEcho); err != nil {
		return nil, runnerclient.ErrInvalidEnrollment
	}
	defer unix.IoctlSetTermios(fd, unix.TCSETS, original)
	fmt.Fprint(terminal, "Pairing code (input hidden): ")
	reader := bufio.NewReader(terminal)
	line := make([]byte, 0, 64)
	for len(line) <= 128 {
		value, readErr := reader.ReadByte()
		if readErr != nil {
			clear(line)
			return nil, runnerclient.ErrInvalidEnrollment
		}
		if value == '\n' {
			break
		}
		if value != '\r' {
			line = append(line, value)
		}
	}
	fmt.Fprintln(terminal)
	if len(line) != 43 {
		clear(line)
		return nil, runnerclient.ErrInvalidEnrollment
	}
	code := bytes.Clone(line)
	clear(line)
	return code, nil
}

func userFacingError(err error) string {
	switch {
	case errors.Is(err, runnerclient.ErrStateUnavailable):
		return "Secure runner identity storage or the unprivileged service account is unavailable."
	case errors.Is(err, runnerclient.ErrInvalidEnrollment):
		return "Enrollment settings or the hidden pairing-code input are invalid."
	case errors.Is(err, runnerclient.ErrControlUnavailable):
		return "The runner could not verify or complete the HomeOS request. Check the connection and retry."
	case errors.Is(err, runnernode.ErrInvalidCollectorConfiguration), errors.Is(err, runnernode.ErrDiagnosticUnavailable),
		errors.Is(err, runnernode.ErrUnsupportedDiagnosticJob):
		return "The configured Minecraft profile or its read-only status checks are unavailable."
	default:
		return "Runner setup or its diagnostic service failed. Check the HomeOS owner inventory and runner configuration before retrying."
	}
}
