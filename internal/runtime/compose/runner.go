package compose

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"

	"homeos/internal/appegress"
	"homeos/internal/manifest"
)

const MaxCommandOutputBytes = 1 << 20

type Executor interface {
	Run(context.Context, string, string, ...string) ([]byte, error)
}

type ExecRunner struct{}

func (ExecRunner) Run(ctx context.Context, binary, directory string, args ...string) ([]byte, error) {
	command := exec.CommandContext(ctx, binary, args...)
	command.Dir = directory
	output := &limitedBuffer{limit: MaxCommandOutputBytes}
	command.Stdout = output
	command.Stderr = output
	err := command.Run()
	if output.overflow {
		return nil, errors.New("Compose command output exceeded the configured limit")
	}
	if err != nil {
		return output.Bytes(), fmt.Errorf("Compose command failed: %w", err)
	}
	return output.Bytes(), nil
}

type Runner struct {
	Binary      string
	ProjectRoot string
	Policy      Policy
	Executor    Executor
	Egress      EgressController
}

type EgressController interface {
	Ensure(context.Context, string, appegress.Grants) (appegress.AppAssignment, error)
}

type EgressAssignmentInspector interface {
	Inspect(context.Context, string) (appegress.AppAssignment, error)
}

func (r Runner) ValidateRuntime(ctx context.Context) error {
	if !filepath.IsAbs(r.Binary) || filepath.Clean(r.Binary) != r.Binary {
		return errors.New("Docker binary path must be absolute and normalized")
	}
	executor := r.Executor
	if executor == nil {
		executor = ExecRunner{}
	}
	if _, err := executor.Run(ctx, r.Binary, "/", "compose", "version"); err != nil {
		return fmt.Errorf("Docker Compose is unavailable: %w", err)
	}
	if _, err := executor.Run(ctx, r.Binary, "/", "info", "--format", "{{.ServerVersion}}"); err != nil {
		return fmt.Errorf("Docker Engine is unavailable: %w", err)
	}
	return nil
}

func (r Runner) Up(ctx context.Context, appManifest manifest.Manifest) ([]byte, error) {
	return r.run(ctx, appManifest, "up")
}

func (r Runner) Install(ctx context.Context, appManifest manifest.Manifest) ([]byte, error) {
	return r.Up(ctx, appManifest)
}

func (r Runner) Start(ctx context.Context, appManifest manifest.Manifest) ([]byte, error) {
	return r.run(ctx, appManifest, "start")
}

func (r Runner) Stop(ctx context.Context, appManifest manifest.Manifest) ([]byte, error) {
	return r.run(ctx, appManifest, "stop")
}

func (r Runner) Restart(ctx context.Context, appManifest manifest.Manifest) ([]byte, error) {
	return r.run(ctx, appManifest, "restart")
}

// ApplySecretChange recreates only services that declared the changed name.
// Removing a secret stops those services before deleting the backing file.
func (r Runner) ApplySecretChange(ctx context.Context, appManifest manifest.Manifest, name string, remove, restart bool) error {
	services := make([]string, 0)
	for _, service := range appManifest.Services {
		for _, declared := range service.Secrets {
			if declared == name {
				services = append(services, service.Name)
				break
			}
		}
	}
	if len(services) == 0 {
		return errors.New("secret is not declared by this app")
	}
	if !restart {
		return nil
	}
	if !filepath.IsAbs(r.Binary) || filepath.Clean(r.Binary) != r.Binary {
		return errors.New("Docker binary path is invalid")
	}
	if r.Executor == nil {
		r.Executor = ExecRunner{}
	}
	policy, err := r.policyFor(ctx, appManifest)
	if err != nil {
		return err
	}
	projectDir := filepath.Join(r.ProjectRoot, appManifest.AppID)
	args, err := ComposeArgs(appManifest.AppID, projectDir, map[bool]string{true: "stop", false: "up"}[remove])
	if err != nil {
		return err
	}
	if remove {
		policy.AllowMissingSecrets = true
		if _, err := WriteProjectWithPolicy(r.ProjectRoot, appManifest, policy); err != nil {
			return err
		}
		args = append(args, services...)
		_, err = r.Executor.Run(ctx, r.Binary, projectDir, args...)
		if err != nil {
			return errors.New("services using the removed secret could not be stopped")
		}
		return nil
	}
	if _, err := WriteProjectWithPolicy(r.ProjectRoot, appManifest, policy); err != nil {
		return err
	}
	args = []string{"compose", "--project-name", appManifest.AppID, "--project-directory", projectDir,
		"--file", filepath.Join(projectDir, "compose.json"), "up", "--detach", "--force-recreate", "--no-deps"}
	args = append(args, services...)
	if _, err := r.Executor.Run(ctx, r.Binary, projectDir, args...); err != nil {
		return errors.New("services using the updated secret could not be restarted")
	}
	return nil
}

func (r Runner) Remove(ctx context.Context, appManifest manifest.Manifest) ([]byte, error) {
	return r.run(ctx, appManifest, "down")
}

// RemoveAndRelease is used only by an explicit uninstall. Failed-install and
// install-plan rollback paths must call Remove so the stable assignments stay
// reserved for a retry.
func (r Runner) RemoveAndRelease(ctx context.Context, appManifest manifest.Manifest) ([]byte, error) {
	if r.Egress == nil {
		return nil, errors.New("app egress release is unavailable")
	}
	if err := appManifest.Validate(); err != nil {
		return nil, fmt.Errorf("app manifest is invalid: %w", err)
	}
	inspector, ok := r.Egress.(EgressAssignmentInspector)
	if !ok {
		return nil, errors.New("app egress assignment inspection is unavailable")
	}
	releaser, ok := r.Egress.(interface {
		Release(context.Context, string) error
	})
	if !ok {
		return nil, errors.New("app egress release is unavailable")
	}
	grants := grantsForManifest(appManifest)
	assignment, err := inspector.Inspect(ctx, appManifest.AppID)
	if err != nil {
		return nil, errors.New("app network assignment could not be inspected")
	}
	policy, err := policyFromAssignment(r.Policy, appManifest.AppID, grants, assignment, true)
	if err != nil {
		return nil, err
	}
	output, err := r.runWithPolicy(ctx, appManifest, "down", policy)
	if err != nil {
		return nil, err
	}
	if err := removeAndVerifyManagedNetworks(ctx, r.Executor, r.Binary, appManifest.AppID, policy.NetworkAssignments); err != nil {
		return nil, err
	}
	if err := releaser.Release(ctx, appManifest.AppID); err != nil {
		return nil, errors.New("app network reservations could not be released")
	}
	return output, nil
}

func (r Runner) Status(ctx context.Context, appManifest manifest.Manifest) ([]byte, error) {
	return r.run(ctx, appManifest, "ps")
}

func (r Runner) Stats(ctx context.Context, appManifest manifest.Manifest) ([]byte, error) {
	return r.run(ctx, appManifest, "stats")
}

func (r Runner) Logs(ctx context.Context, appManifest manifest.Manifest) ([]byte, error) {
	return r.run(ctx, appManifest, "logs")
}

// Validate writes an isolated Compose project and asks Docker Compose to validate its generated configuration.
func (r Runner) Validate(ctx context.Context, appManifest manifest.Manifest) error {
	if !filepath.IsAbs(r.Binary) || filepath.Clean(r.Binary) != r.Binary {
		return errors.New("Docker binary path must be absolute and normalized")
	}
	if r.Executor == nil {
		r.Executor = ExecRunner{}
	}
	policy, err := r.policyFor(ctx, appManifest)
	if err != nil {
		return err
	}
	projectDir, err := WriteProjectWithPolicy(r.ProjectRoot, appManifest, policy)
	if err != nil {
		return err
	}
	args, err := ComposeArgs(appManifest.AppID, projectDir, "config")
	if err != nil {
		return err
	}
	if _, err := r.Executor.Run(ctx, r.Binary, projectDir, args...); err != nil {
		return fmt.Errorf("validate generated Compose project: %w", err)
	}
	return nil
}

func (r Runner) run(ctx context.Context, appManifest manifest.Manifest, operation string) ([]byte, error) {
	if !filepath.IsAbs(r.Binary) || filepath.Clean(r.Binary) != r.Binary {
		return nil, errors.New("Docker binary path must be absolute and normalized")
	}
	if r.Executor == nil {
		r.Executor = ExecRunner{}
	}
	policy, err := r.policyFor(ctx, appManifest)
	if err != nil {
		return nil, err
	}
	return r.runWithPolicy(ctx, appManifest, operation, policy)
}

func (r Runner) runWithPolicy(ctx context.Context, appManifest manifest.Manifest, operation string, policy Policy) ([]byte, error) {
	if !filepath.IsAbs(r.Binary) || filepath.Clean(r.Binary) != r.Binary {
		return nil, errors.New("Docker binary path must be absolute and normalized")
	}
	if r.Executor == nil {
		r.Executor = ExecRunner{}
	}
	switch operation {
	case "down", "stop", "ps", "stats", "logs":
		policy.AllowMissingSecrets = true
	}
	projectDir, err := WriteProjectWithPolicy(r.ProjectRoot, appManifest, policy)
	if err != nil {
		return nil, err
	}
	configArgs, err := ComposeArgs(appManifest.AppID, projectDir, "config")
	if err != nil {
		return nil, err
	}
	if _, err := r.Executor.Run(ctx, r.Binary, projectDir, configArgs...); err != nil {
		return nil, fmt.Errorf("validate generated Compose project: %w", err)
	}
	args, err := ComposeArgs(appManifest.AppID, projectDir, operation)
	if err != nil {
		return nil, err
	}
	output, err := r.Executor.Run(ctx, r.Binary, projectDir, args...)
	if err != nil {
		return nil, err
	}
	return []byte(strings.TrimSpace(string(output))), nil
}

func (r Runner) policyFor(ctx context.Context, appManifest manifest.Manifest) (Policy, error) {
	policy := r.Policy
	if err := appManifest.Validate(); err != nil {
		return Policy{}, fmt.Errorf("app manifest is invalid: %w", err)
	}
	if r.Egress == nil {
		if policy.RequireNetworkAssignments {
			return Policy{}, errors.New("app egress policy service is required")
		}
		return policy, nil
	}
	grants := grantsForManifest(appManifest)
	assignment, err := r.Egress.Ensure(ctx, appManifest.AppID, grants)
	if err != nil {
		return Policy{}, errors.New("app network grants could not be secured")
	}
	if assignment.AppID != appManifest.AppID || assignment.Grants != grants {
		return Policy{}, errors.New("app egress policy returned a mismatched assignment")
	}
	policy.RequireNetworkAssignments = true
	policy.NetworkAssignments = make(map[string]NetworkAssignment, len(assignment.Assignments))
	for _, network := range assignment.Assignments {
		if network.Name != "app" && network.Name != "lan" && network.Name != "internet" {
			return Policy{}, errors.New("app egress policy returned an unknown network")
		}
		if _, exists := policy.NetworkAssignments[network.Name]; exists {
			return Policy{}, errors.New("app egress policy returned duplicate network assignments")
		}
		policy.NetworkAssignments[network.Name] = NetworkAssignment{IPv4: network.IPv4, IPv6: network.IPv6, Imported: network.Imported}
	}
	return policy, nil
}

func grantsForManifest(appManifest manifest.Manifest) appegress.Grants {
	var grants appegress.Grants
	for _, service := range appManifest.Services {
		for _, network := range service.Networks {
			switch network {
			case "lan":
				grants.LAN = true
			case "internet":
				grants.Internet = true
			}
		}
	}
	return grants
}

func policyFromAssignment(base Policy, appID string, grants appegress.Grants, assignment appegress.AppAssignment, requireExactNetworkSet bool) (Policy, error) {
	if assignment.AppID != appID || assignment.Grants != grants {
		return Policy{}, errors.New("app egress policy returned a mismatched assignment")
	}
	policy := base
	policy.RequireNetworkAssignments = true
	policy.NetworkAssignments = make(map[string]NetworkAssignment, len(assignment.Assignments))
	expected := map[string]bool{"app": true}
	if grants.LAN {
		expected["lan"] = true
	}
	if grants.Internet {
		expected["internet"] = true
	}
	for _, network := range assignment.Assignments {
		if !expected[network.Name] {
			return Policy{}, errors.New("app egress policy returned an unknown network")
		}
		if _, exists := policy.NetworkAssignments[network.Name]; exists {
			return Policy{}, errors.New("app egress policy returned duplicate network assignments")
		}
		policy.NetworkAssignments[network.Name] = NetworkAssignment{IPv4: network.IPv4, IPv6: network.IPv6, Imported: network.Imported}
	}
	if requireExactNetworkSet {
		if len(policy.NetworkAssignments) != len(expected) {
			return Policy{}, errors.New("app egress policy returned an incomplete network assignment")
		}
		for role := range expected {
			if _, ok := policy.NetworkAssignments[role]; !ok {
				return Policy{}, errors.New("app egress policy returned an incomplete network assignment")
			}
		}
	}
	return policy, nil
}

type limitedBuffer struct {
	bytes.Buffer
	limit    int
	overflow bool
}

func (b *limitedBuffer) Write(data []byte) (int, error) {
	remaining := b.limit - b.Len()
	if remaining <= 0 {
		b.overflow = true
		return len(data), nil
	}
	if len(data) > remaining {
		b.overflow = true
		_, _ = b.Buffer.Write(data[:remaining])
		return len(data), nil
	}
	return b.Buffer.Write(data)
}

func ComposeArgs(appID, projectDir, operation string) ([]string, error) {
	if err := validateAppID(appID); err != nil {
		return nil, err
	}
	if !filepath.IsAbs(projectDir) || filepath.Clean(projectDir) != projectDir {
		return nil, errors.New("project directory must be absolute and normalized")
	}
	allowed := map[string]bool{"up": true, "down": true, "start": true, "stop": true, "restart": true, "ps": true, "stats": true, "logs": true, "config": true}
	if !allowed[operation] {
		return nil, fmt.Errorf("unsupported Compose operation %q", operation)
	}
	args := []string{"compose", "--project-name", appID, "--project-directory", projectDir, "--file", filepath.Join(projectDir, "compose.json"), operation}
	switch operation {
	case "up":
		args = append(args, "--detach", "--remove-orphans")
	case "down":
		args = append(args, "--timeout", "30")
	case "ps":
		args = append(args, "--all", "--format", "json")
	case "stats":
		args = append(args, "--no-stream", "--format", "json")
	case "logs":
		args = append(args, "--no-color", "--tail", "200")
	case "config":
		args = append(args, "--quiet")
	}
	return args, nil
}
