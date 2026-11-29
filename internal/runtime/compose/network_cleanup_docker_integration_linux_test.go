//go:build linux

package compose

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"homeos/internal/appegress"
)

func TestDockerExplicitRemovalReleasesOnlyAfterNetworkCleanup(t *testing.T) {
	if os.Getenv("HOMEOS_EGRESS_DOCKER_REMOVE_INTEGRATION") != "1" {
		t.Skip("set HOMEOS_EGRESS_DOCKER_REMOVE_INTEGRATION=1 in a disposable Linux Docker environment")
	}
	if os.Geteuid() != 0 {
		t.Skip("Docker removal qualification requires root")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skipf("Docker CLI is unavailable: %v", err)
	}
	const image = "alpine@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f"
	if output, err := exec.Command("docker", "image", "inspect", image, "--format", "{{.Id}}").CombinedOutput(); err != nil {
		t.Skipf("pinned Alpine image is not cached: %v: %s", err, output)
	}

	randomID := make([]byte, 6)
	if _, err := rand.Read(randomID); err != nil {
		t.Fatal(err)
	}
	app := composeManifest(t)
	app.AppID = "removeqa" + hex.EncodeToString(randomID)
	app.Services[0].Image = image
	app.Services[0].Networks = []string{"app"}
	app.Services[0].Command = []string{"sh", "-c", "sleep 600"}
	if err := app.Validate(); err != nil {
		t.Fatalf("removal fixture manifest is invalid: %v", err)
	}
	projectRoot, err := os.MkdirTemp("/tmp", "homeos-remove-qualification-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(projectRoot, 0o700); err != nil {
		_ = os.RemoveAll(projectRoot)
		t.Fatal(err)
	}
	assignment := appegress.AppAssignment{AppID: app.AppID, Assignments: []appegress.NetworkAssignment{
		{Name: "app", IPv4: "10.240.0.0/24", IPv6: "fd12:3456:789a::/64"},
	}}
	controller := &disposableRemovalEgress{assignment: assignment}
	runner := Runner{Binary: "/usr/bin/docker", ProjectRoot: projectRoot, Executor: ExecRunner{}, Egress: controller}
	projectName := app.AppID
	networkName := "homeos_" + app.AppID + "_app"
	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_, _ = runner.Remove(cleanupCtx, app)
		_, _ = exec.CommandContext(cleanupCtx, "docker", "network", "rm", networkName).CombinedOutput()
		_ = os.RemoveAll(projectRoot)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if _, err := runner.Up(ctx, app); err != nil {
		t.Fatalf("start disposable Compose project: %v", err)
	}
	containerName := projectName + "-web-1"
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if output, err := exec.CommandContext(ctx, "docker", "inspect", "--format", "{{.State.Running}}", containerName).CombinedOutput(); err == nil && strings.TrimSpace(string(output)) == "true" {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if output, err := exec.CommandContext(ctx, "docker", "network", "inspect", networkName, "--format", "{{len .Containers}}").CombinedOutput(); err != nil || strings.TrimSpace(string(output)) != "1" {
		t.Fatalf("disposable app network is not live with its expected endpoint: %v: %s", err, output)
	}
	if _, err := runner.RemoveAndRelease(ctx, app); err != nil {
		t.Fatalf("RemoveAndRelease() error = %v", err)
	}
	if controller.releases != 1 {
		t.Fatalf("egress release calls = %d, want exactly one", controller.releases)
	}
	if output, err := exec.CommandContext(ctx, "docker", "network", "inspect", networkName).CombinedOutput(); err == nil || !(strings.Contains(string(output), "No such network") || strings.Contains(string(output), "not found")) {
		t.Fatalf("managed network still exists after release: %v: %s", err, output)
	}
}

type disposableRemovalEgress struct {
	assignment appegress.AppAssignment
	releases   int
}

func (e *disposableRemovalEgress) Ensure(_ context.Context, _ string, _ appegress.Grants) (appegress.AppAssignment, error) {
	return e.assignment, nil
}

func (e *disposableRemovalEgress) Inspect(_ context.Context, _ string) (appegress.AppAssignment, error) {
	return e.assignment, nil
}

func (e *disposableRemovalEgress) Release(_ context.Context, appID string) error {
	if appID != e.assignment.AppID {
		return os.ErrInvalid
	}
	e.releases++
	return nil
}
