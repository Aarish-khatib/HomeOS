//go:build linux

package compose

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestComposeResourceLimitsDisposableDocker verifies that HomeOS's generated
// memory, CPU, and process ceilings reach the live Linux cgroup v2 controller.
func TestComposeResourceLimitsDisposableDocker(t *testing.T) {
	if os.Getenv("HOMEOS_TEST_DOCKER_RESOURCES") != "1" {
		t.Skip("set HOMEOS_TEST_DOCKER_RESOURCES=1 to verify live Compose cgroup limits")
	}
	if os.Geteuid() != 0 {
		t.Skip("disposable Docker resource qualification requires root")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skipf("Docker CLI is unavailable: %v", err)
	}
	const image = "busybox@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662"
	if output, err := exec.Command("docker", "image", "inspect", image, "--format", "{{.Id}}").CombinedOutput(); err != nil {
		t.Skipf("pinned BusyBox image is not cached: %v: %s", err, output)
	}
	if output, err := exec.Command("docker", "info", "--format", "{{.CgroupVersion}}").CombinedOutput(); err != nil || strings.TrimSpace(string(output)) != "2" {
		t.Skipf("Docker cgroup v2 is unavailable: version=%q error=%v", strings.TrimSpace(string(output)), err)
	}

	randomID := make([]byte, 6)
	if _, err := rand.Read(randomID); err != nil {
		t.Fatal(err)
	}
	app := composeManifest(t)
	app.AppID = "resourceqa" + hex.EncodeToString(randomID)
	app.Services[0].Image = image
	app.Services[0].Command = []string{"sh", "-c", "sleep 600"}
	app.Services[0].Resources.MaxMemoryMiB = 128
	app.Services[0].Resources.CPUCores = 0.5
	app.Resources.MaxMemoryMiB = 128
	app.Resources.CPUCores = 0.5
	if err := app.Validate(); err != nil {
		t.Fatalf("resource fixture manifest is invalid: %v", err)
	}

	projectRoot, err := os.MkdirTemp("/tmp", "homeos-resource-limits-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(projectRoot, 0o700); err != nil {
		_ = os.RemoveAll(projectRoot)
		t.Fatal(err)
	}
	runner := Runner{Binary: "/usr/bin/docker", ProjectRoot: projectRoot, Executor: ExecRunner{}}
	t.Cleanup(func() {
		_, _ = runner.Remove(context.Background(), app)
		_ = os.RemoveAll(projectRoot)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	if _, err := runner.Up(ctx, app); err != nil {
		t.Fatalf("start disposable resource-limited service: %v", err)
	}
	container := app.AppID + "-web-1"
	var output []byte
	for attempt := 0; attempt < 30; attempt++ {
		output, err = exec.CommandContext(ctx, "docker", "exec", container, "sh", "-ec", "cat /sys/fs/cgroup/memory.max /sys/fs/cgroup/cpu.max /sys/fs/cgroup/pids.max").CombinedOutput()
		if err == nil {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("read effective cgroup v2 limits from disposable container: %v: %s", err, output)
	}
	values := strings.Fields(string(output))
	if len(values) != 4 || values[0] != "134217728" || values[1] != "50000" || values[2] != "100000" || values[3] != "256" {
		t.Fatalf("live cgroup limits = %q, want memory.max=134217728 cpu.max=50000 100000 pids.max=256", strings.TrimSpace(string(output)))
	}
	if _, err := os.Stat(filepath.Join(projectRoot, app.AppID, "compose.json")); err != nil {
		t.Fatalf("generated Compose project missing after successful start: %v", err)
	}
}
