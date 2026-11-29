//go:build linux

package workeragent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestWorkerMayAcceptJobUsesLocalPressureAndPowerThresholds(t *testing.T) {
	base := workerResourceSnapshot{cpuPressureFraction: 0.6975, availableMemoryKiB: minimumAvailableMemoryKiB}
	if !workerMayAcceptJob(base, defaultAdmissionPolicy()) {
		t.Fatal("worker rejected a healthy fixture snapshot")
	}
	tests := []struct {
		name   string
		change func(*workerResourceSnapshot)
	}{
		{"high CPU load", func(s *workerResourceSnapshot) { s.cpuPressureFraction = 0.70 }},
		{"low available memory", func(s *workerResourceSnapshot) { s.availableMemoryKiB-- }},
		{"low discharging battery", func(s *workerResourceSnapshot) { value := 29; s.batteryPercent = &value; s.batteryDischarging = true }},
		{"hot thermal zone", func(s *workerResourceSnapshot) { value := 80.0; s.maximumTemperatureC = &value }},
		{"non-finite load", func(s *workerResourceSnapshot) { s.cpuPressureFraction = math.NaN() }},
		{"invalid battery value", func(s *workerResourceSnapshot) { value := 101; s.batteryPercent = &value }},
		{"charging battery can work", func(s *workerResourceSnapshot) { value := 5; s.batteryPercent = &value; s.batteryDischarging = false }},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			snapshot := base
			testCase.change(&snapshot)
			want := testCase.name == "charging battery can work"
			if got := workerMayAcceptJob(snapshot, defaultAdmissionPolicy()); got != want {
				t.Fatalf("workerMayAcceptJob() = %v, want %v", got, want)
			}
		})
	}
}

func TestLoadAdmissionPolicyUsesDefaultsAndFailsClosed(t *testing.T) {
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	policy, err := loadAdmissionPolicy(directory)
	if err != nil || policy != defaultAdmissionPolicy() {
		t.Fatalf("missing local policy = %#v, %v", policy, err)
	}
	policyPath := filepath.Join(directory, "resource-limits.json")
	if err := os.WriteFile(policyPath, []byte(`{"maxCpuPressurePercent":20}`), 0o600); err != nil {
		t.Fatal(err)
	}
	policy, err = loadAdmissionPolicy(directory)
	if err != nil || policy.maximumCPUPressure != 0.2 {
		t.Fatalf("valid stricter policy = %#v, %v", policy, err)
	}
	if err := os.WriteFile(policyPath, []byte(`{"maxCpuPressurePercent":10}`), 0o600); err != nil {
		t.Fatal(err)
	}
	policy, err = loadAdmissionPolicy(directory)
	if err != nil || policy.maximumCPUPressure != 0.1 {
		t.Fatalf("reloaded stricter policy = %#v, %v", policy, err)
	}
	if err := os.Chmod(policyPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadAdmissionPolicy(directory); err == nil {
		t.Fatal("accepted resource limits readable by other accounts")
	}
	if err := os.Remove(policyPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(t.TempDir(), "missing-policy-target"), policyPath); err != nil {
		t.Fatal(err)
	}
	if _, err := loadAdmissionPolicy(directory); err == nil {
		t.Fatal("accepted a symlinked resource limits file")
	}
	if err := os.Remove(policyPath); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(policyPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadAdmissionPolicy(directory); err == nil {
		t.Fatal("accepted a non-regular resource limits file")
	}
}

func TestAdmissionPolicyRejectsWrongOwner(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("changing the temporary file owner requires root")
	}
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(directory, "resource-limits.json")
	if err := os.WriteFile(policyPath, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(policyPath, 65534, 65534); err != nil {
		t.Fatal(err)
	}
	if _, err := loadAdmissionPolicy(directory); err == nil {
		t.Fatal("accepted resource limits owned by another account")
	}
}

func TestInvalidAdmissionPolicySendsNoCoordinatorClaim(t *testing.T) {
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "resource-limits.json"), []byte(`{"maxCpuPressurePercent":71}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var heartbeats, claims atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/worker/paused-policy/heartbeat" {
			heartbeats.Add(1)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		claims.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeConfig(directory, config{Coordinator: server.URL, WorkerID: "paused-policy"}); err != nil {
		t.Fatal(err)
	}
	if err := writePrivateKey(directory, key); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := Run(ctx, directory, server.Client(), time.Now); err != nil {
		t.Fatal(err)
	}
	if heartbeats.Load() == 0 {
		t.Fatal("invalid local policy stopped worker heartbeats")
	}
	if claims.Load() != 0 {
		t.Fatalf("invalid local policy allowed %d coordinator claim requests", claims.Load())
	}
}

func TestParseMemAvailableRequiresCanonicalKiBValue(t *testing.T) {
	if value, ok := parseMemAvailableKiB("MemTotal: 4096 kB\nMemAvailable: 512000 kB\n"); !ok || value != 512000 {
		t.Fatalf("valid MemAvailable parse = %d, %v", value, ok)
	}
	for _, input := range []string{"MemTotal: 4096 kB", "MemAvailable: -1 kB", "MemAvailable: 512 MB", "MemAvailable: nope kB"} {
		if _, ok := parseMemAvailableKiB(input); ok {
			t.Errorf("accepted invalid meminfo %q", input)
		}
	}
}
