//go:build linux

package workeragent

import (
	"os"
	"os/exec"
	"testing"

	"syscall"
)

func TestLowerWorkerSchedulingPriority(t *testing.T) {
	if mode := os.Getenv("HOMEOS_WORKER_PRIORITY_HELPER"); mode != "" {
		if mode == "stricter" {
			if err := syscall.Setpriority(syscall.PRIO_PROCESS, 0, 15); err != nil {
				t.Fatalf("Setpriority(stricter fixture) error = %v", err)
			}
		}
		if err := lowerWorkerSchedulingPriority(); err != nil {
			t.Fatalf("lowerWorkerSchedulingPriority() error = %v", err)
		}
		priority, err := syscall.Getpriority(syscall.PRIO_PROCESS, 0)
		if err != nil {
			t.Fatalf("Getpriority() error = %v", err)
		}
		if priority > 10 {
			t.Fatalf("worker process priority = %d, want 10 or lower priority", 20-priority)
		}
		if mode == "stricter" && priority != 5 {
			t.Fatalf("stricter inherited nice value changed: getpriority = %d, want 5", priority)
		}
		return
	}
	for _, mode := range []string{"normal", "stricter"} {
		command := exec.Command(os.Args[0], "-test.run=^TestLowerWorkerSchedulingPriority$")
		command.Env = append(os.Environ(), "HOMEOS_WORKER_PRIORITY_HELPER="+mode)
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("priority helper (%s) failed: %v\n%s", mode, err, output)
		}
	}
}
