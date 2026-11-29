//go:build windows

package workeragent

import (
	"os"
	"os/exec"
	"testing"

	"golang.org/x/sys/windows"
)

func TestLowerWorkerSchedulingPriority(t *testing.T) {
	if mode := os.Getenv("HOMEOS_WORKER_PRIORITY_HELPER"); mode != "" {
		if mode == "stricter" {
			if err := windows.SetPriorityClass(windows.CurrentProcess(), windows.IDLE_PRIORITY_CLASS); err != nil {
				t.Fatalf("SetPriorityClass(idle fixture) error = %v", err)
			}
		}
		if err := lowerWorkerSchedulingPriority(); err != nil {
			t.Fatalf("lowerWorkerSchedulingPriority() error = %v", err)
		}
		priority, err := windows.GetPriorityClass(windows.CurrentProcess())
		if err != nil {
			t.Fatalf("GetPriorityClass() error = %v", err)
		}
		if priority != windows.IDLE_PRIORITY_CLASS && priority != windows.BELOW_NORMAL_PRIORITY_CLASS {
			t.Fatalf("worker process priority class = %#x, want idle or below-normal", priority)
		}
		if mode == "stricter" && priority != windows.IDLE_PRIORITY_CLASS {
			t.Fatalf("stricter inherited priority class changed: %#x", priority)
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
